//! One thread owns the OS clipboard. Text wins over an image when both are
//! present. Private clipboard markers are a best-effort filter on supported OSes.

use super::session::{Session, MAX_CLIP};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io::Cursor,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Sender},
        Arc,
    },
    thread,
};

pub const TEXT: u8 = 0;
pub const PNG: u8 = 1;
const MAX_TEXT: usize = 8 * 1024 * 1024;
const MAX_PIXELS: usize = 2 * 7680 * 4320;
const READ_ERROR: &str = "Couldn't read the clipboard. Switch again to retry.";
const WRITE_ERROR: &str = "Couldn't update the clipboard. Reconnect and switch again to retry.";
const INVALID: &str = "Skipped invalid clipboard data.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClipboardMode {
    #[default]
    Off,
    Text,
    TextAndImages,
}

/// A fresh grant for each session and each change in sharing preferences.
/// Revocation is permanent, even if the user immediately switches back.
#[derive(Clone)]
pub(super) struct Permit {
    mode: ClipboardMode,
    active: Arc<AtomicBool>,
}

impl Permit {
    pub fn new(mode: ClipboardMode) -> Option<Self> {
        (mode != ClipboardMode::Off).then(|| Self {
            mode,
            active: Arc::new(AtomicBool::new(true)),
        })
    }

    pub fn revoke(&self) {
        self.active.store(false, Ordering::Release);
    }

    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn allows(&self, kind: u8) -> bool {
        self.active()
            && (kind == TEXT || (kind == PNG && self.mode == ClipboardMode::TextAndImages))
    }

    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.active, &other.active)
    }
}

pub struct Transfer {
    pub(super) permit: Permit,
    pub(super) kind: u8,
    pub(super) bytes: Vec<u8>,
}

pub enum Event {
    Send(Transfer),
    Notice(&'static str),
}

enum Job {
    Offer(Permit),
    Apply(Transfer),
}

pub struct Clipboard {
    jobs: Sender<Job>,
}

impl Clipboard {
    pub fn start(send: impl Fn(Event) + Send + 'static) -> Clipboard {
        let (jobs, rx) = mpsc::channel();
        thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || {
                // Keep the board open: on Linux it serves what we copied.
                let mut board = None;
                let mut cache = Cache::default();
                for job in rx {
                    let permit = match &job {
                        Job::Offer(p) => p,
                        Job::Apply(t) => &t.permit,
                    };
                    if !permit.active() {
                        continue;
                    }
                    let result = match &job {
                        Job::Offer(p) => {
                            let stamp = os::stamp();
                            cache.offer(p, stamp, || {
                                let item = read(&mut board, p)?;
                                if stamp != os::stamp() {
                                    return Err(
                                        "Clipboard changed while reading. Switch again to retry.",
                                    );
                                }
                                Ok(item)
                            })
                        }
                        Job::Apply(t) => cache.apply(&mut board, t).map(|_| None),
                    };
                    if permit.active() {
                        match result {
                            Ok(Some(t)) => send(Event::Send(t)),
                            Err(reason) => send(Event::Notice(reason)),
                            Ok(None) => (),
                        }
                    }
                }
            })
            .expect("spawn clipboard thread");
        Clipboard { jobs }
    }

    pub fn offer(&self, session: &Session) {
        if let Some(permit) = session.clipboard_permit() {
            let _ = self.jobs.send(Job::Offer(permit));
        }
    }

    pub fn apply(&self, transfer: Transfer) {
        if transfer.permit.allows(transfer.kind) {
            let _ = self.jobs.send(Job::Apply(transfer));
        }
    }
}

pub(super) fn validate(kind: u8, len: usize) -> Result<(), &'static str> {
    match kind {
        _ if len == 0 => Err(INVALID),
        TEXT if len > MAX_TEXT => Err("Skipped clipboard text over 8 MiB."),
        PNG if len > MAX_CLIP => Err("Skipped clipboard image over 32 MiB."),
        TEXT | PNG => Ok(()),
        _ => Err(INVALID),
    }
}

fn board(slot: &mut Option<arboard::Clipboard>) -> Result<&mut arboard::Clipboard, arboard::Error> {
    if slot.is_none() {
        *slot = Some(arboard::Clipboard::new()?);
    }
    Ok(slot.as_mut().unwrap())
}

type Item = (u8, Vec<u8>);

fn read(
    slot: &mut Option<arboard::Clipboard>,
    permit: &Permit,
) -> Result<Option<Item>, &'static str> {
    if os::concealed() {
        return Err("Skipped clipboard content marked private.");
    }
    let board = board(slot).map_err(|_| READ_ERROR)?;
    if !permit.allows(TEXT) {
        return Ok(None);
    }
    match board.get_text() {
        Ok(text) if !text.is_empty() => return Ok(Some((TEXT, text.into_bytes()))),
        Ok(_) | Err(arboard::Error::ContentNotAvailable) => (),
        Err(_) => return Err(READ_ERROR),
    }
    if !permit.allows(PNG) {
        return Ok(None);
    }
    let image = match board.get_image() {
        Ok(image) => image,
        Err(arboard::Error::ContentNotAvailable) => return Ok(None),
        Err(_) => return Err(READ_ERROR),
    };
    if image.width.saturating_mul(image.height) > MAX_PIXELS {
        return Err("Skipped clipboard image over 66,355,200 pixels.");
    }
    if !permit.active() {
        return Ok(None);
    }
    let bytes = encode_png(image.width, image.height, &image.bytes)
        .ok_or("Couldn't encode clipboard image.")?;
    Ok(Some((PNG, bytes)))
}

#[derive(Default)]
struct Cache {
    // Scope duplicate suppression to one grant. A canceled send must never
    // suppress a retry after reconnect or re-enabling sharing.
    last: Option<(Permit, u64, Option<u64>)>,
}

fn digest(kind: u8, bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    kind.hash(&mut h);
    bytes.hash(&mut h);
    h.finish()
}

impl Cache {
    fn offer(
        &mut self,
        permit: &Permit,
        stamp: Option<u64>,
        read: impl FnOnce() -> Result<Option<Item>, &'static str>,
    ) -> Result<Option<Transfer>, &'static str> {
        let previous = self.last.as_ref().filter(|(p, _, _)| p.same(permit));
        if !permit.active() || previous.is_some_and(|(_, _, s)| stamp.is_some() && *s == stamp) {
            return Ok(None);
        }
        // Never consume a change counter on a failed read or encode.
        let Some((kind, bytes)) = read()? else {
            return Ok(None);
        };
        if !permit.allows(kind) {
            return Ok(None);
        }
        validate(kind, bytes.len())?;
        let hash = digest(kind, &bytes);
        // A fresh copy of the same content can be a retry after the peer
        // failed to write the first transfer.
        let duplicate = stamp.is_none() && previous.is_some_and(|(_, h, _)| *h == hash);
        self.last = Some((permit.clone(), hash, stamp));
        Ok((!duplicate).then(|| Transfer {
            permit: permit.clone(),
            kind,
            bytes,
        }))
    }

    fn apply(
        &mut self,
        slot: &mut Option<arboard::Clipboard>,
        t: &Transfer,
    ) -> Result<(), &'static str> {
        if !t.permit.allows(t.kind) {
            return Ok(());
        }
        validate(t.kind, t.bytes.len())?;
        let hash = digest(t.kind, &t.bytes);
        let board = board(slot).map_err(|_| WRITE_ERROR)?;
        match t.kind {
            TEXT => {
                let text = std::str::from_utf8(&t.bytes).map_err(|_| INVALID)?;
                write(&t.permit, || board.set_text(text))?
            }
            PNG => {
                let (width, height, rgba) = decode_png(&t.bytes).ok_or(INVALID)?;
                write(&t.permit, || {
                    board.set_image(arboard::ImageData {
                        width,
                        height,
                        bytes: rgba.as_slice().into(),
                    })
                })?
            }
            _ => return Err(INVALID),
        }
        self.last = Some((t.permit.clone(), hash, os::stamp()));
        Ok(())
    }
}

/// A target application may briefly hold the clipboard during handoff.
/// Recheck consent after decoding and before every attempted OS write.
fn write(
    permit: &Permit,
    mut attempt: impl FnMut() -> Result<(), arboard::Error>,
) -> Result<(), &'static str> {
    for n in 0..3 {
        if !permit.active() {
            return Err(WRITE_ERROR);
        }
        match attempt() {
            Ok(()) => return Ok(()),
            Err(arboard::Error::ClipboardOccupied) if n < 2 => {
                thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return Err(WRITE_ERROR),
        }
    }
    Err(WRITE_ERROR)
}

fn encode_png(width: usize, height: usize, rgba: &[u8]) -> Option<Vec<u8>> {
    if rgba.len() != width * height * 4 {
        return None;
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(rgba).ok()?;
    writer.finish().ok()?;
    Some(out)
}

fn decode_png(bytes: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let limits = png::Limits {
        bytes: MAX_PIXELS * 4,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::ALPHA | png::Transformations::STRIP_16,
    );
    let mut reader = decoder.read_info().ok()?;
    let (width, height) = reader.info().size();
    if (width as usize).checked_mul(height as usize)? > MAX_PIXELS {
        return None;
    }
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    buf.truncate(info.buffer_size());
    Some((info.width as usize, info.height as usize, buf))
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::System::DataExchange::{
        GetClipboardSequenceNumber, IsClipboardFormatAvailable, RegisterClipboardFormatW,
    };

    pub fn stamp() -> Option<u64> {
        // SAFETY: no arguments; reads a counter.
        Some(u64::from(unsafe { GetClipboardSequenceNumber() }))
    }

    /// Password managers add one of these formats to keep a copy private.
    pub fn concealed() -> bool {
        [
            "ExcludeClipboardContentFromMonitorProcessing",
            "Clipboard Viewer Ignore",
        ]
        .iter()
        .any(|name| {
            let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
            let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
            // SAFETY: plain query; needs no open clipboard.
            format != 0 && unsafe { IsClipboardFormatAvailable(format) } != 0
        })
    }
}

#[cfg(target_os = "macos")]
mod os {
    use objc2_app_kit::NSPasteboard;

    pub fn stamp() -> Option<u64> {
        Some(NSPasteboard::generalPasteboard().changeCount() as u64)
    }

    /// The nspasteboard.org markers that password managers set.
    pub fn concealed() -> bool {
        let Some(types) = NSPasteboard::generalPasteboard().types() else {
            return false;
        };
        types.to_vec().iter().any(|t| {
            let t = t.to_string();
            t == "org.nspasteboard.ConcealedType" || t == "org.nspasteboard.TransientType"
        })
    }
}

#[cfg(target_os = "linux")]
mod os {
    pub fn stamp() -> Option<u64> {
        None
    }

    pub fn concealed() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_size_limits_are_inclusive() {
        for (kind, cap) in [(TEXT, MAX_TEXT), (PNG, MAX_CLIP)] {
            assert!(validate(kind, cap - 1).is_ok());
            assert!(validate(kind, cap).is_ok());
            assert!(validate(kind, cap + 1).is_err());
        }
    }

    #[test]
    fn failed_read_can_retry_the_same_change_counter() {
        let p = Permit::new(ClipboardMode::Text).unwrap();
        let mut cache = Cache::default();
        assert!(cache.offer(&p, Some(1), || Err(READ_ERROR)).is_err());
        let item = cache.offer(&p, Some(1), || Ok(Some((TEXT, vec![1]))));
        assert!(item.unwrap().is_some());
        assert!(cache
            .offer(&p, Some(1), || unreachable!())
            .unwrap()
            .is_none());
    }

    #[test]
    fn reconnect_during_image_encode_drops_the_result_and_allows_a_fresh_offer() {
        let mut cache = Cache::default();
        let old = Permit::new(ClipboardMode::TextAndImages).unwrap();
        let mut new = None;
        let image = || Ok(Some((PNG, encode_png(1, 1, &[1, 2, 3, 4]).unwrap())));
        let result = cache.offer(&old, Some(1), || {
            // Deterministic interleaving at the blocking read/encode boundary.
            old.revoke();
            new = Permit::new(ClipboardMode::TextAndImages);
            image()
        });
        assert!(result.unwrap().is_none());
        assert!(cache
            .offer(&old, Some(1), || unreachable!())
            .unwrap()
            .is_none());
        assert!(cache
            .offer(&new.unwrap(), Some(1), image)
            .unwrap()
            .is_some());
    }

    #[test]
    fn busy_target_retries_only_while_authorized() {
        let p = Permit::new(ClipboardMode::Text).unwrap();
        let mut attempts = 0;
        let result = write(&p, || {
            attempts += 1;
            p.revoke();
            Err(arboard::Error::ClipboardOccupied)
        });
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn png_round_trips() {
        let rgba: Vec<u8> = (0..3 * 2 * 4).map(|i| (i * 11) as u8).collect();
        let png = encode_png(3, 2, &rgba).unwrap();
        assert_eq!(decode_png(&png), Some((3, 2, rgba)));
        assert_eq!(decode_png(b"not a png"), None);
    }
}
