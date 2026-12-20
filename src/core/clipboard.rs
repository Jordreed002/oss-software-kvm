//! The shared clipboard. One thread owns the OS clipboard: the engine asks it
//! to offer the local clipboard when control leaves this computer, and hands
//! it what the peer sent. Text wins over an image when both are present.
//! Content that password managers mark as private is never read or sent.

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io::Cursor,
    sync::mpsc::{self, Sender},
    thread,
};

pub const TEXT: u8 = 0;
pub const PNG: u8 = 1;

/// Largest text sent, in bytes.
const MAX_TEXT: usize = 8 * 1024 * 1024;
/// Largest image sent, in pixels (a little over two 8K screens).
const MAX_PIXELS: usize = 2 * 7680 * 4320;

enum Job {
    Offer,
    Apply(u8, Vec<u8>),
}

pub struct Clipboard {
    jobs: Sender<Job>,
}

impl Clipboard {
    /// `send(kind, bytes)` is called on the clipboard thread with content to
    /// send to the peer.
    pub fn start(send: impl Fn(u8, Vec<u8>) + Send + 'static) -> Clipboard {
        let (jobs, rx) = mpsc::channel();
        thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || {
                let mut state = State::default();
                for job in rx {
                    match job {
                        Job::Offer => {
                            if let Some((kind, bytes)) = state.offer() {
                                send(kind, bytes);
                            }
                        }
                        Job::Apply(kind, bytes) => state.apply(kind, &bytes),
                    }
                }
            })
            .expect("spawn clipboard thread");
        Clipboard { jobs }
    }

    /// Send the local clipboard to the peer if it changed since the last
    /// transfer in either direction.
    pub fn offer(&self) {
        let _ = self.jobs.send(Job::Offer);
    }

    /// Put what the peer sent on the local clipboard.
    pub fn apply(&self, kind: u8, bytes: Vec<u8>) {
        let _ = self.jobs.send(Job::Apply(kind, bytes));
    }
}

#[derive(Default)]
struct State {
    /// Opened on first use and kept: on Linux it serves what we copied.
    board: Option<arboard::Clipboard>,
    /// Hash of the content last sent or received, so nothing bounces back.
    last: Option<u64>,
    /// OS change counter at the last check, where the OS has one.
    stamp: Option<u64>,
}

fn digest(kind: u8, bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    kind.hash(&mut h);
    bytes.hash(&mut h);
    h.finish()
}

impl State {
    fn board(&mut self) -> Option<&mut arboard::Clipboard> {
        if self.board.is_none() {
            self.board = arboard::Clipboard::new().ok();
        }
        self.board.as_mut()
    }

    fn offer(&mut self) -> Option<(u8, Vec<u8>)> {
        let stamp = os::stamp();
        if stamp.is_some() && stamp == self.stamp {
            return None;
        }
        self.stamp = stamp;
        if os::concealed() {
            return None;
        }
        let board = self.board()?;
        let (kind, bytes) = match board.get_text() {
            Ok(text) if !text.is_empty() => {
                if text.len() > MAX_TEXT {
                    return None;
                }
                (TEXT, text.into_bytes())
            }
            _ => {
                let image = board.get_image().ok()?;
                if image.width * image.height > MAX_PIXELS {
                    return None;
                }
                (PNG, encode_png(image.width, image.height, &image.bytes)?)
            }
        };
        let hash = digest(kind, &bytes);
        if self.last == Some(hash) {
            return None;
        }
        self.last = Some(hash);
        Some((kind, bytes))
    }

    fn apply(&mut self, kind: u8, bytes: &[u8]) {
        let hash = digest(kind, bytes);
        let Some(board) = self.board() else { return };
        let done = match kind {
            TEXT => match std::str::from_utf8(bytes) {
                Ok(text) => board.set_text(text).is_ok(),
                Err(_) => false,
            },
            PNG => match decode_png(bytes) {
                Some((width, height, rgba)) => board
                    .set_image(arboard::ImageData {
                        width,
                        height,
                        bytes: rgba.into(),
                    })
                    .is_ok(),
                None => false,
            },
            _ => false,
        };
        if done {
            self.last = Some(hash);
            self.stamp = os::stamp();
        }
    }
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
    let limits = png::Limits { bytes: MAX_PIXELS * 4 };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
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
        ["ExcludeClipboardContentFromMonitorProcessing", "Clipboard Viewer Ignore"]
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
    fn png_round_trips() {
        let rgba: Vec<u8> = (0..3 * 2 * 4).map(|i| (i * 11) as u8).collect();
        let png = encode_png(3, 2, &rgba).unwrap();
        assert_eq!(decode_png(&png), Some((3, 2, rgba)));
        assert_eq!(decode_png(b"not a png"), None);
    }
}
