//! Protocol v2 messages. Each message is one sealed record (see `secure`).
//! Hot-path messages (motion, buttons, wheel, keys) encode to at most 5 bytes.
//! Every message is symmetric: either peer may send any of them.
//!
//! A message type this build doesn't know decodes as `Unknown` and is ignored,
//! so new messages only need a `Features` bit, not a new handshake version.

use std::io;

/// Upper bound for one plaintext record.
pub const MAX_MESSAGE: usize = 16 * 1024;
/// Clipboard bytes per `ClipData` record, leaving room for its header.
pub const CLIP_CHUNK: usize = MAX_MESSAGE - 64;

/// Bits 0 and 1 belonged to pre-consent builds. Never advertise them
/// to an older peer, which would send images even in text-only mode.
pub const FEATURE_CLIPBOARD: u32 = 1 << 7;
pub const FEATURE_LOCK: u32 = 1 << 8;
/// Preferences are dynamic on 0.4+ peers. Earlier builds announce support only.
pub const FEATURE_PREFERENCES: u32 = 1 << 2;
pub const FEATURE_LOCK_ENABLED: u32 = 1 << 3;
pub const FEATURE_LOCKED: u32 = 1 << 4;
pub const FEATURE_IMAGES: u32 = 1 << 5;
pub const FEATURE_DIAGNOSTICS: u32 = 1 << 6;
/// Remote input carries this tag so a machine never forwards its own injection.
#[cfg_attr(target_os = "linux", allow(dead_code))] // Linux tells its own devices apart by name.
pub const REMOTE_TAG: usize = 0x5357_4233;

/// Which devices a handoff shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Inputs {
    #[default]
    Both = 0,
    Keyboard = 1,
    Pointer = 2,
}

impl Inputs {
    pub const ALL: [Inputs; 3] = [Inputs::Both, Inputs::Keyboard, Inputs::Pointer];

    pub fn from_index(index: u8) -> Self {
        match index {
            1 => Self::Keyboard,
            2 => Self::Pointer,
            _ => Self::Both,
        }
    }
    pub fn keys(self) -> bool {
        self != Self::Pointer
    }
    pub fn mouse(self) -> bool {
        self != Self::Keyboard
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Both => "Keyboard + mouse",
            Self::Keyboard => "Keyboard only",
            Self::Pointer => "Mouse only",
        }
    }
}

/// One display in its machine's own global desktop coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Display {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub primary: bool,
}

/// Where a machine sits in the shared arrangement: world = local * scale + offset.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    pub machine: u64,
    pub scale: f64,
    pub x: f64,
    pub y: f64,
}

/// The shared, versioned arrangement document. Highest `(version, author)` wins.
#[derive(Debug, Clone, PartialEq)]
pub struct Doc {
    pub version: u64,
    pub author: u64,
    pub placements: Vec<Placement>,
}

impl Doc {
    pub fn newer_than(&self, other: &Doc) -> bool {
        (self.version, self.author) > (other.version, other.author)
    }
    pub fn placement(&self, machine: u64) -> Option<&Placement> {
        self.placements.iter().find(|p| p.machine == machine)
    }
    pub fn placement_mut(&mut self, machine: u64) -> Option<&mut Placement> {
        self.placements.iter_mut().find(|p| p.machine == machine)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Ping,
    /// Sent once by both sides after pairing.
    Hello {
        machine: u64,
        name: String,
        displays: Vec<Display>,
        /// Suggested world units per local unit (2.0 for a Retina Mac).
        scale: f64,
        /// `keymap::Os` wire byte; unknown values mean "no translation".
        os: u8,
    },
    /// The sender's displays changed.
    Displays(Vec<Display>),
    /// The arrangement changed (or the sender's copy on connect).
    Layout(Doc),
    /// Begin receiving. `at` is the entry point in the receiver's coordinates;
    /// `None` leaves the receiver's cursor where it is.
    /// `id` names this handoff; replies echo it so stale ones are ignored.
    Enter {
        id: u32,
        inputs: Inputs,
        at: Option<(i32, i32)>,
    },
    /// The receiver asks to hand control back. `at` is in the original
    /// sender's coordinates (where its cursor should reappear).
    Return {
        id: u32,
        at: Option<(i32, i32)>,
    },
    /// The sender stopped sending (also acknowledges `Return`).
    Stop {
        id: u32,
    },
    /// The receiver cannot inject input (missing OS permission).
    Denied {
        id: u32,
    },
    Move {
        dx: i16,
        dy: i16,
    },
    Button {
        button: u8,
        down: bool,
    },
    Wheel {
        dx: i16,
        dy: i16,
    },
    /// PC set-1 scan code; bit 8 (`0x100`) marks the E0 prefix.
    Key {
        scan: u16,
        down: bool,
    },
    /// Sent after `Hello` and again when a capability or preference changes.
    Features(u32),
    /// Optional post-authentication diagnostics. Older peers ignore these.
    Version(String),
    Probe(u32),
    Echo(u32),
    LockFailed,
    /// A clipboard transfer of `len` bytes follows in `ClipData` records.
    /// A new `ClipBegin` abandons any unfinished transfer.
    ClipBegin {
        id: u32,
        kind: u8,
        len: u32,
    },
    ClipData {
        id: u32,
        data: Vec<u8>,
    },
    /// The sender's screen just locked; lock this one too if allowed.
    Lock,
    /// A message type from a newer build.
    Unknown(u8),
}

const PING: u8 = 0;
const HELLO: u8 = 1;
const DISPLAYS: u8 = 2;
const LAYOUT: u8 = 3;
const ENTER: u8 = 4;
const RETURN: u8 = 5;
const STOP: u8 = 6;
const MOVE: u8 = 7;
const BUTTON: u8 = 8;
const WHEEL: u8 = 9;
const KEY: u8 = 10;
const DENIED: u8 = 11;
const FEATURES: u8 = 12;
const CLIP_BEGIN: u8 = 13;
const CLIP_DATA: u8 = 14;
const LOCK: u8 = 15;
const VERSION: u8 = 16;
const PROBE: u8 = 17;
const ECHO: u8 = 18;
const LOCK_FAILED: u8 = 19;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid message")
}

struct Out(Vec<u8>);

impl Out {
    fn u8(&mut self, v: u8) {
        self.0.push(v)
    }
    fn i16(&mut self, v: i16) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn f64(&mut self, v: f64) {
        self.u64(v.to_bits())
    }
    fn str(&mut self, s: &str) {
        // Names are display-only; a split UTF-8 sequence decodes lossily.
        let bytes = &s.as_bytes()[..s.len().min(64)];
        self.u8(bytes.len() as u8);
        self.0.extend_from_slice(bytes);
    }
    fn point(&mut self, at: Option<(i32, i32)>) {
        match at {
            Some((x, y)) => {
                self.u8(1);
                self.i32(x);
                self.i32(y);
            }
            None => self.u8(0),
        }
    }
    fn displays(&mut self, list: &[Display]) {
        let list = &list[..list.len().min(32)];
        self.u8(list.len() as u8);
        for d in list {
            self.i32(d.x);
            self.i32(d.y);
            self.i32(d.w);
            self.i32(d.h);
            self.u8(d.primary as u8);
        }
    }
}

struct In<'a>(&'a [u8]);

impl In<'_> {
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.0.len() < n {
            return Err(invalid());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn i16(&mut self) -> io::Result<i16> {
        Ok(i16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> io::Result<i32> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f64(&mut self) -> io::Result<f64> {
        let v = f64::from_bits(self.u64()?);
        v.is_finite().then_some(v).ok_or_else(invalid)
    }
    fn str(&mut self) -> io::Result<String> {
        let n = self.u8()? as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid()),
        }
    }
    fn point(&mut self) -> io::Result<Option<(i32, i32)>> {
        Ok(if self.bool()? {
            Some((self.i32()?, self.i32()?))
        } else {
            None
        })
    }
    fn displays(&mut self) -> io::Result<Vec<Display>> {
        let n = self.u8()? as usize;
        if n > 32 {
            return Err(invalid());
        }
        (0..n)
            .map(|_| {
                let d = Display {
                    x: self.i32()?,
                    y: self.i32()?,
                    w: self.i32()?,
                    h: self.i32()?,
                    primary: self.bool()?,
                };
                // Bounded so that x + w and friends never overflow.
                if d.w <= 0
                    || d.h <= 0
                    || d.w > 1 << 16
                    || d.h > 1 << 16
                    || d.x.unsigned_abs() > 1 << 24
                    || d.y.unsigned_abs() > 1 << 24
                {
                    return Err(invalid());
                }
                Ok(d)
            })
            .collect()
    }
    fn end(&self) -> io::Result<()> {
        self.0.is_empty().then_some(()).ok_or_else(invalid)
    }
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out(Vec::with_capacity(8));
        match self {
            Self::Ping => o.u8(PING),
            Self::Hello {
                machine,
                name,
                displays,
                scale,
                os,
            } => {
                o.u8(HELLO);
                o.u64(*machine);
                o.str(name);
                o.displays(displays);
                o.f64(*scale);
                o.u8(*os);
            }
            Self::Displays(list) => {
                o.u8(DISPLAYS);
                o.displays(list);
            }
            Self::Layout(doc) => {
                o.u8(LAYOUT);
                o.u64(doc.version);
                o.u64(doc.author);
                let list = &doc.placements[..doc.placements.len().min(8)];
                o.u8(list.len() as u8);
                for p in list {
                    o.u64(p.machine);
                    o.f64(p.scale);
                    o.f64(p.x);
                    o.f64(p.y);
                }
            }
            Self::Enter { id, inputs, at } => {
                o.u8(ENTER);
                o.u32(*id);
                o.u8(*inputs as u8);
                o.point(*at);
            }
            Self::Return { id, at } => {
                o.u8(RETURN);
                o.u32(*id);
                o.point(*at);
            }
            Self::Stop { id } => {
                o.u8(STOP);
                o.u32(*id);
            }
            Self::Denied { id } => {
                o.u8(DENIED);
                o.u32(*id);
            }
            Self::Move { dx, dy } => {
                o.u8(MOVE);
                o.i16(*dx);
                o.i16(*dy);
            }
            Self::Button { button, down } => {
                o.u8(BUTTON);
                o.u8(*button);
                o.u8(*down as u8);
            }
            Self::Wheel { dx, dy } => {
                o.u8(WHEEL);
                o.i16(*dx);
                o.i16(*dy);
            }
            Self::Key { scan, down } => {
                o.u8(KEY);
                o.u16(*scan);
                o.u8(*down as u8);
            }
            Self::Features(bits) => {
                o.u8(FEATURES);
                o.u32(*bits);
            }
            Self::Version(version) => {
                o.u8(VERSION);
                o.str(version);
            }
            Self::Probe(id) => {
                o.u8(PROBE);
                o.u32(*id);
            }
            Self::Echo(id) => {
                o.u8(ECHO);
                o.u32(*id);
            }
            Self::LockFailed => o.u8(LOCK_FAILED),
            Self::ClipBegin { id, kind, len } => {
                o.u8(CLIP_BEGIN);
                o.u32(*id);
                o.u8(*kind);
                o.u32(*len);
            }
            Self::ClipData { id, data } => {
                o.u8(CLIP_DATA);
                o.u32(*id);
                o.0.extend_from_slice(&data[..data.len().min(CLIP_CHUNK)]);
            }
            Self::Lock => o.u8(LOCK),
            Self::Unknown(tag) => o.u8(*tag),
        }
        o.0
    }

    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        let mut i = In(raw);
        let m = match i.u8()? {
            PING => Self::Ping,
            HELLO => Self::Hello {
                machine: i.u64()?,
                name: i.str()?,
                displays: i.displays()?,
                scale: i.f64()?.clamp(0.1, 10.0),
                os: i.u8()?,
            },
            DISPLAYS => Self::Displays(i.displays()?),
            LAYOUT => {
                let version = i.u64()?;
                let author = i.u64()?;
                let n = i.u8()? as usize;
                if n > 8 {
                    return Err(invalid());
                }
                let placements = (0..n)
                    .map(|_| {
                        Ok(Placement {
                            machine: i.u64()?,
                            scale: i.f64()?.clamp(0.05, 20.0),
                            x: i.f64()?,
                            y: i.f64()?,
                        })
                    })
                    .collect::<io::Result<_>>()?;
                Self::Layout(Doc {
                    version,
                    author,
                    placements,
                })
            }
            ENTER => {
                let id = i.u32()?;
                let inputs = match i.u8()? {
                    n @ 0..=2 => Inputs::from_index(n),
                    _ => return Err(invalid()),
                };
                Self::Enter {
                    id,
                    inputs,
                    at: i.point()?,
                }
            }
            RETURN => Self::Return {
                id: i.u32()?,
                at: i.point()?,
            },
            STOP => Self::Stop { id: i.u32()? },
            DENIED => Self::Denied { id: i.u32()? },
            MOVE => Self::Move {
                dx: i.i16()?,
                dy: i.i16()?,
            },
            BUTTON => {
                let button = i.u8()?;
                if button > 4 {
                    return Err(invalid());
                }
                Self::Button {
                    button,
                    down: i.bool()?,
                }
            }
            WHEEL => Self::Wheel {
                dx: i.i16()?,
                dy: i.i16()?,
            },
            KEY => {
                let scan = i.u16()?;
                if scan & 0xff == 0 || scan & 0xfe80 != 0 {
                    return Err(invalid());
                }
                Self::Key {
                    scan,
                    down: i.bool()?,
                }
            }
            // Extra fields may be added at the end in later builds.
            FEATURES => return Ok(Self::Features(i.u32()?)),
            VERSION => Self::Version(i.str()?),
            PROBE => Self::Probe(i.u32()?),
            ECHO => Self::Echo(i.u32()?),
            LOCK_FAILED => Self::LockFailed,
            CLIP_BEGIN => Self::ClipBegin {
                id: i.u32()?,
                kind: i.u8()?,
                len: i.u32()?,
            },
            CLIP_DATA => {
                let id = i.u32()?;
                let data = std::mem::take(&mut i.0).to_vec();
                if data.len() > CLIP_CHUNK {
                    return Err(invalid());
                }
                Self::ClipData { id, data }
            }
            LOCK => Self::Lock,
            tag => return Ok(Self::Unknown(tag)),
        };
        i.end()?;
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_controls_are_framed_and_extensible() {
        for message in [
            Message::Version("0.4.0".into()),
            Message::Features(
                FEATURE_CLIPBOARD | FEATURE_IMAGES | FEATURE_PREFERENCES | FEATURE_DIAGNOSTICS,
            ),
            Message::Probe(u32::MAX),
            Message::Echo(42),
            Message::Lock,
            Message::LockFailed,
        ] {
            let mut wire = message.encode();
            assert_eq!(Message::decode(&wire).unwrap(), message);
            assert!(Message::decode(&wire[..wire.len() - 1]).is_err());
            wire.push(255);
            if matches!(message, Message::Features(_)) {
                assert_eq!(Message::decode(&wire).unwrap(), message);
            } else {
                assert!(Message::decode(&wire).is_err());
            }
        }
        assert_eq!(
            Message::decode(&[255, 1, 2]).unwrap(),
            Message::Unknown(255)
        );
    }
}
