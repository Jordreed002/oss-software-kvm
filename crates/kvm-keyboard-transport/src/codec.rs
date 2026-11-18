use core::fmt;

use kvm_keyboard_route::{windows_from_hid, HidKey, Transition};

pub(crate) const HEADER_LEN: usize = 6;
const MAX_BODY: usize = 1024;
const MAX_FRAME: usize = HEADER_LEN + 80;
pub(crate) const VERSION: u8 = 1;

pub(crate) type LeafFingerprint = [u8; 32];
pub(crate) type WireRouteId = [u8; 16];
pub(crate) type LinkId = [u8; 32];
pub(crate) type Nonce = [u8; 16];
pub(crate) type Proof = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Source = 1,
    Receiver = 2,
}

impl Role {
    pub(crate) const fn peer(self) -> Self {
        match self {
            Self::Source => Self::Receiver,
            Self::Receiver => Self::Source,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Binding {
    pub(crate) route: WireRouteId,
    pub(crate) link: LinkId,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Offer {
    pub(crate) source: LeafFingerprint,
    pub(crate) receiver: LeafFingerprint,
    pub(crate) route: WireRouteId,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Challenge {
    pub(crate) seq: u64,
    pub(crate) nonce: Nonce,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum FrameV1 {
    Offer(Offer),
    Ready(WireRouteId, Nonce, Proof),
    Start(Binding, Proof),
    Key(Binding, u64, HidKey, Transition),
    Challenge(Binding, Challenge),
    Reply(Binding, Challenge),
    SourceStop(Binding, u64, bool),
    ReceiverStop(Binding, bool),
    Terminal(Binding, u64, bool, bool),
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}

redacted_debug!(Binding, Offer, Challenge, FrameV1, Encoded, FrameDecoder);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Offer = 1,
    Ready = 2,
    Start = 3,
    Key = 4,
    Challenge = 5,
    Reply = 6,
    SourceStop = 7,
    ReceiverStop = 8,
    Terminal = 9,
}

impl Kind {
    fn from_wire(byte: u8) -> Result<Self, DecodeError> {
        Ok(match byte {
            1 => Self::Offer,
            2 => Self::Ready,
            3 => Self::Start,
            4 => Self::Key,
            5 => Self::Challenge,
            6 => Self::Reply,
            7 => Self::SourceStop,
            8 => Self::ReceiverStop,
            9 => Self::Terminal,
            _ => return Err(DecodeError::Header),
        })
    }

    const fn body_len(self) -> u16 {
        match self {
            Self::Offer | Self::Start => 80,
            Self::Ready => 64,
            Self::Key => 59,
            Self::Challenge | Self::Reply => 72,
            Self::SourceStop => 57,
            Self::ReceiverStop => 49,
            Self::Terminal => 58,
        }
    }

    const fn requires(self, role: Role) -> bool {
        match self {
            Self::Challenge | Self::Reply => true,
            Self::Offer | Self::Start | Self::Key | Self::SourceStop => {
                matches!(role, Role::Source)
            }
            Self::Ready | Self::ReceiverStop | Self::Terminal => matches!(role, Role::Receiver),
        }
    }
}

impl FrameV1 {
    const fn kind(self) -> Kind {
        match self {
            Self::Offer(_) => Kind::Offer,
            Self::Ready(..) => Kind::Ready,
            Self::Start(..) => Kind::Start,
            Self::Key(..) => Kind::Key,
            Self::Challenge(..) => Kind::Challenge,
            Self::Reply(..) => Kind::Reply,
            Self::SourceStop(..) => Kind::SourceStop,
            Self::ReceiverStop(..) => Kind::ReceiverStop,
            Self::Terminal(..) => Kind::Terminal,
        }
    }

    pub(crate) const fn binding(self) -> Option<Binding> {
        match self {
            Self::Offer(_) | Self::Ready(..) => None,
            Self::Start(binding, _)
            | Self::Key(binding, ..)
            | Self::Challenge(binding, _)
            | Self::Reply(binding, _)
            | Self::SourceStop(binding, ..)
            | Self::ReceiverStop(binding, _)
            | Self::Terminal(binding, ..) => Some(binding),
        }
    }

    pub(crate) fn encode(self, role: Role) -> Encoded {
        let kind = self.kind();
        debug_assert!(kind.requires(role));
        let mut bytes = [0; MAX_FRAME];
        bytes[..2].copy_from_slice(&kind.body_len().to_be_bytes());
        bytes[2..HEADER_LEN].copy_from_slice(&[VERSION, kind as u8, role as u8, 0]);
        let end = HEADER_LEN + usize::from(kind.body_len());
        let mut body = &mut bytes[HEADER_LEN..end];
        let mut put = |field: &[u8]| {
            let (destination, remaining) = core::mem::take(&mut body).split_at_mut(field.len());
            destination.copy_from_slice(field);
            body = remaining;
        };
        if let Some(binding) = self.binding() {
            put(&binding.route);
            put(&binding.link);
        }

        match self {
            Self::Offer(offer) => {
                put(&offer.source);
                put(&offer.receiver);
                put(&offer.route);
            }
            Self::Ready(route, nonce, proof) => {
                put(&route);
                put(&nonce);
                put(&proof);
            }
            Self::Start(_, proof) => put(&proof),
            Self::Key(_, seq, key, transition) => {
                put(&seq.to_be_bytes());
                put(&key.usage().to_be_bytes());
                put(&[u8::from(transition == Transition::Up)]);
            }
            Self::Challenge(_, challenge) | Self::Reply(_, challenge) => {
                put(&challenge.seq.to_be_bytes());
                put(&challenge.nonce);
            }
            Self::SourceStop(_, last, safety) => {
                put(&last.to_be_bytes());
                put(&[u8::from(safety)]);
            }
            Self::ReceiverStop(_, safety) => put(&[u8::from(safety)]),
            Self::Terminal(_, last, unconfirmed, safety) => {
                put(&last.to_be_bytes());
                put(&[u8::from(unconfirmed), u8::from(safety)]);
            }
        }
        debug_assert_eq!(body.len(), 0);
        Encoded { bytes, end }
    }
}

pub(crate) struct Encoded {
    bytes: [u8; MAX_FRAME],
    end: usize,
}

impl Encoded {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.end]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DecodeError {
    Header,
    Value,
    Truncated,
}

pub(crate) struct FrameDecoder {
    sender: Role,
    header: [u8; HEADER_LEN],
    body: [u8; MAX_BODY],
    filled: usize,
    kind: Option<Kind>,
    failed: bool,
}

impl FrameDecoder {
    pub(crate) const fn new(sender: Role) -> Self {
        Self {
            sender,
            header: [0; HEADER_LEN],
            body: [0; MAX_BODY],
            filled: 0,
            kind: None,
            failed: false,
        }
    }

    // The owner reads only into the current segment. Coalesced bytes remain
    // in the stream until the next segment or the next bounded turn.
    pub(crate) fn spare(&mut self) -> &mut [u8] {
        if self.failed {
            return &mut [];
        }
        match self.kind {
            None => &mut self.header[self.filled..],
            Some(kind) => &mut self.body[self.filled..usize::from(kind.body_len())],
        }
    }

    pub(crate) fn advance(&mut self, count: usize) -> Result<Option<FrameV1>, DecodeError> {
        if self.failed || count > self.spare().len() {
            self.failed = true;
            return Err(DecodeError::Header);
        }
        self.filled += count;
        let result = match self.kind {
            None if self.filled == HEADER_LEN => self.accept_header().map(|()| None),
            Some(kind) if self.filled == usize::from(kind.body_len()) => {
                self.filled = 0;
                self.kind = None;
                decode_body(kind, &self.body[..usize::from(kind.body_len())]).map(Some)
            }
            _ => Ok(None),
        };
        self.failed = result.is_err();
        result
    }

    fn accept_header(&mut self) -> Result<(), DecodeError> {
        let [hi, lo, version, kind, role, reserved] = self.header;
        let len = u16::from_be_bytes([hi, lo]);
        if version != VERSION
            || reserved != 0
            || role != self.sender as u8
            || usize::from(len) > MAX_BODY
        {
            return Err(DecodeError::Header);
        }
        let kind = Kind::from_wire(kind)?;
        if len != kind.body_len() || !kind.requires(self.sender) {
            return Err(DecodeError::Header);
        }
        self.kind = Some(kind);
        self.filled = 0;
        Ok(())
    }

    pub(crate) const fn is_partial(&self) -> bool {
        self.filled != 0 || self.kind.is_some()
    }

    pub(crate) fn eof(&mut self) -> Result<(), DecodeError> {
        if self.is_partial() || self.failed {
            self.failed = true;
            return Err(DecodeError::Truncated);
        }
        Ok(())
    }
}

fn take<const N: usize>(body: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let (field, rest) = body.split_first_chunk().ok_or(DecodeError::Truncated)?;
    *body = rest;
    Ok(*field)
}

fn flag(body: &mut &[u8]) -> Result<bool, DecodeError> {
    match take(body)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(DecodeError::Value),
    }
}

fn nonce(body: &mut &[u8]) -> Result<Nonce, DecodeError> {
    let bytes = take(body)?;
    if bytes == [0; 16] {
        return Err(DecodeError::Value);
    }
    Ok(bytes)
}

fn sequence(body: &mut &[u8]) -> Result<u64, DecodeError> {
    let seq = u64::from_be_bytes(take(body)?);
    if seq == 0 {
        return Err(DecodeError::Value);
    }
    Ok(seq)
}

fn decode_body(kind: Kind, mut body: &[u8]) -> Result<FrameV1, DecodeError> {
    match kind {
        Kind::Offer => {
            return Ok(FrameV1::Offer(Offer {
                source: take(&mut body)?,
                receiver: take(&mut body)?,
                route: nonce(&mut body)?,
            }))
        }
        Kind::Ready => {
            return Ok(FrameV1::Ready(
                nonce(&mut body)?,
                nonce(&mut body)?,
                take(&mut body)?,
            ))
        }
        _ => {}
    }

    let binding = Binding {
        route: nonce(&mut body)?,
        link: take(&mut body)?,
    };
    Ok(match kind {
        Kind::Offer | Kind::Ready => unreachable!("handled above"),
        Kind::Start => FrameV1::Start(binding, take(&mut body)?),
        Kind::Key => {
            let seq = sequence(&mut body)?;
            let key = HidKey::from_usage(u16::from_be_bytes(take(&mut body)?))
                .filter(|key| windows_from_hid(*key).is_some())
                .ok_or(DecodeError::Value)?;
            let transition = if flag(&mut body)? {
                Transition::Up
            } else {
                Transition::Down
            };
            FrameV1::Key(binding, seq, key, transition)
        }
        Kind::Challenge | Kind::Reply => {
            let challenge = Challenge {
                seq: sequence(&mut body)?,
                nonce: nonce(&mut body)?,
            };
            if kind == Kind::Challenge {
                FrameV1::Challenge(binding, challenge)
            } else {
                FrameV1::Reply(binding, challenge)
            }
        }
        Kind::SourceStop => FrameV1::SourceStop(
            binding,
            u64::from_be_bytes(take(&mut body)?),
            flag(&mut body)?,
        ),
        Kind::ReceiverStop => FrameV1::ReceiverStop(binding, flag(&mut body)?),
        Kind::Terminal => FrameV1::Terminal(
            binding,
            u64::from_be_bytes(take(&mut body)?),
            flag(&mut body)?,
            flag(&mut body)?,
        ),
    })
}

#[cfg(test)]
mod tests;
