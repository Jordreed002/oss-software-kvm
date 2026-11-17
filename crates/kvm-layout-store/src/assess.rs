//! Read-only refinement of a blocked recovery verdict (ADR 0021, Stage A).

use core::{fmt, num::NonZeroU64};

use crate::codec::{parse_canonical_decimal, MAGIC_AND_SPACE};
use crate::{
    encode, max_encoded_len, recover, reservation_image, BlockReason, Observation, Recovery,
    StoreId, FORMAT_VERSION,
};

const V1_HEADER: &[u8] = b"software-kvm-committed-layout 1\n";
const STORE_FIELD: &[u8] = b"store ";
const RESERVED_FIELD: &[u8] = b"reserved ";
const COMMITTED_FIELD: &[u8] = b"committed ";
const STORE_DIGITS: usize = 32;
// A reservation-only image always has zero displays and links.
pub(crate) const RESERVATION_ONLY_MAX: usize = max_encoded_len::<0, 0>();

/// A diagnostic refinement of the recovery verdict on the same observations.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Assessment {
    /// Recovery is fresh or restorable.
    NotBlocked,
    /// Recovery is blocked and the observations fall into this class.
    Blocked(BlockedClass),
}

impl fmt::Debug for Assessment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBlocked => f.write_str("NotBlocked"),
            Self::Blocked(class) => f.debug_tuple("Blocked").field(class).finish(),
        }
    }
}

/// What the observations show about a blocked store (ADR 0021 §3).
///
/// These classes describe the available bytes. A torn prefix has no
/// integrity check. The class grants nothing and establishes no commit or
/// publication history.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BlockedClass {
    /// Staging matches a proper prefix of a canonical reservation-only image
    /// through at least the first byte of `none`.
    StagedReservationOnly,
    /// Staging matches a format-1 reservation prefix through at most the
    /// `committed ` field marker, with zero bytes of its value.
    StagedLayoutless,
    /// Staging has canonical format-1 header lines and starts a nonzero
    /// committed value. Layout bytes may be present.
    StagedContent,
    /// Staging declares a format version newer than this build supports.
    StagedFutureVersion(u32),
    /// Staging bytes fall outside the recognized classes.
    StagedUnrecognized,
    /// Staging could not be read.
    StagedUnreadable,
    /// The primary declares a format version newer than this build supports.
    PrimaryFutureVersion(u32),
    /// The primary failed recovery validation with this reason.
    PrimaryInvalid(BlockReason),
    /// The primary could not be read.
    PrimaryUnreadable,
}

impl BlockedClass {
    /// Returns the recovery reason that this class refines.
    pub const fn reason(self) -> BlockReason {
        match self {
            Self::StagedReservationOnly
            | Self::StagedLayoutless
            | Self::StagedContent
            | Self::StagedFutureVersion(_)
            | Self::StagedUnrecognized
            | Self::StagedUnreadable => BlockReason::PrimaryMissingWithAmbiguousTemp,
            Self::PrimaryFutureVersion(version) => BlockReason::FutureVersion(version),
            Self::PrimaryInvalid(reason) => reason,
            Self::PrimaryUnreadable => BlockReason::Unreadable,
        }
    }
}

impl fmt::Debug for BlockedClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StagedReservationOnly => f.write_str("StagedReservationOnly"),
            Self::StagedLayoutless => f.write_str("StagedLayoutless"),
            Self::StagedContent => f.write_str("StagedContent"),
            Self::StagedFutureVersion(version) => {
                f.debug_tuple("StagedFutureVersion").field(version).finish()
            }
            Self::StagedUnrecognized => f.write_str("StagedUnrecognized"),
            Self::StagedUnreadable => f.write_str("StagedUnreadable"),
            Self::PrimaryFutureVersion(version) => f
                .debug_tuple("PrimaryFutureVersion")
                .field(version)
                .finish(),
            Self::PrimaryInvalid(reason) => f.debug_tuple("PrimaryInvalid").field(reason).finish(),
            Self::PrimaryUnreadable => f.write_str("PrimaryUnreadable"),
        }
    }
}

/// Classifies blocked observations without changing the [`recover`] verdict.
///
/// Callers supply the observations. Assessment grants no write authority.
#[must_use]
pub fn assess<const D: usize, const L: usize>(
    primary: Observation<'_>,
    temp: Observation<'_>,
) -> Assessment {
    let Recovery::Blocked(reason) = recover::<D, L>(primary, temp) else {
        return Assessment::NotBlocked;
    };
    Assessment::Blocked(match reason {
        BlockReason::PrimaryMissingWithAmbiguousTemp => assess_staging::<D, L>(temp),
        BlockReason::FutureVersion(version) => BlockedClass::PrimaryFutureVersion(version),
        BlockReason::Unreadable => BlockedClass::PrimaryUnreadable,
        reason => BlockedClass::PrimaryInvalid(reason),
    })
}

fn assess_staging<const D: usize, const L: usize>(temp: Observation<'_>) -> BlockedClass {
    let (bytes, complete) = match temp {
        Observation::Unreadable => return BlockedClass::StagedUnreadable,
        Observation::Present { bytes, complete } => (bytes, complete),
        // Recovery only reports an ambiguous temp when it is present or unreadable.
        Observation::Absent => return BlockedClass::StagedUnrecognized,
    };
    if let Some(version) = future_version(bytes) {
        return BlockedClass::StagedFutureVersion(version);
    }
    if !complete || bytes.len() > max_encoded_len::<D, L>() {
        return BlockedClass::StagedUnrecognized;
    }

    // Recovery already decoded complete staging. Every decoded image with
    // content has the canonical header that the prefix check recognizes.
    format_one_prefix(bytes).unwrap_or(BlockedClass::StagedUnrecognized)
}

fn future_version(bytes: &[u8]) -> Option<u32> {
    let (version, _) = split_line(bytes.strip_prefix(MAGIC_AND_SPACE)?)?;
    let version = u32::try_from(parse_canonical_decimal(version)?).ok()?;
    (version > FORMAT_VERSION).then_some(version)
}

fn format_one_prefix(bytes: &[u8]) -> Option<BlockedClass> {
    use BlockedClass::{StagedContent, StagedLayoutless, StagedReservationOnly};

    let Some(rest) = bytes.strip_prefix(V1_HEADER) else {
        return V1_HEADER.starts_with(bytes).then_some(StagedLayoutless);
    };
    let Some(rest) = rest.strip_prefix(STORE_FIELD) else {
        return STORE_FIELD.starts_with(rest).then_some(StagedLayoutless);
    };
    let Some((digits, rest)) = split_line(rest) else {
        let value = store_digits(rest)?;
        return (rest.len() < STORE_DIGITS || value != 0).then_some(StagedLayoutless);
    };
    if digits.len() != STORE_DIGITS {
        return None;
    }
    let store = StoreId::new(store_digits(digits)?)?;

    let Some(rest) = rest.strip_prefix(RESERVED_FIELD) else {
        return RESERVED_FIELD.starts_with(rest).then_some(StagedLayoutless);
    };
    let Some((digits, rest)) = split_line(rest) else {
        return (rest.is_empty() || nonzero_decimal(rest).is_some()).then_some(StagedLayoutless);
    };
    let reserved = nonzero_decimal(digits)?;

    let Some(value) = rest.strip_prefix(COMMITTED_FIELD) else {
        return COMMITTED_FIELD
            .starts_with(rest)
            .then_some(StagedLayoutless);
    };
    match value.first() {
        None => Some(StagedLayoutless),
        Some(b'1'..=b'9') => Some(StagedContent),
        Some(b'n') => {
            let image = reservation_image::<0, 0>(None, store, reserved).ok()?;
            let mut encoding = [0; RESERVATION_ONLY_MAX];
            let len = encode(&image, &mut encoding).ok()?;
            (bytes.len() < len && encoding[..len].starts_with(bytes))
                .then_some(StagedReservationOnly)
        }
        _ => None,
    }
}

fn split_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let newline = bytes.iter().position(|&byte| byte == b'\n')?;
    Some((&bytes[..newline], &bytes[newline + 1..]))
}

fn store_digits(bytes: &[u8]) -> Option<u128> {
    if bytes.len() > STORE_DIGITS {
        return None;
    }
    let mut value = 0;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        value = (value << 4) | u128::from(digit);
    }
    Some(value)
}

fn nonzero_decimal(bytes: &[u8]) -> Option<NonZeroU64> {
    NonZeroU64::new(parse_canonical_decimal(bytes)?)
}
