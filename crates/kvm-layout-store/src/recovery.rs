//! Recovery classification: no guessed state (ADR 0018 §8).
//!
//! [`recover`] maps the observed primary and temp files to exactly one of a
//! fresh store, a restorable image, or a blocked store. `Blocked` holds no
//! image and no write plan; a blocked store refuses every write and has no
//! delete, rename-aside, repair or reset-to-empty operation. Future-version
//! files are preserved byte for byte and never overwritten; corrupt or
//! foreign files are preserved and block commits; missing data is never
//! defaulted.

use core::fmt;

use crate::codec::MAGIC_AND_SPACE;
use crate::codec::{decode, parse_canonical_decimal, DecodeError, StoreImage, FORMAT_VERSION};

/// What a bounded read of one file name showed (ADR 0018 §5, §8).
///
/// `Present` carries at most `max_encoded_len + 1` bytes; `complete` is
/// `false` exactly when the file is longer than that, so a truncated read
/// never masquerades as a complete file.
#[derive(Clone, Copy)]
pub enum Observation<'a> {
    /// The name is not bound; the file does not exist.
    Absent,
    /// The file exists but could not be read.
    Unreadable,
    /// The file was read into `bytes`; `complete` says whether the read
    /// covered the whole file.
    Present {
        /// The bytes read, at most `max_encoded_len + 1` of them.
        bytes: &'a [u8],
        /// Whether the whole file was read.
        complete: bool,
    },
}

impl fmt::Debug for Observation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Unreadable => f.write_str("Unreadable"),
            Self::Present { complete, .. } => f
                .debug_struct("Present")
                .field("bytes", &"[..]")
                .field("complete", complete)
                .finish(),
        }
    }
}

/// Why a store is blocked (ADR 0018 §8).
///
/// `Layout` carries no payload: the underlying `LayoutError` stays with the
/// decode error and is never formatted here (ADR 0017 §11). `FutureVersion`
/// names the format version found, which is guidance text, not a revision.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BlockReason {
    /// The primary exists but cannot be read.
    Unreadable,
    /// The primary does not start with the magic word.
    Foreign,
    /// The primary declares a format version this build does not support.
    FutureVersion(u32),
    /// The primary violates the line grammar.
    Malformed,
    /// The primary is longer than the encoded-length bound.
    TooLarge,
    /// A count in the primary exceeds the capacities.
    CapacityExceeded,
    /// The primary's CRC-32 does not match.
    Checksum,
    /// The primary's layout failed `kvm-layout` validation.
    Layout,
    /// The primary's store identity or revision ordering is inconsistent.
    Inconsistent,
    /// The primary's bytes are not the canonical encoding.
    NonCanonical,
    /// The primary is missing while the temp file is not clearly a first
    /// reservation: a lost primary and a torn first write cannot be told
    /// apart, so nothing is restored or deleted.
    PrimaryMissingWithAmbiguousTemp,
}

impl fmt::Debug for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => f.write_str("Unreadable"),
            Self::Foreign => f.write_str("Foreign"),
            Self::FutureVersion(version) => write!(f, "FutureVersion({version})"),
            Self::Malformed => f.write_str("Malformed"),
            Self::TooLarge => f.write_str("TooLarge"),
            Self::CapacityExceeded => f.write_str("CapacityExceeded"),
            Self::Checksum => f.write_str("Checksum"),
            Self::Layout => f.write_str("Layout"),
            Self::Inconsistent => f.write_str("Inconsistent"),
            Self::NonCanonical => f.write_str("NonCanonical"),
            Self::PrimaryMissingWithAmbiguousTemp => f.write_str("PrimaryMissingWithAmbiguousTemp"),
        }
    }
}

/// The recovery verdict for one store directory (ADR 0018 §8).
#[derive(Clone, Copy)]
pub enum Recovery<const DISPLAYS: usize, const LINKS: usize> {
    /// No primary exists: a first run, or a first reservation interrupted
    /// before the replace when the temp decodes to a committed-`none` image.
    Fresh {
        /// Whether a temp file exists; the next `CreateTemp` truncates it.
        stale_temp: bool,
    },
    /// The primary decodes; the caller may restore an owner from `image`.
    Restorable {
        /// The decoded primary image.
        image: StoreImage<DISPLAYS, LINKS>,
        /// Whether a temp file exists; it is never read and never trusted.
        stale_temp: bool,
    },
    /// The store is blocked: no image, no write plan, and no write may
    /// follow. The bytes are preserved as they are.
    Blocked(BlockReason),
}

impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for Recovery<DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh { stale_temp } => f
                .debug_struct("Fresh")
                .field("stale_temp", stale_temp)
                .finish(),
            Self::Restorable { image, stale_temp } => f
                .debug_struct("Restorable")
                .field("image", image)
                .field("stale_temp", stale_temp)
                .finish(),
            Self::Blocked(reason) => write!(f, "Blocked({reason:?})"),
        }
    }
}

/// Classifies the observed primary and temp files (ADR 0018 §8 table).
///
/// With a present primary the temp file is never read and never trusted: its
/// content is never promoted, merged or compared. The header is checked on
/// the available prefix before the size, so a large future-version file is
/// classified as [`BlockReason::FutureVersion`] rather than
/// [`BlockReason::TooLarge`] (§3 step 1 note).
#[must_use]
pub fn recover<const DISPLAYS: usize, const LINKS: usize>(
    primary: Observation<'_>,
    temp: Observation<'_>,
) -> Recovery<DISPLAYS, LINKS> {
    let stale_temp = !matches!(temp, Observation::Absent);
    match primary {
        Observation::Absent => match temp {
            // Absent and absent: a first run (§8 row 1).
            Observation::Absent => Recovery::Fresh { stale_temp: false },
            Observation::Present {
                bytes,
                complete: true,
            } => match decode::<DISPLAYS, LINKS>(bytes) {
                Ok(image) if image.committed().is_none() => Recovery::Fresh { stale_temp: true },
                // A temp with committed content, or any undecodable temp,
                // cannot be told apart from a lost primary.
                Ok(_) | Err(_) => Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp),
            },
            _ => Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp),
        },
        Observation::Unreadable => Recovery::Blocked(BlockReason::Unreadable),
        Observation::Present { bytes, complete } => {
            if complete && bytes.len() <= crate::max_encoded_len::<DISPLAYS, LINKS>() {
                match decode::<DISPLAYS, LINKS>(bytes) {
                    Ok(image) => Recovery::Restorable { image, stale_temp },
                    Err(error) => Recovery::Blocked(block_reason(error)),
                }
            } else {
                Recovery::Blocked(classify_incomplete(bytes))
            }
        }
    }
}

/// Maps a decode error to its blocking reason. The `Layout` payload is
/// dropped here; only `DecodeError` passes `LayoutError` through.
fn block_reason(error: DecodeError) -> BlockReason {
    match error {
        DecodeError::TooLarge => BlockReason::TooLarge,
        DecodeError::Foreign => BlockReason::Foreign,
        DecodeError::Malformed => BlockReason::Malformed,
        DecodeError::FutureVersion(version) => BlockReason::FutureVersion(version),
        DecodeError::CapacityExceeded => BlockReason::CapacityExceeded,
        DecodeError::Checksum => BlockReason::Checksum,
        DecodeError::Layout(_) => BlockReason::Layout,
        DecodeError::Inconsistent => BlockReason::Inconsistent,
        DecodeError::NonCanonical => BlockReason::NonCanonical,
    }
}

/// Classifies an incomplete (longer-than-bound) primary by its available
/// prefix: foreign magic, future version, bad version, then too large
/// (ADR 0018 §3 step 1 note, §8 table).
fn classify_incomplete(bytes: &[u8]) -> BlockReason {
    if !bytes.starts_with(MAGIC_AND_SPACE) {
        return BlockReason::Foreign;
    }
    let after_magic = &bytes[MAGIC_AND_SPACE.len()..];
    let version_line = match after_magic.iter().position(|&byte| byte == b'\n') {
        Some(index) => &after_magic[..index],
        // No complete version line within the bound: the header itself is
        // broken.
        None => return BlockReason::Malformed,
    };
    match parse_canonical_decimal(version_line) {
        Some(raw) => match u32::try_from(raw) {
            Err(_) | Ok(0) => BlockReason::Malformed,
            Ok(version) if version > FORMAT_VERSION => BlockReason::FutureVersion(version),
            Ok(_) => BlockReason::TooLarge,
        },
        None => BlockReason::Malformed,
    }
}
