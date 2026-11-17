//! Write planner, outcome classifiers and the write-step model
//! (ADR 0018 §6-§7).
//!
//! The write protocol is pure data: each phase is one replace of the primary
//! file through the fixed [`Step`] sequence, and the pure planner builds each
//! phase's expected image. The classifiers compare the read-back against the
//! prior and expected canonical bytes and never claim more than the read-back
//! shows.
//!
//! # External publication rule (integration obligation)
//!
//! A pending commit's revision is **internal** until the reserve phase returns
//! [`ReserveOutcome::Reserved`]. No peer, UI success result or durable
//! external reference may receive it earlier; a crash before reservation can
//! reuse an unexposed internal number. No type in this crate enforces this
//! rule — it is recorded here for the integration reviewer. After power loss
//! under the weaker `RenameMayRevert` profile even a `Reserved` result can
//! roll back, so this protocol alone cannot prevent externally visible
//! revision reuse on that profile; production acceptance stays blocked on
//! §16 B-D1/B-D2.

use core::fmt;
use core::num::NonZeroU64;

use kvm_committed_config::WriteReport;
use kvm_layout::Layout;

use crate::codec::StoreId;
use crate::codec::StoreImage;
use crate::recovery::Observation;

/// One step of the fixed per-phase write sequence (ADR 0018 §6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Create the staging file (write, create, truncate).
    CreateTemp,
    /// Write the expected bytes to the staging file.
    WriteTemp,
    /// Flush the staging file's content.
    SyncTemp,
    /// Replace the primary with the staging file.
    ReplacePrimary,
    /// Flush the directory binding (skipped on Windows, §7).
    SyncDirectory,
}

/// Reason a planner function refused (ADR 0018 §6).
///
/// Categories only; no values (S9).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PlanError {
    /// The reservation is not ahead of the prior image's high-water mark.
    ReservationNotAhead,
    /// The image was not successfully reserved at this revision.
    NotReserved,
    /// The reserved image's committed revision is not the owner's current
    /// committed revision.
    PriorMismatch,
}

impl fmt::Debug for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservationNotAhead => f.write_str("ReservationNotAhead"),
            Self::NotReserved => f.write_str("NotReserved"),
            Self::PriorMismatch => f.write_str("PriorMismatch"),
        }
    }
}

/// The reserve phase's truthful outcome (ADR 0018 §7).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ReserveOutcome {
    /// The read-back matched the expected reserved image after every step
    /// returned success. The revision may now be published externally.
    Reserved,
    /// The committed content is provably unchanged in the OS view and the
    /// revision was never exposed; the caller finishes with `NotApplied`.
    NotReserved,
    /// The read-back shows neither the prior nor the expected bytes; the
    /// caller finishes with `Indeterminate` and the instance needs recovery.
    Indeterminate,
}

impl fmt::Debug for ReserveOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved => f.write_str("Reserved"),
            Self::NotReserved => f.write_str("NotReserved"),
            Self::Indeterminate => f.write_str("Indeterminate"),
        }
    }
}

/// Builds the reserve phase's expected image: `prior` with `reserved := R`
/// and identical committed content (ADR 0018 §6).
///
/// `fresh_store` is used only when `prior` is `None`, for a store's first
/// reservation. With a prior image, `R <= prior.reserved()` refuses with
/// [`PlanError::ReservationNotAhead`], nothing is written, and the caller
/// finishes with `NotApplied`.
///
/// # Errors
///
/// Returns [`PlanError::ReservationNotAhead`] when a prior image exists and
/// `revision` is not strictly ahead of its high-water mark.
pub fn reservation_image<const DISPLAYS: usize, const LINKS: usize>(
    prior: Option<&StoreImage<DISPLAYS, LINKS>>,
    fresh_store: StoreId,
    revision: NonZeroU64,
) -> Result<StoreImage<DISPLAYS, LINKS>, PlanError> {
    match prior {
        Some(prior) => {
            if revision.get() <= prior.reserved() {
                return Err(PlanError::ReservationNotAhead);
            }
            let committed = prior
                .committed()
                .map(|(committed, layout)| (committed, *layout));
            Ok(StoreImage::new_parts(
                prior.store(),
                revision.get(),
                committed,
            ))
        }
        None => Ok(StoreImage::new_parts(fresh_store, revision.get(), None)),
    }
}

/// Builds the content phase's expected image: `committed := (R, layout)` on
/// the reserved image's store and high-water mark (ADR 0018 §6).
///
/// Runs only after the reserve phase returned [`ReserveOutcome::Reserved`].
///
/// # Errors
///
/// Returns [`PlanError::NotReserved`] when the reserved image's high-water
/// mark is not exactly `revision`, then [`PlanError::PriorMismatch`] when the
/// reserved image's committed revision is not `owner_committed` (the caller's
/// `owner.committed().map(|c| c.revision().get())`).
pub fn content_image<const DISPLAYS: usize, const LINKS: usize>(
    reserved: &StoreImage<DISPLAYS, LINKS>,
    owner_committed: Option<NonZeroU64>,
    revision: NonZeroU64,
    layout: &Layout<DISPLAYS, LINKS>,
) -> Result<StoreImage<DISPLAYS, LINKS>, PlanError> {
    if reserved.reserved() != revision.get() {
        return Err(PlanError::NotReserved);
    }
    let stored_committed = reserved.committed().map(|(committed, _)| committed);
    if stored_committed != owner_committed {
        return Err(PlanError::PriorMismatch);
    }
    Ok(StoreImage::new_parts(
        reserved.store(),
        revision.get(),
        Some((revision, *layout)),
    ))
}

/// Whether an observation equals one canonical byte string. A `None` string
/// matches only [`Observation::Absent`]; a present file must be complete and
/// byte-identical, so a too-long or partial read never matches.
fn observation_matches(observation: &Observation<'_>, canonical: Option<&[u8]>) -> bool {
    match (observation, canonical) {
        (Observation::Absent, None) => true,
        (
            Observation::Present {
                bytes,
                complete: true,
            },
            Some(expected),
        ) => *bytes == expected,
        _ => false,
    }
}

/// Classifies the reserve phase (ADR 0018 §7 table, one rule for every
/// platform).
///
/// `failed_at` is the first failed [`Step`], or `None` when every step
/// returned success. `prior` is the primary's canonical bytes before the
/// phase, or `None` when no primary existed; `expected` is the phase's
/// expected canonical bytes.
///
/// Once the read-back matches neither image, or a too-long or unreadable
/// read-back appears, the result is [`ReserveOutcome::Indeterminate`]: the
/// protocol never guesses.
#[must_use]
pub fn classify_reserve(
    failed_at: Option<Step>,
    readback: Observation<'_>,
    prior: Option<&[u8]>,
    expected: &[u8],
) -> ReserveOutcome {
    if observation_matches(&readback, Some(expected)) {
        if failed_at.is_none() {
            ReserveOutcome::Reserved
        } else {
            ReserveOutcome::NotReserved
        }
    } else if observation_matches(&readback, prior) {
        ReserveOutcome::NotReserved
    } else {
        ReserveOutcome::Indeterminate
    }
}

/// Classifies the content phase (ADR 0018 §7 table, one rule for every
/// platform), returning the owner's [`WriteReport`].
///
/// A failure at or after [`Step::ReplacePrimary`] is always
/// [`WriteReport::Indeterminate`]: POSIX says a failed rename changes
/// nothing, but Windows documents no such guarantee (O5, O6), and one rule
/// per platform keeps the planner free of platform branches. An
/// `Indeterminate` leaves the instance unsettled until recovery on a new
/// instance.
#[must_use]
pub fn classify_content(
    failed_at: Option<Step>,
    readback: Observation<'_>,
    prior: &[u8],
    expected: &[u8],
) -> WriteReport {
    if observation_matches(&readback, Some(expected)) {
        if failed_at.is_none() {
            return WriteReport::Applied;
        }
        // The replace may or may not have been issued; the read-back alone
        // cannot tell, so the conservative catch-all applies.
        return WriteReport::Indeterminate;
    }
    if observation_matches(&readback, Some(prior))
        && matches!(
            failed_at,
            Some(Step::CreateTemp | Step::WriteTemp | Step::SyncTemp)
        )
    {
        return WriteReport::NotApplied;
    }
    WriteReport::Indeterminate
}
