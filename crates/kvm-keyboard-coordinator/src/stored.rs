//! Stored configured ownership (ADR 0020): the accepted call-completed file
//! store joined to the configured session owner.
//!
//! [`StoredCoordinator`] owns one [`ConfiguredCoordinator`] and one
//! [`FsLayoutStore`] whose single-writer lock it takes in
//! [`StoredCoordinator::open`] and holds for its whole lifetime. It restores
//! the configured owner only from the [`Recovery`] value that this same
//! `open` call returned under that lock, and it finishes every prepared
//! commit with the store's classified [`WriteReport`] inside the same
//! `commit` call. No public method takes a report, token, recovery, image or
//! store, and none hands out `&mut` or owned access to the inner owners
//! (K3). Nothing here confirms readiness, identity, peers or durability,
//! touches the agent crate, or leaves software simulation.
//!
//! # Truth levels
//!
//! A `Restorable` open is **no durability claim** (§4): it means only that
//! the OS returned bytes that decode strictly, not that they survived power
//! loss, that they are the last applied content, or anything for readiness.
//! A restored record keeps `inventory() == None`, so `resume` refuses with
//! `InventoryNotCurrent` until a recommit — the deliberate conservative cost
//! of refusing to revalidate topology (B3). Every `Committed` revision is
//! call-completed only; under the `RenameMayRevert` profile it can roll back
//! after power loss, which is why no `(store, revision)` pair is published.
//!
//! # Fail-closed rule (§6)
//!
//! Any break between prepare and finish — an abandonment detected at the
//! next mutating call, a finish failure, or a panic — poisons and latches the
//! coordinator in memory through the configured owner's own breach path and
//! fences this wrapper against the store permanently: a breached wrapper
//! never performs store I/O again, and there is no un-breach, no in-process
//! recovery and no store `recover()`. The only resolution is teardown
//! (plain `drop`) and a reopen with a fresh instance, which learns the disk
//! truth from recovery. An `Indeterminate` in either phase leaves the owner
//! permanently unsettled the same way: commit and resume refuse before any
//! store call.
//!
//! # Redaction (§10)
//!
//! No numeric mapping exists between the lifecycle instance, the
//! [`StoreId`], a [`ConfigRevision`](kvm_committed_config::ConfigRevision),
//! a ticket, a lease id or an inventory generation, and none is printed:
//! every `Debug` here is hand-written or category-only, and no revision
//! value appears anywhere except inside `StoredCommit::Committed`, whose
//! `Debug` delegates to the redacted `ConfigRevision`.

use core::fmt;
use core::num::NonZeroU64;
use std::path::Path;

use kvm_agent_model::Readiness;
use kvm_committed_config::{
    Committed, ConfigDraft, ConfigOwner, ConfigRevision, Finished, InventoryGeneration,
    PendingCommit, Rejected, WriteReport,
};
use kvm_layout_store::{BlockReason, Recovery, ReserveOutcome, StoreId};
use kvm_layout_store_fs::{FsLayoutStore, OpenError};

use crate::configured::{ConfiguredCoordinator, ConfiguredRejection, ConfiguredStatus};
use crate::{Progress, SessionFactory};

/// The stored owner (§2): one configured coordinator plus the file store
/// whose lock the wrapper holds for its lifetime.
///
/// The wrapper is still reachable only through the sealed
/// [`SessionFactory`] test rig (K-F3): there is no production caller, and a
/// future non-test factory must re-review this module together with ADR
/// 0018 B-D1 to B-D6. The field order is load-bearing: `configured` is
/// declared first, so the owner that could write is always dropped before
/// the lock is released.
pub struct StoredCoordinator<F: SessionFactory, const D: usize, const L: usize> {
    /// The wrapped configured coordinator, reached only through its public
    /// session operations and the two crate-private ADR 0020 entries.
    configured: ConfiguredCoordinator<F, D, L>,
    /// The store whose lock this wrapper owns. Never replaced, never
    /// recovered, never exposed.
    store: FsLayoutStore<D, L>,
    /// The store identity fixed at `open`: the file's for a `Restorable`
    /// open, the caller's candidate for a `Fresh` one (§3).
    store_id: StoreId,
    /// The open-time classification, fixed for the wrapper's lifetime.
    origin: Origin,
    /// §6: set before the first store call of a commit, cleared only by a
    /// successful owner finish.
    in_flight: bool,
    /// §6: set by the breach; never cleared. A breached wrapper never calls
    /// the store again.
    breached: bool,
    /// §8 test-only switches. No switch fabricates a report, outcome or
    /// recovery.
    #[cfg(test)]
    hooks: TestHooks,
}

impl<F: SessionFactory, const D: usize, const L: usize> StoredCoordinator<F, D, L> {
    /// Opens the wrapper over `dir` (§4): the store lock is taken before
    /// anything is read, and the recovery value from this same call decides
    /// which owner is built from the same `instance` epoch.
    ///
    /// A `Fresh` directory builds a new configured owner and adopts
    /// `fresh_store` as the store identity. A `Restorable` primary restores
    /// the owner from the decoded image — the file's identity stands and the
    /// candidate is ignored — with `inventory() == None` until a recommit. A
    /// `Blocked` directory builds **no** owner: the handle is dropped,
    /// releasing the lock before this returns, because a fresh owner over
    /// bytes it could never write would fabricate "nothing committed". The
    /// fixed lock file may be created even when the open then refuses
    /// (root clarification); no other name is touched by `open`.
    ///
    /// # Errors
    ///
    /// Returns [`StoredOpenError::Store`] when the lock cannot be taken
    /// (nothing was read or written and no directory was created),
    /// [`StoredOpenError::Blocked`] for a blocked directory, and
    /// [`StoredOpenError::Restore`] when the restored image is inconsistent,
    /// which cannot happen after a strict decode. Every error releases the
    /// lock before returning, and no coordinator exists afterwards.
    pub fn open(
        dir: &Path,
        instance: u128,
        factory: F,
        fresh_store: StoreId,
    ) -> Result<Self, StoredOpenError> {
        let (store, recovery) = FsLayoutStore::open(dir).map_err(StoredOpenError::Store)?;
        match recovery {
            // The handle drops with this arm's return, releasing the lock
            // before the caller sees the error.
            Recovery::Blocked(reason) => Err(StoredOpenError::Blocked(reason)),
            Recovery::Fresh { .. } => Ok(Self {
                configured: ConfiguredCoordinator::new(instance, factory),
                store,
                store_id: fresh_store,
                origin: Origin::Fresh,
                in_flight: false,
                breached: false,
                #[cfg(test)]
                hooks: TestHooks::default(),
            }),
            Recovery::Restorable { image, .. } => {
                // The recovery value from this same open is consumed here
                // and nowhere else: the owner restores only from the
                // handle's own read-back under the held lock (§3). A file's
                // identity is never replaced.
                let committed = image
                    .committed()
                    .map(|(revision, layout)| (revision, *layout));
                let store_id = image.store();
                let configured =
                    ConfiguredCoordinator::restored(instance, factory, committed, image.reserved())
                        .map_err(StoredOpenError::Restore)?;
                Ok(Self {
                    configured,
                    store,
                    store_id,
                    origin: Origin::Restored,
                    in_flight: false,
                    breached: false,
                    #[cfg(test)]
                    hooks: TestHooks::default(),
                })
            }
        }
    }

    /// Commits a draft in one call (§5): prepare, reserve, content, finish,
    /// with the store's classified report and no caller report anywhere.
    ///
    /// The token is created and consumed inside this call and never leaves
    /// the stack frame; the reserve grant is consumed by the single content
    /// attempt in the same call. Because `commit` takes `&mut self` across
    /// the whole sequence and runs only inside the ADR 0019 commit window,
    /// no session call, `failsafe` or observation loss can interleave.
    ///
    /// # Errors
    ///
    /// Returns [`StoredRejection::Configured`] for every pre-store refusal
    /// (the commit window or one of the owner's own checks) with no mutation
    /// anywhere, and [`StoredRejection::Breached`] when the wrapper is, or
    /// just became, breached (§6): an abandoned in-flight commit from an
    /// earlier call, or an impossible-branch finish failure in this one. A
    /// breach keeps the pending slot set and never touches the store again.
    ///
    /// # Panics
    ///
    /// Never in non-test builds. The §8 `panic_at` test hook panics at its
    /// armed point, for the V17 `catch_unwind` case.
    #[allow(clippy::too_many_lines)]
    pub fn commit(&mut self, draft: &ConfigDraft<D, L>) -> Result<StoredCommit, StoredRejection> {
        // Step 1 (§5): a breached wrapper refuses with no mutation.
        if self.breached {
            return Err(StoredRejection::Breached);
        }
        // The §6 entry check: an in-flight commit that no successful finish
        // cleared is an abandonment. This is a breach transition, not a
        // refusal.
        self.entry_check();
        if self.breached {
            return Err(StoredRejection::Breached);
        }
        // Step 2: the configured owner's window and own checks come before
        // any store call; a refusal returns with no mutation anywhere.
        let pending = match self.configured.prepare_commit(draft) {
            Ok(pending) => pending,
            Err(rejection) => return Err(StoredRejection::Configured(rejection)),
        };
        self.in_flight = true;
        let Some(revision) = NonZeroU64::new(pending.revision().get()) else {
            // Unreachable: the owner issues nonzero revisions. If it ever
            // did not, the content was never issued, so `NotApplied` is the
            // truthful report, and the wrapper fails closed (§6).
            if self
                .configured
                .finish_commit(pending, WriteReport::NotApplied)
                .is_ok()
            {
                self.in_flight = false;
            }
            self.breach();
            return Err(StoredRejection::Breached);
        };
        #[cfg(test)]
        {
            if matches!(self.hooks.abandon_at, Some(AbandonPoint::AfterPrepare)) {
                // §8: model a break the *next* call must detect. Consuming
                // the token without finishing is the point; `in_flight`
                // stays set and nothing breaches in this call.
                let _ = pending;
                return Err(StoredRejection::Breached);
            }
            if matches!(self.hooks.panic_at, Some(AbandonPoint::AfterPrepare)) {
                panic!("stored test hook: panic at AfterPrepare");
            }
        }
        // Step 3: the reserve phase. The grant it returns is consumed only
        // by the content phase below (§5).
        match self.store.reserve(revision, self.store_id) {
            ReserveOutcome::NotReserved => {
                // The wrapper cannot tell whether the mark landed (K-F8,
                // K-F9), so the confirmation is reported as unknown — never
                // as absent (root clarification). The revision was never
                // published (§7), so its possible reuse after a reopen is
                // safe.
                return self.finish_reserve_phase(
                    pending,
                    WriteReport::NotApplied,
                    StoredCommit::Preserved {
                        reservation_confirmed: false,
                    },
                );
            }
            ReserveOutcome::Indeterminate => {
                return self.finish_reserve_phase(
                    pending,
                    WriteReport::Indeterminate,
                    StoredCommit::Unsettled {
                        phase: StorePhase::Reserve,
                    },
                );
            }
            ReserveOutcome::Reserved => {}
        }
        #[cfg(test)]
        {
            if matches!(self.hooks.abandon_at, Some(AbandonPoint::AfterReserve)) {
                // Consuming the token without finishing is the point (§8).
                let _ = pending;
                return Err(StoredRejection::Breached);
            }
            if matches!(self.hooks.panic_at, Some(AbandonPoint::AfterReserve)) {
                panic!("stored test hook: panic at AfterReserve");
            }
            // §8: the test's between-phases hook, after `Reserved` and
            // before the content phase. The wrapper never learns the path.
            if let Some(between) = self.hooks.between_phases.as_mut() {
                between();
            }
        }
        // Step 4: copy the pending layout (`Layout` is `Copy`) and take the
        // owner's committed revision as the content phase's prior. A `None`
        // prior is the truthful first-commit state ("nothing committed"),
        // not an error.
        let staged = self
            .configured
            .config()
            .pending_layout(&pending)
            .ok()
            .copied();
        // The owner's committed revision as the content phase's prior. A
        // committed revision is a `NonZeroU64` by construction, so this is
        // `None` exactly when nothing is committed — the truthful
        // first-commit prior, not an error.
        let owner_committed = self
            .configured
            .config()
            .committed()
            .and_then(|record| NonZeroU64::new(record.revision().get()));
        let Some(layout) = staged else {
            // Unreachable: the token was issued by this owner in this call,
            // so `pending_layout` answers it. The content was never issued,
            // so `NotApplied` is truthful; fail closed (§6).
            if self
                .configured
                .finish_commit(pending, WriteReport::NotApplied)
                .is_ok()
            {
                self.in_flight = false;
            }
            self.breach();
            return Err(StoredRejection::Breached);
        };
        // Step 5: the content phase. The reserve grant from step 3 is
        // consumed here; this is the wrapper's only `write_content` call.
        let report = self.store.write_content(revision, owner_committed, &layout);
        #[cfg(test)]
        {
            if matches!(
                self.hooks.abandon_at,
                Some(AbandonPoint::AfterClassification)
            ) {
                // Consuming the token without finishing is the point (§8).
                let _ = pending;
                return Err(StoredRejection::Breached);
            }
            if matches!(self.hooks.panic_at, Some(AbandonPoint::AfterClassification)) {
                panic!("stored test hook: panic at AfterClassification");
            }
        }
        // Step 6: the owner finishes with the store's classified report in
        // this same call (the root clarification: the injected finish
        // failure joins the real error's branch below, it does not
        // duplicate its poisoning code).
        #[cfg(test)]
        let finished = if self.hooks.fail_finish {
            // Consuming the token without finishing is the point (§8).
            let _ = pending;
            Err(Rejected::StalePending)
        } else {
            self.configured.finish_commit(pending, report)
        };
        #[cfg(not(test))]
        let finished = self.configured.finish_commit(pending, report);
        // Step 7: clear `in_flight` only after a successful finish (§6).
        match finished {
            Ok(Finished::Committed(committed)) => {
                self.in_flight = false;
                Ok(StoredCommit::Committed(committed))
            }
            Ok(Finished::Preserved) => {
                self.in_flight = false;
                Ok(StoredCommit::Preserved {
                    reservation_confirmed: true,
                })
            }
            Ok(Finished::Unsettled) => {
                self.in_flight = false;
                Ok(StoredCommit::Unsettled {
                    phase: StorePhase::Content,
                })
            }
            // Unreachable: the token was issued by this owner in this call.
            // If it happens, the token is consumed, the pending slot stays
            // set and the store may already hold the content: fail closed
            // (§6), with `in_flight` left set.
            Err(_) => {
                self.breach();
                Err(StoredRejection::Breached)
            }
        }
    }

    /// Requests preparation, forwarding the configured owner's §4 lease
    /// sequence after the §6 entry check.
    ///
    /// # Errors
    ///
    /// Mirrors [`ConfiguredCoordinator::resume`]; the first call after an
    /// abandonment instead breaches, so the refusal is
    /// `Session(SafetyLatched)`.
    pub fn resume(&mut self, readiness: Readiness) -> Result<Progress, ConfiguredRejection> {
        self.entry_check();
        self.configured.resume(readiness)
    }

    /// One coordinator step, forwarded after the §6 entry check.
    pub fn step(&mut self, readiness: Readiness) -> Progress {
        self.entry_check();
        self.configured.step(readiness)
    }

    /// Requests a pause, forwarded after the §6 entry check.
    pub fn pause(&mut self) -> Progress {
        self.entry_check();
        self.configured.pause()
    }

    /// Latches immediately, forwarded after the §6 entry check.
    pub fn failsafe(&mut self) -> Progress {
        self.entry_check();
        self.configured.failsafe()
    }

    /// Retries failed cleanup, forwarded after the §6 entry check.
    ///
    /// # Errors
    ///
    /// Mirrors [`ConfiguredCoordinator::retry_cleanup`].
    pub fn retry_cleanup(&mut self) -> Result<Progress, ConfiguredRejection> {
        self.entry_check();
        self.configured.retry_cleanup()
    }

    /// Records lost keyboard observation, forwarded after the §6 entry
    /// check.
    pub fn record_observation_loss(&mut self) -> Progress {
        self.entry_check();
        self.configured.record_observation_loss()
    }

    /// Records a strictly newer inventory generation. Still delegated
    /// unchanged after the §6 entry check: ADR 0017 §4 never refuses to
    /// record an inventory change, so the generation advances even on a
    /// wrapper the check just breached.
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::NotNewer`] with no state change, exactly like
    /// [`ConfigOwner::advance_inventory_generation`].
    pub fn advance_inventory_generation(
        &mut self,
        generation: InventoryGeneration,
    ) -> Result<(), Rejected> {
        self.entry_check();
        self.configured.advance_inventory_generation(generation)
    }

    /// The wrapped config owner, shared (§10): `begin_draft`,
    /// `pending_layout`, `committed` and the getters are available in every
    /// phase. The lease can never be touched through it, and no `&mut` or
    /// owned configured owner exists anywhere on this wrapper.
    #[must_use]
    pub const fn config(&self) -> &ConfigOwner<D, L> {
        self.configured.config()
    }

    /// The pinned committed record, forwarded: `Some` exactly while a lease
    /// is held (J8), including the retained cases.
    #[must_use]
    pub fn pinned(&self) -> Option<Committed<'_, D, L>> {
        self.configured.pinned()
    }

    /// The redacted status (§10): the configured status plus the fixed
    /// origin and the write view. Categories only; no revision, store, path,
    /// durability or authority field, and no conversion to any API type.
    #[must_use]
    pub fn status(&self) -> StoredStatus {
        StoredStatus {
            configured: self.configured.status(),
            origin: self.origin,
            writes: self.write_view(),
        }
    }

    /// The write view: a breached wrapper is fenced permanently; an
    /// unsettled owner — or a not-yet-detected abandonment, which the next
    /// mutating call breaches — reports `Unsettled`; otherwise writes may
    /// proceed.
    const fn write_view(&self) -> WriteView {
        if self.breached {
            WriteView::Breached
        } else if !self.configured.config().is_settled() || self.in_flight {
            WriteView::Unsettled
        } else {
            WriteView::Open
        }
    }

    /// The §6 entry check, at the start of every public `&mut self` method:
    /// an in-flight commit that no successful finish cleared is an
    /// abandonment; the wrapper breaches through the configured owner's own
    /// poison-and-latch path (A2) and fences itself against the store.
    fn entry_check(&mut self) {
        if self.in_flight && !self.breached {
            self.breach();
        }
    }

    /// The §6 breach: poison and latch the coordinator, and never call the
    /// store again from this wrapper. There is no un-breach, no in-process
    /// recovery and no store `recover()`.
    fn breach(&mut self) {
        self.configured.store_breach();
        self.breached = true;
    }

    /// Finishes a reserve-phase early outcome (§5 step 3): the token is
    /// consumed in this same call with the truthful report. The root
    /// clarification applies: this successful finish too clears
    /// `in_flight`. A failed finish takes the §6 breach.
    fn finish_reserve_phase(
        &mut self,
        pending: PendingCommit,
        report: WriteReport,
        outcome: StoredCommit,
    ) -> Result<StoredCommit, StoredRejection> {
        let finished = self.configured.finish_commit(pending, report);
        // Both early-finish reports resolve to the caller's outcome
        // (`Preserved` or `Unsettled`); only the failure branches.
        if finished.is_ok() {
            self.in_flight = false;
            Ok(outcome)
        } else {
            self.breach();
            Err(StoredRejection::Breached)
        }
    }
}

// Redacted by design (§10): the omitted fields are exactly the store
// identity, the flags and the hook state whose values must not print.
#[allow(clippy::missing_fields_in_debug)]
impl<F: SessionFactory, const D: usize, const L: usize> fmt::Debug for StoredCoordinator<F, D, L> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (§10): categories only. Never delegates to `StoreId`,
        // `Layout` or any revision value.
        let status = self.status();
        formatter
            .debug_struct("StoredCoordinator")
            .field("origin", &status.origin)
            .field("writes", &status.writes)
            .field("phase", &status.configured.session.phase)
            .field("latched", &status.configured.session.latched)
            .field("committed", &status.configured.committed)
            .field("settled", &status.configured.settled)
            .field("lease", &status.configured.lease)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<F: SessionFactory, const D: usize, const L: usize> StoredCoordinator<F, D, L> {
    /// Test-only shared view of the wrapped configured coordinator, for the
    /// rig's J1–J8 checks — the same read-only pattern as
    /// `ConfiguredCoordinator::inner`. No `&mut` or owned escape exists
    /// anywhere.
    pub(crate) fn test_configured(&self) -> &ConfiguredCoordinator<F, D, L> {
        &self.configured
    }

    /// Test-only access to the §8 switches.
    pub(crate) fn test_hooks(&mut self) -> &mut TestHooks {
        &mut self.hooks
    }
}

/// The §8 test-only switches. None of them fabricates a `WriteReport`, a
/// `ReserveOutcome` or a `Recovery`; faults that precede a commit call are
/// file obstacles the test creates itself in its own directory.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestHooks {
    /// Runs after `Reserved` and before `write_content`. The test supplies
    /// it, and it captures the test's own directory path; the wrapper never
    /// learns the path.
    pub(crate) between_phases: Option<Box<dyn FnMut()>>,
    /// Drops the `PendingCommit` unfinished at this point, leaves
    /// `in_flight` set and returns `Err(Breached)` **without** breaching:
    /// a break the *next* call must detect.
    pub(crate) abandon_at: Option<AbandonPoint>,
    /// Panics at this point, for the V17 `catch_unwind` case.
    pub(crate) panic_at: Option<AbandonPoint>,
    /// Consumes the token at step 6 without finishing, then joins the same
    /// failure branch a real finish error takes (the W20 analogue).
    pub(crate) fail_finish: bool,
}

/// Where a §8 test switch interrupts a commit. The ADR-fixed point names
/// all share the `After` prefix.
#[cfg(test)]
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AbandonPoint {
    /// After `prepare_commit`, before any store call.
    AfterPrepare,
    /// After the reserve phase returned `Reserved`.
    AfterReserve,
    /// After the content phase, before the owner finish.
    AfterClassification,
}

/// How the wrapper's directory classified at `open` (§4). Fixed for the
/// wrapper's lifetime; a reopen rediscovers it from the bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// No primary existed: the candidate identity names this store.
    Fresh,
    /// A primary decoded under the held lock: the file's identity stands.
    Restored,
}

/// Whether the wrapper may still write (§10). Categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteView {
    /// Commits may proceed, subject to the configured owner's own checks.
    Open,
    /// An `Indeterminate` fenced this instance until teardown and reopen.
    Unsettled,
    /// An abandonment or a finish failure fenced this instance permanently.
    Breached,
}

/// The outcome of one whole-commit call (§5). `Committed` is call-completed
/// only; a revision becomes observable to a caller in no other return
/// value, status or `Debug` output (K10).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredCommit {
    /// Reserved, then Applied: the committed record moved to this revision.
    Committed(ConfigRevision),
    /// The committed record is unchanged. `reservation_confirmed` is `true`
    /// only when the reserve phase returned `Reserved`; `false` means the
    /// wrapper has no successful reservation confirmation — unknown, never
    /// absent (root clarification).
    Preserved {
        /// Whether the reserve phase confirmed the reservation.
        reservation_confirmed: bool,
    },
    /// An `Indeterminate` in the named phase: the owner is permanently
    /// unsettled, and recovery is teardown and reopen.
    Unsettled {
        /// Which store phase was indeterminate.
        phase: StorePhase,
    },
}

/// Which store phase returned `Indeterminate` (§5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorePhase {
    /// The reserve phase.
    Reserve,
    /// The content phase.
    Content,
}

/// Why a commit call was refused (§5). Categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredRejection {
    /// The configured owner refused — the commit window, or one of the
    /// owner's own checks — before any store call, with no mutation
    /// anywhere.
    Configured(ConfiguredRejection),
    /// The wrapper is breached (§6): an abandoned in-flight commit (detected
    /// at this call's entry check) or a finish failure fenced this instance
    /// for good.
    Breached,
}

/// Why [`StoredCoordinator::open`] refused (§4). Categories, kinds and
/// reasons only: no path and no bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredOpenError {
    /// The store's lock could not be taken. No wrapper exists, and nothing
    /// was read or written.
    Store(OpenError),
    /// The directory classifies as blocked: no owner is created, the bytes
    /// are preserved as they are, and the lock was released before this
    /// returned.
    Blocked(BlockReason),
    /// The restored image was inconsistent. No wrapper exists, and the lock
    /// was released before this returned.
    Restore(Rejected),
}

/// Redacted stored status (§10): the configured status plus the fixed origin
/// and the write view. Simulation evidence; no readiness, revision, store,
/// path, durability or authority field, and no conversion to any API type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredStatus {
    /// The wrapped configured owner's status.
    pub configured: ConfiguredStatus,
    /// The fixed open-time classification.
    pub origin: Origin,
    /// Whether the wrapper may still write.
    pub writes: WriteView,
}
