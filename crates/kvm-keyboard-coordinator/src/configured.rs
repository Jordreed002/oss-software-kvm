//! Configured session ownership (ADR 0019): the committed-configuration
//! owner's single use lease wired to the keyboard coordinator lifecycle.
//!
//! [`ConfiguredCoordinator`] owns both owners, so commits and sessions
//! exclude each other by construction: [`ConfiguredCoordinator::resume`]
//! pins the committed revision's layout under a lease before the lifecycle
//! leaves `Paused`, and [`ConfiguredCoordinator::prepare_commit`] opens only
//! inside the commit window (phase `Paused`, unlatched, unpoisoned, empty
//! slot, no lease). The lease is released only by §5's predicate E: a
//! model-accepted **confirmed** drain of the very ticket the lease is bound
//! to, with the lifecycle back at `Paused`, unlatched, no failed cleanup, no
//! poison and an empty slot. Every unconfirmed, latched, retired or poisoned
//! outcome retains the lease, so configuration stays at the map the possibly
//! still-active session used (ADR 0017 §5; the L1 relaxation is not adopted).
//!
//! This wrapper adds **refusals only** to readiness: `NothingCommitted`,
//! `Unsettled`, `CommitPending` and `InventoryNotCurrent`. It never produces
//! or strengthens a [`kvm_agent_model::Readiness`], never confirms a fact,
//! and a committed record never satisfies one. Nothing here touches a file,
//! clock, thread, process, IPC or the agent crate, and no store or readiness
//! crate is linked: scripted [`kvm_committed_config::WriteReport`]s stand in
//! for storage.
//!
//! No numeric mapping exists between a lifecycle [`kvm_agent_model::Ticket`],
//! a lease id, a [`kvm_committed_config::ConfigRevision`], an
//! [`kvm_committed_config::InventoryGeneration`], a
//! [`kvm_keyboard_route::RouteId`] or an engine `InstanceId`, and none is
//! printed (§9): every new `Debug` here is hand-written or category-only.

use core::fmt;

use kvm_agent_model::{Phase, Readiness, Ticket};
use kvm_committed_config::{
    Committed, ConfigDraft, ConfigOwner, ConfigRevision, Finished, InventoryGeneration,
    PendingCommit, Rejected, UseLease, WriteReport,
};

use crate::status::CoordinatorStatus;
use crate::{Coordinator, Progress, Rejection, SessionFactory, Slot};

/// Consumes a use-lease token without releasing it (W20's forced release
/// failure): the owner's outstanding lease record stays the actual commit
/// fence, and the token can never reach `release_use`.
// Taking the token by value is the point: the move consumes it.
#[allow(clippy::needless_pass_by_value)]
fn consume_without_release(token: UseLease) {
    let _ = token;
}

/// The private lease state of one configured coordinator (§2 and the §5 root
/// clarification). `Bound` is a live lease bound to one session ticket and
/// eligible for predicate E. `Orphaned` is a token whose `resume` breached:
/// held for the rest of the instance, never eligible for release. `Lost` is
/// the fence marker for a token a failed release consumed: it carries the
/// ticket and pinned revision, is never eligible for release, and the
/// owner's outstanding lease remains the actual commit fence.
enum HeldLease {
    /// A live lease, bound to the ticket of the session it pins.
    Bound {
        /// The session ticket this lease is bound to.
        ticket: Ticket,
        /// The lease itself, pinned to the committed revision.
        lease: UseLease,
    },
    /// A token orphaned by the §4 step-6 resume breach. Never released.
    /// The token is held precisely so it can never be released; only the
    /// test probe reads it.
    Orphaned(
        /// Kept, never consulted outside tests.
        #[cfg_attr(not(test), allow(dead_code))]
        UseLease,
    ),
    /// The §5 root-clarification lost-token marker: the token was consumed
    /// by a failed release attempt, so only the fence values remain.
    Lost {
        /// The ticket the consumed lease was bound to. Kept for the fence
        /// view; only the test probe reads it.
        #[cfg_attr(not(test), allow(dead_code))]
        ticket: Ticket,
        /// The revision the consumed lease pinned.
        #[cfg_attr(not(test), allow(dead_code))]
        revision: ConfigRevision,
    },
}

impl fmt::Debug for HeldLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (§9): never delegates to `Ticket`, `UseLease` or
        // `ConfigRevision`, so no ticket, lease id or revision is printed.
        formatter.write_str("HeldLease([REDACTED])")
    }
}

/// One keyboard coordinator plus the committed-configuration owner whose use
/// lease fences it (§2). There is one `&mut self` owner: a commit and a
/// session step can never interleave inside a call.
///
/// Both owners are built from one caller-supplied instance epoch, so the
/// config owner's instance, the lifecycle's instance and every lease and
/// ticket come from the same epoch. No constructor accepts an existing
/// [`ConfigOwner`]: the owner's instance is not publicly readable, so
/// pairing could never be checked.
///
/// Still reachable only through the sealed [`SessionFactory`] test rig
/// (ADR 0013 §6): there is no production caller, no public lease, ticket,
/// completion or event-feed method, and `pinned()`'s layout has no consumer
/// yet (the keyboard route does not route by layout, H13).
pub struct ConfiguredCoordinator<F: SessionFactory, const D: usize, const L: usize> {
    /// The wrapped coordinator. Its private ticket, slot and completion
    /// path are visible to this child module and to nothing else.
    coordinator: Coordinator<F>,
    /// The committed-configuration owner of the same instance epoch.
    config: ConfigOwner<D, L>,
    /// The held lease state, private and never exposed (§2).
    held: Option<HeldLease>,
    /// Test-only (W20): make the next predicate-E release fail without
    /// calling `release_use`, exercising the lost-token branch.
    #[cfg(test)]
    fail_release: bool,
}

impl<F: SessionFactory, const D: usize, const L: usize> ConfiguredCoordinator<F, D, L> {
    /// Starts paused with an empty slot and nothing committed, building the
    /// coordinator and the config owner from the same `instance` epoch.
    #[must_use]
    pub fn new(instance: u128, factory: F) -> Self {
        Self {
            coordinator: Coordinator::new(instance, factory),
            config: ConfigOwner::new(instance),
            held: None,
            #[cfg(test)]
            fail_release: false,
        }
    }

    /// ADR 0020 §9 A1: opens the coordinator at a state read back by
    /// recovery, as non-test code. The body is today's `test_restored`: the
    /// same `instance` epoch builds both the lifecycle and the restored
    /// owner, exactly like [`ConfiguredCoordinator::new`]. Crate-private,
    /// with exactly one non-test call site: `StoredCoordinator::open`, which
    /// restores only from the recovery value its own `FsLayoutStore::open`
    /// returned under the held lock. `test_restored` stays and delegates
    /// here, so the ADR 0019 test rows are untouched.
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::RestoreInconsistent`] exactly like
    /// [`ConfigOwner::restore`]; after a strict decode it cannot happen.
    pub(crate) fn restored(
        instance: u128,
        factory: F,
        committed: Option<(core::num::NonZeroU64, kvm_layout::Layout<D, L>)>,
        reserved: u64,
    ) -> Result<Self, Rejected> {
        Ok(Self {
            coordinator: Coordinator::new(instance, factory),
            config: ConfigOwner::restore(instance, committed, reserved)?,
            held: None,
            #[cfg(test)]
            fail_release: false,
        })
    }

    /// ADR 0020 §9 A2: the stored wrapper's breach entry. The `stored`
    /// module is a sibling and cannot reach the private `coordinator` field
    /// (K-F4); this exposes only the coordinator's existing poison-and-latch
    /// path, with no new transition.
    pub(crate) fn store_breach(&mut self) {
        self.coordinator.breach(None);
    }

    /// Requests preparation, pinning the committed revision under the use
    /// lease before the lifecycle leaves `Paused` (§4).
    ///
    /// The steps run in order, and the first failure returns its rejection
    /// with **no** state change anywhere: lifecycle, slot, factory counters,
    /// config owner (lease counter included) and the held lease.
    ///
    /// 1. A lifecycle dry run on a clone: `SafetyLatched`, `Busy`,
    ///    `NotReady` or `TicketExhausted` as [`ConfiguredRejection::Session`].
    /// 2. Config pre-checks through public getters, in `acquire_use`'s own
    ///    order: `Unsettled`, `NothingCommitted`, `CommitPending`. `InUse`
    ///    is unreachable while `Paused` and unpoisoned (J4); if it shows up
    ///    anyway that is a breach (step 6).
    /// 3. The inventory fence: [`ConfiguredRejection::InventoryNotCurrent`]
    ///    unless the committed record's generation is `Some` and equal to
    ///    the current one. A refusal only; it confirms no topology.
    /// 4. `acquire_use`; after steps 2–3 the only reachable failure is
    ///    `LeaseExhausted`, which mutates nothing.
    /// 5. The real `resume`, which must report `Preparing`; the lease is
    ///    then bound to the slot's ticket in this same call, before any
    ///    stage-S1 acquisition.
    /// 6. Anything else is a breach: the coordinator is poisoned and
    ///    latched, the lease is orphaned (never released), and
    ///    `Ok(Progress::Idle)` is returned, mirroring `Coordinator::resume`.
    ///
    /// # Errors
    ///
    /// Returns the first failed check above as a [`ConfiguredRejection`].
    pub fn resume(&mut self, readiness: Readiness) -> Result<Progress, ConfiguredRejection> {
        // Step 1: the dry run. The real lifecycle is untouched.
        if let Err(rejected) = self.coordinator.lifecycle.clone().resume(readiness) {
            return Err(ConfiguredRejection::Session(rejected.into()));
        }
        // Step 2: config pre-checks in `acquire_use`'s own order.
        if !self.config.is_settled() {
            return Err(ConfiguredRejection::Config(Rejected::Unsettled));
        }
        if self.config.committed().is_none() {
            return Err(ConfiguredRejection::Config(Rejected::NothingCommitted));
        }
        if self.config.has_pending_commit() {
            return Err(ConfiguredRejection::Config(Rejected::CommitPending));
        }
        if self.config.has_use_lease() {
            // Unreachable while `Paused` and unpoisoned (J4); a breach.
            self.coordinator.breach(None);
            return Ok(Progress::Idle);
        }
        // Step 3: the inventory fence. `None` is the restored case (H4) and
        // refuses exactly like a mismatched generation.
        let committed_generation = self
            .config
            .committed()
            .and_then(|record| record.inventory());
        if committed_generation.is_none() || committed_generation != self.config.current_inventory()
        {
            return Err(ConfiguredRejection::InventoryNotCurrent);
        }
        // Step 4: acquire. Only `LeaseExhausted` is reachable after the
        // pre-checks, and it mutates nothing (H1).
        let lease = match self.config.acquire_use() {
            Ok(lease) => lease,
            Err(Rejected::LeaseExhausted) => {
                return Err(ConfiguredRejection::Config(Rejected::LeaseExhausted));
            }
            // Unreachable after steps 2–3 (drift); fail closed.
            Err(_) => {
                self.coordinator.breach(None);
                return Ok(Progress::Idle);
            }
        };
        // Step 5: the real resume, then the binding in this same call.
        // The ticket is read before any further mutation of the slot.
        let slot_ticket = if matches!(self.coordinator.resume(readiness), Ok(Progress::Preparing)) {
            match &self.coordinator.slot {
                Slot::Preparing { ticket, .. } => Some(*ticket),
                // `Preparing` implies the arm above; anything else is drift.
                _ => None,
            }
        } else {
            None
        };
        if let Some(ticket) = slot_ticket {
            self.held = Some(HeldLease::Bound { ticket, lease });
            Ok(Progress::Preparing)
        } else {
            // Step 6: the lifecycle disagrees with its own dry run, or the
            // coordinator breached internally. Orphan the lease: predicate E
            // never consults it, so it is never released.
            self.held = Some(HeldLease::Orphaned(lease));
            self.coordinator.breach(None);
            Ok(Progress::Idle)
        }
    }

    /// One coordinator step (ADR 0013 §3/§4), followed by the §5 release
    /// predicate.
    pub fn step(&mut self, readiness: Readiness) -> Progress {
        let progress = self.coordinator.step(readiness);
        self.settle();
        progress
    }

    /// Requests a pause (ADR 0013 §4), followed by the §5 release predicate.
    /// The lease is released in this same call when the pause's drain
    /// confirms cleanly.
    pub fn pause(&mut self) -> Progress {
        let progress = self.coordinator.pause();
        self.settle();
        progress
    }

    /// Latches immediately (ADR 0013 §4), followed by the §5 release
    /// predicate. A latched instance keeps its lease (§5b).
    pub fn failsafe(&mut self) -> Progress {
        let progress = self.coordinator.failsafe();
        self.settle();
        progress
    }

    /// Retries failed cleanup (ADR 0013 §4), followed by the §5 release
    /// predicate. A failed slot's retry is declined at once and the lease
    /// stays retained.
    ///
    /// # Errors
    ///
    /// Mirrors the model: `NoCleanupRetry` or `DrainAttemptExhausted`, with
    /// no state change anywhere.
    pub fn retry_cleanup(&mut self) -> Result<Progress, ConfiguredRejection> {
        let result = self.coordinator.retry_cleanup();
        let outcome = result.map_err(ConfiguredRejection::Session);
        if outcome.is_ok() {
            self.settle();
        }
        outcome
    }

    /// Records lost keyboard observation (ADR 0013 §5), followed by the §5
    /// release predicate.
    pub fn record_observation_loss(&mut self) -> Progress {
        let progress = self.coordinator.record_observation_loss();
        self.settle();
        progress
    }

    /// Records a strictly newer inventory generation. Always delegated
    /// unchanged: ADR 0017 §4 forbids refusing to record an inventory
    /// change, so an advance while sharing or while a commit is pending is
    /// accepted. A future `resume` then refuses until a commit catches the
    /// generation up (the §4 fence).
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::NotNewer`] with no state change, exactly like
    /// [`ConfigOwner::advance_inventory_generation`].
    pub fn advance_inventory_generation(
        &mut self,
        generation: InventoryGeneration,
    ) -> Result<(), Rejected> {
        self.config.advance_inventory_generation(generation)
    }

    /// Prepares a commit, but only inside the commit window (§5): lifecycle
    /// phase `Paused`, not latched, coordinator not poisoned, slot `Empty`,
    /// no breach session and no held lease. Outside the window this returns
    /// [`ConfiguredRejection::CommitWindowClosed`] with no mutation, which
    /// blocks commits during `Preparing` (cancelled or not), `Sharing`,
    /// `Draining` (pending drain or failed cleanup), `SafetyLatched` and
    /// every retained-lease state. Inside the window the owner's own
    /// rejections come back unchanged in H3 order.
    ///
    /// # Errors
    ///
    /// Returns [`ConfiguredRejection::CommitWindowClosed`] with no mutation
    /// outside the window, or the owner's [`ConfiguredRejection::Config`]
    /// rejection inside it.
    pub fn prepare_commit(
        &mut self,
        draft: &ConfigDraft<D, L>,
    ) -> Result<PendingCommit, ConfiguredRejection> {
        if !self.commit_window_open() {
            return Err(ConfiguredRejection::CommitWindowClosed);
        }
        self.config
            .prepare_commit(draft)
            .map_err(ConfiguredRejection::Config)
    }

    /// Finishes a commit, always delegated unchanged (§5): a pending commit
    /// can only have been prepared inside the window, and a later latch
    /// during the pending window must not block finishing the token.
    ///
    /// # Errors
    ///
    /// Returns the owner's [`Rejected`] exactly like
    /// [`ConfigOwner::finish_commit`]; the token is consumed by every
    /// outcome, including a rejection.
    pub fn finish_commit(
        &mut self,
        pending: PendingCommit,
        report: WriteReport,
    ) -> Result<Finished, Rejected> {
        self.config.finish_commit(pending, report)
    }

    /// The wrapped config owner, shared: `begin_draft`, `pending_layout`,
    /// `committed` and the getters are available in every phase, but the
    /// lease can never be touched, because the lease calls take `&mut`.
    #[must_use]
    pub const fn config(&self) -> &ConfigOwner<D, L> {
        &self.config
    }

    /// The pinned committed record: `Some` exactly while a lease is held
    /// (J8), including the orphaned and lost-token cases, which are treated
    /// as held. It is the record that existed when `resume` was accepted;
    /// the committed record cannot change while the lease exists (H3). The
    /// keyboard route does not consume this map yet (H13): no factory
    /// signature changed for it.
    #[must_use]
    pub fn pinned(&self) -> Option<Committed<'_, D, L>> {
        if self.held.is_some() {
            self.config.committed()
        } else {
            None
        }
    }

    /// The redacted status: the coordinator's status plus the config
    /// owner's public booleans and the lease view. Categories only; the
    /// evidence label stays `SoftwareSimulation`. There is no revision,
    /// generation, destination, peer or authority field, and no conversion
    /// to any API type.
    #[must_use]
    pub fn status(&self) -> ConfiguredStatus {
        let held = self.held.is_some();
        let latched = self.coordinator.lifecycle.is_latched();
        let poisoned = self.coordinator.poisoned;
        let cleanup_failed = self.coordinator.lifecycle.cleanup_failed();
        let lease = if !held {
            LeaseView::Free
        } else if latched || poisoned || cleanup_failed {
            LeaseView::Retained
        } else {
            // Held without a latch, poison or failed cleanup: the session
            // phases. Any unreachable pairing fails closed into `Retained`.
            match self.coordinator.lifecycle.phase() {
                Phase::Preparing | Phase::Sharing | Phase::Draining => LeaseView::Pinned,
                Phase::Paused | Phase::SafetyLatched => LeaseView::Retained,
            }
        };
        let committed = self.config.committed();
        let inventory_current = match (committed, self.config.current_inventory()) {
            (Some(record), Some(current)) => record.inventory() == Some(current),
            _ => false,
        };
        ConfiguredStatus {
            session: self.coordinator.status(),
            committed: committed.is_some(),
            settled: self.config.is_settled(),
            pending: self.config.has_pending_commit(),
            lease,
            inventory_current,
        }
    }

    /// Whether the §5 commit window is open: `Paused`, unlatched,
    /// unpoisoned, empty slot, no breach session, no held lease (including
    /// the orphaned and lost-token cases, which are treated as held).
    fn commit_window_open(&self) -> bool {
        let lifecycle = &self.coordinator.lifecycle;
        lifecycle.phase() == Phase::Paused
            && !lifecycle.is_latched()
            && !self.coordinator.poisoned
            && matches!(self.coordinator.slot, Slot::Empty)
            && self.coordinator.breach_session.is_none()
            && self.held.is_none()
    }

    /// The §5 release predicate E, run at the end of every mutating public
    /// session call that actually ran the coordinator. Takes the §5a
    /// confirmed-drain record and releases the bound lease only when the
    /// model accepted a confirmed drain of exactly the bound ticket and the
    /// lifecycle settled at `Paused`, unlatched, with no failed cleanup, no
    /// poison and an empty slot. A taken record whose ticket is not the
    /// bound ticket, or a record with no lease held, is a breach: poison and
    /// latch, and the lease is retained. A matching record under a latch
    /// retains the lease (§5b; no L1 relaxation). A release error consumes
    /// the token, so only the lost-token marker remains (root
    /// clarification); the owner's outstanding lease stays the fence.
    fn settle(&mut self) {
        let Some(record) = self.coordinator.take_confirmed_drain() else {
            return;
        };
        let Some(held) = self.held.take() else {
            // A record with no lease held is a breach.
            self.coordinator.breach(None);
            return;
        };
        match held {
            HeldLease::Bound { ticket, lease } => {
                if record != ticket {
                    // A taken record for another ticket is a breach; the
                    // lease is retained.
                    self.held = Some(HeldLease::Bound { ticket, lease });
                    self.coordinator.breach(None);
                } else if !self.predicate_e_release_terms() {
                    // Retained: a matching confirmation under a latch (§5b)
                    // or a drift pairing. No L1 relaxation.
                    self.held = Some(HeldLease::Bound { ticket, lease });
                } else {
                    // Root clarification: retain the ticket and pinned
                    // revision before the release attempt; the token is
                    // consumed by every outcome below.
                    let revision = lease.revision();
                    #[cfg(test)]
                    let forced_failure = self.fail_release;
                    #[cfg(not(test))]
                    let forced_failure = false;
                    let released = if forced_failure {
                        // W20: consume and drop the real token without
                        // calling `release_use`, then take the same
                        // lost-token branch.
                        consume_without_release(lease);
                        false
                    } else {
                        self.config.release_use(lease).is_ok()
                    };
                    if !released {
                        // The error consumed the token (H2): keep only the
                        // lost-token fence marker.
                        self.held = Some(HeldLease::Lost { ticket, revision });
                        self.coordinator.breach(None);
                    }
                }
            }
            other @ (HeldLease::Orphaned(_) | HeldLease::Lost { .. }) => {
                // A record can only be set by an accepted confirmed drain,
                // which a poisoned coordinator never produces; both markers
                // imply poison, so a record here is drift. Retained, and
                // fail closed with a breach.
                self.held = Some(other);
                self.coordinator.breach(None);
            }
        }
    }

    /// The non-ticket terms of predicate E: `Paused`, unlatched, no failed
    /// cleanup, not poisoned, empty slot, no breach session.
    fn predicate_e_release_terms(&self) -> bool {
        let lifecycle = &self.coordinator.lifecycle;
        lifecycle.phase() == Phase::Paused
            && !lifecycle.is_latched()
            && !lifecycle.cleanup_failed()
            && !self.coordinator.poisoned
            && matches!(self.coordinator.slot, Slot::Empty)
            && self.coordinator.breach_session.is_none()
    }
}

// Redacted by design (§9): the omitted fields are exactly the coordinator,
// owner and lease state whose identifiers and geometry must not print.
#[allow(clippy::missing_fields_in_debug)]
impl<F: SessionFactory, const D: usize, const L: usize> fmt::Debug
    for ConfiguredCoordinator<F, D, L>
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (§9): categories only. Never delegates to `Ticket`,
        // `UseLease`, `Committed` or `Layout`, and prints no counts of
        // identifiers either.
        let status = self.status();
        formatter
            .debug_struct("ConfiguredCoordinator")
            .field("phase", &status.session.phase)
            .field("latched", &status.session.latched)
            .field("committed", &status.committed)
            .field("settled", &status.settled)
            .field("lease", &status.lease)
            .finish_non_exhaustive()
    }
}

/// Why a configured call was rejected. Categories only: both wrapped
/// rejection types are already payload-free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfiguredRejection {
    /// A lifecycle-category rejection, unchanged (ADR 0013 §7).
    Session(Rejection),
    /// A committed-config-category rejection, unchanged (ADR 0017 §6).
    Config(Rejected),
    /// The §4 inventory fence refused the resume: the committed record's
    /// generation is not the current one (or is a restored `None`). A
    /// refusal only, not evidence about any topology.
    InventoryNotCurrent,
    /// The §5 commit window is closed: a session or a retained lease
    /// fences the instance, or it is latched or poisoned.
    CommitWindowClosed,
}

/// How the use lease appears from a status client (§7). `Pinned` means held
/// while the phase is `Preparing`, `Sharing` or `Draining` without a failed
/// cleanup. `Retained` means held while a cleanup failed, the instance is
/// latched, or the coordinator is poisoned — including the orphaned and
/// lost-token cases, which are treated as held. No revision, lease id or
/// layout is carried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseView {
    /// No lease is held.
    Free,
    /// A lease is held and a session may be using the pinned map.
    Pinned,
    /// A lease is held and must stay held for the rest of the instance.
    Retained,
}

/// Redacted configured status (§7): the coordinator's status plus the
/// config owner's public booleans. Simulation evidence; no readiness,
/// destination, peer, authority, revision or generation field, and no
/// conversion to any API type.
///
/// The bool count is the ADR 0019 §7 shape verbatim; packing it into flags
/// would hide it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfiguredStatus {
    /// The wrapped coordinator's status.
    pub session: CoordinatorStatus,
    /// Whether anything is committed in this instance.
    pub committed: bool,
    /// Whether the owner is settled.
    pub settled: bool,
    /// Whether a commit is pending in this instance.
    pub pending: bool,
    /// The lease view.
    pub lease: LeaseView,
    /// Whether the committed record's generation is `Some` and equal to the
    /// current one (the §4 fence's terms).
    pub inventory_current: bool,
}

/// The configured rig's view of the private held-lease state (§7): the
/// binding category, plus the ticket and pinned revision when present.
/// Test-only; production code never sees the lease.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeldProbe {
    /// A live lease bound to a session ticket.
    Bound {
        /// The bound ticket.
        ticket: Ticket,
        /// The pinned revision.
        revision: ConfigRevision,
    },
    /// An orphaned token from a resume breach.
    Orphaned {
        /// The pinned revision.
        revision: ConfigRevision,
    },
    /// The lost-token fence marker.
    Lost {
        /// The ticket the consumed lease was bound to.
        ticket: Ticket,
        /// The revision the consumed lease pinned.
        revision: ConfigRevision,
    },
}

#[cfg(test)]
impl<F: SessionFactory, const D: usize, const L: usize> ConfiguredCoordinator<F, D, L> {
    /// Test-only probe of the held-lease state (§7).
    pub(crate) fn held_probe(&self) -> Option<HeldProbe> {
        self.held.as_ref().map(|held| match held {
            HeldLease::Bound { ticket, lease } => HeldProbe::Bound {
                ticket: *ticket,
                revision: lease.revision(),
            },
            HeldLease::Orphaned(lease) => HeldProbe::Orphaned {
                revision: lease.revision(),
            },
            HeldLease::Lost { ticket, revision } => HeldProbe::Lost {
                ticket: *ticket,
                revision: *revision,
            },
        })
    }

    /// Test-only shared view of the wrapped coordinator, for the rig's
    /// invariant checks and the drift rows that pre-date this ADR.
    pub(crate) fn inner(&self) -> &Coordinator<F> {
        &self.coordinator
    }

    /// Test-only exclusive view of the wrapped coordinator, for the §7
    /// forced-drift rows (C27, C36, C37, W19).
    pub(crate) fn inner_mut(&mut self) -> &mut Coordinator<F> {
        &mut self.coordinator
    }

    /// W19's forced drift: plants a §5a record so the next mutating call
    /// takes a ticket that was never confirmed.
    pub(crate) fn drift_plant_confirmed_drain(&mut self, ticket: Ticket) {
        self.coordinator.confirmed_drain = Some(ticket);
    }

    /// W20's switch: the next predicate-E release fails without calling
    /// `release_use`.
    pub(crate) fn test_fail_next_release(&mut self) {
        self.fail_release = true;
    }

    /// The §7 W11 restored constructor: opens the config owner through
    /// `ConfigOwner::restore` with the same instance epoch as the
    /// coordinator. A caller claim at the same trust level as
    /// `WriteReport::Applied`; no production path. Delegates to the ADR
    /// 0020 §9 A1 `restored` constructor, whose non-test body this used to
    /// be.
    pub(crate) fn test_restored(
        instance: u128,
        factory: F,
        committed: Option<(core::num::NonZeroU64, kvm_layout::Layout<D, L>)>,
        reserved: u64,
    ) -> Result<Self, Rejected> {
        Self::restored(instance, factory, committed, reserved)
    }
}
