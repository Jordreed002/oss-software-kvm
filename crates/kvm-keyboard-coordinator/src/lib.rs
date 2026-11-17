//! Software-only coordination of the agent lifecycle and one keyboard
//! session (ADR 0013).
//!
//! This crate holds one [`kvm_agent_model::Lifecycle`] and at most one
//! [`kvm_keyboard_route::KeyboardSession`], turns lifecycle effects into
//! session operations, and turns *observed* session states into lifecycle
//! completions. It is a single-owner, synchronous state machine driven only
//! by explicit calls. It spawns no thread of its own, performs no I/O and
//! installs nothing.
//!
//! # Simulation is not readiness, authority or a command
//!
//! * **Readiness** is an input owned by whoever verifies each fact. This
//!   crate never constructs `Prerequisite::Confirmed`; no production source
//!   of confirmed readiness exists today, so no production `resume` can
//!   succeed.
//! * **Status** is [`CoordinatorStatus`]. `Sharing` here means "a software
//!   route was assembled and activated against fakes". It does not mean
//!   that input authority, capture, suppression or delivery exists. There
//!   is no input destination, peer, authority, "controlling" or
//!   "connected" field anywhere in this crate, and no conversion to any
//!   `kvm-agent-api` type.
//! * **Agent** stays unchanged: `kvm-agent` does not depend on this crate,
//!   keeps `InputDestination::Unknown`, `Unconfirmed` readiness and
//!   `Unsupported` mutating capabilities.
//! * The only session constructor reachable in this crate is the sealed
//!   [`SessionFactory`] trait, whose sole implementor is a `cfg(test)`
//!   simulated factory. There is no public completion or confirmation entry
//!   point, and no event-feed method outside `cfg(test)`.
//!
//! # Configured sessions and the use lease (ADR 0019)
//!
//! [`ConfiguredCoordinator`] wires this
//! coordinator to a committed-configuration owner's single use lease. A
//! confirmed teardown under the failsafe latch **retains** the lease
//! (ADR 0017 §5, restated in ADR 0019 §5b): release requires the lifecycle
//! `Paused`, unlatched, with no failed cleanup, so a latched instance keeps
//! its commit window closed for the rest of the instance. The proposed
//! relaxation L1 is **not** adopted here. The configured owner also adds
//! **refusals only** (`NothingCommitted`, `Unsettled`, `CommitPending`,
//! `InventoryNotCurrent`): it never produces or strengthens a
//! [`kvm_agent_model::Readiness`], the test fixture's `configuration` and
//! `topology` claims stay labelled fixtures, and no committed record ever
//! satisfies them (ADR 0019 §8). Restating both points here is the whole of
//! this crate's contract for that wrapper; its details live in
//! `src/configured.rs`.
//!
//! # Stored configured ownership (ADR 0020)
//!
//! [`StoredCoordinator`] joins the configured owner to the accepted
//! call-completed file store: it opens the store itself, restores only from
//! that same open's recovery under the held lock, and finishes every
//! prepared commit with the store's classified report in the same call. A
//! restorable open is **no durability claim** — the OS returned bytes that
//! decode strictly, nothing more — and the restored record keeps
//! `inventory() == None` until a recommit, so sessions stay refused (§4).
//! Any break between prepare and finish fails closed (§6): the instance is
//! poisoned and latched in memory, the wrapper never touches the store
//! again, and the only resolution is teardown and a reopen with a fresh
//! instance, which learns the disk truth from recovery.
//!
//! # Ownership and identity (§2)
//!
//! User intent and phase are owned by the lifecycle; the coordinator never
//! infers a phase. The session slot stores the `Ticket` it was created for,
//! by value, and one session is never reused for another ticket. Gate
//! `Epoch`s are never read, compared or exposed. Engine identity comes from
//! a crate-wide checked `u64` counter starting at 1, never derived from the
//! lifecycle instance, and its exhaustion refuses preparation without
//! wrapping.
//!
//! # Invariants (checked after every public call in every test)
//!
//! * **I1** `permits_admission()` implies the slot is `Sharing` and the
//!   session is `Active`.
//! * **I2** an `Active` session implies the lifecycle is `Sharing`; a
//!   `Preparing` lifecycle and an open route never coexist at a public-call
//!   boundary.
//! * **I3** a `Paused` or `SafetyLatched` lifecycle implies the slot is
//!   `Empty`.
//! * **I4** at most one session exists; the factory is invoked only from
//!   `step()` while the slot is `Preparing { Unstarted, cancelled: false }`.
//! * **I5** a `Closing` slot's drain equals the lifecycle's pending attempt.
//! * **I6** a poisoned coordinator never invokes the factory again.
//! * **I7** a non-poisoned `Sharing` slot holds `route == Some(r)` with
//!   `session.route_id() == Some(r)`: the route its activation opened.
//! * **I8** a `Closing` slot with a session and a bound route has
//!   `session.route_id() == Some(r)`.
//!
//! The `route` field is the **binding** (ADR 0015 §1): the route this
//! ticket's activation opened, captured by comparing `route_id()` before and
//! after `activate` and never re-captured afterwards. `None` means "this
//! ticket opened no route the coordinator can vouch for", never "unknown,
//! assume fine". A `RouteId` is opaque: it is only compared with `==` and
//! only passed to `KeyboardSession::close_report`; it never appears in
//! `Progress`, `Rejection`, status, errors or `Debug`.
//!
//! A drain reported `DrainedConfirmed` means the bound route's ADR 0014
//! report confirmed software cleanup against fakes, or no route was opened
//! and teardown was confirmed. It is not delivery, insertion, physical key
//! state, readiness or input authority.

#![forbid(unsafe_code)]

pub mod configured;
pub mod status;
pub mod stored;

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use kvm_agent_model::{
    DrainTicket, Effect, Lifecycle, Readiness, Rejected as ModelRejected, Ticket,
};
use kvm_keyboard_route::{
    CloseCause, HookSide, InstanceId, KeyboardSession, RetireReason, RouteId, SessionState,
    TeardownGap, WorkerSide,
};

pub use crate::configured::{
    ConfiguredCoordinator, ConfiguredRejection, ConfiguredStatus, LeaseView,
};
pub use crate::status::{CoordinatorStatus, Evidence, FailureCategory, SimulatedRoute};
pub use crate::stored::{
    Origin, StorePhase, StoredCommit, StoredCoordinator, StoredOpenError, StoredRejection,
    StoredStatus, WriteView,
};

/// The session type a factory builds. Private alias: the coordinator never
/// names a concrete session outside generic bounds.
type Session<F> = KeyboardSession<
    <F as SessionFactory>::Hook,
    <F as SessionFactory>::Worker,
    <F as SessionFactory>::Clock,
>;

mod private {
    /// Sealant: no downstream crate can implement [`super::SessionFactory`].
    pub trait Sealed {}
}

/// Builds, assembles and services keyboard sessions for the coordinator.
/// Sealed: the only implementor in this crate is the `cfg(test)` simulated
/// factory, so no production caller can instantiate a session coordinator
/// while the simulation evidence label holds. A runtime factory needs an
/// explicit amendment and different evidence.
pub trait SessionFactory: private::Sealed {
    /// The hook-side transport.
    type Hook: HookSide;
    /// The worker-side transport.
    type Worker: WorkerSide;
    /// The shared session clock.
    type Clock: kvm_keyboard_route::Clock;

    /// Builds and assembles one session around a fresh engine. Synchronous.
    /// Called only from [`Coordinator::step`] while the slot is
    /// `Preparing { Unstarted, cancelled: false }`.
    ///
    /// # Errors
    /// Returns the failure categories; see [`FactoryFailure`].
    fn assemble(&mut self, engine: InstanceId) -> Result<Session<Self>, FactoryFailure>;

    /// Bounded servicing before each pump (direct sides:
    /// `pump_events(<= EVENT_CHANNEL_CAPACITY)`). Never called after the
    /// coordinator is poisoned.
    fn service(&mut self, session: &mut Session<Self>);
}

/// Why a factory could not assemble a session. Categories only; mirrors the
/// route crate's prepare categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactoryCause {
    /// The supplied engine was not local.
    EngineNotLocal,
    /// The supplied engine still held queued events.
    EngineQueueNotEmpty,
    /// The supplied engine had the wrong capacity shape.
    EngineCapacityWrong,
    /// A gate identity could not be allocated.
    GateConstruction,
    /// The sides were not wired over one shared route gate with a distinct
    /// dedicated cleanup gate.
    GateMiswired,
    /// The worker side failed warmup.
    WorkerWarmup,
    /// The hook side failed warmup.
    HookWarmup,
}

impl From<kvm_keyboard_route::PrepareError> for FactoryCause {
    fn from(error: kvm_keyboard_route::PrepareError) -> Self {
        match error {
            kvm_keyboard_route::PrepareError::EngineNotLocal => Self::EngineNotLocal,
            kvm_keyboard_route::PrepareError::EngineQueueNotEmpty => Self::EngineQueueNotEmpty,
            kvm_keyboard_route::PrepareError::EngineCapacityWrong => Self::EngineCapacityWrong,
            kvm_keyboard_route::PrepareError::GateConstruction => Self::GateConstruction,
            kvm_keyboard_route::PrepareError::GateMiswired => Self::GateMiswired,
            kvm_keyboard_route::PrepareError::WorkerWarmup => Self::WorkerWarmup,
            kvm_keyboard_route::PrepareError::HookWarmup => Self::HookWarmup,
        }
    }
}

/// One factory failure with categories only. A direct-side factory confirms
/// teardown (no threads; gates drop with the sides). A future threaded
/// factory must report `teardown_confirmed: false` whenever its internal
/// stop ignores join results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FactoryFailure {
    /// The failure category.
    pub cause: FactoryCause,
    /// Whether the failed attempt's teardown is confirmed.
    pub teardown_confirmed: bool,
}

/// What one public call did. Categories only: no ticket instance,
/// generation, attempt, epoch, engine id, scan, usage or event content ever
/// appears here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Nothing happened: no effect, nothing to advance.
    Idle,
    /// `resume` accepted a preparation ticket; nothing was acquired.
    Preparing,
    /// `step` assembled a session (stage S1); no lifecycle change.
    SessionReady,
    /// `step` activated and reported in one call (stage S2): the route and
    /// the lifecycle's `Sharing` now exist together.
    Sharing,
    /// `pause` or `failsafe` fenced a preparation (`CancelPrepare`); no
    /// acquisition can occur for that ticket any more.
    CancelFenced,
    /// A drain began and, if a session was active, its admission was
    /// revoked in the same call (`Drain` from `Sharing`, a spontaneous
    /// fault close, or observation loss).
    Closing,
    /// `step` reported `prepared(ticket, false)`: the slot holds the drain
    /// with the staged session (if any), awaiting teardown.
    FencedDrain,
    /// `step` serviced and pumped a closing session; it is still closing.
    DrainAdvanced,
    /// A drain completed with a confirmed software teardown: the bound
    /// route's ADR 0014 report confirmed software cleanup against fakes, or
    /// no route was opened and teardown was confirmed. Not native insertion,
    /// delivery or physical key state.
    DrainedConfirmed,
    /// A drain completed unconfirmed: the bound route's ADR 0014 report was
    /// absent, unconfirmed or mismatched, the session retired, a teardown
    /// gap appeared, or a factory teardown went unconfirmed.
    DrainedUnconfirmed,
    /// `retry_cleanup` on a failed slot: a fresh attempt answered `false`
    /// at once, without invoking the factory.
    RetryDeclined,
    /// `failsafe` or `record_observation_loss` latched the lifecycle with
    /// no other effect.
    Latched,
    /// `record_observation_loss` recorded against a live session and
    /// latched the lifecycle.
    ObservationLossRecorded,
}

/// Rejections surface the model's categories; they leave the lifecycle, the
/// slot, the session, the gates and the factory counters unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    /// Readiness blockers.
    NotReady,
    /// Concurrent work.
    Busy,
    /// The failsafe latch.
    SafetyLatched,
    /// Generation ids exhausted.
    TicketExhausted,
    /// No failed cleanup to retry.
    NoCleanupRetry,
    /// Cleanup attempt ids exhausted.
    DrainAttemptExhausted,
    /// A completion did not match the current slot or model state.
    StaleCompletion,
    /// A drain completion arrived while preparation is outstanding.
    PreparationOutstanding,
}

impl From<ModelRejected> for Rejection {
    fn from(rejected: ModelRejected) -> Self {
        match rejected {
            ModelRejected::NotReady => Self::NotReady,
            ModelRejected::Busy => Self::Busy,
            ModelRejected::SafetyLatched => Self::SafetyLatched,
            ModelRejected::TicketExhausted => Self::TicketExhausted,
            ModelRejected::StaleCompletion => Self::StaleCompletion,
            ModelRejected::PreparationOutstanding => Self::PreparationOutstanding,
            ModelRejected::NoCleanupRetry => Self::NoCleanupRetry,
            ModelRejected::DrainAttemptExhausted => Self::DrainAttemptExhausted,
        }
    }
}

/// The staged session inside a preparation (§3). `Active` never appears
/// here: activation and the lifecycle report happen in one owner step.
enum Stage<S> {
    /// Nothing acquired yet.
    Unstarted,
    /// `assemble` succeeded; the session is `Ready`.
    Assembled(S),
}

impl<S> fmt::Debug for Stage<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unstarted => formatter.write_str("Stage::Unstarted"),
            Self::Assembled(_) => formatter.write_str("Stage::Assembled([REDACTED])"),
        }
    }
}

/// What a failed slot keeps (§4): the category outcome only, never a
/// reusable session. The `Debug` output carries categories only.
pub enum FailedOutcome {
    /// The session retired; the reason was recorded before teardown (M5).
    Retired(RetireReason),
    /// Teardown could not be confirmed (ADR 0011 D14: never reinstall in
    /// this process).
    Teardown(TeardownGap),
    /// Preparation failed without a confirmable teardown, or a breach
    /// completed a drain with nothing acquired.
    PrepareUnconfirmed,
    /// A `Ready` session whose bound report was unconfirmed, missing or
    /// mismatched, or that held a route the coordinator never bound
    /// (ADR 0015 §3).
    CloseUnconfirmed,
}

impl fmt::Debug for FailedOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let category = FailureCategory::from(self);
        match self {
            Self::Retired(_) => write!(formatter, "FailedOutcome::Retired({category:?})"),
            Self::Teardown(_) => write!(formatter, "FailedOutcome::Teardown({category:?})"),
            Self::PrepareUnconfirmed => formatter.write_str("FailedOutcome::PrepareUnconfirmed"),
            Self::CloseUnconfirmed => formatter.write_str("FailedOutcome::CloseUnconfirmed"),
        }
    }
}

/// The coordinator's single session slot (§2).
enum Slot<S> {
    /// No session; the lifecycle is `Paused` or `SafetyLatched`.
    Empty,
    /// A preparation ticket, its stage and the cancellation fence.
    Preparing {
        ticket: Ticket,
        stage: Stage<S>,
        cancelled: bool,
    },
    /// An active route bound to one ticket. `route` is the binding: the
    /// route this ticket's activation opened (ADR 0015 §1).
    Sharing {
        ticket: Ticket,
        session: S,
        route: Option<RouteId>,
    },
    /// A drain in progress against the slot's session, if one exists. The
    /// binding captured at S2 is carried in unchanged (ADR 0015 §3).
    Closing {
        ticket: Ticket,
        drain: DrainTicket,
        session: Option<S>,
        route: Option<RouteId>,
        absent_teardown_confirmed: bool,
    },
    /// The category outcome kept after `drained(_, false)`; kept for the
    /// life of this `Lifecycle` instance (B2).
    Failed {
        ticket: Ticket,
        outcome: FailedOutcome,
    },
}

impl<S> fmt::Debug for Slot<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("Slot::Empty"),
            Self::Preparing { cancelled, .. } => {
                write!(formatter, "Slot::Preparing(cancelled: {cancelled})")
            }
            Self::Sharing { .. } => formatter.write_str("Slot::Sharing([REDACTED])"),
            Self::Closing {
                absent_teardown_confirmed,
                ..
            } => write!(
                formatter,
                "Slot::Closing(absent_teardown_confirmed: {absent_teardown_confirmed})"
            ),
            Self::Failed { outcome, .. } => write!(formatter, "Slot::Failed({outcome:?})"),
        }
    }
}

/// Crate-wide engine identity allocator (§2): one checked counter shared by
/// every coordinator in the process, never derived from a lifecycle
/// instance, never wrapping. Starts handing out `1`.
static ENGINE_IDS: AtomicU64 = AtomicU64::new(0);

/// Allocates the next engine id from `counter`. Returns `None` when the
/// counter is exhausted; callers must refuse preparation, never wrap.
fn next_engine_id(counter: &AtomicU64) -> Option<InstanceId> {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        let next = current.checked_add(1)?;
        match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return InstanceId::new(next),
            Err(observed) => current = observed,
        }
    }
}

/// Whether a retirement reason carries a fault the owner's independent
/// failsafe must make visible even when a close is already under way (§5):
/// an H latch, a W fault or observation loss. Cleanup and timeout causes
/// only report `false`.
const fn fault_class_retire(reason: RetireReason) -> bool {
    matches!(
        reason,
        RetireReason::HookLatched(_)
            | RetireReason::WorkerFaulted(_)
            | RetireReason::ObservationLoss
    )
}

/// The `Progress` for a drain completion.
const fn drain_progress(confirmed: bool) -> Progress {
    if confirmed {
        Progress::DrainedConfirmed
    } else {
        Progress::DrainedUnconfirmed
    }
}

/// The single owner pairing one lifecycle ticket with at most one keyboard
/// session.
///
/// Driven only by explicit synchronous calls. `step` performs at most one
/// stage, one service-and-pump, or one teardown-and-report; it never loops
/// unboundedly and never sleeps (simulation uses `park: None` and teardown
/// is called only from `Ready`, `Retired` or `Unprepared`).
pub struct Coordinator<F: SessionFactory> {
    lifecycle: Lifecycle,
    factory: F,
    slot: Slot<Session<F>>,
    /// The drain attempt this slot currently holds, by value. `DrainTicket`
    /// fields are private (M2: slot binding by equality, no numeric
    /// mapping), so the slot binds the attempt itself rather than any
    /// ticket field.
    pending_drain: Option<DrainTicket>,
    poisoned: bool,
    /// A session preserved for bounded teardown after an invariant breach
    /// that produced no drain attempt. Never reported, never serviced by
    /// the factory, dropped only after teardown from `Ready`, `Retired` or
    /// `Unprepared`.
    breach_session: Option<Session<F>>,
    /// The §5a (ADR 0019) confirmed-drain record: the ticket of the
    /// `Closing` slot whose drain the model accepted with an effective
    /// `successful == true`. Set only inside `complete_drained`; nothing in
    /// `Coordinator` reads it, and it never appears in `Debug`, status or
    /// errors. The configured owner's release predicate takes it through
    /// [`Coordinator::take_confirmed_drain`].
    confirmed_drain: Option<Ticket>,
}

impl<F: SessionFactory> Coordinator<F> {
    /// Starts paused with an empty slot. `instance` is passed through to
    /// the lifecycle; the engine identities this coordinator mints come
    /// from the crate-wide counter and are unrelated to it.
    #[must_use]
    pub fn new(instance: u128, factory: F) -> Self {
        Self {
            lifecycle: Lifecycle::new(instance),
            factory,
            slot: Slot::Empty,
            pending_drain: None,
            poisoned: false,
            breach_session: None,
            confirmed_drain: None,
        }
    }

    /// Requests preparation. On `Prepare(ticket)` the slot becomes
    /// `Preparing { Unstarted }` and **acquires nothing**; acquisition
    /// happens only in [`step`](Coordinator::step). Rejections leave the
    /// lifecycle and the slot unchanged.
    ///
    /// # Errors
    /// Mirrors the model: `NotReady`, `Busy`, `SafetyLatched` or
    /// `TicketExhausted`.
    pub fn resume(&mut self, readiness: Readiness) -> Result<Progress, Rejection> {
        let effect = self.lifecycle.resume(readiness)?;
        if self.poisoned {
            // Unreachable in practice (poison always leaves the lifecycle
            // gated or latched), but a poisoned coordinator acquires
            // nothing: the accepted ticket is fenced and drained as
            // unacquired but unconfirmed.
            if let Effect::Prepare(ticket) = effect {
                if let Ok(Effect::Drain(drain)) = self.lifecycle.prepared(ticket, false, readiness)
                {
                    let _ = self.lifecycle.drained(drain, false);
                }
            }
            let _ = self.lifecycle.failsafe();
            return Ok(Progress::Idle);
        }
        let Effect::Prepare(ticket) = effect else {
            // `resume` from `Paused` produces only `Prepare`.
            self.breach(None);
            return Ok(Progress::Idle);
        };
        if matches!(self.slot, Slot::Empty) {
            self.slot = Slot::Preparing {
                ticket,
                stage: Stage::Unstarted,
                cancelled: false,
            };
            Ok(Progress::Preparing)
        } else {
            // The model was `Paused`, so I3 guarantees `Empty`; any other
            // pairing is a breach.
            self.breach(None);
            Ok(Progress::Idle)
        }
    }

    /// Advances at most one stage, one service-and-pump, or one
    /// teardown-and-report. See §3 for the staged preparation contract and
    /// §4 for the drain contract.
    pub fn step(&mut self, readiness: Readiness) -> Progress {
        enum Step {
            Idle,
            FencedPreparation(Ticket),
            Prepare(Ticket),
            Sharing(Ticket),
            Closing,
        }
        if self.poisoned {
            return self.breach_step();
        }
        let step = match &self.slot {
            Slot::Empty | Slot::Failed { .. } => Step::Idle,
            Slot::Preparing {
                ticket,
                cancelled: true,
                ..
            } => Step::FencedPreparation(*ticket),
            Slot::Preparing {
                ticket,
                cancelled: false,
                ..
            } => Step::Prepare(*ticket),
            Slot::Sharing { ticket, .. } => Step::Sharing(*ticket),
            Slot::Closing { .. } => Step::Closing,
        };
        match step {
            Step::Idle => Progress::Idle,
            Step::FencedPreparation(ticket) => self.step_fenced_preparation(ticket, readiness),
            Step::Prepare(ticket) => self.step_prepare(ticket, readiness),
            Step::Sharing(ticket) => self.step_sharing(ticket),
            Step::Closing => self.step_closing(false),
        }
    }

    /// Requests a pause. While `Preparing` it fences the preparation
    /// (`CancelPrepare`); while `Sharing` it revokes admission in the same
    /// call. Repeated requests issue no duplicate drains.
    pub fn pause(&mut self) -> Progress {
        let effect = self.lifecycle.pause();
        self.apply_close_effect(effect)
    }

    /// Latches immediately, independently of cleanup progress, and applies
    /// the same close effects as [`pause`](Coordinator::pause).
    pub fn failsafe(&mut self) -> Progress {
        let effect = self.lifecycle.failsafe();
        self.apply_close_effect(effect)
    }

    /// Explicitly retries failed cleanup. On a failed slot the fresh attempt
    /// is answered `false` at once: a new session has an empty held set and
    /// cannot release what the old destination holds (ADR 0012 §4). The
    /// factory is never invoked.
    ///
    /// # Errors
    /// Mirrors the model: `NoCleanupRetry` or `DrainAttemptExhausted`.
    pub fn retry_cleanup(&mut self) -> Result<Progress, Rejection> {
        let effect = self.lifecycle.retry_cleanup()?;
        let Effect::Drain(drain) = effect else {
            // retry_cleanup from the failed-cleanup state always issues a
            // Drain; anything else is a breach.
            self.breach(None);
            return Ok(Progress::Idle);
        };
        let ticket_matches = matches!(&self.slot, Slot::Failed { .. });
        if ticket_matches {
            self.pending_drain = Some(drain);
            let _ = self.complete_drained(drain, false);
            Ok(Progress::RetryDeclined)
        } else {
            // The model only reaches the retry state after
            // `drained(_, false)`, which always leaves a Failed slot; any
            // other pairing is a breach.
            self.breach(Some(drain));
            Ok(Progress::Idle)
        }
    }

    /// Records lost keyboard observation (§5). With a live session the
    /// session records it first (retiring a `Ready` session or fault-closing
    /// an `Active` one), then the lifecycle failsafes. With no session it
    /// still failsafes: fencing an unstarted preparation or latching a
    /// paused owner. In the per-ticket design no hook ledger outlives its
    /// session; the latch is the fail-closed carrier of ADR 0011 D3's
    /// refusal across tickets.
    pub fn record_observation_loss(&mut self) -> Progress {
        let mut recorded = false;
        if let Some(session) = self.live_session_mut() {
            let _ = session.record_observation_loss();
            recorded = true;
        }
        if let Some(session) = self.breach_session.as_mut() {
            let _ = session.record_observation_loss();
            recorded = true;
        }
        let effect = self.lifecycle.failsafe();
        let effect_was_none = matches!(effect, Effect::None);
        let progress = self.apply_close_effect(effect);
        if recorded {
            Progress::ObservationLossRecorded
        } else if effect_was_none {
            Progress::Latched
        } else {
            progress
        }
    }

    /// The redacted status. Categories and counts only; simulation
    /// evidence.
    #[must_use]
    pub fn status(&self) -> CoordinatorStatus {
        CoordinatorStatus {
            phase: self.lifecycle.phase(),
            latched: self.lifecycle.is_latched(),
            cleanup_failed: self.lifecycle.cleanup_failed(),
            waiting_for_preparation: self.lifecycle.waiting_for_preparation(),
            route: self.route_view(),
            evidence: Evidence::SoftwareSimulation,
        }
    }

    /// The slot as a redacted route view.
    fn route_view(&self) -> SimulatedRoute {
        if self.poisoned {
            SimulatedRoute::Poisoned
        } else {
            match &self.slot {
                Slot::Empty => SimulatedRoute::None,
                Slot::Preparing { .. } => SimulatedRoute::Preparing,
                Slot::Sharing { .. } => SimulatedRoute::Open,
                Slot::Closing { .. } => SimulatedRoute::Closing,
                Slot::Failed { outcome, .. } => {
                    SimulatedRoute::Failed(FailureCategory::from(outcome))
                }
            }
        }
    }

    /// The live session, if the slot holds one (an `Assembled` stage,
    /// `Sharing`, or `Closing`). Private: production code paths never feed
    /// events or completions through here.
    fn live_session_mut(&mut self) -> Option<&mut Session<F>> {
        let slot = &mut self.slot;
        match slot {
            Slot::Preparing {
                stage: Stage::Assembled(session),
                ..
            }
            | Slot::Sharing { session, .. }
            | Slot::Closing {
                session: Some(session),
                ..
            } => Some(session),
            _ => None,
        }
    }

    /// Applies a `pause`/`failsafe` effect to the slot. Every unlisted
    /// (effect x slot) pair is a breach and poisons.
    fn apply_close_effect(&mut self, effect: Effect) -> Progress {
        if self.poisoned {
            let _ = self.lifecycle.failsafe();
            if let Some(session) = self.breach_session.as_mut() {
                if matches!(session.state(), SessionState::Active { .. }) {
                    let _ = session.begin_close(CloseCause::Fault);
                }
            }
            return Progress::Idle;
        }
        match effect {
            Effect::None => {
                let listed = matches!(
                    &self.slot,
                    Slot::Empty
                        | Slot::Failed { .. }
                        | Slot::Closing { .. }
                        | Slot::Preparing {
                            cancelled: true,
                            ..
                        }
                );
                if listed {
                    Progress::Idle
                } else {
                    // The model produced no effect outside Preparing or
                    // Sharing, so the slot disagrees with the model.
                    self.breach(None);
                    Progress::Idle
                }
            }
            Effect::CancelPrepare(ticket) => {
                let listed =
                    matches!(&self.slot, Slot::Preparing { ticket: t, .. } if *t == ticket);
                if listed {
                    if let Slot::Preparing { cancelled, .. } = &mut self.slot {
                        *cancelled = true;
                    }
                    Progress::CancelFenced
                } else {
                    self.breach(None);
                    Progress::Idle
                }
            }
            Effect::Drain(drain) => {
                if matches!(self.slot, Slot::Sharing { .. }) {
                    let Slot::Sharing {
                        ticket,
                        session,
                        route,
                    } = std::mem::replace(&mut self.slot, Slot::Empty)
                    else {
                        unreachable!("matched Sharing above");
                    };
                    let mut session = session;
                    let _ = session.begin_close(CloseCause::Normal);
                    if !matches!(session.state(), SessionState::Draining { .. }) {
                        // begin_close from Active always enters Draining;
                        // the session left Active without the owner driving
                        // it.
                        self.slot = Slot::Sharing {
                            ticket,
                            session,
                            route,
                        };
                        self.breach(None);
                        return Progress::Idle;
                    }
                    self.slot = Slot::Closing {
                        ticket,
                        drain,
                        session: Some(session),
                        route,
                        absent_teardown_confirmed: false,
                    };
                    self.pending_drain = Some(drain);
                    Progress::Closing
                } else {
                    self.breach(Some(drain));
                    Progress::Idle
                }
            }
            // pause/failsafe never produce Prepare from any state.
            Effect::Prepare(_) => {
                self.breach(None);
                Progress::Idle
            }
        }
    }

    /// Stage S1: allocate the engine id, then assemble. On any refusal the
    /// ticket reports `prepared(ticket, false)` and the resulting no-session
    /// drain completes in this same call. If the session is already
    /// `Assembled`, this dispatches to stage S2 instead.
    fn step_prepare(&mut self, ticket: Ticket, readiness: Readiness) -> Progress {
        if matches!(
            &self.slot,
            Slot::Preparing {
                stage: Stage::Assembled(_),
                ..
            }
        ) {
            return self.step_activate(ticket, readiness);
        }
        let Some(engine) = next_engine_id(&ENGINE_IDS) else {
            // Exhaustion refuses preparation and never wraps (§2); nothing
            // was acquired, so the drain confirms.
            self.fail_preparation_without_session(ticket, readiness, false);
            return Progress::DrainedConfirmed;
        };
        match self.factory.assemble(engine) {
            Ok(session) => {
                if let Slot::Preparing { stage, .. } = &mut self.slot {
                    *stage = Stage::Assembled(session);
                }
                Progress::SessionReady
            }
            Err(failure) => {
                let absent = !failure.teardown_confirmed;
                self.fail_preparation_without_session(ticket, readiness, absent);
                drain_progress(!absent)
            }
        }
    }

    /// Stage S2 (activate and report in one call) or S2' (not ready: no
    /// activation). Resolves M1: the route opens and the lifecycle reaches
    /// `Sharing` in a single owner step. ADR 0015 §2: the binding is
    /// captured by comparing `route_id()` immediately before and after
    /// `activate`, in this one call, and is never re-captured afterwards.
    fn step_activate(&mut self, ticket: Ticket, readiness: Readiness) -> Progress {
        let staged = if let Slot::Preparing { stage, .. } = &mut self.slot {
            std::mem::replace(stage, Stage::Unstarted)
        } else {
            self.breach(None);
            return Progress::Idle;
        };
        let mut session = match staged {
            Stage::Assembled(session) => session,
            Stage::Unstarted => {
                self.breach(None);
                return Progress::Idle;
            }
        };
        if !readiness.is_ready() {
            // S2': no activate, so this ticket opened no route.
            self.establish_fenced_drain(ticket, session, None, readiness);
            return Progress::FencedDrain;
        }
        // The rule is purely comparative; `before` is never assumed `None`
        // (that is what makes the stale-id case safe against a factory that
        // hands over a session which already opened and cleanly closed a
        // route, C33).
        let before = session.route_id();
        let result = session.activate();
        let after = session.route_id();
        let route = (after != before).then_some(after).flatten();
        match (result, route) {
            (Ok(SessionState::Active { .. }), Some(route)) => {
                if let Ok(Effect::None) = self.complete_prepared(ticket, true, readiness) {
                    self.slot = Slot::Sharing {
                        ticket,
                        session,
                        route: Some(route),
                    };
                    return Progress::Sharing;
                }
                // Successful, ready activation reports Effect::None; anything
                // else means the model drifted: park the session in the breach
                // pen and poison.
                self.slot = Slot::Sharing {
                    ticket,
                    session,
                    route: Some(route),
                };
                self.breach(None);
                Progress::Idle
            }
            (Ok(SessionState::Active { .. }), None) => {
                // `activate` returned `Ok` without opening a new route:
                // unreachable with the accepted route crate (A1). The session
                // is still `Active`, so `breach` revokes admission with
                // `begin_close(Fault)` before this call returns (the
                // `f953ec2` drift path). Poisoned, so any report under any
                // id confirms nothing; `prepared(t, true)` is never reported.
                self.slot = Slot::Sharing {
                    ticket,
                    session,
                    route: None,
                };
                self.breach(None);
                Progress::Idle
            }
            // GateContended leaves the session Ready; ActivationFailed and
            // NotReady retire it. A changed id (the rollback path) is this
            // attempt's route and binds; an unchanged id is stale — it
            // belongs to an earlier route and never certifies this attempt.
            // All report prepared(false) and let the drain find the
            // session's own state (§4). (`activate` returns `Ok(Active)` or
            // an error, so the fourth arm is unreachable defensive shape.)
            (Err(_) | Ok(_), route) => {
                self.establish_fenced_drain(ticket, session, route, readiness);
                Progress::FencedDrain
            }
        }
    }

    /// Reports `prepared(ticket, false)` and parks the still-owned session
    /// in a `Closing` slot for teardown on a following step. `route` is the
    /// §2 binding, carried in unchanged (ADR 0015 §3).
    fn establish_fenced_drain(
        &mut self,
        ticket: Ticket,
        session: Session<F>,
        route: Option<RouteId>,
        readiness: Readiness,
    ) {
        let Ok(Effect::Drain(drain)) = self.complete_prepared(ticket, false, readiness) else {
            // The model guarantees the final Drain for a reported
            // preparation; anything else is a breach.
            self.slot = Slot::Sharing {
                ticket,
                session,
                route,
            };
            self.breach(None);
            return;
        };
        self.slot = Slot::Closing {
            ticket,
            drain,
            session: Some(session),
            route,
            absent_teardown_confirmed: false,
        };
        self.pending_drain = Some(drain);
    }

    /// Reports `prepared(ticket, false)`, moves the model's drain into a
    /// no-session `Closing` and completes it in the same call: nothing was
    /// acquired. `absent` preserves the factory's unconfirmed teardown.
    fn fail_preparation_without_session(
        &mut self,
        ticket: Ticket,
        readiness: Readiness,
        absent: bool,
    ) {
        match self.complete_prepared(ticket, false, readiness) {
            Ok(Effect::Drain(drain)) => {
                self.slot = Slot::Closing {
                    ticket,
                    drain,
                    session: None,
                    route: None,
                    absent_teardown_confirmed: absent,
                };
                self.pending_drain = Some(drain);
                let _ = self.complete_drained(drain, !absent);
                self.finish_drain(!absent, FailedOutcome::PrepareUnconfirmed);
            }
            // The model guarantees the final Drain after a failed
            // preparation.
            _ => self.breach(None),
        }
    }

    /// A cancelled preparation reports `prepared(false)`; the model issues
    /// the final `Drain` regardless, and the slot becomes `Closing` with
    /// the staged session (or none — whose drain completes confirmed in
    /// this same call, C8).
    fn step_fenced_preparation(&mut self, ticket: Ticket, readiness: Readiness) -> Progress {
        let Slot::Preparing { stage, .. } = &mut self.slot else {
            self.breach(None);
            return Progress::Idle;
        };
        let staged = std::mem::replace(stage, Stage::Unstarted);
        let session = match staged {
            Stage::Unstarted => None,
            Stage::Assembled(session) => Some(session),
        };
        let Ok(Effect::Drain(drain)) = self.complete_prepared(ticket, false, readiness) else {
            // The model guarantees the final Drain after the fence.
            self.breach(None);
            if let Some(session) = session {
                self.breach_session = Some(session);
            }
            return Progress::Idle;
        };
        self.pending_drain = Some(drain);
        if session.is_none() {
            // Nothing was acquired: confirmed in this same call.
            self.slot = Slot::Closing {
                ticket,
                drain,
                session: None,
                route: None,
                absent_teardown_confirmed: false,
            };
            let _ = self.complete_drained(drain, true);
            self.finish_drain(true, FailedOutcome::PrepareUnconfirmed);
            Progress::DrainedConfirmed
        } else {
            // A fenced `Assembled` session never ran `activate`, so the
            // binding is `None` (ADR 0015 §3).
            self.slot = Slot::Closing {
                ticket,
                drain,
                session,
                route: None,
                absent_teardown_confirmed: false,
            };
            Progress::FencedDrain
        }
    }

    /// One service-and-pump of a sharing session. If the session left
    /// `Active` on its own (an H latch, a W fault), the lifecycle failsafes
    /// in the same call and the resulting drain binds to the close already
    /// under way (M4).
    fn step_sharing(&mut self, ticket: Ticket) -> Progress {
        let active = match &self.slot {
            Slot::Sharing { session, .. } => matches!(session.state(), SessionState::Active { .. }),
            _ => false,
        };
        if !active {
            // A Sharing slot whose session is not Active has left the
            // listed pairs.
            self.breach(None);
            return Progress::Idle;
        }
        let Slot::Sharing { session, .. } = &mut self.slot else {
            unreachable!("checked Sharing above");
        };
        self.factory.service(session);
        let after = session.pump();
        if matches!(after, SessionState::Active { .. }) {
            return Progress::Idle;
        }
        let effect = self.lifecycle.failsafe();
        let Effect::Drain(drain) = effect else {
            // The lifecycle was Sharing, so failsafe always drains;
            // anything else is a breach.
            self.breach(None);
            return Progress::Idle;
        };
        let Slot::Sharing { session, route, .. } = std::mem::replace(&mut self.slot, Slot::Empty)
        else {
            unreachable!("checked Sharing above");
        };
        // The spontaneous close uses the route the coordinator already
        // bound; the binding is carried in unchanged (ADR 0015 §3).
        self.slot = Slot::Closing {
            ticket,
            drain,
            session: Some(session),
            route,
            absent_teardown_confirmed: false,
        };
        self.pending_drain = Some(drain);
        Progress::Closing
    }

    /// One step of a closing slot: a service-and-pump (skipped while
    /// poisoned), or the teardown-and-report when the session is already
    /// `Ready` or `Retired`.
    fn step_closing(&mut self, poisoned: bool) -> Progress {
        let (drain, absent, state) = match &self.slot {
            Slot::Closing {
                drain,
                absent_teardown_confirmed,
                session,
                ..
            } => (
                *drain,
                *absent_teardown_confirmed,
                session.as_ref().map(KeyboardSession::state),
            ),
            _ => unreachable!("step_closing entered from Closing"),
        };
        match state {
            None => {
                // Nothing was acquired; the drain answers the preserved
                // confirmation.
                let confirmed = !absent && !self.poisoned;
                let _ = self.complete_drained(drain, confirmed);
                self.finish_drain(confirmed, FailedOutcome::PrepareUnconfirmed);
                drain_progress(confirmed)
            }
            Some(SessionState::Ready | SessionState::Retired(_)) => self.teardown_and_report(drain),
            Some(_) => {
                let Some(session) = (match &mut self.slot {
                    Slot::Closing { session, .. } => session.as_mut(),
                    _ => None,
                }) else {
                    unreachable!("checked a session above");
                };
                if !poisoned {
                    self.factory.service(session);
                }
                let after = session.pump();
                if let SessionState::Retired(reason) = after {
                    if fault_class_retire(reason) {
                        // The latch must be visible even under a user-pause
                        // close (§5); the effect is None because a drain is
                        // already pending.
                        let _ = self.lifecycle.failsafe();
                    }
                }
                Progress::DrainAdvanced
            }
        }
    }

    /// The teardown-and-report step (ADR 0015 §3). Steps 1–3 are the ADR
    /// 0013 behaviour: record the pre-teardown state first (M5), propagate
    /// a fault-class retirement to the lifecycle latch, then tear down (a
    /// gap poisons). Steps 4–7 adopt the bound route's ADR 0014 report:
    /// read it after teardown and before the session is dropped, latch on
    /// report-sourced safety facts, compute the §3 confirmation predicate,
    /// and fail closed — with poison and a latch — when a bound route's
    /// report is missing or mismatched.
    fn teardown_and_report(&mut self, drain: DrainTicket) -> Progress {
        let route = match &self.slot {
            Slot::Closing { route, .. } => *route,
            _ => None,
        };
        let Some(mut session) = (match &mut self.slot {
            Slot::Closing { session, .. } => session.take(),
            _ => None,
        }) else {
            unreachable!("teardown_and_report entered with a session");
        };
        // Steps 1–2: `pre` is `Ready` or `Retired(_)` (A8); a fault-class
        // retirement latches the lifecycle.
        let pre = session.state();
        if let SessionState::Retired(reason) = pre {
            if fault_class_retire(reason) {
                let _ = self.lifecycle.failsafe();
            }
        }
        // Step 3: teardown. `TeardownIncomplete(gap)` poisons, exactly as
        // today (ADR 0011 D14).
        let after = session.teardown();
        if !matches!(pre, SessionState::Ready | SessionState::Retired(_))
            || !matches!(
                after,
                SessionState::Stopped | SessionState::TeardownIncomplete(_)
            )
        {
            self.poisoned = true;
            let _ = self.lifecycle.failsafe();
        }
        if matches!(after, SessionState::TeardownIncomplete(_)) {
            self.poisoned = true;
        }
        // Step 4: consult the report after teardown and before the session
        // is dropped. Only a route the coordinator bound may be asked, and
        // only while the session still holds it as its latest route.
        let session_route = session.route_id();
        let report = match (route, session_route) {
            (Some(bound), Some(latest)) if bound == latest => session.close_report(bound),
            _ => None,
        };
        // Step 5: the report-sourced latch. This can only add a latch; an
        // absent field is never treated as proof that no safety event
        // happened (A6), and neither this nor step 2 clears or skips one.
        if let Some(report) = report {
            if report.hook_latch().is_some()
                || report.worker_fault().is_some()
                || report.observation_loss()
            {
                let _ = self.lifecycle.failsafe();
            }
        }
        // Step 6: the §3 success rule.
        let confirmed = !self.poisoned
            && matches!(after, SessionState::Stopped)
            && match route {
                Some(bound) => report.is_some_and(|rep| {
                    rep.route() == bound && rep.is_settled() && rep.software_cleanup_confirmed()
                }),
                None => matches!(pre, SessionState::Ready) && session_route.is_none(),
            };
        // A bound route whose report is missing or mismatched breaks the
        // ADR 0014 F-rules or this coordinator's own binding: poison and
        // latch before the failed drain is reported (§3 step 7). An
        // unconfirmed report that is present does not poison.
        if route.is_some() && report.is_none() {
            self.poisoned = true;
            let _ = self.lifecycle.failsafe();
        }
        // Step 7: drop the session (a retired session is never reopened,
        // re-activated or reused), then report. On a `false` result the
        // outcome is the gap if teardown was incomplete, otherwise the
        // recorded retirement, otherwise `CloseUnconfirmed`.
        drop(session);
        let outcome = if let SessionState::TeardownIncomplete(gap) = after {
            FailedOutcome::Teardown(gap)
        } else if let SessionState::Retired(reason) = pre {
            FailedOutcome::Retired(reason)
        } else {
            FailedOutcome::CloseUnconfirmed
        };
        let _ = self.complete_drained(drain, confirmed);
        self.finish_drain(confirmed, outcome);
        drain_progress(confirmed)
    }

    /// Completes the slot after a drain report: success empties the slot
    /// (I3), failure keeps the category outcome (B2).
    fn finish_drain(&mut self, confirmed: bool, failed_outcome: FailedOutcome) {
        let ticket = match &self.slot {
            Slot::Closing { ticket, .. } | Slot::Failed { ticket, .. } => *ticket,
            _ => return,
        };
        if confirmed {
            self.slot = Slot::Empty;
        } else {
            self.slot = Slot::Failed {
                ticket,
                outcome: failed_outcome,
            };
        }
    }

    /// The breach path (§4): poison without panicking. Any session is
    /// fault-closed, preserved while drain and cleanup advance through
    /// subsequent steps, and torn down only from `Ready`, `Retired` or
    /// `Unprepared`. `drained(_, false)` is reported where a pending
    /// attempt exists. Never bypass a held reservation, never invoke the
    /// factory again.
    fn breach(&mut self, pending: Option<DrainTicket>) {
        self.poisoned = true;
        // Latch first: the breach is safety-visible immediately.
        let effect = self.lifecycle.failsafe();
        let pending = pending.or(match effect {
            Effect::Drain(drain) => Some(drain),
            _ => None,
        });

        // Pull the slot apart into (ticket, session, route), keeping whole
        // any slot that already owns its own drain or outcome.
        let mut ticket: Option<Ticket> = None;
        let mut session: Option<Session<F>> = None;
        // A breach carries a `Sharing` slot's binding into the `Closing` it
        // builds (ADR 0015 §3); a `Preparing` slot never bound a route.
        let mut route: Option<RouteId> = None;
        let keep = match std::mem::replace(&mut self.slot, Slot::Empty) {
            Slot::Empty => None,
            kept @ (Slot::Failed { .. } | Slot::Closing { .. }) => Some(kept),
            Slot::Preparing {
                ticket: t, stage, ..
            } => {
                ticket = Some(t);
                session = match stage {
                    Stage::Unstarted => None,
                    Stage::Assembled(session) => Some(session),
                };
                None
            }
            Slot::Sharing {
                ticket: t,
                session: s,
                route: r,
            } => {
                ticket = Some(t);
                session = Some(s);
                route = r;
                None
            }
        };
        if let Some(kept) = keep {
            self.slot = kept;
            // A pending attempt against a kept failed slot is reported
            // false; a kept closing slot already owns its own attempt.
            if matches!(self.slot, Slot::Failed { .. }) {
                if let Some(drain) = pending {
                    let _ = self.complete_drained(drain, false);
                }
            }
            return;
        }

        // Fault-close an active extracted session. Reservations are never
        // bypassed: drain and cleanup advance through later steps.
        if let Some(session) = session.as_mut() {
            if matches!(session.state(), SessionState::Active { .. }) {
                let _ = session.begin_close(CloseCause::Fault);
            }
        }
        match (ticket, pending, session) {
            // A pending attempt bound to the slot's ticket: the session is
            // preserved under the closing machinery and reported false at
            // teardown.
            (Some(ticket), Some(drain), session) => {
                self.slot = Slot::Closing {
                    ticket,
                    drain,
                    session,
                    route,
                    absent_teardown_confirmed: false,
                };
                self.pending_drain = Some(drain);
            }
            // No pending attempt: preserve the session for unreported
            // stepwise teardown.
            (Some(_), None, session) => {
                self.breach_session = session;
            }
            // No session and no slot ticket (an empty slot breached against
            // a drain effect, C27): report the model's pending attempt
            // false directly; the model stays gated.
            (None, Some(drain), _) => {
                let _ = self.lifecycle.drained(drain, false);
            }
            (None, None, _) => {}
        }
    }

    /// One step while poisoned: no factory, no reports. Advance any
    /// preserved breach session and any closing slot toward teardown.
    fn breach_step(&mut self) -> Progress {
        if let Some(mut session) = self.breach_session.take() {
            match session.state() {
                SessionState::Active { .. } => {
                    let _ = session.begin_close(CloseCause::Fault);
                    self.breach_session = Some(session);
                }
                SessionState::Ready | SessionState::Retired(_) => {
                    // Dropped here: teardown only from Ready or Retired.
                    let _ = session.teardown();
                }
                _ => {
                    let _ = session.pump();
                    self.breach_session = Some(session);
                }
            }
        }
        if matches!(self.slot, Slot::Closing { .. }) {
            return self.step_closing(true);
        }
        Progress::Idle
    }

    /// Private completion path (§4): reports a preparation completion to
    /// the model after checking the completion's ticket against the slot.
    /// There is no public completion entry point, so no caller can report
    /// `prepared` for state it did not observe.
    ///
    /// # Errors
    /// Mirrors the model: `StaleCompletion` for a ticket the slot does not
    /// hold.
    fn complete_prepared(
        &mut self,
        ticket: Ticket,
        successful: bool,
        readiness: Readiness,
    ) -> Result<Effect, ModelRejected> {
        let held = matches!(&self.slot, Slot::Preparing { ticket: t, .. } if *t == ticket);
        if held {
            self.lifecycle.prepared(ticket, successful, readiness)
        } else {
            Err(ModelRejected::StaleCompletion)
        }
    }

    /// Private completion path (§4): reports a drain completion to the
    /// model after checking the completion's attempt against the slot. A
    /// rejected completion changes neither the lifecycle, the slot, the
    /// session, the gates nor the factory counters.
    ///
    /// # Errors
    /// `PreparationOutstanding` while preparation is still fenced, and
    /// `StaleCompletion` for any attempt the slot does not hold; both
    /// mirror the model's own rejections.
    fn complete_drained(
        &mut self,
        drain: DrainTicket,
        successful: bool,
    ) -> Result<Effect, ModelRejected> {
        if self.lifecycle.waiting_for_preparation() {
            return Err(ModelRejected::PreparationOutstanding);
        }
        let held = match &self.slot {
            Slot::Closing {
                drain: slot_drain, ..
            } => *slot_drain == drain,
            Slot::Failed { .. } => self.pending_drain == Some(drain),
            _ => false,
        };
        if held {
            let effective = successful && !self.poisoned;
            // §5a (ADR 0019): when the model accepts the completion and the
            // effective outcome is a confirmation, record the ticket of the
            // `Closing` slot that held the drain. Slot emptiness alone
            // cannot prove the model accepted it (H8). Nothing else sets
            // this, nothing in `Coordinator` reads it, and a rejected,
            // stale or poisoned completion sets no record.
            let closing_ticket = match &self.slot {
                Slot::Closing { ticket, .. } => Some(*ticket),
                _ => None,
            };
            let outcome = self.lifecycle.drained(drain, effective);
            if let Some(ticket) = closing_ticket {
                if outcome.is_ok() && effective {
                    self.confirmed_drain = Some(ticket);
                }
            }
            outcome
        } else {
            Err(ModelRejected::StaleCompletion)
        }
    }

    /// Takes the §5a (ADR 0019) confirmed-drain record, if the model
    /// accepted a confirmed drain for a `Closing` slot's ticket since the
    /// last take. Crate-private: only the configured owner's release
    /// predicate consumes it; there is no public completion or confirmation
    /// entry point.
    pub(crate) fn take_confirmed_drain(&mut self) -> Option<Ticket> {
        self.confirmed_drain.take()
    }
}

impl<F: SessionFactory> fmt::Debug for Coordinator<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Coordinator")
            .field("phase", &self.lifecycle.phase())
            .field("latched", &self.lifecycle.is_latched())
            .field("cleanup_failed", &self.lifecycle.cleanup_failed())
            .field(
                "waiting_for_preparation",
                &self.lifecycle.waiting_for_preparation(),
            )
            .field("slot", &self.slot)
            .field("poisoned", &self.poisoned)
            .field("breach_session", &self.breach_session.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<F: SessionFactory> Coordinator<F> {
    /// Test-only accessor to the live session (§6): the simulated rig feeds
    /// keyboard events through the session's `DirectHookSide::on_keyboard`
    /// and observes state through it. There is no production event feed.
    pub(crate) fn live_session(&mut self) -> Option<&mut Session<F>> {
        self.live_session_mut()
    }
}

#[cfg(test)]
mod tests;
