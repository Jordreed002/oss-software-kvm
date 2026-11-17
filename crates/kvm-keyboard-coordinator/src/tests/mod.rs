//! The `cfg(test)` rig (ADR 0013 §6): the sealed simulated factory, its
//! side wrappers, the invariant checker and the operation wrappers that
//! assert I1–I6 after every public call. Nothing here installs a hook,
//! calls Win32, enables `native-injection` or `test-support`, spawns a
//! coordinator thread or touches `kvm-agent`.

mod configured;
mod evidence;
mod matrix;
mod sequences;
mod stored;

use std::sync::atomic::AtomicU64;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};

use kvm_agent_model::{Lifecycle, Phase, Prerequisite, Readiness, Ticket};
use kvm_committed_config::{
    Base, ConfigDraft, ConfigOwner, Finished, InventoryGeneration, PendingCommit, Rejected,
    WriteReport,
};
use kvm_layout::{DisplayId, DisplayKey, Edge, HostId, Rect};

use crate::configured::{ConfiguredCoordinator, ConfiguredRejection, HeldProbe, LeaseView};
use kvm_keyboard_route::{
    CloseCause, CloseReport, DirectHookSide, DirectWorkerSide, Epoch, EventSlot, FakeClock,
    FakeSink, Gate, HookSide, HookSignals, InputEngine, JoinStatus, KeyboardSession, MaxEventAge,
    PeerId, RawKeyboard, Reservation, RouteId, SessionConfig, SessionState, SideError,
    StdPublisher, Verdict, WorkerSide, WorkerSignals, EVENT_CHANNEL_CAPACITY,
};

use crate::{
    Coordinator, FactoryCause, FactoryFailure, Progress, Rejection, SessionFactory, Slot, Stage,
};

// ---------------------------------------------------------------------------
// Constants (mirroring kvm-keyboard-route's sim rig where applicable).
// ---------------------------------------------------------------------------

/// Both fake clocks start here; messages are stamped at this reading.
const NOW: u64 = 1_000_000_000;
/// Ten-millisecond maximum event age on the fake clock.
const MAX_AGE: u64 = 10_000_000;
/// The default drain budget from `SessionConfig`, in nanoseconds.
pub(super) const DRAIN_BUDGET: u64 = 250_000_000;

/// A FIXTURE ONLY (§7): confirms every readiness fact with no verifier
/// behind it. No production source of confirmed readiness exists, so no
/// production `resume` can succeed.
pub(super) const TEST_READINESS_FIXTURE: Readiness = Readiness {
    configuration: Prerequisite::Confirmed,
    permissions: Prerequisite::Confirmed,
    authenticated_peer: Prerequisite::Confirmed,
    topology: Prerequisite::Confirmed,
};

// Audited Set-1 scan codes (kvm-keymap rows).
pub(super) const SCAN_Q: u32 = 0x10;
pub(super) const SCAN_LCTRL: u32 = 0x1D;
pub(super) const SCAN_RCTRL: u32 = 0x1D; // with E0
pub(super) const SCAN_LALT: u32 = 0x38;
pub(super) const SCAN_RALT: u32 = 0x38; // with E0
pub(super) const SCAN_LSHIFT: u32 = 0x2A;
pub(super) const SCAN_RSHIFT: u32 = 0x36;
pub(super) const SCAN_F12: u32 = 0x58;

// ---------------------------------------------------------------------------
// The simulated factory and its side wrappers.
// ---------------------------------------------------------------------------

/// Flaw selector for the next assembled session. Categories mirror the
/// ADR §6 test variants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FactoryFlaw {
    /// Healthy.
    None,
    /// The route gate is pre-opened, so `activate` sees `NotReady` and the
    /// session retires `GateRejected` (C12).
    PreopenedRoute,
    /// The wrapped worker side refuses `Activate`, so activation rolls back
    /// and the session retires `ActivateFailed` (C12).
    RefuseActivate,
    /// The hook's event-channel receiver is disconnected, so the hook
    /// warmup publication fails (C13).
    HookWarmup,
    /// The wrapped worker side refuses `Warmup` (C13).
    WorkerWarmup,
    /// The hook side is wired over a different route gate (C13).
    Miswired,
    /// The factory fails without a confirmable teardown, standing in for a
    /// future threaded factory whose stop ignores join results (C13).
    UnconfirmedTeardown,
    /// The wrapped hook side misses its join deadline at teardown (C20).
    HangHookJoin,
    /// Inside `assemble`, the fresh session activates, closes `Normal`,
    /// settles to `Ready`, and then the route gate is pre-opened: the
    /// coordinator receives a session that already opened and cleanly
    /// closed a route, whose stale `RouteId` a naive capture would trust
    /// (C33, C34; ADR 0015 §5).
    ReusedCleanRoute,
    /// The wrapped worker side refuses `WorkerCommand::Cleanup`, so the
    /// cleanup dispatch is unacknowledged (C39).
    RefuseCleanup,
    /// The wrapped worker side reserves on the cleanup gate under the
    /// cleanup epoch before forwarding `Cleanup`, and keeps the
    /// `Reservation` in a slot shared with the factory, so the cleanup
    /// gate can never drain under its deadline (C41).
    HoldCleanupGuard,
}

/// The hook transport: a direct side plus scripted flaws.
pub(super) struct SimHookSide {
    pub(super) inner: DirectHookSide<StdPublisher, FakeClock>,
    hang_join: bool,
}

impl HookSide for SimHookSide {
    fn send(
        &mut self,
        command: kvm_keyboard_route::HookCommand,
    ) -> Result<kvm_keyboard_route::HookAck, SideError> {
        self.inner.send(command)
    }

    fn signals(&self) -> kvm_keyboard_route::HookSignalsSnapshot {
        self.inner.signals()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.inner.route_gate()
    }

    fn join(&mut self) -> JoinStatus {
        if self.hang_join {
            JoinStatus::Timeout
        } else {
            JoinStatus::Done
        }
    }
}

/// The worker transport: a direct side plus scripted flaws.
pub(super) struct SimWorkerSide {
    pub(super) inner: DirectWorkerSide<FakeSink, FakeClock>,
    refuse_activate: bool,
    refuse_warmup: bool,
    refuse_cleanup: bool,
    /// Set for [`FactoryFlaw::HoldCleanupGuard`]: where the wrapper parks
    /// the cleanup reservation it takes before forwarding `Cleanup`. The
    /// slot is shared with the factory, so the guard outlives the session
    /// and a test can drop it later.
    guard_slot: Option<Arc<Mutex<Option<Reservation>>>>,
}

impl WorkerSide for SimWorkerSide {
    fn send(
        &mut self,
        command: kvm_keyboard_route::WorkerCommand,
    ) -> Result<kvm_keyboard_route::WorkerAck, SideError> {
        if self.refuse_cleanup && matches!(command, kvm_keyboard_route::WorkerCommand::Cleanup(_)) {
            return Err(SideError::Closed);
        }
        if let (Some(slot), kvm_keyboard_route::WorkerCommand::Cleanup(epoch)) =
            (&self.guard_slot, command)
        {
            // Reserve before forwarding and keep the reservation: the
            // cleanup gate can then never drain under its deadline. The
            // cleanup epoch is open at dispatch (the owner opens it before
            // `send_cleanup`).
            let gate = self.inner.cleanup_gate();
            let guard = gate.reserve(epoch).expect("cleanup epoch open at dispatch");
            slot.lock().expect("uncontended guard slot").replace(guard);
        }
        if (self.refuse_activate
            && matches!(command, kvm_keyboard_route::WorkerCommand::Activate { .. }))
            || (self.refuse_warmup && matches!(command, kvm_keyboard_route::WorkerCommand::Warmup))
        {
            return Err(SideError::Closed);
        }
        self.inner.send(command)
    }

    fn signals(&self) -> kvm_keyboard_route::WorkerSignalsSnapshot {
        self.inner.signals()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.inner.route_gate()
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        self.inner.cleanup_gate()
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

/// The direct-sided simulated session.
pub(super) type SimSession = KeyboardSession<SimHookSide, SimWorkerSide, FakeClock>;

/// The coordinator under test.
pub(super) type TestCoordinator = Coordinator<SimulatedFactory>;

/// The sole `SessionFactory` implementor: fresh gates, a `HookCore` over a
/// `StdPublisher` on `sync_channel(EVENT_CHANNEL_CAPACITY)`, a `WorkerCore`
/// over a fresh `InputEngine` and a scripted `FakeSink`, direct sides and
/// one shared `FakeClock`. `park: None` throughout (M9).
pub(super) struct SimulatedFactory {
    /// The one shared clock, cloned into every core and session.
    pub(super) clock: FakeClock,
    /// How many sessions this factory assembled.
    pub(super) assembles: u32,
    /// The raw engine id of the latest assembly.
    pub(super) last_engine: Option<u64>,
    /// The latest route gate (kept for freshness checks).
    pub(super) route_gate: Option<Arc<Gate>>,
    /// The latest cleanup gate.
    pub(super) cleanup_gate: Option<Arc<Gate>>,
    /// The latest sink journal.
    pub(super) journal: Option<Arc<kvm_keyboard_route::SinkJournal>>,
    /// The sink script for the next assembly.
    pub(super) script: Vec<Result<(), kvm_keyboard_route::SinkError>>,
    /// The flaw applied to the next assembly.
    pub(super) flaw: FactoryFlaw,
    /// For [`FactoryFlaw::HoldCleanupGuard`]: the slot holding the wrapper's
    /// kept cleanup reservation, so a test can drop the guard after the
    /// drain completes (C41).
    pub(super) guard_slot: Option<Arc<Mutex<Option<Reservation>>>>,
}

pub(super) fn simulated_factory() -> SimulatedFactory {
    SimulatedFactory {
        clock: FakeClock::new(NOW),
        assembles: 0,
        last_engine: None,
        route_gate: None,
        cleanup_gate: None,
        journal: None,
        script: Vec::new(),
        flaw: FactoryFlaw::None,
        guard_slot: None,
    }
}

impl crate::private::Sealed for SimulatedFactory {}

impl SessionFactory for SimulatedFactory {
    type Hook = SimHookSide;
    type Worker = SimWorkerSide;
    type Clock = FakeClock;

    fn assemble(
        &mut self,
        engine: kvm_keyboard_route::InstanceId,
    ) -> Result<SimSession, FactoryFailure> {
        self.assembles += 1;
        self.last_engine = Some(engine.raw());
        if self.flaw == FactoryFlaw::UnconfirmedTeardown {
            return Err(FactoryFailure {
                cause: FactoryCause::WorkerWarmup,
                teardown_confirmed: false,
            });
        }
        let confirmed = FactoryFailure {
            teardown_confirmed: true,
            cause: FactoryCause::GateConstruction,
        };
        let route = Gate::new().map_err(|_| confirmed)?;
        let cleanup = Gate::new().map_err(|_| confirmed)?;
        self.route_gate = Some(Arc::clone(&route));
        self.cleanup_gate = Some(Arc::clone(&cleanup));
        let (sender, receiver) = sync_channel::<EventSlot>(EVENT_CHANNEL_CAPACITY);
        // For the hook-warmup flaw the warmup publication must fail into a
        // dead channel, so the real receiver is dropped here and the worker
        // side receives an orphaned one.
        let worker_receiver = if self.flaw == FactoryFlaw::HookWarmup {
            drop(receiver);
            let (dead_sender, dead_receiver) = sync_channel::<EventSlot>(1);
            drop(dead_sender);
            dead_receiver
        } else {
            receiver
        };
        let (sink, journal) = FakeSink::with_journal(&self.script);
        self.journal = Some(Arc::clone(&journal));
        let hook_route = if self.flaw == FactoryFlaw::Miswired {
            Gate::new().map_err(|_| confirmed)?
        } else {
            Arc::clone(&route)
        };
        let engine_core = InputEngine::<{ EVENT_QUEUE_CAPACITY }>::new(
            engine,
            PeerId::new(1).expect("loopback peer constant"),
            MaxEventAge::from_nanos(MAX_AGE).expect("nonzero age"),
        );
        let hook_core = kvm_keyboard_route::HookCore::new(
            hook_route,
            StdPublisher::new(sender),
            Arc::new(HookSignals::new()),
            self.clock.clone(),
        );
        let worker_core = kvm_keyboard_route::WorkerCore::new(
            engine_core,
            sink,
            Arc::clone(&route),
            Arc::clone(&cleanup),
            Arc::new(WorkerSignals::new()),
            self.clock.clone(),
            CLEANUP_BUDGET,
        );
        // The HoldCleanupGuard wrapper's kept-reservation slot, shared with
        // the factory so the guard outlives the session.
        self.guard_slot = None;
        let worker_guard_slot = if self.flaw == FactoryFlaw::HoldCleanupGuard {
            let slot = Arc::new(Mutex::new(None));
            self.guard_slot = Some(Arc::clone(&slot));
            Some(slot)
        } else {
            None
        };
        let session = KeyboardSession::assemble(
            sim_config(),
            self.clock.clone(),
            SimHookSide {
                inner: DirectHookSide::new(hook_core),
                hang_join: self.flaw == FactoryFlaw::HangHookJoin,
            },
            SimWorkerSide {
                inner: DirectWorkerSide::new(worker_core, worker_receiver),
                refuse_activate: self.flaw == FactoryFlaw::RefuseActivate,
                refuse_warmup: self.flaw == FactoryFlaw::WorkerWarmup,
                refuse_cleanup: self.flaw == FactoryFlaw::RefuseCleanup,
                guard_slot: worker_guard_slot,
            },
        );
        match session {
            Ok(mut session) => {
                if self.flaw == FactoryFlaw::ReusedCleanRoute {
                    // The session opens and cleanly closes one route before
                    // handover, then the route gate is pre-opened: the
                    // coordinator's S2 then fails before opening any route
                    // while `route_id()` still holds the stale id.
                    let _ = session.activate().expect("flawed session activates");
                    let _ = session
                        .begin_close(CloseCause::Normal)
                        .expect("flawed session closes");
                    let settled = session.settle(8);
                    assert!(
                        matches!(settled, SessionState::Ready),
                        "the in-factory close must settle to Ready, got {settled:?}"
                    );
                    let _ = route.open().expect("pre-open the reused route gate");
                }
                if self.flaw == FactoryFlaw::PreopenedRoute {
                    let _ = route.open().expect("fresh gate opens for the flaw");
                }
                Ok(session)
            }
            Err(error) => Err(FactoryFailure {
                cause: FactoryCause::from(error),
                teardown_confirmed: true,
            }),
        }
    }

    fn service(&mut self, session: &mut SimSession) {
        // M8: move event-channel messages before every pump.
        let _ = session
            .worker_side()
            .inner
            .pump_events(EVENT_CHANNEL_CAPACITY);
    }
}

/// The worker's engine queue capacity (kvm-keyboard-route's constant).
const EVENT_QUEUE_CAPACITY: usize = kvm_keyboard_route::ENGINE_QUEUE_CAPACITY;

/// The cleanup pass budget on the fake timeline.
const CLEANUP_BUDGET: u64 = 250_000_000;

/// Simulation config: `park: None` so no path ever sleeps (M9).
pub(super) fn sim_config() -> SessionConfig {
    SessionConfig {
        park: None,
        ..SessionConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Raw keyboard helpers.
// ---------------------------------------------------------------------------

pub(super) fn down(scan: u32) -> RawKeyboard {
    RawKeyboard {
        scan,
        vk: 0,
        flags: 0,
        extra_info: 0,
    }
}

pub(super) fn up(scan: u32) -> RawKeyboard {
    RawKeyboard {
        scan,
        vk: 0,
        flags: kvm_keyboard_route::LLKHF_UP,
        extra_info: 0,
    }
}

pub(super) fn e0_down(scan: u32) -> RawKeyboard {
    RawKeyboard {
        scan,
        vk: 0,
        flags: kvm_keyboard_route::LLKHF_EXTENDED,
        extra_info: 0,
    }
}

pub(super) fn e0_up(scan: u32) -> RawKeyboard {
    RawKeyboard {
        scan,
        vk: 0,
        flags: kvm_keyboard_route::LLKHF_EXTENDED | kvm_keyboard_route::LLKHF_UP,
        extra_info: 0,
    }
}

// ---------------------------------------------------------------------------
// Coordinator helpers and observation.
// ---------------------------------------------------------------------------

pub(super) fn new_coordinator(instance: u128) -> TestCoordinator {
    Coordinator::new(instance, simulated_factory())
}

/// The lifecycle clone, for before/after equality checks.
pub(super) fn lifecycle_of(c: &TestCoordinator) -> Lifecycle {
    c.lifecycle.clone()
}

/// The current phase.
pub(super) fn phase_of(c: &TestCoordinator) -> Phase {
    c.lifecycle.phase()
}

/// The live session state, if any session exists.
pub(super) fn session_state_of(c: &TestCoordinator) -> Option<SessionState> {
    let slot_state = match &c.slot {
        Slot::Preparing {
            stage: Stage::Assembled(session),
            ..
        }
        | Slot::Sharing { session, .. }
        | Slot::Closing {
            session: Some(session),
            ..
        } => Some(session.state()),
        _ => None,
    };
    slot_state.or_else(|| c.breach_session.as_ref().map(KeyboardSession::state))
}

/// The session slot's variant name (redacted).
pub(super) fn slot_kind(c: &TestCoordinator) -> &'static str {
    match &c.slot {
        Slot::Empty => "empty",
        Slot::Preparing { cancelled, .. } => {
            if *cancelled {
                "preparing-cancelled"
            } else {
                "preparing"
            }
        }
        Slot::Sharing { .. } => "sharing",
        Slot::Closing { .. } => "closing",
        Slot::Failed { .. } => "failed",
    }
}

/// The route gate of the latest assembly.
pub(super) fn route_gate(c: &TestCoordinator) -> Arc<Gate> {
    Arc::clone(c.factory.route_gate.as_ref().expect("a gate exists"))
}

/// The sink journal of the latest assembly.
pub(super) fn journal(c: &TestCoordinator) -> Arc<kvm_keyboard_route::SinkJournal> {
    Arc::clone(c.factory.journal.as_ref().expect("a journal exists"))
}

/// The shared fake clock.
pub(super) fn clock_of(c: &TestCoordinator) -> FakeClock {
    c.factory.clock.clone()
}

/// The active gate epoch while Sharing.
pub(super) fn active_epoch(c: &TestCoordinator) -> Epoch {
    match session_state_of(c) {
        Some(SessionState::Active { gate }) => gate,
        other => panic!("expected Active, got {other:?}"),
    }
}

/// The slot's route binding (ADR 0015 §1), if the slot carries one.
/// Test-only view of the private field; the coordinator never exposes it.
pub(super) fn bound_route_of(c: &TestCoordinator) -> Option<RouteId> {
    match &c.slot {
        Slot::Sharing { route, .. } | Slot::Closing { route, .. } => *route,
        _ => None,
    }
}

/// The live session's `route_id()` (ADR 0015 §2's `before`/`after`
/// readings), if a session exists.
pub(super) fn route_id_of(c: &mut TestCoordinator) -> Option<RouteId> {
    c.live_session().and_then(|session| session.route_id())
}

/// The bound route's close report read through the live session, if the
/// slot holds a session and a binding that still matches its latest route.
pub(super) fn live_close_report(c: &mut TestCoordinator) -> Option<CloseReport> {
    let bound = bound_route_of(c)?;
    let session = c.live_session()?;
    match session.route_id() {
        Some(latest) if latest == bound => session.close_report(bound),
        _ => None,
    }
}

/// Drives a closing slot to completion with raw `step` calls, for rows
/// whose forced drift breaks I7/I8 until the slot leaves `Closing`
/// (ADR 0015 §5); the invariants are checked once it has.
pub(super) fn raw_drain_to_completion(c: &mut TestCoordinator) -> Progress {
    for _ in 0..16 {
        let progress = c.step(TEST_READINESS_FIXTURE);
        if matches!(
            progress,
            Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
        ) {
            check_invariants(c);
            return progress;
        }
    }
    panic!("raw drain did not complete in 16 steps");
}

/// Drops a held cleanup guard (`FactoryFlaw::HoldCleanupGuard`) after the
/// drain completed; C41 asserts this changes nothing.
pub(super) fn drop_cleanup_guard(c: &TestCoordinator) {
    let slot = c
        .factory
        .guard_slot
        .as_ref()
        .expect("a guard slot exists for HoldCleanupGuard");
    slot.lock().expect("uncontended guard slot").take();
}

/// Feeds one simulated raw keyboard event through the live session's
/// `DirectHookSide::on_keyboard` (the §6 cfg(test) path).
pub(super) fn feed(c: &mut TestCoordinator, raw: RawKeyboard) -> Verdict {
    let Some(session) = c.live_session() else {
        panic!("feed needs a live session");
    };
    let verdict = session.hook_side().inner.on_keyboard(raw);
    check_invariants(c);
    verdict
}

// ---------------------------------------------------------------------------
// The invariant checker (I1–I6) and the operation wrappers.
// ---------------------------------------------------------------------------

pub(super) fn check_invariants(c: &TestCoordinator) {
    let phase = c.lifecycle.phase();
    // I1: permits_admission => Sharing slot and Active session.
    if c.lifecycle.permits_admission() {
        assert!(
            matches!(c.slot, Slot::Sharing { .. }),
            "I1: permits_admission with slot {}",
            slot_kind(c)
        );
        assert!(
            matches!(session_state_of(c), Some(SessionState::Active { .. })),
            "I1: permits_admission without an Active session"
        );
    }
    // I2: an Active session implies Sharing; Preparing never coexists with
    // an open route.
    if matches!(session_state_of(c), Some(SessionState::Active { .. })) {
        assert_eq!(phase, Phase::Sharing, "I2: Active session under {phase:?}");
        assert!(
            matches!(c.slot, Slot::Sharing { .. }),
            "I2: Active session in slot {}",
            slot_kind(c)
        );
    }
    if phase == Phase::Preparing {
        assert!(
            !matches!(session_state_of(c), Some(SessionState::Active { .. })),
            "I2: Preparing lifecycle with an open route"
        );
    }
    // I3: Paused/SafetyLatched => Empty slot. The poison path's one
    // documented exception is the breach pen, which preserves a session for
    // bounded stepwise teardown while the lifecycle is already latched
    // (§4); outside poisoning, no session may exist either.
    if matches!(phase, Phase::Paused | Phase::SafetyLatched) {
        assert!(
            matches!(c.slot, Slot::Empty),
            "I3: {phase:?} with slot {}",
            slot_kind(c)
        );
        if !c.poisoned {
            assert!(c.breach_session.is_none(), "I3: {phase:?} with a session");
        }
    }
    // I4: at most one session exists at all.
    let slot_sessions = usize::from(matches!(
        &c.slot,
        Slot::Sharing { .. }
            | Slot::Preparing {
                stage: Stage::Assembled(_),
                ..
            }
            | Slot::Closing {
                session: Some(_),
                ..
            }
    ));
    let breach_sessions = usize::from(c.breach_session.is_some());
    assert!(
        slot_sessions + breach_sessions <= 1,
        "I4: {slot_sessions} slot sessions + {breach_sessions} breach sessions"
    );
    // I5: a Closing slot carries the pending attempt, so preparation cannot
    // still be outstanding.
    if let Slot::Closing { drain, .. } = &c.slot {
        assert!(
            !c.lifecycle.waiting_for_preparation(),
            "I5: Closing slot while preparation is outstanding"
        );
        assert_eq!(c.pending_drain, Some(*drain), "I5: slot attempt mismatch");
        assert!(
            c.lifecycle.clone().drained(*drain, false).is_ok(),
            "I5: model rejects slot attempt"
        );
    }
    // I6: once poisoned, the factory count never moves again; the wrappers
    // assert this around every call.
    // I7: a non-poisoned Sharing slot holds the route its activation
    // opened, and the session still names it (ADR 0015 §1). Forced-drift
    // rows that break this deliberately call the raw method and check again
    // once the slot has left Sharing.
    if let Slot::Sharing { session, route, .. } = &c.slot {
        if !c.poisoned {
            let bound = route.expect("I7: a non-poisoned Sharing slot has a bound route");
            assert_eq!(
                session.route_id(),
                Some(bound),
                "I7: the session's route diverged from the binding"
            );
        }
    }
    // I8: a Closing slot with a session and a bound route keeps them equal.
    if let Slot::Closing {
        session: Some(session),
        route: Some(bound),
        ..
    } = &c.slot
    {
        assert_eq!(
            session.route_id(),
            Some(*bound),
            "I8: the closing session's route diverged from the binding"
        );
    }
}

/// Wraps `resume`: the factory is never invoked; I1–I6 hold after.
pub(super) fn call_resume(
    c: &mut TestCoordinator,
    readiness: Readiness,
) -> Result<Progress, Rejection> {
    let before = c.factory.assembles;
    let out = c.resume(readiness);
    assert_eq!(c.factory.assembles, before, "resume must not assemble");
    check_invariants(c);
    out
}

/// Wraps `step`: at most one assembly, only from an unfenced `Unstarted`
/// slot, never after poisoning; I1–I6 hold after.
pub(super) fn call_step(c: &mut TestCoordinator, readiness: Readiness) -> Progress {
    let before = c.factory.assembles;
    let was_poisoned = c.poisoned;
    let may_assemble = matches!(
        &c.slot,
        Slot::Preparing {
            stage: Stage::Unstarted,
            cancelled: false,
            ..
        }
    );
    let out = c.step(readiness);
    assert!(
        c.factory.assembles <= before + 1,
        "step assembled more than once"
    );
    if c.factory.assembles > before {
        assert!(
            may_assemble && !was_poisoned,
            "factory invoked outside S1 (poisoned: {was_poisoned})"
        );
    }
    check_invariants(c);
    out
}

/// Wraps `pause`: the factory is never invoked; I1–I6 hold after.
pub(super) fn call_pause(c: &mut TestCoordinator) -> Progress {
    let before = c.factory.assembles;
    let out = c.pause();
    assert_eq!(c.factory.assembles, before, "pause must not assemble");
    check_invariants(c);
    out
}

/// Wraps `failsafe`: the factory is never invoked; I1–I6 hold after.
pub(super) fn call_failsafe(c: &mut TestCoordinator) -> Progress {
    let before = c.factory.assembles;
    let out = c.failsafe();
    assert_eq!(c.factory.assembles, before, "failsafe must not assemble");
    check_invariants(c);
    out
}

/// Wraps `retry_cleanup`: the factory is never invoked; I1–I6 hold after.
pub(super) fn call_retry(c: &mut TestCoordinator) -> Result<Progress, Rejection> {
    let before = c.factory.assembles;
    let out = c.retry_cleanup();
    assert_eq!(c.factory.assembles, before, "retry must not assemble");
    check_invariants(c);
    out
}

/// Wraps `record_observation_loss`: the factory is never invoked; I1–I6
/// hold after.
pub(super) fn call_observation_loss(c: &mut TestCoordinator) -> Progress {
    let before = c.factory.assembles;
    let out = c.record_observation_loss();
    assert_eq!(c.factory.assembles, before);
    check_invariants(c);
    out
}

/// Drives a fresh coordinator to `Sharing` (C4's happy path).
pub(super) fn sharing_coordinator(instance: u128) -> TestCoordinator {
    let mut c = new_coordinator(instance);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    c
}

/// Runs a closing slot to completion and returns the final `Progress`.
pub(super) fn drain_to_completion(c: &mut TestCoordinator) -> Progress {
    drain_to_completion_observed(c).0
}

/// Runs a closing slot to completion, returning the final `Progress` and
/// the last pre-teardown state observed (the reason is recorded before
/// teardown, M5, and the session state is `Stopped` afterwards).
pub(super) fn drain_to_completion_observed(c: &mut TestCoordinator) -> (Progress, SessionState) {
    let mut last = SessionState::Unprepared;
    for _ in 0..16 {
        if let Some(state) = session_state_of(c) {
            last = state;
        }
        let progress = call_step(c, TEST_READINESS_FIXTURE);
        if matches!(
            progress,
            Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
        ) {
            return (progress, last);
        }
    }
    panic!("drain did not complete in 16 steps");
}

/// The engine-id allocator is exercised directly for its exhaustion edge.
pub(super) fn exhausted_counter_refuses() {
    let counter = AtomicU64::new(u64::MAX);
    assert!(crate::next_engine_id(&counter).is_none());
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), u64::MAX);
}

// ---------------------------------------------------------------------------
// The configured rig (ADR 0019 §7): the J-checker, the no-mutation
// comparison, the operation wrappers that assert I1–I8 and J1–J8 after every
// public call, and the layout-staging helpers. Simulated layouts are staged
// through `kvm-layout`'s public API; scripted `WriteReport`s stand in for
// storage. No file, IPC, thread, process, clock read, sleep, native feature
// or `kvm-agent` access happens here.
// ---------------------------------------------------------------------------

/// The configured coordinator under test, at the default `kvm-layout`
/// capacities.
pub(super) type TestConfigured = ConfiguredCoordinator<
    SimulatedFactory,
    { kvm_layout::DEFAULT_DISPLAY_CAPACITY },
    { kvm_layout::DEFAULT_LINK_CAPACITY },
>;

/// The config owner type the rig stages drafts against.
pub(super) type TestOwner =
    ConfigOwner<{ kvm_layout::DEFAULT_DISPLAY_CAPACITY }, { kvm_layout::DEFAULT_LINK_CAPACITY }>;

/// The draft shape the rig stages.
pub(super) type TestDraft =
    ConfigDraft<{ kvm_layout::DEFAULT_DISPLAY_CAPACITY }, { kvm_layout::DEFAULT_LINK_CAPACITY }>;

/// A raw `kvm-layout` draft at the rig's capacities (for restored layouts).
pub(super) type TestRawDraft = kvm_layout::LayoutDraft<
    { kvm_layout::DEFAULT_DISPLAY_CAPACITY },
    { kvm_layout::DEFAULT_LINK_CAPACITY },
>;

/// A generation from a nonzero value.
pub(super) fn generation(value: u64) -> InventoryGeneration {
    InventoryGeneration::new(value).expect("nonzero generation")
}

/// The west display key of a staged two-display layout.
pub(super) fn west_key() -> DisplayKey {
    DisplayKey::new(
        HostId::new(0x11).expect("nonzero host"),
        DisplayId::new(1).expect("nonzero display"),
    )
}

/// The east display key of a staged two-display layout.
pub(super) fn east_key() -> DisplayKey {
    DisplayKey::new(
        HostId::new(0x22).expect("nonzero host"),
        DisplayId::new(2).expect("nonzero display"),
    )
}

/// A full public view of one layout: every display rectangle by getter and
/// every committed edge link, so two layouts compare display by display and
/// edge by edge (§6 J8).
pub(super) type LayoutSignature = Vec<(DisplayKey, [f64; 4], Vec<(Edge, DisplayKey, Edge)>)>;

/// The public signature of a layout.
pub(super) fn layout_signature<const D: usize, const L: usize>(
    layout: &kvm_layout::Layout<D, L>,
) -> LayoutSignature {
    let mut signature = Vec::new();
    for (key, rect) in layout.displays() {
        let mut links = Vec::new();
        for edge in Edge::ALL {
            if let Some(target) = layout.edge_link(key, edge) {
                links.push((edge, target.destination, target.destination_edge));
            }
        }
        signature.push((
            key,
            [rect.x(), rect.y(), rect.width(), rect.height()],
            links,
        ));
    }
    signature
}

/// The public signature of the standard staged two-display layout at
/// `origin_x`, for "the layout equals the staged one" comparisons: the same
/// display-by-display and edge-by-edge view `layout_signature` produces.
/// (`ConfigDraft` exposes no link enumeration, so the staged links are the
/// known reciprocal pair `stage_draft` adds.)
pub(super) fn staged_signature(origin_x: f64) -> LayoutSignature {
    vec![
        (
            west_key(),
            [origin_x, 0.0, 1920.0, 1080.0],
            vec![(Edge::Right, east_key(), Edge::Left)],
        ),
        (
            east_key(),
            [origin_x + 1920.0, 0.0, 1920.0, 1080.0],
            vec![(Edge::Left, west_key(), Edge::Right)],
        ),
    ]
}

/// Stages the standard two-display reciprocal-link draft, with the west
/// origin shifted by `origin_x` so different commits hold different maps.
pub(super) fn stage_draft(
    owner: &TestOwner,
    base: Base,
    inventory: InventoryGeneration,
    origin_x: f64,
) -> TestDraft {
    let mut draft = owner
        .begin_draft(base, inventory)
        .expect("the draft begins");
    let west = west_key();
    let east = east_key();
    draft
        .add_display(
            west,
            Rect::new(origin_x, 0.0, 1920.0, 1080.0).expect("finite rect"),
        )
        .expect("west display");
    draft
        .add_display(
            east,
            Rect::new(origin_x + 1920.0, 0.0, 1920.0, 1080.0).expect("finite rect"),
        )
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east link");
    draft
}

/// A fresh configured coordinator.
pub(super) fn new_configured(instance: u128) -> TestConfigured {
    ConfiguredCoordinator::new(instance, simulated_factory())
}

/// A fresh configured coordinator around a caller-built factory.
pub(super) fn configured_with(instance: u128, factory: SimulatedFactory) -> TestConfigured {
    ConfiguredCoordinator::new(instance, factory)
}

/// The ticket the coordinator's slot holds, if any.
pub(super) fn configured_slot_ticket(cc: &TestConfigured) -> Option<Ticket> {
    match &cc.inner().slot {
        Slot::Preparing { ticket, .. }
        | Slot::Sharing { ticket, .. }
        | Slot::Closing { ticket, .. }
        | Slot::Failed { ticket, .. } => Some(*ticket),
        Slot::Empty => None,
    }
}

/// The pinned revision of a held-lease probe.
pub(super) fn held_revision(probe: HeldProbe) -> kvm_committed_config::ConfigRevision {
    match probe {
        HeldProbe::Bound { revision, .. }
        | HeldProbe::Orphaned { revision }
        | HeldProbe::Lost { revision, .. } => revision,
    }
}

/// The J1–J8 invariant checker (ADR 0019 §6), run in addition to I1–I8 after
/// every public call in every configured test.
///
/// J7 is checked over the *outstanding* lease (`has_use_lease()`), which is
/// the reading §5b gives it: a lease that was acquired and then released
/// cleanly at `Paused` no longer fences anything, and a latch afterwards
/// starts no session. The retained rows assert the retention directly.
pub(super) fn check_configured(cc: &TestConfigured) {
    let inner = cc.inner();
    check_invariants(inner); // I1–I8
    let owner = cc.config();
    let phase = inner.lifecycle.phase();
    let held = cc.held_probe();
    // J1: a live session phase implies a held lease; a slot ticket equals
    // the held ticket whenever the held state carries one.
    if matches!(phase, Phase::Preparing | Phase::Sharing | Phase::Draining) {
        assert!(held.is_some(), "J1: {phase:?} without a held lease");
    }
    if let Some(slot_ticket) = configured_slot_ticket(cc) {
        match held {
            Some(HeldProbe::Bound { ticket, .. } | HeldProbe::Lost { ticket, .. }) => {
                assert_eq!(ticket, slot_ticket, "J1: the held ticket left the slot's");
            }
            Some(HeldProbe::Orphaned { .. }) | None => {}
        }
    }
    // J2: a held lease (any marker) implies the owner's lease, no pending
    // commit, and the committed revision it pins.
    if let Some(probe) = held {
        assert!(owner.has_use_lease(), "J2: held without the owner's lease");
        assert!(
            !owner.has_pending_commit(),
            "J2: held with a pending commit"
        );
        let committed = owner.committed().expect("J2: a committed record");
        assert_eq!(
            committed.revision(),
            held_revision(probe),
            "J2: the committed revision left the pinned one"
        );
    }
    // J3: the owner's lease implies a held state; a lost-token marker
    // implies the coordinator was poisoned by the breach that consumed it.
    if owner.has_use_lease() {
        assert!(held.is_some(), "J3: the owner's lease without a held state");
    }
    if let Some(HeldProbe::Lost { .. }) = held {
        assert!(inner.poisoned, "J3: a lost-token marker without poison");
    }
    // J4: `Paused` and unpoisoned implies no lease at all.
    if phase == Phase::Paused && !inner.poisoned {
        assert!(held.is_none(), "J4: Paused and unpoisoned with a lease");
    }
    // J5: a pending commit implies no lease, an empty slot and a paused or
    // latched phase.
    if owner.has_pending_commit() {
        assert!(held.is_none(), "J5: a pending commit with a lease");
        assert!(
            matches!(inner.slot, Slot::Empty),
            "J5: a pending commit over slot {}",
            slot_kind(inner)
        );
        assert!(
            matches!(phase, Phase::Paused | Phase::SafetyLatched),
            "J5: a pending commit under {phase:?}"
        );
    }
    // J6 (the revision-change half) is asserted by the call wrappers: the
    // committed revision moves only inside `ccall_finish`.
    // J7: an outstanding lease stays held under a latch (§5b).
    if phase == Phase::SafetyLatched && owner.has_use_lease() {
        assert!(
            held.is_some(),
            "J7: an outstanding lease vanished under a latch"
        );
    }
    // J8: `pinned()` is Some exactly while a lease is held, and equals the
    // committed record display by display and edge by edge.
    let pinned = cc.pinned();
    assert_eq!(
        pinned.is_some(),
        held.is_some(),
        "J8: pinned() is Some exactly while a lease is held"
    );
    if let (Some(pinned), Some(committed)) = (pinned, owner.committed()) {
        assert_eq!(pinned.revision(), committed.revision(), "J8: revision");
        assert_eq!(pinned.inventory(), committed.inventory(), "J8: inventory");
        assert_eq!(
            layout_signature(pinned.layout()),
            layout_signature(committed.layout()),
            "J8: the pinned and committed layouts differ"
        );
    }
}

/// The §7 no-mutation comparison snapshot: the lifecycle, the slot kind, the
/// factory counters, the owner's public view and the held presence. The bool
/// set is the §7 comparison list verbatim.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq)]
pub(super) struct ConfiguredSnapshot {
    lifecycle: Lifecycle,
    slot: &'static str,
    assembles: u32,
    committed: Option<(u64, Option<u64>, LayoutSignature)>,
    current_inventory: Option<u64>,
    settled: bool,
    pending: bool,
    use_lease: bool,
    held: bool,
}

/// Takes the §7 snapshot.
pub(super) fn snapshot_configured(cc: &TestConfigured) -> ConfiguredSnapshot {
    let owner = cc.config();
    ConfiguredSnapshot {
        lifecycle: cc.inner().lifecycle.clone(),
        slot: slot_kind(cc.inner()),
        assembles: cc.inner().factory.assembles,
        committed: owner.committed().map(|record| {
            (
                record.revision().get(),
                record.inventory().map(InventoryGeneration::get),
                layout_signature(record.layout()),
            )
        }),
        current_inventory: owner.current_inventory().map(InventoryGeneration::get),
        settled: owner.is_settled(),
        pending: owner.has_pending_commit(),
        use_lease: owner.has_use_lease(),
        held: cc.held_probe().is_some(),
    }
}

/// Asserts the §7 no-mutation property against a snapshot.
pub(super) fn assert_configured_unchanged(
    cc: &TestConfigured,
    before: &ConfiguredSnapshot,
    context: &str,
) {
    let after = snapshot_configured(cc);
    assert_eq!(after, *before, "{context}: the configured owner mutated");
}

/// The committed revision, for the J6 wrapper assertions.
fn committed_revision(cc: &TestConfigured) -> Option<u64> {
    cc.config()
        .committed()
        .map(|record| record.revision().get())
}

/// A draft from a detached owner instance, used only to probe the commit
/// window: when the window is closed the wrapper refuses before any
/// instance check, so a foreign draft observes exactly that.
pub(super) fn window_probe_draft() -> TestDraft {
    let mut foreign: TestOwner = ConfigOwner::new(0x5EED);
    foreign
        .advance_inventory_generation(generation(1))
        .expect("the probe generation");
    let mut draft = foreign
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("the probe draft");
    let key = DisplayKey::new(
        HostId::new(0x77).expect("nonzero host"),
        DisplayId::new(7).expect("nonzero display"),
    );
    draft
        .add_display(key, Rect::new(0.0, 0.0, 128.0, 128.0).expect("finite rect"))
        .expect("the probe display");
    draft
}

/// Asserts the §5 commit window is closed, with no mutation.
pub(super) fn assert_window_closed(cc: &mut TestConfigured) {
    let before = snapshot_configured(cc);
    let draft = window_probe_draft();
    assert_eq!(
        ccall_prepare(cc, &draft).unwrap_err(),
        ConfiguredRejection::CommitWindowClosed,
        "the commit window must be closed"
    );
    assert_configured_unchanged(cc, &before, "window probe");
}

/// Wraps `resume`: rejections mutate nothing, the factory is never invoked,
/// the committed revision stands (J6), and I1–I8 and J1–J8 hold after.
pub(super) fn ccall_resume(
    cc: &mut TestConfigured,
    readiness: Readiness,
) -> Result<Progress, ConfiguredRejection> {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let out = cc.resume(readiness);
    if out.is_err() {
        assert_configured_unchanged(cc, &before, "a rejected resume");
    }
    assert_eq!(
        cc.inner().factory.assembles,
        before.assembles,
        "resume must not assemble"
    );
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: resume moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `step`: at most one assembly, only from an unfenced `Unstarted`
/// slot and never after poisoning; J6 and I1–I8/J1–J8 hold after.
pub(super) fn ccall_step(cc: &mut TestConfigured, readiness: Readiness) -> Progress {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let was_poisoned = cc.inner().poisoned;
    let may_assemble = matches!(
        &cc.inner().slot,
        Slot::Preparing {
            stage: Stage::Unstarted,
            cancelled: false,
            ..
        }
    );
    let out = cc.step(readiness);
    assert!(
        cc.inner().factory.assembles <= before.assembles + 1,
        "step assembled more than once"
    );
    if cc.inner().factory.assembles > before.assembles {
        assert!(
            may_assemble && !was_poisoned,
            "factory invoked outside S1 (poisoned: {was_poisoned})"
        );
    }
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: step moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `pause`: the factory is never invoked; J6 and the invariants hold.
pub(super) fn ccall_pause(cc: &mut TestConfigured) -> Progress {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let out = cc.pause();
    assert_eq!(
        cc.inner().factory.assembles,
        before.assembles,
        "pause must not assemble"
    );
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: pause moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `failsafe`: the factory is never invoked; J6 and the invariants
/// hold after.
pub(super) fn ccall_failsafe(cc: &mut TestConfigured) -> Progress {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let out = cc.failsafe();
    assert_eq!(
        cc.inner().factory.assembles,
        before.assembles,
        "failsafe must not assemble"
    );
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: failsafe moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `retry_cleanup`: rejections mutate nothing; the factory is never
/// invoked; J6 and the invariants hold after.
pub(super) fn ccall_retry(cc: &mut TestConfigured) -> Result<Progress, ConfiguredRejection> {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let out = cc.retry_cleanup();
    if out.is_err() {
        assert_configured_unchanged(cc, &before, "a rejected retry");
    }
    assert_eq!(
        cc.inner().factory.assembles,
        before.assembles,
        "retry must not assemble"
    );
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: retry moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `record_observation_loss`: the factory is never invoked; J6 and the
/// invariants hold after.
pub(super) fn ccall_observation_loss(cc: &mut TestConfigured) -> Progress {
    let before = snapshot_configured(cc);
    let revision_before = committed_revision(cc);
    let out = cc.record_observation_loss();
    assert_eq!(
        cc.inner().factory.assembles,
        before.assembles,
        "observation loss must not assemble"
    );
    assert_eq!(
        committed_revision(cc),
        revision_before,
        "J6: observation loss moved the revision"
    );
    check_configured(cc);
    out
}

/// Wraps `advance_inventory_generation`: a `NotNewer` rejection mutates
/// nothing; the invariants hold after.
pub(super) fn ccall_advance(
    cc: &mut TestConfigured,
    generation: InventoryGeneration,
) -> Result<(), Rejected> {
    let before = snapshot_configured(cc);
    let out = cc.advance_inventory_generation(generation);
    if out.is_err() {
        assert_configured_unchanged(cc, &before, "a rejected generation advance");
    }
    check_configured(cc);
    out
}

/// Wraps `prepare_commit`: a rejection mutates nothing (both the window
/// refusal and the owner's own); the invariants hold after.
pub(super) fn ccall_prepare(
    cc: &mut TestConfigured,
    draft: &TestDraft,
) -> Result<PendingCommit, ConfiguredRejection> {
    let before = snapshot_configured(cc);
    let out = cc.prepare_commit(draft);
    if out.is_err() {
        assert_configured_unchanged(cc, &before, "a rejected prepare");
    }
    check_configured(cc);
    out
}

/// Wraps `finish_commit`: the committed revision may change only here, and
/// only through `Ok(Finished::Committed(_))` (J6: a token implies a
/// window-passing prepare).
pub(super) fn ccall_finish(
    cc: &mut TestConfigured,
    pending: PendingCommit,
    report: WriteReport,
) -> Result<Finished, Rejected> {
    let revision_before = committed_revision(cc);
    let out = cc.finish_commit(pending, report);
    match &out {
        Ok(Finished::Committed(revision)) => assert_eq!(
            Some(revision.get()),
            committed_revision(cc),
            "J6: the committed revision must be the finished one"
        ),
        _ => assert_eq!(
            committed_revision(cc),
            revision_before,
            "J6: the revision moved without a committed finish"
        ),
    }
    check_configured(cc);
    out
}

/// Commits revision 1 on generation 1 with the standard two-display layout,
/// shifted by `origin_x`: the common W-row starting point.
pub(super) fn commit_r1_at(cc: &mut TestConfigured, origin_x: f64) {
    ccall_advance(cc, generation(1)).expect("generation 1");
    let draft = stage_draft(cc.config(), Base::Uncommitted, generation(1), origin_x);
    let pending = ccall_prepare(cc, &draft).expect("prepare r1");
    let finished = ccall_finish(cc, pending, WriteReport::Applied).expect("commit r1");
    assert!(matches!(finished, Finished::Committed(revision) if revision.get() == 1));
}

/// A configured coordinator with r1 committed on generation 1.
pub(super) fn committed_configured(instance: u128, origin_x: f64) -> TestConfigured {
    let mut cc = new_configured(instance);
    commit_r1_at(&mut cc, origin_x);
    cc
}

/// A configured coordinator with r1 committed, around a caller-built
/// factory (for the scripted-flaw rows).
pub(super) fn committed_configured_with(
    instance: u128,
    factory: SimulatedFactory,
    origin_x: f64,
) -> TestConfigured {
    let mut cc = configured_with(instance, factory);
    commit_r1_at(&mut cc, origin_x);
    cc
}

/// Drives a configured coordinator from a committed, released state to
/// `Sharing` (W4's happy path).
pub(super) fn configured_sharing(cc: &mut TestConfigured) {
    assert_eq!(
        ccall_resume(cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(ccall_step(cc, TEST_READINESS_FIXTURE), Progress::Sharing);
}

/// Runs a configured closing slot to completion, returning the final
/// `Progress`. The invariants hold after every step.
pub(super) fn cdrain_to_completion(cc: &mut TestConfigured) -> Progress {
    for _ in 0..16 {
        let progress = ccall_step(cc, TEST_READINESS_FIXTURE);
        if matches!(
            progress,
            Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
        ) {
            return progress;
        }
    }
    panic!("the configured drain did not complete in 16 steps");
}

/// Drives a configured closing slot until its session is one step from
/// teardown (`Ready` or `Retired`).
pub(super) fn cdrive_to_settled(cc: &mut TestConfigured) {
    for _ in 0..16 {
        if matches!(
            session_state_of(cc.inner()),
            Some(SessionState::Ready | SessionState::Retired(_))
        ) {
            return;
        }
        assert_eq!(
            ccall_step(cc, TEST_READINESS_FIXTURE),
            Progress::DrainAdvanced
        );
    }
    panic!("the configured closing session did not settle in 16 steps");
}

/// The common retained-row assertions (W13): the lease is held, the status
/// shows `Retained`, the commit window is closed, three cleanup retries keep
/// it retained, and `resume` is refused — `Busy` while merely gated, and
/// `SafetyLatched` for the rows whose fault also latched (the model checks
/// the latch before concurrency).
pub(super) fn retained_row_assertions(cc: &mut TestConfigured) {
    assert!(cc.config().has_use_lease(), "the lease is held");
    assert!(cc.held_probe().is_some());
    assert_eq!(
        cc.status().lease,
        LeaseView::Retained,
        "the status shows Retained"
    );
    for _ in 0..3 {
        assert_eq!(
            ccall_retry(cc),
            Ok(Progress::RetryDeclined),
            "the retry is declined without the factory"
        );
        assert!(
            cc.config().has_use_lease(),
            "still retained after the retry"
        );
        assert_eq!(cc.status().lease, LeaseView::Retained);
    }
    assert_window_closed(cc);
    let expected = if cc.inner().lifecycle.is_latched() {
        ConfiguredRejection::Session(Rejection::SafetyLatched)
    } else {
        ConfiguredRejection::Session(Rejection::Busy)
    };
    assert_eq!(
        ccall_resume(cc, TEST_READINESS_FIXTURE),
        Err(expected),
        "resume while gated"
    );
}
