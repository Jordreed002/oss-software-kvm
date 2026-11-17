//! The `cfg(test)` rig (ADR 0013 §6): the sealed simulated factory, its
//! side wrappers, the invariant checker and the operation wrappers that
//! assert I1–I6 after every public call. Nothing here installs a hook,
//! calls Win32, enables `native-injection` or `test-support`, spawns a
//! coordinator thread or touches `kvm-agent`.

mod evidence;
mod matrix;
mod sequences;

use std::sync::atomic::AtomicU64;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};

use kvm_agent_model::{Lifecycle, Phase, Prerequisite, Readiness};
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
