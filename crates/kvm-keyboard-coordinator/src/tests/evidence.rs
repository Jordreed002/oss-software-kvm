//! ADR 0015 §5 acceptance rows C31–C41: the coordinator's adoption of the
//! per-route close report. Every public call goes through the rig wrappers
//! (I1–I8 after each call) except where a row names a raw forced-drift
//! call; those rows check the invariants again once the slot has left
//! `Closing`. Nothing here installs a hook, calls Win32, enables
//! `native-injection` or `test-support`, spawns a thread, sleeps or touches
//! `kvm-agent`.

use kvm_agent_model::Phase;
use kvm_keyboard_route::{
    CleanupEvidence, CloseCause, CloseOrigin, DrainFact, LatchReason, RetireReason, RouteId,
    SessionState, SinkError, WorkerFault,
};

use super::{
    bound_route_of, call_observation_loss, call_pause, call_resume, call_step, check_invariants,
    clock_of, down, drain_to_completion, drop_cleanup_guard, live_close_report, new_coordinator,
    phase_of, raw_drain_to_completion, route_id_of, session_state_of, sharing_coordinator,
    simulated_factory, slot_kind, FactoryFlaw, Slot, TestCoordinator, DRAIN_BUDGET,
    TEST_READINESS_FIXTURE,
};
use crate::{Coordinator, FailureCategory, Progress, SessionFactory, SimulatedRoute};

// ---------------------------------------------------------------------------
// C31: happy path S2 — the binding is captured and preserved.
// ---------------------------------------------------------------------------

#[test]
fn c31_happy_path_binds_the_route_at_s2() {
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    // `before == None` (A9): a healthy factory session has opened no route.
    assert_eq!(route_id_of(&mut c), None);
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    // The slot is Sharing { route: Some(r) } with r == session.route_id().
    let bound = bound_route_of(&c).expect("I7: Sharing carries a bound route");
    assert_eq!(route_id_of(&mut c), Some(bound));
    // I7 and I8 hold through pause -> Closing -> DrainedConfirmed (the
    // wrappers check them after every call).
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert_eq!(
        bound_route_of(&c),
        Some(bound),
        "the binding survives Sharing -> Closing"
    );
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
    assert!(!c.lifecycle.cleanup_failed());
    // Debug/status unchanged: no route, epoch or instance material renders.
    let rendered = format!("{c:?}");
    assert!(rendered.contains("Slot::Sharing") || rendered.contains("slot"));
    assert!(!rendered.contains("RouteId"));
    assert!(!rendered.contains("Epoch"));
    assert_eq!(c.status().route, SimulatedRoute::None);
}

// ---------------------------------------------------------------------------
// C32: failed activation binds the rolled-back route; the report decides.
// ---------------------------------------------------------------------------

#[test]
fn c32_failed_activation_binds_and_lets_the_report_decide() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::RefuseActivate;
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    let before = route_id_of(&mut c);
    assert_eq!(before, None);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain,
        "activation failed and rolled back"
    );
    // The binding is Some(r) and differs from `before` (which is None for
    // this fresh session, so any Some differs).
    let bound = bound_route_of(&c).expect("the rolled-back route is bound");
    assert_ne!(Some(bound), before);
    // Before the teardown step, close_report(r) is Some, with origin
    // ActivationRollback and Clean.
    let report = live_close_report(&mut c).expect("the rollback report exists");
    assert_eq!(report.origin(), CloseOrigin::ActivationRollback);
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::ActivateFailed))
    ));
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(pre, SessionState::Retired(RetireReason::ActivateFailed));
    assert!(
        !c.poisoned,
        "the report was present: neither missing nor mismatched"
    );
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::ActivateFailed)
    );
    assert!(c.lifecycle.cleanup_failed());
}

// ---------------------------------------------------------------------------
// C33: a stale id after a pre-open failure never certifies the attempt.
// ---------------------------------------------------------------------------

#[test]
fn c33_stale_id_after_preopen_failure_binds_none() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::ReusedCleanRoute;
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    let before = route_id_of(&mut c).expect("the flawed session holds a stale id");
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain,
        "the pre-opened gate refuses activation before any open"
    );
    // before == after: the id is stale, so the binding is None.
    assert_eq!(route_id_of(&mut c), Some(before));
    assert_eq!(bound_route_of(&c), None, "the binding is None");
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(
            RetireReason::GateRejected | RetireReason::PreconditionHeld
        ))
    ));
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert!(matches!(
        pre,
        SessionState::Retired(RetireReason::GateRejected | RetireReason::PreconditionHeld)
    ));
    assert!(!c.poisoned);
    assert!(matches!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::GateRejected | FailureCategory::PreconditionHeld)
    ));

    // Control: the same flawed session built directly from the factory and
    // torn down shows close_report(r0).software_cleanup_confirmed() == true.
    // That is what a naive capture-after-error would have reported.
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::ReusedCleanRoute;
    let engine = crate::next_engine_id(&crate::ENGINE_IDS).expect("engine ids available");
    let mut session = factory.assemble(engine).expect("assemble");
    let stale = session.route_id().expect("the reused route id");
    let stopped = session.teardown();
    assert_eq!(stopped, SessionState::Stopped);
    let report = session
        .close_report(stale)
        .expect("the stale route's report");
    assert!(
        report.software_cleanup_confirmed(),
        "a naive capture after the error would have reported true"
    );
}

// ---------------------------------------------------------------------------
// C34: an unbound route on a Ready session fails closed without poison.
// ---------------------------------------------------------------------------

#[test]
fn c34_unbound_route_fails_closed_without_poison() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::ReusedCleanRoute;
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(bound_route_of(&c), None, "no activate, no binding");
    // pre == Ready, Stopped, binding None, route_id() == Some(r0).
    assert!(matches!(session_state_of(&c), Some(SessionState::Ready)));
    assert_eq!(
        route_id_of(&mut c),
        Some(route_id_of(&mut c).expect("the session still names the stale route"))
    );
    assert_eq!(
        drain_to_completion(&mut c),
        Progress::DrainedUnconfirmed,
        "ADR 0013's rule would have reported true"
    );
    assert!(!c.poisoned);
    assert_eq!(slot_kind(&c), "failed");
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::CloseUnconfirmed)
    );
    assert!(c.lifecycle.cleanup_failed());
    assert!(!c.lifecycle.is_latched());
}

// ---------------------------------------------------------------------------
// C35: no-route closes need no report (the regression guard against reading
// ADR 0014 §6.2 literally).
// ---------------------------------------------------------------------------

/// Drives the steps until the closing session is one step from teardown
/// (`Ready` or `Retired`), then returns the session's `route_id()` read at
/// that point.
fn drive_to_settled(c: &mut TestCoordinator) -> Option<RouteId> {
    for _ in 0..16 {
        if matches!(
            session_state_of(c),
            Some(SessionState::Ready | SessionState::Retired(_))
        ) {
            return route_id_of(c);
        }
        assert_eq!(
            call_step(c, TEST_READINESS_FIXTURE),
            Progress::DrainAdvanced
        );
    }
    panic!("the closing session did not settle in 16 steps");
}

#[test]
fn c35_no_route_closes_need_no_report() {
    // C8: pause before S1 — no session at all (the identical no-session
    // completion path an engine-id exhaustion refusal takes; the isolated
    // counter row C25 covers the refusal itself).
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert_eq!(phase_of(&c), Phase::Paused);
    assert!(!c.poisoned);
    assert!(!c.lifecycle.cleanup_failed());

    // C9: pause after S1, before S2 — a session exists, and route_id() is
    // None just before teardown.
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(drive_to_settled(&mut c), None);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::Paused);
    assert!(!c.poisoned);
    assert!(!c.lifecycle.cleanup_failed());

    // C10: readiness lost at S2 — same shape.
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(
        call_step(&mut c, kvm_agent_model::Readiness::default()),
        Progress::FencedDrain
    );
    assert_eq!(drive_to_settled(&mut c), None);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::Paused);

    // C11 (Unstarted and Assembled): a latched no-route close.
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    let _ = super::call_failsafe(&mut c);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(drive_to_settled(&mut c), None);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
    assert!(!c.poisoned);

    // C13 confirmed flaws: no session ever existed.
    for flaw in [
        FactoryFlaw::HookWarmup,
        FactoryFlaw::WorkerWarmup,
        FactoryFlaw::Miswired,
    ] {
        let mut factory = simulated_factory();
        factory.flaw = flaw;
        let mut c = Coordinator::new(1, factory);
        assert_eq!(
            call_resume(&mut c, TEST_READINESS_FIXTURE),
            Ok(Progress::Preparing)
        );
        assert_eq!(
            call_step(&mut c, TEST_READINESS_FIXTURE),
            Progress::DrainedConfirmed,
            "{flaw:?}: confirmed factory failure completes without a report"
        );
        assert_eq!(phase_of(&c), Phase::Paused);
        assert!(!c.poisoned);
        assert!(!c.lifecycle.cleanup_failed());
    }
}

// ---------------------------------------------------------------------------
// C36: a mismatched bound report poisons and latches.
// ---------------------------------------------------------------------------

#[test]
fn c36_mismatched_bound_report_poisons_and_latches() {
    let mut a = sharing_coordinator(0xA11CE);
    let b = sharing_coordinator(0xB0B);
    assert_eq!(call_pause(&mut a), Progress::Closing);
    let own = bound_route_of(&a).expect("A bound a route");
    let foreign = bound_route_of(&b).expect("B bound a route");
    assert_ne!(own, foreign, "distinct routes across coordinators");
    // F4: A's session never answers for B's route id.
    {
        let session = a.live_session().expect("A's closing session");
        assert_eq!(session.close_report(foreign), None);
    }
    check_invariants(&a);
    // Forced drift: A's Closing.route := B's bound id (a raw write; I8 is
    // deliberately broken until the slot leaves Closing).
    if let Slot::Closing { route, .. } = &mut a.slot {
        *route = Some(foreign);
    }
    assert_eq!(
        raw_drain_to_completion(&mut a),
        Progress::DrainedUnconfirmed
    );
    assert!(a.poisoned, "a mismatched binding is an invariant breach");
    assert!(a.lifecycle.is_latched());
    assert_eq!(phase_of(&a), Phase::Draining);
    assert!(a.lifecycle.cleanup_failed());
    assert_eq!(a.status().route, SimulatedRoute::Poisoned);
    // The factory count is unchanged afterwards, and B is unaffected.
    let assembles = a.factory.assembles;
    for _ in 0..4 {
        assert_eq!(call_step(&mut a, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(
        a.factory.assembles, assembles,
        "factory never invoked again"
    );
    check_invariants(&b);
    assert_eq!(phase_of(&b), Phase::Sharing);
    assert_eq!(slot_kind(&b), "sharing");
}

// ---------------------------------------------------------------------------
// C37: poison overrides a clean report.
// ---------------------------------------------------------------------------

#[test]
fn c37_poison_overrides_a_clean_report() {
    let mut c = sharing_coordinator(1);
    let bound = bound_route_of(&c).expect("the bound route");
    // While Sharing, the test begins a close out from under the owner (a
    // forced drift: I1/I2 are broken until the next step breaches).
    {
        let session = c.live_session().expect("the sharing session");
        let closed = session
            .begin_close(CloseCause::Normal)
            .expect("still Active");
        assert!(matches!(closed, SessionState::Draining { .. }));
    }
    // The next step breaches: the session left Active without the owner
    // driving it, so the coordinator is poisoned and the binding is carried
    // into Closing.
    assert_eq!(
        c.step(TEST_READINESS_FIXTURE),
        Progress::Idle,
        "breach, not a panic"
    );
    assert!(c.poisoned);
    assert!(c.lifecycle.is_latched());
    assert_eq!(bound_route_of(&c), Some(bound), "the binding was carried");
    check_invariants(&c);
    // Just before the teardown step, the bound report is settled, Clean,
    // with both drains Drained.
    for _ in 0..16 {
        if matches!(session_state_of(&c), Some(SessionState::Ready)) {
            break;
        }
        let _ = c.step(TEST_READINESS_FIXTURE);
    }
    assert!(matches!(session_state_of(&c), Some(SessionState::Ready)));
    let report = live_close_report(&mut c).expect("the bound report");
    assert!(report.is_settled());
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.route_drain(), DrainFact::Drained);
    assert_eq!(report.cleanup_drain(), DrainFact::Drained);
    // Poison decides: the clean report confirms nothing.
    assert_eq!(
        raw_drain_to_completion(&mut c),
        Progress::DrainedUnconfirmed
    );
    assert!(c.poisoned);
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.cleanup_failed());
    let assembles = c.factory.assembles;
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(
        c.factory.assembles, assembles,
        "factory never invoked again"
    );
}

// ---------------------------------------------------------------------------
// C38: a retirement after a settled close still confirms under the latch.
// ---------------------------------------------------------------------------

#[test]
fn c38_retirement_after_settled_close_still_confirms() {
    let mut c = sharing_coordinator(1);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    // Step until the closing session is Ready: the close settled.
    for _ in 0..16 {
        if matches!(session_state_of(&c), Some(SessionState::Ready)) {
            break;
        }
        assert_eq!(
            call_step(&mut c, TEST_READINESS_FIXTURE),
            Progress::DrainAdvanced
        );
    }
    assert!(matches!(session_state_of(&c), Some(SessionState::Ready)));
    // Observation loss retires the settled session; the lifecycle latched
    // before the drain is reported.
    assert_eq!(
        call_observation_loss(&mut c),
        Progress::ObservationLossRecorded
    );
    assert!(c.lifecycle.is_latched());
    let report = live_close_report(&mut c).expect("the bound report");
    assert_eq!(report.retirement(), Some(RetireReason::ObservationLoss));
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedConfirmed);
    assert_eq!(pre, SessionState::Retired(RetireReason::ObservationLoss));
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(slot_kind(&c), "empty");
    assert!(!c.poisoned);
}

// ---------------------------------------------------------------------------
// C39: an unacknowledged cleanup fails closed without latching.
// ---------------------------------------------------------------------------

#[test]
fn c39_unacknowledged_cleanup_fails_without_latching() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::RefuseCleanup;
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    assert_eq!(
        super::feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::Idle,
        "the down is delivered and held"
    );
    assert_eq!(super::journal(&c).downs(), 1);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    // Drive to the retirement, read the report, then complete.
    let route_at_teardown = drive_to_settled(&mut c);
    assert_eq!(route_at_teardown, bound_route_of(&c));
    let report = live_close_report(&mut c).expect("the bound report");
    assert_eq!(report.cleanup(), CleanupEvidence::Unacknowledged);
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(pre, SessionState::Retired(RetireReason::SideClosed));
    assert!(
        !c.lifecycle.is_latched(),
        "no fault-class retirement and no fault field in the report"
    );
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::SideClosed)
    );
    assert!(!c.poisoned);
}

// ---------------------------------------------------------------------------
// C40: a latch without confirmation (worker fault plus failed releases).
// ---------------------------------------------------------------------------

#[test]
fn c40_fault_with_failed_releases_latches_without_confirming() {
    // The C15 shape (the sink rejects the Down) with every release attempt
    // also rejected (the C18 attempt count).
    let mut factory = simulated_factory();
    factory.script = vec![
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    assert_eq!(
        super::feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Closing);
    assert!(c.lifecycle.is_latched(), "the spontaneous fault latched");
    // Drive to the retirement and read the report before teardown.
    let _ = drive_to_settled(&mut c);
    let report = live_close_report(&mut c).expect("the bound report");
    assert_eq!(report.worker_fault(), Some(WorkerFault::EffectRejected));
    assert_eq!(report.cleanup(), CleanupEvidence::Incomplete { held: 1 });
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(
        pre,
        SessionState::Retired(RetireReason::WorkerFaulted(WorkerFault::EffectRejected))
    );
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.is_latched());
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::WorkerFaulted)
    );
    assert_eq!(
        super::journal(&c).errors(),
        4,
        "one down and three releases"
    );
}

// ---------------------------------------------------------------------------
// C41: a cleanup-drain timeout under a held cleanup guard, without and
// with the emergency chord.
// ---------------------------------------------------------------------------

/// Runs one C41 variant: `chord` feeds the emergency chord after the pause
/// (as in C24) before the drain advances. Returns the coordinator paused
/// one step before teardown, with the bound report already read.
fn c41_variant(chord: bool) -> (TestCoordinator, kvm_keyboard_route::CloseReport) {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::HoldCleanupGuard;
    let mut c = Coordinator::new(1, factory);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    if chord {
        // The deactivated hook still observes: the chord latches it.
        for scan in [super::SCAN_LCTRL, super::SCAN_LALT, super::SCAN_LSHIFT] {
            assert_eq!(
                super::feed(&mut c, down(scan)),
                kvm_keyboard_route::Verdict::PassLocal
            );
        }
        assert_eq!(
            super::feed(&mut c, down(super::SCAN_F12)),
            kvm_keyboard_route::Verdict::PassLocal
        );
    }
    // One pump drains the route gate, dispatches the cleanup (the wrapper
    // takes and keeps its guard) and closes the cleanup epoch.
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    // The cleanup drain budget passes while the guard is held.
    clock_of(&c).advance(DRAIN_BUDGET + 1);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced,
        "the cleanup drain deadline expires into retirement"
    );
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::CleanupDrainTimeout))
    ));
    // Both variants: report Clean with cleanup drain DeadlineExpired.
    let report = live_close_report(&mut c).expect("the bound report");
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.cleanup_drain(), DrainFact::DeadlineExpired);
    if chord {
        assert_eq!(report.hook_latch(), Some(LatchReason::Emergency));
    } else {
        assert_eq!(report.hook_latch(), None);
    }
    (c, report)
}

#[test]
fn c41a_cleanup_drain_timeout_without_chord_does_not_latch() {
    let (mut c, report) = c41_variant(false);
    assert_eq!(report.hook_latch(), None);
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(
        pre,
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
    assert!(
        !c.lifecycle.is_latched(),
        "(a) a bare timeout retirement latches nothing"
    );
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::CleanupDrainTimeout)
    );
    // Dropping the guard later changes nothing.
    drop_cleanup_guard(&c);
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.cleanup_failed());
}

#[test]
fn c41b_cleanup_drain_timeout_with_chord_latches_via_the_report() {
    let (mut c, report) = c41_variant(true);
    assert_eq!(report.hook_latch(), Some(LatchReason::Emergency));
    let (progress, pre) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(
        pre,
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
    assert!(
        c.lifecycle.is_latched(),
        "latched by step 5 (the report's hook_latch), not by the retire reason"
    );
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(phase_of(&c), Phase::Draining);
    // Dropping the guard later changes nothing.
    drop_cleanup_guard(&c);
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert!(c.lifecycle.is_latched());
    assert!(c.lifecycle.cleanup_failed());
}
