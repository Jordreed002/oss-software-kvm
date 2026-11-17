//! Acceptance matrix C1–C27 and C29 (ADR 0013 §9). Every public call goes
//! through the rig wrappers, which assert I1–I6 after each call.

use kvm_agent_model::{Effect, Lifecycle, Phase, Readiness, Rejected as ModelRejected};
use kvm_keyboard_route::{
    GateMode, LatchReason, RetireReason, SessionState, SinkError, WorkerFault,
};

use super::{
    active_epoch, call_failsafe, call_observation_loss, call_pause, call_resume, call_retry,
    call_step, check_invariants, clock_of, down, drain_to_completion, e0_down,
    exhausted_counter_refuses, feed, journal, lifecycle_of, new_coordinator, phase_of, route_gate,
    session_state_of, sharing_coordinator, simulated_factory, slot_kind, up, FactoryFlaw, Slot,
    TestCoordinator, DRAIN_BUDGET, TEST_READINESS_FIXTURE,
};
use crate::{
    Coordinator, Evidence, FactoryCause, FactoryFailure, FailureCategory, Progress, Rejection,
    SimulatedRoute,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// C1: a new coordinator.
// ---------------------------------------------------------------------------

#[test]
fn c01_new_coordinator_is_paused_and_empty() {
    let c = new_coordinator(0x0AAA_0000_0000_0000_0000_0000_0001);
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(c.factory.assembles, 0);
    let status = c.status();
    assert_eq!(status.route, SimulatedRoute::None);
    assert_eq!(status.evidence, Evidence::SoftwareSimulation);
    assert!(!status.latched);
    assert!(!status.cleanup_failed);
    assert!(!status.waiting_for_preparation);
    check_invariants(&c);
}

// ---------------------------------------------------------------------------
// C2: resume rejections leave everything unchanged.
// ---------------------------------------------------------------------------

#[test]
fn c02_resume_rejections_do_not_mutate() {
    // NotReady.
    let mut c = new_coordinator(1);
    let before = lifecycle_of(&c);
    assert_eq!(
        call_resume(&mut c, Readiness::default()),
        Err(Rejection::NotReady)
    );
    assert_eq!(lifecycle_of(&c), before);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(c.factory.assembles, 0);

    // Busy.
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let before = lifecycle_of(&c);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Err(Rejection::Busy)
    );
    assert_eq!(lifecycle_of(&c), before);
    assert_eq!(slot_kind(&c), "preparing");
    assert_eq!(c.factory.assembles, 0);

    // SafetyLatched. (TicketExhausted is not reachable from outside
    // kvm-agent-model: next_generation is private and the model's own
    // exhaustion test covers it.)
    let mut c = new_coordinator(1);
    call_failsafe(&mut c);
    let before = lifecycle_of(&c);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Err(Rejection::SafetyLatched)
    );
    assert_eq!(lifecycle_of(&c), before);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(c.factory.assembles, 0);
}

// ---------------------------------------------------------------------------
// C3: resume accepted acquires nothing.
// ---------------------------------------------------------------------------

#[test]
fn c03_resume_accepted_stays_unstarted() {
    let mut c = new_coordinator(1);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(phase_of(&c), Phase::Preparing);
    assert_eq!(slot_kind(&c), "preparing");
    assert_eq!(c.factory.assembles, 0, "factory count stays 0 until step");
    assert!(!c.lifecycle.waiting_for_preparation());
    assert_eq!(c.status().route, SimulatedRoute::Preparing);
}

// ---------------------------------------------------------------------------
// C4: the happy path through S1 and S2.
// ---------------------------------------------------------------------------

#[test]
fn c04_happy_path_activates_and_reports_in_one_call() {
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    // S1: assembled, nothing reported.
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(c.factory.assembles, 1);
    assert_eq!(slot_kind(&c), "preparing");
    assert!(matches!(session_state_of(&c), Some(SessionState::Ready)));
    assert_eq!(phase_of(&c), Phase::Preparing);
    assert!(!c.lifecycle.permits_admission());
    // S2: session Active and lifecycle Sharing appear in the same call.
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Active { .. })
    ));
    assert_eq!(phase_of(&c), Phase::Sharing);
    assert!(c.lifecycle.permits_admission());
    assert_eq!(c.status().route, SimulatedRoute::Open);
}

// ---------------------------------------------------------------------------
// C5: simulated down/up while Sharing is suppressed at the source and
// delivered by the destination fake.
// ---------------------------------------------------------------------------

#[test]
fn c05_simulated_press_cycle_is_suppressed_and_delivered() {
    let mut c = sharing_coordinator(1);
    assert_eq!(
        feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::Idle,
        "service+pump of a healthy Active session"
    );
    assert_eq!(journal(&c).downs(), 1);
    assert_eq!(
        feed(&mut c, up(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    call_step(&mut c, TEST_READINESS_FIXTURE);
    let journal = journal(&c);
    assert_eq!(journal.downs(), 1);
    assert_eq!(journal.ups(), 1);
    assert_eq!(journal.releases(), 0);
    // Status is software simulation with no destination field; the type is
    // the assertion (it converts to nothing else).
    let status = c.status();
    assert_eq!(status.evidence, Evidence::SoftwareSimulation);
    assert_eq!(status.route, SimulatedRoute::Open);
}

// ---------------------------------------------------------------------------
// C6: pause with nothing held closes, drains, tears down and empties.
// ---------------------------------------------------------------------------

#[test]
fn c06_pause_with_no_held_keys_confirms_drain() {
    let mut c = sharing_coordinator(1);
    let epoch = active_epoch(&c);
    let gate = route_gate(&c);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert_eq!(slot_kind(&c), "closing");
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Draining { .. })
    ));
    // The old epoch no longer admits.
    assert!(gate.reserve(epoch).is_err());
    let steps = [
        Progress::DrainAdvanced,
        Progress::DrainAdvanced,
        Progress::DrainedConfirmed,
    ];
    for expected in steps {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), expected);
    }
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(journal(&c).calls(), 0);
    assert_eq!(c.status().route, SimulatedRoute::None);
}

// ---------------------------------------------------------------------------
// C7: pause with one key held remotely releases exactly once (Up only).
// ---------------------------------------------------------------------------

#[test]
fn c07_pause_with_held_remote_key_releases_once() {
    let mut c = sharing_coordinator(1);
    assert_eq!(
        feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(journal(&c).downs(), 1, "the down was delivered and held");
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert_eq!(
        drain_to_completion(&mut c),
        Progress::DrainedConfirmed,
        "held set empty after the release"
    );
    let journal = journal(&c);
    assert_eq!(journal.releases(), 1, "exactly one Release");
    assert_eq!(journal.downs(), 1, "no further submit");
    assert_eq!(journal.ups(), 0);
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
}

// ---------------------------------------------------------------------------
// C8: pause before S1 fences and drains true with zero factory calls.
// ---------------------------------------------------------------------------

#[test]
fn c08_pause_before_s1_confirms_without_acquisition() {
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert_eq!(slot_kind(&c), "preparing-cancelled");
    assert!(c.lifecycle.waiting_for_preparation());
    // One step: prepared(t, false), then Drain, then drained(d, true).
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(c.factory.assembles, 0, "factory count stays 0");
    assert!(!c.lifecycle.is_latched());
}

// ---------------------------------------------------------------------------
// C9: pause after S1, before S2, never activates.
// ---------------------------------------------------------------------------

#[test]
fn c09_pause_after_assembly_never_activates() {
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    let gate = route_gate(&c);
    assert_eq!(
        gate.snapshot().mode,
        GateMode::Closed,
        "the route gate snapshot was never opened"
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(
        gate.snapshot().mode,
        GateMode::Closed,
        "activate was never called"
    );
    assert_eq!(
        drain_to_completion(&mut c),
        Progress::DrainedConfirmed,
        "teardown Stopped from Ready"
    );
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(journal(&c).calls(), 0);
}

// ---------------------------------------------------------------------------
// C10: readiness lost at S2 drains without activating.
// ---------------------------------------------------------------------------

#[test]
fn c10_readiness_lost_at_s2_does_not_activate() {
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    let gate = route_gate(&c);
    assert_eq!(
        call_step(&mut c, Readiness::default()),
        Progress::FencedDrain,
        "no activate without readiness"
    );
    assert_eq!(gate.snapshot().mode, GateMode::Closed);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::Paused);
    assert_eq!(slot_kind(&c), "empty");
}

// ---------------------------------------------------------------------------
// C11: failsafe at Unstarted, Assembled and Sharing.
// ---------------------------------------------------------------------------

#[test]
fn c11_failsafe_at_every_preparation_stage_latches_cleanly() {
    // Unstarted.
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(call_failsafe(&mut c), Progress::CancelFenced);
    assert!(c.lifecycle.is_latched(), "latched before any step");
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
    let before = lifecycle_of(&c);
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Err(Rejection::SafetyLatched)
    );
    assert_eq!(lifecycle_of(&c), before);
    assert_eq!(c.factory.assembles, 0);

    // Assembled.
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(call_failsafe(&mut c), Progress::CancelFenced);
    assert!(c.lifecycle.is_latched());
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(c.factory.assembles, 1);

    // Sharing.
    let mut c = sharing_coordinator(1);
    assert_eq!(call_failsafe(&mut c), Progress::Closing);
    assert!(c.lifecycle.is_latched());
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
}

// ---------------------------------------------------------------------------
// C12: activation refusals. A pre-opened gate is `NotReady`/`GateRejected`
// (a real `GateContended` needs an actual CAS race, which pre-opening does
// not produce, so contention is not claimed covered). A wrapped worker side
// refusing `Activate` retires `ActivateFailed`. Both drain false.
// ---------------------------------------------------------------------------

#[test]
fn c12_preopened_gate_is_notready_and_retires_gate_rejected() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::PreopenedRoute;
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain,
        "activate refused"
    );
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::GateRejected))
    ));
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedUnconfirmed);
    assert_eq!(slot_kind(&c), "failed");
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::GateRejected)
    );
}

#[test]
fn c12_refused_activation_retires_activate_failed() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::RefuseActivate;
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::FencedDrain,
        "activation failed and rolled back"
    );
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::ActivateFailed))
    ));
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedUnconfirmed);
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::ActivateFailed)
    );
}

// ---------------------------------------------------------------------------
// C13: factory failures with confirmed and unconfirmed teardown.
// ---------------------------------------------------------------------------

#[test]
fn c13_factory_failures_report_the_teardown_confirmation() {
    // Confirmed failures (direct sides): warmup and wiring classes.
    for flaw in [
        FactoryFlaw::HookWarmup,
        FactoryFlaw::WorkerWarmup,
        FactoryFlaw::Miswired,
    ] {
        let mut factory = simulated_factory();
        factory.flaw = flaw;
        let mut c = Coordinator::new(1, factory);
        call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
        assert_eq!(
            call_step(&mut c, TEST_READINESS_FIXTURE),
            Progress::DrainedConfirmed,
            "{flaw:?}: prepared(false) then drained(true) in one step"
        );
        assert_eq!(phase_of(&c), Phase::Paused);
        assert_eq!(slot_kind(&c), "empty");
        assert_eq!(c.factory.assembles, 1);
        assert!(!c.lifecycle.cleanup_failed());
    }

    // Unconfirmed teardown (a simulated threaded factory whose stop ignores
    // joins): drained(false), the slot keeps the unconfirmed outcome.
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::UnconfirmedTeardown;
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedUnconfirmed
    );
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(slot_kind(&c), "failed");
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::PrepareUnconfirmed)
    );
    assert!(
        !c.poisoned,
        "an unconfirmed factory teardown is not a breach"
    );
}

// ---------------------------------------------------------------------------
// C14: the emergency chord, for every Ctrl/Alt/Shift side, faults and
// latches in the same step, then reports false.
// ---------------------------------------------------------------------------

#[test]
fn c14_emergency_chord_latches_and_fails_the_drain() {
    let ctrl = [(super::SCAN_LCTRL, false), (super::SCAN_RCTRL, true)];
    let alt = [(super::SCAN_LALT, false), (super::SCAN_RALT, true)];
    let shift = [(super::SCAN_LSHIFT, false), (super::SCAN_RSHIFT, false)];
    for (ctrl_scan, ctrl_e0) in ctrl {
        for (alt_scan, alt_e0) in alt {
            for (shift_scan, shift_e0) in shift {
                let mut c = sharing_coordinator(1);
                let press = |c: &mut super::TestCoordinator, scan: u32, e0: bool| {
                    let raw = if e0 { e0_down(scan) } else { down(scan) };
                    feed(c, raw)
                };
                assert_eq!(
                    press(&mut c, ctrl_scan, ctrl_e0),
                    kvm_keyboard_route::Verdict::Suppress,
                    "a modifier's first down is published while Active"
                );
                assert_eq!(
                    press(&mut c, alt_scan, alt_e0),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    press(&mut c, shift_scan, shift_e0),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    feed(&mut c, down(super::SCAN_F12)),
                    kvm_keyboard_route::Verdict::Suppress
                );
                // The same step calls lifecycle.failsafe().
                assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Closing);
                assert!(c.lifecycle.is_latched());
                let (progress, pre_teardown) = super::drain_to_completion_observed(&mut c);
                assert_eq!(
                    progress,
                    Progress::DrainedConfirmed,
                    "ADR 0015 C14: the report (Spontaneous, hook Emergency, Clean, both drains \
                     Drained, Stopped) confirms"
                );
                assert_eq!(
                    pre_teardown,
                    SessionState::Retired(RetireReason::HookLatched(LatchReason::Emergency))
                );
                assert_eq!(phase_of(&c), Phase::SafetyLatched);
                assert!(c.lifecycle.is_latched());
                assert!(!c.lifecycle.cleanup_failed());
                assert_eq!(slot_kind(&c), "empty");
                assert_eq!(c.status().route, SimulatedRoute::None);
                let journal = journal(&c);
                assert_eq!(journal.errors(), 0);
                assert_eq!(journal.releases(), journal.downs());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// C15: a worker fault (the fake sink rejecting the Down) has the same shape
// as C14, and the held entry is released in cleanup.
// ---------------------------------------------------------------------------

#[test]
fn c15_worker_fault_releases_the_held_entry_and_fails_the_drain() {
    let mut factory = simulated_factory();
    factory.script = vec![Err(SinkError::NativeRejected)];
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(
        feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    // Service delivers the rejected down; the same step observes the fault,
    // begins the fault close and calls failsafe().
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Closing);
    assert!(c.lifecycle.is_latched());
    let (progress, pre_teardown) = super::drain_to_completion_observed(&mut c);
    assert_eq!(
        progress,
        Progress::DrainedConfirmed,
        "ADR 0015 C15: the report (worker_fault EffectRejected, Clean) confirms"
    );
    assert!(matches!(
        pre_teardown,
        SessionState::Retired(RetireReason::WorkerFaulted(WorkerFault::EffectRejected))
    ));
    let journal = journal(&c);
    assert_eq!(journal.errors(), 1);
    assert_eq!(
        journal.releases(),
        1,
        "the held entry is released in cleanup"
    );
    assert_eq!(journal.downs(), 0, "the rejected down never landed");
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(slot_kind(&c), "empty");
}

// ---------------------------------------------------------------------------
// C16: observation loss in Sharing, in Preparing/Assembled, and with no
// session.
// ---------------------------------------------------------------------------

#[test]
fn c16_observation_loss_covers_every_live_state() {
    // In Sharing: fault close plus failsafe. ADR 0015 C16: the report
    // (origin ObservationLoss, observation_loss, Clean) confirms under the
    // latch.
    let mut c = sharing_coordinator(1);
    assert_eq!(
        call_observation_loss(&mut c),
        Progress::ObservationLossRecorded
    );
    assert!(c.lifecycle.is_latched());
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Draining { faulted: true, .. })
    ));
    let (progress, pre_teardown) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedConfirmed);
    assert_eq!(
        pre_teardown,
        SessionState::Retired(RetireReason::ObservationLoss)
    );
    assert!(c.lifecycle.is_latched());
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(phase_of(&c), Phase::SafetyLatched);

    // In Preparing/Assembled: the session records the loss (retiring the
    // Ready session), then failsafe fences the preparation; the drain
    // completes unconfirmed.
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(
        call_observation_loss(&mut c),
        Progress::ObservationLossRecorded
    );
    assert!(c.lifecycle.is_latched());
    assert!(c.lifecycle.waiting_for_preparation());
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::ObservationLoss))
    ));
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedUnconfirmed);
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::ObservationLoss)
    );

    // With no session: an unstarted preparation is fenced (the visible
    // effect is the fence, §5 "failsafe after the prepare fence")...
    let mut c = new_coordinator(1);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    assert_eq!(
        call_observation_loss(&mut c),
        Progress::CancelFenced,
        "no session recorded; the failsafe fences the preparation"
    );
    assert!(c.lifecycle.is_latched());
    assert!(c.lifecycle.waiting_for_preparation());
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    // ...and a paused owner is latched with no acquisition at all.
    let mut c = new_coordinator(1);
    assert_eq!(call_observation_loss(&mut c), Progress::Latched);
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert_eq!(c.factory.assembles, 0);
}

// ---------------------------------------------------------------------------
// C17: a drain timeout with a held route reservation.
// ---------------------------------------------------------------------------

#[test]
fn c17_held_reservation_times_out_the_drain_without_cleanup() {
    let mut c = sharing_coordinator(1);
    let epoch = active_epoch(&c);
    let gate = route_gate(&c);
    // The test holds one route reservation across the close.
    let reservation = gate.reserve(epoch).expect("reserve under the open epoch");
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert!(!gate.is_drained(epoch));
    // FakeClock passes the drain budget.
    let clock = clock_of(&c);
    clock.advance(DRAIN_BUDGET + 1);
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Retired(RetireReason::DrainTimeout))
    ));
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedUnconfirmed);
    assert_eq!(
        journal(&c).releases(),
        0,
        "no cleanup after a drain timeout"
    );
    assert_eq!(journal(&c).calls(), 0);
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::DrainTimeout)
    );
    // Dropping the reservation later changes nothing.
    drop(reservation);
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(c.lifecycle.cleanup_failed());
}

// ---------------------------------------------------------------------------
// C18: cleanup Incomplete after three failed release attempts.
// ---------------------------------------------------------------------------

#[test]
fn c18_incomplete_cleanup_retires_and_keeps_heads_stable() {
    let mut factory = simulated_factory();
    factory.script = vec![
        Ok(()),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(
        feed(&mut c, down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(journal(&c).downs(), 1);
    call_pause(&mut c);
    let (progress, pre_teardown) = super::drain_to_completion_observed(&mut c);
    assert_eq!(progress, Progress::DrainedUnconfirmed);
    assert_eq!(
        pre_teardown,
        SessionState::Retired(RetireReason::CleanupIncomplete)
    );
    let heads = journal(&c);
    assert_eq!(heads.errors(), 3);
    assert_eq!(heads.releases(), 0);
    assert_eq!(heads.calls(), 4, "one down plus three release attempts");
    let (calls, downs, errors) = (heads.calls(), heads.downs(), heads.errors());
    // Later steps leave the heads untouched.
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    let heads_after = journal(&c);
    assert_eq!(
        (
            heads_after.calls(),
            heads_after.downs(),
            heads_after.errors()
        ),
        (calls, downs, errors)
    );
    assert_eq!(
        c.status().route,
        SimulatedRoute::Failed(FailureCategory::CleanupIncomplete)
    );
}

// ---------------------------------------------------------------------------
// C19: retry_cleanup on a Failed slot, three times.
// ---------------------------------------------------------------------------

#[test]
fn c19_retry_cleanup_answers_false_three_times() {
    let mut factory = simulated_factory();
    factory.script = vec![
        Ok(()),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    feed(&mut c, down(super::SCAN_Q));
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_pause(&mut c);
    drain_to_completion(&mut c);
    assert_eq!(slot_kind(&c), "failed");
    let factory_count = c.factory.assembles;

    let mut previous = c.pending_drain;
    for _ in 0..3 {
        assert_eq!(call_retry(&mut c), Ok(Progress::RetryDeclined));
        let current = c.pending_drain;
        assert_ne!(previous, current, "each attempt gets a fresh DrainTicket");
        assert!(current.is_some());
        previous = current;
        assert_eq!(c.factory.assembles, factory_count, "factory unchanged");
        assert_eq!(phase_of(&c), Phase::Draining, "never Paused or Sharing");
        assert!(!matches!(slot_kind(&c), "sharing"));
        assert!(c.lifecycle.cleanup_failed());
    }
}

// ---------------------------------------------------------------------------
// C20: a TeardownIncomplete join gap poisons, and the factory is never
// invoked again, including after a retry.
// ---------------------------------------------------------------------------

#[test]
fn c20_teardown_gap_poisons_and_freezes_the_factory() {
    let mut factory = simulated_factory();
    factory.flaw = FactoryFlaw::HangHookJoin;
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    let factory_count = c.factory.assembles;
    call_pause(&mut c);
    assert_eq!(
        drain_to_completion(&mut c),
        Progress::DrainedUnconfirmed,
        "the missed join deadline is reported, never hidden"
    );
    assert!(c.poisoned, "ADR 0011 D14: never reinstall in this process");
    assert_eq!(c.status().route, SimulatedRoute::Poisoned);
    assert!(c.lifecycle.cleanup_failed());
    assert_eq!(slot_kind(&c), "failed");

    // The factory is never invoked again: steps, resume and a retry.
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Err(Rejection::Busy)
    );
    assert_eq!(call_retry(&mut c), Ok(Progress::RetryDeclined));
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    assert_eq!(c.factory.assembles, factory_count);
}

/// The ticket the slot holds, if any.
fn ticket_of(c: &TestCoordinator) -> kvm_agent_model::Ticket {
    match &c.slot {
        Slot::Preparing { ticket, .. }
        | Slot::Sharing { ticket, .. }
        | Slot::Closing { ticket, .. }
        | Slot::Failed { ticket, .. } => *ticket,
        Slot::Empty => panic!("no ticket in an empty slot"),
    }
}

/// The drain attempt the slot currently holds, if any.
fn drain_of(c: &super::TestCoordinator) -> Option<kvm_agent_model::DrainTicket> {
    match &c.slot {
        Slot::Closing { drain, .. } => Some(*drain),
        _ => c.pending_drain,
    }
}

// ---------------------------------------------------------------------------
// C21: stale completions are rejected without touching anything.
// ---------------------------------------------------------------------------

#[test]
fn c21_stale_completions_are_rejected_without_mutation() {
    // Cycle 1 to completion, capturing its ticket and drain.
    let mut c = sharing_coordinator(1);
    let t1 = ticket_of(&c);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    let d1 = drain_of(&c).expect("cycle 1 drain");
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);

    // Cycle 2 to a closing slot.
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    let gate = route_gate(&c);
    let gate_before = gate.snapshot();
    let lifecycle_before = lifecycle_of(&c);
    let slot_before = format!("{:?}", c.slot);
    let factory_before = c.factory.assembles;

    // An old cycle's prepared ticket.
    assert_eq!(
        c.complete_prepared(t1, true, TEST_READINESS_FIXTURE),
        Err(ModelRejected::StaleCompletion)
    );
    // An old cycle's DrainTicket.
    assert_eq!(
        c.complete_drained(d1, true),
        Err(ModelRejected::StaleCompletion)
    );
    // A ticket from a second Lifecycle::new(other).
    let mut other = Lifecycle::new(0x5150);
    let Effect::Prepare(t_other) = other.resume(TEST_READINESS_FIXTURE).expect("prepare") else {
        panic!("expected a prepare effect");
    };
    assert_eq!(
        c.complete_prepared(t_other, true, TEST_READINESS_FIXTURE),
        Err(ModelRejected::StaleCompletion)
    );
    // Everything is unchanged: lifecycle, slot, gates, factory counters.
    assert_eq!(lifecycle_of(&c), lifecycle_before);
    assert_eq!(gate.snapshot(), gate_before);
    assert_eq!(format!("{:?}", c.slot), slot_before);
    assert_eq!(c.factory.assembles, factory_before);

    // Complete cycle 2, then replay a duplicate of the last completion.
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    let d2 = c.pending_drain.expect("cycle 2 drain");
    let lifecycle_before = lifecycle_of(&c);
    assert_eq!(
        c.complete_drained(d2, true),
        Err(ModelRejected::StaleCompletion)
    );
    assert_eq!(lifecycle_of(&c), lifecycle_before);

    // A superseded attempt: from a Failed slot, the pre-retry drain is
    // stale once the retry's fresh attempt is current.
    let mut factory = simulated_factory();
    factory.script = vec![
        Ok(()),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut c = Coordinator::new(1, factory);
    call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_step(&mut c, TEST_READINESS_FIXTURE);
    feed(&mut c, down(super::SCAN_Q));
    call_step(&mut c, TEST_READINESS_FIXTURE);
    call_pause(&mut c);
    drain_to_completion(&mut c);
    assert_eq!(slot_kind(&c), "failed");
    let d_first = drain_of(&c).expect("the failed drain");
    assert_eq!(call_retry(&mut c), Ok(Progress::RetryDeclined));
    let lifecycle_before = lifecycle_of(&c);
    assert_eq!(
        c.complete_drained(d_first, true),
        Err(ModelRejected::StaleCompletion),
        "the superseded attempt cannot complete"
    );
    assert_eq!(lifecycle_of(&c), lifecycle_before);
}

// ---------------------------------------------------------------------------
// C22: a drained completion while preparation is outstanding.
// ---------------------------------------------------------------------------

#[test]
fn c22_drained_while_waiting_for_preparation_is_rejected() {
    let mut c = sharing_coordinator(1);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    let d1 = drain_of(&c).expect("cycle 1 drain");
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);

    // A cancelled preparation in cycle 2 leaves the model waiting.
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(call_pause(&mut c), Progress::CancelFenced);
    assert!(c.lifecycle.waiting_for_preparation());
    let lifecycle_before = lifecycle_of(&c);
    let slot_before = format!("{:?}", c.slot);
    assert_eq!(
        c.complete_drained(d1, true),
        Err(ModelRejected::PreparationOutstanding),
        "the coordinator rejects all completions while preparation is outstanding"
    );
    assert_eq!(lifecycle_of(&c), lifecycle_before);
    assert_eq!(format!("{:?}", c.slot), slot_before);
    // The fence still completes normally afterwards.
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert_eq!(phase_of(&c), Phase::Paused);
}

// ---------------------------------------------------------------------------
// C23: pause x2, failsafe after pause, pause after failsafe.
// ---------------------------------------------------------------------------

#[test]
fn c23_repeated_close_requests_issue_one_drain() {
    let mut c = sharing_coordinator(1);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    let drain_after_first = c.pending_drain;
    assert!(drain_after_first.is_some());
    assert_eq!(call_pause(&mut c), Progress::Idle, "pause x2");
    assert_eq!(c.pending_drain, drain_after_first, "one drain effect");
    assert_eq!(
        call_failsafe(&mut c),
        Progress::Idle,
        "failsafe after pause"
    );
    assert!(c.lifecycle.is_latched(), "the latch is visible");
    assert_eq!(c.pending_drain, drain_after_first, "still one drain");
    assert_eq!(call_pause(&mut c), Progress::Idle, "pause after failsafe");
    assert_eq!(c.pending_drain, drain_after_first);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
}

// ---------------------------------------------------------------------------
// C24: a spontaneous fault while a user-pause drain is in progress.
// ---------------------------------------------------------------------------

#[test]
fn c24_spontaneous_fault_during_user_pause_drain_latches() {
    // A user pause begins the drain; the emergency chord then fires against
    // the already-deactivated hook (a spontaneous fault discovered during
    // the close, like a late publish failure). The retirement with a fault
    // cause still calls failsafe — with effect None, because a drain is
    // already pending — and the latch becomes visible.
    let mut c = sharing_coordinator(1);
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert!(!c.lifecycle.is_latched(), "a user pause does not latch");
    // The hook is deactivated but still observes: the chord latches it and
    // faults the (already closed) gate best-effort.
    assert_eq!(
        feed(&mut c, down(super::SCAN_LCTRL)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    assert_eq!(
        feed(&mut c, down(super::SCAN_LALT)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    assert_eq!(
        feed(&mut c, down(super::SCAN_LSHIFT)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    assert_eq!(
        feed(&mut c, down(super::SCAN_F12)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    assert!(
        !c.lifecycle.is_latched(),
        "the owner has not observed the latch yet"
    );
    let (progress, pre_teardown) = super::drain_to_completion_observed(&mut c);
    assert_eq!(
        progress,
        Progress::DrainedConfirmed,
        "ADR 0015 C24: the report (origin Owner, hook Emergency, Clean, Stopped) confirms"
    );
    assert_eq!(
        pre_teardown,
        SessionState::Retired(RetireReason::HookLatched(LatchReason::Emergency))
    );
    assert!(
        c.lifecycle.is_latched(),
        "failsafe was called with effect None"
    );
    assert!(!c.lifecycle.cleanup_failed());
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(c.status().route, SimulatedRoute::None);
    assert_eq!(journal(&c).calls(), 0, "nothing was delivered or released");
}

// ---------------------------------------------------------------------------
// C25: engine identity is counter-derived, never instance-derived.
// ---------------------------------------------------------------------------

#[test]
fn c25_engine_identity_comes_from_the_crate_wide_counter() {
    // The isolated counter at u64::MAX refuses and never wraps.
    exhausted_counter_refuses();

    // Lifecycle instances 0, u64::MAX as u128 and u128::MAX all get
    // distinct nonzero ids unrelated to the instance.
    let instances: [u128; 3] = [0, u128::from(u64::MAX), u128::MAX];
    let mut ids: Vec<u64> = Vec::new();
    for instance in instances {
        let mut c = new_coordinator(instance);
        call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
        assert_eq!(
            call_step(&mut c, TEST_READINESS_FIXTURE),
            Progress::SessionReady
        );
        let id = c.factory.last_engine.expect("an engine id was allocated");
        assert_ne!(id, 0, "engine ids are nonzero");
        if let Ok(truncated) = u64::try_from(instance) {
            assert_ne!(id, truncated, "the id is never the truncated instance");
        }
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_ne!(ids[0], ids[2]);
    assert!(
        ids[0] < ids[1] && ids[1] < ids[2],
        "ids follow the crate-wide counter"
    );

    // Two simultaneously live coordinators receive distinct engine ids.
    let a = sharing_coordinator(7);
    let b = sharing_coordinator(8);
    assert_ne!(
        a.factory.last_engine.expect("a"),
        b.factory.last_engine.expect("b"),
        "live coordinators never share an engine id"
    );
    drop(a);
    drop(b);
}

// ---------------------------------------------------------------------------
// C26: two consecutive cycles get fresh gates; the old session is dropped.
// ---------------------------------------------------------------------------

#[test]
fn c26_two_cycles_get_fresh_gates_and_drop_the_old_session() {
    let mut c = sharing_coordinator(1);
    let old_route = route_gate(&c);
    let old_cleanup = Arc::clone(c.factory.cleanup_gate.as_ref().expect("cleanup gate"));
    assert_eq!(call_pause(&mut c), Progress::Closing);
    assert_eq!(drain_to_completion(&mut c), Progress::DrainedConfirmed);

    // The old session is dropped before the second S1: only the factory's
    // clones and the test's clones keep the gates alive.
    assert_eq!(Arc::strong_count(&old_route), 2, "old session dropped");
    assert_eq!(Arc::strong_count(&old_cleanup), 2, "old session dropped");
    assert_ne!(
        old_route.snapshot().mode,
        GateMode::Open,
        "the old route gate is not open"
    );

    // Cycle 2 assembles fresh gates.
    assert_eq!(
        call_resume(&mut c, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        call_step(&mut c, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    let new_route = route_gate(&c);
    let new_cleanup = Arc::clone(c.factory.cleanup_gate.as_ref().expect("cleanup gate"));
    assert!(!Arc::ptr_eq(&old_route, &new_route), "fresh route gate");
    assert!(
        !Arc::ptr_eq(&old_cleanup, &new_cleanup),
        "fresh cleanup gate"
    );
    assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Sharing);
}

// ---------------------------------------------------------------------------
// C27: an unlisted (effect x slot) pair, forced by in-crate construction,
// poisons without panic; the session is fault-closed and torn down.
// ---------------------------------------------------------------------------

#[test]
fn c27_unlisted_pairs_poison_without_panic() {
    // Case A: the model issues a Drain while the slot is Empty (a forced
    // drift: the model advanced to Sharing without the coordinator).
    let mut c = new_coordinator(1);
    let Effect::Prepare(ticket) = c
        .lifecycle
        .resume(TEST_READINESS_FIXTURE)
        .expect("model prepare")
    else {
        panic!("expected a prepare effect");
    };
    let _ = c
        .lifecycle
        .prepared(ticket, true, TEST_READINESS_FIXTURE)
        .expect("model sharing");
    assert_eq!(slot_kind(&c), "empty");
    assert_eq!(call_pause(&mut c), Progress::Idle, "breach, not a panic");
    assert!(c.poisoned);
    assert_eq!(c.status().route, SimulatedRoute::Poisoned);
    assert_eq!(phase_of(&c), Phase::Draining);
    assert!(
        c.lifecycle.cleanup_failed(),
        "the pending attempt reports false"
    );
    assert_eq!(slot_kind(&c), "empty");
    for _ in 0..4 {
        assert_eq!(call_step(&mut c, TEST_READINESS_FIXTURE), Progress::Idle);
    }
    assert_eq!(c.factory.assembles, 0, "the factory is never invoked");

    // Case B: a Paused model with a live Sharing slot. pause() returns
    // Effect::None, an unlisted pair for a Sharing slot: the session is
    // fault-closed and torn down through steps.
    let mut c = sharing_coordinator(1);
    c.lifecycle = Lifecycle::new(1); // forced drift: Paused model, live session
    assert_eq!(call_pause(&mut c), Progress::Idle, "breach, not a panic");
    assert!(c.poisoned);
    assert!(c.lifecycle.is_latched());
    assert_eq!(phase_of(&c), Phase::SafetyLatched);
    assert_eq!(slot_kind(&c), "empty");
    assert!(c.breach_session.is_some(), "the session is preserved");
    assert!(matches!(
        session_state_of(&c),
        Some(SessionState::Draining { faulted: true, .. })
    ));
    for _ in 0..16 {
        call_step(&mut c, TEST_READINESS_FIXTURE);
        if c.breach_session.is_none() {
            break;
        }
    }
    assert!(c.breach_session.is_none(), "the session was torn down");
    assert!(session_state_of(&c).is_none());
    assert_eq!(c.factory.assembles, 1, "no further factory call");
    check_invariants(&c);
}

#[test]
fn activated_route_is_revoked_before_returning_from_preparation_drift() {
    for cancelled in [false, true] {
        let mut c = new_coordinator(987);
        call_resume(&mut c, TEST_READINESS_FIXTURE).expect("prepare");
        call_step(&mut c, TEST_READINESS_FIXTURE);
        if cancelled {
            let _ = c.lifecycle.pause(); // drift without setting the slot fence
        } else {
            c.lifecycle = Lifecycle::new(988);
        }
        call_step(&mut c, TEST_READINESS_FIXTURE);
        assert!(c.poisoned);
        assert!(c.lifecycle.is_latched());
        let session = c
            .breach_session
            .as_ref()
            .expect("session retained for drain");
        assert!(matches!(session.state(), SessionState::Draining { .. }));
        assert_ne!(
            session.route_gate().snapshot().mode,
            kvm_keyboard_route::GateMode::Open
        );
        call_pause(&mut c);
        call_failsafe(&mut c);
        for _ in 0..16 {
            call_step(&mut c, TEST_READINESS_FIXTURE);
        }
        assert!(c.breach_session.is_none());
        assert_eq!(c.factory.assembles, 1);
    }
}

// ---------------------------------------------------------------------------
// C29: Debug and status of every public type in every state carry
// categories and counts only.
// ---------------------------------------------------------------------------

/// Renders `Debug` of a coordinator in each slot state, plus every public
/// category type, for the C29 redaction audit. The state machine drives the
/// coordinator across every slot variant, so the length is the matrix.
#[allow(clippy::too_many_lines)]
fn render_every_state(instance: u128) -> Vec<String> {
    let mut rendered: Vec<String> = Vec::new();

    let paused = new_coordinator(instance);
    rendered.push(format!("{paused:?}"));
    rendered.push(format!("{:?}", paused.status()));

    let mut preparing = new_coordinator(instance);
    call_resume(&mut preparing, TEST_READINESS_FIXTURE).expect("prepare");
    rendered.push(format!("{preparing:?}"));
    rendered.push(format!("{:?}", preparing.status()));

    let mut sharing = sharing_coordinator(instance);
    feed(&mut sharing, down(super::SCAN_Q));
    rendered.push(format!("{sharing:?}"));
    rendered.push(format!("{:?}", sharing.status()));

    assert_eq!(call_pause(&mut sharing), Progress::Closing);
    rendered.push(format!("{sharing:?}"));
    rendered.push(format!("{:?}", sharing.status()));

    let mut failed_factory = simulated_factory();
    failed_factory.script = vec![
        Ok(()),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut failed = Coordinator::new(instance, failed_factory);
    call_resume(&mut failed, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut failed, TEST_READINESS_FIXTURE);
    call_step(&mut failed, TEST_READINESS_FIXTURE);
    feed(&mut failed, down(super::SCAN_Q));
    call_step(&mut failed, TEST_READINESS_FIXTURE);
    call_pause(&mut failed);
    drain_to_completion(&mut failed);
    rendered.push(format!("{failed:?}"));
    rendered.push(format!("{:?}", failed.status()));

    let mut poisoned_factory = simulated_factory();
    poisoned_factory.flaw = FactoryFlaw::HangHookJoin;
    let mut poisoned = Coordinator::new(instance, poisoned_factory);
    call_resume(&mut poisoned, TEST_READINESS_FIXTURE).expect("prepare");
    call_step(&mut poisoned, TEST_READINESS_FIXTURE);
    call_step(&mut poisoned, TEST_READINESS_FIXTURE);
    call_pause(&mut poisoned);
    drain_to_completion(&mut poisoned);
    assert!(poisoned.poisoned);
    rendered.push(format!("{poisoned:?}"));
    rendered.push(format!("{:?}", poisoned.status()));

    // Every category enum in every variant.
    rendered.push(format!("{:?}", Evidence::SoftwareSimulation));
    rendered.push(format!(
        "{:?}",
        FactoryFailure {
            cause: FactoryCause::HookWarmup,
            teardown_confirmed: false,
        }
    ));
    for cause in [
        FactoryCause::EngineNotLocal,
        FactoryCause::EngineQueueNotEmpty,
        FactoryCause::EngineCapacityWrong,
        FactoryCause::GateConstruction,
        FactoryCause::GateMiswired,
        FactoryCause::WorkerWarmup,
        FactoryCause::HookWarmup,
    ] {
        rendered.push(format!("{cause:?}"));
    }
    for progress in [
        Progress::Idle,
        Progress::Preparing,
        Progress::SessionReady,
        Progress::Sharing,
        Progress::CancelFenced,
        Progress::Closing,
        Progress::FencedDrain,
        Progress::DrainAdvanced,
        Progress::DrainedConfirmed,
        Progress::DrainedUnconfirmed,
        Progress::RetryDeclined,
        Progress::Latched,
        Progress::ObservationLossRecorded,
    ] {
        rendered.push(format!("{progress:?}"));
    }
    for rejection in [
        Rejection::NotReady,
        Rejection::Busy,
        Rejection::SafetyLatched,
        Rejection::TicketExhausted,
        Rejection::NoCleanupRetry,
        Rejection::DrainAttemptExhausted,
        Rejection::StaleCompletion,
        Rejection::PreparationOutstanding,
    ] {
        rendered.push(format!("{rejection:?}"));
    }
    for route in [
        SimulatedRoute::None,
        SimulatedRoute::Preparing,
        SimulatedRoute::Open,
        SimulatedRoute::Closing,
        SimulatedRoute::Failed(FailureCategory::HookLatched),
        SimulatedRoute::Poisoned,
    ] {
        rendered.push(format!("{route:?}"));
    }
    for category in [
        FailureCategory::HookLatched,
        FailureCategory::WorkerFaulted,
        FailureCategory::ObservationLoss,
        FailureCategory::DrainTimeout,
        FailureCategory::CleanupDrainTimeout,
        FailureCategory::CleanupIncomplete,
        FailureCategory::ContendedClose,
        FailureCategory::ActivateFailed,
        FailureCategory::GateRejected,
        FailureCategory::FaultedClose,
        FailureCategory::PreconditionHeld,
        FailureCategory::SideClosed,
        FailureCategory::TeardownIncomplete,
        FailureCategory::PrepareUnconfirmed,
        FailureCategory::CloseUnconfirmed,
    ] {
        rendered.push(format!("{category:?}"));
    }
    // The Sharing and Closing renders above are the ADR 0015 C29 bound-route
    // renders: both slots carry the binding, and their redacted output must
    // not show route, epoch or instance material.
    rendered
}

#[test]
fn c29_debug_and_status_are_redacted_in_every_state() {
    const INSTANCE: u128 = 0x0ABC_DEF0_1122_3344_5566_7788_99AA_BBCD;
    let secrets = [
        "abcdef0112233445566778899aabbcd",
        "112233445566778899aabbcd",
        "ABCDEF0112233445566778899AABBCD",
        "2233445566778899",
    ];

    let rendered = render_every_state(INSTANCE);
    for text in &rendered {
        for secret in secrets {
            assert!(!text.to_lowercase().contains(secret), "leak in {text}");
        }
        assert!(
            !text.contains(|ch: char| ch.is_ascii_digit()),
            "a redacted category render carries a digit: {text}"
        );
    }
    // Spot-check exact forms.
    assert!(rendered[0].starts_with("Coordinator"));
    assert!(rendered[1].contains("SimulatedRoute::None"));
    assert!(rendered[4].contains("Slot::Sharing([REDACTED])"));
}
