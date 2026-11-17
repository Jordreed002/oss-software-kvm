//! ADR 0014 §7 acceptance matrix E1–E22 and E24 for the per-route close
//! report. E23 extends `l3_late_cleanup_ack_does_not_confirm_a_later_stop`
//! in `sim.rs` (software threads); E25 is the unmodified regression run.
//! Everything here uses direct sides and the fake clock: no hook, no
//! Win32, no native injection, no coordinator.

use std::sync::{Arc, Mutex};

use kvm_keymap::WinScan;
use kvm_session_gate::{Gate, Reservation};

use crate::hook_core::{HookAck, HookCommand, HookSignalsSnapshot, LatchReason};
use crate::publish::{EventSlot, FakePublisher};
use crate::raw::Verdict;
use crate::session::{
    CleanupEvidence, CloseCause, CloseOrigin, CloseReport, DirectHookSide, DirectWorkerSide,
    DrainFact, FakeClock, HookSide, JoinStatus, KeyboardSession, RetireReason, RouteId,
    SessionConfig, SessionError, SessionState, SideError, TeardownFact, TeardownGap, WorkerSide,
};
use crate::worker_core::{
    FakeSink, SinkError, WorkerAck, WorkerCommand, WorkerFault, WorkerSignalsSnapshot,
};

use super::{
    active_epoch, direct_session, direct_session_scripted, direct_session_with, down, e0_down,
    failing_cleanup_session, fake_hook, gates, message, sim_config, std_hook, worker,
    worker_scripted, NOW, SCAN_F12, SCAN_LALT, SCAN_LCTRL, SCAN_LSHIFT, SCAN_Q, SCAN_RALT,
    SCAN_RCTRL, SCAN_RSHIFT, USAGE_B, USAGE_Q,
};

/// Delivers one remote down of `scan`/`usage` to a direct worker side,
/// holding the key at the destination.
fn hold(
    worker: &mut DirectWorkerSide<FakeSink, FakeClock>,
    route: &Arc<Gate>,
    epoch: kvm_session_gate::Epoch,
    scan: u8,
    usage: u16,
) {
    worker.core().on_message(EventSlot::Published(message(
        route,
        epoch,
        WinScan::Plain(scan),
        usage,
        false,
    )));
}

// ---------------------------------------------------------------------------
// E1: a session with no route has no identity and no report, through
// teardown from Ready and from Unprepared.
// ---------------------------------------------------------------------------

#[test]
fn e01_no_route_no_report_through_teardown() {
    let mut session = direct_session();
    assert_eq!(session.route_id(), None);
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert_eq!(session.route_id(), None, "no identity appears on teardown");

    // A foreign id never produces a report either.
    let mut other = direct_session();
    other.activate().expect("activate");
    let foreign = other.route_id().expect("foreign route");
    assert_eq!(session.close_report(foreign), None);

    // Unprepared (test-only builder: the state is not publicly reachable).
    // The teardown branch stops without touching the sides.
    let (route, cleanup) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let mut unprepared = KeyboardSession::test_unprepared(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(fake_hook(&route, &[])),
        DirectWorkerSide::new(worker(&route, &cleanup), receiver),
    );
    assert_eq!(unprepared.state(), SessionState::Unprepared);
    assert_eq!(unprepared.route_id(), None);
    assert!(matches!(unprepared.teardown(), SessionState::Stopped));
    assert_eq!(unprepared.route_id(), None);
    assert_eq!(unprepared.close_report(foreign), None);
}

// ---------------------------------------------------------------------------
// E2: no report while the route is active (F2).
// ---------------------------------------------------------------------------

#[test]
fn e02_no_report_while_active() {
    let mut session = direct_session();
    session.activate().expect("activate");
    let route = session.route_id().expect("route id after activate");
    assert_eq!(session.close_report(route), None, "F2");
    assert!(matches!(session.state(), SessionState::Active { .. }));
}

// ---------------------------------------------------------------------------
// E3: a clean close confirms only after teardown recorded Stopped.
// ---------------------------------------------------------------------------

#[test]
fn e03_clean_close_confirms_only_after_teardown() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
    session.activate().expect("activate");
    let route = session.route_id().expect("route");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.settle(8), SessionState::Ready));
    let report = session.close_report(route).expect("report after settle");
    assert!(report.is_settled());
    assert_eq!(report.origin(), CloseOrigin::Owner);
    assert_eq!(report.route_drain(), DrainFact::Drained);
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.cleanup_drain(), DrainFact::Drained);
    assert_eq!(report.retirement(), None);
    assert_eq!(report.teardown(), TeardownFact::NotRun);
    assert!(!report.software_cleanup_confirmed());
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let report = session
        .close_report(route)
        .expect("report survives teardown (F5)");
    assert_eq!(report.teardown(), TeardownFact::Stopped);
    assert!(report.software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E4: one remotely held key costs exactly one release during the close,
// with no other sink submission.
// ---------------------------------------------------------------------------

#[test]
fn e04_held_key_close_submits_exactly_one_release() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    let calls_before = journal.calls();
    let downs_before = journal.downs();
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.settle(8), SessionState::Ready));
    let route = session.route_id().expect("route");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(journal.releases(), 1, "exactly one release");
    assert_eq!(
        journal.calls() - calls_before,
        1,
        "the close's only sink call is the release"
    );
    assert_eq!(
        journal.downs(),
        downs_before,
        "zero submit (no route effect) during the close"
    );
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert!(session
        .close_report(route)
        .expect("report")
        .software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E5: the emergency chord, for every Ctrl/Alt/Shift side, with a key held:
// Spontaneous origin, the latch visible, clean cleanup, retirement kept
// through teardown (M5), confirmed true.
// ---------------------------------------------------------------------------

#[test]
fn e05_emergency_chord_cleanup_confirms_with_latch_visible() {
    let ctrl_variants: [(u32, bool); 2] = [(SCAN_LCTRL, false), (SCAN_RCTRL, true)];
    let alt_variants: [(u32, bool); 2] = [(SCAN_LALT, false), (SCAN_RALT, true)];
    let shift_variants: [(u32, bool); 2] = [(SCAN_LSHIFT, false), (SCAN_RSHIFT, false)];
    for (ctrl, ctrl_e0) in ctrl_variants {
        for (alt, alt_e0) in alt_variants {
            for (shift, shift_e0) in shift_variants {
                let (route_gate, cleanup_gate) = gates();
                let (mut session, journal) =
                    direct_session_scripted(&route_gate, &cleanup_gate, &[]);
                session.activate().expect("activate");
                let epoch = active_epoch(&session);
                hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
                {
                    let hook = session.hook_side().core();
                    let press =
                        |hook: &mut crate::hook_core::HookCore<FakePublisher, FakeClock>,
                         scan: u32,
                         e0: bool| {
                            let _ = hook.on_keyboard(if e0 { e0_down(scan) } else { down(scan) });
                        };
                    press(hook, ctrl, ctrl_e0);
                    press(hook, alt, alt_e0);
                    press(hook, shift, shift_e0);
                    let _ = hook.on_keyboard(down(SCAN_F12));
                }
                assert_eq!(
                    session.hook_side().signals().latch,
                    Some(LatchReason::Emergency)
                );
                assert_eq!(
                    session.settle(16),
                    SessionState::Retired(RetireReason::HookLatched(LatchReason::Emergency))
                );
                let route = session.route_id().expect("route");
                let report = session.close_report(route).expect("report");
                assert_eq!(report.origin(), CloseOrigin::Spontaneous);
                assert_eq!(report.hook_latch(), Some(LatchReason::Emergency));
                assert_eq!(report.route_drain(), DrainFact::Drained);
                assert_eq!(report.cleanup(), CleanupEvidence::Clean);
                assert_eq!(report.cleanup_drain(), DrainFact::Drained);
                assert_eq!(
                    report.retirement(),
                    Some(RetireReason::HookLatched(LatchReason::Emergency))
                );
                assert_eq!(journal.releases(), 1);
                assert!(
                    matches!(session.teardown(), SessionState::Stopped),
                    "M5: the reason drops from the state"
                );
                let report = session
                    .close_report(route)
                    .expect("report survives teardown");
                assert_eq!(
                    report.retirement(),
                    Some(RetireReason::HookLatched(LatchReason::Emergency)),
                    "M5: the reason survives in the report"
                );
                assert_eq!(report.teardown(), TeardownFact::Stopped);
                assert!(report.software_cleanup_confirmed());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// E6: a worker fault (NativeRejected on a Down, entry retained) with a
// clean cleanup confirms; the fault stays visible beside it.
// ---------------------------------------------------------------------------

#[test]
fn e06_worker_fault_clean_cleanup_confirms() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, journal) = direct_session_scripted(
        &route_gate,
        &cleanup_gate,
        &[Err(SinkError::NativeRejected)],
    );
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    assert_eq!(
        session.worker_side().signals().fault,
        Some(WorkerFault::EffectRejected)
    );
    assert_eq!(
        session.settle(16),
        SessionState::Retired(RetireReason::WorkerFaulted(WorkerFault::EffectRejected))
    );
    let route = session.route_id().expect("route");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.origin(), CloseOrigin::Spontaneous);
    assert_eq!(report.worker_fault(), Some(WorkerFault::EffectRejected));
    assert_eq!(report.route_drain(), DrainFact::Drained);
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.cleanup_drain(), DrainFact::Drained);
    assert_eq!(
        report.retirement(),
        Some(RetireReason::WorkerFaulted(WorkerFault::EffectRejected))
    );
    assert_eq!(journal.releases(), 1, "the retained entry is released");
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert!(session
        .close_report(route)
        .expect("report")
        .software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E7: an owner-requested fault close with two held keys, releases Ok.
// ---------------------------------------------------------------------------

#[test]
fn e07_owner_fault_close_two_keys_clean_confirms() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    hold(session.worker_side(), &route_gate, epoch, 0x30, USAGE_B);
    session.begin_close(CloseCause::Fault).expect("fault close");
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::FaultedClose)
    );
    let route = session.route_id().expect("route");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.origin(), CloseOrigin::OwnerFault);
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.retirement(), Some(RetireReason::FaultedClose));
    assert_eq!(journal.releases(), 2);
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert!(session
        .close_report(route)
        .expect("report")
        .software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E8: a latch set before the close, then a cleanup that cannot release:
// the state keeps today's masked reason, the report shows the incomplete
// cleanup beside the latch (E-1).
// ---------------------------------------------------------------------------

#[test]
fn e08_latch_does_not_mask_incomplete_cleanup_in_report() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _journal) = direct_session_scripted(
        &route_gate,
        &cleanup_gate,
        &[
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));
    session.begin_close(CloseCause::Normal).expect("close");
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::HookLatched(LatchReason::PublishFull)),
        "E-1: the state stays exactly as today"
    );
    let route = session.route_id().expect("route");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.hook_latch(), Some(LatchReason::PublishFull));
    assert_eq!(report.cleanup(), CleanupEvidence::Incomplete { held: 1 });
    assert_eq!(
        report.retirement(),
        Some(RetireReason::HookLatched(LatchReason::PublishFull))
    );
    assert!(!report.software_cleanup_confirmed());
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert!(!session
        .close_report(route)
        .expect("report")
        .software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E9: a latch plus an unacknowledged cleanup transport (the m1 second
// case): the state keeps HookLatched, the report shows Unacknowledged with
// side_lost false (E-2).
// ---------------------------------------------------------------------------

#[test]
fn e09_unacknowledged_cleanup_keeps_latched_state_side_lost_false() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _guard, _clock) =
        failing_cleanup_session(&route_gate, &cleanup_gate, SideError::Timeout, false);
    session.activate().expect("activate");
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::HookLatched(LatchReason::PublishFull)),
        "E-2: the state stays exactly as today"
    );
    let route = session.route_id().expect("route");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.cleanup(), CleanupEvidence::Unacknowledged);
    assert!(!report.side_lost(), "no Deactivate/Close transport failed");
    assert_eq!(report.cleanup_drain(), DrainFact::Drained);
    assert!(!report.software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E10: a late completion. The wrapper runs the real cleanup pass on the
// inner core and then reports a transport timeout: the inner core ends
// empty and the journal shows the release, but the report stays
// Unacknowledged forever (E-3, E-4).
// ---------------------------------------------------------------------------

/// A worker side whose cleanup dispatch runs the real pass on the inner
/// core and then fails the transport — a worker that finished cleanly
/// after the owner's bounded wait expired. Every other command applies to
/// the wrapped direct side.
struct LateCompletingWorker {
    inner: DirectWorkerSide<FakeSink, FakeClock>,
}

impl LateCompletingWorker {
    fn deliver(&mut self, slot: EventSlot) {
        self.inner.core().on_message(slot);
    }

    fn held_len(&mut self) -> usize {
        self.inner.core().held_len()
    }
}

impl crate::session::WorkerSide for LateCompletingWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        if let WorkerCommand::Cleanup(epoch) = command {
            // The pass really runs to completion; the owner never sees the
            // acknowledgement.
            let _ = self.inner.core().on_cleanup(epoch);
            return Err(SideError::Timeout);
        }
        self.inner.send(command)
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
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

#[test]
fn e10_late_completion_stays_unacknowledged() {
    let (route_gate, cleanup_gate) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let (worker_core, journal) = worker_scripted(&route_gate, &cleanup_gate, &[]);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(fake_hook(&route_gate, &[])),
        LateCompletingWorker {
            inner: DirectWorkerSide::new(worker_core, receiver),
        },
    )
    .expect("assembles");
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let route = session.route_id().expect("route");
    session.worker_side().deliver(EventSlot::Published(message(
        &route_gate,
        epoch,
        WinScan::Plain(0x10),
        USAGE_Q,
        false,
    )));
    session.begin_close(CloseCause::Normal).expect("close");
    assert_eq!(
        session.settle(16),
        SessionState::Retired(RetireReason::SideClosed)
    );
    // The worker really finished: inner core empty, release journalled.
    assert_eq!(session.worker_side().held_len(), 0);
    assert_eq!(journal.releases(), 1);
    // E-3: `worker_held()` was never refreshed by the lost acknowledgement
    // and proves nothing.
    assert_eq!(
        session.worker_held(),
        0,
        "the stale acknowledged count survived the lost ack"
    );
    let before = session.close_report(route).expect("report");
    assert_eq!(before.cleanup(), CleanupEvidence::Unacknowledged);
    assert!(!before.software_cleanup_confirmed());
    // Late pumps, counters and teardown cannot upgrade it (E-4).
    for _ in 0..64 {
        session.pump();
    }
    assert_eq!(
        session.close_report(route),
        Some(before),
        "no pump changes any fact"
    );
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let after = session.close_report(route).expect("report");
    // Identical except the single teardown write.
    assert_eq!(after.route(), before.route());
    assert_eq!(after.origin(), before.origin());
    assert_eq!(after.route_drain(), before.route_drain());
    assert_eq!(after.cleanup(), before.cleanup());
    assert_eq!(after.cleanup_drain(), before.cleanup_drain());
    assert_eq!(after.hook_latch(), before.hook_latch());
    assert_eq!(after.worker_fault(), before.worker_fault());
    assert!(!after.observation_loss());
    assert!(!after.contended_close());
    assert!(!after.side_lost());
    assert!(!after.cleanup_gate_rejected());
    assert_eq!(after.retirement(), before.retirement());
    assert_eq!(after.is_settled(), before.is_settled());
    assert_eq!(after.teardown(), TeardownFact::Stopped);
    assert!(!after.software_cleanup_confirmed());
    // A second teardown call never overwrites the first report.
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert_eq!(session.close_report(route), Some(after));
}

// ---------------------------------------------------------------------------
// E11: an unacknowledged cleanup with a held cleanup guard across the
// deadline; the snapshot freezes.
// ---------------------------------------------------------------------------

#[test]
fn e11_ack_failure_guard_held_deadline_freezes_snapshot() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, guard, clock) =
        failing_cleanup_session(&route_gate, &cleanup_gate, SideError::Timeout, true);
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    let route = session.route_id().expect("route");
    clock.advance(250_000_000 + 1);
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
    let snapshot = session.close_report(route).expect("report");
    assert_eq!(snapshot.cleanup(), CleanupEvidence::Unacknowledged);
    assert_eq!(snapshot.cleanup_drain(), DrainFact::DeadlineExpired);
    assert_eq!(
        snapshot.retirement(),
        Some(RetireReason::CleanupDrainTimeout)
    );
    assert!(!snapshot.software_cleanup_confirmed());
    session.worker_side().release_guard();
    assert_eq!(
        session.close_report(route),
        Some(snapshot),
        "releasing the guard changes nothing"
    );
    let _ = guard;
}

// ---------------------------------------------------------------------------
// E12: a Clean acknowledgement whose wrapper holds one cleanup reservation
// reserved before acking: the cleanup drain misses its deadline and
// confirmation stays false even though cleanup is Clean.
// ---------------------------------------------------------------------------

/// A worker side that acknowledges cleanup through the real pass (Clean)
/// while holding one real cleanup reservation reserved before the
/// acknowledgement returns.
struct GuardHoldingWorker {
    inner: DirectWorkerSide<FakeSink, FakeClock>,
    cleanup_gate: Arc<Gate>,
    guard: Arc<Mutex<Option<Reservation>>>,
}

impl GuardHoldingWorker {
    fn release_guard(&self) {
        *self.guard.lock().expect("guard") = None;
    }
}

impl crate::session::WorkerSide for GuardHoldingWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        if let WorkerCommand::Cleanup(epoch) = command {
            let ack = self.inner.send(command);
            if let Ok(WorkerAck::Cleanup { .. }) = ack {
                *self.guard.lock().expect("guard") = self.cleanup_gate.reserve(epoch).ok();
            }
            ack
        } else {
            self.inner.send(command)
        }
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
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

#[test]
fn e12_clean_ack_with_late_reservation_misses_cleanup_drain() {
    let (route_gate, cleanup_gate) = gates();
    let clock = FakeClock::new(NOW);
    let guard = Arc::new(Mutex::new(None));
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let (worker_core, _journal) = worker_scripted(&route_gate, &cleanup_gate, &[]);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        clock.clone(),
        DirectHookSide::new(fake_hook(&route_gate, &[])),
        GuardHoldingWorker {
            inner: DirectWorkerSide::new(worker_core, receiver),
            cleanup_gate: Arc::clone(&cleanup_gate),
            guard: Arc::clone(&guard),
        },
    )
    .expect("assembles");
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(
        matches!(session.pump(), SessionState::Cleaning { .. }),
        "the Clean ack landed and the guard is held"
    );
    let route = session.route_id().expect("route");
    clock.advance(250_000_000 + 1);
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
    let snapshot = session.close_report(route).expect("report");
    assert_eq!(snapshot.cleanup(), CleanupEvidence::Clean);
    assert_eq!(snapshot.cleanup_drain(), DrainFact::DeadlineExpired);
    assert_eq!(
        snapshot.retirement(),
        Some(RetireReason::CleanupDrainTimeout)
    );
    assert!(!snapshot.software_cleanup_confirmed());
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let report = session.close_report(route).expect("report");
    assert_eq!(report.teardown(), TeardownFact::Stopped);
    assert!(!report.software_cleanup_confirmed());
    session.worker_side().release_guard();
    assert_eq!(session.close_report(route), Some(report));
}

// ---------------------------------------------------------------------------
// E13: a route reservation held across the drain deadline (the a17
// pattern): no cleanup runs at all, and dropping the reservation later
// changes nothing.
// ---------------------------------------------------------------------------

#[test]
fn e13_route_reservation_past_deadline_runs_no_cleanup() {
    let (route_gate, cleanup_gate) = gates();
    let (hook, receiver) = std_hook(&route_gate, 8);
    let clock = FakeClock::new(NOW);
    let (_unused_sender, dummy) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let (worker_core, journal) = worker_scripted(&route_gate, &cleanup_gate, &[]);
    let mut session = KeyboardSession::assemble(
        SessionConfig {
            park: None,
            drain_budget_nanos: 1000,
            ..SessionConfig::default()
        },
        clock.clone(),
        DirectHookSide::new(hook),
        DirectWorkerSide::new(worker_core, dummy),
    )
    .expect("assembles");
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let route = session.route_id().expect("route");
    assert_eq!(
        session.hook_side().core().on_keyboard(down(SCAN_Q)),
        Verdict::Suppress
    );
    assert!(
        !route_gate.is_drained(epoch),
        "the message fences the drain"
    );
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Draining { .. }));
    clock.advance(1001);
    assert_eq!(
        session.pump(),
        SessionState::Retired(RetireReason::DrainTimeout)
    );
    let snapshot = session.close_report(route).expect("report");
    assert_eq!(snapshot.route_drain(), DrainFact::DeadlineExpired);
    assert_eq!(snapshot.cleanup(), CleanupEvidence::NotRun);
    assert_eq!(snapshot.cleanup_drain(), DrainFact::NotStarted);
    assert_eq!(journal.releases(), 0, "zero releases");
    // The parked message and its reservation go away later; nothing moves.
    drop(receiver);
    assert_eq!(
        route_gate.snapshot().in_flight,
        0,
        "the reservation really dropped"
    );
    assert_eq!(
        session.close_report(route),
        Some(snapshot),
        "dropping the reservation changes nothing"
    );
}

// ---------------------------------------------------------------------------
// E14: teardown closes (clock frozen, guards held) from Active and from
// Cleaning: drains are Abandoned, retirement forced, teardown Stopped —
// the stops really were confirmed under a forced Retired state.
// ---------------------------------------------------------------------------

#[test]
fn e14_teardown_close_abandons_drains_records_confirmed_stops() {
    // From Active with a route reservation held across a frozen clock.
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let route = session.route_id().expect("route");
    let reservation = session
        .route_gate()
        .reserve(epoch)
        .expect("reserve under the open epoch");
    assert_eq!(
        session.teardown(),
        SessionState::Retired(RetireReason::DrainTimeout),
        "forced retirement, unchanged"
    );
    let report = session.close_report(route).expect("report");
    assert_eq!(report.origin(), CloseOrigin::Teardown);
    assert_eq!(report.route_drain(), DrainFact::Abandoned);
    assert_eq!(report.cleanup(), CleanupEvidence::NotRun);
    assert_eq!(report.cleanup_drain(), DrainFact::NotStarted);
    assert_eq!(report.retirement(), Some(RetireReason::DrainTimeout));
    assert_eq!(
        report.teardown(),
        TeardownFact::Stopped,
        "the stops and joins were confirmed under the forced retirement"
    );
    assert!(report.is_settled());
    assert!(!report.software_cleanup_confirmed());
    drop(reservation);
    assert_eq!(session.close_report(route), Some(report));

    // From Cleaning with a held cleanup guard (the m1 rig), frozen clock.
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _guard, _clock) =
        failing_cleanup_session(&route_gate, &cleanup_gate, SideError::Timeout, true);
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    let route = session.route_id().expect("route");
    assert_eq!(
        session.teardown(),
        SessionState::Retired(RetireReason::CleanupDrainTimeout),
        "L4: a cleanup drain that never confirmed, unchanged"
    );
    let report = session.close_report(route).expect("report");
    assert_eq!(report.cleanup(), CleanupEvidence::Unacknowledged);
    assert_eq!(report.cleanup_drain(), DrainFact::Abandoned);
    assert_eq!(report.retirement(), Some(RetireReason::CleanupDrainTimeout));
    assert_eq!(report.teardown(), TeardownFact::Stopped);
    assert!(!report.software_cleanup_confirmed());
    session.worker_side().release_guard();
    assert_eq!(session.close_report(route), Some(report));
}

// ---------------------------------------------------------------------------
// E15: reused generations. Two fresh sessions, first open each: distinct
// ids, no cross answers, before and after drops (F4).
// ---------------------------------------------------------------------------

#[test]
fn e15_reused_generations_never_cross_answer() {
    let (route_a, cleanup_a) = gates();
    let (route_b, cleanup_b) = gates();
    let mut session_a = direct_session_with(
        &route_a,
        &cleanup_a,
        fake_hook(&route_a, &[]),
        worker(&route_a, &cleanup_a),
    );
    let mut session_b = direct_session_with(
        &route_b,
        &cleanup_b,
        fake_hook(&route_b, &[]),
        worker(&route_b, &cleanup_b),
    );
    session_a.activate().expect("activate a");
    session_b.activate().expect("activate b");
    let id_a = session_a.route_id().expect("a");
    let id_b = session_b.route_id().expect("b");
    assert_ne!(id_a, id_b, "distinct gate instances, equal generations");
    assert_eq!(session_a.close_report(id_b), None);
    assert_eq!(session_b.close_report(id_a), None);
    session_a.begin_close(CloseCause::Normal).expect("close a");
    session_b.begin_close(CloseCause::Normal).expect("close b");
    assert!(matches!(session_a.settle(8), SessionState::Ready));
    assert!(matches!(session_b.settle(8), SessionState::Ready));
    let _ = session_a.close_report(id_a).expect("own report");
    assert_eq!(session_a.close_report(id_b), None, "F4");
    assert_eq!(session_b.close_report(id_a), None, "F4");
    drop(session_a);
    drop(session_b);
    // A third session built after both are dropped never answers for the
    // old ids, before and after its own activation.
    let mut session_c = direct_session();
    assert_eq!(session_c.close_report(id_a), None);
    assert_eq!(session_c.close_report(id_b), None);
    session_c.activate().expect("activate c");
    let id_c = session_c.route_id().expect("c");
    assert_ne!(id_c, id_a);
    assert_ne!(id_c, id_b);
    assert_eq!(session_c.close_report(id_a), None);
    assert_eq!(session_c.close_report(id_b), None);
}

// ---------------------------------------------------------------------------
// E16: stale clean within one session. A new route discards the previous
// clean report (F1); during the second close no snapshot shows Clean.
// ---------------------------------------------------------------------------

#[test]
fn e16_new_route_discards_stale_clean() {
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _journal) = direct_session_scripted(
        &route_gate,
        &cleanup_gate,
        &[
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    session.activate().expect("activate");
    let r1 = session.route_id().expect("r1");
    session.begin_close(CloseCause::Normal).expect("close 1");
    assert!(matches!(session.settle(8), SessionState::Ready));
    assert_eq!(
        session.close_report(r1).expect("clean close 1").cleanup(),
        CleanupEvidence::Clean
    );
    assert!(matches!(
        session.activate().expect("activate r2"),
        SessionState::Active { .. }
    ));
    let r2 = session.route_id().expect("r2");
    assert_ne!(r1, r2);
    assert_eq!(session.close_report(r1), None, "F1: discarded on open");
    assert_eq!(session.close_report(r2), None, "F2: none while active");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    session.begin_close(CloseCause::Normal).expect("close 2");
    loop {
        let state = session.pump();
        if let Some(report) = session.close_report(r2) {
            assert_ne!(
                report.cleanup(),
                CleanupEvidence::Clean,
                "no snapshot of close 2 shows Clean"
            );
        }
        if !matches!(
            state,
            SessionState::Draining { .. } | SessionState::Cleaning { .. }
        ) {
            break;
        }
    }
    assert_eq!(
        session.state(),
        SessionState::Retired(RetireReason::CleanupIncomplete)
    );
    let final_report = session.close_report(r2).expect("r2 report");
    assert_eq!(
        final_report.cleanup(),
        CleanupEvidence::Incomplete { held: 1 }
    );
    assert_eq!(session.close_report(r1), None, "stays None");
}

// ---------------------------------------------------------------------------
// E17: observation loss in Active, Draining, Cleaning (after a Clean ack)
// and Ready (after a settled clean close). The fact is recorded; cleanup
// evidence is not rewritten; confirmation follows only §3.
// ---------------------------------------------------------------------------

#[test]
fn e17_observation_loss_recorded_without_rewriting_cleanup() {
    // In Active: the fault close runs under origin ObservationLoss.
    {
        let (route_gate, cleanup_gate) = gates();
        let (mut session, journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
        session.activate().expect("activate");
        let epoch = active_epoch(&session);
        let route = session.route_id().expect("route");
        hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
        assert!(matches!(
            session.record_observation_loss(),
            SessionState::Draining { faulted: true, .. }
        ));
        assert_eq!(
            session.settle(8),
            SessionState::Retired(RetireReason::ObservationLoss)
        );
        let report = session.close_report(route).expect("report");
        assert!(report.observation_loss());
        assert_eq!(report.origin(), CloseOrigin::ObservationLoss);
        assert_eq!(report.cleanup(), CleanupEvidence::Clean);
        assert_eq!(journal.releases(), 1);
        assert!(matches!(session.teardown(), SessionState::Stopped));
        assert!(
            session
                .close_report(route)
                .expect("report")
                .software_cleanup_confirmed(),
            "§3: observation loss is not an input"
        );
    }
    // In Draining: owner-origin close, observation loss recorded mid-drain.
    {
        let mut session = direct_session();
        session.activate().expect("activate");
        let route = session.route_id().expect("route");
        session.begin_close(CloseCause::Normal).expect("close");
        assert!(matches!(
            session.record_observation_loss(),
            SessionState::Draining { faulted: true, .. }
        ));
        assert_eq!(
            session.settle(8),
            SessionState::Retired(RetireReason::ObservationLoss)
        );
        let report = session.close_report(route).expect("report");
        assert!(report.observation_loss());
        assert_eq!(report.origin(), CloseOrigin::Owner);
        assert_eq!(report.cleanup(), CleanupEvidence::Clean);
        assert_eq!(report.retirement(), Some(RetireReason::ObservationLoss));
    }
    // In Cleaning after a Clean ack: the faulted cleanup epoch still drains.
    {
        let (route_gate, cleanup_gate) = gates();
        let (mut session, journal) = direct_session_scripted(&route_gate, &cleanup_gate, &[]);
        session.activate().expect("activate");
        let epoch = active_epoch(&session);
        let route = session.route_id().expect("route");
        hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
        session.begin_close(CloseCause::Normal).expect("close");
        assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
        assert_eq!(journal.releases(), 1, "the Clean ack already landed");
        assert!(matches!(
            session.record_observation_loss(),
            SessionState::Cleaning { faulted: true, .. }
        ));
        assert_eq!(
            session.settle(8),
            SessionState::Retired(RetireReason::ObservationLoss)
        );
        let report = session.close_report(route).expect("report");
        assert!(report.observation_loss());
        assert_eq!(
            report.cleanup(),
            CleanupEvidence::Clean,
            "evidence not rewritten"
        );
        assert_eq!(report.retirement(), Some(RetireReason::ObservationLoss));
    }
    // In Ready after a settled clean close: the same route's report gains
    // the retirement, keeps its clean evidence, and still confirms.
    {
        let mut session = direct_session();
        session.activate().expect("activate");
        let route = session.route_id().expect("route");
        session.begin_close(CloseCause::Normal).expect("close");
        assert!(matches!(session.settle(8), SessionState::Ready));
        assert_eq!(
            session.close_report(route).expect("report").cleanup(),
            CleanupEvidence::Clean
        );
        assert_eq!(
            session.record_observation_loss(),
            SessionState::Retired(RetireReason::ObservationLoss)
        );
        let report = session.close_report(route).expect("same route's report");
        assert!(report.observation_loss());
        assert_eq!(report.cleanup(), CleanupEvidence::Clean);
        assert_eq!(report.retirement(), Some(RetireReason::ObservationLoss));
        assert!(matches!(session.teardown(), SessionState::Stopped));
        assert!(session
            .close_report(route)
            .expect("report")
            .software_cleanup_confirmed());
    }
}

// ---------------------------------------------------------------------------
// E18: a wrapper hook refusing Activate forces the rollback: the report
// exists under origin ActivationRollback and never confirms, even clean.
// ---------------------------------------------------------------------------

/// A hook side whose `Activate` transport fails, forcing the rollback path.
/// Every other command applies to the wrapped direct side.
struct RefusingHook {
    inner: DirectHookSide<FakePublisher, FakeClock>,
}

impl crate::session::HookSide for RefusingHook {
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError> {
        if matches!(command, HookCommand::Activate(_)) {
            return Err(SideError::Closed);
        }
        self.inner.send(command)
    }

    fn signals(&self) -> HookSignalsSnapshot {
        self.inner.signals()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.inner.route_gate()
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

#[test]
fn e18_activation_rollback_reported_never_confirmed() {
    let (route_gate, cleanup_gate) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        RefusingHook {
            inner: DirectHookSide::new(fake_hook(&route_gate, &[])),
        },
        DirectWorkerSide::new(worker(&route_gate, &cleanup_gate), receiver),
    )
    .expect("assembles");
    assert_eq!(session.activate(), Err(SessionError::ActivationFailed));
    let route = session.route_id().expect("the rollback opened a route");
    assert_eq!(
        session.state(),
        SessionState::Retired(RetireReason::ActivateFailed)
    );
    let report = session.close_report(route).expect("rollback report");
    assert_eq!(report.origin(), CloseOrigin::ActivationRollback);
    assert_eq!(report.route_drain(), DrainFact::Drained);
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(report.cleanup_drain(), DrainFact::Drained);
    assert_eq!(report.retirement(), Some(RetireReason::ActivateFailed));
    assert!(
        !report.software_cleanup_confirmed(),
        "excluded even when cleanup is Clean"
    );
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let report = session.close_report(route).expect("report");
    assert_eq!(report.teardown(), TeardownFact::Stopped);
    assert!(!report.software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E19: a Close transport whose send fails while cleanup reports Clean:
// side_lost excludes confirmation (§3).
// ---------------------------------------------------------------------------

/// A worker side whose `Close` command is applied to the wrapped core and
/// then reported as a transport failure — the transport lost the Close.
struct CloseLosingWorker {
    inner: DirectWorkerSide<FakeSink, FakeClock>,
}

impl CloseLosingWorker {
    fn deliver(&mut self, slot: EventSlot) {
        self.inner.core().on_message(slot);
    }
}

impl crate::session::WorkerSide for CloseLosingWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        if matches!(command, WorkerCommand::Close(_)) {
            let _ = self.inner.send(command);
            return Err(SideError::Closed);
        }
        self.inner.send(command)
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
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

#[test]
fn e19_side_lost_close_never_confirms() {
    let (route_gate, cleanup_gate) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let (worker_core, journal) = worker_scripted(&route_gate, &cleanup_gate, &[]);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(fake_hook(&route_gate, &[])),
        CloseLosingWorker {
            inner: DirectWorkerSide::new(worker_core, receiver),
        },
    )
    .expect("assembles");
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let route = session.route_id().expect("route");
    session.worker_side().deliver(EventSlot::Published(message(
        &route_gate,
        epoch,
        WinScan::Plain(0x10),
        USAGE_Q,
        false,
    )));
    session.begin_close(CloseCause::Normal).expect("close");
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::SideClosed)
    );
    let report = session.close_report(route).expect("report");
    assert!(report.side_lost());
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(journal.releases(), 1);
    assert!(!report.software_cleanup_confirmed());
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let report = session.close_report(route).expect("report");
    assert_eq!(report.teardown(), TeardownFact::Stopped);
    assert!(!report.software_cleanup_confirmed());
}

// ---------------------------------------------------------------------------
// E20: a clean, latched close followed by a teardown join timeout: the
// state drops the retirement (M5), the report keeps it, and teardown is
// Incomplete(WorkerJoin).
// ---------------------------------------------------------------------------

/// A worker side whose bounded join always misses, after a fully applied
/// command sequence.
struct JoinTimingOutWorker {
    inner: DirectWorkerSide<FakeSink, FakeClock>,
}

impl JoinTimingOutWorker {
    fn deliver(&mut self, slot: EventSlot) {
        self.inner.core().on_message(slot);
    }
}

impl crate::session::WorkerSide for JoinTimingOutWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        self.inner.send(command)
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
        self.inner.signals()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.inner.route_gate()
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        self.inner.cleanup_gate()
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Timeout
    }
}

#[test]
fn e20_teardown_incomplete_keeps_retirement_in_report() {
    let (route_gate, cleanup_gate) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let (worker_core, _journal) = worker_scripted(&route_gate, &cleanup_gate, &[]);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(fake_hook(&route_gate, &[])),
        JoinTimingOutWorker {
            inner: DirectWorkerSide::new(worker_core, receiver),
        },
    )
    .expect("assembles");
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let route = session.route_id().expect("route");
    session.worker_side().deliver(EventSlot::Published(message(
        &route_gate,
        epoch,
        WinScan::Plain(0x10),
        USAGE_Q,
        false,
    )));
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));
    session.begin_close(CloseCause::Normal).expect("close");
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::HookLatched(LatchReason::PublishFull))
    );
    assert_eq!(
        session.teardown(),
        SessionState::TeardownIncomplete(TeardownGap::WorkerJoin)
    );
    let report = session.close_report(route).expect("report");
    assert_eq!(report.cleanup(), CleanupEvidence::Clean);
    assert_eq!(
        report.retirement(),
        Some(RetireReason::HookLatched(LatchReason::PublishFull)),
        "the retirement survives the teardown gap (E-6)"
    );
    assert_eq!(
        report.teardown(),
        TeardownFact::Incomplete(TeardownGap::WorkerJoin)
    );
    assert!(!report.software_cleanup_confirmed());
    // Idempotent second call; the first teardown report wins.
    assert_eq!(
        session.teardown(),
        SessionState::TeardownIncomplete(TeardownGap::WorkerJoin)
    );
    assert_eq!(session.close_report(route), Some(report));
}

// ---------------------------------------------------------------------------
// E21: the §3 predicate truth table, on a cfg(test) constructor. One test
// per ADR 0014 §7 row, so the whole table stays in one place; the literal
// field-by-field construction is what keeps every flip visibly "one
// conjunct varied alone".
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn e21_predicate_truth_table() {
    let (gate, _cleanup) = gates();
    let epoch = gate.open().expect("open");
    let route = RouteId::test_from_epoch(epoch);
    let good = CloseReport::test_report(
        route,
        CloseOrigin::Owner,
        DrainFact::Drained,
        CleanupEvidence::Clean,
        DrainFact::Drained,
        None,
        None,
        false,
        false,
        false,
        false,
        None,
        true,
        TeardownFact::Stopped,
    );
    assert!(good.software_cleanup_confirmed());

    // Each of the eight conjuncts, flipped alone, makes it false.
    let flips = [
        // route_drain != Drained
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::DeadlineExpired,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Abandoned,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::NotStarted,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // cleanup != Clean
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::NotRun,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Incomplete { held: 1 },
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Unacknowledged,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // cleanup_drain != Drained
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::NotStarted,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Pending,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::DeadlineExpired,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Abandoned,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // teardown != Stopped
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::NotRun,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Incomplete(TeardownGap::HookJoin),
        ),
        // contended_close
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            true,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // side_lost
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            true,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // cleanup_gate_rejected
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            true,
            None,
            true,
            TeardownFact::Stopped,
        ),
        // origin == ActivationRollback
        CloseReport::test_report(
            route,
            CloseOrigin::ActivationRollback,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
    ];
    for report in flips {
        assert!(
            !report.software_cleanup_confirmed(),
            "unexpected confirmation for {report:?}"
        );
    }

    // The deliberate non-inputs, varied alone (and together), never change
    // it: a faulted close with confirmed clean cleanup confirms.
    let non_inputs = [
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            Some(LatchReason::Emergency),
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            Some(WorkerFault::EffectRejected),
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            true,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Owner,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            Some(RetireReason::HookLatched(LatchReason::Emergency)),
            true,
            TeardownFact::Stopped,
        ),
        CloseReport::test_report(
            route,
            CloseOrigin::Spontaneous,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            Some(LatchReason::Emergency),
            Some(WorkerFault::EffectRejected),
            true,
            false,
            false,
            false,
            Some(RetireReason::HookLatched(LatchReason::Emergency)),
            true,
            TeardownFact::Stopped,
        ),
    ];
    for report in non_inputs {
        assert!(
            report.software_cleanup_confirmed(),
            "safety facts must not affect confirmation: {report:?}"
        );
    }

    // Every origin except ActivationRollback confirms with all else good.
    for origin in [
        CloseOrigin::Owner,
        CloseOrigin::OwnerFault,
        CloseOrigin::ObservationLoss,
        CloseOrigin::Spontaneous,
        CloseOrigin::Teardown,
    ] {
        let report = CloseReport::test_report(
            route,
            origin,
            DrainFact::Drained,
            CleanupEvidence::Clean,
            DrainFact::Drained,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            true,
            TeardownFact::Stopped,
        );
        assert!(report.software_cleanup_confirmed());
    }
}

// ---------------------------------------------------------------------------
// E22: write-once discipline. Each private recorder driven twice: the
// first final value survives, Pending → final is the only accepted
// transition.
// ---------------------------------------------------------------------------

#[test]
fn e22_recorders_are_write_once() {
    let mut session = direct_session();
    session.activate().expect("activate");
    let route = session.route_id().expect("route");
    session.begin_close(CloseCause::Normal).expect("close");
    let report = session.close_report(route).expect("report");
    assert_eq!(report.route_drain(), DrainFact::Pending);
    assert_eq!(report.cleanup(), CleanupEvidence::NotRun);
    assert_eq!(report.cleanup_drain(), DrainFact::NotStarted);
    assert_eq!(report.teardown(), TeardownFact::NotRun);
    assert_eq!(report.hook_latch(), None);
    assert_eq!(report.worker_fault(), None);
    assert_eq!(report.retirement(), None);
    assert!(!report.is_settled());

    // route_drain: Pending → Drained accepted; every later write ignored.
    session.test_note_route_drain(DrainFact::Drained);
    session.test_note_route_drain(DrainFact::DeadlineExpired);
    session.test_note_route_drain(DrainFact::Abandoned);
    session.test_note_route_drain(DrainFact::Pending);
    assert_eq!(
        session.close_report(route).unwrap().route_drain(),
        DrainFact::Drained
    );

    // cleanup: NotRun → Clean accepted; later writes ignored.
    session.test_note_cleanup(CleanupEvidence::Clean);
    session.test_note_cleanup(CleanupEvidence::Unacknowledged);
    session.test_note_cleanup(CleanupEvidence::Incomplete { held: 2 });
    assert_eq!(
        session.close_report(route).unwrap().cleanup(),
        CleanupEvidence::Clean
    );

    // cleanup_drain: NotStarted → Pending → Drained; later writes ignored.
    session.test_note_cleanup_drain(DrainFact::Pending);
    session.test_note_cleanup_drain(DrainFact::NotStarted);
    session.test_note_cleanup_drain(DrainFact::Drained);
    session.test_note_cleanup_drain(DrainFact::DeadlineExpired);
    session.test_note_cleanup_drain(DrainFact::Abandoned);
    assert_eq!(
        session.close_report(route).unwrap().cleanup_drain(),
        DrainFact::Drained
    );

    // hook_latch and worker_fault: the first value survives independently.
    session.test_note_hook_latch(LatchReason::Emergency);
    session.test_note_hook_latch(LatchReason::PublishFull);
    assert_eq!(
        session.close_report(route).unwrap().hook_latch(),
        Some(LatchReason::Emergency)
    );
    session.test_note_worker_fault(WorkerFault::EffectRejected);
    session.test_note_worker_fault(WorkerFault::HeldFull);
    assert_eq!(
        session.close_report(route).unwrap().worker_fault(),
        Some(WorkerFault::EffectRejected)
    );

    // Sticky anomaly booleans.
    session.test_note_contended_close();
    session.test_note_side_lost();
    session.test_note_cleanup_gate_rejected();
    session.test_note_observation_loss();
    let report = session.close_report(route).unwrap();
    assert!(report.contended_close());
    assert!(report.side_lost());
    assert!(report.cleanup_gate_rejected());
    assert!(report.observation_loss());

    // retirement: first only.
    session.test_note_retirement(RetireReason::DrainTimeout);
    session.test_note_retirement(RetireReason::SideClosed);
    assert_eq!(
        session.close_report(route).unwrap().retirement(),
        Some(RetireReason::DrainTimeout)
    );

    // settled: sticky.
    session.test_note_settled();
    assert!(session.close_report(route).unwrap().is_settled());

    // teardown: NotRun → Stopped wins; the later Incomplete is ignored.
    session.test_note_teardown(TeardownFact::Stopped);
    session.test_note_teardown(TeardownFact::Incomplete(TeardownGap::WorkerJoin));
    assert_eq!(
        session.close_report(route).unwrap().teardown(),
        TeardownFact::Stopped
    );
}

// ---------------------------------------------------------------------------
// E24: Debug of RouteId, CloseReport and every new enum carries categories
// and counts only — never an epoch, generation, instance, engine id, scan,
// usage or key content.
// ---------------------------------------------------------------------------

#[test]
fn e24_debug_redacted_categories_and_counts_only() {
    // Every enum variant renders as a bare category (plus counts).
    assert_eq!(format!("{:?}", CloseOrigin::Owner), "Owner");
    assert_eq!(
        format!("{:?}", CloseOrigin::ActivationRollback),
        "ActivationRollback"
    );
    for (fact, text) in [
        (DrainFact::NotStarted, "NotStarted"),
        (DrainFact::Pending, "Pending"),
        (DrainFact::Drained, "Drained"),
        (DrainFact::DeadlineExpired, "DeadlineExpired"),
        (DrainFact::Abandoned, "Abandoned"),
    ] {
        assert_eq!(format!("{fact:?}"), text);
    }
    for (evidence, text) in [
        (CleanupEvidence::NotRun, "NotRun"),
        (CleanupEvidence::Clean, "Clean"),
        (
            CleanupEvidence::Incomplete { held: 3 },
            "Incomplete { held: 3 }",
        ),
        (CleanupEvidence::Unacknowledged, "Unacknowledged"),
    ] {
        assert_eq!(format!("{evidence:?}"), text);
    }
    for (fact, text) in [
        (TeardownFact::NotRun, "NotRun"),
        (TeardownFact::Stopped, "Stopped"),
        (
            TeardownFact::Incomplete(TeardownGap::HookJoin),
            "Incomplete(HookJoin)",
        ),
    ] {
        assert_eq!(format!("{fact:?}"), text);
    }

    // A clean closed-and-torn-down report: exact rendering, route redacted.
    let mut session = direct_session();
    session.activate().expect("activate");
    let route_id = session.route_id().expect("route");
    assert_eq!(format!("{route_id:?}"), "RouteId([REDACTED])");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.settle(8), SessionState::Ready));
    assert!(matches!(session.teardown(), SessionState::Stopped));
    let report = session.close_report(route_id).expect("report");
    assert_eq!(
        format!("{report:?}"),
        "CloseReport { route: RouteId([REDACTED]), origin: Owner, \
         route_drain: Drained, cleanup: Clean, cleanup_drain: Drained, \
         hook_latch: None, worker_fault: None, observation_loss: false, \
         contended_close: false, side_lost: false, cleanup_gate_rejected: \
         false, retirement: None, settled: true, teardown: Stopped }"
    );

    // A latched, incomplete close: categories and the held count only.
    let (route_gate, cleanup_gate) = gates();
    let (mut session, _journal) = direct_session_scripted(
        &route_gate,
        &cleanup_gate,
        &[
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    hold(session.worker_side(), &route_gate, epoch, 0x10, USAGE_Q);
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));
    session.begin_close(CloseCause::Normal).expect("close");
    let _ = session.settle(8);
    let rendered = format!(
        "{:?}",
        session
            .close_report(session.route_id().expect("route"))
            .expect("report")
    );
    assert!(
        rendered.contains("route: RouteId([REDACTED])"),
        "{rendered}"
    );
    assert!(
        rendered.contains("hook_latch: Some(PublishFull)"),
        "{rendered}"
    );
    assert!(
        rendered.contains("cleanup: Incomplete { held: 1 }"),
        "{rendered}"
    );
    assert!(
        rendered.contains("retirement: Some(HookLatched(PublishFull))"),
        "{rendered}"
    );
    for secret in ["epoch", "instance", "generation", "usage", "scan"] {
        assert!(!rendered.contains(secret), "leak of {secret} in {rendered}");
    }
}
