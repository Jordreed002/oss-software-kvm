//! Deterministic and threaded software acceptance tests for ADR 0011 0011a
//! (matrix A1–A31; A27/A28 live in `tests/warm_path_allocations.rs`, A32 in
//! the dependency audit). Nothing here installs a hook, calls Win32 or
//! submits native input.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use kvm_foundation::Timestamp;
use kvm_input_engine::{InstanceId, MaxEventAge, PeerId};
use kvm_input_windows::INJECTION_TAG;
use kvm_keymap::{HidKey, WinScan};
use kvm_session_gate::{Epoch, Gate, Mode as GateMode, Rejected, Reservation};

use crate::hook_core::classify_rejection;
use crate::hook_core::{
    HookAck, HookCommand, HookCore, HookMode, HookSignals, LatchReason, PublishOutcome,
};
use crate::publish::{EventSlot, FakePublisher, InjectedOutcome, Published, StdPublisher};
use crate::raw::{
    RawKeyboard, Verdict, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
};
use crate::session::{
    CloseCause, DirectHookSide, DirectWorkerSide, FakeClock, HookSide, JoinStatus, KeyboardSession,
    PrepareError, RetireReason, SessionConfig, SessionError, SessionState, SideError, WorkerSide,
};
use crate::worker_core::{
    CleanupOutcome, FakeSink, SinkError, SinkJournal, SinkRecordKind, WorkerAck, WorkerCommand,
    WorkerCore, WorkerSignals,
};
use crate::RawChord;

/// Sim engine identities. Unique among this test binary's engines.
const INSTANCE: u64 = 0x0111_0000_0000_0002;
const PEER: u64 = 0x0222_0000_0000_0003;
/// Ten-millisecond maximum event age on the fake clocks.
const MAX_AGE: u64 = 10_000_000;
/// Both fake clocks start here; messages are stamped at this reading.
const NOW: u64 = 1_000_000_000;
/// Generous cleanup pass budget on the fake timeline.
const CLEANUP_BUDGET: u64 = 100_000_000;

// Scan-code and usage shorthand (audited Set-1 rows from kvm-keymap).
const SCAN_Q: u32 = 0x10;
const SCAN_B: u32 = 0x30;
const SCAN_C: u32 = 0x2E;
const SCAN_F12: u32 = 0x58;
const SCAN_LCTRL: u32 = 0x1D;
const SCAN_RCTRL: u32 = 0x1D; // with E0
const SCAN_LALT: u32 = 0x38;
const SCAN_RALT: u32 = 0x38; // with E0
const SCAN_LSHIFT: u32 = 0x2A;
const SCAN_RSHIFT: u32 = 0x36;
const SCAN_PAUSE: u32 = 0x45;
const VK_PAUSE: u32 = 0x13;
const USAGE_Q: u16 = 0x14;
const USAGE_B: u16 = 0x05;

type TestHook = HookCore<FakePublisher, FakeClock>;
type StdTestHook = HookCore<StdPublisher, FakeClock>;
type TestWorker = WorkerCore<FakeSink, FakeClock>;
type TestJournal = Arc<SinkJournal>;

type DirectSession = KeyboardSession<
    DirectHookSide<FakePublisher, FakeClock>,
    DirectWorkerSide<FakeSink, FakeClock>,
    FakeClock,
>;
type StdDirectSession = KeyboardSession<
    DirectHookSide<StdPublisher, FakeClock>,
    DirectWorkerSide<FakeSink, FakeClock>,
    FakeClock,
>;

fn gates() -> (Arc<Gate>, Arc<Gate>) {
    (
        Gate::new().expect("route gate identity available"),
        Gate::new().expect("cleanup gate identity available"),
    )
}

fn engine() -> kvm_input_engine::InputEngine<{ crate::ENGINE_QUEUE_CAPACITY }> {
    kvm_input_engine::InputEngine::new(
        InstanceId::new(INSTANCE).expect("nonzero instance"),
        PeerId::new(PEER).expect("nonzero peer"),
        MaxEventAge::from_nanos(MAX_AGE).expect("nonzero age"),
    )
}

fn sim_config() -> SessionConfig {
    SessionConfig {
        park: None,
        ..SessionConfig::default()
    }
}

fn fake_hook(route: &Arc<Gate>, script: &[InjectedOutcome]) -> TestHook {
    HookCore::new(
        Arc::clone(route),
        FakePublisher::new(script),
        Arc::new(HookSignals::new()),
        FakeClock::new(NOW),
    )
}

fn std_hook(route: &Arc<Gate>, capacity: usize) -> (StdTestHook, Receiver<EventSlot>) {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(capacity);
    (
        HookCore::new(
            Arc::clone(route),
            StdPublisher::new(sender),
            Arc::new(HookSignals::new()),
            FakeClock::new(NOW),
        ),
        receiver,
    )
}

fn worker_core_with(route: &Arc<Gate>, cleanup: &Arc<Gate>, sink: FakeSink) -> TestWorker {
    WorkerCore::new(
        engine(),
        sink,
        Arc::clone(route),
        Arc::clone(cleanup),
        Arc::new(WorkerSignals::new()),
        FakeClock::new(NOW),
        CLEANUP_BUDGET,
    )
}

/// A worker with a plain succeeding sink.
fn worker(route: &Arc<Gate>, cleanup: &Arc<Gate>) -> TestWorker {
    worker_core_with(route, cleanup, FakeSink::new(&[]))
}

/// A worker with a scripted sink, plus the shared journal for assertions.
fn worker_scripted(
    route: &Arc<Gate>,
    cleanup: &Arc<Gate>,
    script: &[Result<(), SinkError>],
) -> (TestWorker, TestJournal) {
    let (sink, journal) = FakeSink::with_journal(script);
    (worker_core_with(route, cleanup, sink), journal)
}

/// A worker whose sink call number `call` raises `entered` then blocks on
/// `barrier`, plus the shared journal.
fn worker_blocking(
    route: &Arc<Gate>,
    cleanup: &Arc<Gate>,
    call: usize,
    barrier: Arc<Barrier>,
    entered: Arc<AtomicBool>,
) -> (TestWorker, TestJournal) {
    let (sink, journal) = FakeSink::with_journal(&[]);
    (
        worker_core_with(route, cleanup, sink.with_block(call, barrier, entered)),
        journal,
    )
}

fn raw(scan: u32, vk: u32, flags: u32, extra_info: usize) -> RawKeyboard {
    RawKeyboard {
        scan,
        vk,
        flags,
        extra_info,
    }
}

fn down(scan: u32) -> RawKeyboard {
    raw(scan, 0, 0, 0)
}

fn up(scan: u32) -> RawKeyboard {
    raw(scan, 0, LLKHF_UP, 0)
}

fn e0_down(scan: u32) -> RawKeyboard {
    raw(scan, 0, LLKHF_EXTENDED, 0)
}

fn e0_up(scan: u32) -> RawKeyboard {
    raw(scan, 0, LLKHF_EXTENDED | LLKHF_UP, 0)
}

fn key_of(usage: u16) -> HidKey {
    HidKey::from_usage(usage).expect("usage is supported")
}

/// One reserved, fully built message for driving the worker directly.
fn message(route: &Arc<Gate>, epoch: Epoch, scan: WinScan, usage: u16, up: bool) -> Published {
    let reservation = route.reserve(epoch).expect("reserve under open epoch");
    Published::new(
        reservation,
        epoch,
        scan,
        key_of(usage),
        up,
        Timestamp::from_nanos(NOW),
    )
}

/// Activates a hook/worker pair under one fresh gate epoch (worker first).
fn activate_pair<P: crate::publish::Publisher>(
    hook: &mut HookCore<P, FakeClock>,
    worker: &mut TestWorker,
    route: &Arc<Gate>,
) -> Epoch {
    let epoch = route.open().expect("fresh gate opens");
    assert!(matches!(
        worker.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated {
            applied: true,
            held: 0
        }
    ));
    assert!(matches!(
        hook.on_command(HookCommand::Activate(epoch)),
        HookAck::Activated { applied: true }
    ));
    epoch
}

fn hold_chord(hook: &mut TestHook) {
    let _ = hook.on_keyboard(down(SCAN_LCTRL));
    let _ = hook.on_keyboard(down(SCAN_LALT));
    let _ = hook.on_keyboard(down(SCAN_LSHIFT));
}

fn deliver(worker: &mut TestWorker, slot: EventSlot) {
    worker.on_message(slot);
}

fn in_flight(gate: &Arc<Gate>) -> u64 {
    gate.snapshot().in_flight
}

fn gate_mode(gate: &Arc<Gate>) -> GateMode {
    gate.snapshot().mode
}

fn direct_session_with(
    _route: &Arc<Gate>,
    _cleanup: &Arc<Gate>,
    hook: TestHook,
    worker: TestWorker,
) -> DirectSession {
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(hook),
        DirectWorkerSide::new(worker, receiver),
    )
    .expect("direct session assembles")
}

fn direct_session() -> DirectSession {
    let (route, cleanup) = gates();
    direct_session_with(
        &route,
        &cleanup,
        fake_hook(&route, &[]),
        worker(&route, &cleanup),
    )
}

fn active_epoch<H: crate::session::HookSide, W: WorkerSide, C: crate::session::Clock>(
    session: &KeyboardSession<H, W, C>,
) -> Epoch {
    match session.state() {
        SessionState::Active { gate } => gate,
        other => panic!("expected Active, got {other:?}"),
    }
}

fn std_active_epoch(session: &StdDirectSession) -> Epoch {
    match session.state() {
        SessionState::Active { gate } => gate,
        other => panic!("expected Active, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// A1: injected events pass locally in every mode, touch nothing, and only
// feed the classification counters.
// ---------------------------------------------------------------------------

#[test]
fn a01_injected_events_pass_local_and_touch_nothing() {
    // Latched mode.
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    let _ = worker(&route, &cleanup);
    let _ = hook.on_command(HookCommand::Latch(LatchReason::ObservationLoss));
    for event in [
        raw(SCAN_Q, 0, LLKHF_INJECTED, INJECTION_TAG as usize),
        raw(SCAN_Q, 0, LLKHF_INJECTED, 0x999_999),
        raw(
            SCAN_Q,
            0,
            LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED,
            0x999_999,
        ),
        raw(SCAN_Q, 0, LLKHF_INJECTED | LLKHF_UP, INJECTION_TAG as usize),
    ] {
        assert_eq!(hook.on_keyboard(event), Verdict::PassLocal);
    }
    let snapshot = hook.signals_snapshot();
    assert_eq!(snapshot.own_injected, 2, "tagged down and up");
    assert_eq!(snapshot.foreign_injected, 2);
    assert_eq!(snapshot.lower_il_injected, 1);
    assert_eq!(in_flight(&route), 0);

    // Local mode: counters again from zero.
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    let _ = worker(&route, &cleanup);
    assert_eq!(
        hook.on_keyboard(raw(SCAN_Q, 0, LLKHF_INJECTED, INJECTION_TAG as usize)),
        Verdict::PassLocal
    );
    assert_eq!(
        hook.on_keyboard(raw(SCAN_Q, 0, LLKHF_INJECTED, 0)),
        Verdict::PassLocal
    );
    let snapshot = hook.signals_snapshot();
    assert_eq!(snapshot.own_injected, 1);
    assert_eq!(snapshot.foreign_injected, 1);

    // Active mode: ledger untouched (the later physical up is unmatched and
    // passes), nothing published, gate count unchanged.
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    let mut worker_core = worker(&route, &cleanup);
    let _epoch = activate_pair(&mut hook, &mut worker_core, &route);
    assert_eq!(
        hook.on_keyboard(raw(SCAN_Q, 0, LLKHF_INJECTED, INJECTION_TAG as usize)),
        Verdict::PassLocal
    );
    assert_eq!(in_flight(&route), 0);
    assert_eq!(
        hook.on_keyboard(up(SCAN_Q)),
        Verdict::PassLocal,
        "no ledger slot was taken"
    );

    // Chord untouched: injected ctrl does not arm the chord.
    let (route, _cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    assert_eq!(
        hook.on_keyboard(raw(SCAN_LCTRL, 0, LLKHF_INJECTED, 0)),
        Verdict::PassLocal
    );
    assert_eq!(hook.on_keyboard(down(SCAN_LALT)), Verdict::PassLocal);
    assert_eq!(hook.on_keyboard(down(SCAN_LSHIFT)), Verdict::PassLocal);
    assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
    assert_eq!(hook.mode(), HookMode::Local, "chord must not fire");
}

// ---------------------------------------------------------------------------
// A2: a non-injected event carrying the tag is physical.
// ---------------------------------------------------------------------------

#[test]
fn a02_tagged_physical_event_is_treated_as_physical() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    assert_eq!(
        hook.on_keyboard(raw(SCAN_Q, 0, 0, INJECTION_TAG as usize)),
        Verdict::Suppress,
        "physical with tag routes like any physical first down"
    );
    let snapshot = hook.signals_snapshot();
    assert_eq!(snapshot.own_injected, 0, "flag is authoritative");
    assert_eq!(snapshot.foreign_injected, 0);
    assert!(matches!(hook.mode(), HookMode::Active { .. }));
    assert_eq!(in_flight(&route), 0);
    let _ = epoch;
}

// ---------------------------------------------------------------------------
// A3: the AltGr fake LCtrl (0x21D) is rejected, never truncated.
// ---------------------------------------------------------------------------

#[test]
fn a03_altgr_fake_control_is_unidentified_and_touches_nothing() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let _epoch = activate_pair(&mut hook, &mut worker_core, &route);

    assert_eq!(hook.on_keyboard(down(0x21D)), Verdict::PassLocal);
    assert_eq!(hook.on_keyboard(up(0x21D)), Verdict::PassLocal);
    assert_eq!(hook.signals_snapshot().unidentified, 2);
    assert_eq!(in_flight(&route), 0);

    // Ledger untouched: the physical q afterwards is a normal first down.
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);

    // Chord ctrl bit unchanged: a real ctrl held across 0x21D events still
    // fires, and 0x21D alone never arms it.
    let (route2, _cleanup2) = gates();
    let mut chord_hook = fake_hook(&route2, &[]);
    assert_eq!(chord_hook.on_keyboard(down(0x21D)), Verdict::PassLocal);
    assert_eq!(chord_hook.on_keyboard(down(SCAN_LALT)), Verdict::PassLocal);
    assert_eq!(
        chord_hook.on_keyboard(down(SCAN_LSHIFT)),
        Verdict::PassLocal
    );
    assert_eq!(chord_hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
    assert_eq!(chord_hook.mode(), HookMode::Local, "fake ctrl does not arm");

    let (route3, _cleanup3) = gates();
    let mut survivor = fake_hook(&route3, &[]);
    assert_eq!(survivor.on_keyboard(down(SCAN_LCTRL)), Verdict::PassLocal);
    assert_eq!(survivor.on_keyboard(down(0x21D)), Verdict::PassLocal);
    assert_eq!(survivor.on_keyboard(up(0x21D)), Verdict::PassLocal);
    assert_eq!(survivor.on_keyboard(down(SCAN_LALT)), Verdict::PassLocal);
    assert_eq!(survivor.on_keyboard(down(SCAN_LSHIFT)), Verdict::PassLocal);
    assert_eq!(survivor.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
    assert_eq!(
        survivor.mode(),
        HookMode::Latched(LatchReason::Emergency),
        "real ctrl survives the fake AltGr events"
    );
}

// ---------------------------------------------------------------------------
// A4: the E0 fake shifts never complete the chord.
// ---------------------------------------------------------------------------

#[test]
fn a04_fake_shifts_do_not_arm_the_chord() {
    for fake in [0x2Au32, 0x36] {
        let (route, _cleanup) = gates();
        let mut hook = fake_hook(&route, &[]);
        assert_eq!(hook.on_keyboard(down(SCAN_LCTRL)), Verdict::PassLocal);
        assert_eq!(hook.on_keyboard(down(SCAN_LALT)), Verdict::PassLocal);
        assert_eq!(hook.on_keyboard(e0_down(fake)), Verdict::PassLocal);
        assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
        assert_eq!(hook.mode(), HookMode::Local, "fake shift must not arm");
        assert_eq!(hook.signals_snapshot().emergencies, 0);
        assert_eq!(hook.on_keyboard(e0_up(fake)), Verdict::PassLocal);
        // Release the unarmed F12 press so its slot is empty again, then a
        // real shift arms the chord.
        assert_eq!(hook.on_keyboard(up(SCAN_F12)), Verdict::PassLocal);
        assert_eq!(hook.on_keyboard(down(SCAN_LSHIFT)), Verdict::PassLocal);
        assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
        assert_eq!(hook.mode(), HookMode::Latched(LatchReason::Emergency));
    }
}

// ---------------------------------------------------------------------------
// A5: the chord fires on the first F12 down only, for every modifier side
// combination, in Local and Active mode, with a full channel and with the
// receiver disconnected. No dependency on W.
// ---------------------------------------------------------------------------

#[test]
fn a05_chord_fires_once_for_all_modifier_sides_and_modes() {
    fn press<P: crate::publish::Publisher>(
        hook: &mut HookCore<P, FakeClock>,
        scan: u32,
        e0: bool,
    ) -> Verdict {
        if e0 {
            hook.on_keyboard(e0_down(scan))
        } else {
            hook.on_keyboard(down(scan))
        }
    }

    let ctrl_variants: [(u32, bool); 2] = [(SCAN_LCTRL, false), (SCAN_RCTRL, true)];
    let alt_variants: [(u32, bool); 2] = [(SCAN_LALT, false), (SCAN_RALT, true)];
    let shift_variants: [(u32, bool); 2] = [(SCAN_LSHIFT, false), (SCAN_RSHIFT, false)];

    for (ctrl, ctrl_e0) in ctrl_variants {
        for (alt, alt_e0) in alt_variants {
            for (shift, shift_e0) in shift_variants {
                // Local: fires, F12 Local, gate untouched.
                let (route, _cleanup) = gates();
                let mut hook = fake_hook(&route, &[]);
                assert_eq!(press(&mut hook, ctrl, ctrl_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook, alt, alt_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook, shift, shift_e0), Verdict::PassLocal);
                assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
                assert_eq!(hook.mode(), HookMode::Latched(LatchReason::Emergency));
                assert_eq!(hook.signals_snapshot().emergencies, 1);
                assert_eq!(gate_mode(&route), GateMode::Closed);
                // First F12 down only: the repeat does not re-fire.
                assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::PassLocal);
                assert_eq!(hook.signals_snapshot().emergencies, 1);
                assert_eq!(hook.on_keyboard(up(SCAN_F12)), Verdict::PassLocal);

                // Active: gate faulted, F12 Dropped.
                let (route_a, cleanup_a) = gates();
                let mut hook_a = fake_hook(&route_a, &[]);
                let mut worker_a = worker(&route_a, &cleanup_a);
                let epoch = activate_pair(&mut hook_a, &mut worker_a, &route_a);
                let _ = press(&mut hook_a, ctrl, ctrl_e0);
                let _ = press(&mut hook_a, alt, alt_e0);
                let _ = press(&mut hook_a, shift, shift_e0);
                assert_eq!(hook_a.on_keyboard(down(SCAN_F12)), Verdict::Suppress);
                assert_eq!(gate_mode(&route_a), GateMode::Faulted);
                assert_eq!(in_flight(&route_a), 0);
                assert!(route_a.is_drained(epoch));
                assert_eq!(hook_a.on_keyboard(down(SCAN_F12)), Verdict::Suppress);
                assert_eq!(hook_a.on_keyboard(up(SCAN_F12)), Verdict::Suppress);

                // Full channel (capacity one): still fires. The chord is
                // armed in Local mode first so the full channel cannot
                // fault the modifiers' own publication path first.
                let (route_f, cleanup_f) = gates();
                let (mut hook_f, _rx) = std_hook(&route_f, 1);
                let mut worker_f = worker(&route_f, &cleanup_f);
                assert_eq!(press(&mut hook_f, ctrl, ctrl_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook_f, alt, alt_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook_f, shift, shift_e0), Verdict::PassLocal);
                let _epoch_f = activate_pair(&mut hook_f, &mut worker_f, &route_f);
                assert_eq!(hook_f.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
                assert_eq!(hook_f.on_keyboard(down(SCAN_F12)), Verdict::Suppress);
                assert_eq!(gate_mode(&route_f), GateMode::Faulted);
                assert_eq!(
                    hook_f.signals_snapshot().latch,
                    Some(LatchReason::Emergency),
                    "the chord, not a publish failure, latched"
                );

                // Disconnected receiver: still fires (armed in Local first,
                // for the same reason as the full-channel variant).
                let (route_d, cleanup_d) = gates();
                let (mut hook_d, rx_d) = std_hook(&route_d, 1);
                let mut worker_d = worker(&route_d, &cleanup_d);
                assert_eq!(press(&mut hook_d, ctrl, ctrl_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook_d, alt, alt_e0), Verdict::PassLocal);
                assert_eq!(press(&mut hook_d, shift, shift_e0), Verdict::PassLocal);
                let _epoch_d = activate_pair(&mut hook_d, &mut worker_d, &route_d);
                drop(rx_d);
                assert_eq!(hook_d.on_keyboard(down(SCAN_F12)), Verdict::Suppress);
                assert_eq!(gate_mode(&route_d), GateMode::Faulted);
                assert_eq!(
                    hook_d.signals_snapshot().latch,
                    Some(LatchReason::Emergency)
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// A6: after the chord, remote-owned repeats and ups stay suppressed; only
// new downs go local; nothing more is published.
// ---------------------------------------------------------------------------

#[test]
fn a06_chord_suppresses_remote_repeats_and_ups() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok, InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.on_keyboard(down(SCAN_B)), Verdict::Suppress);

    hold_chord(&mut hook);
    assert_eq!(hook.on_keyboard(down(SCAN_F12)), Verdict::Suppress);
    assert_eq!(gate_mode(&route), GateMode::Faulted);

    // Remote repeats and ups: suppressed, never published.
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.on_keyboard(up(SCAN_B)), Verdict::Suppress);

    // New downs: local, recorded Local.
    assert_eq!(hook.on_keyboard(down(SCAN_C)), Verdict::PassLocal);
    assert_eq!(hook.on_keyboard(up(SCAN_C)), Verdict::PassLocal);
    let _ = epoch;
}

// ---------------------------------------------------------------------------
// A7: a local down before activation stays local through repeat and up.
// ---------------------------------------------------------------------------

#[test]
fn a07_local_press_survives_activation_locally() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    let mut worker_core = worker(&route, &cleanup);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    let _epoch = activate_pair(&mut hook, &mut worker_core, &route);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::PassLocal);
    assert_eq!(in_flight(&route), 0);
    // A fresh press after the up is remote.
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
}

// ---------------------------------------------------------------------------
// A8: a first down publishes exactly one message whose reservation fences
// drain until the worker drops it.
// ---------------------------------------------------------------------------

#[test]
fn a08_published_message_holds_one_reservation_until_processed() {
    let (route, cleanup) = gates();
    let (mut hook, receiver) = std_hook(&route, 8);
    let (sink, journal) = FakeSink::with_journal(&[]);
    let mut worker_core = worker_core_with(&route, &cleanup, sink);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(in_flight(&route), 1, "reservation moved with the message");

    let slot = receiver.try_recv().expect("one message published");
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(in_flight(&route), 1, "receiving does not drop it");

    deliver(&mut worker_core, slot);
    assert_eq!(
        in_flight(&route),
        0,
        "dropped only after effect and outcome"
    );
    assert_eq!(worker_core.held_len(), 1);
    assert_eq!(journal.downs(), 1);
    let _ = epoch;
}

// ---------------------------------------------------------------------------
// A9: first-down publication failures fall back to local, latch, and fault.
// ---------------------------------------------------------------------------

#[test]
fn a09_first_down_publication_failure_classes() {
    let classes: [(InjectedOutcome, LatchReason); 3] = [
        (InjectedOutcome::Full, LatchReason::PublishFull),
        (
            InjectedOutcome::Disconnected,
            LatchReason::PublishDisconnected,
        ),
        (
            InjectedOutcome::Rejected(Rejected::ReservationExhausted),
            LatchReason::ReservationExhausted,
        ),
    ];
    for (outcome, expected_latch) in classes {
        let (route, cleanup) = gates();
        let mut hook = fake_hook(&route, &[outcome]);
        let mut worker_core = worker(&route, &cleanup);
        let epoch = activate_pair(&mut hook, &mut worker_core, &route);

        assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
        assert_eq!(hook.mode(), HookMode::Latched(expected_latch));
        assert_eq!(gate_mode(&route), GateMode::Faulted, "best-effort fault");
        assert_eq!(in_flight(&route), 0, "count returns to zero");
        assert!(route.is_drained(epoch));
        // Ledger recorded Local: the repeat passes.
        assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    }
    // The rejection classifier maps every non-closed-race rejection to the
    // reservation-exhausted latch (a genuine exhaustion cannot be produced by
    // a healthy gate in bounded time, so the mapping is pinned directly).
    for rejected in [
        Rejected::InstanceExhausted,
        Rejected::GenerationExhausted,
        Rejected::ReservationExhausted,
        Rejected::AlreadyOpen,
        Rejected::FaultLatched,
        Rejected::ReservationsActive,
    ] {
        assert_eq!(
            classify_rejection(rejected),
            PublishOutcome::Faulted(LatchReason::ReservationExhausted)
        );
    }
    for rejected in [Rejected::NotOpen, Rejected::StaleEpoch] {
        assert_eq!(classify_rejection(rejected), PublishOutcome::ClosedRace);
    }
}

// ---------------------------------------------------------------------------
// A10: a first down after the owner closed, before H processed Deactivate,
// is a closed race, not a fault.
// ---------------------------------------------------------------------------

#[test]
fn a10_first_down_after_owner_close_is_a_closed_race() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    route.close(epoch).expect("owner closes first");
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    assert_eq!(
        hook.mode(),
        HookMode::Active { epoch },
        "closed race does not latch"
    );
    assert_eq!(hook.signals_snapshot().latch, None);
    assert_eq!(in_flight(&route), 0);
    // Ledger recorded Local: the repeat passes locally too.
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
}

// ---------------------------------------------------------------------------
// A11: remote repeats with each publication failure class stay suppressed;
// only the closed race avoids the latch.
// ---------------------------------------------------------------------------

#[test]
fn a11_remote_repeat_publication_failure_classes() {
    let classes: [(InjectedOutcome, Option<LatchReason>); 4] = [
        (InjectedOutcome::Ok, None),
        (InjectedOutcome::Full, Some(LatchReason::PublishFull)),
        (
            InjectedOutcome::Disconnected,
            Some(LatchReason::PublishDisconnected),
        ),
        (
            InjectedOutcome::Rejected(Rejected::ReservationExhausted),
            Some(LatchReason::ReservationExhausted),
        ),
    ];
    for (outcome, expected_latch) in classes {
        let (route, cleanup) = gates();
        // One Ok to admit the first down, then the injected class.
        let mut hook = fake_hook(&route, &[InjectedOutcome::Ok, outcome]);
        let mut worker_core = worker(&route, &cleanup);
        let epoch = activate_pair(&mut hook, &mut worker_core, &route);

        assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
        assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
        assert_eq!(hook.signals_snapshot().latch, expected_latch);
        if expected_latch.is_some() {
            assert_eq!(gate_mode(&route), GateMode::Faulted);
        } else {
            assert_eq!(gate_mode(&route), GateMode::Open);
        }
        // Owner unchanged in every class: the up is suppressed regardless.
        assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::Suppress);
        let _ = epoch;
    }
    // The closed-race class: close wins before the repeat's reserve.
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    route.close(epoch).expect("owner closes");
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.signals_snapshot().latch, None, "closed race");
}

// ---------------------------------------------------------------------------
// A12: remote ups with each publication failure class stay suppressed and
// cleanup submits exactly one release for the key.
// ---------------------------------------------------------------------------

#[test]
fn a12_remote_up_publication_failures_then_single_cleanup_release() {
    let classes: [InjectedOutcome; 4] = [
        InjectedOutcome::Ok,
        InjectedOutcome::Full,
        InjectedOutcome::Disconnected,
        InjectedOutcome::Rejected(Rejected::ReservationExhausted),
    ];
    for outcome in classes {
        let (route, cleanup) = gates();
        let mut hook = fake_hook(&route, &[InjectedOutcome::Ok, outcome]);
        let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);
        let epoch = activate_pair(&mut hook, &mut worker_core, &route);

        assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
        // Deliver the down so the destination holds the key.
        deliver(
            &mut worker_core,
            EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
        );
        assert_eq!(worker_core.held_len(), 1);
        assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::Suppress);

        // Close and clean: exactly one release for the key.
        let _ = worker_core.on_command(WorkerCommand::Close(epoch));
        let cleanup_epoch = cleanup.open().expect("fresh cleanup epoch");
        assert!(matches!(
            worker_core.on_cleanup(cleanup_epoch),
            WorkerAck::Cleanup {
                outcome: CleanupOutcome::Clean,
                held: 0
            }
        ));
        assert_eq!(journal.releases(), 1, "exactly one release");
        assert_eq!(journal.downs(), 1, "exactly one down effect");
        let record = journal.record(1).expect("recorded");
        assert_eq!(record.usage(), USAGE_Q);
        assert_eq!(record.kind(), SinkRecordKind::Release);
    }
}

// ---------------------------------------------------------------------------
// A13: a press owned by a retired generation never publishes under the new
// one; the worker drops old-generation messages as stale.
// ---------------------------------------------------------------------------

#[test]
fn a13_retired_generation_never_republishes_and_worker_drops_stale() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);

    let g1 = activate_pair(&mut hook, &mut worker_core, &route);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, g1, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    assert_eq!(worker_core.held_len(), 1);

    // Close, then reopen the same gate as g2 with a fresh activation pair.
    route.close(g1).expect("close g1");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(g1)),
        WorkerAck::Closed { discarded: 0, .. }
    ));
    assert!(matches!(
        hook.on_command(HookCommand::Deactivate(g1)),
        HookAck::Deactivated { applied: true }
    ));
    let cleanup_epoch = cleanup.open().expect("cleanup of held q");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    let _ = cleanup.close(cleanup_epoch);

    let g2 = activate_pair(&mut hook, &mut worker_core, &route);
    assert_ne!(g1, g2);

    // Remote(g1) repeat and up: suppressed, never published under g2.
    let downs_before = journal.downs();
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::Suppress);
    assert_eq!(journal.downs(), downs_before, "no new delivery");
    assert_eq!(in_flight(&route), 0);

    // A g1-labelled message still in flight is stale at W under g2. Its
    // reservation is live (taken under g2); only its epoch field is old.
    let stale = {
        let reservation = route.reserve(g2).expect("reserve under g2");
        Published::new(
            reservation,
            g1,
            WinScan::Plain(0x30),
            key_of(USAGE_B),
            false,
            Timestamp::from_nanos(NOW),
        )
    };
    let snapshot_before = worker_core.signals_snapshot();
    deliver(&mut worker_core, EventSlot::Published(stale));
    let snapshot_after = worker_core.signals_snapshot();
    assert_eq!(
        snapshot_after.stale_dropped,
        snapshot_before.stale_dropped + 1
    );
    assert_eq!(journal.downs(), downs_before, "stale message has no effect");
    assert_eq!(worker_core.held_len(), 0);
}

// ---------------------------------------------------------------------------
// A14: unsupported and non-injectable first downs (Pause) are Dropped; the
// disposition survives close and reactivation.
// ---------------------------------------------------------------------------

#[test]
fn a14_unsupported_first_downs_are_dropped_and_retained() {
    // Pause: recognized on capture, rejected by the injection validator.
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    let pause = raw(SCAN_PAUSE, VK_PAUSE, 0, 0);
    let pause_up = raw(SCAN_PAUSE, VK_PAUSE, LLKHF_UP, 0);
    assert_eq!(hook.on_keyboard(pause), Verdict::Suppress);
    assert_eq!(
        hook.signals_snapshot().unidentified,
        0,
        "Pause is identified"
    );
    assert_eq!(in_flight(&route), 0, "never published");
    // Repeat stays suppressed (Dropped owner).
    assert_eq!(hook.on_keyboard(pause), Verdict::Suppress);

    // An unsupported scan (SysReq 0x54) is also Dropped, not unidentified:
    // it has a valid raw identity but no mapping.
    let sysreq = down(0x54);
    assert_eq!(hook.on_keyboard(sysreq), Verdict::Suppress);

    // Up after close: still suppressed.
    route.close(epoch).expect("owner closes");
    assert_eq!(hook.on_keyboard(pause_up), Verdict::Suppress);

    // Dropped retained across reactivation.
    assert!(matches!(
        hook.on_command(HookCommand::Deactivate(epoch)),
        HookAck::Deactivated { applied: true }
    ));
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    // The worker refuses reactivation from Closing: the disciplined owner
    // always runs one cleanup pass between cycles, which returns a clean
    // worker to Idle (nothing was held here).
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    let _ = cleanup.close(cleanup_epoch);
    let g2 = route.open().expect("reopen");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: g2 }),
        WorkerAck::Activated { applied: true, .. }
    ));
    assert!(matches!(
        hook.on_command(HookCommand::Activate(g2)),
        HookAck::Activated { applied: true }
    ));
    assert_eq!(
        hook.on_keyboard(pause),
        Verdict::Suppress,
        "Dropped retained"
    );
    assert_eq!(hook.on_keyboard(pause_up), Verdict::Suppress);
}

// ---------------------------------------------------------------------------
// A15: a message in the channel when close happens is dropped by W without
// effect; drain is false until the drop.
// ---------------------------------------------------------------------------

#[test]
fn a15_close_with_message_in_flight_fences_drain_until_worker_drop() {
    let (route, cleanup) = gates();
    let (mut hook, receiver) = std_hook(&route, 8);
    let (sink, journal) = FakeSink::with_journal(&[]);
    let mut worker_core = worker_core_with(&route, &cleanup, sink);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    route
        .close(epoch)
        .expect("owner closes while message queued");
    assert!(!route.is_drained(epoch), "reservation still held");

    // W has not yet seen Close: the closure-race check drops it.
    let slot = receiver.try_recv().expect("message queued");
    let before = worker_core.signals_snapshot();
    deliver(&mut worker_core, slot);
    let after = worker_core.signals_snapshot();
    assert_eq!(after.stale_reservation, before.stale_reservation + 1);
    assert_eq!(
        journal.calls(),
        0,
        "no effect without a current reservation"
    );
    assert_eq!(worker_core.held_len(), 0);
    assert!(route.is_drained(epoch), "drain confirms after the drop");

    // The same race with W already in Closing: stale by route.
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    assert_eq!(
        hook.on_keyboard(down(SCAN_B)),
        Verdict::PassLocal,
        "closed race"
    );
    // (Nothing was published for b; the channel stays empty.)
    let _ = receiver;
}

// ---------------------------------------------------------------------------
// A16: a sink effect blocked across a closure keeps drain false; the down
// stays in the held set and cleanup releases it.
// ---------------------------------------------------------------------------

#[test]
fn a16_blocked_effect_fences_drain_until_guard_drops() {
    let (route, cleanup) = gates();
    let barrier = Arc::new(Barrier::new(2));
    let entered = Arc::new(AtomicBool::new(false));
    let (mut worker_core, journal) = worker_blocking(
        &route,
        &cleanup,
        0,
        Arc::clone(&barrier),
        Arc::clone(&entered),
    );
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));

    let slot = EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false));
    let driver = std::thread::spawn(move || {
        worker_core.on_message(slot);
        worker_core
    });

    while !entered.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    // The effect is in flight under the reservation: closure cannot drain.
    route.close(epoch).expect("owner closes mid-effect");
    for _ in 0..5 {
        assert!(!route.is_drained(epoch));
        std::thread::sleep(Duration::from_millis(1));
    }
    barrier.wait();
    let mut worker_core = driver.join().expect("driver completes");
    assert!(route.is_drained(epoch), "guard dropped after outcome");
    assert_eq!(worker_core.held_len(), 1, "the down remains held");
    assert_eq!(journal.downs(), 1);

    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    // Cleanup releases it.
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 1);
}

// ---------------------------------------------------------------------------
// A17: an expired drain deadline retires the session with no cleanup.
// ---------------------------------------------------------------------------

#[test]
fn a17_drain_deadline_expires_retires_without_cleanup() {
    // Deterministic: a message parked in the event channel holds its
    // reservation while the owner's shared fake clock passes the deadline.
    let (route, cleanup) = gates();
    let (hook, _receiver) = std_hook(&route, 8);
    let clock = FakeClock::new(NOW);
    let (_unused_tx, dummy_rx) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let worker_core = worker_core_with(&route, &cleanup, FakeSink::new(&[]));
    let mut session = KeyboardSession::assemble(
        SessionConfig {
            park: None,
            drain_budget_nanos: 1000,
            ..SessionConfig::default()
        },
        clock.clone(),
        DirectHookSide::new(hook),
        DirectWorkerSide::new(worker_core, dummy_rx),
    )
    .expect("assembles");
    session.activate().expect("activate");
    let epoch = std_active_epoch(&session);
    assert_eq!(
        session.hook_side().core().on_keyboard(down(SCAN_Q)),
        Verdict::Suppress
    );
    assert!(!route.is_drained(epoch));

    session.begin_close(CloseCause::Normal).expect("close");
    // Before the deadline: still draining.
    assert!(matches!(session.pump(), SessionState::Draining { .. }));
    clock.advance(1001);
    assert_eq!(
        session.pump(),
        SessionState::Retired(RetireReason::DrainTimeout)
    );
    // No cleanup was attempted: the worker never left Closing and the
    // cleanup gate never opened.
    assert_eq!(
        session.worker_side().signals().mode,
        crate::worker_core::WorkerModeView::Closing
    );
    assert_eq!(gate_mode(&cleanup), GateMode::Closed);
    // No reopen from retired.
    assert_eq!(session.activate(), Err(SessionError::NotReady));
}

// ---------------------------------------------------------------------------
// A18: native rejections on Down and on Up fault the route, keep the entry,
// and cleanup still issues the release.
// ---------------------------------------------------------------------------

#[test]
fn a18_native_rejected_faults_and_keeps_entry_for_cleanup() {
    // Down rejected.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) =
        worker_scripted(&route, &cleanup, &[Err(SinkError::NativeRejected)]);
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    assert!(matches!(
        worker_core.route(),
        crate::worker_core::WorkerRoute::Faulted(crate::worker_core::WorkerFault::EffectRejected)
    ));
    assert_eq!(worker_core.held_len(), 1, "entry kept");
    assert_eq!(gate_mode(&route), GateMode::Faulted);
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 1, "cleanup issues the release");

    // Up rejected.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) =
        worker_scripted(&route, &cleanup, &[Ok(()), Err(SinkError::NativeRejected)]);
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, true)),
    );
    assert!(matches!(
        worker_core.route(),
        crate::worker_core::WorkerRoute::Faulted(_)
    ));
    assert_eq!(
        worker_core.held_len(),
        1,
        "entry kept through the failed up"
    );
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 1);
}

// ---------------------------------------------------------------------------
// A19: cleanup retry once then succeed; cleanup always failing stops after
// three attempts per control and reports Incomplete. Only Up transitions are
// ever submitted.
// ---------------------------------------------------------------------------

#[test]
fn a19_cleanup_retry_and_attempt_bound() {
    // Fail once, then succeed.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(
        &route,
        &cleanup,
        &[Ok(()), Err(SinkError::NativeRejected), Ok(())],
    );
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 1, "confirmed on retry");
    assert_eq!(journal.errors(), 1);
    assert_eq!(
        journal.record(2).expect("recorded").kind(),
        SinkRecordKind::Release,
        "only Up transitions are ever submitted"
    );

    // Always failing: three attempts, then Incomplete.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(
        &route,
        &cleanup,
        &[
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    let cleanup_epoch = cleanup.open().expect("cleanup opens");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Incomplete,
            held: 1
        }
    ));
    assert_eq!(journal.releases(), 0);
    assert_eq!(journal.errors(), 3, "exactly three failed attempts");
    assert_eq!(
        journal.calls(),
        4,
        "one down effect plus exactly three release attempts"
    );
}

// ---------------------------------------------------------------------------
// A20: a stale or reused cleanup token is rejected and the owner fails
// closed.
// ---------------------------------------------------------------------------

#[test]
fn a20_stale_cleanup_token_fails_closed() {
    // Run one full clean cycle to mint a spent cleanup epoch.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);
    let epoch = route.open().expect("open g1");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    route.close(epoch).expect("close the route gate");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch)),
        WorkerAck::Closed { .. }
    ));
    let spent = cleanup.open().expect("first cleanup epoch");
    assert!(matches!(
        worker_core.on_cleanup(spent),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    let _ = cleanup.close(spent);

    // Second cycle with a held key; drive cleanup with the STALE token.
    let releases_before_stale = journal.releases();
    let epoch2 = route.open().expect("open g2");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch2 }),
        WorkerAck::Activated { applied: true, .. }
    ));
    deliver(
        &mut worker_core,
        EventSlot::Published(message(
            &route,
            epoch2,
            WinScan::Plain(0x30),
            USAGE_B,
            false,
        )),
    );
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Close(epoch2)),
        WorkerAck::Closed { .. }
    ));
    let fresh = cleanup.open().expect("second cleanup epoch");
    assert_ne!(spent, fresh);
    let stale_ack = worker_core.on_cleanup(spent);
    assert!(
        matches!(
            stale_ack,
            WorkerAck::Cleanup {
                outcome: CleanupOutcome::Incomplete,
                held: 1
            }
        ),
        "stale token seals the set but can never reserve cleanup authority: {stale_ack:?}"
    );
    assert_eq!(
        journal.releases(),
        releases_before_stale,
        "no release under a stale token"
    );
    assert_eq!(worker_core.held_len(), 1, "entry retained");

    // A reused (currently sealing) token is also refused.
    assert!(matches!(
        worker_core.on_cleanup(spent),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Incomplete,
            held: 1
        }
    ));

    // Owner level: an Incomplete cleanup acknowledgement retires the
    // session (fail closed), with the entry still reported held.
    let (route, cleanup) = gates();
    let hook = fake_hook(&route, &[]);
    let (worker_core, _journal) = worker_scripted(
        &route,
        &cleanup,
        &[
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    let mut session = direct_session_with(&route, &cleanup, hook, worker_core);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    let slot = EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false));
    session.worker_side().core().on_message(slot);
    session.begin_close(CloseCause::Normal).expect("close");
    let state = session.settle(8);
    assert!(
        matches!(
            state,
            SessionState::Retired(RetireReason::CleanupIncomplete)
        ),
        "unexpected state {state:?}"
    );
    assert_eq!(session.worker_held(), 1);
}

// ---------------------------------------------------------------------------
// A21: close and fault race on one epoch; exactly one gate outcome wins, and
// a close-won race with a later H latch forces retirement, never a reopen.
// ---------------------------------------------------------------------------

#[test]
fn a21_close_fault_race_single_outcome() {
    for _ in 0..256 {
        let gate = Gate::new().expect("gate");
        let epoch = gate.open().expect("open");
        let left = Arc::clone(&gate);
        let right = Arc::clone(&gate);
        let start = Arc::new(Barrier::new(2));
        let start_right = Arc::clone(&start);
        let closer = std::thread::spawn(move || {
            start_right.wait();
            left.close(epoch)
        });
        let start_left = Arc::clone(&start);
        let faulter = std::thread::spawn(move || {
            start_left.wait();
            right.fault(epoch)
        });
        let close_result = closer.join().expect("closer thread");
        let fault_result = faulter.join().expect("faulter thread");
        assert!(
            close_result.is_ok() != fault_result.is_ok(),
            "exactly one gate outcome, got {close_result:?} and {fault_result:?}"
        );
        assert!(gate.is_drained(epoch));
    }
}

#[test]
fn a21_close_won_race_with_late_hook_latch_retires() {
    let (route, cleanup) = gates();
    let mut session = direct_session_with(
        &route,
        &cleanup,
        fake_hook(&route, &[]),
        worker(&route, &cleanup),
    );
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close wins");
    assert_eq!(gate_mode(&route), GateMode::Closed);

    // The hook latches while the owner is draining (for example a publish
    // failure discovered after the owner's close).
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));

    let settled = session.settle(8);
    assert!(
        matches!(
            settled,
            SessionState::Retired(RetireReason::HookLatched(LatchReason::PublishFull))
        ),
        "close-won plus latch retires: {settled:?}"
    );
    assert_eq!(session.activate(), Err(SessionError::NotReady));
    assert_eq!(gate_mode(&route), GateMode::Closed, "never reopened");
}

// ---------------------------------------------------------------------------
// A22: hook activation processed before worker activation is a forced
// misorder; messages are dropped as stale, no uncleanable ledger owner is
// left, and the owner's real order prevents it.
// ---------------------------------------------------------------------------

#[test]
fn a22_hook_before_worker_activation_documents_stale_drops() {
    let (route, cleanup) = gates();
    let (mut hook, _receiver) = std_hook(&route, 8);
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);

    // Forced misorder: only H activates.
    let epoch = route.open().expect("open");
    assert!(matches!(
        hook.on_command(HookCommand::Activate(epoch)),
        HookAck::Activated { applied: true }
    ));
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);

    // The published message arrives at an idle worker: stale, no effect.
    let before = worker_core.signals_snapshot();
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    let after = worker_core.signals_snapshot();
    assert_eq!(after.stale_dropped, before.stale_dropped + 1);
    assert_eq!(journal.calls(), 0);
    assert_eq!(worker_core.held_len(), 0, "no held entry to clean");

    // The H ledger still owns Remote(epoch); the documented cost is one
    // suppressed press cycle after closure, verified in A25's stale policy.
    route.close(epoch).expect("close");
    assert!(matches!(
        hook.on_command(HookCommand::Deactivate(epoch)),
        HookAck::Deactivated { applied: true }
    ));
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook.on_keyboard(up(SCAN_Q)), Verdict::Suppress);

    // The owner's real order (worker first) never produces this state: every
    // activate in the other tests opens W before H.
}

// ---------------------------------------------------------------------------
// A23: engine age expiry and future timestamps fault the route; the event is
// never submitted; release follows press through cleanup.
// ---------------------------------------------------------------------------

#[test]
fn a23_engine_age_and_future_faults_route_without_effect() {
    // Future timestamp.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    // Hold one key first so cleanup has something to release.
    deliver(
        &mut worker_core,
        EventSlot::Published(message(&route, epoch, WinScan::Plain(0x10), USAGE_Q, false)),
    );
    assert_eq!(worker_core.held_len(), 1);

    let future = {
        let reservation = route.reserve(epoch).expect("reserve");
        Published::new(
            reservation,
            epoch,
            WinScan::Plain(0x30),
            key_of(USAGE_B),
            false,
            Timestamp::from_nanos(NOW + 5_000),
        )
    };
    let calls_before = journal.calls();
    deliver(&mut worker_core, EventSlot::Published(future));
    assert!(matches!(
        worker_core.route(),
        crate::worker_core::WorkerRoute::Faulted(crate::worker_core::WorkerFault::Engine(
            kvm_input_engine::FaultReason::FutureTimestamp
        ))
    ));
    assert_eq!(journal.calls(), calls_before, "event not submitted");
    assert_eq!(gate_mode(&route), GateMode::Faulted);
    let cleanup_epoch = cleanup.open().expect("cleanup");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 1, "release follows press");

    // Excessive age.
    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    let aged = {
        let reservation = route.reserve(epoch).expect("reserve");
        Published::new(
            reservation,
            epoch,
            WinScan::Plain(0x10),
            key_of(USAGE_Q),
            false,
            Timestamp::from_nanos(NOW - MAX_AGE - 1),
        )
    };
    deliver(&mut worker_core, EventSlot::Published(aged));
    assert!(matches!(
        worker_core.route(),
        crate::worker_core::WorkerRoute::Faulted(crate::worker_core::WorkerFault::Engine(
            kvm_input_engine::FaultReason::ExcessiveAge
        ))
    ));
    assert_eq!(journal.calls(), 0);
}

// ---------------------------------------------------------------------------
// A24: the 65th distinct held key faults; the first 64 are released in
// cleanup.
// ---------------------------------------------------------------------------

#[test]
fn a24_held_set_full_faults_on_the_65th_and_cleans_64() {
    // Collect 65 injectable keys with distinct scan identities.
    let mut pairs: Vec<(u32, u16)> = Vec::new();
    for usage in 0x04u16..=0xE7 {
        if let Some(key) = HidKey::from_usage(usage) {
            if let Some(kvm_keymap::WinScan::Plain(byte)) = kvm_keymap::windows_from_hid(key) {
                pairs.push((u32::from(byte), usage));
                if pairs.len() == 65 {
                    break;
                }
            }
        }
    }
    assert_eq!(pairs.len(), 65, "enough plain injectable keys exist");

    let (route, cleanup) = gates();
    let (mut worker_core, journal) = worker_scripted(&route, &cleanup, &[]);
    let epoch = route.open().expect("open");
    assert!(matches!(
        worker_core.on_command(WorkerCommand::Activate { gate: epoch }),
        WorkerAck::Activated { applied: true, .. }
    ));
    for (scan, usage) in &pairs[..64] {
        deliver(
            &mut worker_core,
            EventSlot::Published(message(
                &route,
                epoch,
                WinScan::Plain(u8::try_from(*scan).expect("byte")),
                *usage,
                false,
            )),
        );
    }
    assert_eq!(worker_core.held_len(), 64);

    let (scan65, usage65) = pairs[64];
    deliver(
        &mut worker_core,
        EventSlot::Published(message(
            &route,
            epoch,
            WinScan::Plain(u8::try_from(scan65).expect("byte")),
            usage65,
            false,
        )),
    );
    assert!(matches!(
        worker_core.route(),
        crate::worker_core::WorkerRoute::Faulted(crate::worker_core::WorkerFault::HeldFull)
    ));
    assert_eq!(journal.downs(), 64, "the 65th was never submitted");
    assert_eq!(worker_core.held_len(), 64, "first 64 retained");

    let cleanup_epoch = cleanup.open().expect("cleanup");
    assert!(matches!(
        worker_core.on_cleanup(cleanup_epoch),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(journal.releases(), 64, "the first 64 are released");
}

// ---------------------------------------------------------------------------
// A25: observation loss with Remote, Dropped and Local stale entries; the
// replacement session carries H's ledger and each stale entry costs exactly
// one press cycle.
// ---------------------------------------------------------------------------

#[test]
fn a25_observation_loss_stale_entry_policy_is_bounded_to_one_cycle() {
    // Session 1: q remote and delivered, Pause dropped, c local, b remote
    // but never delivered.
    let (route1, cleanup1) = gates();
    let hook_signals1 = Arc::new(HookSignals::new());
    let publisher1 = FakePublisher::new(&[InjectedOutcome::Ok, InjectedOutcome::Ok]);
    let hook1 = HookCore::new(
        Arc::clone(&route1),
        publisher1,
        Arc::clone(&hook_signals1),
        FakeClock::new(NOW),
    );
    let worker1 = worker(&route1, &cleanup1);
    let mut session1 = direct_session_with(&route1, &cleanup1, hook1, worker1);

    // A local press of c before activation (never released).
    assert_eq!(
        session1.hook_side().core().on_keyboard(down(SCAN_C)),
        Verdict::PassLocal
    );
    session1.activate().expect("activate");
    let g1 = active_epoch(&session1);

    // q: published and delivered (remote, held at destination).
    assert_eq!(
        session1.hook_side().core().on_keyboard(down(SCAN_Q)),
        Verdict::Suppress
    );
    let q_slot = EventSlot::Published(message(&route1, g1, WinScan::Plain(0x10), USAGE_Q, false));
    session1.worker_side().core().on_message(q_slot);
    // b: published but never delivered (remote at H only).
    assert_eq!(
        session1.hook_side().core().on_keyboard(down(SCAN_B)),
        Verdict::Suppress
    );
    // Pause: dropped.
    assert_eq!(
        session1
            .hook_side()
            .core()
            .on_keyboard(raw(SCAN_PAUSE, VK_PAUSE, 0, 0)),
        Verdict::Suppress
    );

    // Observation loss: fault, latch H, retire after cleanup.
    session1
        .begin_close(CloseCause::ObservationLoss)
        .expect("close");
    assert_eq!(gate_mode(&route1), GateMode::Faulted);
    assert!(session1.observation_loss_recorded());
    let settled = session1.settle(8);
    assert!(matches!(
        settled,
        SessionState::Retired(RetireReason::ObservationLoss)
    ));
    assert_eq!(session1.activate(), Err(SessionError::NotReady));

    // Session 2: fresh gates, carried ledger, StdPublisher so the fresh
    // press is observable as a real channel message.
    let (hook_side, _worker_side) = session1.into_parts();
    let ledger = hook_side.into_core().into_ledger();
    let (route2, cleanup2) = gates();
    let (sender2, rx2) = std::sync::mpsc::sync_channel::<EventSlot>(8);
    let mut hook2 = HookCore::new_with_ledger(
        Arc::clone(&route2),
        StdPublisher::new(sender2),
        Arc::new(HookSignals::new()),
        FakeClock::new(NOW),
        ledger,
    );
    let mut worker2 = worker(&route2, &cleanup2);
    let g2 = activate_pair(&mut hook2, &mut worker2, &route2);

    // Stale Remote(g1): down and up suppressed for one cycle.
    assert_eq!(hook2.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert_eq!(hook2.on_keyboard(up(SCAN_Q)), Verdict::Suppress);
    // The slot is gone: the next press is a fresh first down, published for
    // real (one channel message, delivered to the destination).
    assert_eq!(hook2.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    assert!(matches!(rx2.try_recv(), Ok(EventSlot::Published(_))));
    assert_eq!(
        hook2.on_keyboard(up(SCAN_Q)),
        Verdict::Suppress,
        "the fresh remote press's up is suppressed"
    );
    assert!(matches!(rx2.try_recv(), Ok(EventSlot::Published(_))));
    let _ = g2;

    // Stale Dropped (Pause): down and up suppressed for one cycle.
    assert_eq!(
        hook2.on_keyboard(raw(SCAN_PAUSE, VK_PAUSE, 0, 0)),
        Verdict::Suppress
    );
    assert_eq!(
        hook2.on_keyboard(raw(SCAN_PAUSE, VK_PAUSE, LLKHF_UP, 0)),
        Verdict::Suppress
    );
    // After the cycle, Pause is dropped again as a fresh first down — still
    // suppressed, by the injection validator rather than the stale entry.
    assert_eq!(
        hook2.on_keyboard(raw(SCAN_PAUSE, VK_PAUSE, 0, 0)),
        Verdict::Suppress
    );

    // Stale b (Remote(g1), slot still held): one cycle.
    assert_eq!(hook2.on_keyboard(down(SCAN_B)), Verdict::Suppress);
    assert_eq!(hook2.on_keyboard(up(SCAN_B)), Verdict::Suppress);

    // Stale Local (c): passes locally even while active — the documented
    // one-press violation of the one-visible-destination rule (D3).
    assert_eq!(hook2.on_keyboard(down(SCAN_C)), Verdict::PassLocal);
    assert_eq!(hook2.on_keyboard(up(SCAN_C)), Verdict::PassLocal);
    // After the cycle, c is remote like any fresh press.
    assert_eq!(hook2.on_keyboard(down(SCAN_C)), Verdict::Suppress);
}

// ---------------------------------------------------------------------------
// A26: re-entrant on_keyboard passes local and latches Reentered.
// ---------------------------------------------------------------------------

#[test]
fn a26_reentrant_callback_passes_local_and_latches() {
    let (route, cleanup) = gates();
    let mut hook = fake_hook(&route, &[InjectedOutcome::Ok]);
    let mut worker_core = worker(&route, &cleanup);
    let epoch = activate_pair(&mut hook, &mut worker_core, &route);

    hook.sim_set_in_callback(true);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    assert_eq!(hook.signals_snapshot().latch, Some(LatchReason::Reentered));
    assert_eq!(hook.mode(), HookMode::Latched(LatchReason::Reentered));
    assert_eq!(in_flight(&route), 0, "no work done on re-entry");

    // The outer call finishes; the latch is terminal for this core.
    hook.sim_set_in_callback(false);
    assert_eq!(hook.on_keyboard(down(SCAN_Q)), Verdict::PassLocal);
    assert!(matches!(hook.mode(), HookMode::Latched(_)));
    let _ = epoch;
}

// ---------------------------------------------------------------------------
// Raw chord unit behaviour backing A3–A5.
// ---------------------------------------------------------------------------

#[test]
fn chord_unit_membership_and_fake_shift_exclusion() {
    let mut chord = RawChord::new();
    assert!(!chord.emergency_ready());
    chord.observe(WinScan::Plain(0x1D), false);
    assert!(chord.is_down(WinScan::Plain(0x1D)));
    assert!(!chord.emergency_ready());
    chord.observe(WinScan::E0(0x38), false);
    assert!(!chord.emergency_ready(), "shift still missing");
    // Fake shifts are not members.
    chord.observe(WinScan::E0(0x2A), false);
    chord.observe(WinScan::E0(0x36), false);
    assert!(!chord.emergency_ready());
    assert!(!chord.is_down(WinScan::E0(0x2A)));
    chord.observe(WinScan::Plain(0x36), false);
    assert!(chord.emergency_ready(), "any shift completes the chord");
    // Missed ups leave stale bits (accepted, fails safe).
    chord.observe(WinScan::Plain(0x1D), true);
    assert!(!chord.emergency_ready());
    // F12 is a member.
    chord.observe(WinScan::Plain(0x58), false);
    assert!(chord.is_down(WinScan::Plain(0x58)));
}

// ---------------------------------------------------------------------------
// Integration-finding fixes: M1 (cleanup ack failure closes the epoch and
// waits a bounded drain, under the owner's cleanup wait budget), M2 (an
// Active pump observes latch/fault and begins the fault path), M3 (assemble
// verifies the gate wiring), L3 (correlated threaded acks), L4 (teardown
// retirement reasons).
// ---------------------------------------------------------------------------

/// A worker side whose `Cleanup` transport fails on demand, optionally while
/// holding one real cleanup reservation — the state of a worker that is
/// mid-pass under the cleanup epoch when its acknowledgement is lost. Every
/// other command applies to the wrapped direct side.
struct FailingCleanupWorker {
    inner: DirectWorkerSide<FakeSink, FakeClock>,
    cleanup_gate: Arc<Gate>,
    guard: Arc<Mutex<Option<Reservation>>>,
    failure: Option<SideError>,
    hold_guard: bool,
}

impl FailingCleanupWorker {
    /// Delivers one event-channel slot to the wrapped core.
    fn deliver(&mut self, slot: EventSlot) {
        self.inner.core().on_message(slot);
    }

    /// Drops the simulated cleanup reservation.
    fn release_guard(&self) {
        *self.guard.lock().expect("guard") = None;
    }
}

impl crate::session::WorkerSide for FailingCleanupWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        if let (WorkerCommand::Cleanup(epoch), Some(failure)) = (command, self.failure) {
            if self.hold_guard {
                // W reserved cleanup authority, then the transport died
                // before the acknowledgement returned.
                *self.guard.lock().expect("guard") = self.cleanup_gate.reserve(epoch).ok();
            }
            return Err(failure);
        }
        self.inner.send(command)
    }

    fn signals(&self) -> crate::worker_core::WorkerSignalsSnapshot {
        self.inner.signals()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.inner.route_gate()
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.cleanup_gate)
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

type FailingCleanupSession =
    KeyboardSession<DirectHookSide<FakePublisher, FakeClock>, FailingCleanupWorker, FakeClock>;

fn failing_cleanup_session(
    route: &Arc<Gate>,
    cleanup_gate: &Arc<Gate>,
    failure: SideError,
    hold_guard: bool,
) -> (
    FailingCleanupSession,
    Arc<Mutex<Option<Reservation>>>,
    FakeClock,
) {
    let clock = FakeClock::new(NOW);
    let guard = Arc::new(Mutex::new(None));
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let session = KeyboardSession::assemble(
        sim_config(),
        clock.clone(),
        DirectHookSide::new(fake_hook(route, &[])),
        FailingCleanupWorker {
            inner: DirectWorkerSide::new(worker(route, cleanup_gate), receiver),
            cleanup_gate: Arc::clone(cleanup_gate),
            guard: Arc::clone(&guard),
            failure: Some(failure),
            hold_guard,
        },
    )
    .expect("session assembles");
    (session, guard, clock)
}

#[test]
fn m1_cleanup_ack_failure_closes_epoch_and_waits_bounded_drain() {
    let (route, cleanup_gate) = gates();
    let (mut session, guard, clock) =
        failing_cleanup_session(&route, &cleanup_gate, SideError::Timeout, true);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    // One delivered down: a healthy cleanup would have work, but W never
    // receives the command, so the entry stays held.
    session.worker_side().deliver(EventSlot::Published(message(
        &route,
        epoch,
        WinScan::Plain(0x10),
        USAGE_Q,
        false,
    )));
    session.begin_close(CloseCause::Normal).expect("close");

    // Pump 1: cleanup dispatched; the acknowledgement fails while W holds a
    // cleanup reservation. The epoch is closed, never left open.
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    assert_eq!(gate_mode(&cleanup_gate), GateMode::Closed);
    let cleanup = match session.state() {
        SessionState::Cleaning { cleanup, .. } => cleanup,
        other => panic!("expected Cleaning, got {other:?}"),
    };
    // The owner's close revoked the epoch: the held guard is stale, but it
    // still fences the drain (its whole point).
    {
        let held = guard.lock().expect("guard");
        let reservation = held.as_ref().expect("cleanup guard is held");
        assert!(!reservation.is_current(), "epoch revoked");
    }
    assert!(!cleanup_gate.is_drained(cleanup));
    // Not drained: pumping waits, never retires early.
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    // The bounded cleanup-drain deadline expires: CleanupDrainTimeout.
    clock.advance(250_000_000 + 1);
    assert_eq!(
        session.pump(),
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
    // The held entry is still reported; no reopen from retired.
    assert_eq!(session.activate(), Err(SessionError::NotReady));
}

#[test]
fn m1_cleanup_ack_failure_retires_with_correct_reason_after_drain() {
    // Guard released mid-wait: the drain confirms and the ack-failure class
    // (SideClosed) retires the session, fail closed.
    let (route, cleanup_gate) = gates();
    let (mut session, _guard, _clock) =
        failing_cleanup_session(&route, &cleanup_gate, SideError::Closed, true);
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    session.worker_side().release_guard();
    assert_eq!(
        session.pump(),
        SessionState::Retired(RetireReason::SideClosed),
        "drain confirmed, then the correct retirement reason"
    );

    // No guard held and a latched hook observed before the failed dispatch:
    // the latch reason wins over the transport class.
    let (route, cleanup_gate) = gates();
    let (mut session, _guard, _clock) =
        failing_cleanup_session(&route, &cleanup_gate, SideError::Timeout, false);
    session.activate().expect("activate");
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::PublishFull));
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    assert_eq!(
        session.pump(),
        SessionState::Retired(RetireReason::HookLatched(LatchReason::PublishFull))
    );
}

#[test]
fn observation_loss_while_ready_permanently_refuses_activation() {
    let mut session = direct_session();
    assert_eq!(session.state(), SessionState::Ready);
    assert_eq!(
        session.record_observation_loss(),
        SessionState::Retired(RetireReason::ObservationLoss)
    );
    assert!(session.observation_loss_recorded());
    assert_eq!(
        session.hook_side().signals().latch,
        Some(LatchReason::ObservationLoss)
    );
    assert!(session.activate().is_err());
    assert_eq!(session.route_gate().snapshot().in_flight, 0);
    let terminal = session.state();
    assert_eq!(session.record_observation_loss(), terminal);
}

#[test]
fn observation_loss_preserves_route_and_cleanup_drain_fences() {
    for already_closing in [false, true] {
        let mut session = direct_session();
        session.activate().expect("activate");
        let epoch = active_epoch(&session);
        let reservation = session.route_gate().reserve(epoch).expect("reserve");
        if already_closing {
            session.begin_close(CloseCause::Normal).expect("close");
        }
        assert!(matches!(
            session.record_observation_loss(),
            SessionState::Draining { faulted: true, .. }
        ));
        assert!(!reservation.is_current());
        assert!(matches!(session.pump(), SessionState::Draining { .. }));
        drop(reservation);
        assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
        assert!(matches!(
            session.record_observation_loss(),
            SessionState::Cleaning { faulted: true, .. }
        ));
        assert_eq!(
            session.settle(8),
            SessionState::Retired(RetireReason::ObservationLoss)
        );
        assert!(session.activate().is_err());
    }
}

#[test]
fn m2_active_pump_begins_fault_close_on_latch_or_fault() {
    // Worker fault observed while Active: the pump begins the fault path
    // and the full drain/cleanup/retirement sequence runs automatically.
    let (route, cleanup) = gates();
    let (mut session, journal) = direct_session_scripted(&route, &cleanup, &[]);
    session.activate().expect("activate");
    let epoch = active_epoch(&session);
    session
        .worker_side()
        .core()
        .on_message(EventSlot::Published(message(
            &route,
            epoch,
            WinScan::Plain(0x10),
            USAGE_Q,
            false,
        )));
    assert_eq!(journal.downs(), 1, "the down was delivered and held");
    // A future-timestamped publication faults the worker's engine.
    let future = {
        let reservation = route.reserve(epoch).expect("reserve");
        Published::new(
            reservation,
            epoch,
            WinScan::Plain(0x30),
            key_of(USAGE_B),
            false,
            Timestamp::from_nanos(NOW + 5_000),
        )
    };
    session
        .worker_side()
        .core()
        .on_message(EventSlot::Published(future));
    assert!(session.worker_side().signals().fault.is_some());
    assert!(matches!(
        session.pump(),
        SessionState::Draining { faulted: true, .. }
    ));
    let settled = session.settle(8);
    assert_eq!(
        settled,
        SessionState::Retired(RetireReason::WorkerFaulted(
            crate::worker_core::WorkerFault::Engine(kvm_input_engine::FaultReason::FutureTimestamp)
        ))
    );
    assert_eq!(journal.releases(), 1, "cleanup released the held key");
    assert_eq!(gate_mode(&route), GateMode::Faulted);

    // Hook latch observed while Active: same automatic sequence.
    let (route, cleanup) = gates();
    let (mut session, _journal) = direct_session_scripted(&route, &cleanup, &[]);
    session.activate().expect("activate");
    let _ = session
        .hook_side()
        .core()
        .on_command(HookCommand::Latch(LatchReason::ObservationLoss));
    assert!(matches!(
        session.pump(),
        SessionState::Draining { faulted: true, .. }
    ));
    assert_eq!(
        session.settle(8),
        SessionState::Retired(RetireReason::HookLatched(LatchReason::ObservationLoss))
    );

    // Healthy signals: an Active pump is a no-op.
    let (route, cleanup) = gates();
    let (mut session, _journal) = direct_session_scripted(&route, &cleanup, &[]);
    session.activate().expect("activate");
    assert!(matches!(session.pump(), SessionState::Active { .. }));
}

/// A direct session over a scripted sink, plus the shared journal.
fn direct_session_scripted(
    route: &Arc<Gate>,
    cleanup: &Arc<Gate>,
    script: &[Result<(), SinkError>],
) -> (DirectSession, TestJournal) {
    let (worker_core, journal) = worker_scripted(route, cleanup, script);
    (
        direct_session_with(route, cleanup, fake_hook(route, &[]), worker_core),
        journal,
    )
}

#[test]
fn m3_assemble_rejects_miswired_gates() {
    // Hook and worker over different route gates: refused before any
    // warmup, sides stopped in reverse order.
    let rig = Arc::new(JournalRig {
        worker_route_gate: Some(Gate::new().expect("gate")),
        ..JournalRig::new()
    });
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(&rig)),
        JournalWorker(Arc::clone(&rig)),
    );
    assert!(matches!(result, Err(PrepareError::GateMiswired)));
    assert_eq!(
        rig.entries(),
        vec!["hook:Stop", "worker:Stop"],
        "no warmup traffic on a miswired rig, reverse-order stop"
    );

    // Cleanup gate shared with the route gate: refused the same way.
    let base = JournalRig::new();
    let shared_route = Arc::clone(&base.gate);
    let rig = Arc::new(JournalRig {
        worker_cleanup_gate: Some(shared_route),
        ..base
    });
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(&rig)),
        JournalWorker(Arc::clone(&rig)),
    );
    assert!(matches!(result, Err(PrepareError::GateMiswired)));
    assert_eq!(rig.entries(), vec!["hook:Stop", "worker:Stop"]);

    // Correct wiring still assembles.
    let rig = Arc::new(JournalRig::new());
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(&rig)),
        JournalWorker(Arc::clone(&rig)),
    );
    assert!(result.is_ok());

    // Real cores miswired: the hook's route gate differs from the worker's.
    let (route_a, _cleanup_a) = gates();
    let (route_b, cleanup_b) = gates();
    let (_unused_sender, receiver) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        DirectHookSide::new(fake_hook(&route_a, &[])),
        DirectWorkerSide::new(worker(&route_b, &cleanup_b), receiver),
    );
    assert!(matches!(result, Err(PrepareError::GateMiswired)));
}

#[test]
fn l3_ack_correlation_discards_late_and_fails_closed_on_unsolicited() {
    use crate::session::await_ack;

    let (acks, receiver) = std::sync::mpsc::channel::<(u64, u8)>();
    // A late acknowledgement of an abandoned command is discarded and the
    // matching one returns.
    acks.send((1, 0xAA)).expect("late ack queued");
    acks.send((2, 0x55)).expect("matching ack queued");
    assert_eq!(await_ack(&receiver, 2, Duration::from_millis(60)), Ok(0x55));
    // A burst of late acks is drained inside one total budget.
    for id in 0..8u64 {
        acks.send((id, 0x11)).expect("late ack queued");
    }
    acks.send((9, 0x22)).expect("matching ack queued");
    assert_eq!(await_ack(&receiver, 9, Duration::from_millis(60)), Ok(0x22));
    // An acknowledgement for a command this side never sent fails closed.
    acks.send((99, 0x33)).expect("unsolicited ack queued");
    assert_eq!(
        await_ack(&receiver, 10, Duration::from_millis(60)),
        Err(SideError::Closed)
    );
    // Silence within the budget: Timeout.
    assert_eq!(
        await_ack(&receiver, 11, Duration::from_millis(5)),
        Err(SideError::Timeout)
    );
    // Peer gone: Closed.
    drop(acks);
    assert_eq!(
        await_ack(&receiver, 12, Duration::from_millis(60)),
        Err(SideError::Closed)
    );
}

#[test]
fn l3_late_cleanup_ack_does_not_confirm_a_later_stop() {
    // Real threads: W blocks inside its cleanup release, so the owner's
    // bounded cleanup wait (the owner's cleanup deadline, not the larger
    // ack timeout) expires; W later completes the pass and emits the late
    // acknowledgement. The correlated transport must discard it, and the
    // subsequent Stop must be confirmed by its own acknowledgement.
    let barrier = Arc::new(Barrier::new(2));
    let entered = Arc::new(AtomicBool::new(false));
    let (sink, journal) = FakeSink::with_journal(&[]);
    // Call 0 is the down effect; call 1 is the cleanup release.
    let sink = sink.with_block(1, Arc::clone(&barrier), Arc::clone(&entered));
    let config = SessionConfig {
        worker_tick: Duration::from_millis(1),
        cleanup_budget_nanos: 60_000_000,
        drain_budget_nanos: 5_000_000_000,
        cleanup_drain_budget_nanos: 5_000_000_000,
        ack_timeout: Duration::from_secs(10),
        join_timeout: Duration::from_secs(10),
        park: Some(Duration::from_millis(1)),
        ..SessionConfig::default()
    };
    let mut session = crate::session::prepare_threaded(engine(), sink, config)
        .expect("threaded session prepares");
    session.activate().expect("activate");
    session
        .hook_side()
        .try_feed(down(SCAN_Q))
        .expect("feed reaches the hook thread");
    while journal.downs() == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    session.begin_close(CloseCause::Normal).expect("close");

    let releaser = {
        let entered = Arc::clone(&entered);
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            while !entered.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            // Hold the release well past the owner's 60 ms cleanup wait so
            // the acknowledgement is genuinely late, then let W finish.
            std::thread::sleep(Duration::from_millis(150));
            barrier.wait();
        })
    };
    let settled = session.settle(4096);
    releaser.join().expect("releaser completes");
    // The unacknowledged cleanup failed closed after its bounded drain.
    assert_eq!(settled, SessionState::Retired(RetireReason::SideClosed));

    // ADR 0014 E23: read the route's close report before `into_parts`
    // consumes the session. The worker really finished (the journal shows
    // the release), but the late acknowledgement stays Unacknowledged in
    // the report and confirmation stays false.
    let route = session.route_id().expect("route captured after activate");
    let report = session
        .close_report(route)
        .expect("report survives retirement");
    assert_eq!(
        report.cleanup(),
        crate::session::CleanupEvidence::Unacknowledged
    );
    assert!(!report.software_cleanup_confirmed());
    assert_eq!(journal.releases(), 1, "the blocked release completed once");

    // The late Cleanup acknowledgement is in flight; Stop must be
    // acknowledged by its own acknowledgement, never confirmed by the late
    // one.
    let (mut hook_side, mut worker_side) = session.into_parts();
    let stop_ack = crate::session::WorkerSide::send(&mut worker_side, WorkerCommand::Stop);
    assert_eq!(stop_ack, Ok(WorkerAck::Stopped));
    let hook_stop = crate::session::HookSide::send(&mut hook_side, HookCommand::Stop);
    assert!(matches!(hook_stop, Ok(HookAck::Stopped)));
    assert_eq!(
        crate::session::HookSide::join(&mut hook_side),
        JoinStatus::Done
    );
    assert_eq!(
        crate::session::WorkerSide::join(&mut worker_side),
        JoinStatus::Done
    );
    assert_eq!(journal.releases(), 1, "the blocked release completed once");
}

#[test]
fn l4_teardown_reports_the_forced_retirement_reason_per_state() {
    // Stuck Draining (a message parked in the event channel holds its
    // reservation): teardown retires with DrainTimeout.
    let (route, cleanup) = gates();
    let (hook, receiver) = std_hook(&route, 8);
    let clock = FakeClock::new(NOW);
    let (_unused_sender, dummy) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let mut session = KeyboardSession::assemble(
        sim_config(),
        clock,
        DirectHookSide::new(hook),
        DirectWorkerSide::new(worker(&route, &cleanup), dummy),
    )
    .expect("assembles");
    session.activate().expect("activate");
    assert_eq!(
        session.hook_side().core().on_keyboard(down(SCAN_Q)),
        Verdict::Suppress
    );
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.state(), SessionState::Draining { .. }));
    assert_eq!(
        session.teardown(),
        SessionState::Retired(RetireReason::DrainTimeout),
        "the receiver keeps the message and its reservation undelivered"
    );
    drop(receiver);

    // Stuck Cleaning (a held cleanup guard fences the cleanup drain):
    // teardown retires with CleanupDrainTimeout, never DrainTimeout.
    let (route, cleanup_gate) = gates();
    let (mut session, _guard, _clock) =
        failing_cleanup_session(&route, &cleanup_gate, SideError::Timeout, true);
    session.activate().expect("activate");
    session.begin_close(CloseCause::Normal).expect("close");
    assert!(matches!(session.pump(), SessionState::Cleaning { .. }));
    assert_eq!(
        session.teardown(),
        SessionState::Retired(RetireReason::CleanupDrainTimeout)
    );
}

// ---------------------------------------------------------------------------
// A29: Debug output and snapshots of every new type carry categories, counts
// and modes only — never a scan, usage, epoch, peer or event payload.
// ---------------------------------------------------------------------------

#[test]
fn a29_debug_and_snapshots_are_redacted() {
    let (route, cleanup) = gates();
    let epoch = route.open().expect("open");
    let reservation = route.reserve(epoch).expect("reserve");
    let published = Published::new(
        reservation,
        epoch,
        WinScan::Plain(0x10),
        key_of(USAGE_Q),
        false,
        Timestamp::from_nanos(0xDEAD_BEEF),
    );
    let (std_publisher_sender, _rx) = std::sync::mpsc::sync_channel::<EventSlot>(1);
    let release = crate::worker_core::Release::try_from_held(kvm_foundation::HeldControl::Key {
        device: kvm_foundation::DeviceId::from_raw(1),
        code: kvm_foundation::KeyCode::from_raw(USAGE_Q),
    })
    .expect("representable");

    let rendered: Vec<String> = vec![
        format!("{:?}", raw(0x21D, 0x13, 0x91, 0x4B56_5231)),
        format!("{:?}", Verdict::Suppress),
        format!("{:?}", published),
        format!("{:?}", EventSlot::Warmup),
        format!("{:?}", EventSlot::Published(published)),
        format!(
            "{:?}",
            crate::publish::PublishError::Full(EventSlot::Warmup)
        ),
        format!(
            "{:?}",
            crate::publish::StdPublisher::new(std_publisher_sender)
        ),
        format!("{:?}", FakePublisher::new(&[])),
        format!("{:?}", RawChord::new()),
        format!("{:?}", HookMode::Active { epoch }),
        format!("{:?}", HookCommand::Activate(epoch)),
        format!("{:?}", HookCommand::Latch(LatchReason::Emergency)),
        format!("{:?}", fake_hook(&route, &[])),
        format!("{:?}", worker(&route, &cleanup)),
        format!("{:?}", WorkerCommand::Activate { gate: epoch }),
        format!("{:?}", WorkerCommand::Cleanup(epoch)),
        format!(
            "{:?}",
            WorkerAck::Activated {
                applied: true,
                held: 0
            }
        ),
        format!(
            "{:?}",
            crate::worker_core::WorkerRoute::Active {
                gate: epoch,
                route: engine().activate().expect("route")
            }
        ),
        format!("{release:?}"),
        format!("{:?}", FakeSink::new(&[])),
        format!("{:?}", crate::session::StdClock::new()),
        format!("{:?}", FakeClock::new(0xABCD_1234)),
        format!("{:?}", SessionState::Active { gate: epoch }),
        format!(
            "{:?}",
            SessionState::Draining {
                gate: epoch,
                faulted: true,
                deadline: Timestamp::from_nanos(0x9999),
            }
        ),
        format!("{:?}", SessionState::Retired(RetireReason::ObservationLoss)),
        format!("{:?}", SideError::Closed),
        format!("{:?}", JoinStatus::Timeout),
        format!("{:?}", PrepareError::EngineNotLocal),
        format!("{:?}", direct_session()),
    ];
    for text in &rendered {
        for secret in [
            "541", "0x21D", "DEADBEEF", "dead", "beef", "4B565231", "1122334", "429496", "10]",
        ] {
            assert!(!text.contains(secret), "leak of {secret} in {text}");
        }
    }
    // Exact redactions for the value-carrying types.
    assert_eq!(rendered[0], "RawKeyboard([REDACTED])");
    assert_eq!(rendered[2], "Published([REDACTED])");
    assert_eq!(rendered[3], "EventSlot::Warmup");
    assert_eq!(rendered[9], "HookMode::Active([REDACTED])");
    assert_eq!(rendered[10], "HookCommand::Activate([REDACTED])");
    assert_eq!(rendered[18], "Release([REDACTED])");

    // Signals snapshots carry counts and modes only.
    let hook = fake_hook(&route, &[]);
    let snapshot = format!("{:?}", hook.signals_snapshot());
    assert!(snapshot.contains("HookSignalsSnapshot"));
    assert!(!snapshot.contains("usage"), "no usage in {snapshot}");
    let worker_core = worker(&route, &cleanup);
    let worker_snapshot = format!("{:?}", worker_core.signals_snapshot());
    assert!(worker_snapshot.contains("WorkerSignalsSnapshot"));
    assert!(
        !worker_snapshot.contains("epoch"),
        "no epoch in {worker_snapshot}"
    );
}

// ---------------------------------------------------------------------------
// A31: prepare failure injected at each injectable step; teardown at every
// session state; a missed fake join deadline reports TeardownIncomplete.
// ---------------------------------------------------------------------------

/// A recording fake side used to observe teardown order and inject warmup
/// and join failures. Implements both side traits over shared state. The
/// optional gate overrides let tests miswire the worker side on purpose.
struct JournalRig {
    gate: Arc<Gate>,
    /// When set, the worker side reports this as its route gate.
    worker_route_gate: Option<Arc<Gate>>,
    cleanup_gate: Arc<Gate>,
    /// When set, the worker side reports this as its cleanup gate.
    worker_cleanup_gate: Option<Arc<Gate>>,
    hook_signals: Arc<HookSignals>,
    worker_signals: Arc<WorkerSignals>,
    log: Arc<Mutex<Vec<String>>>,
    fail_hook_warmup: bool,
    fail_worker_warmup: bool,
    hang_hook_join: bool,
}

impl JournalRig {
    fn new() -> Self {
        let (gate, cleanup_gate) = gates();
        Self {
            gate,
            worker_route_gate: None,
            cleanup_gate,
            worker_cleanup_gate: None,
            hook_signals: Arc::new(HookSignals::new()),
            worker_signals: Arc::new(WorkerSignals::new()),
            log: Arc::new(Mutex::new(Vec::new())),
            fail_hook_warmup: false,
            fail_worker_warmup: false,
            hang_hook_join: false,
        }
    }

    fn note(&self, entry: &str) {
        self.log.lock().expect("journal").push(entry.to_string());
    }

    fn entries(&self) -> Vec<String> {
        self.log.lock().expect("journal").clone()
    }
}

struct JournalHook(Arc<JournalRig>);
struct JournalWorker(Arc<JournalRig>);

impl crate::session::HookSide for JournalHook {
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError> {
        match command {
            HookCommand::Warmup => {
                self.0.note("hook:Warmup");
                if self.0.fail_hook_warmup {
                    Err(SideError::Closed)
                } else {
                    Ok(HookAck::Warmup { ok: true })
                }
            }
            HookCommand::Activate(_) => {
                self.0.note("hook:Activate");
                Ok(HookAck::Activated { applied: true })
            }
            HookCommand::Deactivate(_) => {
                self.0.note("hook:Deactivate");
                Ok(HookAck::Deactivated { applied: true })
            }
            HookCommand::Latch(reason) => {
                self.0.note("hook:Latch");
                let _ = reason;
                Ok(HookAck::LatchApplied)
            }
            HookCommand::Stop => {
                self.0.note("hook:Stop");
                Ok(HookAck::Stopped)
            }
        }
    }

    fn signals(&self) -> crate::hook_core::HookSignalsSnapshot {
        self.0.hook_signals.snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.0.gate)
    }

    fn join(&mut self) -> JoinStatus {
        if self.0.hang_hook_join {
            JoinStatus::Timeout
        } else {
            JoinStatus::Done
        }
    }
}

impl crate::session::WorkerSide for JournalWorker {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        match command {
            WorkerCommand::Warmup => {
                self.0.note("worker:Warmup");
                if self.0.fail_worker_warmup {
                    Err(SideError::Closed)
                } else {
                    Ok(WorkerAck::Warmup { held: 0 })
                }
            }
            WorkerCommand::Activate { .. } => {
                self.0.note("worker:Activate");
                Ok(WorkerAck::Activated {
                    applied: true,
                    held: 0,
                })
            }
            WorkerCommand::Close(_) => {
                self.0.note("worker:Close");
                Ok(WorkerAck::Closed {
                    discarded: 0,
                    held: 0,
                })
            }
            WorkerCommand::Cleanup(_) => {
                self.0.note("worker:Cleanup");
                Ok(WorkerAck::Cleanup {
                    outcome: CleanupOutcome::Clean,
                    held: 0,
                })
            }
            WorkerCommand::Stop => {
                self.0.note("worker:Stop");
                Ok(WorkerAck::Stopped)
            }
        }
    }

    fn signals(&self) -> crate::worker_core::WorkerSignalsSnapshot {
        self.0.worker_signals.snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        match &self.0.worker_route_gate {
            Some(gate) => Arc::clone(gate),
            None => Arc::clone(&self.0.gate),
        }
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        match &self.0.worker_cleanup_gate {
            Some(gate) => Arc::clone(gate),
            None => Arc::clone(&self.0.cleanup_gate),
        }
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

type JournalSession = KeyboardSession<JournalHook, JournalWorker, FakeClock>;

fn journal_session(rig: &Arc<JournalRig>) -> JournalSession {
    KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(rig)),
        JournalWorker(Arc::clone(rig)),
    )
    .expect("journal session assembles")
}

#[test]
fn a31_engine_validation_rejects_unready_engines() {
    let now = Timestamp::from_nanos(1_000);
    let key_event = |code: u16| {
        kvm_foundation::InputEvent::new(
            kvm_foundation::DeviceId::from_raw(1),
            now,
            kvm_foundation::EventKind::Key {
                code: kvm_foundation::KeyCode::from_raw(code),
                transition: kvm_foundation::Transition::Down,
            },
        )
    };

    // Fresh: ready.
    assert_eq!(
        crate::session::engine_ready_for_prepare(&engine().snapshot()),
        None
    );

    // Active: not local.
    let mut active = engine();
    let _epoch = active.activate().expect("activate");
    assert_eq!(
        crate::session::engine_ready_for_prepare(&active.snapshot()),
        Some(PrepareError::EngineNotLocal)
    );

    // Queued leftovers after a close: queue not empty.
    let mut queued = engine();
    let epoch = queued.activate().expect("activate");
    queued
        .enqueue(epoch, now, key_event(USAGE_Q))
        .expect("admit");
    queued.close(epoch).expect("close");
    assert_eq!(
        crate::session::engine_ready_for_prepare(&queued.snapshot()),
        Some(PrepareError::EngineQueueNotEmpty)
    );

    // Faulted (a future timestamp faults admission deterministically).
    let mut faulted = engine();
    let epoch = faulted.activate().expect("activate");
    let future = kvm_foundation::InputEvent::new(
        kvm_foundation::DeviceId::from_raw(1),
        Timestamp::from_nanos(now.as_nanos() + 1),
        kvm_foundation::EventKind::Key {
            code: kvm_foundation::KeyCode::from_raw(USAGE_Q),
            transition: kvm_foundation::Transition::Down,
        },
    );
    let _ = faulted.enqueue(epoch, now, future);
    assert_eq!(
        crate::session::engine_ready_for_prepare(&faulted.snapshot()),
        Some(PrepareError::EngineNotLocal),
        "a faulted engine is not prepareable"
    );

    // Wrong capacity shape.
    let wide = kvm_input_engine::InputEngine::<2>::new(
        InstanceId::new(INSTANCE).expect("nonzero instance"),
        PeerId::new(PEER).expect("nonzero peer"),
        MaxEventAge::from_nanos(MAX_AGE).expect("nonzero age"),
    );
    assert_eq!(
        crate::session::engine_ready_for_prepare(&wide.snapshot()),
        Some(PrepareError::EngineCapacityWrong)
    );
}

#[test]
fn a31_prepare_failures_teardown_in_reverse_order() {
    // Engine rejected before any side is built (no journal entries needed).
    let mut active_engine = engine();
    let _ = active_engine.activate().expect("activate");
    assert_eq!(
        crate::session::engine_ready_for_prepare(&active_engine.snapshot()),
        Some(PrepareError::EngineNotLocal)
    );

    // Worker warmup failure: the hook is stopped first, then the worker
    // (reverse of spawn order), and nothing else is touched.
    let rig = Arc::new(JournalRig {
        fail_worker_warmup: true,
        ..JournalRig::new()
    });
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(&rig)),
        JournalWorker(Arc::clone(&rig)),
    );
    assert!(matches!(result, Err(PrepareError::WorkerWarmup)));
    assert_eq!(
        rig.entries(),
        vec!["worker:Warmup", "hook:Stop", "worker:Stop"],
        "reverse-order teardown"
    );

    // Hook warmup failure: same reverse order after the hook attempt.
    let rig = Arc::new(JournalRig {
        fail_hook_warmup: true,
        ..JournalRig::new()
    });
    let result = KeyboardSession::assemble(
        sim_config(),
        FakeClock::new(NOW),
        JournalHook(Arc::clone(&rig)),
        JournalWorker(Arc::clone(&rig)),
    );
    assert!(matches!(result, Err(PrepareError::HookWarmup)));
    assert_eq!(
        rig.entries(),
        vec!["worker:Warmup", "hook:Warmup", "hook:Stop", "worker:Stop"]
    );
}

#[test]
fn a31_teardown_at_every_session_state() {
    // From Ready.
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    assert!(matches!(session.state(), SessionState::Ready));
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert_eq!(
        rig.entries(),
        vec!["worker:Warmup", "hook:Warmup", "hook:Stop", "worker:Stop"]
    );

    // From Active: teardown closes, drains, cleans, then stops.
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    session.activate().expect("activate");
    assert!(matches!(session.state(), SessionState::Active { .. }));
    assert!(matches!(session.teardown(), SessionState::Stopped));
    assert_eq!(
        rig.entries(),
        vec![
            "worker:Warmup",
            "hook:Warmup",
            "worker:Activate",
            "hook:Activate",
            "hook:Deactivate",
            "worker:Close",
            "worker:Cleanup",
            "hook:Stop",
            "worker:Stop",
        ],
        "close, drain, cleanup, then stop hook before worker: {:?}",
        rig.entries()
    );

    // From Draining (mid-close).
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    session.activate().expect("activate");
    session
        .begin_close(CloseCause::Normal)
        .expect("close begins");
    assert!(matches!(session.state(), SessionState::Draining { .. }));
    assert!(matches!(session.teardown(), SessionState::Stopped));

    // From Cleaning (mid-cleanup-drain).
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    session.activate().expect("activate");
    session
        .begin_close(CloseCause::Normal)
        .expect("close begins");
    let _ = session.pump();
    if matches!(session.state(), SessionState::Draining { .. }) {
        let _ = session.pump();
    }
    assert!(
        matches!(session.state(), SessionState::Cleaning { .. }),
        "expected Cleaning, got {:?}",
        session.state()
    );
    assert!(matches!(session.teardown(), SessionState::Stopped));

    // From Retired.
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    session.activate().expect("activate");
    session
        .begin_close(CloseCause::ObservationLoss)
        .expect("close");
    let _ = session.settle(8);
    assert!(matches!(
        session.state(),
        SessionState::Retired(RetireReason::ObservationLoss)
    ));
    assert!(matches!(session.teardown(), SessionState::Stopped));

    // From Stopped (idempotent) and TeardownIncomplete (idempotent).
    let rig = Arc::new(JournalRig::new());
    let mut session = journal_session(&rig);
    let _ = session.teardown();
    assert!(matches!(session.state(), SessionState::Stopped));
    assert!(matches!(session.teardown(), SessionState::Stopped));

    // A missed fake join deadline is reported, never hidden.
    let rig = Arc::new(JournalRig {
        hang_hook_join: true,
        ..JournalRig::new()
    });
    let mut session = journal_session(&rig);
    assert_eq!(
        session.teardown(),
        SessionState::TeardownIncomplete(crate::session::TeardownGap::HookJoin)
    );
}

// ---------------------------------------------------------------------------
// A30: threaded stress — H and W threads plus the owner looping activate and
// close 1,000 times with randomized feeds. Drain is confirmed before cleanup
// every cycle, the held set ends every clean cycle empty, and gate counts
// end at zero.
// ---------------------------------------------------------------------------

#[test]
fn a30_threaded_stress_activate_close_cycles() {
    const CYCLES: usize = 1000;
    const LCG_MULTIPLIER: u64 = 6_364_136_223_846_793_005;
    const LCG_INCREMENT: u64 = 1_442_695_040_888_963_407;

    // Generous budgets: A30 exercises drain-before-cleanup ordering under
    // thread interleaving, not deadline tightness (the deterministic expiry
    // path is A17's). A loaded CI box may take seconds per drain.
    let config = SessionConfig {
        worker_tick: Duration::from_millis(1),
        drain_budget_nanos: 5_000_000_000,
        cleanup_budget_nanos: 5_000_000_000,
        cleanup_drain_budget_nanos: 5_000_000_000,
        ack_timeout: Duration::from_secs(15),
        join_timeout: Duration::from_secs(15),
        park: Some(Duration::from_millis(1)),
        ..SessionConfig::default()
    };
    let (sink, journal) = FakeSink::with_journal(&[]);
    let mut session = crate::session::prepare_threaded(engine(), sink, config)
        .expect("threaded session prepares");

    let scans = [SCAN_Q, SCAN_B, SCAN_C];
    let mut rng_state = 0x853c_49e6_748f_ea9b_u64;
    let mut lcg = move || {
        rng_state = rng_state
            .wrapping_mul(LCG_MULTIPLIER)
            .wrapping_add(LCG_INCREMENT);
        rng_state >> 33
    };

    for cycle in 0..CYCLES {
        session.activate().expect("activate");
        let presses = usize::try_from(lcg() % 3).expect("small");
        // Keep each key unique within this cycle so down/up accounting
        // measures presses, not repeats. A11 covers repeated downs.
        let mut selected = [false; 3];
        for _ in 0..presses {
            let pick = lcg() % u64::try_from(scans.len()).expect("small");
            let index = usize::try_from(pick).expect("small index");
            if selected[index] {
                continue;
            }
            selected[index] = true;
            let scan = scans[index];
            session
                .hook_side()
                .try_feed(down(scan))
                .expect("feed reaches the hook thread");
            if lcg() % 4 != 0 {
                session
                    .hook_side()
                    .try_feed(up(scan))
                    .expect("feed reaches the hook thread");
            }
        }
        // Randomized interleave jitter between the feeding threads and the
        // owner, standing in for the ADR's randomized barriers.
        if lcg() % 23 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        session.begin_close(CloseCause::Normal).expect("close");
        let settled = session.settle(4096);
        assert!(
            matches!(settled, SessionState::Ready),
            "cycle {cycle} settled {settled:?}"
        );
        // Drain was confirmed before cleanup by the pump ordering; both
        // gates hold zero reservations after a clean cycle.
        assert_eq!(
            session.route_gate().snapshot().in_flight,
            0,
            "route gate drained, cycle {cycle}"
        );
        assert_eq!(
            session.cleanup_gate().snapshot().in_flight,
            0,
            "cleanup gate drained, cycle {cycle}"
        );
        assert_eq!(
            session.worker_held(),
            0,
            "held set empty after every clean cycle"
        );
    }

    // Every delivered press was released exactly once more (its up, or its
    // cleanup release), and nothing else was ever submitted.
    assert_eq!(
        journal.calls(),
        journal.downs() + journal.ups() + journal.releases()
    );
    assert_eq!(
        journal.releases() + journal.ups(),
        journal.downs(),
        "every press was released"
    );

    let final_state = session.teardown();
    assert!(
        matches!(final_state, SessionState::Stopped),
        "teardown outcome {final_state:?}"
    );
    assert_eq!(session.route_gate().snapshot().in_flight, 0);
    assert_eq!(session.cleanup_gate().snapshot().in_flight, 0);
}

// ---------------------------------------------------------------------------
// ADR 0014 §7: the per-close evidence report acceptance matrix E1–E22 and
// E24. E23's assertions are added to
// `l3_late_cleanup_ack_does_not_confirm_a_later_stop` above; E25 is this
// file's unmodified regression run.
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "close_report_tests.rs"]
mod close_report_tests;
