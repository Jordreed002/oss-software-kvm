//! Counting-allocator positive controls over the warmed hook and worker
//! paths (ADR 0011 matrix A27 and A28).
//!
//! Construction may allocate; after prepare and warmup, every callback and
//! worker step must run with **zero** allocation calls. Counting is
//! thread-local so harness activity on other threads is excluded; the tests
//! drive every core on this thread.
//!
//! The allocator instrumentation is the same thread-local pattern as the
//! committed standalone probe `scripts/probes/std-publication-allocations.rs`
//! (this repository, MIT OR Apache-2.0). This binary owns its
//! `#[global_allocator]`; the library crate itself stays `forbid(unsafe_code)`.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use kvm_input_windows::INJECTION_TAG;
use kvm_keyboard_route::{
    CleanupOutcome, DirectHookSide, DirectWorkerSide, EventSlot, FakeClock, FakeSink, Gate, HidKey,
    HookCommand, HookCore, HookSignals, KeyboardSession, Published, RawKeyboard, SessionConfig,
    StdPublisher, Timestamp, Verdict, WinScan, WorkerCommand, WorkerCore, WorkerSignals,
    LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn record() {
    let _ = COUNTING.try_with(|enabled| {
        if enabled.get() {
            let _ = COUNT.try_with(|count| count.set(count.get() + 1));
        }
    });
}

struct CountingAllocator;

// SAFETY: every operation delegates unchanged pointers and layouts to the
// system allocator; the instrumentation uses const-initialized thread-local
// cells and never allocates itself.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.realloc(pointer, layout, size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measured<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    COUNT.with(|count| count.set(0));
    COUNTING.with(|enabled| enabled.set(true));
    let outcome = operation();
    COUNTING.with(|enabled| enabled.set(false));
    (outcome, COUNT.with(Cell::get))
}

fn positive_control() {
    let (allocation, count) = measured(|| Vec::<u64>::with_capacity(black_box(64)));
    black_box(&allocation);
    assert!(count > 0, "thread-local allocator must detect allocations");
}

// ---------------------------------------------------------------------------
// Rig
// ---------------------------------------------------------------------------

const INSTANCE: u64 = 0x0511_0000_0000_0027;
const PEER: u64 = 0x0622_0000_0000_0028;
const MAX_AGE: u64 = 10_000_000;
const NOW: u64 = 1_000_000_000;
const CLEANUP_BUDGET: u64 = 100_000_000;

const SCAN_Q: u32 = 0x10;
const SCAN_B: u32 = 0x30;
const SCAN_LCTRL: u32 = 0x1D;
const SCAN_LALT: u32 = 0x38;
const SCAN_LSHIFT: u32 = 0x2A;
const SCAN_F12: u32 = 0x58;
const SCAN_PAUSE: u32 = 0x45;
const USAGE_Q: u16 = 0x14;
const USAGE_B: u16 = 0x05;

fn engine() -> kvm_keyboard_route::InputEngine<1> {
    kvm_keyboard_route::InputEngine::new(
        kvm_keyboard_route::InstanceId::new(INSTANCE).expect("nonzero instance"),
        kvm_keyboard_route::PeerId::new(PEER).expect("nonzero peer"),
        kvm_keyboard_route::MaxEventAge::from_nanos(MAX_AGE).expect("nonzero age"),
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

fn key_of(usage: u16) -> HidKey {
    HidKey::from_usage(usage).expect("supported")
}

/// A warmed hook rig: returns the core, the event receiver and the reported
/// warmup allocation count.
struct HookRig {
    core: HookCore<StdPublisher, FakeClock>,
    receiver: mpsc::Receiver<EventSlot>,
    route: Arc<Gate>,
    warmup_allocations: usize,
}

fn hook_rig(capacity: usize) -> HookRig {
    let route = Gate::new().expect("gate identity");
    let (sender, receiver) = mpsc::sync_channel::<EventSlot>(capacity);
    let signals = Arc::new(HookSignals::new());
    let core = HookCore::new(
        Arc::clone(&route),
        StdPublisher::new(sender),
        signals,
        FakeClock::new(NOW),
    );
    let mut rig = HookRig {
        core,
        receiver,
        route,
        warmup_allocations: 0,
    };
    // Warmup: publish the warmup marker and receive it on this thread.
    let (ack, warmup_count) = measured(|| rig.core.on_command(HookCommand::Warmup));
    assert!(matches!(
        ack,
        kvm_keyboard_route::HookAck::Warmup { ok: true }
    ));
    let (_slot, receive_count) = measured(|| rig.receiver.recv_timeout(Duration::from_secs(1)));
    rig.warmup_allocations = warmup_count + receive_count;
    rig
}

fn activate_hook(rig: &mut HookRig) -> kvm_keyboard_route::Epoch {
    let epoch = rig.route.open().expect("open");
    let ack = rig.core.on_command(HookCommand::Activate(epoch));
    assert!(matches!(
        ack,
        kvm_keyboard_route::HookAck::Activated { applied: true }
    ));
    epoch
}

fn drain_one(rig: &mut HookRig) -> usize {
    let (slot, count) = measured(|| rig.receiver.recv_timeout(Duration::from_secs(1)));
    drop(slot);
    count
}

/// Drains every queued message so their reservations release.
fn drain_all(rig: &mut HookRig) {
    while let Ok(slot) = rig.receiver.try_recv() {
        drop(slot);
    }
}

// ---------------------------------------------------------------------------
// A27: zero allocations per callback on every warmed branch of A1–A14.
// ---------------------------------------------------------------------------

#[test]
fn a27_warmed_hook_callback_branches_allocate_zero() {
    positive_control();

    // A1: injected variants in Local and Active mode.
    let mut rig = hook_rig(8);
    for flags in [
        LLKHF_INJECTED,
        LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED,
        LLKHF_INJECTED | LLKHF_UP,
    ] {
        for extra in [
            usize::try_from(INJECTION_TAG).unwrap_or(usize::MAX),
            0x999_999,
        ] {
            let (verdict, count) = measured(|| rig.core.on_keyboard(raw(SCAN_Q, 0, flags, extra)));
            assert_eq!(verdict, Verdict::PassLocal);
            assert_eq!(count, 0, "injected classification must not allocate");
        }
    }
    let epoch = activate_hook(&mut rig);
    let (verdict, count) = measured(|| rig.core.on_keyboard(raw(SCAN_Q, 0, LLKHF_INJECTED, 0)));
    assert_eq!(verdict, Verdict::PassLocal);
    assert_eq!(count, 0);

    // A2: non-injected with the tag is physical (and publishes).
    let (verdict, count) = measured(|| {
        rig.core.on_keyboard(raw(
            SCAN_B,
            0,
            0,
            usize::try_from(INJECTION_TAG).unwrap_or(usize::MAX),
        ))
    });
    assert_eq!(verdict, Verdict::Suppress);
    assert_eq!(count, 0, "first down publish path");
    assert_eq!(drain_one(&mut rig), 0, "warmed receive");

    // A3: AltGr fake LCtrl is unidentified.
    for event in [down(0x21D), up(0x21D)] {
        let (verdict, count) = measured(|| rig.core.on_keyboard(event));
        assert_eq!(verdict, Verdict::PassLocal);
        assert_eq!(count, 0);
    }

    // A14: Pause (E1 inference + validator rejection) is Dropped.
    let (verdict, count) = measured(|| rig.core.on_keyboard(raw(SCAN_PAUSE, 0x13, 0, 0)));
    assert_eq!(verdict, Verdict::Suppress);
    assert_eq!(count, 0);
    let (verdict, count) = measured(|| rig.core.on_keyboard(raw(SCAN_PAUSE, 0x13, LLKHF_UP, 0)));
    assert_eq!(verdict, Verdict::Suppress);
    assert_eq!(count, 0);

    // A7/A10/A11/A12 branches under this epoch: remote repeat, remote up,
    // local first down after closure.
    let (verdict, count) = measured(|| rig.core.on_keyboard(down(SCAN_B)));
    assert_eq!(verdict, Verdict::Suppress);
    assert_eq!(count, 0, "remote repeat publish path");
    assert_eq!(drain_one(&mut rig), 0);
    let (verdict, count) = measured(|| rig.core.on_keyboard(up(SCAN_B)));
    assert_eq!(verdict, Verdict::Suppress);
    assert_eq!(count, 0, "remote up publish path");
    assert_eq!(drain_one(&mut rig), 0);

    // Closed race: owner closes, first down falls back local.
    rig.route.close(epoch).expect("owner closes");
    let (verdict, count) = measured(|| rig.core.on_keyboard(down(SCAN_Q)));
    assert_eq!(verdict, Verdict::PassLocal);
    assert_eq!(count, 0, "closed-race fallback");

    // A9: full channel and disconnected receiver, each on a fresh rig.
    let mut full = hook_rig(1);
    let full_epoch = activate_hook(&mut full);
    assert_eq!(full.core.on_keyboard(down(SCAN_Q)), Verdict::Suppress);
    let (verdict, count) = measured(|| full.core.on_keyboard(down(SCAN_B)));
    assert_eq!(verdict, Verdict::PassLocal);
    assert_eq!(count, 0, "full-channel fault path");
    // Drain the queued message so its reservation releases before the drain
    // check.
    assert_eq!(drain_one(&mut full), 0);
    assert!(full.route.is_drained(full_epoch));

    let mut gone = hook_rig(1);
    let gone_epoch = activate_hook(&mut gone);
    drop(gone.receiver);
    let (verdict, count) = measured(|| gone.core.on_keyboard(down(SCAN_Q)));
    assert_eq!(verdict, Verdict::PassLocal);
    assert_eq!(count, 0, "disconnected fault path");
    assert!(gone.route.is_drained(gone_epoch));

    // A4/A5: chord branches, Local and Active.
    let mut local = hook_rig(8);
    for scan in [SCAN_LCTRL, SCAN_LALT, SCAN_LSHIFT, SCAN_F12] {
        let (verdict, count) = measured(|| local.core.on_keyboard(down(scan)));
        assert_eq!(verdict, Verdict::PassLocal);
        assert_eq!(count, 0, "chord member update");
    }
    assert!(matches!(
        local.core.mode(),
        kvm_keyboard_route::HookMode::Latched(_)
    ));

    let mut active_chord = hook_rig(8);
    let chord_epoch = activate_hook(&mut active_chord);
    for scan in [SCAN_LCTRL, SCAN_LALT, SCAN_LSHIFT, SCAN_F12] {
        let (verdict, count) = measured(|| active_chord.core.on_keyboard(down(scan)));
        assert_eq!(count, 0, "active chord member update");
        let _ = verdict;
    }
    drain_all(&mut active_chord);
    assert!(active_chord.route.is_drained(chord_epoch));

    // Fake-shift exclusion (A4) on the callback path.
    let mut fake = hook_rig(8);
    for scan in [SCAN_LCTRL, SCAN_LALT] {
        let (_verdict, count) = measured(|| fake.core.on_keyboard(down(scan)));
        assert_eq!(count, 0);
    }
    let (verdict, count) = measured(|| fake.core.on_keyboard(raw(0x2A, 0, LLKHF_EXTENDED, 0)));
    assert_eq!(verdict, Verdict::PassLocal);
    assert_eq!(count, 0, "fake shift observation");
    let (_verdict, count) = measured(|| fake.core.on_keyboard(down(SCAN_F12)));
    assert_eq!(count, 0, "unarmed F12 first down");
}

// ---------------------------------------------------------------------------
// A28: zero allocations over the warmed worker for forward, stale,
// closure-race drop and cleanup.
// ---------------------------------------------------------------------------

#[test]
fn a28_warmed_worker_forward_stale_drop_cleanup_allocate_zero() {
    positive_control();

    let route = Gate::new().expect("gate");
    let cleanup = Gate::new().expect("cleanup gate");
    let (sink, _journal) = FakeSink::with_journal(&[]);
    let mut worker = WorkerCore::new(
        engine(),
        sink,
        Arc::clone(&route),
        Arc::clone(&cleanup),
        Arc::new(WorkerSignals::new()),
        FakeClock::new(NOW),
        CLEANUP_BUDGET,
    );

    // Warmup: one full forward press/release cycle and one command round.
    let epoch = route.open().expect("open");
    let (ack, count) = measured(|| worker.on_command(WorkerCommand::Activate { gate: epoch }));
    assert!(matches!(
        ack,
        kvm_keyboard_route::WorkerAck::Activated {
            applied: true,
            held: 0
        }
    ));
    assert_eq!(count, 0, "activation must not allocate");
    for up in [false, true] {
        let reservation = route.reserve(epoch).expect("reserve");
        let message = Published::new(
            reservation,
            epoch,
            WinScan::Plain(0x10),
            key_of(USAGE_Q),
            up,
            Timestamp::from_nanos(NOW),
        );
        let ((), count) = measured(|| worker.on_message(EventSlot::Published(message)));
        assert_eq!(count, 0, "warmup forward path must not allocate");
    }

    // Forward: a fresh press stays held.
    let reservation = route.reserve(epoch).expect("reserve");
    let message = Published::new(
        reservation,
        epoch,
        WinScan::Plain(0x30),
        key_of(USAGE_B),
        false,
        Timestamp::from_nanos(NOW),
    );
    let ((), count) = measured(|| worker.on_message(EventSlot::Published(message)));
    assert_eq!(count, 0, "forward down");
    assert_eq!(worker.held_len(), 1);

    // Stale drop: a message for a foreign epoch.
    route.close(epoch).expect("close");
    assert!(matches!(
        measured(|| worker.on_command(WorkerCommand::Close(epoch))).0,
        kvm_keyboard_route::WorkerAck::Closed { .. }
    ));
    let other = Gate::new().expect("other gate");
    let other_epoch = other.open().expect("other epoch");
    let reservation = other.reserve(other_epoch).expect("reserve");
    let stale = Published::new(
        reservation,
        other_epoch,
        WinScan::Plain(0x10),
        key_of(USAGE_Q),
        false,
        Timestamp::from_nanos(NOW),
    );
    let ((), count) = measured(|| worker.on_message(EventSlot::Published(stale)));
    assert_eq!(count, 0, "stale drop");
    assert_eq!(worker.held_len(), 1, "the held press survived");

    // Cleanup: release-only pass over the held key.
    let cleanup_epoch = cleanup.open().expect("cleanup epoch");
    let (ack, count) = measured(|| worker.on_cleanup(cleanup_epoch));
    assert!(matches!(
        ack,
        kvm_keyboard_route::WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(count, 0, "cleanup pass must not allocate");
}

/// The counting allocator also guards the session-level warmup handshake on
/// the direct sides (reported, not asserted as timing).
#[test]
fn a28_direct_session_assemble_and_cycle_allocate_zero_after_warmup() {
    positive_control();
    let route = Gate::new().expect("gate");
    let cleanup = Gate::new().expect("cleanup gate");
    let (sender, receiver) = mpsc::sync_channel::<EventSlot>(8);
    let hook = HookCore::new(
        Arc::clone(&route),
        StdPublisher::new(sender),
        Arc::new(HookSignals::new()),
        FakeClock::new(NOW),
    );
    let (sink, _journal) = FakeSink::with_journal(&[]);
    let worker = WorkerCore::new(
        engine(),
        sink,
        Arc::clone(&route),
        Arc::clone(&cleanup),
        Arc::new(WorkerSignals::new()),
        FakeClock::new(NOW),
        CLEANUP_BUDGET,
    );
    let (session_result, assemble_count) = measured(|| {
        KeyboardSession::assemble(
            SessionConfig {
                park: None,
                ..SessionConfig::default()
            },
            FakeClock::new(NOW),
            DirectHookSide::new(hook),
            DirectWorkerSide::new(worker, receiver),
        )
    });
    assert!(
        assemble_count > 0,
        "construction-side warmup is reported, not zero: {assemble_count}"
    );

    // A fully warmed direct-side activate/close cycle after construction:
    // every pump and command applies with zero allocations.
    let mut session = session_result.expect("assembles");
    let (epoch, activate_count) = measured(|| session.activate());
    assert!(epoch.is_ok());
    assert_eq!(activate_count, 0, "direct activate must not allocate");
    let (_state, close_count) =
        measured(|| session.begin_close(kvm_keyboard_route::CloseCause::Normal));
    assert_eq!(close_count, 0, "direct begin_close must not allocate");
    let (_state, pump_count) = measured(|| session.pump());
    assert_eq!(pump_count, 0, "direct cleanup dispatch must not allocate");
    let (state, pump_count) = measured(|| session.pump());
    assert_eq!(pump_count, 0);
    assert!(
        matches!(state, kvm_keyboard_route::SessionState::Ready),
        "{state:?}"
    );
}
