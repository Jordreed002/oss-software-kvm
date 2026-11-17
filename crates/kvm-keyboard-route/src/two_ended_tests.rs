//! ADR 0022 slice 1 uses `HookCore` and `StdPublisher` on the source and
//! ADR 0011's `Published::reserve_on` and `WorkerCore` on the receiver.
//! The receiver stamps its own clock and follows ADR 0012's owner-checked
//! drain and dedicated release-only cleanup contract.
//!
//! Fixture IDs, in-process channels, sequence checks and terminal acks are
//! test scaffolding. Production still needs authenticated role and route
//! binding, transport and fault propagation, endpoint lifecycles, and
//! receiver-owned insertion and cleanup evidence. The fake effects and clock
//! establish software ordering only.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver as ChannelReceiver, SyncSender, TrySendError};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use crate::{
    windows_from_hid, CleanupOutcome, Clock, Epoch, EventSlot, FakeClock, FakeSink, Gate, GateMode,
    HidKey, HookAck, HookCommand, HookCore, HookSignals, InputEngine, InstanceId, MaxEventAge,
    PeerId, Published, RawKeyboard, Rejected, SinkError, SinkRecordKind, StdPublisher, Verdict,
    WorkerAck, WorkerCommand, WorkerCore, WorkerFault, WorkerSignals, LLKHF_INJECTED, LLKHF_UP,
};

const LINK_CAPACITY: usize = 2;
// Q is an audited Set-1/HID pair in kvm-keymap. Pause is capture-only.
const SCAN_Q: u32 = 0x10;
const USAGE_Q: u16 = 0x14;
const USAGE_PAUSE: u16 = 0x48;
static NEXT_INSTANCE: Mutex<u64> = Mutex::new(0x0022_0000_0000_0001);

type TestWorker = WorkerCore<FakeSink, FakeClock>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding {
    source_peer: u64,
    receiver_peer: u64,
    link: u64,
    route: u64,
}

#[derive(Clone, Copy)]
struct Frame {
    binding: Binding,
    sequence: u64,
    usage: u16,
    up: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TerminalAck {
    binding: Binding,
    last_inserted: u64,
    cleanup: CleanupOutcome,
}

#[derive(Debug, Eq, PartialEq)]
enum WriteOutcome {
    Queued,
    StalePublication,
    Full,
    Disconnected,
}

struct Source {
    binding: Binding,
    gate: Arc<Gate>,
    epoch: Epoch,
    hook: HookCore<StdPublisher, FakeClock>,
    publications: ChannelReceiver<EventSlot>,
    link: SyncSender<Frame>,
    last_written: u64,
    receiver_ack: Option<TerminalAck>,
}

impl Source {
    fn key(&mut self, scan: u32, flags: u32) -> Verdict {
        self.hook.on_keyboard(RawKeyboard {
            scan,
            flags,
            vk: 0,
            extra_info: 0,
        })
    }

    fn write_next(&mut self) -> WriteOutcome {
        let EventSlot::Published(message) = self.publications.try_recv().unwrap() else {
            panic!("expected keyboard publication");
        };
        let sequence = self.last_written.checked_add(1).expect("fixture sequence");
        let frame = Frame {
            binding: self.binding,
            sequence,
            usage: message.key().usage(),
            up: message.is_up(),
        };
        if message.epoch() != self.epoch || !message.reservation().is_current() {
            return WriteOutcome::StalePublication;
        }

        let outcome = match self.link.try_send(frame) {
            Ok(()) => {
                self.last_written = sequence;
                WriteOutcome::Queued
            }
            Err(error) => {
                let _ = self.gate.fault(self.epoch);
                match error {
                    TrySendError::Full(_) => WriteOutcome::Full,
                    TrySendError::Disconnected(_) => WriteOutcome::Disconnected,
                }
            }
        };
        drop(message);
        outcome
    }

    fn close(&mut self) {
        self.gate.close(self.epoch).unwrap();
        assert_eq!(
            self.hook.on_command(HookCommand::Deactivate(self.epoch)),
            HookAck::Deactivated { applied: true }
        );
    }

    fn settle(&mut self, ack: TerminalAck) -> bool {
        if self.receiver_ack.is_some()
            || !self.gate.is_drained(self.epoch)
            || ack.binding != self.binding
            || ack.last_inserted > self.last_written
        {
            return false;
        }
        self.receiver_ack = Some(ack);
        true
    }
}

#[derive(Clone)]
struct ReceiverGates {
    route: Arc<Gate>,
    epoch: Epoch,
    cleanup: Arc<Gate>,
}

impl ReceiverGates {
    fn close_route(&self) -> Result<(), Rejected> {
        self.route.close(self.epoch)
    }

    fn open_cleanup_after_drain(&self) -> Option<Epoch> {
        self.route
            .is_drained(self.epoch)
            .then(|| self.cleanup.open().unwrap())
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ReceiveError {
    StalePeer,
    StaleLink,
    StaleRoute,
    Sequence,
    UnsupportedUsage,
    Gate(Rejected),
    EffectUnconfirmed,
}

struct Receiver {
    binding: Binding,
    gates: ReceiverGates,
    clock: FakeClock,
    link: ChannelReceiver<Frame>,
    worker: TestWorker,
    last_admitted: u64,
    last_inserted: u64,
}

impl Receiver {
    fn receive_next(&mut self) -> Result<(), ReceiveError> {
        let frame = self.link.try_recv().unwrap();
        self.receive(frame)
    }

    fn receive(&mut self, frame: Frame) -> Result<(), ReceiveError> {
        if frame.binding.source_peer != self.binding.source_peer
            || frame.binding.receiver_peer != self.binding.receiver_peer
        {
            return Err(ReceiveError::StalePeer);
        }
        if frame.binding.link != self.binding.link {
            return Err(ReceiveError::StaleLink);
        }
        if frame.binding.route != self.binding.route {
            return Err(ReceiveError::StaleRoute);
        }
        if self.last_admitted.checked_add(1) != Some(frame.sequence) {
            return Err(ReceiveError::Sequence);
        }
        let key = HidKey::from_usage(frame.usage).ok_or(ReceiveError::UnsupportedUsage)?;
        let scan = windows_from_hid(key).ok_or(ReceiveError::UnsupportedUsage)?;
        let message = Published::reserve_on(
            &self.gates.route,
            self.gates.epoch,
            scan,
            key,
            frame.up,
            self.clock.now(),
        )
        .map_err(ReceiveError::Gate)?;
        self.last_admitted = frame.sequence;

        // This fixture drives one worker event synchronously, so the effect
        // counter delta belongs to this frame.
        let before = self.worker.signals_snapshot().effects;
        self.worker.on_event(message);
        if self.worker.signals_snapshot().effects == before {
            return Err(ReceiveError::EffectUnconfirmed);
        }
        self.last_inserted = frame.sequence;
        Ok(())
    }

    fn finish_close(&mut self) -> Option<TerminalAck> {
        let cleanup = self.gates.open_cleanup_after_drain()?;
        assert!(matches!(
            self.worker
                .on_command(WorkerCommand::Close(self.gates.epoch)),
            WorkerAck::Closed { .. }
        ));
        let WorkerAck::Cleanup { outcome, .. } =
            self.worker.on_command(WorkerCommand::Cleanup(cleanup))
        else {
            panic!("expected receiver cleanup outcome");
        };
        self.gates.cleanup.close(cleanup).unwrap();
        assert!(self.gates.cleanup.is_drained(cleanup));
        Some(TerminalAck {
            binding: self.binding,
            last_inserted: self.last_inserted,
            cleanup: outcome,
        })
    }
}

fn pair(route: u64, sink: FakeSink) -> (Source, Receiver) {
    let binding = Binding {
        source_peer: 11,
        receiver_peer: 12,
        link: 21,
        route,
    };
    let (link, incoming) = sync_channel(LINK_CAPACITY);
    let route_gate = Gate::new().unwrap();
    let gates = ReceiverGates {
        epoch: route_gate.open().unwrap(),
        route: route_gate,
        cleanup: Gate::new().unwrap(),
    };
    let clock = FakeClock::new(1_000_000);
    // Each fixture gets a distinct engine instance and maps its sole
    // destination to a checked engine-local PeerId.
    // Setup only. A checked mutex counter works on the minimum toolchain
    // and avoids atomic API deprecations on newer toolchains.
    let instance = {
        let mut next = NEXT_INSTANCE.lock().unwrap();
        let instance = *next;
        *next = instance.checked_add(1).unwrap();
        instance
    };
    let engine = InputEngine::new(
        InstanceId::new(instance).unwrap(),
        PeerId::new(1).unwrap(),
        MaxEventAge::from_nanos(10_000).unwrap(),
    );
    let mut worker = WorkerCore::new(
        engine,
        sink,
        Arc::clone(&gates.route),
        Arc::clone(&gates.cleanup),
        Arc::new(WorkerSignals::new()),
        clock.clone(),
        10_000,
    );
    assert_eq!(
        worker.on_command(WorkerCommand::Activate { gate: gates.epoch }),
        WorkerAck::Activated {
            applied: true,
            held: 0,
        }
    );

    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let (publications, outgoing) = sync_channel(2);
    let mut hook = HookCore::new(
        Arc::clone(&gate),
        StdPublisher::new(publications),
        Arc::new(HookSignals::new()),
        FakeClock::new(1),
    );
    assert_eq!(
        hook.on_command(HookCommand::Activate(epoch)),
        HookAck::Activated { applied: true }
    );

    (
        Source {
            binding,
            gate,
            epoch,
            hook,
            publications: outgoing,
            link,
            last_written: 0,
            receiver_ack: None,
        },
        Receiver {
            binding,
            gates,
            clock,
            link: incoming,
            worker,
            last_admitted: 0,
            last_inserted: 0,
        },
    )
}

#[test]
fn down_repeat_up_update_receiver_only_after_each_effect() {
    let (sink, journal) = FakeSink::with_journal(&[]);
    let (mut source, mut receiver) = pair(31, sink);
    assert_eq!(source.key(SCAN_Q, LLKHF_INJECTED), Verdict::PassLocal);
    assert!(source.publications.try_recv().is_err());
    for (index, (flags, kind, held)) in [
        (0, SinkRecordKind::Down, 1),
        (0, SinkRecordKind::Down, 1),
        (LLKHF_UP, SinkRecordKind::Up, 0),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(source.key(SCAN_Q, flags), Verdict::Suppress);
        assert_eq!(source.gate.snapshot().in_flight, 1);
        assert_eq!(source.write_next(), WriteOutcome::Queued);
        assert_eq!(source.gate.snapshot().in_flight, 0);
        assert_eq!(receiver.gates.route.snapshot().in_flight, 0);
        assert_eq!(journal.record(index), None);
        assert!(source.receiver_ack.is_none());

        assert_eq!(receiver.receive_next(), Ok(()));
        assert_eq!(receiver.worker.held_len(), held);
        let record = journal.record(index).unwrap();
        assert_eq!((record.kind(), record.usage()), (kind, USAGE_Q));
    }
    assert_eq!(receiver.last_inserted, 3);
    assert_eq!(journal.releases(), 0);
}

#[test]
fn receiver_failure_after_write_keeps_incomplete_cleanup_visible() {
    // Fail the route Down and all three release attempts allowed by ADR 0012.
    let (sink, journal) = FakeSink::with_journal(&[Err(SinkError::NativeRejected); 4]);
    let (mut source, mut receiver) = pair(31, sink);
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Queued);
    assert_eq!(receiver.worker.held_len(), 0);
    assert_eq!(journal.calls(), 0);
    assert_eq!(
        receiver.receive_next(),
        Err(ReceiveError::EffectUnconfirmed)
    );
    assert_eq!(
        receiver.worker.signals_snapshot().fault,
        Some(WorkerFault::EffectRejected)
    );
    assert_eq!(receiver.last_inserted, 0);
    assert_eq!(receiver.worker.held_len(), 1);
    assert_eq!(journal.downs(), 0);
    assert_eq!(journal.errors(), 1);
    assert!(source.gate.is_current(source.epoch));
    assert_eq!(source.last_written, 1);
    assert!(source.receiver_ack.is_none());

    source.close();
    assert!(source.gate.is_drained(source.epoch));
    let ack = receiver.finish_close().unwrap();
    assert_eq!(ack.last_inserted, 0);
    assert_eq!(ack.cleanup, CleanupOutcome::Incomplete);
    assert_eq!(journal.errors(), 4);
    assert_eq!(journal.releases(), 0);
    assert_eq!(receiver.worker.held_len(), 1);
    assert!(source.receiver_ack.is_none());
    assert!(source.settle(ack));
    assert_eq!(
        source.receiver_ack.unwrap().cleanup,
        CleanupOutcome::Incomplete
    );
}

#[test]
fn receiver_refuses_stale_bindings_bad_sequence_and_unsupported_usage() {
    let (sink, journal) = FakeSink::with_journal(&[]);
    let (mut source, mut receiver) = pair(31, sink);
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Queued);
    let frame = receiver.link.try_recv().unwrap();
    for (binding, expected) in [
        (
            Binding {
                source_peer: 1,
                ..frame.binding
            },
            ReceiveError::StalePeer,
        ),
        (
            Binding {
                receiver_peer: 2,
                ..frame.binding
            },
            ReceiveError::StalePeer,
        ),
        (
            Binding {
                link: 20,
                ..frame.binding
            },
            ReceiveError::StaleLink,
        ),
        (
            Binding {
                route: 30,
                ..frame.binding
            },
            ReceiveError::StaleRoute,
        ),
    ] {
        assert_eq!(receiver.receive(Frame { binding, ..frame }), Err(expected));
    }
    assert_eq!(
        receiver.receive(Frame {
            sequence: 2,
            ..frame
        }),
        Err(ReceiveError::Sequence)
    );
    for usage in [0, USAGE_PAUSE] {
        assert_eq!(
            receiver.receive(Frame { usage, ..frame }),
            Err(ReceiveError::UnsupportedUsage)
        );
    }
    assert_eq!(receiver.last_admitted, 0);
    assert_eq!(receiver.worker.held_len(), 0);
    assert_eq!(journal.calls(), 0);

    assert_eq!(receiver.receive(frame), Ok(()));
    assert_eq!(receiver.receive(frame), Err(ReceiveError::Sequence));
    assert_eq!(receiver.last_inserted, 1);
    assert_eq!(journal.calls(), 1);
}

#[test]
fn late_receiver_ack_cannot_settle_the_next_route() {
    let (mut old_source, mut old_receiver) = pair(31, FakeSink::new(&[]));
    assert_eq!(old_source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(old_source.write_next(), WriteOutcome::Queued);
    assert_eq!(old_receiver.receive_next(), Ok(()));
    old_source.close();
    old_receiver.gates.close_route().unwrap();
    let late = old_receiver.finish_close().unwrap();
    assert_eq!(late.cleanup, CleanupOutcome::Clean);

    let (mut source, mut receiver) = pair(32, FakeSink::new(&[]));
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Queued);
    assert_eq!(receiver.receive_next(), Ok(()));
    source.close();
    assert!(source.gate.is_drained(source.epoch));
    assert_eq!(late.last_inserted, source.last_written);
    assert!(!source.settle(late));
    assert!(source.receiver_ack.is_none());
    assert_eq!(receiver.worker.held_len(), 1);

    receiver.gates.close_route().unwrap();
    let current = receiver.finish_close().unwrap();
    assert_eq!(current.last_inserted, late.last_inserted);
    assert_eq!(current.cleanup, CleanupOutcome::Clean);
    for binding in [
        Binding {
            source_peer: current.binding.source_peer + 1,
            ..current.binding
        },
        Binding {
            receiver_peer: current.binding.receiver_peer + 1,
            ..current.binding
        },
        Binding {
            link: current.binding.link + 1,
            ..current.binding
        },
    ] {
        assert!(!source.settle(TerminalAck { binding, ..current }));
        assert!(source.receiver_ack.is_none());
    }
    assert!(source.settle(current));
    assert_eq!(source.receiver_ack, Some(current));
    assert!(!source.settle(current));
}

#[test]
fn close_discards_queued_source_publication_and_stale_receiver_frame() {
    let (sink, journal) = FakeSink::with_journal(&[]);
    let (mut source, mut receiver) = pair(31, sink);
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Queued);
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    source.close();
    assert!(!source.gate.is_drained(source.epoch));
    assert_eq!(source.write_next(), WriteOutcome::StalePublication);
    assert!(source.gate.is_drained(source.epoch));
    assert_eq!(source.key(SCAN_Q, LLKHF_UP), Verdict::Suppress);
    assert_eq!(source.key(SCAN_Q, 0), Verdict::PassLocal);

    receiver.gates.close_route().unwrap();
    assert_eq!(
        receiver.receive_next(),
        Err(ReceiveError::Gate(Rejected::NotOpen))
    );
    assert!(receiver.link.try_recv().is_err());
    assert_eq!(receiver.last_admitted, 0);
    assert_eq!(receiver.worker.held_len(), 0);
    assert_eq!(journal.calls(), 0);
    assert!(source.receiver_ack.is_none());
}

#[test]
fn bounded_link_reports_full_and_releases_source_reservation() {
    let (sink, journal) = FakeSink::with_journal(&[]);
    let (mut source, receiver) = pair(31, sink);
    for _ in 0..LINK_CAPACITY {
        assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
        assert_eq!(source.write_next(), WriteOutcome::Queued);
    }
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Full);
    assert_eq!(source.gate.snapshot().mode, GateMode::Faulted);
    assert!(source.gate.is_drained(source.epoch));
    assert_eq!(receiver.worker.held_len(), 0);
    assert_eq!(journal.calls(), 0);
    assert!(source.receiver_ack.is_none());
}

#[test]
fn blocked_receiver_effect_fences_drain_and_release_only_cleanup() {
    let (sink, journal) = FakeSink::with_journal(&[]);
    let barrier = Arc::new(Barrier::new(2));
    let entered = Arc::new(AtomicBool::new(false));
    let (mut source, mut receiver) = pair(
        31,
        sink.with_block(0, Arc::clone(&barrier), Arc::clone(&entered)),
    );
    assert_eq!(source.key(SCAN_Q, 0), Verdict::Suppress);
    assert_eq!(source.write_next(), WriteOutcome::Queued);
    source.close();
    assert!(source.gate.is_drained(source.epoch));
    assert!(source.receiver_ack.is_none());

    let gates = receiver.gates.clone();
    let driver = thread::spawn(move || {
        let outcome = receiver.receive_next();
        (receiver, outcome)
    });
    while !entered.load(Ordering::SeqCst) {
        assert!(
            !driver.is_finished(),
            "receiver exited before the fake effect"
        );
        thread::yield_now();
    }
    // Capture observations before unblocking so assertions cannot strand
    // the receiver at the barrier.
    let close = gates.close_route();
    let drained_while_blocked = gates.route.is_drained(gates.epoch);
    let early_cleanup = gates.open_cleanup_after_drain();
    let cleanup_mode = gates.cleanup.snapshot().mode;
    let releases_while_blocked = journal.releases();
    barrier.wait();
    let (mut receiver, outcome) = driver.join().unwrap();

    assert_eq!(close, Ok(()));
    assert!(!drained_while_blocked);
    assert_eq!(early_cleanup, None);
    assert_eq!(cleanup_mode, GateMode::Closed);
    assert_eq!(releases_while_blocked, 0);
    assert!(gates.route.is_drained(gates.epoch));
    assert_eq!(outcome, Ok(()));
    assert_eq!(receiver.worker.held_len(), 1);
    assert_eq!(journal.downs(), 1);
    assert!(source.receiver_ack.is_none());

    let ack = receiver.finish_close().unwrap();
    assert_eq!(ack.last_inserted, 1);
    assert_eq!(ack.cleanup, CleanupOutcome::Clean);
    assert_eq!(receiver.worker.held_len(), 0);
    assert_eq!(journal.releases(), 1);
    let release = journal.record(1).unwrap();
    assert_eq!(
        (release.kind(), release.usage()),
        (SinkRecordKind::Release, USAGE_Q)
    );
    assert!(source.receiver_ack.is_none());
    assert!(source.settle(ack));
}
