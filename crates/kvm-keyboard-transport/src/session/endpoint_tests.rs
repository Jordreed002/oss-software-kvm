use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use kvm_keyboard_route::{
    GateMode, RawKeyboard, SinkError, SinkJournal, SinkRecordKind, Verdict, LLKHF_UP,
};

use super::super::simulation::WireObservation;
use super::*;

const SOURCE_ORIGIN: u64 = 100;
const RECEIVER_ORIGIN: u64 = 900_000;
const WAIT: Duration = Duration::from_secs(5);
const A: u32 = 0x1e;
const B: u32 = 0x30;

struct Endpoints {
    source: Owner,
    receiver: Owner,
    worker: Option<ReceiverEndpoint>,
    journal: Arc<SinkJournal>,
    source_wire: WireObservation,
    receiver_wire: WireObservation,
}

impl Endpoints {
    fn new(outcomes: &[Result<(), SinkError>]) -> Self {
        let (sink, journal) = FakeSink::with_journal(outcomes);
        Self::with_sink(CONNECTION, sink, journal)
    }

    fn with_sink(connection: u8, sink: FakeSink, journal: Arc<SinkJournal>) -> Self {
        let (source_stream, receiver_stream) = MemoryStream::pair();
        let source_wire = receiver_stream.observe_incoming(Role::Source);
        let receiver_wire = source_stream.observe_incoming(Role::Receiver);
        let (opt_in, identity) = metadata(Role::Source);
        let seed = u128::from(connection ^ CONNECTION) << 32;
        let source = Owner::new_source(
            FakeClock::new(SOURCE_ORIGIN),
            source_stream,
            ScriptedSecrets::new(connection, seed + 1),
            opt_in,
            &identity,
        )
        .unwrap();
        let (opt_in, identity) = metadata(Role::Receiver);
        let (receiver, worker) = Owner::new_receiver(
            FakeClock::new(RECEIVER_ORIGIN),
            receiver_stream,
            ScriptedSecrets::new(connection, seed + 100),
            opt_in,
            &identity,
            sink,
        )
        .unwrap();
        Self {
            source,
            receiver,
            worker: Some(worker),
            journal,
            source_wire,
            receiver_wire,
        }
    }

    fn offer(&mut self) {
        self.source.turn();
        self.source.turn();
        self.receiver.turn();
        assert!(
            matches!(self.receiver.phase, Phase::Admitting(Admission::Prepare(_))),
            "expected receiver preparation"
        );
    }

    fn open(&mut self) {
        self.pump(10);
        assert!(
            open(&self.source) && open(&self.receiver),
            "endpoints did not enter active phases"
        );
        assert!(
            self.source.wire().unwrap() == self.receiver.wire().unwrap(),
            "bindings differ"
        );
        self.source_wire.frames();
        self.receiver_wire.frames();
    }

    fn pump(&mut self, turns: usize) {
        for _ in 0..turns {
            self.source.turn();
            self.receiver.turn();
            if let Some(worker) = &mut self.worker {
                worker.service();
            }
        }
    }

    fn service(&mut self) {
        assert!(
            self.worker.as_mut().unwrap().service(),
            "worker job missing"
        );
    }

    fn key(&mut self, scan: u32, up: bool) -> Verdict {
        let Endpoint::Source(source) = &mut self.source.endpoint else {
            panic!("expected source endpoint");
        };
        source.hook.on_keyboard(RawKeyboard {
            scan,
            vk: 0,
            flags: if up { LLKHF_UP } else { 0 },
            extra_info: 0,
        })
    }

    fn send_keys(&mut self, scan: u32, count: usize) {
        for _ in 0..count {
            assert_eq!(self.key(scan, false), Verdict::Suppress);
        }
        for _ in 0..count * 2 {
            self.source.turn();
        }
    }

    fn reply(&self) -> WorkerResult {
        receiver(&self.receiver)
            .handoff
            .poll()
            .unwrap()
            .expect("expected worker result")
    }

    fn event_outcome(&self, seq: u64, expected: EventOutcome) {
        let reply = self.reply();
        assert!(
            matches!(reply, WorkerResult::Event(route, actual, outcome)
            if Some(route) == self.receiver.epoch && actual == seq && outcome == expected),
            "event result differs"
        );
        self.worker.as_ref().unwrap().publish(reply);
    }

    fn held(&self) -> usize {
        self.worker.as_ref().unwrap().core().held_len()
    }

    fn terminal(&self, last: u64, cleanup: bool) {
        let simulated = self.source.simulated_close().expect("source did not close");
        let report = simulated
            .terminal()
            .expect("source has no Terminal evidence");
        assert_eq!(report.last_inserted(), last);
        assert_eq!(report.cleanup_confirmed(), cleanup);
    }
}

fn receiver(owner: &Owner) -> &ReceiverOwner {
    let Endpoint::Receiver(receiver) = &owner.endpoint else {
        panic!("expected receiver endpoint")
    };
    receiver
}

fn foreign_epoch() -> Epoch {
    Gate::new().unwrap().open().unwrap()
}

fn matches_effect(journal: &SinkJournal, index: usize, kind: SinkRecordKind, expected_usage: u16) {
    let observed = journal.record(index).expect("missing fake sink call");
    assert!(
        observed.kind() == kind && observed.usage() == expected_usage,
        "fake sink call order or identity differs"
    );
}

fn expect_stop_and_terminal(
    pair: &mut Endpoints,
    flushed: u64,
    inserted: u64,
    unconfirmed: bool,
    receiver_stop: bool,
) {
    let (source, destination) = (pair.source_wire.frames(), pair.receiver_wire.frames());
    let binding = pair.source.wire().unwrap();
    assert!(source.iter().any(|frame| matches!(frame, FrameV1::SourceStop(wire, seq, _) if *wire == binding && *seq == flushed)), "decoded SourceStop differs");
    assert!(
        destination
            .iter()
            .any(|frame| matches!(frame, FrameV1::ReceiverStop(wire, _) if *wire == binding))
            == receiver_stop,
        "decoded ReceiverStop differs"
    );
    assert!(destination.iter().any(|frame| matches!(frame, FrameV1::Terminal(wire, seq, pending, _) if *wire == binding && *seq == inserted && *pending == unconfirmed)), "decoded Terminal differs");
}

#[test]
fn real_handshake_uses_exact_local_gates_and_waits_for_start() {
    let mut pair = Endpoints::new(&[]);
    assert_eq!(pair.key(A, false), Verdict::PassLocal);
    assert_eq!(pair.key(A, true), Verdict::PassLocal);
    pair.offer();
    let [FrameV1::Offer(offer)] = &pair.source_wire.frames()[..] else {
        panic!("expected decoded Offer")
    };
    let epoch = pair.receiver.epoch.unwrap();
    let worker = pair.worker.as_ref().unwrap();
    assert!(
        Arc::ptr_eq(&pair.receiver.gate, &worker.core().route_gate()),
        "receiver route gates differ"
    );
    let cleanup = &receiver(&pair.receiver).handoff.cleanup_gate;
    assert!(
        Arc::ptr_eq(cleanup, &worker.core().cleanup_gate()),
        "cleanup gates differ"
    );
    assert!(
        !Arc::ptr_eq(cleanup, &pair.receiver.gate)
            && !Arc::ptr_eq(&pair.source.gate, &pair.receiver.gate),
        "local gates were aliased"
    );
    assert!(
        pair.receiver_wire.frames().is_empty(),
        "Ready preceded worker preparation"
    );
    worker.publish(WorkerResult::Prepared(
        foreign_epoch(),
        WorkerAck::Activated {
            applied: true,
            held: 0,
        },
    ));
    pair.receiver.turn();
    assert!(
        pair.receiver_wire.frames().is_empty(),
        "stale preparation produced Ready"
    );
    pair.service();
    pair.receiver.turn();
    let [FrameV1::Ready(route, ..)] = &pair.receiver_wire.frames()[..] else {
        panic!("expected decoded Ready")
    };
    assert!(*route == offer.route, "Ready named a different route");
    assert!(
        pair.receiver.gate.is_current(epoch) && !open(&pair.receiver),
        "prepared receiver admitted input"
    );
    script(&mut pair.source).flush = Poll::Pending;
    pair.source.turn();
    let [FrameV1::Start(binding, _)] = &pair.source_wire.frames()[..] else {
        panic!("expected decoded Start")
    };
    assert!(
        binding.route == offer.route,
        "Start named a different route"
    );
    pair.receiver.turn();
    assert!(
        open(&pair.receiver) && pair.receiver.epoch == Some(epoch),
        "Start did not enable the prepared epoch"
    );
    assert_eq!(pair.key(A, false), Verdict::PassLocal);
    assert_eq!(pair.key(A, true), Verdict::PassLocal);
    assert_eq!(pair.source.gate.snapshot().in_flight, 0);
    script(&mut pair.source).flush = Poll::Ready(Ok(()));
    pair.source.turn();
    let Endpoint::Source(source) = &pair.source.endpoint else {
        panic!("expected source hook")
    };
    assert!(
        Arc::ptr_eq(&pair.source.gate, &source.hook.route_gate()),
        "source gates differ"
    );
    assert!(
        open(&pair.source) && !pair.source.gate.is_current(epoch),
        "source epoch is missing or aliased"
    );
    assert_eq!(renewal(&pair.source).lease(), at(SOURCE_ORIGIN + LEASE));
    assert_eq!(renewal(&pair.receiver).lease(), at(RECEIVER_ORIGIN + LEASE));
    assert_eq!(pair.key(A, false), Verdict::Suppress);
}

#[test]
fn real_prestart_input_and_late_prepare_reply_have_no_authority() {
    for stop in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.offer();
        let epoch = pair.receiver.epoch.unwrap();
        pair.service();
        if stop {
            pair.receiver.stop(false);
        } else {
            pair.receiver.turn();
            let binding = pair.receiver.wire().unwrap();
            inject(&pair.receiver, wire_key(binding, 1, Transition::Down));
            pair.receiver.turn();
        }
        pair.pump(4);
        assert!(
            matches!(pair.receiver.phase, Phase::Ended),
            "prestart attempt survived"
        );
        assert!(
            pair.receiver.gate.is_drained(epoch),
            "prepared epoch did not fence and drain"
        );
        assert_eq!(pair.receiver.last_wire, 0);
        assert_eq!(pair.journal.calls(), 0);
        assert!(
            !pair
                .receiver_wire
                .frames()
                .iter()
                .any(|frame| matches!(frame, FrameV1::Terminal(..))),
            "prestart attempt emitted Terminal"
        );
    }
}

#[test]
fn real_new_attempt_rejects_stale_ready_start_and_key_bindings() {
    let mut old = Endpoints::new(&[]);
    old.offer();
    old.service();
    old.receiver.turn();
    let ready = old.receiver_wire.frames()[0];
    old.source.turn();
    let start = old
        .source_wire
        .frames()
        .into_iter()
        .find(|frame| matches!(frame, FrameV1::Start(..)))
        .unwrap();

    for stale in [ready, start] {
        let (sink, journal) = FakeSink::with_journal(&[]);
        let mut pair = Endpoints::with_sink(CONNECTION + 1, sink, journal);
        pair.offer();
        if matches!(stale, FrameV1::Ready(..)) {
            inject(&pair.source, stale);
            pair.source.turn();
            assert!(
                matches!(pair.source.phase, Phase::Ended),
                "stale Ready admitted the source"
            );
        } else {
            pair.service();
            pair.receiver.turn();
            inject(&pair.receiver, stale);
            pair.receiver.turn();
            assert!(
                pair.receiver.gate.is_drained(pair.receiver.epoch.unwrap()),
                "stale Start left a prepared route open"
            );
            assert!(
                matches!(pair.receiver.phase, Phase::Ended),
                "stale Start admitted the receiver"
            );
        }
        assert_eq!(pair.journal.calls(), 0);
    }
    for route in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        let mut binding = pair.receiver.wire().unwrap();
        if route {
            binding.route[0] ^= 1;
        } else {
            binding.link[0] ^= 1;
        }
        inject(&pair.receiver, wire_key(binding, 1, Transition::Down));
        pair.receiver.turn();
        assert_eq!(pair.receiver.fault, Some(Fault::Binding));
        assert_eq!(pair.receiver.last_wire, 0);
        assert_eq!(pair.journal.calls(), 0);
    }
}

#[test]
fn serialized_real_events_handle_queued_repeat_and_up() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    assert_eq!(pair.key(A, false), Verdict::Suppress);
    assert_eq!(pair.key(A, false), Verdict::Suppress);
    assert_eq!(pair.key(A, true), Verdict::Suppress);
    for _ in 0..6 {
        pair.source.turn();
    }
    let keys = pair.source_wire.frames();
    let binding = pair.receiver.wire().unwrap();
    let expected = [Transition::Down, Transition::Down, Transition::Up];
    assert_eq!(keys.len(), expected.len());
    for (index, (frame, transition)) in keys.into_iter().zip(expected).enumerate() {
        assert!(
            matches!(frame, FrameV1::Key(wire, seq, key, state) if wire == binding && seq == index as u64 + 1 && key.usage() == 4 && state == transition),
            "decoded key order or identity differs"
        );
    }
    pair.receiver.turn();
    assert_eq!(pair.receiver.input.len(), 2);
    for (seq, held) in [(1, 1), (2, 1), (3, 0)] {
        pair.service();
        pair.event_outcome(seq, EventOutcome::Inserted);
        assert_eq!(pair.held(), held);
        pair.receiver.turn();
    }
    matches_effect(&pair.journal, 0, SinkRecordKind::Down, 4);
    matches_effect(&pair.journal, 1, SinkRecordKind::Down, 4);
    matches_effect(&pair.journal, 2, SinkRecordKind::Up, 4);
    pair.source.stop(false);
    pair.pump(10);
    pair.terminal(3, true);
    expect_stop_and_terminal(&mut pair, 3, 3, false, false);
}

#[test]
fn real_unowned_up_rejects_before_any_effect() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    inject(
        &pair.receiver,
        wire_key(pair.receiver.wire().unwrap(), 1, Transition::Up),
    );
    pair.receiver.turn();
    pair.service();
    pair.event_outcome(1, EventOutcome::Rejected(EventRejection::UnownedUp));
    assert_eq!(pair.journal.calls(), 0);
    assert_eq!(pair.held(), 0);
    pair.receiver.turn();
    assert_eq!(
        pair.receiver.fault,
        Some(Fault::RemoteEvent(EventRejection::UnownedUp))
    );
}

#[test]
fn real_unowned_up_rejects_a_different_key_while_one_is_held() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.send_keys(A, 1);
    pair.pump(3);
    assert_eq!(pair.held(), 1);
    let other = HidKey::from_usage(5).expect("fixture key missing");
    inject(
        &pair.receiver,
        FrameV1::Key(pair.receiver.wire().unwrap(), 2, other, Transition::Up),
    );
    pair.receiver.turn();
    pair.service();
    pair.event_outcome(2, EventOutcome::Rejected(EventRejection::UnownedUp));
    assert_eq!(pair.journal.calls(), 1);
    assert_eq!(pair.held(), 1);
    pair.receiver.turn();
    assert_eq!(
        pair.receiver.fault,
        Some(Fault::RemoteEvent(EventRejection::UnownedUp))
    );
}

#[test]
fn capture_only_usage_is_refused_before_receiver_reservation() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    let pause = HidKey::from_usage(0x48).expect("capture-only fixture missing");
    let binding = pair.receiver.wire().unwrap();
    inject(
        &pair.receiver,
        FrameV1::Key(binding, 1, pause, Transition::Down),
    );
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Decode));
    assert_eq!(pair.receiver.last_wire, 0);
    assert_eq!(pair.receiver.gate.snapshot().in_flight, 0);
    assert_eq!(pair.journal.calls(), 0);
}

#[test]
fn real_event_cutoff_at_equality_survives_renewal() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.receiver.clock.advance(CHALLENGE_INTERVAL);
    pair.receiver.turn();
    pair.receiver.turn();
    let cutoff = renewal(&pair.receiver).cutoff();
    pair.receiver.clock.advance(450 * NS_PER_MS);
    script(&mut pair.source).read_override = Some(Poll::Pending);
    pair.send_keys(A, 1);
    pair.receiver.turn();
    assert!(
        receiver(&pair.receiver).pending_event,
        "event was not dispatched before renewal"
    );
    script(&mut pair.source).read_override = None;
    pair.source.turn();
    pair.source.turn();
    pair.receiver.turn();
    assert!(
        renewal(&pair.receiver).cutoff() > cutoff,
        "renewal did not move the receiver cutoff"
    );
    pair.receiver.clock.set(cutoff.as_nanos());
    pair.service();
    pair.event_outcome(1, EventOutcome::Rejected(EventRejection::Cutoff));
    assert_eq!(pair.journal.calls(), 0);
    assert_eq!(pair.held(), 0);
    pair.pump(10);
    pair.terminal(0, true);
    expect_stop_and_terminal(&mut pair, 1, 0, false, true);
}

#[test]
fn real_worker_clock_high_water_detects_a_regression_missed_by_owner() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.send_keys(A, 2);
    pair.receiver.turn();
    pair.receiver.clock.advance(10);
    pair.service();
    pair.event_outcome(1, EventOutcome::Inserted);
    pair.receiver.clock.set(RECEIVER_ORIGIN);
    pair.receiver.turn();
    pair.service();
    pair.event_outcome(2, EventOutcome::Rejected(EventRejection::ClockRegression));
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Clock));
    assert!(
        !pair.receiver.time_trusted && pair.receiver.stream.is_none(),
        "clock fault retained stream or timing trust"
    );
    assert_eq!(pair.journal.calls(), 1);
}

#[test]
fn receiver_learns_about_worker_clock_regression_even_when_the_result_slot_is_full() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.send_keys(A, 1);
    pair.receiver.turn();
    let route = pair.receiver.epoch.unwrap();
    pair.worker.as_ref().unwrap().publish(WorkerResult::Event(
        foreign_epoch(),
        1,
        EventOutcome::Inserted,
    ));
    pair.receiver.clock.set(RECEIVER_ORIGIN - 1);
    pair.service();
    pair.receiver.clock.set(RECEIVER_ORIGIN);
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Clock));
    assert!(pair.receiver.gate.is_drained(route) && pair.receiver.stream.is_none());
    assert_eq!(pair.journal.calls(), 0);
}

struct Rendezvous {
    barrier: Arc<Barrier>,
    entered: Arc<AtomicBool>,
}

impl Rendezvous {
    fn pair(call: usize, outcomes: &[Result<(), SinkError>]) -> (Endpoints, Self) {
        let (sink, journal) = FakeSink::with_journal(outcomes);
        let barrier = Arc::new(Barrier::new(2));
        let entered = Arc::new(AtomicBool::new(false));
        let sink = sink.with_block(call, Arc::clone(&barrier), Arc::clone(&entered));
        (
            Endpoints::with_sink(CONNECTION, sink, journal),
            Self { barrier, entered },
        )
    }

    fn start(self, pair: &mut Endpoints) -> BlockedWorker {
        let (sender, done) = sync_channel(1);
        let mut worker = pair.worker.take().expect("worker already running");
        let finished = Arc::new(AtomicBool::new(false));
        let finished_on_worker = Arc::clone(&finished);
        thread::spawn(move || {
            let serviced = worker.service();
            finished_on_worker.store(true, Ordering::SeqCst);
            let _ = sender.try_send((worker, serviced));
        });
        let blocked = BlockedWorker {
            rendezvous: Some(self),
            finished,
            done,
        };
        let start = Instant::now();
        while !blocked
            .rendezvous
            .as_ref()
            .unwrap()
            .entered
            .load(Ordering::SeqCst)
        {
            assert!(
                !blocked.finished.load(Ordering::SeqCst) && start.elapsed() < WAIT,
                "worker missed the fake sink rendezvous"
            );
            thread::yield_now();
        }
        blocked
    }
}

struct BlockedWorker {
    rendezvous: Option<Rendezvous>,
    finished: Arc<AtomicBool>,
    done: Receiver<(ReceiverEndpoint, bool)>,
}

impl BlockedWorker {
    fn release(&mut self) {
        if let Some(Rendezvous { barrier, entered }) = self.rendezvous.take() {
            let finished = Arc::clone(&self.finished);
            // Release during unwind too. Only this test thread uses the other
            // end of FakeSink's barrier, and the owner never waits on it.
            thread::spawn(move || {
                let start = Instant::now();
                while !entered.load(Ordering::SeqCst) {
                    if finished.load(Ordering::SeqCst) || start.elapsed() >= WAIT {
                        return;
                    }
                    thread::yield_now();
                }
                barrier.wait();
            });
        }
    }

    fn finish(mut self, pair: &mut Endpoints) {
        self.release();
        let (worker, serviced) = self
            .done
            .recv_timeout(WAIT)
            .expect("worker did not finish after release");
        assert!(serviced, "worker had no blocked job");
        pair.worker = Some(worker);
    }
}

impl Drop for BlockedWorker {
    fn drop(&mut self) {
        self.release();
    }
}

#[test]
fn local_receiver_stop_fences_a_blocked_route_and_preserves_raced_outcomes() {
    for (answer, expected, prefix) in [
        (Ok(()), EventOutcome::Inserted, 1),
        (
            Err(SinkError::NativeRejected),
            EventOutcome::Rejected(EventRejection::Worker(
                kvm_keyboard_route::WorkerFault::EffectRejected,
            )),
            0,
        ),
        (Err(SinkError::StaleReservation), EventOutcome::Revoked, 0),
    ] {
        let (mut pair, rendezvous) = Rendezvous::pair(0, &[answer]);
        pair.open();
        pair.send_keys(A, 2);
        pair.receiver.turn();
        let route = pair.receiver.epoch.unwrap();
        assert_eq!(pair.receiver.input.len(), 1);
        let blocked = rendezvous.start(&mut pair);
        script(&mut pair.receiver).write_pending = true;
        pair.receiver.stop(false);
        pair.receiver.turn();
        assert!(
            !pair.receiver.gate.is_current(route) && !pair.receiver.gate.is_drained(route),
            "Stop did not fence the blocked route"
        );
        assert_eq!(pair.receiver.gate.snapshot().in_flight, 1);
        assert!(
            pair.receiver.input.is_empty(),
            "Stop retained pending ingress"
        );
        assert!(
            matches!(receiver(&pair.receiver).close, ReceiverWork::Drain),
            "barrier preceded route drain"
        );
        assert_eq!(
            receiver(&pair.receiver)
                .handoff
                .cleanup_gate
                .snapshot()
                .mode,
            GateMode::Closed
        );
        let original_cutoff = pair.receiver_work_deadline();
        pair.receiver.clock.advance(90 * NS_PER_MS);
        script(&mut pair.receiver).write_pending = false;
        pair.pump(6);
        assert!(
            matches!(receiver(&pair.receiver).close, ReceiverWork::Drain),
            "peer Stop bypassed route drain"
        );
        assert_eq!(pair.receiver_work_deadline(), original_cutoff);
        blocked.finish(&mut pair);
        assert!(
            pair.receiver.gate.is_drained(route),
            "result queue kept the route reservation"
        );
        pair.event_outcome(1, expected);
        assert_eq!(pair.held(), 1);
        pair.pump(10);
        pair.terminal(prefix, true);
        expect_stop_and_terminal(&mut pair, 2, prefix, false, true);
        matches_effect(&pair.journal, 1, SinkRecordKind::Release, 4);
        assert_eq!(
            pair.source.simulated_close().unwrap().safety_latched(),
            matches!(expected, EventOutcome::Rejected(_))
        );
    }
}

impl Endpoints {
    fn receiver_work_deadline(&self) -> Timestamp {
        self.receiver
            .receiver_work_deadline()
            .expect("receiver work deadline missing")
    }
}

#[test]
fn blocked_effect_at_work_cutoff_never_yields_terminal() {
    let (mut pair, rendezvous) = Rendezvous::pair(0, &[]);
    pair.open();
    pair.send_keys(A, 1);
    pair.receiver.turn();
    let blocked = rendezvous.start(&mut pair);
    pair.receiver.stop(false);
    pair.pump(5);
    pair.receiver
        .clock
        .set(pair.receiver_work_deadline().as_nanos());
    pair.receiver.turn();
    assert!(
        pair.receiver.stream.is_none(),
        "stream survived an unfrozen prefix at cutoff"
    );
    assert_eq!(pair.receiver.gate.snapshot().in_flight, 1);
    blocked.finish(&mut pair);
    pair.pump(8);
    assert!(
        pair.source.simulated_close().unwrap().terminal().is_none(),
        "late event supplied Terminal evidence"
    );
    assert_eq!(pair.journal.calls(), 1);
    assert_eq!(pair.held(), 1);
}

#[test]
fn raced_down_failure_retains_its_slot_and_raced_up_success_removes_it() {
    for up in [false, true] {
        let second = if up {
            Ok(())
        } else {
            Err(SinkError::NativeRejected)
        };
        let (mut pair, rendezvous) = Rendezvous::pair(1, &[Ok(()), second]);
        pair.open();
        pair.send_keys(A, 1);
        pair.pump(3);
        assert_eq!(pair.key(if up { A } else { B }, up), Verdict::Suppress);
        pair.source.turn();
        pair.source.turn();
        pair.receiver.turn();
        let blocked = rendezvous.start(&mut pair);
        pair.receiver.stop(false);
        blocked.finish(&mut pair);
        assert_eq!(pair.held(), if up { 0 } else { 2 });
        pair.pump(12);
        pair.terminal(if up { 2 } else { 1 }, true);
        if up {
            assert_eq!(pair.journal.calls(), 2);
        } else {
            matches_effect(&pair.journal, 2, SinkRecordKind::Release, 4);
            matches_effect(&pair.journal, 3, SinkRecordKind::Release, 5);
        }
    }
}

#[test]
fn revocation_before_submission_and_unexpected_stale_are_distinct() {
    for revoked in [false, true] {
        let mut pair = Endpoints::new(&[Err(SinkError::StaleReservation)]);
        pair.open();
        pair.send_keys(A, 1);
        pair.receiver.turn();
        if revoked {
            pair.receiver.stop(false);
        }
        pair.service();
        let expected = if revoked {
            EventOutcome::Revoked
        } else {
            EventOutcome::Rejected(EventRejection::UnexpectedStale)
        };
        pair.event_outcome(1, expected);
        assert_eq!(pair.held(), usize::from(!revoked));
        assert_eq!(pair.journal.calls(), u64::from(!revoked));
        pair.pump(10);
        pair.terminal(0, true);
        assert_eq!(
            pair.source.simulated_close().unwrap().safety_latched(),
            !revoked
        );
    }
}

#[test]
fn lost_real_event_result_drops_guard_and_exact_barrier_reports_evidence_gap() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.send_keys(A, 2);
    pair.receiver.turn();
    let route = pair.receiver.epoch.unwrap();
    let worker = pair.worker.as_ref().unwrap();
    worker.publish(WorkerResult::Event(route, 2, EventOutcome::Inserted));
    pair.service(); // The stale sequence occupies the one result slot.
    assert_eq!(pair.receiver.gate.snapshot().in_flight, 1);
    pair.receiver.turn();
    assert!(
        pair.receiver.gate.is_drained(route),
        "lost result fenced drain"
    );
    assert!(
        receiver(&pair.receiver).pending_event,
        "stale result cleared current dispatch"
    );
    pair.pump(12);
    pair.terminal(1, false);
    assert_eq!(pair.held(), 0);
    assert_eq!(pair.journal.releases(), 1);
    expect_stop_and_terminal(&mut pair, 2, 1, true, true);
}

#[test]
fn foreign_reply_overflow_cannot_fault_a_current_result() {
    for variant in 0..4 {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        pair.send_keys(A, 1);
        pair.receiver.turn();
        pair.service(); // The real, current event result occupies the slot.
        let route = pair.receiver.epoch.unwrap();
        let stale = match variant {
            0 => WorkerResult::Event(
                foreign_epoch(),
                1,
                EventOutcome::Rejected(EventRejection::ClockRegression),
            ),
            1 => WorkerResult::Event(
                route,
                2,
                EventOutcome::Rejected(EventRejection::ClockRegression),
            ),
            2 => WorkerResult::Cleanup(route, foreign_epoch(), Err(ClockRegression)),
            3 => WorkerResult::Barrier(foreign_epoch(), None),
            _ => unreachable!(),
        };
        pair.worker.as_ref().unwrap().publish(stale);
        pair.receiver.turn();
        assert_eq!(pair.receiver.fault, None);
        assert!(pair.receiver.time_trusted, "foreign loss invalidated time");
        assert!(
            pair.receiver.gate.is_current(route),
            "foreign loss revoked route"
        );
        assert!(
            !receiver(&pair.receiver).pending_event,
            "valid result was lost"
        );
        pair.source.stop(false);
        pair.pump(10);
        pair.terminal(1, true);
    }
}

#[test]
fn missing_worker_or_barrier_cannot_freeze_a_prefix() {
    for lost_worker in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        pair.send_keys(A, 1);
        pair.receiver.turn();
        if lost_worker {
            drop(pair.worker.take());
        } else {
            pair.service();
        }
        pair.receiver.stop(false);
        pair.receiver.turn();
        let mut late = None;
        if !lost_worker {
            pair.service();
            let barrier = pair.reply();
            assert!(
                matches!(barrier, WorkerResult::Barrier(route, Some(1)) if Some(route) == pair.receiver.epoch),
                "worker did not supply the exact barrier"
            );
            pair.worker
                .as_ref()
                .unwrap()
                .publish(WorkerResult::Barrier(foreign_epoch(), Some(1)));
            late = Some(barrier);
        }
        pair.pump(7);
        pair.receiver
            .clock
            .set(pair.receiver_work_deadline().as_nanos());
        pair.receiver.turn();
        if let Some(late) = late {
            pair.worker.as_ref().unwrap().publish(late);
        }
        pair.pump(7);
        assert!(
            pair.source.simulated_close().unwrap().terminal().is_none(),
            "lost barrier or worker yielded a Terminal"
        );
        assert_eq!(pair.journal.releases(), 0);
    }
}

#[test]
fn lost_and_wrong_cleanup_results_never_confirm_or_upgrade_cleanup() {
    for wrong_epoch in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        pair.send_keys(A, 1);
        pair.pump(3);
        pair.receiver.stop(false);
        for _ in 0..2 {
            pair.receiver.turn();
        }
        pair.service();
        pair.receiver.turn();
        let ReceiverWork::Cleanup { token, .. } = receiver(&pair.receiver).close else {
            panic!("cleanup not dispatched")
        };
        pair.service();
        let late = pair.reply();
        assert!(
            matches!(late, WorkerResult::Cleanup(route, cleanup, Ok(WorkerAck::Cleanup { outcome: CleanupOutcome::Clean, held: 0 })) if Some(route) == pair.receiver.epoch && cleanup == token),
            "expected exact successful release result"
        );
        if wrong_epoch {
            pair.worker.as_ref().unwrap().publish(WorkerResult::Cleanup(
                pair.receiver.epoch.unwrap(),
                foreign_epoch(),
                Ok(WorkerAck::Cleanup {
                    outcome: CleanupOutcome::Clean,
                    held: 0,
                }),
            ));
        }
        pair.pump(5);
        assert!(
            matches!(receiver(&pair.receiver).close, ReceiverWork::Cleanup { .. }),
            "unmatched cleanup result settled work"
        );
        pair.receiver
            .clock
            .set(pair.receiver_work_deadline().as_nanos());
        pair.receiver.turn();
        pair.worker.as_ref().unwrap().publish(late);
        pair.pump(8);
        pair.terminal(1, false);
        assert_eq!(
            receiver(&pair.receiver)
                .handoff
                .cleanup_gate
                .snapshot()
                .mode,
            GateMode::Faulted
        );
        expect_stop_and_terminal(&mut pair, 1, 1, true, true);
    }
}

#[test]
fn real_release_retries_only_native_rejection_on_the_oldest_head() {
    use SinkError::{NativeRejected, StaleReservation, UnsupportedKey};
    type ReleaseCase<'a> = (&'a [Result<(), SinkError>], usize, bool, &'a [u16]);
    let cases: &[ReleaseCase<'_>] = &[
        (
            &[Err(NativeRejected), Err(NativeRejected), Ok(()), Ok(())],
            0,
            true,
            &[4, 4, 4, 5],
        ),
        (
            &[
                Err(NativeRejected),
                Err(NativeRejected),
                Err(NativeRejected),
            ],
            2,
            false,
            &[4, 4, 4],
        ),
        (&[Err(StaleReservation)], 2, false, &[4]),
        (&[Err(UnsupportedKey)], 2, false, &[4]),
    ];
    for &(answers, held, confirmed, releases) in cases {
        let script: Vec<_> = [Ok(()), Ok(())]
            .into_iter()
            .chain(answers.iter().copied())
            .collect();
        let mut pair = Endpoints::new(&script);
        pair.open();
        pair.send_keys(A, 1);
        pair.send_keys(B, 1);
        pair.pump(5);
        pair.source.stop(false);
        pair.pump(10);
        pair.terminal(2, confirmed);
        assert_eq!(pair.held(), held);
        assert_eq!(pair.journal.calls(), 2 + releases.len() as u64);
        for (index, usage) in releases.iter().copied().enumerate() {
            matches_effect(&pair.journal, index + 2, SinkRecordKind::Release, usage);
        }
    }
}

#[test]
fn shared_close_budget_fences_the_last_blocked_release_at_equality() {
    let (mut pair, rendezvous) = Rendezvous::pair(3, &[]);
    pair.open();
    pair.send_keys(A, 1);
    pair.send_keys(B, 1);
    pair.pump(5);
    pair.send_keys(A, 1);
    pair.receiver.turn();
    pair.receiver.stop(false);
    let deadline = pair.receiver_work_deadline();
    pair.receiver.turn();
    assert!(matches!(
        receiver(&pair.receiver).close,
        ReceiverWork::Drain
    ));
    pair.receiver.clock.advance(60 * NS_PER_MS);
    pair.service();
    pair.event_outcome(3, EventOutcome::Revoked);
    pair.receiver.turn();
    assert!(
        matches!(receiver(&pair.receiver).close, ReceiverWork::Barrier),
        "close barrier was not issued"
    );
    pair.receiver.clock.advance(40 * NS_PER_MS);
    pair.service();
    let barrier = pair.reply();
    assert!(
        matches!(barrier, WorkerResult::Barrier(route, Some(2)) if Some(route) == pair.receiver.epoch),
        "close barrier did not freeze the exact prefix"
    );
    pair.worker.as_ref().unwrap().publish(barrier);
    pair.receiver.turn();
    assert_eq!(pair.receiver_work_deadline(), deadline);
    let ReceiverWork::Cleanup { token, .. } = receiver(&pair.receiver).close else {
        panic!("cleanup not dispatched")
    };
    let cleanup = Arc::clone(&receiver(&pair.receiver).handoff.cleanup_gate);
    pair.receiver.clock.set(deadline.as_nanos() - 1);
    let blocked = rendezvous.start(&mut pair);
    matches_effect(&pair.journal, 2, SinkRecordKind::Release, 4);
    assert!(
        cleanup.is_current(token),
        "cleanup was not current before the cutoff"
    );
    pair.pump(3);
    pair.receiver.clock.set(deadline.as_nanos());
    pair.pump(7);
    assert_eq!(cleanup.snapshot().mode, GateMode::Faulted);
    assert_eq!(cleanup.snapshot().in_flight, 1);
    pair.terminal(2, false);
    blocked.finish(&mut pair);
    assert!(
        cleanup.is_drained(token),
        "late release guard did not drain"
    );
    matches_effect(&pair.journal, 3, SinkRecordKind::Release, 5);
    assert_eq!(pair.held(), 1);
    pair.pump(5);
    pair.terminal(2, false);
    expect_stop_and_terminal(&mut pair, 3, 2, true, true);
}

#[test]
fn real_empty_cleanup_clock_regression_invalidates_close_evidence() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    pair.receiver.stop(false);
    pair.receiver.turn();
    pair.service();
    pair.receiver.turn();
    let ReceiverWork::Cleanup { token, .. } = receiver(&pair.receiver).close else {
        panic!("empty cleanup was not scheduled")
    };
    pair.receiver.clock.set(RECEIVER_ORIGIN - 1);
    pair.service();
    pair.receiver.clock.set(RECEIVER_ORIGIN);
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Clock));
    assert!(
        pair.receiver.stream.is_none(),
        "cleanup clock fault kept the stream"
    );
    assert!(
        receiver(&pair.receiver)
            .handoff
            .cleanup_gate
            .is_drained(token),
        "cleanup clock fault left authority open"
    );
    assert_eq!(pair.journal.calls(), 0);
}

#[test]
fn clock_regression_reported_after_cleanup_timeout_still_invalidates_local_time() {
    let (mut pair, rendezvous) = Rendezvous::pair(1, &[]);
    pair.open();
    pair.send_keys(A, 1);
    pair.pump(3);
    pair.receiver.stop(false);
    pair.receiver.turn();
    pair.service();
    pair.receiver.turn();
    let deadline = pair.receiver_work_deadline();
    let blocked = rendezvous.start(&mut pair);
    pair.pump(3);
    script(&mut pair.receiver).write_pending = true;
    pair.receiver.clock.set(deadline.as_nanos());
    pair.receiver.turn();
    assert!(matches!(
        receiver(&pair.receiver).close,
        ReceiverWork::Settled {
            confirmed: false,
            ..
        }
    ));
    pair.receiver.clock.set(RECEIVER_ORIGIN - 1);
    blocked.finish(&mut pair);
    pair.receiver.clock.set(deadline.as_nanos());
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Clock));
    assert!(!pair.receiver.time_trusted && pair.receiver.stream.is_none());
    pair.pump(4);
    assert!(pair.source.simulated_close().unwrap().terminal().is_none());
}

#[test]
fn real_source_keeps_its_guard_until_accepted_flush() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    assert_eq!(pair.key(A, false), Verdict::Suppress);
    pair.source.select_write().unwrap();
    assert_eq!(pair.source.gate.snapshot().in_flight, 1);
    script(&mut pair.source).write_limit = 3;
    pair.source.poll_write();
    assert_eq!(stream(&pair.receiver).incoming_len(), 3);
    assert_eq!(pair.source.gate.snapshot().in_flight, 1);
    script(&mut pair.source).write_limit = 1024;
    script(&mut pair.source).flush = Poll::Pending;
    pair.source.poll_write();
    pair.source.poll_write();
    assert!(
        pair.source.writer.as_ref().unwrap().flushing(),
        "key did not reach pending flush"
    );
    assert_eq!(pair.source.gate.snapshot().in_flight, 1);
    assert_eq!(pair.source.last_flushed, 0);
    let [FrameV1::Key(_, 1, _, Transition::Down)] = &pair.source_wire.frames()[..] else {
        panic!("expected one decoded key")
    };
    script(&mut pair.source).flush = Poll::Ready(Ok(()));
    pair.source.poll_write();
    assert_eq!(pair.source.gate.snapshot().in_flight, 0);
    assert_eq!(pair.source.last_flushed, 1);
}

#[test]
fn real_source_checks_original_callback_age_before_first_write() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    assert_eq!(pair.key(A, false), Verdict::Suppress);
    pair.source.clock.advance(100 * NS_PER_MS);
    assert!(pair.source.check());
    pair.source.select_write().unwrap();
    assert_eq!(pair.source.gate.snapshot().in_flight, 1);
    pair.source.clock.advance(KEY_AGE - 100 * NS_PER_MS);
    pair.source.poll_write();
    assert_eq!(pair.source.fault, Some(Fault::KeyAge));
    assert_eq!(pair.source.gate.snapshot().in_flight, 0);
    assert_eq!(pair.source.last_flushed, 0);
    assert!(
        pair.source_wire.frames().is_empty(),
        "expired key reached first write"
    );
    pair.pump(10);
    pair.terminal(0, true);
}

#[test]
fn real_source_unpolled_discard_and_polled_cancellation_diverge() {
    for variant in 0..4 {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        let epoch = pair.source.epoch.unwrap();
        assert_eq!(pair.key(A, false), Verdict::Suppress);
        pair.source.select_write().unwrap();
        match variant {
            0 => {}
            1 => {
                script(&mut pair.source).write_limit = 3;
                pair.source.poll_write();
            }
            2 => {
                script(&mut pair.source).write_pending = true;
                script(&mut pair.source).hidden_write = 3;
                pair.source.poll_write();
            }
            3 => {
                script(&mut pair.source).flush = Poll::Pending;
                pair.source.poll_write();
                pair.source.poll_write();
                assert!(
                    pair.source.writer.as_ref().unwrap().flushing(),
                    "full frame did not await flush"
                );
            }
            _ => unreachable!(),
        }
        let escaped = stream(&pair.receiver).incoming_len();
        assert_eq!(pair.source.gate.snapshot().in_flight, 1);
        let abort_observed = Arc::new(AtomicBool::new(false));
        if variant != 0 {
            let observed = Arc::clone(&abort_observed);
            let gate = Arc::clone(&pair.source.gate);
            script(&mut pair.source).drop_probe = Some(Box::new(move || {
                assert_eq!(gate.snapshot().in_flight, 1, "guard dropped before abort");
                assert!(!gate.is_drained(epoch), "abort began after route drain");
                observed.store(true, Ordering::SeqCst);
            }));
        }
        pair.source.stop(false);
        assert_eq!(abort_observed.load(Ordering::SeqCst), variant != 0);
        assert!(
            pair.source.gate.is_drained(epoch),
            "abandoned writer retained its reservation"
        );
        assert_eq!(pair.source.last_flushed, 0);
        assert!(
            pair.source.simulated_close().unwrap().local_settled(),
            "exact hook deactivation failed"
        );
        assert_eq!(pair.key(A, false), Verdict::Suppress);
        assert_eq!(pair.key(A, true), Verdict::Suppress);
        assert_eq!(pair.key(A, false), Verdict::PassLocal);
        if variant == 0 {
            pair.pump(10);
            pair.terminal(0, true);
            let source = pair.source_wire.frames();
            assert!(
                matches!(&source[..], [FrameV1::SourceStop(_, 0, false)]),
                "unpolled key crossed Stop"
            );
        } else {
            assert!(
                pair.source.stream.is_none(),
                "polled cancellation kept the stream"
            );
            for _ in 0..4 {
                pair.source.turn();
            }
            assert_eq!(stream(&pair.receiver).incoming_len(), escaped);
            assert!(
                matches!(script(&mut pair.receiver).write(&[0]), Poll::Ready(Err(()))),
                "source abort kept its read half open"
            );
            let frames = pair.source_wire.frames();
            assert!(
                !frames
                    .iter()
                    .any(|frame| matches!(frame, FrameV1::SourceStop(..))),
                "aborted stream emitted Stop"
            );
            assert_eq!(frames.len(), usize::from(variant == 3));
        }
    }
}

#[test]
fn real_source_overload_and_empty_hook_latch_revoke_with_local_evidence_gap() {
    for empty in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        let epoch = pair.source.epoch.unwrap();
        if empty {
            let Endpoint::Source(source) = &mut pair.source.endpoint else {
                panic!("expected source hook")
            };
            assert_eq!(
                source
                    .hook
                    .on_command(HookCommand::Latch(LatchReason::ObservationLoss)),
                HookAck::LatchApplied
            );
        } else {
            for _ in 0..KEY_SLOTS {
                assert_eq!(pair.key(A, false), Verdict::Suppress);
            }
            assert_eq!(pair.source.gate.snapshot().in_flight, KEY_SLOTS as u64);
            assert_eq!(pair.key(B, false), Verdict::PassLocal);
            assert_eq!(pair.key(B, true), Verdict::PassLocal);
        }
        pair.source.turn();
        assert!(
            pair.source.gate.is_drained(epoch),
            "hook latch failed to revoke or discard publications"
        );
        if !empty {
            assert_eq!(pair.key(A, false), Verdict::Suppress);
            assert_eq!(pair.key(A, true), Verdict::Suppress);
            assert_eq!(pair.key(A, false), Verdict::PassLocal);
        }
        assert_eq!(
            pair.source.fault,
            Some(if empty { Fault::Effect } else { Fault::Queue })
        );
        pair.pump(10);
        pair.terminal(0, true);
        let close = pair.source.simulated_close().unwrap();
        assert!(
            !close.local_settled() && !close.cleanup_confirmed() && close.safety_latched(),
            "latched hook was credited with deactivation"
        );
        assert_eq!(pair.journal.calls(), 0);
        expect_stop_and_terminal(&mut pair, 0, 0, false, false);
    }
}

#[test]
fn real_receiver_overflow_counts_refused_wire_key_and_drops_queued_guards() {
    let mut pair = Endpoints::new(&[]);
    pair.open();
    for _ in 0..=KEY_SLOTS {
        pair.send_keys(A, 1);
        pair.receiver.turn();
    }
    assert_eq!(pair.receiver.input.len(), KEY_SLOTS);
    assert_eq!(
        pair.receiver.gate.snapshot().in_flight,
        (KEY_SLOTS + 1) as u64
    );
    pair.send_keys(A, 1);
    pair.receiver.turn();
    let last = (KEY_SLOTS + 2) as u64;
    assert_eq!(pair.receiver.last_wire, last);
    assert_eq!(pair.receiver.gate.snapshot().in_flight, 1);
    assert_eq!(pair.receiver.fault, Some(Fault::Queue));
    assert!(
        pair.receiver.input.is_empty(),
        "overflow retained queued guards"
    );
    let keys = pair.source_wire.frames();
    assert_eq!(keys.len() as u64, last);
    assert!(
        matches!(keys.last(), Some(FrameV1::Key(_, seq, _, Transition::Down)) if *seq == last),
        "refused key unavailable in decoded stream"
    );
    pair.pump(12);
    pair.terminal(0, true);
    expect_stop_and_terminal(&mut pair, last, 0, false, true);
    assert_eq!(pair.journal.calls(), 0);
}

#[test]
fn real_crossing_terminal_requires_source_stop_flush_and_survives_eof() {
    for succeeds in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        pair.send_keys(A, 1);
        pair.pump(3);
        pair.source.stop(false);
        script(&mut pair.source).flush = Poll::Pending;
        script(&mut pair.receiver).flush = Poll::Pending;
        pair.source.turn();
        for _ in 0..6 {
            pair.receiver.turn();
            pair.worker.as_mut().unwrap().service();
        }
        pair.source.turn();
        assert!(
            has_staged_terminal(&pair.source),
            "crossing Terminal did not stage during SourceStop flush"
        );
        assert!(
            pair.source.simulated_close().unwrap().terminal().is_none(),
            "staged Terminal was accepted early"
        );
        script(&mut pair.source).flush = if succeeds {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(()))
        };
        pair.source.turn();
        script(&mut pair.receiver).flush = Poll::Ready(Ok(()));
        pair.receiver.turn();
        pair.source.turn(); // Read EOF after the receiver's Terminal flush.
        let close = pair.source.simulated_close().unwrap();
        assert!(
            pair.source.stream.is_none(),
            "source retained the completed or failed stream"
        );
        assert_eq!(close.terminal().is_some(), succeeds);
        assert_eq!(close.cleanup_confirmed(), succeeds);
        expect_stop_and_terminal(&mut pair, 1, 1, false, false);
    }
}

#[test]
fn real_terminal_rejects_stale_binding_range_duplicate_and_exchange_equality() {
    let mut old = Endpoints::new(&[]);
    old.open();
    old.source.stop(false);
    old.pump(10);
    let old_terminal = old
        .receiver_wire
        .frames()
        .into_iter()
        .find(|frame| matches!(frame, FrameV1::Terminal(..)))
        .unwrap();
    for variant in 0..4 {
        let (sink, journal) = FakeSink::with_journal(&[]);
        let mut pair = Endpoints::with_sink(CONNECTION + 1, sink, journal);
        pair.open();
        pair.source.stop(false);
        pair.source.turn();
        pair.source.turn();
        let binding = pair.source.wire().unwrap();
        match variant {
            0 => inject(&pair.source, old_terminal),
            1 => inject(&pair.source, FrameV1::Terminal(binding, 1, false, false)),
            2 => {
                inject(&pair.source, FrameV1::Terminal(binding, 0, false, false));
                inject(&pair.source, FrameV1::Terminal(binding, 0, true, true));
            }
            3 => {
                pair.source.clock.advance(CLOSE_BUDGET);
                inject(&pair.source, FrameV1::Terminal(binding, 0, false, false));
            }
            _ => unreachable!(),
        }
        pair.source.turn();
        let close = pair.source.simulated_close().unwrap();
        assert_eq!(close.terminal().is_some(), variant == 2);
        if let Some(accepted) = close.terminal() {
            assert!(
                accepted.cleanup_confirmed() && !accepted.safety_latched(),
                "duplicate replaced the accepted Terminal"
            );
        }
        assert!(
            pair.source.stream.is_none(),
            "bad or late Terminal left the connection open"
        );
    }
}

#[test]
fn real_terminal_safety_bit_freezes_on_first_write_with_simultaneous_stop() {
    for before_first_poll in [false, true] {
        let mut pair = Endpoints::new(&[]);
        pair.open();
        pair.source.stop(false);
        pair.receiver.stop(false);
        // Hold the cleanup acknowledgement so the receiver cannot choose
        // Terminal automatically on the turn that closes the cleanup gate.
        pair.pump(2);
        assert!(
            matches!(receiver(&pair.receiver).close, ReceiverWork::Cleanup { .. }),
            "expected unsettled cleanup"
        );
        pair.receiver.check();
        pair.receiver.poll_worker();
        pair.receiver.schedule().unwrap();
        assert!(
            matches!(
                pair.receiver.writer.as_ref().map(|writer| writer.frame),
                Some(FrameV1::Terminal(..))
            ),
            "Terminal writer was not ready"
        );
        if !before_first_poll {
            script(&mut pair.receiver).flush = Poll::Pending;
            pair.receiver.poll_write();
        }
        pair.receiver.stop(true);
        assert!(
            close(&pair.receiver).safety,
            "late safety reason did not latch locally"
        );
        script(&mut pair.receiver).flush = Poll::Ready(Ok(()));
        pair.pump(6);
        let terminal = pair.receiver_wire.frames();
        assert!(
            terminal
                .iter()
                .any(|frame| matches!(frame, FrameV1::ReceiverStop(..))),
            "simultaneous Stop did not emit ReceiverStop"
        );
        assert!(terminal.iter().any(|frame| matches!(frame, FrameV1::Terminal(_, 0, false, safety) if *safety == before_first_poll)), "Terminal safety changed across first write");
        let evidence = pair.source.simulated_close().unwrap();
        assert!(
            evidence.cleanup_confirmed(),
            "simultaneous Stop did not confirm cleanup"
        );
        assert_eq!(evidence.safety_latched(), before_first_poll);
    }
}
