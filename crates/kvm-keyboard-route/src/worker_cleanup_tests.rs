use super::*;
use crate::session::FakeClock;
use kvm_foundation::PointerButton;
use kvm_input_engine::{InstanceId, MaxEventAge, PeerId};
use std::sync::Mutex;

fn held(device: u32, usage: u16) -> HeldControl {
    HeldControl::Key {
        device: DeviceId::from_raw(device),
        code: KeyCode::from_raw(usage),
    }
}

#[derive(Default)]
struct Trace {
    controls: Vec<HeldControl>,
    next: usize,
}

struct CleanupSink {
    route: Arc<Gate>,
    cleanup: Arc<Gate>,
    trace: Arc<Mutex<Trace>>,
    outcomes: Vec<Result<(), SinkError>>,
}
impl Sink for CleanupSink {
    fn submit(&mut self, _: &Reservation, _: Event) -> Result<(), SinkError> {
        panic!("cleanup must not submit normal events")
    }
    fn submit_release(
        &mut self,
        reservation: &Reservation,
        release: Release,
    ) -> Result<(), SinkError> {
        assert!(reservation.is_current());
        assert_eq!(self.cleanup.snapshot().in_flight, 1);
        assert_eq!(self.route.snapshot().in_flight, 0);
        let mut trace = self.trace.lock().unwrap();
        trace.controls.push(release.control());
        let outcome = self.outcomes.get(trace.next).copied().unwrap_or(Ok(()));
        trace.next += 1;
        outcome
    }
}

type TestWorker = WorkerCore<CleanupSink, FakeClock>;
fn worker(outcomes: &[Result<(), SinkError>]) -> (TestWorker, Epoch, Arc<Mutex<Trace>>) {
    static NEXT: AtomicU64 = AtomicU64::new(0xAC00_0000_0000);
    let route = Gate::new().unwrap();
    let old = route.open().unwrap();
    route.close(old).unwrap();
    let cleanup = Gate::new().unwrap();
    let token = cleanup.open().unwrap();
    let trace = Arc::new(Mutex::new(Trace::default()));
    let sink = CleanupSink {
        route: Arc::clone(&route),
        cleanup: Arc::clone(&cleanup),
        trace: Arc::clone(&trace),
        outcomes: outcomes.to_vec(),
    };
    let engine = InputEngine::new(
        InstanceId::new(NEXT.fetch_add(1, Ordering::SeqCst)).unwrap(),
        PeerId::new(1).unwrap(),
        MaxEventAge::from_nanos(1000).unwrap(),
    );
    let mut worker = WorkerCore::new(
        engine,
        sink,
        route,
        cleanup,
        Arc::new(WorkerSignals::new()),
        FakeClock::new(100),
        1000,
    );
    worker.route = WorkerRoute::Closing { gate: old };
    worker.held.press(held(1, 4)).unwrap();
    worker.held.press(held(1, 5)).unwrap();
    (worker, token, trace)
}

#[test]
fn held_release_preserves_exact_control_and_rejects_invalid_conventions() {
    let control = held(1, 4);
    let release = Release::try_from_held(control).unwrap();
    assert_eq!(release.control(), control);
    assert_eq!(
        release.key(),
        KeyRelease::new(HidKey::from_usage(4).unwrap()).unwrap()
    );
    assert_eq!(
        Release::try_from_held(held(2, 4)),
        Err(ReleaseBuildError::ForeignDevice)
    );
    assert_eq!(
        Release::try_from_held(held(1, 0)),
        Err(ReleaseBuildError::InvalidUsage)
    );
    assert_eq!(
        Release::try_from_held(held(1, 0x48)),
        Err(ReleaseBuildError::UnsupportedKey)
    );
    assert_eq!(
        Release::try_from_held(HeldControl::Button {
            device: DeviceId::from_raw(1),
            button: PointerButton::Primary
        }),
        Err(ReleaseBuildError::NotKeyboard)
    );
}

#[test]
fn stale_cleanup_stops_once_and_leaves_later_heads_untouched() {
    let (mut worker, token, trace) = worker(&[Err(SinkError::StaleReservation), Ok(())]);
    assert!(matches!(
        worker.on_cleanup(token),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Incomplete,
            held: 2
        }
    ));
    assert_eq!(trace.lock().unwrap().controls, vec![held(1, 4)]);
}

#[test]
fn unsupported_cleanup_stops_once_and_records_fault() {
    let (mut worker, token, trace) = worker(&[Err(SinkError::UnsupportedKey), Ok(())]);
    assert!(matches!(
        worker.on_cleanup(token),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Incomplete,
            held: 2
        }
    ));
    assert_eq!(trace.lock().unwrap().controls, vec![held(1, 4)]);
    assert_eq!(
        worker.signals.faulted(),
        Some(WorkerFault::EffectUnsupported)
    );
}

#[test]
fn native_rejection_is_bounded_per_head_and_never_skips_failed_head() {
    let (mut worker, token, trace) = worker(&[Err(SinkError::NativeRejected); 3]);
    assert!(matches!(
        worker.on_cleanup(token),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Incomplete,
            held: 2
        }
    ));
    assert_eq!(trace.lock().unwrap().controls, vec![held(1, 4); 3]);
}

#[test]
fn retry_success_confirms_original_head_and_then_advances() {
    let (mut worker, token, trace) = worker(&[Err(SinkError::NativeRejected), Ok(()), Ok(())]);
    assert!(matches!(
        worker.on_cleanup(token),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(
        trace.lock().unwrap().controls,
        vec![held(1, 4), held(1, 4), held(1, 5)]
    );
}

#[test]
fn successful_cleanup_cannot_clear_a_terminal_fault_or_reactivate_worker() {
    let (mut worker, token, _) = worker(&[]);
    worker.signals.record_fault(WorkerFault::EffectRejected);
    worker.route = WorkerRoute::Faulted(WorkerFault::EffectRejected);
    assert!(matches!(
        worker.on_cleanup(token),
        WorkerAck::Cleanup {
            outcome: CleanupOutcome::Clean,
            held: 0
        }
    ));
    assert_eq!(
        worker.route(),
        WorkerRoute::Faulted(WorkerFault::EffectRejected)
    );
    let next = worker.route_gate.open().unwrap();
    assert!(matches!(
        worker.on_command(WorkerCommand::Activate { gate: next }),
        WorkerAck::Activated { applied: false, .. }
    ));
}
