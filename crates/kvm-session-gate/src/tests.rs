use super::*;
use std::sync::{mpsc, Barrier};
use std::thread;

#[test]
fn concurrent_reservation_drops_never_reject_healthy_admission() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let start = Barrier::new(8);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..5000 {
                    let guard = gate
                        .reserve(epoch)
                        .expect("healthy admission cannot contend");
                    assert!(guard.is_current());
                    drop(guard);
                }
            });
        }
    });
    assert_eq!(gate.snapshot().in_flight, 0);
    assert!(!gate.is_drained(epoch));
}

#[test]
fn late_failed_acquisition_can_only_delay_drain() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    assert!(!gate.is_drained(epoch));
    gate.close(epoch).unwrap();
    gate.count.fetch_add(1, SeqCst); // R2 of an acquisition that will fail R3.
    assert!(!gate.is_drained(epoch));
    assert_eq!(gate.open(), Err(Rejected::ReservationsActive));
    assert_eq!(gate.reserve(epoch).unwrap_err(), Rejected::NotOpen);
    assert_eq!(gate.count.load(SeqCst), 1);
    gate.count.fetch_sub(1, SeqCst);
    assert!(gate.is_drained(epoch));
}

#[test]
fn drain_never_succeeds_while_observed_live_guards_remain() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let live = AtomicU64::new(0);
    let ready = Barrier::new(9);
    let release = Barrier::new(9);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let guard = gate.reserve(epoch).unwrap();
                live.fetch_add(1, SeqCst);
                ready.wait();
                release.wait();
                live.fetch_sub(1, SeqCst);
                drop(guard);
            });
        }
        ready.wait();
        gate.close(epoch).unwrap();
        assert!(!gate.is_drained(epoch));
        release.wait();
        for _ in 0..10000 {
            if gate.is_drained(epoch) {
                assert_eq!(live.load(SeqCst), 0);
            }
        }
    });
    assert!(gate.is_drained(epoch));
}

#[test]
fn close_fault_race_preserves_the_winners_mode() {
    for _ in 0..100 {
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let start = Barrier::new(2);
        thread::scope(|scope| {
            let close = scope.spawn(|| {
                start.wait();
                gate.close(epoch)
            });
            start.wait();
            let fault = gate.fault(epoch);
            let close = close.join().unwrap();
            assert_ne!(close.is_ok(), fault.is_ok());
            assert_eq!(
                gate.snapshot().mode,
                if fault.is_ok() {
                    Mode::Faulted
                } else {
                    Mode::Closed
                }
            );
            assert!(gate.is_drained(epoch));
        });
    }
}

#[test]
fn drain_requires_every_outstanding_reservation_to_drop() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let first = gate.reserve(epoch).unwrap();
    let second = gate.reserve(epoch).unwrap();
    assert_eq!(gate.snapshot().in_flight, 2);
    gate.close(epoch).unwrap();
    drop(first);
    assert_eq!(gate.snapshot().in_flight, 1);
    assert!(!gate.is_drained(epoch));
    assert_eq!(gate.open(), Err(Rejected::ReservationsActive));
    assert!(!second.is_current());
    drop(second);
    assert_eq!(gate.snapshot().in_flight, 0);
    assert!(gate.is_drained(epoch));
    let next = gate.open().unwrap();
    assert_ne!(next, epoch);
    assert!(!gate.is_drained(epoch));
}

#[test]
fn close_fences_work_and_new_epoch_rejects_stale_edits() {
    let gate = Gate::new().unwrap();
    let first = gate.open().unwrap();
    let work = gate.reserve(first).unwrap();
    assert!(!gate.is_drained(first));
    gate.close(first).unwrap();
    assert!(!work.is_current());
    assert!(!gate.is_drained(first));
    assert_eq!(gate.open(), Err(Rejected::ReservationsActive));
    drop(work);
    assert!(gate.is_drained(first));
    let next = gate.open().unwrap();
    assert_ne!(first, next);
    assert_eq!(gate.close(first), Err(Rejected::StaleEpoch));
    assert_eq!(gate.fault(first), Err(Rejected::StaleEpoch));
    assert_eq!(gate.reserve(first).unwrap_err(), Rejected::StaleEpoch);
    assert!(!gate.is_drained(first));
    assert!(gate.is_current(next));
    assert_eq!(gate.snapshot().in_flight, 0);
}

#[test]
fn fault_is_terminal_after_all_work_is_dropped() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let work = gate.reserve(epoch).unwrap();
    gate.fault(epoch).unwrap();
    assert!(!gate.is_drained(epoch));
    drop(work);
    assert!(gate.is_drained(epoch));
    assert_eq!(gate.open(), Err(Rejected::FaultLatched));
    assert_eq!(gate.reserve(epoch).unwrap_err(), Rejected::NotOpen);
}

#[test]
fn unwind_drops_exactly_one_reservation() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let result = std::panic::catch_unwind(|| {
        let _work = gate.reserve(epoch).unwrap();
        panic!("simulated worker failure");
    });
    assert!(result.is_err());
    assert_eq!(gate.snapshot().in_flight, 0);
    gate.close(epoch).unwrap();
    assert!(gate.is_drained(epoch));
}

#[test]
fn replacement_gate_cannot_accept_predecessor_epoch() {
    let first = Gate::new().unwrap().open().unwrap();
    let gate = Gate::new().unwrap();
    let next = gate.open().unwrap();
    assert_ne!(first, next);
    assert_eq!(gate.reserve(first).unwrap_err(), Rejected::StaleEpoch);
    assert_eq!(gate.close(first), Err(Rejected::StaleEpoch));
    assert_eq!(gate.fault(first), Err(Rejected::StaleEpoch));
    assert!(!gate.is_drained(first));
}

#[test]
fn all_counters_fail_closed_without_wrapping() {
    let counter = AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate_instance(&counter), Ok(u64::MAX));
    assert_eq!(
        allocate_instance(&counter),
        Err(Rejected::InstanceExhausted)
    );
    assert_eq!(counter.load(SeqCst), u64::MAX);
    let gate = Gate::new().unwrap();
    gate.state.store((MAX_GENERATION - 1) << 2, SeqCst);
    let last = gate.open().unwrap();
    gate.count.store(MAX_RESERVATIONS, SeqCst);
    assert_eq!(
        gate.reserve(last).unwrap_err(),
        Rejected::ReservationExhausted
    );
    assert_eq!(gate.count.load(SeqCst), MAX_RESERVATIONS);
    assert!(gate.is_current(last));
    gate.count.store(0, SeqCst);
    gate.close(last).unwrap();
    let before = gate.state.load(SeqCst);
    assert_eq!(gate.open(), Err(Rejected::GenerationExhausted));
    assert_eq!(gate.state.load(SeqCst), before);
    assert!(gate.is_drained(last));
}

#[test]
fn close_cannot_confirm_drain_until_worker_releases_guard() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let worker_gate = Arc::clone(&gate);
    thread::scope(|scope| {
        scope.spawn(move || {
            let work = worker_gate.reserve(epoch).unwrap();
            ready_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap();
            assert!(!work.is_current());
            drop(work);
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        gate.close(epoch).unwrap();
        assert!(!gate.is_drained(epoch));
        assert_eq!(gate.snapshot().in_flight, 1);
        release_tx.send(()).unwrap();
    });
    assert!(gate.is_drained(epoch));
}

#[test]
fn concurrent_open_has_one_winner() {
    let gate = Gate::new().unwrap();
    let start = Barrier::new(8);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    gate.open()
                })
            })
            .collect();
        let winners: Vec<_> = workers
            .into_iter()
            .filter_map(|w| w.join().unwrap().ok())
            .collect();
        assert_eq!(winners.len(), 1);
        assert!(gate.is_current(winners[0]));
    });
}

#[test]
fn concurrent_gate_construction_never_reuses_instance_identity() {
    let start = Barrier::new(16);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    Gate::new().unwrap().open().unwrap()
                })
            })
            .collect();
        let epochs: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        for (index, epoch) in epochs.iter().enumerate() {
            assert!(epochs[index + 1..].iter().all(|other| other != epoch));
        }
    });
}

#[test]
fn competing_acquire_close_and_reopen_leave_no_live_old_guard() {
    let gate = Gate::new().unwrap();
    for _ in 0..200 {
        let epoch = gate.open().unwrap();
        let start = Barrier::new(5);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    match gate.reserve(epoch) {
                        Ok(work) => drop(work),
                        Err(error) => {
                            assert!(matches!(error, Rejected::NotOpen));
                        }
                    }
                });
            }
            start.wait();
            gate.close(epoch).unwrap();
        });
        assert_eq!(gate.snapshot().in_flight, 0);
        assert!(gate.is_drained(epoch));
    }
}

#[test]
fn opaque_debug_does_not_reveal_epoch_identity() {
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let work = gate.reserve(epoch).unwrap();
    assert_eq!(format!("{epoch:?}"), "Epoch([REDACTED])");
    assert_eq!(format!("{work:?}"), "Reservation([REDACTED])");
    assert_eq!(format!("{gate:?}"), "Snapshot { mode: Open, in_flight: 1 }");
}

#[test]
fn reopen_racing_old_acquisitions_never_overlaps_a_successful_old_guard() {
    let gate = Gate::new().unwrap();
    for _ in 0..200 {
        let old = gate.open().unwrap();
        let start = Barrier::new(5);
        thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        gate.reserve(old)
                    })
                })
                .collect();
            start.wait();
            gate.close(old).unwrap();
            // Do not join before reopening: a worker can still be between
            // its first state read, count increment and second state read.
            let reopened = gate.open();
            let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            if let Ok(next) = reopened {
                // Successful old guards are retained in results, not dropped
                // by workers, so none may coexist with a successful reopen.
                assert!(results.iter().all(Result::is_err));
                assert!(!gate.is_drained(old));
                assert!(gate.is_current(next));
                gate.close(next).unwrap();
                assert!(gate.is_drained(next));
            } else {
                assert_eq!(reopened, Err(Rejected::ReservationsActive));
            }
            for result in &results {
                match result {
                    Ok(guard) => assert!(!guard.is_current()),
                    Err(error) => {
                        assert!(matches!(error, Rejected::NotOpen | Rejected::StaleEpoch));
                    }
                }
            }
            drop(results);
        });
        assert_eq!(gate.snapshot().in_flight, 0);
    }
}
