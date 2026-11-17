//! Sender-side reservation and channel publication experiment. No native input.
//! A readiness signal does not prove the consumer has entered a parked state.
//! These single-call host-local samples include timer overhead/quantization and
//! do not establish native callback latency, worst-case bounds or lock freedom.

use kvm_session_gate::{Gate, Reservation};
use std::hint::black_box;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WARMUP: usize = 128;
const SAMPLES: usize = 4096;
const CAPACITY: usize = 128;

struct Frame {
    guard: Reservation,
    sequence: usize,
}

#[derive(Clone, Copy)]
enum Schedule {
    ConsumerGated,
    ConsumerReceiveReady,
}

fn run(schedule: Schedule) {
    let gate = Gate::new().expect("fresh gate");
    let epoch = gate.open().expect("open gate");
    let (sender, receiver) = mpsc::sync_channel::<Frame>(CAPACITY);
    let (ready_sender, ready_receiver) = mpsc::sync_channel::<()>(1);
    let (release_consumer, consumer_release) = mpsc::sync_channel::<()>(1);
    let (consumer_complete, complete) = mpsc::sync_channel::<()>(1);
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut publication_valid = true;
    let received_valid = std::thread::scope(|scope| {
        let consumer = scope.spawn(move || {
            let mut valid = true;
            for expected in 0..WARMUP + SAMPLES {
                match schedule {
                    Schedule::ConsumerGated => {
                        consumer_release
                            .recv_timeout(Duration::from_secs(5))
                            .expect("consumer release deadline");
                    }
                    Schedule::ConsumerReceiveReady => {
                        // The consumer is about to receive, but may be preempted
                        // before the call. Do not claim it is parked.
                        ready_sender.try_send(()).expect("ready receiver alive");
                    }
                }
                let frame = receiver
                    .recv_timeout(Duration::from_secs(5))
                    .expect("publication deadline");
                valid &= frame.sequence == expected && frame.guard.is_current();
                // Real native workers must keep the guard through their effect
                // and result. This experiment has no sink or native effect.
                drop(frame);
                consumer_complete
                    .try_send(())
                    .expect("completion receiver alive");
            }
            valid
        });
        for sequence in 0..WARMUP + SAMPLES {
            if matches!(schedule, Schedule::ConsumerReceiveReady) {
                ready_receiver
                    .recv_timeout(Duration::from_secs(5))
                    .expect("consumer ready deadline");
            }
            let begin = Instant::now();
            let published = gate.reserve(black_box(epoch)).map(|guard| {
                sender
                    .try_send(Frame {
                        guard,
                        sequence: black_box(sequence),
                    })
                    .is_ok()
            });
            let elapsed = begin.elapsed().as_nanos();
            publication_valid &= published == Ok(true);
            if sequence >= WARMUP {
                samples.push(elapsed);
            }
            if matches!(schedule, Schedule::ConsumerGated) {
                release_consumer
                    .try_send(())
                    .expect("consumer release receiver alive");
            }
            complete
                .recv_timeout(Duration::from_secs(5))
                .expect("completion deadline");
        }
        consumer.join().expect("consumer joined")
    });
    assert!(publication_valid && received_valid);
    assert_eq!(gate.snapshot().in_flight, 0);
    gate.close(epoch).expect("close gate");
    assert!(gate.is_drained(epoch));
    samples.sort_unstable();
    let median = samples[SAMPLES / 2 - 1].midpoint(samples[SAMPLES / 2]);
    let rank = |percent: usize| samples[(SAMPLES * percent).div_ceil(100) - 1];
    let name = match schedule {
        Schedule::ConsumerGated => "consumer_gated_until_after_publication",
        Schedule::ConsumerReceiveReady => "consumer_signalled_receive_ready_not_proven_parked",
    };
    println!("{name}: capacity={CAPACITY} warmup={WARMUP} samples={SAMPLES} sender_reserve_try_send_ns min={} median={median} p95={} p99={} max={}", samples[0], rank(95), rank(99), samples[SAMPLES-1]);
}

fn main() {
    println!(
        "Synthetic single-producer reservation + try_send samples on one host; no native input."
    );
    println!("Includes timer overhead; zero durations mean below clock resolution, not zero work.");
    println!(
        "Readiness is not proof of parking. No timing bound or callback readiness is inferred."
    );
    run(Schedule::ConsumerGated);
    run(Schedule::ConsumerReceiveReady);
}
