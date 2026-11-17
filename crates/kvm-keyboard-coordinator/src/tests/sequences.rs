//! C28: the deterministic sequence test. 1,000 seeds x 64 operations drawn
//! from {resume, step, pause, failsafe, retry, observation loss, simulated
//! key down/up} with an in-crate xorshift (no `rand`). I1–I6 hold after
//! every operation (the rig wrappers check them), nothing panics, and after
//! a final pause plus up to 64 steps the phase is never `Sharing`.

use kvm_agent_model::Phase;

use super::{
    call_failsafe, call_observation_loss, call_pause, call_resume, call_retry, call_step, down,
    e0_down, e0_up, new_coordinator, up, TEST_READINESS_FIXTURE,
};
use crate::Progress;

/// An in-crate xorshift64* generator: deterministic, dependency-free.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The scans fed by the key operations.
const SCANS: [u32; 3] = [super::SCAN_Q, super::SCAN_LCTRL, super::SCAN_LSHIFT];

#[test]
fn c28_deterministic_sequences_hold_invariants_and_settle() {
    const SEEDS: u64 = 1000;
    const OPS: u64 = 64;
    let mut sharing_seeds = 0;
    let mut sharing_operations = 0;
    for seed in 0..SEEDS {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15 ^ (seed.wrapping_mul(0xBF58_476D_1CE4_E5B9)));
        let mut c = new_coordinator(u128::from(seed) + 1);
        let mut reached_sharing = false;
        for _ in 0..OPS {
            // Permanent latches are rare enough to exercise live routes.
            let op = weighted_operation(&mut rng);
            match op {
                0 => {
                    let _ = call_resume(&mut c, TEST_READINESS_FIXTURE);
                }
                1 => {
                    let _ = call_step(&mut c, TEST_READINESS_FIXTURE);
                }
                2 => {
                    let _ = call_pause(&mut c);
                }
                3 => {
                    let _ = call_failsafe(&mut c);
                }
                4 => {
                    let _ = call_retry(&mut c);
                }
                5 => {
                    let _ = call_observation_loss(&mut c);
                }
                6 | 7 => {
                    // Simulated key events; only meaningful with a live
                    // session, and harmless otherwise (the wrapper checks
                    // the invariants either way).
                    if let Some(session) = c.live_session() {
                        let scan = SCANS[usize::try_from(rng.below(3)).expect("small index")];
                        let raw = match (op, rng.below(2)) {
                            (6 | 7, 0) => down(scan),
                            (6, 1) => up(scan),
                            _ => e0_down(scan),
                        };
                        if matches!(
                            session.state(),
                            kvm_keyboard_route::SessionState::Active { .. }
                        ) {
                            let _ = session.hook_side().inner.on_keyboard(raw);
                        }
                    }
                    if op == 7 {
                        // Exercise the E0 up path too.
                        if let Some(session) = c.live_session() {
                            let scan = SCANS[usize::try_from(rng.below(3)).expect("small index")];
                            if matches!(
                                session.state(),
                                kvm_keyboard_route::SessionState::Active { .. }
                            ) {
                                let _ = session.hook_side().inner.on_keyboard(e0_up(scan));
                            }
                        }
                    }
                    super::check_invariants(&c);
                }
                _ => unreachable!("eight operations"),
            }
            if c.lifecycle.phase() == Phase::Sharing {
                reached_sharing = true;
                sharing_operations += 1;
            }
        }
        sharing_seeds += u64::from(reached_sharing);
        // A final pause plus up to 64 steps settles the machine.
        let _ = call_pause(&mut c);
        for _ in 0..64 {
            let progress = call_step(&mut c, TEST_READINESS_FIXTURE);
            if matches!(
                progress,
                Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
            ) {
                continue;
            }
            if matches!(progress, Progress::Idle) {
                break;
            }
        }
        let phase = c.lifecycle.phase();
        assert_ne!(phase, Phase::Sharing, "seed {seed} ended Sharing");
        assert!(
            matches!(phase, Phase::Paused | Phase::SafetyLatched)
                || (c.lifecycle.cleanup_failed() || c.poisoned),
            "seed {seed} ended {phase:?} without a gate"
        );
        super::check_invariants(&c);
    }
    assert!(
        sharing_seeds >= 300,
        "only {sharing_seeds} seeds reached Sharing"
    );
    assert!(
        sharing_operations >= 1000,
        "only {sharing_operations} operations in Sharing"
    );
}

fn weighted_operation(rng: &mut Xorshift) -> u64 {
    match rng.below(64) {
        0..=15 => 0,
        16..=39 => 1,
        40..=43 => 2,
        44 => 3,
        45 => 5,
        46 => 4,
        47..=55 => 6,
        _ => 7,
    }
}
