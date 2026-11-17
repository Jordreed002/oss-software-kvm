//! Acceptance matrix R1-R24 from ADR 0016. R25 (tree and agent preservation)
//! is validated by cargo commands outside this file. No test here installs a
//! hook, opens IPC, spawns a thread or a process, sleeps, reads a clock,
//! touches the coordinator, or calls any native API.

use std::fmt::Write as _;

use super::*;
use kvm_agent_api::Prerequisite as ApiPrerequisite;
use kvm_agent_model::{
    Effect, Lifecycle, Prerequisite as ModelPrerequisite, Readiness as ModelReadiness,
    Rejected as ModelRejected,
};

/// The only way tests build a met outcome: a named fixture, never production
/// code.
fn fixture_met(expiry: Expiry) -> Outcome {
    Outcome::met(expiry)
}

/// Far-future finite expiry for facts that require one.
const FAR: Expiry = Expiry::At(Tick(10_000));
const NOW: Tick = Tick(1);

#[test]
fn successful_completion_expires_unrelated_evidence_without_evaluation() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Permissions, Expiry::At(Tick(10)));
    let ticket = ledger.begin_check(Fact::Configuration).unwrap();
    ledger
        .complete_check(ticket, Outcome::unmet(), Tick(50))
        .unwrap();
    assert_eq!(
        ledger.entries[Fact::Permissions.index()].state,
        FactState::Stale
    );
    assert_eq!(ledger.high_water, 50);
}

#[test]
fn rejected_future_completions_preserve_time_and_other_evidence() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Permissions, Expiry::At(Tick(10)));
    let old = ledger.begin_check(Fact::Configuration).unwrap();
    let _new = ledger.begin_check(Fact::Configuration).unwrap();
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(old, Outcome::faulted(), Tick(u64::MAX))
    });
    let mut foreign = configured_ledger(2);
    let foreign_ticket = foreign.begin_check(Fact::Permissions).unwrap();
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(foreign_ticket, Outcome::faulted(), Tick(100))
    });
    let ticket = ledger.begin_check(Fact::Permissions).unwrap();
    assert_rejected_unchanged(&mut ledger, Rejected::ExpiryRequired, |l| {
        l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), Tick(100))
    });
    assert_eq!(ledger.high_water, NOW.0);
    assert_eq!(
        ledger.entries[Fact::Permissions.index()].state,
        FactState::Confirmed
    );
}

/// A1 configuration-revision newtype for tests.
fn config(value: u64) -> ConfigRevision {
    ConfigRevision(value)
}

fn trust(value: u64) -> TrustRevision {
    TrustRevision(value)
}

fn host(value: u64) -> HostEpoch {
    HostEpoch(value)
}

fn peer_link(session: u64, generation: u64) -> PeerLink {
    PeerLink {
        session,
        generation,
    }
}

/// Ledger with all four anchors known: config 1, trust 1, host 1, link (1,1).
fn configured_ledger(instance: u128) -> ReadinessLedger {
    let mut ledger = ReadinessLedger::new(instance);
    ledger.set_config_revision(config(1)).unwrap();
    ledger.set_trust_revision(trust(1)).unwrap();
    ledger.advance_host_epoch(host(1)).unwrap();
    ledger.set_peer_link(Some(peer_link(1, 1)));
    ledger
}

fn expiry_for(fact: Fact) -> Expiry {
    match fact {
        Fact::Permissions | Fact::PeerAuthentication | Fact::InputAuthority => FAR,
        _ => Expiry::UntilInvalidated,
    }
}

fn confirm(ledger: &mut ReadinessLedger, fact: Fact, expiry: Expiry) {
    let ticket = ledger.begin_check(fact).unwrap();
    ledger
        .complete_check(ticket, fixture_met(expiry), NOW)
        .unwrap();
}

fn confirm_all(ledger: &mut ReadinessLedger) {
    for fact in Fact::ALL {
        confirm(ledger, fact, expiry_for(fact));
    }
}

/// Asserts the call rejects with `expected` and leaves the ledger equal to
/// its snapshot from before the call.
fn assert_rejected_unchanged<T>(
    ledger: &mut ReadinessLedger,
    expected: Rejected,
    call: impl FnOnce(&mut ReadinessLedger) -> Result<T, Rejected>,
) {
    let before = ledger.clone();
    assert_eq!(call(ledger).err(), Some(expected));
    assert_eq!(*ledger, before);
}

fn api_prerequisite(confirmed: bool) -> ApiPrerequisite {
    if confirmed {
        ApiPrerequisite::Confirmed
    } else {
        ApiPrerequisite::Unconfirmed
    }
}

fn model_prerequisite(confirmed: bool) -> ModelPrerequisite {
    if confirmed {
        ModelPrerequisite::Confirmed
    } else {
        ModelPrerequisite::Unconfirmed
    }
}

fn api_all_confirmed(api: kvm_agent_api::Readiness) -> bool {
    matches!(api.configuration, ApiPrerequisite::Confirmed)
        && matches!(api.enrollment, ApiPrerequisite::Confirmed)
        && matches!(api.permissions, ApiPrerequisite::Confirmed)
        && matches!(api.inventory, ApiPrerequisite::Confirmed)
        && matches!(api.peer_authentication, ApiPrerequisite::Confirmed)
        && matches!(api.input_authority, ApiPrerequisite::Confirmed)
}

#[test]
fn r1_fresh_ledger_evaluates_all_unknown() {
    let mut ledger = ReadinessLedger::new(u128::MAX);
    let evaluation = ledger.evaluate(NOW);
    for fact in Fact::ALL {
        assert_eq!(evaluation.state(fact), FactState::Unknown);
    }
    // Field for field, the literal in `Agent::snapshot()`.
    assert_eq!(evaluation.api.configuration, ApiPrerequisite::Unconfirmed);
    assert_eq!(evaluation.api.enrollment, ApiPrerequisite::Unconfirmed);
    assert_eq!(evaluation.api.permissions, ApiPrerequisite::Unconfirmed);
    assert_eq!(evaluation.api.inventory, ApiPrerequisite::Unconfirmed);
    assert_eq!(
        evaluation.api.peer_authentication,
        ApiPrerequisite::Unconfirmed
    );
    assert_eq!(evaluation.api.input_authority, ApiPrerequisite::Unconfirmed);
    assert_eq!(evaluation.gate, ModelReadiness::default());
    assert!(!evaluation.gate.is_ready());
    assert!(!evaluation.changed);
}

/// Recursively enumerates all 5^7 state vectors.
fn enumerate_vectors(depth: usize, states: &mut [FactState; 7], ready_vectors: &mut u32) {
    if depth == states.len() {
        check_vector(*states, ready_vectors);
        return;
    }
    for state in [
        FactState::Unknown,
        FactState::Unmet,
        FactState::Faulted,
        FactState::Stale,
        FactState::Confirmed,
    ] {
        states[depth] = state;
        enumerate_vectors(depth + 1, states, ready_vectors);
    }
}

fn check_vector(states: [FactState; 7], ready_vectors: &mut u32) {
    let c = |fact: Fact| states[fact.index()] == FactState::Confirmed;
    let (api, gate) = project(states);
    assert_eq!(
        api.configuration,
        api_prerequisite(c(Fact::Configuration) && c(Fact::Topology))
    );
    assert_eq!(api.enrollment, api_prerequisite(c(Fact::Enrollment)));
    assert_eq!(api.permissions, api_prerequisite(c(Fact::Permissions)));
    assert_eq!(api.inventory, api_prerequisite(c(Fact::Inventory)));
    assert_eq!(
        api.peer_authentication,
        api_prerequisite(c(Fact::PeerAuthentication))
    );
    assert_eq!(
        api.input_authority,
        api_prerequisite(c(Fact::InputAuthority))
    );
    assert_eq!(
        gate.configuration,
        model_prerequisite(c(Fact::Configuration))
    );
    assert_eq!(gate.topology, model_prerequisite(c(Fact::Topology)));
    assert_eq!(
        gate.permissions,
        model_prerequisite(c(Fact::Permissions) && c(Fact::Inventory))
    );
    assert_eq!(
        gate.authenticated_peer,
        model_prerequisite(
            c(Fact::Enrollment) && c(Fact::PeerAuthentication) && c(Fact::InputAuthority)
        )
    );
    // P1: gate ready <=> wire all confirmed <=> all seven confirmed.
    let all_seven = Fact::ALL.iter().copied().all(c);
    assert_eq!(gate.is_ready(), all_seven);
    assert_eq!(api_all_confirmed(api), all_seven);
    if gate.is_ready() {
        *ready_vectors += 1;
    }
}

#[test]
fn r2_exhaustive_projection_over_all_78125_state_vectors() {
    let mut states = [FactState::Unknown; 7];
    let mut ready_vectors = 0;
    enumerate_vectors(0, &mut states, &mut ready_vectors);
    assert_eq!(ready_vectors, 1);
}

#[test]
fn r3_each_fact_alone_not_confirmed_blocks_gate_and_resume() {
    for fact in Fact::ALL {
        for state in [
            FactState::Unknown,
            FactState::Unmet,
            FactState::Faulted,
            FactState::Stale,
        ] {
            let mut ledger = configured_ledger(1);
            for other in Fact::ALL {
                if other != fact {
                    confirm(&mut ledger, other, expiry_for(other));
                }
            }
            match state {
                FactState::Unknown => {}
                FactState::Unmet => {
                    let ticket = ledger.begin_check(fact).unwrap();
                    ledger
                        .complete_check(ticket, Outcome::unmet(), NOW)
                        .unwrap();
                }
                FactState::Faulted => {
                    let ticket = ledger.begin_check(fact).unwrap();
                    ledger
                        .complete_check(ticket, Outcome::faulted(), NOW)
                        .unwrap();
                }
                FactState::Stale => {
                    confirm(&mut ledger, fact, expiry_for(fact));
                    ledger.invalidate(fact);
                }
                FactState::Confirmed => unreachable!("covered by r2 and r4"),
            }
            let evaluation = ledger.evaluate(NOW);
            assert_eq!(evaluation.state(fact), state);
            // The wire shows exactly the mapped field unconfirmed; Topology
            // folds into `configuration`.
            let unconfirmed = |probe: Fact| probe == fact;
            assert_eq!(
                evaluation.api.configuration,
                api_prerequisite(
                    !(unconfirmed(Fact::Configuration) || unconfirmed(Fact::Topology))
                )
            );
            assert_eq!(
                evaluation.api.enrollment,
                api_prerequisite(!unconfirmed(Fact::Enrollment))
            );
            assert_eq!(
                evaluation.api.permissions,
                api_prerequisite(!unconfirmed(Fact::Permissions))
            );
            assert_eq!(
                evaluation.api.inventory,
                api_prerequisite(!unconfirmed(Fact::Inventory))
            );
            assert_eq!(
                evaluation.api.peer_authentication,
                api_prerequisite(!unconfirmed(Fact::PeerAuthentication))
            );
            assert_eq!(
                evaluation.api.input_authority,
                api_prerequisite(!unconfirmed(Fact::InputAuthority))
            );
            assert!(!evaluation.gate.is_ready());
            // A real lifecycle refuses the gate and does not change.
            let mut model = Lifecycle::new(1);
            let before = model.clone();
            assert_eq!(model.resume(evaluation.gate), Err(ModelRejected::NotReady));
            assert_eq!(model, before);
        }
    }
}

#[test]
fn r4_all_confirmed_resume_prepares_then_invalidation_drains() {
    let mut ledger = configured_ledger(1);
    confirm_all(&mut ledger);
    let evaluation = ledger.evaluate(NOW);
    assert!(evaluation.gate.is_ready());
    assert!(api_all_confirmed(evaluation.api));
    let mut model = Lifecycle::new(1);
    let Effect::Prepare(ticket) = model.resume(evaluation.gate).unwrap() else {
        panic!("expected prepare");
    };
    // A stale gate value from an earlier step must not open sharing (P3).
    ledger.invalidate(Fact::InputAuthority);
    let re_evaluated = ledger.evaluate(NOW);
    assert!(!re_evaluated.gate.is_ready());
    assert_eq!(
        re_evaluated.api.input_authority,
        ApiPrerequisite::Unconfirmed
    );
    assert!(matches!(
        model.prepared(ticket, true, re_evaluated.gate),
        Ok(Effect::Drain(_))
    ));
}

#[test]
fn r5_begin_check_requires_known_dependent_anchors() {
    // (fact, needs config, needs trust, needs host, needs peer) per ADR §3.
    const DEPENDENCIES: [(Fact, bool, bool, bool, bool); 7] = [
        (Fact::Configuration, true, false, false, false),
        (Fact::Topology, true, false, true, false),
        (Fact::Enrollment, true, true, false, false),
        (Fact::Permissions, true, false, true, false),
        (Fact::Inventory, true, false, true, false),
        (Fact::PeerAuthentication, true, true, true, true),
        (Fact::InputAuthority, true, true, true, true),
    ];
    for (unknown_config, unknown_trust, unknown_host, unknown_peer) in [
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
    ] {
        for (fact, needs_config, needs_trust, needs_host, needs_peer) in DEPENDENCIES {
            let mut ledger = ReadinessLedger::new(1);
            if !unknown_config {
                ledger.set_config_revision(config(1)).unwrap();
            }
            if !unknown_trust {
                ledger.set_trust_revision(trust(1)).unwrap();
            }
            if !unknown_host {
                ledger.advance_host_epoch(host(1)).unwrap();
            }
            if !unknown_peer {
                ledger.set_peer_link(Some(peer_link(1, 1)));
            }
            let rejected = match (unknown_config, unknown_trust, unknown_host, unknown_peer) {
                (true, _, _, _) => needs_config,
                (_, true, _, _) => needs_trust,
                (_, _, true, _) => needs_host,
                (_, _, _, true) => needs_peer,
                _ => false,
            };
            if rejected {
                assert_rejected_unchanged(&mut ledger, Rejected::AnchorUnknown, |l| {
                    l.begin_check(fact)
                });
            } else {
                assert!(ledger.begin_check(fact).is_ok());
            }
        }
    }
    // A completely fresh ledger rejects every fact: config is always needed.
    for fact in Fact::ALL {
        let mut ledger = ReadinessLedger::new(1);
        assert_rejected_unchanged(&mut ledger, Rejected::AnchorUnknown, |l| {
            l.begin_check(fact)
        });
    }
    // A peer anchor of none counts as unknown for the peer-dependent facts.
    let mut ledger = ReadinessLedger::new(1);
    ledger.set_config_revision(config(1)).unwrap();
    ledger.set_trust_revision(trust(1)).unwrap();
    ledger.advance_host_epoch(host(1)).unwrap();
    for fact in [Fact::PeerAuthentication, Fact::InputAuthority] {
        assert_rejected_unchanged(&mut ledger, Rejected::AnchorUnknown, |l| {
            l.begin_check(fact)
        });
    }
}

#[test]
fn r6_non_increasing_anchors_reject_and_equal_link_is_noop() {
    let mut ledger = configured_ledger(1);
    for revision in [config(1), config(0)] {
        assert_rejected_unchanged(&mut ledger, Rejected::NotNewer, |l| {
            l.set_config_revision(revision)
        });
    }
    for revision in [trust(1), trust(0)] {
        assert_rejected_unchanged(&mut ledger, Rejected::NotNewer, |l| {
            l.set_trust_revision(revision)
        });
    }
    for epoch in [host(1), host(0)] {
        assert_rejected_unchanged(&mut ledger, Rejected::NotNewer, |l| {
            l.advance_host_epoch(epoch)
        });
    }
    // An equal peer link is a no-op with no sweep.
    confirm(&mut ledger, Fact::PeerAuthentication, FAR);
    ledger.set_peer_link(Some(peer_link(1, 1)));
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::PeerAuthentication),
        FactState::Confirmed
    );
    // A different link sweeps.
    ledger.set_peer_link(Some(peer_link(2, 1)));
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::PeerAuthentication),
        FactState::Stale
    );
}

#[test]
fn r7_config_advance_stales_all_seven_and_cancels_checks() {
    let mut ledger = configured_ledger(1);
    confirm_all(&mut ledger);
    let ticket = ledger.begin_check(Fact::Topology).unwrap();
    assert!(ledger.set_config_revision(config(2)).is_ok());
    let evaluation = ledger.evaluate(NOW);
    for fact in Fact::ALL {
        assert_eq!(evaluation.state(fact), FactState::Stale, "{fact:?}");
    }
    // Permissions explicitly: the configuration determines which native
    // permissions are required.
    assert_eq!(evaluation.state(Fact::Permissions), FactState::Stale);
    assert!(matches!(
        ledger.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW),
        Err(Rejected::StaleCheck)
    ));
}

#[test]
fn r8_trust_advance_stales_exactly_the_three_trust_facts() {
    let mut ledger = configured_ledger(1);
    confirm_all(&mut ledger);
    assert!(ledger.set_trust_revision(trust(2)).is_ok());
    let evaluation = ledger.evaluate(NOW);
    for fact in [
        Fact::Enrollment,
        Fact::PeerAuthentication,
        Fact::InputAuthority,
    ] {
        assert_eq!(evaluation.state(fact), FactState::Stale, "{fact:?}");
    }
    for fact in [
        Fact::Configuration,
        Fact::Topology,
        Fact::Permissions,
        Fact::Inventory,
    ] {
        assert_eq!(evaluation.state(fact), FactState::Confirmed, "{fact:?}");
    }
}

#[test]
fn r9_host_advance_stales_exactly_the_five_host_facts() {
    let mut ledger = configured_ledger(1);
    confirm_all(&mut ledger);
    assert!(ledger.advance_host_epoch(host(2)).is_ok());
    let evaluation = ledger.evaluate(NOW);
    for fact in [
        Fact::Topology,
        Fact::Permissions,
        Fact::Inventory,
        Fact::PeerAuthentication,
        Fact::InputAuthority,
    ] {
        assert_eq!(evaluation.state(fact), FactState::Stale, "{fact:?}");
    }
    for fact in [Fact::Configuration, Fact::Enrollment] {
        assert_eq!(evaluation.state(fact), FactState::Confirmed, "{fact:?}");
    }
}

#[test]
fn r10_peer_link_aba_cannot_revive_evidence() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::PeerAuthentication, FAR);
    confirm(&mut ledger, Fact::InputAuthority, FAR);
    let l1_ticket = ledger.begin_check(Fact::PeerAuthentication).unwrap();
    // L1 -> L2.
    ledger.set_peer_link(Some(peer_link(2, 1)));
    let after_change = ledger.evaluate(NOW);
    assert_eq!(
        after_change.state(Fact::PeerAuthentication),
        FactState::Stale
    );
    assert_eq!(after_change.state(Fact::InputAuthority), FactState::Stale);
    // L2 -> L1: the ABA return cannot bring the L1 confirmation back.
    ledger.set_peer_link(Some(peer_link(1, 1)));
    let after_aba = ledger.evaluate(NOW);
    assert_eq!(after_aba.state(Fact::PeerAuthentication), FactState::Stale);
    assert_eq!(after_aba.state(Fact::InputAuthority), FactState::Stale);
    // The L1 ticket issued before the change is dead, even though the link
    // now equals its captured anchor again.
    assert!(matches!(
        ledger.complete_check(l1_ticket, fixture_met(FAR), NOW),
        Err(Rejected::StaleCheck)
    ));
    // L1 -> none is also a change.
    let mut cleared = configured_ledger(1);
    confirm(&mut cleared, Fact::PeerAuthentication, FAR);
    confirm(&mut cleared, Fact::InputAuthority, FAR);
    cleared.set_peer_link(None);
    let evaluation = cleared.evaluate(NOW);
    assert_eq!(evaluation.state(Fact::PeerAuthentication), FactState::Stale);
    assert_eq!(evaluation.state(Fact::InputAuthority), FactState::Stale);
}

#[test]
fn r11_superseded_ticket_cannot_demote_a_later_confirmation() {
    let mut ledger = configured_ledger(1);
    let first = ledger.begin_check(Fact::Enrollment).unwrap();
    let second = ledger.begin_check(Fact::Enrollment).unwrap();
    assert!(ledger
        .complete_check(second, fixture_met(Expiry::UntilInvalidated), NOW)
        .is_ok());
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Enrollment),
        FactState::Confirmed
    );
    // A late faulted completion on the superseded ticket changes nothing.
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(first, Outcome::faulted(), NOW)
    });
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Enrollment),
        FactState::Confirmed
    );
}

#[test]
fn r12_foreign_instance_ticket_is_rejected() {
    let mut ledger = configured_ledger(9);
    let ticket = ledger.begin_check(Fact::Permissions).unwrap();
    let forged = CheckTicket {
        instance: 10,
        fact: ticket.fact,
        id: ticket.id,
        captured: ticket.captured,
    };
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(forged, fixture_met(FAR), NOW)
    });
    // The real ticket still completes: same fact, same id, same anchors.
    assert!(ledger.complete_check(ticket, fixture_met(FAR), NOW).is_ok());
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Permissions),
        FactState::Confirmed
    );
}

#[test]
fn r13_captured_anchor_mismatch_is_rejected_even_with_current_id() {
    let mut ledger = configured_ledger(1);
    let ticket = ledger.begin_check(Fact::Topology).unwrap();
    // Topology depends on config and host; forge a differing captured host.
    let forged = CheckTicket {
        instance: ticket.instance,
        fact: ticket.fact,
        id: ticket.id,
        captured: CapturedAnchors {
            host: Some(2),
            ..ticket.captured
        },
    };
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(forged, fixture_met(Expiry::UntilInvalidated), NOW)
    });
    // The genuine ticket still completes.
    assert!(ledger
        .complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
        .is_ok());
}

#[test]
fn r14_finite_expiry_facts_reject_until_invalidated_met() {
    for fact in [
        Fact::Permissions,
        Fact::PeerAuthentication,
        Fact::InputAuthority,
    ] {
        let mut ledger = configured_ledger(1);
        let ticket = ledger.begin_check(fact).unwrap();
        assert_rejected_unchanged(&mut ledger, Rejected::ExpiryRequired, |l| {
            l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
        });
        // The rejected completion preserved the outstanding check, so a fresh
        // begin_check supersedes it and a met At(_) succeeds.
        let fresh = ledger.begin_check(fact).unwrap();
        assert!(ledger.complete_check(fresh, fixture_met(FAR), NOW).is_ok());
        assert_eq!(ledger.evaluate(NOW).state(fact), FactState::Confirmed);
    }
}

#[test]
fn r15_met_expiry_not_after_now_lands_stale_and_consumes_ticket() {
    let mut ledger = configured_ledger(1);
    let ticket = ledger.begin_check(Fact::Permissions).unwrap();
    let id = ticket.id;
    assert!(ledger
        .complete_check(ticket, fixture_met(Expiry::At(Tick(5))), Tick(5))
        .is_ok());
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Permissions),
        FactState::Stale
    );
    // The ticket is consumed: repeating its id is a stale check.
    let forged = CheckTicket {
        instance: 1,
        fact: Fact::Permissions,
        id,
        captured: CapturedAnchors {
            config: Some(1),
            trust: Some(1),
            host: Some(1),
            peer: Some(peer_link(1, 1)),
        },
    };
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(forged, fixture_met(FAR), NOW)
    });
}

#[test]
fn r16_expiry_demotes_at_the_boundary_tick() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Permissions, Expiry::At(Tick(10)));
    let at_9 = ledger.evaluate(Tick(9));
    assert_eq!(at_9.state(Fact::Permissions), FactState::Confirmed);
    assert_eq!(at_9.api.permissions, ApiPrerequisite::Confirmed);
    let at_10 = ledger.evaluate(Tick(10));
    assert_eq!(at_10.state(Fact::Permissions), FactState::Stale);
    assert_eq!(at_10.api.permissions, ApiPrerequisite::Unconfirmed);
    assert!(at_10.changed);
}

#[test]
fn r17_clock_regression_cannot_revive_or_confirm_evidence() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Permissions, Expiry::At(Tick(10)));
    assert_eq!(
        ledger.evaluate(Tick(10)).state(Fact::Permissions),
        FactState::Stale
    );
    // A later, lower tick is clamped to the high-water mark.
    assert_eq!(
        ledger.evaluate(Tick(5)).state(Fact::Permissions),
        FactState::Stale
    );
    // A backdated met completion against the high-water mark lands stale.
    let ticket = ledger.begin_check(Fact::Permissions).unwrap();
    assert!(ledger
        .complete_check(ticket, fixture_met(Expiry::At(Tick(8))), Tick(5))
        .is_ok());
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Permissions),
        FactState::Stale
    );
}

#[test]
fn r18_unmet_or_faulted_through_newer_ticket_demotes_and_projects_unconfirmed() {
    for (outcome, expected) in [
        (Outcome::unmet(), FactState::Unmet),
        (Outcome::faulted(), FactState::Faulted),
    ] {
        let mut ledger = configured_ledger(1);
        confirm(&mut ledger, Fact::Enrollment, Expiry::UntilInvalidated);
        let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
        assert!(ledger.complete_check(ticket, outcome, NOW).is_ok());
        let evaluation = ledger.evaluate(NOW);
        assert_eq!(evaluation.state(Fact::Enrollment), expected);
        assert_eq!(evaluation.api.enrollment, ApiPrerequisite::Unconfirmed);
    }
}

#[test]
fn r19_invalidate_cancels_checks_and_demotes_only_confirmed() {
    // Unknown: unchanged, outstanding check cancelled.
    let mut ledger = configured_ledger(1);
    let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
    ledger.invalidate(Fact::Enrollment);
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Enrollment),
        FactState::Unknown
    );
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
    });
    // Unmet and Faulted: state unchanged, outstanding check cancelled.
    for (outcome, expected) in [
        (Outcome::unmet(), FactState::Unmet),
        (Outcome::faulted(), FactState::Faulted),
    ] {
        let mut ledger = configured_ledger(1);
        let first = ledger.begin_check(Fact::Enrollment).unwrap();
        ledger.complete_check(first, outcome, NOW).unwrap();
        let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
        ledger.invalidate(Fact::Enrollment);
        assert_eq!(ledger.evaluate(NOW).state(Fact::Enrollment), expected);
        assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
            l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
        });
    }
    // Stale: stays stale, outstanding check cancelled.
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Enrollment, Expiry::UntilInvalidated);
    ledger.invalidate(Fact::Enrollment);
    let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
    ledger.invalidate(Fact::Enrollment);
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Enrollment),
        FactState::Stale
    );
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
    });
    // Confirmed: demoted to stale, outstanding check cancelled.
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Enrollment, Expiry::UntilInvalidated);
    let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
    ledger.invalidate(Fact::Enrollment);
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Enrollment),
        FactState::Stale
    );
    assert_rejected_unchanged(&mut ledger, Rejected::StaleCheck, |l| {
        l.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW)
    });
}

#[test]
fn r20_confirmed_fact_stays_confirmed_while_rechecked() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Permissions, FAR);
    let ticket = ledger.begin_check(Fact::Permissions).unwrap();
    let evaluation = ledger.evaluate(NOW);
    assert_eq!(evaluation.state(Fact::Permissions), FactState::Confirmed);
    assert_eq!(evaluation.api.permissions, ApiPrerequisite::Confirmed);
    // The newer result then applies, including demotion.
    assert!(ledger.complete_check(ticket, Outcome::unmet(), NOW).is_ok());
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Permissions),
        FactState::Unmet
    );
}

#[test]
fn r21_check_exhaustion_stops_only_new_checks() {
    let mut ledger = configured_ledger(1);
    confirm(&mut ledger, Fact::Configuration, Expiry::UntilInvalidated);
    confirm(&mut ledger, Fact::Topology, Expiry::UntilInvalidated);
    let ticket = ledger.begin_check(Fact::Topology).unwrap();
    ledger.next_check = u64::MAX;
    assert_rejected_unchanged(&mut ledger, Rejected::CheckExhausted, |l| {
        l.begin_check(Fact::Topology)
    });
    // Demotion still works.
    ledger.invalidate(Fact::Configuration);
    assert_eq!(
        ledger.evaluate(NOW).state(Fact::Configuration),
        FactState::Stale
    );
    // Sweeps still work and cancel outstanding checks.
    assert!(ledger.set_config_revision(config(2)).is_ok());
    assert_eq!(ledger.evaluate(NOW).state(Fact::Topology), FactState::Stale);
    assert!(matches!(
        ledger.complete_check(ticket, fixture_met(Expiry::UntilInvalidated), NOW),
        Err(Rejected::StaleCheck)
    ));
    // Evaluation still works.
    let evaluation = ledger.evaluate(Tick(2));
    assert!(!evaluation.changed);
}

#[test]
fn r22_changed_tracks_only_wire_projection_changes() {
    let mut ledger = configured_ledger(1);
    assert!(!ledger.evaluate(NOW).changed);
    // An internal category change with no wire change gives false.
    let ticket = ledger.begin_check(Fact::Configuration).unwrap();
    assert!(ledger
        .complete_check(ticket, Outcome::faulted(), NOW)
        .is_ok());
    let evaluation = ledger.evaluate(NOW);
    assert_eq!(evaluation.state(Fact::Configuration), FactState::Faulted);
    assert!(!evaluation.changed);
    // A wire change gives true. Enrollment maps to its own wire field.
    confirm(&mut ledger, Fact::Enrollment, Expiry::UntilInvalidated);
    assert!(ledger.evaluate(NOW).changed);
    // Demotion is a wire change too.
    let ticket = ledger.begin_check(Fact::Enrollment).unwrap();
    ledger
        .complete_check(ticket, Outcome::unmet(), NOW)
        .unwrap();
    assert!(ledger.evaluate(NOW).changed);
    // Repeating the same projection gives false.
    assert!(!ledger.evaluate(NOW).changed);
}

#[test]
fn r23_debug_redacts_every_numeric_identity() {
    let mut ledger = ReadinessLedger::new(u128::MAX);
    ledger.set_config_revision(config(u64::MAX)).unwrap();
    ledger.set_trust_revision(trust(u64::MAX)).unwrap();
    ledger.advance_host_epoch(host(u64::MAX)).unwrap();
    ledger.set_peer_link(Some(peer_link(u64::MAX, u64::MAX)));
    let ticket = ledger.begin_check(Fact::PeerAuthentication).unwrap();
    let link = peer_link(u64::MAX, u64::MAX);
    let revision = config(u64::MAX);
    let trust_revision = trust(u64::MAX);
    let epoch = host(u64::MAX);
    let tick = Tick(u64::MAX);
    let expiry = Expiry::At(Tick(u64::MAX));
    let evaluation = ledger.evaluate(tick);
    let mut dumps = format!(
        "{ledger:?}{ticket:?}{link:?}{revision:?}{trust_revision:?}{epoch:?}{tick:?}{expiry:?}{evaluation:?}"
    );
    for outcome in [Outcome::unmet(), Outcome::faulted(), fixture_met(expiry)] {
        let _ = write!(dumps, "{outcome:?}");
    }
    for rejection in [
        Rejected::NotNewer,
        Rejected::AnchorUnknown,
        Rejected::StaleCheck,
        Rejected::ExpiryRequired,
        Rejected::CheckExhausted,
    ] {
        let _ = write!(dumps, "{rejection:?}");
    }
    let u128_max = u128::MAX.to_string();
    let u64_max = u64::MAX.to_string();
    assert!(!dumps.contains(&u128_max), "leaked {u128_max}");
    assert!(!dumps.contains(&u64_max), "leaked {u64_max}");
    assert!(!dumps.contains("0x"));
    let hex_max = "f".repeat(16);
    assert!(
        !dumps.to_ascii_lowercase().contains(&hex_max),
        "leaked hex {hex_max}"
    );
    let hex_max_upper = "F".repeat(16);
    assert!(
        !dumps.to_ascii_uppercase().contains(&hex_max_upper),
        "leaked hex {hex_max_upper}"
    );
}
