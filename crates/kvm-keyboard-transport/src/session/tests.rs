use kvm_keyboard_route::FakeClock;

use crate::codec::Challenge;

use super::simulation::{MemoryStream, ScriptedSecrets};
use super::*;

type Owner = KeyboardSessionV1<FakeClock, MemoryStream, ScriptedSecrets>;

#[path = "endpoint_tests.rs"]
mod endpoint_tests;

const SOURCE_FP: LeafFingerprint = [0x13; 32];
const RECEIVER_FP: LeafFingerprint = [0x27; 32];
const CONNECTION: u8 = 0x42;

struct Pair {
    source: Owner,
    receiver: Owner,
}

impl Pair {
    fn new() -> Self {
        Self::with_connection(CONNECTION)
    }

    fn with_connection(connection: u8) -> Self {
        let (source, receiver) = MemoryStream::pair();
        Self {
            source: owner(Role::Source, source, connection, 100),
            receiver: owner(Role::Receiver, receiver, connection, 900_000),
        }
    }

    fn offer(&mut self) {
        self.pump(2);
        assert!(matches!(
            self.receiver.phase,
            Phase::Admitting(Admission::Prepare(_))
        ));
    }

    fn open(&mut self) {
        self.offer();
        self.receiver.prepared(true, true);
        self.pump(8);
        assert!(open(&self.source));
        assert!(open(&self.receiver));
        assert_eq!(self.source.binding, self.receiver.binding);
    }

    fn pump(&mut self, turns: usize) {
        for _ in 0..turns {
            self.source.turn();
            self.receiver.turn();
        }
    }

    fn publish(&mut self, up: bool) -> bool {
        let event = publication(&self.source, up);
        self.source.publish(event)
    }

    fn effect(&mut self, inserted: bool) {
        let token = self.receiver.dispatch().unwrap();
        assert!(self.receiver.enter_effect(token));
        self.receiver.complete_effect(token, inserted);
    }

    fn barrier(&mut self) -> bool {
        self.receiver.close_barrier(self.receiver.epoch.unwrap())
    }

    fn detach(&mut self) {
        self.source.detached(self.source.epoch.unwrap());
    }
}

fn metadata(role: Role) -> (OptIn, FixtureMetadata) {
    let (local_leaf, expected_peer) = match role {
        Role::Source => (SOURCE_FP, RECEIVER_FP),
        Role::Receiver => (RECEIVER_FP, SOURCE_FP),
    };
    (
        OptIn {
            role,
            local_leaf,
            expected_peer,
            consent: true,
            eligible: true,
            armed_at: at(0),
        },
        FixtureMetadata {
            local_role: role,
            peer_role: role.peer(),
            local_leaf,
            peer_leaf: Some(expected_peer),
            alpn: Some(ALPN),
            tls13: true,
            chain_valid: true,
        },
    )
}

fn owner(role: Role, stream: MemoryStream, connection: u8, time: u64) -> Owner {
    let (opt_in, metadata) = metadata(role);
    let connection_seed = u128::from(connection ^ CONNECTION) << 32;
    let nonce = connection_seed + if role == Role::Source { 1 } else { 100 };
    Owner::new_scripted(
        FakeClock::new(time),
        stream,
        ScriptedSecrets::new(connection, nonce),
        opt_in,
        &metadata,
    )
    .unwrap()
}

const fn at(nanos: u64) -> Timestamp {
    Timestamp::from_nanos(nanos)
}

fn open(owner: &Owner) -> bool {
    matches!(owner.phase, Phase::Active(_))
        && owner
            .epoch
            .is_some_and(|epoch| owner.gate.is_current(epoch))
}

fn stream(owner: &Owner) -> &MemoryStream {
    owner.stream.as_ref().unwrap()
}

fn script(owner: &mut Owner) -> &mut MemoryStream {
    owner.stream.as_mut().unwrap()
}

fn close(owner: &Owner) -> &Closing {
    let Phase::Closing(close) = &owner.phase else {
        panic!("expected a closing session");
    };
    close
}

fn has_staged_terminal(owner: &Owner) -> bool {
    matches!(
        close(owner).side,
        ClosingSide::Source {
            exchange: TerminalExchange::Staged(_),
            ..
        }
    )
}

fn renewal(owner: &Owner) -> &Renewal {
    let Phase::Active(renewal) = &owner.phase else {
        panic!("expected an active session");
    };
    renewal
}

fn publication(owner: &Owner, up: bool) -> Published {
    let key = HidKey::from_usage(4).unwrap();
    Published::reserve_on(
        &owner.gate,
        owner.epoch.unwrap(),
        windows_from_hid(key).unwrap(),
        key,
        up,
        owner.clock.now(),
    )
    .unwrap()
}

fn inject(owner: &Owner, frame: FrameV1) {
    stream(owner).inject_frame(frame, owner.opt_in.role.peer());
}

fn wire_key(binding: Binding, seq: u64, transition: Transition) -> FrameV1 {
    FrameV1::Key(binding, seq, HidKey::from_usage(4).unwrap(), transition)
}

#[test]
fn fixture_metadata_rejects_wrong_full_pins_roles_alpn_and_consent() {
    for role in [Role::Source, Role::Receiver] {
        for variant in 0..10 {
            let (mut opt_in, mut metadata) = metadata(role);
            match variant {
                0 => metadata.peer_leaf.as_mut().unwrap()[31] ^= 1,
                1 => metadata.local_leaf[31] ^= 1,
                2 => metadata.peer_leaf = None,
                3 => metadata.local_role = role.peer(),
                4 => metadata.peer_role = role,
                5 => metadata.alpn = Some(b"software-kvm/1"),
                6 => metadata.alpn = None,
                7 => metadata.tls13 = false,
                8 => metadata.chain_valid = false,
                9 => opt_in.consent = false,
                _ => unreachable!(),
            }
            let (stream, _peer) = MemoryStream::pair();
            let result = Owner::new_scripted(
                FakeClock::new(0),
                stream,
                ScriptedSecrets::new(CONNECTION, 1),
                opt_in,
                &metadata,
            );
            assert!(matches!(result, Err(Fault::Admission)));
        }
    }
}

#[test]
fn fixture_exporter_uses_exact_role_ordered_context_and_label_sequence() {
    struct CheckExporter(usize);

    impl FixtureSecrets for CheckExporter {
        fn nonce(&mut self) -> Result<Nonce, ()> {
            unreachable!()
        }

        fn export(&mut self, label: &[u8], context: &[u8; 99]) -> Result<Proof, ()> {
            assert!(
                context[..]
                    == [&[1, 1, 2][..], &SOURCE_FP, &RECEIVER_FP, &[3; 16], &[4; 16]].concat(),
                "exporter context differs"
            );
            let (expected, value) = [
                (&b"EXPORTER-software-kvm-keyboard-v1-link"[..], 10),
                (&b"EXPORTER-software-kvm-keyboard-v1-ready"[..], 20),
                (&b"EXPORTER-software-kvm-keyboard-v1-start"[..], 30),
            ][self.0];
            assert!(label == expected, "exporter label differs");
            self.0 += 1;
            Ok([value; 32])
        }
    }

    let offer = Offer {
        source: SOURCE_FP,
        receiver: RECEIVER_FP,
        route: [3; 16],
    };
    let mut exporter = CheckExporter(0);
    let proof = Proofs::derive(&mut exporter, offer, [4; 16]).unwrap();
    assert_eq!(exporter.0, 3);
    assert_eq!(
        proof.binding.wire,
        Binding {
            route: [3; 16],
            link: [10; 32]
        }
    );
    assert!(proof.ready == [20; 32], "ready proof differs");
    assert!(proof.start == [30; 32], "start proof differs");
    assert!(
        format!("{:?}", proof.binding) == "SessionBinding([REDACTED])",
        "session binding redaction changed"
    );
}

#[test]
fn fixture_exporter_errors_swapped_proofs_and_connection_mismatch_fail_admission() {
    for variant in 0..4 {
        let mut pair = Pair::new();
        match variant {
            0 => pair.source.secrets.fail_export = true,
            1 => pair.receiver.secrets.fail_export = true,
            2 => pair.receiver.secrets.swap_proofs = true,
            3 => pair.receiver.secrets = ScriptedSecrets::new(CONNECTION + 1, 100),
            _ => unreachable!(),
        }
        pair.offer();
        pair.receiver.prepared(true, true);
        pair.pump(8);
        assert!(
            matches!(pair.source.fault, Some(Fault::Export | Fault::Binding))
                || pair.receiver.fault == Some(Fault::Export)
        );
        assert!(pair.source.epoch.is_none() && pair.receiver.epoch.is_none());
    }
}

#[test]
fn fragmented_negotiation_activates_receiver_on_start_and_source_on_its_flush() {
    let mut pair = Pair::new();
    script(&mut pair.source).write_limit = 7;
    script(&mut pair.receiver).write_limit = 3;
    pair.pump(40);
    assert!(matches!(
        pair.receiver.phase,
        Phase::Admitting(Admission::Prepare(_))
    ));
    pair.receiver.prepared(true, true);
    assert!(!open(&pair.receiver));
    pair.receiver.clock.advance(2 * LEASE);
    script(&mut pair.source).flush = Poll::Pending;
    pair.pump(60);
    assert!(open(&pair.receiver));
    assert!(matches!(
        pair.source.phase,
        Phase::Admitting(Admission::StartFlush)
    ));
    assert!(pair.source.epoch.is_none());
    assert_eq!(
        renewal(&pair.receiver).lease(),
        deadline(pair.receiver.clock.now(), LEASE).unwrap()
    );
    pair.source.clock.advance(NS_PER_MS);
    script(&mut pair.source).flush = Poll::Ready(Ok(()));
    pair.pump(2);
    assert!(open(&pair.source));
    assert_eq!(
        renewal(&pair.source).lease(),
        deadline(pair.source.clock.now(), LEASE).unwrap()
    );
}

#[test]
fn admission_expiry_and_stop_cannot_be_reopened_by_late_preparation_or_start_flush() {
    let (source, _peer) = MemoryStream::pair();
    let (opt_in, metadata) = metadata(Role::Source);
    assert!(matches!(
        Owner::new_scripted(
            FakeClock::new(ADMISSION_BUDGET),
            source,
            ScriptedSecrets::new(CONNECTION, 1),
            opt_in,
            &metadata
        ),
        Err(Fault::Admission)
    ));

    for stop in [false, true] {
        let mut pair = Pair::new();
        pair.offer();
        if stop {
            pair.receiver.stop(false);
        } else {
            pair.receiver.clock.set(ADMISSION_BUDGET);
        }
        pair.receiver.prepared(true, true);
        assert!(matches!(pair.receiver.phase, Phase::Ended));
        assert!(pair.receiver.epoch.is_none());

        let mut pair = Pair::new();
        pair.offer();
        pair.receiver.prepared(true, true);
        script(&mut pair.source).flush = Poll::Pending;
        pair.pump(8);
        assert!(open(&pair.receiver));
        if stop {
            pair.source.stop(false);
        } else {
            pair.source.clock.set(ADMISSION_BUDGET);
        }
        pair.source.turn();
        assert!(matches!(pair.source.phase, Phase::Ended));
        assert!(pair.source.epoch.is_none());
    }
}

#[test]
fn receiver_rejects_early_key_wrong_offer_stale_start_and_missing_preparation() {
    for variant in 0..5 {
        let mut pair = Pair::new();
        if variant == 0 {
            let frame = FrameV1::Offer(Offer {
                source: RECEIVER_FP,
                receiver: SOURCE_FP,
                route: [5; 16],
            });
            inject(&pair.receiver, frame);
        } else {
            pair.offer();
            if variant == 1 || variant == 2 {
                pair.receiver.prepared(variant != 1, variant != 2);
            } else {
                pair.receiver.prepared(true, true);
                pair.receiver.turn();
                let binding = pair.receiver.wire().unwrap();
                let frame = if variant == 3 {
                    wire_key(binding, 1, Transition::Down)
                } else {
                    FrameV1::Start(
                        Binding {
                            link: [0x55; 32],
                            ..binding
                        },
                        [0x17; 32],
                    )
                };
                inject(&pair.receiver, frame);
            }
        }
        pair.receiver.turn();
        assert!(matches!(pair.receiver.phase, Phase::Ended));
        assert!(pair.receiver.epoch.is_none());
        assert_eq!(pair.receiver.input.len(), 0);
    }
}

#[test]
fn source_rejects_stale_ready_route_and_receiver_rejects_ready_proof_as_start() {
    let mut pair = Pair::new();
    pair.offer();
    inject(
        &pair.source,
        FrameV1::Ready([0x99; 16], [0x77; 16], [0x44; 32]),
    );
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::Binding));
    assert!(pair.source.epoch.is_none());

    let mut pair = Pair::new();
    pair.offer();
    let Phase::Admitting(Admission::Prepare(offer)) = pair.receiver.phase else {
        unreachable!()
    };
    pair.receiver.prepared(true, true);
    pair.receiver.turn();
    let proofs = Proofs::derive(
        &mut ScriptedSecrets::new(CONNECTION, 100),
        offer,
        100_u128.to_be_bytes(),
    )
    .unwrap();
    inject(
        &pair.receiver,
        FrameV1::Start(proofs.binding.wire, proofs.ready),
    );
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Binding));
    assert!(pair.receiver.epoch.is_none());
}

#[test]
fn down_up_and_repeats_follow_serialized_effect_order_and_keep_reservations() {
    let mut pair = Pair::new();
    pair.open();
    for up in [false, false, true] {
        assert!(pair.publish(up));
    }
    pair.pump(8);
    assert_eq!(pair.source.last_flushed, 3);
    assert_eq!(pair.receiver.input.len(), 3);
    let epoch = pair.receiver.epoch.unwrap();
    assert!(!pair.receiver.gate.is_drained(epoch));
    let token = pair.receiver.dispatch().unwrap();
    assert!(pair.receiver.enter_effect(token));
    assert!(pair.receiver.dispatch().is_none());
    assert!(!pair.receiver.gate.is_drained(epoch));
    pair.receiver.complete_effect(token, true);
    assert_eq!(pair.receiver.scripted().effects.held_count(), 1);
    pair.effect(true);
    assert_eq!(
        pair.receiver.scripted().effects.held_count(),
        1,
        "repeat must not add another held entry"
    );
    pair.effect(true);
    assert_eq!(pair.receiver.gate.snapshot().in_flight, 0);
    pair.source.stop(false);
    pair.pump(4);
    assert!(pair.barrier());
    assert!(pair.receiver.begin_release().is_none());
    pair.detach();
    pair.pump(4);
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(close.terminal().unwrap().last_inserted(), 3);
    assert!(close.cleanup_confirmed());
}

#[test]
fn unowned_up_faults_at_effect_entry_and_a_local_flush_claims_no_insertion() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(true));
    pair.pump(4);
    assert_eq!(pair.source.last_flushed, 1);
    assert_eq!(pair.receiver.input.len(), 1);
    let token = pair.receiver.dispatch().unwrap();
    assert!(!pair.receiver.enter_effect(token));
    assert_eq!(pair.receiver.fault, Some(Fault::Effect));
    assert!(pair.barrier());
    pair.pump(8);
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(close.terminal().unwrap().last_inserted(), 0);
    assert!(close.safety_latched() && close.cleanup_confirmed());
}

#[test]
fn malformed_oversize_header_and_truncated_eof_revoke_without_an_effect() {
    for bytes in [
        &[4, 1, 1, 4, 1, 0][..],
        &[0, 59, 1, 4, 1][..],
        &[0, 59, 1, 4, 1, 0, 5][..],
    ] {
        let mut pair = Pair::new();
        pair.open();
        stream(&pair.receiver).inject(bytes);
        stream(&pair.receiver).peer_half_closes();
        pair.receiver.turn();
        assert_eq!(pair.receiver.fault, Some(Fault::Decode));
        assert!(pair.receiver.stream.is_none());
        assert!(!open(&pair.receiver));
        assert!(pair.receiver.dispatch().is_none());
    }
}

#[test]
fn partial_frame_budget_starts_at_first_byte_and_expires_at_equality() {
    let mut pair = Pair::new();
    pair.open();
    let encoded = wire_key(pair.receiver.wire().unwrap(), 1, Transition::Down).encode(Role::Source);
    let bytes = encoded.bytes();
    stream(&pair.receiver).inject(&bytes[..1]);
    pair.receiver.turn();
    pair.receiver.clock.advance(FRAME_BUDGET - 1);
    stream(&pair.receiver).inject(&bytes[1..6]);
    pair.receiver.turn();
    assert!(open(&pair.receiver));
    pair.receiver.clock.advance(1);
    stream(&pair.receiver).inject(&bytes[6..]);
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::PartialFrame));
    assert_eq!(pair.receiver.last_wire, 0);
    assert!(pair.receiver.dispatch().is_none());
}

#[test]
fn sequence_gaps_duplicates_wrong_role_binding_and_overflow_abort_the_stream() {
    for variant in 0..6 {
        let mut pair = Pair::new();
        pair.open();
        let binding = pair.receiver.wire().unwrap();
        let frame = match variant {
            0 => wire_key(binding, 2, Transition::Down),
            1 => {
                inject(&pair.receiver, wire_key(binding, 1, Transition::Down));
                wire_key(binding, 1, Transition::Up)
            }
            2 => wire_key(
                Binding {
                    route: [0x42; 16],
                    ..binding
                },
                1,
                Transition::Down,
            ),
            3 => {
                pair.receiver.last_wire = u64::MAX - 1;
                inject(
                    &pair.receiver,
                    wire_key(binding, u64::MAX, Transition::Down),
                );
                wire_key(binding, 1, Transition::Up)
            }
            4 => {
                stream(&pair.receiver).inject(&[0, 59, 1, 4, 2, 0]);
                wire_key(binding, 1, Transition::Down)
            }
            5 => FrameV1::Start(binding, [11; 32]),
            _ => unreachable!(),
        };
        inject(&pair.receiver, frame);
        pair.receiver.turn();
        assert_eq!(
            pair.receiver.fault,
            Some(match variant {
                0 | 1 | 3 => Fault::Sequence,
                2 => Fault::Binding,
                4 => Fault::Decode,
                _ => Fault::Phase,
            })
        );
        assert!(!open(&pair.receiver));
        assert!(pair.receiver.stream.is_none());
        assert_eq!(pair.receiver.input.len(), 0);
    }

    let mut pair = Pair::new();
    pair.open();
    pair.source.last_flushed = u64::MAX;
    assert!(pair.publish(false));
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::Sequence));
    assert!(pair.source.stream.is_none());
}

#[test]
fn source_saturation_discards_queued_publications_and_receiver_counts_refused_wire_key() {
    let mut pair = Pair::new();
    pair.open();
    for _ in 0..KEY_SLOTS {
        assert!(pair.publish(false));
    }
    assert!(!pair.publish(false));
    assert_eq!(pair.source.fault, Some(Fault::Queue));
    assert_eq!(pair.source.scripted().publications.len(), 0);
    assert!(pair.source.gate.is_drained(pair.source.epoch.unwrap()));

    let mut pair = Pair::new();
    pair.open();
    for _ in 0..=KEY_SLOTS {
        assert!(pair.publish(false));
        pair.source.turn();
        pair.source.turn();
        pair.receiver.turn();
    }
    assert_eq!(pair.receiver.input.len(), 0);
    assert_eq!(pair.receiver.fault, Some(Fault::Queue));
    assert_eq!(pair.receiver.last_wire, 65);
    assert_eq!(pair.source.last_flushed, 65);
    assert!(pair.receiver.gate.is_drained(pair.receiver.epoch.unwrap()));
    pair.pump(5);
    assert!(close(&pair.receiver).peer_stop);
    assert!(pair.barrier());
    pair.pump(5);
    assert_eq!(
        pair.source
            .simulated_close()
            .unwrap()
            .terminal()
            .unwrap()
            .last_inserted(),
        0
    );
}

#[test]
fn reader_yields_after_eight_coalesced_frames_and_control_slots_keep_stop_priority() {
    let mut pair = Pair::new();
    pair.open();
    let binding = pair.receiver.wire().unwrap();
    for seq in 1..=9 {
        inject(&pair.receiver, wire_key(binding, seq, Transition::Down));
    }
    pair.receiver.turn();
    assert_eq!(pair.receiver.last_wire, 8);
    assert_eq!(stream(&pair.receiver).incoming_len(), 65);
    pair.receiver.turn();
    assert_eq!(pair.receiver.last_wire, 9);

    let challenge = FrameV1::Challenge(
        binding,
        Challenge {
            seq: 1,
            nonce: [1; 16],
        },
    );
    let reply = FrameV1::Reply(
        binding,
        Challenge {
            seq: 2,
            nonce: [2; 16],
        },
    );
    let stop = FrameV1::ReceiverStop(binding, false);
    let terminal = FrameV1::Terminal(binding, 0, false, false);
    let mut controls = Controls::new();
    for _ in 0..io::ORDINARY_SLOTS - 1 {
        assert_eq!(controls.push(challenge), Ok(()));
    }
    assert_eq!(controls.push(reply), Ok(()));
    assert_eq!(controls.push(challenge), Err(Fault::Queue));
    assert_eq!(controls.push(stop), Ok(()));
    assert_eq!(controls.push(terminal), Ok(()));
    assert_eq!(controls.push(stop), Err(Fault::Queue));
    assert_eq!(controls.pop(), Some(stop));
    assert_eq!(controls.pop(), Some(terminal));
    assert_eq!(controls.pop(), Some(reply));
    assert_eq!(controls.pop(), Some(challenge));

    // Exercise priority between complete writes through the owner.
    assert!(pair.publish(false));
    pair.source.turn();
    let challenge = Challenge {
        seq: 1,
        nonce: [0x57; 16],
    };
    inject(&pair.source, FrameV1::Challenge(binding, challenge));
    assert!(pair.publish(false));
    pair.source.turn();
    assert_eq!(pair.source.last_flushed, 1);
    pair.source.turn();
    assert_eq!(
        pair.source.writer.as_ref().unwrap().frame,
        FrameV1::Reply(binding, challenge)
    );
    assert_eq!(pair.source.scripted().publications.len(), 1);
}

#[test]
fn stop_cancels_only_unpolled_selection_without_dropping_the_stream() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.source.select_write().unwrap();
    assert!(!pair.source.writer.as_ref().unwrap().polled);
    pair.source.stop(false);
    assert!(pair.source.stream.is_some());
    assert!(pair.source.gate.is_drained(pair.source.epoch.unwrap()));
    pair.pump(5);
    assert!(close(&pair.receiver).peer_stop);
    assert_eq!(pair.receiver.last_wire, 0);
}

#[test]
fn stop_drops_both_halves_after_pending_partial_or_unflushed_key_without_retry() {
    for variant in 0..4 {
        let mut pair = Pair::new();
        pair.open();
        assert!(pair.publish(false));
        assert!(pair.publish(false));
        match variant {
            0 => script(&mut pair.source).write_pending = true,
            1 => {
                script(&mut pair.source).write_pending = true;
                script(&mut pair.source).hidden_write = 3;
            }
            2 => script(&mut pair.source).write_limit = 5,
            3 => script(&mut pair.source).flush = Poll::Pending,
            _ => unreachable!(),
        }
        pair.source.turn();
        pair.source.turn();
        assert!(!pair.source.gate.is_drained(pair.source.epoch.unwrap()));
        let before = stream(&pair.receiver).incoming_len();
        assert_eq!(before, [0, 3, 10, 65][variant]);
        pair.source.stop(true);
        assert!(pair.source.stream.is_none());
        assert_eq!(pair.source.last_flushed, 0);
        assert_eq!(pair.source.scripted().publications.len(), 0);
        assert!(pair.source.gate.is_drained(pair.source.epoch.unwrap()));
        assert_eq!(stream(&pair.receiver).incoming_len(), before);
        pair.receiver.turn();
        assert!(pair.receiver.stream.is_none());
        assert!(pair.receiver.dispatch().is_none());
    }
}

#[test]
fn blocked_writer_does_not_delay_peer_loss_or_its_exact_write_deadline() {
    for variant in 0..4 {
        let mut pair = Pair::new();
        pair.open();
        assert!(pair.publish(false));
        script(&mut pair.source).flush = Poll::Pending;
        pair.source.turn();
        pair.source.turn();
        match variant {
            0 => stream(&pair.source).peer_half_closes(),
            1 => script(&mut pair.source).read_override = Some(Poll::Ready(Err(()))),
            2 => pair.source.clock.advance(FRAME_BUDGET),
            3 => script(&mut pair.source).flush = Poll::Ready(Err(())),
            _ => unreachable!(),
        }
        pair.source.turn();
        assert_eq!(
            pair.source.fault,
            Some(if variant == 2 {
                Fault::WriteDeadline
            } else {
                Fault::Io
            })
        );
        assert!(pair.source.stream.is_none());
        assert!(pair.source.gate.is_drained(pair.source.epoch.unwrap()));
        assert_eq!(pair.source.last_flushed, 0);
    }
}

#[test]
fn source_and_receiver_queue_age_is_local_and_expires_at_equality() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.source.clock.advance(KEY_AGE);
    pair.source.turn(); // The now-due challenge has priority.
    pair.source.turn();
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::KeyAge));
    assert_eq!(pair.source.last_flushed, 0);

    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.pump(4);
    pair.receiver.clock.advance(KEY_AGE);
    assert!(pair.receiver.dispatch().is_none());
    assert_eq!(pair.receiver.fault, Some(Fault::KeyAge));
}

#[test]
fn only_matching_reply_renews_from_issue_time_and_skipped_ticks_do_not_burst() {
    let mut pair = Pair::new();
    pair.open();
    let active_at = pair.source.clock.now();
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    pair.source.turn();
    pair.source.turn();
    let first = renewal(&pair.source).pending().unwrap();
    assert_eq!(first.seq, 1);
    assert!(first.nonce != [0; 16], "challenge nonce must be nonzero");
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    pair.source.turn(); // Skip the tick while challenge 1 awaits a reply.
    assert_eq!(renewal(&pair.source).pending(), Some(first));
    let binding = pair.source.wire().unwrap();
    pair.source.clock.advance(1);
    inject(&pair.source, FrameV1::Reply(binding, first));
    pair.source.turn();
    assert_eq!(
        renewal(&pair.source).lease(),
        deadline(active_at, CHALLENGE_INTERVAL + LEASE).unwrap()
    );
    assert_eq!(renewal(&pair.source).pending(), None);
    pair.source.clock.advance(CHALLENGE_INTERVAL - 1);
    pair.source.turn();
    let second = renewal(&pair.source).pending().unwrap();
    assert_eq!(second.seq, 2);
    assert!(second.nonce != first.nonce, "challenge nonce must change");
}

#[test]
fn queued_unsent_challenge_cannot_be_renewed_by_an_injected_reply() {
    let mut pair = Pair::new();
    pair.open();
    pair.source.clock.advance(CHALLENGE_INTERVAL / 2);
    assert!(pair.publish(false));
    script(&mut pair.source).write_pending = true;
    pair.source.turn();
    pair.source.clock.advance(CHALLENGE_INTERVAL / 2);
    pair.source.turn();
    assert!(matches!(
        pair.source.writer.as_ref().unwrap().frame,
        FrameV1::Key(..)
    ));
    let queued = renewal(&pair.source).pending().unwrap();
    inject(
        &pair.source,
        FrameV1::Reply(pair.source.wire().unwrap(), queued),
    );
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::Reply));
    assert!(!open(&pair.source));
}

#[test]
fn reply_crossing_challenge_flush_is_staged_until_flush_success() {
    let mut pair = Pair::new();
    pair.open();
    let original_lease = renewal(&pair.source).lease();
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    script(&mut pair.source).flush = Poll::Pending;
    pair.source.turn();
    pair.receiver.turn();
    pair.source.turn();
    assert_eq!(renewal(&pair.source).lease(), original_lease);
    assert!(renewal(&pair.source).pending().is_some());
    script(&mut pair.source).flush = Poll::Ready(Ok(()));
    pair.source.turn();
    assert!(renewal(&pair.source).lease() > original_lease);
    assert_eq!(renewal(&pair.source).pending(), None);
}

#[test]
fn safety_upgrade_reencodes_unpolled_terminal_and_aborts_polled_terminal() {
    for progress in [None, Some(0), Some(3)] {
        let mut pair = Pair::new();
        pair.open();
        pair.source.stop(false);
        pair.pump(4);
        assert!(pair.barrier());
        if let Some(bytes) = progress {
            script(&mut pair.receiver).write_pending = true;
            script(&mut pair.receiver).hidden_write = bytes;
            pair.receiver.turn();
        } else {
            pair.receiver.schedule().unwrap();
        }
        assert!(matches!(
            pair.receiver.writer.as_ref().unwrap().frame,
            FrameV1::Terminal(..)
        ));
        let selected_deadline = pair.receiver.writer.as_ref().unwrap().deadline;
        pair.receiver.clock.advance(1);
        pair.receiver.stop(true);
        if progress.is_some() {
            assert!(pair.receiver.stream.is_none());
        } else {
            assert_eq!(
                pair.receiver.writer.as_ref().unwrap().deadline,
                selected_deadline
            );
        }
        pair.detach();
        pair.pump(6);
        let close = pair.source.simulated_close().unwrap();
        if progress.is_none() {
            assert!(close.cleanup_confirmed());
            assert!(close.safety_latched());
        } else {
            assert!(!close.cleanup_confirmed());
        }
    }
}

#[test]
fn unsolicited_wrong_counter_wrong_nonce_duplicate_and_exact_deadline_reply_do_not_renew() {
    for variant in 0..5 {
        let mut pair = Pair::new();
        pair.open();
        let binding = pair.source.wire().unwrap();
        let mut reply = Challenge {
            seq: 1,
            nonce: [1; 16],
        };
        if variant != 0 {
            pair.source.clock.advance(CHALLENGE_INTERVAL);
            pair.source.turn();
            pair.source.turn();
            reply = renewal(&pair.source).pending().unwrap();
        }
        match variant {
            1 => reply.seq += 1,
            2 => reply.nonce[0] ^= 1,
            3 => inject(&pair.source, FrameV1::Reply(binding, reply)),
            4 => pair.source.clock.advance(REPLY_BUDGET),
            _ => {}
        }
        inject(&pair.source, FrameV1::Reply(binding, reply));
        pair.source.turn();
        assert_eq!(
            pair.source.fault,
            Some(if variant == 4 {
                Fault::Lease
            } else {
                Fault::Reply
            })
        );
        assert!(!open(&pair.source));
    }
}

#[test]
fn blackhole_in_either_direction_expires_despite_key_traffic() {
    for blackhole_source in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        if blackhole_source {
            script(&mut pair.source).read_override = Some(Poll::Pending);
        } else {
            script(&mut pair.receiver).read_override = Some(Poll::Pending);
        }
        pair.source.clock.advance(CHALLENGE_INTERVAL);
        pair.receiver.clock.advance(CHALLENGE_INTERVAL);
        assert!(pair.publish(false));
        pair.pump(8);
        assert_eq!(pair.source.last_flushed, 1);

        pair.source.clock.advance(CHALLENGE_INTERVAL);
        pair.receiver.clock.advance(CHALLENGE_INTERVAL);
        assert!(pair.publish(false));
        pair.pump(8);
        assert_eq!(pair.source.last_flushed, 2);

        pair.source.clock.advance(CHALLENGE_INTERVAL);
        pair.receiver.clock.advance(CHALLENGE_INTERVAL);
        pair.pump(8);
        assert_eq!(pair.source.fault, Some(Fault::Lease));
        assert_eq!(pair.receiver.fault, Some(Fault::Lease));
        assert!(!open(&pair.source) && !open(&pair.receiver));
    }
}

#[test]
fn crossed_challenge_after_stop_or_expiry_gets_no_reply() {
    for stopped in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        let binding = pair.source.wire().unwrap();
        let stop_bytes = FrameV1::SourceStop(binding, 0, false)
            .encode(Role::Source)
            .bytes()
            .len();
        if stopped {
            pair.source.stop(false);
        } else {
            pair.source.clock.advance(LEASE);
        }
        inject(
            &pair.source,
            FrameV1::Challenge(
                binding,
                Challenge {
                    seq: 1,
                    nonce: [5; 16],
                },
            ),
        );
        for _ in 0..4 {
            pair.source.turn();
        }
        assert_eq!(stream(&pair.receiver).incoming_len(), stop_bytes);
        assert!(!open(&pair.source));
    }
}

#[test]
fn peer_challenge_sequence_and_unflushed_reply_limit_are_enforced() {
    for second in [1, 2] {
        let mut pair = Pair::new();
        pair.open();
        let wire = pair.source.wire().unwrap();
        inject(
            &pair.source,
            FrameV1::Challenge(
                wire,
                Challenge {
                    seq: 1,
                    nonce: [6; 16],
                },
            ),
        );
        script(&mut pair.source).flush = Poll::Pending;
        pair.source.turn();
        pair.source.turn();
        inject(
            &pair.source,
            FrameV1::Challenge(
                wire,
                Challenge {
                    seq: second,
                    nonce: [7; 16],
                },
            ),
        );
        pair.source.turn();
        assert_eq!(
            pair.source.fault,
            Some(if second == 1 {
                Fault::Sequence
            } else {
                Fault::Reply
            })
        );
        assert!(pair.source.stream.is_none());
    }

    let mut pair = Pair::new();
    pair.open();
    let Phase::Active(renewal) = &mut pair.source.phase else {
        unreachable!()
    };
    renewal.set_last_local(u64::MAX);
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::Sequence));
}

#[test]
fn effect_entry_at_frozen_cutoff_faults_even_after_lease_renewal() {
    let mut pair = Pair::new();
    pair.open();
    let initial = pair.receiver.clock.now().as_nanos();
    let binding = pair.receiver.wire().unwrap();
    pair.receiver.clock.set(initial + CHALLENGE_INTERVAL);
    pair.receiver.turn();
    pair.receiver.turn();
    let pending = renewal(&pair.receiver).pending().unwrap();

    pair.receiver.clock.set(initial + 600 * NS_PER_MS);
    inject(&pair.receiver, wire_key(binding, 1, Transition::Down));
    pair.receiver.turn();
    let token = pair.receiver.dispatch().unwrap();

    pair.receiver.clock.set(initial + 700 * NS_PER_MS);
    inject(&pair.receiver, FrameV1::Reply(binding, pending));
    pair.receiver.turn();
    assert!(open(&pair.receiver));
    assert_eq!(
        renewal(&pair.receiver).lease(),
        at(initial + 1_250 * NS_PER_MS)
    );

    pair.receiver.clock.set(initial + 750 * NS_PER_MS);
    assert!(!pair.receiver.enter_effect(token));
    assert_eq!(pair.receiver.fault, Some(Fault::Effect));
    assert!(pair.barrier());
    assert_eq!(pair.receiver.scripted().effects.terminal(), Some((0, true)));
}

#[test]
fn absolute_cap_closes_even_with_every_bidirectional_challenge_answered() {
    let mut pair = Pair::new();
    pair.open();
    for _ in 1..ACTIVE_CAP / CHALLENGE_INTERVAL {
        pair.source.clock.advance(CHALLENGE_INTERVAL);
        pair.receiver.clock.advance(CHALLENGE_INTERVAL);
        pair.pump(8);
        assert!(open(&pair.source) && open(&pair.receiver));
        assert!(renewal(&pair.source).pending().is_none());
        assert!(renewal(&pair.receiver).pending().is_none());
    }
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    pair.receiver.clock.advance(CHALLENGE_INTERVAL);
    pair.pump(8);
    assert_eq!(pair.source.fault, Some(Fault::Lease));
    assert_eq!(pair.receiver.fault, Some(Fault::Lease));
    assert!(!open(&pair.source) && !open(&pair.receiver));
}

#[test]
fn regression_or_overflow_revokes_and_time_cannot_certify_cleanup() {
    let mut pair = Pair::new();
    pair.open();
    pair.receiver.stop(false);
    assert!(pair.barrier());
    assert_eq!(pair.receiver.scripted().effects.terminal(), Some((0, true)));
    pair.receiver.clock.set(0);
    pair.receiver.turn();
    assert_eq!(pair.receiver.fault, Some(Fault::Clock));
    assert_eq!(
        pair.receiver.scripted().effects.terminal(),
        Some((0, false))
    );
    assert!(pair.receiver.stream.is_none());

    let mut pair = Pair::new();
    pair.open();
    pair.source.clock.set(u64::MAX);
    pair.source.turn();
    assert!(matches!(&pair.source.phase, Phase::Closing(close) if close.expired && close.safety));
    assert!(!pair.source.time_trusted);
    assert!(pair.source.stream.is_none());
    assert!(!open(&pair.source));

    let (source, _peer) = MemoryStream::pair();
    let (mut opt_in, metadata) = metadata(Role::Source);
    opt_in.armed_at = at(u64::MAX - 1);
    assert!(matches!(
        Owner::new_scripted(
            FakeClock::new(u64::MAX - 1),
            source,
            ScriptedSecrets::new(CONNECTION, 1),
            opt_in,
            &metadata
        ),
        Err(Fault::Clock)
    ));
}

#[test]
fn failed_submission_keeps_held_down_and_reports_smaller_clean_prefix_after_retry() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    assert!(pair.publish(true));
    pair.pump(8);
    pair.effect(true);
    pair.effect(false);
    assert_eq!(pair.receiver.fault, Some(Fault::Effect));
    assert!(pair.barrier());
    let first = pair.receiver.begin_release().unwrap();
    assert!(pair.receiver.complete_release(first, false));
    let second = pair.receiver.begin_release().unwrap();
    assert!(!pair.receiver.complete_release(first, true));
    assert!(pair.receiver.complete_release(second, true));
    assert!(pair.receiver.begin_release().is_none());
    pair.pump(8);
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(pair.source.last_flushed, 2);
    assert_eq!(close.terminal().unwrap().last_inserted(), 1);
    assert!(close.cleanup_confirmed());
    assert!(close.terminal().unwrap().safety_latched());
}

#[test]
fn receiver_stop_discards_crossed_keys_and_simultaneous_stop_preserves_safety() {
    for simultaneous in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        assert!(pair.publish(false));
        pair.source.turn();
        pair.source.turn();
        pair.receiver.stop(false);
        if simultaneous {
            pair.source.stop(true);
        }
        assert!(pair.barrier());
        pair.pump(8);
        pair.detach();
        let close = pair.source.simulated_close().unwrap();
        assert_eq!(pair.receiver.last_wire, 1);
        assert_eq!(close.terminal().unwrap().last_inserted(), 0);
        assert_eq!(close.safety_latched(), simultaneous);
        assert!(close.cleanup_confirmed());
    }
}

#[test]
fn out_of_band_receiver_stop_waits_for_raced_effect_before_release_and_barrier() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.pump(4);
    let token = pair.receiver.dispatch().unwrap();
    assert!(pair.receiver.enter_effect(token));
    pair.receiver.stop(true);
    assert!(!open(&pair.receiver));
    assert!(!pair.barrier());
    assert!(pair.receiver.begin_release().is_none());
    pair.pump(5);
    assert!(!open(&pair.source));
    pair.receiver.complete_effect(token, true);
    assert!(pair.barrier());
    let release = pair.receiver.begin_release().unwrap();
    assert!(pair.receiver.complete_release(release, true));
    pair.pump(5);
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(close.terminal().unwrap().last_inserted(), 1);
    assert!(close.cleanup_confirmed() && close.safety_latched());
}

#[test]
fn cleanup_budget_equality_fences_blocked_release_and_late_success_stays_uncertain() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.pump(4);
    pair.effect(true);
    pair.receiver.stop(true);
    assert!(pair.barrier());
    let release = pair.receiver.begin_release().unwrap();
    pair.pump(5);
    pair.receiver.clock.advance(CLEANUP_BUDGET);
    assert!(!pair.receiver.complete_release(release, true));
    assert!(pair.receiver.begin_release().is_none());
    pair.pump(5);
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(close.terminal().unwrap().last_inserted(), 1);
    assert!(!close.terminal().unwrap().cleanup_confirmed());
    assert!(!close.cleanup_confirmed() && close.safety_latched());
}

#[test]
fn cleanup_retry_exhaustion_remembers_unconfirmed_held_down() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.pump(4);
    pair.effect(false); // The failed Down may still have taken effect.
    assert!(pair.barrier());
    for _ in 0..3 {
        let release = pair.receiver.begin_release().unwrap();
        assert!(pair.receiver.complete_release(release, false));
    }
    assert!(pair.receiver.begin_release().is_none());
    pair.pump(8);
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert_eq!(close.terminal().unwrap().last_inserted(), 0);
    assert!(!close.cleanup_confirmed());
}

#[test]
fn blocked_or_lost_worker_at_cleanup_deadline_leaves_no_watermark_or_terminal() {
    for blocked in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        assert!(pair.publish(false));
        pair.pump(4);
        let token = pair.receiver.dispatch().unwrap();
        assert!(pair.receiver.enter_effect(token));
        pair.receiver.stop(true);
        pair.pump(5);
        pair.receiver.clock.advance(CLEANUP_BUDGET);
        pair.receiver.turn();
        assert!(pair.receiver.stream.is_none());
        if blocked {
            pair.receiver.complete_effect(token, true);
            assert!(!pair.barrier());
        }
        assert!(pair.receiver.scripted().effects.terminal().is_none());
        pair.pump(4);
        pair.detach();
        assert!(pair.source.simulated_close().unwrap().terminal().is_none());
    }
}

#[test]
fn terminal_while_source_stop_flush_is_pending_is_conditional_on_flush() {
    for variant in 0..4 {
        let mut pair = Pair::new();
        pair.open();
        pair.source.stop(false);
        script(&mut pair.source).flush = Poll::Pending;
        pair.source.turn();
        pair.receiver.turn();
        assert!(pair.barrier());
        script(&mut pair.receiver).flush = Poll::Pending;
        pair.receiver.turn();
        pair.source.turn();
        assert!(has_staged_terminal(&pair.source));
        assert!(pair.source.simulated_close().unwrap().terminal().is_none());

        match variant {
            0 => script(&mut pair.source).flush = Poll::Ready(Ok(())),
            1 => script(&mut pair.source).flush = Poll::Ready(Err(())),
            2 => pair.source.clock.advance(FRAME_BUDGET),
            3 => stream(&pair.source).peer_half_closes(),
            _ => unreachable!(),
        }
        pair.source.turn();
        assert!(!has_staged_terminal(&pair.source));
        assert_eq!(
            pair.source.simulated_close().unwrap().terminal().is_some(),
            variant == 0
        );
    }
}

#[test]
fn safety_terminal_does_not_cancel_the_source_stop_flush_it_depends_on() {
    let mut pair = Pair::new();
    pair.open();
    pair.source.stop(false);
    script(&mut pair.source).flush = Poll::Pending;
    pair.source.turn();
    pair.receiver.turn();
    pair.receiver.stop(true);
    assert!(pair.barrier());
    pair.receiver.turn();
    pair.source.turn();
    assert!(has_staged_terminal(&pair.source));
    assert!(pair.source.stream.is_some());
    script(&mut pair.source).flush = Poll::Ready(Ok(()));
    pair.source.turn();
    pair.detach();
    let close = pair.source.simulated_close().unwrap();
    assert!(close.cleanup_confirmed());
    assert!(close.safety_latched());
}

#[test]
fn complete_terminal_is_a_cutoff_snapshot_even_if_its_sender_later_aborts() {
    for hidden in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        pair.source.stop(false);
        pair.pump(4);
        assert!(pair.barrier());
        if hidden {
            script(&mut pair.receiver).write_pending = true;
            script(&mut pair.receiver).hidden_write = 64;
        } else {
            script(&mut pair.receiver).flush = Poll::Pending;
        }
        pair.receiver.turn();
        pair.receiver.stop(true);
        assert!(matches!(&pair.receiver.phase, Phase::Closing(close) if close.safety));
        pair.detach();
        pair.pump(4);
        let close = pair.source.simulated_close().unwrap();
        assert!(close.cleanup_confirmed());
        assert!(
            !close.terminal().unwrap().safety_latched(),
            "the wire snapshot predates the later receiver reason"
        );
    }
}

#[test]
fn fully_hidden_challenge_progress_is_conservatively_not_renewable() {
    let mut pair = Pair::new();
    pair.open();
    pair.source.clock.advance(CHALLENGE_INTERVAL);
    script(&mut pair.source).write_pending = true;
    script(&mut pair.source).hidden_write = 78;
    pair.source.turn();
    pair.receiver.turn();
    pair.source.turn();
    assert_eq!(pair.source.fault, Some(Fault::Reply));
    assert!(!open(&pair.source));
}

#[test]
fn wrong_binding_out_of_range_early_duplicate_and_late_terminal_cannot_replace_evidence() {
    for variant in 0..5 {
        let mut pair = Pair::new();
        pair.open();
        pair.source.stop(false);
        if variant != 2 {
            pair.source.turn();
            pair.source.turn();
        }
        let mut binding = pair.source.wire().unwrap();
        if variant == 0 {
            binding.link[0] ^= 1;
        }
        if variant == 3 {
            inject(&pair.source, FrameV1::Terminal(binding, 0, false, false));
            inject(&pair.source, FrameV1::Terminal(binding, 0, true, true));
        } else {
            if variant == 4 {
                pair.source.clock.advance(CLOSE_BUDGET);
            }
            inject(
                &pair.source,
                FrameV1::Terminal(binding, u64::from(variant == 1), false, false),
            );
        }
        pair.source.turn();
        let close = pair.source.simulated_close().unwrap();
        if variant == 3 {
            assert!(close.terminal().unwrap().cleanup_confirmed());
            assert!(!close.terminal().unwrap().safety_latched());
            assert_eq!(pair.source.fault, Some(Fault::Terminal));
        } else {
            assert!(close.terminal().is_none());
            assert!(!close.cleanup_confirmed());
        }
        assert!(pair.source.stream.is_none());
    }
}

#[test]
fn terminal_survives_eof_but_missing_or_exactly_late_local_settlement_cannot_confirm() {
    for timely in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        let held = publication(&pair.source, false);
        pair.source.stop(false);
        pair.pump(4);
        assert!(pair.barrier());
        pair.pump(6);
        assert!(pair.source.stream.is_none());
        assert!(pair.source.simulated_close().unwrap().terminal().is_some());
        assert!(!pair.source.simulated_close().unwrap().cleanup_confirmed());
        pair.detach();
        assert!(!pair.source.simulated_close().unwrap().local_settled());
        pair.source.clock.advance(CLOSE_BUDGET - u64::from(timely));
        drop(held);
        pair.source.turn();
        assert_eq!(
            pair.source.simulated_close().unwrap().cleanup_confirmed(),
            timely
        );
    }

    let mut pair = Pair::new();
    pair.open();
    pair.source.stop(false);
    pair.pump(4);
    assert!(pair.barrier());
    pair.pump(6);
    pair.source.clock.advance(CLOSE_BUDGET);
    pair.detach();
    assert!(!pair.source.simulated_close().unwrap().local_settled());
}

#[test]
fn new_connection_rejects_old_terminal_detachment_and_close_barrier_ack() {
    let mut prior = Pair::new();
    prior.open();
    let old_binding = prior.source.wire().unwrap();
    let old_source = prior.source.epoch.unwrap();
    let old_receiver = prior.receiver.epoch.unwrap();

    let mut fresh = Pair::with_connection(CONNECTION + 1);
    fresh.open();
    assert_ne!(fresh.source.wire().unwrap(), old_binding);
    assert_eq!(fresh.source.last_flushed, 0);
    assert_eq!(fresh.receiver.last_wire, 0);
    assert!(fresh.publish(false));
    fresh.pump(4);
    assert_eq!(fresh.source.last_flushed, 1);
    fresh.source.stop(false);
    fresh.pump(4);
    fresh.source.detached(old_source);
    assert!(!fresh.source.simulated_close().unwrap().local_settled());
    assert!(!fresh.receiver.close_barrier(old_receiver));
    assert!(fresh.barrier());
    inject(
        &fresh.source,
        FrameV1::Terminal(old_binding, 0, false, false),
    );
    fresh.source.turn();
    assert_eq!(fresh.source.fault, Some(Fault::Binding));
    assert!(fresh.source.simulated_close().unwrap().terminal().is_none());
}

#[test]
fn selected_key_is_age_checked_again_before_first_write_poll() {
    let mut pair = Pair::new();
    pair.open();
    assert!(pair.publish(false));
    pair.source.clock.advance(KEY_AGE - 1);
    assert!(pair.source.check());
    pair.source.select_write().unwrap();
    pair.source.clock.advance(1);
    pair.source.poll_write();
    assert_eq!(pair.source.fault, Some(Fault::KeyAge));
    assert!(pair.source.stream.is_some());
    assert_eq!(stream(&pair.receiver).incoming_len(), 0);
    assert!(pair.source.gate.is_drained(pair.source.epoch.unwrap()));
}

#[test]
fn wrong_source_stop_watermark_and_crossed_challenge_gap_abort_closing_stream() {
    for direct_stop in [false, true] {
        let mut pair = Pair::new();
        pair.open();
        pair.receiver.stop(false);
        let binding = pair.receiver.wire().unwrap();
        let frame = if direct_stop {
            FrameV1::SourceStop(binding, 1, false)
        } else {
            FrameV1::Challenge(
                binding,
                Challenge {
                    seq: 2,
                    nonce: [0x54; 16],
                },
            )
        };
        inject(&pair.receiver, frame);
        pair.receiver.turn();
        assert_eq!(pair.receiver.fault, Some(Fault::Sequence));
        assert!(pair.receiver.stream.is_none());
        assert!(!open(&pair.receiver));
    }
}
