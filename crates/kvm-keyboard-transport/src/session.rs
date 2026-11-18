use core::fmt;
use std::collections::VecDeque;
use std::sync::Arc;
use std::task::Poll;

use kvm_keyboard_route::worker_core::{ClockRegression, EventOutcome, EventRejection};
use kvm_keyboard_route::{
    windows_from_hid, CleanupOutcome, Clock, Epoch, FakeClock, FakeSink, Gate, HidKey, HookAck,
    HookCommand, HookMode, LatchReason, Published, Timestamp, Transition, WorkerAck,
};

use crate::codec::{
    Binding, FrameDecoder, FrameV1, LeafFingerprint, Nonce, Offer, Proof, Role, VERSION,
};
#[cfg(test)]
use crate::effects::{EffectToken, Effects, ReleaseToken};
use crate::endpoint::{
    Event, ReceiverEndpoint, ReceiverHandoff, ResultLoss, SourceEndpoint, WorkerJob, WorkerResult,
    KEY_SLOTS,
};
use crate::{SimulatedClose, SimulatedTerminal};

mod io;
mod renewal;

use io::{ByteStream, Controls, Write};
use renewal::Renewal;

const ALPN: &[u8] = b"software-kvm-keyboard/1";
const NS_PER_MS: u64 = 1_000_000;
const FRAME_BUDGET: u64 = 250 * NS_PER_MS;
const KEY_AGE: u64 = 250 * NS_PER_MS;
const CHALLENGE_INTERVAL: u64 = 250 * NS_PER_MS;
const REPLY_BUDGET: u64 = 500 * NS_PER_MS;
const LEASE: u64 = 1_000 * NS_PER_MS;
const ACTIVE_CAP: u64 = 900 * LEASE;
const ADMISSION_BUDGET: u64 = 3 * LEASE;
const CLOSE_BUDGET: u64 = LEASE;
const CLEANUP_BUDGET: u64 = 250 * NS_PER_MS;
const FRAMES_PER_TURN: usize = 8;

const LINK_LABEL: &[u8] = b"EXPORTER-software-kvm-keyboard-v1-link";
const READY_LABEL: &[u8] = b"EXPORTER-software-kvm-keyboard-v1-ready";
const START_LABEL: &[u8] = b"EXPORTER-software-kvm-keyboard-v1-start";

/// Fixture metadata never establishes trust.
struct FixtureMetadata {
    local_role: Role,
    peer_role: Role,
    local_leaf: LeafFingerprint,
    peer_leaf: Option<LeafFingerprint>,
    alpn: Option<&'static [u8]>,
    tls13: bool,
    chain_valid: bool,
}

struct OptIn {
    role: Role,
    local_leaf: LeafFingerprint,
    expected_peer: LeafFingerprint,
    consent: bool,
    eligible: bool,
    armed_at: Timestamp,
}

impl OptIn {
    fn permits(&self, metadata: &FixtureMetadata) -> bool {
        self.consent
            && self.eligible
            && metadata.local_role == self.role
            && metadata.peer_role == self.role.peer()
            && metadata.local_leaf == self.local_leaf
            && metadata.peer_leaf == Some(self.expected_peer)
            && metadata.alpn == Some(ALPN)
            && metadata.tls13
            && metadata.chain_valid
    }
}

/// Simulated connection-scoped proofs and unique fixture nonces.
trait FixtureSecrets {
    fn nonce(&mut self) -> Result<Nonce, ()>;
    fn export(&mut self, label: &[u8], context: &[u8; 99]) -> Result<Proof, ()>;
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct SessionBinding {
    offer: Offer,
    wire: Binding,
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionBinding([REDACTED])")
    }
}

struct Proofs {
    binding: SessionBinding,
    ready: Proof,
    start: Proof,
}

impl Proofs {
    fn derive(
        secrets: &mut impl FixtureSecrets,
        offer: Offer,
        nonce: Nonce,
    ) -> Result<Self, Fault> {
        let mut context = [0; 99];
        context[..3].copy_from_slice(&[VERSION, Role::Source as u8, Role::Receiver as u8]);
        context[3..35].copy_from_slice(&offer.source);
        context[35..67].copy_from_slice(&offer.receiver);
        context[67..83].copy_from_slice(&offer.route);
        context[83..].copy_from_slice(&nonce);
        let mut export = |label| secrets.export(label, &context).map_err(|()| Fault::Export);
        Ok(Self {
            binding: SessionBinding {
                offer,
                wire: Binding {
                    route: offer.route,
                    link: export(LINK_LABEL)?,
                },
            },
            ready: export(READY_LABEL)?,
            start: export(START_LABEL)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Admission {
    Offer,
    Prepare(Offer),
    Ready(Offer),
    Start(Proof),
    StartFlush,
}

enum Phase {
    Admitting(Admission),
    Active(Renewal),
    Closing(Closing),
    Ended,
}

struct Closing {
    deadline: Timestamp,
    expired: bool,
    safety: bool,
    peer_stop: bool,
    side: ClosingSide,
    crossed_renewal: Renewal,
}

enum ClosingSide {
    Source {
        local: LocalClose,
        exchange: TerminalExchange,
    },
    Receiver {
        cleanup_deadline: Option<Timestamp>,
        terminal_queued: bool,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LocalClose {
    AwaitDetach,
    AwaitDrain,
    Settled,
}

enum TerminalExchange {
    StopUnflushed,
    Staged(SimulatedTerminal),
    StopFlushed,
    Accepted(SimulatedTerminal),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Admission,
    Binding,
    Clock,
    Decode,
    Effect,
    Export,
    Ineligible,
    Io,
    KeyAge,
    Lease,
    PartialFrame,
    Phase,
    Queue,
    Reply,
    RemoteEvent(EventRejection),
    Sequence,
    Terminal,
    WriteDeadline,
}

impl Fault {
    const fn aborts_stream(self) -> bool {
        !matches!(
            self,
            Self::Effect
                | Self::Ineligible
                | Self::KeyAge
                | Self::Lease
                | Self::Queue
                | Self::RemoteEvent(_)
        )
    }
}

fn deadline(now: Timestamp, interval: u64) -> Result<Timestamp, Fault> {
    now.as_nanos()
        .checked_add(interval)
        .map(Timestamp::from_nanos)
        .ok_or(Fault::Clock)
}

fn next(last: u64) -> Result<u64, Fault> {
    last.checked_add(1).ok_or(Fault::Sequence)
}

fn age_end(now: Timestamp, at: Timestamp) -> Result<Timestamp, Fault> {
    let end = deadline(at, KEY_AGE)?;
    if at > now || now >= end {
        return Err(Fault::KeyAge);
    }
    Ok(end)
}

enum Endpoint {
    Source(SourceEndpoint),
    Receiver(ReceiverOwner),
    #[cfg(test)]
    Scripted(Scripted),
}

#[cfg(test)]
struct Scripted {
    publications: VecDeque<Published>,
    effects: Effects,
}

struct ReceiverOwner {
    handoff: ReceiverHandoff,
    last_dispatched: u64,
    pending_event: bool,
    evidence_gap: bool,
    retired_cleanup: Option<Epoch>,
    close: ReceiverWork,
}

#[derive(Clone, Copy)]
enum ReceiverWork {
    Drain,
    Barrier,
    Cleanup { token: Epoch, last: u64 },
    Settled { last: u64, confirmed: bool },
    Failed,
}

impl ReceiverOwner {
    fn expire(&mut self, distrust_time: bool) -> bool {
        self.close = match self.close {
            ReceiverWork::Cleanup { token, last } => {
                let _ = self.handoff.cleanup_gate.fault(token);
                self.retired_cleanup = Some(token);
                ReceiverWork::Settled {
                    last,
                    confirmed: false,
                }
            }
            ReceiverWork::Settled { last, confirmed } => ReceiverWork::Settled {
                last,
                confirmed: confirmed && !distrust_time,
            },
            _ => ReceiverWork::Failed,
        };
        matches!(self.close, ReceiverWork::Settled { .. })
    }
}

/// Owns one simulated connection, its local gate and its absolute deadlines.
struct KeyboardSessionV1<C, S, F> {
    clock: C,
    stream: Option<S>,
    secrets: F,
    opt_in: OptIn,
    admission_end: Timestamp,
    now: Timestamp,
    time_trusted: bool,
    phase: Phase,
    fault: Option<Fault>,
    binding: Option<SessionBinding>,
    offer_started: bool,
    ready_started: bool,
    gate: Arc<Gate>,
    epoch: Option<Epoch>,
    reader: FrameDecoder,
    partial_end: Option<Timestamp>,
    controls: Controls,
    writer: Option<Write>,
    input: VecDeque<Event>,
    last_wire: u64,
    last_flushed: u64,
    endpoint: Endpoint,
}

impl<S: ByteStream, F: FixtureSecrets> KeyboardSessionV1<FakeClock, S, F> {
    fn new_source(
        clock: FakeClock,
        stream: S,
        secrets: F,
        opt_in: OptIn,
        metadata: &FixtureMetadata,
    ) -> Result<Self, Fault> {
        if opt_in.role != Role::Source {
            return Err(Fault::Admission);
        }
        let gate = Gate::new().map_err(|_| Fault::Admission)?;
        let source = SourceEndpoint::new(Arc::clone(&gate), clock.clone());
        Self::new(
            clock,
            stream,
            secrets,
            opt_in,
            metadata,
            gate,
            Endpoint::Source(source),
        )
    }

    fn new_receiver(
        clock: FakeClock,
        stream: S,
        secrets: F,
        opt_in: OptIn,
        metadata: &FixtureMetadata,
        sink: FakeSink,
    ) -> Result<(Self, ReceiverEndpoint), Fault> {
        if opt_in.role != Role::Receiver {
            return Err(Fault::Admission);
        }
        let gate = Gate::new().map_err(|_| Fault::Admission)?;
        let (handoff, worker) = ReceiverEndpoint::new(
            Arc::clone(&gate),
            clock.clone(),
            KEY_AGE,
            CLEANUP_BUDGET,
            sink,
        )
        .map_err(|()| Fault::Admission)?;
        let receiver = ReceiverOwner {
            handoff,
            last_dispatched: 0,
            pending_event: false,
            evidence_gap: false,
            retired_cleanup: None,
            close: ReceiverWork::Drain,
        };
        let owner = Self::new(
            clock,
            stream,
            secrets,
            opt_in,
            metadata,
            gate,
            Endpoint::Receiver(receiver),
        )?;
        Ok((owner, worker))
    }
}

impl<C: Clock, S: ByteStream, F: FixtureSecrets> KeyboardSessionV1<C, S, F> {
    fn new(
        clock: C,
        stream: S,
        mut secrets: F,
        opt_in: OptIn,
        metadata: &FixtureMetadata,
        gate: Arc<Gate>,
        endpoint: Endpoint,
    ) -> Result<Self, Fault> {
        let now = clock.now();
        let admission_end = deadline(opt_in.armed_at, ADMISSION_BUDGET)?;
        if now < opt_in.armed_at {
            return Err(Fault::Clock);
        }
        if now >= admission_end || !opt_in.permits(metadata) {
            return Err(Fault::Admission);
        }
        let mut controls = Controls::new();
        let role = opt_in.role;
        let admission = match role {
            Role::Source => {
                let offer = Offer {
                    source: opt_in.local_leaf,
                    receiver: opt_in.expected_peer,
                    route: fresh_nonce(&mut secrets)?,
                };
                controls.push(FrameV1::Offer(offer))?;
                Admission::Ready(offer)
            }
            Role::Receiver => Admission::Offer,
        };
        Ok(Self {
            clock,
            stream: Some(stream),
            secrets,
            opt_in,
            admission_end,
            now,
            time_trusted: true,
            phase: Phase::Admitting(admission),
            fault: None,
            binding: None,
            offer_started: false,
            ready_started: false,
            gate,
            epoch: None,
            reader: FrameDecoder::new(role.peer()),
            partial_end: None,
            controls,
            writer: None,
            input: VecDeque::with_capacity(if role == Role::Receiver { KEY_SLOTS } else { 0 }),
            last_wire: 0,
            last_flushed: 0,
            endpoint,
        })
    }

    fn turn(&mut self) {
        if self.check() {
            self.poll_worker();
        }
        self.read_turn();
        if self.check() {
            self.progress_worker();
        }
        if self.check() && self.stream.is_some() {
            if let Err(fault) = self.schedule() {
                self.fail(fault);
                return;
            }
            self.poll_write();
        }
    }

    fn check(&mut self) -> bool {
        if !self.time_trusted {
            return false;
        }
        let now = self.clock.now();
        if now < self.now {
            self.fail(Fault::Clock);
            return false;
        }
        self.now = now;
        match &self.phase {
            Phase::Admitting(_) if now >= self.admission_end => self.fail(Fault::Admission),
            Phase::Active(renewal) if now >= renewal.cutoff() => self.fail(Fault::Lease),
            Phase::Admitting(_) | Phase::Active(_)
                if !self.opt_in.consent || !self.opt_in.eligible =>
            {
                self.fail(Fault::Ineligible);
            }
            Phase::Closing(close) if !close.expired && now >= close.deadline => self.expire_close(),
            _ => {}
        }
        self.observe_source();
        if let Phase::Closing(Closing {
            side: ClosingSide::Receiver {
                cleanup_deadline, ..
            },
            ..
        }) = &mut self.phase
        {
            if cleanup_deadline.is_some_and(|end| now >= end) {
                *cleanup_deadline = None;
                if !self.expire_receiver_work(false) {
                    self.drop_stream();
                }
            }
        }
        if self.stream.is_some() {
            if self.partial_end.is_some_and(|end| now >= end) {
                self.fail(Fault::PartialFrame);
            } else if self
                .writer
                .as_ref()
                .is_some_and(|writer| now >= writer.deadline)
            {
                self.fail(Fault::WriteDeadline);
            }
        }
        self.settle_local();
        self.time_trusted
    }

    fn observe_source(&mut self) {
        let Endpoint::Source(source) = &self.endpoint else {
            return;
        };
        let fault = match (&self.phase, source.hook.mode()) {
            (
                Phase::Active(_) | Phase::Admitting(_),
                HookMode::Latched(LatchReason::PublishFull),
            ) => Some(Fault::Queue),
            (Phase::Active(_), HookMode::Active { epoch })
                if Some(epoch) == self.epoch && self.gate.is_current(epoch) =>
            {
                None
            }
            (Phase::Active(_), _) | (Phase::Admitting(_), HookMode::Latched(_)) => {
                Some(Fault::Effect)
            }
            (Phase::Closing(close), mode) => {
                source.discard();
                (!close.safety && matches!(mode, HookMode::Latched(_))).then_some(Fault::Effect)
            }
            _ => None,
        };
        if let Some(fault) = fault {
            self.fail(fault);
        }
    }

    fn expire_receiver_work(&mut self, distrust_time: bool) -> bool {
        match &mut self.endpoint {
            Endpoint::Receiver(receiver) => receiver.expire(distrust_time),
            Endpoint::Source(_) => false,
            #[cfg(test)]
            Endpoint::Scripted(script) if distrust_time => {
                script.effects.distrust_time();
                false
            }
            #[cfg(test)]
            Endpoint::Scripted(script) => script.effects.expire_cleanup(),
        }
    }

    fn phase_end(&self) -> Timestamp {
        match &self.phase {
            Phase::Admitting(_) => self.admission_end,
            Phase::Active(renewal) => renewal.cutoff(),
            Phase::Closing(close) => close.deadline,
            Phase::Ended => self.now,
        }
    }

    fn open_route(&mut self) -> Result<Epoch, Fault> {
        let epoch = self.gate.open().map_err(|_| Fault::Admission)?;
        self.epoch = Some(epoch);
        Ok(epoch)
    }

    fn enable_ingress(&mut self) -> Result<(), Fault> {
        if !self.epoch.is_some_and(|epoch| self.gate.is_current(epoch)) {
            return Err(Fault::Admission);
        }
        self.phase = Phase::Active(Renewal::new(self.now)?);
        Ok(())
    }

    fn activate_source(&mut self) -> Result<(), Fault> {
        let epoch = self.open_route()?;
        let applied = match &mut self.endpoint {
            Endpoint::Source(source) => {
                source.hook.on_command(HookCommand::Activate(epoch))
                    == (HookAck::Activated { applied: true })
            }
            Endpoint::Receiver(_) => false,
            #[cfg(test)]
            Endpoint::Scripted(_) => true,
        };
        if !applied {
            return Err(Fault::Admission);
        }
        if self.check() && matches!(self.phase, Phase::Admitting(Admission::StartFlush)) {
            self.enable_ingress()?;
        }
        Ok(())
    }

    fn prepare_worker(&mut self) -> Result<(), Fault> {
        if matches!(self.endpoint, Endpoint::Receiver(_)) {
            let epoch = self.open_route()?;
            self.submit_worker(WorkerJob::Prepare(epoch))
                .map_err(|()| Fault::Admission)?;
        }
        Ok(())
    }

    #[cfg(test)]
    /// Fixture acknowledgement for the prepared receiver and independent owner.
    fn prepared(&mut self, empty_ledger: bool, expiry_owner_running: bool) {
        if !self.check() {
            return;
        }
        let Phase::Admitting(Admission::Prepare(offer)) = self.phase else {
            return;
        };
        let result = if empty_ledger && expiry_owner_running {
            self.prepare_ready(offer)
        } else {
            Err(Fault::Admission)
        };
        if let Err(fault) = result {
            self.fail(fault);
        }
    }

    fn prepare_ready(&mut self, offer: Offer) -> Result<(), Fault> {
        let nonce = fresh_nonce(&mut self.secrets)?;
        let proofs = Proofs::derive(&mut self.secrets, offer, nonce)?;
        // Export and preparation may have consumed the remaining admission time.
        if !self.check() || !matches!(self.phase, Phase::Admitting(Admission::Prepare(_))) {
            return Ok(());
        }
        self.binding = Some(proofs.binding);
        self.controls
            .push(FrameV1::Ready(offer.route, nonce, proofs.ready))?;
        self.phase = Phase::Admitting(Admission::Start(proofs.start));
        Ok(())
    }

    fn admission_frame(&mut self, phase: Admission, frame: FrameV1) -> Result<(), Fault> {
        match (phase, frame) {
            (Admission::Offer, FrameV1::Offer(offer)) => {
                if offer.source != self.opt_in.expected_peer
                    || offer.receiver != self.opt_in.local_leaf
                {
                    return Err(Fault::Binding);
                }
                self.phase = Phase::Admitting(Admission::Prepare(offer));
                self.prepare_worker()?;
            }
            (Admission::Ready(offer), FrameV1::Ready(route, nonce, proof))
                if self.offer_started =>
            {
                if route != offer.route {
                    return Err(Fault::Binding);
                }
                let proofs = Proofs::derive(&mut self.secrets, offer, nonce)?;
                if proofs.ready != proof {
                    return Err(Fault::Binding);
                }
                if !self.check() || !matches!(self.phase, Phase::Admitting(Admission::Ready(_))) {
                    return Ok(());
                }
                self.binding = Some(proofs.binding);
                self.controls
                    .push(FrameV1::Start(proofs.binding.wire, proofs.start))?;
                self.phase = Phase::Admitting(Admission::StartFlush);
            }
            (Admission::Start(expected), FrameV1::Start(binding, proof)) if self.ready_started => {
                if binding != self.wire()? || proof != expected {
                    return Err(Fault::Binding);
                }
                #[cfg(test)]
                if matches!(self.endpoint, Endpoint::Scripted(_)) {
                    self.open_route()?;
                }
                self.enable_ingress()?;
            }
            _ => return Err(Fault::Phase),
        }
        Ok(())
    }

    fn wire(&self) -> Result<Binding, Fault> {
        self.binding
            .map(|binding| binding.wire)
            .ok_or(Fault::Binding)
    }

    fn frame(&mut self, frame: FrameV1) -> Result<(), Fault> {
        if let Phase::Admitting(admission) = self.phase {
            return self.admission_frame(admission, frame);
        }
        if frame.binding() != Some(self.wire()?) {
            return Err(Fault::Binding);
        }
        match &mut self.phase {
            Phase::Active(renewal) => match frame {
                FrameV1::Key(_, seq, key, transition) => self.wire_key(seq, key, transition),
                FrameV1::Challenge(binding, challenge) => {
                    renewal.challenge(challenge)?;
                    self.controls.push(FrameV1::Reply(binding, challenge))
                }
                FrameV1::Reply(_, reply) => renewal.reply(self.now, reply),
                FrameV1::SourceStop(_, last, safety) => self.peer_stop(Some(last), safety),
                FrameV1::ReceiverStop(_, safety) => self.peer_stop(None, safety),
                _ => Err(Fault::Phase),
            },
            Phase::Closing(close) => match frame {
                FrameV1::Terminal(_, last, unconfirmed, safety) => {
                    self.receive_terminal(last, unconfirmed, safety)
                }
                _ if close.peer_stop => Err(Fault::Phase),
                FrameV1::Key(_, seq, key, transition) => self.wire_key(seq, key, transition),
                FrameV1::Challenge(_, challenge) => close.crossed_renewal.challenge(challenge),
                FrameV1::Reply(_, reply) => close.crossed_renewal.discard_reply(reply),
                FrameV1::SourceStop(_, last, safety) => self.peer_stop(Some(last), safety),
                FrameV1::ReceiverStop(_, safety) => self.peer_stop(None, safety),
                _ => Err(Fault::Phase),
            },
            _ => Err(Fault::Phase),
        }
    }

    fn wire_key(&mut self, seq: u64, key: HidKey, transition: Transition) -> Result<(), Fault> {
        let scan = windows_from_hid(key).ok_or(Fault::Decode)?;
        if seq != next(self.last_wire)? {
            return Err(Fault::Sequence);
        }
        // Record wire validation even when the local queue must refuse this key.
        self.last_wire = seq;
        if !matches!(self.phase, Phase::Active(_)) {
            return Ok(());
        }
        if self.input.len() == KEY_SLOTS {
            return Err(Fault::Queue);
        }
        let epoch = self.epoch.ok_or(Fault::Effect)?;
        let published = Published::reserve_on(
            &self.gate,
            epoch,
            scan,
            key,
            transition == Transition::Up,
            self.now,
        )
        .map_err(|_| Fault::Effect)?;
        self.input.push_back(Event { seq, published });
        Ok(())
    }

    #[cfg(test)]
    fn new_scripted(
        clock: C,
        stream: S,
        secrets: F,
        opt_in: OptIn,
        metadata: &FixtureMetadata,
    ) -> Result<Self, Fault> {
        let gate = Gate::new().map_err(|_| Fault::Admission)?;
        let endpoint = Endpoint::Scripted(Scripted {
            publications: VecDeque::with_capacity(if opt_in.role == Role::Source {
                KEY_SLOTS
            } else {
                0
            }),
            effects: Effects::new(opt_in.role == Role::Receiver),
        });
        Self::new(clock, stream, secrets, opt_in, metadata, gate, endpoint)
    }

    #[cfg(test)]
    fn scripted(&self) -> &Scripted {
        match &self.endpoint {
            Endpoint::Scripted(script) => script,
            _ => panic!("expected scripted endpoint"),
        }
    }

    #[cfg(test)]
    fn scripted_mut(&mut self) -> &mut Scripted {
        match &mut self.endpoint {
            Endpoint::Scripted(script) => script,
            _ => panic!("expected scripted endpoint"),
        }
    }

    #[cfg(test)]
    fn publish(&mut self, published: Published) -> bool {
        if !self.check()
            || !matches!(self.phase, Phase::Active(_))
            || self.opt_in.role != Role::Source
        {
            return false;
        }
        if Some(published.epoch()) != self.epoch
            || !published.reservation().is_current()
            || windows_from_hid(published.key()).is_none()
        {
            self.fail(Fault::Effect);
            return false;
        }
        if self.scripted().publications.len() == KEY_SLOTS {
            self.fail(Fault::Queue);
            return false;
        }
        self.scripted_mut().publications.push_back(published);
        true
    }

    #[cfg(test)]
    fn dispatch(&mut self) -> Option<EffectToken> {
        if !self.check() || self.scripted().effects.busy() {
            return None;
        }
        let Phase::Active(renewal) = &self.phase else {
            return None;
        };
        let event = self.input.pop_front()?;
        match age_end(self.now, event.published.at()) {
            Ok(end) => {
                let cutoff = renewal.cutoff().min(end);
                Some(self.scripted_mut().effects.dispatch(event, cutoff))
            }
            Err(fault) => {
                self.fail(fault);
                None
            }
        }
    }

    #[cfg(test)]
    fn enter_effect(&mut self, token: EffectToken) -> bool {
        if !self.check() || !matches!(self.phase, Phase::Active(_)) {
            return false;
        }
        let now = self.now;
        if let Ok(entered) = self.scripted_mut().effects.enter(token, now) {
            entered
        } else {
            self.fail(Fault::Effect);
            false
        }
    }

    #[cfg(test)]
    fn complete_effect(&mut self, token: EffectToken, inserted: bool) {
        self.check();
        if self.scripted_mut().effects.complete(token, inserted) == Some(false)
            && matches!(self.phase, Phase::Active(_))
        {
            self.fail(Fault::Effect);
        }
    }

    fn submit_worker(&self, job: WorkerJob) -> Result<(), ()> {
        let Endpoint::Receiver(receiver) = &self.endpoint else {
            return Err(());
        };
        receiver.handoff.submit(job)
    }

    fn poll_worker(&mut self) {
        let Endpoint::Receiver(receiver) = &self.endpoint else {
            return;
        };
        if matches!(self.phase, Phase::Ended) {
            return;
        }
        let result = receiver.handoff.poll();
        let lost = receiver.handoff.take_result_loss();
        if !self.check() {
            return;
        }
        if matches!(lost, Some(ResultLoss::ClockFault)) {
            self.fail(Fault::Clock);
            return;
        }
        if lost.is_some() || result.is_err() {
            self.worker_result_missing(result.is_err());
        }
        if let Ok(Some(result)) = result {
            self.worker_result(result);
        }
    }

    fn worker_result_missing(&mut self, disconnected: bool) {
        let Endpoint::Receiver(receiver) = &mut self.endpoint else {
            return;
        };
        if matches!(
            receiver.close,
            ReceiverWork::Settled { .. } | ReceiverWork::Failed
        ) {
            return;
        }
        receiver.evidence_gap = true;
        if disconnected {
            receiver.expire(false);
        }
        self.fail(Fault::Effect);
    }

    fn worker_result(&mut self, result: WorkerResult) {
        match result {
            WorkerResult::Prepared(route, ack) if self.epoch == Some(route) => {
                if let Phase::Admitting(Admission::Prepare(offer)) = self.phase {
                    if ack
                        == (WorkerAck::Activated {
                            applied: true,
                            held: 0,
                        })
                        && self.gate.is_current(route)
                    {
                        if let Err(fault) = self.prepare_ready(offer) {
                            self.fail(fault);
                        }
                    } else {
                        self.fail(Fault::Admission);
                    }
                }
            }
            WorkerResult::Event(route, seq, outcome) if self.epoch == Some(route) => {
                let Endpoint::Receiver(receiver) = &mut self.endpoint else {
                    return;
                };
                if !receiver.pending_event || receiver.last_dispatched != seq {
                    return;
                }
                receiver.pending_event = false;
                match outcome {
                    EventOutcome::Rejected(EventRejection::ClockRegression) => {
                        self.fail(Fault::Clock);
                    }
                    EventOutcome::Rejected(reason) => self.fail(Fault::RemoteEvent(reason)),
                    EventOutcome::Revoked if matches!(self.phase, Phase::Active(_)) => {
                        self.fail(Fault::Effect);
                    }
                    EventOutcome::Inserted | EventOutcome::Revoked => {}
                }
            }
            WorkerResult::Barrier(route, last) if self.epoch == Some(route) => {
                self.worker_barrier(route, last);
            }
            WorkerResult::Cleanup(route, token, outcome) if self.epoch == Some(route) => {
                self.worker_cleanup(route, token, outcome);
            }
            _ => {}
        }
    }

    fn progress_worker(&mut self) {
        self.poll_worker();
        let Endpoint::Receiver(receiver) = &self.endpoint else {
            return;
        };
        let Some(route) = self.epoch else { return };
        if let Phase::Active(renewal) = &self.phase {
            if receiver.pending_event {
                return;
            }
            let Some(event) = self.input.pop_front() else {
                return;
            };
            let cutoff = match age_end(self.now, event.published.at()) {
                Ok(end) => renewal.cutoff().min(end),
                Err(fault) => {
                    self.fail(fault);
                    return;
                }
            };
            let seq = event.seq;
            if self
                .submit_worker(WorkerJob::Event {
                    route,
                    event,
                    dispatched_at: self.now,
                    cutoff,
                })
                .is_err()
            {
                self.fail(Fault::Effect);
            } else if let Endpoint::Receiver(receiver) = &mut self.endpoint {
                receiver.last_dispatched = seq;
                receiver.pending_event = true;
            }
        } else if self.receiver_work_deadline().is_some() && self.gate.is_drained(route) {
            // Result publication precedes guard drop. Poll again after observing
            // exact drain before declaring a missing event result.
            self.poll_worker();
            if self.receiver_work_deadline().is_none() {
                return;
            }
            let Endpoint::Receiver(receiver) = &mut self.endpoint else {
                return;
            };
            if !matches!(receiver.close, ReceiverWork::Drain) {
                return;
            }
            let last_dispatched = receiver.last_dispatched;
            if receiver.pending_event {
                receiver.evidence_gap = true;
                self.fail(Fault::Effect);
            }
            if self
                .submit_worker(WorkerJob::Barrier {
                    route,
                    last_dispatched,
                })
                .is_err()
            {
                self.worker_result_missing(true);
            } else if let Endpoint::Receiver(receiver) = &mut self.endpoint {
                receiver.close = ReceiverWork::Barrier;
            }
        }
    }

    fn receiver_work_deadline(&self) -> Option<Timestamp> {
        match &self.phase {
            Phase::Closing(Closing {
                expired: false,
                side:
                    ClosingSide::Receiver {
                        cleanup_deadline, ..
                    },
                ..
            }) => *cleanup_deadline,
            _ => None,
        }
    }

    fn worker_barrier(&mut self, route: Epoch, last: Option<u64>) {
        let Some(deadline) = self.receiver_work_deadline() else {
            return;
        };
        let Endpoint::Receiver(receiver) = &mut self.endpoint else {
            return;
        };
        if !matches!(receiver.close, ReceiverWork::Barrier) {
            return;
        }
        let Some(last) =
            last.filter(|last| *last <= receiver.last_dispatched && self.gate.is_drained(route))
        else {
            receiver.close = ReceiverWork::Failed;
            self.fail(Fault::Effect);
            self.drop_stream();
            return;
        };
        if let Ok(token) = receiver.handoff.cleanup_gate.open() {
            receiver.close = ReceiverWork::Cleanup { token, last };
            if self
                .submit_worker(WorkerJob::Cleanup {
                    route,
                    cleanup: token,
                    issued_at: self.now,
                    deadline,
                })
                .is_err()
            {
                self.worker_result_missing(true);
            }
        } else {
            receiver.close = ReceiverWork::Settled {
                last,
                confirmed: false,
            };
            self.fail(Fault::Effect);
        }
    }

    fn worker_cleanup(
        &mut self,
        route: Epoch,
        epoch: Epoch,
        outcome: Result<WorkerAck, ClockRegression>,
    ) {
        let Endpoint::Receiver(receiver) = &mut self.endpoint else {
            return;
        };
        if receiver
            .retired_cleanup
            .take_if(|token| *token == epoch)
            .is_some()
        {
            if outcome.is_err() {
                self.fail(Fault::Clock);
            }
            return;
        }
        let ReceiverWork::Cleanup { token, last } = receiver.close else {
            return;
        };
        if epoch != token {
            return;
        }
        let Ok(ack) = outcome else {
            self.fail(Fault::Clock);
            return;
        };
        let gate = &receiver.handoff.cleanup_gate;
        let closed =
            ack == (WorkerAck::Cleanup {
                outcome: CleanupOutcome::Clean,
                held: 0,
            }) && self.gate.is_drained(route)
                && gate.is_current(token)
                && gate.close(token).is_ok()
                && gate.is_drained(token);
        if !closed {
            let _ = gate.fault(token);
        }
        if self.check() && self.receiver_work_deadline().is_some() {
            if let Endpoint::Receiver(receiver) = &mut self.endpoint {
                receiver.close = ReceiverWork::Settled {
                    last,
                    confirmed: closed && !receiver.evidence_gap,
                };
            }
        }
    }

    fn read_turn(&mut self) {
        let mut frames = 0;
        for _ in 0..FRAMES_PER_TURN * 2 {
            if frames == FRAMES_PER_TURN || !self.check() {
                break;
            }
            let Some(stream) = &mut self.stream else {
                break;
            };
            let poll = stream.read(self.reader.spare());
            if !self.check() || self.stream.is_none() {
                break;
            }
            let result = match poll {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    if self.reader.eof().is_ok() {
                        self.peer_eof();
                        break;
                    }
                    Err(Fault::Decode)
                }
                Poll::Ready(Ok(count)) => self.read_bytes(count, &mut frames),
                Poll::Ready(Err(())) => Err(Fault::Io),
            };
            if let Err(fault) = result {
                self.fail(fault);
                if self.stream.is_none() {
                    break;
                }
            }
            if matches!(
                &self.phase,
                Phase::Closing(Closing {
                    side: ClosingSide::Source {
                        exchange: TerminalExchange::Staged(_),
                        ..
                    },
                    ..
                })
            ) {
                // Give the pending SourceStop flush its turn before reading
                // more frames (including a following EOF).
                break;
            }
        }
    }

    fn read_bytes(&mut self, count: usize, frames: &mut usize) -> Result<(), Fault> {
        if let Some(frame) = self.reader.advance(count).map_err(|_| Fault::Decode)? {
            self.partial_end = None;
            *frames += 1;
            self.frame(frame)?;
        } else if self.partial_end.is_none() {
            self.partial_end = Some(deadline(self.now, FRAME_BUDGET)?.min(self.phase_end()));
        }
        Ok(())
    }

    fn schedule(&mut self) -> Result<(), Fault> {
        if let Phase::Active(renewal) = &mut self.phase {
            if renewal.tick_due(self.now)? {
                let nonce = fresh_nonce(&mut self.secrets)?;
                if self.check() {
                    if let Phase::Active(renewal) = &mut self.phase {
                        let challenge = renewal.issue(self.now, nonce)?;
                        self.controls
                            .push(FrameV1::Challenge(self.wire()?, challenge))?;
                    }
                }
            }
        }
        self.maybe_terminal()?;
        if self.writer.is_none() && self.stream.is_some() {
            self.select_write()?;
        }
        Ok(())
    }

    fn select_write(&mut self) -> Result<(), Fault> {
        let (frame, publication) = if let Some(frame) = self.controls.pop() {
            (frame, None)
        } else if let Some(publication) = self.take_publication() {
            let seq = next(self.last_flushed)?;
            let transition = if publication.is_up() {
                Transition::Up
            } else {
                Transition::Down
            };
            (
                FrameV1::Key(self.wire()?, seq, publication.key(), transition),
                Some(publication),
            )
        } else {
            return Ok(());
        };
        self.writer = Some(Write::new(
            self.with_sticky_safety(frame),
            self.opt_in.role,
            publication,
            self.now,
            self.phase_end(),
        )?);
        Ok(())
    }

    fn take_publication(&mut self) -> Option<Published> {
        match &mut self.endpoint {
            Endpoint::Source(source) if matches!(self.phase, Phase::Active(_)) => {
                source.publication()
            }
            #[cfg(test)]
            Endpoint::Scripted(script) => script.publications.pop_front(),
            _ => None,
        }
    }

    fn poll_write(&mut self) {
        if !self.check() {
            return;
        }
        self.refresh_writer_safety();
        let (Some(writer), Some(stream)) = (&mut self.writer, &mut self.stream) else {
            return;
        };
        if let Some(publication) = writer.publication.as_ref().filter(|_| !writer.polled) {
            if let Err(fault) = age_end(self.now, publication.at()) {
                self.fail(fault);
                return;
            }
            if self.epoch != Some(publication.epoch()) || !publication.reservation().is_current() {
                self.fail(Fault::Effect);
                return;
            }
        }
        match writer.frame {
            FrameV1::Offer(..) => self.offer_started = true,
            FrameV1::Ready(..) => self.ready_started = true,
            _ => {}
        }
        let result = writer.poll(stream);
        let written_challenge = match writer.frame {
            FrameV1::Challenge(_, challenge) if writer.flushing() => Some(challenge),
            _ => None,
        };
        if !self.check() {
            return;
        }
        if let (Some(challenge), Phase::Active(renewal)) = (written_challenge, &mut self.phase) {
            if let Err(fault) = renewal.written(challenge) {
                self.fail(fault);
                return;
            }
        }
        match result {
            Poll::Pending => {}
            Poll::Ready(Err(())) => self.fail(Fault::Io),
            Poll::Ready(Ok(())) => {
                if let Some(writer) = self.writer.take() {
                    if let Err(fault) = self.flushed(writer.frame) {
                        self.fail(fault);
                    }
                }
            }
        }
    }

    fn flushed(&mut self, frame: FrameV1) -> Result<(), Fault> {
        match frame {
            FrameV1::Start(..) if matches!(self.phase, Phase::Admitting(Admission::StartFlush)) => {
                self.activate_source()?;
            }
            FrameV1::Key(_, seq, ..) => self.last_flushed = seq,
            FrameV1::Challenge(_, challenge) => {
                if let Phase::Active(renewal) = &mut self.phase {
                    renewal.flushed(challenge)?;
                }
            }
            FrameV1::Reply(..) => {
                if let Phase::Active(renewal) = &mut self.phase {
                    renewal.reply_flushed();
                }
            }
            FrameV1::SourceStop(..) => {
                if let Phase::Closing(Closing {
                    side: ClosingSide::Source { exchange, .. },
                    ..
                }) = &mut self.phase
                {
                    *exchange = match *exchange {
                        TerminalExchange::Staged(terminal) => TerminalExchange::Accepted(terminal),
                        _ => TerminalExchange::StopFlushed,
                    };
                }
            }
            FrameV1::Terminal(..) => self.drop_stream(),
            _ => {}
        }
        Ok(())
    }

    fn stop(&mut self, safety: bool) {
        if self.check() {
            self.revoke(safety, true);
        }
    }

    fn peer_stop(&mut self, last: Option<u64>, safety: bool) -> Result<(), Fault> {
        if last.is_some_and(|last| last != self.last_wire) {
            return Err(Fault::Sequence);
        }
        self.revoke(safety, last.is_none());
        if let Phase::Closing(close) = &mut self.phase {
            close.peer_stop = true;
        }
        Ok(())
    }

    fn revoke(&mut self, safety: bool, notify_receiver_stop: bool) {
        let crossed_renewal = match core::mem::replace(&mut self.phase, Phase::Ended) {
            Phase::Closing(mut close) => {
                close.safety |= safety;
                self.phase = Phase::Closing(close);
                self.refresh_writer_safety();
                return;
            }
            Phase::Ended => return,
            Phase::Admitting(_) => {
                self.fence_route(safety);
                self.discard_publications();
                self.detach_hook();
                self.drop_stream();
                return;
            }
            Phase::Active(renewal) => renewal,
        };
        if self.time_trusted && matches!(self.endpoint, Endpoint::Receiver(_)) {
            let now = self.clock.now();
            if now < self.now {
                self.time_trusted = false;
            } else {
                self.now = now;
            }
        }
        self.fence_route(safety || !self.time_trusted);
        self.discard_publications();
        self.input.clear();
        #[cfg(test)]
        if let Endpoint::Scripted(script) = &mut self.endpoint {
            script.effects.discard_unentered();
        }
        self.controls.clear();

        let close_end = deadline(self.now, CLOSE_BUDGET);
        let cleanup_end = if self.opt_in.role == Role::Receiver {
            deadline(self.now, CLEANUP_BUDGET).map(Some)
        } else {
            Ok(None)
        };
        let time_trusted = self.time_trusted && close_end.is_ok() && cleanup_end.is_ok();
        self.phase = Phase::Closing(Closing {
            deadline: close_end.unwrap_or(self.now),
            expired: !time_trusted,
            safety: safety || !time_trusted,
            peer_stop: false,
            crossed_renewal,
            side: match self.opt_in.role {
                Role::Source => ClosingSide::Source {
                    local: LocalClose::AwaitDetach,
                    exchange: TerminalExchange::StopUnflushed,
                },
                Role::Receiver => ClosingSide::Receiver {
                    cleanup_deadline: cleanup_end.unwrap_or(None),
                    terminal_queued: false,
                },
            },
        });
        if !time_trusted {
            self.detach_hook();
            self.invalidate_time();
            return;
        }
        // Ready can still be flushing after the receiver validates Start.
        if !self
            .writer
            .as_ref()
            .is_some_and(|writer| matches!(writer.frame, FrameV1::Ready(..)))
        {
            if self.writer.as_ref().is_some_and(|writer| writer.polled) {
                // Abort I/O while the writer still owns its publication guard.
                self.drop_stream();
            } else {
                self.writer = None;
            }
        }
        if self.stream.is_some() {
            if let Err(fault) = self.queue_stop(notify_receiver_stop, safety) {
                self.fail(fault);
            }
        }
        self.detach_hook();
    }

    fn fence_route(&self, safety: bool) {
        if let Some(epoch) = self.epoch {
            let _ = if safety {
                self.gate.fault(epoch)
            } else {
                self.gate.close(epoch)
            };
        }
    }

    fn discard_publications(&mut self) {
        match &mut self.endpoint {
            Endpoint::Source(source) => source.discard(),
            Endpoint::Receiver(_) => {}
            #[cfg(test)]
            Endpoint::Scripted(script) => script.publications.clear(),
        }
    }

    fn detach_hook(&mut self) {
        if let (Endpoint::Source(source), Some(epoch)) = (&mut self.endpoint, self.epoch) {
            let detached = source.hook.on_command(HookCommand::Deactivate(epoch))
                == (HookAck::Deactivated { applied: true });
            source.discard();
            if detached {
                self.detached(epoch);
            }
        }
    }

    fn queue_stop(&mut self, notify_receiver_stop: bool, safety: bool) -> Result<(), Fault> {
        let wire = self.wire()?;
        match self.opt_in.role {
            Role::Source => {
                self.controls
                    .push(FrameV1::SourceStop(wire, self.last_flushed, safety))
            }
            Role::Receiver if notify_receiver_stop => {
                self.controls.push(FrameV1::ReceiverStop(wire, safety))
            }
            Role::Receiver => Ok(()),
        }
    }

    fn with_sticky_safety(&self, frame: FrameV1) -> FrameV1 {
        let Phase::Closing(close) = &self.phase else {
            return frame;
        };
        match frame {
            FrameV1::SourceStop(wire, last, _) => FrameV1::SourceStop(wire, last, close.safety),
            FrameV1::ReceiverStop(wire, _) => FrameV1::ReceiverStop(wire, close.safety),
            FrameV1::Terminal(wire, last, unconfirmed, _) => {
                FrameV1::Terminal(wire, last, unconfirmed, close.safety)
            }
            _ => frame,
        }
    }

    fn refresh_writer_safety(&mut self) {
        let Some(frame) = self
            .writer
            .as_ref()
            .map(|writer| self.with_sticky_safety(writer.frame))
        else {
            return;
        };
        if self
            .writer
            .as_mut()
            .is_some_and(|writer| !writer.refresh(frame, self.opt_in.role))
        {
            // Once polled, bytes may have escaped. Never rewrite or retry a
            // partially emitted safety report on this connection.
            self.drop_stream();
        }
    }

    fn fail(&mut self, fault: Fault) {
        self.fault.get_or_insert(fault);
        if fault == Fault::Clock {
            self.time_trusted = false;
        }
        self.revoke(true, true);
        if fault == Fault::Clock {
            self.invalidate_time();
        } else if fault.aborts_stream() {
            self.drop_stream();
        }
    }

    fn invalidate_time(&mut self) {
        self.fault.get_or_insert(Fault::Clock);
        self.time_trusted = false;
        if let Phase::Closing(close) = &mut self.phase {
            close.expired = true;
            close.safety = true;
            match &mut close.side {
                ClosingSide::Source { local, .. } => *local = LocalClose::AwaitDetach,
                ClosingSide::Receiver {
                    cleanup_deadline, ..
                } => *cleanup_deadline = None,
            }
        }
        self.expire_receiver_work(true);
        self.drop_stream();
    }

    fn expire_close(&mut self) {
        if let Phase::Closing(close) = &mut self.phase {
            close.expired = true;
        }
        self.drop_stream();
    }

    fn drop_stream(&mut self) {
        self.stream = None;
        self.writer = None;
        self.controls.clear();
        self.partial_end = None;
        if let Phase::Closing(Closing {
            side: ClosingSide::Source { exchange, .. },
            ..
        }) = &mut self.phase
        {
            if matches!(exchange, TerminalExchange::Staged(_)) {
                *exchange = TerminalExchange::StopUnflushed;
            }
        }
    }

    fn peer_eof(&mut self) {
        let settled_on_wire = matches!(
            &self.phase,
            Phase::Closing(Closing {
                side: ClosingSide::Source {
                    exchange: TerminalExchange::Accepted(_),
                    ..
                },
                ..
            })
        );
        if settled_on_wire {
            self.drop_stream();
        } else {
            self.fail(Fault::Io);
        }
    }

    #[cfg(test)]
    fn receiver_cleanup_open(&mut self) -> bool {
        self.check() && self.receiver_work_deadline().is_some()
    }

    #[cfg(test)]
    fn close_barrier(&mut self, epoch: Epoch) -> bool {
        if !self.receiver_cleanup_open() || Some(epoch) != self.epoch {
            return false;
        }
        let gate = Arc::clone(&self.gate);
        if let Ok(frozen) = self.scripted_mut().effects.barrier(&gate, epoch) {
            frozen
        } else {
            self.fail(Fault::Effect);
            false
        }
    }

    #[cfg(test)]
    fn begin_release(&mut self) -> Option<ReleaseToken> {
        if !self.receiver_cleanup_open() {
            return None;
        }
        if let Ok(token) = self.scripted_mut().effects.begin_release() {
            token
        } else {
            self.fail(Fault::Effect);
            None
        }
    }

    #[cfg(test)]
    fn complete_release(&mut self, token: ReleaseToken, released: bool) -> bool {
        self.check();
        self.scripted_mut()
            .effects
            .complete_release(token, released)
    }

    fn maybe_terminal(&mut self) -> Result<(), Fault> {
        let wire = self.binding.map(|binding| binding.wire);
        let cleanup = match &self.endpoint {
            Endpoint::Receiver(ReceiverOwner {
                close: ReceiverWork::Settled { last, confirmed },
                ..
            }) => Some((*last, *confirmed)),
            #[cfg(test)]
            Endpoint::Scripted(script) => script.effects.terminal(),
            _ => None,
        };
        if let (
            Phase::Closing(Closing {
                peer_stop: true,
                expired: false,
                safety,
                side:
                    ClosingSide::Receiver {
                        terminal_queued, ..
                    },
                ..
            }),
            Some((last, confirmed)),
        ) = (&mut self.phase, cleanup)
        {
            if !*terminal_queued {
                let wire = wire.ok_or(Fault::Binding)?;
                self.controls
                    .push(FrameV1::Terminal(wire, last, !confirmed, *safety))?;
                *terminal_queued = true;
            }
        }
        Ok(())
    }

    fn receive_terminal(
        &mut self,
        last: u64,
        unconfirmed: bool,
        safety: bool,
    ) -> Result<(), Fault> {
        let Phase::Closing(Closing {
            expired,
            safety: sticky,
            peer_stop,
            side: ClosingSide::Source { exchange, .. },
            ..
        }) = &mut self.phase
        else {
            return Err(Fault::Phase);
        };
        if *expired || last > self.last_flushed {
            return Err(Fault::Terminal);
        }
        let terminal = SimulatedTerminal {
            last_inserted: last,
            cleanup_confirmed: !unconfirmed,
            safety_latched: safety,
        };
        *exchange = match exchange {
            TerminalExchange::StopFlushed => TerminalExchange::Accepted(terminal),
            TerminalExchange::StopUnflushed
                if self.writer.as_ref().is_some_and(|writer| {
                    matches!(writer.frame, FrameV1::SourceStop(..)) && writer.flushing()
                }) =>
            {
                TerminalExchange::Staged(terminal)
            }
            _ => return Err(Fault::Terminal),
        };
        *sticky |= safety;
        *peer_stop = true;
        Ok(())
    }

    fn detached(&mut self, epoch: Epoch) {
        if !self.check() || Some(epoch) != self.epoch {
            return;
        }
        if let Phase::Closing(Closing {
            expired: false,
            side: ClosingSide::Source { local, .. },
            ..
        }) = &mut self.phase
        {
            if *local == LocalClose::AwaitDetach {
                *local = LocalClose::AwaitDrain;
            }
        }
        self.settle_local();
    }

    fn settle_local(&mut self) {
        if let Phase::Closing(Closing {
            expired: false,
            side: ClosingSide::Source { local, .. },
            ..
        }) = &mut self.phase
        {
            if *local == LocalClose::AwaitDrain
                && self.epoch.is_some_and(|epoch| self.gate.is_drained(epoch))
            {
                *local = LocalClose::Settled;
            }
        }
    }

    fn simulated_close(&self) -> Option<SimulatedClose> {
        let Phase::Closing(Closing {
            safety,
            side: ClosingSide::Source { local, exchange },
            ..
        }) = &self.phase
        else {
            return None;
        };
        let terminal = if let TerminalExchange::Accepted(terminal) = exchange {
            Some(*terminal)
        } else {
            None
        };
        Some(SimulatedClose {
            terminal,
            local_settled: *local == LocalClose::Settled,
            safety_latched: *safety,
        })
    }
}

fn fresh_nonce(secrets: &mut impl FixtureSecrets) -> Result<Nonce, Fault> {
    match secrets.nonce() {
        Ok(nonce) if nonce != [0; 16] => Ok(nonce),
        _ => Err(Fault::Export),
    }
}

#[cfg(test)]
mod simulation;
#[cfg(test)]
mod tests;
