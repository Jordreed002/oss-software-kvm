//! The session owner: lifecycle state machine, injected clocks and the
//! command transports that drive the cores.
//!
//! [`KeyboardSession`] owns `SessionState` and is the only caller of
//! `Gate::open`/`Gate::close`. It never sends on the event channel. Its
//! lifecycle is ADR 0011 §5: prepare (all allocation, warmup handshake),
//! activate (worker before hook), close-or-fault (drain confirmed only
//! through `Gate::is_drained`, cleanup under a dedicated gate, teardown with
//! bounded joins and honestly reported gaps).
//!
//! The threaded transports correlate every acknowledgement with a checked,
//! never-reused command id: a late acknowledgement of an earlier, abandoned
//! command is discarded and can never confirm a later `Stop` or `Close`
//! ([`await_ack`]).
//!
//! The owner's deadlines are [`kvm_foundation::Timestamp`] readings of an
//! injected [`Clock`], so every deadline path is deterministically testable;
//! `StdClock` is the production adapter.

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use kvm_foundation::Timestamp;
use kvm_input_engine::{EngineSnapshot, EngineState, InputEngine};
use kvm_session_gate::{Epoch, Gate, Rejected};

use crate::hook_core::{
    HookAck, HookCommand, HookCore, HookSignals, HookSignalsSnapshot, LatchReason,
};
use crate::publish::{EventSlot, Publisher, StdPublisher};
use crate::raw::RawKeyboard;
use crate::worker_core::{
    CleanupOutcome, Sink, WorkerAck, WorkerCommand, WorkerCore, WorkerFault, WorkerSignals,
    WorkerSignalsSnapshot,
};

/// A readable, injectable monotonic clock. Readings are host-local
/// nanoseconds; deadlines compare readings of one clock only.
///
/// # Same clock domain
///
/// One session is one clock domain: H's publication stamps, W's admission
/// `now` readings and the owner's drain and cleanup deadlines must be
/// comparable readings of a single clock. [`prepare_threaded`] constructs
/// one [`StdClock`] and clones it into both cores and the owner; an
/// assembler of custom sides carries the same obligation. Supplying a
/// clock whose origin differs from the cores' clocks voids every age
/// check and deadline comparison built on its readings.
pub trait Clock: Send {
    /// Returns the current reading.
    fn now(&self) -> Timestamp;
}

/// The production clock: nanoseconds elapsed since a shared origin
/// instant. `Copy` on purpose: the hook, worker and owner must read the
/// *same* clock domain, so `prepare_threaded` clones one instance into
/// every core rather than minting independent origins.
#[derive(Clone, Copy)]
pub struct StdClock {
    origin: Instant,
}

impl StdClock {
    /// Starts the clock at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for StdClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for StdClock {
    fn now(&self) -> Timestamp {
        let nanos = self.origin.elapsed().as_nanos();
        Timestamp::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

impl fmt::Debug for StdClock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StdClock([REDACTED])")
    }
}

/// A deterministic clock shared by clone: every clone reads and advances the
/// same nanosecond counter.
#[derive(Clone)]
pub struct FakeClock {
    nanos: Arc<AtomicU64>,
}

impl FakeClock {
    /// Builds a clock reading `start` nanoseconds.
    #[must_use]
    pub fn new(start: u64) -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(start)),
        }
    }

    /// Sets the reading.
    pub fn set(&self, value: u64) {
        self.nanos.store(value, Ordering::SeqCst);
    }

    /// Advances the reading by `delta` nanoseconds.
    pub fn advance(&self, delta: u64) {
        self.nanos.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_nanos(self.nanos.load(Ordering::SeqCst))
    }
}

impl fmt::Debug for FakeClock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FakeClock([REDACTED])")
    }
}

/// Why a side transport failed. Category only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SideError {
    /// The peer is gone.
    Closed,
    /// The bounded control channel is full.
    Busy,
    /// No acknowledgement within the configured timeout.
    Timeout,
}

/// Outcome of a bounded join attempt on a side's thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinStatus {
    /// The thread completed.
    Done,
    /// The join deadline was missed (D14: detach and report, never block).
    Timeout,
}

/// The owner's transport to the hook core.
pub trait HookSide: Send {
    /// Sends one command and awaits its acknowledgement.
    ///
    /// # Errors
    /// Returns the transport failure; see [`SideError`].
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError>;

    /// A redacted snapshot of the hook signals.
    fn signals(&self) -> HookSignalsSnapshot;

    /// The route gate this side's core reserves on.
    fn route_gate(&self) -> Arc<Gate>;

    /// Bounded join of the side's thread, if it has one.
    fn join(&mut self) -> JoinStatus;
}

/// The owner's transport to the worker core.
pub trait WorkerSide: Send {
    /// Sends one command and awaits its acknowledgement.
    ///
    /// # Errors
    /// Returns the transport failure; see [`SideError`].
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError>;

    /// Sends the cleanup command and awaits its acknowledgement under the
    /// owner's cleanup deadline rather than the side's generic ack timeout:
    /// the worker's whole synchronous pass is bounded by that deadline, so
    /// waiting longer than it cannot produce a newer answer. Direct sides
    /// apply the command in place; the threaded side clamps its wait to
    /// `min(ack_timeout, cleanup_budget)`.
    ///
    /// # Errors
    /// Returns the transport failure; see [`SideError`].
    fn send_cleanup(&mut self, cleanup: Epoch) -> Result<WorkerAck, SideError> {
        self.send(WorkerCommand::Cleanup(cleanup))
    }

    /// A redacted snapshot of the worker signals.
    fn signals(&self) -> WorkerSignalsSnapshot;

    /// The route gate this side's core faults.
    fn route_gate(&self) -> Arc<Gate>;

    /// The dedicated cleanup gate this side's core reserves cleanup releases
    /// on.
    fn cleanup_gate(&self) -> Arc<Gate>;

    /// Bounded join of the side's thread, if it has one.
    fn join(&mut self) -> JoinStatus;
}

/// Correlation verdict of one received acknowledgement against the awaited
/// command id. Ids come from a monotonic per-side counter and are never
/// reused, so a smaller id can only be a late acknowledgement of an earlier,
/// abandoned command, and a larger id is impossible without a protocol
/// breach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AckCorrelation {
    /// The acknowledgement of the awaited command.
    Match,
    /// A late acknowledgement of an abandoned earlier command: discard it.
    Late,
    /// An acknowledgement for a command this side never sent: fail closed.
    Unsolicited,
}

pub(crate) const fn correlate_ack(awaited: u64, received: u64) -> AckCorrelation {
    if received == awaited {
        AckCorrelation::Match
    } else if received < awaited {
        AckCorrelation::Late
    } else {
        AckCorrelation::Unsolicited
    }
}

/// Waits for the acknowledgement of command `id`, discarding late
/// acknowledgements of earlier abandoned commands (each abandoned send
/// leaves at most one queued entry, and the acknowledgement channel is
/// itself bounded, so the stale backlog can never grow without limit) and
/// failing closed on an unsolicited id. The total wait stays bounded by
/// `budget` no matter how many stale entries are drained on the way.
///
/// # Errors
/// Returns [`SideError::Timeout`] when `budget` elapses first,
/// [`SideError::Closed`] when the peer is gone or an unsolicited id
/// arrives; see [`SideError`].
pub(crate) fn await_ack<T>(
    acks: &Receiver<(u64, T)>,
    id: u64,
    budget: Duration,
) -> Result<T, SideError> {
    let deadline = Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match acks.recv_timeout(remaining) {
            Ok((seen, ack)) => match correlate_ack(id, seen) {
                AckCorrelation::Match => return Ok(ack),
                // Discard the late acknowledgement of an abandoned command
                // and keep waiting within the same total budget.
                AckCorrelation::Late => {}
                AckCorrelation::Unsolicited => return Err(SideError::Closed),
            },
            Err(RecvTimeoutError::Timeout) => return Err(SideError::Timeout),
            Err(RecvTimeoutError::Disconnected) => return Err(SideError::Closed),
        }
    }
}

/// A synchronous, in-place hook side: commands apply immediately on the
/// caller's thread. Deterministic tests drive the core through it; there is
/// no thread to join.
pub struct DirectHookSide<P: Publisher, C: Clock> {
    core: HookCore<P, C>,
}

impl<P: Publisher, C: Clock> DirectHookSide<P, C> {
    /// Wraps a core.
    #[must_use]
    pub fn new(core: HookCore<P, C>) -> Self {
        Self { core }
    }

    /// Drives the callback directly (software simulation of the hook).
    pub fn on_keyboard(&mut self, raw: RawKeyboard) -> crate::raw::Verdict {
        self.core.on_keyboard(raw)
    }

    /// Access to the underlying core for stepwise tests.
    pub fn core(&mut self) -> &mut HookCore<P, C> {
        &mut self.core
    }

    /// Consumes the side and returns the core (for ledger carry-over into a
    /// replacement core, per ADR 0011 §5's stale-entry policy).
    #[must_use]
    pub fn into_core(self) -> HookCore<P, C> {
        self.core
    }
}

impl<P: Publisher, C: Clock> HookSide for DirectHookSide<P, C> {
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError> {
        Ok(self.core.on_command(command))
    }

    fn signals(&self) -> HookSignalsSnapshot {
        self.core.signals_snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.core.route_gate()
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

impl<P: Publisher, C: Clock> fmt::Debug for DirectHookSide<P, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DirectHookSide([REDACTED])")
    }
}

/// A synchronous, in-place worker side. Published messages arrive through the
/// event-channel receiver and are applied by [`DirectWorkerSide::pump_events`].
pub struct DirectWorkerSide<S: Sink, C: Clock> {
    core: WorkerCore<S, C>,
    events: Receiver<EventSlot>,
}

impl<S: Sink, C: Clock> DirectWorkerSide<S, C> {
    /// Wraps a core and the event-channel receiver.
    #[must_use]
    pub fn new(core: WorkerCore<S, C>, events: Receiver<EventSlot>) -> Self {
        Self { core, events }
    }

    /// Applies at most `limit` queued event-channel slots, oldest first.
    pub fn pump_events(&mut self, limit: usize) -> usize {
        let mut applied = 0;
        while applied < limit {
            match self.events.try_recv() {
                Ok(slot) => {
                    self.core.on_message(slot);
                    applied += 1;
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        applied
    }

    /// Access to the underlying core for stepwise tests.
    pub fn core(&mut self) -> &mut WorkerCore<S, C> {
        &mut self.core
    }

    /// Consumes the side and returns the core.
    #[must_use]
    pub fn into_core(self) -> WorkerCore<S, C> {
        self.core
    }
}

impl<S: Sink, C: Clock> WorkerSide for DirectWorkerSide<S, C> {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        Ok(self.core.on_command(command))
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
        self.core.signals_snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        self.core.route_gate()
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        self.core.cleanup_gate()
    }

    fn join(&mut self) -> JoinStatus {
        JoinStatus::Done
    }
}

impl<S: Sink, C: Clock> fmt::Debug for DirectWorkerSide<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DirectWorkerSide([REDACTED])")
    }
}

/// Threaded hook side: the core runs on its own thread, processing owner
/// commands and (software-only) fed raw events; 0011b replaces the feed with
/// the real hook. Commands travel with a never-reused id and acknowledgements
/// are matched against it, so a late ack of an abandoned command can never
/// confirm a later one.
pub struct ThreadedHookSide {
    gate: Arc<Gate>,
    signals: Arc<HookSignals>,
    commands: SyncSender<(u64, HookCommand)>,
    acks: Receiver<(u64, HookAck)>,
    ready: Receiver<()>,
    feed: SyncSender<RawKeyboard>,
    done: Receiver<()>,
    next_command_id: u64,
    ack_timeout: Duration,
    join_timeout: Duration,
}

impl ThreadedHookSide {
    /// Allocates the next never-reused command id. A send whose command
    /// could not be queued burns its id (ids only grow; a burned id is never
    /// acknowledged), which keeps every live id distinct for the ack match.
    fn next_id(&mut self) -> Result<u64, SideError> {
        let id = self
            .next_command_id
            .checked_add(1)
            .ok_or(SideError::Closed)?;
        self.next_command_id = id;
        Ok(id)
    }
}

impl HookSide for ThreadedHookSide {
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError> {
        if matches!(command, HookCommand::Warmup) {
            // H warmed at thread startup and signalled readiness after the
            // worker acknowledged the event-channel warmup. This rendezvous
            // is one-shot and precedes every command, so no later command
            // can be confirmed by it.
            return match self.ready.recv_timeout(self.ack_timeout) {
                Ok(()) => Ok(HookAck::Warmup { ok: true }),
                Err(RecvTimeoutError::Timeout) => Err(SideError::Timeout),
                Err(RecvTimeoutError::Disconnected) => Err(SideError::Closed),
            };
        }
        let id = self.next_id()?;
        self.commands
            .try_send((id, command))
            .map_err(|error| match error {
                TrySendError::Full(_) => SideError::Busy,
                TrySendError::Disconnected(_) => SideError::Closed,
            })?;
        await_ack(&self.acks, id, self.ack_timeout)
    }

    fn signals(&self) -> HookSignalsSnapshot {
        self.signals.snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.gate)
    }

    fn join(&mut self) -> JoinStatus {
        match self.done.recv_timeout(self.join_timeout) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => JoinStatus::Done,
            Err(RecvTimeoutError::Timeout) => JoinStatus::Timeout,
        }
    }
}

impl ThreadedHookSide {
    /// Feeds one raw event to the callback on the hook thread
    /// (software-only affordance for threaded tests; 0011b replaces it with
    /// the installed hook).
    ///
    /// # Errors
    /// Returns [`SideError::Busy`] while the feed channel is full.
    pub fn try_feed(&mut self, raw: RawKeyboard) -> Result<(), SideError> {
        self.feed.try_send(raw).map_err(|error| match error {
            TrySendError::Full(_) => SideError::Busy,
            TrySendError::Disconnected(_) => SideError::Closed,
        })
    }
}

impl fmt::Debug for ThreadedHookSide {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ThreadedHookSide([REDACTED])")
    }
}

/// Threaded worker side: the core runs on its own thread with the §4 loop
/// (`try_recv` control, then `recv_timeout(tick)` on the event channel).
/// Commands travel with a never-reused id and acknowledgements are matched
/// against it, so a late ack of an abandoned command (for example a cleanup
/// whose bounded wait expired) can never confirm a later `Stop` or `Close`.
pub struct ThreadedWorkerSide {
    route_gate: Arc<Gate>,
    cleanup_gate: Arc<Gate>,
    signals: Arc<WorkerSignals>,
    commands: SyncSender<(u64, WorkerCommand)>,
    acks: Receiver<(u64, WorkerAck)>,
    done: Receiver<()>,
    next_command_id: u64,
    ack_timeout: Duration,
    cleanup_ack_timeout: Duration,
    join_timeout: Duration,
}

impl ThreadedWorkerSide {
    /// Allocates the next never-reused command id; see
    /// [`ThreadedHookSide::next_id`] for the burned-id rule.
    fn next_id(&mut self) -> Result<u64, SideError> {
        let id = self
            .next_command_id
            .checked_add(1)
            .ok_or(SideError::Closed)?;
        self.next_command_id = id;
        Ok(id)
    }

    fn send_bounded(
        &mut self,
        command: WorkerCommand,
        wait: Duration,
    ) -> Result<WorkerAck, SideError> {
        let id = self.next_id()?;
        self.commands
            .try_send((id, command))
            .map_err(|error| match error {
                TrySendError::Full(_) => SideError::Busy,
                TrySendError::Disconnected(_) => SideError::Closed,
            })?;
        await_ack(&self.acks, id, wait)
    }
}

impl WorkerSide for ThreadedWorkerSide {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        self.send_bounded(command, self.ack_timeout)
    }

    fn send_cleanup(&mut self, cleanup: Epoch) -> Result<WorkerAck, SideError> {
        self.send_bounded(WorkerCommand::Cleanup(cleanup), self.cleanup_ack_timeout)
    }

    fn signals(&self) -> WorkerSignalsSnapshot {
        self.signals.snapshot()
    }

    fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.route_gate)
    }

    fn cleanup_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.cleanup_gate)
    }

    fn join(&mut self) -> JoinStatus {
        match self.done.recv_timeout(self.join_timeout) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => JoinStatus::Done,
            Err(RecvTimeoutError::Timeout) => JoinStatus::Timeout,
        }
    }
}

impl fmt::Debug for ThreadedWorkerSide {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ThreadedWorkerSide([REDACTED])")
    }
}

/// Spawns the H and W threads around the supplied cores (W first, matching
/// ADR 0011 §5 prepare order) and returns the two transports. The event
/// receiver must be the other end of the sender inside the hook core's
/// publisher.
pub fn spawn_threaded<P, S, C>(
    hook_core: HookCore<P, C>,
    worker_core: WorkerCore<S, C>,
    events: Receiver<EventSlot>,
    config: &SessionConfig,
) -> (ThreadedHookSide, ThreadedWorkerSide)
where
    P: Publisher + Send + 'static,
    S: Sink + Send + 'static,
    C: Clock + Send + 'static,
{
    let hook_gate = hook_core.route_gate();
    let hook_signals = hook_core.signals_handle();
    let route_gate = worker_core.route_gate();
    let cleanup_gate = worker_core.cleanup_gate();
    let worker_signals = worker_core.signals_handle();

    let (hook_commands_tx, hook_commands_rx) = controlled_channel::<(u64, HookCommand)>(config);
    // Bounded acknowledgement queues (the control capacity): an ack
    // backlog can never grow without limit, and the core threads never
    // block on a full queue. A dropped ack can only be one whose await
    // already expired or was abandoned — the owner awaits one command at
    // a time and drains stale ids on the next await, so losing an entry
    // just fails that later bounded wait closed.
    let (hook_acks_tx, hook_acks_rx) = controlled_channel::<(u64, HookAck)>(config);
    let (hook_done_tx, hook_done_rx) = std::sync::mpsc::channel::<()>();
    let (hook_ready_tx, hook_ready_rx) = std::sync::mpsc::channel::<()>();
    let (feed_tx, feed_rx) = std::sync::mpsc::sync_channel::<RawKeyboard>(config.event_capacity);
    let (worker_commands_tx, worker_commands_rx) =
        controlled_channel::<(u64, WorkerCommand)>(config);
    let (worker_acks_tx, worker_acks_rx) = controlled_channel::<(u64, WorkerAck)>(config);
    let (worker_done_tx, worker_done_rx) = std::sync::mpsc::channel::<()>();
    let (warmup_tx, warmup_rx) = std::sync::mpsc::channel::<()>();

    let tick = config.worker_tick;
    let ack_timeout = config.ack_timeout;
    // The owner's cleanup wait budget: the worker's whole synchronous pass
    // is bounded by the cleanup deadline, so the ack wait never exceeds it
    // (and still respects a smaller generic ack timeout).
    let cleanup_ack_timeout = ack_timeout.min(Duration::from_nanos(config.cleanup_budget_nanos));

    // W: startup warmup is a blocking receive on both receivers, then the
    // pass-off loop of §4.
    let worker_thread = thread::spawn(move || {
        worker_thread_main(
            worker_core,
            WorkerChannels {
                events,
                commands: worker_commands_rx,
                acks: worker_acks_tx,
                done: worker_done_tx,
                warmup: warmup_tx,
            },
            tick,
            ack_timeout,
        );
    });

    // H: publishes the warmup marker from its own thread, waits for W's
    // acknowledgement, then serves commands and the software event feed.
    let hook_thread = thread::spawn(move || {
        hook_thread_main(
            hook_core,
            HookChannels {
                commands: hook_commands_rx,
                acks: hook_acks_tx,
                done: hook_done_tx,
                ready: hook_ready_tx,
                warmup_ack: warmup_rx,
                feed: feed_rx,
            },
            tick,
            ack_timeout,
        );
    });

    drop(hook_thread);
    drop(worker_thread);

    (
        ThreadedHookSide {
            gate: hook_gate,
            signals: hook_signals,
            commands: hook_commands_tx,
            acks: hook_acks_rx,
            ready: hook_ready_rx,
            feed: feed_tx,
            done: hook_done_rx,
            next_command_id: 0,
            ack_timeout,
            join_timeout: config.join_timeout,
        },
        ThreadedWorkerSide {
            route_gate,
            cleanup_gate,
            signals: worker_signals,
            commands: worker_commands_tx,
            acks: worker_acks_rx,
            done: worker_done_rx,
            next_command_id: 0,
            ack_timeout,
            cleanup_ack_timeout,
            join_timeout: config.join_timeout,
        },
    )
}

/// The W thread's channel ends, moved into the thread.
struct WorkerChannels {
    events: Receiver<EventSlot>,
    commands: Receiver<(u64, WorkerCommand)>,
    acks: SyncSender<(u64, WorkerAck)>,
    done: std::sync::mpsc::Sender<()>,
    warmup: std::sync::mpsc::Sender<()>,
}

/// The W thread body: warmup handshake, then the §4 loop. Every
/// acknowledgement carries the id of the command that produced it, and is
/// queued non-blocking: a full bounded ack queue drops the entry rather
/// than stalling this thread against `Stop`.
fn worker_thread_main<S, C>(
    mut core: WorkerCore<S, C>,
    channels: WorkerChannels,
    tick: Duration,
    ack_timeout: Duration,
) where
    S: Sink,
    C: Clock,
{
    let WorkerChannels {
        events,
        commands,
        acks,
        done,
        warmup,
    } = channels;
    let started = match commands.recv_timeout(ack_timeout) {
        Ok((id, WorkerCommand::Warmup)) => match events.recv_timeout(ack_timeout) {
            Ok(slot) => {
                core.on_message(slot);
                warmup.send(()).is_ok().then_some(id)
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => None,
        },
        Ok((_, _)) | Err(_) => None,
    };
    let Some(warmup_id) = started else {
        let _ = done.send(());
        return;
    };
    let _ = acks.try_send((
        warmup_id,
        WorkerAck::Warmup {
            held: core.held_len(),
        },
    ));
    loop {
        match commands.try_recv() {
            Ok((id, command)) => {
                let ack = core.on_command(command);
                let _ = acks.try_send((id, ack));
                if matches!(command, WorkerCommand::Stop) {
                    break;
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => break,
        }
        match events.recv_timeout(tick) {
            Ok(slot) => core.on_message(slot),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }
    let _ = done.send(());
}

/// The H thread's channel ends, moved into the thread.
struct HookChannels {
    commands: Receiver<(u64, HookCommand)>,
    acks: SyncSender<(u64, HookAck)>,
    done: std::sync::mpsc::Sender<()>,
    ready: std::sync::mpsc::Sender<()>,
    warmup_ack: Receiver<()>,
    feed: Receiver<RawKeyboard>,
}

/// The H thread body: warmup publication and acknowledgement wait, then the
/// command loop with the software-only raw event feed. Every acknowledgement
/// carries the id of the command that produced it, and is queued
/// non-blocking: a full bounded ack queue drops the entry rather than
/// stalling this thread against `Stop`.
fn hook_thread_main<P, C>(
    mut core: HookCore<P, C>,
    channels: HookChannels,
    tick: Duration,
    ack_timeout: Duration,
) where
    P: Publisher,
    C: Clock,
{
    let HookChannels {
        commands,
        acks,
        done,
        ready,
        warmup_ack,
        feed,
    } = channels;
    let warmup_result = core.on_command(HookCommand::Warmup);
    let warmed = matches!(warmup_result, HookAck::Warmup { ok: true });
    let acknowledged = warmed && matches!(warmup_ack.recv_timeout(ack_timeout), Ok(()));
    if !acknowledged {
        let _ = done.send(());
        return;
    }
    let _ = ready.send(());
    loop {
        match commands.recv_timeout(tick) {
            Ok((id, command)) => {
                let ack = core.on_command(command);
                let _ = acks.try_send((id, ack));
                if matches!(command, HookCommand::Stop) {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        while let Ok(raw) = feed.try_recv() {
            let _verdict = core.on_keyboard(raw);
        }
    }
    let _ = done.send(());
}

fn controlled_channel<T>(config: &SessionConfig) -> (SyncSender<T>, Receiver<T>) {
    std::sync::mpsc::sync_channel(config.control_capacity)
}

/// Stops both sides in reverse spawn order (hook, then worker) with
/// bounded joins; used by every prepare-failure path.
fn stop_sides<H: HookSide, W: WorkerSide>(hook: &mut H, worker: &mut W) {
    let _ = hook.send(HookCommand::Stop);
    let _ = worker.send(WorkerCommand::Stop);
    let _ = hook.join();
    let _ = worker.join();
}

/// Why a session retired. Terminal: a retired session never reopens; only
/// teardown, then a fresh prepare. Categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetireReason {
    /// The drain deadline expired; no cleanup was attempted (§5 step 4).
    DrainTimeout,
    /// The cleanup gate failed to drain under its deadline.
    CleanupDrainTimeout,
    /// Cleanup could not release every held control.
    CleanupIncomplete,
    /// The hook core latched.
    HookLatched(LatchReason),
    /// The worker core faulted.
    WorkerFaulted(WorkerFault),
    /// Observation loss (session change, desktop switch, suspected removal).
    ObservationLoss,
    /// A normal close lost a race and was escalated to a fault.
    ContendedClose,
    /// Activation failed and rolled back through a close.
    ActivateFailed,
    /// A gate refused to open (exhaustion).
    GateRejected,
    /// A fault-path close without a more specific cause.
    FaultedClose,
    /// An activate precondition failed (held input not clean, previous gate
    /// not drained).
    PreconditionHeld,
    /// A side transport was lost mid-lifecycle.
    SideClosed,
}

/// What teardown could not confirm. Reported, never hidden (§5 teardown).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeardownGap {
    /// The hook stop command could not be delivered.
    HookStop,
    /// The hook thread missed its join deadline.
    HookJoin,
    /// The worker stop command could not be delivered.
    WorkerStop,
    /// The worker thread missed its join deadline.
    WorkerJoin,
}

/// Opaque identity of one route activation (one opened route-gate epoch);
/// ADR 0014 §1.
///
/// Wraps the `Epoch` of one successful `route_gate.open()` in `activate`.
/// Gate instances come from a process-wide counter that never repeats, and
/// the open state only grows within a gate, so every route opened in the
/// process has a distinct `RouteId` — across sessions, across rebuilt gates
/// and across reactivations of one session. Two fresh sessions whose first
/// opens carry the same generation number still differ in instance.
///
/// No public constructor and no numeric accessor: its only operation is
/// `==`. It is not an `Epoch` mapping — no ticket or engine identity can be
/// derived from it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RouteId(Epoch);

impl fmt::Debug for RouteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RouteId([REDACTED])")
    }
}

/// What began one close; ADR 0014 §2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseOrigin {
    /// Owner-initiated `begin_close(Normal)`.
    Owner,
    /// Owner-initiated fault close `begin_close(Fault)`.
    OwnerFault,
    /// `begin_close(ObservationLoss)`, or observation loss recorded while
    /// active.
    ObservationLoss,
    /// A latch or fault observed by `pump` while active (the M2 fault
    /// close).
    Spontaneous,
    /// A failed activation rolled back through a close.
    ActivationRollback,
    /// `teardown` closed an active route.
    Teardown,
}

/// One drain's outcome; ADR 0014 §2. `Abandoned` means the close ended
/// without a confirmed drain by a path other than the deadline; it is never
/// success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainFact {
    /// No drain was ever awaited for this gate.
    NotStarted,
    /// The drain is awaited under its deadline.
    Pending,
    /// Drain confirmed through `Gate::is_drained`.
    Drained,
    /// The drain deadline expired first.
    DeadlineExpired,
    /// The close ended (forced retirement) before any drain confirmation.
    Abandoned,
}

/// Evidence of the one cleanup pass; ADR 0014 §2.
///
/// [`CleanupEvidence::Clean`] means the worker acknowledged a pass in which
/// the sink **accepted** every release and the held set confirmed empty.
/// With `FakeSink`, "accepted" is a scripted `Ok`; with a future native
/// sink it would be insertion (ADR 0012 §4: insertion is not delivery). It
/// is never delivery, application receipt, physical key state, input
/// authority or readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupEvidence {
    /// No cleanup pass was dispatched.
    NotRun,
    /// Every release was accepted by the sink and the held set confirmed
    /// empty.
    Clean,
    /// At least one control remained held after the pass.
    Incomplete {
        /// Held controls the acknowledgement reported remaining.
        held: usize,
    },
    /// The cleanup dispatch was not acknowledged: a transport failure, the
    /// bounded wait expiring, or a non-cleanup acknowledgement. Final: a
    /// late acknowledgement is discarded by the correlated transport
    /// (`await_ack`) and no later observation can upgrade it.
    Unacknowledged,
}

/// What teardown confirmed; ADR 0014 §2. [`TeardownFact::Stopped`] records
/// confirmed side shutdown (both stops acknowledged and both joins
/// confirmed), independently of the returned `SessionState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeardownFact {
    /// Teardown has not completed an attempt.
    NotRun,
    /// Both stop commands were delivered and both joins confirmed.
    Stopped,
    /// The named confirmation was missed.
    Incomplete(TeardownGap),
}

/// The per-route close report; ADR 0014 §2. One immutable record of the
/// facts of one close. Each field is written once, by the owner code path
/// that observed that fact, and is never derived from retire-reason
/// precedence. The report survives retirement and teardown (F5) and is
/// discarded only when the next route opens (F1).
///
/// The fields are independent facts mandated one-for-one by ADR 0014 §2;
/// each sticky boolean is its own observation, so they are held as separate
/// fields rather than a flags word.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CloseReport {
    route: RouteId,
    origin: CloseOrigin,
    route_drain: DrainFact,
    cleanup: CleanupEvidence,
    cleanup_drain: DrainFact,
    hook_latch: Option<LatchReason>,
    worker_fault: Option<WorkerFault>,
    observation_loss: bool,
    contended_close: bool,
    side_lost: bool,
    cleanup_gate_rejected: bool,
    retirement: Option<RetireReason>,
    settled: bool,
    teardown: TeardownFact,
}

impl fmt::Debug for CloseReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted by hand: the route identity never renders (E24). Every
        // other field is a category or a count.
        formatter
            .debug_struct("CloseReport")
            .field("route", &self.route)
            .field("origin", &self.origin)
            .field("route_drain", &self.route_drain)
            .field("cleanup", &self.cleanup)
            .field("cleanup_drain", &self.cleanup_drain)
            .field("hook_latch", &self.hook_latch)
            .field("worker_fault", &self.worker_fault)
            .field("observation_loss", &self.observation_loss)
            .field("contended_close", &self.contended_close)
            .field("side_lost", &self.side_lost)
            .field("cleanup_gate_rejected", &self.cleanup_gate_rejected)
            .field("retirement", &self.retirement)
            .field("settled", &self.settled)
            .field("teardown", &self.teardown)
            .finish()
    }
}

impl CloseReport {
    /// The route this report answers for.
    #[must_use]
    pub const fn route(self) -> RouteId {
        self.route
    }

    /// What began this close.
    #[must_use]
    pub const fn origin(self) -> CloseOrigin {
        self.origin
    }

    /// The route gate's drain fact. Never [`DrainFact::NotStarted`] for a
    /// report that exists.
    #[must_use]
    pub const fn route_drain(self) -> DrainFact {
        self.route_drain
    }

    /// The cleanup pass evidence.
    #[must_use]
    pub const fn cleanup(self) -> CleanupEvidence {
        self.cleanup
    }

    /// The cleanup gate's drain fact.
    #[must_use]
    pub const fn cleanup_drain(self) -> DrainFact {
        self.cleanup_drain
    }

    /// The first hook latch observed during this close, if any.
    #[must_use]
    pub const fn hook_latch(self) -> Option<LatchReason> {
        self.hook_latch
    }

    /// The first worker fault observed during this close, if any.
    #[must_use]
    pub const fn worker_fault(self) -> Option<WorkerFault> {
        self.worker_fault
    }

    /// Whether observation loss was recorded during this route's lifetime.
    #[must_use]
    pub const fn observation_loss(self) -> bool {
        self.observation_loss
    }

    /// Whether the normal close lost a gate race and was escalated to a
    /// fault.
    #[must_use]
    pub const fn contended_close(self) -> bool {
        self.contended_close
    }

    /// Whether the `Deactivate` or `Close` transport failed during this
    /// close.
    #[must_use]
    pub const fn side_lost(self) -> bool {
        self.side_lost
    }

    /// Whether the cleanup gate refused to open for this close's cleanup
    /// pass.
    #[must_use]
    pub const fn cleanup_gate_rejected(self) -> bool {
        self.cleanup_gate_rejected
    }

    /// The first retirement recorded before another route opens, including
    /// retirement after this close settled while `Ready`. Never overwritten
    /// or dropped by a later `teardown`.
    #[must_use]
    pub const fn retirement(self) -> Option<RetireReason> {
        self.retirement
    }

    /// Whether the close path has left `Draining`/`Cleaning` (to `Ready` or
    /// `Retired`).
    #[must_use]
    pub const fn is_settled(self) -> bool {
        self.settled
    }

    /// The first completed teardown attempt's outcome, when a report
    /// existed for it.
    #[must_use]
    pub const fn teardown(self) -> TeardownFact {
        self.teardown
    }

    /// The ADR 0014 §3 confirmation predicate:
    ///
    /// ```text
    /// route_drain == Drained and cleanup == Clean and cleanup_drain == Drained
    /// and teardown == Stopped and not contended_close and not side_lost
    /// and not cleanup_gate_rejected and origin != ActivationRollback
    /// ```
    ///
    /// # Meaning
    ///
    /// `true` means: every route reservation drained, the worker
    /// acknowledged a cleanup pass in which the sink accepted every release
    /// and the held set confirmed empty, every cleanup reservation drained,
    /// and both sides stopped and joined. With `FakeSink`, "accepted" is a
    /// scripted `Ok`; with a future native sink it would be insertion
    /// (ADR 0012 §4). It is **never** delivery, application receipt,
    /// physical key state, input authority or readiness.
    ///
    /// `retirement`, `hook_latch`, `worker_fault` and `observation_loss`
    /// are deliberately not inputs: they are safety facts for the owner to
    /// act on (ADR 0013 §5 latches the lifecycle on them), not cleanup
    /// evidence. A faulted close with confirmed clean cleanup confirms, and
    /// its latch stays visible beside it.
    ///
    /// `teardown == Stopped` is required, so this is false before teardown,
    /// after a `TeardownIncomplete`, and for any session whose threads (if
    /// any) were not confirmed joined. `contended_close`, `side_lost`,
    /// `cleanup_gate_rejected` and `origin == ActivationRollback` are
    /// anomalies that exclude confirmation even when cleanup reported
    /// `Clean` — trusting a transport or gate state already shown
    /// inconsistent would not fail closed.
    #[must_use]
    pub const fn software_cleanup_confirmed(self) -> bool {
        matches!(self.route_drain, DrainFact::Drained)
            && matches!(self.cleanup, CleanupEvidence::Clean)
            && matches!(self.cleanup_drain, DrainFact::Drained)
            && matches!(self.teardown, TeardownFact::Stopped)
            && !self.contended_close
            && !self.side_lost
            && !self.cleanup_gate_rejected
            && !matches!(self.origin, CloseOrigin::ActivationRollback)
    }
}

/// The owner lifecycle state. Epochs and deadlines are redacted in Debug
/// output.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SessionState {
    /// Before `assemble`.
    Unprepared,
    /// Gates built, threads warmed, no route.
    Ready,
    /// Routing under the gate epoch.
    Active {
        /// The open route epoch.
        gate: Epoch,
    },
    /// Waiting for the route gate to drain.
    Draining {
        /// The closed or faulted epoch.
        gate: Epoch,
        /// Whether the close went through the fault path.
        faulted: bool,
        /// Drain deadline on the session clock.
        deadline: Timestamp,
    },
    /// Cleanup pass dispatched; waiting for the cleanup gate to drain.
    Cleaning {
        /// The cleanup epoch.
        cleanup: Epoch,
        /// Whether the session will retire after draining.
        faulted: bool,
        /// Cleanup-drain deadline on the session clock.
        deadline: Timestamp,
    },
    /// Terminal. Never reopens.
    Retired(RetireReason),
    /// Teardown completed.
    Stopped,
    /// Teardown could not be confirmed.
    TeardownIncomplete(TeardownGap),
}

impl fmt::Debug for SessionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unprepared => formatter.write_str("SessionState::Unprepared"),
            Self::Ready => formatter.write_str("SessionState::Ready"),
            Self::Active { .. } => formatter.write_str("SessionState::Active([REDACTED])"),
            Self::Draining { faulted, .. } => {
                write!(
                    formatter,
                    "SessionState::Draining([REDACTED], faulted: {faulted})"
                )
            }
            Self::Cleaning { faulted, .. } => {
                write!(
                    formatter,
                    "SessionState::Cleaning([REDACTED], faulted: {faulted})"
                )
            }
            Self::Retired(reason) => write!(formatter, "SessionState::Retired({reason:?})"),
            Self::Stopped => formatter.write_str("SessionState::Stopped"),
            Self::TeardownIncomplete(gap) => {
                write!(formatter, "SessionState::TeardownIncomplete({gap:?})")
            }
        }
    }
}

/// Why the session API refused an operation. Categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// The state does not allow this operation.
    NotReady,
    /// A route is already active.
    AlreadyActive,
    /// No route is active.
    NotActive,
    /// The gate open raced another editor.
    GateContended,
    /// Activation failed and rolled back; the session retired.
    ActivationFailed,
}

/// Why preparation failed. Categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareError {
    /// The supplied engine was not local (already active or faulted).
    EngineNotLocal,
    /// The supplied engine still held queued events.
    EngineQueueNotEmpty,
    /// The supplied engine is not the capacity-1 admission shape.
    EngineCapacityWrong,
    /// A gate identity could not be allocated.
    GateConstruction,
    /// The hook and worker sides are not wired over one shared route gate
    /// with a distinct dedicated cleanup gate (miswired transports).
    GateMiswired,
    /// The worker side failed warmup.
    WorkerWarmup,
    /// The hook side failed warmup.
    HookWarmup,
}

/// Validates an owner-supplied engine for prepare: local, empty, capacity 1.
/// Construction of the worker core must refuse anything else.
#[must_use]
pub fn engine_ready_for_prepare(engine: &EngineSnapshot) -> Option<PrepareError> {
    if engine.capacity != crate::ENGINE_QUEUE_CAPACITY {
        return Some(PrepareError::EngineCapacityWrong);
    }
    if engine.queued != 0 {
        return Some(PrepareError::EngineQueueNotEmpty);
    }
    if !matches!(engine.state, EngineState::Local) {
        return Some(PrepareError::EngineNotLocal);
    }
    None
}

/// What triggered a close.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseCause {
    /// Owner-initiated normal close.
    Normal,
    /// Observation loss: fault, latch H, record the D3 refusal.
    ObservationLoss,
    /// A latch or fault was observed: fault and retire.
    Fault,
}

/// Tuning of one session. All defaults match ADR 0011.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionConfig {
    /// Event-channel capacity (128).
    pub event_capacity: usize,
    /// Control-channel capacity (8).
    pub control_capacity: usize,
    /// Worker event receive tick (10 ms); sets control latency only.
    pub worker_tick: Duration,
    /// Drain deadline per close, in nanoseconds.
    pub drain_budget_nanos: u64,
    /// Cleanup pass deadline per close, in nanoseconds (worker side).
    pub cleanup_budget_nanos: u64,
    /// Cleanup-gate drain deadline per close, in nanoseconds (owner side).
    pub cleanup_drain_budget_nanos: u64,
    /// Command acknowledgement timeout.
    pub ack_timeout: Duration,
    /// Join deadline per side at teardown.
    pub join_timeout: Duration,
    /// Pause between pumps for threaded owners; `None` for fake-clock sims.
    pub park: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            event_capacity: crate::EVENT_CHANNEL_CAPACITY,
            control_capacity: crate::CONTROL_CHANNEL_CAPACITY,
            worker_tick: Duration::from_millis(10),
            drain_budget_nanos: 250_000_000,
            cleanup_budget_nanos: 250_000_000,
            cleanup_drain_budget_nanos: 250_000_000,
            ack_timeout: Duration::from_secs(2),
            join_timeout: Duration::from_secs(2),
            park: Some(Duration::from_millis(1)),
        }
    }
}

/// The session owner. Generic over the two command transports and the clock.
///
/// The owner never sends on the event channel and never mutates either
/// ledger; it opens and closes gates, sequences commands (worker before hook
/// on activate), observes the shared signals, and owns every deadline.
pub struct KeyboardSession<H: HookSide, W: WorkerSide, C: Clock> {
    state: SessionState,
    hook: H,
    worker: W,
    route_gate: Arc<Gate>,
    cleanup_gate: Arc<Gate>,
    clock: C,
    config: SessionConfig,
    last_held: usize,
    last_route_epoch: Option<Epoch>,
    retire_reason: Option<RetireReason>,
    observation_loss: bool,
    route: Option<RouteId>,
    report: Option<CloseReport>,
}

impl<H: HookSide, W: WorkerSide, C: Clock> KeyboardSession<H, W, C> {
    /// Runs the prepare warmup handshake over pre-built sides and enters
    /// `Ready`. On failure the sides are stopped (hook first, then worker —
    /// the reverse of spawn order) and the error is returned.
    ///
    /// # Same clock domain
    ///
    /// `clock` must read the same monotonic domain as the clock injected
    /// into both cores: H stamps publications, W reads admission `now`, and
    /// this owner compares every drain and cleanup deadline against
    /// readings of one clock. Supplying a clock whose origin differs from
    /// the cores' clocks voids every deadline comparison in this session.
    /// [`prepare_threaded`] constructs one [`StdClock`] and clones it into
    /// both cores and the owner for exactly this reason.
    ///
    /// # Errors
    /// Returns the wiring or first warmup failure; see [`PrepareError`].
    pub fn assemble(
        config: SessionConfig,
        clock: C,
        mut hook: H,
        mut worker: W,
    ) -> Result<Self, PrepareError> {
        let hook_route = hook.route_gate();
        let worker_route = worker.route_gate();
        let cleanup_gate = worker.cleanup_gate();
        // M3: both cores must fault and reserve on one shared route gate,
        // and the cleanup gate must be a distinct gate. A hook on a
        // different route would publish under epochs the worker never
        // accepts; a cleanup gate shared with the route would spend route
        // authority on cleanup releases.
        if !Arc::ptr_eq(&hook_route, &worker_route) || Arc::ptr_eq(&worker_route, &cleanup_gate) {
            stop_sides(&mut hook, &mut worker);
            return Err(PrepareError::GateMiswired);
        }
        let mut session = Self {
            state: SessionState::Unprepared,
            hook,
            worker,
            route_gate: worker_route,
            cleanup_gate,
            clock,
            config,
            last_held: 0,
            last_route_epoch: None,
            retire_reason: None,
            observation_loss: false,
            route: None,
            report: None,
        };
        if let Ok(WorkerAck::Warmup { held: 0 }) = session.worker.send(WorkerCommand::Warmup) {
        } else {
            session.stop_sides_for_prepare_failure();
            return Err(PrepareError::WorkerWarmup);
        }
        if let Ok(HookAck::Warmup { ok: true }) = session.hook.send(HookCommand::Warmup) {
        } else {
            session.stop_sides_for_prepare_failure();
            return Err(PrepareError::HookWarmup);
        }
        session.state = SessionState::Ready;
        Ok(session)
    }

    fn stop_sides_for_prepare_failure(&mut self) {
        stop_sides(&mut self.hook, &mut self.worker);
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Whether observation loss was recorded (D3: this session refuses
    /// reactivation; a replacement needs a fresh prepare and a reviewed
    /// rebaseline policy).
    #[must_use]
    pub const fn observation_loss_recorded(&self) -> bool {
        self.observation_loss
    }

    /// The route gate (shared with both cores).
    #[must_use]
    pub fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.route_gate)
    }

    /// The dedicated cleanup gate.
    #[must_use]
    pub fn cleanup_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.cleanup_gate)
    }

    /// Held controls reported by the worker's latest acknowledgement.
    #[must_use]
    pub const fn worker_held(&self) -> usize {
        self.last_held
    }

    /// The route opened most recently by `activate` (including one that was
    /// rolled back); ADR 0014 §1. `None` until a route-gate open succeeds.
    /// Never cleared: it outlives the route's close, retirement and
    /// teardown, and is replaced only by the next successful open.
    #[must_use]
    pub const fn route_id(&self) -> Option<RouteId> {
        self.route
    }

    /// The close report of exactly `route`; ADR 0014 §1. `None` if `route`
    /// is not this session's latest route, or if that route has not begun
    /// to close (F2: no report exists while the route is active). A report
    /// survives retirement and teardown (F5); `into_parts` consumes the
    /// session, so read the report first. A session never answers for
    /// another session's `RouteId` (F4: gate instances differ).
    #[must_use]
    pub fn close_report(&self, route: RouteId) -> Option<CloseReport> {
        self.report.filter(|report| report.route == route)
    }

    /// Mutable access to the hook side transport (driving software events,
    /// feeding the threaded test rig).
    pub fn hook_side(&mut self) -> &mut H {
        &mut self.hook
    }

    /// Mutable access to the worker side transport (pumping the event
    /// channel in direct mode).
    pub fn worker_side(&mut self) -> &mut W {
        &mut self.worker
    }

    /// Activates: open the route gate, activate the worker (which mints the
    /// engine route), then activate the hook. The worker goes first so H
    /// never publishes to an epoch W does not know. Any failure rolls back
    /// through a fault-path close and retires the session.
    ///
    /// # Errors
    /// Returns [`SessionError::NotReady`] outside `Ready` (the session may
    /// have retired), [`SessionError::AlreadyActive`] while active.
    pub fn activate(&mut self) -> Result<SessionState, SessionError> {
        match self.state {
            SessionState::Ready => {}
            SessionState::Active { .. } => return Err(SessionError::AlreadyActive),
            _ => return Err(SessionError::NotReady),
        }
        // Preconditions (§5): no latch, clean held set, previous gates
        // drained, no observation loss. Violations retire the session.
        if self.observation_loss {
            self.retire(RetireReason::ObservationLoss);
            return Err(SessionError::NotReady);
        }
        if let Some(reason) = self.hook.signals().latch {
            self.retire(RetireReason::HookLatched(reason));
            return Err(SessionError::NotReady);
        }
        if let Some(fault) = self.worker.signals().fault {
            self.retire(RetireReason::WorkerFaulted(fault));
            return Err(SessionError::NotReady);
        }
        if self.last_held != 0 {
            self.retire(RetireReason::PreconditionHeld);
            return Err(SessionError::NotReady);
        }
        if let Some(previous) = self.last_route_epoch {
            if !self.route_gate.is_drained(previous) {
                self.retire(RetireReason::PreconditionHeld);
                return Err(SessionError::NotReady);
            }
        }
        let epoch = match self.route_gate.open() {
            Ok(epoch) => epoch,
            Err(Rejected::Contended) => return Err(SessionError::GateContended),
            Err(_) => {
                self.retire(RetireReason::GateRejected);
                return Err(SessionError::NotReady);
            }
        };
        // F1 (ADR 0014 §1): the successful open mints the new route's
        // identity and discards the previous route's report in the same
        // call, before any worker or hook command. From here on an earlier
        // close's report is unreadable under any id.
        self.route = Some(RouteId(epoch));
        self.report = None;
        if let Ok(WorkerAck::Activated {
            applied: true,
            held,
        }) = self.worker.send(WorkerCommand::Activate { gate: epoch })
        {
            self.last_held = held;
        } else {
            self.rollback_activation(epoch);
            return Err(SessionError::ActivationFailed);
        }
        if let Ok(HookAck::Activated { applied: true, .. }) =
            self.hook.send(HookCommand::Activate(epoch))
        {
        } else {
            self.rollback_activation(epoch);
            return Err(SessionError::ActivationFailed);
        }
        self.last_route_epoch = Some(epoch);
        self.state = SessionState::Active { gate: epoch };
        Ok(self.state)
    }

    fn rollback_activation(&mut self, epoch: Epoch) {
        self.state = SessionState::Active { gate: epoch };
        self.retire_reason = Some(RetireReason::ActivateFailed);
        if self
            .begin_close_from(CloseCause::Fault, CloseOrigin::ActivationRollback)
            .is_err()
        {
            self.retire(RetireReason::ActivateFailed);
            return;
        }
        let _ = self.settle(SETTLE_PUMP_BOUND);
        if matches!(
            self.state,
            SessionState::Draining { .. } | SessionState::Cleaning { .. }
        ) {
            self.retire(RetireReason::ActivateFailed);
        }
    }

    /// Records lost keyboard observation in any non-terminal state.
    ///
    /// This permanently refuses activation, including when observation is
    /// lost while `Ready`. An active route closes through the fault path;
    /// an existing drain or cleanup still finishes before retirement.
    /// Terminal sessions remain unchanged. This installs no native observer.
    pub fn record_observation_loss(&mut self) -> SessionState {
        if matches!(
            self.state,
            SessionState::Retired(_) | SessionState::Stopped | SessionState::TeardownIncomplete(_)
        ) {
            return self.state;
        }
        self.observation_loss = true;
        self.retire_reason = Some(RetireReason::ObservationLoss);
        self.report_note_observation_loss();
        let _ = self
            .hook
            .send(HookCommand::Latch(LatchReason::ObservationLoss));
        match self.state {
            SessionState::Active { .. } => {
                let _ = self.begin_close_from(CloseCause::Fault, CloseOrigin::ObservationLoss);
            }
            SessionState::Draining { gate, deadline, .. } => {
                self.state = SessionState::Draining {
                    gate,
                    deadline,
                    faulted: true,
                };
            }
            SessionState::Cleaning {
                cleanup, deadline, ..
            } => {
                let _ = self.cleanup_gate.fault(cleanup);
                self.state = SessionState::Cleaning {
                    cleanup,
                    deadline,
                    faulted: true,
                };
            }
            _ => self.retire(RetireReason::ObservationLoss),
        }
        self.state
    }

    /// Begins a close or fault: revoke admission at the gate, latch H for
    /// observation loss, deactivate H, close W, and enter `Draining` with
    /// the configured deadline. A `Contended` normal close is escalated to a
    /// fault.
    ///
    /// # Errors
    /// Returns [`SessionError::NotActive`] outside `Active`.
    pub fn begin_close(&mut self, cause: CloseCause) -> Result<SessionState, SessionError> {
        let origin = match cause {
            CloseCause::Normal => CloseOrigin::Owner,
            CloseCause::ObservationLoss => CloseOrigin::ObservationLoss,
            CloseCause::Fault => CloseOrigin::OwnerFault,
        };
        self.begin_close_from(cause, origin)
    }

    /// The close path shared by every origin (ADR 0014 §2): `begin_close`
    /// maps its cause to an origin, and the internal fault paths — the M2
    /// spontaneous close, observation loss while active, activation
    /// rollback and teardown — pass their own. Creates this route's close
    /// report on entry (F2), then runs the unchanged close logic with a
    /// recorder at each observation site.
    fn begin_close_from(
        &mut self,
        cause: CloseCause,
        origin: CloseOrigin,
    ) -> Result<SessionState, SessionError> {
        let SessionState::Active { gate } = self.state else {
            return Err(SessionError::NotActive);
        };
        // F2 (ADR 0014 §1): the report exists from entry to the close path
        // onward, so `close_report(current)` is `None` while the route is
        // active and readable in every state that follows. Creation seeds
        // the sticky observation-loss fact from the session flag: the
        // `record_observation_loss` path sets the flag before it begins
        // this close, and the fresh report must not lose it.
        self.report = self.route.map(|route| CloseReport {
            route,
            origin,
            route_drain: DrainFact::Pending,
            cleanup: CleanupEvidence::NotRun,
            cleanup_drain: DrainFact::NotStarted,
            hook_latch: None,
            worker_fault: None,
            observation_loss: self.observation_loss,
            contended_close: false,
            side_lost: false,
            cleanup_gate_rejected: false,
            retirement: None,
            settled: false,
            teardown: TeardownFact::NotRun,
        });
        let hook_latch = self.hook.signals().latch;
        let worker_fault = self.worker.signals().fault;
        // First signal observation of this close (ADR 0014 §2 recording
        // table): the first value seen for each field, independently.
        if let Some(reason) = hook_latch {
            self.report_note_hook_latch(reason);
        }
        if let Some(fault) = worker_fault {
            self.report_note_worker_fault(fault);
        }
        let faulted = cause != CloseCause::Normal || hook_latch.is_some() || worker_fault.is_some();
        match cause {
            CloseCause::Normal => {
                if matches!(self.route_gate.close(gate), Err(Rejected::Contended)) {
                    let _ = self.route_gate.fault(gate);
                    self.retire_reason = Some(RetireReason::ContendedClose);
                    self.report_note_contended_close();
                }
            }
            CloseCause::ObservationLoss | CloseCause::Fault => {
                let _ = self.route_gate.fault(gate);
            }
        }
        if cause == CloseCause::ObservationLoss {
            self.observation_loss = true;
            self.report_note_observation_loss();
            let _ = self
                .hook
                .send(HookCommand::Latch(LatchReason::ObservationLoss));
            self.retire_reason = Some(RetireReason::ObservationLoss);
        }
        if self.retire_reason.is_none() {
            if let Some(reason) = hook_latch {
                self.retire_reason = Some(RetireReason::HookLatched(reason));
            } else if let Some(fault) = worker_fault {
                self.retire_reason = Some(RetireReason::WorkerFaulted(fault));
            } else if faulted {
                self.retire_reason = Some(RetireReason::FaultedClose);
            }
        }
        let hook_acknowledged = self.hook.send(HookCommand::Deactivate(gate)).is_ok();
        let worker_closed = self.worker.send(WorkerCommand::Close(gate)).is_ok();
        if !hook_acknowledged || !worker_closed {
            self.retire_reason.get_or_insert(RetireReason::SideClosed);
            self.report_note_side_lost();
        }
        self.last_route_epoch = Some(gate);
        let deadline = Timestamp::from_nanos(
            self.clock
                .now()
                .as_nanos()
                .saturating_add(self.config.drain_budget_nanos),
        );
        self.state = SessionState::Draining {
            gate,
            faulted: self.retire_reason.is_some(),
            deadline,
        };
        Ok(self.state)
    }

    /// Advances the lifecycle one non-blocking step. In `Active` the step
    /// observes the shared latch/fault signals and begins the fault path
    /// automatically when either core has latched or faulted; the drain,
    /// cleanup and retirement then proceed through the normal pump sequence.
    /// The threaded cleanup acknowledgement is bounded by the owner's
    /// cleanup deadline, not the side's generic ack timeout.
    pub fn pump(&mut self) -> SessionState {
        match self.state {
            SessionState::Active { .. } => {
                // M2: a latched hook or faulted worker observed while
                // active must not wait for an owner-initiated close: begin
                // the fault close here, and let the following pumps drain,
                // clean up and retire.
                self.observe_latches();
                if self.retire_reason.is_some() {
                    let _ = self.begin_close_from(CloseCause::Fault, CloseOrigin::Spontaneous);
                }
                self.state
            }
            SessionState::Draining { gate, deadline, .. } => {
                if !self.route_gate.is_drained(gate) {
                    if self.clock.now().as_nanos() >= deadline.as_nanos() {
                        self.report_note_route_drain(DrainFact::DeadlineExpired);
                        self.retire(RetireReason::DrainTimeout);
                        return self.state;
                    }
                    return self.state;
                }
                // The drain observation itself (ADR 0014 §2 recording
                // table): written where `is_drained` was observed.
                self.report_note_route_drain(DrainFact::Drained);
                self.observe_latches();
                let Ok(cleanup) = self.cleanup_gate.open() else {
                    self.report_note_cleanup_gate_rejected();
                    self.retire(RetireReason::GateRejected);
                    return self.state;
                };
                self.report_note_cleanup_drain(DrainFact::Pending);
                if let Ok(WorkerAck::Cleanup { outcome, held }) = self.worker.send_cleanup(cleanup)
                {
                    self.last_held = held;
                    if matches!(outcome, CleanupOutcome::Incomplete) {
                        self.retire_reason
                            .get_or_insert(RetireReason::CleanupIncomplete);
                    }
                    // ADR 0014 §2: `Clean` with a non-empty held set is a
                    // protocol contradiction that fails closed.
                    let evidence = match (outcome, held) {
                        (CleanupOutcome::Clean, 0) => CleanupEvidence::Clean,
                        (CleanupOutcome::Clean | CleanupOutcome::Incomplete, held) => {
                            CleanupEvidence::Incomplete { held }
                        }
                    };
                    self.report_note_cleanup(evidence);
                    let _ = self.cleanup_gate.close(cleanup);
                    let deadline = Timestamp::from_nanos(
                        self.clock
                            .now()
                            .as_nanos()
                            .saturating_add(self.config.cleanup_drain_budget_nanos),
                    );
                    self.state = SessionState::Cleaning {
                        cleanup,
                        faulted: self.retire_reason.is_some(),
                        deadline,
                    };
                } else {
                    // M1: the cleanup dispatch was not acknowledged
                    // (transport failure or the bounded cleanup wait
                    // expiring). The cleanup epoch is open and the worker
                    // may already hold cleanup reservations: close the
                    // epoch — which is how the owner stops a worker that
                    // has not reported — then wait the bounded cleanup
                    // drain before retiring, so a retirement can never run
                    // ahead of an in-flight cleanup guard. The drain
                    // deadline expires into `CleanupDrainTimeout`; a
                    // confirmed drain retires with the observed reason.
                    self.report_note_cleanup(CleanupEvidence::Unacknowledged);
                    self.observe_latches();
                    self.retire_reason.get_or_insert(RetireReason::SideClosed);
                    if self.cleanup_gate.close(cleanup).is_err() {
                        // The epoch already left Open (a racing fault or
                        // editor); fail the gate closed either way.
                        let _ = self.cleanup_gate.fault(cleanup);
                    }
                    let deadline = Timestamp::from_nanos(
                        self.clock
                            .now()
                            .as_nanos()
                            .saturating_add(self.config.cleanup_drain_budget_nanos),
                    );
                    self.state = SessionState::Cleaning {
                        cleanup,
                        faulted: true,
                        deadline,
                    };
                }
                self.state
            }
            SessionState::Cleaning {
                cleanup, deadline, ..
            } => {
                if !self.cleanup_gate.is_drained(cleanup) {
                    if self.clock.now().as_nanos() >= deadline.as_nanos() {
                        self.report_note_cleanup_drain(DrainFact::DeadlineExpired);
                        self.retire(RetireReason::CleanupDrainTimeout);
                        return self.state;
                    }
                    return self.state;
                }
                // The drain observation, then the final signal observation
                // of the close at settlement (ADR 0014 §2).
                self.report_note_cleanup_drain(DrainFact::Drained);
                self.observe_latches();
                match self.retire_reason.take() {
                    Some(reason) => self.retire(reason),
                    None => self.state = SessionState::Ready,
                }
                // The close path left Cleaning for Ready or Retired.
                self.report_note_settled();
                self.state
            }
            _ => self.state,
        }
    }

    /// Pumps until the lifecycle settles (`Ready` or a terminal state) or
    /// `max_pumps` steps pass, parking between steps when configured.
    pub fn settle(&mut self, max_pumps: usize) -> SessionState {
        for _ in 0..max_pumps {
            match self.pump() {
                SessionState::Draining { .. } | SessionState::Cleaning { .. } => {
                    if let Some(park) = self.config.park {
                        thread::sleep(park);
                    }
                }
                settled => return settled,
            }
        }
        self.state
    }

    /// Tears the session down: close, drain and cleanup if active; stop the
    /// hook side, then the worker side (reverse of spawn order); bounded
    /// joins. A drain or cleanup that could not settle before the joins
    /// retires the session with its matching timeout reason (`DrainTimeout`
    /// or `CleanupDrainTimeout`), reported in the final state rather than
    /// hidden behind `Stopped`. Missed stop/join confirmations outrank the
    /// retirement and are reported as `TeardownIncomplete`.
    pub fn teardown(&mut self) -> SessionState {
        match self.state {
            SessionState::Unprepared => {
                self.state = SessionState::Stopped;
                return self.state;
            }
            SessionState::Stopped | SessionState::TeardownIncomplete(_) => {
                return self.state;
            }
            SessionState::Active { .. } => {
                if self
                    .begin_close_from(CloseCause::Normal, CloseOrigin::Teardown)
                    .is_ok()
                {
                    let _ = self.settle(SETTLE_PUMP_BOUND);
                }
            }
            SessionState::Draining { .. } | SessionState::Cleaning { .. } => {
                let _ = self.settle(SETTLE_PUMP_BOUND);
            }
            SessionState::Ready | SessionState::Retired(_) => {}
        }
        let mut forced: Option<RetireReason> = None;
        match self.state {
            SessionState::Draining { .. } => {
                self.retire(RetireReason::DrainTimeout);
                forced = Some(RetireReason::DrainTimeout);
            }
            // L4: a cleanup drain that never confirmed is a cleanup
            // timeout, never a route-drain timeout.
            SessionState::Cleaning { .. } => {
                self.retire(RetireReason::CleanupDrainTimeout);
                forced = Some(RetireReason::CleanupDrainTimeout);
            }
            _ => {}
        }
        let hook_stopped = self.hook.send(HookCommand::Stop).is_ok();
        let worker_stopped = self.worker.send(WorkerCommand::Stop).is_ok();
        let hook_joined = self.hook.join();
        let worker_joined = self.worker.join();
        let gap = if !hook_stopped {
            Some(TeardownGap::HookStop)
        } else if hook_joined == JoinStatus::Timeout {
            Some(TeardownGap::HookJoin)
        } else if !worker_stopped {
            Some(TeardownGap::WorkerStop)
        } else if worker_joined == JoinStatus::Timeout {
            Some(TeardownGap::WorkerJoin)
        } else {
            None
        };
        // ADR 0014 §2.1: record the actual stop/join outcome, independent
        // of the returned state — a forced retirement with confirmed stops
        // and joins still records `Stopped`, while the failed drain keeps
        // confirmation false. The first completed attempt wins; later calls
        // never overwrite it.
        self.report_note_teardown(match gap {
            Some(gap) => TeardownFact::Incomplete(gap),
            None => TeardownFact::Stopped,
        });
        self.state = match gap {
            Some(gap) => SessionState::TeardownIncomplete(gap),
            None => forced.map_or(SessionState::Stopped, SessionState::Retired),
        };
        self.state
    }

    /// Consumes the session and returns both side transports, for callers
    /// that reuse cores (for example carrying H's surviving ledger into a
    /// replacement session).
    ///
    /// The per-route close report (ADR 0014 §1 F5) is readable in every
    /// state that follows a close, `Stopped` and `TeardownIncomplete(_)`
    /// included, but not after the session is consumed: read
    /// [`KeyboardSession::route_id`] and [`KeyboardSession::close_report`]
    /// before calling this. The method itself is unchanged.
    #[must_use]
    pub fn into_parts(self) -> (H, W) {
        (self.hook, self.worker)
    }

    fn observe_latches(&mut self) {
        if let Some(reason) = self.hook.signals().latch {
            self.retire_reason
                .get_or_insert(RetireReason::HookLatched(reason));
            self.report_note_hook_latch(reason);
        }
        if let Some(fault) = self.worker.signals().fault {
            self.retire_reason
                .get_or_insert(RetireReason::WorkerFaulted(fault));
            self.report_note_worker_fault(fault);
        }
    }

    fn retire(&mut self, reason: RetireReason) {
        self.retire_reason = None;
        self.state = SessionState::Retired(reason);
        // ADR 0014 §2: the single funnel for every `Retired` transition
        // records the first retirement, abandons any still-pending drain
        // (a close that ended without a confirmed drain by a path other
        // than the deadline), and settles the close path. Every recorder
        // is a no-op without a report.
        self.report_note_retirement(reason);
        self.report_abandon_pending_drains();
        self.report_note_settled();
    }

    // -----------------------------------------------------------------
    // ADR 0014 §2.1 write-once recorders. Each fact is written through
    // exactly one private recorder, from the owner path that observed it.
    // A write is accepted only from that field's initial or `Pending`
    // value; a second write is ignored, never merged. Facts move toward
    // finality and are never rewritten. Recording never changes
    // `self.state`, `self.retire_reason`, `self.last_held` or any command
    // sent; without a report every recorder is a no-op.
    // -----------------------------------------------------------------

    fn report_note_route_drain(&mut self, fact: DrainFact) {
        if let Some(report) = self.report.as_mut() {
            if matches!(report.route_drain, DrainFact::Pending) {
                report.route_drain = fact;
            }
        }
    }

    fn report_note_cleanup(&mut self, evidence: CleanupEvidence) {
        if let Some(report) = self.report.as_mut() {
            if matches!(report.cleanup, CleanupEvidence::NotRun) {
                report.cleanup = evidence;
            }
        }
    }

    fn report_note_cleanup_drain(&mut self, fact: DrainFact) {
        if let Some(report) = self.report.as_mut() {
            if matches!(
                report.cleanup_drain,
                DrainFact::NotStarted | DrainFact::Pending
            ) {
                report.cleanup_drain = fact;
            }
        }
    }

    fn report_note_hook_latch(&mut self, reason: LatchReason) {
        if let Some(report) = self.report.as_mut() {
            if report.hook_latch.is_none() {
                report.hook_latch = Some(reason);
            }
        }
    }

    fn report_note_worker_fault(&mut self, fault: WorkerFault) {
        if let Some(report) = self.report.as_mut() {
            if report.worker_fault.is_none() {
                report.worker_fault = Some(fault);
            }
        }
    }

    fn report_note_observation_loss(&mut self) {
        if let Some(report) = self.report.as_mut() {
            report.observation_loss = true;
        }
    }

    fn report_note_contended_close(&mut self) {
        if let Some(report) = self.report.as_mut() {
            report.contended_close = true;
        }
    }

    fn report_note_side_lost(&mut self) {
        if let Some(report) = self.report.as_mut() {
            report.side_lost = true;
        }
    }

    fn report_note_cleanup_gate_rejected(&mut self) {
        if let Some(report) = self.report.as_mut() {
            report.cleanup_gate_rejected = true;
        }
    }

    fn report_note_retirement(&mut self, reason: RetireReason) {
        if let Some(report) = self.report.as_mut() {
            if report.retirement.is_none() {
                report.retirement = Some(reason);
            }
        }
    }

    fn report_note_settled(&mut self) {
        if let Some(report) = self.report.as_mut() {
            report.settled = true;
        }
    }

    fn report_note_teardown(&mut self, fact: TeardownFact) {
        if let Some(report) = self.report.as_mut() {
            if matches!(report.teardown, TeardownFact::NotRun) {
                report.teardown = fact;
            }
        }
    }

    /// §2.1: a retirement abandons any *still-pending* drain. A drain that
    /// never started stays `NotStarted` — abandonment means a close ended
    /// while awaiting a confirmation, never that a gate went unopened.
    fn report_abandon_pending_drains(&mut self) {
        if let Some(report) = self.report.as_mut() {
            if matches!(report.route_drain, DrainFact::Pending) {
                report.route_drain = DrainFact::Abandoned;
            }
            if matches!(report.cleanup_drain, DrainFact::Pending) {
                report.cleanup_drain = DrainFact::Abandoned;
            }
        }
    }
}

impl<H: HookSide, W: WorkerSide, C: Clock> fmt::Debug for KeyboardSession<H, W, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyboardSession([REDACTED])")
    }
}

/// Test-only affordances for the ADR 0014 §7 matrix (E1, E21, E22). Not
/// public API: absent from normal builds, invisible outside this crate.
#[cfg(test)]
impl RouteId {
    /// Wraps an arbitrary epoch, for truth-table construction only.
    pub(crate) fn test_from_epoch(epoch: Epoch) -> Self {
        Self(epoch)
    }
}

#[cfg(test)]
impl CloseReport {
    /// Direct field construction for the E21 predicate truth table. The
    /// eight confirmation conjuncts and the four deliberate non-inputs are
    /// varied one at a time; no public constructor exists. The parameter
    /// list is the ADR 0014 §2 field list, one parameter per field.
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub(crate) fn test_report(
        route: RouteId,
        origin: CloseOrigin,
        route_drain: DrainFact,
        cleanup: CleanupEvidence,
        cleanup_drain: DrainFact,
        hook_latch: Option<LatchReason>,
        worker_fault: Option<WorkerFault>,
        observation_loss: bool,
        contended_close: bool,
        side_lost: bool,
        cleanup_gate_rejected: bool,
        retirement: Option<RetireReason>,
        settled: bool,
        teardown: TeardownFact,
    ) -> Self {
        Self {
            route,
            origin,
            route_drain,
            cleanup,
            cleanup_drain,
            hook_latch,
            worker_fault,
            observation_loss,
            contended_close,
            side_lost,
            cleanup_gate_rejected,
            retirement,
            settled,
            teardown,
        }
    }
}

#[cfg(test)]
impl<H: HookSide, W: WorkerSide, C: Clock> KeyboardSession<H, W, C> {
    /// Builds a session left in `Unprepared` (no warmup handshake), for
    /// E1's teardown-from-`Unprepared` branch. Not reachable through the
    /// public API, which is why it exists only here.
    pub(crate) fn test_unprepared(config: SessionConfig, clock: C, hook: H, worker: W) -> Self {
        let route_gate = worker.route_gate();
        let cleanup_gate = worker.cleanup_gate();
        Self {
            state: SessionState::Unprepared,
            hook,
            worker,
            route_gate,
            cleanup_gate,
            clock,
            config,
            last_held: 0,
            last_route_epoch: None,
            retire_reason: None,
            observation_loss: false,
            route: None,
            report: None,
        }
    }

    // E22: direct drives of the private write-once recorders. Each forwards
    // unchanged; the discipline under test lives in the recorder itself.

    pub(crate) fn test_note_route_drain(&mut self, fact: DrainFact) {
        self.report_note_route_drain(fact);
    }

    pub(crate) fn test_note_cleanup(&mut self, evidence: CleanupEvidence) {
        self.report_note_cleanup(evidence);
    }

    pub(crate) fn test_note_cleanup_drain(&mut self, fact: DrainFact) {
        self.report_note_cleanup_drain(fact);
    }

    pub(crate) fn test_note_hook_latch(&mut self, reason: LatchReason) {
        self.report_note_hook_latch(reason);
    }

    pub(crate) fn test_note_worker_fault(&mut self, fault: WorkerFault) {
        self.report_note_worker_fault(fault);
    }

    pub(crate) fn test_note_observation_loss(&mut self) {
        self.report_note_observation_loss();
    }

    pub(crate) fn test_note_contended_close(&mut self) {
        self.report_note_contended_close();
    }

    pub(crate) fn test_note_side_lost(&mut self) {
        self.report_note_side_lost();
    }

    pub(crate) fn test_note_cleanup_gate_rejected(&mut self) {
        self.report_note_cleanup_gate_rejected();
    }

    pub(crate) fn test_note_retirement(&mut self, reason: RetireReason) {
        self.report_note_retirement(reason);
    }

    pub(crate) fn test_note_settled(&mut self) {
        self.report_note_settled();
    }

    pub(crate) fn test_note_teardown(&mut self, fact: TeardownFact) {
        self.report_note_teardown(fact);
    }
}

/// Pump bound for internal settle loops.
const SETTLE_PUMP_BOUND: usize = 512;

/// Prepares a threaded session around an owner-supplied validated engine and
/// sink: fresh gates, warmed channels, W spawned before H, warmup handshake
/// completed. This is the closest 0011a gets to a production constructor; a
/// native sink lands with 0011b.
///
/// # Clock domain
///
/// Exactly one [`StdClock`] is constructed here and cloned into the hook
/// core, the worker core and the owner, so H's publication stamps, W's
/// admission `now` readings and every owner deadline compare readings of
/// one monotonic domain; see [`KeyboardSession::assemble`].
///
/// # Caller uniqueness obligations
///
/// The engine's `InstanceId` must be unique among live engines in this
/// process, and its `PeerId` must name exactly one destination peer. Neither
/// is derived, truncated or recycled here.
///
/// # Errors
/// Returns the first prepare failure; see [`PrepareError`].
pub fn prepare_threaded<S>(
    engine: InputEngine<{ crate::ENGINE_QUEUE_CAPACITY }>,
    sink: S,
    config: SessionConfig,
) -> Result<KeyboardSession<ThreadedHookSide, ThreadedWorkerSide, StdClock>, PrepareError>
where
    S: Sink + Send + 'static,
{
    if let Some(error) = engine_ready_for_prepare(&engine.snapshot()) {
        return Err(error);
    }
    let route_gate = Gate::new().map_err(|_| PrepareError::GateConstruction)?;
    let cleanup_gate = Gate::new().map_err(|_| PrepareError::GateConstruction)?;
    let hook_signals = Arc::new(HookSignals::new());
    let worker_signals = Arc::new(WorkerSignals::new());
    let (event_tx, event_rx) = std::sync::mpsc::sync_channel::<EventSlot>(config.event_capacity);
    // One clock, cloned into every core: the engine's admission contract
    // requires event timestamps and `now` readings to come from the same
    // monotonic domain, which two independently-constructed clocks would
    // violate by their construction gap.
    let clock = StdClock::new();
    let hook_core = HookCore::new(
        Arc::clone(&route_gate),
        StdPublisher::new(event_tx),
        Arc::clone(&hook_signals),
        clock,
    );
    let worker_core = WorkerCore::new(
        engine,
        sink,
        Arc::clone(&route_gate),
        Arc::clone(&cleanup_gate),
        Arc::clone(&worker_signals),
        clock,
        config.cleanup_budget_nanos,
    );
    let (hook, worker) = spawn_threaded(hook_core, worker_core, event_rx, &config);
    KeyboardSession::assemble(config, clock, hook, worker)
}
