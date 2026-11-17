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
/// the real hook.
pub struct ThreadedHookSide {
    gate: Arc<Gate>,
    signals: Arc<HookSignals>,
    commands: SyncSender<HookCommand>,
    acks: Receiver<HookAck>,
    ready: Receiver<()>,
    feed: SyncSender<RawKeyboard>,
    done: Receiver<()>,
    ack_timeout: Duration,
    join_timeout: Duration,
}

impl HookSide for ThreadedHookSide {
    fn send(&mut self, command: HookCommand) -> Result<HookAck, SideError> {
        if matches!(command, HookCommand::Warmup) {
            // H warmed at thread startup and signalled readiness after the
            // worker acknowledged the event-channel warmup.
            return match self.ready.recv_timeout(self.ack_timeout) {
                Ok(()) => Ok(HookAck::Warmup { ok: true }),
                Err(RecvTimeoutError::Timeout) => Err(SideError::Timeout),
                Err(RecvTimeoutError::Disconnected) => Err(SideError::Closed),
            };
        }
        self.commands
            .try_send(command)
            .map_err(|error| match error {
                TrySendError::Full(_) => SideError::Busy,
                TrySendError::Disconnected(_) => SideError::Closed,
            })?;
        match self.acks.recv_timeout(self.ack_timeout) {
            Ok(ack) => Ok(ack),
            Err(RecvTimeoutError::Timeout) => Err(SideError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(SideError::Closed),
        }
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
pub struct ThreadedWorkerSide {
    route_gate: Arc<Gate>,
    cleanup_gate: Arc<Gate>,
    signals: Arc<WorkerSignals>,
    commands: SyncSender<WorkerCommand>,
    acks: Receiver<WorkerAck>,
    done: Receiver<()>,
    ack_timeout: Duration,
    join_timeout: Duration,
}

impl WorkerSide for ThreadedWorkerSide {
    fn send(&mut self, command: WorkerCommand) -> Result<WorkerAck, SideError> {
        self.commands
            .try_send(command)
            .map_err(|error| match error {
                TrySendError::Full(_) => SideError::Busy,
                TrySendError::Disconnected(_) => SideError::Closed,
            })?;
        match self.acks.recv_timeout(self.ack_timeout) {
            Ok(ack) => Ok(ack),
            Err(RecvTimeoutError::Timeout) => Err(SideError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(SideError::Closed),
        }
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

    let (hook_commands_tx, hook_commands_rx) = controlled_channel::<HookCommand>(config);
    let (hook_acks_tx, hook_acks_rx) = std::sync::mpsc::channel::<HookAck>();
    let (hook_done_tx, hook_done_rx) = std::sync::mpsc::channel::<()>();
    let (hook_ready_tx, hook_ready_rx) = std::sync::mpsc::channel::<()>();
    let (feed_tx, feed_rx) = std::sync::mpsc::sync_channel::<RawKeyboard>(config.event_capacity);
    let (worker_commands_tx, worker_commands_rx) = controlled_channel::<WorkerCommand>(config);
    let (worker_acks_tx, worker_acks_rx) = std::sync::mpsc::channel::<WorkerAck>();
    let (worker_done_tx, worker_done_rx) = std::sync::mpsc::channel::<()>();
    let (warmup_tx, warmup_rx) = std::sync::mpsc::channel::<()>();

    let tick = config.worker_tick;
    let ack_timeout = config.ack_timeout;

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
            ack_timeout,
            join_timeout: config.join_timeout,
        },
    )
}

/// The W thread's channel ends, moved into the thread.
struct WorkerChannels {
    events: Receiver<EventSlot>,
    commands: Receiver<WorkerCommand>,
    acks: std::sync::mpsc::Sender<WorkerAck>,
    done: std::sync::mpsc::Sender<()>,
    warmup: std::sync::mpsc::Sender<()>,
}

/// The W thread body: warmup handshake, then the §4 loop.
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
        Ok(WorkerCommand::Warmup) => match events.recv_timeout(ack_timeout) {
            Ok(slot) => {
                core.on_message(slot);
                warmup.send(()).is_ok()
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => false,
        },
        _ => false,
    };
    if !started {
        let _ = done.send(());
        return;
    }
    let _ = acks.send(WorkerAck::Warmup {
        held: core.held_len(),
    });
    loop {
        match commands.try_recv() {
            Ok(command) => {
                let ack = core.on_command(command);
                let _ = acks.send(ack);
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
    commands: Receiver<HookCommand>,
    acks: std::sync::mpsc::Sender<HookAck>,
    done: std::sync::mpsc::Sender<()>,
    ready: std::sync::mpsc::Sender<()>,
    warmup_ack: Receiver<()>,
    feed: Receiver<RawKeyboard>,
}

/// The H thread body: warmup publication and acknowledgement wait, then the
/// command loop with the software-only raw event feed.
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
            Ok(command) => {
                let ack = core.on_command(command);
                let _ = acks.send(ack);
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
}

impl<H: HookSide, W: WorkerSide, C: Clock> KeyboardSession<H, W, C> {
    /// Runs the prepare warmup handshake over pre-built sides and enters
    /// `Ready`. On failure the sides are stopped (hook first, then worker —
    /// the reverse of spawn order) and the error is returned.
    ///
    /// # Errors
    /// Returns the first warmup failure; see [`PrepareError`].
    pub fn assemble(
        config: SessionConfig,
        clock: C,
        hook: H,
        worker: W,
    ) -> Result<Self, PrepareError> {
        let route_gate = hook.route_gate();
        let cleanup_gate = worker.cleanup_gate();
        let mut session = Self {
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
        let _ = self.hook.send(HookCommand::Stop);
        let _ = self.worker.send(WorkerCommand::Stop);
        let _ = self.hook.join();
        let _ = self.worker.join();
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
        if self.begin_close(CloseCause::Fault).is_err() {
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

    /// Begins a close or fault: revoke admission at the gate, latch H for
    /// observation loss, deactivate H, close W, and enter `Draining` with
    /// the configured deadline. A `Contended` normal close is escalated to a
    /// fault.
    ///
    /// # Errors
    /// Returns [`SessionError::NotActive`] outside `Active`.
    pub fn begin_close(&mut self, cause: CloseCause) -> Result<SessionState, SessionError> {
        let SessionState::Active { gate } = self.state else {
            return Err(SessionError::NotActive);
        };
        let hook_latch = self.hook.signals().latch;
        let worker_fault = self.worker.signals().fault;
        let faulted = cause != CloseCause::Normal || hook_latch.is_some() || worker_fault.is_some();
        match cause {
            CloseCause::Normal => {
                if matches!(self.route_gate.close(gate), Err(Rejected::Contended)) {
                    let _ = self.route_gate.fault(gate);
                    self.retire_reason = Some(RetireReason::ContendedClose);
                }
            }
            CloseCause::ObservationLoss | CloseCause::Fault => {
                let _ = self.route_gate.fault(gate);
            }
        }
        if cause == CloseCause::ObservationLoss {
            self.observation_loss = true;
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

    /// Advances the lifecycle one non-blocking step (the threaded cleanup
    /// acknowledgement is bounded by the side's ack timeout). Returns the
    /// state after the step.
    pub fn pump(&mut self) -> SessionState {
        match self.state {
            SessionState::Draining { gate, deadline, .. } => {
                if !self.route_gate.is_drained(gate) {
                    if self.clock.now().as_nanos() >= deadline.as_nanos() {
                        self.retire(RetireReason::DrainTimeout);
                        return self.state;
                    }
                    return self.state;
                }
                self.observe_latches();
                let Ok(cleanup) = self.cleanup_gate.open() else {
                    self.retire(RetireReason::GateRejected);
                    return self.state;
                };
                if let Ok(WorkerAck::Cleanup { outcome, held }) =
                    self.worker.send(WorkerCommand::Cleanup(cleanup))
                {
                    self.last_held = held;
                    if matches!(outcome, CleanupOutcome::Incomplete) {
                        self.retire_reason
                            .get_or_insert(RetireReason::CleanupIncomplete);
                    }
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
                    self.observe_latches();
                    let reason = self.retire_reason.unwrap_or(RetireReason::SideClosed);
                    self.retire(reason);
                }
                self.state
            }
            SessionState::Cleaning {
                cleanup, deadline, ..
            } => {
                if !self.cleanup_gate.is_drained(cleanup) {
                    if self.clock.now().as_nanos() >= deadline.as_nanos() {
                        self.retire(RetireReason::CleanupDrainTimeout);
                        return self.state;
                    }
                    return self.state;
                }
                self.observe_latches();
                match self.retire_reason.take() {
                    Some(reason) => self.retire(reason),
                    None => self.state = SessionState::Ready,
                }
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
    /// joins. Missed confirmations are reported as `TeardownIncomplete`,
    /// never hidden.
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
                if self.begin_close(CloseCause::Normal).is_ok() {
                    let _ = self.settle(SETTLE_PUMP_BOUND);
                }
            }
            SessionState::Draining { .. } | SessionState::Cleaning { .. } => {
                let _ = self.settle(SETTLE_PUMP_BOUND);
            }
            SessionState::Ready | SessionState::Retired(_) => {}
        }
        if matches!(
            self.state,
            SessionState::Draining { .. } | SessionState::Cleaning { .. }
        ) {
            self.retire(RetireReason::DrainTimeout);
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
        self.state = match gap {
            Some(gap) => SessionState::TeardownIncomplete(gap),
            None => SessionState::Stopped,
        };
        self.state
    }

    /// Consumes the session and returns both side transports, for callers
    /// that reuse cores (for example carrying H's surviving ledger into a
    /// replacement session).
    #[must_use]
    pub fn into_parts(self) -> (H, W) {
        (self.hook, self.worker)
    }

    fn observe_latches(&mut self) {
        if let Some(reason) = self.hook.signals().latch {
            self.retire_reason
                .get_or_insert(RetireReason::HookLatched(reason));
        }
        if let Some(fault) = self.worker.signals().fault {
            self.retire_reason
                .get_or_insert(RetireReason::WorkerFaulted(fault));
        }
    }

    fn retire(&mut self, reason: RetireReason) {
        self.retire_reason = None;
        self.state = SessionState::Retired(reason);
    }
}

impl<H: HookSide, W: WorkerSide, C: Clock> fmt::Debug for KeyboardSession<H, W, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyboardSession([REDACTED])")
    }
}

/// Pump bound for internal settle loops.
const SETTLE_PUMP_BOUND: usize = 512;

/// Prepares a threaded session around an owner-supplied validated engine and
/// sink: fresh gates, warmed channels, W spawned before H, warmup handshake
/// completed. This is the closest 0011a gets to a production constructor; a
/// native sink lands with 0011b.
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
