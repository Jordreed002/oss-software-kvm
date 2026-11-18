//! The destination worker core.
//!
//! [`WorkerCore`] owns the event-channel consumption, the
//! [`kvm_input_engine::InputEngine`] (capacity 1: the publication channel is
//! the real bound), the destination-held [`kvm_foundation::HeldSet`] and the
//! sink. Its per-message algorithm is ADR 0011 §4; its cleanup pass is the
//! cleanup-after-close contract of §5: a dedicated cleanup gate, release-only
//! submissions, at most three attempts per control, one deadline for the
//! whole pass.
//!
//! Only W mutates `HeldSet` and `InputEngine`. A fault is terminal for this
//! core; the owner retires the session.

use core::fmt;

use kvm_foundation::{
    DeviceId, EventKind, HeldControl, HeldError, HeldSet, InputEvent, KeyCode, Timestamp,
    Transition as FoundationTransition,
};
use kvm_input_engine::{
    ConsumeError, EngineSnapshot, EnqueueError, FaultReason, InputEngine, RouteEpoch,
};
use kvm_input_windows::{Event, InjectionError, KeyRelease, Transition as WinTransition};
use kvm_keymap::HidKey;
use kvm_session_gate::{Epoch, Gate, Reservation};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use crate::{publish::Published, session::Clock};

/// Loopback device identity for this increment's adapter convention
/// (ADR 0011 §1): `KeyCode::from_raw(hid.usage())` with device 1.
const LOOPBACK_DEVICE_RAW: u32 = 1;

/// Maximum cleanup submission attempts per held control (ADR 0011 §5).
const MAX_CLEANUP_ATTEMPTS: u32 = 3;

/// Hard bound on cleanup steps in one pass: every held control needs at most
/// `MAX_CLEANUP_ATTEMPTS` failing steps plus one confirming step, and one
/// final finish step closes a clean pass.
const CLEANUP_STEP_BOUND: usize = crate::HELD_CAPACITY * (MAX_CLEANUP_ATTEMPTS as usize + 1) + 16;

/// Why a sink effect failed. Category only; never carries key content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkError {
    /// The reservation was no longer current; the effect may have raced, so
    /// the caller keeps any held entry instead of assuming failure.
    StaleReservation,
    /// The destination refused the effect.
    NativeRejected,
    /// The key has no injectable encoding.
    UnsupportedKey,
}

impl From<InjectionError> for SinkError {
    fn from(error: InjectionError) -> Self {
        match error {
            InjectionError::UnsupportedKey => Self::UnsupportedKey,
            InjectionError::StaleReservation => Self::StaleReservation,
            InjectionError::NativeRejected => Self::NativeRejected,
        }
    }
}

/// A release-only submission: an Up transition and nothing else. There is no
/// way to construct a Down through this type, and [`Sink::submit_release`] is
/// the only effect path that accepts it (ADR 0011 §6, D13).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Release {
    control: HeldControl,
    key: KeyRelease,
}

/// Closed invariant failures when converting the loopback held-set head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseBuildError {
    NotKeyboard,
    ForeignDevice,
    InvalidUsage,
    UnsupportedKey,
}

impl Release {
    /// Preserves the exact held-set head and validates the loopback convention.
    /// # Errors
    /// Rejects buttons, a foreign device, an invalid usage or a non-injectable key.
    pub fn try_from_held(control: HeldControl) -> Result<Self, ReleaseBuildError> {
        let HeldControl::Key { device, code } = control else {
            return Err(ReleaseBuildError::NotKeyboard);
        };
        if device.raw() != LOOPBACK_DEVICE_RAW {
            return Err(ReleaseBuildError::ForeignDevice);
        }
        let key = HidKey::from_usage(code.raw()).ok_or(ReleaseBuildError::InvalidUsage)?;
        let key = KeyRelease::new(key).map_err(|_| ReleaseBuildError::UnsupportedKey)?;
        Ok(Self { control, key })
    }

    /// The key this release will submit.
    #[must_use]
    pub const fn key(self) -> KeyRelease {
        self.key
    }

    /// The exact control peeked from the held set, used for confirmation.
    #[must_use]
    pub const fn control(self) -> HeldControl {
        self.control
    }
}

impl fmt::Debug for Release {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Release([REDACTED])")
    }
}

/// The destination effect boundary. The native adapter lands in 0011b; every
/// test in this crate uses [`FakeSink`].
pub trait Sink: Send {
    /// Submits one key effect under the given reservation. The caller keeps
    /// the reservation alive through this call and its outcome handling.
    ///
    /// # Errors
    /// Returns the failure category; see [`SinkError`].
    fn submit(&mut self, reservation: &Reservation, event: Event) -> Result<(), SinkError>;

    /// Submits one cleanup release under the given reservation of the
    /// dedicated cleanup gate. Up transitions only, by construction of
    /// [`Release`].
    ///
    /// # Errors
    /// Returns the failure category; see [`SinkError`].
    fn submit_release(
        &mut self,
        reservation: &Reservation,
        release: Release,
    ) -> Result<(), SinkError>;
}

/// What a scripted [`FakeSink`] call records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkRecordKind {
    /// A Down key effect.
    Down,
    /// An Up key effect.
    Up,
    /// A cleanup release.
    Release,
}

/// One bounded, redacted record of a [`FakeSink`] call.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SinkRecord {
    kind: SinkRecordKind,
    usage: u16,
}

impl SinkRecord {
    /// What kind of submission this was.
    #[must_use]
    pub const fn kind(self) -> SinkRecordKind {
        self.kind
    }

    /// The raw usage of the submitted key. Test assertions only; never shown
    /// in Debug output.
    #[must_use]
    pub const fn usage(self) -> u16 {
        self.usage
    }
}

impl fmt::Debug for SinkRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SinkRecord([REDACTED])")
    }
}

const SINK_SCRIPT_CAPACITY: usize = 16;
const SINK_LOG_CAPACITY: usize = 512;

/// Shared, thread-safe observation handle over a [`FakeSink`]. Cheap to
/// clone; reads are counts and bounded redacted records only.
pub struct SinkJournal {
    calls: AtomicU64,
    downs: AtomicU64,
    ups: AtomicU64,
    releases: AtomicU64,
    errors: AtomicU64,
    records: std::sync::Mutex<SinkLog>,
}

struct SinkLog {
    entries: [Option<SinkRecord>; SINK_LOG_CAPACITY],
    len: usize,
    overflowed: bool,
}

impl SinkJournal {
    fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            downs: AtomicU64::new(0),
            ups: AtomicU64::new(0),
            releases: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            records: std::sync::Mutex::new(SinkLog {
                entries: [None; SINK_LOG_CAPACITY],
                len: 0,
                overflowed: false,
            }),
        }
    }

    fn note(&self, kind: SinkRecordKind, usage: u16) {
        let Ok(mut log) = self.records.lock() else {
            return;
        };
        let index = log.len;
        match log.entries.get_mut(index) {
            Some(slot) => *slot = Some(SinkRecord { kind, usage }),
            None => log.overflowed = true,
        }
        log.len = log.len.saturating_add(1);
    }

    /// Total submit calls so far (both submit kinds).
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    /// Successful Down submissions so far.
    #[must_use]
    pub fn downs(&self) -> u64 {
        self.downs.load(Ordering::Relaxed)
    }

    /// Up submissions so far (route effects only).
    #[must_use]
    pub fn ups(&self) -> u64 {
        self.ups.load(Ordering::Relaxed)
    }

    /// Cleanup release submissions so far.
    #[must_use]
    pub fn releases(&self) -> u64 {
        self.releases.load(Ordering::Relaxed)
    }

    /// Failed submissions so far.
    #[must_use]
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    /// The recorded call at `index`, oldest first.
    #[must_use]
    pub fn record(&self, index: usize) -> Option<SinkRecord> {
        let log = self.records.lock().ok()?;
        match log.entries.get(index) {
            Some(Some(record)) => Some(*record),
            _ => None,
        }
    }
}

impl fmt::Debug for SinkJournal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SinkJournal([REDACTED])")
    }
}

/// Deterministic fake sink: scripted results in order (then `Ok`), a shared
/// bounded redacted journal, and an optional one-shot barrier that blocks a
/// chosen call while the reservation stays held (A16). Construction does not
/// allocate; calls do not allocate.
pub struct FakeSink {
    script: [Option<Result<(), SinkError>>; SINK_SCRIPT_CAPACITY],
    next: usize,
    journal: Arc<SinkJournal>,
    block_on_call: Option<usize>,
    barrier: Option<Arc<Barrier>>,
    entered: Option<Arc<AtomicBool>>,
    calls: usize,
}

impl FakeSink {
    /// Builds a sink answering with `script` in order, then `Ok`, together
    /// with the shared observation handle.
    #[must_use]
    pub fn with_journal(script: &[Result<(), SinkError>]) -> (Self, Arc<SinkJournal>) {
        let mut filled = [None; SINK_SCRIPT_CAPACITY];
        for (slot, outcome) in filled.iter_mut().zip(script.iter()) {
            *slot = Some(*outcome);
        }
        let journal = Arc::new(SinkJournal::new());
        (
            Self {
                script: filled,
                next: 0,
                journal: Arc::clone(&journal),
                block_on_call: None,
                barrier: None,
                entered: None,
                calls: 0,
            },
            journal,
        )
    }

    /// Builds the sink without retaining the journal handle.
    #[must_use]
    pub fn new(script: &[Result<(), SinkError>]) -> Self {
        Self::with_journal(script).0
    }

    /// Makes call number `call` (zero-based, over both submit kinds) raise
    /// `entered`, then block on `barrier` before returning its scripted
    /// result. Used to hold a reservation across a closure race.
    #[must_use]
    pub fn with_block(
        mut self,
        call: usize,
        barrier: Arc<Barrier>,
        entered: Arc<AtomicBool>,
    ) -> Self {
        self.block_on_call = Some(call);
        self.barrier = Some(barrier);
        self.entered = Some(entered);
        self
    }

    fn answer(&mut self) -> Result<(), SinkError> {
        let outcome = match self.script.get(self.next) {
            Some(Some(scripted)) => *scripted,
            _ => Ok(()),
        };
        self.next = self.next.saturating_add(1);
        outcome
    }

    fn maybe_block(&self) {
        if self.block_on_call == Some(self.calls) {
            if let Some(entered) = &self.entered {
                entered.store(true, Ordering::SeqCst);
            }
            if let Some(barrier) = &self.barrier {
                barrier.wait();
            }
        }
    }
}

impl fmt::Debug for FakeSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FakeSink([REDACTED])")
    }
}

impl Sink for FakeSink {
    fn submit(&mut self, _reservation: &Reservation, event: Event) -> Result<(), SinkError> {
        let Event::Key { key, transition } = event else {
            return Err(SinkError::UnsupportedKey);
        };
        self.maybe_block();
        self.calls = self.calls.saturating_add(1);
        let kind = if transition == WinTransition::Up {
            SinkRecordKind::Up
        } else {
            SinkRecordKind::Down
        };
        self.journal.calls.fetch_add(1, Ordering::Relaxed);
        self.journal.note(kind, key.usage());
        match self.answer() {
            Ok(()) => {
                match kind {
                    SinkRecordKind::Up => {
                        self.journal.ups.fetch_add(1, Ordering::Relaxed);
                    }
                    SinkRecordKind::Down => {
                        self.journal.downs.fetch_add(1, Ordering::Relaxed);
                    }
                    SinkRecordKind::Release => {}
                }
                Ok(())
            }
            Err(error) => {
                self.journal.errors.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    fn submit_release(
        &mut self,
        _reservation: &Reservation,
        release: Release,
    ) -> Result<(), SinkError> {
        self.maybe_block();
        self.calls = self.calls.saturating_add(1);
        self.journal.calls.fetch_add(1, Ordering::Relaxed);
        let HeldControl::Key { code, .. } = release.control() else {
            return Err(SinkError::UnsupportedKey);
        };
        self.journal.note(SinkRecordKind::Release, code.raw());
        match self.answer() {
            Ok(()) => {
                self.journal.releases.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(error) => {
                self.journal.errors.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }
}

/// Why this worker core faulted. Terminal; carries categories only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerFault {
    /// The admission engine faulted on the named bound.
    Engine(FaultReason),
    /// The worker fed its own engine a stale epoch (invariant breach).
    EngineMisuse,
    /// The sink rejected the effect.
    EffectRejected,
    /// The sink could not encode the key.
    EffectUnsupported,
    /// The held set is full.
    HeldFull,
    /// The held set was sealed when a press arrived.
    HeldBusy,
    /// A held control could not be represented as a release.
    ReleaseUnrepresentable,
}

/// Per-event submission evidence from the serialized remote worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventOutcome {
    /// The sink returned success for submission. This does not prove delivery
    /// to an application; a fake sink supplies only scripted acceptance.
    Inserted,
    /// The exact attempt lost its route authority.
    Revoked,
    /// The event failed with the given category.
    Rejected(EventRejection),
}

/// A remote event failure, without event data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventRejection {
    /// The absolute effect cutoff was reached.
    Cutoff,
    /// A worker clock reading moved backward.
    ClockRegression,
    /// The Up had no matching held control in this worker's ledger.
    UnownedUp,
    /// The worker engine, ledger or sink rejected the event.
    Worker(WorkerFault),
    /// The sink reported a stale reservation that was still current.
    UnexpectedStale,
}

/// A worker clock reading fell below an earlier or owner-supplied sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockRegression;

/// Engine-fault codes carry the admission bound: `ENGINE_BASE + index`.
const ENGINE_BASE: u32 = 100;
/// Inclusive upper engine-fault code (`ENGINE_BASE + 4`), named so range
/// patterns can use it as a path.
const ENGINE_LAST: u32 = ENGINE_BASE + 4;

const fn fault_code(fault: WorkerFault) -> u32 {
    match fault {
        WorkerFault::Engine(reason) => {
            ENGINE_BASE
                + match reason {
                    FaultReason::NonFiniteInput => 0,
                    FaultReason::FutureTimestamp => 1,
                    FaultReason::ExcessiveAge => 2,
                    FaultReason::QueueFull => 3,
                    FaultReason::StaleQueuedInput => 4,
                }
        }
        WorkerFault::EngineMisuse => 2,
        WorkerFault::EffectRejected => 3,
        WorkerFault::EffectUnsupported => 4,
        WorkerFault::HeldFull => 5,
        WorkerFault::HeldBusy => 6,
        WorkerFault::ReleaseUnrepresentable => 7,
    }
}

const fn fault_from_code(code: u32) -> Option<WorkerFault> {
    match code {
        2 => Some(WorkerFault::EngineMisuse),
        3 => Some(WorkerFault::EffectRejected),
        4 => Some(WorkerFault::EffectUnsupported),
        5 => Some(WorkerFault::HeldFull),
        6 => Some(WorkerFault::HeldBusy),
        7 => Some(WorkerFault::ReleaseUnrepresentable),
        ENGINE_BASE..=ENGINE_LAST => Some(WorkerFault::Engine(match code - ENGINE_BASE {
            0 => FaultReason::NonFiniteInput,
            1 => FaultReason::FutureTimestamp,
            2 => FaultReason::ExcessiveAge,
            3 => FaultReason::QueueFull,
            _ => FaultReason::StaleQueuedInput,
        })),
        _ => None,
    }
}

/// The worker's routing state. Epochs are opaque and redacted in Debug
/// output.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum WorkerRoute {
    /// No route; every published message is stale.
    Idle,
    /// Routing under the gate epoch and engine route.
    Active {
        /// The gate epoch H publishes under.
        gate: Epoch,
        /// The engine's exact route identity.
        route: RouteEpoch,
    },
    /// Closed; every published message for the closed gate is dropped.
    Closing {
        /// The closed gate epoch.
        gate: Epoch,
    },
    /// Cleanup sealed the held set with the cleanup epoch as token.
    Cleaning {
        /// The cleanup gate epoch that owns this pass.
        cleanup: Epoch,
    },
    /// Terminal fault.
    Faulted(WorkerFault),
    /// Stopped.
    Stopped,
}

impl fmt::Debug for WorkerRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => formatter.write_str("WorkerRoute::Idle"),
            Self::Active { .. } => formatter.write_str("WorkerRoute::Active([REDACTED])"),
            Self::Closing { .. } => formatter.write_str("WorkerRoute::Closing([REDACTED])"),
            Self::Cleaning { .. } => formatter.write_str("WorkerRoute::Cleaning([REDACTED])"),
            Self::Faulted(fault) => write!(formatter, "WorkerRoute::Faulted({fault:?})"),
            Self::Stopped => formatter.write_str("WorkerRoute::Stopped"),
        }
    }
}

/// Mode-only mirror for shared snapshots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerModeView {
    /// Mirrors [`WorkerRoute::Idle`].
    Idle,
    /// Mirrors [`WorkerRoute::Active`].
    Active,
    /// Mirrors [`WorkerRoute::Closing`].
    Closing,
    /// Mirrors [`WorkerRoute::Cleaning`].
    Cleaning,
    /// Mirrors [`WorkerRoute::Faulted`].
    Faulted(WorkerFault),
    /// Mirrors [`WorkerRoute::Stopped`].
    Stopped,
}

/// Shared W signals: one `SeqCst` fault word, Relaxed counters, and a mode
/// mirror. Snapshots carry counts and modes only.
pub struct WorkerSignals {
    mode: AtomicU32,
    latch: AtomicU32,
    stale_dropped: AtomicU64,
    stale_reservation: AtomicU64,
    effects: AtomicU64,
    releases: AtomicU64,
    cleanup_releases: AtomicU64,
    cleanup_failures: AtomicU64,
    warmups: AtomicU64,
}

impl WorkerSignals {
    /// Fresh, unfaulted signals in `Idle` mode.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: AtomicU32::new(0),
            latch: AtomicU32::new(0),
            stale_dropped: AtomicU64::new(0),
            stale_reservation: AtomicU64::new(0),
            effects: AtomicU64::new(0),
            releases: AtomicU64::new(0),
            cleanup_releases: AtomicU64::new(0),
            cleanup_failures: AtomicU64::new(0),
            warmups: AtomicU64::new(0),
        }
    }

    /// Records the first fault; later faults keep the original category.
    pub fn record_fault(&self, fault: WorkerFault) {
        let _ =
            self.latch
                .compare_exchange(0, fault_code(fault), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The first-recorded fault, including the exact engine fault reason.
    #[must_use]
    pub fn faulted(&self) -> Option<WorkerFault> {
        fault_from_code(self.latch.load(Ordering::SeqCst))
    }

    fn set_mode(&self, code: u32) {
        self.mode.store(code, Ordering::SeqCst);
    }

    fn add_stale_dropped(&self) {
        self.stale_dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn add_stale_reservation(&self) {
        self.stale_reservation.fetch_add(1, Ordering::Relaxed);
    }

    fn add_effect(&self) {
        self.effects.fetch_add(1, Ordering::Relaxed);
    }

    fn add_release(&self) {
        self.releases.fetch_add(1, Ordering::Relaxed);
    }

    fn add_cleanup_release(&self) {
        self.cleanup_releases.fetch_add(1, Ordering::Relaxed);
    }

    fn add_cleanup_failure(&self) {
        self.cleanup_failures.fetch_add(1, Ordering::Relaxed);
    }

    fn add_warmup(&self) {
        self.warmups.fetch_add(1, Ordering::Relaxed);
    }

    /// A redacted snapshot of counts, mode and fault.
    #[must_use]
    pub fn snapshot(&self) -> WorkerSignalsSnapshot {
        let mode = match self.mode.load(Ordering::SeqCst) {
            1 => WorkerModeView::Active,
            2 => WorkerModeView::Closing,
            3 => WorkerModeView::Cleaning,
            4 => WorkerModeView::Faulted(
                fault_from_code(self.latch.load(Ordering::SeqCst))
                    .unwrap_or(WorkerFault::EngineMisuse),
            ),
            5 => WorkerModeView::Stopped,
            _ => WorkerModeView::Idle,
        };
        WorkerSignalsSnapshot {
            mode,
            fault: self.faulted(),
            stale_dropped: self.stale_dropped.load(Ordering::Relaxed),
            stale_reservation: self.stale_reservation.load(Ordering::Relaxed),
            effects: self.effects.load(Ordering::Relaxed),
            releases: self.releases.load(Ordering::Relaxed),
            cleanup_releases: self.cleanup_releases.load(Ordering::Relaxed),
            cleanup_failures: self.cleanup_failures.load(Ordering::Relaxed),
            warmups: self.warmups.load(Ordering::Relaxed),
        }
    }
}

impl fmt::Debug for WorkerSignals {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.snapshot().fmt(formatter)
    }
}

impl Default for WorkerSignals {
    fn default() -> Self {
        Self::new()
    }
}

/// Count-and-mode snapshot of [`WorkerSignals`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerSignalsSnapshot {
    /// Current mode mirror.
    pub mode: WorkerModeView,
    /// First-recorded fault, if any.
    pub fault: Option<WorkerFault>,
    /// Messages dropped because the route was not the message's epoch.
    pub stale_dropped: u64,
    /// Messages dropped because their reservation lost a closure race.
    pub stale_reservation: u64,
    /// Successful key effects submitted.
    pub effects: u64,
    /// Route Up effects that released a held entry.
    pub releases: u64,
    /// Cleanup releases submitted successfully.
    pub cleanup_releases: u64,
    /// Failed cleanup release attempts.
    pub cleanup_failures: u64,
    /// Event-channel warmup markers consumed.
    pub warmups: u64,
}

/// Owner-to-W commands.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum WorkerCommand {
    /// Consume the control warmup (ADR 0011 §5 step 3).
    Warmup,
    /// Activate the engine and route under the gate epoch. The engine route
    /// is minted here and never leaves the worker.
    Activate {
        /// The gate epoch H will publish under.
        gate: Epoch,
    },
    /// Close the engine, discard held queue entries, enter `Closing`.
    Close(Epoch),
    /// Seal the held set and run the release-only cleanup pass under the
    /// cleanup gate epoch.
    Cleanup(Epoch),
    /// Stop.
    Stop,
}

impl fmt::Debug for WorkerCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warmup => formatter.write_str("WorkerCommand::Warmup"),
            Self::Activate { .. } => formatter.write_str("WorkerCommand::Activate([REDACTED])"),
            Self::Close(_) => formatter.write_str("WorkerCommand::Close([REDACTED])"),
            Self::Cleanup(_) => formatter.write_str("WorkerCommand::Cleanup([REDACTED])"),
            Self::Stop => formatter.write_str("WorkerCommand::Stop"),
        }
    }
}

/// W's acknowledgement of one command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerAck {
    /// Warmup consumed.
    Warmup {
        /// Held controls at acknowledgement time.
        held: usize,
    },
    /// Activation outcome.
    Activated {
        /// Whether the engine allocated a route for this gate epoch.
        applied: bool,
        /// Held controls at acknowledgement time.
        held: usize,
    },
    /// Close outcome.
    Closed {
        /// Queue entries discarded from the engine.
        discarded: usize,
        /// Held controls at acknowledgement time.
        held: usize,
    },
    /// Cleanup pass outcome.
    Cleanup {
        /// `Clean` only when every release was inserted and confirmed.
        outcome: CleanupOutcome,
        /// Held controls remaining after the pass.
        held: usize,
    },
    /// Stopped.
    Stopped,
}

/// Whether a cleanup pass released every held control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupOutcome {
    /// The held set is empty and unsealed.
    Clean,
    /// At least one release could not be completed; entries are retained.
    Incomplete,
}

/// One cleanup attempt's result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupStep {
    /// Another attempt is needed.
    Continue,
    /// The pass is over.
    Done(CleanupOutcome),
}

/// Cleanup pass bookkeeping.
#[derive(Clone, Copy)]
struct CleanupProgress {
    token: Epoch,
    head_attempts: u32,
    deadline: Timestamp,
    absolute: bool,
}

/// The worker core. Exclusively owned by the worker thread; never shared.
pub struct WorkerCore<S: Sink, C: Clock> {
    route: WorkerRoute,
    engine: InputEngine<{ crate::ENGINE_QUEUE_CAPACITY }>,
    held: HeldSet<Epoch, { crate::HELD_CAPACITY }>,
    sink: S,
    route_gate: Arc<Gate>,
    cleanup_gate: Arc<Gate>,
    signals: Arc<WorkerSignals>,
    clock: C,
    remote_high_water: Timestamp,
    cleanup_budget_nanos: u64,
    cleanup: Option<CleanupProgress>,
}

impl<S: Sink, C: Clock> WorkerCore<S, C> {
    /// Builds an idle worker around the owner-supplied, validated engine.
    ///
    /// # Caller uniqueness obligations
    ///
    /// The engine's `InstanceId` must be unique among live engines in this
    /// process and its `PeerId` must name exactly one destination peer. This
    /// core never derives, truncates or recycles either identity: route
    /// epochs minted by the engine stay bound to the caller's identities. A
    /// replacement session must supply either a fresh `InstanceId` or an
    /// engine continuing the generation counter (`new_with_generation_floor`
    /// with the predecessor's `last_generation`), never a bare reuse.
    #[must_use]
    pub fn new(
        engine: InputEngine<{ crate::ENGINE_QUEUE_CAPACITY }>,
        sink: S,
        route_gate: Arc<Gate>,
        cleanup_gate: Arc<Gate>,
        signals: Arc<WorkerSignals>,
        clock: C,
        cleanup_budget_nanos: u64,
    ) -> Self {
        Self {
            route: WorkerRoute::Idle,
            engine,
            held: HeldSet::new(),
            sink,
            route_gate,
            cleanup_gate,
            signals,
            clock,
            remote_high_water: Timestamp::from_nanos(0),
            cleanup_budget_nanos,
            cleanup: None,
        }
    }

    /// Current routing state.
    #[must_use]
    pub const fn route(&self) -> WorkerRoute {
        self.route
    }

    /// The route gate this core faults.
    #[must_use]
    pub fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.route_gate)
    }

    /// The dedicated cleanup gate.
    #[must_use]
    pub fn cleanup_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.cleanup_gate)
    }

    /// A handle to the shared signals.
    #[must_use]
    pub fn signals_handle(&self) -> Arc<WorkerSignals> {
        Arc::clone(&self.signals)
    }

    /// A redacted snapshot of the shared signals.
    #[must_use]
    pub fn signals_snapshot(&self) -> WorkerSignalsSnapshot {
        self.signals.snapshot()
    }

    /// Held controls right now.
    #[must_use]
    pub const fn held_len(&self) -> usize {
        self.held.len()
    }

    /// Redacted engine snapshot for diagnostics.
    #[must_use]
    pub const fn engine_snapshot(&self) -> EngineSnapshot {
        self.engine.snapshot()
    }

    /// Consumes one event-channel slot.
    pub fn on_message(&mut self, slot: crate::publish::EventSlot) {
        match slot {
            crate::publish::EventSlot::Warmup => self.signals.add_warmup(),
            crate::publish::EventSlot::Published(message) => self.on_event(message),
        }
    }

    /// The per-message algorithm of ADR 0011 §4. The message — and with it
    /// its reservation — drops only after the effect and its outcome
    /// handling, so the message is owned, not borrowed.
    #[allow(clippy::needless_pass_by_value)]
    pub fn on_event(&mut self, message: Published) {
        let _ = self.handle_event(&message, None);
    }

    /// Submits a remote event within its original absolute effect window.
    /// The caller retains the reservation through its outcome publication.
    pub fn on_remote_event(
        &mut self,
        message: &Published,
        dispatched_at: Timestamp,
        effect_cutoff: Timestamp,
    ) -> EventOutcome {
        self.handle_event(message, Some((dispatched_at, effect_cutoff)))
    }

    fn handle_event(
        &mut self,
        message: &Published,
        remote: Option<(Timestamp, Timestamp)>,
    ) -> EventOutcome {
        let outcome = self.evaluate_event(message, remote);
        if let EventOutcome::Rejected(reason) = outcome {
            let gate = message.epoch();
            if let EventRejection::Worker(fault) = reason {
                self.fault(gate, fault);
            } else {
                // The outcome carries this failure. Fence the gate and discard the engine queue.
                let _ = self.route_gate.fault(gate);
                self.on_close(gate);
            }
        }
        outcome
    }

    fn evaluate_event(
        &mut self,
        message: &Published,
        remote: Option<(Timestamp, Timestamp)>,
    ) -> EventOutcome {
        // 1. Stale unless routing exactly under the message's epoch. This
        //    includes Closing: input is never forwarded after close.
        let route = match self.route {
            WorkerRoute::Active { gate, route } if gate == message.epoch() => route,
            _ => {
                self.signals.add_stale_dropped();
                return EventOutcome::Revoked;
            }
        };

        // 2. Engine admission with immediate consumption: the publication
        //    channel is the real bound; the engine contributes exact
        //    generation, age and future-timestamp checks.
        let now = match remote {
            Some((floor, cutoff)) => match self.remote_entry(message, floor, cutoff) {
                Ok(now) => now,
                Err(outcome) => return outcome,
            },
            None => self.clock.now(),
        };
        let admitted = self
            .engine
            .enqueue(route, now, loopback_event(message))
            .map_err(admission_fault)
            .and_then(|()| self.engine.consume(route, now).map_err(consumption_fault));
        if let Err(fault) = admitted {
            return EventOutcome::Rejected(EventRejection::Worker(fault));
        }

        // 3. Closure race. A dropped Down never reached the destination; a
        //    dropped Up is released by cleanup.
        if !message.reservation().is_current() {
            self.signals.add_stale_reservation();
            return EventOutcome::Revoked;
        }

        // 4./5. The effect, with the reservation held. `message` drops at
        //    the end of this function — after the effect and its outcome.
        let control = held_control(message);
        let up = message.is_up();
        let effect = Event::Key {
            key: message.key(),
            transition: win_transition(up),
        };
        if remote.is_some() {
            if up && !self.held.contains(control) {
                return EventOutcome::Rejected(EventRejection::UnownedUp);
            }
            if kvm_input_windows::validate(effect).is_err() {
                return EventOutcome::Rejected(EventRejection::Worker(
                    WorkerFault::EffectUnsupported,
                ));
            }
        }
        let added = if up {
            false
        } else {
            match self.held.press(control) {
                Ok(added) => added,
                Err(error) => {
                    let fault = if error == HeldError::Full {
                        WorkerFault::HeldFull
                    } else {
                        WorkerFault::HeldBusy
                    };
                    return EventOutcome::Rejected(EventRejection::Worker(fault));
                }
            }
        };
        if let Some((floor, cutoff)) = remote {
            if let Err(outcome) = self.remote_entry(message, floor, cutoff) {
                if added {
                    let _ = self.held.release(control);
                }
                return outcome;
            }
        }
        match self.sink.submit(message.reservation(), effect) {
            Ok(()) => {
                self.signals.add_effect();
                if up && self.held.release(control).unwrap_or(false) {
                    self.signals.add_release();
                }
                EventOutcome::Inserted
            }
            Err(SinkError::StaleReservation) if remote.is_none() => EventOutcome::Revoked,
            Err(SinkError::StaleReservation) if message.reservation().is_current() => {
                EventOutcome::Rejected(EventRejection::UnexpectedStale)
            }
            Err(SinkError::StaleReservation) => {
                self.signals.add_stale_reservation();
                EventOutcome::Revoked
            }
            Err(error) => EventOutcome::Rejected(EventRejection::Worker(sink_fault(error))),
        }
    }

    fn remote_entry(
        &mut self,
        message: &Published,
        floor: Timestamp,
        cutoff: Timestamp,
    ) -> Result<Timestamp, EventOutcome> {
        let now = self
            .remote_now(floor)
            .map_err(|ClockRegression| EventOutcome::Rejected(EventRejection::ClockRegression))?;
        if !message.reservation().is_current() {
            self.signals.add_stale_reservation();
            return Err(EventOutcome::Revoked);
        }
        if now >= cutoff {
            return Err(EventOutcome::Rejected(EventRejection::Cutoff));
        }
        Ok(now)
    }

    fn remote_now(&mut self, floor: Timestamp) -> Result<Timestamp, ClockRegression> {
        let now = self.clock.now();
        if now < self.remote_high_water.max(floor) {
            return Err(ClockRegression);
        }
        self.remote_high_water = now;
        Ok(now)
    }

    /// Applies one owner command. `Cleanup` runs the whole pass
    /// synchronously; see [`WorkerCore::cleanup_step`] for the stepwise form.
    pub fn on_command(&mut self, command: WorkerCommand) -> WorkerAck {
        match command {
            WorkerCommand::Warmup => WorkerAck::Warmup {
                held: self.held.len(),
            },
            WorkerCommand::Activate { gate } => self.on_activate(gate),
            WorkerCommand::Close(gate) => self.on_close(gate),
            WorkerCommand::Cleanup(token) => self.on_cleanup(token),
            WorkerCommand::Stop => {
                self.route = WorkerRoute::Stopped;
                self.signals.set_mode(5);
                WorkerAck::Stopped
            }
        }
    }

    fn on_activate(&mut self, gate: Epoch) -> WorkerAck {
        let held = self.held.len();
        if !matches!(self.route, WorkerRoute::Idle)
            || self.signals.faulted().is_some()
            || !self.held.is_empty()
            || !self.route_gate.is_current(gate)
        {
            return WorkerAck::Activated {
                applied: false,
                held,
            };
        }
        match self.engine.activate() {
            Ok(route) => {
                self.route = WorkerRoute::Active { gate, route };
                self.signals.set_mode(1);
                WorkerAck::Activated {
                    applied: true,
                    held,
                }
            }
            Err(_) => WorkerAck::Activated {
                applied: false,
                held,
            },
        }
    }

    fn on_close(&mut self, gate: Epoch) -> WorkerAck {
        let mut discarded = 0;
        if let WorkerRoute::Active {
            gate: current,
            route,
        } = self.route
        {
            if current == gate {
                let _ = self.engine.close(route);
                while let Ok(Some(_discarded)) = self.engine.discard_one() {
                    discarded += 1;
                }
                self.route = WorkerRoute::Closing { gate };
                self.signals.set_mode(2);
            }
        }
        WorkerAck::Closed {
            discarded,
            held: self.held.len(),
        }
    }

    /// Seals the held set under the cleanup token and runs the pass to
    /// completion. Cleanup is refused (and reported `Incomplete`) while a
    /// route is active, while another cleanup owns the set, or from a
    /// stopped core: the owner fails closed.
    pub fn on_cleanup(&mut self, token: Epoch) -> WorkerAck {
        if !self.begin_cleanup(token) {
            return self.cleanup_ack(CleanupOutcome::Incomplete);
        }
        let deadline = Timestamp::from_nanos(
            self.clock
                .now()
                .as_nanos()
                .saturating_add(self.cleanup_budget_nanos),
        );
        self.start_cleanup(token, deadline, false);
        let outcome = self.run_cleanup_to_completion();
        self.cleanup_ack(outcome)
    }

    /// Releases controls under the exact cleanup epoch and absolute owner deadline.
    ///
    /// # Errors
    /// Returns [`ClockRegression`] if the worker clock falls below the owner
    /// sample or an earlier worker reading.
    pub fn cleanup_until(
        &mut self,
        token: Epoch,
        issued_at: Timestamp,
        deadline: Timestamp,
    ) -> Result<WorkerAck, ClockRegression> {
        if self.remote_now(issued_at)? >= deadline
            || !self.cleanup_gate.is_current(token)
            || !self.begin_cleanup(token)
        {
            return Ok(self.cleanup_ack(CleanupOutcome::Incomplete));
        }
        self.start_cleanup(token, deadline, true);
        let outcome = self.cleanup_to_completion()?;
        Ok(self.cleanup_ack(outcome))
    }

    const fn cleanup_ack(&self, outcome: CleanupOutcome) -> WorkerAck {
        WorkerAck::Cleanup {
            outcome,
            held: self.held.len(),
        }
    }

    fn begin_cleanup(&mut self, token: Epoch) -> bool {
        match self.route {
            WorkerRoute::Idle | WorkerRoute::Closing { .. } | WorkerRoute::Faulted(_) => {}
            WorkerRoute::Active { .. } | WorkerRoute::Cleaning { .. } | WorkerRoute::Stopped => {
                return false;
            }
        }
        if self.held.begin_cleanup(token).is_err() {
            return false;
        }
        self.route = WorkerRoute::Cleaning { cleanup: token };
        self.signals.set_mode(3);
        true
    }

    fn start_cleanup(&mut self, token: Epoch, deadline: Timestamp, absolute: bool) {
        self.cleanup = Some(CleanupProgress {
            token,
            head_attempts: 0,
            deadline,
            absolute,
        });
    }

    /// Performs at most one cleanup attempt (ADR 0011 §5 step 3): reserve on
    /// the cleanup gate, peek, build the release, submit it with the
    /// reservation held through the outcome, confirm on success.
    pub fn cleanup_step(&mut self) -> CleanupStep {
        self.try_cleanup_step()
            .unwrap_or(CleanupStep::Done(CleanupOutcome::Incomplete))
    }

    fn try_cleanup_step(&mut self) -> Result<CleanupStep, ClockRegression> {
        let incomplete = CleanupStep::Done(CleanupOutcome::Incomplete);
        let Some(progress) = self.cleanup else {
            return Ok(incomplete);
        };
        let CleanupProgress {
            token,
            head_attempts,
            deadline,
            absolute,
        } = progress;
        if !matches!(self.route, WorkerRoute::Cleaning { cleanup } if cleanup == token) {
            return Ok(incomplete);
        }
        let Some(head) = self.held.peek_release() else {
            if absolute
                && (!self.cleanup_in_time(deadline)? || !self.cleanup_gate.is_current(token))
            {
                return Ok(incomplete);
            }
            return Ok(match self.held.finish_cleanup(token) {
                Ok(()) => {
                    if let Some(fault) = self.signals.faulted() {
                        self.route = WorkerRoute::Faulted(fault);
                        self.signals.set_mode(4);
                    } else {
                        self.route = WorkerRoute::Idle;
                        self.signals.set_mode(0);
                    }
                    self.cleanup = None;
                    CleanupStep::Done(CleanupOutcome::Clean)
                }
                Err(_) => CleanupStep::Done(CleanupOutcome::Incomplete),
            });
        };
        if head_attempts >= MAX_CLEANUP_ATTEMPTS {
            return Ok(incomplete);
        }
        let in_time = if absolute {
            self.cleanup_in_time(deadline)?
        } else {
            self.clock.now() < deadline
        };
        if !in_time {
            return Ok(incomplete);
        }
        let Ok(release) = Release::try_from_held(head) else {
            self.signals
                .record_fault(WorkerFault::ReleaseUnrepresentable);
            return Ok(incomplete);
        };
        // A stale or refused cleanup token fails the pass closed: the pass
        // never invents authority (A20).
        let Ok(reservation) = self.cleanup_gate.reserve(token) else {
            return Ok(incomplete);
        };
        if (absolute && !self.cleanup_in_time(deadline)?) || !reservation.is_current() {
            return Ok(incomplete);
        }
        let outcome = self.sink.submit_release(&reservation, release);
        if absolute && (!self.cleanup_in_time(deadline)? || !reservation.is_current()) {
            return Ok(incomplete);
        }
        Ok(if let Ok(()) = outcome {
            self.signals.add_cleanup_release();
            match self.held.confirm_release(token, release.control()) {
                Ok(()) => {
                    if let Some(progress) = self.cleanup.as_mut() {
                        progress.head_attempts = 0;
                    }
                    CleanupStep::Continue
                }
                Err(_) => CleanupStep::Done(CleanupOutcome::Incomplete),
            }
        } else {
            self.signals.add_cleanup_failure();
            match outcome {
                Err(SinkError::StaleReservation) => {
                    return Ok(incomplete);
                }
                Err(SinkError::UnsupportedKey) => {
                    self.signals.record_fault(WorkerFault::EffectUnsupported);
                    return Ok(incomplete);
                }
                Err(SinkError::NativeRejected) | Ok(()) => {}
            }
            if let Some(progress) = self.cleanup.as_mut() {
                progress.head_attempts = progress.head_attempts.saturating_add(1);
            }
            CleanupStep::Continue
        })
    }

    fn cleanup_in_time(&mut self, deadline: Timestamp) -> Result<bool, ClockRegression> {
        Ok(self.remote_now(self.remote_high_water)? < deadline)
    }

    /// Runs [`WorkerCore::cleanup_step`] until the pass ends, under a hard
    /// step bound.
    #[must_use]
    pub fn run_cleanup_to_completion(&mut self) -> CleanupOutcome {
        self.cleanup_to_completion()
            .unwrap_or(CleanupOutcome::Incomplete)
    }

    fn cleanup_to_completion(&mut self) -> Result<CleanupOutcome, ClockRegression> {
        let mut steps = 0;
        loop {
            match self.try_cleanup_step()? {
                CleanupStep::Continue => {
                    steps += 1;
                    if steps > CLEANUP_STEP_BOUND {
                        return Ok(CleanupOutcome::Incomplete);
                    }
                }
                CleanupStep::Done(outcome) => return Ok(outcome),
            }
        }
    }

    /// Terminal fault: latch the signals, mirror the mode, fault the route
    /// gate best-effort (a winning close is not an error).
    fn fault(&mut self, gate: Epoch, fault: WorkerFault) {
        self.signals.record_fault(fault);
        if let WorkerRoute::Active { route, .. } = self.route {
            let _ = self.engine.close(route);
            while let Ok(Some(_)) = self.engine.discard_one() {}
        }
        let _ = self.route_gate.fault(gate);
        self.route = WorkerRoute::Faulted(fault);
        self.signals.set_mode(4);
    }
}

impl<S: Sink, C: Clock> fmt::Debug for WorkerCore<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkerCore([REDACTED])")
    }
}

#[cfg(test)]
#[path = "worker_cleanup_tests.rs"]
mod cleanup_contract_tests;

/// Maps an admission rejection to its worker fault.
const fn admission_fault(error: EnqueueError) -> WorkerFault {
    match error {
        EnqueueError::Faulted(reason) => WorkerFault::Engine(reason),
        EnqueueError::StaleEpoch | EnqueueError::NoActiveRoute => WorkerFault::EngineMisuse,
    }
}

/// Maps a consumption rejection to its worker fault.
const fn consumption_fault(error: ConsumeError) -> WorkerFault {
    match error {
        ConsumeError::Faulted(reason) => WorkerFault::Engine(reason),
        ConsumeError::StaleEpoch | ConsumeError::NoActiveRoute => WorkerFault::EngineMisuse,
    }
}

/// Builds the engine's view of a message under the loopback adapter
/// convention (ADR 0011 §1).
fn loopback_event(message: &crate::publish::Published) -> InputEvent {
    InputEvent::new(
        DeviceId::from_raw(LOOPBACK_DEVICE_RAW),
        message.at(),
        EventKind::Key {
            code: KeyCode::from_raw(message.key().usage()),
            transition: if message.is_up() {
                FoundationTransition::Up
            } else {
                FoundationTransition::Down
            },
        },
    )
}

/// The held-control identity of a message under the same convention.
const fn held_control(message: &crate::publish::Published) -> HeldControl {
    HeldControl::Key {
        device: DeviceId::from_raw(LOOPBACK_DEVICE_RAW),
        code: KeyCode::from_raw(message.key().usage()),
    }
}

const fn win_transition(up: bool) -> WinTransition {
    if up {
        WinTransition::Up
    } else {
        WinTransition::Down
    }
}

const fn sink_fault(error: SinkError) -> WorkerFault {
    match error {
        // A stale reservation never reaches this mapping (the caller keeps
        // the entry without faulting); map it to the rejected category if it
        // ever does, so the route still fails closed.
        SinkError::NativeRejected | SinkError::StaleReservation => WorkerFault::EffectRejected,
        SinkError::UnsupportedKey => WorkerFault::EffectUnsupported,
    }
}

#[cfg(test)]
mod remote_tests {
    use std::cell::Cell;

    use super::*;
    use crate::{windows_from_hid, InstanceId, MaxEventAge, PeerId};

    struct Readings {
        samples: &'static [u64],
        index: Cell<usize>,
    }

    impl Clock for Readings {
        fn now(&self) -> Timestamp {
            let index = self.index.get();
            self.index.set(index + 1);
            Timestamp::from_nanos(*self.samples.get(index).expect("extra clock read"))
        }
    }

    fn worker(
        samples: &'static [u64],
    ) -> (WorkerCore<FakeSink, Readings>, Arc<SinkJournal>, Epoch) {
        let route = Gate::new().unwrap();
        let token = route.open().unwrap();
        let (sink, journal) = FakeSink::with_journal(&[]);
        let engine = InputEngine::new(
            InstanceId::new(1).unwrap(),
            PeerId::new(1).unwrap(),
            MaxEventAge::from_nanos(250).unwrap(),
        );
        let mut worker = WorkerCore::new(
            engine,
            sink,
            route,
            Gate::new().unwrap(),
            Arc::new(WorkerSignals::new()),
            Readings {
                samples,
                index: Cell::new(0),
            },
            250,
        );
        assert_eq!(
            worker.on_command(WorkerCommand::Activate { gate: token }),
            WorkerAck::Activated {
                applied: true,
                held: 0
            }
        );
        (worker, journal, token)
    }

    #[test]
    fn second_entry_check_undoes_only_new_down_at_cutoff() {
        for retained in [false, true] {
            let (mut worker, journal, token) = worker(&[10, 20]);
            let key = HidKey::from_usage(4).unwrap();
            let event = Published::reserve_on(
                &worker.route_gate,
                token,
                windows_from_hid(key).unwrap(),
                key,
                false,
                Timestamp::from_nanos(1),
            )
            .unwrap();
            if retained {
                assert_eq!(worker.held.press(held_control(&event)), Ok(true));
            }
            let outcome = worker.on_remote_event(
                &event,
                Timestamp::from_nanos(10),
                Timestamp::from_nanos(20),
            );
            assert_eq!(outcome, EventOutcome::Rejected(EventRejection::Cutoff));
            assert_eq!(worker.held_len(), usize::from(retained));
            assert_eq!(journal.calls(), 0);
            assert!(
                !worker.route_gate.is_current(token),
                "rejected event left the route current"
            );
        }
    }

    #[test]
    fn absolute_cleanup_checks_empty_completion_at_equality() {
        let (mut worker, journal, route) = worker(&[10, 20]);
        worker.route_gate.close(route).unwrap();
        worker.on_command(WorkerCommand::Close(route));
        let token = worker.cleanup_gate.open().unwrap();
        assert_eq!(
            worker.cleanup_until(token, Timestamp::from_nanos(10), Timestamp::from_nanos(20)),
            Ok(WorkerAck::Cleanup {
                outcome: CleanupOutcome::Incomplete,
                held: 0
            })
        );
        assert_eq!(journal.calls(), 0);
    }

    #[test]
    fn absolute_cleanup_retains_an_unrepresentable_head() {
        let (mut worker, journal, route) = worker(&[10, 10]);
        let foreign = HeldControl::Key {
            device: DeviceId::from_raw(2),
            code: KeyCode::from_raw(4),
        };
        assert_eq!(worker.held.press(foreign), Ok(true));
        worker.route_gate.close(route).unwrap();
        worker.on_command(WorkerCommand::Close(route));
        let token = worker.cleanup_gate.open().unwrap();
        assert_eq!(
            worker.cleanup_until(token, Timestamp::from_nanos(10), Timestamp::from_nanos(20)),
            Ok(WorkerAck::Cleanup {
                outcome: CleanupOutcome::Incomplete,
                held: 1
            })
        );
        assert!(
            worker.held.contains(foreign),
            "unrepresentable head was discarded"
        );
        assert_eq!(journal.calls(), 0);
    }
}
