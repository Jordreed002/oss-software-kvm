//! The low-level-keyboard callback core.
//!
//! [`HookCore::on_keyboard`] is the fixed-work, single-verdict algorithm of
//! ADR 0011 §3, minus every native concern: the 0011b shim copies the Win32
//! record into a [`RawKeyboard`], calls this, and applies the returned
//! [`Verdict`]. The core contains no allocation, logging, I/O, `SendInput`,
//! sleep, wait, unbounded loop or message pumping (a re-entrancy hazard), and
//! is held to panic-free lints.
//!
//! Ownership of the physical press ledger is exclusive to H: only this core
//! mutates it, and it is written only after each press's disposition is
//! known, as ADR 0009 requires.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use core::fmt;

use kvm_input_windows::{Event, Transition as WinTransition, INJECTION_TAG};
use kvm_keymap::{hid_from_windows, HidKey, WinScan};
use kvm_press_ledger::{Control, Owner, PressLedger};
use kvm_session_gate::{Epoch, Gate, Rejected};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use crate::chord::RawChord;
use crate::publish::{closed_race_rejection, EventSlot, PublishError, Published, Publisher};
use crate::raw::{
    RawKeyboard, Verdict, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
};
use crate::session::Clock;

/// The virtual-key code of Pause, the only E1 inference the raw step makes.
const VK_PAUSE: u32 = 0x13;

/// The scan byte of Pause.
const PAUSE_SCAN: u32 = 0x45;

/// F12's Set-1 identity: the chord's trigger key.
const F12_SCAN: WinScan = WinScan::Plain(0x58);

/// Why H latched. Terminal for this `HookCore`; only a new core (with fresh
/// or carried ledger) replaces it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LatchReason {
    /// The raw emergency chord fired.
    Emergency,
    /// The event channel was full. Bounded overload is a fault.
    PublishFull,
    /// The worker side is gone.
    PublishDisconnected,
    /// A gate admission breach (reservation-exhausted class).
    ReservationExhausted,
    /// `on_keyboard` was re-entered on the hook thread.
    Reentered,
    /// The owner reported observation loss (session/desktop events).
    ObservationLoss,
}

const fn latch_code(reason: LatchReason) -> u32 {
    match reason {
        LatchReason::Emergency => 1,
        LatchReason::PublishFull => 2,
        LatchReason::PublishDisconnected => 3,
        LatchReason::ReservationExhausted => 4,
        LatchReason::Reentered => 5,
        LatchReason::ObservationLoss => 6,
    }
}

const fn latch_reason(code: u32) -> Option<LatchReason> {
    match code {
        1 => Some(LatchReason::Emergency),
        2 => Some(LatchReason::PublishFull),
        3 => Some(LatchReason::PublishDisconnected),
        4 => Some(LatchReason::ReservationExhausted),
        5 => Some(LatchReason::Reentered),
        6 => Some(LatchReason::ObservationLoss),
        _ => None,
    }
}

/// H's view of routing. The gate stays authoritative: `Active` only mirrors
/// the last accepted `Activate` command.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HookMode {
    /// No route; all first downs pass locally.
    Local,
    /// Routing under the given gate epoch.
    Active { epoch: Epoch },
    /// Terminal for this core.
    Latched(LatchReason),
}

impl fmt::Debug for HookMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => formatter.write_str("HookMode::Local"),
            Self::Active { .. } => formatter.write_str("HookMode::Active([REDACTED])"),
            Self::Latched(reason) => write!(formatter, "HookMode::Latched({reason:?})"),
        }
    }
}

/// Mode-only mirror of [`HookMode`] for shared snapshots. Never carries an
/// epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookModeView {
    /// Mirrors [`HookMode::Local`].
    Local,
    /// Mirrors `HookMode::Active`.
    Active,
    /// Mirrors [`HookMode::Latched`].
    Latched,
    /// The core received `Stop`.
    Stopped,
}

/// Shared H signals: one `SeqCst` latch word, Relaxed counters, and a mode
/// mirror. Snapshots carry counts and modes only — never a scan, usage,
/// epoch or peer value.
pub struct HookSignals {
    mode: AtomicU32,
    latch: AtomicU32,
    own_injected: AtomicU64,
    foreign_injected: AtomicU64,
    lower_il_injected: AtomicU64,
    unidentified: AtomicU64,
    emergencies: AtomicU64,
}

impl HookSignals {
    /// Fresh, unlatched signals in `Local` mode.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: AtomicU32::new(0),
            latch: AtomicU32::new(0),
            own_injected: AtomicU64::new(0),
            foreign_injected: AtomicU64::new(0),
            lower_il_injected: AtomicU64::new(0),
            unidentified: AtomicU64::new(0),
            emergencies: AtomicU64::new(0),
        }
    }

    /// Records the first latch; later latches keep the original reason.
    pub fn record_latch(&self, reason: LatchReason) {
        let _ =
            self.latch
                .compare_exchange(0, latch_code(reason), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The first-recorded latch reason, if any.
    #[must_use]
    pub fn latched(&self) -> Option<LatchReason> {
        latch_reason(self.latch.load(Ordering::SeqCst))
    }

    fn set_mode(&self, code: u32) {
        self.mode.store(code, Ordering::SeqCst);
    }

    fn add_own_injected(&self) {
        self.own_injected.fetch_add(1, Ordering::Relaxed);
    }

    fn add_foreign_injected(&self, lower_il: bool) {
        self.foreign_injected.fetch_add(1, Ordering::Relaxed);
        if lower_il {
            self.lower_il_injected.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn add_unidentified(&self) {
        self.unidentified.fetch_add(1, Ordering::Relaxed);
    }

    fn add_emergency(&self) {
        self.emergencies.fetch_add(1, Ordering::Relaxed);
    }

    /// A redacted snapshot of counts, mode and latch.
    #[must_use]
    pub fn snapshot(&self) -> HookSignalsSnapshot {
        let mode = match self.mode.load(Ordering::SeqCst) {
            1 => HookModeView::Active,
            2 => HookModeView::Latched,
            3 => HookModeView::Stopped,
            _ => HookModeView::Local,
        };
        HookSignalsSnapshot {
            mode,
            latch: self.latched(),
            own_injected: self.own_injected.load(Ordering::Relaxed),
            foreign_injected: self.foreign_injected.load(Ordering::Relaxed),
            lower_il_injected: self.lower_il_injected.load(Ordering::Relaxed),
            unidentified: self.unidentified.load(Ordering::Relaxed),
            emergencies: self.emergencies.load(Ordering::Relaxed),
        }
    }
}

impl fmt::Debug for HookSignals {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.snapshot().fmt(formatter)
    }
}

impl Default for HookSignals {
    fn default() -> Self {
        Self::new()
    }
}

/// Count-and-mode snapshot of [`HookSignals`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HookSignalsSnapshot {
    /// Current mode mirror.
    pub mode: HookModeView,
    /// First-recorded latch reason, if any.
    pub latch: Option<LatchReason>,
    /// Injected events carrying this session's tag.
    pub own_injected: u64,
    /// Injected events from anywhere else.
    pub foreign_injected: u64,
    /// Foreign injected events additionally marked lower-integrity.
    pub lower_il_injected: u64,
    /// Physical events whose scan identity is unsupported.
    pub unidentified: u64,
    /// Emergency-chord firings.
    pub emergencies: u64,
}

/// Owner-to-H commands. Delivered on a bounded control channel separate from
/// the event channel, so event overload can never block a command.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HookCommand {
    /// Publish the event-channel warmup marker (ADR 0011 §5 step 4).
    Warmup,
    /// Route under the given gate epoch.
    Activate(Epoch),
    /// Stop routing under the given gate epoch.
    Deactivate(Epoch),
    /// Force a latch (for example owner-observed observation loss).
    Latch(LatchReason),
    /// Leave the command loop; the core is dropped afterwards.
    Stop,
}

impl fmt::Debug for HookCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warmup => formatter.write_str("HookCommand::Warmup"),
            Self::Activate(_) => formatter.write_str("HookCommand::Activate([REDACTED])"),
            Self::Deactivate(_) => formatter.write_str("HookCommand::Deactivate([REDACTED])"),
            Self::Latch(reason) => write!(formatter, "HookCommand::Latch({reason:?})"),
            Self::Stop => formatter.write_str("HookCommand::Stop"),
        }
    }
}

/// H's acknowledgement of one command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookAck {
    /// Warmup publication attempted; `ok` is false if it failed.
    Warmup {
        /// Whether the warmup marker was published.
        ok: bool,
    },
    /// Activation applied (`false` when latched).
    Activated {
        /// Whether the core entered `Active`.
        applied: bool,
    },
    /// Deactivation applied.
    Deactivated {
        /// Whether the core left `Active` for the exact epoch.
        applied: bool,
    },
    /// A latch command was applied.
    LatchApplied,
    /// The core is stopping.
    Stopped,
}

/// The classified outcome of one publication attempt (ADR 0011 §3.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishOutcome {
    /// The message is in the channel with its reservation.
    Published,
    /// The owner closed or faulted the route first. Not a fault: first downs
    /// pass locally; remote repeats and releases stay suppressed.
    ClosedRace,
    /// An invariant-breach or overload failure; carries the latch reason and
    /// the best-effort gate fault has been requested by the caller path.
    Faulted(LatchReason),
}

/// Classifies a gate rejection into the two rejection classes of ADR 0011
/// §3.1: the benign closed-gate race and the reservation-exhausted breach.
#[must_use]
pub const fn classify_rejection(rejected: Rejected) -> PublishOutcome {
    if closed_race_rejection(rejected) {
        PublishOutcome::ClosedRace
    } else {
        PublishOutcome::Faulted(LatchReason::ReservationExhausted)
    }
}

/// The callback core. Exclusively owned by the hook thread; never shared.
///
/// Construction allocates (the boxed press ledger is roughly 18 KiB and must
/// never live on a callback stack); after construction the callback path
/// allocates nothing, which the crate's counting-allocator tests pin.
pub struct HookCore<P: Publisher, C: Clock> {
    mode: HookMode,
    ledger: Box<PressLedger<Epoch>>,
    chord: RawChord,
    gate: Arc<Gate>,
    publisher: P,
    signals: Arc<HookSignals>,
    clock: C,
    in_callback: bool,
}

impl<P: Publisher, C: Clock> HookCore<P, C> {
    /// Builds a local-mode core with a fresh press ledger.
    ///
    /// # Clock domain
    ///
    /// `clock` must read the same monotonic domain as the worker core's
    /// clock and the owning session's clock: H's publication stamps, W's
    /// admission `now` readings and the owner's drain and cleanup deadlines
    /// all compare readings of one clock.
    /// [`crate::session::prepare_threaded`] clones one `StdClock` into both
    /// cores and the owner for exactly this reason.
    #[must_use]
    pub fn new(gate: Arc<Gate>, publisher: P, signals: Arc<HookSignals>, clock: C) -> Self {
        Self::new_with_ledger(
            gate,
            publisher,
            signals,
            clock,
            Box::new(PressLedger::new()),
        )
    }

    /// Builds a core carrying a surviving ledger from a retired core
    /// (ADR 0011 §5 stale-entry policy). The ledger is never reset here;
    /// stale entries keep their consequences for exactly one press cycle per
    /// key.
    ///
    /// # Clock domain
    ///
    /// Same requirement as [`HookCore::new`]: one monotonic domain shared
    /// with the worker core and the owner.
    #[must_use]
    pub fn new_with_ledger(
        gate: Arc<Gate>,
        publisher: P,
        signals: Arc<HookSignals>,
        clock: C,
        ledger: Box<PressLedger<Epoch>>,
    ) -> Self {
        Self {
            mode: HookMode::Local,
            ledger,
            chord: RawChord::new(),
            gate,
            publisher,
            signals,
            clock,
            in_callback: false,
        }
    }

    /// Current mode (epoch redacted in Debug output).
    #[must_use]
    pub const fn mode(&self) -> HookMode {
        self.mode
    }

    /// The route gate this core reserves on.
    #[must_use]
    pub fn route_gate(&self) -> Arc<Gate> {
        Arc::clone(&self.gate)
    }

    /// A handle to the shared signals.
    #[must_use]
    pub fn signals_handle(&self) -> Arc<HookSignals> {
        Arc::clone(&self.signals)
    }

    /// A redacted snapshot of the shared signals.
    #[must_use]
    pub fn signals_snapshot(&self) -> HookSignalsSnapshot {
        self.signals.snapshot()
    }

    /// The fixed-work callback algorithm. Returns exactly one verdict.
    pub fn on_keyboard(&mut self, raw: RawKeyboard) -> Verdict {
        if self.in_callback {
            // D15: re-entry on the hook thread. Do no work; fail toward local
            // delivery and latch.
            self.latch(LatchReason::Reentered);
            return Verdict::PassLocal;
        }
        self.in_callback = true;
        let verdict = self.dispatch(raw);
        self.in_callback = false;
        verdict
    }

    /// Applies one owner command and acknowledges it.
    pub fn on_command(&mut self, command: HookCommand) -> HookAck {
        match command {
            HookCommand::Warmup => {
                let ok = self.publisher.warmup().is_ok();
                HookAck::Warmup { ok }
            }
            HookCommand::Activate(epoch) => {
                if matches!(self.mode, HookMode::Latched(_)) {
                    return HookAck::Activated { applied: false };
                }
                self.mode = HookMode::Active { epoch };
                self.signals.set_mode(1);
                HookAck::Activated { applied: true }
            }
            HookCommand::Deactivate(epoch) => {
                let applied = match self.mode {
                    HookMode::Active { epoch: active } => active == epoch,
                    HookMode::Local | HookMode::Latched(_) => false,
                };
                if applied {
                    self.mode = HookMode::Local;
                    self.signals.set_mode(0);
                }
                HookAck::Deactivated { applied }
            }
            HookCommand::Latch(reason) => {
                self.latch(reason);
                HookAck::LatchApplied
            }
            HookCommand::Stop => {
                self.signals.set_mode(3);
                HookAck::Stopped
            }
        }
    }

    /// Runs the numbered steps of ADR 0011 §3.
    fn dispatch(&mut self, raw: RawKeyboard) -> Verdict {
        // 1. Injected-feedback filter. The flag is authoritative; the tag
        //    only feeds counters. Injected events never touch the chord, the
        //    ledger, the gate or publication.
        if raw.flags & LLKHF_INJECTED != 0 {
            if raw.extra_info == tag_as_usize() {
                self.signals.add_own_injected();
            } else {
                self.signals
                    .add_foreign_injected(raw.flags & LLKHF_LOWER_IL_INJECTED != 0);
            }
            return Verdict::PassLocal;
        }

        // 2. Raw identity. `0x21D` and every other out-of-range or
        //    conflicting-prefix value is rejected, never truncated, and the
        //    ledger is not touched (there is no slot to own).
        let e0 = raw.flags & LLKHF_EXTENDED != 0;
        let e1 = raw.vk == VK_PAUSE && raw.scan == PAUSE_SCAN;
        let Some(scan) = WinScan::from_raw_parts(raw.scan, e0, e1) else {
            self.signals.add_unidentified();
            return Verdict::PassLocal;
        };
        let up = raw.flags & LLKHF_UP != 0;
        let control = Control::Keyboard(scan);

        // 3. Raw emergency chord. Updated before any routing; depends on
        //    nothing outside H.
        self.chord.observe(scan, up);
        if let Some(verdict) = self.try_emergency(scan, up) {
            return verdict;
        }

        // 4. Up.
        if up {
            return match self.ledger.up(control) {
                Owner::Local => Verdict::PassLocal,
                Owner::Dropped => Verdict::Suppress,
                Owner::Remote(epoch) => {
                    // A remote release is never passed locally; if it cannot
                    // be published, HeldSet cleanup releases it at the
                    // destination.
                    if let (Some(key), HookMode::Active { epoch: active }) =
                        (hid_from_windows(scan), self.mode)
                    {
                        if active == epoch {
                            self.publish_with_failure_handling(epoch, scan, key, true);
                        }
                    }
                    Verdict::Suppress
                }
            };
        }

        // 5. Repeat down. The owner is not changed.
        if let Some(owner) = self.ledger.owner(control) {
            return match owner {
                Owner::Local => Verdict::PassLocal,
                Owner::Dropped => Verdict::Suppress,
                Owner::Remote(epoch) => {
                    if let (Some(key), HookMode::Active { epoch: active }) =
                        (hid_from_windows(scan), self.mode)
                    {
                        if active == epoch {
                            self.publish_with_failure_handling(epoch, scan, key, false);
                        }
                    }
                    // The repeat must not reach local, whatever happened to
                    // the publication.
                    Verdict::Suppress
                }
            };
        }

        // 6. First down.
        match self.mode {
            HookMode::Local | HookMode::Latched(_) => {
                let _ = self.ledger.down(control, Owner::Local);
                Verdict::PassLocal
            }
            HookMode::Active { epoch } => {
                let Some(key) = hid_from_windows(scan) else {
                    let _ = self.ledger.down(control, Owner::Dropped);
                    return Verdict::Suppress;
                };
                if kvm_input_windows::validate(Event::Key {
                    key,
                    transition: WinTransition::Down,
                })
                .is_err()
                {
                    let _ = self.ledger.down(control, Owner::Dropped);
                    return Verdict::Suppress;
                }
                match self.publish(epoch, scan, key, false) {
                    PublishOutcome::Published => {
                        let _ = self.ledger.down(control, Owner::Remote(epoch));
                        Verdict::Suppress
                    }
                    PublishOutcome::ClosedRace => {
                        let _ = self.ledger.down(control, Owner::Local);
                        Verdict::PassLocal
                    }
                    PublishOutcome::Faulted(reason) => {
                        self.latch(reason);
                        let _ = self.gate.fault(epoch);
                        let _ = self.ledger.down(control, Owner::Local);
                        Verdict::PassLocal
                    }
                }
            }
        }
    }

    /// The chord fires on the first F12 down (empty F12 ledger slot) while
    /// any Ctrl, any Alt and any Shift are down. Already-latched cores do
    /// not re-fire; the first latch reason is kept.
    fn try_emergency(&mut self, scan: WinScan, up: bool) -> Option<Verdict> {
        if up || scan != F12_SCAN {
            return None;
        }
        if self.ledger.owner(Control::Keyboard(scan)).is_some() {
            return None;
        }
        if !self.chord.emergency_ready() {
            return None;
        }
        if matches!(self.mode, HookMode::Latched(_)) {
            return None;
        }
        let active_epoch = match self.mode {
            HookMode::Active { epoch } => Some(epoch),
            HookMode::Local | HookMode::Latched(_) => None,
        };
        // L5: record the latch in the shared signals before faulting the
        // gate. An owner that observes the faulted gate must always find the
        // latch reason that explains it — the owner's retirement reason
        // comes from the signals latch, and a fault-first order could be
        // observed with the gate faulted but no latch recorded yet.
        self.latch(LatchReason::Emergency);
        if let Some(epoch) = active_epoch {
            // Best-effort, exactly once. A rejection means the owner's close
            // or fault won the race; the H latch still holds.
            let _ = self.gate.fault(epoch);
        }
        self.signals.add_emergency();
        let was_active = active_epoch.is_some();
        let owner = if was_active {
            Owner::Dropped
        } else {
            Owner::Local
        };
        let _ = self.ledger.down(Control::Keyboard(scan), owner);
        Some(if was_active {
            Verdict::Suppress
        } else {
            Verdict::PassLocal
        })
    }

    /// `publish(e, t)` of ADR 0011 §3.1: read the clock once, reserve, build
    /// the message with the reservation moved in, make one non-blocking
    /// publication attempt.
    fn publish(&mut self, epoch: Epoch, scan: WinScan, key: HidKey, up: bool) -> PublishOutcome {
        let at = self.clock.now();
        let reservation = match self.gate.reserve(epoch) {
            Ok(reservation) => reservation,
            Err(rejected) => return classify_rejection(rejected),
        };
        let message = Published::new(reservation, epoch, scan, key, up, at);
        match self.publisher.try_publish(EventSlot::Published(message)) {
            Ok(()) => PublishOutcome::Published,
            Err(PublishError::Rejected(rejected)) => classify_rejection(rejected),
            Err(PublishError::Full(returned)) => {
                // Dropping the slot drops the message and its reservation:
                // an atomic decrement, nothing more.
                drop(returned);
                PublishOutcome::Faulted(LatchReason::PublishFull)
            }
            Err(PublishError::Disconnected(returned)) => {
                drop(returned);
                PublishOutcome::Faulted(LatchReason::PublishDisconnected)
            }
        }
    }

    /// Publication for a remote repeat or release: the verdict is `Suppress`
    /// in every class; only the failure handling differs.
    fn publish_with_failure_handling(
        &mut self,
        epoch: Epoch,
        scan: WinScan,
        key: HidKey,
        up: bool,
    ) -> PublishOutcome {
        let outcome = self.publish(epoch, scan, key, up);
        if let PublishOutcome::Faulted(reason) = outcome {
            self.latch(reason);
            let _ = self.gate.fault(epoch);
        }
        outcome
    }

    /// Latches the core (first reason wins) and mirrors it into the shared
    /// signals.
    fn latch(&mut self, reason: LatchReason) {
        if !matches!(self.mode, HookMode::Latched(_)) {
            self.mode = HookMode::Latched(reason);
            self.signals.set_mode(2);
        }
        self.signals.record_latch(reason);
    }

    /// Simulates the re-entrancy guard state for A26/A27: sets or clears the
    /// in-callback flag exactly as a nested `on_keyboard` on the hook thread
    /// would observe it. Test-only seam — the counting-allocator test binary
    /// lives outside the crate, so it cannot reach a crate-private seam; the
    /// flag only forces the re-entry disposition and is never part of the
    /// native adapter contract.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn sim_set_in_callback(&mut self, entered: bool) {
        self.in_callback = entered;
    }

    /// Consumes the core and returns its press ledger, so a replacement core
    /// (fresh gate, fresh signals) can keep H's surviving ledger exactly as
    /// ADR 0011 §5's stale-entry policy requires. The ledger is never reset.
    pub fn into_ledger(self) -> Box<PressLedger<Epoch>> {
        self.ledger
    }
}

impl<P: Publisher, C: Clock> fmt::Debug for HookCore<P, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HookCore([REDACTED])")
    }
}

/// `INJECTION_TAG` widened to `usize` losslessly (the tag is a `u32`
/// constant and `usize` is at least 32 bits on every supported target).
fn tag_as_usize() -> usize {
    usize::try_from(INJECTION_TAG).unwrap_or(usize::MAX)
}
