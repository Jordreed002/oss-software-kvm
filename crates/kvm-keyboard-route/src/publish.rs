//! Publication of one keyboard event from the callback to the worker.
//!
//! [`Publisher`] is the single non-blocking publication attempt behind the
//! callback. [`StdPublisher`] wraps the std bounded channel; because the
//! std `sync_channel` wake path is unmeasured and possibly synchronizing
//! internally (ADR 0011 §7 D5), nothing in this crate claims it is lock-free
//! or wait-free. [`FakePublisher`] injects deterministic failures.
//!
//! This module is held to panic-free lints: the callback path must never
//! panic, index, unwrap, expect or allocate after construction.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use core::fmt;

use kvm_foundation::Timestamp;
use kvm_keymap::{HidKey, WinScan};
use kvm_session_gate::{Epoch, Gate, Rejected, Reservation};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;

/// One event-channel message: the outcome of one admitted physical key
/// transition, with the reservation that fences its effect.
///
/// The reservation is acquired in the callback and moves with this message;
/// dropping the message drops the reservation. The worker holds it through
/// the effect and its outcome (ADR 0011 §3.1, §4 step 6).
///
/// Deliberately not `Clone` or `PartialEq`: a duplicate message would
/// duplicate a reservation's authority, and a [`Reservation`] cannot be
/// copied without forging in-flight state.
pub struct Published {
    reservation: Reservation,
    epoch: Epoch,
    scan: WinScan,
    key: HidKey,
    up: bool,
    at: Timestamp,
}

impl Published {
    /// Builds a message from an already-acquired reservation. Crate-private
    /// on purpose (L1): pairing a guard with an epoch label is only legal at
    /// the site that minted the guard under that epoch, and a public
    /// constructor would let any caller forge the pairing — a reservation
    /// from one gate labelled with another gate's epoch. Callers outside
    /// the crate use [`Published::reserve_on`], which mints the pairing
    /// itself.
    pub(crate) const fn new(
        reservation: Reservation,
        epoch: Epoch,
        scan: WinScan,
        key: HidKey,
        up: bool,
        at: Timestamp,
    ) -> Self {
        Self {
            reservation,
            epoch,
            scan,
            key,
            up,
            at,
        }
    }

    /// The sanctioned construction path for callers outside the crate:
    /// reserves `epoch` on `gate` here — the one place a guard and its epoch
    /// label may meet — and pairs the message with exactly the reservation
    /// that was minted, so a forged guard/epoch pairing is unrepresentable.
    ///
    /// # Errors
    /// Returns the gate's rejection when admission under `epoch` is refused;
    /// nothing is reserved in that case.
    pub fn reserve_on(
        gate: &Arc<Gate>,
        epoch: Epoch,
        scan: WinScan,
        key: HidKey,
        up: bool,
        at: Timestamp,
    ) -> Result<Self, Rejected> {
        let reservation = gate.reserve(epoch)?;
        Ok(Self::new(reservation, epoch, scan, key, up, at))
    }

    /// The reservation moved with this message. Recheck with `is_current`
    /// immediately before an effect; the held reservation is what fences
    /// drain while an effect races.
    pub const fn reservation(&self) -> &Reservation {
        &self.reservation
    }

    /// The gate epoch this message was reserved under.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The raw scan identity of the transition.
    #[must_use]
    pub const fn scan(&self) -> WinScan {
        self.scan
    }

    /// The validated HID identity of the key.
    #[must_use]
    pub const fn key(&self) -> HidKey {
        self.key
    }

    /// Whether this is a release (up) transition.
    #[must_use]
    pub const fn is_up(&self) -> bool {
        self.up
    }

    /// The callback-clock reading taken once, before reservation.
    #[must_use]
    pub const fn at(&self) -> Timestamp {
        self.at
    }
}

impl fmt::Debug for Published {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Published([REDACTED])")
    }
}

/// One event-channel slot: either the prepare-time warmup marker H publishes
/// (ADR 0011 §5 step 4) or one [`Published`] message.
pub enum EventSlot {
    /// Warmup value sent once from H's own thread; never a key event.
    Warmup,
    /// One admitted transition.
    Published(Published),
}

impl fmt::Debug for EventSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warmup => formatter.write_str("EventSlot::Warmup"),
            Self::Published(_) => formatter.write_str("EventSlot::Published([REDACTED])"),
        }
    }
}

/// Why one publication attempt failed. The `Full` and `Disconnected` variants
/// return the slot so the caller drops it — and with it the reservation it
/// carries. `Rejected` mirrors the gate-admission refusals; [`StdPublisher`]
/// never produces it, but an injected [`FakePublisher`] can, so the
/// reservation-exhausted failure class stays software-testable.
pub enum PublishError {
    /// Gate admission was refused. Classification per
    /// [`closed_race_rejection`].
    Rejected(Rejected),
    /// The bounded channel was full. Bounded overload is a fault, never
    /// back-pressure.
    Full(EventSlot),
    /// The receiver is gone.
    Disconnected(EventSlot),
}

impl fmt::Debug for PublishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublishError([REDACTED])")
    }
}

/// Whether a gate rejection is the benign closed-gate race: the owner closed
/// or faulted the route before the callback's `reserve`. Every other
/// `Rejected` value is treated as an invariant breach (ADR 0011 §3.1).
#[must_use]
pub const fn closed_race_rejection(rejected: Rejected) -> bool {
    matches!(rejected, Rejected::NotOpen | Rejected::StaleEpoch)
}

/// The single non-blocking publication attempt of the callback path.
pub trait Publisher: Send {
    /// Publishes one slot. Exactly one attempt: never blocks, never retries,
    /// never allocates. On failure the slot is returned inside the error for
    /// the caller to drop.
    ///
    /// # Errors
    /// Returns the failure class; see [`PublishError`].
    fn try_publish(&mut self, slot: EventSlot) -> Result<(), PublishError>;

    /// Publishes the prepare-time warmup marker (ADR 0011 §5 step 4). Uses
    /// the same single non-blocking attempt.
    ///
    /// # Errors
    /// Returns the failure class; see [`PublishError`].
    fn warmup(&mut self) -> Result<(), PublishError>;
}

/// The production publisher: one bounded std `sync_channel` sender.
///
/// Construction allocates (channel setup happens at prepare); warmed sends
/// are measured by the crate's allocation tests rather than assumed.
pub struct StdPublisher {
    sender: SyncSender<EventSlot>,
}

impl StdPublisher {
    /// Wraps the event-channel sender produced at prepare.
    #[must_use]
    pub fn new(sender: SyncSender<EventSlot>) -> Self {
        Self { sender }
    }
}

impl fmt::Debug for StdPublisher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StdPublisher([REDACTED])")
    }
}

impl Publisher for StdPublisher {
    fn try_publish(&mut self, slot: EventSlot) -> Result<(), PublishError> {
        match self.sender.try_send(slot) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(returned)) => Err(PublishError::Full(returned)),
            Err(TrySendError::Disconnected(returned)) => Err(PublishError::Disconnected(returned)),
        }
    }

    fn warmup(&mut self) -> Result<(), PublishError> {
        self.try_publish(EventSlot::Warmup)
    }
}

/// A scripted outcome for [`FakePublisher`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectedOutcome {
    /// Publication succeeds.
    Ok,
    /// Fails as a full channel.
    Full,
    /// Fails as a disconnected receiver.
    Disconnected,
    /// Fails with the given gate rejection.
    Rejected(Rejected),
}

/// Scripted publisher for deterministic tests. The script is a bounded inline
/// list consumed in order; once exhausted every attempt succeeds.
///
/// Construction may copy the script (no heap); attempts never allocate.
pub struct FakePublisher {
    script: [Option<InjectedOutcome>; SCRIPT_CAPACITY],
    next: usize,
    published: usize,
    warmups: usize,
}

const SCRIPT_CAPACITY: usize = 16;

impl FakePublisher {
    /// Builds a publisher that answers with `script` in order, then `Ok`.
    #[must_use]
    pub fn new(script: &[InjectedOutcome]) -> Self {
        let mut filled = [None; SCRIPT_CAPACITY];
        for (slot, outcome) in filled.iter_mut().zip(script.iter()) {
            *slot = Some(*outcome);
        }
        Self {
            script: filled,
            next: 0,
            published: 0,
            warmups: 0,
        }
    }

    /// Successful publications so far (warmup excluded).
    #[must_use]
    pub const fn published(&self) -> usize {
        self.published
    }

    /// Warmup markers published so far.
    #[must_use]
    pub const fn warmups(&self) -> usize {
        self.warmups
    }
}

impl fmt::Debug for FakePublisher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FakePublisher([REDACTED])")
    }
}

impl Publisher for FakePublisher {
    fn try_publish(&mut self, slot: EventSlot) -> Result<(), PublishError> {
        let outcome = match self.script.get(self.next) {
            Some(Some(injected)) => *injected,
            _ => InjectedOutcome::Ok,
        };
        self.next = self.next.saturating_add(1);
        match outcome {
            InjectedOutcome::Ok => {
                self.published = self.published.saturating_add(1);
                Ok(())
            }
            InjectedOutcome::Full => Err(PublishError::Full(slot)),
            InjectedOutcome::Disconnected => Err(PublishError::Disconnected(slot)),
            InjectedOutcome::Rejected(rejected) => Err(PublishError::Rejected(rejected)),
        }
    }

    fn warmup(&mut self) -> Result<(), PublishError> {
        match self.try_publish(EventSlot::Warmup) {
            Ok(()) => {
                self.warmups = self.warmups.saturating_add(1);
                self.published = self.published.saturating_sub(1);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}
