//! Revocable admission and RAII in-flight fences. No native input is performed.
//! A drain observation is not proof of held-input cleanup or stopped hooks.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::{
    atomic::{AtomicU64, Ordering::SeqCst},
    Arc,
};

const CLOSED: u64 = 0;
const OPEN: u64 = 1;
const FAULTED: u64 = 2;
const MASK: u64 = 3;
const MAX_GENERATION: u64 = u64::MAX >> 2;
const MAX_RESERVATIONS: u64 = u32::MAX as u64;
static LAST_INSTANCE: AtomicU64 = AtomicU64::new(0);

fn allocate_instance(counter: &AtomicU64) -> Result<u64, Rejected> {
    // Construction only, never the reservation path. Use the original CAS
    // primitives to support the workspace MSRV and newer Rust toolchains
    // where fetch_update is deprecated in favor of a newer API.
    let mut last = counter.load(SeqCst);
    loop {
        let next = last.checked_add(1).ok_or(Rejected::InstanceExhausted)?;
        match counter.compare_exchange_weak(last, next, SeqCst, SeqCst) {
            Ok(_) => return Ok(next),
            Err(observed) => last = observed,
        }
    }
}

/// Closed categories contain no event, account or opaque identity data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejected {
    InstanceExhausted,
    GenerationExhausted,
    ReservationExhausted,
    AlreadyOpen,
    FaultLatched,
    ReservationsActive,
    StaleEpoch,
    NotOpen,
    Contended,
}

/// One exact gate incarnation and generation. Not authentication.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Epoch {
    instance: u64,
    open_state: u64,
}
impl fmt::Debug for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Epoch([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Closed,
    Open,
    Faulted,
}

/// Diagnostic observations can race; never use this snapshot as admission proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub mode: Mode,
    pub in_flight: u64,
}

/// Allocate once, then share with native workers. All atomics are `SeqCst`.
pub struct Gate {
    instance: u64,
    state: AtomicU64,
    count: AtomicU64,
}
impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.snapshot().fmt(f)
    }
}

impl Gate {
    /// Constructs a fresh, closed gate with an identity never reused in this process.
    /// # Errors
    /// Fails closed when the process-local identity counter is exhausted.
    pub fn new() -> Result<Arc<Self>, Rejected> {
        let instance = allocate_instance(&LAST_INSTANCE)?;
        Ok(Arc::new(Self {
            instance,
            state: AtomicU64::new(CLOSED),
            count: AtomicU64::new(0),
        }))
    }

    /// Opens a new generation only while closed and without outstanding work.
    /// Caller must also confirm native cleanup and preparation before opening.
    /// # Errors
    /// Rejects active/faulted gates, outstanding work, exhaustion or competing edits.
    pub fn open(&self) -> Result<Epoch, Rejected> {
        let state = self.state.load(SeqCst);
        match state & MASK {
            OPEN => return Err(Rejected::AlreadyOpen),
            FAULTED => return Err(Rejected::FaultLatched),
            _ => {}
        }
        if self.count.load(SeqCst) != 0 {
            return Err(Rejected::ReservationsActive);
        }
        let generation = state >> 2;
        if generation == MAX_GENERATION {
            return Err(Rejected::GenerationExhausted);
        }
        let next = ((generation + 1) << 2) | OPEN;
        self.state
            .compare_exchange(state, next, SeqCst, SeqCst)
            .map_err(|_| Rejected::Contended)?;
        Ok(Epoch {
            instance: self.instance,
            open_state: next,
        })
    }

    fn require_open(&self, epoch: Epoch) -> Result<(), Rejected> {
        let state = self.state.load(SeqCst);
        if epoch.instance != self.instance || state >> 2 != epoch.open_state >> 2 {
            return Err(Rejected::StaleEpoch);
        }
        if state != epoch.open_state {
            return Err(Rejected::NotOpen);
        }
        Ok(())
    }

    /// Increments the wide counter once, then rechecks admission. A concurrent
    /// drop cannot reject admission. The u32 reservation limit leaves headroom
    /// in the u64 counter for concurrent rejected acquisitions to roll back.
    /// No retry loop or heap allocation occurs.
    /// # Errors
    /// Rejects stale/closed epochs or count exhaustion.
    pub fn reserve(self: &Arc<Self>, epoch: Epoch) -> Result<Reservation, Rejected> {
        self.require_open(epoch)?;
        let count = self.count.fetch_add(1, SeqCst);
        if count >= MAX_RESERVATIONS {
            self.count.fetch_sub(1, SeqCst);
            return Err(Rejected::ReservationExhausted);
        }
        if let Err(error) = self.require_open(epoch) {
            self.count.fetch_sub(1, SeqCst);
            return Err(error);
        }
        Ok(Reservation {
            gate: Arc::clone(self),
            epoch,
        })
    }

    fn revoke(&self, epoch: Epoch, mode: u64) -> Result<(), Rejected> {
        self.require_open(epoch)?;
        self.state
            .compare_exchange(
                epoch.open_state,
                (epoch.open_state & !MASK) | mode,
                SeqCst,
                SeqCst,
            )
            .map_err(|_| Rejected::Contended)?;
        Ok(())
    }

    /// Immediately revokes new admission; outstanding reservations remain fenced.
    /// If close wins a concurrent fault, the gate stays Closed. The owner must
    /// preserve its separate safety latch and retire this gate rather than reopen
    /// it after an unconfirmed fault. This API does not upgrade Closed to Faulted.
    /// # Errors
    /// Rejects a stale/non-open epoch or concurrent state change, without retrying.
    pub fn close(&self, epoch: Epoch) -> Result<(), Rejected> {
        self.revoke(epoch, CLOSED)
    }

    /// Revokes admission permanently for this gate instance.
    /// # Errors
    /// Rejects a stale/non-open epoch or concurrent state change, without retrying.
    pub fn fault(&self, epoch: Epoch) -> Result<(), Rejected> {
        self.revoke(epoch, FAULTED)
    }

    /// Tests exact admission, not atomicity of a later native operation.
    #[must_use]
    pub fn is_current(&self, epoch: Epoch) -> bool {
        self.require_open(epoch).is_ok()
    }

    /// True only for this exact closed/faulted generation with no in-flight work.
    /// The second state read excludes a concurrent reopen. Failed acquisitions
    /// can briefly touch the counter after closure, but cannot perform caller effects.
    #[must_use]
    pub fn is_drained(&self, epoch: Epoch) -> bool {
        if epoch.instance != self.instance {
            return false;
        }
        let state = self.state.load(SeqCst);
        state >> 2 == epoch.open_state >> 2
            && state & MASK != OPEN
            && self.count.load(SeqCst) == 0
            && self.state.load(SeqCst) == state
    }

    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let mode = match self.state.load(SeqCst) & MASK {
            OPEN => Mode::Open,
            FAULTED => Mode::Faulted,
            _ => Mode::Closed,
        };
        Snapshot {
            mode,
            in_flight: self.count.load(SeqCst),
        }
    }
}

/// Must remain alive through the native operation and its outcome, not only
/// through queue admission. Drop releases exactly one reservation, even on unwind.
/// Forgetting a reservation leaks its count and permanently prevents drain and
/// reopen. This fails safe; owners must not deliberately forget guards.
#[must_use = "keep the reservation alive through the protected operation"]
pub struct Reservation {
    gate: Arc<Gate>,
    epoch: Epoch,
}
impl Reservation {
    /// Recheck immediately before attempting an effect. Close can still race;
    /// the held reservation prevents drain confirmation until the effect ends.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.gate.is_current(self.epoch)
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.gate.count.fetch_sub(1, SeqCst);
    }
}
impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reservation([REDACTED])")
    }
}
