//! The ADR 0024 v1 keyboard transport, exercised with simulated connections.
//!
//! This slice exposes only simulated evidence. The private protocol owner has
//! no native effect or authenticated connection adapter.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the protocol owner and endpoints are private simulation adapters"
    )
)]

mod codec;
#[cfg(test)]
mod effects;
mod endpoint;
mod session;

/// The receiver's report on one simulated connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SimulatedTerminal {
    last_inserted: u64,
    cleanup_confirmed: bool,
    safety_latched: bool,
}

impl SimulatedTerminal {
    /// Contiguous prefix reported by the simulated receiver effect path.
    pub const fn last_inserted(self) -> u64 {
        self.last_inserted
    }

    /// Whether the simulated receiver confirmed cleanup within budget.
    pub const fn cleanup_confirmed(self) -> bool {
        self.cleanup_confirmed
    }

    /// Whether the simulated receiver reported a safety latch through its
    /// Terminal's first-write cutoff. Later receiver reasons are not visible.
    pub const fn safety_latched(self) -> bool {
        self.safety_latched
    }
}

/// Source-side close evidence from one simulated connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SimulatedClose {
    terminal: Option<SimulatedTerminal>,
    local_settled: bool,
    safety_latched: bool,
}

impl SimulatedClose {
    /// The validated terminal reported by the simulated peer, if any.
    pub const fn terminal(self) -> Option<SimulatedTerminal> {
        self.terminal
    }

    /// Whether the simulated source confirmed local drain and detachment.
    pub const fn local_settled(self) -> bool {
        self.local_settled
    }

    /// Whether both sides of the simulated close confirmed cleanup.
    pub const fn cleanup_confirmed(self) -> bool {
        self.local_settled && matches!(self.terminal, Some(terminal) if terminal.cleanup_confirmed)
    }

    /// The source owner's sticky local latch, including received peer snapshot
    /// bits. It cannot describe remote reasons after their wire cutoff.
    pub const fn safety_latched(self) -> bool {
        self.safety_latched
    }
}
