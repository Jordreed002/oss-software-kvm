//! Redacted status surface (ADR 0013 §7 and §8).
//!
//! [`CoordinatorStatus`] and [`SimulatedRoute`] carry categories and counts
//! only. They have **no** input destination, peer, authority, "controlling"
//! or "connected" field, and they convert to no `kvm-agent-api` type.
//! `Sharing` here means "a software route was assembled and activated against
//! fakes"; it does not mean that input authority, capture, suppression or
//! delivery exists.

use core::fmt;

use kvm_agent_model::Phase;

use crate::FailedOutcome;

/// The kind of evidence behind a coordinator's status. One variant today:
/// everything in this crate is exercised against fake sides, fake sinks and a
/// fake clock. A runtime factory would need a different variant and a
/// separately reviewed evidence label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Simulated software evidence only: direct sides, `StdPublisher`,
    /// `FakeSink`, `FakeClock`. No native hook, injection, delivery or
    /// physical key state is established.
    SoftwareSimulation,
}

/// Category of a failed slot outcome. Carries no reason payload, ticket,
/// epoch, engine id, scan, usage or event content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureCategory {
    /// The hook core latched (any latch reason).
    HookLatched,
    /// The worker core faulted (any fault).
    WorkerFaulted,
    /// Keyboard observation was lost.
    ObservationLoss,
    /// The route drain deadline expired.
    DrainTimeout,
    /// The cleanup gate failed to drain under its deadline.
    CleanupDrainTimeout,
    /// Cleanup could not release every held control.
    CleanupIncomplete,
    /// A normal close lost a race and was escalated to a fault.
    ContendedClose,
    /// Activation failed and rolled back through a close.
    ActivateFailed,
    /// A gate refused to open.
    GateRejected,
    /// A fault-path close without a more specific cause.
    FaultedClose,
    /// An activate precondition failed.
    PreconditionHeld,
    /// A side transport was lost mid-lifecycle.
    SideClosed,
    /// Teardown could not be confirmed (any gap).
    TeardownIncomplete,
    /// Preparation was refused or failed without a confirmable teardown.
    PrepareUnconfirmed,
    /// A `Ready` session whose bound close report was unconfirmed, missing
    /// or mismatched, or that held a route the coordinator never bound
    /// (ADR 0015 §3).
    CloseUnconfirmed,
}

impl From<&FailedOutcome> for FailureCategory {
    fn from(outcome: &FailedOutcome) -> Self {
        match outcome {
            FailedOutcome::Retired(reason) => match reason {
                kvm_keyboard_route::RetireReason::HookLatched(_) => Self::HookLatched,
                kvm_keyboard_route::RetireReason::WorkerFaulted(_) => Self::WorkerFaulted,
                kvm_keyboard_route::RetireReason::ObservationLoss => Self::ObservationLoss,
                kvm_keyboard_route::RetireReason::DrainTimeout => Self::DrainTimeout,
                kvm_keyboard_route::RetireReason::CleanupDrainTimeout => Self::CleanupDrainTimeout,
                kvm_keyboard_route::RetireReason::CleanupIncomplete => Self::CleanupIncomplete,
                kvm_keyboard_route::RetireReason::ContendedClose => Self::ContendedClose,
                kvm_keyboard_route::RetireReason::ActivateFailed => Self::ActivateFailed,
                kvm_keyboard_route::RetireReason::GateRejected => Self::GateRejected,
                kvm_keyboard_route::RetireReason::FaultedClose => Self::FaultedClose,
                kvm_keyboard_route::RetireReason::PreconditionHeld => Self::PreconditionHeld,
                kvm_keyboard_route::RetireReason::SideClosed => Self::SideClosed,
            },
            FailedOutcome::Teardown(_) => Self::TeardownIncomplete,
            FailedOutcome::PrepareUnconfirmed => Self::PrepareUnconfirmed,
            FailedOutcome::CloseUnconfirmed => Self::CloseUnconfirmed,
        }
    }
}

/// What the coordinator's single session slot looks like from a status
/// client. Categories only; no session payload leaks.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SimulatedRoute {
    /// No session exists.
    None,
    /// A preparation ticket is fenced in the slot.
    Preparing,
    /// A software route was assembled and activated against fakes.
    Open,
    /// A drain is in progress against the slot's session (if any).
    Closing,
    /// The slot holds a failed outcome category.
    Failed(FailureCategory),
    /// An invariant breach poisoned this coordinator for the process.
    Poisoned,
}

impl fmt::Debug for SimulatedRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("SimulatedRoute::None"),
            Self::Preparing => formatter.write_str("SimulatedRoute::Preparing"),
            Self::Open => formatter.write_str("SimulatedRoute::Open"),
            Self::Closing => formatter.write_str("SimulatedRoute::Closing"),
            Self::Failed(category) => write!(formatter, "SimulatedRoute::Failed({category:?})"),
            Self::Poisoned => formatter.write_str("SimulatedRoute::Poisoned"),
        }
    }
}

/// Redacted coordinator status (ADR 0013 §7). This is simulation evidence,
/// not readiness, authority or a command.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CoordinatorStatus {
    /// The lifecycle phase.
    pub phase: Phase,
    /// Whether the lifecycle failsafe latch is set.
    pub latched: bool,
    /// Whether cleanup failed and its outcome remains unconfirmed.
    pub cleanup_failed: bool,
    /// Whether a cancelled preparation still must finish or fence.
    pub waiting_for_preparation: bool,
    /// The session slot, as categories.
    pub route: SimulatedRoute,
    /// The evidence behind every field here.
    pub evidence: Evidence,
}

impl fmt::Debug for CoordinatorStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoordinatorStatus")
            .field("phase", &self.phase)
            .field("latched", &self.latched)
            .field("cleanup_failed", &self.cleanup_failed)
            .field("waiting_for_preparation", &self.waiting_for_preparation)
            .field("route", &self.route)
            .field("evidence", &self.evidence)
            .finish()
    }
}
