//! Windows keyboard callback, worker and owner cores — software only.
//!
//! This crate implements ADR 0011 increment **0011a**: fully typed state
//! machines for the low-level-keyboard callback path (`hook_core`), the
//! destination worker (`worker_core`) and the session owner
//! (`session`), all driven by deterministic and threaded software tests.
//! It installs **no hook**, calls **no Win32 API**, has **no `windows`
//! dependency** and contains **no `unsafe` code**. Native hook installation
//! (0011b) is a later, separately reviewed increment.
//!
//! # Standing invariants
//!
//! * Only H (the hook side) mutates the [`kvm_press_ledger::PressLedger`];
//!   only W (the worker side) mutates [`kvm_foundation::HeldSet`] and
//!   [`kvm_input_engine::InputEngine`]; only the owner opens and closes
//!   [`kvm_session_gate::Gate`]s. H and W may fault a gate, which is
//!   idempotent at the route level.
//! * A [`kvm_session_gate::Reservation`] is acquired in the callback, moves
//!   with the published message, and is dropped only after the effect and its
//!   outcome. Drain is confirmed through `Gate::is_drained` only.
//! * Cleanup of destination-held input begins only after route drain, under a
//!   dedicated cleanup gate, and can only ever submit an Up transition
//!   ([`worker_core::Release`]).
//! * A first-down publication failure falls back to `PassLocal` for the
//!   owner's own machine; remote repeats and releases are always suppressed,
//!   win or lose the publication. A closed-gate race (`NotOpen`/`StaleEpoch`)
//!   is not a fault.
//! * Injected input (`LLKHF_INJECTED`) is classified by the flag, never by
//!   the tag; the tag only feeds counters. Injected events pass locally and
//!   are never forwarded.
//! * Debug output and errors of every type in this crate carry categories,
//!   counts and modes only — never a scan, usage, epoch, peer or event
//!   payload.
//! * Threaded command transports correlate every acknowledgement with a
//!   checked, never-reused command id: a late acknowledgement of an
//!   abandoned command is discarded and can never confirm a later `Stop` or
//!   `Close` (`session::await_ack`). Acknowledgement queues are bounded by
//!   the control capacity, and the core threads never block enqueueing an
//!   acknowledgement.
//! * One session is one clock domain: H's publication stamps, W's admission
//!   `now` readings and the owner's deadlines are comparable readings of a
//!   single clock (`session::Clock`; `prepare_threaded` clones one
//!   `StdClock` into both cores and the owner).
//!
//! # Deviations from the ADR 0011 type sketch, by review necessity
//!
//! The ADR fixes names loosely and shapes/invariants normatively. Four
//! mechanical deviations are documented here and in the module docs:
//!
//! * `WorkerCommand::Activate` carries only the gate epoch. A
//!   [`kvm_input_engine::RouteEpoch`] has no public constructor; it is minted
//!   by the worker's own `engine.activate()` and never leaves the worker
//!   except inside redacted diagnostics.
//! * Owner deadlines are [`kvm_foundation::Timestamp`] values on the injected
//!   [`session::Clock`], not `std::time::Instant`, so drain and cleanup
//!   deadlines are deterministically testable.
//! * The event channel carries [`publish::EventSlot`], a wrapper that is
//!   either the warmup marker ADR 0011 §5 requires H to publish or one
//!   [`publish::Published`] message. `Published::new` is crate-private:
//!   pairing a reservation guard with an epoch label is only legal at the
//!   reserve site, so external construction goes through
//!   [`publish::Published::reserve_on`], which mints the reservation under
//!   the labelled epoch and makes a forged guard/epoch pairing
//!   unrepresentable.
//! * `HookCommand` gains `Warmup` and `Stop` variants, which §5's warmup and
//!   teardown steps reference.
//!
//! # No native claims
//!
//! Nothing here establishes hook timing, survival, lock freedom of the
//! publication path, physical reachability of the emergency chord, or native
//! suppression safety. See ADR 0011 §7 for the open decisions that block
//! 0011b.

#![cfg_attr(
    not(feature = "test-support"),
    doc = "
The synthetic re-entry control is absent from the default API:
```compile_fail
use kvm_keyboard_route::{HookCore, FakePublisher, FakeClock};
let _setter = HookCore::<FakePublisher, FakeClock>::sim_set_in_callback;
```
"
)]
#![forbid(unsafe_code)]

pub mod chord;
pub mod hook_core;
pub mod publish;
pub mod raw;
pub mod session;
pub mod worker_core;

#[cfg(test)]
mod sim;
#[cfg(test)]
mod two_ended_tests;

pub use chord::RawChord;
// Curated re-exports of the accepted component types this crate's adapters
// and integration tests work with, so downstream users need no direct
// dependency to drive the software cores.
pub use hook_core::{
    HookAck, HookCommand, HookCore, HookMode, HookModeView, HookSignals, HookSignalsSnapshot,
    LatchReason, PublishOutcome,
};
pub use kvm_foundation::{
    DeviceId, EventKind, HeldControl, InputEvent, KeyCode, Timestamp, Transition,
};
pub use kvm_input_engine::{
    EngineSnapshot, FaultReason, InputEngine, InstanceId, MaxEventAge, PeerId, RouteEpoch,
};
pub use kvm_keymap::{hid_from_windows, windows_from_hid, HidKey, WinScan};
pub use kvm_session_gate::{Epoch, Gate, Mode as GateMode, Rejected, Reservation};
pub use publish::{
    closed_race_rejection, EventSlot, FakePublisher, InjectedOutcome, PublishError, Published,
    Publisher, StdPublisher,
};
pub use raw::{
    RawKeyboard, Verdict, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
};
pub use session::{
    engine_ready_for_prepare, prepare_threaded, spawn_threaded, CleanupEvidence, Clock, CloseCause,
    CloseOrigin, CloseReport, DirectHookSide, DirectWorkerSide, DrainFact, FakeClock, HookSide,
    JoinStatus, KeyboardSession, PrepareError, RetireReason, RouteId, SessionConfig, SessionError,
    SessionState, SideError, StdClock, TeardownFact, TeardownGap, ThreadedHookSide,
    ThreadedWorkerSide, WorkerSide,
};
pub use worker_core::{
    CleanupOutcome, CleanupStep, FakeSink, Release, Sink, SinkError, SinkJournal, SinkRecord,
    SinkRecordKind, WorkerAck, WorkerCommand, WorkerCore, WorkerFault, WorkerRoute, WorkerSignals,
    WorkerSignalsSnapshot,
};

/// Event-channel capacity between H and W. A full channel is a fault, never
/// back-pressure (ADR 0011 §3.1).
pub const EVENT_CHANNEL_CAPACITY: usize = 128;

/// Bounded capacity of the two owner-to-core control channels. Commands never
/// share capacity with events (ADR 0011 §1).
pub const CONTROL_CHANNEL_CAPACITY: usize = 8;

/// Destination-side held-key capacity of the worker (ADR 0011 §4).
pub const HELD_CAPACITY: usize = 64;

/// Engine queue capacity in the worker: the publication channel is the real
/// bound; the engine only contributes exact admission checks (ADR 0011 §6).
pub const ENGINE_QUEUE_CAPACITY: usize = 1;
