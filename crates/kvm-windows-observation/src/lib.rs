#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]
//! Redacted, one-shot Windows development observations.

use std::ffi::OsStr;
use std::fmt;

#[cfg(any(test, all(windows, feature = "native-observation")))]
mod keyboard;
#[cfg(any(test, all(windows, feature = "native-observation")))]
mod lifecycle;
#[cfg(all(windows, feature = "native-observation", not(test)))]
#[allow(unsafe_code)]
mod native;
#[cfg(test)]
mod tests;

/// The probe requires one explicit mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Preflight,
    Observe,
}

impl Mode {
    /// Parse arguments after the executable name.
    pub fn parse(mut args: impl Iterator<Item = impl AsRef<OsStr>>) -> Option<Self> {
        let first = args.next()?;
        let flag = first.as_ref();
        if args.next().is_some() {
            return None;
        }
        match flag.to_str()? {
            "--preflight" => Some(Self::Preflight),
            "--observe" => Some(Self::Observe),
            _ => None,
        }
    }
}

/// Categorical results shared by the individual report stages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    NotAttempted,
    InFlight,
    SnapshotUnavailable,
    AccessDenied,
    Unsupported,
    QueryFailed,
    Malformed,
    OverCapacity,
    Unstable,
    Invalidated,
    Stale,
    RegistrationFailed,
    RemovalFailed,
    HookHandleInvalid,
}

/// An instantaneous read or a categorical gap. Elapsed ages are in whole milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reading<T> {
    Sample { value: T, age_ms: u64 },
    Unknown { reason: Reason, age_ms: Option<u64> },
}

impl<T: fmt::Debug> Reading<T> {
    fn write(&self, f: &mut fmt::Formatter<'_>, field: &str) -> fmt::Result {
        match self {
            Self::Sample { value, age_ms } => {
                write!(f, " {field}={value:?} {field}_age_ms={age_ms}")
            }
            Self::Unknown { reason, age_ms } => {
                write!(f, " {field}={reason:?} {field}_age_ms=")?;
                write_time(f, *age_ms)
            }
        }
    }
}

impl<T> Default for Reading<T> {
    fn default() -> Self {
        Self::Unknown {
            reason: Reason::NotAttempted,
            age_ms: None,
        }
    }
}

/// Outcome of an applicable setup or removal call.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Step {
    #[default]
    NotAttempted,
    InFlight,
    Succeeded,
    Failed(Reason),
}

impl Step {
    fn write(self, f: &mut fmt::Formatter<'_>, field: &str) -> fmt::Result {
        match self {
            Self::Failed(reason) => write!(f, " {field}={reason:?}"),
            step => write!(f, " {field}={step:?}"),
        }
    }

    #[cfg(any(test, all(windows, feature = "native-observation")))]
    fn uncertain(self) -> bool {
        matches!(self, Self::InFlight | Self::Failed(_))
    }
}

/// Redacted current-process session binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionBinding {
    Zero,
    Nonzero,
}

/// The documented WTS connection states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    Active,
    Connected,
    ConnectQuery,
    Shadow,
    Disconnected,
    Idle,
    Listen,
    Reset,
    Down,
    Init,
}

/// The documented WTS client protocol types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Console,
    Legacy,
    RemoteDesktop,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Registrations {
    pub queue: Step,
    pub module: Step,
    pub window_class: Step,
    pub window: Step,
    pub wts: Step,
    pub win_event: Step,
    pub keyboard: Step,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Removals {
    pub keyboard: Step,
    pub win_event: Step,
    pub wts: Step,
    pub window: Step,
    pub window_class: Step,
}

impl Removals {
    #[cfg(any(test, all(windows, feature = "native-observation")))]
    fn uncertain(self) -> bool {
        self.keyboard.uncertain()
            || self.win_event.uncertain()
            || self.wts.uncertain()
            || self.window.uncertain()
            || self.window_class.uncertain()
    }
}

/// Successful registration and pump activity leave present hook health unknown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HookHealth {
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub eligible: u64,
    pub injected: u64,
    pub lower_integrity: u64,
    pub unidentified: u64,
    pub reentries: u64,
    pub emergency_chord: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CounterStatus {
    #[default]
    NotCollected,
    Partial,
    Final,
}

/// The first terminal reason accepted for this run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StopReason {
    Unsupported,
    AlreadyAttempted,
    CancelEventFailed,
    SpawnFailed,
    PreflightComplete,
    PrepareDeadline,
    TokenIneligible,
    SessionIneligible,
    DesktopUnavailable,
    DesktopNotInput,
    DesktopStale,
    DesktopSwitch,
    SessionChanged,
    SetupFailed,
    PrepareReplyLost,
    PumpFailed,
    Quit,
    WindowClose,
    Cancelled,
    LeaseExpired,
    EmergencyChord,
    Reentry,
    Panic,
    ThreadWaitFailed,
    ThreadExitedEarly,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ThreadExit {
    #[default]
    NotStarted,
    Exited,
    Deadline,
    WaitFailed,
    Panicked,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TeardownOutcome {
    #[default]
    NotStarted,
    Complete,
    TeardownIncomplete,
}

/// Sources that were unavailable at the sampled stop remain unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Loss {
    Unknown,
    Observed,
}

/// Aggregate facts for one invocation. All fields and Debug output are redacted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub mode: Mode,
    pub display_paths: Reading<u32>,
    pub display_invalidated: bool,
    pub elevated: Reading<bool>,
    pub ui_access: Reading<bool>,
    pub token_open: Step,
    pub token_close: Step,
    pub session: Reading<SessionBinding>,
    pub session_state: Reading<SessionState>,
    pub session_protocol: Reading<Protocol>,
    pub desktop_binding: Step,
    pub desktop_input: Reading<bool>,
    pub registrations: Registrations,
    pub hook_health: HookHealth,
    pub counters: Counters,
    pub counter_status: CounterStatus,
    pub stop: StopReason,
    pub stop_observed_ms: Option<u64>,
    pub prepared_ms: Option<u64>,
    pub collecting_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub thread_exit: ThreadExit,
    pub cancel_signal: Step,
    pub removals: Removals,
    pub teardown: TeardownOutcome,
}

impl Report {
    /// Categorize a request on a build whose target has no native probe.
    pub fn unsupported(mode: Mode) -> Self {
        Self::empty(mode, StopReason::Unsupported)
    }

    fn empty(mode: Mode, stop: StopReason) -> Self {
        Self {
            mode,
            display_paths: Reading::default(),
            display_invalidated: false,
            elevated: Reading::default(),
            ui_access: Reading::default(),
            token_open: Step::default(),
            token_close: Step::default(),
            session: Reading::default(),
            session_state: Reading::default(),
            session_protocol: Reading::default(),
            desktop_binding: Step::default(),
            desktop_input: Reading::default(),
            registrations: Registrations::default(),
            hook_health: HookHealth::Unknown,
            counters: Counters::default(),
            counter_status: CounterStatus::NotCollected,
            stop,
            stop_observed_ms: None,
            prepared_ms: None,
            collecting_ms: None,
            elapsed_ms: 0,
            thread_exit: ThreadExit::NotStarted,
            cancel_signal: Step::default(),
            removals: Removals::default(),
            teardown: TeardownOutcome::NotStarted,
        }
    }

    /// Indicates whether the driver completed the requested operation and cleanup.
    pub fn exit_success(&self) -> bool {
        if self.teardown != TeardownOutcome::Complete {
            return false;
        }
        match self.stop {
            StopReason::PreflightComplete => {
                matches!(self.display_paths, Reading::Sample { .. })
                    && matches!(self.elevated, Reading::Sample { .. })
                    && matches!(self.ui_access, Reading::Sample { .. })
                    && self.token_close == Step::Succeeded
                    && matches!(self.session_state, Reading::Sample { .. })
                    && matches!(self.session_protocol, Reading::Sample { .. })
                    && matches!(self.desktop_input, Reading::Sample { .. })
            }
            StopReason::LeaseExpired | StopReason::EmergencyChord => self.collecting_ms.is_some(),
            _ => false,
        }
    }
}

fn write_time(f: &mut fmt::Formatter<'_>, time: Option<u64>) -> fmt::Result {
    match time {
        Some(time) => write!(f, "{time}"),
        None => f.write_str("Unknown"),
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loss = |matches| {
            if matches {
                Loss::Observed
            } else {
                Loss::Unknown
            }
        };
        write!(f, "mode={:?}", self.mode)?;
        self.display_paths.write(f, "display_paths")?;
        write!(f, " display_invalidated={}", self.display_invalidated)?;
        self.token_open.write(f, "token_open")?;
        self.elevated.write(f, "elevated")?;
        self.ui_access.write(f, "ui_access")?;
        self.token_close.write(f, "token_close")?;
        self.session.write(f, "session")?;
        self.session_state.write(f, "session_state")?;
        self.session_protocol.write(f, "session_protocol")?;
        self.desktop_binding.write(f, "desktop_binding")?;
        self.desktop_input.write(f, "desktop_input")?;
        self.registrations.queue.write(f, "message_queue")?;
        self.registrations.module.write(f, "module")?;
        self.registrations.window_class.write(f, "window_class")?;
        self.registrations.window.write(f, "window")?;
        self.registrations.wts.write(f, "wts_listener")?;
        self.registrations
            .win_event
            .write(f, "win_event_listener")?;
        match self.registrations.keyboard {
            Step::Succeeded => f.write_str(" keyboard_hook=Registered")?,
            step => step.write(f, "keyboard_hook")?,
        }
        write!(
            f,
            " hook_health={:?} counters={:?} eligible={} injected={} lower_integrity={} unidentified={} reentries={} emergency_chord={} stop={:?} elapsed_ms={} desktop_switch_loss={:?} desktop_sample_loss={:?} desktop_stale_loss={:?} session_loss={:?} stop_observed_ms=",
            self.hook_health,
            self.counter_status,
            self.counters.eligible,
            self.counters.injected,
            self.counters.lower_integrity,
            self.counters.unidentified,
            self.counters.reentries,
            self.counters.emergency_chord,
            self.stop,
            self.elapsed_ms,
            loss(self.stop == StopReason::DesktopSwitch),
            loss(self.collecting_ms.is_some() && matches!(self.stop, StopReason::DesktopNotInput | StopReason::DesktopUnavailable)),
            loss(self.stop == StopReason::DesktopStale),
            loss(self.stop == StopReason::SessionChanged),
        )?;
        write_time(f, self.stop_observed_ms)?;
        f.write_str(" prepared_ms=")?;
        write_time(f, self.prepared_ms)?;
        f.write_str(" collecting_ms=")?;
        write_time(f, self.collecting_ms)?;
        self.cancel_signal.write(f, "cancel_signal")?;
        self.removals.keyboard.write(f, "remove_keyboard")?;
        self.removals.win_event.write(f, "remove_win_event")?;
        self.removals.wts.write(f, "remove_wts")?;
        self.removals.window.write(f, "destroy_window")?;
        self.removals.window_class.write(f, "unregister_class")?;
        write!(
            f,
            " thread_exit={:?} teardown={:?}",
            self.thread_exit, self.teardown
        )
    }
}

/// Execute the selected probe once in this Windows process.
#[cfg(all(windows, feature = "native-observation", not(test)))]
pub fn run_once(mode: Mode) -> Report {
    native::run_once(mode)
}
