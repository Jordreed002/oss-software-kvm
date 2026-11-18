use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

use crate::keyboard::{self, guarded, Tallies};
use crate::{
    CounterStatus, Mode, Protocol, Reading, Reason, Registrations, Removals, Report,
    SessionBinding, SessionState, Step, StopReason, TeardownOutcome, ThreadExit,
};

pub(crate) const MS: u64 = 1_000_000;
pub(crate) const PREPARE: u64 = 2_000 * MS;
pub(crate) const LEASE: u64 = 30_000 * MS;
pub(crate) const SAMPLE: u64 = 250 * MS;
pub(crate) const TEARDOWN: u64 = 2_000 * MS;
const MAX_AGE: u64 = 2 * SAMPLE;
const MAX_BATCH: usize = 32;
const MAX_PATHS: u32 = 64;
const MAX_MODES: u32 = 256;

const PREPARING: u8 = 253;
const AWAITING_OWNER: u8 = 254;
const COLLECTING: u8 = 255;
const SEALED: u64 = 1 << 63;
const NO_TIME: u64 = u64::MAX;

pub(crate) fn claim(attempted: &AtomicBool) -> bool {
    !attempted.swap(true, Ordering::AcqRel)
}

#[derive(Debug, Eq, PartialEq)]
enum Phase {
    Preparing,
    AwaitingOwner,
    Collecting,
    Stopped(StopReason),
}

pub(crate) struct Control {
    phase: AtomicU8,
    positive_desktop: AtomicU64,
}

impl Default for Control {
    fn default() -> Self {
        Self {
            phase: AtomicU8::new(PREPARING),
            positive_desktop: AtomicU64::new(0),
        }
    }
}

impl Control {
    fn phase(&self) -> Phase {
        use StopReason as R;
        const REASONS: &[R] = &[
            R::Unsupported,
            R::AlreadyAttempted,
            R::CancelEventFailed,
            R::SpawnFailed,
            R::PreflightComplete,
            R::PrepareDeadline,
            R::TokenIneligible,
            R::SessionIneligible,
            R::DesktopUnavailable,
            R::DesktopNotInput,
            R::DesktopStale,
            R::DesktopSwitch,
            R::SessionChanged,
            R::SetupFailed,
            R::PrepareReplyLost,
            R::PumpFailed,
            R::Quit,
            R::WindowClose,
            R::Cancelled,
            R::LeaseExpired,
            R::EmergencyChord,
            R::Reentry,
            R::Panic,
            R::ThreadWaitFailed,
            R::ThreadExitedEarly,
        ];
        match self.phase.load(Ordering::Acquire) {
            PREPARING => Phase::Preparing,
            AWAITING_OWNER => Phase::AwaitingOwner,
            COLLECTING => Phase::Collecting,
            terminal => Phase::Stopped(
                REASONS
                    .get(usize::from(terminal))
                    .copied()
                    .unwrap_or(R::Panic),
            ),
        }
    }

    pub(crate) fn is_collecting(&self) -> bool {
        self.phase.load(Ordering::Acquire) == COLLECTING
    }

    fn is_stopped(&self) -> bool {
        self.phase.load(Ordering::Acquire) < PREPARING
    }

    pub(crate) fn prepared(&self) -> bool {
        self.advance(PREPARING, AWAITING_OWNER)
    }

    pub(crate) fn accept(&self) -> bool {
        self.advance(AWAITING_OWNER, COLLECTING)
    }

    fn advance(&self, from: u8, to: u8) -> bool {
        self.phase
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn stopped(&self) -> Option<StopReason> {
        match self.phase() {
            Phase::Stopped(reason) => Some(reason),
            _ => None,
        }
    }

    pub(crate) fn stop(&self, reason: StopReason) {
        let mut observed = self.phase.load(Ordering::Acquire);
        // Only these two forward phase transitions can defeat a strong CAS.
        // Meanwhile another stop can win and preserve its reason.
        for _ in 0..3 {
            if observed < PREPARING {
                return;
            }
            match self.phase.compare_exchange(
                observed,
                reason as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.positive_desktop.fetch_or(SEALED, Ordering::AcqRel);
                    return;
                }
                Err(actual) => observed = actual,
            }
        }
    }

    pub(crate) fn publish_desktop(&self, started: u64) -> bool {
        let old = self.positive_desktop.load(Ordering::Acquire);
        if old & SEALED != 0 || self.is_stopped() {
            return false;
        }
        // H is the only sampler. If stop races publication, the sample
        // cannot authorize collection or replace the report's latest read.
        self.positive_desktop
            .compare_exchange(
                old,
                started.saturating_add(1).min(SEALED - 1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
            && !self.is_stopped()
    }

    fn desktop_age(&self, now: u64) -> Option<u64> {
        (self.positive_desktop.load(Ordering::Acquire) & !SEALED)
            .checked_sub(1)
            .map(|started| now.saturating_sub(started))
    }
}

#[derive(Clone, Copy, Default)]
enum Timed<T> {
    #[default]
    NotAttempted,
    InFlight,
    Completed {
        at: u64,
        result: Result<T, Reason>,
    },
}

impl<T: Copy> Timed<T> {
    const fn value(self) -> Option<T> {
        match self {
            Self::Completed {
                result: Ok(value), ..
            } => Some(value),
            _ => None,
        }
    }

    fn report(self, now: u64, invalid: Option<Reason>) -> Reading<T> {
        match self {
            Self::NotAttempted => Reading::default(),
            Self::InFlight => Reading::Unknown {
                reason: invalid.unwrap_or(Reason::InFlight),
                age_ms: None,
            },
            Self::Completed { at, result } => {
                let age_ms = now.saturating_sub(at) / MS;
                match invalid.map_or(result, Err) {
                    Ok(value) => Reading::Sample { value, age_ms },
                    Err(reason) => Reading::Unknown {
                        reason,
                        age_ms: Some(age_ms),
                    },
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Details {
    display: Timed<u32>,
    elevated: Timed<bool>,
    ui_access: Timed<bool>,
    token_open: Step,
    token_close: Step,
    session: Timed<SessionBinding>,
    session_state: Timed<SessionState>,
    session_protocol: Timed<Protocol>,
    desktop_binding: Step,
    desktop: Timed<bool>,
    registrations: Registrations,
    removals: Removals,
    prepared: Option<u64>,
}

pub(crate) struct Shared {
    pub(crate) control: Control,
    pub(crate) tallies: Tallies,
    details: Mutex<Details>,
    display_invalid: AtomicBool,
    stop_observed: AtomicU64,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            control: Control::default(),
            tallies: Tallies::default(),
            details: Mutex::default(),
            display_invalid: AtomicBool::new(false),
            stop_observed: AtomicU64::new(NO_TIME),
        }
    }
}

impl Shared {
    // Only H writes these snapshots. No FFI or callbacks run under the lock.
    fn update<T>(&self, operation: impl FnOnce(&mut Details) -> T) -> T {
        let mut details = self
            .details
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        operation(&mut details)
    }

    fn observe_stop(&self, now: u64) {
        self.stop_observed.fetch_min(now, Ordering::AcqRel);
    }

    fn live(&self, clock: &impl Clock) -> bool {
        if self.control.is_stopped() {
            self.observe_stop(clock.now());
            false
        } else {
            true
        }
    }

    fn stop_time(&self) -> Option<u64> {
        let at = self.stop_observed.load(Ordering::Acquire);
        (at != NO_TIME).then_some(at)
    }

    pub(crate) fn display_changed(&self) {
        if !self.control.is_stopped() {
            self.display_invalid.store(true, Ordering::Release);
        }
    }
}

pub(crate) trait Clock {
    /// Nanoseconds since the same invocation origin on H and the owner.
    fn now(&self) -> u64;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DisplayCounts {
    pub(crate) paths: u32,
    pub(crate) modes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DisplayResult {
    Counts(DisplayCounts),
    Resize,
    Failed(Reason),
}

pub(crate) struct Scalar {
    pub(crate) value: u32,
    pub(crate) bytes: u32,
}

impl Scalar {
    fn checked(self, bytes: u32) -> Result<u32, Reason> {
        if self.bytes == bytes {
            Ok(self.value)
        } else {
            Err(Reason::Malformed)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenProperty {
    Elevated,
    UiAccess,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionProperty {
    ConnectState,
    Protocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Setup {
    Queue,
    Module,
    WindowClass,
    Window,
    Wts,
    WinEvent,
    Keyboard,
}

impl Setup {
    fn step(self, report: &mut Registrations) -> &mut Step {
        match self {
            Self::Queue => &mut report.queue,
            Self::Module => &mut report.module,
            Self::WindowClass => &mut report.window_class,
            Self::Window => &mut report.window,
            Self::Wts => &mut report.wts,
            Self::WinEvent => &mut report.win_event,
            Self::Keyboard => &mut report.keyboard,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Remove {
    Keyboard,
    WinEvent,
    Wts,
    Window,
    WindowClass,
}

impl Remove {
    fn step(self, report: &mut Removals) -> &mut Step {
        match self {
            Self::Keyboard => &mut report.keyboard,
            Self::WinEvent => &mut report.win_event,
            Self::Wts => &mut report.wts,
            Self::Window => &mut report.window,
            Self::WindowClass => &mut report.window_class,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Message<T> {
    Empty,
    Pending(T),
    Quit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PumpWait {
    Cancel,
    Input,
    Timeout,
    Failed,
}

pub(crate) trait Platform {
    type Pending;
    fn display_sizes(&mut self) -> DisplayResult;
    fn display_query(&mut self, capacity: DisplayCounts) -> DisplayResult;
    fn open_token(&mut self) -> Result<(), Reason>;
    fn token(&mut self, property: TokenProperty) -> Result<Scalar, Reason>;
    fn owns_token(&self) -> bool;
    fn close_token(&mut self) -> Result<(), Reason>;
    fn bind_session(&mut self) -> Result<u32, Reason>;
    fn session(&mut self, session: u32, property: SessionProperty) -> Result<Scalar, Reason>;
    fn borrow_desktop(&mut self) -> Result<(), Reason>;
    fn desktop(&mut self) -> Result<Scalar, Reason>;
    fn setup(&mut self, step: Setup) -> Result<(), Reason>;
    fn pending(&mut self) -> Message<Self::Pending>;
    fn dispatch(&mut self, message: Self::Pending);
    fn wait(&mut self, nanos: u64) -> PumpWait;
    fn owns(&self, step: Remove) -> bool;
    fn remove(&mut self, step: Remove) -> Result<(), Reason>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrepareReply {
    Ack,
    Finished,
    Timeout,
    Disconnected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ThreadWait {
    Signaled,
    Timeout,
    Failed,
}

pub(crate) trait OwnerWait {
    fn prepare(&mut self, nanos: u64) -> PrepareReply;
    fn signal_cancel(&mut self) -> Result<(), Reason>;
    fn thread(&mut self, nanos: u64) -> ThreadWait;
    fn join_signaled(&mut self) -> ThreadExit;
}

fn step_result(result: Result<(), Reason>) -> Step {
    result.map_or_else(Step::Failed, |()| Step::Succeeded)
}

fn before_prepare(shared: &Shared, clock: &impl Clock) -> bool {
    let now = clock.now();
    if now >= PREPARE {
        shared.control.stop(StopReason::PrepareDeadline);
    }
    shared.live(clock)
}

// Check both sides of each preparation call. A late read stays unavailable
// and a late acquisition remains owned by H for rollback.
fn read<T>(
    shared: &Shared,
    clock: &impl Clock,
    field: fn(&mut Details) -> &mut Timed<T>,
    query: impl FnOnce() -> Result<T, Reason>,
) -> Option<Result<T, Reason>>
where
    T: Copy,
{
    if !before_prepare(shared, clock) {
        return None;
    }
    shared.update(|details| *field(details) = Timed::InFlight);
    let at = clock.now();
    if at >= PREPARE || !before_prepare(shared, clock) {
        shared.control.stop(StopReason::PrepareDeadline);
        shared.update(|details| {
            *field(details) = Timed::Completed {
                at,
                result: Err(Reason::Stale),
            };
        });
        return None;
    }
    let result = query();
    let current = before_prepare(shared, clock);
    shared.update(|details| {
        *field(details) = Timed::Completed {
            at,
            result: if current { result } else { Err(Reason::Stale) },
        };
    });
    current.then_some(result)
}

fn check_display(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) {
    read(
        shared,
        clock,
        |details| &mut details.display,
        || {
            for _ in 0..2 {
                if !before_prepare(shared, clock) {
                    return Err(Reason::Stale);
                }
                let capacity = match os.display_sizes() {
                    DisplayResult::Counts(counts) => counts,
                    DisplayResult::Resize => continue,
                    DisplayResult::Failed(reason) => return Err(reason),
                };
                if capacity.paths > MAX_PATHS || capacity.modes > MAX_MODES {
                    return Err(Reason::OverCapacity);
                }
                if !before_prepare(shared, clock) {
                    return Err(Reason::Stale);
                }
                match os.display_query(capacity) {
                    DisplayResult::Counts(actual) => {
                        return if actual.paths <= capacity.paths && actual.modes <= capacity.modes {
                            Ok(actual.paths)
                        } else {
                            Err(Reason::Malformed)
                        };
                    }
                    DisplayResult::Resize => (),
                    DisplayResult::Failed(reason) => return Err(reason),
                }
            }
            Err(Reason::Unstable)
        },
    );
}

fn bool_value(scalar: Scalar) -> Result<bool, Reason> {
    Ok(scalar.checked(4)? != 0)
}

fn check_token(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) -> bool {
    if !before_prepare(shared, clock) {
        return false;
    }
    shared.update(|details| details.token_open = Step::InFlight);
    if !before_prepare(shared, clock) {
        shared.update(|details| details.token_open = Step::NotAttempted);
        return false;
    }
    let opened = os.open_token();
    shared.update(|details| details.token_open = step_result(opened));
    before_prepare(shared, clock);
    if let Err(reason) = opened {
        let completed = Timed::Completed {
            at: clock.now(),
            result: Err(reason),
        };
        shared.update(|details| {
            details.elevated = completed;
            details.ui_access = completed;
        });
        return false;
    }
    let elevated = read(
        shared,
        clock,
        |d| &mut d.elevated,
        || os.token(TokenProperty::Elevated).and_then(bool_value),
    );
    let ui_access = read(
        shared,
        clock,
        |d| &mut d.ui_access,
        || os.token(TokenProperty::UiAccess).and_then(bool_value),
    );
    shared.update(|details| details.token_close = Step::InFlight);
    let closed = os.close_token();
    shared.update(|details| details.token_close = step_result(closed));
    before_prepare(shared, clock)
        && closed.is_ok()
        && elevated == Some(Ok(false))
        && ui_access == Some(Ok(false))
}

fn session_state(scalar: Scalar) -> Result<SessionState, Reason> {
    use SessionState as S;
    match scalar.checked(4)? {
        0 => Ok(S::Active),
        1 => Ok(S::Connected),
        2 => Ok(S::ConnectQuery),
        3 => Ok(S::Shadow),
        4 => Ok(S::Disconnected),
        5 => Ok(S::Idle),
        6 => Ok(S::Listen),
        7 => Ok(S::Reset),
        8 => Ok(S::Down),
        9 => Ok(S::Init),
        _ => Err(Reason::Malformed),
    }
}

fn protocol(scalar: Scalar) -> Result<Protocol, Reason> {
    match scalar.checked(2)? {
        0 => Ok(Protocol::Console),
        1 => Ok(Protocol::Legacy),
        2 => Ok(Protocol::RemoteDesktop),
        _ => Err(Reason::Malformed),
    }
}

fn bind_session(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) -> Option<u32> {
    let mut binding = None;
    read(
        shared,
        clock,
        |d| &mut d.session,
        || {
            let id = os.bind_session()?;
            binding = Some(id);
            Ok(if id == 0 {
                SessionBinding::Zero
            } else {
                SessionBinding::Nonzero
            })
        },
    )?
    .ok()?;
    binding
}

fn check_session(shared: &Shared, clock: &impl Clock, os: &mut impl Platform, id: u32) -> bool {
    let state = read(
        shared,
        clock,
        |d| &mut d.session_state,
        || {
            os.session(id, SessionProperty::ConnectState)
                .and_then(session_state)
        },
    );
    let protocol = read(
        shared,
        clock,
        |d| &mut d.session_protocol,
        || os.session(id, SessionProperty::Protocol).and_then(protocol),
    );
    id != 0 && state == Some(Ok(SessionState::Active)) && protocol == Some(Ok(Protocol::Console))
}

fn bind_desktop(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) -> bool {
    if !before_prepare(shared, clock) {
        return false;
    }
    shared.update(|details| details.desktop_binding = Step::InFlight);
    if !before_prepare(shared, clock) {
        shared.update(|details| details.desktop_binding = Step::NotAttempted);
        return false;
    }
    let binding = os.borrow_desktop();
    let completed = clock.now();
    shared.update(|details| {
        details.desktop_binding = step_result(binding);
        if let Err(reason) = binding {
            details.desktop = Timed::Completed {
                at: completed,
                result: Err(reason),
            };
        }
    });
    before_prepare(shared, clock) && binding.is_ok()
}

fn sample_desktop(
    shared: &Shared,
    clock: &impl Clock,
    os: &mut impl Platform,
    check: impl Fn() -> bool,
) -> Option<Result<bool, Reason>> {
    if !check() {
        return None;
    }
    shared.update(|details| details.desktop = Timed::InFlight);
    let at = clock.now();
    if !check() {
        shared.update(|details| {
            details.desktop = Timed::Completed {
                at,
                result: Err(Reason::Stale),
            };
        });
        return None;
    }
    let result = os.desktop().and_then(bool_value);
    let current = check() && (result != Ok(true) || shared.control.publish_desktop(at));
    shared.update(|details| {
        details.desktop = Timed::Completed {
            at,
            result: if current { result } else { Err(Reason::Stale) },
        };
    });
    current.then_some(result)
}

#[cfg(test)]
pub(crate) fn test_preparation_reads(
    shared: &Shared,
    clock: &impl Clock,
    os: &mut impl Platform,
    desktop: bool,
    query: impl FnOnce() -> Result<bool, Reason>,
) {
    if desktop {
        let _ = sample_desktop(shared, clock, os, || before_prepare(shared, clock));
    } else {
        let _ = read(shared, clock, |details| &mut details.elevated, query);
    }
}

fn require_desktop(shared: &Shared, result: Option<Result<bool, Reason>>) -> bool {
    let reason = match result {
        Some(Ok(true)) => return true,
        Some(Ok(false)) => StopReason::DesktopNotInput,
        _ => StopReason::DesktopUnavailable,
    };
    shared.control.stop(reason);
    false
}

fn setup(shared: &Shared, clock: &impl Clock, os: &mut impl Platform, action: Setup) -> bool {
    if !before_prepare(shared, clock) {
        return false;
    }
    shared.update(|details| *action.step(&mut details.registrations) = Step::InFlight);
    if !before_prepare(shared, clock) {
        shared.update(|details| *action.step(&mut details.registrations) = Step::NotAttempted);
        return false;
    }
    let result = os.setup(action);
    shared.update(|details| *action.step(&mut details.registrations) = step_result(result));
    if !before_prepare(shared, clock) {
        return false;
    }
    if result.is_err() {
        shared.control.stop(StopReason::SetupFailed);
        return false;
    }
    true
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum TestAcquire {
    Registration(Setup),
    Token,
    Desktop,
}

#[cfg(test)]
pub(crate) fn test_prepare_acquisition(
    shared: &Shared,
    clock: &impl Clock,
    os: &mut impl Platform,
    action: TestAcquire,
) -> bool {
    match action {
        TestAcquire::Registration(action) => setup(shared, clock, os, action),
        TestAcquire::Token => check_token(shared, clock, os),
        TestAcquire::Desktop => bind_desktop(shared, clock, os),
    }
}

fn pump_wait(shared: &Shared, os: &mut impl Platform, nanos: u64) -> PumpWait {
    let outcome = os.wait(nanos);
    match outcome {
        PumpWait::Cancel => shared.control.stop(StopReason::Cancelled),
        PumpWait::Failed => shared.control.stop(StopReason::PumpFailed),
        PumpWait::Input | PumpWait::Timeout => (),
    }
    outcome
}

// Exactly one bounded batch. Peek can deliver sent messages inside Windows.
fn drain(
    shared: &Shared,
    os: &mut impl Platform,
    poll: impl Fn() -> bool,
    dispatch: impl Fn() -> bool,
) -> bool {
    for _ in 0..MAX_BATCH {
        if !poll() {
            return false;
        }
        match os.pending() {
            Message::Empty => return true,
            Message::Quit => {
                shared.control.stop(StopReason::Quit);
                return false;
            }
            Message::Pending(message) => {
                if !dispatch() {
                    return false;
                }
                os.dispatch(message);
            }
        }
    }
    false
}

fn prepare_pump(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) -> bool {
    while before_prepare(shared, clock) {
        pump_wait(shared, os, 0);
        if drain(
            shared,
            os,
            || before_prepare(shared, clock),
            || before_prepare(shared, clock),
        ) {
            return before_prepare(shared, clock);
        }
    }
    false
}

fn prepare(shared: &Shared, clock: &impl Clock, os: &mut impl Platform, mode: Mode) -> bool {
    if !setup(shared, clock, os, Setup::Queue) {
        return false;
    }
    keyboard::warm();
    check_display(shared, clock, os);
    let token_ok = check_token(shared, clock, os);
    let session = bind_session(shared, clock, os);
    let session_ok = session.is_some_and(|id| check_session(shared, clock, os, id));
    let desktop = if bind_desktop(shared, clock, os) {
        sample_desktop(shared, clock, os, || before_prepare(shared, clock))
    } else {
        None
    };
    if !before_prepare(shared, clock) {
        return false;
    }
    if mode == Mode::Preflight {
        shared.control.stop(StopReason::PreflightComplete);
        return false;
    }
    if !token_ok {
        shared.control.stop(StopReason::TokenIneligible);
        return false;
    }
    let Some(session) = session.filter(|_| session_ok) else {
        shared.control.stop(StopReason::SessionIneligible);
        return false;
    };
    if !require_desktop(shared, desktop) {
        return false;
    }

    for action in [
        Setup::Module,
        Setup::WindowClass,
        Setup::Window,
        Setup::Wts,
        Setup::WinEvent,
    ] {
        if !setup(shared, clock, os, action) {
            return false;
        }
    }
    if !prepare_pump(shared, clock, os) {
        return false;
    }
    if !check_session(shared, clock, os, session) {
        shared.control.stop(StopReason::SessionIneligible);
        return false;
    }
    let desktop = sample_desktop(shared, clock, os, || before_prepare(shared, clock));
    if !require_desktop(shared, desktop)
        || !prepare_pump(shared, clock, os)
        || !setup(shared, clock, os, Setup::Keyboard)
        || !prepare_pump(shared, clock, os)
    {
        return false;
    }

    let now = clock.now();
    if !before_prepare(shared, clock) {
        return false;
    }
    if shared
        .control
        .desktop_age(now)
        .is_none_or(|age| age > SAMPLE)
    {
        shared.control.stop(StopReason::DesktopStale);
        return false;
    }
    if !shared.control.prepared() {
        return false;
    }
    shared.update(|details| details.prepared = Some(now));
    true
}

fn within_collection(shared: &Shared, clock: &impl Clock) -> bool {
    let current = within_collection_at(shared, clock.now());
    let live = shared.live(clock);
    current && live
}

fn within_collection_at(shared: &Shared, now: u64) -> bool {
    match shared.control.phase() {
        Phase::AwaitingOwner if now >= PREPARE => shared.control.stop(StopReason::PrepareDeadline),
        Phase::Collecting if now >= LEASE => shared.control.stop(StopReason::LeaseExpired),
        Phase::Collecting
            if shared
                .control
                .desktop_age(now)
                .is_none_or(|age| age > MAX_AGE) =>
        {
            shared.control.stop(StopReason::DesktopStale);
        }
        _ => (),
    }
    !shared.control.is_stopped()
}

pub(crate) fn poll_before_sample(shared: &Shared, clock: &impl Clock, next_sample: u64) -> bool {
    poll_with_interleaving(shared, clock, next_sample, || ())
}

fn poll_with_interleaving(
    shared: &Shared,
    clock: &impl Clock,
    next_sample: u64,
    before_phase: impl FnOnce(),
) -> bool {
    let now = clock.now();
    if !within_collection_at(shared, now) {
        let _ = shared.live(clock);
        return false;
    }
    before_phase();
    match shared.control.phase() {
        Phase::Collecting => now < next_sample,
        Phase::AwaitingOwner => true,
        Phase::Preparing => false,
        Phase::Stopped(_) => {
            let _ = shared.live(clock);
            false
        }
    }
}

#[cfg(test)]
pub(crate) fn test_interleaved_poll(
    shared: &Shared,
    clock: &impl Clock,
    next_sample: u64,
    before_phase: impl FnOnce(),
) -> bool {
    poll_with_interleaving(shared, clock, next_sample, before_phase)
}

pub(crate) fn collection_wait_budget(
    shared: &Shared,
    clock: &impl Clock,
    next_sample: u64,
) -> Option<u64> {
    let now = clock.now();
    if !within_collection_at(shared, now) {
        let _ = shared.live(clock);
        return None;
    }
    let deadline = match shared.control.phase() {
        Phase::Collecting => LEASE.min(next_sample),
        Phase::AwaitingOwner => PREPARE,
        Phase::Stopped(_) => {
            let _ = shared.live(clock);
            return None;
        }
        Phase::Preparing => return None,
    };
    let remaining = deadline.saturating_sub(now).min(SAMPLE);
    (remaining > 0).then_some(remaining)
}

fn pump(shared: &Shared, clock: &impl Clock, os: &mut impl Platform) {
    let now = clock.now();
    let mut next_sample = now
        .saturating_add(SAMPLE.saturating_sub(shared.control.desktop_age(now).unwrap_or(MAX_AGE)));
    while within_collection(shared, clock) {
        let now = clock.now();
        if shared.control.is_collecting() && now >= next_sample {
            let desktop = sample_desktop(shared, clock, os, || within_collection(shared, clock));
            if !require_desktop(shared, desktop) {
                break;
            }
            // A stalled sample does not schedule a burst of catch-up samples.
            next_sample = clock.now().saturating_add(SAMPLE);
        }
        if let Some(remaining) = collection_wait_budget(shared, clock, next_sample) {
            let outcome = pump_wait(shared, os, remaining);
            if outcome == PumpWait::Input {
                drain(
                    shared,
                    os,
                    || poll_before_sample(shared, clock, next_sample),
                    || within_collection(shared, clock),
                );
            }
        }
    }
}

pub(crate) fn worker(
    shared: &Shared,
    clock: &impl Clock,
    os: &mut impl Platform,
    mode: Mode,
    reply: impl FnOnce(PrepareReply) -> bool,
) {
    let prepared =
        guarded(Some(&shared.control), || prepare(shared, clock, os, mode)).unwrap_or(false);
    if prepared {
        if reply(PrepareReply::Ack) {
            guarded(Some(&shared.control), || pump(shared, clock, os));
        } else {
            shared.control.stop(StopReason::PrepareReplyLost);
        }
    } else {
        shared.observe_stop(clock.now());
        reply(PrepareReply::Finished);
    }
    shared.observe_stop(clock.now());

    if os.owns_token() {
        shared.update(|details| details.token_close = Step::InFlight);
        let closed = guarded(Some(&shared.control), || os.close_token())
            .unwrap_or(Err(Reason::RemovalFailed));
        shared.update(|details| details.token_close = step_result(closed));
    }

    // Stop has disabled decoding. H remains attached through cleanup and exit.
    for action in [
        Remove::Keyboard,
        Remove::WinEvent,
        Remove::Wts,
        Remove::Window,
        Remove::WindowClass,
    ] {
        if os.owns(action) {
            shared.update(|details| *action.step(&mut details.removals) = Step::InFlight);
            let result = guarded(Some(&shared.control), || os.remove(action))
                .unwrap_or(Err(Reason::RemovalFailed));
            shared.update(|details| *action.step(&mut details.removals) = step_result(result));
        }
    }
}

fn await_preparation(
    shared: &Shared,
    clock: &impl Clock,
    wait: &mut impl OwnerWait,
) -> Option<u64> {
    while before_prepare(shared, clock) {
        let now = clock.now();
        if now >= PREPARE {
            shared.control.stop(StopReason::PrepareDeadline);
            let _ = shared.live(clock);
            return None;
        }
        if !shared.live(clock) {
            return None;
        }
        let remaining = (PREPARE - now).min(SAMPLE);
        match wait.prepare(remaining) {
            PrepareReply::Timeout => (),
            PrepareReply::Finished => {
                shared.control.stop(StopReason::ThreadExitedEarly);
                return None;
            }
            PrepareReply::Disconnected => {
                shared.control.stop(StopReason::PrepareReplyLost);
                return None;
            }
            PrepareReply::Ack => {
                let now = clock.now();
                if now >= PREPARE {
                    shared.control.stop(StopReason::PrepareDeadline);
                } else if shared
                    .control
                    .desktop_age(now)
                    .is_none_or(|age| age > SAMPLE)
                {
                    shared.control.stop(StopReason::DesktopStale);
                }
                return shared.control.accept().then_some(now);
            }
        }
    }
    None
}

#[cfg(test)]
pub(crate) fn test_await_preparation(
    shared: &Shared,
    clock: &impl Clock,
    wait: &mut impl OwnerWait,
) -> Option<u64> {
    await_preparation(shared, clock, wait)
}

fn collect_owner(shared: &Shared, clock: &impl Clock, wait: &mut impl OwnerWait) -> ThreadWait {
    loop {
        let now = clock.now();
        if now >= LEASE {
            shared.control.stop(StopReason::LeaseExpired);
        } else if shared
            .control
            .desktop_age(now)
            .is_none_or(|age| age > MAX_AGE)
        {
            shared.control.stop(StopReason::DesktopStale);
        }
        if shared.control.stopped().is_some() {
            return ThreadWait::Timeout;
        }
        match wait.thread(LEASE.saturating_sub(now).min(SAMPLE)) {
            ThreadWait::Timeout => (),
            ThreadWait::Failed => {
                shared.control.stop(StopReason::ThreadWaitFailed);
                return ThreadWait::Failed;
            }
            ThreadWait::Signaled => {
                shared.control.stop(StopReason::ThreadExitedEarly);
                return ThreadWait::Signaled;
            }
        }
    }
}

fn await_exit(shared: &Shared, clock: &impl Clock, wait: &mut impl OwnerWait) -> ThreadExit {
    loop {
        let now = clock.now();
        let deadline = shared.stop_time().unwrap_or(now).saturating_add(TEARDOWN);
        if now >= deadline {
            return ThreadExit::Deadline;
        }
        match wait.thread(deadline.saturating_sub(now).min(SAMPLE)) {
            ThreadWait::Failed => return ThreadExit::WaitFailed,
            ThreadWait::Timeout => (),
            ThreadWait::Signaled => {
                let deadline = shared.stop_time().unwrap_or(now).saturating_add(TEARDOWN);
                if clock.now() >= deadline {
                    return ThreadExit::Deadline;
                }
                return wait.join_signaled();
            }
        }
    }
}

pub(crate) fn owner(
    shared: &Shared,
    clock: &impl Clock,
    wait: &mut impl OwnerWait,
    mode: Mode,
) -> Report {
    let collecting = await_preparation(shared, clock, wait);
    let thread_wait = if collecting.is_some() {
        collect_owner(shared, clock, wait)
    } else {
        ThreadWait::Timeout
    };
    let now = clock.now();
    shared.observe_stop(now);
    let exit_deadline = shared.stop_time().unwrap_or(now).saturating_add(TEARDOWN);
    let (thread_exit, cancel) = match thread_wait {
        ThreadWait::Signaled if now < exit_deadline => (wait.join_signaled(), Step::NotAttempted),
        ThreadWait::Signaled => (ThreadExit::Deadline, Step::NotAttempted),
        ThreadWait::Failed => (ThreadExit::WaitFailed, step_result(wait.signal_cancel())),
        ThreadWait::Timeout => {
            let cancel = step_result(wait.signal_cancel());
            (await_exit(shared, clock, wait), cancel)
        }
    };
    report(shared, clock.now(), mode, collecting, thread_exit, cancel)
}

fn report(
    shared: &Shared,
    now: u64,
    mode: Mode,
    collecting: Option<u64>,
    thread_exit: ThreadExit,
    cancel_signal: Step,
) -> Report {
    let stop = shared
        .control
        .stopped()
        .unwrap_or(StopReason::ThreadExitedEarly);
    let mut report = Report::empty(mode, stop);
    report.elapsed_ms = now / MS;
    report.stop_observed_ms = shared.stop_time().map(|at| at / MS);
    report.collecting_ms = collecting.map(|at| at / MS);
    report.thread_exit = thread_exit;
    report.cancel_signal = cancel_signal;
    report.counters = shared.tallies.snapshot();
    report.counter_status = match thread_exit {
        ThreadExit::Exited if collecting.is_none() => CounterStatus::NotCollected,
        ThreadExit::Exited => CounterStatus::Final,
        _ => CounterStatus::Partial,
    };
    report.teardown = TeardownOutcome::TeardownIncomplete;
    // A descheduled H can hold even a short control-plane lock. Reporting must
    // not wait for it after the exit deadline.
    let Ok(snapshot) = shared.details.try_lock() else {
        report.display_paths = unavailable();
        report.elevated = unavailable();
        report.ui_access = unavailable();
        report.session = unavailable();
        report.session_state = unavailable();
        report.session_protocol = unavailable();
        report.desktop_input = unavailable();
        return report;
    };
    let details = *snapshot;
    drop(snapshot);
    report.display_invalidated = shared.display_invalid.load(Ordering::Acquire);
    let invalidated = (report.display_invalidated && details.display.value().is_some())
        .then_some(Reason::Invalidated);
    report.display_paths = details.display.report(now, invalidated);
    report.elevated = details.elevated.report(now, None);
    report.ui_access = details.ui_access.report(now, None);
    report.token_open = details.token_open;
    report.token_close = details.token_close;
    report.session = details.session.report(now, None);
    let session_invalid = (stop == StopReason::SessionChanged).then_some(Reason::Invalidated);
    report.session_state = details.session_state.report(now, session_invalid);
    report.session_protocol = details.session_protocol.report(now, session_invalid);
    report.desktop_binding = details.desktop_binding;
    let stale = stop == StopReason::DesktopStale
        || (details.desktop.value() == Some(true)
            && shared
                .control
                .desktop_age(now)
                .is_some_and(|age| age > MAX_AGE));
    let desktop_invalid = if stale {
        Some(Reason::Stale)
    } else {
        matches!(stop, StopReason::DesktopSwitch | StopReason::SessionChanged)
            .then_some(Reason::Invalidated)
    };
    report.desktop_input = details.desktop.report(now, desktop_invalid);
    report.registrations = details.registrations;
    report.removals = details.removals;
    report.prepared_ms = details.prepared.map(|at| at / MS);
    if thread_exit == ThreadExit::Exited
        && !details.removals.uncertain()
        && !details.token_close.uncertain()
    {
        report.teardown = TeardownOutcome::Complete;
    }
    report
}

fn unavailable<T>() -> Reading<T> {
    Reading::Unknown {
        reason: Reason::SnapshotUnavailable,
        age_ms: None,
    }
}

// The window translated these standard WM_WTSSESSION_CHANGE fields directly.
// The session ID remains private and is compared only with the bound ID.
pub(crate) fn session_notice(shared: &Shared, bound: Option<u32>, session: isize, event: usize) {
    if bound.is_some()
        && u32::try_from(session.cast_unsigned()).ok() == bound
        && matches!(event, 1..=9 | 0xF)
    {
        shared.control.stop(StopReason::SessionChanged);
    }
}
