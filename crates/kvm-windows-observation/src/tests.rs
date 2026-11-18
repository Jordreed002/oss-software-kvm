use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;

use kvm_keyboard_route::{LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP};

use crate::keyboard::{self, Arguments, Input, Keyboard};
use crate::lifecycle::{
    self, Clock, Control, DisplayCounts, DisplayResult, Message, OwnerWait, Platform, PrepareReply,
    PumpWait, Remove, Scalar, SessionProperty, Setup, Shared, ThreadWait, TokenProperty, LEASE, MS,
    PREPARE, SAMPLE, TEARDOWN,
};
use crate::{
    CounterStatus, Counters, HookHealth, Mode, Reading, Reason, Report, Step, StopReason,
    TeardownOutcome, ThreadExit,
};

const SESSION: u32 = 410_000_321;
const GOOD: DisplayCounts = DisplayCounts { paths: 2, modes: 4 };
const SETUPS: [Setup; 7] = [
    Setup::Queue,
    Setup::Module,
    Setup::WindowClass,
    Setup::Window,
    Setup::Wts,
    Setup::WinEvent,
    Setup::Keyboard,
];
const REMOVALS: [Remove; 5] = [
    Remove::Keyboard,
    Remove::WinEvent,
    Remove::Wts,
    Remove::Window,
    Remove::WindowClass,
];

#[derive(Default)]
struct FakeClock(Cell<u64>);

impl FakeClock {
    fn advance(&self, nanos: u64) {
        self.0.set(self.now() + nanos);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Sizes,
    Query(DisplayCounts),
    OpenToken,
    Token(TokenProperty),
    CloseToken,
    BindSession,
    Session(SessionProperty),
    BorrowDesktop,
    Desktop,
    Setup(Setup),
    Dispatch,
    Wait(u64),
    Remove(Remove),
}

#[derive(Clone, Copy)]
enum Notice {
    EmptyWake,
    Display,
    DesktopSwitch,
    Wts(isize, usize),
    Close,
}

type FakeScalar = Result<(u32, u32), Reason>;

fn scalar(pair: FakeScalar) -> Result<Scalar, Reason> {
    pair.map(|(value, bytes)| Scalar { value, bytes })
}

struct FakePlatform<'a> {
    shared: &'a Shared,
    clock: &'a FakeClock,
    log: Vec<Action>,
    sizes: VecDeque<DisplayResult>,
    query: VecDeque<DisplayResult>,
    opened: Result<(), Reason>,
    token_owned: bool,
    token_closed: Result<(), Reason>,
    elevated: FakeScalar,
    ui_access: FakeScalar,
    binding: Result<u32, Reason>,
    session_state: VecDeque<FakeScalar>,
    session_protocol: FakeScalar,
    desktop_binding: Result<(), Reason>,
    desktops: VecDeque<FakeScalar>,
    on_desktop: Option<Box<dyn FnMut(usize) + 'a>>,
    desktop_calls: usize,
    acquired: Vec<Setup>,
    setup_failure: Option<Setup>,
    remove_failure: Option<(Remove, Reason)>,
    during_setup: Option<Box<dyn FnMut(Setup) + 'a>>,
    messages: VecDeque<Message<Notice>>,
    busy: bool,
    runtime_waits: VecDeque<PumpWait>,
    dispatch_per_batch: usize,
    max_batch: usize,
}

impl<'a> FakePlatform<'a> {
    fn new(shared: &'a Shared, clock: &'a FakeClock) -> Self {
        Self {
            shared,
            clock,
            log: Vec::new(),
            sizes: VecDeque::new(),
            query: VecDeque::new(),
            opened: Ok(()),
            token_owned: false,
            token_closed: Ok(()),
            elevated: Ok((0, 4)),
            ui_access: Ok((0, 4)),
            binding: Ok(SESSION),
            session_state: VecDeque::new(),
            session_protocol: Ok((0, 2)),
            desktop_binding: Ok(()),
            desktops: VecDeque::new(),
            on_desktop: None,
            desktop_calls: 0,
            acquired: Vec::new(),
            setup_failure: None,
            remove_failure: None,
            during_setup: None,
            messages: VecDeque::new(),
            busy: false,
            runtime_waits: VecDeque::new(),
            dispatch_per_batch: 0,
            max_batch: 0,
        }
    }

    fn run(&mut self, mode: Mode) -> PrepareReply {
        let mut result = None;
        let shared = self.shared;
        lifecycle::worker(shared, self.clock, self, mode, |reply| {
            if reply == PrepareReply::Ack {
                shared.control.accept();
            }
            result = Some(reply);
            true
        });
        result.expect("one reply")
    }

    fn removals(&self) -> Vec<Remove> {
        self.log
            .iter()
            .filter_map(|action| match action {
                Action::Remove(action) => Some(*action),
                _ => None,
            })
            .collect()
    }
}

fn acquisition(step: Remove) -> Setup {
    match step {
        Remove::Keyboard => Setup::Keyboard,
        Remove::WinEvent => Setup::WinEvent,
        Remove::Wts => Setup::Wts,
        Remove::Window => Setup::Window,
        Remove::WindowClass => Setup::WindowClass,
    }
}

impl Platform for FakePlatform<'_> {
    type Pending = Notice;

    fn display_sizes(&mut self) -> DisplayResult {
        self.log.push(Action::Sizes);
        self.sizes
            .pop_front()
            .unwrap_or(DisplayResult::Counts(GOOD))
    }

    fn display_query(&mut self, capacity: DisplayCounts) -> DisplayResult {
        self.log.push(Action::Query(capacity));
        self.query
            .pop_front()
            .unwrap_or(DisplayResult::Counts(capacity))
    }

    fn open_token(&mut self) -> Result<(), Reason> {
        self.log.push(Action::OpenToken);
        self.token_owned = self.opened.is_ok();
        self.opened
    }

    fn token(&mut self, property: TokenProperty) -> Result<Scalar, Reason> {
        assert!(self.token_owned);
        self.log.push(Action::Token(property));
        scalar(match property {
            TokenProperty::Elevated => self.elevated,
            TokenProperty::UiAccess => self.ui_access,
        })
    }

    fn owns_token(&self) -> bool {
        self.token_owned
    }

    fn close_token(&mut self) -> Result<(), Reason> {
        assert!(self.token_owned);
        self.token_owned = false;
        self.log.push(Action::CloseToken);
        self.token_closed
    }

    fn bind_session(&mut self) -> Result<u32, Reason> {
        self.log.push(Action::BindSession);
        self.binding
    }

    fn session(&mut self, id: u32, property: SessionProperty) -> Result<Scalar, Reason> {
        assert_eq!(Ok(id), self.binding);
        self.log.push(Action::Session(property));
        scalar(match property {
            SessionProperty::ConnectState => self.session_state.pop_front().unwrap_or(Ok((0, 4))),
            SessionProperty::Protocol => self.session_protocol,
        })
    }

    fn borrow_desktop(&mut self) -> Result<(), Reason> {
        self.log.push(Action::BorrowDesktop);
        self.desktop_binding
    }

    fn desktop(&mut self) -> Result<Scalar, Reason> {
        self.log.push(Action::Desktop);
        self.desktop_calls += 1;
        if let Some(action) = &mut self.on_desktop {
            action(self.desktop_calls);
        }
        scalar(self.desktops.pop_front().unwrap_or(Ok((1, 4))))
    }

    fn setup(&mut self, step: Setup) -> Result<(), Reason> {
        self.log.push(Action::Setup(step));
        if let Some(action) = &mut self.during_setup {
            action(step);
        }
        if self.setup_failure == Some(step) {
            return Err(Reason::RegistrationFailed);
        }
        self.acquired.push(step);
        Ok(())
    }

    fn pending(&mut self) -> Message<Notice> {
        self.messages.pop_front().unwrap_or_else(|| {
            if self.busy && self.shared.control.is_collecting() {
                Message::Pending(Notice::EmptyWake)
            } else {
                Message::Empty
            }
        })
    }

    fn dispatch(&mut self, notice: Notice) {
        self.log.push(Action::Dispatch);
        self.dispatch_per_batch += 1;
        self.max_batch = self.max_batch.max(self.dispatch_per_batch);
        self.clock.advance(MS);
        match notice {
            Notice::EmptyWake => (),
            Notice::Display => self.shared.display_changed(),
            Notice::DesktopSwitch => self.shared.control.stop(StopReason::DesktopSwitch),
            Notice::Wts(session, event) => {
                lifecycle::session_notice(self.shared, self.binding.ok(), session, event);
            }
            Notice::Close => self.shared.control.stop(StopReason::WindowClose),
        }
    }

    fn wait(&mut self, nanos: u64) -> PumpWait {
        self.log.push(Action::Wait(nanos));
        self.dispatch_per_batch = 0;
        assert!(nanos <= SAMPLE);
        if self.shared.control.is_collecting() {
            let outcome = self.runtime_waits.pop_front().unwrap_or(if self.busy {
                PumpWait::Input
            } else {
                PumpWait::Timeout
            });
            if outcome == PumpWait::Timeout || !self.busy {
                self.clock.advance(nanos);
            }
            outcome
        } else {
            self.clock.advance(nanos);
            PumpWait::Timeout
        }
    }

    fn owns(&self, step: Remove) -> bool {
        self.acquired.contains(&acquisition(step))
    }

    fn remove(&mut self, step: Remove) -> Result<(), Reason> {
        assert!(
            self.shared.control.stopped().is_some(),
            "disable before removal"
        );
        assert!(self.owns(step));
        self.log.push(Action::Remove(step));
        self.acquired.retain(|action| *action != acquisition(step));
        self.remove_failure
            .filter(|(failed, _)| *failed == step)
            .map_or(Ok(()), |(_, reason)| Err(reason))
    }
}

struct FakeOwner<'a> {
    clock: &'a FakeClock,
    on_prepare: Box<dyn FnMut(u64) -> PrepareReply + 'a>,
    on_wait: Box<dyn FnMut(u64) -> ThreadWait + 'a>,
    cancel: Result<(), Reason>,
    signaled: bool,
    signals: usize,
    joins: usize,
}

impl<'a> FakeOwner<'a> {
    fn exited(clock: &'a FakeClock) -> Self {
        Self {
            clock,
            on_prepare: Box::new(|_| PrepareReply::Finished),
            on_wait: Box::new(|_| ThreadWait::Signaled),
            cancel: Ok(()),
            signaled: false,
            signals: 0,
            joins: 0,
        }
    }
}

impl OwnerWait for FakeOwner<'_> {
    fn prepare(&mut self, nanos: u64) -> PrepareReply {
        assert!(nanos <= SAMPLE);
        let outcome = (self.on_prepare)(nanos);
        if outcome == PrepareReply::Timeout {
            self.clock.advance(nanos);
        }
        outcome
    }

    fn signal_cancel(&mut self) -> Result<(), Reason> {
        self.signals += 1;
        self.cancel
    }

    fn thread(&mut self, nanos: u64) -> ThreadWait {
        assert!(nanos <= SAMPLE);
        let outcome = (self.on_wait)(nanos);
        self.signaled = outcome == ThreadWait::Signaled;
        if outcome == ThreadWait::Timeout {
            self.clock.advance(nanos);
        }
        outcome
    }

    fn join_signaled(&mut self) -> ThreadExit {
        assert!(self.signaled);
        self.joins += 1;
        ThreadExit::Exited
    }
}

fn finished(shared: &Shared, clock: &FakeClock, mode: Mode) -> Report {
    let mut wait = FakeOwner::exited(clock);
    let report = lifecycle::owner(shared, clock, &mut wait, mode);
    assert_eq!(wait.joins, 1);
    report
}

fn owner_ready<'a>(shared: &Shared, clock: &'a FakeClock) -> FakeOwner<'a> {
    assert!(shared.control.publish_desktop(clock.now()));
    assert!(shared.control.prepared());
    let mut wait = FakeOwner::exited(clock);
    wait.on_prepare = Box::new(|_| PrepareReply::Ack);
    wait
}

fn args() -> Arguments {
    Arguments {
        code: 0,
        message: 0x100,
        address: 410_000_004,
    }
}

fn key(scan: u32, flags: u32) -> Input {
    Input { scan, flags, vk: 0 }
}

fn send(keyboard: &Keyboard, shared: &Shared, input: Input) {
    assert_eq!(
        keyboard::dispatch(
            Some((keyboard, &shared.control, &shared.tallies)),
            args(),
            4,
            |_| input,
            |_| 57,
        ),
        57,
    );
}

fn collecting(shared: &Shared) -> Keyboard {
    assert!(shared.control.prepared());
    assert!(shared.control.accept());
    Keyboard::default()
}

#[test]
fn modes_are_exact_and_attempt_is_one_shot() {
    let parse = |args: &[&str]| Mode::parse(args.iter());
    assert_eq!(parse(&["--preflight"]), Some(Mode::Preflight));
    assert_eq!(parse(&["--observe"]), Some(Mode::Observe));
    for bad in [
        &[][..],
        &["--unknown"],
        &["--observe", "--preflight"],
        &["--OBSERVE"],
    ] {
        assert_eq!(parse(bad), None);
    }
    let attempted = AtomicBool::new(false);
    assert!(lifecycle::claim(&attempted));
    assert!(!lifecycle::claim(&attempted));
    assert_eq!(
        Report::unsupported(Mode::Observe).stop,
        StopReason::Unsupported
    );
}

#[test]
fn preflight_reads_only_and_keeps_display_failure_independent() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    assert_eq!(platform.run(Mode::Preflight), PrepareReply::Finished);
    let report = finished(&shared, &clock, Mode::Preflight);
    assert!(report.exit_success());
    assert_eq!(
        report.display_paths,
        Reading::Sample {
            value: 2,
            age_ms: 0
        }
    );
    assert_eq!(report.hook_health, HookHealth::Unknown);
    assert_eq!(platform.acquired, [Setup::Queue]);
    assert_eq!(platform.removals(), Vec::<Remove>::new());
    assert_eq!(
        platform
            .log
            .iter()
            .filter(|step| **step == Action::BorrowDesktop)
            .count(),
        1
    );
    assert!(platform.log.contains(&Action::CloseToken));

    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    platform
        .sizes
        .push_back(DisplayResult::Failed(Reason::AccessDenied));
    platform.runtime_waits.push_back(PumpWait::Failed);
    assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
    let report = finished(&shared, &clock, Mode::Observe);
    assert_eq!(
        report.display_paths,
        Reading::Unknown {
            reason: Reason::AccessDenied,
            age_ms: Some(250)
        }
    );
    assert_eq!(report.registrations.keyboard, Step::Succeeded);
    assert_eq!(report.stop, StopReason::PumpFailed);
    assert_eq!(platform.removals(), REMOVALS);
}

#[test]
fn display_caps_counts_retry_and_invalidation_are_distinct() {
    let changed = DisplayCounts {
        paths: 8,
        modes: 11,
    };
    let no_paths = DisplayCounts { paths: 0, modes: 0 };
    let cases = [
        (vec![DisplayResult::Counts(no_paths)], vec![], Ok(0), 1),
        (
            vec![DisplayResult::Counts(DisplayCounts {
                paths: 65,
                modes: 0,
            })],
            vec![],
            Err(Reason::OverCapacity),
            0,
        ),
        (
            vec![DisplayResult::Counts(DisplayCounts {
                paths: 0,
                modes: 257,
            })],
            vec![],
            Err(Reason::OverCapacity),
            0,
        ),
        (
            vec![],
            vec![DisplayResult::Counts(changed)],
            Err(Reason::Malformed),
            1,
        ),
        (
            vec![DisplayResult::Counts(GOOD), DisplayResult::Counts(changed)],
            vec![DisplayResult::Resize, DisplayResult::Counts(GOOD)],
            Ok(2),
            2,
        ),
        (
            vec![],
            vec![DisplayResult::Resize, DisplayResult::Resize],
            Err(Reason::Unstable),
            2,
        ),
        (
            vec![],
            vec![DisplayResult::Failed(Reason::Unsupported)],
            Err(Reason::Unsupported),
            1,
        ),
    ];
    for (sizes, query, expected, queries) in cases {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.sizes = sizes.into();
        platform.query = query.into();
        platform.run(Mode::Preflight);
        let report = finished(&shared, &clock, Mode::Preflight);
        assert_eq!(
            report.display_paths,
            expected.map_or_else(
                |reason| Reading::Unknown {
                    reason,
                    age_ms: Some(0)
                },
                |value| Reading::Sample { value, age_ms: 0 },
            )
        );
        assert_eq!(
            platform
                .log
                .iter()
                .filter(|step| matches!(step, Action::Query(_)))
                .count(),
            queries
        );
    }

    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    platform.messages = [
        Message::Pending(Notice::Display),
        Message::Pending(Notice::Close),
    ]
    .into();
    platform.run(Mode::Observe);
    let report = finished(&shared, &clock, Mode::Observe);
    assert!(report.display_invalidated);
    assert_eq!(
        report.display_paths,
        Reading::Unknown {
            reason: Reason::Invalidated,
            age_ms: Some(2)
        }
    );
    assert_eq!(report.stop, StopReason::WindowClose);
    assert!(!platform.acquired.contains(&Setup::Keyboard));
}

#[test]
fn token_session_desktop_refuse_unknown_ineligible_and_bad_shapes() {
    type Case = (fn(&mut FakePlatform<'_>), StopReason);
    let cases: &[Case] = &[
        (
            |os| os.opened = Err(Reason::AccessDenied),
            StopReason::TokenIneligible,
        ),
        (|os| os.elevated = Ok((1, 4)), StopReason::TokenIneligible),
        (|os| os.elevated = Ok((0, 8)), StopReason::TokenIneligible),
        (|os| os.ui_access = Ok((1, 4)), StopReason::TokenIneligible),
        (
            |os| os.ui_access = Err(Reason::QueryFailed),
            StopReason::TokenIneligible,
        ),
        (
            |os| os.token_closed = Err(Reason::RemovalFailed),
            StopReason::TokenIneligible,
        ),
        (|os| os.binding = Ok(0), StopReason::SessionIneligible),
        (
            |os| os.binding = Err(Reason::QueryFailed),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_protocol = Ok((2, 2)),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_protocol = Ok((0, 4)),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_protocol = Ok((41, 2)),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_state.push_back(Ok((4, 4))),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_state.push_back(Ok((41, 4))),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.session_state.push_back(Err(Reason::AccessDenied)),
            StopReason::SessionIneligible,
        ),
        (
            |os| os.desktop_binding = Err(Reason::AccessDenied),
            StopReason::DesktopUnavailable,
        ),
        (
            |os| os.desktops.push_back(Err(Reason::AccessDenied)),
            StopReason::DesktopUnavailable,
        ),
        (
            |os| os.desktops.push_back(Ok((1, 8))),
            StopReason::DesktopUnavailable,
        ),
        (
            |os| os.desktops.push_back(Ok((0, 4))),
            StopReason::DesktopNotInput,
        ),
    ];
    for (script, expected) in cases {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        script(&mut platform);
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Finished);
        let report = finished(&shared, &clock, Mode::Observe);
        assert_eq!(report.stop, *expected);
        assert_eq!(platform.acquired, [Setup::Queue]);
        assert!(!platform.token_owned);
        assert_eq!(
            platform.log.contains(&Action::CloseToken),
            platform.opened.is_ok()
        );
        assert_eq!(platform.removals(), Vec::<Remove>::new());
    }
}

#[test]
fn setup_and_close_failures_are_recorded_with_reverse_rollback() {
    for fail in SETUPS {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.setup_failure = Some(fail);
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Finished);
        let report = finished(&shared, &clock, Mode::Observe);
        assert_eq!(report.stop, StopReason::SetupFailed);
        assert_eq!(report.teardown, TeardownOutcome::Complete);
        let expected = REMOVALS
            .into_iter()
            .filter(|step| {
                SETUPS
                    .iter()
                    .take_while(|action| **action != fail)
                    .any(|action| *action == acquisition(*step))
            })
            .collect::<Vec<_>>();
        assert_eq!(platform.removals(), expected);
        assert!(report.to_string().contains("=RegistrationFailed"));
        assert!(!shared.control.prepared());
        assert!(!shared.control.accept());
    }
    for (fail, reason) in REMOVALS
        .map(|step| (step, Reason::RemovalFailed))
        .into_iter()
        .chain([(Remove::Keyboard, Reason::HookHandleInvalid)])
    {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.remove_failure = Some((fail, reason));
        platform.runtime_waits.push_back(PumpWait::Cancel);
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
        let report = finished(&shared, &clock, Mode::Observe);
        assert_eq!(report.stop, StopReason::Cancelled);
        assert_eq!(report.thread_exit, ThreadExit::Exited);
        assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
        assert!(report.to_string().contains(&format!("={reason:?}")));
        assert!(!report.exit_success());
        assert_eq!(platform.removals(), REMOVALS);
    }
}

#[test]
fn pending_loss_and_rechecks_prevent_keyboard_installation() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    let id = isize::try_from(SESSION).unwrap();
    platform.messages = [
        Message::Pending(Notice::Wts(-1, 7)),
        Message::Pending(Notice::Wts(id + 1, 7)),
        Message::Pending(Notice::Wts(id, 8)),
        Message::Pending(Notice::DesktopSwitch),
    ]
    .into();
    platform.run(Mode::Observe);
    assert_eq!(shared.control.stopped(), Some(StopReason::SessionChanged));
    assert_eq!(
        platform
            .log
            .iter()
            .filter(|op| **op == Action::Dispatch)
            .count(),
        3
    );
    assert_eq!(platform.removals(), REMOVALS[1..]);

    for changed in [StopReason::SessionIneligible, StopReason::DesktopNotInput] {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        if changed == StopReason::SessionIneligible {
            platform.session_state = [Ok((0, 4)), Ok((4, 4))].into();
        } else {
            platform.desktops = [Ok((1, 4)), Ok((0, 4))].into();
        }
        platform.run(Mode::Observe);
        assert_eq!(shared.control.stopped(), Some(changed));
        assert!(!platform.acquired.contains(&Setup::Keyboard));
        assert_eq!(platform.removals(), REMOVALS[1..]);
    }
}

#[test]
fn all_matched_wts_notices_latch_and_wrong_session_or_kind_is_ignored() {
    let id = isize::try_from(SESSION).unwrap();
    for notice in (1..=9).chain([0xF]) {
        let shared = Shared::default();
        let _keyboard = collecting(&shared);
        lifecycle::session_notice(&shared, None, id, notice);
        lifecycle::session_notice(&shared, Some(SESSION), id + 1, notice);
        lifecycle::session_notice(&shared, Some(SESSION), id, 999);
        assert_eq!(shared.control.stopped(), None);
        lifecycle::session_notice(&shared, Some(SESSION), id, notice);
        lifecycle::session_notice(&shared, Some(SESSION), id, notice);
        shared.control.stop(StopReason::DesktopSwitch);
        assert_eq!(shared.control.stopped(), Some(StopReason::SessionChanged));
    }
}

#[test]
fn pump_caps_batches_preserves_first_loss_and_times_out_without_callbacks() {
    for busy in [false, true] {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.busy = busy;
        platform.runtime_waits = [PumpWait::Input, PumpWait::Input, PumpWait::Timeout].into();
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
        assert_eq!(clock.now(), LEASE);
        let report = finished(&shared, &clock, Mode::Observe);
        assert_eq!(report.counters, Counters::default());
        assert_eq!(report.stop, StopReason::LeaseExpired);
        assert_eq!(report.hook_health, HookHealth::Unknown);
        assert_eq!(report.stop_observed_ms, Some(LEASE / MS));
        assert!(platform.max_batch <= 32);
        if busy {
            assert_eq!(platform.max_batch, 32);
        }
        assert!((2..=122).contains(&platform.desktop_calls));
        assert_eq!(platform.removals(), REMOVALS);
    }

    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    platform.messages.push_back(Message::Quit);
    platform.run(Mode::Observe);
    assert_eq!(shared.control.stopped(), Some(StopReason::Quit));
}

#[test]
fn collection_ends_on_any_failed_or_false_desktop_sample() {
    for (failed, stop) in [
        (Ok((0, 4)), StopReason::DesktopNotInput),
        (Ok((1, 1)), StopReason::DesktopUnavailable),
        (Err(Reason::AccessDenied), StopReason::DesktopUnavailable),
    ] {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.desktops = [Ok((1, 4)), Ok((1, 4)), failed].into();
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
        assert_eq!(shared.control.stopped(), Some(stop));
        assert_eq!(platform.desktop_calls, 3);
        assert_eq!(platform.removals(), REMOVALS);
    }
}

#[test]
fn owner_uses_bounded_waits_and_incomplete_parked_thread_stays_incomplete() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut wait = owner_ready(&shared, &clock);
    wait.cancel = Err(Reason::AccessDenied);
    wait.on_wait = Box::new(|_| ThreadWait::Timeout);
    let report = lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe);
    assert_eq!(report.collecting_ms, Some(0));
    assert_eq!(report.stop, StopReason::DesktopStale);
    assert_eq!(report.stop_observed_ms, Some(750));
    assert_eq!(report.elapsed_ms, (3 * SAMPLE + TEARDOWN) / MS);
    assert_eq!(report.cancel_signal, Step::Failed(Reason::AccessDenied));
    assert_eq!(report.thread_exit, ThreadExit::Deadline);
    assert_eq!(report.counter_status, CounterStatus::Partial);
    assert_eq!(report.hook_health, HookHealth::Unknown);
    assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
    assert_eq!((wait.signals, wait.joins), (1, 0));
    assert!(!shared.control.publish_desktop(clock.now()));
    assert!(!shared.control.accept());
}

#[test]
fn owner_checks_absolute_deadlines_late_ack_and_freshness() {
    for (delay, expect) in [
        (PREPARE, StopReason::PrepareDeadline),
        (SAMPLE + 1, StopReason::DesktopStale),
        (SAMPLE, StopReason::ThreadWaitFailed),
    ] {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let mut wait = owner_ready(&shared, &clock);
        wait.on_prepare = Box::new(|_| {
            clock.advance(delay);
            PrepareReply::Ack
        });
        wait.on_wait = Box::new(|_| ThreadWait::Failed);
        let report = lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe);
        assert_eq!(report.stop, expect);
        assert_eq!(report.collecting_ms.is_some(), delay == SAMPLE);
        assert_eq!(report.thread_exit, ThreadExit::WaitFailed);
        assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
        assert_eq!((wait.signals, wait.joins), (1, 0));
    }

    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut wait = owner_ready(&shared, &clock);
    wait.on_wait = Box::new(|_| {
        if shared.control.stopped().is_some() {
            ThreadWait::Signaled
        } else {
            clock.advance(LEASE);
            ThreadWait::Timeout
        }
    });
    let report = lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe);
    assert_eq!(report.stop, StopReason::LeaseExpired);
    assert_eq!(report.thread_exit, ThreadExit::Exited);
    assert!(report.exit_success());
}

#[test]
fn registration_finishing_after_timeout_rolls_back_without_upgrading_report() {
    for delayed in SETUPS {
        let clock = FakeClock::default();
        let shared = Shared::default();
        let result = RefCell::new(None);
        let mut platform = FakePlatform::new(&shared, &clock);
        platform.during_setup = Some(Box::new(|action| {
            if action == delayed {
                let mut wait = FakeOwner::exited(&clock);
                wait.on_prepare = Box::new(|_| PrepareReply::Timeout);
                wait.on_wait = Box::new(|_| ThreadWait::Timeout);
                *result.borrow_mut() =
                    Some(lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe));
                assert_eq!(wait.joins, 0);
            }
        }));
        assert_eq!(platform.run(Mode::Observe), PrepareReply::Finished);
        let report = result
            .borrow()
            .expect("owner completed during registration");
        assert_eq!(report.stop, StopReason::PrepareDeadline);
        assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
        assert_eq!(report.elapsed_ms, (PREPARE + TEARDOWN) / MS);
        assert_eq!(report.counter_status, CounterStatus::Partial);
        assert!(report.to_string().contains("=InFlight"));
        assert!(!shared.control.accept());
        let prefix = SETUPS
            .iter()
            .take_while(|action| **action != delayed)
            .copied()
            .chain([delayed])
            .collect::<Vec<_>>();
        assert_eq!(
            platform.removals(),
            REMOVALS
                .into_iter()
                .filter(|action| { prefix.contains(&acquisition(*action)) })
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn late_positive_desktop_query_leaves_the_partial_read_unknown() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let result = RefCell::new(None);
    let mut platform = FakePlatform::new(&shared, &clock);
    platform.on_desktop = Some(Box::new(|count| {
        if count == 3 {
            shared.control.stop(StopReason::DesktopStale);
            let mut wait = FakeOwner::exited(&clock);
            wait.on_wait = Box::new(|_| ThreadWait::Timeout);
            *result.borrow_mut() =
                Some(lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe));
        }
    }));
    assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
    let report = result.borrow().expect("partial report");
    assert_eq!(
        report.desktop_input,
        Reading::Unknown {
            reason: Reason::Stale,
            age_ms: None
        }
    );
    assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
    assert_eq!(platform.removals(), REMOVALS);
    let mut late_exit = FakeOwner::exited(&clock);
    let completed = lifecycle::owner(&shared, &clock, &mut late_exit, Mode::Observe);
    assert_eq!(completed.teardown, TeardownOutcome::TeardownIncomplete);
    assert_eq!(late_exit.joins, 0);
    assert!(matches!(
        completed.desktop_input,
        Reading::Unknown {
            reason: Reason::Stale,
            ..
        }
    ));
}

#[test]
fn worker_detects_freshness_lapse_without_owner_running() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    platform.on_desktop = Some(Box::new(|count| {
        if count == 3 {
            clock.advance(400 * MS);
        }
    }));
    assert_eq!(platform.run(Mode::Observe), PrepareReply::Ack);
    assert_eq!(shared.control.stopped(), Some(StopReason::DesktopStale));
    assert_eq!(clock.now(), 650 * MS);
    assert_eq!(platform.desktop_calls, 3);
    assert!(!shared.control.is_collecting());
    let report = finished(&shared, &clock, Mode::Observe);
    assert!(matches!(
        report.desktop_input,
        Reading::Unknown {
            reason: Reason::Stale,
            ..
        }
    ));
}

#[test]
fn preparation_read_timestamp_at_deadline_never_calls_platform() {
    struct CrossingClock(Cell<bool>);
    impl Clock for CrossingClock {
        fn now(&self) -> u64 {
            if self.0.replace(true) {
                PREPARE
            } else {
                0
            }
        }
    }
    for desktop in [false, true] {
        let clock = CrossingClock(Cell::new(false));
        let platform_clock = FakeClock::default();
        let shared = Shared::default();
        let queried = Cell::new(false);
        let mut platform = FakePlatform::new(&shared, &platform_clock);
        lifecycle::test_preparation_reads(&shared, &clock, &mut platform, desktop, || {
            queried.set(true);
            Ok(true)
        });
        assert!(!queried.get());
        assert_eq!(platform.desktop_calls, 0);
        assert_eq!(platform.log, Vec::<Action>::new());
        assert_eq!(shared.control.stopped(), Some(StopReason::PrepareDeadline));
    }
}

#[test]
fn acquisition_rechecks_stop_after_bookkeeping() {
    use lifecycle::TestAcquire;
    struct StopClock<'a> {
        reads: Cell<usize>,
        control: &'a Control,
    }
    impl Clock for StopClock<'_> {
        fn now(&self) -> u64 {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads > 0 {
                self.control.stop(StopReason::Cancelled);
            }
            0
        }
    }
    for action in [
        TestAcquire::Registration(Setup::Keyboard),
        TestAcquire::Token,
        TestAcquire::Desktop,
    ] {
        let shared = Shared::default();
        let clock = StopClock {
            reads: Cell::new(0),
            control: &shared.control,
        };
        let platform_clock = FakeClock::default();
        let mut platform = FakePlatform::new(&shared, &platform_clock);
        assert!(!lifecycle::test_prepare_acquisition(
            &shared,
            &clock,
            &mut platform,
            action
        ));
        assert_eq!(platform.log, Vec::<Action>::new());
        assert_eq!(shared.control.stopped(), Some(StopReason::Cancelled));
    }
}

#[test]
fn peek_decision_uses_one_timestamp_and_latches_expiry() {
    struct BoundaryClock(Cell<u64>);
    impl Clock for BoundaryClock {
        fn now(&self) -> u64 {
            let now = self.0.get();
            self.0.set(now + 1);
            now
        }
    }
    let shared = Shared::default();
    let _keyboard = collecting(&shared);
    assert!(shared.control.publish_desktop(LEASE - MS));
    let clock = BoundaryClock(Cell::new(LEASE - 1));
    assert!(lifecycle::poll_before_sample(
        &shared,
        &clock,
        LEASE + SAMPLE
    ));
    assert_eq!(clock.0.get(), LEASE, "the whole decision reads time once");
    assert!(!lifecycle::poll_before_sample(
        &shared,
        &clock,
        LEASE + SAMPLE
    ));
    assert_eq!(shared.control.stopped(), Some(StopReason::LeaseExpired));
    assert!(!shared.control.is_collecting());
}

#[test]
fn peek_refuses_a_stop_observed_after_its_initial_check() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let _keyboard = collecting(&shared);
    assert!(shared.control.publish_desktop(0));
    assert!(!lifecycle::test_interleaved_poll(
        &shared,
        &clock,
        SAMPLE,
        || {
            shared.control.stop(StopReason::Cancelled);
        }
    ));
}

#[test]
fn an_old_clock_sample_cannot_backdate_observed_stop() {
    struct PausedClock<'a> {
        clock: &'a FakeClock,
        control: &'a Control,
        paused: Cell<bool>,
    }
    impl Clock for PausedClock<'_> {
        fn now(&self) -> u64 {
            let sampled = self.clock.now();
            if !self.paused.replace(true) {
                self.clock.advance(650 * MS);
                self.control.stop(StopReason::Cancelled);
            }
            sampled
        }
    }
    let clock = FakeClock::default();
    clock.advance(100 * MS);
    let shared = Shared::default();
    let _keyboard = collecting(&shared);
    assert!(shared.control.publish_desktop(clock.now()));
    let paused = PausedClock {
        clock: &clock,
        control: &shared.control,
        paused: Cell::new(false),
    };
    assert!(!lifecycle::poll_before_sample(&shared, &paused, LEASE));
    clock.advance(1_450 * MS);
    let report = finished(&shared, &clock, Mode::Observe);
    assert_eq!(report.stop_observed_ms, Some(750));
    assert_eq!(report.thread_exit, ThreadExit::Exited);
}

#[test]
fn pump_wait_uses_the_authorizing_timestamp_and_skips_due_samples() {
    let clock = FakeClock::default();
    clock.advance(LEASE - 1);
    let shared = Shared::default();
    let _keyboard = collecting(&shared);
    assert!(shared.control.publish_desktop(LEASE - MS));
    assert_eq!(
        lifecycle::collection_wait_budget(&shared, &clock, LEASE + SAMPLE),
        Some(1)
    );
    assert_eq!(
        lifecycle::collection_wait_budget(&shared, &clock, LEASE - 1),
        None
    );
    clock.advance(1);
    assert_eq!(
        lifecycle::collection_wait_budget(&shared, &clock, LEASE + SAMPLE),
        None
    );
    assert_eq!(shared.control.stopped(), Some(StopReason::LeaseExpired));
}

#[test]
fn expired_prepare_does_not_poll_even_a_zero_timeout_reply() {
    struct CrossingClock(Cell<bool>);
    impl Clock for CrossingClock {
        fn now(&self) -> u64 {
            if self.0.replace(true) {
                PREPARE
            } else {
                0
            }
        }
    }
    let clock = CrossingClock(Cell::new(false));
    let platform_clock = FakeClock::default();
    let shared = Shared::default();
    let mut wait = FakeOwner::exited(&platform_clock);
    wait.on_prepare = Box::new(|_| panic!("an expired owner must not receive"));
    assert_eq!(
        lifecycle::test_await_preparation(&shared, &clock, &mut wait),
        None
    );
    assert_eq!(shared.control.stopped(), Some(StopReason::PrepareDeadline));
}

#[test]
fn callback_passes_exact_arguments_for_every_eligibility_branch() {
    let shared = Shared::default();
    let keyboard = collecting(&shared);
    let attached = Some((&keyboard, &shared.control, &shared.tallies));
    let mut cases = vec![
        (
            Arguments {
                code: -89,
                ..args()
            },
            false,
            attached,
        ),
        (Arguments { code: 83, ..args() }, false, attached),
        (
            Arguments {
                message: 0x1010,
                ..args()
            },
            false,
            attached,
        ),
        (
            Arguments {
                address: 0,
                ..args()
            },
            false,
            attached,
        ),
        (
            Arguments {
                address: 3,
                ..args()
            },
            false,
            attached,
        ),
        (args(), false, None),
    ];
    for message in [0x100, 0x101, 0x104, 0x105] {
        cases.push((Arguments { message, ..args() }, true, attached));
    }
    for (input, decoded, attachment) in cases {
        let reads = Cell::new(0);
        let calls = Cell::new(0);
        let downstream = -410_000_042;
        assert_eq!(
            keyboard::dispatch(
                attachment,
                input,
                4,
                |_| {
                    reads.set(reads.get() + 1);
                    key(0x1d, 0)
                },
                |actual| {
                    calls.set(calls.get() + 1);
                    assert_eq!(
                        (actual.code, actual.message, actual.address),
                        (input.code, input.message, input.address)
                    );
                    downstream
                },
            ),
            downstream
        );
        assert_eq!(reads.get(), u8::from(decoded));
        assert_eq!(calls.get(), 1);
    }
    assert_eq!(shared.tallies.snapshot().eligible, 4);
    shared.tallies.saturate_eligible();
    send(&keyboard, &shared, key(0x1d, LLKHF_UP));
    assert_eq!(shared.tallies.snapshot().eligible, u64::MAX);
}

#[test]
fn chord_first_down_injection_and_scan_exclusions() {
    for ctrl in [0, LLKHF_EXTENDED] {
        for alt in [0, LLKHF_EXTENDED] {
            for shift in [0x2a, 0x36] {
                let shared = Shared::default();
                let keyboard = collecting(&shared);
                send(&keyboard, &shared, key(0x58, 0));
                send(&keyboard, &shared, key(0x1d, ctrl));
                send(&keyboard, &shared, key(0x38, alt));
                send(&keyboard, &shared, key(shift, 0));
                send(&keyboard, &shared, key(0x58, 0));
                assert_eq!(shared.control.stopped(), None, "F12 repeat");
                send(&keyboard, &shared, key(0x58, LLKHF_UP));
                send(&keyboard, &shared, key(0x58, 0));
                send(&keyboard, &shared, key(0x58, 0));
                assert_eq!(shared.control.stopped(), Some(StopReason::EmergencyChord));
                assert_eq!(shared.tallies.snapshot().emergency_chord, 1);
            }
        }
    }

    let shared = Shared::default();
    let keyboard = collecting(&shared);
    for input in [
        key(0x38, LLKHF_EXTENDED),
        key(0x2a, LLKHF_EXTENDED),
        key(0x36, LLKHF_EXTENDED),
        key(0x21d, 0),
        key(0x1d, LLKHF_INJECTED),
        key(0x1d, LLKHF_LOWER_IL_INJECTED),
        key(0x1d, LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED),
        Input {
            scan: 0x45,
            vk: 0x13,
            flags: 0,
        },
        Input {
            scan: 0x45,
            vk: 0x13,
            flags: LLKHF_EXTENDED,
        },
        key(0x58, 0),
    ] {
        send(&keyboard, &shared, input);
    }
    assert_eq!(
        shared.control.stopped(),
        None,
        "no recognized Ctrl or Shift down"
    );
    assert_eq!(
        shared.tallies.snapshot(),
        Counters {
            eligible: 10,
            injected: 3,
            lower_integrity: 2,
            unidentified: 2,
            ..Counters::default()
        }
    );
    shared.control.stop(StopReason::DesktopSwitch);
    send(&keyboard, &shared, key(0x2a, 0));
    assert_eq!(shared.tallies.snapshot().eligible, 10);
    assert!(!shared.control.accept());
}

#[test]
fn reentry_spans_downstream_and_never_decodes_nested_data() {
    let shared = Shared::default();
    let keyboard = collecting(&shared);
    let attached = Some((&keyboard, &shared.control, &shared.tallies));
    let calls = Cell::new(0);
    let outer = keyboard::dispatch(
        attached,
        args(),
        4,
        |_| key(0x30, 0),
        |_| {
            calls.set(calls.get() + 1);
            let nested = keyboard::dispatch(
                attached,
                args(),
                4,
                |_| panic!("nested decode"),
                |_| {
                    calls.set(calls.get() + 1);
                    shared.control.stop(StopReason::DesktopSwitch);
                    lifecycle::session_notice(
                        &shared,
                        Some(SESSION),
                        isize::try_from(SESSION).unwrap(),
                        7,
                    );
                    19
                },
            );
            assert_eq!(nested, 19);
            33
        },
    );
    assert_eq!(outer, 33);
    assert_eq!(calls.get(), 2);
    assert_eq!(shared.control.stopped(), Some(StopReason::Reentry));
    assert_eq!(shared.tallies.snapshot().reentries, 1);
    assert_eq!(shared.tallies.snapshot().eligible, 1);
}

#[test]
fn bookkeeping_panics_chain_once_and_notification_uses_default() {
    struct Payload;
    impl Drop for Payload {
        fn drop(&mut self) {
            panic!("private panic payload was dropped");
        }
    }
    let shared = Shared::default();
    let keyboard = collecting(&shared);
    let calls = Cell::new(0);
    let result = keyboard::dispatch(
        Some((&keyboard, &shared.control, &shared.tallies)),
        args(),
        4,
        |_| std::panic::panic_any(Payload),
        |actual| {
            assert_eq!(actual.address, args().address);
            calls.set(calls.get() + 1);
            -17
        },
    );
    assert_eq!((result, calls.get()), (-17, 1));
    assert_eq!(shared.control.stopped(), Some(StopReason::Panic));

    let control = Control::default();
    let defaulted =
        keyboard::guarded(Some(&control), || std::panic::panic_any(Payload)).unwrap_or(-84);
    assert_eq!(defaulted, -84);
    assert_eq!(control.stopped(), Some(StopReason::Panic));
}

#[test]
fn reports_have_fixed_fields_and_never_format_raw_keyboard_or_session_data() {
    let expected = [
        "mode",
        "display_paths",
        "display_paths_age_ms",
        "display_invalidated",
        "token_open",
        "elevated",
        "elevated_age_ms",
        "ui_access",
        "ui_access_age_ms",
        "token_close",
        "session",
        "session_age_ms",
        "session_state",
        "session_state_age_ms",
        "session_protocol",
        "session_protocol_age_ms",
        "desktop_binding",
        "desktop_input",
        "desktop_input_age_ms",
        "message_queue",
        "module",
        "window_class",
        "window",
        "wts_listener",
        "win_event_listener",
        "keyboard_hook",
        "hook_health",
        "counters",
        "eligible",
        "injected",
        "lower_integrity",
        "unidentified",
        "reentries",
        "emergency_chord",
        "stop",
        "elapsed_ms",
        "desktop_switch_loss",
        "desktop_sample_loss",
        "desktop_stale_loss",
        "session_loss",
        "stop_observed_ms",
        "prepared_ms",
        "collecting_ms",
        "cancel_signal",
        "remove_keyboard",
        "remove_win_event",
        "remove_wts",
        "destroy_window",
        "unregister_class",
        "thread_exit",
        "teardown",
    ];
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut platform = FakePlatform::new(&shared, &clock);
    platform.runtime_waits.push_back(PumpWait::Failed);
    let keyboard = Keyboard::default();
    lifecycle::worker(&shared, &clock, &mut platform, Mode::Observe, |reply| {
        assert_eq!(reply, PrepareReply::Ack);
        assert!(shared.control.accept());
        send(
            &keyboard,
            &shared,
            Input {
                scan: 410_000_123,
                vk: 410_000_456,
                flags: 0,
            },
        );
        true
    });
    let report = finished(&shared, &clock, Mode::Observe);
    let text = report.to_string();
    let keys = text
        .split_whitespace()
        .map(|field| field.split_once('=').unwrap().0)
        .collect::<Vec<_>>();
    assert_eq!(keys, expected);
    assert_eq!(report.counters.unidentified, 1);
    for formatted in [text, format!("{report:?}")] {
        assert!(!formatted.contains("410000"));
        assert!(!formatted.contains("private panic payload"));
    }
}

#[allow(unsafe_code)]
mod allocations {
    // Same thread-local pattern as the route's committed warmed-path test.
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::hint::black_box;

    use super::*;

    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }

    fn record() {
        let _ = ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = COUNT.try_with(|count| count.set(count.get().saturating_add(1)));
            }
        });
    }

    struct CountingAllocator;

    // SAFETY: forwards every pointer, layout and size unchanged to System.
    // The const thread-local instrumentation allocates nothing itself.
    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record();
            // SAFETY: the caller's allocation contract is forwarded to System.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record();
            // SAFETY: the caller's allocation contract is forwarded to System.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            record();
            // SAFETY: the caller's allocation contract is forwarded to System.
            unsafe { System.realloc(pointer, layout, size) }
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            // SAFETY: the caller's allocation contract is forwarded to System.
            unsafe { System.dealloc(pointer, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: CountingAllocator = CountingAllocator;

    fn measured<T>(body: impl FnOnce() -> T) -> (T, usize) {
        COUNT.with(|count| count.set(0));
        ENABLED.with(|enabled| enabled.set(true));
        let result = body();
        ENABLED.with(|enabled| enabled.set(false));
        (result, COUNT.with(Cell::get))
    }

    #[test]
    fn warmed_callback_core_allocates_nothing() {
        let (allocated, positive) = measured(|| Vec::<u8>::with_capacity(black_box(16)));
        black_box(&allocated);
        assert!(positive > 0);
        keyboard::warm();
        let shared = Shared::default();
        let keyboard = collecting(&shared);
        let attached = Some((&keyboard, &shared.control, &shared.tallies));
        let input = [
            key(0x1d, 0),
            key(0x38, 0),
            key(0x2a, 0),
            key(0x21d, 0),
            key(0x30, LLKHF_INJECTED),
            key(0x58, 0),
        ];
        let ((), count) = measured(|| {
            for event in input {
                black_box(keyboard::dispatch(
                    attached,
                    black_box(args()),
                    4,
                    |_| black_box(event),
                    |_| 4,
                ));
            }
        });
        assert_eq!(count, 0);
        assert_eq!(shared.control.stopped(), Some(StopReason::EmergencyChord));
    }
}

#[test]
fn disconnected_prepare_or_late_exit_never_joins_without_proof() {
    let clock = FakeClock::default();
    let shared = Shared::default();
    let mut wait = FakeOwner::exited(&clock);
    wait.on_prepare = Box::new(|_| PrepareReply::Disconnected);
    wait.on_wait = Box::new(|_| {
        clock.advance(TEARDOWN);
        ThreadWait::Signaled
    });
    let report = lifecycle::owner(&shared, &clock, &mut wait, Mode::Observe);
    assert_eq!(report.stop, StopReason::PrepareReplyLost);
    assert_eq!(report.thread_exit, ThreadExit::Deadline);
    assert_eq!(report.teardown, TeardownOutcome::TeardownIncomplete);
    assert_eq!(wait.joins, 0);
}

#[test]
fn downstream_unwind_is_never_retried() {
    let shared = Shared::default();
    let keyboard = collecting(&shared);
    let attached = Some((&keyboard, &shared.control, &shared.tallies));
    let calls = Cell::new(0);
    let downstream = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        keyboard::dispatch(
            attached,
            args(),
            4,
            |_| key(0x1d, 0),
            |_| {
                calls.set(calls.get() + 1);
                panic!("synthetic downstream unwind");
            },
        );
    }));
    assert!(downstream.is_err());
    assert_eq!(calls.get(), 1);
    send(&keyboard, &shared, key(0x1d, LLKHF_UP));
    assert_eq!(shared.tallies.snapshot().reentries, 0);
}

#[test]
fn before_collection_nested_hooks_only_chain() {
    let shared = Shared::default();
    let keyboard = Keyboard::default();
    assert!(shared.control.prepared());
    let attached = Some((&keyboard, &shared.control, &shared.tallies));
    let exact = keyboard::dispatch(
        attached,
        args(),
        4,
        |_| panic!("early decode"),
        |_| {
            keyboard::dispatch(
                attached,
                args(),
                4,
                |_| panic!("early reentry decode"),
                |_| -5,
            )
        },
    );
    assert_eq!(exact, -5);
    assert_eq!(shared.tallies.snapshot(), Counters::default());
    assert_eq!(shared.control.stopped(), None);
    assert!(shared.control.accept());
    send(&keyboard, &shared, key(0x1d, 0));
    assert_eq!(shared.tallies.snapshot().eligible, 1);
}

#[test]
fn loss_during_chain_disables_later_entries_and_preserves_exact_result() {
    let shared = Shared::default();
    let keyboard = collecting(&shared);
    let attached = Some((&keyboard, &shared.control, &shared.tallies));
    let result = keyboard::dispatch(
        attached,
        args(),
        4,
        |_| key(0x1d, 0),
        |_| {
            shared.control.stop(StopReason::DesktopSwitch);
            lifecycle::session_notice(&shared, Some(SESSION), isize::try_from(SESSION).unwrap(), 7);
            911
        },
    );
    assert_eq!(result, 911);
    send(&keyboard, &shared, key(0x38, 0));
    assert_eq!(shared.control.stopped(), Some(StopReason::DesktopSwitch));
    assert_eq!(shared.tallies.snapshot().eligible, 1);
}
