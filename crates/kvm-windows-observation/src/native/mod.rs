mod probes;

use std::cell::{Cell, OnceCell};
use std::mem::align_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::core::{w, Error, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_HOOK_HANDLE,
    ERROR_NOT_SUPPORTED, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WIN32_ERROR, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    MsgWaitForMultipleObjectsEx, PeekMessageW, RegisterClassW, SetWindowsHookExW,
    UnhookWindowsHookEx, UnregisterClassW, EVENT_SYSTEM_DESKTOPSWITCH, HHOOK, KBDLLHOOKSTRUCT, MSG,
    MWMO_INPUTAVAILABLE, PM_NOREMOVE, PM_REMOVE, QS_ALLINPUT, WH_KEYBOARD_LL, WINDOW_EX_STYLE,
    WINEVENT_OUTOFCONTEXT, WM_CLOSE, WM_DISPLAYCHANGE, WM_QUIT, WM_WTSSESSION_CHANGE, WNDCLASSW,
    WS_OVERLAPPED,
};

use crate::keyboard::{dispatch, guarded, Arguments, Input, Keyboard};
use crate::lifecycle::{
    self, Clock, DisplayCounts, DisplayResult, Message, OwnerWait, Platform, PrepareReply,
    PumpWait, Remove, Scalar, SessionProperty, Setup, Shared, ThreadWait, TokenProperty, MS,
    PREPARE,
};
use crate::{Mode, Reason, Report, StopReason, ThreadExit};

const CLASS: PCWSTR = w!("KvmWindowsObservation");
static ATTEMPTED: AtomicBool = AtomicBool::new(false);

struct Attachment {
    shared: Arc<Shared>,
    keyboard: Keyboard,
    session: Cell<Option<u32>>,
}

thread_local! {
    static ATTACHMENT: OnceCell<Attachment> = const { OnceCell::new() };
}

fn attach(shared: Arc<Shared>) -> bool {
    ATTACHMENT
        .try_with(|slot| {
            slot.set(Attachment {
                shared,
                keyboard: Keyboard::default(),
                session: Cell::new(None),
            })
            .is_ok()
        })
        .unwrap_or(false)
}

fn next(args: Arguments) -> isize {
    // SAFETY: the hook ABI supplied these three arguments for this invocation.
    // The documented hhk argument is ignored. The callback still owns its frame.
    unsafe { CallNextHookEx(None, args.code, WPARAM(args.message), LPARAM(args.address)) }.0
}

fn decode(address: isize) -> Input {
    // SAFETY: dispatch calls this only for HC_ACTION on a documented keyboard
    // message, with a non-null, aligned pointer. Win32 guarantees the struct is
    // readable during the current callback. Nothing borrows it after this call.
    let input = unsafe { &*(address as *const KBDLLHOOKSTRUCT) };
    Input {
        scan: input.scanCode,
        vk: input.vkCode,
        flags: input.flags.0,
    }
}

extern "system" fn keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let args = Arguments {
        code,
        message: wparam.0,
        address: lparam.0,
    };
    if code < 0 {
        return LRESULT(next(args));
    }
    let result = ATTACHMENT.try_with(|slot| {
        let attached = slot.get().map(|state| {
            (
                &state.keyboard,
                &state.shared.control,
                &state.shared.tallies,
            )
        });
        dispatch(attached, args, align_of::<KBDLLHOOKSTRUCT>(), decode, next)
    });
    // AccessError means the TLS closure was never entered. The chain is
    // otherwise outside the bookkeeping catch and is never repeated.
    LRESULT(result.unwrap_or_else(|_| next(args)))
}

fn notification<T>(body: impl FnOnce(&Attachment) -> T) -> Option<T> {
    ATTACHMENT
        .try_with(|slot| {
            let state = slot.get()?;
            guarded(Some(&state.shared.control), || body(state))
        })
        .ok()
        .flatten()
}

extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    _window: HWND,
    _object: i32,
    _child: i32,
    _thread: u32,
    _time: u32,
) {
    notification(|state| {
        if event == EVENT_SYSTEM_DESKTOPSWITCH {
            state.shared.control.stop(StopReason::DesktopSwitch);
        }
    });
}

extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = notification(|state| {
        match message {
            WM_CLOSE => state.shared.control.stop(StopReason::WindowClose),
            WM_DISPLAYCHANGE => state.shared.display_changed(),
            WM_WTSSESSION_CHANGE => {
                lifecycle::session_notice(&state.shared, state.session.get(), lparam.0, wparam.0);
            }
            _ => return false,
        }
        true
    });
    if handled == Some(true) {
        return LRESULT(0);
    }
    // SAFETY: pass through the original WNDPROC arguments while Windows owns
    // their lifetime. This includes an unattached callback or a contained panic.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

fn status_reason(status: WIN32_ERROR, fallback: Reason) -> Reason {
    match status {
        ERROR_ACCESS_DENIED => Reason::AccessDenied,
        ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED => Reason::Unsupported,
        _ => fallback,
    }
}

fn error_reason(error: &Error, fallback: Reason) -> Reason {
    let code = error.code();
    for status in [
        ERROR_ACCESS_DENIED,
        ERROR_NOT_SUPPORTED,
        ERROR_CALL_NOT_IMPLEMENTED,
    ] {
        if status.to_hresult() == code {
            return status_reason(status, fallback);
        }
    }
    fallback
}

struct Origin(Instant);

impl Clock for Origin {
    fn now(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX - 1)
    }
}

fn millis(nanos: u64) -> u32 {
    // Ceil at the Win32 time unit, bounded below INFINITE.
    u32::try_from(nanos.div_ceil(MS))
        .unwrap_or(u32::MAX - 1)
        .min(u32::MAX - 1)
}

fn cancel_event() -> Result<OwnedHandle, Reason> {
    // SAFETY: this unnamed, non-inheritable event has no external pointers.
    // Its initial state is unsignaled and signaling is manual-reset.
    let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|error| error_reason(&error, Reason::RegistrationFailed))?;
    // SAFETY: the successful call returned one independent CloseHandle-owned
    // event. The last Arc owner closes it after all borrows used in waits.
    Ok(unsafe { OwnedHandle::from_raw_handle(event.0) })
}

struct WindowsOwner {
    cancel: Arc<OwnedHandle>,
    prepare: mpsc::Receiver<PrepareReply>,
    thread: Option<JoinHandle<()>>,
}

impl OwnerWait for WindowsOwner {
    fn prepare(&mut self, nanos: u64) -> PrepareReply {
        match self.prepare.recv_timeout(Duration::from_nanos(nanos)) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Timeout) => PrepareReply::Timeout,
            Err(mpsc::RecvTimeoutError::Disconnected) => PrepareReply::Disconnected,
        }
    }

    fn signal_cancel(&mut self) -> Result<(), Reason> {
        // SAFETY: the owner's Arc keeps this manual-reset event open for the call.
        unsafe { SetEvent(HANDLE(self.cancel.as_raw_handle())) }
            .map_err(|error| error_reason(&error, Reason::QueryFailed))
    }

    fn thread(&mut self, nanos: u64) -> ThreadWait {
        let Some(thread) = &self.thread else {
            return ThreadWait::Failed;
        };
        // SAFETY: JoinHandle owns a Windows thread handle with SYNCHRONIZE
        // access. The immutable borrow prevents consumption during this wait.
        match unsafe { WaitForSingleObject(HANDLE(thread.as_raw_handle()), millis(nanos)) } {
            WAIT_OBJECT_0 => ThreadWait::Signaled,
            WAIT_TIMEOUT => ThreadWait::Timeout,
            _ => ThreadWait::Failed,
        }
    }

    fn join_signaled(&mut self) -> ThreadExit {
        let Some(thread) = self.thread.take() else {
            return ThreadExit::WaitFailed;
        };
        match thread.join() {
            Ok(()) => ThreadExit::Exited,
            Err(payload) => {
                std::mem::forget(payload);
                ThreadExit::Panicked
            }
        }
    }
}

#[derive(Default)]
struct Registrations {
    module: Option<HINSTANCE>,
    class: bool,
    window: Option<HWND>,
    wts: bool,
    win_event: Option<HWINEVENTHOOK>,
    keyboard: Option<HHOOK>,
}

struct WindowsPlatform {
    cancel: Arc<OwnedHandle>,
    registrations: Registrations,
    token: Option<OwnedHandle>,
    desktop: Option<probes::BorrowedDesktop>,
}

impl WindowsPlatform {
    fn new(cancel: Arc<OwnedHandle>) -> Self {
        Self {
            cancel,
            registrations: Registrations::default(),
            token: None,
            desktop: None,
        }
    }

    fn register_class(&mut self) -> Result<(), Reason> {
        let module = self
            .registrations
            .module
            .ok_or(Reason::RegistrationFailed)?;
        let class = WNDCLASSW {
            hInstance: module,
            lpszClassName: CLASS,
            lpfnWndProc: Some(window_proc),
            ..WNDCLASSW::default()
        };
        // SAFETY: the descriptor is valid through registration. The name has
        // static storage and the WNDPROC uses the Win32 ABI and process lifetime.
        if unsafe { RegisterClassW(&raw const class) } == 0 {
            // SAFETY: on this same thread, immediately after registration failed.
            return Err(status_reason(
                unsafe { GetLastError() },
                Reason::RegistrationFailed,
            ));
        }
        self.registrations.class = true;
        Ok(())
    }

    fn create_window(&mut self) -> Result<(), Reason> {
        let module = self
            .registrations
            .module
            .ok_or(Reason::RegistrationFailed)?;
        // SAFETY: H registered CLASS with this executable module. Both strings
        // are static, the WNDPROC is attached, and there is no creation payload.
        let window = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                CLASS,
                w!(""),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(module),
                None,
            )
        }
        .map_err(|error| error_reason(&error, Reason::RegistrationFailed))?;
        self.registrations.window = Some(window);
        Ok(())
    }

    fn register_wts(&mut self) -> Result<(), Reason> {
        let window = self
            .registrations
            .window
            .ok_or(Reason::RegistrationFailed)?;
        // SAFETY: window is the live notification HWND owned and pumped by H.
        // H attempts matching unregistration before destroying it.
        unsafe { WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) }
            .map_err(|error| error_reason(&error, Reason::RegistrationFailed))?;
        self.registrations.wts = true;
        Ok(())
    }

    fn register_win_event(&mut self) -> Result<(), Reason> {
        // SAFETY: the static WINEVENTPROC matches the ABI. Out-of-context
        // delivery occurs on registering H, where TLS and the pump are live.
        let hook = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_DESKTOPSWITCH,
                EVENT_SYSTEM_DESKTOPSWITCH,
                None,
                Some(win_event_proc),
                0,
                0,
                WINEVENT_OUTOFCONTEXT,
            )
        };
        if hook.is_invalid() {
            return Err(Reason::RegistrationFailed);
        }
        self.registrations.win_event = Some(hook);
        Ok(())
    }

    fn register_keyboard(&mut self) -> Result<(), Reason> {
        let module = self
            .registrations
            .module
            .ok_or(Reason::RegistrationFailed)?;
        // SAFETY: keyboard_proc matches HOOKPROC and is statically linked
        // into this executable module. WH_KEYBOARD_LL delivers to H and its
        // initialized queue. Code and TLS outlive removal and late callbacks.
        let hook =
            unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_proc), Some(module), 0) }
                .map_err(|error| error_reason(&error, Reason::RegistrationFailed))?;
        self.registrations.keyboard = Some(hook);
        Ok(())
    }
}

impl Platform for WindowsPlatform {
    type Pending = MSG;
    fn display_sizes(&mut self) -> DisplayResult {
        probes::display_sizes()
    }

    fn display_query(&mut self, capacity: DisplayCounts) -> DisplayResult {
        probes::display_query(capacity)
    }

    fn open_token(&mut self) -> Result<(), Reason> {
        self.token = Some(probes::open_token()?);
        Ok(())
    }

    fn token(&mut self, property: TokenProperty) -> Result<Scalar, Reason> {
        probes::token_scalar(self.token.as_ref().ok_or(Reason::QueryFailed)?, property)
    }

    fn owns_token(&self) -> bool {
        self.token.is_some()
    }

    fn close_token(&mut self) -> Result<(), Reason> {
        probes::close_token(self.token.take().ok_or(Reason::RemovalFailed)?)
    }

    fn bind_session(&mut self) -> Result<u32, Reason> {
        let session = probes::bind_session()?;
        let bound = ATTACHMENT
            .try_with(|slot| {
                if let Some(state) = slot.get() {
                    state.session.set(Some(session));
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if bound {
            Ok(session)
        } else {
            Err(Reason::QueryFailed)
        }
    }

    fn session(&mut self, session: u32, property: SessionProperty) -> Result<Scalar, Reason> {
        probes::session_scalar(session, property)
    }

    fn borrow_desktop(&mut self) -> Result<(), Reason> {
        self.desktop = Some(probes::borrow_desktop()?);
        Ok(())
    }

    fn desktop(&mut self) -> Result<Scalar, Reason> {
        probes::desktop_input(self.desktop.as_ref().ok_or(Reason::QueryFailed)?)
    }

    fn setup(&mut self, step: Setup) -> Result<(), Reason> {
        match step {
            Setup::Queue => {
                // SAFETY: MSG is valid writable storage. Peeking on H
                // establishes the queue. An empty queue is an expected result.
                let mut message = MSG::default();
                let _ = unsafe { PeekMessageW(&raw mut message, None, 0, 0, PM_NOREMOVE) };
                Ok(())
            }
            Setup::Module => {
                // SAFETY: null requests the current executable module. This
                // reference is borrowed for the process lifetime and not freed.
                let module = unsafe { GetModuleHandleW(PCWSTR::null()) }
                    .map_err(|error| error_reason(&error, Reason::RegistrationFailed))?;
                self.registrations.module = Some(module.into());
                Ok(())
            }
            Setup::WindowClass => self.register_class(),
            Setup::Window => self.create_window(),
            Setup::Wts => self.register_wts(),
            Setup::WinEvent => self.register_win_event(),
            Setup::Keyboard => self.register_keyboard(),
        }
    }

    fn pending(&mut self) -> Message<Self::Pending> {
        let mut message = MSG::default();
        // SAFETY: MSG is writable on H. Windows may deliver sent messages
        // before returning. No TLS or shared snapshot borrow is held here.
        if !unsafe { PeekMessageW(&raw mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
            Message::Empty
        } else if message.message == WM_QUIT {
            Message::Quit
        } else {
            Message::Pending(message)
        }
    }

    fn dispatch(&mut self, message: MSG) {
        // SAFETY: pending just filled this MSG from H's queue. It remains
        // live through dispatch and no callback state is borrowed mutably.
        unsafe { DispatchMessageW(&raw const message) };
    }

    fn wait(&mut self, nanos: u64) -> PumpWait {
        let event = [HANDLE(self.cancel.as_raw_handle())];
        // SAFETY: H's Arc keeps the one cancel handle open during this
        // non-alertable wait. The local handle array lives through the call.
        let result = unsafe {
            MsgWaitForMultipleObjectsEx(
                Some(&event),
                millis(nanos),
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            )
        };
        match result {
            WAIT_OBJECT_0 => PumpWait::Cancel,
            WAIT_TIMEOUT => PumpWait::Timeout,
            result if result.0 == WAIT_OBJECT_0.0 + 1 => PumpWait::Input,
            _ => PumpWait::Failed,
        }
    }

    fn owns(&self, step: Remove) -> bool {
        let own = &self.registrations;
        match step {
            Remove::Keyboard => own.keyboard.is_some(),
            Remove::WinEvent => own.win_event.is_some(),
            Remove::Wts => own.wts,
            Remove::Window => own.window.is_some(),
            Remove::WindowClass => own.class,
        }
    }

    fn remove(&mut self, step: Remove) -> Result<(), Reason> {
        let own = &mut self.registrations;
        let removed = match step {
            Remove::Keyboard => {
                let hook = own.keyboard.take().ok_or(Reason::RemovalFailed)?;
                // SAFETY: exactly one attempt on H for the hook registered by
                // H. TLS and static callback code remain live during removal.
                return unsafe { UnhookWindowsHookEx(hook) }.map_err(|error| {
                    if error.code() == ERROR_INVALID_HOOK_HANDLE.to_hresult() {
                        Reason::HookHandleInvalid
                    } else {
                        Reason::RemovalFailed
                    }
                });
            }
            Remove::WinEvent => {
                let hook = own.win_event.take().ok_or(Reason::RemovalFailed)?;
                // SAFETY: the out-of-context hook is removed on the same thread.
                // TLS remains available for any in-flight callback.
                unsafe { UnhookWinEvent(hook) }.as_bool()
            }
            Remove::Wts => {
                let window = own.window.ok_or(Reason::RemovalFailed)?;
                own.wts = false;
                // SAFETY: matching unregister on H while the HWND is still live.
                unsafe { WTSUnRegisterSessionNotification(window) }.is_ok()
            }
            Remove::Window => {
                let window = own.window.take().ok_or(Reason::RemovalFailed)?;
                // SAFETY: H owns the window and has attempted WTS unregistration.
                // The static WNDPROC and TLS live through synchronous messages.
                unsafe { DestroyWindow(window) }.is_ok()
            }
            Remove::WindowClass => {
                let module = own.module.ok_or(Reason::RemovalFailed)?;
                own.class = false;
                // SAFETY: this is the class registered by H. Window destruction
                // was already attempted. Windows rejects a class still in use.
                unsafe { UnregisterClassW(CLASS, Some(module)) }.is_ok()
            }
        };
        removed.then_some(()).ok_or(Reason::RemovalFailed)
    }
}

pub(super) fn run_once(mode: Mode) -> Report {
    let start = Instant::now();
    if !lifecycle::claim(&ATTEMPTED) {
        return Report::empty(mode, StopReason::AlreadyAttempted);
    }

    let clock = Origin(start);
    let Ok(cancel) = cancel_event() else {
        return Report::empty(mode, StopReason::CancelEventFailed);
    };
    if clock.now() >= PREPARE {
        let mut report = Report::empty(mode, StopReason::PrepareDeadline);
        report.elapsed_ms = clock.now() / MS;
        report.stop_observed_ms = Some(report.elapsed_ms);
        return report;
    }
    let cancel = Arc::new(cancel);
    let worker_cancel = Arc::clone(&cancel);
    let shared = Arc::new(Shared::default());
    let worker_shared = Arc::clone(&shared);
    let (send, prepare) = mpsc::sync_channel(1);
    let thread = thread::Builder::new().spawn(move || {
        if !attach(Arc::clone(&worker_shared)) {
            worker_shared.control.stop(StopReason::SetupFailed);
            let _ = send.try_send(PrepareReply::Finished);
            return;
        }
        let mut platform = WindowsPlatform::new(worker_cancel);
        lifecycle::worker(
            &worker_shared,
            &Origin(start),
            &mut platform,
            mode,
            |reply| send.try_send(reply).is_ok(),
        );
    });
    let Ok(thread) = thread else {
        return Report::empty(mode, StopReason::SpawnFailed);
    };
    let mut owner = WindowsOwner {
        cancel,
        prepare,
        thread: Some(thread),
    };
    // An unconsumed JoinHandle detaches. H owns its event reference and TLS
    // until actual exit even when the owner has already returned a final report.
    lifecycle::owner(&shared, &clock, &mut owner, mode)
}
