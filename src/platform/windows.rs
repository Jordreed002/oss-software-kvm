//! Windows: a small capture window on its own thread takes the foreground
//! while sharing, clips and hides the cursor inside itself and reads
//! foreground raw mouse input (no global hooks). Injection uses `SendInput`
//! and `SetCursorPos`, tagged so this machine never forwards its own input.

use super::{CaptureError, Captured, Platform, Sink};
use crate::core::proto::{Display, Inputs, REMOTE_TAG};
use std::{
    mem::{size_of, zeroed},
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    Media::timeBeginPeriod,
    System::LibraryLoader::GetModuleHandleW,
    System::Threading::{AttachThreadInput, GetCurrentThreadId},
    UI::{
        Input::{
            GetRawInputData, RegisterRawInputDevices, KeyboardAndMouse::*, MOUSE_MOVE_ABSOLUTE,
            RAWINPUT, RAWINPUTDEVICE, RAWINPUTHEADER, RIDEV_REMOVE, RID_INPUT, RIM_TYPEMOUSE,
        },
        Shell::ShellExecuteW,
        WindowsAndMessaging::*,
    },
};

pub const PERMISSION_HINT: &str =
    "Windows blocked input. Run Switchboard at the same privilege level as the apps you control.";

const REQUEST: u32 = WM_APP + 7;
const HOTKEY_ID: i32 = 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn machine_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into())
}

fn shell_open(target: &str) -> bool {
    // SAFETY: valid null-terminated wide strings; no parent window.
    unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            wide(target).as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        ) as isize
            > 32
    }
}

pub fn open_display_settings() -> bool {
    shell_open("ms-settings:display")
}

pub fn open_permission_settings() -> bool {
    false
}

/// Raw mouse counts bypass the user's Windows pointer settings. This applies
/// them again, so the shared pointer moves like the local one.
struct Ballistics {
    /// "Enhance pointer precision" curve: counts per report to pixels.
    curve: Option<[(f64, f64); 5]>,
    /// Pointer speed slider.
    gain: f64,
    /// Sub-pixel motion owed.
    owed: (f64, f64),
}

impl Ballistics {
    /// Windows scales the registry curve by these before using it.
    const COUNTS: f64 = 3.5;
    const CURVE_DPI: f64 = 150.0;
    const X: [f64; 5] = [0.0, 0.43, 1.25, 3.86, 40.0];
    const Y: [f64; 5] = [0.0, 1.07027, 4.14063, 18.98438, 443.75];

    const FLAT: Ballistics = Ballistics {
        curve: None,
        gain: 1.0,
        owed: (0.0, 0.0),
    };

    /// The user's current settings.
    fn load() -> Ballistics {
        let mut mouse = [0i32; 3];
        let mut slider = 10i32;
        // SAFETY: SPI_GETMOUSE writes three ints and SPI_GETMOUSESPEED one.
        let dpi = unsafe {
            if SystemParametersInfoW(SPI_GETMOUSE, 0, mouse.as_mut_ptr().cast(), 0) == 0 {
                return Self::FLAT;
            }
            SystemParametersInfoW(SPI_GETMOUSESPEED, 0, (&mut slider as *mut i32).cast(), 0);
            f64::from(windows_sys::Win32::UI::HiDpi::GetDpiForSystem().max(96))
        };
        let slider = slider.clamp(1, 20);
        if mouse[2] == 0 {
            // Without acceleration the slider is a plain multiplier.
            let n = f64::from(slider);
            let gain = match slider {
                1 | 2 => n / 32.0,
                3..=10 => (n - 2.0) / 8.0,
                _ => 1.0 + (n - 10.0) / 4.0,
            };
            return Ballistics { gain, ..Self::FLAT };
        }
        let x = mouse_curve("SmoothMouseXCurve").unwrap_or(Self::X);
        let y = mouse_curve("SmoothMouseYCurve").unwrap_or(Self::Y);
        // Interpolation needs strictly rising inputs.
        let (x, y) = if x.windows(2).all(|w| w[1] > w[0]) { (x, y) } else { (Self::X, Self::Y) };
        Ballistics {
            curve: Some(std::array::from_fn(|i| {
                (x[i] * Self::COUNTS, y[i] * dpi / Self::CURVE_DPI)
            })),
            gain: f64::from(slider) / 10.0,
            owed: (0.0, 0.0),
        }
    }

    /// Whole pixels for one mouse report.
    fn apply(&mut self, dx: i32, dy: i32) -> (i32, i32) {
        let (fx, fy) = (f64::from(dx), f64::from(dy));
        let mut gain = self.gain;
        let counts = fx.hypot(fy);
        if let Some(curve) = self.curve.filter(|_| counts > 0.0) {
            // Past the last point, continue along the last segment.
            let i = (1..4).find(|&i| counts <= curve[i].0).unwrap_or(4);
            let ((x0, y0), (x1, y1)) = (curve[i - 1], curve[i]);
            gain *= (y0 + (counts - x0) * (y1 - y0) / (x1 - x0)) / counts;
        }
        let (x, y) = (self.owed.0 + fx * gain, self.owed.1 + fy * gain);
        self.owed = (x.fract(), y.fract());
        (x.trunc() as i32, y.trunc() as i32)
    }
}

/// A pointer curve from the registry: five little-endian 16.16 values, each
/// padded to eight bytes.
fn mouse_curve(name: &str) -> Option<[f64; 5]> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
    let mut data = [0u8; 40];
    let mut len = data.len() as u32;
    // SAFETY: valid null-terminated strings; `len` is the size of `data`.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            wide("Control Panel\\Mouse").as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_BINARY,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (result == ERROR_SUCCESS && len as usize == data.len()).then(|| {
        std::array::from_fn(|i| {
            let b = &data[i * 8..i * 8 + 4];
            f64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])) / 65536.0
        })
    })
}

enum Request {
    Capture(Inputs, Sender<Result<(), CaptureError>>),
    Release(Option<(i32, i32)>, Sender<()>),
    Hotkey(bool),
}

pub struct Windows {
    hwnd: usize,
    requests: Sender<Request>,
    /// Bit `scan` of `held[extended]` is set while that injected key is down.
    held: [u128; 2],
    buttons: u8,
}

pub fn create(sink: Sink) -> Box<dyn Platform> {
    // SAFETY: plain call; raises the scheduler resolution for 3.5 ms pacing.
    unsafe {
        timeBeginPeriod(1);
    }
    let (requests, inbox) = mpsc::channel();
    let (ready, window) = mpsc::channel();
    thread::Builder::new()
        .name("capture".into())
        .spawn(move || capture_thread(sink, inbox, ready))
        .expect("spawn capture thread");
    let hwnd = window.recv().unwrap_or(0);
    Box::new(Windows {
        hwnd,
        requests,
        held: [0; 2],
        buttons: 0,
    })
}

impl Windows {
    fn post(&self, request: Request) -> bool {
        if self.hwnd == 0 || self.requests.send(request).is_err() {
            return false;
        }
        // SAFETY: the capture window lives as long as its thread.
        unsafe { PostMessageW(self.hwnd as HWND, REQUEST, 0, 0) != 0 }
    }
}

unsafe extern "system" fn monitor_proc(hm: HMONITOR, _: HDC, _: *mut RECT, data: LPARAM) -> BOOL {
    let out = &mut *(data as *mut Vec<Display>);
    let mut mi: MONITORINFO = zeroed();
    mi.cbSize = size_of::<MONITORINFO>() as u32;
    if GetMonitorInfoW(hm, &mut mi) != 0 {
        let r = mi.rcMonitor;
        if r.right > r.left && r.bottom > r.top {
            out.push(Display {
                x: r.left,
                y: r.top,
                w: r.right - r.left,
                h: r.bottom - r.top,
                primary: mi.dwFlags & MONITORINFOF_PRIMARY != 0,
            });
        }
    }
    1
}

fn mouse_input(flags: MOUSE_EVENT_FLAGS, data: i32) -> bool {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: REMOTE_TAG,
            },
        },
    };
    // SAFETY: an initialized INPUT record of the declared size.
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) == 1 }
}

fn key_input(scan: u8, extended: bool, down: bool) -> bool {
    // Windows reports Pause as scan 0x45 and Num Lock as E0 0x45, the reverse
    // of what scan-code injection produces, so send these two by virtual key.
    let vk = match (scan, extended) {
        (0x45, false) => VK_PAUSE,
        (0x45, true) => VK_NUMLOCK,
        _ => 0,
    };
    let mut flags = if vk == 0 { KEYEVENTF_SCANCODE } else { 0 };
    if extended && vk == 0 || vk == VK_NUMLOCK {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: u16::from(scan),
                dwFlags: flags,
                time: 0,
                dwExtraInfo: REMOTE_TAG,
            },
        },
    };
    // SAFETY: an initialized INPUT record of the declared size.
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) == 1 }
}

fn button_flags(button: u8, down: bool) -> Option<(MOUSE_EVENT_FLAGS, i32)> {
    Some(match (button, down) {
        (0, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (0, false) => (MOUSEEVENTF_LEFTUP, 0),
        (1, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (1, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (2, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (2, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (3, true) => (MOUSEEVENTF_XDOWN, 1),
        (3, false) => (MOUSEEVENTF_XUP, 1),
        (4, true) => (MOUSEEVENTF_XDOWN, 2),
        (4, false) => (MOUSEEVENTF_XUP, 2),
        _ => return None,
    })
}

impl Platform for Windows {
    fn displays(&mut self) -> Vec<Display> {
        let mut v: Vec<Display> = Vec::new();
        // SAFETY: the callback only writes into `v`, which outlives the call.
        unsafe {
            EnumDisplayMonitors(null_mut(), null(), Some(monitor_proc), &mut v as *mut _ as LPARAM);
        }
        v.sort_by_key(|d| (d.x, d.y));
        v.dedup();
        v
    }

    fn scale_hint(&mut self) -> f64 {
        1.0
    }

    fn cursor(&mut self) -> Option<(i32, i32)> {
        let mut pt = POINT { x: 0, y: 0 };
        // SAFETY: `pt` is a valid writable POINT.
        (unsafe { GetCursorPos(&mut pt) } != 0).then_some((pt.x, pt.y))
    }

    fn buttons_down(&mut self) -> bool {
        // SAFETY: queries asynchronous key state only.
        unsafe {
            [VK_LBUTTON, VK_RBUTTON, VK_MBUTTON, VK_XBUTTON1, VK_XBUTTON2]
                .iter()
                .any(|&vk| GetAsyncKeyState(i32::from(vk)) < 0)
        }
    }

    fn capture(&mut self, inputs: Inputs) -> Result<(), CaptureError> {
        let (reply, answer) = mpsc::channel();
        if !self.post(Request::Capture(inputs, reply)) {
            return Err("The capture window is unavailable. Restart Switchboard.");
        }
        answer
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or(Err("Unable to capture input. Try again."))
    }

    fn release(&mut self, warp: Option<(i32, i32)>) {
        let (reply, done) = mpsc::channel();
        if self.post(Request::Release(warp, reply)) {
            let _ = done.recv_timeout(Duration::from_secs(1));
        }
    }

    fn set_hotkey(&mut self, enabled: bool) {
        self.post(Request::Hotkey(enabled));
    }

    fn warp(&mut self, (x, y): (i32, i32)) {
        // SAFETY: SetCursorPos clamps to the desktop.
        unsafe {
            SetCursorPos(x, y);
        }
    }

    fn motion(&mut self, at: (i32, i32), _dx: i32, _dy: i32) {
        self.warp(at);
    }

    fn button(&mut self, _at: (i32, i32), button: u8, down: bool) {
        let Some((flags, data)) = button_flags(button, down) else {
            return;
        };
        let bit = 1u8 << button;
        if down == (self.buttons & bit != 0) {
            return;
        }
        if mouse_input(flags, data) {
            self.buttons ^= bit;
        }
    }

    fn wheel(&mut self, _at: (i32, i32), dx: i32, dy: i32) {
        if dy != 0 {
            mouse_input(MOUSEEVENTF_WHEEL, dy);
        }
        if dx != 0 {
            mouse_input(MOUSEEVENTF_HWHEEL, dx);
        }
    }

    /// A repeated make is forwarded so held keys repeat. A break for a key
    /// this machine did not press is ignored.
    fn key(&mut self, scan: u16, down: bool) -> bool {
        let code = (scan & 0x7f) as u8;
        let slot = usize::from(scan & 0x100 != 0);
        let bit = 1u128 << code;
        if code == 0 || (!down && self.held[slot] & bit == 0) {
            return true;
        }
        if !key_input(code, slot == 1, down) {
            return false;
        }
        if down {
            self.held[slot] |= bit;
        } else {
            self.held[slot] &= !bit;
        }
        true
    }

    fn release_injected(&mut self) {
        for (slot, held) in self.held.iter_mut().enumerate() {
            for scan in (1..=127u8).rev() {
                let bit = 1u128 << scan;
                if *held & bit != 0 && key_input(scan, slot == 1, false) {
                    *held &= !bit;
                }
            }
        }
        for button in 0..5u8 {
            if self.buttons & (1 << button) != 0 {
                if let Some((flags, data)) = button_flags(button, false) {
                    if mouse_input(flags, data) {
                        self.buttons &= !(1 << button);
                    }
                }
            }
        }
    }

    fn permitted(&mut self) -> bool {
        true
    }
}

impl Drop for Windows {
    fn drop(&mut self) {
        self.release_injected();
        if self.hwnd != 0 {
            // SAFETY: asks the capture thread to quit.
            unsafe {
                PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
        }
    }
}

// ------------------------------------------------------------ capture thread

struct Capture {
    hwnd: HWND,
    sink: Sink,
    inputs: Option<Inputs>,
    mouse: bool,
    raw: bool,
    ballistics: Ballistics,
    hidden: bool,
    center: (i32, i32),
    previous: HWND,
    hotkey: bool,
    lost: bool,
}

unsafe fn relative_mouse(hwnd: HWND) -> bool {
    // Foreground mouse only; legacy button and wheel messages stay.
    let device = RAWINPUTDEVICE {
        usUsagePage: 1,
        usUsage: 2,
        dwFlags: if hwnd.is_null() { RIDEV_REMOVE } else { 0 },
        hwndTarget: hwnd,
    };
    RegisterRawInputDevices(&device, 1, size_of::<RAWINPUTDEVICE>() as u32) != 0
}

fn dark_mode() -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let mut data: u32 = 1;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: valid strings and output buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize").as_ptr(),
            wide("AppsUseLightTheme").as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            &mut data as *mut u32 as *mut _,
            &mut size,
        )
    };
    status == 0 && data == 0
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let dark = dark_mode();
            let (bg, ink) = if dark {
                (0x002a_2321u32, 0x00f4_eeec)
            } else {
                (0x00ff_ffffu32, 0x0022_1814)
            };
            let brush = CreateSolidBrush(bg);
            FillRect(hdc, &rc, brush);
            DeleteObject(brush as HGDIOBJ);
            let dpi = windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd).max(96) as i32;
            let font = CreateFontW(
                -(14 * dpi / 72) * 72 / 96,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                wide("Segoe UI").as_ptr(),
            );
            let old = SelectObject(hdc, font as HGDIOBJ);
            SetBkMode(hdc, 1);
            SetTextColor(hdc, ink);
            let mut text = wide("Sharing input with the other computer.\nPress Esc to return.");
            let mut r = rc;
            r.left += 16;
            r.right -= 16;
            DrawTextW(hdc, text.as_mut_ptr(), -1, &mut r, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
            SelectObject(hdc, old);
            DeleteObject(font as HGDIOBJ);
            EndPaint(hwnd, &ps);
            0
        }
        WM_MOUSEACTIVATE => MA_ACTIVATE as LRESULT,
        WM_SETCURSOR => {
            SetCursor(null_mut());
            1
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

fn capture_thread(sink: Sink, inbox: Receiver<Request>, ready: Sender<usize>) {
    // SAFETY: standard Win32 window creation and message loop on this thread.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = wide("SwitchboardCapture");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            class.as_ptr(),
            wide("Switchboard").as_ptr(),
            WS_POPUP | WS_BORDER,
            0,
            0,
            420,
            110,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        let _ = ready.send(hwnd as usize);
        if hwnd.is_null() {
            return;
        }
        let mut c = Capture {
            hwnd,
            sink,
            inputs: None,
            mouse: false,
            raw: false,
            ballistics: Ballistics::FLAT,
            hidden: false,
            center: (0, 0),
            previous: null_mut(),
            hotkey: false,
            lost: false,
        };
        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.message == REQUEST && msg.hwnd == hwnd {
                while let Ok(r) = inbox.try_recv() {
                    c.request(r);
                }
                continue;
            }
            if c.filter(&msg) {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        c.uncapture(None);
        if c.hotkey {
            UnregisterHotKey(hwnd, HOTKEY_ID);
        }
    }
}

impl Capture {
    unsafe fn request(&mut self, r: Request) {
        match r {
            Request::Capture(inputs, reply) => {
                let result = self.begin(inputs);
                if result.is_err() {
                    self.uncapture(None);
                }
                let _ = reply.send(result);
            }
            Request::Release(warp, reply) => {
                self.uncapture(warp);
                let _ = reply.send(());
            }
            Request::Hotkey(on) => {
                if on && !self.hotkey {
                    self.hotkey = RegisterHotKey(self.hwnd, HOTKEY_ID, MOD_NOREPEAT, u32::from(VK_F8)) != 0;
                } else if !on && self.hotkey {
                    UnregisterHotKey(self.hwnd, HOTKEY_ID);
                    self.hotkey = false;
                }
            }
        }
    }

    /// Bring the capture window to the front on the monitor under the cursor.
    unsafe fn activate(&mut self) -> bool {
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        let monitor = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        GetMonitorInfoW(monitor, &mut mi);
        let dpi = windows_sys::Win32::UI::HiDpi::GetDpiForWindow(self.hwnd).max(96) as i32;
        let (w, h) = (420 * dpi / 96, 110 * dpi / 96);
        let work = mi.rcWork;
        let x = work.left + (work.right - work.left - w) / 2;
        let y = work.top + (work.bottom - work.top - h) / 2;
        let foreground = GetForegroundWindow();
        if foreground != self.hwnd {
            self.previous = foreground;
        }
        SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, w, h, SWP_SHOWWINDOW);
        SetForegroundWindow(self.hwnd);
        if GetForegroundWindow() != self.hwnd && !foreground.is_null() {
            // Borrow the foreground thread's input state for one activation.
            let theirs = GetWindowThreadProcessId(foreground, null_mut());
            let ours = GetCurrentThreadId();
            if theirs != 0 && AttachThreadInput(ours, theirs, 1) != 0 {
                SetForegroundWindow(self.hwnd);
                AttachThreadInput(ours, theirs, 0);
            }
        }
        SetFocus(self.hwnd);
        GetForegroundWindow() == self.hwnd
    }

    unsafe fn begin(&mut self, inputs: Inputs) -> Result<(), CaptureError> {
        if !self.activate() {
            return Err("Windows kept another window in front. Open Switchboard and choose Share input.");
        }
        self.inputs = Some(inputs);
        self.lost = false;
        if !inputs.mouse() {
            return Ok(());
        }
        let mut client: RECT = zeroed();
        if GetClientRect(self.hwnd, &mut client) == 0 || client.right <= client.left {
            return Err("Unable to capture the mouse. Try again.");
        }
        let mut tl = POINT { x: client.left, y: client.top };
        let mut br = POINT { x: client.right, y: client.bottom };
        ClientToScreen(self.hwnd, &mut tl);
        ClientToScreen(self.hwnd, &mut br);
        let clip = RECT {
            left: tl.x,
            top: tl.y,
            right: br.x,
            bottom: br.y,
        };
        let (cx, cy) = (tl.x + (br.x - tl.x) / 2, tl.y + (br.y - tl.y) / 2);
        if ClipCursor(&clip) == 0 {
            return Err("Unable to capture the mouse. Try again.");
        }
        SetCapture(self.hwnd);
        if GetCapture() != self.hwnd || SetCursorPos(cx, cy) == 0 {
            return Err("Unable to capture the mouse. Try again.");
        }
        self.mouse = true;
        if !self.hidden {
            while ShowCursor(0) >= 0 {}
            self.hidden = true;
        }
        self.center = (cx, cy);
        self.ballistics = Ballistics::load();
        self.raw = relative_mouse(self.hwnd);
        Ok(())
    }

    unsafe fn uncapture(&mut self, warp: Option<(i32, i32)>) {
        let was = self.inputs.take().is_some();
        if self.raw {
            relative_mouse(null_mut());
            self.raw = false;
        }
        if self.mouse {
            ClipCursor(null());
            if GetCapture() == self.hwnd {
                ReleaseCapture();
            }
            self.mouse = false;
        }
        if self.hidden {
            while ShowCursor(1) < 0 {}
            self.hidden = false;
        }
        if let Some((x, y)) = warp {
            SetCursorPos(x, y);
        }
        if was || IsWindowVisible(self.hwnd) != 0 {
            ShowWindow(self.hwnd, SW_HIDE);
            let previous = std::mem::replace(&mut self.previous, null_mut());
            if !previous.is_null() && IsWindow(previous) != 0 {
                SetForegroundWindow(previous);
            }
        }
    }

    fn lose(&mut self) {
        if self.inputs.is_some() && !self.lost {
            self.lost = true;
            (self.sink)(Captured::Lost);
        }
    }

    /// Handles a queued message; true when consumed.
    unsafe fn filter(&mut self, msg: &MSG) -> bool {
        if msg.message == WM_HOTKEY && msg.wParam == HOTKEY_ID as usize {
            (self.sink)(Captured::Hotkey);
            return true;
        }
        let Some(inputs) = self.inputs else {
            return false;
        };
        let input_message = matches!(msg.message, WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP)
            || (WM_MOUSEFIRST..=WM_MOUSELAST).contains(&msg.message);
        // Never forward input this machine injected itself.
        if input_message && GetMessageExtraInfo() as usize == REMOTE_TAG {
            return true;
        }
        if msg.hwnd != self.hwnd {
            return false;
        }
        let send = |c: Captured| (self.sink)(c);
        match msg.message {
            WM_INPUT if self.raw && msg.wParam == 0 => {
                let mut packet: RAWINPUT = zeroed();
                let mut len = size_of::<RAWINPUT>() as u32;
                let read = GetRawInputData(
                    msg.lParam as _,
                    RID_INPUT,
                    (&mut packet as *mut RAWINPUT).cast(),
                    &mut len,
                    size_of::<RAWINPUTHEADER>() as u32,
                );
                if read == size_of::<RAWINPUT>() as u32 && packet.header.dwType == RIM_TYPEMOUSE {
                    let mouse = packet.data.mouse;
                    if mouse.usFlags & MOUSE_MOVE_ABSOLUTE != 0 {
                        // Absolute devices have no relative counts: fall back.
                        relative_mouse(null_mut());
                        self.raw = false;
                        SetCursorPos(self.center.0, self.center.1);
                    } else if mouse.lLastX != 0 || mouse.lLastY != 0 {
                        let (dx, dy) = self.ballistics.apply(mouse.lLastX, mouse.lLastY);
                        if dx != 0 || dy != 0 {
                            (self.sink)(Captured::Move { dx, dy });
                        }
                    }
                }
                // DefWindowProc releases the foreground raw input packet.
                DispatchMessageW(msg);
                true
            }
            WM_MOUSEMOVE if self.mouse && !self.raw => {
                let (dx, dy) = (msg.pt.x - self.center.0, msg.pt.y - self.center.1);
                if dx != 0 || dy != 0 {
                    SetCursorPos(self.center.0, self.center.1);
                    send(Captured::Move { dx, dy });
                }
                true
            }
            WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => self.button(0, true),
            WM_LBUTTONUP => self.button(0, false),
            WM_RBUTTONDOWN | WM_RBUTTONDBLCLK => self.button(1, true),
            WM_RBUTTONUP => self.button(1, false),
            WM_MBUTTONDOWN | WM_MBUTTONDBLCLK => self.button(2, true),
            WM_MBUTTONUP => self.button(2, false),
            WM_XBUTTONDOWN | WM_XBUTTONDBLCLK => self.button(2 + ((msg.wParam >> 16) as u8 & 3), true),
            WM_XBUTTONUP => self.button(2 + ((msg.wParam >> 16) as u8 & 3), false),
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                let delta = i32::from(((msg.wParam >> 16) as u16) as i16);
                if self.mouse && delta != 0 {
                    send(if msg.message == WM_MOUSEWHEEL {
                        Captured::Wheel { dx: 0, dy: delta }
                    } else {
                        Captured::Wheel { dx: delta, dy: 0 }
                    });
                }
                true
            }
            WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
                let down = matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN);
                if msg.wParam == VK_ESCAPE as usize {
                    if down {
                        send(Captured::Escape);
                    }
                } else if msg.wParam == VK_F8 as usize && self.hotkey {
                    // WM_HOTKEY handles it.
                } else if inputs.keys() {
                    let scan = ((msg.lParam >> 16) & 0x7f) as u16;
                    let extended = msg.wParam == VK_SNAPSHOT as usize || msg.lParam & (1 << 24) != 0;
                    if scan != 0 {
                        send(Captured::Key {
                            scan: scan | if extended { 0x100 } else { 0 },
                            down,
                        });
                    }
                }
                true
            }
            WM_CAPTURECHANGED if self.mouse => {
                self.lose();
                false
            }
            WM_ACTIVATE if (msg.wParam & 0xffff) as u32 == WA_INACTIVE => {
                self.lose();
                false
            }
            WM_KILLFOCUS => {
                self.lose();
                false
            }
            _ => {
                // Focus loss arrives as a sent message; poll it here too.
                if GetForegroundWindow() != self.hwnd || (self.mouse && GetCapture() != self.hwnd) {
                    self.lose();
                }
                false
            }
        }
    }

    fn button(&mut self, button: u8, down: bool) -> bool {
        if self.mouse {
            (self.sink)(Captured::Button { button, down });
        }
        true
    }
}
