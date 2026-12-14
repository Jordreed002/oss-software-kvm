//! Monitor edge handoff and mouse forwarding for a paired Windows session.
//! Captures relative motion only through the focused widget window (no global
//! hooks) and injects clicks and wheel input on the receiver via `SendInput`.

use std::{
    mem::size_of,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use crate::{frame::Frame, layout::Placement};
use windows_sys::Win32::UI::{
    Input::{
        GetRawInputData, RegisterRawInputDevices, MOUSE_MOVE_ABSOLUTE, RAWINPUT, RAWINPUTDEVICE,
        RAWINPUTHEADER, RIDEV_REMOVE, RID_INPUT, RIM_TYPEMOUSE,
    },
    WindowsAndMessaging::WM_INPUT,
};

// Foreground mouse only. Keep legacy button and wheel messages.
unsafe fn relative_mouse(hwnd: HWND) -> bool {
    let device = RAWINPUTDEVICE {
        usUsagePage: 1,
        usUsage: 2,
        dwFlags: if hwnd.is_null() { RIDEV_REMOVE } else { 0 },
        hwndTarget: hwnd,
    };
    RegisterRawInputDevices(&device, 1, size_of::<RAWINPUTDEVICE>() as u32) != 0
}
use windows_sys::Win32::{
    Foundation::{HWND, POINT, RECT},
    Graphics::Gdi::ClientToScreen,
    UI::{
        Input::KeyboardAndMouse::{
            GetAsyncKeyState, GetCapture, ReleaseCapture, SendInput, SetCapture, INPUT, INPUT_0,
            INPUT_MOUSE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
            MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL,
            MOUSEINPUT, MOUSE_EVENT_FLAGS, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
        },
        WindowsAndMessaging::{
            ClipCursor, GetClientRect, GetCursorPos, GetForegroundWindow, GetSystemMetrics,
            SetCursorPos, ShowCursor, MSG, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
            SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
            WM_MBUTTONDBLCLK, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
            WM_RBUTTONDBLCLK, WM_RBUTTONDOWN, WM_RBUTTONUP,
        },
    },
};

/// Pixels inside the screen edge where the cursor lands on handoff or return.
const INSET: i32 = 4;
/// Minimum pixels away from the handoff edge required to arm sender edge detection.
const ARM_MARGIN: i32 = 12;

/// Manages sender edge detection, focused-window pointer capture, and receiver
/// pointer injection for screen edge handoff.
#[derive(Debug)]
pub struct Pointer {
    hwnd: HWND,
    center: (i32, i32),
    captured: bool,
    raw: bool,
    hidden: bool,
    armed: bool,
    return_armed: bool,
    entered: Option<Instant>,
    motion: Motion,
    last_edge: Option<(u8, i32, i32, i32)>,
    /// Bit `button` (`0..3`) is set while that remote mouse button is held down.
    held: u8,
}

impl Default for Pointer {
    fn default() -> Self {
        Self {
            hwnd: null_mut(),
            center: (0, 0),
            captured: false,
            raw: false,
            hidden: false,
            armed: false,
            return_armed: false,
            entered: None,
            motion: Motion::default(),
            last_edge: None,
            held: 0,
        }
    }
}

impl Pointer {
    /// Only cross the selected segment. Other monitor edges stay local.
    pub fn edge(&mut self, p: Placement) -> Option<u16> {
        let key = (p.edge, p.boundary(), p.start, p.end);
        if self.last_edge != Some(key) {
            self.last_edge = Some(key);
            self.armed = false;
        }
        if self.captured || any_button_down() {
            self.armed = false;
            return None;
        }
        let pt = cursor_pos()?;
        if !p.contains(pt) {
            self.armed = false;
            return None;
        }
        if p.distance(pt) >= ARM_MARGIN {
            self.armed = true;
        }
        if self.armed && p.distance(pt) == 0 {
            self.armed = false;
            return p.coordinate(pt);
        }
        None
    }

    /// Captures and hides the cursor inside the focused sender window, centering
    /// it for relative motion. Returns `false` if the window cannot be captured.
    pub fn capture(&mut self, hwnd: HWND) -> bool {
        // SAFETY: Win32 window/cursor queries and capture APIs called with validated HWND/pointers.
        unsafe {
            if hwnd.is_null() || GetForegroundWindow() != hwnd {
                return false;
            }
            let mut client = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetClientRect(hwnd, &mut client) == 0
                || client.right <= client.left
                || client.bottom <= client.top
            {
                return false;
            }
            let mut tl = POINT {
                x: client.left,
                y: client.top,
            };
            let mut br = POINT {
                x: client.right,
                y: client.bottom,
            };
            if ClientToScreen(hwnd, &mut tl) == 0 || ClientToScreen(hwnd, &mut br) == 0 {
                return false;
            }
            let clip = RECT {
                left: tl.x,
                top: tl.y,
                right: br.x,
                bottom: br.y,
            };
            let cx = tl.x + (br.x - tl.x) / 2;
            let cy = tl.y + (br.y - tl.y) / 2;
            if ClipCursor(&clip) == 0 {
                return false;
            }
            SetCapture(hwnd);
            if GetCapture() != hwnd || SetCursorPos(cx, cy) == 0 {
                ClipCursor(null());
                if GetCapture() == hwnd {
                    ReleaseCapture();
                }
                return false;
            }
            self.hide_cursor();
            self.hwnd = hwnd;
            self.center = (cx, cy);
            self.captured = true;
            self.raw = relative_mouse(hwnd);
            self.armed = false;
            true
        }
    }

    /// Translates focused-window mouse messages while captured into outgoing
    /// pointer frames. Only the legacy fallback needs cursor warps.
    pub fn input(&mut self, msg: &MSG) -> Option<Frame> {
        if !self.captured || msg.hwnd != self.hwnd {
            return None;
        }
        match msg.message {
            WM_INPUT if self.raw && msg.wParam == 0 => unsafe {
                let mut packet: RAWINPUT = std::mem::zeroed();
                let mut len = size_of::<RAWINPUT>() as u32;
                let read = GetRawInputData(
                    msg.lParam as _,
                    RID_INPUT,
                    (&mut packet as *mut RAWINPUT).cast(),
                    &mut len,
                    size_of::<RAWINPUTHEADER>() as u32,
                );
                if read != size_of::<RAWINPUT>() as u32 || packet.header.dwType != RIM_TYPEMOUSE {
                    return None;
                }
                let mouse = packet.data.mouse;
                if mouse.usFlags & MOUSE_MOVE_ABSOLUTE != 0 {
                    // Absolute devices do not supply relative counts.
                    relative_mouse(null_mut());
                    self.raw = false;
                    SetCursorPos(self.center.0, self.center.1);
                    return None;
                }
                let (x, y) = (mouse.lLastX, mouse.lLastY);
                (x != 0 || y != 0).then_some(Frame::Move {
                    dx: x.clamp(-2048, 2047) as i16,
                    dy: y.clamp(-2048, 2047) as i16,
                })
            },
            WM_MOUSEMOVE if self.raw => None,
            WM_MOUSEMOVE => {
                let dx = msg.pt.x - self.center.0;
                let dy = msg.pt.y - self.center.1;
                if dx == 0 && dy == 0 {
                    return None;
                }
                // SAFETY: Recentering the cursor inside our captured window.
                unsafe {
                    SetCursorPos(self.center.0, self.center.1);
                }
                Some(Frame::Move {
                    dx: dx.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16,
                    dy: dy.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16,
                })
            }
            WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => Some(Frame::Button {
                button: 0,
                down: true,
            }),
            WM_LBUTTONUP => Some(Frame::Button {
                button: 0,
                down: false,
            }),
            WM_RBUTTONDOWN | WM_RBUTTONDBLCLK => Some(Frame::Button {
                button: 1,
                down: true,
            }),
            WM_RBUTTONUP => Some(Frame::Button {
                button: 1,
                down: false,
            }),
            WM_MBUTTONDOWN | WM_MBUTTONDBLCLK => Some(Frame::Button {
                button: 2,
                down: true,
            }),
            WM_MBUTTONUP => Some(Frame::Button {
                button: 2,
                down: false,
            }),
            WM_MOUSEWHEEL => {
                let delta = ((msg.wParam >> 16) as u16) as i16;
                (delta != 0).then_some(Frame::Wheel(delta))
            }
            _ => None,
        }
    }

    /// Releases sender capture, unhides the cursor if hidden, and places it just
    /// inside the original sender edge at normalized vertical position `y`.
    pub fn restore(&mut self, placement: Placement, y: u16) {
        self.uncapture();
        self.show_cursor();
        self.armed = false;
        placement.warp(y);
    }

    /// Warps the receiving desktop cursor just inside the specified edge at
    /// normalized vertical position `y`.
    pub fn enter(&mut self, placement: Placement, y: u16) {
        self.motion = Motion::default();
        self.return_armed = false;
        self.entered = Some(Instant::now());
        placement.warp(y);
    }

    pub fn next_step(&self) -> Option<Instant> {
        self.motion.due
    }

    pub fn advance(&mut self, p: Placement, finish: bool) -> Option<u16> {
        let (dx, dy) = self.motion.step(finish)?;
        self.apply_now(Frame::Move { dx, dy }, p)
    }

    /// Spread larger movement bursts over at most three screen updates.
    /// A click or wheel event always lands at the full intended position.
    pub fn apply(&mut self, frame: Frame, p: Placement) -> Option<u16> {
        if let Frame::Move { dx, dy } = frame {
            if self.motion.reverses(dx, dy) {
                if let Some(y) = self.advance(p, true) {
                    return Some(y);
                }
            }
            self.motion.push(dx, dy);
            return self.advance(p, false);
        }
        if let Some(y) = self.advance(p, true) {
            return Some(y);
        }
        self.apply_now(frame, p)
    }

    /// Applies an incoming pointer frame on the receiver. Returns `Some(y)` when
    /// motion hits the specified return edge while no remote button is held.
    fn apply_now(&mut self, frame: Frame, placement: Placement) -> Option<u16> {
        match frame {
            Frame::Move { dx, dy } => {
                if dx == 0 && dy == 0 {
                    return None;
                }
                let pt = cursor_pos()?;
                let rect = virtual_screen();
                let raw_x = pt.x.saturating_add(i32::from(dx));
                let raw_y = pt.y.saturating_add(i32::from(dy));
                let nx = raw_x.clamp(rect.left, rect.right - 1);
                let ny = raw_y.clamp(rect.top, rect.bottom - 1);
                // SAFETY: SetCursorPos accepts any screen coordinates and clamps to monitors.
                unsafe {
                    SetCursorPos(nx, ny);
                }
                let target = POINT { x: raw_x, y: raw_y };
                // Do not turn trackpad jitter or a cursor warp into a reverse
                // crossing. Require a trip into the display and a new approach.
                if placement.distance(target) >= 24 {
                    self.return_armed = true;
                }
                if self.return_armed
                    && self.held == 0
                    && placement.contains(pt)
                    && placement.distance(target) <= 0
                    && placement.distance(target) < placement.distance(pt)
                {
                    self.return_armed = false;
                    if self
                        .entered
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(160))
                    {
                        return None;
                    }
                    return placement.coordinate(target);
                }
                None
            }
            Frame::Button { button, down } => {
                let flag = button_flag(button, down)?;
                let bit = 1u8 << button;
                if down == (self.held & bit != 0) {
                    return None;
                }
                if send_mouse(flag, 0) {
                    if down {
                        self.held |= bit;
                    } else {
                        self.held &= !bit;
                    }
                }
                None
            }
            Frame::Wheel(delta) => {
                if delta != 0 {
                    send_mouse(MOUSEEVENTF_WHEEL, i32::from(delta) as u32);
                }
                None
            }
            _ => None,
        }
    }

    /// Releases any held remote mouse buttons, uncaptures/unclips the cursor,
    /// and restores cursor visibility if hidden.
    pub fn release(&mut self) {
        self.motion = Motion::default();
        for button in 0..3u8 {
            let bit = 1u8 << button;
            if self.held & bit != 0 {
                if let Some(flag) = button_flag(button, false) {
                    if send_mouse(flag, 0) {
                        self.held &= !bit;
                    }
                }
            }
        }
        self.uncapture();
        self.show_cursor();
        self.armed = false;
    }

    fn uncapture(&mut self) {
        if self.raw {
            unsafe {
                relative_mouse(null_mut());
            }
            self.raw = false;
        }
        if self.captured {
            // SAFETY: null unclips cursor; ReleaseCapture is only called if we own capture.
            unsafe {
                ClipCursor(null());
                if GetCapture() == self.hwnd {
                    ReleaseCapture();
                }
            }
            self.captured = false;
            self.hwnd = null_mut();
        }
    }

    fn hide_cursor(&mut self) {
        if !self.hidden {
            // SAFETY: ShowCursor adjusts the thread's cursor visibility counter.
            while unsafe { ShowCursor(0) } >= 0 {}
            self.hidden = true;
        }
    }

    fn show_cursor(&mut self) {
        if self.hidden {
            // SAFETY: ShowCursor adjusts the thread's cursor visibility counter.
            while unsafe { ShowCursor(1) } < 0 {}
            self.hidden = false;
        }
    }
}

// Store only the displacement still owed. New samples update the target
// without extending a queue of obsolete cursor positions.
#[derive(Default, Debug)]
struct Motion {
    x: i32,
    y: i32,
    steps: i32,
    due: Option<Instant>,
}

impl Motion {
    const INTERVAL: Duration = Duration::from_micros(3500);

    fn reverses(&self, x: i16, y: i16) -> bool {
        self.x.signum() * i32::from(x) < 0 || self.y.signum() * i32::from(y) < 0
    }

    fn push(&mut self, dx: i16, dy: i16) {
        self.x += i32::from(dx);
        self.y += i32::from(dy);
        self.steps = if self.x.abs().max(self.y.abs()) < 4 {
            1
        } else {
            3
        };
        self.due.get_or_insert_with(Instant::now);
    }

    fn step(&mut self, finish: bool) -> Option<(i16, i16)> {
        let due = self.due?;
        let now = Instant::now();
        if !finish && now < due {
            return None;
        }
        if finish || now.duration_since(due) >= Self::INTERVAL {
            self.steps = 1;
        }
        let dx = (self.x / self.steps).clamp(i16::MIN as i32, i16::MAX as i32);
        let dy = (self.y / self.steps).clamp(i16::MIN as i32, i16::MAX as i32);
        self.x -= dx;
        self.y -= dy;
        self.steps = (self.steps - 1).max(1);
        self.due = if self.x == 0 && self.y == 0 {
            None
        } else {
            Some(now + Self::INTERVAL)
        };
        Some((dx as i16, dy as i16))
    }
}

impl Drop for Pointer {
    fn drop(&mut self) {
        self.release();
    }
}

fn virtual_screen() -> RECT {
    // SAFETY: GetSystemMetrics takes constant metric indices and has no preconditions.
    unsafe {
        let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        RECT {
            left,
            top,
            right: left + width,
            bottom: top + height,
        }
    }
}

fn cursor_pos() -> Option<POINT> {
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: `pt` is a valid writable `POINT`.
    (unsafe { GetCursorPos(&mut pt) } != 0).then_some(pt)
}

fn any_button_down() -> bool {
    // SAFETY: GetAsyncKeyState queries current asynchronous virtual-key state.
    unsafe {
        GetAsyncKeyState(i32::from(VK_LBUTTON)) < 0
            || GetAsyncKeyState(i32::from(VK_RBUTTON)) < 0
            || GetAsyncKeyState(i32::from(VK_MBUTTON)) < 0
    }
}

impl Placement {
    fn boundary(self) -> i32 {
        match self.edge {
            0 => self.rect.left,
            1 => self.rect.right - 1,
            2 => self.rect.top,
            _ => self.rect.bottom - 1,
        }
    }

    fn contains(self, pt: POINT) -> bool {
        (self.rect.left..self.rect.right).contains(&pt.x)
            && (self.rect.top..self.rect.bottom).contains(&pt.y)
    }

    fn distance(self, pt: POINT) -> i32 {
        let axis = if self.edge < 2 { pt.x } else { pt.y };
        if self.edge % 2 == 0 {
            axis - self.boundary()
        } else {
            self.boundary() - axis
        }
    }

    fn coordinate(self, pt: POINT) -> Option<u16> {
        let along = if self.edge < 2 { pt.y } else { pt.x };
        if !(self.start..=self.end).contains(&along) {
            return None;
        }
        let span = i64::from((self.end - self.start).max(1));
        Some(((i64::from(along - self.start) * 65535 + span / 2) / span) as u16)
    }

    fn warp(self, fraction: u16) {
        let axis = self.boundary() + if self.edge % 2 == 0 { INSET } else { -INSET };
        let along = self.start
            + ((i64::from(self.end - self.start) * i64::from(fraction) + 32767) / 65535) as i32;
        let (x, y) = if self.edge < 2 {
            (axis, along)
        } else {
            (along, axis)
        };
        unsafe {
            SetCursorPos(x, y);
        }
    }
}

fn button_flag(button: u8, down: bool) -> Option<MOUSE_EVENT_FLAGS> {
    match (button, down) {
        (0, true) => Some(MOUSEEVENTF_LEFTDOWN),
        (0, false) => Some(MOUSEEVENTF_LEFTUP),
        (1, true) => Some(MOUSEEVENTF_RIGHTDOWN),
        (1, false) => Some(MOUSEEVENTF_RIGHTUP),
        (2, true) => Some(MOUSEEVENTF_MIDDLEDOWN),
        (2, false) => Some(MOUSEEVENTF_MIDDLEUP),
        _ => None,
    }
}

fn send_mouse(flags: MOUSE_EVENT_FLAGS, data: u32) -> bool {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: crate::output::REMOTE_TAG,
            },
        },
    };
    // SAFETY: `input` is an initialized `INPUT_MOUSE` record of `size_of::<INPUT>()` bytes.
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) == 1 }
}
