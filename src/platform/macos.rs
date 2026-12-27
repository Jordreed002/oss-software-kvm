//! macOS: one active `CGEventTap` on its own run-loop thread sees all local
//! input. While sharing it swallows the shared devices' events and forwards
//! them; otherwise it only handles the share shortcut. The local pointer is frozen
//! with `CGAssociateMouseAndMouseCursorPosition` and hidden while the mouse is
//! shared. Injection posts tagged Quartz events at the HID tap so this machine
//! never forwards its own input.

use super::{shortcut::Shortcut, CaptureError, Captured, Platform, Sink};
use crate::core::{
    keymap,
    proto::{Display, Inputs, REMOTE_TAG},
};
use core_foundation::{
    base::TCFType,
    boolean::CFBoolean,
    dictionary::CFDictionary,
    string::{CFString, CFStringRef},
};
use core_graphics::{display::CGDisplay, geometry::CGPoint};
use std::{
    ffi::{c_char, c_void},
    process::Command,
    ptr::null_mut,
    sync::{
        atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const PERMISSION_HINT: &str =
    "Switchboard needs Accessibility access to share and receive input. \
Allow Switchboard in System Settings → Privacy & Security → Accessibility, then return here.";

// ------------------------------------------------------------------ FFI

type CFTypeRef = *const c_void;
type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;
type CFMachPortRef = *mut c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
type TapCallback = unsafe extern "C" fn(*mut c_void, u32, CGEventRef, *mut c_void) -> CGEventRef;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventTapCreate(
        tap: u32,
        place: u32,
        options: u32,
        events_of_interest: u64,
        callback: TapCallback,
        user_info: *mut c_void,
    ) -> CFMachPortRef;
    fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(source: CGEventSourceRef, key: u16, down: bool) -> CGEventRef;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        kind: u32,
        at: CGPoint,
        button: u32,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent2(
        source: CGEventSourceRef,
        units: u32,
        count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventSetLocation(event: CGEventRef, at: CGPoint);
    fn CGEventSetType(event: CGEventRef, kind: u32);
    fn CGEventGetFlags(event: CGEventRef) -> u64;
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    fn CGEventGetDoubleValueField(event: CGEventRef, field: u32) -> f64;
    fn CGEventPost(tap: u32, event: CGEventRef);
    fn CGEventSourceCreate(state: i32) -> CGEventSourceRef;
    fn CGEventSourceSetLocalEventsSuppressionInterval(source: CGEventSourceRef, seconds: f64);
    fn CGEventSourceButtonState(state: i32, button: u32) -> bool;
    fn CGEventSourceFlagsState(state: i32) -> u64;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn AXIsProcessTrustedWithOptions(options: *const c_void) -> u8;
    static kAXTrustedCheckOptionPrompt: CFStringRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFMachPortCreateRunLoopSource(
        alloc: *const c_void,
        port: CFMachPortRef,
        order: isize,
    ) -> CFRunLoopSourceRef;
    fn CFMachPortInvalidate(port: CFMachPortRef);
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRunInMode(mode: CFStringRef, seconds: f64, return_after_source_handled: u8) -> i32;
    static kCFRunLoopCommonModes: CFStringRef;
    static kCFRunLoopDefaultMode: CFStringRef;
}

// Quartz constants (CGEventTypes.h).
const TAP_HID: u32 = 0;
const HEAD_INSERT: u32 = 0;
const TAP_DEFAULT: u32 = 0;
const STATE_PRIVATE: i32 = -1;
const STATE_COMBINED: i32 = 0;
const STATE_HID: i32 = 1;

const LEFT_DOWN: u32 = 1;
const LEFT_UP: u32 = 2;
const RIGHT_DOWN: u32 = 3;
const RIGHT_UP: u32 = 4;
const MOUSE_MOVED: u32 = 5;
const LEFT_DRAGGED: u32 = 6;
const RIGHT_DRAGGED: u32 = 7;
const KEY_DOWN: u32 = 10;
const KEY_UP: u32 = 11;
const FLAGS_CHANGED: u32 = 12;
const SCROLL: u32 = 22;
const OTHER_DOWN: u32 = 25;
const OTHER_UP: u32 = 26;
const OTHER_DRAGGED: u32 = 27;
const DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
const DISABLED_BY_USER: u32 = 0xFFFF_FFFF;

const FIELD_CLICK_STATE: u32 = 1;
const FIELD_BUTTON_NUMBER: u32 = 3;
const FIELD_DELTA_X: u32 = 4;
const FIELD_DELTA_Y: u32 = 5;
const FIELD_AUTOREPEAT: u32 = 8;
const FIELD_KEYCODE: u32 = 9;
const FIELD_USER_DATA: u32 = 42;
const FIELD_SCROLL_CONTINUOUS: u32 = 88;
const FIELD_SCROLL_FIXED_1: u32 = 93;
const FIELD_SCROLL_FIXED_2: u32 = 94;
const FIELD_SCROLL_POINT_1: u32 = 96;
const FIELD_SCROLL_POINT_2: u32 = 97;
const SCROLL_LINE: u32 = 1;

const FLAG_SHIFT: u64 = 0x0002_0000;
const FLAG_CONTROL: u64 = 0x0004_0000;
const FLAG_ALTERNATE: u64 = 0x0008_0000;
const FLAG_COMMAND: u64 = 0x0010_0000;

const EVENT_MASK: u64 = {
    let types = [
        LEFT_DOWN,
        LEFT_UP,
        RIGHT_DOWN,
        RIGHT_UP,
        MOUSE_MOVED,
        LEFT_DRAGGED,
        RIGHT_DRAGGED,
        KEY_DOWN,
        KEY_UP,
        FLAGS_CHANGED,
        SCROLL,
        OTHER_DOWN,
        OTHER_UP,
        OTHER_DRAGGED,
    ];
    let mut mask = 0u64;
    let mut i = 0;
    while i < types.len() {
        mask |= 1 << types[i];
        i += 1;
    }
    mask
};

const KEY_ESCAPE: u16 = 53;
const KEY_CAPS_LOCK: u16 = 57;
const KEY_COMMAND: u16 = 55;
const KEY_CONTROL: u16 = 59;
const KEY_Q: u16 = 12;
const DOUBLE_CLICK: Duration = Duration::from_millis(500);

// ------------------------------------------------------------------ keyboard

// Key tables live in `core::keymap`, shared with the other platforms.

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    /// Counts as local user activity: wakes the display, resets idle timers.
    fn IOPMAssertionDeclareUserActivity(name: CFStringRef, user_type: u32, id: *mut u32) -> i32;
}

extern "C" {
    fn CGSessionCopyCurrentDictionary() -> core_foundation::dictionary::CFDictionaryRef;
}

#[link(name = "Carbon", kind = "framework")]
extern "C" {
    fn LMGetKbdType() -> u8;
    fn KBGetLayoutType(keyboard_type: i16) -> u32;
}

/// `kKeyboardISO` ('ISO '): macOS reports the two keys left of 1 and Z
/// swapped on ISO keyboards.
const KEYBOARD_ISO: u32 = u32::from_be_bytes(*b"ISO ");

static ISO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn detect_iso() {
    // SAFETY: plain Carbon queries without arguments that need ownership.
    let iso = unsafe { KBGetLayoutType(i16::from(LMGetKbdType())) } == KEYBOARD_ISO;
    ISO.store(iso, std::sync::atomic::Ordering::Relaxed);
}

fn physical(key: u16) -> u16 {
    if ISO.load(std::sync::atomic::Ordering::Relaxed) {
        keymap::mac_iso_swap(key)
    } else {
        key
    }
}

fn scan_of(key: u16) -> Option<u16> {
    keymap::mac_to_scan(physical(key))
}

fn key_of(scan: u16) -> Option<u16> {
    keymap::scan_to_mac(scan).map(physical)
}

/// Device-dependent mask (distinguishes sides) and generic flag per modifier.
fn modifier(key: u16) -> Option<(u64, u64)> {
    Some(match key {
        59 => (0x01, FLAG_CONTROL),
        62 => (0x2000, FLAG_CONTROL),
        56 => (0x02, FLAG_SHIFT),
        60 => (0x04, FLAG_SHIFT),
        55 => (0x08, FLAG_COMMAND),
        54 => (0x10, FLAG_COMMAND),
        58 => (0x20, FLAG_ALTERNATE),
        61 => (0x40, FLAG_ALTERNATE),
        _ => return None,
    })
}

// ------------------------------------------------------------------ helpers

fn trusted() -> bool {
    // SAFETY: plain query.
    unsafe { AXIsProcessTrusted() != 0 }
}

/// Ask macOS to list Switchboard under Accessibility (shows the system prompt).
fn prompt_trust() {
    // SAFETY: kAXTrustedCheckOptionPrompt is a constant CFString owned by HIServices.
    let key = unsafe { CFString::wrap_under_get_rule(kAXTrustedCheckOptionPrompt) };
    let options = CFDictionary::from_CFType_pairs(&[(key, CFBoolean::true_value())]);
    // SAFETY: a valid CFDictionary for the duration of the call.
    unsafe {
        AXIsProcessTrustedWithOptions(options.as_concrete_TypeRef() as *const c_void);
    }
}

/// Let `CGDisplayHideCursor` work while another app is frontmost. Private
/// CGS API (as Barrier / Input Leap use); resolved at runtime so a missing
/// symbol only leaves the cursor visible.
fn allow_background_cursor_hiding() {
    type DefaultConnection = unsafe extern "C" fn() -> i32;
    type SetProperty = unsafe extern "C" fn(i32, i32, CFStringRef, CFTypeRef) -> i32;
    // SAFETY: dlsym lookups; the functions are called only if found, with
    // the documented-by-convention signatures.
    unsafe {
        let conn = libc::dlsym(libc::RTLD_DEFAULT, c"_CGSDefaultConnection".as_ptr());
        let set = libc::dlsym(libc::RTLD_DEFAULT, c"CGSSetConnectionProperty".as_ptr());
        if conn.is_null() || set.is_null() {
            return;
        }
        let conn: DefaultConnection = std::mem::transmute::<*mut c_void, DefaultConnection>(conn);
        let set: SetProperty = std::mem::transmute::<*mut c_void, SetProperty>(set);
        let id = conn();
        let key = CFString::from_static_string("SetsCursorInBackground");
        set(
            id,
            id,
            key.as_concrete_TypeRef(),
            CFBoolean::true_value().as_CFTypeRef(),
        );
    }
}

pub(super) fn open_url(url: &str) -> bool {
    Command::new("/usr/bin/open")
        .arg(url)
        .status()
        .is_ok_and(|s| s.success())
}

pub fn open_display_settings() -> bool {
    open_url("x-apple.systempreferences:com.apple.Displays-Settings.extension")
}

pub fn open_permission_settings() -> bool {
    open_url("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
}

pub fn machine_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable for its full length.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut c_char, buf.len()) } == 0;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = if ok {
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        String::new()
    };
    let name = name
        .strip_suffix(".local")
        .unwrap_or(&name)
        .trim()
        .to_string();
    if name.is_empty() {
        "Mac".into()
    } else {
        name
    }
}

fn point((x, y): (i32, i32)) -> CGPoint {
    CGPoint::new(f64::from(x), f64::from(y))
}

// ------------------------------------------------------------------ shared state

/// State the tap callback owns; reset by the engine at capture/release.
#[derive(Default)]
struct TapState {
    /// Bit `keycode` is set for keys forwarded down and not yet up.
    sent: u128,
    /// Fractional wheel units not yet forwarded (x, y).
    wheel: (f64, f64),
}

struct Shared {
    sink: Sink,
    /// 0 while idle, else `Inputs as u8 + 1`.
    inputs: AtomicU8,
    hotkey: Shortcut,
    lost: AtomicBool,
    quit: AtomicBool,
    /// The installed tap (CFMachPortRef), null until permission allowed it.
    tap: AtomicPtr<c_void>,
    state: Mutex<TapState>,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, TapState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lose(&self) {
        if !self.lost.swap(true, Ordering::AcqRel) {
            (self.sink)(Captured::Lost);
        }
    }

    /// Handles one tapped event; true when it must be swallowed.
    unsafe fn handle(&self, kind: u32, event: CGEventRef) -> bool {
        let mode = self.inputs.load(Ordering::Acquire);
        if matches!(kind, KEY_DOWN | KEY_UP | FLAGS_CHANGED) {
            let key = CGEventGetIntegerValueField(event, FIELD_KEYCODE) as u16;
            let fresh_down =
                kind == KEY_DOWN && CGEventGetIntegerValueField(event, FIELD_AUTOREPEAT) == 0;
            if kind != FLAGS_CHANGED && self.hotkey.handle(key, fresh_down, &self.sink) {
                return true;
            }
            if mode == 0 {
                return false;
            }
            if key == KEY_ESCAPE && kind != FLAGS_CHANGED {
                if fresh_down {
                    (self.sink)(Captured::Escape);
                }
                return true;
            }
            if !Inputs::from_index(mode - 1).keys() {
                return false;
            }
            return self.key(kind, key, event);
        }
        if mode == 0 || !Inputs::from_index(mode - 1).mouse() {
            return false;
        }
        let send = |c: Captured| (self.sink)(c);
        match kind {
            MOUSE_MOVED | LEFT_DRAGGED | RIGHT_DRAGGED | OTHER_DRAGGED => {
                let dx = CGEventGetIntegerValueField(event, FIELD_DELTA_X) as i32;
                let dy = CGEventGetIntegerValueField(event, FIELD_DELTA_Y) as i32;
                if dx != 0 || dy != 0 {
                    send(Captured::Move { dx, dy });
                }
            }
            LEFT_DOWN | LEFT_UP => send(Captured::Button {
                button: 0,
                down: kind == LEFT_DOWN,
            }),
            RIGHT_DOWN | RIGHT_UP => send(Captured::Button {
                button: 1,
                down: kind == RIGHT_DOWN,
            }),
            OTHER_DOWN | OTHER_UP => {
                let button = CGEventGetIntegerValueField(event, FIELD_BUTTON_NUMBER);
                if (2..=4).contains(&button) {
                    send(Captured::Button {
                        button: button as u8,
                        down: kind == OTHER_DOWN,
                    });
                }
            }
            SCROLL => {
                // Trackpads report points, wheels report lines (as the
                // Swift sender: precise * 3, lines * 120). Axis 2 is
                // positive to the left; the protocol is positive right.
                let (x, y) = if CGEventGetIntegerValueField(event, FIELD_SCROLL_CONTINUOUS) != 0 {
                    (
                        -(CGEventGetIntegerValueField(event, FIELD_SCROLL_POINT_2) as f64) * 3.0,
                        CGEventGetIntegerValueField(event, FIELD_SCROLL_POINT_1) as f64 * 3.0,
                    )
                } else {
                    (
                        -CGEventGetDoubleValueField(event, FIELD_SCROLL_FIXED_2) * 120.0,
                        CGEventGetDoubleValueField(event, FIELD_SCROLL_FIXED_1) * 120.0,
                    )
                };
                let (dx, dy) = {
                    let mut st = self.state();
                    st.wheel.0 += x;
                    st.wheel.1 += y;
                    let dx = st.wheel.0.trunc();
                    let dy = st.wheel.1.trunc();
                    st.wheel.0 -= dx;
                    st.wheel.1 -= dy;
                    (dx as i32, dy as i32)
                };
                if dx != 0 || dy != 0 {
                    send(Captured::Wheel { dx, dy });
                }
            }
            _ => return false,
        }
        true
    }

    unsafe fn key(&self, kind: u32, key: u16, event: CGEventRef) -> bool {
        let Some(scan) = scan_of(key) else {
            return true;
        };
        let send = |down: bool| (self.sink)(Captured::Key { scan, down });
        if key == KEY_CAPS_LOCK {
            // flagsChanged only reports the toggle; send a full press.
            send(true);
            send(false);
            return true;
        }
        let down = if kind == FLAGS_CHANGED {
            let Some((mask, _)) = modifier(key) else {
                return true;
            };
            CGEventGetFlags(event) & mask != 0
        } else {
            kind == KEY_DOWN
        };
        let bit = 1u128 << key;
        {
            let mut st = self.state();
            if down {
                if kind == FLAGS_CHANGED && st.sent & bit != 0 {
                    return true;
                }
                st.sent |= bit;
            } else if st.sent & bit == 0 {
                // Pressed before capture began: let this machine see the up.
                return false;
            } else {
                st.sent &= !bit;
            }
        }
        send(down);
        true
    }
}

unsafe extern "C" fn tap_callback(
    _proxy: *mut c_void,
    kind: u32,
    event: CGEventRef,
    info: *mut c_void,
) -> CGEventRef {
    let shared = &*(info as *const Shared);
    if kind == DISABLED_BY_TIMEOUT || kind == DISABLED_BY_USER {
        let tap = shared.tap.load(Ordering::Acquire);
        if !tap.is_null() {
            CGEventTapEnable(tap, true);
        }
        if shared.inputs.load(Ordering::Acquire) != 0 {
            shared.lose();
        }
        return event;
    }
    if event.is_null() || CGEventGetIntegerValueField(event, FIELD_USER_DATA) == REMOTE_TAG as i64 {
        return event;
    }
    if shared.handle(kind, event) {
        null_mut()
    } else {
        event
    }
}

fn tap_thread(shared: Arc<Shared>) {
    let info = Arc::as_ptr(&shared) as *mut c_void;
    // Permission may be granted later: keep trying until the tap exists.
    let port = loop {
        if shared.quit.load(Ordering::Acquire) {
            return;
        }
        if trusted() {
            // SAFETY: `info` stays valid while this thread holds `shared`.
            let port = unsafe {
                CGEventTapCreate(
                    TAP_HID,
                    HEAD_INSERT,
                    TAP_DEFAULT,
                    EVENT_MASK,
                    tap_callback,
                    info,
                )
            };
            if !port.is_null() {
                break port;
            }
        }
        thread::sleep(Duration::from_secs(1));
    };
    // SAFETY: standard run-loop setup for a mach-port tap on this thread.
    unsafe {
        let source = CFMachPortCreateRunLoopSource(null_mut(), port, 0);
        if source.is_null() {
            CFMachPortInvalidate(port);
            CFRelease(port);
            return;
        }
        CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopCommonModes);
        shared.tap.store(port, Ordering::Release);
        CGEventTapEnable(port, true);
        while !shared.quit.load(Ordering::Acquire) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1.0, 0);
        }
        shared.tap.store(null_mut(), Ordering::Release);
        CGEventTapEnable(port, false);
        CFMachPortInvalidate(port);
        CFRelease(source);
        CFRelease(port);
    }
}

// ------------------------------------------------------------------ platform

struct Click {
    button: u8,
    time: Instant,
    at: (i32, i32),
    count: i64,
}

pub struct Mac {
    shared: Arc<Shared>,
    source: CGEventSourceRef,
    /// Bit `keycode` is set while that injected key is down.
    held: u128,
    /// Injected buttons in press order; the last one drives drag events.
    buttons: Vec<u8>,
    last_click: Option<Click>,
    wheel: (i32, i32),
    frozen: bool,
    hidden: bool,
    /// Reused by every user-activity declaration; 0 until the first.
    activity: u32,
}

pub fn create(sink: Sink) -> Box<dyn Platform> {
    detect_iso();
    if !trusted() {
        prompt_trust();
    }
    allow_background_cursor_hiding();
    let shared = Arc::new(Shared {
        sink,
        inputs: AtomicU8::new(0),
        hotkey: Shortcut::default(),
        lost: AtomicBool::new(false),
        quit: AtomicBool::new(false),
        tap: AtomicPtr::new(null_mut()),
        state: Mutex::new(TapState::default()),
    });
    let tap_shared = shared.clone();
    let _ = thread::Builder::new()
        .name("event-tap".into())
        .spawn(move || tap_thread(tap_shared));
    // SAFETY: plain creation; a null source is valid for event creation.
    let source = unsafe {
        let source = CGEventSourceCreate(STATE_PRIVATE);
        if !source.is_null() {
            CGEventSourceSetLocalEventsSuppressionInterval(source, 0.0);
        }
        source
    };
    Box::new(Mac {
        shared,
        source,
        held: 0,
        buttons: Vec::new(),
        last_click: None,
        wheel: (0, 0),
        frozen: false,
        hidden: false,
        activity: 0,
    })
}

impl Mac {
    /// Union of held injected modifiers, generic and side-specific bits.
    fn key_flags(&self) -> u64 {
        (0..128u16)
            .filter(|&k| self.held & (1u128 << k) != 0)
            .filter_map(modifier)
            .fold(0, |flags, (side, flag)| flags | side | flag)
    }

    /// Tags and posts an event at the HID tap, then releases it.
    unsafe fn post(&self, event: CGEventRef) {
        CGEventSetIntegerValueField(event, FIELD_USER_DATA, REMOTE_TAG as i64);
        CGEventPost(TAP_HID, event);
        CFRelease(event);
    }

    fn mouse(&self, kind: u32, at: (i32, i32), button: u8, dx: i32, dy: i32) {
        let cg_button = u32::from(button.min(2));
        // SAFETY: the event is checked for null and released by `post`.
        unsafe {
            let event = CGEventCreateMouseEvent(self.source, kind, point(at), cg_button);
            if event.is_null() {
                return;
            }
            CGEventSetFlags(event, self.key_flags() | CGEventSourceFlagsState(STATE_HID));
            CGEventSetIntegerValueField(event, FIELD_BUTTON_NUMBER, i64::from(button));
            CGEventSetIntegerValueField(event, FIELD_DELTA_X, i64::from(dx));
            CGEventSetIntegerValueField(event, FIELD_DELTA_Y, i64::from(dy));
            if kind != MOUSE_MOVED {
                if let Some(click) = self.last_click.as_ref().filter(|c| c.button == button) {
                    CGEventSetIntegerValueField(event, FIELD_CLICK_STATE, click.count);
                }
            }
            self.post(event);
        }
    }

    fn post_key(&mut self, key: u16, down: bool) -> bool {
        let bit = 1u128 << key;
        let was = self.held & bit != 0;
        let is_modifier = modifier(key).is_some();
        if (down && was && is_modifier) || (!down && !was) {
            return true;
        }
        // SAFETY: the event is checked for null and released by `post`.
        unsafe {
            let event = CGEventCreateKeyboardEvent(self.source, key, down);
            if event.is_null() {
                return false;
            }
            if down {
                self.held |= bit;
            } else {
                self.held &= !bit;
            }
            if is_modifier || key == KEY_CAPS_LOCK {
                CGEventSetType(event, FLAGS_CHANGED);
            }
            CGEventSetFlags(event, self.key_flags());
            if down && was {
                CGEventSetIntegerValueField(event, FIELD_AUTOREPEAT, 1);
            }
            self.post(event);
        }
        true
    }

    fn show_cursor(&mut self) {
        if self.hidden {
            let _ = CGDisplay::main().show_cursor();
            self.hidden = false;
        }
    }
}

impl Platform for Mac {
    fn displays(&mut self) -> Vec<Display> {
        let main = CGDisplay::main().id;
        let mut v: Vec<Display> = CGDisplay::active_displays()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| {
                let b = CGDisplay::new(id).bounds();
                let (w, h) = (b.size.width.round() as i32, b.size.height.round() as i32);
                (w > 0 && h > 0).then(|| Display {
                    x: b.origin.x.round() as i32,
                    y: b.origin.y.round() as i32,
                    w,
                    h,
                    primary: id == main,
                })
            })
            .collect();
        v.sort_by_key(|d| (d.x, d.y));
        v.dedup();
        v
    }

    fn scale_hint(&mut self) -> f64 {
        CGDisplay::main()
            .display_mode()
            .map(|m| m.pixel_width() as f64 / m.width().max(1) as f64)
            .filter(|s| s.is_finite() && *s >= 1.0)
            .unwrap_or(1.0)
    }

    fn cursor(&mut self) -> Option<(i32, i32)> {
        // SAFETY: a null-source event only carries the current location.
        unsafe {
            let event = CGEventCreate(null_mut());
            if event.is_null() {
                return None;
            }
            let at = CGEventGetLocation(event);
            CFRelease(event);
            Some((at.x.floor() as i32, at.y.floor() as i32))
        }
    }

    fn buttons_down(&mut self) -> bool {
        // SAFETY: plain state queries.
        (0..5).any(|b| unsafe { CGEventSourceButtonState(STATE_COMBINED, b) })
    }

    fn capture(&mut self, inputs: Inputs) -> Result<(), CaptureError> {
        if !trusted() {
            return Err(PERMISSION_HINT);
        }
        if self.shared.tap.load(Ordering::Acquire).is_null() {
            return Err("Input capture isn’t ready. Try again shortly. If it persists, restart Switchboard.");
        }
        *self.shared.state() = TapState::default();
        self.shared.lost.store(false, Ordering::Release);
        self.shared
            .inputs
            .store(inputs as u8 + 1, Ordering::Release);
        if inputs.mouse() {
            if CGDisplay::associate_mouse_and_mouse_cursor_position(false).is_err() {
                self.shared.inputs.store(0, Ordering::Release);
                return Err("Unable to capture the mouse. Try again.");
            }
            self.frozen = true;
            if !self.hidden {
                self.hidden = CGDisplay::main().hide_cursor().is_ok();
            }
        }
        Ok(())
    }

    fn release(&mut self, warp: Option<(i32, i32)>) {
        self.shared.inputs.store(0, Ordering::Release);
        if let Some(at) = warp {
            let _ = CGDisplay::warp_mouse_cursor_position(point(at));
        }
        if self.frozen || warp.is_some() {
            // Re-associating also ends the warp's local-event suppression.
            let _ = CGDisplay::associate_mouse_and_mouse_cursor_position(true);
            self.frozen = false;
        }
        self.show_cursor();
        *self.shared.state() = TapState::default();
    }

    fn set_hotkey(&mut self, key: Option<u8>) -> bool {
        // The tap starts asynchronously, including after Accessibility is
        // granted. Store the binding now so its first event sees the key.
        self.shared.hotkey.set(key, key_of, |_| trusted())
    }

    fn warp(&mut self, at: (i32, i32)) {
        let _ = CGDisplay::warp_mouse_cursor_position(point(at));
        if !self.frozen {
            let _ = CGDisplay::associate_mouse_and_mouse_cursor_position(true);
        }
        self.mouse(MOUSE_MOVED, at, 0, 0, 0);
    }

    fn motion(&mut self, at: (i32, i32), dx: i32, dy: i32) {
        let (kind, button) = match self.buttons.last() {
            Some(0) => (LEFT_DRAGGED, 0),
            Some(1) => (RIGHT_DRAGGED, 1),
            Some(&b) => (OTHER_DRAGGED, b),
            None => (MOUSE_MOVED, 0),
        };
        self.mouse(kind, at, button, dx, dy);
    }

    fn button(&mut self, at: (i32, i32), button: u8, down: bool) {
        if button > 4 || down == self.buttons.contains(&button) {
            return;
        }
        if down {
            let now = Instant::now();
            let count = match &self.last_click {
                Some(c)
                    if c.button == button
                        && now.duration_since(c.time) <= DOUBLE_CLICK
                        && (c.at.0 - at.0).abs() < 4
                        && (c.at.1 - at.1).abs() < 4 =>
                {
                    c.count + 1
                }
                _ => 1,
            };
            self.last_click = Some(Click {
                button,
                time: now,
                at,
                count,
            });
            self.buttons.push(button);
        } else {
            self.buttons.retain(|&b| b != button);
        }
        let kind = match (button, down) {
            (0, true) => LEFT_DOWN,
            (0, false) => LEFT_UP,
            (1, true) => RIGHT_DOWN,
            (1, false) => RIGHT_UP,
            (_, true) => OTHER_DOWN,
            (_, false) => OTHER_UP,
        };
        self.mouse(kind, at, button, 0, 0);
    }

    fn wheel(&mut self, at: (i32, i32), dx: i32, dy: i32) {
        self.wheel.0 += dx;
        self.wheel.1 += dy;
        let (lx, ly) = (self.wheel.0 / 120, self.wheel.1 / 120);
        self.wheel.0 %= 120;
        self.wheel.1 %= 120;
        if lx == 0 && ly == 0 {
            return;
        }
        // SAFETY: the event is checked for null and released by `post`.
        unsafe {
            // Axis 2 is positive to the left.
            let event = CGEventCreateScrollWheelEvent2(self.source, SCROLL_LINE, 2, ly, -lx, 0);
            if event.is_null() {
                return;
            }
            CGEventSetLocation(event, point(at));
            CGEventSetFlags(event, self.key_flags() | CGEventSourceFlagsState(STATE_HID));
            self.post(event);
        }
    }

    /// A repeated make is posted with the autorepeat flag; modifiers are
    /// posted as flagsChanged. A break for a key not pressed is ignored.
    fn key(&mut self, scan: u16, down: bool) -> bool {
        match key_of(scan) {
            Some(key) => self.post_key(key, down),
            None => true,
        }
    }

    fn release_injected(&mut self) {
        let held: Vec<u16> = (0..128u16)
            .filter(|&k| self.held & (1u128 << k) != 0)
            .collect();
        for &key in held.iter().filter(|&&k| modifier(k).is_none()) {
            self.post_key(key, false);
        }
        for &key in held.iter().filter(|&&k| modifier(k).is_some()) {
            self.post_key(key, false);
        }
        let at = self.cursor().unwrap_or((0, 0));
        for button in std::mem::take(&mut self.buttons).into_iter().rev() {
            self.buttons.push(button);
            self.button(at, button, false);
        }
        self.last_click = None;
        self.wheel = (0, 0);
    }

    fn permitted(&mut self) -> bool {
        trusted()
    }

    fn startup_ready(&mut self) -> bool {
        // A new installation can legitimately be waiting for Accessibility.
        // Once granted, the event tap must actually have started.
        !trusted() || !self.shared.tap.load(Ordering::Acquire).is_null()
    }

    fn user_active(&mut self) {
        let name = CFString::from_static_string("Switchboard");
        // SAFETY: a valid CFString; `activity` is ours to update.
        unsafe {
            IOPMAssertionDeclareUserActivity(name.as_concrete_TypeRef(), 0, &mut self.activity);
        }
    }

    fn locked(&mut self) -> Option<bool> {
        // SAFETY: a Copy-rule dictionary, owned by the wrapper once non-null.
        let session: CFDictionary<CFString, core_foundation::base::CFType> = unsafe {
            let raw = CGSessionCopyCurrentDictionary();
            if raw.is_null() {
                return None;
            }
            CFDictionary::wrap_under_create_rule(raw)
        };
        let key = CFString::from_static_string("CGSSessionScreenIsLocked");
        Some(
            session
                .find(&key)
                .and_then(|v| v.downcast::<CFBoolean>())
                .is_some_and(bool::from),
        )
    }

    fn lock_screen(&mut self) -> bool {
        if !trusted() {
            return false;
        }
        // Control-Command-Q, the system's Lock Screen shortcut.
        // Never post Q after a failed modifier, and always attempt every release.
        let mut issued = self.post_key(KEY_CONTROL, true)
            && self.post_key(KEY_COMMAND, true)
            && self.post_key(KEY_Q, true);
        for key in [KEY_Q, KEY_COMMAND, KEY_CONTROL] {
            issued &= self.post_key(key, false);
        }
        issued
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        self.release_injected();
        self.release(None);
        self.shared.quit.store(true, Ordering::Release);
        if !self.source.is_null() {
            // SAFETY: created by CGEventSourceCreate and owned here.
            unsafe { CFRelease(self.source) };
        }
    }
}
