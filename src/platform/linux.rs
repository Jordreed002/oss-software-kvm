//! Linux: evdev reader threads watch every keyboard, mouse and touchpad
//! (non-grabbed, so the share shortcut works at any time) and `EVIOCGRAB` the
//! shared devices while sharing. Injection goes through two uinput devices:
//! a keyboard and an absolute pointer whose range spans the desktop, so the
//! engine's cursor position is authoritative on Wayland as well as X11.
//! Displays and the cursor come from X11 (RandR, QueryPointer) when an X
//! server is reachable; Wayland-only sessions fall back to one display and no
//! cursor (edge crossing off, shortcut and Share input still work).
//!
//! Setup (udev rule for /dev/uinput, `input` group): see linux/README.md.

use super::{shortcut, CaptureError, Captured, Platform, Sink};
use crate::core::proto::{Display, Inputs};
use evdev::{
    raw_stream::RawDevice, uinput::VirtualDevice, AbsInfo, AbsoluteAxisCode, AttributeSet, BusType,
    InputEvent, InputId, KeyCode, PropType, RelativeAxisCode, UinputAbsSetup,
};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering::Relaxed},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use x11rb::{
    connection::{Connection, RequestConnection},
    protocol::{randr::ConnectionExt as _, xproto::ConnectionExt as _},
    rust_connection::RustConnection,
};

pub const PERMISSION_HINT: &str = "Switchboard needs access to /dev/uinput and /dev/input. \
Install linux/60-switchboard.rules, add yourself to the input group, then log out and back in \
(see linux/README.md).";

/// Name prefix of our own uinput devices; readers skip them.
const OWN_PREFIX: &str = "Switchboard";
const KEYBOARD_NAME: &str = "Switchboard virtual input";
const POINTER_NAME: &str = "Switchboard virtual pointer";
const RESCAN: Duration = Duration::from_secs(2);
/// Touchpad motion: screen pixels per millimetre of finger travel.
const TOUCHPAD_PX_PER_MM: f64 = 7.0;
/// Touchpad two-finger scroll: wheel units (120 = one notch) per pixel.
const TOUCHPAD_WHEEL_PER_PX: f64 = 2.0;

// evdev codes used directly.
const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;
const SYN_REPORT: u16 = 0;
const SYN_DROPPED: u16 = 3;
const KEY_ESC: u16 = 1;
const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;
const BTN_FORWARD: u16 = 0x115;
const BTN_BACK: u16 = 0x116;
const BTN_TOUCH: u16 = 0x14a;
const BTN_TOOL_FINGER: u16 = 0x145;
const BTN_TOOL_DOUBLETAP: u16 = 0x14d;
const BTN_TOOL_TRIPLETAP: u16 = 0x14e;
const BTN_TOOL_QUADTAP: u16 = 0x14f;
const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const REL_HWHEEL: u16 = 6;
const REL_WHEEL: u16 = 8;
const REL_WHEEL_HI_RES: u16 = 11;
const REL_HWHEEL_HI_RES: u16 = 12;
const ABS_X: u16 = 0;
const ABS_Y: u16 = 1;

/// `_IOW('E', 0x90, int)`
const EVIOCGRAB: u64 = 0x4004_4590;
/// `_IOC(_IOC_READ, 'E', 0x18, 96)`: key state bitmap (KEY_MAX + 1 bits).
const EVIOCGKEY_96: u64 = 0x8060_4518;

// ------------------------------------------------------------------ free fns

pub fn machine_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable for its full length.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
    let from_libc = ok
        .then(|| {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).trim().to_string()
        })
        .filter(|s| !s.is_empty());
    from_libc
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "Linux PC".into())
}

/// Starts a program without waiting for it (reaped on a helper thread).
pub(super) fn spawn_detached(program: &str, args: &[&str]) -> bool {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            thread::spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

pub fn open_display_settings() -> bool {
    const CANDIDATES: [(&str, &[&str]); 5] = [
        ("gnome-control-center", &["display"]),
        ("systemsettings", &["kcm_kscreen"]),
        ("kcmshell6", &["kcm_kscreen"]),
        ("xfce4-display-settings", &[]),
        ("arandr", &[]),
    ];
    CANDIDATES.iter().any(|(p, a)| spawn_detached(p, a))
}

pub fn open_permission_settings() -> bool {
    false
}

// ------------------------------------------------------------- key mapping

// Key tables live in `core::keymap`, shared with the other platforms.

/// evdev key code -> PC set-1 scan code (bit 8 = E0 prefix).
fn scan_of(code: u16) -> Option<u16> {
    crate::core::keymap::evdev_to_scan(code)
}

/// PC set-1 scan code -> evdev key code.
fn code_of(scan: u16) -> Option<u16> {
    crate::core::keymap::scan_to_evdev(scan)
}

fn button_code(button: u8) -> Option<u16> {
    [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA]
        .get(usize::from(button))
        .copied()
}

fn button_index(code: u16) -> Option<u8> {
    Some(match code {
        BTN_LEFT => 0,
        BTN_RIGHT => 1,
        BTN_MIDDLE => 2,
        BTN_SIDE | BTN_BACK => 3,
        BTN_EXTRA | BTN_FORWARD => 4,
        _ => return None,
    })
}

// ------------------------------------------------------- shared capture state

#[derive(Clone, Copy, Default)]
struct Kind {
    keyboard: bool,
    /// Relative mouse.
    mouse: bool,
    touchpad: bool,
    hires_wheel: bool,
    hires_hwheel: bool,
    /// Touchpad pixels per device unit (x, y).
    pad_scale: (f64, f64),
}

impl Kind {
    fn pointer(&self) -> bool {
        self.mouse || self.touchpad
    }

    fn wanted(&self, inputs: Inputs) -> bool {
        (self.keyboard && inputs.keys()) || (self.pointer() && inputs.mouse())
    }
}

// Even pointer-only capture needs an ungrabbed keyboard reader for Esc.
// classify() only marks keyboards that advertise KEY_ESC.
fn capture_devices(
    inputs: Inputs,
    devices: impl Iterator<Item = Kind>,
) -> Result<(), CaptureError> {
    let mut keyboard = false;
    let mut pointer = false;
    for kind in devices {
        keyboard |= kind.keyboard;
        pointer |= kind.pointer();
    }
    if !keyboard {
        return Err("Connect a readable keyboard with Esc so you can return control.");
    }
    if inputs.mouse() && !pointer {
        return Err("No mouse or touchpad was found.");
    }
    Ok(())
}

struct Ctl {
    /// Second handle on the reader's open file description (grab is per description).
    file: File,
    want: bool,
    grabbed: bool,
}

struct Dev {
    kind: Kind,
    /// Native F1 through F12 codes advertised by this keyboard.
    hotkeys: Vec<u16>,
    ino: u64,
    ctl: Mutex<Ctl>,
    /// A grab is wanted but waits for every key/button on the device to be released.
    pending: AtomicBool,
    /// Pointer buttons physically held (bit per button index).
    buttons: AtomicU8,
}

struct Shared {
    sink: Sink,
    /// 0 = not capturing, otherwise `Inputs as u8 + 1`.
    mode: AtomicU8,
    hotkey: shortcut::Shortcut,
    lost: AtomicBool,
    devices: Mutex<HashMap<PathBuf, Arc<Dev>>>,
    /// Event nodes skipped as irrelevant, keyed by inode to notice replacements.
    ignored: Mutex<HashMap<PathBuf, u64>>,
    /// At least one /dev/input/event* node could be opened in the last scan.
    readable: AtomicBool,
}

impl Shared {
    fn inputs(&self) -> Option<Inputs> {
        match self.mode.load(Relaxed) {
            0 => None,
            m => Some(Inputs::from_index(m - 1)),
        }
    }

    fn lose(&self) {
        if self.inputs().is_some() && !self.lost.swap(true, Relaxed) {
            (self.sink)(Captured::Lost);
        }
    }

    fn check_readers(&self, devices: impl Iterator<Item = Kind>) {
        if let Some(inputs) = self.inputs() {
            if capture_devices(inputs, devices).is_err() {
                self.lose();
            }
        }
    }
}

fn ioctl_grab(file: &File, on: bool) -> io::Result<()> {
    // SAFETY: EVIOCGRAB takes an int argument by value on an evdev fd.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), EVIOCGRAB as _, libc::c_int::from(on)) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// True when any key or button on the device is down (touch tool bits ignored).
fn keys_held(file: &File) -> bool {
    let mut bits = [0u8; 96];
    // SAFETY: EVIOCGKEY(96) writes at most 96 bytes into `bits`.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), EVIOCGKEY_96 as _, bits.as_mut_ptr()) };
    if r < 0 {
        return false;
    }
    bits.iter().enumerate().any(|(i, &b)| {
        // Bytes 0x28 and 0x29 hold codes 0x140..=0x14f: BTN_TOOL_* and BTN_TOUCH.
        b != 0 && i != 0x28 && i != 0x29
    })
}

/// Applies `ctl.want` now if no key is held, otherwise leaves it pending.
fn sync_grab(dev: &Dev) -> io::Result<()> {
    let mut ctl = dev.ctl.lock().unwrap_or_else(|e| e.into_inner());
    if ctl.want == ctl.grabbed {
        dev.pending.store(false, Relaxed);
        return Ok(());
    }
    if ctl.want && keys_held(&ctl.file) {
        dev.pending.store(true, Relaxed);
        return Ok(());
    }
    let want = ctl.want;
    dev.pending.store(false, Relaxed);
    match ioctl_grab(&ctl.file, want) {
        Ok(()) => {
            ctl.grabbed = want;
            Ok(())
        }
        Err(e) if !want => {
            // Ungrab failures (device gone) leave nothing to undo.
            ctl.grabbed = false;
            Err(e)
        }
        Err(e) => {
            ctl.want = false;
            Err(e)
        }
    }
}

fn classify(raw: &RawDevice) -> Option<Kind> {
    let name = raw.name().unwrap_or("");
    if name.starts_with(OWN_PREFIX) {
        return None;
    }
    let keys = raw.supported_keys();
    let has_key = |c: u16| keys.is_some_and(|k| k.contains(KeyCode(c)));
    let rel = raw.supported_relative_axes();
    let has_rel = |c: u16| rel.is_some_and(|r| r.contains(RelativeAxisCode(c)));
    let abs = raw.supported_absolute_axes();
    let has_abs = |c: u16| abs.is_some_and(|a| a.contains(AbsoluteAxisCode(c)));
    let mut kind = Kind {
        keyboard: has_key(30) && has_key(57) && has_key(KEY_ESC), // KEY_A, KEY_SPACE
        mouse: has_rel(REL_X) && has_rel(REL_Y),
        touchpad: has_abs(ABS_X)
            && has_abs(ABS_Y)
            && has_key(BTN_TOOL_FINGER)
            && !raw.properties().contains(PropType::DIRECT),
        hires_wheel: has_rel(REL_WHEEL_HI_RES),
        hires_hwheel: has_rel(REL_HWHEEL_HI_RES),
        pad_scale: (1.0, 1.0),
    };
    if kind.touchpad {
        let scale = |info: AbsInfo| {
            let res = if info.resolution() > 0 {
                f64::from(info.resolution())
            } else {
                // Unknown resolution: assume a 100 mm wide pad.
                (f64::from(info.maximum()) - f64::from(info.minimum())).max(100.0) / 100.0
            };
            TOUCHPAD_PX_PER_MM / res
        };
        if let Ok(infos) = raw.get_absinfo() {
            for (axis, info) in infos {
                match axis.0 {
                    ABS_X => kind.pad_scale.0 = scale(info),
                    ABS_Y => kind.pad_scale.1 = scale(info),
                    _ => {}
                }
            }
        }
    }
    (kind.keyboard || kind.pointer()).then_some(kind)
}

/// Opens new /dev/input/event* nodes and starts a reader for each relevant one.
fn rescan(shared: &Arc<Shared>) {
    let Ok(dir) = fs::read_dir("/dev/input") else {
        shared.readable.store(false, Relaxed);
        return;
    };
    let mut readable = false;
    for entry in dir.flatten() {
        let path = entry.path();
        if !entry.file_name().to_string_lossy().starts_with("event") {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let ino = meta.ino();
        if let Some(dev) = shared
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&path)
        {
            if dev.ino == ino {
                readable = true;
                continue;
            }
        }
        if shared
            .ignored
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&path)
            == Some(&ino)
        {
            readable = true;
            continue;
        }
        let Ok(file) = OpenOptions::new().read(true).open(&path) else {
            continue;
        };
        readable = true;
        let opened = file.try_clone().and_then(|f| RawDevice::from_fd(f.into()));
        let Ok(raw) = opened else { continue };
        let Some(kind) = classify(&raw) else {
            shared
                .ignored
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(path, ino);
            continue;
        };
        let keys = raw.supported_keys().filter(|_| kind.keyboard);
        let hotkeys = (1..=12)
            .filter_map(shortcut::scan)
            .filter_map(code_of)
            .filter(|&code| keys.is_some_and(|k| k.contains(KeyCode(code))))
            .collect();
        let dev = Arc::new(Dev {
            kind,
            hotkeys,
            ino,
            ctl: Mutex::new(Ctl {
                file,
                want: false,
                grabbed: false,
            }),
            pending: AtomicBool::new(false),
            buttons: AtomicU8::new(0),
        });
        // Publish the device only once a reader has actually started.
        let mut devices = shared.devices.lock().unwrap_or_else(|e| e.into_inner());
        devices.insert(path.clone(), dev.clone());
        // A device plugged in while sharing joins the capture.
        if let Some(inputs) = shared.inputs() {
            if kind.wanted(inputs) {
                dev.ctl.lock().unwrap_or_else(|e| e.into_inner()).want = true;
                if sync_grab(&dev).is_err() {
                    shared.lose();
                }
            }
        }
        let s = shared.clone();
        let reader_path = path.clone();
        let spawned = thread::Builder::new()
            .name("evdev".into())
            .stack_size(128 * 1024)
            .spawn(move || reader(s, reader_path, dev, raw));
        if spawned.is_err() {
            // A device without a reader cannot provide a global shortcut.
            devices.remove(&path);
        }
        shared.check_readers(devices.values().map(|dev| dev.kind));
    }
    shared.readable.store(readable, Relaxed);
}

// ------------------------------------------------------------- reader thread

#[derive(Default)]
struct ReadState {
    rel: (i32, i32),
    wheel: (i32, i32),
    /// Touchpad: current single-touch position, previous one while touching.
    pad: (Option<i32>, Option<i32>),
    pad_last: Option<(i32, i32)>,
    touching: bool,
    fingers: u8,
    pad_fingers_last: u8,
    pad_rest: (f64, f64),
}

fn reader(shared: Arc<Shared>, path: PathBuf, dev: Arc<Dev>, mut raw: RawDevice) {
    let mut st = ReadState::default();
    loop {
        let batch: Vec<InputEvent> = match raw.fetch_events() {
            Ok(events) => events.collect(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        };
        for ev in batch {
            handle(&shared, &dev, &mut st, ev);
        }
        if dev.pending.load(Relaxed) && sync_grab(&dev).is_err() {
            shared.lose();
        }
    }
    // The device went away.
    {
        let mut devices = shared.devices.lock().unwrap_or_else(|e| e.into_inner());
        if devices.get(&path).is_some_and(|d| Arc::ptr_eq(d, &dev)) {
            devices.remove(&path);
            shared.check_readers(devices.values().map(|dev| dev.kind));
        }
    }
    dev.buttons.store(0, Relaxed);
    let involved = {
        let ctl = dev.ctl.lock().unwrap_or_else(|e| e.into_inner());
        ctl.want || ctl.grabbed
    };
    if involved {
        shared.lose();
    }
}

fn handle(shared: &Shared, dev: &Dev, st: &mut ReadState, ev: InputEvent) {
    let kind = dev.kind;
    let (code, value) = (ev.code(), ev.value());
    let inputs = shared.inputs();
    let mouse = inputs.is_some_and(|i| i.mouse()) && kind.pointer();
    let send = |c: Captured| (shared.sink)(c);
    match ev.event_type().0 {
        EV_KEY => {
            if kind.keyboard && shared.hotkey.handle(code, value == 1, &shared.sink) {
                return;
            }
            if let Some(b) = button_index(code) {
                let bit = 1u8 << b;
                if value != 0 {
                    dev.buttons.fetch_or(bit, Relaxed);
                } else {
                    dev.buttons.fetch_and(!bit, Relaxed);
                }
                if mouse && value != 2 {
                    send(Captured::Button {
                        button: b,
                        down: value != 0,
                    });
                }
                return;
            }
            match code {
                BTN_TOUCH => st.touching = value != 0,
                BTN_TOOL_FINGER if value != 0 => st.fingers = 1,
                BTN_TOOL_DOUBLETAP if value != 0 => st.fingers = 2,
                BTN_TOOL_TRIPLETAP | BTN_TOOL_QUADTAP if value != 0 => st.fingers = 3,
                BTN_TOOL_FINGER..=BTN_TOOL_QUADTAP => {}
                KEY_ESC if kind.keyboard && inputs.is_some() => {
                    if value == 1 {
                        send(Captured::Escape);
                    }
                }
                _ if kind.keyboard && inputs.is_some_and(|i| i.keys()) => {
                    if let Some(scan) = scan_of(code) {
                        send(Captured::Key {
                            scan,
                            down: value != 0,
                        });
                    }
                }
                _ => {}
            }
        }
        EV_REL if mouse => match code {
            REL_X => st.rel.0 += value,
            REL_Y => st.rel.1 += value,
            REL_WHEEL if !kind.hires_wheel => st.wheel.1 += value * 120,
            REL_WHEEL_HI_RES => st.wheel.1 += value,
            REL_HWHEEL if !kind.hires_hwheel => st.wheel.0 += value * 120,
            REL_HWHEEL_HI_RES => st.wheel.0 += value,
            _ => {}
        },
        EV_ABS if kind.touchpad => match code {
            ABS_X => st.pad.0 = Some(value),
            ABS_Y => st.pad.1 = Some(value),
            _ => {}
        },
        EV_SYN if code == SYN_DROPPED => {
            st.rel = (0, 0);
            st.wheel = (0, 0);
            st.pad_last = None;
        }
        EV_SYN if code == SYN_REPORT => {
            if kind.touchpad {
                touchpad_frame(st, kind);
            }
            if !mouse {
                st.rel = (0, 0);
                st.wheel = (0, 0);
                return;
            }
            let (dx, dy) = std::mem::take(&mut st.rel);
            if dx != 0 || dy != 0 {
                send(Captured::Move { dx, dy });
            }
            let (wx, wy) = std::mem::take(&mut st.wheel);
            if wx != 0 || wy != 0 {
                send(Captured::Wheel { dx: wx, dy: wy });
            }
        }
        _ => {}
    }
}

/// Turns single-touch touchpad positions into motion (one finger) or
/// natural two-finger scrolling. No tap-to-click or gestures.
fn touchpad_frame(st: &mut ReadState, kind: Kind) {
    let (Some(x), Some(y)) = st.pad else { return };
    if !st.touching || st.fingers == 0 || st.fingers != st.pad_fingers_last {
        st.pad_fingers_last = if st.touching { st.fingers } else { 0 };
        st.pad_last = st.touching.then_some((x, y));
        st.pad_rest = (0.0, 0.0);
        return;
    }
    let Some((lx, ly)) = st.pad_last.replace((x, y)) else {
        return;
    };
    let px = f64::from(x - lx) * kind.pad_scale.0 + st.pad_rest.0;
    let py = f64::from(y - ly) * kind.pad_scale.1 + st.pad_rest.1;
    match st.fingers {
        1 => {
            let (dx, dy) = (px.trunc(), py.trunc());
            st.pad_rest = (px - dx, py - dy);
            st.rel.0 += dx as i32;
            st.rel.1 += dy as i32;
        }
        2 => {
            let (wx, wy) = (px * TOUCHPAD_WHEEL_PER_PX, py * TOUCHPAD_WHEEL_PER_PX);
            let (tx, ty) = (wx.trunc(), wy.trunc());
            st.pad_rest = (
                (wx - tx) / TOUCHPAD_WHEEL_PER_PX,
                (wy - ty) / TOUCHPAD_WHEEL_PER_PX,
            );
            // Natural scrolling: content follows the fingers.
            st.wheel.0 -= tx as i32;
            st.wheel.1 += ty as i32;
        }
        _ => st.pad_rest = (0.0, 0.0),
    }
}

// ------------------------------------------------------------------- X11

struct X11 {
    conn: RustConnection,
    root: u32,
    size: (u16, u16),
    /// A real X server (not XWayland): WarpPointer moves the real pointer.
    native: bool,
}

fn wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t.eq_ignore_ascii_case("wayland"))
}

impl X11 {
    fn connect() -> Option<X11> {
        std::env::var_os("DISPLAY")?;
        let (conn, screen) = RustConnection::connect(None).ok()?;
        let s = conn.setup().roots.get(screen)?;
        let (root, size) = (s.root, (s.width_in_pixels, s.height_in_pixels));
        // Prefetch RandR so its first use is not a round trip on the hot path.
        conn.prefetch_extension_information(x11rb::protocol::randr::X11_EXTENSION_NAME)
            .ok()?;
        Some(X11 {
            conn,
            root,
            size,
            native: !wayland_session(),
        })
    }
}

/// Wayland-only fallback: the first connected DRM output's preferred mode.
fn drm_display() -> Display {
    let mut best = None;
    if let Ok(dir) = fs::read_dir("/sys/class/drm") {
        let mut entries: Vec<_> = dir.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let connected =
                fs::read_to_string(p.join("status")).is_ok_and(|s| s.trim() == "connected");
            if !connected {
                continue;
            }
            let modes = fs::read_to_string(p.join("modes")).unwrap_or_default();
            let size = modes.lines().next().and_then(|m| {
                let (w, h) = m.trim().split_once('x')?;
                let h: String = h.chars().take_while(char::is_ascii_digit).collect();
                Some((w.parse::<i32>().ok()?, h.parse::<i32>().ok()?))
            });
            if let Some((w, h)) = size.filter(|&(w, h)| w > 0 && h > 0) {
                best = Some((w, h));
                break;
            }
        }
    }
    let (w, h) = best.unwrap_or((1920, 1080));
    Display {
        x: 0,
        y: 0,
        w,
        h,
        primary: true,
    }
}

// --------------------------------------------------------------- injection

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

fn bounds(displays: &[Display]) -> Option<Rect> {
    let x0 = displays.iter().map(|d| d.x).min()?;
    let y0 = displays.iter().map(|d| d.y).min()?;
    let x1 = displays.iter().map(|d| d.x + d.w).max()?;
    let y1 = displays.iter().map(|d| d.y + d.h).max()?;
    (x1 > x0 && y1 > y0).then_some(Rect {
        x: x0,
        y: y0,
        w: x1 - x0,
        h: y1 - y0,
    })
}

fn build_keyboard() -> io::Result<VirtualDevice> {
    let keys: AttributeSet<KeyCode> = (0..0x200u16).filter_map(code_of).map(KeyCode).collect();
    VirtualDevice::builder()?
        .name(KEYBOARD_NAME)
        .input_id(InputId::new(BusType::BUS_VIRTUAL, 0x5342, 0x0001, 1))
        .with_keys(&keys)?
        .build()
}

fn build_pointer(r: Rect) -> io::Result<VirtualDevice> {
    let buttons: AttributeSet<KeyCode> = (BTN_LEFT..=BTN_EXTRA).map(KeyCode).collect();
    let rel: AttributeSet<RelativeAxisCode> =
        [REL_WHEEL, REL_HWHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES]
            .into_iter()
            .map(RelativeAxisCode)
            .collect();
    let axis = |code: u16, len: i32| {
        UinputAbsSetup::new(
            AbsoluteAxisCode(code),
            AbsInfo::new(0, 0, (len - 1).max(1), 0, 0, 0),
        )
    };
    VirtualDevice::builder()?
        .name(POINTER_NAME)
        .input_id(InputId::new(BusType::BUS_VIRTUAL, 0x5342, 0x0002, 1))
        .with_keys(&buttons)?
        .with_relative_axes(&rel)?
        .with_absolute_axis(&axis(ABS_X, r.w))?
        .with_absolute_axis(&axis(ABS_Y, r.h))?
        .build()
}

fn ev(kind: u16, code: u16, value: i32) -> InputEvent {
    InputEvent::new(kind, code, value)
}

// ---------------------------------------------------------------- platform

pub struct Linux {
    shared: Arc<Shared>,
    x: Option<X11>,
    next_x: Instant,
    keyboard: Option<VirtualDevice>,
    pointer: Option<(VirtualDevice, Rect)>,
    /// Desktop bounds the absolute pointer should span.
    bounds: Option<Rect>,
    last_abs: Option<(i32, i32)>,
    next_uinput: Instant,
    /// Injected keys held, bit per evdev key code (< 256).
    held: [u128; 2],
    buttons: u8,
    /// Sub-notch wheel remainder for the legacy REL_WHEEL axes.
    notch: (i32, i32),
}

pub fn create(sink: Sink) -> Box<dyn Platform> {
    let shared = Arc::new(Shared {
        sink,
        mode: AtomicU8::new(0),
        hotkey: shortcut::Shortcut::default(),
        lost: AtomicBool::new(false),
        devices: Mutex::new(HashMap::new()),
        ignored: Mutex::new(HashMap::new()),
        readable: AtomicBool::new(false),
    });
    rescan(&shared);
    let s = shared.clone();
    let _ = thread::Builder::new()
        .name("evdev-scan".into())
        .spawn(move || loop {
            thread::sleep(RESCAN);
            rescan(&s);
        });
    let now = Instant::now();
    let mut me = Linux {
        shared,
        x: None,
        next_x: now,
        keyboard: None,
        pointer: None,
        bounds: None,
        last_abs: None,
        next_uinput: now,
        held: [0; 2],
        buttons: 0,
        notch: (0, 0),
    };
    // Create the virtual devices early: compositors take a moment to adopt them.
    let displays = me.displays();
    me.bounds = bounds(&displays);
    me.ensure_devices();
    Box::new(me)
}

impl Linux {
    fn x11(&mut self) -> Option<&X11> {
        if self.x.is_none() && Instant::now() >= self.next_x {
            self.x = X11::connect();
            if self.x.is_none() {
                self.next_x = Instant::now() + Duration::from_secs(2);
            }
        }
        self.x.as_ref()
    }

    /// Drops a broken X connection; reconnects lazily.
    fn x_failed(&mut self) {
        self.x = None;
        self.next_x = Instant::now() + Duration::from_secs(1);
    }

    fn query_pointer(&mut self) -> Option<(i32, i32, u16)> {
        let x = self.x11()?;
        let reply = x
            .conn
            .query_pointer(x.root)
            .ok()
            .and_then(|c| c.reply().ok());
        match reply {
            Some(r) => Some((i32::from(r.root_x), i32::from(r.root_y), u16::from(r.mask))),
            None => {
                self.x_failed();
                None
            }
        }
    }

    fn x_displays(&mut self) -> Option<Vec<Display>> {
        let x = self.x11()?;
        let monitors = x
            .conn
            .randr_get_monitors(x.root, true)
            .ok()
            .and_then(|c| c.reply().ok());
        let mut v: Vec<Display> = monitors
            .map(|m| {
                m.monitors
                    .iter()
                    .filter(|m| m.width > 0 && m.height > 0)
                    .map(|m| Display {
                        x: i32::from(m.x),
                        y: i32::from(m.y),
                        w: i32::from(m.width),
                        h: i32::from(m.height),
                        primary: m.primary,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if v.is_empty() {
            // No RandR 1.5: the root window is one display. Check the link.
            let (w, h) = x.size;
            if x.conn
                .get_input_focus()
                .ok()
                .and_then(|c| c.reply().ok())
                .is_none()
            {
                self.x_failed();
                return None;
            }
            v.push(Display {
                x: 0,
                y: 0,
                w: i32::from(w),
                h: i32::from(h),
                primary: true,
            });
        }
        if !v.iter().any(|d| d.primary) {
            if let Some(d) = v.iter_mut().find(|d| d.x == 0 && d.y == 0) {
                d.primary = true;
            } else {
                v[0].primary = true;
            }
        }
        Some(v)
    }

    /// The absolute range must match what the display server maps it to:
    /// the root window on X11, the display bounds elsewhere.
    fn pointer_bounds(&self) -> Option<Rect> {
        match self.x.as_ref().filter(|x| x.native) {
            Some(x) => Some(Rect {
                x: 0,
                y: 0,
                w: i32::from(x.size.0),
                h: i32::from(x.size.1),
            }),
            None => self.bounds,
        }
    }

    /// Creates (or recreates on a desktop resize) the uinput devices.
    fn ensure_devices(&mut self) {
        let want = self.pointer_bounds();
        let stale = matches!((&self.pointer, want), (Some((_, r)), Some(w)) if *r != w);
        if stale {
            self.release_buttons();
            self.pointer = None;
            self.last_abs = None;
        }
        if (self.keyboard.is_some() && (self.pointer.is_some() || want.is_none()))
            || Instant::now() < self.next_uinput
        {
            return;
        }
        if self.keyboard.is_none() {
            self.keyboard = build_keyboard().ok();
        }
        if self.pointer.is_none() {
            if let Some(r) = want {
                self.pointer = build_pointer(r).ok().map(|d| (d, r));
            }
        }
        if self.keyboard.is_none() || self.pointer.is_none() {
            self.next_uinput = Instant::now() + Duration::from_secs(2);
        }
    }

    fn emit_pointer(&mut self, events: &[InputEvent]) -> bool {
        self.ensure_devices();
        match &mut self.pointer {
            Some((d, _)) => d.emit(events).is_ok(),
            None => false,
        }
    }

    fn emit_keyboard(&mut self, events: &[InputEvent]) -> bool {
        self.ensure_devices();
        match &mut self.keyboard {
            Some(d) => d.emit(events).is_ok(),
            None => false,
        }
    }

    /// Moves the absolute pointer. The kernel drops an unchanged axis value,
    /// so a repeat of the last position is nudged first to take effect even
    /// if a physical mouse moved the pointer since.
    fn abs_move(&mut self, (x, y): (i32, i32)) -> bool {
        self.ensure_devices();
        let Some((_, r)) = self.pointer else {
            return false;
        };
        let ax = (x - r.x).clamp(0, r.w - 1);
        let ay = (y - r.y).clamp(0, r.h - 1);
        if self.last_abs == Some((ax, ay)) {
            let nx = if ax > 0 { ax - 1 } else { ax + 1 };
            self.emit_pointer(&[ev(EV_ABS, ABS_X, nx)]);
        }
        let ok = self.emit_pointer(&[ev(EV_ABS, ABS_X, ax), ev(EV_ABS, ABS_Y, ay)]);
        self.last_abs = ok.then_some((ax, ay));
        ok
    }

    fn x_warp(&mut self, (x, y): (i32, i32)) -> bool {
        let Some(xc) = self.x11().filter(|x| x.native) else {
            return false;
        };
        let (cx, cy) = (
            x.clamp(0, i32::from(xc.size.0) - 1),
            y.clamp(0, i32::from(xc.size.1) - 1),
        );
        let ok = xc
            .conn
            .warp_pointer(x11rb::NONE, xc.root, 0, 0, 0, 0, cx as i16, cy as i16)
            .is_ok()
            && xc.conn.flush().is_ok();
        if !ok {
            self.x_failed();
        }
        ok
    }

    /// Native X11: WarpPointer (exact, immediate). Elsewhere: the absolute device.
    fn place(&mut self, at: (i32, i32)) {
        if !self.x_warp(at) {
            self.abs_move(at);
        }
    }

    fn release_buttons(&mut self) {
        for b in 0..5u8 {
            if self.buttons & (1 << b) != 0 {
                if let (Some(code), Some((d, _))) = (button_code(b), &mut self.pointer) {
                    let _ = d.emit(&[ev(EV_KEY, code, 0)]);
                }
                self.buttons &= !(1 << b);
            }
        }
    }

    fn set_grabs(&self, inputs: Option<Inputs>) -> Result<(), CaptureError> {
        let devices: Vec<Arc<Dev>> = self
            .shared
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut failed = false;
        for dev in devices {
            let want = inputs.is_some_and(|i| dev.kind.wanted(i));
            dev.ctl.lock().unwrap_or_else(|e| e.into_inner()).want = want;
            if sync_grab(&dev).is_err() && want {
                failed = true;
            }
        }
        if failed {
            Err("Another program is holding the keyboard or mouse. Close it and try again.")
        } else {
            Ok(())
        }
    }
}

impl Platform for Linux {
    fn displays(&mut self) -> Vec<Display> {
        let mut v = self.x_displays().unwrap_or_else(|| vec![drm_display()]);
        v.sort_by_key(|d| (d.x, d.y));
        v.dedup();
        let b = bounds(&v);
        if b != self.bounds {
            self.bounds = b;
        }
        self.ensure_devices();
        v
    }

    fn scale_hint(&mut self) -> f64 {
        1.0
    }

    fn cursor(&mut self) -> Option<(i32, i32)> {
        self.query_pointer().map(|(x, y, _)| (x, y))
    }

    fn supports_edges(&self) -> bool {
        self.x.is_some()
    }

    fn buttons_down(&mut self) -> bool {
        let physical = self
            .shared
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|d| d.buttons.load(Relaxed) != 0);
        // X11 mask: Button1..Button3 (4/5 are wheel clicks).
        physical
            || self
                .query_pointer()
                .is_some_and(|(_, _, mask)| mask & 0x0700 != 0)
    }

    fn capture(&mut self, inputs: Inputs) -> Result<(), CaptureError> {
        {
            // A reader disappearing between validation and mode activation
            // must see the active mode and report capture loss.
            let devices = self
                .shared
                .devices
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if devices.is_empty() && !self.shared.readable.load(Relaxed) {
                return Err(PERMISSION_HINT);
            }
            capture_devices(inputs, devices.values().map(|dev| dev.kind))?;
            self.shared.lost.store(false, Relaxed);
            self.shared.mode.store(inputs as u8 + 1, Relaxed);
        }
        if let Err(why) = self.set_grabs(Some(inputs)) {
            self.shared.mode.store(0, Relaxed);
            let _ = self.set_grabs(None);
            return Err(why);
        }
        Ok(())
    }

    fn release(&mut self, warp: Option<(i32, i32)>) {
        self.shared.mode.store(0, Relaxed);
        let _ = self.set_grabs(None);
        if let Some(at) = warp {
            self.place(at);
        }
    }

    fn set_hotkey(&mut self, key: Option<u8>) -> bool {
        self.shared.hotkey.set(key, code_of, |code| {
            self.shared
                .devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .any(|dev| dev.hotkeys.contains(&code))
        })
    }

    fn warp(&mut self, at: (i32, i32)) {
        self.place(at);
    }

    fn motion(&mut self, at: (i32, i32), _dx: i32, _dy: i32) {
        self.place(at);
    }

    fn button(&mut self, _at: (i32, i32), button: u8, down: bool) {
        let Some(code) = button_code(button) else {
            return;
        };
        let bit = 1u8 << button;
        if down == (self.buttons & bit != 0) {
            return;
        }
        if self.emit_pointer(&[ev(EV_KEY, code, i32::from(down))]) {
            self.buttons ^= bit;
        }
    }

    fn wheel(&mut self, _at: (i32, i32), dx: i32, dy: i32) {
        let mut events = Vec::with_capacity(4);
        if dy != 0 {
            self.notch.1 += dy;
            let n = self.notch.1 / 120;
            self.notch.1 -= n * 120;
            events.push(ev(EV_REL, REL_WHEEL_HI_RES, dy));
            if n != 0 {
                events.push(ev(EV_REL, REL_WHEEL, n));
            }
        }
        if dx != 0 {
            self.notch.0 += dx;
            let n = self.notch.0 / 120;
            self.notch.0 -= n * 120;
            events.push(ev(EV_REL, REL_HWHEEL_HI_RES, dx));
            if n != 0 {
                events.push(ev(EV_REL, REL_HWHEEL, n));
            }
        }
        if !events.is_empty() {
            self.emit_pointer(&events);
        }
    }

    /// A repeated make is sent as autorepeat so held keys repeat. A break for
    /// a key this machine did not press is ignored.
    fn key(&mut self, scan: u16, down: bool) -> bool {
        let Some(code) = code_of(scan) else {
            return true;
        };
        let (slot, bit) = (usize::from(code >= 128), 1u128 << (code % 128));
        let held = self.held[slot] & bit != 0;
        if !down && !held {
            return true;
        }
        let value = match (down, held) {
            (true, true) => 2,
            (true, false) => 1,
            (false, _) => 0,
        };
        if !self.emit_keyboard(&[ev(EV_KEY, code, value)]) {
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
        for slot in (0..2usize).rev() {
            for c in (0..128u16).rev() {
                let bit = 1u128 << c;
                if self.held[slot] & bit != 0 {
                    let code = c + 128 * slot as u16;
                    if let Some(d) = &mut self.keyboard {
                        let _ = d.emit(&[ev(EV_KEY, code, 0)]);
                    }
                    self.held[slot] &= !bit;
                }
            }
        }
        self.release_buttons();
        self.notch = (0, 0);
    }

    fn permitted(&mut self) -> bool {
        let uinput = self.keyboard.is_some() || {
            // SAFETY: a valid null-terminated path.
            unsafe { libc::access(c"/dev/uinput".as_ptr(), libc::R_OK | libc::W_OK) == 0 }
        };
        uinput && self.shared.readable.load(Relaxed)
    }
}

impl Drop for Linux {
    fn drop(&mut self) {
        self.release_injected();
        self.shared.mode.store(0, Relaxed);
        let _ = self.set_grabs(None);
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[test]
    fn capture_requires_escape_and_each_requested_device() {
        let keys = Kind {
            keyboard: true,
            ..Kind::default()
        };
        let mouse = Kind {
            mouse: true,
            ..Kind::default()
        };
        let pad = Kind {
            touchpad: true,
            ..Kind::default()
        };
        assert!(capture_devices(Inputs::Keyboard, [keys].into_iter()).is_ok());
        for mode in [Inputs::Keyboard, Inputs::Pointer, Inputs::Both] {
            assert!(capture_devices(mode, [mouse].into_iter()).is_err());
            assert!(capture_devices(mode, [keys, mouse].into_iter()).is_ok());
            assert!(capture_devices(mode, [keys, pad].into_iter()).is_ok());
            if mode.mouse() {
                assert!(capture_devices(mode, [keys].into_iter()).is_err());
            }
        }
    }

    #[test]
    fn losing_last_escape_reader_ends_pointer_capture_once() {
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Shared {
            sink: Arc::new(move |event| tx.send(event).unwrap()),
            mode: AtomicU8::new(Inputs::Pointer as u8 + 1),
            hotkey: shortcut::Shortcut::default(),
            lost: AtomicBool::new(false),
            devices: Mutex::new(HashMap::new()),
            ignored: Mutex::new(HashMap::new()),
            readable: AtomicBool::new(true),
        };
        let keys = Kind {
            keyboard: true,
            ..Kind::default()
        };
        let mouse = Kind {
            mouse: true,
            ..Kind::default()
        };
        assert!(!keys.wanted(Inputs::Pointer));
        shared.check_readers([keys, mouse].into_iter());
        assert!(rx.try_recv().is_err());
        shared.check_readers([mouse].into_iter());
        shared.check_readers([mouse].into_iter());
        assert_eq!(rx.try_recv(), Ok(Captured::Lost));
        assert!(rx.try_recv().is_err());
    }
}
