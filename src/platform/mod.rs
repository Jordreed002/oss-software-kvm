//! OS integration behind one interface: display enumeration, cursor queries,
//! local input capture (sender) and input injection (receiver).
//!
//! The engine thread owns the `Platform`. Captured input is delivered through
//! the `Sink` from whatever thread the OS uses (capture window, event tap or
//! evdev readers). Coordinates are the OS's global desktop coordinates:
//! physical pixels on Windows, points on macOS, X11/logical pixels on Linux.

use crate::core::proto::{Display, Inputs};
use std::sync::Arc;

pub mod autostart;
pub mod firewall;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
mod shortcut;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(windows)]
use windows as os;

/// Local input observed while capturing (or a global hotkey at any time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Captured {
    Move {
        dx: i32,
        dy: i32,
    },
    Button {
        button: u8,
        down: bool,
    },
    /// 120 units per wheel notch, positive = up / right.
    Wheel {
        dx: i32,
        dy: i32,
    },
    /// PC set-1 scan code, bit 8 = E0 prefix.
    Key {
        scan: u16,
        down: bool,
    },
    /// Esc while capturing: return to this machine.
    Escape,
    /// The configured function key starts or stops sharing.
    Hotkey,
    /// Capture was broken by the OS (focus loss, grab lost).
    Lost,
}

pub type Sink = Arc<dyn Fn(Captured) + Send + Sync>;

/// Why capture could not start.
pub type CaptureError = &'static str;

pub trait Platform {
    fn displays(&mut self) -> Vec<Display>;
    /// World units per native unit suggested for this machine (Retina: 2).
    fn scale_hint(&mut self) -> f64;
    /// Current pointer position, if the OS exposes it.
    fn cursor(&mut self) -> Option<(i32, i32)>;
    /// Whether this desktop can currently track pointer position at its edges.
    fn supports_edges(&self) -> bool {
        true
    }
    fn buttons_down(&mut self) -> bool;

    /// Start forwarding the selected local devices to the sink, hiding and
    /// freezing the local pointer when the mouse is shared.
    fn capture(&mut self, inputs: Inputs) -> Result<(), CaptureError>;
    /// Stop forwarding; show the pointer again at `warp` if given.
    fn release(&mut self, warp: Option<(i32, i32)>);
    /// Register F1 through F12, or disable the shortcut with `None`.
    /// False if the requested shortcut is invalid or unavailable.
    fn set_hotkey(&mut self, key: Option<u8>) -> bool;

    /// Receiver: place the pointer without generating a click.
    fn warp(&mut self, at: (i32, i32));
    /// Receiver: move the pointer to `at`, reporting the raw delta to apps.
    fn motion(&mut self, at: (i32, i32), dx: i32, dy: i32);
    fn button(&mut self, at: (i32, i32), button: u8, down: bool);
    fn wheel(&mut self, at: (i32, i32), dx: i32, dy: i32);
    /// False if the OS refused the key.
    fn key(&mut self, scan: u16, down: bool) -> bool;
    /// Release every injected key and button.
    fn release_injected(&mut self);

    /// True when this process may inject and capture input.
    fn permitted(&mut self) -> bool;

    /// Local updater probe. Never request access, capture input or contact a peer.
    fn startup_ready(&mut self) -> bool {
        true
    }

    /// Someone is using this computer through Switchboard: reset the idle
    /// timers so it doesn't dim, sleep or lock, and wake the display.
    fn user_active(&mut self) {}
    /// Whether the screen is locked, if the OS says.
    fn locked(&mut self) -> Option<bool> {
        None
    }
    /// True if a lock request was issued. Check `locked` for the result.
    fn lock_screen(&mut self) -> bool {
        false
    }
}

pub fn create(sink: Sink) -> Box<dyn Platform> {
    os::create(sink)
}

/// Open the OS display arrangement settings.
pub fn open_display_settings() -> bool {
    os::open_display_settings()
}

/// Open the OS page where input-control permission is granted.
pub fn open_permission_settings() -> bool {
    os::open_permission_settings()
}

/// Fixed project URL. No request is sent until the user opens the guide.
pub fn open_update_guide() -> bool {
    const GUIDE: &str = "https://github.com/Jordreed002/oss-software-kvm#updating-switchboard";
    #[cfg(windows)]
    return os::shell_open(GUIDE);
    #[cfg(target_os = "macos")]
    return os::open_url(GUIDE);
    #[cfg(target_os = "linux")]
    return os::spawn_detached("xdg-open", &[GUIDE]);
}

/// Explains what `Platform::permitted` needs on this OS.
pub fn permission_hint() -> &'static str {
    os::PERMISSION_HINT
}

pub fn machine_name() -> String {
    os::machine_name()
}
