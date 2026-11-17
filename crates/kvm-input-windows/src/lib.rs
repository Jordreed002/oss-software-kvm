//! Standalone Windows input encoding. No hooks, startup or running-agent integration.
//! Actual submission requires Windows and the non-default native-injection feature.
//! No test in this crate submits native input. See ADR 0010 for owner obligations.
#![cfg_attr(
    any(not(windows), not(feature = "native-injection")),
    doc = "
The default or non-Windows build deliberately has no submission API:
```compile_fail
use kvm_input_windows::submit;
```
"
)]
#![deny(unsafe_code)]

use core::fmt;
use kvm_keymap::{windows_from_hid, HidKey, WinScan};
pub use kvm_press_ledger::Button;

/// Feedback marker, not an authentication secret. Fits 32-bit and 64-bit Windows.
/// Future capture must pass tagged events locally without forwarding them.
pub const INJECTION_TAG: u32 = 0x4B56_5231;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transition {
    Down,
    Up,
}

/// Fully typed submission input. Wheel deltas use Windows wheel units.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Event {
    Key {
        key: HidKey,
        transition: Transition,
    },
    Button {
        button: Button,
        transition: Transition,
    },
    RelativeMotion {
        dx: i32,
        dy: i32,
    },
    VerticalWheel(i32),
    HorizontalWheel(i32),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Event([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectionError {
    UnsupportedKey,
    StaleReservation,
    NativeRejected,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Descriptor {
    Keyboard {
        scan: u16,
        flags: u32,
    },
    Mouse {
        dx: i32,
        dy: i32,
        data: u32,
        flags: u32,
    },
}
impl fmt::Debug for Descriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Descriptor([REDACTED])")
    }
}

// Win32 KEYEVENTF_* and MOUSEEVENTF_* values. The native module converts these
// bounded descriptors into windows-rs records; tests cross-check the constants.
fn encode(event: Event) -> Result<Descriptor, InjectionError> {
    let mouse = |dx, dy, data, flags| {
        Ok(Descriptor::Mouse {
            dx,
            dy,
            data,
            flags,
        })
    };
    match event {
        Event::Key { key, transition } => {
            let (scan, extended) = match windows_from_hid(key) {
                Some(WinScan::Plain(scan)) => (scan, 0),
                Some(WinScan::E0(scan)) => (scan, 1),
                Some(WinScan::E1(_)) | None => return Err(InjectionError::UnsupportedKey),
            };
            Ok(Descriptor::Keyboard {
                scan: u16::from(scan),
                flags: 0x0008
                    | extended
                    | if transition == Transition::Up {
                        0x0002
                    } else {
                        0
                    },
            })
        }
        Event::Button { button, transition } => {
            let (down, up, data) = match button {
                Button::Primary => (0x0002, 0x0004, 0),
                Button::Secondary => (0x0008, 0x0010, 0),
                Button::Middle => (0x0020, 0x0040, 0),
                Button::Back => (0x0080, 0x0100, 1),
                Button::Forward => (0x0080, 0x0100, 2),
            };
            mouse(
                0,
                0,
                data,
                if transition == Transition::Down {
                    down
                } else {
                    up
                },
            )
        }
        Event::RelativeMotion { dx, dy } => mouse(dx, dy, 0, 0x0001),
        Event::VerticalWheel(delta) => mouse(0, 0, u32::from_ne_bytes(delta.to_ne_bytes()), 0x0800),
        Event::HorizontalWheel(delta) => {
            mouse(0, 0, u32::from_ne_bytes(delta.to_ne_bytes()), 0x1000)
        }
    }
}

/// Validates encodability without native effects or admission. Success is not
/// authorization, insertion, delivery or cleanup evidence.
/// # Errors
/// Returns [`InjectionError::UnsupportedKey`] for keys without an injectable Set-1 encoding.
pub fn validate(event: Event) -> Result<(), InjectionError> {
    encode(event).map(|_| ())
}

#[cfg(all(windows, feature = "native-injection"))]
#[allow(unsafe_code)]
mod native;
#[cfg(all(windows, feature = "native-injection"))]
pub use native::submit;

#[cfg(test)]
mod tests;
