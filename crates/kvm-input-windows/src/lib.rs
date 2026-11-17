//! Standalone Windows input encoding. No hooks, startup or running-agent integration.
//! Actual submission requires Windows and the non-default native-injection feature.
//! No test in this crate submits native input. See ADR 0010 for owner obligations.
//! Release-only cleanup submission follows ADR 0012: a release can never encode
//! a Down, and the library does not authenticate cleanup authority.
#![cfg_attr(
    any(not(windows), not(feature = "native-injection")),
    doc = "
The default or non-Windows build deliberately has no submission API:
```compile_fail
use kvm_input_windows::submit;
```
```compile_fail
use kvm_input_windows::submit_release;
```

`KeyRelease::new` stays pure and available in these same builds.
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

/// A key-up only, for release-only cleanup after a route closes (ADR 0012).
/// It has no transition field, so it cannot encode a Down. Construction proves
/// the key has an injectable Set-1 encoding (Plain or E0); Pause is rejected.
/// The release records carry the same `INJECTION_TAG` as route records, so
/// tagged local pass-through never feeds cleanup back into capture.
///
/// This type and its constructor are pure and available on every host and
/// build, so the software-only ADR 0011a worker can construct releases
/// without native code. The library does **not** authenticate cleanup
/// authority (ADR 0012 §2): the reservation passed to `submit_release` must
/// come from the dedicated cleanup gate, opened only after the route gate
/// drained, and the route gate must never be reopened after an incomplete
/// cleanup. Those are ADR 0011 owner and worker obligations, not library
/// facts. Retries, deadlines and held-set confirmation are also owned by the
/// worker; each submission performs exactly one attempt.
///
/// # Examples
///
/// Construction is pure and validates injectability:
/// ```
/// use kvm_keymap::HidKey;
/// use kvm_input_windows::KeyRelease;
///
/// let release = KeyRelease::new(HidKey::from_usage(0x04).unwrap()).unwrap();
/// let _ = release;
/// ```
///
/// The key field is private, so no value bypasses validation:
/// ```compile_fail
/// use kvm_keymap::HidKey;
/// use kvm_input_windows::KeyRelease;
///
/// let key = HidKey::from_usage(0x04).unwrap();
/// let _release = KeyRelease { key };
/// ```
///
/// There is no transition parameter, so a Down cannot be encoded:
/// ```compile_fail
/// use kvm_keymap::HidKey;
/// use kvm_input_windows::{KeyRelease, Transition};
///
/// let key = HidKey::from_usage(0x04).unwrap();
/// let _down = KeyRelease::new(key, Transition::Down);
/// ```
///
/// No conversion from an event exists:
/// ```compile_fail
/// use kvm_keymap::HidKey;
/// use kvm_input_windows::{Event, KeyRelease, Transition};
///
/// let event = Event::Key {
///     key: HidKey::from_usage(0x04).unwrap(),
///     transition: Transition::Up,
/// };
/// let _: KeyRelease = event.into();
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct KeyRelease {
    key: HidKey,
}

impl KeyRelease {
    /// Constructs a validated key-up from a validated HID key.
    ///
    /// This is the only constructor, so every release names an injectable key.
    /// The `HeldControl` to `HidKey` loopback conversion is owned by the
    /// ADR 0011a worker, not by this crate (ADR 0012 §3).
    /// # Errors
    /// Returns [`InjectionError::UnsupportedKey`] when `windows_from_hid(key)`
    /// is `None` or `E1` (Pause).
    pub fn new(key: HidKey) -> Result<Self, InjectionError> {
        match windows_from_hid(key) {
            Some(WinScan::Plain(_) | WinScan::E0(_)) => Ok(Self { key }),
            Some(WinScan::E1(_)) | None => Err(InjectionError::UnsupportedKey),
        }
    }
}

impl fmt::Debug for KeyRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyRelease([REDACTED])")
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

/// The one keyboard scan/flag computation, shared by the route encoder and the
/// release-only path (ADR 0012 §1), so a release record is byte-identical to
/// the accepted `encode(Event::Key { key, transition: Up })` record.
/// `EXTENDEDKEY` (0x0001) is set exactly for E0; `SCANCODE` (0x0008) always;
/// `KEYUP` (0x0002) when `up`.
fn key_descriptor(key: HidKey, up: bool) -> Result<Descriptor, InjectionError> {
    let (scan, extended) = match windows_from_hid(key) {
        Some(WinScan::Plain(scan)) => (scan, 0),
        Some(WinScan::E0(scan)) => (scan, 1),
        Some(WinScan::E1(_)) | None => return Err(InjectionError::UnsupportedKey),
    };
    Ok(Descriptor::Keyboard {
        scan: u16::from(scan),
        flags: 0x0008 | extended | if up { 0x0002 } else { 0 },
    })
}

/// A release-only Up (ADR 0012 §1). `KEYUP` is unconditional here: a Down is
/// unrepresentable on this path. The `Err` is defensive and non-panicking
/// only; [`KeyRelease::new`] rejects every key that could produce it.
/// Compiled only where it has a caller: the tests and the native submission
/// build. The pure default build has no submission path to feed.
#[cfg(any(test, all(windows, feature = "native-injection")))]
fn release_descriptor(release: KeyRelease) -> Result<Descriptor, InjectionError> {
    key_descriptor(release.key, true)
}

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
        Event::Key { key, transition } => key_descriptor(key, transition == Transition::Up),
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
/// Release-only cleanup submission (ADR 0012). Absent from the default and
/// non-Windows builds. It does not authenticate cleanup authority: the
/// reservation must come from the dedicated cleanup gate opened only after
/// the route gate drained (ADR 0011 owner/worker discipline).
#[cfg(all(windows, feature = "native-injection"))]
pub use native::submit_release;

#[cfg(test)]
mod tests;
