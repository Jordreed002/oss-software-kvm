//! Function keys observed by the macOS event tap and Linux evdev readers.

use super::{Captured, Sink};
use std::sync::atomic::{AtomicU16, Ordering::Relaxed};

/// PC set-1 has a gap between F10 and F11.
pub(super) fn scan(number: u8) -> Option<u16> {
    match number {
        1..=10 => Some(0x3a + u16::from(number)),
        11 => Some(0x57),
        12 => Some(0x58),
        _ => None,
    }
}

/// Store the native key code so readers need only one atomic load per event.
/// No function key maps to zero, which means disabled.
#[derive(Default)]
pub(super) struct Shortcut(AtomicU16);

impl Shortcut {
    pub(super) fn set(
        &self,
        key: Option<u8>,
        native: fn(u16) -> Option<u16>,
        available: impl FnOnce(u16) -> bool,
    ) -> bool {
        let code = key
            .and_then(scan)
            .and_then(native)
            .filter(|&code| available(code));
        self.0.store(code.unwrap_or(0), Relaxed);
        key.is_none() || code.is_some()
    }

    /// Consume the whole press, including repeats and key-up, but toggle once.
    pub(super) fn handle(&self, code: u16, fresh_down: bool, sink: &Sink) -> bool {
        if code == 0 || self.0.load(Relaxed) != code {
            return false;
        }
        if fresh_down {
            sink(Captured::Hotkey);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keymap::{scan_to_evdev, scan_to_mac};
    use std::sync::{mpsc, Arc};

    #[test]
    fn function_keys_map_to_native_codes_and_consume_only_one_press() {
        let mac = [122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111];
        let linux = [59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88];
        let shortcut = Shortcut::default();
        let (tx, rx) = mpsc::channel();
        let sink: Sink = Arc::new(move |event| tx.send(event).unwrap());
        for (index, (mac, linux)) in mac.into_iter().zip(linux).enumerate() {
            let key = Some(index as u8 + 1);
            assert!(shortcut.set(key, scan_to_mac, |_| true));
            assert!(shortcut.handle(mac, true, &sink));
            assert!(shortcut.handle(mac, false, &sink));
            assert!(shortcut.handle(mac, false, &sink));
            assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Captured::Hotkey]);
            assert!(shortcut.set(key, scan_to_evdev, |_| true));
            assert!(!shortcut.handle(mac, true, &sink));
            assert!(shortcut.handle(linux, true, &sink));
            assert!(shortcut.handle(linux, false, &sink));
            assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Captured::Hotkey]);
        }
    }

    #[test]
    fn disabling_or_failing_to_rebind_releases_the_old_key() {
        let shortcut = Shortcut::default();
        let sink: Sink = Arc::new(|_| panic!("unexpected shortcut"));
        for key in [None, Some(0), Some(13), Some(u8::MAX), Some(11)] {
            assert!(shortcut.set(Some(8), scan_to_mac, |_| true));
            assert_eq!(
                shortcut.set(key, scan_to_mac, |code| code != 103),
                key.is_none()
            );
            // A is key code zero on macOS. Esc must remain independent.
            for code in [0, 53, 100, 103] {
                assert!(!shortcut.handle(code, true, &sink));
            }
        }
    }
}
