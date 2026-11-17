//! Windows Set-1 scan identity and its conversion to and from [`HidKey`].
//!
//! [`WinScan`] models the *hook view* of a Set-1 make code: one byte plus an
//! explicit plain/E0/E1 prefix classification. Break direction, autorepeat
//! and the vk `0xFF` synthetic-prefix filter belong to the adapter; this
//! module maps identities only.

use core::fmt;

use crate::hid::HidKey;

// Adapted table values — provenance (docs/overhaul/native-input-slice.md §6):
//
// * usage → Set-1: `scan_code()` in `crates/kvm-windows/src/mapping.rs` at
//   commit 5c343d2 (blob 2cb1f43dd4f4960985e7937ef809356548b4f53b).
// * Set-1 → usage and the E1/Pause asymmetry: `key_from_scan_code()` and
//   `translate_low_level_keyboard()` in `crates/kvm-windows/src/capture.rs`
//   at commit 173682b (blob 93d91ce0961157150282ca5d31b7b4e216d9ea79).
//
// Both files are part of this repository (MIT OR Apache-2.0): same-project
// adaptation, not third-party copying. Values were re-keyed by USB HID
// Keyboard/Keypad page-0x07 usage ID and cross-checked against the USB HID
// Usage Tables (HID Device Class Definition 1.11, Keyboard/Keypad page) and
// Microsoft's "USB HID to PS/2 Scan Code Translation Table". Deliberate
// divergences from the legacy tables — consumer/media keys (volume,
// play/stop/track) and Power are rejected here instead of injected — are
// documented at the crate root and pinned by the tests below.

/// One audited mapping row: a page-0x07 usage and its Windows Set-1 make
/// identity as the low-level hook reports it.
struct Row {
    usage: u16,
    scan: WinScan,
}

/// Usages with a bidirectional, injectable Windows Set-1 mapping.
///
/// Sorted by usage ID (the order of the USB HID usage table) so the rows can
/// be audited against the spec top to bottom. Pause is deliberately absent:
/// see `CAPTURE_ONLY` below.
#[rustfmt::skip]
const INJECTABLE: [Row; 121] = [
    Row { usage: 0x04, scan: WinScan::Plain(0x1E) }, // Keyboard a
    Row { usage: 0x05, scan: WinScan::Plain(0x30) }, // Keyboard b
    Row { usage: 0x06, scan: WinScan::Plain(0x2E) }, // Keyboard c
    Row { usage: 0x07, scan: WinScan::Plain(0x20) }, // Keyboard d
    Row { usage: 0x08, scan: WinScan::Plain(0x12) }, // Keyboard e
    Row { usage: 0x09, scan: WinScan::Plain(0x21) }, // Keyboard f
    Row { usage: 0x0A, scan: WinScan::Plain(0x22) }, // Keyboard g
    Row { usage: 0x0B, scan: WinScan::Plain(0x23) }, // Keyboard h
    Row { usage: 0x0C, scan: WinScan::Plain(0x17) }, // Keyboard i
    Row { usage: 0x0D, scan: WinScan::Plain(0x24) }, // Keyboard j
    Row { usage: 0x0E, scan: WinScan::Plain(0x25) }, // Keyboard k
    Row { usage: 0x0F, scan: WinScan::Plain(0x26) }, // Keyboard l
    Row { usage: 0x10, scan: WinScan::Plain(0x32) }, // Keyboard m
    Row { usage: 0x11, scan: WinScan::Plain(0x31) }, // Keyboard n
    Row { usage: 0x12, scan: WinScan::Plain(0x18) }, // Keyboard o
    Row { usage: 0x13, scan: WinScan::Plain(0x19) }, // Keyboard p
    Row { usage: 0x14, scan: WinScan::Plain(0x10) }, // Keyboard q
    Row { usage: 0x15, scan: WinScan::Plain(0x13) }, // Keyboard r
    Row { usage: 0x16, scan: WinScan::Plain(0x1F) }, // Keyboard s
    Row { usage: 0x17, scan: WinScan::Plain(0x14) }, // Keyboard t
    Row { usage: 0x18, scan: WinScan::Plain(0x16) }, // Keyboard u
    Row { usage: 0x19, scan: WinScan::Plain(0x2F) }, // Keyboard v
    Row { usage: 0x1A, scan: WinScan::Plain(0x11) }, // Keyboard w
    Row { usage: 0x1B, scan: WinScan::Plain(0x2D) }, // Keyboard x
    Row { usage: 0x1C, scan: WinScan::Plain(0x15) }, // Keyboard y
    Row { usage: 0x1D, scan: WinScan::Plain(0x2C) }, // Keyboard z
    Row { usage: 0x1E, scan: WinScan::Plain(0x02) }, // Keyboard 1
    Row { usage: 0x1F, scan: WinScan::Plain(0x03) }, // Keyboard 2
    Row { usage: 0x20, scan: WinScan::Plain(0x04) }, // Keyboard 3
    Row { usage: 0x21, scan: WinScan::Plain(0x05) }, // Keyboard 4
    Row { usage: 0x22, scan: WinScan::Plain(0x06) }, // Keyboard 5
    Row { usage: 0x23, scan: WinScan::Plain(0x07) }, // Keyboard 6
    Row { usage: 0x24, scan: WinScan::Plain(0x08) }, // Keyboard 7
    Row { usage: 0x25, scan: WinScan::Plain(0x09) }, // Keyboard 8
    Row { usage: 0x26, scan: WinScan::Plain(0x0A) }, // Keyboard 9
    Row { usage: 0x27, scan: WinScan::Plain(0x0B) }, // Keyboard 0
    Row { usage: 0x28, scan: WinScan::Plain(0x1C) }, // Return (enter)
    Row { usage: 0x29, scan: WinScan::Plain(0x01) }, // Escape
    Row { usage: 0x2A, scan: WinScan::Plain(0x0E) }, // Delete (backspace)
    Row { usage: 0x2B, scan: WinScan::Plain(0x0F) }, // Tab
    Row { usage: 0x2C, scan: WinScan::Plain(0x39) }, // Spacebar
    Row { usage: 0x2D, scan: WinScan::Plain(0x0C) }, // - _
    Row { usage: 0x2E, scan: WinScan::Plain(0x0D) }, // = +
    Row { usage: 0x2F, scan: WinScan::Plain(0x1A) }, // [ {
    Row { usage: 0x30, scan: WinScan::Plain(0x1B) }, // ] }
    Row { usage: 0x31, scan: WinScan::Plain(0x2B) }, // \ |
    Row { usage: 0x33, scan: WinScan::Plain(0x27) }, // ; :
    Row { usage: 0x34, scan: WinScan::Plain(0x28) }, // ' "
    Row { usage: 0x35, scan: WinScan::Plain(0x29) }, // ` ~
    Row { usage: 0x36, scan: WinScan::Plain(0x33) }, // , <
    Row { usage: 0x37, scan: WinScan::Plain(0x34) }, // . >
    Row { usage: 0x38, scan: WinScan::Plain(0x35) }, // / ?
    Row { usage: 0x39, scan: WinScan::Plain(0x3A) }, // Caps lock
    Row { usage: 0x3A, scan: WinScan::Plain(0x3B) }, // F1
    Row { usage: 0x3B, scan: WinScan::Plain(0x3C) }, // F2
    Row { usage: 0x3C, scan: WinScan::Plain(0x3D) }, // F3
    Row { usage: 0x3D, scan: WinScan::Plain(0x3E) }, // F4
    Row { usage: 0x3E, scan: WinScan::Plain(0x3F) }, // F5
    Row { usage: 0x3F, scan: WinScan::Plain(0x40) }, // F6
    Row { usage: 0x40, scan: WinScan::Plain(0x41) }, // F7
    Row { usage: 0x41, scan: WinScan::Plain(0x42) }, // F8
    Row { usage: 0x42, scan: WinScan::Plain(0x43) }, // F9
    Row { usage: 0x43, scan: WinScan::Plain(0x44) }, // F10
    Row { usage: 0x44, scan: WinScan::Plain(0x57) }, // F11
    Row { usage: 0x45, scan: WinScan::Plain(0x58) }, // F12
    Row { usage: 0x46, scan: WinScan::E0(0x37) },    // PrintScreen
    Row { usage: 0x47, scan: WinScan::Plain(0x46) }, // Scroll lock
    Row { usage: 0x49, scan: WinScan::E0(0x52) },    // Insert
    Row { usage: 0x4A, scan: WinScan::E0(0x47) },    // Home
    Row { usage: 0x4B, scan: WinScan::E0(0x49) },    // Page up
    Row { usage: 0x4C, scan: WinScan::E0(0x53) },    // Delete forward
    Row { usage: 0x4D, scan: WinScan::E0(0x4F) },    // End
    Row { usage: 0x4E, scan: WinScan::E0(0x51) },    // Page down
    Row { usage: 0x4F, scan: WinScan::E0(0x4D) },    // Right arrow
    Row { usage: 0x50, scan: WinScan::E0(0x4B) },    // Left arrow
    Row { usage: 0x51, scan: WinScan::E0(0x50) },    // Down arrow
    Row { usage: 0x52, scan: WinScan::E0(0x48) },    // Up arrow
    Row { usage: 0x53, scan: WinScan::E0(0x45) },    // Num lock and clear
    Row { usage: 0x54, scan: WinScan::E0(0x35) },    // Keypad /
    Row { usage: 0x55, scan: WinScan::Plain(0x37) }, // Keypad *
    Row { usage: 0x56, scan: WinScan::Plain(0x4A) }, // Keypad -
    Row { usage: 0x57, scan: WinScan::Plain(0x4E) }, // Keypad +
    Row { usage: 0x58, scan: WinScan::E0(0x1C) },    // Keypad enter
    Row { usage: 0x59, scan: WinScan::Plain(0x4F) }, // Keypad 1 / End
    Row { usage: 0x5A, scan: WinScan::Plain(0x50) }, // Keypad 2 / Down
    Row { usage: 0x5B, scan: WinScan::Plain(0x51) }, // Keypad 3 / PageDn
    Row { usage: 0x5C, scan: WinScan::Plain(0x4B) }, // Keypad 4 / Left
    Row { usage: 0x5D, scan: WinScan::Plain(0x4C) }, // Keypad 5
    Row { usage: 0x5E, scan: WinScan::Plain(0x4D) }, // Keypad 6 / Right
    Row { usage: 0x5F, scan: WinScan::Plain(0x47) }, // Keypad 7 / Home
    Row { usage: 0x60, scan: WinScan::Plain(0x48) }, // Keypad 8 / Up
    Row { usage: 0x61, scan: WinScan::Plain(0x49) }, // Keypad 9 / PageUp
    Row { usage: 0x62, scan: WinScan::Plain(0x52) }, // Keypad 0 / Insert
    Row { usage: 0x63, scan: WinScan::Plain(0x53) }, // Keypad . / Delete
    Row { usage: 0x64, scan: WinScan::Plain(0x56) }, // Non-US \ | (ISO)
    Row { usage: 0x65, scan: WinScan::E0(0x5D) },    // Application / context menu
    Row { usage: 0x68, scan: WinScan::Plain(0x64) }, // F13
    Row { usage: 0x69, scan: WinScan::Plain(0x65) }, // F14
    Row { usage: 0x6A, scan: WinScan::Plain(0x66) }, // F15
    Row { usage: 0x6B, scan: WinScan::Plain(0x67) }, // F16
    Row { usage: 0x6C, scan: WinScan::Plain(0x68) }, // F17
    Row { usage: 0x6D, scan: WinScan::Plain(0x69) }, // F18
    Row { usage: 0x6E, scan: WinScan::Plain(0x6A) }, // F19
    Row { usage: 0x6F, scan: WinScan::Plain(0x6B) }, // F20
    Row { usage: 0x70, scan: WinScan::Plain(0x6C) }, // F21
    Row { usage: 0x71, scan: WinScan::Plain(0x6D) }, // F22
    Row { usage: 0x72, scan: WinScan::Plain(0x6E) }, // F23
    Row { usage: 0x73, scan: WinScan::Plain(0x76) }, // F24
    Row { usage: 0x87, scan: WinScan::Plain(0x73) }, // International1 (Ro)
    Row { usage: 0x88, scan: WinScan::Plain(0x70) }, // International2 (Kana)
    Row { usage: 0x89, scan: WinScan::Plain(0x7D) }, // International3 (Yen)
    Row { usage: 0x8A, scan: WinScan::Plain(0x79) }, // International4 (Convert/Henkan)
    Row { usage: 0x8B, scan: WinScan::Plain(0x7B) }, // International5 (NonConvert/Muhenkan)
    Row { usage: 0xE0, scan: WinScan::Plain(0x1D) }, // Left control
    Row { usage: 0xE1, scan: WinScan::Plain(0x2A) }, // Left shift
    Row { usage: 0xE2, scan: WinScan::Plain(0x38) }, // Left alt
    Row { usage: 0xE3, scan: WinScan::E0(0x5B) },    // Left GUI (Windows/meta)
    Row { usage: 0xE4, scan: WinScan::E0(0x1D) },    // Right control
    Row { usage: 0xE5, scan: WinScan::Plain(0x36) }, // Right shift
    Row { usage: 0xE6, scan: WinScan::E0(0x38) },    // Right alt (AltGr position)
    Row { usage: 0xE7, scan: WinScan::E0(0x5C) },    // Right GUI (Windows/meta)
];

/// Usages recognized on capture but explicitly **not** injectable: each row
/// is a documented, tested asymmetry.
///
/// Pause: the E1 `1D 45 1D C5` sequence cannot be sent as one ordinary
/// Set-1 make record, so injection fails closed until a special native
/// sequence is implemented and validated.
const CAPTURE_ONLY: [Row; 1] = [Row {
    usage: 0x48, // Pause
    scan: WinScan::E1(0x45),
}];

/// A Windows Set-1 make-code identity as the low-level keyboard hook
/// surfaces it: one byte, plus an explicit prefix classification.
///
/// The enum carries identity only. Break direction (the hook's up flag) and
/// autorepeat are adapter concerns, as is inferring the E1 prefix for Pause
/// from virtual key `0x13`; once inferred, [`WinScan::E1`] states it
/// explicitly.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum WinScan {
    /// A plain (unprefixed) Set-1 make code.
    Plain(u8),
    /// An E0-prefixed (extended) Set-1 make code; the hook reports these as
    /// the scan byte with its extended flag set.
    E0(u8),
    /// An E1-prefixed Set-1 make code. Only Pause (`0x45`) is mapped; every
    /// other E1 value is rejected.
    E1(u8),
}

impl WinScan {
    /// Builds a scan identity from raw hook-style parts: the scan value and
    /// whether the E0/E1 prefix classification applies.
    ///
    /// A `raw` value above `0xFF` is **rejected, never truncated**: this is
    /// what makes the low-level hook's synthetic `AltGr` observation (scan
    /// `0x21D`) explicitly unsupported instead of silently collapsing onto
    /// `0x1D` (physical left Control). Setting both prefix flags at once is
    /// also rejected; Windows never reports that combination.
    #[must_use]
    pub fn from_raw_parts(raw: u32, e0: bool, e1: bool) -> Option<Self> {
        if e0 && e1 {
            return None;
        }
        let code = u8::try_from(raw).ok()?;
        if e1 {
            Some(Self::E1(code))
        } else if e0 {
            Some(Self::E0(code))
        } else {
            Some(Self::Plain(code))
        }
    }
}

impl fmt::Debug for WinScan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WinScan([REDACTED])")
    }
}

/// Compares two scan identities without the (non-const) `PartialEq` impl.
const fn same_scan(a: WinScan, b: WinScan) -> bool {
    match (a, b) {
        (WinScan::Plain(x), WinScan::Plain(y))
        | (WinScan::E0(x), WinScan::E0(y))
        | (WinScan::E1(x), WinScan::E1(y)) => x == y,
        _ => false,
    }
}

/// Returns whether `usage` has an audited mapping (injectable or
/// capture-only). This is exactly the set [`HidKey`] may hold.
pub(crate) const fn usage_supported(usage: u16) -> bool {
    let mut i = 0;
    while i < INJECTABLE.len() {
        if INJECTABLE[i].usage == usage {
            return true;
        }
        i += 1;
    }
    let mut i = 0;
    while i < CAPTURE_ONLY.len() {
        if CAPTURE_ONLY[i].usage == usage {
            return true;
        }
        i += 1;
    }
    false
}

/// Converts a Windows Set-1 scan identity to its HID key.
///
/// Returns `None` for every scan outside the audited coverage — including
/// consumer/media E0 codes, Power, the `PrintScreen` fake shift (`E0 0x2A`),
/// and every E1 byte except Pause's `0x45`.
#[must_use]
pub const fn hid_from_windows(scan: WinScan) -> Option<HidKey> {
    let mut i = 0;
    while i < INJECTABLE.len() {
        if same_scan(INJECTABLE[i].scan, scan) {
            return Some(HidKey(INJECTABLE[i].usage));
        }
        i += 1;
    }
    let mut i = 0;
    while i < CAPTURE_ONLY.len() {
        if same_scan(CAPTURE_ONLY[i].scan, scan) {
            return Some(HidKey(CAPTURE_ONLY[i].usage));
        }
        i += 1;
    }
    None
}

/// Converts a HID key to its **injectable** Windows Set-1 scan identity.
///
/// Returns `None` when the key has no single ordinary Set-1 make record.
/// Pause is the one documented case: recognized on capture
/// ([`hid_from_windows`] maps `E1 0x45`), explicitly unsupported here until
/// its special native sequence is implemented and validated.
#[must_use]
pub const fn windows_from_hid(key: HidKey) -> Option<WinScan> {
    let usage = key.usage();
    let mut i = 0;
    while i < INJECTABLE.len() {
        if INJECTABLE[i].usage == usage {
            return Some(INJECTABLE[i].scan);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u16 = 0x04;
    const PRINT_SCREEN: u16 = 0x46;
    const PAUSE: u16 = 0x48;
    const NUM_LOCK: u16 = 0x53;
    const F12: u16 = 0x45;
    const KEYPAD_MULTIPLY: u16 = 0x55;
    const HOME: u16 = 0x4A;
    const KEYPAD_7: u16 = 0x5F;
    const LEFT_CONTROL: u16 = 0xE0;
    const RIGHT_CONTROL: u16 = 0xE4;
    const LEFT_ALT: u16 = 0xE2;
    const RIGHT_ALT: u16 = 0xE6;
    const LEFT_SHIFT: u16 = 0xE1;
    const RIGHT_SHIFT: u16 = 0xE5;
    const LEFT_META: u16 = 0xE3;
    const RIGHT_META: u16 = 0xE7;

    fn key(usage: u16) -> HidKey {
        HidKey::from_usage(usage).unwrap_or_else(|| panic!("usage {usage:#06x} must be supported"))
    }

    #[test]
    fn table_sizes_pin_the_audited_coverage() {
        assert_eq!(INJECTABLE.len(), 121);
        assert_eq!(CAPTURE_ONLY.len(), 1);
        // 121 injectable + 1 capture-only = the 122 documented usages.
    }

    #[test]
    fn table_usages_are_unique_strictly_ascending_and_in_page_7() {
        for window in INJECTABLE.windows(2) {
            assert!(
                window[0].usage < window[1].usage,
                "INJECTABLE must stay sorted by usage"
            );
        }
        for row in INJECTABLE.iter().chain(CAPTURE_ONLY.iter()) {
            assert!(
                (0x04..=0xE7).contains(&row.usage),
                "usage {:#06x} outside page-0x07 key range",
                row.usage
            );
        }
        assert_eq!(CAPTURE_ONLY[0].usage, PAUSE);
    }

    #[test]
    fn scan_identities_are_unique_across_both_tables() {
        // A reverse lookup is only unambiguous if no two rows share a scan
        // identity (prefix included).
        let rows = INJECTABLE.iter().chain(CAPTURE_ONLY.iter());
        for (index, row) in rows.enumerate() {
            let later = INJECTABLE.iter().chain(CAPTURE_ONLY.iter()).skip(index + 1);
            for other in later {
                assert_ne!(
                    row.scan, other.scan,
                    "scan identity mapped to two usages ({:#06x}, {:#06x})",
                    row.usage, other.usage
                );
            }
        }
    }

    #[test]
    fn from_usage_accepts_exactly_the_table_usages() {
        let mut expected = vec![false; usize::from(u16::MAX) + 1];
        for row in INJECTABLE.iter().chain(CAPTURE_ONLY.iter()) {
            expected[usize::from(row.usage)] = true;
        }
        for usage in 0..=u16::MAX {
            assert_eq!(
                HidKey::from_usage(usage).is_some(),
                expected[usize::from(usage)],
                "usage {usage:#06x} support mismatch"
            );
        }
    }

    #[test]
    fn every_injectable_mapping_round_trips_to_the_same_usage() {
        for row in INJECTABLE {
            let hid = key(row.usage);
            let scan = windows_from_hid(hid)
                .unwrap_or_else(|| panic!("usage {:#06x} must be injectable", row.usage));
            assert_eq!(scan, row.scan);
            let back = hid_from_windows(scan)
                .unwrap_or_else(|| panic!("scan {scan:?} must be recognized"));
            assert_eq!(back.usage(), row.usage);
        }
    }

    #[test]
    fn every_accepted_scan_maps_back_to_itself() {
        // Full sweep of the WinScan space: anything accepted reverses to the
        // identical scan, except the single documented capture-only Pause.
        for code in 0u16..=0xFF {
            let byte = u8::try_from(code).expect("fits u8");
            for scan in [WinScan::Plain(byte), WinScan::E0(byte), WinScan::E1(byte)] {
                if let Some(hid) = hid_from_windows(scan) {
                    match windows_from_hid(hid) {
                        Some(back) => assert_eq!(back, scan),
                        None => {
                            assert_eq!(scan, WinScan::E1(0x45), "only Pause may be capture-only");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn pause_is_the_only_capture_only_asymmetry() {
        let pause = key(PAUSE);
        assert_eq!(hid_from_windows(WinScan::E1(0x45)), Some(pause));
        assert_eq!(windows_from_hid(pause), None);
        for row in INJECTABLE {
            assert!(
                windows_from_hid(key(row.usage)).is_some(),
                "usage {:#06x} unexpectedly not injectable",
                row.usage
            );
        }
    }

    #[test]
    fn numlock_pause_and_f12_split_the_0x45_and_0x58_bytes() {
        // The hook can report Pause as plain 0x45 with virtual key 0x13.
        // The adapter must infer E1; missing inference must fail closed
        // rather than becoming NumLock. F12's usage is 0x45 but
        // its Set-1 byte is 0x58 — the two must not be conflated.
        assert_eq!(hid_from_windows(WinScan::Plain(0x45)), None);
        assert_eq!(hid_from_windows(WinScan::E0(0x45)), Some(key(NUM_LOCK)));
        assert_eq!(hid_from_windows(WinScan::E1(0x45)), Some(key(PAUSE)));
        assert_eq!(hid_from_windows(WinScan::Plain(0x58)), Some(key(F12)));
        assert_eq!(windows_from_hid(key(F12)), Some(WinScan::Plain(0x58)));
    }

    #[test]
    fn print_screen_and_keypad_multiply_split_0x37() {
        assert_eq!(hid_from_windows(WinScan::E0(0x37)), Some(key(PRINT_SCREEN)));
        assert_eq!(
            hid_from_windows(WinScan::Plain(0x37)),
            Some(key(KEYPAD_MULTIPLY))
        );
    }

    #[test]
    fn navigation_and_keypad_positions_stay_distinct() {
        // Set-1 reuses one byte for both families; only the E0 prefix
        // separates them, so both must resolve and never collapse.
        for (byte, navigation, keypad) in [
            (0x47, HOME, KEYPAD_7),
            (0x48, 0x52, 0x60), // up / keypad 8
            (0x49, 0x4B, 0x61), // page up / keypad 9
            (0x4B, 0x50, 0x5C), // left / keypad 4
            (0x4D, 0x4F, 0x5E), // right / keypad 6
            (0x4F, 0x4D, 0x59), // end / keypad 1
            (0x50, 0x51, 0x5A), // down / keypad 2
            (0x51, 0x4E, 0x5B), // page down / keypad 3
            (0x52, 0x49, 0x62), // insert / keypad 0
            (0x53, 0x4C, 0x63), // delete / keypad .
        ] {
            let nav = hid_from_windows(WinScan::E0(byte))
                .unwrap_or_else(|| panic!("E0 {byte:#04x} must map"));
            let pad = hid_from_windows(WinScan::Plain(byte))
                .unwrap_or_else(|| panic!("plain {byte:#04x} must map"));
            assert_eq!(nav.usage(), navigation);
            assert_eq!(pad.usage(), keypad);
            assert_ne!(nav, pad);
        }
    }

    #[test]
    fn left_and_right_modifiers_split_by_prefix_or_byte() {
        assert_eq!(
            hid_from_windows(WinScan::Plain(0x1D)),
            Some(key(LEFT_CONTROL))
        );
        assert_eq!(
            hid_from_windows(WinScan::E0(0x1D)),
            Some(key(RIGHT_CONTROL))
        );
        assert_eq!(hid_from_windows(WinScan::Plain(0x38)), Some(key(LEFT_ALT)));
        assert_eq!(hid_from_windows(WinScan::E0(0x38)), Some(key(RIGHT_ALT)));
        assert_eq!(
            hid_from_windows(WinScan::Plain(0x2A)),
            Some(key(LEFT_SHIFT))
        );
        assert_eq!(
            hid_from_windows(WinScan::Plain(0x36)),
            Some(key(RIGHT_SHIFT))
        );
        assert_eq!(hid_from_windows(WinScan::E0(0x5B)), Some(key(LEFT_META)));
        assert_eq!(hid_from_windows(WinScan::E0(0x5C)), Some(key(RIGHT_META)));
    }

    #[test]
    fn function_row_maps_to_documented_set1_positions() {
        for (usage, byte) in [
            (0x3A, 0x3B), // F1
            (0x43, 0x44), // F10
            (0x44, 0x57), // F11
            (0x45, 0x58), // F12
            (0x68, 0x64), // F13
            (0x73, 0x76), // F24
        ] {
            assert_eq!(windows_from_hid(key(usage)), Some(WinScan::Plain(byte)));
        }
    }

    #[test]
    fn altgr_fake_control_scan_is_rejected_not_truncated() {
        // The low-level hook reports the synthetic AltGr left Control as
        // scan 0x21D (with its extended flag). Truncating to 0x1D would
        // silently forge a physical left Control press.
        assert_eq!(WinScan::from_raw_parts(0x21D, true, false), None);
        assert_eq!(WinScan::from_raw_parts(0x21D, false, false), None);
        assert_eq!(
            hid_from_windows(WinScan::Plain(0x1D)),
            Some(key(LEFT_CONTROL))
        );
    }

    #[test]
    fn from_raw_parts_rejects_out_of_range_values_and_conflicting_prefixes() {
        assert_eq!(WinScan::from_raw_parts(0x100, false, false), None);
        assert_eq!(WinScan::from_raw_parts(0xFFFF_FFFF, false, false), None);
        assert_eq!(WinScan::from_raw_parts(0x45, true, true), None);
    }

    #[test]
    fn from_raw_parts_builds_plain_e0_and_e1_identities() {
        assert_eq!(
            WinScan::from_raw_parts(0x1E, false, false),
            Some(WinScan::Plain(0x1E))
        );
        assert_eq!(
            WinScan::from_raw_parts(0x37, true, false),
            Some(WinScan::E0(0x37))
        );
        assert_eq!(
            WinScan::from_raw_parts(0x45, false, true),
            Some(WinScan::E1(0x45))
        );
        assert_eq!(
            WinScan::from_raw_parts(0x00, false, false),
            Some(WinScan::Plain(0x00))
        );
    }

    #[test]
    fn printscreen_fake_shift_and_consumer_media_scans_are_unsupported() {
        // Modifier-dependent encodings remain unsupported, without guessing
        // an ordinary PrintScreen/Pause identity. Hardware is unvalidated.
        assert_eq!(hid_from_windows(WinScan::Plain(0x54)), None);
        assert_eq!(hid_from_windows(WinScan::E0(0x46)), None);
        // E0 0x2A is the fake Shift Windows emits around PrintScreen (the
        // vk 0xFF records the adapter filters); it must have no mapping of
        // its own. The remaining bytes are the legacy consumer/media and
        // Power positions, deliberately not adapted.
        for byte in [0x2A, 0x20, 0x22, 0x24, 0x19, 0x10, 0x2E, 0x30, 0x5E] {
            assert_eq!(
                hid_from_windows(WinScan::E0(byte)),
                None,
                "E0 {byte:#04x} must be unsupported"
            );
        }
    }

    #[test]
    fn documented_unsupported_usages_are_rejected() {
        let unsupported = [
            0x0000, 0x0003, // reserved/error
            0x0032, // non-US # ~
            0x0066, // power
            0x0067, // keypad =
            0x0074, 0x0075, 0x0076, 0x0077, 0x0078, // execute..stop
            0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, // again..find
            0x007F, 0x0080, 0x0081, // volume mute/up/down
            0x0082, 0x0083, 0x0084, // locking caps/num/scroll
            0x0085, 0x0086, // keypad comma, AS/400 keypad =
            0x008C, 0x008F, // international6..9
            0x0090, 0x0091, 0x0092, 0x0093, 0x0094, // LANG1..5
            0x0095, 0x00DF, // reserved upper slots
            0x00E8, 0x00FF, // beyond the modifier block
            0x0100, 0xFFFF, // outside page-0x07 key range
        ];
        for usage in unsupported {
            assert!(
                HidKey::from_usage(usage).is_none(),
                "usage {usage:#06x} must be unsupported"
            );
        }
    }

    #[test]
    fn unsupported_e1_codes_are_rejected() {
        for byte in [0x00, 0x1D, 0x37, 0x46, 0xFF] {
            assert_eq!(
                hid_from_windows(WinScan::E1(byte)),
                None,
                "E1 {byte:#04x} must be unsupported"
            );
        }
    }

    #[test]
    fn debug_output_is_redacted() {
        let hid = key(A);
        assert_eq!(format!("{hid:?}"), "HidKey([REDACTED])");
        assert_eq!(format!("{:?}", WinScan::E0(0x37)), "WinScan([REDACTED])");
    }

    #[test]
    fn values_stay_compact() {
        use core::mem::size_of;
        assert_eq!(size_of::<WinScan>(), 2);
    }
}
