//! The raw emergency chord: a seven-bit physical-down set.
//!
//! Tracks exactly the seven physical controls ADR 0011 §3 step 3 names: both
//! Ctrls, both Alts, both plain Shifts and F12. The `E0 0x2A` and `E0 0x36`
//! fake shifts are deliberately not members, so synthetic `PrintScreen`
//! sequences cannot complete the chord. Nothing outside H is consulted: no
//! worker, owner, channel or mapping table.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use core::fmt;

use kvm_keymap::WinScan;

// Bit positions of the seven tracked physical controls.
const LCTRL: u8 = 1 << 0; // Plain(0x1D)
const RCTRL: u8 = 1 << 1; // E0(0x1D)
const LALT: u8 = 1 << 2; // Plain(0x38)
const RALT: u8 = 1 << 3; // E0(0x38)
const LSHIFT: u8 = 1 << 4; // Plain(0x2A)
const RSHIFT: u8 = 1 << 5; // Plain(0x36)
const F12_BIT: u8 = 1 << 6; // Plain(0x58)
const ALL: u8 = LCTRL | RCTRL | LALT | RALT | LSHIFT | RSHIFT | F12_BIT;

/// The emergency-chord down set. Updated only from events that passed the
/// injected filter and raw identity steps of the callback; a stale bit left
/// by a missed up can cause a spurious emergency (fails safe), and a missed
/// down can prevent the chord from firing. Both are accepted residual
/// behaviours listed in ADR 0011 §7.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RawChord {
    bits: u8,
}

impl RawChord {
    /// An empty (nothing held) chord set.
    #[must_use]
    pub const fn new() -> Self {
        Self { bits: 0 }
    }

    /// Updates the physical-down set for one identified transition. Scans
    /// that are not chord members (including both fake shifts) leave the set
    /// unchanged.
    pub fn observe(&mut self, scan: WinScan, up: bool) {
        let Some(bit) = member_bit(scan) else {
            return;
        };
        if up {
            self.bits &= !bit;
        } else {
            self.bits |= bit;
        }
    }

    /// Whether any Ctrl, any Alt and any Shift are currently down — the
    /// condition that arms the chord. Called on an F12 first down.
    #[must_use]
    pub const fn emergency_ready(self) -> bool {
        (self.bits & (LCTRL | RCTRL) != 0)
            && (self.bits & (LALT | RALT) != 0)
            && (self.bits & (LSHIFT | RSHIFT) != 0)
    }

    /// Whether the given physical control is recorded as down. Exposed for
    /// software tests; carries no authority.
    #[must_use]
    pub const fn is_down(self, scan: WinScan) -> bool {
        match member_bit(scan) {
            Some(bit) => self.bits & bit != 0,
            None => false,
        }
    }

    /// The raw bit set, for software assertions only. Exactly the seven
    /// documented controls are representable.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.bits & ALL
    }
}

impl Default for RawChord {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RawChord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RawChord([REDACTED])")
    }
}

/// The chord bit for a scan, if it is one of the seven members.
const fn member_bit(scan: WinScan) -> Option<u8> {
    match scan {
        WinScan::Plain(0x1D) => Some(LCTRL),
        WinScan::E0(0x1D) => Some(RCTRL),
        WinScan::Plain(0x38) => Some(LALT),
        WinScan::E0(0x38) => Some(RALT),
        WinScan::Plain(0x2A) => Some(LSHIFT),
        WinScan::Plain(0x36) => Some(RSHIFT),
        WinScan::Plain(0x58) => Some(F12_BIT),
        _ => None,
    }
}
