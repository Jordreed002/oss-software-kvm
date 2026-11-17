//! [`HidKey`]: the validated USB HID Keyboard/Keypad page (0x07) identity.

use core::fmt;

use crate::windows;

/// A supported USB HID Keyboard/Keypad page (0x07) usage ID.
///
/// The field is private to this crate and construction validates:
/// [`HidKey::from_usage`] returns `None` for every usage outside the audited
/// supported set documented at the crate root — reserved page-0x07 slots,
/// consumer/media functions, `Fn`, language keys, and every other usage
/// page. There is no `Unidentified` escape hatch and no overload bit: a
/// value that cannot be named exactly is not carried.
///
/// Supported means *has an audited mapping*, not merely *exists in the
/// spec*: the set is currently derived from the reviewed Windows coverage
/// (plus capture-only Pause). Extending it is a reviewed table change, not a
/// runtime fallback.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct HidKey(pub(crate) u16);

impl HidKey {
    /// Validates `usage` as a supported page-0x07 usage.
    ///
    /// Returns `None` for anything outside the exact coverage documented at
    /// the crate root; the value is never rounded to a nearby key.
    #[must_use]
    pub const fn from_usage(usage: u16) -> Option<Self> {
        if windows::usage_supported(usage) {
            Some(Self(usage))
        } else {
            None
        }
    }

    /// Returns the page-0x07 usage ID.
    #[must_use]
    pub const fn usage(self) -> u16 {
        self.0
    }
}

impl fmt::Debug for HidKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HidKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn construction_round_trips_the_usage_value() {
        for usage in [0x04, 0x2C, 0x46, 0x53, 0x64, 0x8B, 0xE0, 0xE7] {
            let key = HidKey::from_usage(usage)
                .unwrap_or_else(|| panic!("usage {usage:#06x} must be supported"));
            assert_eq!(key.usage(), usage);
        }
    }

    #[test]
    fn debug_output_is_redacted() {
        let rendered = format!("{:?}", HidKey::from_usage(0xE0).expect("left control"));
        assert_eq!(rendered, "HidKey([REDACTED])");
    }

    #[test]
    fn values_stay_compact() {
        assert_eq!(size_of::<HidKey>(), 2);
    }
}
