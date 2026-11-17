//! [`ModifierState`]: bounded left/right physical-modifier tracking.

use core::fmt;

use crate::hid::HidKey;

const LEFT_CONTROL: u8 = 1 << 0;
const LEFT_SHIFT: u8 = 1 << 1;
const LEFT_ALT: u8 = 1 << 2;
const LEFT_META: u8 = 1 << 3;
const RIGHT_CONTROL: u8 = 1 << 4;
const RIGHT_SHIFT: u8 = 1 << 5;
const RIGHT_ALT: u8 = 1 << 6;
const RIGHT_META: u8 = 1 << 7;

/// Bounded physical-modifier ledger over the HID modifier usages
/// 0xE0–0xE7.
///
/// State is one byte — a fixed bit per side of Control, Shift, Alt and
/// Meta — so tracking is allocation-free and bounded no matter how many
/// transitions arrive. [`press`](Self::press) and [`release`](Self::release)
/// are idempotent: a duplicate press (keyboard autorepeat) keeps a held key
/// held, and a release without a matching press leaves state unchanged.
/// Non-modifier keys are ignored.
///
/// Aggregate accessors ([`control`](Self::control), [`shift`](Self::shift),
/// [`alt`](Self::alt), [`meta`](Self::meta)) OR both sides, so releasing
/// Left Control while Right Control is still held does **not** clear
/// aggregate Control. Side identity is preserved and queried separately;
/// this type performs no functional-role remapping and no synthesized chord
/// ordering — those are a later, explicit mapping step (ADR 0007).
///
/// ```
/// use kvm_keymap::{HidKey, ModifierState};
///
/// let left = HidKey::from_usage(0xE0).unwrap(); // left control
/// let right = HidKey::from_usage(0xE4).unwrap(); // right control
///
/// let mut state = ModifierState::new();
/// state.press(left);
/// state.press(right);
/// state.release(left);
///
/// assert!(!state.left_control());
/// assert!(state.right_control());
/// assert!(state.control(), "aggregate survives one side's release");
/// ```
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct ModifierState(u8);

impl ModifierState {
    /// Creates a ledger with every modifier released.
    #[must_use]
    pub const fn new() -> Self {
        Self(0)
    }

    /// Records a modifier press.
    ///
    /// Idempotent: a key that is already held stays held, so keyboard
    /// autorepeat cannot change state. Non-modifier keys are ignored.
    pub const fn press(&mut self, key: HidKey) {
        if let Some(bit) = modifier_bit(key) {
            self.0 |= bit;
        }
    }

    /// Records a modifier release.
    ///
    /// Idempotent: releasing a key that is not held leaves state unchanged
    /// (a stray up never presses anything). Non-modifier keys are ignored.
    pub const fn release(&mut self, key: HidKey) {
        if let Some(bit) = modifier_bit(key) {
            self.0 &= !bit;
        }
    }

    /// Whether physical Left Control is held.
    #[must_use]
    pub const fn left_control(self) -> bool {
        self.0 & LEFT_CONTROL != 0
    }

    /// Whether physical Right Control is held.
    #[must_use]
    pub const fn right_control(self) -> bool {
        self.0 & RIGHT_CONTROL != 0
    }

    /// Whether physical Left Shift is held.
    #[must_use]
    pub const fn left_shift(self) -> bool {
        self.0 & LEFT_SHIFT != 0
    }

    /// Whether physical Right Shift is held.
    #[must_use]
    pub const fn right_shift(self) -> bool {
        self.0 & RIGHT_SHIFT != 0
    }

    /// Whether physical Left Alt is held.
    #[must_use]
    pub const fn left_alt(self) -> bool {
        self.0 & LEFT_ALT != 0
    }

    /// Whether physical Right Alt (the `AltGr` position) is held.
    #[must_use]
    pub const fn right_alt(self) -> bool {
        self.0 & RIGHT_ALT != 0
    }

    /// Whether physical Left Meta (Windows key) is held.
    #[must_use]
    pub const fn left_meta(self) -> bool {
        self.0 & LEFT_META != 0
    }

    /// Whether physical Right Meta (Windows key) is held.
    #[must_use]
    pub const fn right_meta(self) -> bool {
        self.0 & RIGHT_META != 0
    }

    /// Whether either Control side is held.
    #[must_use]
    pub const fn control(self) -> bool {
        self.0 & (LEFT_CONTROL | RIGHT_CONTROL) != 0
    }

    /// Whether either Shift side is held.
    #[must_use]
    pub const fn shift(self) -> bool {
        self.0 & (LEFT_SHIFT | RIGHT_SHIFT) != 0
    }

    /// Whether either Alt side is held.
    #[must_use]
    pub const fn alt(self) -> bool {
        self.0 & (LEFT_ALT | RIGHT_ALT) != 0
    }

    /// Whether either Meta side is held.
    #[must_use]
    pub const fn meta(self) -> bool {
        self.0 & (LEFT_META | RIGHT_META) != 0
    }

    /// Whether no modifier is held at all.
    #[must_use]
    pub const fn is_all_released(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Debug for ModifierState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ModifierState([REDACTED])")
    }
}

/// Maps a HID usage to its ledger bit; `None` for non-modifier usages.
const fn modifier_bit(key: HidKey) -> Option<u8> {
    match key.usage() {
        0xE0 => Some(LEFT_CONTROL),
        0xE1 => Some(LEFT_SHIFT),
        0xE2 => Some(LEFT_ALT),
        0xE3 => Some(LEFT_META),
        0xE4 => Some(RIGHT_CONTROL),
        0xE5 => Some(RIGHT_SHIFT),
        0xE6 => Some(RIGHT_ALT),
        0xE7 => Some(RIGHT_META),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEFT_CONTROL: HidKey = HidKey(0xE0);
    const RIGHT_CONTROL: HidKey = HidKey(0xE4);
    const LEFT_SHIFT: HidKey = HidKey(0xE1);
    const RIGHT_SHIFT: HidKey = HidKey(0xE5);
    const LEFT_ALT: HidKey = HidKey(0xE2);
    const RIGHT_ALT: HidKey = HidKey(0xE6);
    const LEFT_META: HidKey = HidKey(0xE3);
    const RIGHT_META: HidKey = HidKey(0xE7);

    fn key(usage: u16) -> HidKey {
        HidKey::from_usage(usage).unwrap_or_else(|| panic!("usage {usage:#06x} must be supported"))
    }

    #[test]
    fn new_starts_with_every_modifier_released() {
        let state = ModifierState::new();
        assert!(state.is_all_released());
        assert!(!state.control());
        assert!(!state.shift());
        assert!(!state.alt());
        assert!(!state.meta());
    }

    #[test]
    fn aggregate_survives_releasing_one_side_while_the_other_is_held() {
        // The legacy `Modifiers::apply` regression: releasing one side
        // cleared the whole group. Aggregates must be computed from both
        // sides.
        type AggregateCase = (HidKey, HidKey, fn(ModifierState) -> bool);
        let aggregates: [AggregateCase; 4] = [
            (LEFT_CONTROL, RIGHT_CONTROL, ModifierState::control),
            (LEFT_SHIFT, RIGHT_SHIFT, ModifierState::shift),
            (LEFT_ALT, RIGHT_ALT, ModifierState::alt),
            (LEFT_META, RIGHT_META, ModifierState::meta),
        ];
        for (left, right, aggregate) in aggregates {
            let mut state = ModifierState::new();
            state.press(left);
            state.press(right);
            assert!(aggregate(state));
            state.release(left);
            assert!(
                aggregate(state),
                "aggregate must survive one side's release"
            );
            state.release(right);
            assert!(!aggregate(state));
        }
    }

    #[test]
    fn duplicate_presses_are_idempotent_and_a_single_release_clears() {
        // Autorepeat delivers repeated downs; one physical up must release
        // the key.
        let mut state = ModifierState::new();
        for _ in 0..5 {
            state.press(LEFT_CONTROL);
        }
        assert!(state.left_control());
        state.release(LEFT_CONTROL);
        assert!(!state.left_control());
        assert!(!state.control());
    }

    #[test]
    fn unmatched_releases_are_idempotent() {
        let mut state = ModifierState::new();
        state.release(LEFT_CONTROL);
        state.release(RIGHT_META);
        assert!(state.is_all_released());
        state.press(LEFT_CONTROL);
        assert!(state.left_control());
        state.release(LEFT_CONTROL);
        state.release(LEFT_CONTROL);
        assert!(!state.left_control());
    }

    #[test]
    fn sides_preserve_their_identity() {
        let mut state = ModifierState::new();
        state.press(LEFT_SHIFT);
        assert!(state.left_shift());
        assert!(!state.right_shift());
        assert!(state.shift());
        state.press(RIGHT_ALT);
        assert!(state.right_alt());
        assert!(!state.left_alt());
        // Groups stay independent.
        assert!(!state.control());
        assert!(!state.meta());
    }

    #[test]
    fn all_eight_modifier_usages_are_tracked() {
        let mut state = ModifierState::new();
        for usage in 0xE0..=0xE7 {
            state.press(key(usage));
        }
        assert!(state.left_control());
        assert!(state.right_control());
        assert!(state.left_shift());
        assert!(state.right_shift());
        assert!(state.left_alt());
        assert!(state.right_alt());
        assert!(state.left_meta());
        assert!(state.right_meta());
        assert!(state.control());
        assert!(state.shift());
        assert!(state.alt());
        assert!(state.meta());
        assert!(!state.is_all_released());
        for usage in 0xE0..=0xE7 {
            state.release(key(usage));
        }
        assert!(state.is_all_released());
    }

    #[test]
    fn non_modifier_keys_are_ignored() {
        let mut state = ModifierState::new();
        state.press(key(0x04)); // a
        state.press(key(0x46)); // print screen
        state.press(key(0x48)); // capture-only pause
        state.release(key(0xE0)); // unmatched modifier release
        state.release(key(0x53)); // num lock
        assert!(state.is_all_released());
    }

    #[test]
    fn debug_output_is_redacted() {
        let mut state = ModifierState::new();
        state.press(LEFT_META);
        state.press(RIGHT_ALT);
        let rendered = format!("{state:?}");
        assert_eq!(rendered, "ModifierState([REDACTED])");
        assert!(!rendered.contains("true"));
    }

    #[test]
    fn storage_stays_bounded() {
        use core::mem::size_of;
        assert_eq!(size_of::<ModifierState>(), 1);
    }
}
