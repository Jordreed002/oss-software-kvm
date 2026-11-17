//! Plain-value raw keyboard observations and callback verdicts.
//!
//! [`RawKeyboard`] is what the 0011b shim copies out of a Win32
//! `KBDLLHOOKSTRUCT` before calling the core: plain numbers, no Win32 types.
//! The `LLKHF_*` constants mirror the documented bit values; this module
//! defines them itself so the crate needs no native dependency.

use core::fmt;

/// `LLKHF_EXTENDED` (0x01): the event carried an E0 prefix.
pub const LLKHF_EXTENDED: u32 = 0x01;

/// `LLKHF_LOWER_IL_INJECTED` (0x02): injected by a lower-integrity process.
/// Implies [`LLKHF_INJECTED`].
pub const LLKHF_LOWER_IL_INJECTED: u32 = 0x02;

/// `LLKHF_INJECTED` (0x10): injected by any process. Authoritative for
/// classification; the injection tag only feeds counters.
pub const LLKHF_INJECTED: u32 = 0x10;

/// `LLKHF_UP` (0x80): a break (release) rather than a make.
pub const LLKHF_UP: u32 = 0x80;

/// One raw keyboard observation as the hook would report it, with all Win32
/// types erased. Values are copied, never interpreted here beyond the flag
/// constants above.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RawKeyboard {
    /// The reported scan code. May exceed one byte (for example the `AltGr`
    /// synthetic `0x21D`); such values are rejected, never truncated, by
    /// [`kvm_keymap::WinScan::from_raw_parts`].
    pub scan: u32,
    /// The reported virtual-key code. Only used to infer the E1 prefix for
    /// Pause (`vk == 0x13` with `scan == 0x45`).
    pub vk: u32,
    /// The raw `flags` field. See the `LLKHF_*` constants.
    pub flags: u32,
    /// The raw `dwExtraInfo` value. Compared against
    /// [`kvm_input_windows::INJECTION_TAG`] for counting only.
    pub extra_info: usize,
}

impl fmt::Debug for RawKeyboard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RawKeyboard([REDACTED])")
    }
}

/// What the 0011b shim should do with the event: call `CallNextHookEx`
/// ([`Verdict::PassLocal`]) or swallow it by returning a nonzero `LRESULT`
/// ([`Verdict::Suppress`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Let the event continue to local delivery.
    PassLocal,
    /// Prevent the event from being passed on.
    Suppress,
}
