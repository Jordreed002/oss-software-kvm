//! Pure key-identity normalization tables for the Software KVM ground-up
//! rebuild (ADR `docs/adr/0007-physical-key-normalization.md`).
//!
//! This crate is the explicit HID normalization step that sits **before**
//! any native input boundary. [`HidKey`] is the validated USB HID
//! Keyboard/Keypad page (0x07) identity, [`WinScan`] is the explicit Windows
//! Set-1 scan identity, and the conversions between them ([`hid_from_windows`],
//! [`windows_from_hid`]) are pure table lookups that never guess: every value
//! outside the audited coverage documented below is rejected as `None`,
//! never silently mapped onto a nearby key.
//!
//! # Crate contract
//!
//! * `no_std`, allocation-free, `forbid(unsafe_code)`, zero dependencies.
//! * Every public function is a pure, bounded lookup over fixed-size data.
//! * `Debug` output of every key-bearing type is redacted to the family
//!   name: no usage ID, scan byte, prefix or held-modifier state is ever
//!   rendered.
//! * The foundation `KeyCode` stays opaque and unchanged: this crate defines
//!   **no** conversion to or from it, and a raw native code must never be
//!   reinterpreted as a HID usage. The future native adapter normalizes
//!   through [`HidKey`] explicitly before filling a routed event; no peer
//!   wire format or native adapter is integrated by this crate.
//! * No physical or native-capability claim lives here. Table tests do not
//!   prove physical shortcuts, `AltGr` behaviour, lock-key LED state, secure
//!   desktops, or injected-event handling.
//!
//! # Provenance of the Windows table values
//!
//! The Set-1 scan values are adapted from this repository's own legacy
//! tables (same project, MIT OR Apache-2.0 — not third-party code), per the
//! reuse audit in `docs/overhaul/native-input-slice.md` §6:
//!
//! * usage → Set-1: `scan_code()` in `crates/kvm-windows/src/mapping.rs` at
//!   commit `5c343d2` (blob `2cb1f43dd4f4960985e7937ef809356548b4f53b`).
//! * Set-1 → usage, the E1/Pause capture asymmetry, and the vk `0xFF`
//!   synthetic-prefix observation: `key_from_scan_code()` and
//!   `translate_low_level_keyboard()` in `crates/kvm-windows/src/capture.rs`
//!   at commit `173682b` (blob `93d91ce0961157150282ca5d31b7b4e216d9ea79`).
//! * The legacy `kvm_input::KeyCode` variant list (`crates/kvm-input/src/key.rs`
//!   at commit `2afc958`, blob `8d4967a057c6395f40b047ca1528cd18d86ee1dc`)
//!   was used only as a coverage checklist; it is not this crate's domain
//!   type, and its serde-carrying `Unidentified { page, id }` escape hatch
//!   has no equivalent here.
//!
//! The values were re-keyed by HID usage ID and cross-checked against the
//! USB HID Usage Tables, Keyboard/Keypad page 0x07 (USB HID Device Class
//! Definition 1.11), and Microsoft's "USB HID to PS/2 Scan Code Translation
//! Table" (Set-1 make codes as surfaced by the Windows low-level keyboard
//! hook). Deliberate divergences from the legacy tables are listed below and
//! pinned by tests.
//!
//! # Exact supported coverage (122 usages)
//!
//! [`HidKey`] constructs for exactly these page-0x07 usages, and 121 of them
//! are injectable on Windows:
//!
//! * Letters `a`–`z` (0x04–0x1D) and digits `1`–`0` (0x1E–0x27).
//! * Typing positions 0x28–0x39 except 0x32: enter, escape, backspace, tab,
//!   space, `-`, `=`, `[`, `]`, `\`, `;`, `'`, `` ` ``, `,`, `.`, `/`, caps
//!   lock — plus the ISO non-US `\` (0x64).
//! * `F1`–`F12` (0x3A–0x45) and `F13`–`F24` (0x68–0x73).
//! * `PrintScreen` (0x46, E0-prefixed, distinct from keypad `*`) and
//!   `ScrollLock` (0x47).
//! * Navigation 0x49–0x52 (insert, home, page up, delete, end, page down,
//!   four arrows) — E0-prefixed, never conflated with the keypad keys that
//!   share their Set-1 byte.
//! * Keypad 0x53–0x63: `NumLock` (E0 0x45 — plain 0x45 is deliberately
//!   unmapped so Pause fails closed if its virtual-key-based E1 inference
//!   is missing),
//!   divide, multiply, subtract, add, keypad enter, `0`–`9`, decimal point.
//! * Application/ContextMenu (0x65).
//! * International/JIS: 0x87 Ro, 0x88 Kana, 0x89 Yen, 0x8A Convert
//!   (Henkan), 0x8B `NonConvert` (Muhenkan).
//! * Both sides of all four modifiers (0xE0–0xE7).
//!
//! # The one capture-only asymmetry: Pause
//!
//! Pause (0x48) is recognized on capture as [`WinScan::E1`] with scan byte
//! `0x45`. The E1 `1D 45 1D C5` sequence surfaces in the low-level hook as
//! scan `0x45` with virtual key `0x13`; inferring the E1 prefix from that
//! virtual key is the adapter's job, and this crate's [`WinScan::E1`]
//! variant makes the prefix explicit once inferred. Injection of Pause is
//! explicitly unsupported (`windows_from_hid` returns `None`) until its
//! special native sequence is implemented and validated. This is the only
//! capture-only mapping, and it is pinned by tests.
//!
//! # Explicitly unsupported (rejected in both directions, never guessed)
//!
//! * Reserved/error usages 0x00–0x03, and every page-0x07 usage outside the
//!   coverage above, including: non-US `#`/`~` (0x32), Power (0x66), keypad
//!   `=` (0x67 and 0x86), Execute/Help/Menu/Select/Stop/Again/Undo/Cut/
//!   Copy/Paste/Find (0x74–0x7E), volume mute/down/up (0x7F–0x81), locking
//!   Caps/Num/Scroll (0x82–0x84), keypad comma (0x85), International6–9
//!   (0x8C–0x8F), LANG1–5 (0x90–0x94), and every other reserved slot up to
//!   0xE7's neighbours. Also unsupported are `SysReq` through `ExSel`
//!   (0x9A through 0xA4) and extended keypad usages (0xB0 through 0xDD),
//!   including keypad left/right parentheses (0xB6/0xB7).
//! * Non-US `#` (0x32) shares Set-1 0x2B with usage 0x31. It is rejected
//!   to keep reverse lookup unambiguous. A future Mac adapter needs an
//!   explicit policy for this identity.
//! * Modifier-dependent special encodings: Alt+`PrintScreen` / `SysRq`
//!   (plain 0x54) and Ctrl+Pause / Break (E0 0x46) return `None`.
//!   These outcomes need separate physical hardware validation.
//! * Consumer page (0x0C) media keys: they have no page-0x07 identity and
//!   are never overloaded onto a high bit. The legacy E0 translations for
//!   play/pause (E0 0x22), stop (E0 0x24), next track (E0 0x19), previous
//!   track (E0 0x10), mute (E0 0x20), volume down (E0 0x2E) and volume up
//!   (E0 0x30) are **deliberately not adapted** — they need a reviewed
//!   consumer-page design, not a guessed table row.
//! * Power (E0 0x5E): a system-control key, dropped from the legacy set as
//!   a documented divergence rather than silently forwarded.
//! * `Fn` and `Eject`: neither has a standard page-0x07 usage.
//! * E1 codes other than `0x45`.
//! * Any raw scan value above `0xFF` (see [`WinScan::from_raw_parts`]) —
//!   most importantly the low-level hook's synthetic `AltGr` observation,
//!   scan `0x21D`: it is rejected outright, never truncated to `0x1D`
//!   (physical left Control). Native `AltGr` behaviour is unvalidated and
//!   gets no fake Ctrl+Alt semantic normalization from a table.
//! * The fake Shift prefixes Windows emits around `PrintScreen` (E0 0x2A /
//!   E0 0xAA with virtual key 0xFF): E0 0x2A has no mapping row. The
//!   adapter filters virtual-key-0xFF records before consulting this
//!   crate; the keymap independently rejects the byte.
//!
//! # Adapter responsibilities (not implemented here)
//!
//! Make/break direction (the hook's up flag), autorepeat, the vk `0xFF`
//! synthetic-prefix filter, E1 inference from vk `0x13`, modifier *role*
//! translation (functional/positional Command↔Control and similar) and
//! chord ordering all belong to the future native adapter, per ADR 0007.
//! [`ModifierState`] tracks physical sides only and performs no semantic
//! chord remapping.
//!
//! ```
//! use kvm_keymap::{hid_from_windows, windows_from_hid, HidKey, WinScan};
//!
//! // Plain 0x1E is the letter `a` (usage 0x04); E0 0x1E is no key at all.
//! let a = hid_from_windows(WinScan::Plain(0x1E)).unwrap();
//! assert_eq!(a.usage(), 0x04);
//! assert_eq!(windows_from_hid(a), Some(WinScan::Plain(0x1E)));
//! assert_eq!(hid_from_windows(WinScan::E0(0x1E)), None);
//!
//! // The AltGr synthetic control scan is rejected, not truncated to 0x1D.
//! assert_eq!(WinScan::from_raw_parts(0x21D, true, false), None);
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub(crate) mod hid;
pub(crate) mod modifier;
pub(crate) mod windows;

pub use hid::HidKey;
pub use modifier::ModifierState;
pub use windows::{hid_from_windows, windows_from_hid, WinScan};
