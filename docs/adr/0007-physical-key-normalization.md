# Explicit HID key normalization before native input

Status: Accepted standalone component after Opus review and corrections in
5acf8ab, 2026-11-17. The existing user
authorization for the ground-up rebuild covers this pure mapping increment.
It does not authorize automatically running a global input hook or probe.

Add a fresh `kvm-keymap` crate with pure no_std, allocation-free functions and
no unsafe code. Legacy orchestration is not a dependency. Adapt only the Windows
scan-code table values identified in native-input-slice.md, with exact source
SHA/provenance and repository license. Independent Opus review is required before
acceptance. The legacy enum is a coverage checklist, not the new domain type.

## Types and boundaries

Use a distinct private-field `HidKey` for supported USB Keyboard/Keypad page
0x07 usage IDs. Windows scan codes use a different type with explicit plain/E0
prefix; E1/Pause handling is explicit. Constructors reject invalid or unsupported
values. Do not overload a high bit for consumer/media keys or silently map an
unknown key to a nearby position. Debug output redacts key identity.

Keep the existing foundation KeyCode as opaque storage for now rather than
silently redefining every current caller. The future native boundary must
normalize through HidKey before filling a routed event; raw Windows or Mac codes
must never be interpreted as shared cross-platform identities. Do not introduce
a lossy implicit conversion between a native scan code and a HID key. No peer
input wire format or native adapter is integrated by this mapping increment.

## Windows conversion

Provide Windows Set-1 to HID and HID to injectable Set-1 conversions. Capture
may recognize Pause/E1 while injection explicitly reports it unsupported until
its special native sequence is implemented and validated. Handle PrintScreen
and NumLock distinctly; do not conflate E0 navigation with keypad keys. Reject
scan values outside their representation rather than truncating them.

The low-level hook's synthetic AltGr left-Control observation (scan 0x21D) is
explicitly unsupported, not silently converted to physical left Control. Native
AltGr behavior still needs physical validation. No fake Ctrl+Alt semantic
normalization is implemented by a table.

Every supported injectable mapping round-trips to the same HID usage. Any
capture-only mapping is enumerated and tested as asymmetric. Cover ANSI/ISO
positions, left/right modifiers, function keys and keypad/navigation distinctions
from the audited legacy table. Consumer/media, Fn, language and unsupported
special encodings return explicit unsupported results. Document the exact set.

## Modifier state and future native policy

Implement bounded left/right modifier tracking over HID usages, with aggregate
state computed from both sides. Releasing Left Control while Right Control is
still held must not clear aggregate Control. Duplicate downs and unmatched ups
are idempotent. Preserve side identity; functional role remapping and synthesized
chord ordering remain a later explicit mapping step.

For the later native probe, foreign injected events pass through locally and
are never forwarded. Proposed emergency chord is Ctrl+Alt+Shift+F12, checked on
raw physical input before routing; its native behavior is not implemented or
certified here. Windows 0.62.2 is an approved dependency candidate for a future
native adapter, subject to its own reviewed diff. No native dependency is needed
for this crate. sync_channel::try_send is not a hard real-time or wait-free
guarantee; publication strategy still requires correctness and timing evidence.

Run actual workspace formatting, focused mapping/modifier tests, strict host and
Apple cross-clippy. Tests and static table review do not prove physical shortcuts,
AltGr, lock keys, secure desktop, injected-event feedback or native suppression.
