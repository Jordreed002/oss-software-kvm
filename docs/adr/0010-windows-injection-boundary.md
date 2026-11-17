# Windows injection boundary before capture integration

Status: Accepted standalone library after Opus review and coordinator test
corrections, 2026-11-17. Build a standalone library;
do not run native injection or connect it to the agent, UI or capture callbacks.

## Scope

Add fresh `kvm-input-windows` with accepted keymap, session-gate and press-ledger
dependencies. Reuse the ledger's five-button type to avoid identity conversion,
plus target-specific windows 0.62.2 bindings. No legacy orchestration dependency
or copied native implementation. The pure input encoder compiles on all hosts.
The actual Windows effect is behind a non-default `native-injection` Cargo
feature. No binary, startup code, hooks, runtime activation or network is added.
Enabling a build feature is not physical-test authorization.

Supported event values are a validated HidKey plus Down/Up, five pointer buttons
plus Down/Up, relative integer i32 motion, and signed i32 vertical/horizontal
wheel units. No floats or absolute-coordinate/DPI interpretation. Wheel values
are native wheel units, not lines or pixels. Every event-bearing Debug output
is redacted. Errors are closed categories without payload content or identifiers.

## Submission and representation

The pure encoder returns one fixed owned descriptor per event, with no heap
allocation, waits, I/O or logging. Keyboard encoding calls windows_from_hid:
Pause is unsupported, E0 adds EXTENDEDKEY, every mapped keyboard event uses
SCANCODE and virtual-key zero, and Up adds KEYUP. Buttons map to exact mouse
flags, with XBUTTON1/2 data for Back/Forward. Signed wheel data preserves its
32-bit representation. Relative motion is not silently scaled or accelerated
by this library; actual Windows pointer processing still requires validation.

Use one distinct u32-width replacement injection tag, representable without
truncation on both 32/64-bit Windows. It marks every keyboard/mouse record.
Document it for the future feedback filter. It is not an authentication secret.

Actual submission borrows an accepted session-gate Reservation. Encode first,
then check reservation.is_current immediately before calling SendInput with one
INPUT and the exact checked INPUT size. Hold the borrowed guard throughout the
call and result handling. No retry. Exactly one insertion is success; zero or
unexpected count is NativeRejected. A successful insertion is not proof that
the foreground application consumed the event. UIPI can reject input without
an error that identifies UIPI; never report elevation success from GetLastError.
Gate closure can race after the check; the reservation fences drain, it does
not make the OS effect atomic with closure. The caller owns faulting and held
input reconciliation. Cleanup after closure needs its own reviewed contract;
this normal-submission API cannot perform it with a stale reservation.

Use safe Rust except for the narrow Windows binding call and any unavoidable
union inspection confined to tests. Every unsafe block needs a concrete safety
argument. Do not relax workspace unsafe lint globally. Unit tests never call
SendInput, including when native-injection is enabled.

## Acceptance

Test all injectable keyboard encodings including both modifier sides, E0 keypad
and navigation distinctions, PrintScreen, unsupported Pause, every button up/down,
negative/zero/positive motion and both wheel axes including i32 extremes, tag
presence and redacted Debug. Test native record construction without submitting.
Verify default build excludes the effect API; compile the opt-in feature on
Windows, and pure code on Linux and Apple cross-targets. Run focused tests,
formatting and strict all-target clippy. Independent coordinator-owned Opus
review precedes acceptance. No physical native correctness, allocation timing,
latency, permissions or cleanup acceptance follows from encoding tests.

Primary API reference: [Microsoft SendInput documentation](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput).
