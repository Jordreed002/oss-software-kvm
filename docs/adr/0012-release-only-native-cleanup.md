# ADR 0012: Release-only native cleanup submission

- **Status:** Accepted standalone library amendment after independent Opus review,
  2026-11-17. This is a scoped amendment to [ADR 0010](0010-windows-injection-boundary.md)
  and [ADR 0011](0011-windows-callback-worker.md), closing ADR 0011 §7 D13 at design level only.
  Implementation is checkpointed in 31efc0e; coordinator Windows/Linux checks
  and independent review found no blockers. It authorizes no native input or
  physical test. Worker/owner sequencing remains a separate integration gate.
- **Date:** 2026-11-17

## Context

ADR 0011 §5 runs held-key cleanup only after the route gate is closed or faulted and confirmed
drained. At that point every route `Reservation` is stale by design. ADR 0010's `submit` rejects a
stale reservation, and must keep doing so. Its check rejects an effect when it observes closure;
an effect racing closure after that check remains fenced by the guard. ADR 0010 therefore left
cleanup to "its own reviewed contract". ADR 0011 sketched
`Sink::submit_release(&Reservation, Release)` with an Up-only `Release`, which needs a library API that
does not exist yet.

The facts that constrain this design come from the accepted crates as they stand:

| Fact | Source | Consequence |
| --- | --- | --- |
| `Reservation` has one type for every gate. It records the gate and epoch privately and exposes only `is_current`. | `kvm-session-gate` | A function that takes `&Reservation` cannot tell a route reservation from a cleanup reservation. |
| `Gate` has no role. Any holder of an `Arc<Gate>` and a current `Epoch` can reserve. `Gate::open` reopens a Closed (not Faulted) gate with a new generation, and reservations from the old generation stay stale. | `kvm-session-gate` | "Dedicated cleanup gate" and "route never reopens" are owner discipline, not library facts. |
| `submit(&Reservation, Event)` accepts any live reservation and either transition. | `kvm-input-windows` | A cleanup reservation passed to `submit` could carry a Down. The library cannot prevent this. |
| `HeldControl::Key { device, code: KeyCode }` carries a raw `u16` under ADR 0011 §1's loopback convention (`KeyCode::from_raw(hid.usage())`, `DeviceId::from_raw(1)`). `HeldControl::Button` also exists. | `kvm-foundation`, ADR 0011 | Converting a held control to a key is an adapter convention that can fail. It is not a property of `kvm-input-windows`. |
| `HeldSet::peek_release` returns only the head, and `confirm_release` accepts only the head. | `kvm-foundation` | One release that cannot be built or keeps failing blocks every later release in the same pass. |
| Pause maps to `WinScan::E1` and is not injectable. ADR 0011 §3 step 6 records an unsupported first down as `Dropped`, so it never enters `HeldSet`. | `kvm-keymap`, ADR 0011 | A held Pause is an invariant breach, not a normal cleanup case. |

## Decision

Add a release-only key value and a feature-gated release-only submission function to
`kvm-input-windows`. Keep the normal route API exactly as accepted. Put cleanup authority, retries,
deadlines and failure states in the ADR 0011 worker and owner, where they are already defined. Do not
claim that the library authenticates cleanup authority.

### 1. Library API in `kvm-input-windows`

```rust
/// A key-up only. It has no transition field, so it cannot encode a Down.
/// Construction proves the key has an injectable Set-1 encoding (Plain or E0).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct KeyRelease { key: HidKey }                 // private field, no other fields

impl KeyRelease {
    /// # Errors
    /// `InjectionError::UnsupportedKey` when `windows_from_hid(key)` is `None` or `E1` (Pause).
    pub fn new(key: HidKey) -> Result<Self, InjectionError>;
}
impl fmt::Debug for KeyRelease { /* writes "KeyRelease([REDACTED])" */ }

// Default build, all hosts: KeyRelease and KeyRelease::new are pure and always available,
// so the software-only 0011a worker can construct releases without native code.

#[cfg(all(windows, feature = "native-injection"))]
pub use native::submit_release;

// native.rs
/// Submits exactly one key-up after a current-reservation check. The caller
/// must pass a reservation from a dedicated cleanup gate opened after the route
/// gate drained. This function cannot verify that. See ADR 0012.
/// # Errors
/// `StaleReservation` if `!cleanup.is_current()` at the check; `NativeRejected` for an
/// insertion count other than 1. `UnsupportedKey` is not returned for a value made
/// by `KeyRelease::new`; it exists only as a defensive non-panicking path.
pub fn submit_release(cleanup: &Reservation, release: KeyRelease) -> Result<(), InjectionError>;
```

Encoding rules:

- Introduce one private helper, `key_descriptor(key: HidKey, up: bool) -> Result<Descriptor, InjectionError>`.
  `encode(Event::Key { .. })` calls it with `transition == Transition::Up`, and a private
  `release_descriptor(KeyRelease)` calls it with the literal `true`. There is exactly one keyboard
  flag computation. The release record is therefore byte-identical to the accepted
  `encode(Event::Key { key, transition: Up })` record: `SCANCODE | KEYUP`, plus `EXTENDEDKEY` for E0,
  scan from `windows_from_hid`, `wVk` 0, `time` 0 and `dwExtraInfo = INJECTION_TAG`.
- The cleanup Ups carry the same tag as route records. ADR 0011 §3 step 1 passes tagged injected
  events locally without touching the press ledger, so cleanup never feeds back into capture.
- No `From<Event>`, `TryFrom<Event>`, transition parameter, public field or public accessor is added.
  `InjectionError` keeps its three variants. Adding one would change an accepted closed enum, and none is needed.

Native submission refactor (no duplicate FFI):

- Move the body of `submit` into one private function,
  `submit_record(reservation: &Reservation, input: INPUT, effect: impl FnOnce(&INPUT, i32) -> u32) -> Result<(), InjectionError>`.
  It computes the exact `size_of::<INPUT>()` as `i32`, then checks `reservation.is_current()`, then calls
  `effect` exactly once, then maps `1` to `Ok` and anything else to `NativeRejected`. The borrowed
  reservation outlives the whole call.
- `submit` becomes `submit_record(r, record(encode(event)?), send)` and `submit_release` becomes
  `submit_record(r, record(release_descriptor(release)?), send)`. The order stays encode, record,
  size, check, effect, outcome.
- `send` is the single private production effect. It holds the crate's only non-test `unsafe` block,
  `SendInput(core::slice::from_ref(input), size)`, which keeps ADR 0010's safety argument: a
  one-element slice valid for the synchronous call, a union variant matching `type`, every field
  initialised and an exact `cbSize`. No second `SendInput` call site, no second `INPUT` builder and no
  new `windows` feature or dependency is added. `#![deny(unsafe_code)]` stays crate-wide, and the
  `#[allow(unsafe_code)]` stays on `mod native` only.
- The `effect` parameter is a private seam, so tests can verify ordering and outcome mapping
  with a fake effect. No test passes `send` or calls `submit` or `submit_release`.
- No retry, sleep, allocation, logging or I/O is added to either path.

### 2. What the types enforce and what remains coordination

| Obligation | Enforced by | Notes |
| --- | --- | --- |
| A release can never encode a Down | **Type**: private field, no transition, `KEYUP` set unconditionally in `release_descriptor` | Compile-fail tests below |
| A release names an injectable key (not Pause, not unmapped) | **Type**: fallible `KeyRelease::new` is the only constructor | Verified across all 65,536 usages |
| `submit_release` is absent unless Windows and `native-injection` are both set | **cfg** | Compile-fail doctest on default and non-Windows builds |
| The reservation lives through the effect and its outcome | **Borrow** for the duration of the call | The caller still must not drop it early by design, and cannot inside the call |
| `is_current` is checked after encoding and immediately before the effect | **Library code** (`submit_record`), not the type system | Fake-effect tests below. Closure can still race after the check. The guard fences drain, not OS atomicity. |
| A stale route reservation cannot submit a release | **Library**: any stale reservation is rejected, and a closed generation never becomes current again | This covers only reservations from the closed generation. If the owner wrongly reopened a Closed route gate, a *new* route reservation would be current and the library would accept it for `submit_release`. |
| The reservation came from the dedicated cleanup gate, not the route gate | **Coordination only** (ADR 0011 owner and worker) | `Reservation` and `Gate` have no role. The library does **not** authenticate cleanup authority. |
| The cleanup gate was opened only after `route_gate.is_drained(e)` | **Coordination only** (owner) | Tested in 0011a with fakes |
| A cleanup reservation is never passed to normal `submit` | **Coordination only** (worker in `Cleaning` calls only `submit_release`) | Public `submit` accepts any live reservation and cannot refuse it |
| The route gate never reopens after an incomplete cleanup or a timeout | **Coordination only** (owner state machine `Retired`) | `Gate::open` on a Closed gate is permitted by `kvm-session-gate` |
| Confirm the `HeldSet` entry only after `Ok` | **Coordination only** (worker) | — |
| Bounded attempts and deadlines | **Coordination only** (worker and owner) | The library performs exactly one attempt per call |

A role-typed `CleanupReservation` newtype was considered and rejected for this increment. Without
changing the accepted `kvm-session-gate`, it would be a wrapper anyone could build from any
`Reservation`, which adds a false assurance. Changing the gate crate is out of scope. A future ADR may
revisit it with a gate-issued role.

### 3. Constructor input: validated `HidKey`, not `HeldControl`

`KeyRelease::new` takes a validated `HidKey`. It does not take `HeldControl`.

- `kvm-input-windows` does not depend on `kvm-foundation`. Taking `HeldControl` would add that
  dependency and a lockfile edge to an accepted native boundary for one conversion.
- The `HeldControl` → HID mapping is ADR 0011 §1's loopback adapter convention. The device is fixed
  at 1 and `KeyCode::raw()` is read as a HID usage. It is not a foundation-level meaning of
  `KeyCode`. Encoding it into the native library would make that convention look authoritative.
- `HeldControl::Button` has no key release. Accepting `HeldControl` would add a failure case the
  library has no reason to own.
- `HidKey` is already the validated identity that ADR 0010's `Event::Key` uses, so the release path
  uses exactly the same mapping table and validation.

The conversion lives in the 0011a worker crate, which already depends on both `kvm-foundation` and
`kvm-input-windows` with default features. This amends ADR 0011 §2:

```rust
// kvm-keyboard-route::worker_core (0011a). Not part of kvm-input-windows.
pub struct Release { control: HeldControl, key: KeyRelease }   // private fields
impl Release {
    /// The only constructor. Fails closed for Button, a device other than the
    /// loopback DeviceId::from_raw(1), a code that HidKey::from_usage rejects,
    /// or a key that KeyRelease::new rejects (for example Pause).
    pub fn try_from_held(control: HeldControl) -> Result<Self, ReleaseBuildError>;
    pub fn control(&self) -> HeldControl;   // exact head for HeldSet::confirm_release
}
// Sink::submit_release(&mut self, cleanup: &Reservation, rel: Release) -> Result<(), SinkError>
// The native adapter (0011b) calls kvm_input_windows::submit_release(cleanup, rel.key).
```

`ReleaseBuildError` is a closed category with no payload. Keeping the original `HeldControl` inside
`Release` means confirmation uses the exact head that was peeked, not a value reconstructed from HID.

### 4. Worker-owned attempts, deadlines and visible failure

This refines ADR 0011 §5 steps 3–5. The library is unchanged by it.

Preconditions, all owner-checked:

1. The route gate epoch `e` is closed or faulted and `route_gate.is_drained(e)` was observed.
   A drain timeout goes to `Retired(DrainTimeout)` with **no** cleanup, as ADR 0011 already says.
2. The owner opens a new generation `c` on the dedicated cleanup `Gate`. That gate is never used for
   route traffic and never shares an `Arc` with the route gate. The owner sends `WorkerCommand::Cleanup(c)`.
3. W calls `held.begin_cleanup(c)`. A rejection fails closed as `Incomplete`.

Per-head loop in W, with no sleep and with the W pass deadline checked before every attempt:

| Step outcome | W action |
| --- | --- |
| `peek_release()` is `None` | `finish_cleanup(c)` and report `Clean` |
| `Release::try_from_held(head)` fails | Stop the pass and report `Incomplete`. This is an invariant breach and is recorded as a W fault. |
| `cleanup_gate.reserve(c)` is rejected | Stop the pass and report `Incomplete` (owner closed `c`, or exhaustion) |
| `submit_release` returns `Ok` | `confirm_release(c, rel.control())`, then drop the reservation and move to the next head |
| `NativeRejected` | Drop the reservation and retry the same head with a **new** reservation, up to 3 attempts per head |
| 3rd `NativeRejected` on one head | Stop the pass and report `Incomplete`. Later heads are not attempted, because `HeldSet` exposes only the head. |
| `StaleReservation` | The owner closed `c` (deadline or teardown). Stop at once and report `Incomplete`. Do not retry. |
| `UnsupportedKey` (defensive) | Stop the pass, report `Incomplete` and record a W fault |
| Pass deadline expired before an attempt | Stop the pass and report `Incomplete` |

A retried Up that may have been inserted earlier is the accepted fail-toward-release cost. A
single-element `SendInput` returns 0 or 1, so no partial batch exists.

The report is `Clean` or `Incomplete { remaining }`. `remaining` is a count. No key identity is
reported or logged.

Owner completion:

- After any report, or at the owner's cleanup deadline, the owner closes `c` and waits for
  `cleanup_gate.is_drained(c)` under its own deadline. Closing `c` is how the owner stops a W that
  has not reported: W's next `is_current` check or `reserve` fails.
- If drain is not confirmed, for example because a `SendInput` has not returned, the outcome is
  `Retired(CleanupDrainTimeout)`. It is surfaced and never hidden.
- `Ready` is reachable only from `Clean`, an unfaulted route close and no H or W latch.
  `Incomplete`, any timeout or any fault goes to `Retired`. **The route gate is never reopened from
  `Retired`**. Only teardown and a new `prepare` with fresh route and cleanup gates is allowed. A key
  left held after `Incomplete` is residual risk owned by the destination watchdog (ADR 0011 §7 D12).

`Clean` means every Up was **inserted**. It does not mean an application received it. UIPI may
discard input silently, and a successful insertion is not delivery.

### 5. Test matrix (implementation acceptance)

No test calls `SendInput`, `submit` or `submit_release`, including with `native-injection`
enabled. Native behaviour is checked through `record` construction and the private `effect` seam.

| ID | Build | Test | Expected |
| --- | --- | --- | --- |
| R1 | default, all hosts | For every usage `0..=u16::MAX` that `HidKey::from_usage` accepts, call `KeyRelease::new` | `Ok` exactly when `windows_from_hid` is `Plain` or `E0`. Otherwise `Err(UnsupportedKey)`. |
| R2 | default | For every accepted release, compare `release_descriptor` with `encode(Event::Key { key, transition: Up })` | Equal, with `KEYUP` (0x2) and `SCANCODE` (0x8) always set, `EXTENDEDKEY` (0x1) exactly for E0, and the scan equal to the mapped byte |
| R3 | default | The special-key table from the existing tests: both sides of Ctrl, Shift, Alt and Meta, keypad Enter vs Enter, keypad Divide vs Slash, Home vs keypad 7, PrintScreen | Exact scan and flags for Up only |
| R4 | default | Pause (usage 0x48), plus rejected construction of sample unmapped HID usages | Pause returns `Err(UnsupportedKey)`; unsupported HID usages cannot construct a `HidKey` in the first place. |
| R5 | default, compile-fail doctests | `KeyRelease { key }` (private field). `KeyRelease::new(k, Transition::Down)` (no transition parameter). `let _: KeyRelease = Event::Key { .. }.into();` | Fails to compile |
| R6 | default | `format!("{:?}", release)` | `"KeyRelease([REDACTED])"` |
| R7 | default and non-Windows targets, compile-fail doctest | Extend the existing crate doc block: `use kvm_input_windows::submit_release;` | Fails to compile. `KeyRelease::new` compiles in the same builds (ordinary test). |
| R8 | Windows + feature | Coerce `submit_release` to `fn(&Reservation, KeyRelease) -> Result<(), InjectionError>` without calling it | Compiles. This fixes the signature. |
| R9 | Windows + feature | For every accepted release, inspect `record(release_descriptor(r))` | `INPUT_KEYBOARD`. `wVk.0 == 0`. `wScan` is the mapped scan. `dwFlags == KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP` (plus `KEYEVENTF_EXTENDEDKEY` for E0), compared against windows-rs constants. `time == 0`. `dwExtraInfo == INJECTION_TAG as usize`. |
| R10 | Windows + feature | `submit_record` with a stale reservation (reserve, then `close`) and a fake effect | `Err(StaleReservation)`. The fake effect is never invoked. |
| R11 | Windows + feature | `submit_record` with a current reservation and a fake effect returning 1, 0 and 2 | `Ok`, `NativeRejected`, `NativeRejected`. The effect runs exactly once per call and receives the expected record and exact size. |
| R12 | Windows + feature | Inside the fake effect, observe the gate: after `close(epoch)`, `is_drained(epoch)` | False during the effect. False after `submit_record` returns while the test still holds the reservation. True only after the test drops it. This shows the guard fences drain through the outcome. |
| R13 | Windows + feature | Run R10–R11 on `submit_record(record(encode(event)))` using existing `Event` cases and a fake effect, without calling public `submit` | Normal-route encoding/order/outcome mapping are unchanged. Existing ADR 0010 tests pass unmodified. |
| R14 | all | `cargo fmt --check`, strict all-target clippy (default and feature), default doctests, feature `--lib --tests`, Linux and Apple cross-target clippy, as in `scripts/check-rebuild.*` | Clean. No `Cargo.toml` or `Cargo.lock` diff. |

The worker-side rules in §3 and §4 are verified later in 0011a with `FakeSink`, extending ADR 0011
A12, A18, A19, A20 and A24:

- `try_from_held` rejects Button, a foreign device, an invalid usage and Pause.
- In `Cleaning`, `FakeSink` records zero `submit` calls.
- Every `submit_release` reservation is from the cleanup gate. The fake checks gate identity, which
  it can do with test-side knowledge even though the library cannot.
- `StaleReservation` stops without retrying.
- A head that keeps failing yields `Incomplete { remaining }` with later heads untouched.
- Every non-`Clean` path ends in `Retired` with no route `open`.

These are not part of the next library scope.

### 6. Exact next implementation scope (GLM, `kvm-input-windows` only)

Allowed edits:

- `crates/kvm-input-windows/src/lib.rs`:
  - `KeyRelease`, `KeyRelease::new`, redacted `Debug`
  - private `key_descriptor` and `release_descriptor`, with `encode` refactored to use `key_descriptor`
  - the `submit_release` re-export under the existing cfg
  - R5 and R7 compile-fail doctests
  - doc comments that point to this ADR and state the coordination obligations from §2
- `crates/kvm-input-windows/src/native.rs`:
  - private `submit_record` with the `effect` seam and the private `send` production effect holding the single `unsafe` block
  - `submit` rewritten over `submit_record` with the same signature and behaviour
  - `submit_release`
  - tests R8–R13
- `crates/kvm-input-windows/src/tests.rs`: R1–R4 and R6.

Forbidden in that change:

- Any other crate, `Cargo.toml`, `Cargo.lock`, CI scripts, ADRs, the ADR index or progress docs (the coordinator owns those).
- New dependencies or features.
- A second `SendInput` call site.
- Any `unsafe` outside `mod native`, and any lint relaxation.
- Any test or binary that calls `SendInput`, `submit` or `submit_release`.
- Any hook, startup path or worker wiring.

Verification: the existing `scripts/check-rebuild.ps1` and `scripts/check-rebuild.sh` checks, run without
any input-submitting executable. After that, an independent coordinator-owned Opus review precedes
acceptance.

## Consequences

- ADR 0011 §7 D13 is closed at design level. The `Sink::submit_release` signature now has a concrete
  library target, and `Release` changes shape to `{ control: HeldControl, key: KeyRelease }` as in §3.
- The normal route API (`Event`, `validate`, `submit`, `INJECTION_TAG`, `InjectionError`) is
  unchanged in signature and behaviour. The default build still has no submission function.
- The library makes Down unrepresentable on the cleanup path and checks currency before the effect.
  It does **not** distinguish route from cleanup authority. That separation rests on ADR 0011 owner
  and worker discipline and their software tests, and a review of 0011a must check it explicitly.
- Head-of-line blocking in `HeldSet` means one permanently failing release leaves later held keys
  unreleased. This fails visibly as `Incomplete` and then `Retired`, and remains residual risk for D12.
- This ADR unblocks only a later native adapter (0011b), and only after the §6 implementation and its
  review are accepted. It does not authorize running native input, does not prove that any cleanup Up
  reaches an application, and says nothing about UIPI, secure desktops or physical key state.

Follow-ups:

- [ ] Coordinator adds 0012 to the [ADR index](README.md) and records it in implementation progress.
  This design task does not edit those files.
- [ ] Implement §6 in `kvm-input-windows`. Then an independent Opus review.
- [ ] 0011a: implement `Release::try_from_held` and the §4 worker and owner rules with the `FakeSink` cases listed in §5.
- [ ] 0011b: native `Sink` adapter that forwards to `submit_release`. It has its own review, and any
  physical run needs separate explicit user authorization.
