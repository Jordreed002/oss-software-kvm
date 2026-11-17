# Native input slice: Windows capture → admission → sink → injection

Current implementation contracts supersede this research sketch where they
disagree. ADR 0007 defines accepted pure key normalization; ADR 0008 defines
the still-unaccepted reservation gate. ADR 0009 defines the press ledger.
In particular, rule 7 below cannot pass a failed remote release or a repeat
whose initial down was remote through locally. It must preserve the original
press disposition, fault the route and reconcile the destination's held state.
The sketch is not an implementation-ready callback specification. Native hooks
and loopback execution remain disabled.

Status: research recommendation, 2026-11-17, at HEAD `0b1cc08`. Nothing here is implemented, tested or physically validated. It proposes the next bounded implementation task after the accepted foundation (`kvm-foundation`), lifecycle model, bounded admission (`kvm-input-engine`, ADR 0004) and the pending GLM `kvm-layout` work (ADR 0006). It needs an ADR (proposed 0007) and user approval before implementation. The identity-storage lane (ADR 0005) is still cancelled. This plan does not depend on it and does not assume it exists.

## 1. Decision summary

1. **The smallest real seam is single-host Windows loopback.** A low-level hook captures and suppresses physical keyboard, button and wheel input. Each event gets a reservation stamped with its generation. A session worker admits it through `InputEngine` and the `HeldSet` ledger, then passes it to an `InputSink`. The first sink re-injects it locally with tagged `SendInput`. This one machine exercises suppression, the generation fence, release-follows-press, injected-event feedback, emergency release and held-input cleanup. It needs no peer, no network and no identity. Later, an authenticated transport sink replaces the loopback sink, and the macOS adapter plugs in behind the same gate, reservation and sink contracts.
2. **Pointer motion is deferred to slice B.** Motion needs re-centring, mixed-DPI coordinates and the `kvm-layout` handoff, and that crate is still pending. Slice A covers keys, pointer buttons and wheel only. Motion passes through locally and is never suppressed in slice A.
3. **Key identity is normalised at the native boundary to USB HID Keyboard/Keypad page (0x07) usage IDs.** The foundation `KeyCode(u16)` is currently documented as an *opaque platform code* (`crates/kvm-foundation/src/event.rs`). If it carried Windows scan codes to a Mac, the cross-host contract would be wrong. Proposed: amend the foundation contract (ADR 0007) so `KeyCode` means "HID page-0x07 usage", with a validating `KeyCode::from_hid_usage(u16) -> Option<KeyCode>`. The 2-byte layout is unchanged, so `InputEngine`, `HeldSet` and the compactness tests keep working. Raw platform codes never leave the adapter. Consumer-page keys (0x0C: volume and media) are explicitly unsupported in slice A. They would need a reviewed layout change, not an overloaded high bit.
4. **No `Sharing` exposure.** The agent's readiness keeps reporting native input and peer authentication as blockers. The slice ships only as a library plus an explicitly invoked, time-boxed developer probe. It is never started by the agent, the UI or tooling (ADR 0003: "Do not activate new capture during development tooling or UI startup").

## 2. Ownership: new crates and modules

| Unit | Kind | Owns | Dependencies |
| --- | --- | --- | --- |
| `crates/kvm-keymap` (new) | `no_std`, `forbid(unsafe_code)`, no allocation | Pure tables: Windows Set-1 `(scan, e0, e1)` ↔ HID usage. Later, macOS `kVK_*` ↔ HID usage and the functional modifier-role map over usages 0xE0–0xE7. Explicit `Unsupported` results, no `_ =>` guesses. | `kvm-foundation` only |
| `crates/kvm-input-windows` (new) | the only replacement crate with `unsafe_code = "allow"`; Windows code `cfg(windows)`, pure logic compiled everywhere | `gate` (generation fence), `hook` (hook thread, callbacks, hook-owned press-destination table, emergency chord), `reserve` (bounded hand-off), `inject` (`SendInput` sink), `session` (worker owning `InputEngine` + `HeldSet` + sink) | `kvm-foundation`, `kvm-input-engine`, `kvm-keymap`, `windows = "0.62.2"` (already in the lockfile through legacy `kvm-windows`; verify in an isolated temp manifest first, per the rebuild-lane rule, and touch the workspace lockfile only if authorised) |
| `kvm-input-windows/examples/loopback_probe.rs` | developer probe | Requires `--i-understand-capture`. Hard auto-stop (≤ 60 s). Prints only counters. | the above |
| `kvm-agent` | **unchanged in this slice** | Later calls `NativeInputSession::prepare/activate/close` from its lifecycle preparation and drain. | — |

Legacy `kvm-windows`, `kvm-input`, `kvm-daemon` and `kvm-runtime` are **not** dependencies. Table data may be copied under the repository's own MIT OR Apache-2.0 licence, with a provenance comment giving the source SHA (section 6).

### Proposed API (sketch, names reviewable)

```rust
// kvm-keymap
pub enum WinScan { Plain(u8), E0(u8), PauseE1 }
pub fn usage_from_windows(scan: WinScan) -> Option<KeyCode>;    // None = unsupported
pub fn windows_from_usage(code: KeyCode) -> Option<WinScan>;     // None = cannot inject

// kvm-input-windows
pub struct Gate;                       // one AtomicU64: (generation << 2) | mode
pub enum GateMode { Closed, Remote, Faulted }   // Closed = all local pass-through
pub trait InputSink {                  // worker-thread only; bounded, non-blocking
    fn submit(&mut self, epoch: RouteEpoch, event: InputEvent) -> Result<(), SinkError>;
    fn release(&mut self, epoch: RouteEpoch, control: HeldControl) -> Result<(), SinkError>;
}
pub struct NativeInputSession<S: InputSink> { /* hook thread + worker handles */ }
impl<S: InputSink> NativeInputSession<S> {
    pub fn prepare(config, sink: S) -> Result<Self, PrepareError>;      // installs hooks, gate Closed
    pub fn activate(&mut self) -> Result<RouteEpoch, ActivateError>;     // engine.activate, then publish gate
    pub fn close(&mut self) -> Result<DrainReport, CloseError>;          // gate Closed first, then drain/fence
    pub fn shutdown(self) -> Result<(), ShutdownError>;                  // unhook + join, bounded
    pub fn snapshot(&self) -> NativeInputSnapshot;                       // counters only, no content
}
pub struct LoopbackSink;   // tagged SendInput on the same host (slice A acceptance sink)
```

## 3. Threads, bounded work and synchronization

**Hook thread** (dedicated, owns `WH_KEYBOARD_LL`/`WH_MOUSE_LL` and its message loop). Microsoft documents that an LL hook which exceeds `LowLevelHooksTimeout` (≤ 1000 ms since Windows 10 1709) is *silently removed* on Windows 7 and later, "There is no way for the application to know". The docs recommend a dedicated hook thread that hands work off and returns immediately ([LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc)). The callback therefore does only this fixed work:

1. `nCode < 0` → `CallNextHookEx`.
2. Read the struct. Classify: `dwExtraInfo == REPLACEMENT_TAG` → own injection, always pass through and never capture. `LLKHF_INJECTED` without the tag → foreign synthetic input, which passes through locally and increments a counter. It is never forwarded (decision for review; legacy macOS chose the opposite).
3. Update the hook-owned emergency-chord state from the **raw scan identity**, which does not depend on the mapping table. On a match: CAS gate → `Faulted`, set the worker's wake flag, pass through.
4. One `Acquire` load of the gate. If it is not `Remote`, pass through (but see rule 5).
5. **Release follows press.** A hook-owned, non-atomic table of 512 bits keyed by `(scan | e0<<8)` records where each down went (`Local` or `Remote(gen)`). An up whose down went `Local` always passes through locally, even while `Remote`. An up whose down went `Remote(g)` is suppressed: forwarded if `g` is still current, otherwise dropped and counted, because the worker's ledger owns remote cleanup. Buttons get the same treatment with a 5-entry table.
6. Normalise through `kvm-keymap`. If the key is unsupported while `Remote`, suppress it and count it (one visible destination), and mark the press destination as `Dropped` so its up is also suppressed.
7. Reserve: `try_send((generation, InputEvent))` into a bounded channel created at `prepare`, with the timestamp taken from a QPC read. If that succeeds, return `LRESULT(1)` (suppress). If the channel is full or disconnected, CAS gate → `Faulted`, pass this event through, and wake the worker (ADR 0004: "Failed admission passes through locally").
8. Wrap the whole body in `catch_unwind`. On a panic: fault the gate and pass through.

No allocation, locks, logging, I/O, `SendInput`, `SetCursorPos` or waiting are allowed in the callback. The legacy design ran the owner callback *synchronously inside the hook* with a 100 ms deadline (`crates/kvm-windows/src/native.rs:90,362-421`). This slice must not repeat that.

**Channel choice.** Start with `std::sync::mpsc::sync_channel(N)` and `try_send`: no new dependency, bounded, never blocks the producer, and it wakes the blocked receiver. ADR 0004 requires evidence, so the task must include an allocation-counting test proving zero steady-state allocation on `try_send`/`recv`, plus a microbenchmark. Replace it with a reviewed SPSC ring only if those measurements justify it. No custom lock-free code without that evidence.

**Generation fence.** The `Gate` is one `AtomicU64` packing `generation` (from `RouteEpoch::generation()`, < 2^62) and a mode. The owner publishes with `Release`. The hook reads it once with `Acquire` and stamps the event. Ordering rules:
- `activate`: `engine.activate()` first, then gate store `Remote(g)`.
- `close`/fault: gate store `Closed`/`Faulted` **first**, then `engine.close(epoch)`. The worker then drains the channel: events stamped `g` after close are discarded, never forwarded. After that it runs `HeldSet::begin_cleanup(attempt)`, `peek_release → sink.release → confirm_release` and `finish_cleanup`.
- An event stamped with any generation other than the worker's current epoch is rejected as stale, and no state changes. A retired generation can never be revived, because generations only increase (engine-checked).

**Session worker** (one thread). It owns `InputEngine<N>`, `HeldSet<CleanupAttempt, M>` and the sink. It blocks on `recv_timeout`, and the timeout serves as a liveness tick. For each event it calls `enqueue(epoch)`, then `consume(epoch, now)`, then updates the ledger, then calls `sink.submit`. Engine capacity must be at least channel capacity, so the engine can reject only for staleness, age or validity, and each of those latches a fault. The age bound (`MaxEventAge`) uses the same QPC clock as the hook.

**Emergency release** is independent of the worker. Once the hook sets `Faulted`, every later event passes through locally, even if the worker is stalled or dead. Local recovery therefore never waits on IPC, the UI or the worker. Remote held state is reconciled by the worker's ledger when it is alive. Otherwise the destination's own watchdog handles it (not in this slice, noted as a dependency). There is no ordinary unlatch: the latch clears only through a fresh `prepare`, matching the agent contract's safety latch. The default chord is to be fixed in ADR 0007. It must be physically suppressible and reachable while the worker is stalled. Ctrl+Alt+Del and Win+L are not suppressible and must not be used (section 5).

**Session/desktop changes.** Hidden window plus `WTSRegisterSessionNotification`: `WTS_SESSION_LOCK`, console disconnect or a desktop switch triggers fault and drain. Ups that went to the secure desktop are never seen, so the hook press table and the ledger are reset only through cleanup, never by guessing.

## 4. Implementation task (single GLM task, Opus review)

Deliver `kvm-keymap` and `kvm-input-windows` (library + loopback probe), the ADR 0007 draft, and focused tests. Do not change `kvm-agent`, the UI, legacy crates or `kvm-foundation`. If the user approves the `KeyCode` semantics amendment, that becomes a separate small foundation change with its own review.

### Adversarial software tests (code checks, run on Windows and Linux where pure)

- **Keymap.** Round trip `usage → scan → usage` for every supported usage. Every scan the table accepts maps back. Run a differential check against the legacy `scan_code`/`key_from_scan_code` tables, with every disagreement listed and justified. Pause (E1), NumLock `(0x45, E0)` vs Pause `(0x45)`, the PrintScreen `E0 37` fake-shift `vk 0xFF` prefix and AltGr's fake LCtrl must yield explicit outcomes. Unknown scans return `None`. No usage outside 0x04–0xE7 is accepted.
- **Gate/fence** (pure state machine, no OS). Activate before publish. Close publishes before engine close. Stamped-stale events are rejected with state unchanged. Generations increase across close/activate cycles. Exhaustion leaves state unchanged. Fault is sticky.
- **Release follows press.** Down local → gate remote → up passes locally and is not forwarded. Down remote(g) → close → up is suppressed and dropped, and the ledger releases it. Down remote(g1) → reactivate g2 → up is not forwarded under g2. Unsupported key down while remote → up is also suppressed. Autorepeat downs do not duplicate ledger entries.
- **Overload.** Channel full → pass-through plus `Faulted`. Earlier queued releases are never overwritten. Engine age expiry while queued → fault. Worker stalled (test hook) → hook path still returns without blocking.
- **Feedback.** Tagged injected events are never captured. Untagged injected events are never forwarded. A loopback sink submit cannot produce a second capture.
- **Callback budget.** A simulated callback body (pure function over a recorded struct sequence) records zero allocations (counting allocator) and stays bounded.
- **Emergency.** The chord is detected from raw scan identity even when the mapping table returns `None` and when the gate is `Remote`. After it fires, all input passes through and cleanup runs.
- **Redaction.** Snapshots, `Debug` output and errors contain no key, usage, scan or peer data.
- Run workspace formatting, focused tests and strict all-target clippy, on Windows plus the Linux script. Software checks certify none of the physical items below.

### Windows physical acceptance (user-run probe; one Windows machine; separate from code checks)

Run with a tagged release build of the probe, legacy capture **stopped**, and the explicit flag. Record OS build, keyboard layouts and device rates.

1. Typing, chords (Ctrl+C, Alt+Tab, Shift+arrows) and buttons/wheel arrive exactly once through loopback, in order, with no doubles and no stuck keys after `close`.
2. Hold a key, then close or fault mid-hold: the local key state is clean afterwards (check Caps/Num/Scroll lock LEDs and a key-state viewer).
3. Emergency chord while the worker is artificially stalled: local input returns immediately.
4. CPU contention (all cores busy) for 5 min: the hook is not silently removed (input keeps being suppressed and counted), and no timeout fault occurs.
5. AltGr on a German or French layout, PrintScreen, Pause, NumLock, the keypad with NumLock off, IME/Kana keys, media keys: each is either correct or explicitly reported unsupported.
6. Elevated foreground window (admin terminal), UAC prompt, Ctrl+Alt+Del, Win+L, lock and unlock: record whether the hook sees the input, whether `SendInput` silently fails (Microsoft: UIPI blocks it and "neither GetLastError nor the return value will indicate" it, per [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput)), and that the session-change fault and drain fire.
7. Foreign injected input (on-screen keyboard, AutoHotkey) is never forwarded.
8. Record hook-to-reservation and reservation-to-inject stage timing (host-local QPC) p50/p95/p99, allocation counters and thread count. This is not cross-host latency.

**macOS later (per-user).** Same `Gate`/reservation/sink contracts. A `CGEventTap` thread on its own `CFRunLoop`, tap re-enable on `kCGEventTapDisabledByTimeout`/`ByUserInput` treated as fault plus drain (never silent resume), and the `kvm-keymap` macOS table. Physical prerequisites are Accessibility plus Input Monitoring for the per-user agent, and ISO/ANSI/JIS keyboards. Two-host Mac↔Windows waits on authenticated transport and identity.

## 5. Gaps (not solved by slice A)

| Gap | Kind | Notes |
| --- | --- | --- |
| Pointer motion, re-centring, mixed DPI | design + physical | Slice B with `kvm-layout`. `MSLLHOOKSTRUCT.pt` is accelerated per-monitor-aware screen coordinates. Raw Input relative counts are the alternative and need a measured decision. Legacy re-centred with `SetCursorPos` inside the hook. |
| Unsupported keys | code + physical | Consumer page (media/volume), Fn (hardware-local on most PCs), Lang3–5, Help, NumpadEqual/Comma/Paren on Windows. Policy: suppressed while remote, counted, never guessed. |
| Lock keys | design | Caps/Num/Scroll are forwarded as plain transitions. The destination's toggle state is not synchronised, so local and remote LEDs can diverge. |
| Elevation/UIPI | physical | A medium-integrity agent cannot inject into elevated windows, and the failure is silent. Hook visibility over elevated foreground windows must be measured, not assumed. Running elevated is out of scope. |
| Secure desktop, SAS, Win+L | physical | Not suppressible; ups can be lost. Handled through session-change fault plus ledger cleanup only. |
| Injected-event policy | decision | Foreign synthetic input passes through locally. Tag spoofing by a same-session process is possible; this is an identity tag, not authentication. |
| Device attribution | design | LL hooks carry no device. Slice A uses fixed keyboard and pointer `DeviceId`s. Per-device routing needs Raw Input correlation (legacy explicitly declined to trust its origin). |
| Remote held-state watchdog | dependency | Belongs to the destination and transport sessions, which come later. |
| Hook silent removal | physical + residual risk | It can be prevented only by bounded callbacks and exercised under contention. No API detects it. |

## 6. Reuse audit (source HEAD `0b1cc08`; repository licence MIT OR Apache-2.0, same project, no third-party code)

Nothing below is silently accepted. Each row needs a reuse-register entry once the task lands.

| Symbol / table | Path @ last-change SHA (blob) | Legacy deps | Decision |
| --- | --- | --- | --- |
| `kvm_input::KeyCode` enum (HID-position names, `Unidentified{page,id}`) | `crates/kvm-input/src/key.rs` @ `2afc958` (`8d4967a0`) | serde, kvm-types | **Replace** as domain type (serde, large `non_exhaustive` enum). Keep the variant list only as a coverage checklist. |
| `scan_code()` usage→Set-1 (`ScanCode{code,extended}`) | `crates/kvm-windows/src/mapping.rs` @ `5c343d2` (`2cb1f43d`) | `windows`, kvm-daemon, kvm-security (crate-level) | **Adapt**: copy values re-keyed by HID usage into `kvm-keymap`, with provenance. Verify against the USB HID Usage Tables (page 0x07) and Microsoft's HID→PS/2 Set-1 scan-code table. It excludes Pause, Fn, Lang1–5 and Numpad Equal/Comma/Paren. |
| `key_from_scan_code()` Set-1→usage; `translate_low_level_keyboard` E1 inference from `vk 0x13`; `vk 0xFF` filter | `crates/kvm-windows/src/capture.rs` @ `173682b` (`93d91ce0`) | as above | **Adapt**. It is asymmetric with injection (Pause captured, not injectable). NumLock relies on the LL-hook extended flag; Raw Input reporting differs and is unverified. The AltGr fake-LCtrl (`scanCode` 0x21D) is unhandled, so its outcome must be explicit. |
| `classify_low_level`, `KVM_INJECTION_TAG = 0x4B56_4D31` | `capture.rs`, `crates/kvm-windows/src/lib.rs:48` | — | **Adapt** the logic, with a **new** tag constant so legacy and replacement injections are distinguishable during comparison runs. |
| `ModifierRoleMapping` + `windows_key_for_macos_functional` / `macos_key_for_windows_functional` | `kvm-windows/src/mapping.rs`, `crates/kvm-macos/src/native/mapping.rs` @ `5c343d2` (`3c5db575`) | kvm-input | **Retain contract, reimplement** over usages 0xE0–0xE7 (Functional = Cmd↔Ctrl; Option/Alt and Shift unchanged). Not used in same-OS slice A. Port legacy chord-ordering tests as scenarios. |
| `mac_virtual_key` / `key_from_mac_virtual_key` | `crates/kvm-macos/src/keymap.rs` @ `5c343d2` (`6e95198d`) | kvm-input | **Adapt later** (Mac slice). Lossy aliases (F13 and PrintScreen → 0x69, F14 and ScrollLock → 0x6B, F15 and Pause → 0x71, Help and Insert → 0x72, NumLock → 0x47 Clear) must become explicit table entries. The ISO `kVK_ISO_Section` 0x0A / Grave 0x32 swap needs a physical ISO keyboard. Check against Apple HIToolbox `Events.h`. |
| `Modifiers::apply` | `crates/kvm-input/src/semantic.rs` @ `7e09f4b` (`ea942c03`) | serde | **Replace.** Releasing one side clears the group while the other side is still held (ControlLeft up with ControlRight down gives `control = false`). |
| `PressedState::take_release_payloads` (`Vec`) | `crates/kvm-input/src/pressed.rs` | — | **Replace** with the foundation `HeldSet` (bounded, token-confirmed). |
| Whole-host hook orchestration (`low_level_*_hook`, `dispatch`, synchronous callback, 100 ms deadline, global statics) | `crates/kvm-windows/src/native.rs` @ `5d3f46f` (`e117dfcb`) | many | **Replace.** Use it only as a behavioural reference for fail-open paths and `catch_unwind`. |

## 7. Open decisions for the user/coordinator

1. Approve redefining the foundation `KeyCode` as a HID page-0x07 usage (recommended), or add a separate type.
2. Policy for foreign injected input while remote: pass through locally (recommended for slice A) or suppress.
3. The emergency chord value.
4. Authorise `windows = 0.62.2` for the new crate. It reuses the existing lockfile node, but this still needs to be confirmed by diff.
