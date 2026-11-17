# ADR 0011: Windows keyboard callback/worker core before native hooks

- **Status:** Accepted for the 0011a software-only callback, worker and owner
  cores after independent Opus review. The 0011b native integration remains
  blocked. No native hook, injection, binary or startup path is authorized
  by this record.
- **Date:** 2026-11-17

## Context

Accepted standalone components now exist. Each has explicit obligations for its owner:

| Component | ADR | Owner obligations this design must discharge |
| --- | --- | --- |
| `kvm-keymap` (`WinScan`, `HidKey`) | 0007 | Use raw scan identity for policy. Rejecting `0x21D` keeps AltGr's fake LCtrl distinct. Use the raw chord Ctrl+Alt+Shift+F12. Foreign injected input passes locally and is never forwarded. |
| `kvm-session-gate` (`Gate`, `Epoch`, `Reservation`) | 0008 | Hold each reservation through the effect and its outcome. Drain proves only that no reservation remains. If close beats fault, keep the owner's latch and retire the gate. |
| `kvm-press-ledger` (`PressLedger<E>`, `Owner`, `decide`) | 0009 | Inspect the owner before admitting a repeat. Record Remote only after admission succeeds. A failed repeat or release must never pass locally. There is no reset. Missed ups need a native policy. |
| `kvm-input-engine` (`InputEngine<N>`, `RouteEpoch`) | 0004 | Generations are exact. Faults are terminal. Consumption is not delivery. The owner reconciles held input. |
| `kvm-foundation::HeldSet<T, N>` | — | Cleanup tokens are fresh. Peek is not delivery. Confirm a release only after its effect. |
| `kvm-input-windows` (`Event`, `validate`, `INJECTION_TAG`, feature-gated `submit`) | 0010 | Check the reservation, then make one `SendInput` call. Insertion is not delivery. UIPI failure is silent. Cleanup after closure needs its own contract. |

The [native input slice](../overhaul/native-input-slice.md) is a superseded
research sketch. Section 6 below lists its unsafe simplifications and how each one is resolved.

These Microsoft documents are the primary sources for the constraints below:

- [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc):
  - The hook runs on the installing thread, which "must have a message loop".
  - Returning nonzero prevents the event from being passed on.
  - On timeout, "the hook is silently removed without being called. There is no way for the application to know". The limit is 1000 ms or less from Windows 10 1709.
  - Microsoft recommends a dedicated hook thread that "passes the work off to a worker thread and then immediately returns".
  - Key state cannot be read with `GetAsyncKeyState` from inside the callback.
- [KBDLLHOOKSTRUCT](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-kbdllhookstruct):
  - `LLKHF_INJECTED` (0x10) marks injection from any process. `LLKHF_LOWER_IL_INJECTED` (0x02) implies 0x10.
  - `LLKHF_EXTENDED` (0x01) and `LLKHF_UP` (0x80) are separate flags. `dwExtraInfo` is caller data.
- [SetWindowsHookExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw):
  - `WH_KEYBOARD_LL` is global only and is called on the installing thread.
  - The application must call `UnhookWindowsHookEx` before it terminates.
- [WTSRegisterSessionNotification](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsregistersessionnotification): notifications arrive at a registered window as `WM_WTSSESSION_CHANGE`. Each registration needs a matching `WTSUnRegisterSessionNotification` before the window is destroyed.
- [GetAsyncKeyState](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getasynckeystate): returns zero when "the current desktop is not the active desktop" or when UIPI blocks access. It is VK-based, not scan-based, so it cannot re-baseline held keys after a desktop switch.
- [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput): when UIPI blocks input, neither the return value nor `GetLastError` reports it.

### Publication probe evidence and its limits

`scripts/probes/std-publication-allocations.rs` is a standalone counting-allocator
experiment on `std::sync::mpsc::sync_channel(8)`, committed in 841e579 as a
standalone test probe. It reported the same counts on Windows (Rust 1.97) and Linux (Rust 1.100):

- channel construction: 2 allocations
- first successful `try_send`: 0
- receiver warmup (first blocking receives): 2
- 10,000 warmed sender and receiver operations: 0

This is allocation evidence only, for one capacity, one payload type, two
toolchains and a lock-step two-thread pattern. It does **not** establish the following:

- Timing, tail latency or bounded step count.
- Lock freedom. The std implementation's internal behaviour when waking a blocked receiver is an unspecified implementation detail and may involve internal synchronization. The callback design must not assume `try_send` is lock-free or wait-free.
- Behaviour when a payload carries an `Arc`-backed `Reservation`.
- Hook-thread readiness, or any property of a native callback.

## Decision

The next implementation increment, **0011a**, builds pure, natively inert
**callback, worker and owner cores**. Each one is a fully typed state machine that can be driven by
deterministic and threaded software tests. It installs **no hook**. It
calls **no Win32 API**, has **no `windows` dependency** and adds **no unsafe code**. Native
hook installation (0011b) is a later increment. It is blocked on the decisions in
section 7 and on its own review.

### 1. Roles, threads and exclusive ownership

| Role | Thread | Exclusively owns | Shares, read-only or atomically |
| --- | --- | --- | --- |
| Session owner `KeyboardSession` | caller's lifecycle thread (never the hook thread) | `SessionState`, the `Arc<Gate>` handles, `Arc<Gate>` for cleanup, preparation and teardown | `HookSignals` and `WorkerSignals` (atomics) |
| Hook core `HookCore<P>` | hook thread H (in 0011b, the thread that installs the hook and pumps messages) | `HookMode`, `Box<PressLedger<Epoch>>`, `RawChord`, the single event-channel producer `P`, the clock | `Arc<Gate>` (route), `HookSignals` |
| Worker core `WorkerCore<S>` | worker thread W | event-channel consumer, control-channel consumer, `InputEngine<1>`, `HeldSet<Epoch, 64>`, sink `S`, `WorkerRoute` | `Arc<Gate>` (route and cleanup), `WorkerSignals` |

- **Single writer.** Only H mutates `PressLedger`. Only W mutates
  `HeldSet` and `InputEngine`. Only the owner calls `Gate::open` and
  `Gate::close`. H and W may call `Gate::fault`, which is idempotent at the route level.
  ADR 0008's close-versus-fault race is handled by the latches in §4.
- **The two ledgers are separate on purpose.** `PressLedger` (H) records each physical press's **disposition**. `HeldSet` (W) records what the **destination** is believed to hold. Neither replaces the other.
- **Single producer.** Only H holds the event `SyncSender`. The owner never
  sends on the event channel. Owner→W and owner→H commands use separate
  bounded control channels, so event-channel overload cannot block a command
  and a command cannot take event capacity.
- **Identity.** For loopback only, `kvm_foundation::KeyCode::from_raw(hid.usage())` with `DeviceId::from_raw(1)`. This is an adapter convention, not a foundation amendment. It is converted back only through `HidKey::from_usage`, and failure is a fault. Pointer controls are out of scope for this increment.

### 2. Types

The names can be changed in review. The shapes, invariants and transitions are normative.

```rust
// Plain values copied out of KBDLLHOOKSTRUCT by the 0011b shim; no Win32 types.
pub struct RawKeyboard { pub scan: u32, pub vk: u32, pub flags: u32, pub extra_info: usize }
const LLKHF_EXTENDED: u32 = 0x01; const LLKHF_LOWER_IL_INJECTED: u32 = 0x02;
const LLKHF_INJECTED: u32 = 0x10; const LLKHF_UP: u32 = 0x80;

pub enum Verdict { PassLocal, Suppress }          // shim: CallNextHookEx vs LRESULT(1)

pub enum HookMode {
    Local,                                       // no route; all first downs Local
    Active { epoch: Epoch },                     // H's view; the gate stays authoritative
    Latched(LatchReason),                        // terminal for this HookCore
}
pub enum LatchReason { Emergency, PublishFull, PublishDisconnected,
                       ReservationExhausted, Reentered, ObservationLoss }

pub struct Published {                           // one event-channel message
    reservation: Reservation,                    // acquired in the callback; fences drain
    epoch: Epoch,                                // the gate epoch it was reserved under
    scan: WinScan, key: HidKey, transition: Transition, at: Timestamp,
}

pub enum HookCommand { Activate(Epoch), Deactivate(Epoch), Latch(LatchReason) }

pub enum WorkerRoute {
    Idle,
    Active  { gate: Epoch, route: RouteEpoch },
    Closing { gate: Epoch },                     // drops every Published for `gate`
    Cleaning{ cleanup: Epoch },                  // HeldSet sealed with token = cleanup
    Faulted(WorkerFault),                        // terminal for this WorkerCore
    Stopped,
}
pub enum WorkerCommand { Warmup, Activate { gate: Epoch, route: RouteEpoch },
                         Close(Epoch), Cleanup(Epoch /* cleanup gate */), Stop }

pub trait Sink {                                 // fake in tests; native adapter in 0011b
    fn submit(&mut self, r: &Reservation, e: kvm_input_windows::Event) -> Result<(), SinkError>;
    fn submit_release(&mut self, r: &Reservation, rel: Release) -> Result<(), SinkError>;
}
pub struct Release(HidKey);                      // constructible only from HeldControl; Up only

pub enum SessionState {
    Unprepared,
    Ready      { route_gate: Arc<Gate> },        // gate Closed, threads warmed
    Active     { gate: Epoch, route: RouteEpoch },
    Draining   { gate: Epoch, faulted: bool, deadline: Instant },
    Cleaning   { cleanup: Epoch, faulted: bool, deadline: Instant },
    Retired(RetireReason),                       // never reopens; only teardown
    Stopped,
    TeardownIncomplete(TeardownGap),             // reported, never hidden
}
```

The signal structures `HookSignals` and `WorkerSignals` contain only `AtomicU32` latch
reasons and `AtomicU64` counters, written with `Relaxed` ordering for counters and
`SeqCst` for latches. Their Debug output and snapshots show counts and modes only. No
scan, usage, epoch or peer value appears anywhere in Debug output or errors.

### 3. Callback algorithm (`HookCore::on_keyboard`, fixed work per event)

The 0011b shim handles `nCode < 0` by calling `CallNextHookEx` before invoking the core. The
core performs these steps in order and returns exactly one `Verdict`:

1. **Injected-feedback filter.** If `flags & LLKHF_INJECTED != 0`, return
   `PassLocal`. Increment `own_injected` when `extra_info == INJECTION_TAG as usize`. Otherwise increment `foreign_injected`, and also `lower_il_injected` when 0x02 is set.
   Injected events never touch `RawChord`, the ledger, the gate or publication.
   - The tag is used only for counting. Classification relies on `LLKHF_INJECTED`, so a
     non-injected event that carries the tag value is treated as physical.
   - Tag spoofing by a same-session process is possible. Such events are still not forwarded.
2. **Raw identity.** `WinScan::from_raw_parts(scan, flags & EXTENDED != 0, e1)`,
   where `e1` is inferred only for `vk == 0x13 && scan == 0x45` (Pause) according to ADR 0007.
   If the result is `None`, which includes AltGr's synthetic `0x21D`, return `PassLocal`
   and increment `unidentified`. The ledger is not touched, because there is no slot to own. This is
   a known asymmetry. Its interaction with local modifier state and physical
   RAlt ownership requires physical validation; this software core establishes
   no native AltGr safety claim.
3. **Raw emergency chord** (`RawChord`). Update a 7-bit physical-down set
   before any routing:
   - Ctrl: `Plain(0x1D)` or `E0(0x1D)`.
   - Alt: `Plain(0x38)` or `E0(0x38)`.
   - Shift: `Plain(0x2A)` or `Plain(0x36)`. The `E0 0x2A` and `E0 0x36` fake shifts are excluded.
   - F12: `Plain(0x58)`.

   The chord fires on the **first** F12 down, when F12's ledger slot is empty, while
   any Ctrl, any Alt and any Shift are down. When it fires:
   - Set `HookMode::Latched(Emergency)`.
   - Store the latch in `HookSignals`.
   - If H was Active, call `gate.fault(epoch)` once on a best-effort basis. Ignore a `Rejected` result: if close won, the H latch still holds.
   - Record F12 as `Dropped` when H was Active, otherwise as `Local`.
   - Return the matching verdict.

   This step depends on nothing outside H: no worker, owner, channel or mapping
   table. A stale bit left by a missed up can cause a spurious emergency, which fails safe.
   A missed down can mean the chord does not fire. This is listed in §7.
4. **Up** (`LLKHF_UP` set). `owner = ledger.up(control)`:
   - `Local` → `PassLocal`.
   - `Dropped` → `Suppress`.
   - `Remote(e)` → `Suppress` always. If `HookMode::Active{epoch: e}`, try
     `publish(e, Up)`. On failure, see §3.1. A remote release is never passed locally.
     If it is not published, W's `HeldSet` cleanup releases it at the destination.
5. **Repeat down** (`ledger.owner(control).is_some()`). The owner is not changed:
   - `Local` → `PassLocal`.
   - `Dropped` → `Suppress`.
   - `Remote(e)` → `Suppress`, plus `publish(e, Down)` only when Active with the
     same `e`. On failure, apply §3.1 and still `Suppress`. The repeat must not reach local.
6. **First down.**
   - If the mode is `Local` or `Latched`, record `Local` and return `PassLocal`.
   - If Active and the key is unsupported (`hid_from_windows` is `None`) or the sink cannot inject it
     (`kvm_input_windows::validate` is `Err`, for example Pause), record `Dropped` and
     return `Suppress`.
   - Otherwise `publish(epoch, Down)`:
     - Ok → record `Remote(epoch)` and return `Suppress`.
     - Closed or stale (§3.1) → record `Local` and return `PassLocal`.
     - Any other failure → latch, best-effort fault, record `Local` and return `PassLocal`.

   The ledger is written only after the disposition is known, as ADR 0009 requires.
7. The core contains no allocation, logging, I/O, `SendInput`, sleep, wait or
   unbounded loop. It also performs no message pumping, which is a re-entrancy hazard.

#### 3.1 `publish` and its failure classes

`publish(e, t)` performs these steps:

1. Read the clock once.
2. Acquire `gate.reserve(e)`, which is one `fetch_add` and three loads, with no loop.
3. Build `Published` with the reservation moved in.
4. Call `P::try_publish`, which is one non-blocking attempt.

Failures are classified as follows:

| Failure | Meaning | H action |
| --- | --- | --- |
| `Rejected::{NotOpen, StaleEpoch}` | Owner closed or faulted the route first | `ClosedRace`: no latch. First down passes Local. Remote repeat or up is suppressed. |
| `Rejected::ReservationExhausted` or any other `Rejected` | Invariant breach | Latch `ReservationExhausted` and fault |
| `Full(msg)` | Bounded overload | Latch `PublishFull` and fault. `msg` is dropped on H, which drops its reservation. |
| `Disconnected(msg)` | W gone | Latch `PublishDisconnected` and fault |

Dropping a `Reservation` on H is only an atomic decrement. The owner, H and W each
hold an `Arc<Gate>` until teardown, so a drop on H never releases the final reference.
An event-channel capacity of 128 is a configured constant. A full channel is a fault, never back-pressure.

### 4. Worker algorithm (`WorkerCore`)

The loop is: `try_recv` the control channel, then `recv_timeout(tick)` on the event channel. The default tick is 10 ms. It sets only control latency, because an event send wakes the receiver.

For each `Published` message:

1. If `WorkerRoute` is not `Active{gate}` with `gate == msg.epoch`, increment `stale_dropped`
   and drop the message. This includes `Closing`: input is never forwarded after close.
2. Run `engine.enqueue(route, now, event)` followed immediately by `engine.consume(route, now)`, with
   `QUEUE_CAPACITY = 1`. The publication channel is the real bound. The engine
   contributes exact generation, age and future-timestamp checks. An engine error
   faults the route gate and sets `WorkerRoute::Faulted`. The input was already
   suppressed and is lost. Release-follows-press is preserved because H's ledger still holds
   Remote ownership and `HeldSet` cleanup releases anything the destination holds.
3. If `!msg.reservation.is_current()`, a closure race occurred. Increment and drop the message without
   making any `HeldSet` change. A dropped Down never reached the destination. A dropped Up
   is released by cleanup.
4. Down: call `held.press(control)` **before** the effect. `Full` or `Busy` faults the route and the message is dropped. Then call
   `sink.submit(&reservation, Key{Down})`:
   - `Ok`: done.
   - `StaleReservation`: keep the `HeldSet` entry, because the effect may have raced, and drop the message.
   - `NativeRejected` or `UnsupportedKey`: fault, keeping the entry.

   A post-close Down effect that races closure is therefore always covered by cleanup. A
   spurious Up for a Down that was never inserted is the accepted fail-toward-release cost.
5. Up: call `sink.submit(&reservation, Key{Up})`. On `Ok`, call `held.release(control)`. On any error,
   keep the entry, and fault unless the error is `StaleReservation`. Cleanup releases the key.
6. Drop the message, and with it the reservation, **only after** the effect and its outcome
   handling. This is the guard that fences drain. The design does not claim that closure prevents a
   racing effect. It claims only that drain cannot be confirmed while one is possible.

### 5. Owner lifecycle, publication warmup and the cleanup-after-close contract

**Prepare** (`Unprepared → Ready`). Every allocation happens here.

1. Construct the route `Gate`, which is Closed, and the cleanup `Gate`.
2. Construct `Box<PressLedger<Epoch>>` (about 18 KiB inline, never on the callback stack), `HeldSet`, `InputEngine<1>` (loopback-only `InstanceId`/`PeerId`, §7 D8), the event `sync_channel(128)` and the two control channels.
3. Spawn W. W receives `Warmup` through a blocking receive on **both** of its receivers before reporting ready, which absorbs the measured receiver-side warmup allocations.
4. Spawn H. H sends one `Warmup` value on the event channel from its own thread and waits for W to acknowledge it.

In 0011b only, H then creates a message-only window, registers for WTS notifications, forces creation of its message queue and finally installs the hook. Any failure tears down in reverse order. Warmup reduces first-use allocation on the measured paths. It does not prove callback timing or readiness.

**Activate** (`Ready → Active`). Preconditions:

- No H or W latch.
- Previous cleanup finished with `HeldSet` empty.
- Previous route gate drained.
- The §7 D3 rebaseline policy is satisfied.

Steps:

1. `gate.open()` returns the epoch.
2. `engine.activate()` on W, through `WorkerCommand::Activate` with an acknowledgement.
3. `HookCommand::Activate(epoch)` with an acknowledgement.

The worker is activated before H, so H never publishes to an epoch that W does not know. Any failure rolls back with `gate.close`.

**Close or fault** (`Active → Draining → Cleaning → Ready | Retired`):

1. The owner calls `gate.close(e)` for a normal close, or `gate.fault(e)` for session change, desktop switch, an observed H or W latch, or a `Contended` close. Revocation takes effect at the next `reserve`, whether or not H has yet processed `Deactivate`.
2. The owner sends `HookCommand::Deactivate(e)` and `WorkerCommand::Close(e)`. W calls `engine.close`, then `discard_one` until `None`, and enters `Closing`.
3. The owner waits until `gate.is_drained(e)`, with a deadline, without blocking H or W. Draining or the empty state of a channel never substitutes for this check.
4. If the deadline expires, a reservation is still held, for example by a `SendInput` that has not returned. The owner moves to `Retired(DrainTimeout)` and **performs no cleanup**, because a late route Down could land after a cleanup Up and leave a key stuck. The residual risk belongs to the destination watchdog (§7 D12).

**Cleanup-after-close contract.** Cleanup starts only after step 3 confirms drain.

1. The owner opens a new generation `c` on the dedicated **cleanup gate**, a separate `Gate` instance. A faulted route gate stays terminal and is never reopened for cleanup. The owner sends `WorkerCommand::Cleanup(c)`.
2. W calls `held.begin_cleanup(c)`. The token is the cleanup `Epoch`, which is never reused, so it meets `HeldSet`'s freshness requirement.
3. W repeats the following. Each attempt reserves `cleanup_gate.reserve(c)`, peeks at the next release, builds `Release` from it and calls `sink.submit_release(&r, release)`. Up transitions only are representable. The reservation is held through the outcome.
   - `Ok` → `held.confirm_release(c, control)`.
   - An error keeps the entry. Each control has at most 3 attempts, and the whole pass has a deadline.
4. When the set is empty, W calls `finish_cleanup(c)` and reports `Clean`. Otherwise it reports `Incomplete`. The owner then closes `c` and waits for the cleanup gate to drain under its own deadline.
5. The end state is `Ready` only for a clean, unfaulted close with no latch. Every other outcome goes to `Retired`, which allows only teardown followed by a new `prepare` with fresh gates.

`Clean` means every release was **inserted**. It does not mean an application consumed the release: UIPI is silent, and insertion is not delivery. The cleanup Up events are injected and tagged, so H's step 1 passes them through without touching the ledger. A physical up that arrives later for the same key still meets `Remote(e)`, and its up is suppressed.

**Teardown** (`any → Stopped | TeardownIncomplete`):

1. Close or fault, then drain and cleanup as above, if the session was Active.
2. `HookCommand` stop. In 0011b, H calls `UnhookWindowsHookEx`, `WTSUnRegisterSessionNotification` and `DestroyWindow`, leaves its loop and drops its sender.
3. `WorkerCommand::Stop`.
4. Bounded joins: completion flags with a deadline, never an unbounded `join` on the owner's UI thread. A missed deadline is reported as `TeardownIncomplete` and is never hidden.

Unhooking comes after cleanup. While cleanup runs, physical ups of Remote keys therefore remain suppressed. After unhook, a later physical up reaches local as an unmatched up, which is a spurious local key-up and is accepted.

**Missed ups and desktop switches.** These are observation loss. Triggers are `WTS_SESSION_LOCK`, `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT`, `WTS_SESSION_LOGOFF`, a detected input-desktop switch (§7 D2) and suspected hook removal. In each case the route is **faulted**, not closed: the owner latches `ObservationLoss` and goes through drain, cleanup and `Retired`. The ledger is never reset by guessing. `GetAsyncKeyState` is rejected as a re-baseline source because it fails on an inactive desktop and is VK-based.

The fresh session that replaces a retired one keeps H's existing ledger when H survives, or else starts with an empty ledger. The consequences of each stale entry are explicit and bounded to one press cycle per key:

- Stale `Remote(old)`: the next press of that key is suppressed, both down and up, which fails toward non-leakage.
- Stale `Dropped`: the next press is suppressed.
- Stale `Local`: the next press passes locally even while a route is active. This violates the one-visible-destination rule for one press and is flagged in §7 D3.

### 6. Unsafe simplifications in the superseded sketch, resolved

| Sketch rule ([native-input-slice.md](../overhaul/native-input-slice.md)) | Defect | Resolution here |
| --- | --- | --- |
| Gate as one `AtomicU64` that the hook stamps with a generation | A stamp does not fence an in-flight effect, so drain cannot be proved | Use the accepted `Gate`. Reserve in the callback, move the reservation with the message, drop it after the effect (§3.1, §4 step 6). |
| Rule 7: channel full or disconnected → pass through | Leaks remote repeats and releases locally | Pass through only on a first down. Remote repeats and ups are suppressed, latched and reconciled (§3 steps 4–6). |
| 512-bit `scan \| e0<<8` press table | No E1 slots and no `Dropped` | `PressLedger<Epoch>` (ADR 0009) |
| "Worker drains channel; events stamped g after close discarded" | Treats channel emptiness as drain | Drain means `is_drained(e)` only. Stale messages are dropped in W (§4 step 1, §5). |
| `sink.release` during cleanup after close | Cleanup has no valid authority once the route reservation is stale | Dedicated cleanup gate, a release-only `Release` type, and a post-drain precondition (§5) |
| Emergency: "CAS Faulted, pass through; after it fires all input passes through" | F12 reaches local without its modifiers. Repeats of remote-held keys would start local typing. | F12 is `Dropped` when active. Remote-owned repeats and ups stay suppressed. Only new downs go local (§3 step 3). |
| Tag checked before `LLKHF_INJECTED`; physical event with the tag value is treated as own | Classification spoofable from both sides | `LLKHF_INJECTED` is authoritative. The tag is used only for counters (§3 step 1). |
| `catch_unwind` around the callback body | Has no effect with `panic = "abort"`, and an unwind crossing `extern "system"` aborts | The core must be panic-free by construction: no indexing that can panic, no `unwrap` or `expect`, and lint-enforced on the core modules. `catch_unwind` in the 0011b shim is defence in depth only (§7 D11). |
| `try_send` described as "never blocks the producer" | Overstates what is known about std | Treated as unproven, behind a `Publisher` trait (§7 D5) |
| Engine capacity ≥ channel capacity, used as a second queue | Two queues and an ambiguous admission point | Engine capacity is 1 with immediate consume. Admission for suppression is reservation plus publish (§4 step 2). |
| Ledger "reset only through cleanup" | No reset API exists, and cleanup does not touch the press ledger | Explicit stale-entry policy (§5), escalated as §7 D3 |
| Fixed AltGr and E0 fake-shift treatment left unstated | Could trigger the emergency chord from synthetic events | `0x21D` passes before the chord. Fake shifts are excluded from it (§3 steps 2–3). |

### 7. Unresolved decisions and blockers

None of these is resolved by the software in 0011a. Native suppression is **not**
claimed safe until each one marked "blocks 0011b" is closed by evidence and review.

| ID | Decision | Recommendation | Blocks |
| --- | --- | --- | --- |
| D1 | Hook silent removal is undetectable by API | Accept as a residual risk. Keep the callback minimal. Physical contention test later. A tagged-canary injection to detect removal is rejected for now because it has visible side effects. | 0011b physical acceptance |
| D2 | Detecting input-desktop switches (UAC or secure desktop does not raise a WTS lock) | Candidates are `SetWinEventHook(EVENT_SYSTEM_DESKTOPSWITCH)` on H, or periodic `OpenInputDesktop` comparison. Both need primary-doc verification and physical observation. | 0011b |
| D3 | Stale `Local` entry after a missed up leaks one press locally while active | Refuse native reactivation after observation loss until a reviewed rebaseline policy establishes ownership. Checking only non-Local entries would miss the stale Local risk. The software core records the unsafe case without authorizing it natively. | 0011b |
| D4 | Emergency chord's physical reachability. Local disposition when not active. Missed-down failure. | Keep the chord. Pass it locally when not active. Physical test on several keyboards and layouts. Ctrl+Alt+Del and Win+L stay excluded. | 0011b physical acceptance |
| D5 | Publication primitive: the std `sync_channel` wake path may synchronize internally, and its timing is unmeasured | Use `Publisher` trait plus `StdPublisher` in 0011a. Before 0011b, measure H-side `try_publish` tail latency with a parked and unparked receiver. Consider an SPSC ring with an event-based wake only with that evidence and review. | 0011b |
| D6 | Wake path from callback to owner | Atomics in `HookSignals` plus the owner's bounded poll tick. A Win32 event is an option in 0011b. | 0011b |
| D7 | Foreign injected input | Pass locally and never forward (ADR 0007). Same-session spoofing is a residual risk. | — |
| D8 | Engine `InstanceId` and `PeerId` mapping | Loopback-only constants in 0011a. A real peer needs a non-truncating mapping (ADR 0004 note). | Peer transport |
| D9 | UIPI and elevated foreground windows | Insertion-only confirmation. Hook visibility over elevated windows must be measured. | 0011b physical acceptance |
| D10 | Pointer buttons, wheel and the `WH_MOUSE_LL` hook | Out of scope. Ledger pointer slots are unused. | — |
| D11 | Panic strategy at the FFI boundary | Panic-free core with lints, plus a shim `catch_unwind` that returns `PassLocal` and latches | 0011b |
| D12 | Destination-side held-input watchdog when cleanup cannot run | Owned by the later transport and destination work | Peer transport |
| D13 | Release-only native submission | Amend ADR 0010 to add a feature-gated `submit_release(&Reservation, Release)` that can encode only an Up | 0011b |
| D14 | Thread-leak policy when a join deadline is missed | Report `TeardownIncomplete`. Detach rather than block the UI. Never reinstall in that process. | 0011b |
| D15 | Re-entrancy of the LL callback | The core never pumps messages. Detect re-entry with an H-local flag: return `PassLocal` and latch `Reentered`. | 0011b |

## Consequences

### Exact safe next scope (0011a)

- A new crate, `crates/kvm-keyboard-route`, with:
  - `#![forbid(unsafe_code)]`.
  - Dependencies: `kvm-keymap`, `kvm-press-ledger`, `kvm-session-gate`, `kvm-input-engine`, `kvm-foundation` and `kvm-input-windows` (**default features only**).
  - **No `windows` crate, no `native-injection`, no binary, example, build script or startup registration.**
  - Modules: `raw` (`RawKeyboard` and flags), `chord`, `hook_core`, `publish` (`Publisher`, `StdPublisher`, `FakePublisher`), `worker_core` (`Sink`, `Release`, `FakeSink`), `session` (owner state machine driving cores through injected command transports), and a `sim` test module.
  - Panic-free lints on `hook_core`, `chord` and `publish`: `clippy::indexing_slicing`, `unwrap_used`, `expect_used`, `panic`.
- No edits to accepted crates. Any need for `PressLedger::occupied` (D3) or `submit_release` (D13) becomes a separate reviewed ADR amendment.
- Test-only allocation instrumentation may use an isolated counting allocator
  with positive controls. The library remains `forbid(unsafe_code)`.
- Synthetic re-entry mutation for external allocation tests exists only under
  the non-default `test-support` feature. A compile-fail doctest checks that the
  default API lacks the setter. Run full A27 coverage with this feature; it
  enables no native input or hook.
- Lockfile: one new package node only, verified by diff according to the rebuild-lane rule.
- Validation: run formatting, focused tests and strict all-target clippy on Windows and Linux, and Apple cross-clippy. `cargo tree -p kvm-keyboard-route -e normal` must show no `windows*` crate.
- Independent Opus review is required before acceptance. Coordinator updates the ADR index.

### Adversarial software acceptance matrix (0011a)

All of these run in software. No test installs a hook, calls Win32 or submits input.

| # | Scenario | Required outcome |
| --- | --- | --- |
| A1 | Injected event (0x10) with the tag, without the tag, with 0x02 and with any up or down, during Local, Active and Latched | `PassLocal`. Ledger, chord, gate count and channel unchanged. Correct counter incremented. |
| A2 | Non-injected event whose `extra_info == INJECTION_TAG` | Treated as physical |
| A3 | Scan `0x21D` (AltGr fake LCtrl) down and up while Active | `PassLocal`, ledger untouched, chord Ctrl bit unchanged |
| A4 | E0 `0x2A` and E0 `0x36` fake shifts with Ctrl+Alt+F12 | Chord does not fire |
| A5 | Ctrl(L or R)+Alt(L or R)+Shift(L or R)+F12, all side combinations, in Local, Active, with a full channel and with W disconnected | Fires on the first F12 down only. H latched. Gate faulted when active (or close-won detected). F12 is Dropped when active, Local otherwise. No dependency on W. |
| A6 | Chord fires while Remote keys are held, then their repeats and ups arrive | Repeats and ups `Suppress`. New downs `PassLocal`. Never published. |
| A7 | Local down → activate → repeat → up | All `PassLocal`. Not published. |
| A8 | First down Active, publish OK | `Suppress`, ledger `Remote(e)`, one message, `in_flight == 1` until W drops it |
| A9 | First down with `Full`, `Disconnected` and `ReservationExhausted` | `PassLocal`, ledger `Local`, latched, gate faulted, count returns to 0 |
| A10 | First down after owner `close` but before H `Deactivate` | `PassLocal`, ledger `Local`, no latch (`ClosedRace`) |
| A11 | Remote repeat with publish failure of each class | `Suppress`. Owner unchanged. Latched except for `ClosedRace`. |
| A12 | Remote up with publish failure of each class, then cleanup | `Suppress`. `HeldSet` cleanup submits exactly one `Release` for that key. |
| A13 | Remote(g1) down → close → reopen g2 → repeat and up | Suppressed. Never published under g2. W drops any g1 message as stale. |
| A14 | Unsupported or non-injectable (Pause) first down while Active, then up after close | Both `Suppress`, `Dropped` retained across activation |
| A15 | Message for epoch e is in the channel when `close(e)` happens | W drops it without effect. `is_drained(e)` false until the drop, then true. |
| A16 | W checks `is_current` → fake sink blocks on a barrier → owner closes → owner polls drain | Drain stays false while the sink is blocked. After release, the Down remains in `HeldSet`. Cleanup releases it. |
| A17 | Drain deadline expires with a blocked sink | `Retired(DrainTimeout)`. No cleanup is attempted. No reopen. |
| A18 | Fake sink returns `NativeRejected` on Down and on Up | Fault. `HeldSet` keeps the entry. Cleanup issues the release. |
| A19 | Cleanup release fails once, then succeeds. Also fails always. | First: confirmed on retry, `Clean`. Always failing: `Incomplete` after 3 attempts and `Retired`. Only Up transitions are ever submitted. |
| A20 | Cleanup token is stale or reused | `HeldSet` rejects it. Owner fails closed. |
| A21 | Close and fault race on one epoch (barrier threads), repeated | Exactly one gate outcome. If close won, the H or W latch forces `Retired`. Never reopened. |
| A22 | `HookCommand::Activate` processed before `WorkerCommand::Activate` (forced misorder) | Messages are dropped as stale. No effect. No ledger owner left that W cannot clean. Test documents the result, and the owner order prevents it. |
| A23 | Engine age expiry and a future timestamp (fake clock) | Route faulted. Event not submitted. Release follows press through cleanup. |
| A24 | `HeldSet` full (65 distinct held keys) | Fault on the 65th. The first 64 are released in cleanup. |
| A25 | `ObservationLoss` while keys are Remote, Dropped and Local; new session | Fault, not close. Stale entries behave as §5 states: one-cycle suppress for Remote and Dropped, one-cycle local for Local. Each is asserted and counted. |
| A26 | Re-entrant `on_keyboard` (simulated) | `PassLocal`, latched `Reentered` |
| A27 | Counting allocator (thread-local, positive control) over a warmed `HookCore` with `StdPublisher` and a real `Gate` through every branch A1–A14 | 0 allocations per callback after prepare and warmup. Warmup counts are reported, not asserted as timing. |
| A28 | Counting allocator over warmed `WorkerCore` with `FakeSink` for forward, stale, drop and cleanup | 0 allocations |
| A29 | Debug and snapshots of every new type, error and counter | No scan, usage, epoch, peer or event content |
| A30 | Threaded stress: H and W threads plus the owner looping activate and close 1,000 times with randomized barriers | After every close, drain is confirmed before cleanup. `HeldSet` is empty after every clean cycle. Gate counts end at 0. Every effect attempt has a current-reservation check; closure racing a later effect remains fenced until the guard drops, as A16 requires. |
| A31 | Prepare failure injected at each step, and teardown at every `SessionState` | Reverse-order teardown. No thread left running in software tests. `TeardownIncomplete` reported when a fake join deadline is missed. |
| A32 | Static | `cargo tree` shows no `windows*` crate. No library `unsafe`; isolated test-only counting allocator is the documented exception. No `extern "system"`. No binary or example target. |

### What 0011a does not establish

Native suppression safety and hook timing or survival are not established. Neither is lock freedom of the publication path, or that the emergency chord is physically reachable. Desktop-switch detection, UIPI behaviour, physical release delivery, latency and installed safety are also outside it. A 0011b ADR or amendment must close D2–D6, D11 and D13–D15. That work remains non-default (an opt-in feature with no startup path), is never run by tests, and has its own primary-doc review. Physical execution needs separate explicit user authorization.

### Follow-ups

- [x] Coordinator adds 0011 to the [ADR index](README.md) and records it in
  `implementation-progress.md`. This design task does not edit those files.
- [x] Implement 0011a according to the scope and matrix above. Opus review.
- [ ] Measure the D5 publication path with a parked and unparked receiver. Record the scope and limits.
- [x] Draft and review the ADR 0010 amendment for `submit_release` (D13),
  implemented in [0012](0012-release-only-native-cleanup.md). Native owner
  wiring remains part of 0011b.
- [ ] Resolve the D3 native missed-up policy. The software owner now exposes
  `record_observation_loss`, which also refuses activation after loss while
  `Ready`; it does not install a native observer.
- [ ] Verify the D2 desktop-switch API from primary documentation before writing 0011b.

Coordinator primary-document review is recorded in
[desktop observation review](../overhaul/desktop-observation-review.md).
It identifies event plus retained-desktop UOI_IO observations as candidates,
including their asynchronous gaps and handle-lifetime obligations. It closes
neither D2's native/physical evidence requirement nor native activation readiness.
