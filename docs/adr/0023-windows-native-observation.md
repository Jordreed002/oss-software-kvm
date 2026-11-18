# ADR 0023: Observe Windows keyboard and desktop behavior

- **Status:** Source and fake-test behavior accepted; native execution gated
- **Date:** 2026-11-17

## Context

[ADR 0011](0011-windows-callback-worker.md) accepted the software callback, worker
and owner. `HookCore::on_keyboard` in [`hook_core.rs`](../../crates/kvm-keyboard-route/src/hook_core.rs)
uses a press ledger and can return `Suppress`. `KeyboardSession` in
[`session.rs`](../../crates/kvm-keyboard-route/src/session.rs) prepares a worker
and sink, opens route and cleanup gates, and uses `record_observation_loss` to
fence reactivation even from its software `Ready` state. `StdPublisher` in
[`publish.rs`](../../crates/kvm-keyboard-route/src/publish.rs) moves reserved
events through a bounded `sync_channel`. These are contracts for later routing
and fault handling. Running the route in `Local` would still construct machinery
that the observer does not need.

[`kvm-input-windows/src/native.rs`](../../crates/kvm-input-windows/src/native.rs)
owns the feature-gated `submit` and `submit_release` calls. [ADR 0012](0012-release-only-native-cleanup.md)
defines release-only insertion and leaves sequencing with the route owner. The
legacy [`kvm-windows/src/native.rs`](../../crates/kvm-windows/src/native.rs)
contains Raw Input observation, suppressible whole-host keyboard and mouse
hooks, legacy injection and display probes. Its capture API can pass input
payloads to callers and its capability probe reports injection as target
dependent. The new observer needs neither backend. The development
[`kvm-agent`](../../crates/kvm-agent/src/main.rs) serves the local control pipe
and never starts either runtime. The [ADR 0016](0016-readiness-and-authority-evidence.md)
ledger has no production `Confirmed` constructor.

## Decision

### Root source-work review, 2026-11-17

This contract is reviewed for source implementation, fake-effect tests and compile-only checks.
No manual execution of either probe mode is authorized by this review. Source acceptance and
physical observation evidence are separate gates. The budgets below are proposed lab settings.

Implementation is restricted to the new crate paths listed below and its additive lockfile node.
No existing crate, workspace manifest, agent, script or documentation is in the implementer's
edit scope. Prepare the crate outside the workspace wildcard until it is buildable, then add it
as a complete member. No automatic startup or native effect from tests, initializers or Drop
of fake test objects is allowed.

The exactly-once chain rule applies even when pure callback accounting panics. Keep bookkeeping
unwind handling separate from chaining, and never retry a downstream call after it has already
run. Native faults in other hooks are not made recoverable by Rust panic handling. Late callback
state must outlive uncertain removal and thread exit, as the teardown section specifies.

Keep public reports and their Debug output free of handles and raw keyboard data. A successful
UOI_IO sample is an instantaneous observation, not a guarantee of desktop continuity. Hook
registration and pump progress must never upgrade hook health from Unknown.

Build one short-lived Windows development probe. One explicit mode reads
display, token, session and desktop facts. A second explicit mode adds a
desktop-scoped `WH_KEYBOARD_LL` observer. Each keyboard invocation relinquishes
control to the hook chain and returns its result. The probe reports aggregate
counters and categorical outcomes once, as fixed `key=value` fields on local
stdout. It has no keyboard event channel, injection sink, routing or cleanup
gate, suppression verdict, agent factory, IPC, startup registration, GUI or
persistent output.

This is the observer referenced by the proposed [Windows keyboard milestone](0022-windows-keyboard-milestone.md).
Its contract supports design and compile-only work before ADR 0022's native
endpoint step. The two-ended synthetic route work in that ADR stays first for
the sharing milestone. A later reviewed owner can use loss observations to
retire a session. This probe has no route to retire and supplies no positive
readiness or authority evidence.

### Source and build scope

| Path | Implementation |
| --- | --- |
| `crates/kvm-windows-observation/Cargo.toml` | New workspace crate, selected by the existing `crates/*` glob. Empty default feature set. `native-observation` enables optional `windows` 0.62.2 under `cfg(windows)`. The `kvm-windows-observe` binary requires the feature. One pure dependency on `kvm-keyboard-route` with `default-features = false`. |
| `src/lib.rs`, `src/keyboard.rs`, `src/lifecycle.rs` in that crate | Redacted report types, callback counting and chord state, stop/lease policy, and private fakeable seams for platform operations, lifecycle time and completion waits. Reuse only `RawChord`, `WinScan` and the raw flag constants from the route. The route brings in `kvm-input-windows`'s pure descriptors. An isolated build of the probe must exclude its `native-injection` feature. |
| `src/native/mod.rs`, `src/native/probes.rs` | Windows-only thread, pump, owned handles and FFI callbacks in `mod.rs`. Read-only token, display, WTS and desktop query wrappers in `probes.rs`. Keep `unsafe_code` denied elsewhere and document each pointer, ABI, handle and lifetime obligation at the boundary. |
| `src/bin/kvm-windows-observe.rs`, `src/tests.rs`, `Cargo.lock` | Thin driver for exactly `--preflight` or `--observe`, with no implicit mode and an unsupported result off Windows. A feature/target-gated `run_once(Mode) -> Report` is the only native entry. Keep the binary out of the test harness and packaging. Tests drive the library with fakes. The lockfile adds the probe package using the existing Windows version. |

The Windows binding features are `Win32_Foundation`, `Win32_Devices_Display`,
`Win32_Graphics_Gdi` (for `WNDCLASSW`), `Win32_Security`,
`Win32_System_LibraryLoader`, `Win32_System_RemoteDesktop`,
`Win32_System_StationsAndDesktops`, `Win32_System_Threading`,
`Win32_UI_Accessibility` and `Win32_UI_WindowsAndMessaging`. Leave the workspace
manifest, existing crates, app, configuration, wire and ADR index outside the
implementation change. No new DLL, service, build script or dependencies for
input injection, serialization or async execution.

### What the probe can report

`Report` contains display, token, session, desktop, listener/keyboard
registration, keyboard counters, stop reason and teardown results. Record
the first observed loss source and coarse elapsed time. If collection stops
before another signal can be sampled, that source remains `Unknown`. Each read
has a stage-specific result and a reason from a closed enum. Sampled values
carry their age in coarse elapsed time at report construction. Omitted,
malformed, stale or failed reads retain a reason and convey no positive fact.
If H has not exited at the deadline, the counters are a partial observation
and in-flight reads remain unknown.

| Check | Evidence and limits |
| --- | --- |
| Display | Query `GetDisplayConfigBufferSizes` and `QueryDisplayConfig` with `QDC_ONLY_ACTIVE_PATHS` and null topology ID. Return the count of active paths at that sample. A clone can have multiple paths. Check returned counts against allocation bounds (64 paths, 256 modes) and permit one resize retry on `ERROR_INSUFFICIENT_BUFFER` within the prepare deadline. Denied, unsupported, over-cap and unstable results stay distinct from a successful zero count. `WM_DISPLAYCHANGE`, if received, marks the initial sample invalidated. Geometry, DPI mapping, stable display IDs, hotplug completeness and ADR 0016 `Inventory` remain unknown. [Sizing](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getdisplayconfigbuffersizes), [Query](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-querydisplayconfig), [WM_DISPLAYCHANGE](https://learn.microsoft.com/en-us/windows/win32/gdi/wm-displaychange) |
| Process and permissions | Open the current process token with `TOKEN_QUERY`. Read `TokenElevation` and `TokenUIAccess` into fixed buffers and check shape. Report only the two properties, `AccessDenied` or a query failure category. The observer requires both properties measured and false before installation. Token properties and registration results describe the caller and those calls. Permission to capture every key or inject into any target, UIPI cause and target delivery remain unknown. [OpenProcessToken](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken), [GetTokenInformation](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation), [Token classes](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class), [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput) |
| Session | Bind to the current process session ID via `ProcessIdToSessionId`. Sample `WTSConnectState` and `WTSClientProtocolType` via `WTSQuerySessionInformationW` on the local server for that session. Check lengths and enum values, release API-owned buffers with `WTSFreeMemory`, and keep the ID private. `WTSActive` and console protocol are first-trial eligibility checks. They do not prove unlocked status or secure-desktop access. Nonconsole, Session 0, inactive and failed checks refuse hook installation. [Process session ID](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-processidtosessionid), [WTS query](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsquerysessioninformationw), [WTS info classes](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class) |
| Desktop | On the installing thread, retain the borrowed `GetThreadDesktop(GetCurrentThreadId())` handle. Check `GetUserObjectInformationW(UOI_IO)` for success and a `BOOL`-sized result. True identifies the desktop that receives input at the sample, regardless of whether anyone typed. False or an unavailable read prevents start or ends observation. Keep the handle on that thread and never close it. Do not compare raw handle values or desktop names. `OpenInputDesktop` can return the reconnect desktop for a disconnected caller. The probe never opens or switches to another desktop. [GetThreadDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getthreaddesktop), [UOI_IO](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw), [OpenInputDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop), [Desktops](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops) |
| Hook | A successful install records `Registered` for that call. The counters can establish that callbacks ran during the collection window. Pump progress says the loop ran. The current installation, completeness of the input stream, event hardware provenance and local application receipt remain unknown. This crate never builds a `Ready` result, an ADR 0016 completion or an `InputDestination`. [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc) |

### Keyboard callback and data handling

- The `extern "system"` shim calls `CallNextHookEx` exactly once per entry with
  the incoming code and parameters and returns the downstream `LRESULT`
  unchanged. For negative codes it chains immediately. Read `lParam` only for
  `HC_ACTION`, one of the documented keyboard messages, an active observer
  and a non-null pointer. Validate alignment and rely on the Win32 callback
  contract for pointer validity during that call. A nonzero downstream return
  belongs to the chain. Pass-through describes our contribution to it. [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc), [CallNextHookEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-callnexthookex)
- Count eligible callbacks, Windows-marked injected callbacks (including a
  lower-integrity subset), unidentified scans, reentries and a detected
  emergency chord. Counts saturate. Treat either injection flag as exclusion
  from the chord, including malformed lower-integrity-only fixture data.
  A clear injection flag gives no hardware provenance. Ignore `dwExtraInfo`.
  Use `WinScan::from_raw_parts` for the chord with ADR 0011's Pause inference
  and AltGr fake-control exclusion. Check `RawChord::is_down` on F12 before
  updating, then latch stop on its first observed down with Ctrl, Alt and Shift
  held. Chord data starts empty and is private to this run. A missed down,
  stale bit, keyboard rollover or hook loss can change the result. Every chord
  event still chains. A successful chord detection requests observer stop
  only. The owner lease works without any keyboard callbacks. [KBDLLHOOKSTRUCT](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-kbdllhookstruct)
- Keep observation state thread-local with explicit initialization and safe
  fallible access. The keyboard reentry guard spans the downstream chain, but
  no mutable borrow spans it. Nested entry latches stop, skips decoding and
  chains. WinEvent and window callbacks may request stop without borrowing the
  chord or pumping messages. Guard each `extern "system"` Rust body against
  unwinding in the one-shot driver build. On a caught panic, latch stop, discard
  the payload without running its destructor and use the normal chaining or
  window-default return. The driver sets a redacted panic hook before starting
  native work. Panic-free source, checked accesses and clippy restrictions on
  panicking constructs are primary. `catch_unwind` cannot recover from an abort
  or arbitrary native faults. [WinEvent reentrancy](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwineventhook), [Rust `catch_unwind`](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html)
- Stop and aggregate counters use fixed storage. Put collection phase and
  the first terminal reason in one atomic word. Use a single compare-exchange
  to accept preparation only from its expected phase. A stop published
  concurrently must win or supersede collection without reopening it. Use
  strong compare-exchange for stop. A failed comparison can race at most two
  forward nonterminal transitions, `Preparing` to `AwaitingOwner` to
  `Collecting`, before a stop either succeeds or finds a terminal reason.
  Use relaxed counters with a single writer and fixed saturating
  load/store updates, and acquire/release state handoff. A reentry counter has
  its own update with no callout. The callback never allocates, locks, formats,
  waits, wakes a receiver, queries desktop or keyboard state or produces an
  event record. The owner signals stop with a manual-reset event outside the
  callback. The message loop checks callback stop before its next wait. An
  event-signal failure still leaves an atomic stop request and a finite pump
  timeout. Rust atomics are lock-free where available. This gives no wait-free
  or OS latency guarantee for the hook chain or the message pump. ADR 0011 D5's
  parked-receiver publication problem remains open for routing. [Rust atomics](https://doc.rust-lang.org/std/sync/atomic/index.html), [Win32 event objects](https://learn.microsoft.com/en-us/windows/win32/sync/using-event-objects)
- Use one monotonic origin for control-plane sample age, deadlines and phase
  timings, with an injected fake clock for tests. Omit `KBDLLHOOKSTRUCT.time`
  and all callback timestamps. The former is a DWORD message timestamp and
  cannot be subtracted from the route `StdClock`. No raw scans, HID usages,
  VKs, flags, transitions, device/window/session/token IDs, names, contents or
  per-event timing are retained or published by the probe. Only the fixed
  aggregate fields and categorical errors may reach stdout, `Debug` or failure
  handling. Callback counts disclose activity volume, so keep one end-of-run
  report and avoid a polling/export interface. [KBDLLHOOKSTRUCT time field](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-kbdllhookstruct)

### Prepare, collect and stop

1. Claim one observation attempt per probe process. Use development budgets of
   2 s for preparation, 30 s total lease from invocation, 250 ms for desktop
   sampling and 2 s for teardown after stop is requested or observed. Treat
   these as software wait limits and sampling targets. Windows calls can stall
   and threads can be descheduled. Process suspension and late wakeups can
   delay reporting. Check remaining absolute time at every state transition,
   with no catch-up polling bursts or retries that renew a deadline.
2. Spawn one dedicated native thread H. The owner holds the thread handle and
   the cancel event, and H retains the event while waiting on it. Initialize
   H-local state, fixed counters and the message queue, warm the pure callback
   with a synthetic fixture, then discard fixture state. Run the read-only
   preflight on H before installing the keyboard hook. `--preflight` exits
   after the reads and never creates a window or registers listeners. For
   `--observe`, require the token/session/desktop checks above. A failed
   display query can still be reported independently. Recheck cancellation
   before and after each attempted setup action. A call already in flight may
   finish after timeout, so a late success must roll back and cannot collect.
3. H creates a hidden, unshown top-level notification window through
   `RegisterClassW` and `CreateWindowExW`. Register WTS for `NOTIFY_FOR_THIS_SESSION`
   and `SetWinEventHook(EVENT_SYSTEM_DESKTOPSWITCH, EVENT_SYSTEM_DESKTOPSWITCH, …)`
   out of context with zero process/thread filters and no skip flags. An early
   WTS binding failure or either registration failure stops preparation and
   rolls back. Pump pending notifications and recheck session/desktop evidence
   before installing `SetWindowsHookExW(WH_KEYBOARD_LL, …, module, 0)` last. Use
   the executable module containing the statically linked callback, obtained
   with `GetModuleHandleW(NULL)` as in Microsoft's PowerToys example. The generic
   global-hook docs describe a DLL requirement and warn about null `hMod`.
   The low-level callback docs describe delivery on H without cross-process
   DLL injection. Treat the executable-module form as a candidate for gated
   validation on the first target. Registration failure is terminal for the
   run. [SetWindowsHookExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw), [PowerToys keyboard listener](https://github.com/microsoft/PowerToys/blob/main/src/modules/poweraccent/PowerAccentKeyboardService/KeyboardListener.cpp), [WTS registration](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsregistersessionnotification), [WinEvent constants](https://learn.microsoft.com/en-us/windows/win32/winauto/event-constants)
4. Only an in-budget prepare acknowledgment with a fresh desktop sample can
   transition the shared state to collecting. The transition competes
   atomically with terminal stop.
   Until then the LL callback only chains. H pumps with
   `MsgWaitForMultipleObjectsEx` over the cancel event and `QS_ALLINPUT` with
   `MWMO_INPUTAVAILABLE`. Use `PeekMessageW` and `DispatchMessageW`, check stop
   and time between dispatches, and cap each batch at 32 retrieved messages.
   `PeekMessageW` can also dispatch pending sent messages internally. The cap
   limits the probe's own loop. Treat `WM_QUIT` or a failed wait as terminal.
   Handle `WM_CLOSE` as a stop request and let H destroy the window during
   teardown, after attempting WTS unregistration.
   The owner uses a bounded one-shot prepare reply and then waits independently
   of the hook. No startup without an operating message pump. [MsgWaitForMultipleObjectsEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-msgwaitformultipleobjectsex), [PeekMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-peekmessagew)
5. A WinEvent desktop switch or a false or unavailable `UOI_IO` sample latches
   loss and ends collection. Apply the same rule to a matching WTS lock,
   unlock, logon, logoff, console/remote connect or disconnect, remote-control
   change or desktop-ready notice. A return notice can be the first evidence
   that the baseline changed. Match the session ID before acting on WTS
   notices. There is no in-process reinstall or
   `GetAsyncKeyState` rebaseline. Use the out-of-context event as an asynchronous
   signal and repeat only `UOI_IO` on H after installation. Desktop queries
   stay outside keyboard callbacks, though a stalled query on H can delay the
   pump. Neither WTS nor WinEvent establishes full UAC or secure-desktop
   coverage, a bound on revocation delay, or a way to detect every missed up.
   H publishes the elapsed start time of each completed positive sample. The
   owner checks stop and desktop freshness between thread waits of at most
   250 ms, independently of H.
   If the latest positive sample ages past two sample intervals, mark the
   desktop state stale and request stop. A late query cannot refresh it after
   terminal stop. Windows 7+
   can silently remove a timed-out hook. Windows 10 1709+ caps the configured
   timeout at 1000 ms. Callback silence is ambiguous even with a live pump.
   Keep hook health `Unknown`, with no registry adjustment, canary or recovery
   installation. [WM_WTSSESSION_CHANGE](https://learn.microsoft.com/en-us/windows/win32/termserv/wm-wtssession-change), [WinEvent delivery](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwineventhook), [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc), [GetAsyncKeyState](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getasynckeystate)
6. Disable observation first. On H, attempt reverse-order removal of the LL
   hook, WinEvent hook and WTS registration before destroying the window and
   unregistering its class. Record each applicable failure, including a hook
   already absent with no confirmed removal. Keep state alive through removal
   and thread exit. Callback entry points remain in the process image and can
   chain/default even with TLS absent. The owner waits on the borrow of H's
   thread handle with the remaining teardown budget and consumes `join` only
   after the thread is signaled. A stop acknowledgment or successful unhook
   alone is insufficient. A timeout, failed wait or uncertain removal yields
   `TeardownIncomplete`. Do not force-kill a thread, free live state, or retry
   in that process. On a missed deadline detach the Rust join handle, let H
   retain its own resources for any late return, and have the one-shot driver
   exit nonzero with the redacted gap. Exit or late cleanup cannot upgrade that
   report. [UnhookWindowsHookEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-unhookwindowshookex), [UnhookWinEvent](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-unhookwinevent), [Thread termination](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-thread), [WaitForSingleObject](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)

### Review and acceptance gates

1. **Source and software gate.** After root accepts the scope, implement with
   a fake platform that scripts typed reads, registrations, message arrivals,
   completion and failure at each step. A fake clock advances deadlines
   deterministically. A fake downstream hook records exact arguments and can
   synchronously reenter. A fake wait can keep H blocked after stop, race a
   late reply or report `WAIT_FAILED`. Check formatting, focused tests and
   strict clippy on the default build. On Windows compile and lint the opt-in
   feature, build the probe without launching it, inspect its imports, and
   inspect `cargo tree -p kvm-windows-observation --features native-observation -e features`.
   Check default and opt-in compilation off Windows with available targets.
   Tests, including Windows feature tests, must use fakes for every Win32
   effect. Review the OS ABI, pointer lifetime and handle ownership separately
   from the software test results.
2. **Manual evidence gate.** Separate explicit authorization for the named
   host, Windows build/architecture and operator. Run read-only preflight first.
   After review of that evidence and the callback, perform a bounded observer
   run on an ordinary console with consenting users, no concurrent KVM backend
   and a visible local test target using non-sensitive input. End the run if
   pass-through or stop behavior degrades. Record report categories and
   measurements only. Do not synthesize input, force a hook timeout by sleeping
   inside a live callback, or type secrets during desktop-transition tests.
3. **Routing gate.** A separate 0011b decision is required before observer
   integration into a native session, suppression, insertion, or transfer.
   ADR 0022 owns two-machine authorization and acceptance. A successful probe
   gives observations for that review. It grants no authority to resume.

| Concern | Software acceptance before execution | Separately authorized manual evidence |
| --- | --- | --- |
| Opt-in and boundary | Default lacks `run_once` and the bin target is skipped. Disabled, preflight and invalid arguments cannot install. Probe build imports no `SendInput`, `keybd_event` or Raw Input registration. No references to sink, route factories or suppression in probe source. | Observe registration success or the precise failure category on the approved target. Verify only the explicit observer mode registers hooks. |
| Callback and privacy | Test negative/unknown codes, unsupported messages, null/misaligned fake input, normal down/repeat/up, injected flags and stop. Assert exact downstream arguments and arbitrary nonzero result, one chain call per entry. Snapshot/format every failure with sentinel native and keyboard data and assert only the allowlisted fields survive. | Compare local input in the test target before, during and after the observer, including held keys, repeats and releases. A local result in this test says nothing about a different hook chain. |
| Reentry and panic (D11, D15) | Force nested entry from the chain and overlap window/WinEvent loss with a callback. Latch once with no alias, nested decode or deadlock. Unwind a test closure and assert chain/default and stop with no panic payload leakage. Test callback with no TLS attachment. | Exercise a supported chain and message-loop load without debugger stops or deliberate panic. Review native tail and any observed reentry. Controlled software tests cover failure branches that native runs cannot safely force. |
| Timeout and wake (D1, D5, D6) | Simulate busy messages, empty wakes, failed event signal, a parked pump and a live pump with stopped callbacks. Unknown health in both silence cases. Fake stop stays sticky. Count zero warmed allocations on the core and audit the keyboard path for channels, locks and wake calls. | Measure pump/stop and desktop-sample tails on idle and contended runs, and compare expected manual activity with aggregates. Record unexplained callback gaps and stop the probe. A gap cannot distinguish removal from input or scheduling effects. Future routing needs separate parked-consumer publication and wake evidence. |
| Time | Fake deadline boundaries, stale desktop reads, late prepare reply, pause/resume clock jumps and bounded loops. No DWORD message timestamp conversion or per-event output. | Report phase times and observed transition-to-stop windows with coarse control-plane timing. Review any separately instrumented callback timing method before using aggregate tails as evidence. |
| Desktop and session (D2, D3) | Script normal, denied, false and malformed UOI samples, missing/duplicated notifications, owner timeout races, wrong WTS session ID and lock, disconnect, unlock/reconnect. Any loss retires the run. No rebaseline. | Compare the first loss source against operator-observed lock/unlock, fast user switching and UAC entry/exit. Check remote-session refusal and console disconnect on remote takeover where available. Record latency and which sources had a chance to report before stop. Measuring all three sources across a full transition needs a separately reviewed control-only experiment. |
| Display and token (D9) | Exercise capacity/retry limits, changing counts, stale sample, denied WTS/desktop, token sizes and unknown/elevated eligibility. Check buffer/handle release on failure. No readiness projection. | Check single/clone/extended display path count where available, and callback visibility over ordinary versus operator-approved elevated foreground windows. Verify refusal in elevated observer and remote sessions. Injection and UIPI outcomes remain unevaluated. |
| Emergency chord (D4, D7) | All modifier-side combinations, F12 repeats, pre-held and missed sequences, fake AltGr/PrintScreen parts, injected input and observation loss. No false claim of physical origin. Test lease stop with zero callbacks. | Verify Ctrl+Alt+Shift+F12 reaches the observer on agreed keyboard/layout combinations with local pass-through. Try pre-held modifiers and rollover cases. Show the timed stop works even when the chord does not arrive. |
| Unwind setup and join (D14) | Fail at each setup/close step, including partial listener setup and timeout while a registration call is in flight. Check reverse order, borrowed desktop ownership, proof of actual thread exit and quarantined late completion. Timeout/removal failures stay incomplete and cannot rearm. | Repeat short start/stop runs, including stop from desktop loss. Record unregister and thread-exit evidence. Stop the trial on any incomplete result. Use software fakes for uninterruptible faults. |

## Consequences and open decisions

### Source acceptance record, 2026-11-18

Independent Sol FFI and lifecycle reviews found ownership and timing bugs, corrected in the
reviewed source. WTS allocation ownership follows query success. Preparation acquisition is
rechecked after bookkeeping. Desktop freshness uses the previous sample before publication.
Pump peek decisions use an explicit terminal-phase check, and stop timestamps are sampled
after terminal observation. Wait budgets use the authorizing timestamp. Expired preparation
does not poll even a zero-time reply. The final independent Sol recheck found no source blockers.

Root passes 31 fake tests on Windows and native WSL Linux, strict host lint, Windows feature
compilation and binary build, Apple cross-clippy and formatting. The native binary was built
only. Existing full rebuild checks passed before the final focused corrections. The test-only
allocator is accepted solely for the warmed-core allocation check; production unsafe remains
confined to the native boundary. Reports and callback forwarding remain independently reviewed.

Coverage limits remain: broad failure-path formatting, direct panic-hook output, additional
coupled owner/worker notification races, timed-out display retry and pre-held/missed-chord
fixtures are not exhaustive. Windows registration, pass-through, desktop transition coverage,
native fault behavior and timing require the separately authorized manual gate. No source or
fake-test result establishes hook survival, suppression safety or input authority.

- D1's silent removal remains an OS limit. The project owner must accept or
  reject that residual risk for suppression. D2 needs measured coverage and
  revocation delay and D3 needs a reviewed physical rebaseline policy. D4 needs
  keyboard/layout coverage and an independent Stop for sharing. The observer's
  lease is evidence about this probe only.
- D5/D6 still need a chosen routing publication and wake path with measured
  tail and idle costs. D9 still needs an explicit elevated-target policy. D11,
  D14 and D15 require native boundary review and separate qualification for
  the routing owner. The proposed sample and lease budgets are reversible lab
  values. Production bounds, support matrix and fallback after teardown
  uncertainty require owner decisions based on measured behavior.
- D7's injected-input exclusion is exercised here with fakes and aggregate
  callbacks. D8 peer identity, D10 pointer effects and D12 destination watchdog
  stay with their respective milestones. D13's release-only API already exists
  under ADR 0012. Whether and when the native owner may call it stays with the
  reviewed drain, cleanup and receiver evidence contract.
