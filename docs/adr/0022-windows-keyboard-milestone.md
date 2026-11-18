# ADR 0022: Share a keyboard between two Windows machines

- **Status:** Proposed
- **Date:** 2026-11-17

## Context

[ADR 0003](0003-ground-up-rebuild.md) requires an exclusive capture owner and review of legacy reuse. At `ca3a8c9`, `kvm-agent::Agent::snapshot` reports unknown destination and unconfirmed prerequisites, and the control service rejects mutations. `Coordinator::{resume, step, pause, failsafe, record_observation_loss}` drive a sealed, test-only `SessionFactory`. `KeyboardSession::{route_id, close_report}` bind local drains and fake sink cleanup to one route. `ReadinessLedger::evaluate` projects seven facts, and its only positive completion constructor is a test fixture. `StoredCoordinator` owns the layout-store lock, and restored layouts refuse session use until recommitted. These are software contracts under [ADR 0013](0013-agent-keyboard-coordination.md), [ADR 0015](0015-coordinator-close-evidence.md), [ADR 0016](0016-readiness-and-authority-evidence.md) and [ADR 0020](0020-stored-configured-ownership.md).

## Decision

### Root review checkpoint

The milestone is accepted as a planning direction only. Slice 1 is authorized for synthetic
software implementation and review. The proposed trust approach, native integrations and
physical acceptance remain undecided or gated as stated below. Timings and queue sizes are
initial acceptance targets, not established bounds or operating-system guarantees.

Slice 1 starts with an in-crate test harness, not a network protocol or a public production
sender API. Use distinct source and receiver gates and held-state ownership. A source write
result may release its source reservation but cannot confirm receiver insertion or cleanup.
Receiver processing acquires a receiver-local reservation and holds it through the fake effect
and result. Keep peer/link/route binding explicit in the synthetic harness; do not serialize
process-local Gate epochs or treat fixture peer identities as authentication. Tests must cover
stale bindings and late acknowledgements, receiver failure after sender success, repeated downs,
close while an effect is blocked and receiver-only cleanup after drain.

Keep existing loopback behavior and tests unchanged. Prefer no production changes for this first
harness. Any unavoidable seam must remain private and preserve the crate's dependency list,
default feature behavior and public signatures. A transport or receiver ownership contract that
cannot fit those restrictions must be reported for review before widening the implementation.

Use two named Windows machines on an agreed test LAN. Each run has one source keyboard, one receiver, and one direction. Both operators opt in locally. They can swap roles after a confirmed stop and a fresh start. Use ordinary interactive desktops and unelevated apps. Keep local input reachable throughout and provide a receiver-side Stop independent of the source hook and peer connection. Scope is physical keyboard transitions. Mouse handoff, clipboard, discovery, layout editing, broad settings and automatic reconnect are out of scope.

### Implement in this order

1. **Capture and admission in software.** Add a two-ended test in `kvm-keyboard-route` using `HookCore::on_keyboard`, `RawKeyboard`, `Published`, `Gate` reservations and a fake receiver. The current `WorkerCore::on_event` drives a loopback `Sink` and one `HeldSet`. Review a private sender/receiver split so a successful write cannot update destination-held evidence. Preserve the callback's press disposition, injected-event filter and emergency latch. Hold the source reservation through the bounded local write outcome. The receiver must take its own current reservation through its insertion outcome. Bind the whole authenticated peer identity to a checked, nonreused engine-local `PeerId(u64)` via the sole route owner. Keep the full peer, connection and route binding outside the engine.
2. **Authenticate and carry keys.** Add one versioned keyboard-only stream over mutual TLS 1.3/TCP with dedicated ALPN, explicit addresses, exact peer pins and fresh exporter-bound role/route negotiation. Require receiver opt-in and a ready acknowledgment for the exact link before opening source admission. Check each frame's role, route, sequence and supported HID transition. Start with a 1 KiB payload cap, 64 events per input queue, 8 messages per control queue, a 3 s admission deadline and a 15 min session cap. Close the stream on a stalled write at 250 ms. Full queues, stale events, gaps and malformed frames fault the route. Renew by fresh challenge/reply every 250 ms with a 1 s lease on each side. Late replies and input traffic cannot renew it. Disable early data and reconnect. Exercise this first over in-memory streams and loopback with test identities. [TLS 1.3 specification](https://www.rfc-editor.org/rfc/rfc8446.html)
3. **Prepare native endpoints for review.** Add one sealed opt-in `SessionFactory` implementation inside the coordinator. Service it on a dedicated lifecycle thread with bounded commands and joins. Review the [ADR 0011](0011-windows-callback-worker.md) 0011b amendment before native source work. Cover exclusive hook ownership, desktop observation under forthcoming ADR 0023, wake timing, reentry, panic and unhook lifetime. Keep one observing hook and its press ledger across ordinary Stops so suppressed presses keep their release disposition. Pass new presses locally after Stop. Retire the capture owner after observation loss and require a fresh reviewed baseline. `GetAsyncKeyState` cannot establish that baseline. The receiver uses feature-gated `kvm-input-windows::submit` on the eligible desktop. Track potentially inserted downs before the call and confirm ups on insertion. Limit this slice to source, compilation and fake effects. [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc), [GetAsyncKeyState](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getasynckeystate), [SendInput](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-sendinput)
4. **Wire fault, acknowledgment and cleanup.** Stop or fault revokes admission and discards queued input. Each host closes and drains its route gate. A separate receiver worker process owns insertion and held keys and survives controller exit. Its local Stop, controller-loss signal or expired lease ends the route even if the peer is gone. Once drained, use a separate cleanup gate and `submit_release` for held keys on the eligible original desktop. Allow 250 ms from revocation for drain and releases. Exchange a terminal result bound to the exact route and last sequence the receiver inserted. Amend ADR 0015 to require settled local close evidence plus authenticated receiver evidence, with a separate latch. The source must acknowledge route detachment from the retained hook. Prove unhook and thread join at capture-owner shutdown. Missing acknowledgment, undrained gate, uncertain release, inaccessible desktop or lost worker means cleanup unconfirmed. The evidence establishes insertion only. Worker death ends admission and can lose the ledger. Require operator verification of key state and a fresh instance before another Start after a latch or failed cleanup.
5. **Add minimal controls and owned evidence.** Use an explicit foreground test entry with Start/Accept, Stop and read-only status. Keep the existing IPC mutations gated pending endpoint authorization review. Amend ADR 0016 to verify an immutable in-memory keyboard profile against observed endpoint roles and keyboard inventory. This replaces display topology and store-readback evidence for this profile only. Keep its freshness rules and both projections. Accept positive completions only from the profile, trust, observer, transport and authority owners, using ticket-bound evidence. Re-evaluate at every admission step and revoke on demotion. `InputAuthority` requires exclusive local capture ownership plus the peer's current ready acknowledgment. Report transfer state and cleanup uncertainty from their owners. Keep the stored-layout path separate. If a configured production factory is ever exposed, first seal its caller-supplied `WriteReport` path as flagged by ADR 0020.

### Trust choices for user review

User selection, 2026-11-18: use short-lived lab identities with manual fingerprint verification
for the first two-machine trial. This is design selection only. It authorizes no credential
generation, import or storage, enrollment, native input or probe execution. Provisioning and
private-material handling still need their reviewed implementation and explicit execution scope.

Recommend short-lived, independently provisioned lab certificate/key pairs kept in memory, with both operators verifying the peer's certificate fingerprint out of band and approving the exact role. Pin the full leaf fingerprint on both sides and bind roles and route to the TLS session. Review `kvm-network::{RustlsTcpConnector, RustlsTcpAcceptor, GenerationBoundPeerSession}` and `kvm-security::PairedSessionAdmission` for TLS verification, generation fencing and exporter/allowlist patterns. Review the narrow reuse under ADR 0003 before adopting any code. The legacy peer protocol carries wider traffic and reconnect features. Legacy `kvm-runtime` preparation loads configured identity files, and `WindowsCredentialStore` can persist secrets. Neither is needed for the trial.

The user chooses lab identities and manual verification or an existing managed PKI with exact peer pinning. Review how private material enters memory before the trial. Durable pairing with per-user key storage needs a separate design. [ADR 0005](0005-native-identity-storage.md) stays cancelled. The user also approves the host pair and network, the loss-of-worker recovery limit, and the physical test window.

Current authorization covers this design and software work within accepted scopes. Approval of the relevant amendments would permit integration source, fake-effect tests and compile-only native work. Explicit user authorization is still required for enrollment or credential writes, touching live legacy configuration or trust, running the observer or agent/app/GUI, and physical capture, suppression or injection tests.

## Consequences and acceptance

### Synthetic slice 1 acceptance, 2026-11-17

Independent Sol review found no blockers in the seven in-crate two-ended tests. Root added
peer/link mismatch checks for terminal acknowledgements and replaced a setup-only deprecated
atomic operation with a checked mutex counter compatible with the minimum toolchain. No
production API, loopback behavior, dependency or existing test changed.

The rig demonstrates source/receiver reservation separation, receiver-held ownership, stale
binding and sequence refusal, late-ack refusal, failure after sender success and receiver drain
fencing a blocked fake effect. Source reservation lifetime through the write is established by
code inspection and assertions around the send, rather than an instrumented channel interior.
The fixture acknowledgements and peer identities are test data, not authentication evidence.

Full Windows and native WSL rebuild scripts pass after the compatibility correction. Focused
checks after acknowledgement-test strengthening also pass as recorded in implementation
progress. This accepts only slice 1 software ordering. The remainder of this milestone stays
Proposed, including trust selection, production transport, native endpoints and physical tests.

| Check | Software | Separately authorized two-machine test |
| --- | --- | --- |
| Start, ordering, held keys | Wrong pin, role, generation and sequence refuse. Full/stalled queues fault. Stale acknowledgments cannot activate or settle. Verify press, repeat and up with pre-Start and mid-Stop holds. | Both directions, 1,000 supported transitions each in an unelevated test app with no loss, duplicates or local leaks. Test held modifiers, AltGr, unsupported keys and a receiver-local key collision. Use the receiver keyboard after Stop. |
| Disconnect and crash | EOF, half-open link, timeout, controller death and receiver worker loss close the proper gates. Cleanup failure never confirms. | Unplug and blackhole the link. Kill source and receiver controllers separately with a held modifier. A surviving eligible receiver releases by 1.25 s after the last valid renewal. Hard-kill the effect owner separately and verify fallback, unconfirmed status and recovery fencing. |
| Elevation, lock, UAC and hook loss | Fake observers race close and fail mid-drain. Rejected injection, missing callback and late join preserve uncertainty. | Exercise elevated foreground, lock/unlock and UAC on each host. Verify revocation and zero secure-desktop effects. Test deliberate hook loss under contention and independent Stop. Windows can silently remove a timed-out hook, so require review of the measured gap and residual risk before accepting suppression. [LowLevelKeyboardProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc) |
| Emergency and Stop | Injected chord cannot trigger emergency. Physical chord and local Stop fence new admission even with a blocked worker. | Press Ctrl+Alt+Shift+F12 while sharing, then test independent Stop with the hook unavailable. Verify new local presses pass within 250 ms of detected Stop, held receiver keys clear when eligible, and neither unlock nor reconnect restarts the route. |

Repeat each physical fault case at least five times with a held key whenever applicable. Record timing, counts, outcomes and cleanup uncertainty without recording key content. Exercise only one receiver keyboard owner at a time in normal use because local keys can interfere with `SendInput`. Simultaneous local and remote ownership and any unresolved stuck key keep the affected case outside acceptance. [SendInput](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-sendinput)

The next reviewable change is slice 1 in `kvm-keyboard-route`, driven by synthetic input and a fake receiver. Keep the test and the smallest private seams needed to demonstrate source admission, receiver ownership and stale-route refusal in one change.
