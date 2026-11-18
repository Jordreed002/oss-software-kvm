# ADR 0025: Drive the keyboard transport with the route cores

- **Status:** Accepted software endpoints with synthetic input and FakeSink; no TLS or native execution
- **Date:** 2026-11-18

## Decision

Implement [ADR 0024 step 2](0024-keyboard-transport-session.md#next-source-change-in-dependency-order) on `9abf9e9`. A synthetic `RawKeyboard` goes through `HookCore<StdPublisher, FakeClock>`, the accepted v1 owner and codec, the bounded memory stream, and a separate `WorkerCore<FakeSink, FakeClock>`. Use the worker's `HeldSet` for both effects and release-only cleanup. Keep the existing `Effects` implementation under `cfg(test)` for the scripted protocol regressions. The real endpoint path must run without it.

Keep the v1 wire format, simulated evidence getters, renewal behavior and first-write safety cutoff. Keep the accepted loopback entry points, command and acknowledgement variants, relative cleanup budgets, press disposition and allocation behavior. The slice ends at private software endpoints. Source input, sink, stream, identity metadata and proofs are fixtures. TLS, live network, native effects, process integration, a default factory, runtime, agent, API authority, readiness and GUI are outside this slice. The selected short-lived lab identities with manual peer fingerprint verification remain a design decision. Material generation, import, storage and native execution require separate authorization.

## Private owner changes

[`KeyboardSessionV1`](../../crates/kvm-keyboard-transport/src/session.rs) currently constructs its private `gate`, opens it in `activate`, and relies on `prepared(bool, bool)`, `detached(Epoch)` and the `Effects` script methods. Make the following changes in the owner. Keep `Phase`, `Admission`, `ClosingSide`, `OptIn`, `FixtureMetadata`, `FixtureSecrets`, `SessionBinding`, `ByteStream`, decoder and writer private. The sibling `endpoint.rs` needs only route types and the bounded handoff described below. Move the shared receiver `Event { seq, published }` out of `effects.rs` so the real owner can compile with the fixture gated to tests.

1. Add private real source and receiver construction paths in `session.rs`. Let assembly supply the exact local `Arc<Gate>` instead of always constructing it inside `new`. The source hook and its owner share the source gate and clones of one `FakeClock`. The receiver owner and worker share a different route gate, a dedicated cleanup gate and clones of another `FakeClock`. `WorkerCore::new` already accepts all three. Use explicit fresh, checked, nonzero engine-local `InstanceId` and `PeerId` for the receiver fixture. Keep IDs local and one-to-one with the fixture instance and peer. Keep both gate generations and all clock readings off the wire.
2. Drive receiver preparation from verified `Offer` in `Admission::Prepare`. Open the receiver route gate for `WorkerCommand::Activate { gate }`, which requires a current epoch. Keep the epoch private and ingress disabled until verified `Start`; neither `wire_key` nor effect dispatch may reserve or run beforehand. Require the exact prepared worker's `Activated { applied: true, held: 0 }` and an independently runnable receiver owner before queuing `Ready`. `Start` enables protocol admission and starts renewal against that same epoch. Split the current `activate` so it never opens the receiver gate twice. Extend `revoke`'s admitting branch to fence a prepared epoch and discard the attempt even if preparation replies late. A prepared attempt had no admitted keys and sends no Terminal.
3. At successful, in-budget `Start` flush, the source opens its gate and calls `HookCommand::Activate(epoch)` on its exact hook. Recheck admission, the hook acknowledgement and gate currency before entering `Active`. Fault and fence a failed activation. A late result cannot restart admission. On close call `Deactivate` on the same hook with the exact epoch. Credit only `Deactivated { applied: true }` from that call plus exact gate drain in budget. A missing or false reply, including a hook already latched, leaves `local_settled` false. Keep the same hook and its press ledger through detachment so existing repeats and releases keep their disposition. Observe the hook latch and exact gate state before I/O and publication handling so local latch or overload revokes even with an empty queue.
4. Give `SourceEndpoint` the hook and receiving half of one `sync_channel::<EventSlot>(64)`. Connect the sender to `StdPublisher`. Keep the `publications` deque and direct `publish` only on the scripted test path. The writer takes the original `Published` directly when it selects a key. Pass it to the existing `Write::new` and keep it through the in-budget write and flush result. Keep exact epoch, source age and currency checks before the first write poll and owner stop/time checks before and after I/O. On revoke discard queued publications, including any raced enqueue before exact detachment settles. An unpolled selection can be dropped. Abort both stream halves after any polled cancelled key, including hidden Pending progress or full write awaiting flush. No resumed frame, retry or control write on the aborted stream. `last_flushed` changes only after an in-budget flush.
5. Keep receiver `input`, `last_wire` and `wire_key` in the owner. Validate phase, binding, consecutive sequence and injectable usage with the accepted codec and owner. Stamp ingress and call `Published::reserve_on` on the receiver's exact gate. Keep one 64-entry queue and one dispatched event. During close, update `last_wire` for valid crossed keys before `SourceStop`, including valid keys refused by a full queue, and take no new reservations. Keep role and binding checks ahead of any effect. Replace `dispatch`/`enter_effect`/`complete_effect` on the real path with one correlated worker job and result. `check`/`revoke`, `receiver_cleanup_open`/`close_barrier`, and `maybe_terminal` need the real endpoint's progress in place of fixture `Effects` calls. The fixture-only entry and release tokens remain available to the existing protocol tests.

## Additive route worker methods

Add the following in [`worker_core.rs`](../../crates/kvm-keyboard-route/src/worker_core.rs). Import them through the existing public `worker_core` module. Use category-only, redacted results. Existing public enums and method signatures stay source compatible.

```rust
pub fn on_remote_event(
    &mut self,
    message: &Published,
    dispatched_at: Timestamp,
    effect_cutoff: Timestamp,
) -> EventOutcome

pub fn cleanup_until(
    &mut self,
    token: Epoch,
    issued_at: Timestamp,
    deadline: Timestamp,
) -> Result<WorkerAck, ClockRegression>

pub enum EventOutcome {
    Inserted,
    Revoked,
    Rejected(EventRejection),
}

pub enum EventRejection {
    Cutoff,
    ClockRegression,
    UnownedUp,
    Worker(WorkerFault),
    UnexpectedStale,
}

pub struct ClockRegression;
```

`on_event(Published)` remains an owning wrapper around the shared event implementation and ignores its result. The remote wrapper borrows the message so the endpoint can retain the reservation through the worker's ledger update, sequence update and outcome handoff. `dispatched_at` is the owner's receiver-clock sample and the lower bound for the worker's first reading. `effect_cutoff` is the absolute minimum of ingress plus 250 ms, lease end, pending reply deadline if any, and active cap at dispatch. A later renewal cannot move it. Check exact active epoch, reservation and time before engine admission. Keep engine enqueue/consume age and future checks, and check time and currency again immediately before `Sink::submit`. For a Down, track whether `HeldSet::press` added a slot. If the final checks prevent the call, undo only that new slot. Keep the slot after any attempted Down until a confirmed Up or release.

| Outcome | Meaning for that event |
| --- | --- |
| `Inserted` | The sink returned `Ok(())`. Apply the held change even if revocation won during the call. A successful Up removes the entry. This is submission evidence. |
| `Revoked` | The worker's active epoch or reservation was stale before submission, or the sink returned `StaleReservation` and the exact reservation is now noncurrent. The latter may have raced a call and leaves any potentially inserted Down held. Neither advances the prefix. |
| `Rejected(reason)` | Use `Cutoff`, `ClockRegression`, `UnownedUp`, `Worker(WorkerFault)` or `UnexpectedStale`. Equality at a still-current cutoff rejects. Engine failure, ledger failure, unsupported encoding and `NativeRejected` remain rejections even if Stop races the failure. A sink `StaleReservation` while the exact reservation is current is `UnexpectedStale`. No rejection advances the prefix. |

For remote work, keep a worker-local high-water mark across jobs and check each reading against it and the job's owner sample. Propagate a worker-observed regression as a clock fault even if the owner missed that reading. Fault the exact active attempt on rejection. A `Revoked` result during an already closing attempt does not by itself add a safety reason. A noninserted result for the current dispatch while the protocol still thinks it admits keys must reconcile revocation immediately. Use the case-specific result as evidence. `WorkerSignals` and `SinkJournal` remain diagnostics and test observations.

Do the remote-only Up check on the serialized effect path, after preceding events. Check the active `WorkerRoute` epoch against the reservation and then `HeldSet::contains(held_control(message))`. This covers the full `HeldControl` identity, including device and key. One worker owns one receiver epoch in this slice. Its ledger starts empty, and that worker retires with the attempt. The worker's activation and epoch checks supply ownership, so the ledger needs no epoch on each slot. Repeats use the existing entry and each successful submission gets its own sequence. Loopback keeps its existing treatment of unmatched Up.

`on_cleanup` retains the existing relative deadline and legacy behavior. Share the release loop with `cleanup_until`, which uses the exact absolute `deadline` and treats `issued_at` as the first clock floor. For the remote path, check time even for an empty pass, recheck time and exact cleanup reservation before each sink submission, and recheck after submission and before returning `Clean`. At equality return incomplete. On regression return `ClockRegression` so the owner fences and invalidates time. Use a `WorkerAck::Cleanup` on ordinary completion or incomplete cleanup. Process the oldest held control first. Only `NativeRejected` retries that same head, with at most three submissions total for it. Stale eligibility, `StaleReservation` and unsupported or unrepresentable releases end the pass immediately. Use only `submit_release`. Keep a head whose release outcome is unconfirmed, including one that returns after the deadline or after the cleanup gate was fenced.

## Ordered receiver close

Keep `ReceiverEndpoint` small. It owns the worker, the epoch of the successful `Activate`, the last handled event sequence and the contiguous `last_inserted` prefix. Use one pending job and one result slot between it and the owner, with nonblocking sends and receives. The jobs are prepare, one event, close barrier and cleanup. Carry the route epoch on every job/result and the sequence on an event. Carry both route and cleanup epochs on cleanup. The private types and the one-attempt worker lifetime are sufficient for correlation. Advance the prefix in the same serialized step as `Inserted`, and only when `last_inserted.checked_add(1) == Some(seq)`. Publish the outcome before dropping the receiver reservation. Keep all sink calls, ledger updates and worker replies off the owner turn. Clear an active dispatch only with its exact outcome. A detectable lost worker or result faults the active attempt. A withheld reply stalls dispatch, and the existing Stop, lease, cap and queue limits still apply.

1. Receiver-local Stop reaches the owner directly, outside the stream and worker slots. First revocation fences the route and clears queued keys. Freeze the existing 1 s exchange deadline and **one** receiver work deadline at the first owner revocation decision, using checked addition for the 250 ms work budget. Route drain, barrier, cleanup and cleanup-gate drain share that cutoff. The owner keeps checking both deadlines while a worker call or stream poll is pending. Keep the active worker and its guard reachable after a cutoff. A blocked call is never joined on the owner turn.
2. Once the exact route gate drains, consume the matching event result if available and request the ordered barrier on that same worker. The worker verifies its successfully prepared epoch, exact drain and that the last handled sequence matches the last dispatch handed to it by the owner, with zero for an empty attempt. The endpoint calls `WorkerCommand::Close(epoch)` on a matching `Active` core and verifies `Closing { gate: epoch }`; an already faulted core can acknowledge the barrier for that same prepared epoch after drain and engine discard. `WorkerAck::Closed` alone is insufficient because the core also returns it for a stale or unapplied command. Only the serialized barrier reply for that attempt freezes `last_inserted`. The owner may run bounded cleanup with a reachable worker after a lost event result if this exact barrier confirms the worker consumed the dispatch. Record the missing result as an evidence gap, even if the watermark is then known. A missing, stale or late barrier yields no Terminal.
3. After the barrier, open the worker's own cleanup gate and pass its epoch and the original receiver work deadline to `cleanup_until`. Credit only a matching in-budget `Clean` with `held: 0`, exact route drain and a confirmed close and drain of that cleanup gate before the same cutoff. Fault or close that gate on failure or timeout. If the watermark was frozen but cleanup is uncertain or has an evidence gap, the receiver may send Terminal with `cleanup=1`. A lost cleanup result, blocked release, or result at or after the cutoff cannot upgrade it. A clock fault invalidates local timing evidence and aborts the stream using the existing clock fault path. A stream failure still leaves local cleanup under its original budget wherever the local worker and trusted clock permit it.
4. The owner sends Terminal only after matching `SourceStop.last_flushed` to `last_wire` and freezing the watermark and cleanup result. Keep the accepted writer cutoff. The source stages a crossing Terminal only while its fully written `SourceStop` awaits flush, accepts it only after that flush succeeds in budget, and enforces binding, phase, deadline and `last_inserted <= last_flushed`. Keep a validated Terminal across EOF while local settlement is in budget. The terminal's first-write safety bit describes its snapshot. Later reasons remain local. Report combined cleanup only when exact source detachment and drain also settled. No received frame can authorize another attempt.

## Exact source patch whitelist

| File | Change |
| --- | --- |
| `crates/kvm-foundation/src/held.rs` | Add read-only `contains(HeldControl)` over the used slots and a focused membership regression. Reuse the lookup in `press` if desired. |
| `crates/kvm-keyboard-route/src/worker_core.rs` | Add the two worker methods, the per-event categories and the clock error. Share event handling and cleanup while preserving the legacy path. Put any direct worker regressions here. |
| `crates/kvm-keyboard-transport/src/lib.rs` | Register the private endpoint module and gate fixture `effects` to tests. Keep the public simulated evidence API. |
| `crates/kvm-keyboard-transport/src/endpoint.rs` | Add the private source and receiver adapters and the bounded worker handoff. |
| `crates/kvm-keyboard-transport/src/effects.rs` | Keep the existing scripted model as a protocol test fixture. Import the shared queued event and adjust fixture wiring only. |
| `crates/kvm-keyboard-transport/src/session.rs` | Wire explicit gate/clock ownership, source publications, preparation, dispatch and correlated close progress into the owner. |
| `crates/kvm-keyboard-transport/src/session/tests.rs` | Preserve existing assertions, adapt fixture construction to the split and register the endpoint tests. |
| `crates/kvm-keyboard-transport/src/session/simulation.rs` | Reuse the existing bounded `MemoryStream` and fixture proofs. Add bounded byte observation for decoder assertions if needed. |
| `crates/kvm-keyboard-transport/src/session/endpoint_tests.rs` | Add the real-worker integration cases. |

The foundation audit found `WorkerCore` as the only non-test crate consumer of `HeldSet` and an existing input-path benchmark. The only new operation is a read-only linear scan of the initialized prefix. Verify membership across duplicate press, release, sealed cleanup, confirmation and zero capacity. Storage, order, tokens, allocation and `no_std` behavior stay as accepted. This whitelist leaves all manifests, `Cargo.lock`, codec, writer, renewal, loopback owner, hook, publication, gate, engine, prior route tests, coordinator, scripts and other docs outside the patch.

## Test matrix

Feed synthetic raw keys to the real hook and assert wire frames by decoding actual bytes from the bounded stream. Malformed or stale traffic may be injected as encoded bytes into that same stream. Use `FakeSink` observations for calls and ordering, and exact gates, worker results, barrier replies and decoded frames for evidence. Reuse the scripted memory stream's fragmentation, hidden progress and flush controls. Run the worker separately from the owner in the blocked cases, using the existing `FakeSink::with_block` and a test rendezvous. Use finite pump counts and bounded waits with explicit fake-time advances. Release test blockers on failure paths.

| Case | Required evidence |
| --- | --- |
| Admission, preparation and stale attempt | Decode Offer/Ready/Start. No source routing before Start flush or receiver input before verified Start. Stop during preparation fences the exact gate, even with a late acknowledgement. Wrong route/link and stale Ready, Start, Terminal or worker replies have no effect on the new attempt. Assert exact gate identity and use different source and receiver clock origins. |
| Queued Down, repeat and Up | Queue the valid events before dispatch. Assert wire order and sequence, sink call order, one held entry for repeats and removal on successful Up. An unowned Up decoded on the same path rejects before any sink call. A locally flushed key can leave a smaller insertion prefix. |
| Entry cutoff and result races | Dispatch before cutoff and enter exactly at it after renewal moved the owner's deadline. Expect rejection with zero sink calls or phantom held entries. Cover worker clock regression and a revoked dispatch. Block a Down inside the sink, revoke, then return success or rejection in separate cases. Assert that only success advances the prefix and an attempted failed Down remains eligible for oldest-first cleanup. |
| Independent receiver Stop | While a real sink call is blocked, stall peer traffic or receiver writing and request local Stop. Observe immediate receiver gate revocation and queue discard. No barrier or release before exact route drain. Unblock in budget for the raced success case. Advance to the work cutoff with the call still blocked for the no-Terminal case. |
| Lost and stale results | Drop a real event reply with the worker alive and verify the exact barrier can freeze the prefix with `cleanup=1`. Withhold the barrier or lose the worker and verify no Terminal at cutoff. Drop a real cleanup reply or substitute a wrong epoch and verify no confirmed cleanup. Late correct replies cannot change settled evidence. |
| Shared cleanup budget | Spend part of the 250 ms in route drain and barrier, then test oldest-first release, two `NativeRejected` followed by success, three rejections with head retained, and immediate stop on stale or unsupported. Block the final release through equality. Assert the cleanup gate is fenced, the known prefix can accompany `cleanup=1`, and no late success upgrades it. |
| Source guard and partial write | Observe source reservation count before first write, after a partial or hidden Pending write, and while full bytes await flush. It drops on accepted flush or abort. Exercise unpolled discard and polled cancellation and assert no resumed bytes, retry, advanced `last_flushed` or post-abort Stop on that stream. Check source detachment and prior press disposition with real hook verdicts. |
| Queue limits | Fill the real `StdPublisher` channel while selection is blocked. The next publication follows the existing hook overload disposition, latches and revokes. Fill the receiver queue behind an in-flight worker event and assert that the refused wire sequence still contributes to `last_wire`, with no receiver reservation for that key. |
| Finite Terminal evidence | Decode SourceStop, ReceiverStop when applicable, and Terminal. Exercise either initiator and simultaneous Stop. Check smaller clean prefix, staged Terminal across pending SourceStop flush, loss on flush failure, wrong binding/range/duplicate, equality at exchange cutoff and EOF after valid acceptance. A confirmed receiver report with missing source detachment stays locally unconfirmed. Exercise a safety change before and after first write and assert the emitted snapshot and sticky local latch separately. |

Preserve the 71 accepted route library cases plus the seven two-ended cases, the ten allocation integration cases and the default compile-fail doctest. Preserve all 48 accepted transport cases alongside the new integration cases. Run focused locked, offline tests on Windows and native WSL for `kvm-foundation`, `kvm-keyboard-route` and `kvm-keyboard-transport`, including the route doctest and `test-support` warm-path allocation run. Run focused formatting and strict all-target clippy, including the route `test-support` configuration and Apple cross-clippy where installed. Record case counts and any unavailable check. These runs establish software behavior and finite simulated evidence for this slice.

## Root review constraints

Root acceptance, 2026-11-18: the independent Sol recheck at `b383a5d` found no blockers after source abort ordering and worker loss correlation were corrected. Root passed the full Windows and native WSL rebuild checks on the delivered implementation, and focused Windows/WSL tests and strict lint on the corrections, with installed Apple cross-Clippy. The final transport suite has 78 cases. This accepts software ordering and finite simulated evidence only. It establishes no authentication, native insertion, physical delivery, readiness or authority.

The user's later minimal-core-test instruction supersedes the matrix's preservation requirement for future cleanup. The matrix records acceptance evidence, not a coverage target or a prohibition on removing redundant cases and fixtures.

The receiver reservation stays with the worker through the ledger change, prefix update and nonblocking result-publication attempt. The result slot carries categories, correlation and the frozen prefix, not the `Published` guard. Drop the guard after that publication attempt even if the result is deliberately lost. Otherwise waiting for route drain before consuming the result could deadlock the close barrier. A lost result remains an evidence gap.

The protocol owner never invokes a sink or waits for the worker on its own turn. A test may explicitly service an idle worker to make progress, but blocked-effect tests must run that service separately and demonstrate that the owner continues processing Stop and deadlines. Failed result publication must not stall that worker indefinitely.

Sample the receiver clock when first revocation is decided and retain that absolute work deadline across every later close phase. Do not restart it on receipt of `SourceStop`, barrier completion or cleanup dispatch. The remote-only checks may add reads and bookkeeping; preserve the accepted loopback branch's outcomes and warm-path allocation behavior. Any rejection mapping that requires a new existing `WorkerFault` variant or an edit outside the whitelist must return for review rather than silently widen the patch.
