# ADR 0014: Per-close evidence report for the keyboard session

- **Status:** Accepted additive software report after independent Opus review,
  2026-11-17. This is a design for an additive amendment to the
  `kvm-keyboard-route` owner surface (ADR 0011 §5, ADR 0012 §4). It answers follow-up
  **K1** of [ADR 0013](0013-agent-keyboard-coordination.md). It does **not** amend ADR 0013.
  The ADR 0013 coordinator keeps its conservative success rule (ADR 0013 §4) until a separate
  amendment adopts this report, and that amendment needs its own review after this report has
  been implemented and accepted. This ADR authorizes no native hook, injection, binary, agent
  wiring, coordinator change or local-API work.
- **Date:** 2026-11-17

## Context

ADR 0013 §4 says a drain succeeds only if the session's state before teardown was `Ready` and
`teardown()` returned `Stopped`. The rule is safe, but it is lossy. Every retirement reports
`drained(d, false)`. That includes an emergency chord whose cleanup released every held key.
The rule takes that approach because the session cannot say what happened during one close.
These are the defects, read from the actual source at `e6dfd2b`
(`crates/kvm-keyboard-route/src/session.rs`, `worker_core.rs`):

| # | Defect | Source |
| --- | --- | --- |
| E-1 | **Latch precedence masks cleanup.** `retire_reason` is one `Option` filled with `get_or_insert`. A hook latch or worker fault observed before or during drain wins. A later `CleanupIncomplete` is then dropped, so `Retired(HookLatched(_))` hides an incomplete cleanup. | `pump` Draining branch, `observe_latches`, `begin_close` |
| E-2 | **An unacknowledged cleanup looks like a latch.** On a failed `send_cleanup`, `get_or_insert(SideClosed)` loses to an earlier latch. The test `m1_cleanup_ack_failure_retires_with_correct_reason_after_drain` asserts `HookLatched(PublishFull)`. | `pump` M1 branch |
| E-3 | **`worker_held()` is stale after an unacknowledged cleanup.** `last_held` is refreshed only by an `Ok(WorkerAck::Cleanup)`. After a lost acknowledgement it still shows the pre-close count, or 0, and proves nothing. | `pump` M1 branch |
| E-4 | **A late worker completion is invisible, and it has to stay that way.** The threaded worker keeps running its cleanup after the owner's bounded wait expires. It can finish releasing keys, but its acknowledgement is discarded as `Late` by `await_ack` (`l3_late_cleanup_ack_does_not_confirm_a_later_stop`: `journal.releases() == 1` while the session reports `SideClosed`). | `await_ack`, `correlate_ack` |
| E-5 | **`retire()` erases.** It clears `retire_reason`, and `SessionState::Retired` holds one reason. A drain timeout that follows a latch loses the latch, and the reverse also happens. | `retire` |
| E-6 | **Teardown erases.** `teardown()` from `Retired(_)` returns `Stopped` and drops the reason (ADR 0013 M5). `TeardownIncomplete(gap)` outranks a forced retirement and drops it. | `teardown` |
| E-7 | **Nothing identifies a close.** A session can go `Ready → Active → … → Ready → Active` again. Any "last outcome" accessor would then show the previous close's result while a new route is open, or during the new route's close. | `activate`, `begin_close` |
| E-8 | **"Clean" means accepted, not delivered.** `CleanupOutcome::Clean` means every `submit_release` returned `Ok`, which for `FakeSink` is a scripted answer, and that the held set confirmed empty. ADR 0012 §4 states that insertion is not delivery. | `cleanup_step`, ADR 0012 §4 |

## Decision

Add one immutable, per-route **close report** to `KeyboardSession`. It records each fact of a
close in its own field. A field is written once, by the owner code path that observed that fact,
and is never derived from the retire-reason precedence. The report survives retirement and
teardown. A consumer can read it only with the identity of the route it is asking about.
Existing behaviour stays exactly as it is: `SessionState`, `RetireReason`, `retire_reason`
precedence, `worker_held()`, every transition, every `Err` and every existing test.

### 1. Identity and freshness

```rust
/// Opaque identity of one route activation (one opened route-gate epoch).
#[derive(Clone, Copy, Eq, PartialEq)]          // no Hash, no Ord, no accessors
pub struct RouteId(Epoch);                      // private field; Debug: "RouteId([REDACTED])"
```

- **Source.** A `RouteId` wraps the route `Epoch` returned by the successful `route_gate.open()`
  in `activate`. `Epoch` is `{ gate instance, open_state }`. The gate instance comes from a
  process-wide counter that never wraps or repeats (`allocate_instance`), and `open_state` only
  grows within a gate. Every route opened in the process therefore has a distinct `RouteId`,
  across sessions, across rebuilt gates and across reactivations of one session. Two fresh
  sessions whose first opens have the same generation number still differ in instance (E15).
- **Why not a session counter.** A per-session close counter starts at 1 in every session, so
  session B's close 1 equals session A's close 1. That is exactly the "reused generation"
  hazard. A caller-supplied token would make the report's identity depend on the caller.
- **Who can hold one.** `RouteId` has no public constructor and no numeric accessor. Its only
  operation is `==`. It is not an `Epoch` mapping, because no ticket or engine identity can be
  derived from it. A future ADR 0013 amendment would have to permit the coordinator to hold
  this opaque token, since ADR 0013 §2 forbids the coordinator from reading epochs.

New owner accessors (additive, `&self`, no side effects):

```rust
impl<H: HookSide, W: WorkerSide, C: Clock> KeyboardSession<H, W, C> {
    /// The route opened most recently by `activate` (including one that was
    /// rolled back). `None` until a route-gate open succeeds. Never cleared.
    pub fn route_id(&self) -> Option<RouteId>;
    /// The close report of exactly `route`. `None` if `route` is not the
    /// session's latest route, or if that route has not begun to close.
    pub fn close_report(&self, route: RouteId) -> Option<CloseReport>;
}
```

**Freshness rules (normative):**

- **F1** The session stores at most one report, for its latest route. A successful
  `route_gate.open()` in `activate` sets `route_id` to the new route and **discards** the
  previous report in the same call, before any worker or hook command. From then on,
  `close_report(old)` is `None`. An earlier close's `Clean` cannot be read under any id once a
  new route exists. Nothing is "remembered" for an id the session no longer owns, and nothing is
  fabricated.
- **F2** A report is created on entry to the close path, inside `begin_close`, so
  `close_report(current)` is `None` while that route is `Active`. A consumer cannot mistake an
  open route for a closed one.
- **F3** `CloseReport` is `Copy` and is returned by value. It is a snapshot. To see a later fact,
  the consumer reads again with the same `RouteId`. A snapshot never changes underneath it.
- **F4** A session's report never answers for another session's `RouteId`. Gate instances
  differ, so the comparison is unequal.
- **F5** The report is readable in every state that follows, `Stopped` and
  `TeardownIncomplete(_)` included. `into_parts` consumes the session, so callers read the
  report first. That is documented on `into_parts`, and `into_parts` itself is unchanged.

A consumer compares `route_id()` before and after `activate()` returns. A changed id
identifies a newly opened route, including a rollback. An unchanged id after an error
belongs to the previous route and cannot certify the attempted activation. A
spontaneous close (`pump` M2), an observation-loss close and a teardown close all use the route
the consumer already holds, so no close needs an id the consumer could not have captured.

### 2. The report

```rust
#[derive(Clone, Copy, Eq, PartialEq)]                  // hand-written redacted Debug
pub struct CloseReport { /* private fields, getters only */ }

impl CloseReport {
    pub const fn route(self) -> RouteId;
    pub const fn origin(self) -> CloseOrigin;
    pub const fn route_drain(self) -> DrainFact;        // never NotStarted
    pub const fn cleanup(self) -> CleanupEvidence;
    pub const fn cleanup_drain(self) -> DrainFact;
    pub const fn hook_latch(self) -> Option<LatchReason>;   // first observed during this close
    pub const fn worker_fault(self) -> Option<WorkerFault>; // first observed during this close
    pub const fn observation_loss(self) -> bool;
    pub const fn contended_close(self) -> bool;
    pub const fn side_lost(self) -> bool;               // Deactivate/Close transport failure
    pub const fn cleanup_gate_rejected(self) -> bool;
    pub const fn retirement(self) -> Option<RetireReason>;  // first Retired(_) this route entered
    pub const fn is_settled(self) -> bool;              // no Pending drain; close path finished
    pub const fn teardown(self) -> TeardownFact;
    pub const fn software_cleanup_confirmed(self) -> bool;  // §3
}

pub enum CloseOrigin { Owner, OwnerFault, ObservationLoss, Spontaneous, ActivationRollback, Teardown }
pub enum DrainFact   { NotStarted, Pending, Drained, DeadlineExpired, Abandoned }
pub enum CleanupEvidence { NotRun, Clean, Incomplete { held: usize }, Unacknowledged }
pub enum TeardownFact { NotRun, Stopped, Incomplete(TeardownGap) }
```

All enums are `Clone + Copy + Debug + Eq + PartialEq`, carry categories and counts only, and are
re-exported from `lib.rs` beside `RetireReason` and `TeardownGap`.

**Recording points.** Each one maps to an existing line of `session.rs`. None of them changes
what the session does.

| Fact | Written when | Value |
| --- | --- | --- |
| `origin` | Report creation in `begin_close`, through a private `begin_close_from(cause, origin)` | Public `begin_close(Normal)` → `Owner`. `(Fault)` → `OwnerFault`. `(ObservationLoss)`, and `record_observation_loss` from `Active` → `ObservationLoss`. `pump` M2 → `Spontaneous`. `rollback_activation` → `ActivationRollback`. `teardown` from `Active` → `Teardown`. |
| `route_drain` | `Pending` at creation. `Drained` when `route_gate.is_drained(gate)` is observed in `pump`. `DeadlineExpired` at the `DrainTimeout` branch. Otherwise `Abandoned` (§2.1). | — |
| `cleanup` | Only in the `pump` Draining branch, from the `send_cleanup` result | `Ok(Cleanup{Clean, held: 0})` → `Clean`. `Ok(Cleanup{Clean, held: n>0})` → `Incomplete{held: n}`, a protocol contradiction that fails closed. `Ok(Cleanup{Incomplete, held})` → `Incomplete{held}`. `Err(_)` or any other ack variant → `Unacknowledged`. A `cleanup_gate.open()` refusal leaves `NotRun` and sets `cleanup_gate_rejected`. |
| `cleanup_drain` | `NotStarted` at creation. `Pending` when the cleanup epoch is opened. `Drained` when `cleanup_gate.is_drained(c)` is observed. `DeadlineExpired` at `CleanupDrainTimeout`. Otherwise `Abandoned`. | — |
| `hook_latch`, `worker_fault` | Every site that reads `signals()` during the close: `begin_close`, `observe_latches`, plus one final observation at settlement | The first value seen for each field, independently. A latch never suppresses a fault, and the reverse never happens either. |
| `observation_loss`, `contended_close`, `side_lost`, `cleanup_gate_rejected` | The existing branches that set `observation_loss`, `ContendedClose`, `SideClosed` (Deactivate/Close only) and `GateRejected` (cleanup open) | `true`, sticky |
| `retirement` | In the private `retire(reason)`, the single funnel for every `Retired` transition | First reason only, never overwritten |
| `is_settled` | When the close path leaves `Draining`/`Cleaning` (to `Ready` or `Retired`) | `true`, sticky |
| `teardown` | At the first completed teardown attempt when a report exists; later calls never overwrite it. | `Stopped` if both Stop acknowledgements and joins were confirmed, otherwise `Incomplete(gap)` |

#### 2.1 Write-once discipline, settlement and abandonment

- Every fact is written through one private recorder method per field. A write is accepted only
  from that field's initial or `Pending` value. A second write is ignored, never merged. Facts
  move toward finality and are never rewritten.
- When `retire()` runs while a drain fact is still `Pending`, the funnel records `Abandoned`
  for it. That covers `rollback_activation`'s forced `ActivateFailed` and teardown's forced
  `DrainTimeout` or `CleanupDrainTimeout` after `settle` gives up. `Abandoned` means "closed
  without a confirmed drain by a path other than the deadline". It is never success.
- A `cleanup` that is still `NotRun` at settlement is final. Because `send_cleanup` is
  synchronous in the owner, the owner has no in-between "cleanup pending" state. Until
  `is_settled()`, `NotRun` means "not yet". After settlement, `route_drain` and
  `cleanup_gate_rejected` say why it never ran.
- **Unacknowledged is final (E-4).** A late acknowledgement is discarded by `await_ack`, and
  the report has no entry point that could see it. Later pumps, `teardown`, `Stop`'s
  acknowledgement, worker signal counters (`cleanup_releases` is cumulative across the session,
  `Relaxed`, and does not prove an empty held set) and `worker_held()` all leave it unchanged.
  This deliberately under-reports a worker that finished cleanly after its bounded wait.
- Recording happens after the existing transition logic in each branch. Recording never
  changes `self.state`, `self.retire_reason`, `self.last_held` or any command sent.
- The retirement field also records the first retirement after a close has settled,
  before another route opens. This includes observation loss while Ready or an activation
  precondition failure. It is not proof that the retirement happened during that close.
- Final latch/fault sampling occurs on confirmed cleanup drain. Deadline and forced
  retirement paths can omit a latch appearing after their last sample. Their drain facts
  prevent cleanup confirmation, so report consumers must not treat absent fault fields as
  proof that no safety event occurred.
- `TeardownFact::Stopped` records confirmed side shutdown, independently of the returned
  `SessionState`. A forced drain timeout can return `Retired(DrainTimeout)` even when all
  stops and joins succeeded. Record `Stopped` in that case, while the failed drain keeps
  confirmation false. Do not infer teardown evidence solely from the final state. Existing
  teardown behavior stays unchanged, including a repeated call from a forced `Retired` state.

### 3. The confirmation predicate

```text
software_cleanup_confirmed :=
      route_drain   == Drained
  and cleanup       == Clean
  and cleanup_drain == Drained
  and teardown      == Stopped
  and not contended_close
  and not side_lost
  and not cleanup_gate_rejected
  and origin        != ActivationRollback
```

- It reads only independent fields, so no `RetireReason` precedence can make it true or false.
  `retirement`, `hook_latch`, `worker_fault` and `observation_loss` are **deliberately not
  inputs**. They are safety facts for the owner to act on (ADR 0013 §5 latches the lifecycle on
  them). They are not cleanup evidence. This is the property K1 asked for: a faulted close with
  confirmed clean cleanup confirms, and its latch stays visible beside it.
- It requires `teardown == Stopped`, so it is false before teardown, after a `TeardownIncomplete`,
  and for any session whose threads (if any) were not confirmed joined.
- `contended_close` and `side_lost` are anomalies: another gate editor, or a transport that lost
  `Deactivate`/`Close`. Excluding them fails closed even when cleanup reported `Clean`.
  `ActivationRollback` is excluded so that a refused activation is never reported as a
  successful drain. That matches ADR 0013 C12.
- **Meaning.** True means: every route reservation drained, the worker acknowledged a cleanup
  pass in which the sink accepted every release and the held set confirmed empty, every cleanup
  reservation drained, and both sides stopped and joined. With `FakeSink`, "accepted" is a
  scripted `Ok`. With a future native sink it would be insertion (ADR 0012). It is **never**
  delivery, application receipt, physical key state, input authority or readiness. Docs on the
  method and on `CleanupEvidence::Clean` must say exactly this, and no identifier may contain
  "delivered".

### 4. Worked scenarios

| Scenario | `SessionState` (unchanged) | Report | Confirmed |
| --- | --- | --- | --- |
| Normal close, one held key, release `Ok`, teardown | `Ready` → `Stopped` | `Owner`, Drained, `Clean`, Drained, retirement `None`, `Stopped` | yes |
| Emergency chord while a key is held, release `Ok` | `Retired(HookLatched(Emergency))` → `Stopped` (reason dropped, M5) | `Spontaneous`, hook `Emergency`, Drained, `Clean`, Drained, retirement `HookLatched(Emergency)`, `Stopped` | yes (latch still visible) |
| Owner-requested fault close (the closest route-level analogue of an explicit failsafe), releases `Ok` | `Retired(FaultedClose)` → `Stopped` | `OwnerFault`, `Clean`, retirement `FaultedClose` | yes |
| ADR 0013's explicit failsafe (`begin_close(Normal)`, latch held in the lifecycle), releases `Ok` | `Ready` → `Stopped` | `Owner`, `Clean` | yes. Same as today. |
| Hook latch, then the release is `NativeRejected` 3 times | `Retired(HookLatched(_))` (E-1 masking) | `Incomplete{held: 1}`, hook latch set | **no** |
| Latch observed, then the cleanup ack times out (no guard) | `Retired(HookLatched(PublishFull))` (E-2 masking) | `Unacknowledged`, cleanup drain Drained | **no** |
| Cleanup ack times out, worker later finishes and releases | `Retired(SideClosed)` | `Unacknowledged`, never upgraded. `worker_held()` stale (E-3) | **no** |
| Cleanup ack fails while W holds a cleanup guard, deadline passes | `Retired(CleanupDrainTimeout)` | `Unacknowledged`, cleanup drain `DeadlineExpired`. Releasing the guard later changes nothing. | **no** |
| Cleanup `Clean`, but a cleanup reservation outlives the deadline | `Retired(CleanupDrainTimeout)` | `Clean`, cleanup drain `DeadlineExpired` | **no** |
| Route reservation held past the drain deadline | `Retired(DrainTimeout)` | Route `DeadlineExpired`, cleanup `NotRun`, cleanup drain `NotStarted`, zero releases | **no** |
| `teardown` from `Active` while a route guard is held (fake clock frozen) | `Retired(DrainTimeout)` (forced) | `Teardown`, route `Abandoned`, retirement `DrainTimeout`, `Stopped` | **no** |
| Clean close retired by a latch, then a teardown join timeout | `TeardownIncomplete(WorkerJoin)` (retirement dropped) | `Clean`, retirement kept, `Incomplete(WorkerJoin)` | **no** |
| Clean close → `Ready`, then `activate` again | `Active` | `close_report(old)` → `None`. `close_report(new)` → `None` until it closes. | — |
| Clean close → `Ready`, then observation loss while `Ready`, then teardown | `Retired(ObservationLoss)` → `Stopped` | Same route's report: `Clean`, retirement `ObservationLoss`, `Stopped` | yes. The owner still latches on observation loss (ADR 0013 §5). |

### 5. What this does and does not change

- **Unchanged:** every `SessionState` transition, `RetireReason` choice and precedence,
  `begin_close`/`activate`/`pump`/`settle`/`teardown`/`record_observation_loss` signatures and
  return values, `worker_held()`, `worker_core.rs` (no command, ack or `CleanupOutcome`
  changes), `hook_core.rs`, `publish.rs`, the threaded transports, `await_ack`, the crate's
  dependency list and features. The ADR 0013 coordinator compiles and behaves identically,
  whether or not it ever calls the new accessors.
- **Added:** `RouteId`, `CloseReport`, `CloseOrigin`, `DrainFact`, `CleanupEvidence`,
  `TeardownFact`. Two `KeyboardSession` fields: `route: Option<RouteId>` and
  `report: Option<CloseReport>`, both inline `Copy` with no allocation. The two accessors, the
  private recorders and `begin_close_from`.
- **Hot path:** none. Recording runs only in owner control-plane methods. `on_keyboard` and
  `on_event` are untouched, and `tests/warm_path_allocations.rs` must pass unchanged.

### 6. Adoption by the ADR 0013 coordinator (not authorized here)

Proposed [ADR0015](0015-coordinator-close-evidence.md) supplies the implementation
contract. Its no-route rule preserves confirmed cancellation and teardown when
no route was ever opened; item 2 below applies to missing evidence for an opened,
bound route. Coordinator behavior changes only after that implementation passes review.

For the record, a later reviewed ADR 0013 amendment could replace the §4 success rule for
sessions with a route by `close_report(route).is_some_and(software_cleanup_confirmed)`. The
The consumer must compare `route_id()` before and after `activate`. Only a newly
opened route belongs to that activation attempt. An error before gate open leaves
the previous route id unchanged, so capturing the id after any error alone can
select a stale clean report. The coordinator's one-session-per-ticket policy
avoids reactivation, but the adoption contract must still state this requirement.
That amendment must, at minimum:

1. Permit the coordinator to hold an opaque `RouteId` (ADR 0013 §2 forbids reading epochs).
2. Keep `drained(d, false)` for a missing report: a session with no route, or an id mismatch.
3. Show, against the model's actual `Lifecycle::drained(_, true)` while latched, that an
   emergency close moves to `SafetyLatched` rather than to `Draining` with `cleanup_failed`.
   This changes reported state only. Both states stay gated for that `Lifecycle` instance
   (ADR 0013 B2), so it is no recovery path.
4. Re-run ADR 0013 C14, C15, C17, C18 and C24 with their expected outcomes revised. C17, C18
   and every `Unacknowledged` case stay `false`.

Until then, ADR 0013 §4 stands as written, and so does the GLM lane implementing it.

### 7. Software-only acceptance matrix

Tests live in `crates/kvm-keyboard-route/src/sim.rs`, or in a new `#[cfg(test)]` module that
`sim.rs` includes and that reuses its rigs (`FailingCleanupWorker`, `failing_cleanup_session`,
`direct_session_with`, `worker_scripted`, `gates`, `FakeClock`, `FakeSink` journal). They use
direct sides and the fake clock unless a row says otherwise. No test installs a hook, calls
Win32, enables `native-injection` or `test-support`, or touches the coordinator or `kvm-agent`.

| # | Scenario | Required outcome |
| --- | --- | --- |
| E1 | New session, never activated. Teardown from `Ready` and from `Unprepared`. | `route_id()` is `None` throughout. No report. |
| E2 | `activate` → `route_id` Some(r). Read the report while `Active`. | `close_report(r)` is `None` (F2) |
| E3 | Normal close with no held key, settle, then teardown | Before teardown: settled, `Clean`, both drains `Drained`, teardown `NotRun`, confirmed **false**. After teardown: `Stopped`, confirmed true. |
| E4 | Normal close with one remotely held key | One `Release` in the `FakeSink` journal, zero `submit`. `Clean`. Confirmed after teardown. |
| E5 | Emergency chord for each Ctrl/Alt/Shift side while a key is held, then pump to settle and teardown | `Spontaneous`. `hook_latch == Emergency`. `Clean`. Retirement `HookLatched(Emergency)`. `SessionState::Stopped` after teardown, with the report still holding the retirement (M5). Confirmed true. |
| E6 | Worker fault (`NativeRejected` on a Down) with the entry retained | `worker_fault == EffectRejected`. `Clean` via one release. Confirmed true. |
| E7 | `begin_close(Fault)` by the owner with two held keys, releases `Ok` | `OwnerFault`. `Clean`. Retirement `FaultedClose`. Confirmed true. |
| E8 | Latch (`PublishFull`) set, then the cleanup release `NativeRejected` ×3 | `SessionState` `Retired(HookLatched(PublishFull))`, unchanged from today. Report `Incomplete{held: 1}`. Confirmed false (E-1). |
| E9 | Latch set, cleanup transport `Timeout`, no guard (the existing m1 second case) | State unchanged from today (`HookLatched(PublishFull)`). `Unacknowledged`. `side_lost == false`. Confirmed false (E-2). |
| E10 | **Late completion:** a wrapper worker whose `send_cleanup` runs the real pass on the inner core and then returns `Err(Timeout)` | Inner core has `held_len() == 0`. Journal shows the release. `worker_held()` still shows the last acknowledged count, which can be zero despite a held key. Report `Unacknowledged`. After 64 more pumps, teardown and a second `teardown()` call, the report is byte-identical (`==`) except for the single teardown write, and confirmed is false (E-3, E-4). |
| E11 | Cleanup ack failure with a held cleanup guard. Deadline passes, then the guard is released. | `Unacknowledged`. Cleanup drain `DeadlineExpired`. Retirement `CleanupDrainTimeout`. The snapshot is unchanged after the guard drops. |
| E12 | Cleanup ack `Clean`, but a wrapper holds a cleanup reservation reserved before acking. Deadline passes. | `Clean`. Cleanup drain `DeadlineExpired`. Confirmed false. |
| E13 | Route reservation held across the drain deadline (the a17 pattern), later dropped | Route `DeadlineExpired`. Cleanup `NotRun`. Cleanup drain `NotStarted`. Zero releases. Dropping the reservation changes nothing. |
| E14 | Teardown from `Active` and from `Cleaning`, with guards held and the clock frozen | Origin `Teardown` (from Active). Route or cleanup drain `Abandoned`. Retirement `DrainTimeout` or `CleanupDrainTimeout`. Teardown `Stopped`. Confirmed false. |
| E15 | **Reused generations:** two sessions on fresh gates, first open each | `RouteId`s are unequal. Each session's `close_report` returns `None` for the other's id, before and after either session is dropped. A third session built after both are dropped also returns `None` for both old ids. |
| E16 | **Stale clean within one session:** close 1 is clean (settled), then `activate` (r2), then close 2 hits cleanup `Incomplete` | After `activate`: `close_report(r1)` and `close_report(r2)` are both `None`. During close 2 no snapshot shows `Clean`. Final r2 report is `Incomplete`. `close_report(r1)` stays `None`. |
| E17 | Observation loss in `Active`, in `Draining`, in `Cleaning` after a `Clean` ack, and in `Ready` after a settled clean close | `observation_loss` (or, in `Ready`, `retirement`) recorded. Cleanup evidence not rewritten. Confirmed follows only §3. |
| E18 | Wrapper hook that refuses `Activate` (rollback) | `activate` is `Err(ActivationFailed)`. `route_id()` is Some. Report origin `ActivationRollback`. Confirmed false even when cleanup is `Clean`. |
| E19 | Wrapper worker whose `Close` send fails (`side_lost`) while cleanup is `Clean` | `side_lost`. Confirmed false. (`contended_close` cannot be forced without a CAS race and is covered only by E21. Not claimed beyond that.) |
| E20 | `TeardownIncomplete(WorkerJoin)` via a join-`Timeout` wrapper after a clean, latched close | State `TeardownIncomplete(WorkerJoin)`. Report keeps `Clean` and the retirement, teardown `Incomplete(WorkerJoin)`. Confirmed false. |
| E21 | In-crate predicate truth table (`#[cfg(test)]` constructor, not public) | Each of the eight conjuncts flipped alone makes it false. Varying `retirement`, `hook_latch`, `worker_fault` and `observation_loss` alone never changes it. |
| E22 | Write-once: drive each private recorder twice with different values | The first final value survives. `Pending → final` is the only accepted transition. |
| E23 | Threaded (software threads only): extend `l3_late_cleanup_ack_does_not_confirm_a_later_stop` to read the report **before** `into_parts` | `Unacknowledged`, confirmed false, `journal.releases() == 1`. Existing assertions unchanged. |
| E24 | `Debug` of `RouteId`, `CloseReport` and every new enum, in every state reached above | No epoch, generation, instance, engine id, scan, usage or key content. Categories and counts only. |
| E25 | Regression | Every existing `kvm-keyboard-route` test passes **unmodified** (except E23's added assertions). `warm_path_allocations` passes. No `Cargo.toml` or `Cargo.lock` diff. |

### 8. Exact implementation scope

Allowed:

- `crates/kvm-keyboard-route/src/session.rs`: the types in §1–§2, two fields, the two accessors,
  private recorders in the existing branches, `begin_close_from`, the `retire` funnel hook and
  the teardown write. Doc comments carry the §3 meaning statement.
- `crates/kvm-keyboard-route/src/lib.rs`: re-export the six new public types.
- `crates/kvm-keyboard-route/src/sim.rs`, or one new `#[cfg(test)]` module included from it:
  E1–E24.

Forbidden: any other file or crate. That includes `worker_core.rs`, `hook_core.rs`,
`publish.rs`, `kvm-keyboard-coordinator` (the GLM ADR 0013 lane), `kvm-agent*`,
`kvm-session-gate`, `kvm-input-windows`, docs, ADRs, the index, progress files and `scripts/`.
Also forbidden: new dependencies or features, enabling `test-support` or `native-injection`,
native code, `sleep` outside the existing threaded test, any change to an existing transition,
reason or return value, any public constructor or setter for a report, and any report method
that takes `&mut self`.

Sequencing: land this after the ADR 0013 coordinator lane is accepted, so that lane is reviewed
against an unchanged route crate. The change is additive, so either order compiles.

Validation: `cargo fmt --all -- --check`, then
`cargo test --locked --offline -p kvm-keyboard-route`, then strict
`cargo clippy --locked --offline -p kvm-keyboard-route --all-targets -- -D warnings` on Windows
and Linux, then the `scripts/check-rebuild.*` set (including Apple cross-clippy), then the
coordinator crate's tests if it already exists. Independent Opus review is required before
acceptance.

## Consequences

- One copyable report per route separates route drain, cleanup outcome (not run, clean,
  incomplete, unacknowledged), cleanup drain, safety causes, retirement and teardown. It
  survives teardown, so neither retire-reason precedence nor `teardown()` can erase a fact.
- A previous close's `Clean` cannot be read once a new route opens, cannot answer for another
  session, and is never visible while a route is active.
- K1 becomes answerable. A future coordinator amendment can report a latched close with
  confirmed clean cleanup truthfully. Until then nothing in product behaviour changes.
- Cost: inline report and route identity storage, recording calls on control-plane paths,
  and six new public types that the route crate must keep stable. GLM's temporary Windows
  host probe reported RouteId 16 bytes, CloseReport 48 bytes, and their Option fields 24
  and 48 bytes respectively. This is reported host-layout evidence, not a cross-target
  execution result or a stable ABI guarantee.

### Design tradeoffs

| Choice | Chosen | Rejected alternative and why |
| --- | --- | --- |
| Close identity | `RouteId` wrapping the route `Epoch` (process-unique) | A session close counter collides across sessions. Caller-issued tokens put identity in the caller. Exposing `Epoch` breaks ADR 0013 §2 redaction. |
| Retention | Latest route only, discarded when the next route opens | A history ring costs storage and adds "which entry is current" ambiguity. The owner must read before it reactivates, and the coordinator never reactivates (one session per ticket). |
| Late completion | `Unacknowledged` is final | Upgrading from a late ack would need a channel the correlated transport deliberately discards (L3). Upgrading from cumulative `Relaxed` counters proves nothing about held-set emptiness. This under-reports some clean threaded closes, and that is accepted as fail-closed. |
| Predicate location | In the route crate, with one truth-table test | Re-deriving it in each consumer invites drift. Consumers can still read the raw fields. |
| Anomalies | `contended_close`, `side_lost`, `cleanup_gate_rejected` and `ActivationRollback` exclude confirmation | Treating them as harmless when cleanup is `Clean` would trust a transport or gate state that was already shown inconsistent. |
| Compatibility | Additive only. `SessionState` and `RetireReason` precedence untouched. | Fixing precedence in place (for example `CleanupIncomplete` outranking a latch) would change existing tests and the behaviour the GLM lane is being built against. |
| `Incomplete{held}` | Remaining count, as ADR 0012 already reports | A bare variant would drop information that ADR 0012 already treats as non-sensitive. |

### Blockers and residual risks

- **B1:** None blocks this route-crate amendment. It edits one accepted crate, and that needs
  this ADR to be accepted (ADR 0011 forbids unreviewed edits to accepted crates).
- **B2:** Coordinator adoption is blocked on a separate ADR 0013 amendment and review (§6).
  Until then the coordinator stays conservative, and the emergency-chord misreport remains.
- **B3:** No recovery comes out of this. Confirmed cleanup under a latch is still terminal for
  the `Lifecycle` instance (ADR 0013 B2).
- **B4:** `contended_close` has no deterministic test, because it needs a real gate CAS race.
  Only the predicate truth table covers it.
- **B5:** `Unacknowledged` after a late, actually clean, threaded completion stays unconfirmed.
  The keys may in fact be released, and the destination watchdog (ADR 0011 D12) remains the
  backstop.
- **B6:** Nothing here establishes native insertion, delivery, physical key state, UIPI
  behaviour or input authority. Native 0011b remains blocked.

### Follow-ups (coordinator-owned)

- [x] Coordinator reviewed this implementation contract and added it to the
  [ADR index](README.md) and progress. Implementation acceptance is still pending.
- [ ] After the ADR 0013 lane is accepted, delegate §8 and run independent Opus review.
- [ ] Draft and review the ADR 0013 amendment in §6 only after §8 is accepted.
