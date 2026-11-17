# ADR 0015: Coordinator adoption of per-route close evidence

- **Status:** Proposed implementation contract, coordinator-reviewed, 2026-11-17.
  Upon implementation acceptance this ADR amends
  [ADR 0013](0013-agent-keyboard-coordination.md) §2 (slot shape and identity rules), §4 (drain
  success rule) and the expected outcomes of C14, C15, C16 and C24. It adopts the accepted
  [ADR 0014](0014-keyboard-close-evidence.md) report exactly as implemented at `b1e526f`. It
  changes only `crates/kvm-keyboard-coordinator`. It authorizes no route-crate, model, agent,
  manifest, lockfile, script or native change, no recovery path, no latch clearing, no input
  authority and no runtime integration.
- **Date:** 2026-11-17

## Context

ADR 0013 §4 reports `drained(d, true)` only when the session was `Ready` before teardown and
`teardown()` returned `Stopped`. Every retirement therefore reports `false`. That includes an
emergency chord or worker fault whose cleanup released every held key. ADR 0014 added a per-route
`CloseReport` so the owner can tell clean cleanup apart from the safety cause, and §6 of that ADR
listed what an adopting amendment must do. This ADR is that amendment.

These facts come from the actual sources at `b1e526f`. The design depends on each one.

| # | Fact | Source |
| --- | --- | --- |
| A1 | `route_id()` is set only by a successful `route_gate.open()` in `activate`, which also discards the previous report (F1) before any worker or hook command. It is never cleared. | `session.rs` `activate`, `route_id` |
| A2 | `activate` can fail **before** the gate opens without touching `route`. That covers precondition retirements (`ObservationLoss`, `HookLatched`, `WorkerFaulted`, `PreconditionHeld`), `GateContended` (session stays `Ready`), and `GateRejected` (for example `AlreadyOpen`). It can also fail **after** the gate opens, through `rollback_activation`, which records origin `ActivationRollback` and returns `ActivationFailed`. | `activate`, `rollback_activation` |
| A3 | A report exists only after `begin_close_from` runs for a route. A session that never opened a route never has a report. | `begin_close_from`, `close_report` |
| A4 | `retire()` records the first retirement into the current report even after the close settled, for example observation loss while `Ready` (ADR 0014 §2.1). | `retire`, `report_note_retirement` |
| A5 | `software_cleanup_confirmed()` requires `teardown == Stopped`, so it is false until teardown has run. It ignores `retirement`, `hook_latch`, `worker_fault` and `observation_loss`. | `CloseReport::software_cleanup_confirmed` |
| A6 | Deadline and forced-retirement paths can omit a latch that appears after their last signal sample (ADR 0014 §2.1). Their drain facts already keep confirmation false. | `pump` timeout branches |
| A7 | `Lifecycle::drained(d, true)` while `latched` moves to `SafetyLatched` with `cleanup_failed = false`. `drained(d, false)` moves to `Draining` with `cleanup_failed = true`. `failsafe()` in `Draining` latches and returns `Effect::None`. Neither state admits input or offers a transition back to `Paused`. | `kvm-agent-model` `drained`, `failsafe`, `pause` |
| A8 | The coordinator calls `teardown()` only from `Ready` or `Retired(_)`, so teardown never forces a retirement there. The only teardown outcomes are `Stopped` and `TeardownIncomplete(gap)`. | `step_closing`, `teardown_and_report` |
| A9 | Every coordinator session is fresh from `SessionFactory::assemble`, and the coordinator calls `activate` once, in `step_activate`. A healthy factory session has `route_id() == None` before S2. | `step_prepare`, `step_activate`, `SimulatedFactory` |
| A10 | `complete_drained` already ANDs `successful` with `!poisoned`. | `complete_drained` |

**Contradiction with ADR 0014 §6 item 2.** That item says to keep `drained(d, false)` for "a
session with no route". Read literally, it would turn today's correct `true` outcomes into
`false` for C9 (pause after assembly), C10 (readiness lost at S2), C11 (failsafe at `Assembled`)
and a contended activation (A2). None of those opened a route, so a missing report is expected
there and says nothing bad about the close. This ADR narrows the item. A **missing or mismatched
report for a route the coordinator bound** fails closed. A close where the coordinator bound no
route keeps ADR 0013's no-route rule, and that rule is tightened (§3).

## Decision

### 1. Identity: the coordinator may hold one opaque `RouteId`

This amends ADR 0013 §2. The coordinator may store `kvm_keyboard_route::RouteId` by value. It may
compare a `RouteId` only with `==` and pass it only to `KeyboardSession::close_report`. A
`RouteId` never appears in `Progress`, `Rejection`, `CoordinatorStatus`, `FailedOutcome`, any
error, or any hand-written `Debug`. There is no accessor. ADR 0013's rules for `Epoch`, ticket and
engine identity are unchanged: the coordinator still reads, compares and exposes none of them.

Slot shape (only the added field is new):

```rust
enum Slot<S> {
    Empty,
    Preparing { ticket: Ticket, stage: Stage<S>, cancelled: bool },          // unchanged
    Sharing   { ticket: Ticket, session: S, route: Option<RouteId> },
    Closing   { ticket: Ticket, drain: DrainTicket, session: Option<S>,
                route: Option<RouteId>, absent_teardown_confirmed: bool },
    Failed    { ticket: Ticket, outcome: FailedOutcome },                    // no route kept
}
enum FailedOutcome { Retired(RetireReason), Teardown(TeardownGap), PrepareUnconfirmed,
                     CloseUnconfirmed }                                       // one new variant
```

`route` is the **binding**: the route this ticket's activation opened. `None` means "this ticket
opened no route that the coordinator can vouch for". It does not mean "unknown, assume fine".
`Failed` drops the binding, because a failed slot never reads a report again (retries answer
`false` at once, ADR 0013 §4).

New invariants, checked by the test checker after every public call. Forced-drift tests that
break them deliberately call the raw method and check again once the slot has left `Closing`.

- **I7** A non-poisoned `Sharing` slot has `route == Some(r)` and `session.route_id() == Some(r)`.
- **I8** A `Closing { session: Some(s), route: Some(r), .. }` slot has `s.route_id() == Some(r)`.

### 2. Binding at S2: capture before and after `activate`

`step_activate` captures `before = session.route_id()` immediately before `session.activate()`
and `after = session.route_id()` immediately after it, in the same call:

| `activate` result | `after` vs `before` | Binding | Then |
| --- | --- | --- | --- |
| `Ok(Active)` | `after.is_some() && after != before` | `Some(after)` | `prepared(t, true)`. `Sharing { route: Some(after) }` (unchanged flow). |
| `Ok(Active)` | unchanged or `None` (unreachable with the accepted route crate, A1) | `None` | Breach. The route is revoked with `begin_close(Fault)` before the call returns (the `f953ec2` drift path). Poisoned, so any report is `false`. Not reportable `prepared(t, true)`. |
| `Err(ActivationFailed)` (rollback) | changed | `Some(after)` | `prepared(t, false)`. `Closing { route: Some(after) }`. The report exists with origin `ActivationRollback`, so the predicate is false (§3). |
| `Err(NotReady)`, `Err(GateContended)` (pre-open failure) | unchanged | `None` | `prepared(t, false)`. `Closing { route: None }`. The unchanged id is **stale**. It belongs to an earlier route, if any, and never certifies this attempt. |
| any `Err` | changed (not produced by the accepted crate) | `Some(after)` | As for rollback: bind and let the report decide. |
| S2′ (not ready, no `activate`) | — | `None` | `Closing { route: None }` (unchanged flow) |

The rule is purely comparative. The coordinator never assumes `before == None`. That is what makes
the stale case safe against a factory that hands over a session which has already opened and
cleanly closed a route (C33, C34).

### 3. Retaining the binding, and the new success rule

**Retention.** Every transition carries the binding unchanged:

- `Sharing → Closing` in `apply_close_effect` (`Drain`) and in `step_sharing` (spontaneous close).
- `establish_fenced_drain` (S2 failure) receives the binding from §2.
- `breach()` carries a `Sharing` slot's binding into the `Closing` it builds.
- `step_fenced_preparation` and `fail_preparation_without_session` bind `None`, because
  `activate` never ran.

The binding is never re-captured, re-derived or overwritten after S2.

**Teardown and report** (`teardown_and_report`, replacing the ADR 0013 §4 success rule). This
runs in one call. Steps 1–3 are existing behaviour.

1. Take the session and record `pre = session.state()`, which is `Ready` or `Retired(_)` (A8).
2. Existing fault propagation: if `pre` is `Retired(reason)` with `fault_class_retire(reason)`,
   call `lifecycle.failsafe()`.
3. `after = session.teardown()`. `TeardownIncomplete(gap)` poisons, exactly as today.
4. **Consult the report after teardown and before dropping the session.** If `route == Some(r)`
   and `session.route_id() == Some(r)`, then `report = session.close_report(r)`. Otherwise
   `report = None`.
5. **Report-sourced latch.** If `report` is `Some(rep)` and any of `rep.hook_latch().is_some()`,
   `rep.worker_fault().is_some()` or `rep.observation_loss()` holds, call `lifecycle.failsafe()`.
   This can only add a latch. An absent field is never treated as proof that no safety event
   happened (A6), and steps 2 and 5 never clear or skip one.
6. Compute `confirmed`:

   ```text
   confirmed :=
         not poisoned
     and after == Stopped
     and match route {
           Some(r) => report is Some(rep)
                      and rep.route() == r
                      and rep.is_settled()
                      and rep.software_cleanup_confirmed(),
           None    => pre == Ready
                      and session.route_id() == None,     // no route was ever opened
         }
   ```

7. Drop the session. Call `complete_drained(d, confirmed)` and `finish_drain(confirmed, outcome)`.
   - On a `false` result, the outcome is `Teardown(gap)` if `after` is `TeardownIncomplete(gap)`,
     otherwise `Retired(reason)` if `pre` is `Retired(reason)`, otherwise `CloseUnconfirmed`.
   - `FailureCategory::CloseUnconfirmed` is the one new status category. It covers a `Ready`
     session whose bound report is unconfirmed, missing or mismatched, and a `Ready` session
     that holds an unbound route.
   - **A bound route whose report is missing or mismatched also poisons and latches the coordinator.** Call lifecycle failsafe before reporting the failed drain. It
     breaks ADR 0014's F-rules or the coordinator's own binding, which makes it an invariant
     breach under ADR 0013 §4. An unconfirmed report that is present does not poison.

**Ordering is the latch-independence guarantee.** Steps 2 and 5 run before step 7, so a fault
close that confirms reaches `drained(d, true)` while already latched. Per A7 it then lands in
`SafetyLatched` with `cleanup_failed == false`. A fault close that does not confirm still latches
and lands in `Draining` with `cleanup_failed == true`. Confirmation never decides whether to
latch, and a latch never decides confirmation.

**The no-route arm is unchanged in spirit and stricter in fact.** C8 and C13 (confirmed factory
failure) still complete through the `session: None` path with `!absent_teardown_confirmed`, which
is unchanged. C9, C10, C11 (`Assembled`) and `GateContended` reach the `None` arm with a fresh
session (`route_id() == None`), `pre == Ready` and `Stopped`, so they stay `true` with no report.
The only addition is `session.route_id() == None`. A session that holds any route the
coordinator did not bind can no longer use the no-route arm.

**Always false (unchanged or newly guaranteed):** rollback (`origin == ActivationRollback`);
`CleanupEvidence::Unacknowledged`; route drain `DeadlineExpired` or `Abandoned`; cleanup drain
`DeadlineExpired`, `Abandoned` or `NotStarted`; `side_lost`, `contended_close`,
`cleanup_gate_rejected`; `TeardownIncomplete`; any poisoned coordinator (step 6 and A10); retries
on a `Failed` slot (ADR 0013 §4, unchanged); and a retired session with no bound route.

**Retirement after settlement (A4).** If observation loss retires a `Closing` session after its
close settled to `Ready` but before the teardown step, `pre` is `Retired(ObservationLoss)`.
`record_observation_loss` has already latched the lifecycle, and step 2 latches again. The bound
report still holds `Clean`, both drains `Drained`, and `Stopped` after teardown, so the close
confirms. The result is `SafetyLatched` with `cleanup_failed == false` (C38). The report's
`retirement` field is not treated as evidence about the close itself.

### 4. Revised outcomes of existing rows

| Row | ADR 0013 outcome | Outcome under this ADR |
| --- | --- | --- |
| **C14** emergency chord while `Sharing`, every Ctrl/Alt/Shift side | `drained(d, false)`, `Draining`, latched, `cleanup_failed`, `Failed(HookLatched)` | The same step still calls `failsafe()`. Pre-teardown state is still `Retired(HookLatched(Emergency))`. Report: origin `Spontaneous`, `hook_latch == Emergency`, `Clean`, both drains `Drained`, `Stopped`. Result `DrainedConfirmed`, phase `SafetyLatched`, latched, `cleanup_failed == false`, slot `Empty`, status route `None`. Journal `errors() == 0` and `releases() == downs()`. |
| **C15** worker fault (`NativeRejected` on the Down) | `drained(d, false)`, `Failed(WorkerFaulted)` | Pre-teardown state is still `Retired(WorkerFaulted(EffectRejected))`. Report: `worker_fault == EffectRejected`, `Clean`. Result `DrainedConfirmed`, `SafetyLatched`, `cleanup_failed == false`, slot `Empty`. Journal unchanged: `errors 1`, `releases 1`, `downs 0`. |
| **C16**, `Sharing` sub-case only | `DrainedUnconfirmed`, latched, `cleanup_failed` | Report: origin `ObservationLoss`, `observation_loss`, `Clean`. Result `DrainedConfirmed`, `SafetyLatched`, `cleanup_failed == false`. The `Assembled` sub-case is unchanged (`Retired(ObservationLoss)` with no bound route gives `false`). The two no-session sub-cases are unchanged. |
| **C24** spontaneous chord during a user-pause drain | `drained(d, false)`, latched, `cleanup_failed`, `Failed(HookLatched)` | `failsafe()` is still called with `Effect::None` when the pump retires `HookLatched(Emergency)`. Report: origin `Owner`, `hook_latch == Emergency`, `Clean` (nothing held), `Stopped`. Result `DrainedConfirmed`, `SafetyLatched`, `cleanup_failed == false`, journal `calls() == 0`. |

These rows keep their ADR 0013 outcomes, re-asserted under the new rule: C1–C13 (C12 rollback and
pre-open both stay `false`), C17 (drain timeout), C18 (`Incomplete`), C19, C20 (teardown gap,
poisoned), C21–C23 and C25–C30. Changes to C29: it also renders `CloseUnconfirmed` and every slot
that carries a bound route, and no rendering may contain route, epoch or instance material. C28
keeps its terminal assertion (`Paused`, `SafetyLatched`, or gated `Draining`), and that assertion
still holds.

### 5. New acceptance rows (software only)

These use the existing rig: direct sides, `FakeSink`, `FakeClock`, `park: None`. They need new
`FactoryFlaw` or side-wrapper variants, which may live only in `src/tests/`:

- **`ReusedCleanRoute`**: inside `assemble`, activate the fresh session, `begin_close(Normal)`,
  `settle` to `Ready`, then pre-open the route gate.
- **`RefuseCleanup`**: the worker wrapper returns `Err(SideError::Closed)` for
  `WorkerCommand::Cleanup`.
- **`HoldCleanupGuard`**: the worker wrapper reserves on the cleanup gate under the cleanup epoch
  before forwarding `Cleanup`, and keeps the `Reservation`.

| # | Scenario | Required outcome |
| --- | --- | --- |
| C31 | Happy path S2 | `before == None`. After the S2 call, the slot is `Sharing { route: Some(r) }` with `r == session.route_id()`. I7 and I8 hold through pause → `Closing` → `DrainedConfirmed`. `Debug`/`status()` unchanged. |
| C32 | **Failed activation** (`RefuseActivate`) | The binding is `Some(r)` and differs from `before`. Before the teardown step, `close_report(r)` is `Some`, with origin `ActivationRollback` and `Clean`. Result `DrainedUnconfirmed`, `Failed(ActivateFailed)`, **not** poisoned (the report was present, so it was neither missing nor mismatched). |
| C33 | **Stale id after a pre-open failure** (`ReusedCleanRoute`, then S2) | `before == after == Some(r0)`, so the binding is `None`. The session retires `GateRejected` (or `PreconditionHeld`; either is a pre-open failure). Result `DrainedUnconfirmed`, `Failed(GateRejected \| PreconditionHeld)`, not poisoned. **Control:** the same flawed session built directly from the factory and torn down shows `close_report(r0).software_cleanup_confirmed() == true`. That proves a naive capture after the error would have reported `true`. |
| C34 | **Unbound route without activation** (`ReusedCleanRoute`, pause after S1) | `pre == Ready`, `Stopped`, binding `None`, `route_id() == Some(r0)`. Result `DrainedUnconfirmed`, `Failed(CloseUnconfirmed)`, not poisoned. ADR 0013's rule would have reported `true`. |
| C35 | **No-route closes need no report**: C8, C9, C10, C11 (`Unstarted`, `Assembled`), C13 confirmed flaws, engine-id exhaustion | Binding `None`. Wherever a session exists, `route_id() == None` just before teardown. Every case is `DrainedConfirmed`, ends `Paused` (or `SafetyLatched` for C11) with `cleanup_failed == false`, and is not poisoned. This is the regression guard against reading ADR 0014 §6.2 literally. |
| C36 | **Mismatched report**: two sharing coordinators A and B. Pause A. Forced drift sets A's `Closing.route` to B's bound id. Drain A with raw `step`. | `close_report` returns `None` for the foreign id. Result `DrainedUnconfirmed`, A is poisoned, `Draining`, `cleanup_failed`, status `Poisoned`. Factory count unchanged afterwards. B is unaffected. |
| C37 | **Poison overrides a clean report**: while `Sharing`, the test calls `begin_close(Normal)` through `live_session()`. The next `step` breaches (session not `Active`), carrying the binding into `Closing`. Drain to completion. | Just before the teardown step, the bound report is settled, `Clean`, with both drains `Drained`. Result `DrainedUnconfirmed`, poisoned, latched, `Draining`, `cleanup_failed`. Factory never invoked again. |
| C38 | **Retirement after a settled close**: pause, step until the closing session is `Ready`, call `record_observation_loss`, then step | The report's `retirement` is `ObservationLoss` and it still holds `Clean`. Latched before the drain report. Result `DrainedConfirmed`, `SafetyLatched`, `cleanup_failed == false`. |
| C39 | **Unacknowledged cleanup** (`RefuseCleanup`, one held key, pause) | Report `Unacknowledged`. Result `DrainedUnconfirmed`, `Failed(SideClosed)`. Not latched (no fault-class retirement, no fault field in the report). |
| C40 | **Latch without confirmation**: the C15 shape with the sink rejecting the Down and every release attempt (C18 attempt count) | Report `worker_fault == EffectRejected`, `Incomplete { held: 1 }`. Latched. Result `DrainedUnconfirmed`, `Draining`, `cleanup_failed`. |
| C41 | **Cleanup-drain timeout** (`HoldCleanupGuard`, pause, advance the clock past the cleanup drain budget). Variant (a) has no chord. Variant (b) feeds the emergency chord after the pause, as in C24. | Both: report `Clean` and cleanup drain `DeadlineExpired`, `Retired(CleanupDrainTimeout)`, `DrainedUnconfirmed`, `cleanup_failed`. (a) is not latched. (b) has `hook_latch == Emergency` in the report and **is latched by step 5**, even though the retire reason is a timeout. Dropping the guard later changes nothing. |

Every row asserts I1–I8 after each public call, except where a row names a raw forced-drift call.
No row installs a hook, calls Win32, enables `native-injection` or `test-support`, spawns a
thread, sleeps, or touches `kvm-agent`.

### 6. Exact implementation scope (GLM)

Allowed:

- `crates/kvm-keyboard-coordinator/src/lib.rs`: the `route` fields, §2 capture, §3 retention and
  `teardown_and_report`, `FailedOutcome::CloseUnconfirmed`, the report-sourced latch, and doc
  updates on `Progress::DrainedConfirmed`/`DrainedUnconfirmed` and the crate docs. Those docs
  must say "the bound route's ADR 0014 report confirmed software cleanup against fakes, or no
  route was opened and teardown was confirmed". They must never say delivery, insertion, physical
  key state, readiness or authority.
- `crates/kvm-keyboard-coordinator/src/status.rs`: `FailureCategory::CloseUnconfirmed` and its
  `From` arm, nothing else.
- `crates/kvm-keyboard-coordinator/src/tests/` (`#[cfg(test)]` only): the three rig variants, the
  I7/I8 checks, the C14/C15/C16/C24 revisions, C29 extensions, and C31–C41. New rows may go in
  one new module, `src/tests/evidence.rs`, declared from `tests/mod.rs`.

Forbidden: `kvm-keyboard-route` (including `session.rs` and the close-report tests),
`kvm-agent-model`, `kvm-agent*`, every other crate, any `Cargo.toml`, `Cargo.lock`, `scripts/`,
docs, ADRs, the ADR index and progress files. Also forbidden: new dependencies or features, a
public `RouteId` accessor or report passthrough on the coordinator, any public completion or
event-feed method, any use of `worker_held()`, signal counters or late acknowledgements as
cleanup evidence, any path that clears a latch, leaves `SafetyLatched`, or leaves failed-cleanup
`Draining`, and any change to the model's or route crate's behaviour.

Validation, on Windows and on Linux (WSL):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-keyboard-coordinator`
- strict `cargo clippy --locked --offline -p kvm-keyboard-coordinator --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-keyboard-route -p kvm-agent-model -p kvm-agent`, unchanged
- the ADR 0013 C30 tree checks
- `scripts/check-rebuild.*`, including Apple cross-clippy
- `git diff --stat`, which must list only the allowed paths, with no `Cargo.lock` diff

Independent Opus review is required before acceptance.

## Consequences

- A latched close with confirmed clean software cleanup now reports truthfully. It ends
  `SafetyLatched` instead of `Draining` with `cleanup_failed`. That resolves the ADR 0013
  "emergency misreport" consequence and ADR 0014 B2. The latch stays visible, and no state admits
  input.
- A stale id, a foreign id, an unbound route and a missing report all fail closed. Cancellations
  and factory failures that never opened a route keep their confirmed result without a report.
- The report adds latch sources (C41b) and never removes one.
- Cost: one `Option<RouteId>` per `Sharing`/`Closing` slot, one `close_report` read per
  teardown, one status category and eleven test rows. Nothing touches the input path.

### Design tradeoffs

| Choice | Chosen | Rejected alternative and why |
| --- | --- | --- |
| Where the binding comes from | Compare `route_id()` before and after `activate` | Capturing after the call alone selects a stale clean report (C33). Assuming fresh sessions have `None` trusts the factory. |
| No-route closes | Keep `true` for `Ready`, `Stopped` and `route_id() == None` | ADR 0014 §6.2 read literally regresses C9, C10, C11 and contention to `false` for no safety gain. |
| Missing or mismatched bound report | `false` plus poison | `false` alone would let a coordinator whose binding or route crate is inconsistent keep invoking the factory. |
| Unbound route on a `Ready` session (C34) | `false`, not poisoned | Poisoning would be defensible, since it is a factory contract violation, but the factory is sealed and test-only. Revisit with K5. |
| Report-sourced latch | Add `hook_latch`, `worker_fault` and `observation_loss` as latch triggers | Relying only on `fault_class_retire` misses a latch masked by a timeout retirement (C41b). |
| Status after a confirmed latched close | Slot `Empty`, status `None`, `latched` true | Keeping a `Failed` category would contradict I3 (`SafetyLatched ⇒ Empty`). The latch cause is no longer shown by category (follow-up F3). |

### Blockers and residual risks

- **B1:** None blocks this software change. It edits only the coordinator crate.
- **B2:** There is still no recovery. `SafetyLatched` and failed-cleanup `Draining` are both
  terminal for the `Lifecycle` instance (ADR 0013 B2).
- **B3:** A latch that appears after the last signal sample on a deadline or forced path is not
  seen by step 5 (A6). Those closes report `false`, but the lifecycle may then stay unlatched in
  `Draining`. It is still gated.
- **B4:** `GateContended` (no-route `true`) and the `Ok`-with-unchanged-id breach (§2) have no
  deterministic test. The first needs a gate CAS race, and the second is unreachable with the
  accepted route crate. Code review covers both.
- **B5:** `Unacknowledged` after a late clean threaded completion stays `false` (ADR 0014 B5).
  Threaded factories remain out of scope (K5).
- **B6:** Confirmation means sink acceptance against `FakeSink`. Nothing here establishes native
  insertion, delivery, physical key state, input authority, readiness or peer health. Native
  0011b remains blocked.

### Coordinator follow-ups

- [ ] Review this ADR. If it is accepted, add it to the [ADR index](README.md), mark ADR 0013 §4,
  C14/C15/C16/C24 and ADR 0014 §6.2 as amended, and record it in progress. This design task
  edits none of those files.
- [ ] Delegate §6 to GLM. Run the full host and WSL validation and an independent Opus review.
- [ ] **F1:** Decide whether S1 should reject a factory session whose `route_id()` is already
  `Some`, turning C34 into a breach.
- [ ] **F2:** Decide whether a pre-open observation-loss retirement with `route_id() == None` and
  `Stopped` (C16 `Assembled`) should confirm under the no-route arm. Today it stays `false`.
- [ ] **F3:** Decide whether status should carry the latch cause after a confirmed latched close,
  as a category only, without an authority or destination field.
- [ ] **F4:** Make the K5 threaded-factory rules state how `TeardownFact` and `Unacknowledged`
  interact with joins that complete late.
