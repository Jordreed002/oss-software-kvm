# ADR 0013: Software-only coordination of agent lifecycle and keyboard session

- **Status:** Accepted software-simulation slice after independent Opus review
  and coordinator corrections,
  2026-11-17. This is a design for a software-only, fake-driven
  coordinator slice. It authorizes no native hook, injection, binary, startup path,
  agent wiring, local-API command, trust/enrollment or storage work. `kvm-agent`
  keeps its read-only behavior and its rejection of every mutation.
- **Date:** 2026-11-17

## Context

Two accepted owners now exist, but nothing connects them:

| Component | Accepted at | What it owns | Relevant surface (actual source) |
| --- | --- | --- | --- |
| `kvm-agent-model::Lifecycle` | `b660e2e`, plus coordinator additions | User-intent lifecycle: `Paused → Preparing → Sharing → Draining → Paused/SafetyLatched` | `new(u128)`, `resume(Readiness) → Effect::Prepare(Ticket)`, `prepared(Ticket, bool, Readiness)`, `pause()`, `failsafe()`, `drained(DrainTicket, bool)`, `retry_cleanup()`, `phase`, `is_latched`, `cleanup_failed`, `waiting_for_preparation`, `permits_admission` |
| `kvm-keyboard-route::KeyboardSession<H, W, C>` | `e91f943` (ADR 0011a, ADR 0012 §3–5) | One keyboard route: gates, H/W cores, drain, cleanup, retirement, teardown | `assemble`, `activate`, `begin_close(CloseCause)`, `pump`, `settle`, `record_observation_loss`, `teardown`, `state`, `observation_loss_recorded`, `worker_held`, `hook_side`/`worker_side`, `route_gate`/`cleanup_gate`, `into_parts` |

`kvm-agent` holds a `Lifecycle` that never leaves `Paused`. Its snapshot reports
`InputDestination::Unknown`, every readiness prerequisite `Unconfirmed`, and
`pause`/`resume`/`failsafe`/`quit` as `Unsupported`. Every mutation is rejected.
This ADR keeps all of that.

Reading the two APIs side by side shows these mismatches. A coordinator has to
resolve each one, because neither accepted crate is edited in this slice:

| # | Mismatch | Evidence | Resolution (§ in Decision) |
| --- | --- | --- | --- |
| M1 | The lifecycle has one `Prepare` effect. The session has two acquisition steps, `assemble` (`Unprepared → Ready`) and `activate` (`Ready → Active`), and they open the route at different times. | `session.rs` `assemble`, `activate` | §3 staged preparation, with activation and the lifecycle report in one owner step |
| M2 | `Ticket` and `DrainTicket` fields are private. They expose only `Eq`/`Copy`/`Debug`, and they don't map to gate `Epoch`s or to the engine `InstanceId`. | `kvm-agent-model` `lib.rs` | §2 slot binding by equality, with no numeric mapping |
| M3 | The lifecycle instance is `u128`. The engine `InstanceId` is a nonzero `u64` that must be unique among live engines, and ADR 0004 and 0011 D8 forbid truncation. | `Lifecycle::new`, `kvm-input-engine` `identity.rs`, `prepare_threaded` docs | §2 a crate-wide checked counter |
| M4 | The session can leave `Active` by itself: `pump` begins a fault close on an H latch (for example the emergency chord) or a W fault. The lifecycle stays `Sharing` until it is told. | `pump` M2 branch | §5 spontaneous-close rule: the lifecycle fails safe in the same step |
| M5 | `teardown()` from `Retired(reason)` returns `Stopped` and drops the reason. | `teardown` match arm `Ready \| Retired(_) => {}` with `forced = None` | §4 the reason is read before teardown |
| M6 | The session has no per-close cleanup report. `retire_reason.get_or_insert(CleanupIncomplete)` is masked by an earlier latch reason. `worker_held()` is not refreshed when the cleanup acknowledgement fails (the M1 branch in `pump`), so `0` there proves nothing. | `pump` Draining branch | §4 conservative success rule, with follow-up K1 |
| M7 | `Lifecycle::drained(_, false)` leaves `Draining` with `cleanup_failed`. Only a later *successful* drain leaves it. A retired session never reopens, and its held set can't be re-cleaned. | `drained`, `retry_cleanup`; ADR 0011 §5, ADR 0012 §4 | §4 retries on a retired slot answer `false`. The lifecycle stays gated. This is reported as residual risk B2. |
| M8 | Direct sides don't move event-channel messages by themselves. A `Published` left in the channel holds a route `Reservation`, so `is_drained` can't become true until `DirectWorkerSide::pump_events` runs. | `DirectWorkerSide`; ADR 0011 §4 step 6 | §6 a factory `service` step before every pump |
| M9 | `teardown` and `rollback_activation` call `settle`, which sleeps `config.park` between pumps. | `settle` | §6 simulation config uses `park: None`. The coordinator calls `teardown` only from `Ready`, `Retired` or `Unprepared`. |
| M10 | The model's `Readiness` has four facts (configuration, permissions, authenticated peer, topology). The API's has six (adding enrollment, inventory and input authority). Neither the model nor the session can confirm input authority. | `kvm-agent-model`, `kvm-agent` `snapshot` | §7 the coordinator never fabricates readiness and has no authority or destination output |
| M11 | `Ticket`'s derived `Debug` prints the instance and generation. `Lifecycle`'s derived `Debug` prints the instance. | `#[derive(Debug)]` | §8 redacted coordinator `Debug`. Follow-up K3. |
| M12 | ADR 0011 D3 refuses reactivation after observation loss *within one session*. A fresh session for each ticket would bypass that refusal unless the coordinator carries it. | `record_observation_loss`, `activate` | §5 observation loss latches the lifecycle failsafe |

## Decision

Accepted [ADR0015](0015-coordinator-close-evidence.md) supersedes section 4's
conservative success rule and C14/C15/C16/C24 outcomes below. Bound close evidence
now confirms cleanup independently of the lifecycle latch. The earlier text
remains the original contract for comparison; ADR0015 governs current behavior.

Add a new library crate, `crates/kvm-keyboard-coordinator`. It holds one
`Lifecycle` and at most one `KeyboardSession`, turns lifecycle effects into session
operations, and turns *observed* session states into lifecycle completions. It
is a single-owner, synchronous state machine driven only by explicit calls. It
spawns no thread of its own, performs no I/O and installs nothing. Its only
session constructor in this slice is a **test-only** simulated factory, built on
direct sides, `StdPublisher`, `FakeSink` and `FakeClock`.

### 1. Placement and dependencies

| Option | Verdict |
| --- | --- |
| Inside `kvm-agent` | Rejected. It would link route cores into the only crate that has a binary and a local API. That is runtime integration, and the read-only lane has no review for it. |
| Inside `kvm-agent-model` | Rejected. The model is accepted as pure, allocation-free and dependency-free. Sessions bring threads, std channels and `Arc`. |
| Inside `kvm-keyboard-route` | Rejected. The route owner was accepted with an exact dependency list, and it shouldn't know user-intent semantics. ADR 0011 forbids editing accepted crates without an amendment. |
| **New crate `kvm-keyboard-coordinator`** | **Chosen.** Ownership boundary: one owner of the pairing between a lifecycle ticket and a route session. |

Normal dependencies are exactly `kvm-agent-model` and `kvm-keyboard-route`, the
latter with **default features** and never `test-support`. Every other type it
needs (`Gate`, `Epoch`, `InputEngine`, `InstanceId`, `PeerId`, `MaxEventAge`,
`HookCore`, `WorkerCore`, `StdPublisher`, `FakeSink`, `FakeClock`, `RawKeyboard`)
is already re-exported by `kvm-keyboard-route`. The crate adds no dev-dependencies,
no external crates, no features, and no binary, example, bench or build script. It
uses `#![forbid(unsafe_code)]` and workspace lints. The lockfile gains one package
node with two path edges, verified by diff (rebuild-lane rule).
`cargo tree -p kvm-keyboard-coordinator -e normal` must show no `windows*` crate.
**No crate depends on it**, `kvm-agent` included.

### 2. Ownership and identity

| Thing | Sole owner | Identity | Binding rule |
| --- | --- | --- | --- |
| User intent and phase | `Lifecycle` (inside the coordinator) | `Ticket` (instance `u128`, generation) | Only lifecycle calls change the phase. The coordinator never infers a phase. |
| Cleanup attempt | `Lifecycle` | `DrainTicket` (ticket, attempt) | Exactly one pending attempt, issued by the model |
| Route session | Coordinator slot | The `Ticket` it was created for, stored by value | One session per ticket, created after `Prepare(t)` and never reused for another ticket. A new ticket always gets fresh gates, cores and engine. |
| Route and cleanup gate epochs | `KeyboardSession` | `Epoch` (gate-private generation) | Never read, compared or exposed by the coordinator. No numeric ticket↔epoch mapping exists. |
| Engine identity | Coordinator | `InstanceId` from a crate-wide checked `u64` counter that starts at 1. `PeerId` is the loopback constant (ADR 0011 D8). | Never derived from the lifecycle instance. Exhaustion refuses preparation (§3) and never wraps. |
| H/W cores, ledgers, gates | `KeyboardSession` and its sides (ADR 0011 §1) | — | The coordinator calls only the session's public owner API. It never sends core commands or touches ledgers. |

The coordinator holds one slot:

```rust
enum Slot<S> {
    Empty,
    Preparing { ticket: Ticket, stage: Stage<S>, cancelled: bool },
    Sharing   { ticket: Ticket, session: S },
    Closing   { ticket: Ticket, drain: DrainTicket, session: Option<S>, absent_teardown_confirmed: bool },
    Failed    { ticket: Ticket, outcome: FailedOutcome },   // kept after drained(false)
}
enum Stage<S> { Unstarted, Assembled(S) }                     // Active never appears here (§3)
enum FailedOutcome { Retired(RetireReason), Teardown(TeardownGap), PrepareUnconfirmed }
```

Invariants are checked after every public call in every test (I1–I6):

- **I1** `lifecycle.permits_admission()` ⇒ slot is `Sharing` and the session is `Active`.
- **I2** session `Active` ⇒ lifecycle `Sharing` with the slot's ticket. Lifecycle
  `Preparing` and an open route never coexist at a public-call boundary.
- **I3** lifecycle `Paused` or `SafetyLatched` ⇒ slot `Empty` (every session torn down and dropped).
  Forced invariant drift may preserve one fault-closed session outside the slot
  while poisoned and latched, solely for stepwise drain and teardown. This is
  the exception required by the breach contract in section 4.
- **I4** At most one session exists. The factory is invoked only from `step()` while
  the slot is `Preparing { stage: Unstarted, cancelled: false }`.
- **I5** Slot `Closing.drain` equals the lifecycle's pending attempt.
- **I6** A poisoned coordinator (§4) never invokes the factory again.

### 3. Preparation and cancellation fencing

`resume(readiness)` calls `Lifecycle::resume`. On `Prepare(t)` it creates
`Preparing { t, Unstarted, false }` and **acquires nothing**. Rejections
(`NotReady`, `Busy`, `SafetyLatched`, `TicketExhausted`) leave both the lifecycle
and the slot unchanged. Acquisition happens only in `step(readiness)`, one stage
per call, so a test can interleave `pause`/`failsafe` at every boundary:

| Step | Precondition | Action | Report |
| --- | --- | --- | --- |
| S1 assemble | `Unstarted`, not cancelled | Allocate the engine `InstanceId`, then `factory.assemble(...)` → `Ready` | None yet. On failure, `prepared(t, false, r)`. |
| S2 activate + report | `Assembled`, not cancelled, `readiness.is_ready()` | `session.activate()`, then **in the same call** `prepared(t, true, r)` | `Ok(None)` → `Sharing`. `Ok(Drain(d))` → close at once (§4). |
| S2′ not ready | `Assembled`, not ready | No `activate` | `prepared(t, false, r)` → `Drain(d)` |

Putting S2 in one call resolves M1. The route opens and the lifecycle reaches
`Sharing` in a single owner step. No public call can observe an open route
under `Preparing`, and none can feed an event between them.

`activate()` outcomes: `Ok` proceeds. `GateContended` leaves the session `Ready`
and is reported as `prepared(t, false)`. `ActivationFailed` or `NotReady` retires
the session and is reported as `prepared(t, false)`. The resulting drain then
finds `Retired` (§4).

`pause()` or `failsafe()` while `Preparing` returns `CancelPrepare(t)`. The
coordinator sets `cancelled = true`, which is the fence: S1 and S2 never run for a
cancelled slot. The next `step` reports `prepared(t, false, r)`. That report is
truthful because no further acquisition can occur: the factory is synchronous and
not running, and activation is unreachable. The model then issues the final
`Drain(d)` regardless of `successful`, and the slot becomes
`Closing { d, session: stage's session or None }`. The coordinator never calls
`drained` while `waiting_for_preparation()` is true. The model would reject it with
`PreparationOutstanding`, and C22 asserts that rejection.

A factory failure carries `teardown_confirmed: bool`. A direct-side factory
confirms it, because it has no threads and its gates drop with it. Any future
threaded factory must report `false`. `KeyboardSession::assemble`'s internal
`stop_sides` ignores join results, so a threaded failure leaves teardown
unconfirmed. The following drain answers `teardown_confirmed`, preserved in
`Closing.absent_teardown_confirmed`. Cancellation before any acquisition sets
that field true; missing session state alone must never imply confirmed teardown.

### 4. Drain, outcomes, retired sessions and stale completions

A drain is executed against the slot's session, if one exists:

1. If the session is `Active`, call `begin_close(Normal)` in the same call that
   obtained `Drain(d)`. The route gate is revoked before the public call returns.
   `NotActive` is fine when the session is already `Draining`, `Cleaning` or
   `Retired` (spontaneous close, §5).
2. Each `step`: `factory.service(&mut session)`, then one `session.pump()`.
3. When the state is `Ready` or `Retired(reason)`, **record it first** (M5), then
   `teardown()`.
4. Report `drained(d, success)`, where success is the conjunction below. Then drop
   the session.

**Success rule (conservative, M6):** `success` holds only if the pre-teardown state
was `Ready` and `teardown()` returned `Stopped`. `Ready` after a close is reachable
only through a `Clean` cleanup, an unfaulted route close, a drained route gate, a
drained cleanup gate and no H or W latch. A `Closing` with no session (cancelled
before S1, or a confirmed factory failure) is also success, because nothing was
acquired. Every `Retired(_)`, every `TeardownIncomplete(_)` and every unconfirmed
factory teardown reports `false`. Success here means **software teardown confirmed
against fakes**: every release was accepted by `FakeSink`. It is not native
insertion, delivery or physical key state.

| Lifecycle request / session observation | Session action | Lifecycle report | Resulting phase |
| --- | --- | --- | --- |
| `pause()` while `Sharing` | `begin_close(Normal)`, pump, `Ready`, teardown `Stopped` | `drained(d, true)` | `Paused` |
| `pause()` while `Sharing`, cleanup `Incomplete` | close, then `Retired(CleanupIncomplete)`, teardown | `drained(d, false)` | `Draining`, `cleanup_failed` |
| `pause()` while `Sharing`, route not drained by deadline | `Retired(DrainTimeout)`, **no cleanup**, teardown | `drained(d, false)` | `Draining`, `cleanup_failed` |
| `failsafe()` while `Sharing` | Lifecycle latches first. `begin_close(Normal)`, because the latch lives in the lifecycle and the session is never reused. A Normal close revokes admission identically and allows a clean `Ready`. | `drained(d, true)` if `Ready`/`Stopped` | `SafetyLatched` |
| `pause()`/`failsafe()` while `Preparing` | §3 fence, then teardown of an `Assembled` session from `Ready` | `prepared(t, false)`, then `drained(d, …)` | `Paused` / `SafetyLatched` |
| `pause()`/`failsafe()` while `Draining` | None | None (model returns `Effect::None`) | Unchanged. `failsafe` still latches. |
| `failsafe()` while `Paused` | None | None | `SafetyLatched` |
| Teardown returns `TeardownIncomplete(gap)` | Coordinator becomes **poisoned** (ADR 0011 D14: never reinstall in that process) | `drained(d, false)` | `Draining`, `cleanup_failed` |

**Retired sessions.** After `drained(d, false)` the slot becomes `Failed` and keeps
only the category outcome. A retired session is never reopened, re-activated or
reused, and its route gate is never reopened. `retry_cleanup()` obtains `Drain(d2)`
from the model. With a `Failed` slot the coordinator answers `drained(d2, false)` at
once. It does not invoke the factory: a new session has an empty held set and
can't release what the old destination holds (ADR 0012 §4). The lifecycle
therefore stays gated for the life of this `Lifecycle` instance. Recovery is a new
owner instance, which starts paused (B2).

**Stale completions.** Completions are produced only by the coordinator's private
`complete(Completion)` path, from observed session state. There is **no public
completion or confirmation entry point**, so no caller can report `drained(d, true)`
for a session that is still open. Before forwarding, `complete` checks the
completion's ticket and attempt against the slot. The lifecycle then checks them
again. A rejected completion (`StaleCompletion`, `PreparationOutstanding`) changes
neither the lifecycle (compared with `Clone`/`Eq`) nor the slot, session, gates or
factory counters. Tests reach `complete` from inside the crate. Because ticket
fields are private, the test sources are old generations, old attempts, tickets
from a second `Lifecycle::new(other)` and duplicates. Arbitrary forging is
impossible from outside `kvm-agent-model`, and the model's own tests already cover
forged attempts.

Any (lifecycle effect × slot) pair not listed above is an invariant breach. The
coordinator poisons itself and does not panic. If a session exists, it revokes
admission through `begin_close(Fault)`, preserves the session while drain and
cleanup advance through subsequent steps, and tears down only from `Ready`,
`Retired` or `Unprepared`. It reports `drained(_, false)` where a pending attempt
exists. Poisoning never bypasses a held reservation or invokes the factory again.
Exhaustive matching makes the unlisted set explicit.

### 5. Spontaneous session faults, emergency chord and observation loss

**Spontaneous close (M4).** If `step` pumps a `Sharing` session that has left
`Active`, the coordinator calls `lifecycle.failsafe()` in the same call. Causes
include an H latch (emergency chord, `PublishFull`, `PublishDisconnected`,
`Reentered`) and a W fault (engine age, sink rejection, `HeldFull`). The resulting
`Drain(d)` is bound to the close already under way. ADR 0004 requires the owner
to run its independent failsafe on these faults, and the plan says safety faults
need deliberate recovery, not an ordinary Resume. If the session was already
`Closing` under a user pause and it retires with `HookLatched(_)`,
`WorkerFaulted(_)` or `ObservationLoss`, the coordinator still calls `failsafe()`
(effect `None`) so that the latch is visible. Retirements with a cleanup or
timeout cause only report `false`.

**Observation loss (M12).** `record_observation_loss()` with a live session calls
`session.record_observation_loss()` (which retires `Ready`, or fault-closes
`Active`) and then `lifecycle.failsafe()`. With no session it also calls failsafe,
fencing an unstarted preparation or latching a paused owner. In the per-ticket
design no hook ledger outlives its session. ADR 0011 D3, the native rebaseline
policy, is still open.
Until it is decided, the latch is the fail-closed carrier of D3's refusal across
tickets.

### 6. Factory and stepping contract

```rust
pub trait SessionFactory: private::Sealed {
    type Hook: HookSide;
    type Worker: WorkerSide;
    type Clock: Clock;
    /// Builds and assembles one session around a fresh engine. Synchronous.
    fn assemble(&mut self, engine: InstanceId)
        -> Result<KeyboardSession<Self::Hook, Self::Worker, Self::Clock>, FactoryFailure>;
    /// Bounded servicing before each pump (direct sides: pump_events(≤ EVENT_CHANNEL_CAPACITY)).
    fn service(&mut self, session: &mut KeyboardSession<Self::Hook, Self::Worker, Self::Clock>);
}
pub struct FactoryFailure { pub cause: FactoryCause, pub teardown_confirmed: bool }  // categories only
```

The factory trait is sealed with a crate-private supertrait. No downstream
crate can implement it. There is no non-test factory or public factory
constructor in this slice, so no production caller can instantiate a session
coordinator or supply a real sink while retaining the simulation evidence label.
A future runtime factory needs an explicit amendment and different evidence.

Public coordinator surface: `new(instance: u128, factory: F)`,
`resume(Readiness)`, `step(Readiness)`, `pause()`, `failsafe()`, `retry_cleanup()`,
`record_observation_loss()`, `status()`. There is **no event-feed method and no
completion method**. Tests feed simulated keyboard events through a `#[cfg(test)]`
accessor to the live session's `DirectHookSide::on_keyboard`. `step` performs at
most one stage, one service-and-pump, or one teardown-and-report. It never loops
unboundedly and never sleeps, because simulation uses `SessionConfig { park: None, .. }`
and `teardown` is called only from `Ready`, `Retired` or `Unprepared` (M9).

The only factory in this slice is `SimulatedFactory`, under `#[cfg(test)]`. It
builds fresh route and cleanup `Gate`s, a `HookCore` over `StdPublisher` on a
`sync_channel(EVENT_CHANNEL_CAPACITY)`, and a `WorkerCore` over
`InputEngine::new(engine, PeerId(1), max_age)` and a scripted `FakeSink`. It
assembles direct sides with one shared `FakeClock`. Test variants wrap sides to
script `Activate` failure, warmup failure, miswired gates and join timeouts, in
the same way as `sim.rs`.

Owner-thread placement, `ThreadedHookSide`/`ThreadedWorkerSide` (whose `send` can
block up to `ack_timeout`) and async-runtime integration are explicitly outside
this slice (K5).

### 7. Simulation is not readiness, authority or a command

- **Readiness** is an input owned by whoever verifies each fact (ADR 0004 and the
  lifecycle doc). The coordinator never constructs `Prerequisite::Confirmed`.
  Tests use one named `TEST_READINESS_FIXTURE` constant, labelled as a fixture.
  No production source of confirmed readiness exists today, so no production
  `resume` can succeed.
- **Status** is `CoordinatorStatus { phase, latched, cleanup_failed,
  waiting_for_preparation, route: SimulatedRoute, evidence: Evidence::SoftwareSimulation }`.
  `SimulatedRoute` is `None | Preparing | Open | Closing | Failed(category) | Poisoned`.
  It has **no** input destination, peer, authority, "controlling" or "connected"
  field, and it doesn't convert to any `kvm-agent-api` type. `Sharing` here means
  "a software route was assembled and activated against fakes". It does not mean
  that input authority, capture, suppression or delivery exists.
- **Agent** stays unchanged. `kvm-agent` does not depend on this crate. Its
  snapshot keeps `InputDestination::Unknown`, `Unconfirmed` readiness (including
  `input_authority`) and `Unsupported` mutating capabilities. `Pause`, `Resume`,
  `Failsafe` and `Quit` keep returning `Rejected(Unsupported | InstanceMismatch |
  RevisionMismatch)`.

### 8. Redaction

`Coordinator`, `Slot`, `CoordinatorStatus`, errors and progress values have
hand-written `Debug` that prints categories and counts only. `Lifecycle`'s and
`Ticket`'s derived `Debug` is never delegated to (M11). No ticket instance,
generation, attempt, gate epoch, engine id, scan, usage or event content appears
in `Debug`, `status()` or errors.

### 9. Acceptance matrix (software only)

Every test asserts I1–I6 after each public call. No test installs a hook, calls
Win32, enables `native-injection` or `test-support`, spawns a coordinator thread
or touches `kvm-agent`.

| # | Scenario | Required outcome |
| --- | --- | --- |
| C1 | New coordinator | `Paused`, slot `Empty`, factory count 0, evidence `SoftwareSimulation` |
| C2 | `resume` with `NotReady`, `Busy` and `SafetyLatched` (`TicketExhausted` can't be reached from outside `kvm-agent-model`, because `next_generation` is private, so the model's own exhaustion test covers it) | `Err`. Lifecycle `==` before. Slot unchanged. Factory 0. |
| C3 | `resume` OK | `Preparing`, slot `Unstarted`, factory 0 until `step` |
| C4 | Happy path: `step` (S1), `step` (S2) | Factory 1. Session `Active` and lifecycle `Sharing` appear in the same call, and `permits_admission` holds |
| C5 | Simulated down/up of one key while `Sharing`, serviced | Verdict `Suppress`. `FakeSink` shows 1 down and 1 up. Status still `SoftwareSimulation` with no destination field. |
| C6 | `pause` while `Sharing`, no held keys | `Drain(d)` and session `Draining` in one call. A route `reserve` on the old epoch is rejected. Steps reach `Ready`, then `Stopped`, then `drained(d, true)`, then `Paused`. Slot `Empty`. |
| C7 | `pause` with one key held remotely | Cleanup submits exactly one `Release` (Up only) and zero `submit`. `drained(d, true)`. |
| C8 | `pause` before S1 | `CancelPrepare`. Next step: `prepared(t, false)`, then `Drain`, then `drained(d, true)`. Factory count stays 0. |
| C9 | `pause` after S1, before S2 | `activate` never called (route gate snapshot never opened). Teardown `Stopped`. `drained(d, true)`. |
| C10 | Readiness lost at S2 | No `activate`. `prepared(t, false)`, then a drain, then `Paused` |
| C11 | `failsafe` at Unstarted, Assembled and Sharing | `is_latched` is true before any step. Ends `SafetyLatched` with `cleanup_failed == false`. Later `resume` is `Err(SafetyLatched)` with factory unchanged. |
| C12 | `activate` returns `NotReady` (gate pre-opened, `GateRejected`) and `ActivationFailed` (wrapped worker side refuses) | `prepared(t, false)`. A pre-opened gate returns `NotReady` and retires `GateRejected`; drain reports `false`. `GateContended` requires an actual CAS race, so it is not claimed covered by pre-opening a gate. Failed reaches `Retired(ActivateFailed)`, then `false`. |
| C13 | Factory failure with `teardown_confirmed` true and false | `prepared(t, false)`, then `drained(d, true)` or `drained(d, false)` respectively |
| C14 | Emergency chord (each Ctrl/Alt/Shift side) while `Sharing`, then `step` | The same step calls `lifecycle.failsafe()`. Session `Retired(HookLatched(Emergency))`. `drained(d, false)`. Phase `Draining`, latched, `cleanup_failed`. Status `Failed(HookLatched)`. |
| C15 | Worker fault (`FakeSink` scripted `NativeRejected` on Down) | Same shape as C14 with `WorkerFaulted(EffectRejected)`. The held entry is released in cleanup. |
| C16 | Observation loss in `Sharing`, in `Preparing/Assembled` and with no session | Fault close or retire plus failsafe, failsafe after the prepare fence, or failsafe with no acquisition |
| C17 | Drain timeout: the test holds a route reservation, and `FakeClock` passes the budget | `Retired(DrainTimeout)`. `FakeSink` release count 0. `drained(d, false)`. Dropping the reservation later changes nothing. |
| C18 | Cleanup `Incomplete` (release fails 3 times) | `Retired(CleanupIncomplete)`, then `false`, with later heads untouched |
| C19 | `retry_cleanup` on a `Failed` slot, repeated 3 times | Each attempt gets a fresh `DrainTicket` and an immediate `drained(dN, false)`. Factory unchanged. Never `Paused` or `Ready`. |
| C20 | `TeardownIncomplete` (wrapped side join `Timeout`) | `drained(d, false)`. Poisoned. Factory never invoked again, including after a retry. |
| C21 | Stale completions: an old cycle's `prepared` ticket, an old `DrainTicket`, a superseded attempt, tickets from `Lifecycle::new(other)`, a duplicate of the last completion | Lifecycle rejects. Lifecycle, slot, gate snapshots and factory counters are all unchanged. |
| C22 | `drained` completion while `waiting_for_preparation` | `PreparationOutstanding`, everything unchanged |
| C23 | `pause`×2, `failsafe` after `pause`, `pause` after `failsafe` | One drain effect. `begin_close` effective once. Latch visible. |
| C24 | Spontaneous fault while a user-pause drain is in progress | `failsafe` called with effect `None`. Latched. Outcome `false`. |
| C25 | Engine identity: lifecycle instances `0`, `u64::MAX as u128`, `u128::MAX` | Every session gets a distinct nonzero `u64` from the counter, unrelated to the instance. An isolated test counter at `u64::MAX` refuses S1 with no factory call and drains `true`. Two simultaneously live coordinators receive distinct engine IDs from the crate-wide allocator. |
| C26 | Two consecutive cycles | Fresh gates (`!Arc::ptr_eq` against retained clones). The old route gate is not open. The old session is dropped before the second S1. |
| C27 | Unlisted (effect × slot) pair forced by an in-crate test constructor | Poisoned without panic. The session is fault-closed and torn down. |
| C28 | Deterministic sequence test: 1,000 seeds × 64 operations drawn from {resume, step, pause, failsafe, retry, observation loss, simulated key down/up}, using an in-crate xorshift (no `rand`) | I1–I6 always hold. No panic. After a final pause plus up to 64 steps, the phase is `Paused`, `SafetyLatched` or a gated `Draining` (with `cleanup_failed` or poisoned), never `Sharing` |
| C29 | `Debug` and `status()` of every public type in every state | No ticket fields, epoch, engine id, scan, usage or event content |
| C30 | Static | `cargo tree -p kvm-keyboard-coordinator -e normal` shows no `windows*` crate. `cargo tree -p kvm-agent -e normal` lists neither `kvm-keyboard-coordinator` nor `kvm-keyboard-route`. No bin, example, bench or build script. `forbid(unsafe_code)`. Existing `kvm-agent` tests pass unmodified (mutation rejection, `Unknown` destination, `Unsupported` capabilities). |

### 10. Exact implementation scope (GLM)

Allowed:

- `crates/kvm-keyboard-coordinator/Cargo.toml`: the two path dependencies, workspace
  package fields and lints, no features.
- `crates/kvm-keyboard-coordinator/src/lib.rs` (crate docs restating §7, the public
  API and the slot machine), with an optional `src/status.rs`.
- `crates/kvm-keyboard-coordinator/src/tests/` (`#[cfg(test)]`): `SimulatedFactory`,
  side wrappers, the invariant checker and C1–C29.
- `Cargo.lock`: one new package node only, confirmed by diff.

Forbidden: edits to any other crate (accepted crates and `kvm-agent` included),
`scripts/`, docs, ADRs, the ADR index and progress files (all coordinator-owned).
Also forbidden: new external dependencies, features or `test-support`, native
code, `windows*`, threads spawned by coordinator code, `sleep`, a binary, example,
bench or build script, any public event-feed or completion method, any
`kvm-agent-api` conversion, and any change that lets `kvm-agent` mutate.

Validation: `cargo fmt --all -- --check`, then
`cargo test --locked --offline -p kvm-keyboard-coordinator`, then strict
`cargo clippy --locked --offline -p kvm-keyboard-coordinator --all-targets -- -D warnings`
on Windows and Linux, then the C30 tree checks and the unchanged `kvm-agent` tests.
The coordinator adds the package to `scripts/check-rebuild.*` (including Apple
cross-clippy) after delivery. Independent Opus review is required before
acceptance.

## Consequences

- Both accepted owners get exercised together in software, with an explicit
  binding between ticket and session, a preparation fence that is testable at
  every stage boundary, and no public path that can confirm a completion it did
  not observe.
- The conservative success rule makes every session retirement leave the lifecycle
  gated (`Draining` plus `cleanup_failed`) for the life of that `Lifecycle`. This
  covers the emergency chord and any worker fault, even when cleanup was in fact
  clean. It fails closed, and it misreports a clean emergency cleanup as
  unconfirmed until K1 lands.
- One session per ticket adds construction and warmup cost on every resume. That
  cost is on the control plane, not the input path, and warm reuse needs evidence
  before anyone adopts it (K4).
- Nothing here establishes native hook behavior, injection, delivery, physical key
  state, input authority, peer health or readiness. Native 0011b remains blocked.

### Blockers and residual risks

- **B1:** None blocks this software slice. Every mismatch M1–M12 is resolved without
  changing an accepted crate.
- **B2:** The lifecycle has no transition out of failed-cleanup `Draining` and no way
  to clear a latch. After any software retirement, recovery means a new
  `Lifecycle` instance (agent restart). Whether a reviewed "acknowledge unconfirmed
  cleanup" recovery exists is a product and safety decision. Destination-held
  input remains with the ADR 0011 D12 watchdog.
- **B3:** Wiring into `kvm-agent`, local-API Pause/Resume/Failsafe support, a
  readiness source and authority reporting are all blocked on separate reviewed
  ADRs. Trust, enrollment, inventory and peer transport are absent too.

### Coordinator follow-ups

- [ ] Review this ADR. If it is accepted, add 0013 to the [ADR index](README.md) and
  record it in implementation progress. This design task edits neither file.
- [ ] Delegate §10 to GLM. Add the package to `scripts/check-rebuild.ps1` and `.sh`.
  Run independent Opus review.
- [ ] **K1:** Propose a `kvm-keyboard-route` amendment for a per-close report kept
  through teardown: `{ cleanup: NotRun | Clean | Incomplete | Unacknowledged, retire: Option<RetireReason> }`.
  It would let a faulted close with confirmed clean cleanup report `drained(true)`
  under a latch, and it would stop the latch reason from masking `CleanupIncomplete`.
- [ ] **K2:** Decide ADR 0011 D3 (rebaseline) and whether observation loss in the
  product should pause rather than latch (the plan treats lock and sleep as pause).
- [x] **K3:** Coordinator added redacted `Debug` for `Ticket`, `DrainTicket` and `Lifecycle` in
  `kvm-agent-model` (M11).
- [ ] **K4:** In 0011b, decide hook-thread lifetime against per-ticket sessions:
  ledger carry-over (`into_core`/`new_with_ledger`) versus fresh hooks, and warm
  session reuse with measurements.
- [ ] **K5:** Decide threaded and native factory placement: a dedicated owner thread
  rather than the agent's async runtime (because `send` blocks up to `ack_timeout`),
  plus the threaded factory's `teardown_confirmed` rules.
- [x] **K6:** [ADR0016](0016-readiness-and-authority-evidence.md) defines the mapping contract for the model's four readiness facts to the API's six, including
  `input_authority`, before any agent integration (M10).
