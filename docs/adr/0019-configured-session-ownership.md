# ADR 0019: Configured session ownership (committed-layout use lease × keyboard coordinator)

- **Status:** Accepted software-simulation integration, 2026-11-17. It resolves the
  **lease part** of [ADR 0017](0017-committed-configuration-topology.md) blocker **C5**. It wires the
  accepted committed-configuration owner's use lease into the accepted keyboard coordinator
  lifecycle ([ADR 0013](0013-agent-keyboard-coordination.md) as amended by
  [ADR 0015](0015-coordinator-close-evidence.md)). It authorizes no filesystem or store wiring, no
  production path, no real user configuration, no readiness-ledger wiring or confirmation, no
  local-API or agent command, no native input, no identity or enrollment work and no change to any
  accepted crate other than the coordinator. `kvm-agent` stays read-only:
  `InputDestination::Unknown`, every prerequisite `Unconfirmed`, and `Unsupported` mutations.
- **Date:** 2026-11-17

## Context

ADR0020's accepted stored-wrapper amendment adds `kvm-layout-store` and
`kvm-layout-store-fs` to this crate and moves `kvm-layout` to normal dependencies.
Those are the specific exceptions to the original W23 and implementation-scope dependency
restrictions. The sealed factory, agent isolation and readiness restrictions remain in force.
Only the stored wrapper calls the new crate-private restored constructor outside tests.

ADR 0017 §5 defines a single non-`Clone` `UseLease` that blocks commits. It leaves the wiring to a
later ADR:

> acquire the lease before `Lifecycle::resume` issues `Prepare`, and use only the pinned revision's
> layout for that session; release it only after the coordinator reports confirmed teardown
> (ADR 0013, ADR 0015) with the lifecycle `Paused`, never on `Draining`, `drained(false)`, a latch
> or failed cleanup.

Neither accepted owner knows about the other. ADR 0018 then added `ConfigOwner::restore`, an
optional `Committed::inventory()`, and a call-completed temp-directory adapter. That storage is
call-completed only. It isn't power-loss durable (ADR 0018 §16 B-D1, B-D2), and nothing in
production calls it (B-D4). This ADR is the next substantial software integration. It joins the two
owners so that commits and sessions exclude each other by construction, and it still claims
nothing about readiness, durability or authority.

### Facts from the sources at `12bb305`

| # | Fact | Source |
| --- | --- | --- |
| H1 | `ConfigOwner::acquire_use(&mut self)` checks, in order, `Unsettled`, `NothingCommitted`, `CommitPending`, `InUse` and `LeaseExhausted`. It mutates nothing on rejection. On success it advances `lease_counter` and pins the committed record's revision. `UseLease` is `!Clone` and exposes only `revision()`. | `kvm-committed-config/src/lib.rs` `acquire_use`, `UseLease` |
| H2 | `release_use(&mut self, lease: UseLease)` takes the lease **by value**. On `WrongInstance` or `LeaseMismatch` the token is consumed but the owner still records the lease, so a rejected release loses the token and blocks commits for the rest of the instance. | `release_use` |
| H3 | `prepare_commit` checks `Unsettled`, `WrongInstance`, `CommitPending`, `RevisionMismatch`, `InventoryUnknown`/`InventoryMismatch`, `InUse`, `RevisionExhausted`, in that order. While a lease is outstanding no pending commit can exist and no commit can land, so `committed().revision() == lease.revision()` for the whole lease. | `prepare_commit`, `acquire_use` |
| H4 | `Committed::inventory()` is `Option`. It is `None` exactly for a `restore`d record, which "must be treated like a mismatched generation". `advance_inventory_generation` is never refused because of a lease or a pending commit. | ADR 0017 §4, ADR 0018 §9, `Committed::inventory` |
| H5 | `ConfigOwner`'s `Clone` and its counter presets (`test_set_lease_counter`, `UseLease::test_forge`) are `cfg(test)` **inside that crate** only. Another crate's tests can't reach them. `kvm-committed-config` doesn't re-export `kvm_layout`. | `lib.rs` `#[cfg(test)]` impls |
| H6 | `Lifecycle` is `Clone + Eq` and its `resume` is pure. `resume` rejects `SafetyLatched`, `Busy`, `NotReady`, `TicketExhausted` with no mutation. `Paused` is entered only from `Draining` through `drained(d, true)` when unlatched. `drained(d, true)` while latched enters `SafetyLatched` with `cleanup_failed == false`. | `kvm-agent-model/src/lib.rs` |
| H7 | `Coordinator`'s fields (`lifecycle`, `slot`, `poisoned`, `breach_session`, `pending_drain`) are private to the crate root, so a child module of the same crate can read them. `Ticket` is opaque, `Copy + Eq`, and never exposed by the coordinator. | `kvm-keyboard-coordinator/src/lib.rs` |
| H8 | Every drain report goes through the private `complete_drained`, which forwards `successful && !self.poisoned` to the model. `finish_drain(confirmed, …)` then empties the slot or keeps `Failed`. `finish_drain` runs even when `complete_drained` was rejected, so slot emptiness alone doesn't prove that the model accepted a confirmation. | `complete_drained`, `finish_drain`, call sites |
| H9 | Confirmed outcomes under ADR 0015: no-route closes (C8, C9, C10, C11, C13 confirmed, engine exhaustion) and bound-route closes whose report confirms (C6, C7, C14, C15, C16 `Sharing`, C24, C38). Unconfirmed outcomes: C12, C13 unconfirmed, C17, C18, C20, C32–C34, C36, C37, C39–C41, every retry on a `Failed` slot, and every poisoned drain. | ADR 0015 §3–§5 |
| H10 | `SessionFactory` is sealed. Its only implementor is the `cfg(test)` `SimulatedFactory`, so no `Coordinator` can be built outside the crate's tests. Readiness enters only as a `kvm_agent_model::Readiness` argument. Tests use the labelled `TEST_READINESS_FIXTURE`. | `lib.rs`, `tests/mod.rs` |
| H11 | `kvm-agent-readiness` makes `Outcome::met` `#[cfg(test)] pub(crate)`. No other crate can confirm a fact, so a ledger-derived gate can never be ready outside that crate's tests (ADR 0016 §4, R24). | `kvm-agent-readiness/src/lib.rs` |
| H12 | `kvm-agent` depends on none of the coordinator, route, committed-config, readiness or store crates. | `cargo tree -p kvm-agent` (ADR 0013 C30, 0016 R25, 0017 T22) |
| H13 | The keyboard route doesn't consume a layout. Nothing in the rebuild routes input by layout yet. | `kvm-keyboard-route` public API |

So the lease fence can be wired now. Using the pinned layout for routing can't (H13), and neither
can mapping committed state into readiness (H11, §8).

## Decision

### 1. Placement: one module inside the existing coordinator crate

| Option | Verdict |
| --- | --- |
| **New module `configured` in `kvm-keyboard-coordinator`** | **Chosen.** The ticket↔lease binding and the "confirmed drain of *this* ticket" evidence need the coordinator's private ticket, slot and completion path (H7, H8). A child module reads them with no new public accessor, so ADR 0013 §4's "no public completion or confirmation entry point" stays intact. It's still only reachable through the sealed test factory (H10). |
| Inside `kvm-committed-config` | Rejected. That crate is `no_std` and pure, and ADR 0017 §9 forbids lifecycle, coordinator or readiness types in its signatures. |
| A new crate | Rejected. The glue is small. A separate crate would also need a public `Ticket`/confirmed-drain accessor on `Coordinator`, which widens the boundary ADR 0013 §4 closed. |
| `kvm-agent` | Rejected. The agent lane stays read-only (H12). |

Dependencies after the change:

- normal: `kvm-agent-model`, `kvm-keyboard-route` (default features only), **`kvm-committed-config`**
  (new path dependency, which brings `kvm-layout` transitively)
- dev: **`kvm-layout`** (new path dev-dependency, needed only to stage drafts in tests, because H5
  means there's no re-export)

`Cargo.lock` gains **no package node**. Only the `kvm-keyboard-coordinator` entry's `dependencies`
list gains `kvm-committed-config` and `kvm-layout`. No external crate, feature, `test-support`,
`windows*` crate, readiness crate, API crate or store crate is added.

### 2. Shape: `ConfiguredCoordinator` owns both owners

```rust
pub struct ConfiguredCoordinator<F: SessionFactory, const D: usize, const L: usize> {
    coordinator: Coordinator<F>,
    config: ConfigOwner<D, L>,
    held: Option<HeldLease>,          // private
}
struct HeldLease { ticket: Ticket, lease: UseLease }   // private, never exposed
```

There is one `&mut self` owner. A commit and a session step can't interleave inside a call, and
each public call ends at a consistent state that the §6 invariants check.

**Identity binding.** The constructor takes `instance: u128` and builds **both**
`Coordinator::new(instance, factory)` (so `Lifecycle::new(instance)`) and
`ConfigOwner::new(instance)`. So the config owner's instance, the lifecycle's instance and every
lease and ticket come from one caller-supplied epoch (ADR 0016 §3). No constructor accepts an
existing `ConfigOwner`. The owner's instance isn't publicly readable, so pairing couldn't be
checked. A restored owner is reachable only through a `cfg(test)` constructor that calls
`ConfigOwner::restore(instance, …)` with the same `instance` (§7 W11). ADR 0018 §9 limits
production `restore` to the storage adapter, and that stays unwired (B-D4).

Each lease is bound to exactly one ticket. Each ticket's lease pins exactly one revision, and the
committed record can't change while the lease exists (H3). The wrapper therefore pins the map that
was committed at `resume`. The keyboard route does not consume that map yet (H13). No numeric mapping exists between `Ticket`, lease id, `ConfigRevision`,
`InventoryGeneration`, `RouteId` or engine `InstanceId`, and none is printed (§9).

### 3. Public surface (names normative, shapes indicative)

```rust
impl<F: SessionFactory, const D: usize, const L: usize> ConfiguredCoordinator<F, D, L> {
    pub fn new(instance: u128, factory: F) -> Self;
    // session side
    pub fn resume(&mut self, readiness: Readiness) -> Result<Progress, ConfiguredRejection>;
    pub fn step(&mut self, readiness: Readiness) -> Progress;
    pub fn pause(&mut self) -> Progress;
    pub fn failsafe(&mut self) -> Progress;
    pub fn retry_cleanup(&mut self) -> Result<Progress, ConfiguredRejection>;
    pub fn record_observation_loss(&mut self) -> Progress;
    // configuration side
    pub fn advance_inventory_generation(&mut self, g: InventoryGeneration) -> Result<(), Rejected>;
    pub fn prepare_commit(&mut self, draft: &ConfigDraft<D, L>) -> Result<PendingCommit, ConfiguredRejection>;
    pub fn finish_commit(&mut self, pending: PendingCommit, report: WriteReport) -> Result<Finished, Rejected>;
    // reads
    pub fn config(&self) -> &ConfigOwner<D, L>;       // begin_draft, pending_layout, committed, getters
    pub fn pinned(&self) -> Option<Committed<'_, D, L>>; // Some iff a lease is held (J8)
    pub fn status(&self) -> ConfiguredStatus;
}
pub enum ConfiguredRejection {
    Session(Rejection),          // lifecycle categories, unchanged
    Config(Rejected),            // committed-config categories, unchanged
    InventoryNotCurrent,         // §4 fence, not evidence
    CommitWindowClosed,          // §5
}
```

`Rejected` here is `kvm_committed_config::Rejected` (re-exported or named by path). Every other
type is the existing coordinator or committed-config type.

There is **no** `acquire_use`, `release_use`, lease accessor, ticket accessor, completion method or
event-feed method. `config()` returns `&ConfigOwner`, so a caller can begin and edit drafts, read
the committed record and inspect a pending layout, but can't touch the lease, because the lease
calls take `&mut`. `begin_draft` stays allowed in every phase (ADR 0017 §5: drafts can be prepared
while sharing).

### 4. `resume`: pin before preparation, reject before acquisition

`resume(readiness)` runs these steps in order. The first failure returns its rejection, and **no**
state changes anywhere: lifecycle, slot, factory counters, config owner (lease counter included)
and `held`.

1. **Lifecycle dry run.** `self.coordinator.lifecycle.clone().resume(readiness)` (H6). An `Err` is
   returned as `Session(_)`: `SafetyLatched`, `Busy`, `NotReady` or `TicketExhausted`. The real
   lifecycle isn't touched.
2. **Config pre-checks**, through public getters, in `acquire_use`'s own order:
   `Config(Unsettled)`, `Config(NothingCommitted)`, `Config(CommitPending)`, `Config(InUse)`.
   `InUse` is unreachable while the lifecycle is `Paused` and the coordinator isn't poisoned (J4),
   so if it shows up anyway that's a breach (step 6).
3. **Inventory fence.** `InventoryNotCurrent` unless `committed().inventory() == Some(g)` and
   `current_inventory() == Some(g)`. A restored record (`None`, H4) and a commit that landed after
   the generation advanced (ADR 0017 T7) both refuse. This is a refusal only. It confirms no
   topology, and the fixture's `topology: Confirmed` is still a fixture claim (§8).
4. **Acquire.** `config.acquire_use()`. After steps 2–3 the only reachable failure is
   `Config(LeaseExhausted)`. `acquire_use` mutates nothing when it rejects (H1), and the lifecycle
   is still untouched.
5. **Prepare.** `self.coordinator.resume(readiness)`. Because of step 1 this returns
   `Ok(Progress::Preparing)` with the slot at `Preparing { ticket: t, Unstarted, false }`. Then
   `held = Some(HeldLease { ticket: t, lease })` is set **in the same call**. The lease therefore
   exists before any stage S1 acquisition and before the lifecycle leaves `Paused` in any
   observable way.
6. **Breach.** If step 5 returns anything else, or step 2 sees `InUse`, the lifecycle disagrees
   with its own dry run or with J4. The wrapper then runs the coordinator's private breach path
   (poison and latch). It moves any acquired lease into a private `orphaned: Option<UseLease>` field that
   predicate E never consults, so it is never released, and returns `Ok(Progress::Idle)`,
   mirroring `Coordinator::resume`. J1–J3 and J8 treat an orphaned lease as held.

Rejection precedence is lifecycle, then config, then inventory, then lease exhaustion. For example,
an unsettled owner with default readiness reports `Session(NotReady)`.

### 5. Commit window and drain: block commits, release only on eligible cleanup

**Commit window.** `prepare_commit` first returns `CommitWindowClosed` with no mutation unless all
of these hold: lifecycle phase `Paused`, not latched, coordinator not poisoned, slot `Empty`, no
breach session and `held == None`. Only then does it delegate to `ConfigOwner::prepare_commit`,
whose own rejections come back as `Config(_)` in H3 order. That makes two independent fences: the
window (phase) and the lease (`InUse`). Together they block commits during `Preparing` (cancelled
or not), `Sharing`, `Draining` (pending drain or failed cleanup) and `SafetyLatched`.

`finish_commit` and `advance_inventory_generation` are always delegated unchanged:

- A pending commit can only have been prepared inside the window. Steps 2 and 4 then refuse
  `resume` while it is pending. A later `failsafe` or observation loss may latch the lifecycle
  during the pending window, and the token must still be finishable. No session exists then (J5).
- ADR 0017 §4 forbids refusing to record an inventory change.

**Release predicate E.** At the end of **every** mutating public session call (`resume`, `step`,
`pause`, `failsafe`, `retry_cleanup`, `record_observation_loss`), the wrapper takes the
coordinator's crate-private `confirmed_drain` record (§5a) and releases `held.lease` with
`config.release_use` only if all of these hold:

```text
E :=  held == Some(h)
  and confirmed_drain.take() == Some(h.ticket)     // the model accepted drained(d, true) for THIS ticket
  and lifecycle.phase() == Paused
  and !lifecycle.is_latched() and !lifecycle.cleanup_failed()
  and !poisoned and slot == Empty and breach_session.is_none()
```

A taken record whose ticket isn't `h.ticket`, or a record with no lease held, is a breach. The
wrapper poisons and latches, and the lease is retained. If `release_use` returns `Err`, which can't
happen with one owner instance (H2), that's also a breach. The lost token then keeps
`has_use_lease()` true for the instance and fails closed.

**Root clarification, 2026-11-17.** A release error consumes the token. The wrapper must not
claim to retain that token. Before calling `release_use`, retain its ticket and pinned revision.
On error, store a private lost-token fence marker with those values, then poison and latch.
The marker is never eligible for release. Treat it as retained for the commit window, `pinned()`,
status and J1-J8. The owner's outstanding lease remains the actual commit fence. An orphaned
token from the resume breach is also retained and never eligible for release. The indicative
struct above may use a private enum to represent bound, orphaned and lost-token cases.
W20 must consume and drop the real token without calling `release_use`, then exercise the same
lost-token branch. A switch that leaves a usable token in place does not cover this case.

**5a. The one coordinator-internal change.** Add a private field
`confirmed_drain: Option<Ticket>` to `Coordinator`. Set it inside `complete_drained` only when
`self.lifecycle.drained(drain, successful && !self.poisoned)` returns `Ok(_)` **and** the effective
`successful` value was `true`. Use the ticket of the `Closing` slot that held the drain. Nothing
else sets it, nothing in `Coordinator` reads it, and it never appears in `Debug`, status or errors.
This gives E evidence that the model accepted a confirmation for this ticket. Slot emptiness alone
can't give that (H8). No existing transition, progress value, status or test outcome changes.

**Outcome table.** Each row is the accepted coordinator behavior from H9, with this ADR's lease
result added:

| Outcome | Lifecycle after | Lease |
| --- | --- | --- |
| Rejection at `resume` steps 1–4 | unchanged | never acquired |
| Pause before S1 (C8), after S1 (C9), readiness lost at S2 (C10), confirmed factory failure (C13), engine-id exhaustion (C25) | `Paused` | **released** in the call that reports `DrainedConfirmed` |
| Normal pause from `Sharing` with clean report (C6, C7) | `Paused` | **released** in that call |
| Activation failure or pre-open failure (C12, C32, C33), unbound route (C34), unconfirmed factory teardown (C13), drain or cleanup timeout (C17, C41), cleanup incomplete or unacknowledged (C18, C39, C40) | `Draining`, `cleanup_failed` | **retained** |
| `retry_cleanup` on a `Failed` slot (C19), any number of times | `Draining`, `cleanup_failed` | **retained** |
| Teardown gap, missing or mismatched report, forced breach, poison (C20, C27, C36, C37) | gated or latched, poisoned | **retained** |
| `failsafe` at `Unstarted`, `Assembled` or `Sharing` (C11) | `SafetyLatched`, `cleanup_failed == false` | **retained** (§5b) |
| Confirmed cleanup under a latch: chord, worker fault, observation loss, chord during pause, loss after settle (C14, C15, C16 `Sharing`, C24, C38) | `SafetyLatched`, `cleanup_failed == false` | **retained** (§5b) |
| Stale or early completions (C21, C22) | unchanged | unchanged, and no record is set |

**5b. Confirmed latched cleanup: preserve ADR 0017 §5, no amendment in this ADR.** E requires
`Paused`. A latched instance therefore keeps its lease, and the commit window stays closed for the
rest of that instance. This is ADR 0017's conservative policy, unweakened. It costs nothing:
`SafetyLatched` has no exit, so no session in this instance can ever use a newer map (ADR 0013 B2,
ADR 0015 B2), and nothing yet persists a commit for the next instance to use (ADR 0018 B-D4). The
narrow alternative is recorded as **candidate amendment L1**, which is *not* authorized here:

> L1 (ADR 0017 §5 and this §5): additionally release when `confirmed_drain == h.ticket`, the phase
> is `SafetyLatched`, `cleanup_failed == false` and the coordinator isn't poisoned, and widen the
> commit window to that state, so that a user can repair configuration after a safety fault for the
> next instance.

L1 would need its own review, including the following. Is a fake-sink software confirmation
(ADR 0015 B6) enough to allow configuration writes after a safety fault? Does the latch cause need
to be shown first (ADR 0015 F3)? Does it depend on a settings command and production storage
existing? W16 asserts that the latch is the only false term of E in those rows, so L1's exact
effect is pinned.

**Cancelled preparation and pre-acquisition rejection.** A rejected `resume` never acquires a lease
(§4). A cancelled preparation keeps its lease through `CancelPrepare` and the fence. It releases
only through E after the model accepts `drained(d, true)`, so never while
`waiting_for_preparation()` is true. The coordinator never reports a drain then (ADR 0013 C22), and
the record is set only on an accepted report.

### 6. Invariants (checked after every public call in every new test, in addition to I1–I8)

- **J1** If the lifecycle is `Preparing`, `Sharing` or `Draining`, a lease is held. When the slot
  holds a ticket, `held.ticket` equals it.
- **J2** A held lease implies `config.has_use_lease()`, `!config.has_pending_commit()` and
  `config.committed().revision() == held.lease.revision()`.
- **J3** `config.has_use_lease()` implies a retained lease state, including the lost-token
  marker after W20, which is poisoned.
- **J4** A `Paused`, non-poisoned lifecycle implies no lease.
- **J5** `config.has_pending_commit()` implies no lease, an `Empty` slot and phase `Paused` or
  `SafetyLatched`.
- **J6** The committed revision changes only in `finish_commit`, after a `prepare_commit` that
  passed the window.
- **J7** If an outstanding use lease exists when the lifecycle is `SafetyLatched`, its token
  or lost-token marker is retained (§5b). A lease released by an earlier clean pause does not
  reappear when a later call latches the instance.
- **J8** `pinned()` is `Some` exactly when a lease is held. It then equals `committed()`: the same
  revision, the same inventory option and the same layout, compared display by display and edge by
  edge.

### 7. Acceptance matrix (software only, `src/tests/configured.rs`)

The comparison helper for "no mutation" compares the lifecycle (`Clone + Eq`), the slot kind, the
factory counters and the config owner's public view: `committed()` revision, inventory and layout,
`current_inventory()`, `is_settled()`, `has_pending_commit()`, `has_use_lease()`, plus `held`'s
presence. The owner's private `lease_counter` and reservation can't be observed from this crate
(H5). Their no-mutation property on rejection follows from the order in §4, where `acquire_use` is
reached only after every other check, and from ADR 0017 T13 and T17. Code review covers it. All
rows use `TEST_READINESS_FIXTURE` unless a row says otherwise, and simulated layouts staged through
`kvm-layout`'s public API.

| # | Scenario | Required outcome |
| --- | --- | --- |
| W1 | New owner, `resume` | `Config(NothingCommitted)`. No mutation, factory count 0, status lease `Free`. |
| W2 | Precedence | Default readiness with nothing committed gives `Session(NotReady)`. `failsafe` while `Paused`, then `resume` gives `Session(SafetyLatched)`. An unsettled owner with default readiness gives `Session(NotReady)`. No mutation in any case. |
| W3 | Config refusals after a lifecycle OK | `Indeterminate` gives `Config(Unsettled)`. A pending commit gives `Config(CommitPending)`. Each case: no mutation, factory 0, lifecycle `Paused`. (`LeaseExhausted` can only be reached in the owner's own crate. It is ADR 0017 T17 plus code review of the delegation.) |
| W4 | Happy cycle | Commit r1 on G1. `resume` gives `Preparing`, with the lease held and bound to the slot ticket. `pinned()` is r1, `Some(G1)`, and the layout equals the staged one. S1, S2 give `Sharing`. `pause`, then steps to `DrainedConfirmed`. In **that same call** `has_use_lease()` becomes false and the status shows `Free`. J1–J8 hold after every call. |
| W5 | Window across phases | A draft on `Revision(r1)`/G1, prepared at `Preparing(Unstarted)`, `Preparing(Assembled)`, `Preparing` with the cancel fence in place, `Sharing` and `Closing`, gives `CommitWindowClosed` each time, with no mutation. `begin_draft` and `add_display`/`add_link` still work in every phase. After release the same draft commits r2. The next `resume` pins r2. |
| W6 | Pending versus resume | `prepare` (pending), then `resume` gives `Config(CommitPending)`. (a) `finish(Applied)`, then `resume` pins r2. (b) `finish(NotApplied)` gives `Preserved`. `resume` pins r1 with the identical map. The next commit is r3. |
| W7 | Indeterminate | `finish(Indeterminate)`, then `resume` gives `Config(Unsettled)`, every time. `failsafe` during the pending window latches, and `finish_commit` still completes. |
| W8 | Concurrent drafts | Drafts A and B on r1. A commits r2. Preparing B gives `Config(RevisionMismatch)`. Replaying a clone of A gives `Config(RevisionMismatch)`. `resume` pins r2 with A's layout. |
| W9 | Stale draft begun while sharing | Draft S is begun on r1 during `Sharing`, and gives `CommitWindowClosed` there. After release, draft C on r1 commits r2. S then gives `Config(RevisionMismatch)`, and the committed map is C's. |
| W10 | Inventory advanced while sharing | G1→G2 during `Sharing` is accepted. The session stays `Active` and admission still holds. `pinned()` is still r1/G1. After the confirmed pause, `resume` gives `InventoryNotCurrent` with no mutation. A draft on G1 gives `Config(InventoryMismatch)`. A draft on G2 commits r2, and `resume` pins r2. |
| W11 | Inventory advanced while pending, and restored | (a) The ADR 0017 T7 shape: the commit lands at G1 with G2 current, and `resume` gives `InventoryNotCurrent`. (b) A `cfg(test)` constructor using `ConfigOwner::restore(instance, Some((r, L)), h)` gives `inventory() == None`, and `resume` gives `InventoryNotCurrent` before and after a generation is set. A draft on `Revision(r)` and the new generation commits `h + 1`. Only then does `resume` succeed. |
| W12 | Released outcomes | Each confirmed `Paused` row of the §5 table (C6, C7, C8, C9, C10, C13 confirmed, engine exhaustion via the isolated counter): released in the reporting call, with factory counts as in ADR 0013/0015. |
| W13 | Retained, unconfirmed | Each `Draining`/`cleanup_failed` row (C12 both variants, C13 unconfirmed, C17, C18, C32, C33, C34, C39, C40, C41a and the latched C41b): the lease is held and the status shows `Retained`. `prepare_commit` gives `CommitWindowClosed`. `retry_cleanup` three times keeps it retained. `resume` gives `Session(Busy)`. |
| W14 | Retained, poisoned | C20, C27, C36, C37: retained. The factory is never invoked again. |
| W15 | Retained, latched and confirmed by failsafe | C11 at `Unstarted`, `Assembled` and `Sharing`: `SafetyLatched`, `cleanup_failed == false`, retained, window closed. |
| W16 | Retained, confirmed under latch (§5b) | C14 (each modifier side), C15, C16 `Sharing`, C24, C38: `DrainedConfirmed`. The `confirmed_drain` record equalled the held ticket, and the only false term of E is the phase or latch. Retained, window closed. |
| W17 | Latch with no lease | `record_observation_loss` while `Paused` with a commit: latched, no lease ever acquired, and `prepare_commit` gives `CommitWindowClosed`. |
| W18 | Stale completions | The C21 and C22 sources through the in-crate `complete` path: no record is set, `held` is unchanged, and J1–J8 hold. |
| W19 | Binding across cycles | Two cycles with a commit between them: the second lease pins r2 and is bound to the second ticket. A forced drift that plants `confirmed_drain = Some(first ticket)` while the second lease is held gives a breach: poisoned, latched, retained. |
| W20 | Release failure | A `cfg(test)` switch in `configured` makes the wrapper treat release as failed without calling `release_use`. Result: breach, poisoned, latched, `has_use_lease()` true, window closed. |
| W21 | Sequences | The C28 generator extended with {begin and stage a draft, prepare, finish with a random report, advance the generation}, 1,000 seeds × 64 operations with in-crate xorshift. I1–I8 and J1–J8 always hold, with no panic. Every committed-revision change happens in a `finish_commit` after a window-passing prepare. If the final phase is `Paused` and the coordinator isn't poisoned, no lease is held. |
| W22 | Redaction | `Debug` and `status()` of `ConfiguredCoordinator`, `ConfiguredStatus` and `ConfiguredRejection` in every state, with instance `u128::MAX`, generation `u64::MAX`, host ID `u128::MAX` and rect `x = 12345.5`, contain none of those values in any form, and no ticket, lease id, revision, route or engine id. |
| W23 | Static | `cargo tree -p kvm-keyboard-coordinator -e normal` lists exactly `kvm-agent-model`, `kvm-keyboard-route`, `kvm-committed-config` and `kvm-layout` among workspace crates, plus the route crate's existing ones, and no `windows*`, readiness, API or store crate. `cargo tree -p kvm-agent` contains none of the coordinator, route, committed-config, readiness or store crates. The `Cargo.lock` diff adds no `[[package]]`. Source review: no public lease, ticket, completion or event-feed method, and no `From` between revision, lease or ticket types. |
| W24 | Preservation | Existing C1–C41 pass unmodified. `kvm-committed-config` T1–T22 and A1–A5, `kvm-agent-readiness` R1–R25 (including the R24 `compile_fail` met guard), `kvm-agent-model`, `kvm-keyboard-route`, `kvm-layout-store(-fs)` and `kvm-agent` tests pass unchanged. |

`ConfiguredStatus` is `{ session: CoordinatorStatus, committed: bool, settled: bool,
pending: bool, lease: LeaseView, inventory_current: bool }`, with `LeaseView = Free | Pinned |
Retained`. `Pinned` means held while the phase is `Preparing`, `Sharing` or `Draining` without
`cleanup_failed`. `Retained` means held while `cleanup_failed`, latched or poisoned. The evidence
label stays `SoftwareSimulation`. It has no revision, generation, destination, peer or authority
field and no conversion to any API type.

No test reads or writes a file, opens IPC, spawns a thread or process, sleeps, reads a clock,
enables `native-injection` or `test-support`, or touches `kvm-agent`. Scripted `WriteReport`s
stand in for storage, and no store crate is linked.

### 8. Readiness stays a fixture, and the ledger stays unwired

The configured owner adds **refusals only**: `NothingCommitted`, `Unsettled`, `CommitPending` and
`InventoryNotCurrent`. It never produces or strengthens a `Readiness`. `TEST_READINESS_FIXTURE`'s
`configuration` and `topology` claims remain labelled fixtures. The owner doesn't derive them from
a committed record, and a committed record never satisfies them (ADR 0017 §9).

Wiring `kvm-agent-readiness` here would add only demotion. ADR 0017 §9's
`set_config_revision(ConfigRevision(r.get()))` after `Finished::Committed(r)` sweeps facts to
`Stale`. No caller outside that crate can produce a met outcome (H11), so a ledger-derived gate is
never ready, and `resume` would always be `NotReady`. Real ledger success needs a reviewed evidence
owner for **all seven** facts (P1), and none exists:

- **Configuration:** a read-back from the agent's own store. Stage 2 storage is call-completed in
  temp directories only, with no production path (B-D4) and no power-loss acceptance (B-D1, B-D2).
- **Topology:** displays observed in the current `HostEpoch` (B3). `InventoryGeneration` is a
  caller-supplied opaque fence.
- **Permissions and Inventory:** native preflight and enumeration (B3).
- **Enrollment:** blocked on B1. The cancelled ADR 0005 identity lane is not revived.
- **PeerAuthentication:** blocked on B4.
- **InputAuthority:** blocked on 0011b and a peer protocol (B5).

The ledger mapping is therefore deferred to the integration ADR that also enforces P3 and the
drain-start `invalidate(InputAuthority)`. That ADR inherits two recorded rules. First,
`set_config_revision` runs in the same call as a `Finished::Committed` from
`ConfiguredCoordinator::finish_commit`. Second, a restored revision gets **no** ledger mapping until
that ADR names one (ADR 0018 §9 item 2).

### 9. Redaction

`ConfiguredCoordinator`, `HeldLease`, `ConfiguredStatus`, `LeaseView` and `ConfiguredRejection`
get hand-written or category-only `Debug`. It never delegates to `Ticket`, `UseLease`,
`Committed` or `Layout` in a way that could print identifiers or geometry. `Rejected` and
`Rejection` already carry no payload. The new `Coordinator::confirmed_drain` field isn't rendered.

### 10. Implementation scope (GLM)

Allowed:

- `crates/kvm-keyboard-coordinator/Cargo.toml`: add `kvm-committed-config = { path = … }` under
  `[dependencies]` and `kvm-layout = { path = … }` under a new `[dev-dependencies]`. Nothing else.
- `crates/kvm-keyboard-coordinator/src/lib.rs`: `pub mod configured;`, the re-exports for §3, the
  private `confirmed_drain` field with its §5a setter in `complete_drained` and a crate-private
  `take`, a crate docs paragraph restating §5b and §8, and nothing else. No change to existing
  transitions, `Progress`, `Rejection`, status, `Debug` output or public signatures.
- `crates/kvm-keyboard-coordinator/src/configured.rs` (new): §2–§6 and §9.
- `crates/kvm-keyboard-coordinator/src/tests/configured.rs` (new), its `mod` line and helpers in
  `src/tests/mod.rs`: W1–W22, the J-checker and the `cfg(test)` restored constructor and release
  failure switch.
- `Cargo.lock`: only the two added names in the coordinator's `dependencies`. Diff the file before
  and after to confirm.

Forbidden: every other crate, including `kvm-committed-config`, `kvm-layout`, `kvm-layout-store`,
`kvm-layout-store-fs`, `kvm-agent-model`, `kvm-agent-readiness`, `kvm-agent-api`, `kvm-agent`,
`kvm-agent-ipc` and `kvm-keyboard-route`. Also forbidden: the root `Cargo.toml`, `scripts/` (the
package is already listed), docs, ADRs, the index, progress and reuse-register files. Also
forbidden: any filesystem, path, clock, thread, process, IPC or native call, any store or readiness
dependency, any public lease, ticket, completion or event-feed method, any non-test
`SessionFactory`, any `Prerequisite::Confirmed` outside the existing labelled fixture, any
`InputDestination` or authority output, any path that clears a latch or leaves `SafetyLatched` or
failed-cleanup `Draining`, any lease release outside predicate E, any `unsafe`, and any edit that
makes `kvm-agent` depend on these crates or mutate.

Validation, on Windows and on Linux (WSL):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-keyboard-coordinator`
- strict `cargo clippy --locked --offline -p kvm-keyboard-coordinator --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-committed-config -p kvm-agent-readiness -p kvm-agent-model -p kvm-keyboard-route -p kvm-layout -p kvm-layout-store -p kvm-layout-store-fs -p kvm-agent`, unchanged, including doctests
- the W23 tree and lockfile checks
- `scripts/check-rebuild.*`, including Apple cross-clippy
- `git diff --stat`, which must list only the allowed paths

Root review of this contract, then the GLM implementation, then an independent acceptance review
are required before acceptance.

## Consequences

### Acceptance record, 2026-11-17

Independent Opus review found no blockers in checkpoint `392ca5e`. Root unified the forced
release failure and real release error into one lost-token branch, and corrected J3 and J7.
W13's latched C41b case rejects resume with `Session(SafetyLatched)`, rather than `Busy`,
because the model checks the latch first. W20 consumes the real token before the common
failure branch. Existing coordinator behavior and tests remain unchanged.

Root's full Windows and native WSL Linux rebuild runs passed before these small corrections,
including explicit doctests, allocation checks, strict host clippy, fake injection-record tests
on Windows, and installed Apple Silicon cross-clippy. Focused verification after correction
is recorded in implementation progress. This accepts software simulation only.

Coverage limits: lease exhaustion is covered in the config owner's own tests and by delegation
review. Engine exhaustion uses the isolated allocator test and the same no-session completion
path as confirmed factory failure. W16 inspects a private record through raw test steps before
the wrapper consumes it. W21 begins with a scripted first commit and requires at least 300
Sharing seeds. The mutation snapshot omits some coordinator bookkeeping, so review also checks
that rejecting paths return before writes. Draft editing across every session phase, orphaned
Debug rendering and E0 key-up generation are not exhaustively exercised here.

The keyboard route still has no layout consumer. Inventory advancement while sharing records
the change but does not revoke the active route. Readiness integration must decide that policy.
Latched cleanup retains leases, L1 remains deferred, and this acceptance establishes no native
readiness, input authority, storage durability or agent command.

- C5's lease wiring is defined and testable. A session always runs against the exact committed
  revision and map that existed when `resume` was accepted. No commit can be prepared from the
  first preparation stage until a confirmed unlatched drain of that same ticket. Every rejected
  `resume` acquires nothing.
- Every unconfirmed, retired, poisoned or latched outcome keeps the lease, so configuration stays
  at the map the possibly still-active session used. Recovery is a new instance, as before.
- ADR 0017 §5's "never on a latch" is preserved literally. The only relaxation anyone has proposed
  is written down as L1 and not adopted.
- Nothing in the running agent changes. No fact becomes confirmable, no file is touched, and no
  command, path, native call or identity is added.
- Cost: one module, one private `Option<Ticket>` in `Coordinator`, two lockfile dependency names,
  one `ConfigOwner` (two inline layouts) per configured coordinator, and a constant-time predicate
  per call. All of it is on the control plane.

### Design tradeoffs

| Choice | Chosen | Rejected alternative and why |
| --- | --- | --- |
| Who holds the lease | The configured owner, privately, bound to the ticket | A caller-held lease can be dropped (H2) or released early. Passing `&mut ConfigOwner` into each call allows a different owner per call. |
| Rejection without mutation | Lifecycle dry run on a clone, getter pre-checks, then acquire, then the real resume | Acquiring first burns a lease id on every rejected resume. Resuming first needs a fence-and-drain cycle when acquisition fails. |
| Release evidence | The model-accepted `confirmed_drain` ticket plus phase checks | Slot emptiness or `Progress::DrainedConfirmed` alone don't prove the model accepted it (H8), and a ticket-free signal can't bind to the lease. |
| Commit fence | Phase window **and** lease | The lease alone leaves a latched instance with no lease open to commits. The phase alone trusts the slot to stay consistent with the model. |
| Inventory | Refuse `resume` unless the committed generation is current | Pausing an active session on an inventory change is a readiness-integration policy (ADR 0016 G3). This slice only refuses to *start* on unvalidated inventory. |
| Pinned layout use | Expose `pinned()`, with no factory change | The keyboard route doesn't consume a layout (H13). Changing the sealed factory signature would amend ADR 0013 §6 for no consumer. |
| Latched confirmed cleanup | Retain (ADR 0017 §5) | L1 lets commits happen in a dead instance before storage or a settings command exist, on fake-only cleanup evidence. |

### Still blocked (not addressed here)

- Ledger mapping, P3 enforcement, snapshot-revision bumps and drain-start authority invalidation
  (§8, ADR 0016 B6).
- Pausing or latching an active session when its inventory or topology goes stale (ADR 0016 G3).
- Production storage wiring and `restore` at agent start (ADR 0018 B-D1 to B-D6). In-process
  replacement of an unsettled owner (ADR 0018 §9 item 5). Under this ADR an `Indeterminate` can
  only occur in the commit window, with no lease, so that precondition always holds, but the
  replacement itself is unwired.
- A layout consumer (edge handoff) that actually routes by `pinned()` (H13).
- Settings and Resume local-API commands, agent wiring, a threaded or native factory (ADR 0013 K5),
  and recovery from `SafetyLatched` or failed cleanup (ADR 0013 B2).
- L1, if a product decision wants it.

### Coordinator follow-ups

- [ ] Root review of this contract. If accepted, update the ADR index and progress, and mark
  ADR 0017 C5 as resolved for lease wiring only. This design task edits none of them.
- [ ] Delegate §10 to GLM. Run host and WSL validation and an independent acceptance review.
- [ ] Decide L1 separately, if ever, as an explicit amendment to ADR 0017 §5 and §5b here.
- [ ] Carry §8's two recorded rules into the readiness-integration ADR.
