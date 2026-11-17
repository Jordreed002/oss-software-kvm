# ADR 0020: Stored configured ownership (call-completed layout store × configured owner)

- **Status:** Accepted software integration in test-owned directories, 2026-11-17. It joins the
  accepted call-completed layout store ([ADR 0018](0018-configuration-storage-recovery.md),
  Stage 2 `kvm-layout-store-fs`) to the accepted configured session owner
  ([ADR 0019](0019-configured-session-ownership.md), `ConfiguredCoordinator`) so that a commit
  report, a restore and a reservation all come from the store handle that the same owner holds.
  Implementation evidence is limited to test-owned temporary directories and the existing sealed
  software session factory. This ADR authorizes no production path, no real user configuration, no
  default or per-user directory, no agent wiring or command, no readiness-ledger wiring or
  confirmation, no native input, no identity or enrollment work and no GUI. It does not reopen
  ADR 0018's physical-durability gates (B-D1 to B-D3, B-D6) and does not select a production
  directory (B-D4). `kvm-agent` stays read-only: `InputDestination::Unknown`, every prerequisite
  `Unconfirmed`, and `Unsupported` mutations.
- **Date:** 2026-11-17

## Context

ADR 0019 made commits and sessions exclude each other. Its commit methods still take a caller's
`WriteReport`, so a caller decides whether a commit was `Applied`. ADR 0018 Stage 2 can produce a
truthful call-completed report, but it does so for whoever calls it. Nothing ties that report, or
a `Recovery`, to a particular owner. This ADR closes that gap in software. One owner holds the store
handle and its lock, restores itself only from that handle's own recovery, and finishes every
prepared commit with that handle's classified report in the same call. It does this without adding
another codec, another recovery model or any positive authority claim.

### Facts from the sources at `a37fae7`

| # | Fact | Source |
| --- | --- | --- |
| K-F1 | `ConfiguredCoordinator::new(instance, factory)` builds `Coordinator::new(instance, …)` and `ConfigOwner::new(instance)`. A restored owner exists only through the `#[cfg(test)] pub(crate) fn test_restored(instance, factory, committed, reserved)`, which calls `ConfigOwner::restore` with the same `instance`. No constructor accepts an existing `ConfigOwner`. | `kvm-keyboard-coordinator/src/configured.rs` |
| K-F2 | `ConfiguredCoordinator::prepare_commit(&ConfigDraft)` checks the commit window, then delegates. `finish_commit(PendingCommit, WriteReport)` is public and delegates unchanged, so any holder can report `Applied`. `config()` returns `&ConfigOwner`. | `configured.rs` |
| K-F3 | `SessionFactory` is sealed, and its only implementor is the `cfg(test)` `SimulatedFactory`. No crate other than the coordinator, and no non-test code, can construct any `ConfiguredCoordinator`. There is no `test-support` feature. | `kvm-keyboard-coordinator/src/lib.rs`, ADR 0019 H10 |
| K-F4 | `Coordinator::breach(&mut self, Option<DrainTicket>)` is private to the crate root. It poisons and latches. `configured` reaches it as a child module. A sibling module can't reach `ConfiguredCoordinator`'s private `coordinator` field. | `lib.rs` `fn breach`, `configured.rs` field privacy |
| K-F5 | `ConfigOwner` keeps `reservation` (the in-memory high-water mark) private, with no getter. `prepare_commit` advances it before returning the token. `NotApplied` burns the revision. `Indeterminate` makes the owner permanently `Unsettled`. Dropping a `PendingCommit` leaves the pending slot set forever. `restore(i, committed, reserved)` sets `reservation = reserved` and `inventory() == None`. | `kvm-committed-config/src/lib.rs` |
| K-F6 | `ConfigRevision` has no public constructor. `get()` returns `u64`, and `Debug` prints only `ConfigRevision`. `Finished`'s derived `Debug` therefore prints no revision value. | `lib.rs` |
| K-F7 | `FsLayoutStore::open(&Path) -> Result<(Self, Recovery), OpenError>` takes `File::try_lock` before any read and holds it until the handle drops. A `Blocked` directory still opens, and the handle then refuses writes. | `kvm-layout-store-fs/src/store.rs` |
| K-F8 | `reserve(R, fresh_store)` uses the **cached** image as prior. It uses `fresh_store` only when there is no prior. A `Reserved` result grants exactly one content attempt at `R`. Open, `recover`, another `reserve` and any `write_content` clear the grant. `write_content(R, owner_committed, layout)` returns `NotApplied` with no I/O when there is no grant or the planner refuses, and `Indeterminate` with no I/O when the handle is `NeedsRecovery` or `Blocked`. | `store.rs` |
| K-F9 | `FsLayoutStore` exposes no getter for its `StoreId`, cached image, reservation or state. `Debug` shows categories only. A planner refusal (`ReservationNotAhead`, `PriorMismatch`) can't be told apart from an I/O failure before the replace. Both surface as `NotReserved` or `NotApplied`. | `store.rs` |
| K-F10 | `Recovery`, `StoreImage` and `StoreId` are public. `Recovery`'s variants are publicly constructible. A `StoreImage` with any layout can be built through the public `reservation_image` and `content_image`. Neither type proves a read-back. | `kvm-layout-store/src/{recovery,plan,codec}.rs` |
| K-F11 | `kvm-committed-config` doesn't re-export `kvm_layout`. The coordinator has `kvm-layout` only as a dev-dependency. `kvm-layout-store` and `-fs` are workspace packages already in `Cargo.lock` and in `scripts/check-rebuild.*`. | manifests, scripts |
| K-F12 | The workspace sets no `panic = "abort"` profile. Test builds unwind. | root `Cargo.toml` |
| K-F13 | ADR 0019 §10 and W23 forbid any store dependency in the coordinator. ADR 0018 §9 item 1 names "the storage adapter" as the only future production caller of `restore`. Item 5 allows replacing an unsettled instance only after its lease is released, and leaves that unwired. | ADR 0019, ADR 0018 |

### Consequences of these facts for the design

1. **Placement is forced by K-F3.** Only the coordinator crate's own tests can construct a
   `ConfiguredCoordinator`. A new crate or the adapter crate couldn't build or test the
   integrated owner without unsealing the factory or adding a `test-support` feature. ADR 0013 §6
   and ADR 0019 rejected both.
2. **A store trait would reopen fabrication.** Any implementor of a store trait could return
   `Applied`. ADR 0018 §13 also forbids a public storage or filesystem trait. The integrated owner
   therefore holds the concrete accepted `FsLayoutStore`. Fault injection uses test-owned file
   obstacles and in-crate `cfg(test)` switches, never a fake store.
3. **Types can't prove a restore (K-F10).** The owner must call `FsLayoutStore::open` itself and
   restore from the `Recovery` value returned by that same call, in the same function. Review
   checks this, and source review checks the single call site. It is not a type-level guarantee, and this ADR
   doesn't claim one.
4. **Reconciliation can't be observed in memory (K-F5, K-F9).** Both high-water marks are private.
   Agreement holds by construction (restore from the image, then advance in lockstep). Tests
   observe it only by decoding the test-owned primary file and through next-revision behavior.
   Adding a getter to either accepted crate would be an unauthorized API amendment (§11).

## Decision

### Root contract corrections, 2026-11-17

These clarifications take precedence over the indicative descriptions below.

- `Preserved.reservation_confirmed == false` means the wrapper has no successful reservation
  confirmation. It does not mean the reservation is absent from disk. Only `true` proves the
  reserve phase returned `Reserved`. Do not name this flag `reservation_landed`.
- Open may create the fixed lock file even when recovery later returns Blocked or locking
  fails. Preservation assertions compare primary and temp bytes; allow creation of the lock
  name, then verify it remains unchanged on subsequent opens. Refused commits after open
  still preserve all three names. V6 must use this rule rather than assuming open has no writes.
- K10 and the publication rule prohibit exposing the current pending or burned revision as a
  successful commit before `Applied`. Read-only config and pinned access may expose an already
  committed or restored revision. V15 must assert no pending revision escapes the interrupted
  call, rather than claiming all revision observations are absent.
- Every successful owner finish, including reserve-phase `NotApplied` and `Indeterminate`,
  clears `in_flight`. An error leaves it set and breaches immediately. Wording referring only
  to step 6 also includes the early finish calls in step 3.
- `fail_finish` must consume the token and join the same failure branch as a real finish error,
  not duplicate its poisoning code. An abandonment leaves `in_flight` set, with no successful
  finish, and is detected before the next mutation as specified.
- Stored public methods forward the configured owner's session operations, shared `config()`,
  `pinned()` and redacted status, with the entry check on every mutating operation. Expose no
  mutable or owned configured owner, no prepare/finish token API and no report injection.
- V13's Restored arm removes the test-owned prior primary before creating the directory obstacle.
  Remove only known test-owned entries, and preserve the prior bytes when a case needs them.
  V14 uses the same already-tested unreadable-primary mechanism after reservation.

### 1. Placement: new module `stored` in `kvm-keyboard-coordinator`

| Option | Verdict |
| --- | --- |
| **`src/stored.rs` in `kvm-keyboard-coordinator`, wrapping `ConfiguredCoordinator` and an owned `FsLayoutStore`** | **Chosen.** It is the only place where the integrated owner can be built and tested with the sealed software factory (K-F3). It reaches the configured owner only through two new crate-private methods (§9), so the lease and window logic are reused unchanged. |
| A child module `configured::stored` | Rejected. It would see every private field of `ConfiguredCoordinator`, including `held` and the raw coordinator. Two named crate-private methods are a smaller, reviewable surface. |
| A new crate (`kvm-configured-store`) | Infeasible without unsealing `SessionFactory` or adding a test-support feature (K-F3). Both are rejected by ADR 0013 §6 and ADR 0019 §10. |
| Inside `kvm-layout-store-fs` | Infeasible for the same reason. It would also invert the dependencies (store → session). |
| A store trait in `kvm-layout-store`, with the impl in `-fs` and a dev-only dependency in the coordinator | Rejected. It is forbidden by ADR 0018 §13. Any implementor could fabricate `Applied` (consequence 2). |
| A `#[cfg(test)]`-only stored module | Rejected. It would be test scaffolding, not an owner, and no reviewed non-test code path would exist for a later production ADR to start from. The chosen module is non-test code that, like `ConfiguredCoordinator`, is unreachable outside the crate's tests (K-F3). |

**Layering cost, stated plainly.** The session coordinator crate will link the std file adapter
in non-test builds. The code can't be reached without a non-test `SessionFactory`. A future
production factory therefore makes this module reachable and must re-review it, together with
B-D1 to B-D6 (§12).

### 2. Shape

```rust
pub struct StoredCoordinator<F: SessionFactory, const D: usize, const L: usize> {
    configured: ConfiguredCoordinator<F, D, L>,  // declared first: dropped before the lock
    store: FsLayoutStore<D, L>,                  // owns the lock for the wrapper's lifetime
    store_id: StoreId,                           // fixed at open, never changes (§3)
    origin: Origin,                              // Fresh | Restored, fixed at open
    in_flight: bool,                             // §6
    breached: bool,                              // §6
    #[cfg(test)] hooks: TestHooks,               // §8
}
```

Every field is private. No method returns `&mut` to `configured` or `store`, or returns either by
value. There is no `into_parts`, `store()`, `configured_mut()` or `Deref`. Because of the field
order, the owner that could write is always dropped before the lock is released.

### 3. Identity binding

**Instance.** `open` takes one `instance: u128` and passes it to exactly one of
`ConfiguredCoordinator::new(instance, factory)` or the crate-private
`ConfiguredCoordinator::restored(instance, factory, …)` (§9 A1). Each of those builds the
lifecycle and the `ConfigOwner` from that same value (ADR 0019 §2). No path pairs a coordinator
with an owner built elsewhere.

**Store.** `open` takes `dir: &Path` and calls `FsLayoutStore::open(dir)` **itself**. The returned
handle and the returned `Recovery` are consumed in that same function. The handle is moved into
the wrapper and never replaced. The `Recovery` is matched once and dropped. No method accepts a
`Recovery`, `StoreImage`, `FsLayoutStore`, `ReserveOutcome`, `WriteReport` or `PendingCommit`.

**`StoreId`.** `open` also takes `fresh_store: StoreId`, the caller's candidate identity.

- `Restorable { image, .. }`: `store_id = image.store()`. The candidate is **ignored**. A file's
  identity is never replaced.
- `Fresh { .. }`: `store_id = fresh_store`. It reaches disk at the first reserve whose read-back
  shows the reservation image, whether the result is `Reserved` or a `NotReserved` with the mark
  landed (K-F8). Because the candidate is fixed for the wrapper's lifetime, any image this wrapper
  causes to land carries it.
- Every `reserve` passes `store_id`. The adapter uses it only when it has no prior image.

No mapping exists between `instance`, `StoreId`, `ConfigRevision`, `Ticket`, a lease id or
`InventoryGeneration`, and none is printed. The wrapper exposes no getter for `store_id` in this
slice, because nothing consumes a `(store, revision)` pair yet (§12 R5). Tests check the binding by
decoding the test-owned primary file.

**Cross-instance limit (recorded, not enforced).** `instance` isn't persisted, so reopening with
a reused instance can't be detected. A `ConfigDraft` kept from an earlier instance that has the same
`instance` value would pass `WrongInstance`. Fresh instance sourcing is ADR 0016 §3's production
obligation. Tests use distinct constants, and negative control N1 (§10) demonstrates the hazard.

### 4. Open: Fresh, Restorable, Blocked

```rust
pub fn open(dir: &Path, instance: u128, factory: F, fresh_store: StoreId)
    -> Result<Self, StoredOpenError>;
pub enum StoredOpenError { Store(OpenError), Blocked(BlockReason), Restore(Rejected) }
```

These run in order. The first failure returns, and no coordinator exists afterwards.

1. `FsLayoutStore::open(dir)`. `Err(e)` returns `Store(e)`, which is `Busy`, `LockUnavailable` or
   `Io(kind)`. Nothing is read or written, and no directory is created (K-F7).
2. Match the recovery:
   - `Blocked(reason)`: **drop the handle**, releasing the lock, and return `Blocked(reason)`. No
     `ConfigOwner` is created, so commits stay impossible (ADR 0018 §9 item 1). The bytes are
     preserved because the adapter has no reset path. The wrapper never constructs `ConfigOwner::new`
     over a blocked store, because that would fabricate "nothing committed" and burn revisions
     against a file it can't write.
   - `Fresh { stale_temp }`: `ConfiguredCoordinator::new(instance, factory)`, with origin `Fresh`.
     A stale reservation-only temp is never read again and is truncated by the next `CreateTemp`.
     Its reservation was never exposed (ADR 0018 §8), so revisions may restart at 1.
   - `Restorable { image, .. }`:
     `ConfiguredCoordinator::restored(instance, factory, image.committed().map(|(r, l)| (r, *l)), image.reserved())`.
     `Err(Rejected::RestoreInconsistent)` can't happen after a strict decode
     (`reserved >= committed`). If it does, drop everything and return `Restore(_)`. Origin is
     `Restored`.
3. Construct the wrapper with `in_flight = false` and `breached = false`.

**Restored inventory is `None`.** The restored record has `inventory() == None` (K-F5), so `resume`
returns `InventoryNotCurrent` before and after any generation is advanced (ADR 0019 §4 step 3).
The **only** way to run a session after a restart is a new commit. That means a draft on
`Base::Revision(r)` against a current generation, written through §5. This slice has no path that
revalidates a restored record against inventory, because that would be a positive topology claim
(B3). Every restart therefore costs one recommit, possibly of an identical map, at a new revision.
That is the deliberate conservative cost.

**No durability claim at startup.** A `Restorable` result means the OS returned bytes that decode
strictly. It doesn't show that those bytes survived power loss, that they are the last `Applied`
content (a content-phase `Indeterminate` may be restored on a clean restart, ADR 0018 C9), or
anything for readiness. A restored revision gets no ledger mapping (ADR 0018 §9 item 2, ADR 0019
§8).

### 5. Commit: one call, the store's report, no caller report

```rust
pub fn commit(&mut self, draft: &ConfigDraft<D, L>) -> Result<StoredCommit, StoredRejection>;
pub enum StoredCommit {
    Committed(ConfigRevision),            // Reserved, then Applied: call-completed only
    Preserved { reservation_confirmed: bool }, // committed record unchanged
    Unsettled { phase: StorePhase },      // Indeterminate in Reserve or Content
}
pub enum StorePhase { Reserve, Content }
pub enum StoredRejection { Configured(ConfiguredRejection), Breached }
```

The steps run in order. **R** means a refusal returned with no mutation anywhere: coordinator,
owner, wrapper flags or any of the three file names.

1. **R** `Breached` if `breached`. Then the §6 in-flight check runs. It isn't a refusal: it breaches.
2. **R** `self.configured.prepare_commit(draft)`. A window closure (`CommitWindowClosed`, which
   covers every session phase, latch, poison and held lease) or any `Config(_)` rejection
   (`Unsettled`, `WrongInstance`, `CommitPending`, `RevisionMismatch`, `InventoryUnknown`,
   `InventoryMismatch`, `InUse`, `RevisionExhausted`) returns `Configured(_)` before any store
   call. On `Ok(pending)`, set `in_flight = true`. `R := pending.revision()`, and `R_nz` is
   `NonZeroU64::new(R.get())`. `None` there is impossible, but if it happens: finish with
   `NotApplied`, breach, and return `Breached`.
3. `self.store.reserve(R_nz, self.store_id)`:
   - `NotReserved`: `finish_commit(pending, NotApplied)`, then `Preserved { reservation_confirmed: false }`.
     The wrapper doesn't know whether the mark landed (K-F8, K-F9), so it always reports
     `false`. This means the revision **may** be reissued after a reopen, so it must never have been
     published. It wasn't (§7).
   - `Indeterminate`: `finish_commit(pending, Indeterminate)`, then
     `Unsettled { phase: Reserve }`.
   - `Reserved`: continue.
4. Copy the pending layout (`Layout` is `Copy`) from `self.configured.config().pending_layout(&pending)`.
   Take `owner_committed` from `self.configured.config().committed().map(|c| c.revision().get())`
   as a `NonZeroU64`. If `pending_layout` returns an error, which can't happen, finish with
   `NotApplied` (the content was never issued, so that is truthful), breach and return `Breached`.
5. `self.store.write_content(R_nz, owner_committed, &layout)` gives `report`. The grant from step 3
   is consumed here. The wrapper never calls `write_content` in any other place.
6. `self.configured.finish_commit(pending, report)`:
   - `Ok(Finished::Committed(r))` gives `Committed(r)`, `Ok(Preserved)` gives
     `Preserved { reservation_confirmed: true }`, and `Ok(Unsettled)` gives
     `Unsettled { phase: Content }`.
   - `Err(_)` can't happen, because the token was issued by the same owner in the same call. If it
     happens, the token is consumed, the pending slot stays set, and the store may already hold the
     content. Run the §6 breach and return `Breached`.
7. Clear `in_flight` only after step 6 returns `Ok`.

**Outcome truth table.**

| Reserve | Content | Owner finish | Disk committed (OS view) | Disk reserved | `R` reusable after reopen |
| --- | --- | --- | --- | --- | --- |
| not reached (window or config refusal) | – | none | unchanged | unchanged | no `R` was issued |
| `NotReserved` | – | `NotApplied`, burned in memory | unchanged | unchanged, or `R` | yes if the mark didn't land. It was never published. |
| `Indeterminate` | – | `Indeterminate`, unsettled | unchanged in content (ADR 0018 §7) | unknown | decided by recovery on reopen |
| `Reserved` | `Applied` | `Committed(R)` | `R`, the layout | `R` | no |
| `Reserved` | `NotApplied` | `NotApplied`, burned | unchanged | `R` | no |
| `Reserved` | `Indeterminate` | `Indeterminate`, unsettled | prior or `R` | `R` | no, under process-retained images |

**No session interleaving.** `commit` runs only inside the ADR 0019 commit window. That window
requires `Paused`, unlatched, unpoisoned, an empty slot and no lease. `commit` takes `&mut self` for
the whole sequence, so no session call, `failsafe` or observation loss can run between prepare and
finish. ADR 0019 allowed a latch during the pending window when the token was held across calls.
Here no such window is observable. A `failsafe` that arrives during a commit is processed after
`commit` returns. In software simulation that delay is the duration of two file replaces, and no
session exists then. A production design must decide whether blocking file I/O on the owner thread
is acceptable (§12 R6).

**One-shot tokens.** `PendingCommit` is created and consumed inside one `commit` call, and it never
leaves the stack frame. The adapter's content grant is likewise created and consumed inside the same
call. Neither can be replayed, stored or handed to a caller. A second content attempt at `R` is
impossible by the call structure. ADR 0018 Stage 2 already tests it at the adapter level.

### 6. Failure between store classification and owner finish

Any break between step 2 and step 6, whether a panic, an early return introduced by a bug or a
process kill, leaves the store in some OS-visible state and the owner with a pending slot that is
never finished (K-F5). Process death loses memory entirely, and the next open classifies the disk
(§7). For an in-process break:

- `in_flight` is set before the first store call and cleared only after a successful finish.
- At the **start of every public `&mut self` method** (`commit`, `resume`, `step`, `pause`,
  `failsafe`, `retry_cleanup`, `record_observation_loss` and `advance_inventory_generation`), if
  `in_flight` is set and `breached` isn't, the wrapper runs the **breach**:
  `self.configured.store_breach()` (§9 A2, which poisons and latches through the coordinator's own
  breach path), then sets `breached = true`. The session method then delegates normally. The
  latched lifecycle refuses `resume` with `Session(SafetyLatched)`. `commit` returns `Breached`.
  `advance_inventory_generation` still records the generation (ADR 0017 §4 never refuses it).
- A breached wrapper never calls the store again. The owner's pending slot (`CommitPending`) and
  the latch independently refuse every commit and every resume. There is no un-breach, no
  in-process recovery and no store `recover()`.
- A breach found inside `commit` (step 2's impossible `None`, step 4, step 6 `Err`) takes the same
  path in the same call.

This fails closed: the in-memory instance is dead. The on-disk state is whatever the completed
calls produced, and the next instance learns it from recovery. The integration does **not** try to
reconcile memory with a store that may be ahead of it, because the owner has no way to clear a
pending slot (ADR 0017 §4) and no way to adopt an on-disk revision in place.

**Indeterminate fencing.** After `Unsettled { .. }`, the owner is permanently `Unsettled`, so
`commit` and `resume` refuse with `Configured(Config(Unsettled))` before any store call. The adapter
is also `NeedsRecovery` and would refuse I/O itself (K-F8). The wrapper never calls
`FsLayoutStore::recover`. ADR 0018 §9 item 5's in-process replacement is **declined** in this
slice, for these reasons:

- A replacement owner with the same `instance` would accept drafts begun before the
  `Indeterminate`. The restored inventory starts at `None`, so a caller could re-advance to the old
  generation value and replay an old draft. That is a stale-draft path across an unknown store
  state.
- A replacement owner with a new `instance` would split the epoch from the lifecycle's (ADR 0016
  §3, ADR 0019 §2).
- Recovery is therefore a teardown and reopen (§7). An `Indeterminate` can only occur inside the
  commit window, with no lease (ADR 0019 §10 note), so that teardown never abandons a pinned session.

No `Unsettled` outcome latches the coordinator. The lifecycle stays `Paused`. Refusals come from
the owner, not from a safety latch.

### 7. Lock lifetime, teardown and reopen

- **Lock lifetime.** The lock is taken in `open` step 1, before any read (K-F7). It is held exactly
  as long as the wrapper exists, and released by dropping the wrapper. A `Blocked` or `Restore`
  error releases it before `open` returns. No method releases or re-takes it. A second `open` on
  the same directory while a wrapper is alive returns `Store(Busy)`, and the live wrapper is
  unchanged.
- **Teardown** is `drop` only. Rust can't refuse a drop, so a teardown that refuses unless clean
  would be fiction. Dropping while a lease is `Pinned` or `Retained`, while latched or while
  breached is allowed. Under ADR 0019 that is "recovery is a new instance". In software simulation
  the session object is dropped with the coordinator. A real native session dropped this way is a
  production concern (ADR 0013 B2), and it isn't addressed here.
- **Reopen** requires all of the following:
  - the previous wrapper has been dropped, otherwise the result is `Busy`,
  - a **fresh** `instance`, which review and tests enforce and types don't,
  - a candidate `StoreId`, used only if the directory classifies as `Fresh`.

  The reopened instance starts `Paused`, unlatched, with no lease and an origin of `Fresh` or
  `Restored`. It inherits nothing in memory from the previous instance: no latch, no poison, no
  lease, no drafts and no generation.
- **Disk agreement across a lease.** No commit can run while a lease is held (ADR 0019 J2, J5). An
  unsettled owner never acquires a lease. So while a lease is held, the on-disk committed record (OS
  view) is the record that lease pins. A reopen after any retained-lease teardown restores exactly
  the map the dropped session used, though with `inventory() == None`.

### 8. Test-only switches (in `stored.rs`, `#[cfg(test)]` only)

`TestHooks` contains:

- `between_phases: Option<Box<dyn FnMut()>>`: runs after `Reserved` and before `write_content`.
  The test supplies it, and it captures the test's own directory path. The wrapper never learns
  the path.
- `abandon_at: Option<AbandonPoint>` with `AfterPrepare | AfterReserve | AfterClassification`.
  At that point `commit` drops the `PendingCommit` without finishing it, leaves `in_flight` set and
  returns `Err(StoredRejection::Breached)` **without** breaching. That models a break that the
  *next* call must detect.
- `panic_at: Option<AbandonPoint>`: panics at that point, for one `catch_unwind` case (K-F12).
- `fail_finish: bool`: at step 6, consumes the token without calling `finish_commit`, then takes
  the step 6 `Err` branch in the same call. This is analogous to ADR 0019 W20.

No switch fabricates a `WriteReport`, a `ReserveOutcome` or a `Recovery`. Faults that come before a
commit call are file obstacles the test creates itself (§10).

### 9. Minimum amendments to accepted APIs

| # | Amendment | Where | Why it is minimal |
| --- | --- | --- | --- |
| **A1** | Add `pub(crate) fn restored(instance, factory, committed: Option<(NonZeroU64, Layout<D, L>)>, reserved: u64) -> Result<Self, Rejected>`, the body of today's `test_restored` as non-test code. `test_restored` stays and delegates to it, so existing tests are untouched. | `configured.rs` | ADR 0019 §2 limited restored owners to tests because production `restore` was unwired (B-D4). Its identity argument still holds: the same `instance` builds both owners. It is crate-private, and its only non-test call site is `StoredCoordinator::open`. Source review checks that. |
| **A2** | Add `pub(crate) fn store_breach(&mut self)`, which calls `self.coordinator.breach(None)`. | `configured.rs` | `stored` is a sibling module and can't reach the private `coordinator` field (K-F4). This exposes only the existing poison and latch path, with no new transition. |
| **A3** | Move `kvm-layout` from `[dev-dependencies]` to `[dependencies]`. Add `kvm-layout-store` and `kvm-layout-store-fs` path dependencies. | coordinator `Cargo.toml` | A1's signature names `Layout` (K-F11). The store crates are needed for `StoreId`, `BlockReason` and `FsLayoutStore`. The lockfile gains no package node: two names are added to the coordinator's dependency list, and `kvm-layout` is already listed. |
| **A4** | Wording only. ADR 0019 §10 and W23's "no store crate" applies to `kvm-keyboard-coordinator` **except** these two crates, used only by `stored`. ADR 0018 §9 item 1's "storage adapter" caller is read as "the integration that owns the adapter handle and its lock, in the same function as `open`". | ADR 0019, ADR 0018 (root edits on acceptance) | The adapter crate itself can't construct the configured owner (K-F3, and ADR 0019's no-existing-owner rule). No behavior changes. |

**Not amended, and why.**

- `kvm-committed-config`, `kvm-layout-store` and `kvm-layout-store-fs` stay byte-identical. No
  getter is added for reservation, `StoreId`, image or adapter state. With such getters,
  reconciliation could be asserted in memory, but each one is a new public claim surface on an
  accepted crate. File decoding in tests gives the same evidence.
- `ConfiguredCoordinator::finish_commit(…, WriteReport)` stays public. Anyone holding a
  `ConfiguredCoordinator` can still script `Applied`, and that is the accepted ADR 0019 harness.
  `StoredCoordinator` never exposes its inner one. Making the scripted methods `pub(crate)` or
  sealing them before any non-test factory exists is root follow-up R4, not part of this slice.
- `Recovery` and `StoreImage` stay publicly constructible (K-F10). Sealing them would invert
  dependencies or change accepted Stage 1 types.

**Glue that can't be expressed safely without a separately reviewed amendment:**

- In-process recovery after `Indeterminate` (§6). It needs either fresh-epoch replacement of the
  whole coordinator, which is a lifecycle question, or an owner API that invalidates outstanding
  drafts.
- Using a restored layout for a session without recommitting (§4). It needs an inventory or
  topology evidence owner (B3).
- Publishing `(StoreId, ConfigRevision)` externally. It needs B-D1 and B-D2, because otherwise a
  `Committed(r)` can roll back after power loss on the `RenameMayRevert` profile and `r` can be
  reissued.
- Telling a planner refusal apart from an I/O failure (K-F9). It needs an adapter API change.

### 10. Invariants and acceptance matrix (`src/tests/stored.rs`, software only)

**Invariants.** These are checked after every public call in every new test, in addition to ADR
0019 J1 to J8, which apply to the inner coordinator.

- **K1 Identity.** A draft from another wrapper (a different instance) is refused with
  `Configured(Config(WrongInstance))` when the window is open, with no I/O.
- **K2 Store binding.** Whenever a primary exists, its decoded `store()` equals the binding: the
  file's identity for `Restored`, or the candidate for `Fresh`. It never changes during a wrapper's
  lifetime, and never across reopens of the same directory.
- **K3 No caller report.** No public `StoredCoordinator` method takes or returns a `WriteReport`,
  `PendingCommit`, `ReserveOutcome`, `Recovery`, `StoreImage`, `FsLayoutStore` or
  `&mut ConfiguredCoordinator`. Source review and V22 check this.
- **K4 Finish in the same call.** After every `commit` return, `config().has_pending_commit()` is
  false, unless the wrapper is breached or a §8 abandonment switch fired.
- **K5 Disk and memory agreement.** If the wrapper isn't breached and is settled: when
  `config().committed()` is `None`, the primary is absent or decodes with committed `none`. When it
  is `Some((r, map))`, the primary decodes to committed `(r, map)`, with the layout compared display
  by display and edge by edge.
- **K6 High-water.** The decoded `reserved` is at least every revision returned in `Committed`, and
  at least the burned revision of every `Preserved { reservation_confirmed: true }` outcome. No
  revision value is exposed for that outcome, so tests infer it from the next `Committed`, which
  must be strictly greater. Across reopens in one test run, without power loss, no revision returned as `Committed`
  is ever returned again as `Committed` for a different layout.
- **K7 Lease freezes disk.** While `pinned()` is `Some`, the primary's bytes equal those captured
  when the lease was taken.
- **K8 Session calls do no I/O.** The snapshot of all three names (presence and bytes) is unchanged
  across `resume`, `step`, `pause`, `failsafe`, `retry_cleanup`, `record_observation_loss` and
  `advance_inventory_generation`.
- **K12 Rejection immutability.** Ordinary rejected operations preserve wrapper flags, configured
  state and all three names. Detecting an abandoned in-flight commit is explicitly a breach
  transition, not an immutable rejection.
- **K13 Publication.** No pending or burned revision is returned as a successful commit before
  the store reports `Applied` and the owner successfully finishes. Shared reads of an earlier
  committed or restored record remain allowed.
- **K14 Interrupted finish.** An unfinished commit leaves `in_flight` set. The next mutating call
  poisons and latches before delegation, and no later call performs store I/O in that wrapper.
- **K9 Refusal immutability.** Every `Err(Configured(_))`, and every `Err(Breached)` on a wrapper
  that was already breached, leaves the snapshot, the ADR 0019 no-mutation view and the wrapper
  flags unchanged.
- **K10 No early publication.** No pending or burned revision is returned as a successful commit
  before `Applied` and owner finish. Shared reads may expose earlier committed or restored
  revisions. `Debug` never prints revision values.
- **K11 Restored refusal.** For `origin == Restored`, until the first `Committed`,
  `config().committed().inventory()` is `None` and `resume` returns `InventoryNotCurrent` for any
  readiness that passes the lifecycle dry run.

**Snapshot helper.** It reads the three names in the test-owned directory. For each it records
absent, a directory, or the file's bytes. It never writes.

**Temp directories.** Each test creates a unique directory under `std::env::temp_dir()` with
`create_dir`. The name is the process id, the test name and an in-test counter, and an existing name
is a failure, never a reuse. A guard drops the wrapper **before** cleanup. Cleanup removes only the
three names and any obstacle the test created, then calls `remove_dir`, which isn't recursive. A
non-empty directory fails the test loudly. `remove_dir_all` is never used. No test uses a path it
didn't create.

| # | Scenario | Required outcome |
| --- | --- | --- |
| V1 | Fresh open | `Fresh`, origin `Fresh`. `resume` gives `Config(NothingCommitted)`. The directory contains only the lock name. The factory is never invoked. |
| V2 | Fresh with a stale reservation-only temp (written by the test through the public encoder) | Opens `Fresh`. The first commit is revision 1 under the candidate identity, and the stale temp has been replaced. |
| V3 | First commit and cycle | G1 is advanced, then a draft with `Uncommitted`/G1 gives `Committed(r1)`. The decoded primary has store = candidate, reserved 1, committed (1, map). `resume` pins r1, the session cycles to `DrainedConfirmed` and the lease is released (ADR 0019 W4). A second commit gives r2. K1 to K11 and J1 to J8 hold after every call. |
| V4 | Restorable reopen | Drop, then reopen with a new instance and a **different** candidate. The decoded store is unchanged (candidate ignored). Committed is r2, and `inventory() == None`. `resume` gives `InventoryNotCurrent` before and after G1. A draft on `Revision(r2)`/G1 commits r3, and `resume` then pins r3. |
| V5 | Restorable, reservation only | A primary with committed `none` and reserved `h` (test-encoded). `Uncommitted`/G commits at `h + 1`. |
| V6 | Blocked, one case each | Future version, CRC mismatch, truncation, zero length, foreign magic, primary absent with a temp holding committed content, and the primary name being a directory. Each gives `Err(Blocked(reason))` with the matching reason and no coordinator, and the snapshot is byte-identical. An immediate second `open` returns the same `Blocked`, not `Busy`, which proves the lock was released. |
| V7 | Busy | A live wrapper plus a second `open` gives `Store(Busy)`. The live wrapper's status and the snapshot are unchanged. After dropping it, `open` succeeds. |
| V8 | Missing directory | `Store(Io(NotFound))`, and the directory still doesn't exist afterwards. |
| V9 | Window | Commit during `Preparing` (every sub-stage), `Sharing`, `Draining`, retained `cleanup_failed` (C17), latched (C11) and breached gives `CommitWindowClosed`, or `Breached` where breached. K9 holds, and so does K7 while pinned. |
| V10 | Config refusals | `RevisionMismatch` (a stale draft after a commit), `InventoryMismatch`, `InventoryUnknown`, `WrongInstance` (K1), `Unsettled` (after V13), and `RevisionExhausted` (a restored primary with `reserved = u64::MAX`): each refused with K9 holding and the primary bytes unchanged. |
| V11 | Reserve `NotReserved` | The test creates a directory at the temp name before `commit`, so `CreateTemp` fails. Result: `Preserved { reservation_confirmed: false }`, the snapshot apart from the obstacle is unchanged, and the owner is still settled. Remove the obstacle. The next commit in this instance commits at `R + 1`. In a separate run, drop and reopen after the `NotReserved` instead: the next commit is exactly `R`, which demonstrates that an unpublished revision may be reused. |
| V12 | Content `NotApplied` | `between_phases` creates a directory at the temp name. Result: `Preserved { reservation_confirmed: true }`. The decoded primary has reserved `R` and the prior committed record. After removal the next commit is `R + 1`. After a reopen with a new instance it is also `R + 1`, never `R`. |
| V13 | Reserve `Indeterminate` | On a store opened `Fresh`, the test creates a directory at the primary name before `commit`. `ReplacePrimary` fails and the read-back is `Unreadable`, giving `Unsettled { phase: Reserve }`. After that, `commit` and `resume` give `Config(Unsettled)`, the lifecycle is `Paused` and unlatched, and K8 and K9 hold for any later calls. Drop, remove the obstacle and reopen: the result is `Fresh { stale_temp: true }`. Repeat on a `Restored` store: the reopen with the obstacle present is `Blocked(Unreadable)`. |
| V14 | Content `Indeterminate` | `between_phases` removes the primary file and creates a directory at that name. Result: `Unsettled { phase: Content }`. Reopen with the obstacle present gives `Blocked(Unreadable)`. After the test removes it, the primary is absent and the temp holds content, giving `Blocked(PrimaryMissingWithAmbiguousTemp)`, with bytes preserved and no owner. This records that a content `Indeterminate` can block startup until B-D5. |
| V15 | Abandonment | For each `AbandonPoint`: `commit` returns `Breached`. The **next** call of each kind breaches: the coordinator is poisoned and latched, `resume` gives `Session(SafetyLatched)`, and `commit` gives `Breached` with no I/O. `has_pending_commit()` is true. Drop, then reopen with a new instance gives disk truth: `AfterPrepare` gives the prior state, and the next commit is `R`. `AfterReserve` gives a reservation-only image, and the next commit is `R + 1`. `AfterClassification` with content `Applied` gives `Restored` at `R` with the new map. No revision value was observable before reopen (K10). |
| V16 | Finish failure in the same call | `fail_finish` gives `Breached` in that call, poisoned and latched. The decoded primary shows `R` committed. The owner's committed record is still the prior one, and there is no `Committed` anywhere. Reopen restores `R`. |
| V17 | Unwind | `panic_at(AfterClassification)` under `catch_unwind(AssertUnwindSafe(..))`. The next call breaches, as in V15. |
| V18 | Lease freezes disk, and teardown with a retained lease | Run a full cycle and the retained rows C12, C17, C11 and C20. K7 holds throughout, and `commit` gives `CommitWindowClosed`. Drop while retained, then reopen: `Restored` at the pinned revision with the identical map, unlatched, no lease, `inventory() == None`. |
| V19 | Cross-instance draft | A draft from instance A, presented to instance B after a reopen, gives `WrongInstance`. **Negative control N1:** reopen with the *same* instance A, and A's old draft on `Revision(r)` is accepted after the generation is advanced back to its value. The test is labelled as the recorded ADR 0016 §3 hazard, not as a guarantee. |
| V20 | Sequences | 64 seeds × 48 operations, using in-crate xorshift with no clock. The operations are the ADR 0019 W21 session operations plus: begin and stage a draft, `commit`, advance the generation, arm one V11/V12/V13 obstacle, and drop and reopen with the next fresh instance. A `Blocked` reopen ends the seed. After every operation: J1 to J8 and K1 to K11 hold, with no panic. Every `Committed` revision is greater than every earlier `Committed` revision in that seed. |
| V21 | Redaction | `Debug` of `StoredCoordinator`, `StoredStatus`, `StoredCommit`, `StoredRejection`, `StoredOpenError` and `Origin`, in every reachable state, with instance `u128::MAX`, `StoreId` `u128::MAX - 1`, generation `u64::MAX` and a unique temp path segment. None of those values, the path or any revision appears. |
| V22 | Static | The normal `cargo tree -p kvm-keyboard-coordinator -e normal` workspace set is exactly `kvm-agent-model`, `kvm-keyboard-route` (and its existing dependencies), `kvm-committed-config`, `kvm-layout`, `kvm-layout-store` and `kvm-layout-store-fs`, with no `windows*`, readiness, API or agent crate. `cargo tree -p kvm-agent` contains none of them. The `Cargo.lock` diff adds no `[[package]]` and only the two names in the coordinator entry. Source review: A1 has exactly one non-test call site (`StoredCoordinator::open`); `stored.rs` contains no `std::fs`, `std::env` or path literal outside `cfg(test)`; and K3 holds. |
| V23 | Preservation | ADR 0019 W1 to W24 and ADR 0013/0015 C1 to C41 pass unmodified. The tests of `kvm-committed-config`, `kvm-layout-store` (including its crash matrix), `kvm-layout-store-fs` (including its kill loop), `kvm-agent-readiness`, `kvm-agent-model`, `kvm-keyboard-route`, `kvm-layout` and `kvm-agent` pass unchanged, including doctests. |

`StoredStatus` is `{ configured: ConfiguredStatus, origin: Origin, writes: WriteView }`, where
`Origin = Fresh | Restored` and `WriteView = Open | Unsettled | Breached`. It has no revision,
store, path, durability or authority field, and no conversion to any API type.

No new test spawns a process or thread, sleeps, reads a clock, opens IPC, enables
`native-injection` or `test-support`, touches `kvm-agent`, or uses any path other than its own
temp directory.

### 11. Crash and process-interruption limits

- **What is tested.** In-process abandonment at three points (V15 to V17) models the in-memory half
  of a crash. The files are left exactly as the completed std calls left them in the OS view.
  Recovery of those files on reopen is tested end to end through the real adapter.
- **What is inherited, not re-proved.** Process-kill classification of the file protocol comes from
  ADR 0018 Stage 2's kill loop. The modeled `DirSynced` and `RenameMayRevert` power-loss behavior
  comes from the Stage 1 crash matrix. This slice adds no process kill.
- **What is not covered.** Power loss, Windows rename rollback (B-D1), physical acceptance (B-D2),
  the Apple directory flush (B-D3), unsupported filesystems (B-D6), and non-cooperating writers. The
  adapter re-reads nothing before `reserve` (K-F8), so an external edit of the primary between
  calls is silently replaced by the next successful replace. With an advisory lock, that is outside
  the model. Every `Committed(r)` is call-completed only. Under `RenameMayRevert`, `r` can roll back
  and be reissued after power loss. That is why no `(store, revision)` pair is published (§9).

### 12. Implementation scope (GLM)

Allowed:

- `crates/kvm-keyboard-coordinator/Cargo.toml`: A3 and nothing else.
- `crates/kvm-keyboard-coordinator/src/lib.rs`: `pub mod stored;`, re-exports of `StoredCoordinator`,
  `StoredCommit`, `StorePhase`, `StoredRejection`, `StoredOpenError`, `StoredStatus`, `Origin` and
  `WriteView`, and one crate-docs paragraph restating §4's no-durability and §6's fail-closed rules.
  No other change.
- `crates/kvm-keyboard-coordinator/src/configured.rs`: A1 (with `test_restored` delegating to it)
  and A2 only. No change to any existing method body, transition, `Debug`, status or public
  signature.
- `crates/kvm-keyboard-coordinator/src/stored.rs` (new): §2 to §8.
- `crates/kvm-keyboard-coordinator/src/tests/stored.rs` (new), its `mod` line in
  `src/tests/mod.rs`, and the temp-directory guard and snapshot helpers there.
- `Cargo.lock`: only the two names in the coordinator's `dependencies`. Diff the file before and
  after to confirm.

Forbidden: every other crate, including `kvm-committed-config`, `kvm-layout`, `kvm-layout-store`,
`kvm-layout-store-fs`, `kvm-agent*` and `kvm-keyboard-route`. Also forbidden: the root
`Cargo.toml`, `scripts/` (every package is already listed), docs, ADRs, the index, progress and the
reuse register. Also forbidden:

- any production, default, per-user, home, `APPDATA`, XDG or legacy path, and any `std::env` path
  lookup outside the test temp root,
- any direct `std::fs` call in non-test code, since all I/O goes through `FsLayoutStore`,
- any public method that takes a report, token, recovery, image or store, and any `&mut` or owned
  access to the inner coordinator or store,
- any call to `FsLayoutStore::recover`, and any in-process owner replacement,
- any getter for `StoreId`, reservation or adapter state,
- any readiness, ledger, API or agent type, and any `Prerequisite::Confirmed` outside the existing
  labelled fixture,
- any non-test `SessionFactory`, any `unsafe`, thread, process, clock or IPC, and any file reset,
  repair, delete or rename outside the test guard.

Validation, on Windows and on Linux (WSL, with `std::env::temp_dir()` on the Linux filesystem, not
`/mnt/c`):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-keyboard-coordinator`
- strict `cargo clippy --locked --offline -p kvm-keyboard-coordinator --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-committed-config -p kvm-layout -p kvm-layout-store -p kvm-layout-store-fs -p kvm-agent-readiness -p kvm-agent-model -p kvm-keyboard-route -p kvm-agent`, unchanged, including doctests
- the V22 tree and lockfile checks
- `scripts/check-rebuild.*`, including Apple cross-clippy, which compiles only and is not an
  Apple run
- `git diff --stat`, which must list only the allowed paths
- after the test run, a check that no `kvm-*` directory created by these tests remains under the
  temp root

**Stop conditions.** The GLM must stop and report instead of improvising if any of these happens:

- On some platform a rename onto a directory succeeds, or a directory read-back isn't
  `Unreadable`. In that case V13 and V14 can't be injected, and substituting permission tricks,
  read-only attributes or ACLs needs an amendment.
- Any test needs a getter on an accepted crate.
- A1 can't be made non-test without changing `test_restored`'s behavior.
- The lockfile diff exceeds the two names.
- V20's runtime exceeds about 60 s on either host. Report the measured time. Don't lower the
  bound unilaterally.
- Any assertion seems to need a durability or readiness claim.

## Consequences

### Acceptance record, 2026-11-17

Independent Opus review found no correctness blockers at `1a28ceb`. Root corrected duplicate
invariant identifiers, qualified the shared-checker coverage claim and changed the claimed
single-call-site test to source-review evidence. Comments now describe token drop on return.
Focused tests additionally check content-Indeterminate refusals, continued writer-lock ownership
while Unsettled, store identity across helper reopens and distinct redaction-test instances.

Root's full Windows and native WSL rebuild scripts passed at the checkpoint. After correction,
105 coordinator tests pass on each host, strict host lint and installed Apple cross-clippy pass,
and formatting is clean. This acceptance covers call-completed software behavior only.

Remaining coverage limits: not every forwarded method is separately exercised as the first
abandonment detector, though source review checks their common entry call. The reserve-phase
finish-error branch lacks fault injection. V10's InventoryUnknown setup deliberately reuses an
instance to create that otherwise inaccessible draft, the same hazard labelled N1. V20 measures
no minimum successful-commit count, and its separate reopen path derives the binding from disk.
Busy while breached is not separately tested. Windows locked-file snapshots observe presence,
not bytes. External non-cooperating writers and physical durability remain excluded.

The K11 restored-refusal row uses the readiness fixture, not every readiness combination.
K1 is tested per row, K3 by review, K4 on commit, K8 on session calls and K14 in abandonment
cases. Neither the shared checker nor test success is a claim that all invariants run at runtime
after every operation. Production factory work must re-review scripted configured commits,
drop behavior with retained sessions and synchronous storage blocking the owner thread.

- The configured owner's commits are reported by the store handle it owns, never by its caller. Its
  restores come only from that handle's own recovery under the held lock. Every prepared token is
  finished in the same call, or the instance is fenced. Revisions are exposed only after `Applied`.
- Startup classifies a directory into one of three states. A fresh store gets a new owner. A
  restorable store gets an owner that refuses sessions until a recommit. A blocked store gets no
  owner, and the lock is released.
- `Indeterminate`, abandonment and finish failure all fail closed in memory. The only resolution is
  teardown and reopen with a new instance. A content `Indeterminate` may leave the store blocked
  until B-D5.
- Cost: one module, two crate-private methods, two lockfile names, one `FsLayoutStore` per owner,
  two whole-file replaces per commit, and a mandatory recommit after every restart. The session
  crate now links the std file adapter.
- Nothing in the running agent changes. No readiness fact becomes confirmable, and nothing reaches a
  real or production path.

### Tradeoffs

| Choice | Chosen | Rejected and why |
| --- | --- | --- |
| Commit shape | One call: prepare, reserve, content, finish | Split calls would leak the token and the revision across calls, and would let a session or latch interleave. |
| Store binding | Open inside the constructor, concrete type | An injected `Recovery` or store, or a trait, lets a caller fabricate a restore or `Applied` (K-F10). |
| After `Indeterminate` | Unsettled until teardown and reopen | In-process recovery reopens the stale-draft and epoch problems (§6). |
| Blocked store | No owner, lock released | `ConfigOwner::new` over a blocked store fabricates "nothing committed". |
| Restored record | Refuse sessions until a recommit | Revalidating it is a positive topology claim (B3). |
| `NotReserved` mark | Always reported as `reservation_confirmed: false` | The adapter can't tell (K-F9). Reporting it conservatively forbids publishing a revision that may be reused. |
| Reconciliation evidence | Decoding the file in tests | Getters would amend accepted crates for test convenience. |

### Root follow-ups

- [ ] R1: root review of this contract. If accepted, apply the A4 wording to ADR 0019 §10/W23 and
  ADR 0018 §9 item 1, update the index and progress, and record ADR 0018 §9 item 5 as declined for
  this slice.
- [ ] R2: delegate §12 to GLM. Run host and WSL validation and an independent acceptance review.
- [ ] R3: B-D5 (explicit reset or repair) is now on the startup path, because a content
  `Indeterminate` can block it (V14).
- [ ] R4: before any non-test `SessionFactory` exists, make `ConfiguredCoordinator`'s scripted
  `prepare_commit` and `finish_commit` `pub(crate)` or seal them, so that `StoredCoordinator` is
  the only commit path.
- [ ] R5: decide whether a `(StoreId, ConfigRevision)` pair is ever exposed, and only after B-D1 and
  B-D2.
- [ ] R6: decide whether blocking storage I/O may run on the owner that also handles `failsafe` and
  observation loss in production, or whether storage needs its own executor with the same
  one-call token rules.
- [ ] R7: an inventory or topology evidence owner (B3) that could revalidate a restored record,
  replacing the mandatory recommit.
- [ ] R8: carry ADR 0019 §8's rules forward. A future `set_config_revision` runs in the same call as
  `StoredCommit::Committed`. A restored revision gets no ledger mapping.
