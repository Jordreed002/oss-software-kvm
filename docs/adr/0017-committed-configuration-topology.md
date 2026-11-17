# ADR 0017: Committed configuration topology owner

- **Status:** Accepted pure in-memory component, 2026-11-17.
  This is a contract for one pure, software-only component that
  addresses [ADR 0016](0016-readiness-and-authority-evidence.md) blocker **B2** in part. It gives
  committed configuration revisions their semantics and one in-memory transaction owner. It
  authorizes no durable storage, no restore from disk, no migration, no observed inventory, no
  enrollment, no readiness confirmation, no local-API command support, no agent, coordinator or
  ledger wiring, no native API and no change to any accepted crate. `kvm-agent` keeps its
  read-only behavior: `InputDestination::Unknown`, every prerequisite `Unconfirmed`, and
  `Unsupported` mutations.
- **Date:** 2026-11-17

## Context

ADR 0016 needs a `ConfigRevision` source and a committed layout before its `Configuration` and
`Topology` facts can ever be checked. No rebuild component owns either. The plan describes the
user-facing behavior: *Apply works on a draft: pause, validate inventories, synchronize and confirm a
revision, commit, then offer Resume. Failure preserves the previous committed map.*

These facts come from the actual sources at `c7b7519`. The design depends on each one.

| # | Fact | Source |
| --- | --- | --- |
| F1 | `LayoutDraft<D, L>` validates every `add_display` and `add_link` before mutating and leaves the draft unchanged on error. It is `Clone + Copy + Debug`, not `PartialEq`. `build(self) -> Layout<D, L>` never fails. | `kvm-layout/src/draft.rs` |
| F2 | `Layout<D, L>` has no public constructor or mutator. Its only constructor is crate-private `from_validated`, reached through `build`. It is `Clone + Copy + Debug`, not `PartialEq`. Read access is `display_count`, `link_count`, `display(key)`, `displays()`, `edge_link(key, edge)` and `cross`. | `kvm-layout/src/layout.rs` |
| F3 | The derived `Debug` of `Layout`, `LayoutDraft`, `DisplayKey` and `HostId` prints full host and display IDs and rectangles. `LayoutError`'s `Display` prints host and display IDs in hex. | `kvm-layout` derives, `error.rs` |
| F4 | `kvm-layout` is `no_std` outside tests, has no dependencies and no allocation. ADR 0006 records that installed display-inventory synchronization is later work. | `Cargo.toml`, ADR 0006 |
| F5 | `kvm_agent_readiness::ConfigRevision(pub u64)` must strictly increase through `set_config_revision`, which demotes all seven facts. `Configuration` means "validated for session use, read back from the agent's own store". `Topology` means "validates against displays seen in the current `HostEpoch`". Neither has a public confirm path. | `kvm-agent-readiness/src/lib.rs`, ADR 0016 §1, §3, §4 |
| F6 | `kvm_agent_api::Revision` is the snapshot revision. The schema says it is not a configuration revision, and future settings commands need a separate configuration revision. The only revision precondition today is Resume's `expected_revision`. | `kvm-agent-api/src/message.rs`, `local-api-schema.md` |
| F7 | The agent contract makes the agent the only writer of committed configuration. A webview owns drafts only. It requires draft/validate/commit transactions with expected revisions and atomic durable writes, and applying layout only after inventories and peer revision confirmation agree. Stop/edit/validate/restart is acceptable at first. | `agent-contract.md` |
| F8 | Legacy `kvm-config::TopologyConfig` stores `DisplayPlacement { display_id, x, y }` with no width, height or host, and `TopologyLink` by display ID only. Legacy `DisplayId` is a 16-byte value, while `kvm_layout::DisplayId` is a nonzero host-scoped `u64`. `device_route_revision` versions device routes only. `FileConfigStore` uses temp file, backup and rename. | `kvm-config/src/model.rs`, `store.rs`, `kvm-types/src/id.rs` |
| F9 | `kvm-config`, `kvm-topology` and `kvm-security` are legacy reference crates outside `scripts/check-rebuild.*`. ADR 0003 approves no legacy part implicitly. ADR 0005 identity storage is cancelled. | ADR 0003, ADR 0016 S9 |
| F10 | `Lifecycle` exposes `phase()`, `permits_admission()` and `is_latched()`, but nothing outside it observes them today. `kvm-agent` depends on neither the coordinator nor the readiness ledger. | `kvm-agent-model`, ADR 0013, ADR 0016 R25 |

So a committed layout can't be converted from legacy configuration (F8). It can't be checked
against real displays (F4, B3). Its durability can't be proven (F7, no store). What can be built
now is the owner of *which* validated layout is committed at *which* revision, and of the rules a
draft must pass to replace it.

## Decision

### 1. Scope: one in-memory owner of committed layout revisions

Add a new crate `crates/kvm-committed-config`. It holds one optional committed record, at most one
pending commit and at most one use lease. It is single-owner (`&mut self`), with no threads,
synchronization, I/O, clock, allocation, `unsafe` or features. It is `no_std` outside tests, like
`kvm-layout`.

In this slice the committed configuration holds **only** a `kvm_layout::Layout`. Keyboard,
failsafe, clipboard, startup, network and peer settings aren't modeled. Adding a section later
needs an amendment, and every section must share the single `ConfigRevision` so one revision names
one whole configuration.

This owner proves:

- a committed layout satisfies every ADR 0006 geometry rule, by construction (F1, F2),
- each committed revision is unique within the instance and strictly increasing,
- a commit applies only to the exact revision and inventory generation the draft was based on,
- no commit happens while the committed layout is leased for use, or while another commit is
  pending, and
- a rejected or failed commit leaves the previous committed record exactly as it was.

This owner never proves, and must keep `Unconfirmed`:

- durability or read-back from any store (ADR 0016 `Configuration`),
- that the layout matches displays actually present on any host (ADR 0016 `Topology`, B3),
- that any peer has the same revision (B4), that any host in the layout is enrolled or trusted
  (B1), which host is local, or any permission,
- that the lifecycle has drained, that input is quiescent, or any input authority or
  `InputDestination` (B5). The lease (§5) is a fence the caller must honor. It is not evidence.

### 2. Identifiers and anchors

| Type | Representation | Rule |
| --- | --- | --- |
| `ConfigRevision` | `NonZeroU64` newtype, private field, `get() -> u64` | Issued only by the owner. The first revision is 1. Never reused within an instance. Gaps are allowed (§4). No public constructor. |
| `InventoryGeneration` | `NonZeroU64` newtype, `new(u64) -> Option<Self>` | Supplied by the caller through `advance_inventory_generation`. Strictly increasing, else `NotNewer`. Starts unknown. |
| `Base` | `enum { Uncommitted, Revision(ConfigRevision) }` | The exact committed state a draft expects to replace. |

`ConfigRevision` is a configuration revision. It isn't a snapshot revision, a device-route
revision, a trust revision or a `HostEpoch`. The crate defines no `From`, `Into` or `as` path
between it and `kvm_agent_api::Revision`, `kvm_agent_readiness::ConfigRevision` or any legacy
field. A future integration ADR maps it to the ledger explicitly and names that mapping (§9).

`InventoryGeneration` is a fence value, not an inventory. It carries no display list. Advancing it
says only "whatever inventory a draft was prepared against may have changed". The caller can pass
any value, so it proves nothing about real displays. The running agent has no caller that advances it in this slice. Public callers can supply
a generation and begin a draft, but that supplies no evidence of observed inventory. That is the intended conservative result until
B3 supplies an observed source. A future inventory owner may fold several hosts' observations into
the one generation. Peer synchronization stays outside it.

### 3. Drafts: validate before mutate, exact base

```rust
pub fn begin_draft(&self, expected: Base, expected_inventory: InventoryGeneration)
    -> Result<ConfigDraft<D, L>, Rejected>;
```

`begin_draft` rejects, in this order, `Unsettled` (§6), `RevisionMismatch` when `expected` isn't
the current committed state, `InventoryUnknown` when no generation has been set, and
`InventoryMismatch` when `expected_inventory` isn't the current one. It takes `&self`. It never
mutates the owner and keeps no table of open drafts, so any number of drafts can exist without the
owner using more memory.

A `ConfigDraft` holds the owner instance, the `Base`, the `InventoryGeneration` and an **empty**
`LayoutDraft`. Its fields are private, and only the owner constructs one. It forwards
`add_display`, `add_link`, `display_count`, `link_count` and `display(key)` to the inner draft
and returns `LayoutError` unchanged. Every edit therefore validates before it mutates (F1). It
exposes `base()` and `inventory()` and has no setter for either. There is no rebase. A draft based
on an old revision can never be moved onto a newer one, because that would silently apply edits
made against a map the user no longer sees.

A commit replaces the whole layout. Drafts start empty and the caller restates the complete
layout. A "start from committed" convenience is deferred. It would have to rebuild through the
same public `add_*` calls from `displays()` and `edge_link()`, never by copying private state, and
it needs its own review.

`ConfigDraft` is `Clone`. A clone can't do harm because every commit re-checks the base, so
replaying an already committed draft is rejected with `RevisionMismatch`.

### 4. Two-phase commit and the persistence boundary

The only way to change the committed record is two calls:

```rust
pub fn prepare_commit(&mut self, draft: &ConfigDraft<D, L>) -> Result<PendingCommit, Rejected>;
pub fn finish_commit(&mut self, pending: PendingCommit, report: WriteReport) -> Result<Finished, Rejected>;
```

(`PendingCommit` is an owned token, not a borrow of the owner. The shapes are indicative.)

**`prepare_commit`** borrows the draft, so the caller keeps it on any outcome. It checks, in this
order, and on the first failure returns the reason with **no** mutation:

1. `Unsettled` (§6),
2. `WrongInstance`: the draft's instance isn't this owner's,
3. `CommitPending`: another commit is pending,
4. `RevisionMismatch`: the draft's base isn't the current committed state,
5. `InventoryUnknown` or `InventoryMismatch`: the draft's generation isn't the current one,
6. `InUse`: a use lease is outstanding (§5),
7. `RevisionExhausted`: the next revision would overflow `u64`.

Then, in one step, it copies the inner `LayoutDraft` (it is `Copy`), calls `build()`, reserves the
next revision by advancing the reservation high-water mark, and stores the built layout in the
owner's single pending slot. It returns a `PendingCommit` token holding the instance and the
reserved revision. The token is not `Clone` or `Copy`, and `finish_commit` consumes it. It exposes
`revision()`. The owner exposes `pending_layout(&PendingCommit) -> Result<&Layout, Rejected>` so a
store step can write exactly the layout that will be committed.

While a commit is pending, `prepare_commit` returns `CommitPending` and `acquire_use` returns CommitPending when a committed record exists, or NothingCommitted
during the first pending commit, following the section 5 rejection order. That pending window is the commit's pause: nothing can start using a layout that
is about to be replaced.

Dropping PendingCommit does not clear the pending slot. The owner cannot infer whether an
external write happened, so no cancellation or token-recovery API is supplied. A lost token
permanently blocks commits and leases in that instance. `pending_layout` checks WrongInstance
before StalePending, with no state changes, just as finish_commit does.

**`WriteReport`** is the explicit, fake-able persistence boundary. It is the caller's report of
its own store step for exactly the pending revision:

| Report | Means (caller's claim) | Owner transition |
| --- | --- | --- |
| `Applied` | The store step completed for this revision and layout | The pending layout becomes the committed record at the reserved revision, tagged with the inventory generation it was prepared against. Returns `Finished::Committed(revision)`. |
| `NotApplied` | The store step definitely did not change stored state | Pending is cleared. The committed record is unchanged. The reserved revision is **burned**. Returns `Finished::Preserved`. |
| `Indeterminate` | The store step may or may not have changed stored state | Pending is cleared. The committed record is unchanged. The owner becomes `Unsettled` (§6). Returns `Finished::Unsettled`. |

A pure in-memory caller with no store reports `Applied`. No variant is "durable". The owner records
no durability claim, and the crate docs must say that the committed record is in-memory only and
its durability is `Unconfirmed`. The report is a public enum on purpose. Unlike ADR 0016's met
outcome, a committed layout is not readiness evidence, so letting a caller commit can't make
anything ready. What stops over-claiming is that nothing maps this owner's state into a
confirmation (§9).

A burned revision is never reused. A store that failed half-way may have written revision `R` with
layout A. Reissuing `R` for a different layout B would let two layouts share one revision. So
committed revisions can have gaps, and a consumer must treat a revision only as an identity that
strictly increases.

`finish_commit` rejects `WrongInstance` or `StalePending` (the token's revision isn't the pending
one) with no mutation. That can only happen for a token from another owner, because the token is
consumed and the pending slot is single.

If the inventory generation advances while a commit is pending, the advance is recorded and the
commit is **not** aborted. After `Applied` the stored state and the in-memory state must agree, so
the commit still lands. The committed record keeps the generation it was prepared against, and
`Committed::inventory()` will then differ from `current_inventory()`. Any later readiness
integration must treat that difference as unvalidated topology. `advance_inventory_generation` is
never refused because of a pending commit or a lease, since refusing to record an external change
would hide it.

### 5. Use lease: commit eligibility

```rust
pub fn acquire_use(&mut self) -> Result<UseLease, Rejected>;   // Unsettled, NothingCommitted, CommitPending, InUse, LeaseExhausted
pub fn release_use(&mut self, lease: UseLease) -> Result<(), Rejected>; // WrongInstance, LeaseMismatch
```

A lease pins the committed revision. There is at most one outstanding lease, because there is one
session owner. `UseLease` holds the instance, a lease id from a checked `u64` counter and the
pinned revision. It is not `Clone` or `Copy` and exposes `revision()` only. `release_use` must
receive the exact outstanding lease. A mismatched or foreign lease is rejected with no mutation.

`prepare_commit` refuses `InUse` while a lease is outstanding. The committed layout therefore
never changes under a holder. This is how this slice states "pause and drain before commit": the
owner can prove that no lease is outstanding. It can't prove that the session really stopped.
Future integration must:

- acquire the lease before `Lifecycle::resume` issues `Prepare`, and use only the pinned revision's
  layout for that session,
- release it only after the coordinator reports confirmed teardown (ADR 0013, ADR 0015) with the
  lifecycle `Paused`, never on `Draining`, `drained(false)`, a latch or failed cleanup.

Dropping a lease does **not** release it, and there is no `Drop` hook. A lost lease blocks every
later commit for the instance. That fails closed: configuration stays at the map the possibly still
active session used. Recovery is a new instance. If the lease counter would overflow,
`LeaseExhausted` is returned with no mutation, and commits still work.

Drafts can be begun and edited while a lease is outstanding. Only the commit waits. That lets a
webview prepare a change while sharing and apply it after a pause.

### 6. Settled and unsettled

After an `Indeterminate` report, the in-memory record may no longer match what any store holds.
The owner becomes `Unsettled` for the rest of the instance:

- `begin_draft`, `prepare_commit` and `acquire_use` return `Unsettled`.
- `committed()` still returns the last record that was committed in memory, and
  `is_settled() == false` tells readers that it may differ from storage. An outstanding lease can
  still be released.
- Inventory generation can still advance while Unsettled, recording change without clearing it.
- No method clears `Unsettled`. Recovery means reading the store back, which is the future storage
  ADR's job (§10). This slice provides no restore.

### 7. Read access: immutable accepted layout

```rust
pub fn committed(&self) -> Option<Committed<'_, D, L>>;   // revision(), inventory(), layout() -> &Layout<D, L>
pub fn current_inventory(&self) -> Option<InventoryGeneration>;
pub fn is_settled(&self) -> bool;
pub fn has_pending_commit(&self) -> bool;
pub fn has_use_lease(&self) -> bool;
```

The owner hands out only `&Layout`. `Layout` has no mutator (F2), so the accepted map can't be
edited in place, and the only way to replace it is §4. `Committed` is a borrow, not an owned
copy, so a caller can't hold an old map past the next `&mut` call without copying it on purpose.
A caller that copies `Layout` (it is `Copy`) must carry the revision with it. That is an
integration rule, recorded here.

`None` from `committed()` means nothing has been committed in this instance. The owner never
fabricates an empty layout, a default layout or a layout loaded from legacy configuration as
committed state.

### 8. Identity, geometry and legacy reuse

- **No legacy conversion.** Legacy topology (F8) has no display sizes and no host. Its display IDs
  are 16-byte values that don't fit a host-scoped `u64` without truncation or a lookup table.
  Converting it would mean inventing sizes and host ownership. This crate has no legacy import, no
  dependency on `kvm-config`, `kvm-topology` or `kvm-types`, and no `From` for their types. A
  future migration adapter must be a separate reviewed ADR. It must restate a layout through
  `begin_draft` and the public `add_*` calls. It must name the source of every host ID, display ID
  and rectangle, and treat a value it can't source as a migration failure, never a default.
- **No silent identity or geometry change.** The owner commits exactly the `HostId`, `DisplayId`,
  `Rect` and links the draft staged. It doesn't renumber, merge hosts, scale for DPI, snap,
  normalize coordinates or infer reciprocal links (ADR 0006).
- **No implicit revision reuse.** Legacy `device_route_revision` and `Config::version` aren't
  configuration revisions. A fresh owner starts with no committed state and its first revision is
  1. It doesn't continue a legacy counter.
- **Provenance of what is reused.** Only `kvm-layout` at its accepted ADR 0006 revision
  (`7876331` and later accepted state), through its public API. No legacy code is copied. Legacy
  `FileConfigStore` is reference material for §10 only and would need a reuse-register entry
  before any part is retained.

### 9. Relationship to readiness, lifecycle and the local API (recorded, not implemented)

- Nothing in this crate depends on `kvm-agent-readiness`, `kvm-agent-model`, `kvm-agent-api` or
  the coordinator, and nothing calls it. No method takes a `Phase`, `Lifecycle`, coordinator status,
  close report, `Evaluation`, snapshot revision or IPC value.
- A future integration ADR must, after `Finished::Committed(r)`, call
  `ledger.set_config_revision(kvm_agent_readiness::ConfigRevision(r.get()))` in the same owner
  step. That one named mapping is the only allowed bridge, and it sweeps every readiness fact to
  `Stale` (ADR 0016 R7). A `Preserved` or `Unsettled` finish never advances the ledger.
- Committing here never completes a `Configuration` or `Topology` check. Those need a store
  read-back (§10) and observed displays (B3) respectively, and ADR 0016 §4 still allows no public
  confirm.
- A future settings command maps its expected configuration revision to `Base` and its result to
  `Applied { revision }` only after `Finished::Committed`. A client timeout stays unconfirmed. A
  commit also changes the snapshot, so the snapshot owner increases its own revision separately.
  Neither counter is derived from the other.

### 10. What real transactional storage still needs (blocked, future ADR)

The pure owner fixes the transaction rules, so a storage adapter only has to deliver a truthful
`WriteReport` and a restore path. Still missing:

- a configuration schema with a version chosen against a concrete delta, a bounded size and
  rejection of unknown and duplicate fields,
- the durable write: temp file, flush, `fsync`, atomic replace, directory sync on Unix,
  Windows replace semantics, and a read-back comparison before reporting `Applied`,
- a persisted revision high-water mark, so revisions never repeat across restarts. Reserving it
  durably before the content write is what makes burned revisions safe across a crash,
- a journal and recovery that turn `Indeterminate` into a known state at the next start,
- a `restore` constructor that opens an owner at a read-back revision and layout. It is a future
  blocked interface, not part of this slice,
- an exclusive single-writer lock, so a legacy runtime and the new agent never both write,
- preservation of a future-version file with guidance, interrupted-write rollback to the last
  working file, and a legacy migration adapter (§8), and
- the same transaction rules for the other configuration sections.

### 11. Public surface (names normative, shapes indicative)

```rust
pub struct ConfigRevision(NonZeroU64);            // Copy, Eq, Ord; get(); hand-written Debug
pub struct InventoryGeneration(NonZeroU64);       // Copy, Eq, Ord; new(u64) -> Option; get()
pub enum Base { Uncommitted, Revision(ConfigRevision) }
pub struct ConfigDraft<const D: usize, const L: usize> { /* private */ }  // Clone
pub struct PendingCommit { /* private; !Clone */ } // revision()
pub enum WriteReport { Applied, NotApplied, Indeterminate }
pub enum Finished { Committed(ConfigRevision), Preserved, Unsettled }
pub struct UseLease { /* private; !Clone */ }      // revision()
pub struct Committed<'a, const D: usize, const L: usize> { /* private */ }
pub enum Rejected { WrongInstance, RevisionMismatch, InventoryUnknown, InventoryMismatch,
                    NotNewer, CommitPending, StalePending, InUse, NothingCommitted,
                    LeaseMismatch, RevisionExhausted, LeaseExhausted, Unsettled }
pub struct ConfigOwner<const D: usize, const L: usize> { /* private */ }
impl<const D: usize, const L: usize> ConfigOwner<D, L> {
    pub const fn new(instance: u128) -> Self;
    pub fn advance_inventory_generation(&mut self, g: InventoryGeneration) -> Result<(), Rejected>;
    pub fn begin_draft(&self, expected: Base, inventory: InventoryGeneration) -> Result<ConfigDraft<D, L>, Rejected>;
    pub fn prepare_commit(&mut self, draft: &ConfigDraft<D, L>) -> Result<PendingCommit, Rejected>;
    pub fn pending_layout(&self, pending: &PendingCommit) -> Result<&Layout<D, L>, Rejected>;
    pub fn finish_commit(&mut self, pending: PendingCommit, report: WriteReport) -> Result<Finished, Rejected>;
    pub fn acquire_use(&mut self) -> Result<UseLease, Rejected>;
    pub fn release_use(&mut self, lease: UseLease) -> Result<(), Rejected>;
    pub fn committed(&self) -> Option<Committed<'_, D, L>>;
    pub fn current_inventory(&self) -> Option<InventoryGeneration>;
    pub fn is_settled(&self) -> bool;
    pub fn has_pending_commit(&self) -> bool;
    pub fn has_use_lease(&self) -> bool;
}
pub type StandardConfigOwner = ConfigOwner<{ kvm_layout::DEFAULT_DISPLAY_CAPACITY }, { kvm_layout::DEFAULT_LINK_CAPACITY }>;
```

`Rejected` also implements `Display` with fixed text and `core::error::Error`.

The instance follows ADR 0016 §3: the owner supplies it, uses one `ConfigOwner` per instance epoch
and never reuses it. `ConfigOwner` isn't publicly `Clone`. Unit tests may add `Clone` under
`cfg(test)`. Test-only `cfg(test)` constructors may preset the reservation and lease counters near
`u64::MAX`.

**Redaction.** `ConfigOwner`, `ConfigDraft`, `PendingCommit`, `UseLease`, `Committed`,
`ConfigRevision` and `InventoryGeneration` get hand-written `Debug` that prints only categories and
counts: settled or not, committed or not, pending or not, leased or not, display and link counts.
No instance, revision, generation, lease id, host ID, display ID or rectangle appears, because the
derived `Layout` and `LayoutDraft` `Debug` print IDs and geometry (F3). `Rejected` carries no
payload. `LayoutError` from draft edits passes through unchanged, and its existing `Display`
including IDs is `kvm-layout`'s accepted behavior. This crate never formats it.

### 12. Acceptance matrix (software only, unit tests in the crate)

`Layout` and the owner aren't `PartialEq` (F1, F2). Tests use one `cfg(test)` helper that compares
two owners by settled state, current generation, reservation and lease counters, pending slot,
lease presence and the committed revision, generation and layout. Layouts are compared through
`displays()` and `edge_link` for every display and `Edge::ALL`. "No mutation" means equal by this
helper to a clone taken before the call.

| # | Scenario | Required outcome |
| --- | --- | --- |
| T1 | Fresh owner | `committed()` is `None`, `current_inventory()` is `None`, settled, no pending, no lease. `acquire_use` → `NothingCommitted`. `begin_draft(Uncommitted, g)` → `InventoryUnknown`. |
| T2 | First commit | After a generation is set, a draft on `Uncommitted` with two hosts and reciprocal explicit links, `prepare` then `finish(Applied)` → `Committed(1)`. The committed layout equals, display by display and edge by edge, what was staged. No reciprocal link is added. |
| T3 | Draft edit rejection | Each `LayoutError` case reached through `ConfigDraft` (duplicate, overlap, missing endpoint, same-host, orientation, duplicate edge, both capacities, including zero capacity) leaves the draft's counts and staged rects unchanged and the owner unchanged. |
| T4 | Stale concurrent draft | Two drafts from base `Revision(1)`. The first commits → revision 2. Preparing the second → `RevisionMismatch`, no mutation, committed map still the first draft's. Replaying a clone of the first draft → `RevisionMismatch`. |
| T5 | Wrong expected base | `begin_draft` with `Uncommitted` after a commit, or with a revision not current → `RevisionMismatch`. |
| T6 | Inventory change before prepare | Draft on generation G, then advance to G+1. `prepare` → `InventoryMismatch`, no mutation. `begin_draft` with G → `InventoryMismatch`. A new draft on G+1 commits. |
| T7 | Inventory change while pending | Advance during the pending window is accepted. `finish(Applied)` commits. `committed().inventory()` is G and `current_inventory()` is G+1. |
| T8 | Non-increasing generation | Equal or lower → `NotNewer`, no mutation. `InventoryGeneration::new(0)` is `None`. |
| T9 | Failed commit preserves old map | With revision 1 committed, `prepare` then `finish(NotApplied)` → `Preserved`. The committed record is revision 1 with the identical map. The next successful commit is revision 3 (2 is burned). |
| T10 | Indeterminate | `finish(Indeterminate)` → `Unsettled`. The committed record is unchanged and `is_settled()` is false. `begin_draft`, `prepare` and `acquire_use` → `Unsettled` with no mutation. No lease can coexist with a pending commit through the public API. A unit test may force an unsettled state with an outstanding lease to verify that release remains allowed. |
| T11 | Pending exclusivity | A second `prepare` while pending → `CommitPending`. `acquire_use` while pending → `CommitPending`. Both with no mutation. `pending_layout` returns exactly the staged map. Dropping the PendingCommit token leaves the owner pending and blocks further commits/use until a new owner instance. |
| T12 | Lease blocks commit | With a lease outstanding, `prepare` → `InUse`, no mutation, map unchanged. Drafts can still begin and be edited. After `release_use`, the same draft commits. |
| T13 | Lease misuse | A second `acquire_use` → `InUse`. Releasing a lease from another owner instance → `WrongInstance`. A forced mismatched id → `LeaseMismatch`. No mutation for any of them. Dropping a lease leaves `has_use_lease()` true and commits refused. |
| T14 | Wrong instance | A draft or pending token from another owner (same capacities, different instance) → `WrongInstance` on `prepare` and `finish`, no mutation. |
| T15 | Rejection order | One case per adjacent pair in §4's order, where two conditions hold together, shows the earlier reason wins. |
| T16 | Revision exhaustion | With the reservation preset to `u64::MAX`, `prepare` → `RevisionExhausted`, no mutation, the previous map kept. Lease, draft and generation calls still work. |
| T17 | Lease exhaustion | With the lease counter preset to `u64::MAX`, `acquire_use` → `LeaseExhausted`, no mutation, and commits still work. |
| T18 | Revisions | Over a scripted mix of `Applied` and `NotApplied`, committed revisions strictly increase and never repeat. `ConfigRevision` has no public constructor (`compile_fail` doctest naming `E0603`). |
| T19 | Immutable layout | A `compile_fail` doctest naming `E0599` shows that no `&mut Layout` accessor exists on `Committed`. A passing doctest shows the public commit path end to end with a pure in-memory `Applied`. |
| T20 | No legacy or cross-type bridge | Source review plus `cargo tree`: no dependency on `kvm-config`, `kvm-topology`, `kvm-types`, readiness, model, API or coordinator. No `From` between `ConfigRevision` and any other revision type. |
| T21 | Redaction | `Debug` of every public type in §11, with `u128::MAX` instance, `u64::MAX` values, host ID `u128::MAX` and a distinctive rect such as `x = 12345.5`, contains none of those values in decimal, hex or float form. |
| T22 | Tree and agent preservation | `cargo tree -p kvm-committed-config -e normal` lists only `kvm-layout` among workspace crates and no external crate. `cargo tree -p kvm-agent` doesn't contain `kvm-committed-config`. `kvm-agent`, `kvm-agent-readiness` and `kvm-layout` tests are unchanged and pass. |

No test reads or writes a file, opens IPC, spawns a thread or process, sleeps, reads a clock or
calls a native API. The fake store is a `cfg(test)` helper in `tests.rs` that records the
`(revision, layout)` it was given through `pending_layout` and returns a scripted `WriteReport`. It
is not a public trait.

### 13. Implementation scope (GLM)

Allowed:

- `crates/kvm-committed-config/Cargo.toml`: workspace metadata and lints, one path dependency on
  `kvm-layout`, no features, no dev-dependencies
- `crates/kvm-committed-config/src/lib.rs` and further modules under `src/` if needed
- `crates/kvm-committed-config/src/tests.rs` (`#[cfg(test)]`)
- `Cargo.lock`: exactly one added package node. Diff the file before and after to confirm.

Forbidden: every other crate, including `kvm-layout`, `kvm-agent-readiness`, `kvm-agent`,
`kvm-agent-api`, `kvm-agent-model` and the coordinator. Also forbidden: the root `Cargo.toml`,
scripts, docs, ADRs, the index and progress files. Also forbidden: any external dependency or
feature, any file, OS, clock or credential access, any public storage trait or restore
constructor, any legacy import, any readiness, lifecycle or API type in a signature, any
`InputDestination` or authority output, and any `unsafe`.

The coordinator adds the package to `scripts/check-rebuild.ps1` and `.sh` after delivery, including
the doctest run.

Validation, on Windows and on Linux (WSL):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-committed-config`, including doctests
- strict `cargo clippy --locked --offline -p kvm-committed-config --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-layout -p kvm-agent -p kvm-agent-readiness`, unchanged
- the T22 tree checks
- `scripts/check-rebuild.*`, including Apple cross-clippy
- `git diff --stat`, which must list only the allowed paths

Root review of this contract, then the GLM implementation, then an independent acceptance review
are required before acceptance.

## Consequences

- B2 gets its revision semantics. A configuration revision is owner-issued, strictly increasing,
  never reused even after a failed write, and separate from every other revision. A committed
  layout is always an ADR 0006 `Layout`, replaced only by a whole-draft commit against an exact
  base and inventory generation.
- A stale draft, an inventory change, an active use, a pending commit, a failed or indeterminate
  write and counter exhaustion all leave the previous committed map in place.
- "Pause before commit" is a lease the caller must hold correctly. The owner proves only the
  absence of a lease. Quiescence, durability, observed displays, peer agreement, enrollment and
  authority all stay `Unconfirmed`.
- Nothing changes in the running agent. No readiness fact becomes confirmable. No command, file or
  native call is added.
- Cost: one small `no_std` crate and one lockfile node. It is on the control plane only and holds
  at most two inline layouts.

### Is pure state useful?

Yes, within limits. It pins down the hard rules once: exact-base drafts, inventory fencing, the
use-lease fence, burned revisions, the unsettled state and no-mutation rejection. They are tested
deterministically without disk, so the storage ADR only has to produce truthful write reports and a
restore. It also gives the ledger's `set_config_revision` a well-defined future source. It doesn't
make sharing possible, doesn't survive a restart and can't confirm anything. The running agent has no caller; public use of this component supplies no observed-inventory evidence.

### Design tradeoffs

| Choice | Chosen | Rejected alternative and why |
| --- | --- | --- |
| Commit shape | Two-phase with a caller `WriteReport` | One-phase in-memory commit can't express a failed or indeterminate write. A public storage trait invents a durability interface before a store exists. |
| Failed write revision | Burn it | Reusing it could give two layouts one revision after a partial write. |
| Draft ownership | Caller-held value, `&self` begin, no table | An owner-held table needs capacity, eviction and ids for no safety gain. The base check already rejects stale drafts. |
| Draft content | Empty, whole replacement | Seeding from committed needs a rebuild path, which is deferred. Rebase silently moves edits onto a map the user didn't see. |
| Pause eligibility | Single non-`Clone` use lease | Taking a `Phase` argument trusts a caller value and couples to the model. Reading the lifecycle needs wiring that's out of scope. |
| Inventory | Opaque caller generation, fence only | Modeling display lists would invent an observed inventory (B3). |
| Revision type | Own `NonZeroU64` newtype, explicit future mapping | Depending on the readiness crate couples a config owner to the evidence ledger, and an implicit `From` would blur snapshot and config revisions. |
| Legacy topology | No import | Legacy placements have no size or host. Any conversion would invent geometry and identity. |

### Still blocked (not addressed here)

- **C1, durable storage and recovery** (§10). Restore, read-back, persisted high-water mark,
  journal, single-writer lock.
- **C2, inventory source.** ADR 0016 B3. Nothing advances `InventoryGeneration` in production.
- **C3, peer revision agreement.** Applying a layout after peers confirm the same revision needs
  B4 and a protocol.
- **C4, other configuration sections and migration.** Keyboard, failsafe, clipboard, startup,
  network, peers and the legacy adapter.
- **C5, integration.** [ADR 0019](0019-configured-session-ownership.md) specifies lease handling
  around the lifecycle and coordinator, pending implementation and independent review.
  The ledger mapping in §9, local-API settings commands and snapshot revision bumps still
  need a later reviewed ADR.
- **C6, identity.** Which host is local, and enrollment of hosts named in a layout, stay with
  B1. ADR 0005 stays cancelled.

### Coordinator follow-ups

- [ ] Review this ADR. If it is accepted, add it to the [ADR index](README.md) and record it in
  progress, noting that it addresses ADR 0016 B2 in part. This design task edits none of those
  files.
- [ ] Delegate §13 to GLM. Add the package to `scripts/check-rebuild.*`. Run the full host and WSL
  validation and an independent acceptance review.
- [ ] Decide whether a "start draft from committed" convenience (§3) is worth its own amendment.
