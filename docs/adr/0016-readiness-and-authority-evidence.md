# ADR 0016: Readiness and authority evidence ledger

- **Status:** Proposed implementation contract, coordinator-reviewed, 2026-11-17. This is a contract for one pure, software-only component that
  resolves [ADR 0013](0013-agent-keyboard-coordination.md) follow-up **K6** (M10). It
  authorizes no agent wiring, no production readiness source, no local-API command support, no
  native API, no input-authority or destination claim and no change to any accepted crate.
  `kvm-agent` keeps its read-only behavior: `InputDestination::Unknown`, every prerequisite
  `Unconfirmed`, and `Unsupported` pause/resume/failsafe/quit.
- **Date:** 2026-11-17

## Context

Three types describe readiness today, and they don't agree. Nothing maps one onto another.

These facts come from the actual sources at `6a96b79`. The design depends on each one.

| # | Fact | Source |
| --- | --- | --- |
| S1 | `kvm_agent_model::Readiness` has four `pub` fields: `configuration`, `permissions`, `authenticated_peer`, `topology`. Each is `Prerequisite::{Unconfirmed (default), Confirmed}`. The model reads them only through `is_ready()`, which ANDs all four. | `kvm-agent-model/src/lib.rs` |
| S2 | `Lifecycle::resume(Readiness)` and `Lifecycle::prepared(Ticket, bool, Readiness)` take readiness **by value** at the call. The model stores none of it. It never re-checks readiness while `Sharing`. | `resume`, `prepared` |
| S3 | `kvm_agent_api::Readiness` has six fields: `configuration`, `enrollment`, `permissions`, `inventory`, `peer_authentication`, `input_authority`. Its `Prerequisite` is `Confirmed \| Unconfirmed` on the wire, with no reason and no default. The struct is `deny_unknown_fields`. | `kvm-agent-api/src/message.rs` |
| S4 | The API has no `topology` field. The model has no `enrollment`, `inventory` or `input_authority` field. | S1, S3 |
| S5 | `AgentSnapshot` keeps `input_destination: InputDestination` separate from `readiness.input_authority`. `Unknown` must never be shown as confirmed local authority. | `message.rs` docs |
| S6 | `Agent::snapshot()` hard-codes all six API prerequisites `Unconfirmed`, `InputDestination::Unknown`, revision `0`, `user_intent: Paused`, and only `snapshot: Supported`. Every mutation returns `Rejected(InstanceMismatch \| RevisionMismatch \| Unsupported)`. `kvm-agent` depends on neither the route nor the coordinator crate. | `kvm-agent/src/lib.rs` |
| S7 | The coordinator never builds `Prerequisite::Confirmed`. Its tests use one labelled `TEST_READINESS_FIXTURE` of the model type. Its status has no destination, peer or authority field (ADR 0013 §7). | `kvm-keyboard-coordinator` |
| S8 | `Lifecycle::new(u128)` takes an owner-supplied instance epoch. The agent derives it from the same v4 UUID as its `InstanceId`. | `Agent::new` |
| S9 | No rebuild crate owns configuration, enrollment, trust, permissions, inventory, peer transport or authority. `kvm-config`, `kvm-security` and `kvm-topology` are legacy reference crates outside `scripts/check-rebuild.*`, and ADR 0003 does not implicitly approve them. ADR 0005 (identity storage) is cancelled. | `scripts/check-rebuild.sh`, ADR index |
| S10 | The local API schema says snapshot revision is not a configuration revision, and the plan requires permissions, inventories, peer health and authority to be revalidated before an explicit Resume after wake, lock, session switch, restart or permission recovery. | `local-api-schema.md`, `recommended-plan.md`, `agent-contract.md` |

So no mapping can be a field-for-field copy. Any later agent integration must answer four
questions. Which facts exist? Who may confirm each one? What makes a confirmation stop counting?
How do seven facts become four model fields and six wire fields without anything claiming more
than was observed?

## Decision

### 1. Seven canonical facts, owned separately

The ledger tracks seven independent facts. No fact implies another one. This list is the union of
S1 and S3. `topology` is kept as its own fact even though the wire has no field for it.

| Fact | Means (once confirmed) | Future evidence owner | Never evidence |
| --- | --- | --- | --- |
| `Configuration` | The committed configuration at `ConfigRevision` validated for session use, read back from the agent's own store | Agent configuration writer (single writer, agent contract) | A file existing, defaults, a webview draft, a legacy config file not yet migrated |
| `Topology` | The committed peer/display layout at `ConfigRevision` validates (ADR 0006 rules) against displays seen in the current `HostEpoch` | Layout owner, using `kvm-layout` | The layout existing in config, a previous host session's displays |
| `Enrollment` | The configured peer has a reviewed enrollment record at `TrustRevision` | Trust/enrollment owner | Discovery, a nearby candidate, a pairing UI step, an unmigrated legacy trust file |
| `Permissions` | A fresh native preflight in the current `HostEpoch` found every capture/injection permission the configuration needs | Native platform adapter | The process running, a hook having installed earlier, a previous `HostEpoch` |
| `Inventory` | The required keyboards, pointers and displays were enumerated in the current `HostEpoch` and are enough for `ConfigRevision` | Native platform adapter | A cached or legacy inventory, a default device |
| `PeerAuthentication` | An authenticated, encrypted channel to the enrolled identity exists for the exact `PeerLink`, with health observed recently | Peer transport owner | TCP connect, discovery, UDP traffic, a ping, an IPC client connection |
| `InputAuthority` | This host holds an exclusive local capture-owner claim **and** the peer acknowledged this host as the authority source for the exact `PeerLink` | Authority owner (future 0011b and peer protocol) | A coordinator `Sharing` or open simulated route, `drained(true)`, a confirmed cleanup report, a paused process, any `InputDestination` value, user intent |

`InputAuthority` confirmed means that this host *may* take authority. It never says where input
is flowing. The ledger produces no `InputDestination`, and nothing may derive a destination from
it (S5). Cleanup evidence (ADR 0014/0015) is about closing a session. It never confirms a
prerequisite for opening one.

### 2. Per-fact state

```rust
pub enum FactState { Unknown, Unmet, Faulted, Stale, Confirmed }
```

| State | Entered by | Meaning |
| --- | --- | --- |
| `Unknown` | Initial value for every fact | Never observed by this ledger instance. This is the honest default. |
| `Unmet` | A current check completes with `Outcome::unmet()` | The owner observed it and the requirement is not satisfied (permission denied, peer not enrolled). |
| `Faulted` | A current check completes with `Outcome::faulted()` | The observation itself failed. Nothing is known. |
| `Stale` | A confirmation hit its expiry, its anchor changed (§3), it was explicitly invalidated, or a check was met with an expiry already in the past | It was confirmed earlier and no longer counts. |
| `Confirmed` | A current check completes with a met outcome whose expiry is still in the future | Counts until expiry, an anchor change or invalidation. |

Every state except `Confirmed` projects to `Prerequisite::Unconfirmed` in both the model and the
wire type (§5). That is truthful. The wire's `Unconfirmed` means only "not confirmed" and implies
no cause. The detail stays internal and is readable as a category through `Evaluation::state`.
A transition out of `Unmet`, `Faulted` or `Stale` happens only through a newer check. Demotions
are always allowed.

### 3. Binding: instance, anchors, check identity, expiry

**Instance.** `ReadinessLedger::new(instance: u128)` takes the same owner epoch as
`Lifecycle::new` (S8). A new agent instance means a new ledger, and every fact starts `Unknown`.
Nothing carries over across restarts. A check ticket from another instance is rejected.

The owner must use exactly one ledger per lifecycle instance epoch, and never reuse that
epoch for another live ledger. The ledger is not publicly Clone; unit tests may implement
Clone under cfg(test) for rejection snapshots. This preserves the same owner-supplied
identity obligation as Lifecycle. This crate does not generate owner identities.

**Anchors.** The ledger keeps four current anchors, all starting unknown:

| Anchor | Type | Advanced by | Rule |
| --- | --- | --- | --- |
| `ConfigRevision` | `u64` newtype | `set_config_revision` | Strictly increasing, else `Rejected::NotNewer`. This is a configuration revision, not the snapshot revision (S10). |
| `TrustRevision` | `u64` newtype | `set_trust_revision` | Strictly increasing |
| `HostEpoch` | `u64` newtype | `advance_host_epoch` | Strictly increasing. The owner advances it on wake, lock, unlock, session switch, input-desktop change and any permission-change notice. |
| `PeerLink` | opaque `(session: u64, generation: u64)` newtype, or none | `set_peer_link(Option<PeerLink>)` | Any different value, including to or from none, counts as a change. The same value is a no-op. |

Each fact depends on a fixed set of anchors and has an expiry class:

| Fact | Config | Trust | Host | Peer | Expiry |
| --- | :-: | :-: | :-: | :-: | --- |
| `Configuration` | ● | | | | `UntilInvalidated` allowed |
| `Topology` | ● | | ● | | `UntilInvalidated` allowed |
| `Enrollment` | ● | ● | | | `UntilInvalidated` allowed |
| `Permissions` | ● | | ● | | finite `At(Tick)` required |
| `Inventory` | ● | | ● | | `UntilInvalidated` allowed |
| `PeerAuthentication` | ● | ● | ● | ● | finite `At(Tick)` required |
| `InputAuthority` | ● | ● | ● | ● | finite `At(Tick)` required |

Permissions need a finite expiry because macOS can revoke Accessibility and Input Monitoring
without notice. Peer health and authority need one because a silent link must time out rather
than stay confirmed.

**Eager sweep.** Any anchor change does two things in the same call. It moves every dependent
`Confirmed` fact to `Stale`, and it cancels every dependent outstanding check. Sweeping stale
facts is what blocks ABA. A link that goes L1 → L2 → L1 cannot bring back an L1 confirmation,
because that confirmation was already demoted at the first change. `Unknown`, `Unmet` and
`Faulted` facts keep their state on a sweep, because they already say "not confirmed". A
dependent fact whose anchor is unknown cannot start a check (`Rejected::AnchorUnknown`). A peer
anchor that is "none" counts as unknown.

**Checks.** `begin_check(fact) -> Result<CheckTicket, Rejected>` issues a ticket carrying the
instance, the fact, a ledger-wide check id from a checked `u64` counter, and the dependent
anchors captured at issue. It replaces any outstanding check for that fact, so the older ticket
goes stale. It never changes the fact's state. A `Confirmed` fact stays confirmed while it is
being re-checked. `CheckTicket` is not `Clone` or `Copy`. Completing one consumes it.

`complete_check(ticket, outcome, now) -> Result<(), Rejected>` is accepted only when all of these
hold:

1. the ticket's instance equals the ledger's,
2. its id equals the fact's current outstanding check,
3. its captured anchors equal the current anchors (a defense-in-depth repeat of the sweep), and
4. for a met outcome on a finite-expiry fact, the expiry is `At(_)`.

If any of these fails, the result is `Rejected::StaleCheck` (1–3) or `Rejected::ExpiryRequired`
(4), and nothing changes. On success the outstanding check is cleared and the fact becomes
`Unmet`, `Faulted`, `Confirmed`, or `Stale` when a met expiry is not after the high-water tick.

**Time.** `Tick(u64)` is a caller-supplied monotonic value. The ledger reads no clock. It keeps a
high-water mark, and every `now` argument is replaced by `max(now, high_water)`. A clock that
goes backwards can never make expired evidence count again. Expiry is checked as
`effective_now < t`. Expiry demotion happens in `evaluate` and `complete_check` and sticks.

**Invalidation.** `invalidate(fact)` moves a `Confirmed` fact to `Stale` and cancels its
outstanding check. It leaves other states unchanged and is always allowed. Integration rules for a
future owner, which this slice records but does not implement:

- the lifecycle **starting a drain** (any `Effect::Drain` or `CancelPrepare`) invalidates
  `InputAuthority`, so an authority grant serves one Resume only,
- a native permission-loss notice invalidates `Permissions` and advances `HostEpoch`,
- forgetting a peer advances `TrustRevision`, and
- any link loss calls `set_peer_link(None)`.

**Exhaustion.** If the check counter would overflow, `begin_check` returns
`Rejected::CheckExhausted` and changes nothing. Demotions, sweeps and evaluation keep working, so
exhaustion can only stop new confirmations.

Permissions depend on ConfigRevision because the configuration determines which native
permissions are required. A successful complete_check advances the time high-water mark
and expires all seven entries before committing its own outcome. Validation of a rejected
completion runs first and mutates nothing, including the high-water mark. Evaluation always
advances that mark and performs the same expiry sweep.

### 4. No public way to confirm anything in this slice

`Outcome` is a struct with a private field. `Outcome::unmet()` and `Outcome::faulted()` are
public. The met constructor `Outcome::met(Expiry)` is `#[cfg(test)] pub(crate)` only, and it is
named and documented as a fixture. Every public method can therefore only:

- issue a ticket, which confirms nothing,
- record `Unmet` or `Faulted`, or
- demote (anchors, invalidate, expiry).

No downstream crate can produce `Confirmed`, so no production `resume` can succeed through this
ledger. That keeps the ADR 0013 §7 position. A real source needs an amendment that names its
evidence owner from §1 and the evidence it supplies. There is no method that accepts a
coordinator status, `Progress`, a close report, a connection, an IPC client, a process handle, a
discovery result or a simulated route, and the ledger has no `From` conversion from any of them.

### 5. Projections: seven facts to six wire fields and four model fields

`evaluate(&mut self, now: Tick) -> Evaluation` applies the time rules, then projects. `C(f)`
means "fact `f` is `Confirmed`".

**Wire (`kvm_agent_api::Readiness`, display and snapshot):**

| API field | Projection |
| --- | --- |
| `configuration` | `C(Configuration) ∧ C(Topology)` |
| `enrollment` | `C(Enrollment)` |
| `permissions` | `C(Permissions)` |
| `inventory` | `C(Inventory)` |
| `peer_authentication` | `C(PeerAuthentication)` |
| `input_authority` | `C(InputAuthority)` |

**Model (`kvm_agent_model::Readiness`, gate token only):**

| Model field | Projection |
| --- | --- |
| `configuration` | `C(Configuration)` |
| `topology` | `C(Topology)` |
| `permissions` | `C(Permissions) ∧ C(Inventory)` |
| `authenticated_peer` | `C(Enrollment) ∧ C(PeerAuthentication) ∧ C(InputAuthority)` |

**Required property (P1):** the model gate is ready exactly when the wire projection has all six
fields `Confirmed`, and exactly when all seven facts are `Confirmed`. So the model can never open
sharing while the snapshot shows any prerequisite unconfirmed, and the snapshot readiness and model readiness agree. This equivalence is about readiness values only; a paused or latched lifecycle can still refuse admission with all prerequisites confirmed.

**One-way rule (P2):** both projections come only from the ledger. No code converts a model
`Readiness` into an API `Readiness` or the other way round, and the crate defines no such `From`.
The folded model fields are stronger than their names (for example, `permissions` also requires
inventory). That never over-claims, because the model reads them only through `is_ready()` (S1).
Model readiness must never be shown or logged as if it were the six-field view.

**Freshness at use (P3):** a model gate value must come from an `evaluate` in the same owner step
as the `resume` or `prepared` call that consumes it (S2). A value from an earlier step is not
evidence. The ledger cannot enforce this, because model `Readiness` is `Copy`. The integration
ADR must.

`Evaluation` carries `api`, `gate`, `state(fact) -> FactState`, and `changed: bool`. `changed`
means the wire projection differs from the one returned by the previous `evaluate`. Before the
first call, the previous projection is all-`Unconfirmed`. A future owner must increase the
snapshot revision whenever `changed` is true. This slice publishes no revision.

### 6. Representation limits and the smallest amendments

The existing types can represent everything this slice needs truthfully. Two places lose
information, and they are recorded here instead of being folded in silently:

- **A1, API doc only, required before agent integration.** The wire field `configuration` now
  also covers topology. The fix is to change the doc comment on `kvm_agent_api::Readiness::configuration`
  from "Committed configuration valid for session use" to "Committed configuration, including
  its validated topology, valid for session use". The wire, the version and the fixtures stay as
  they are. This slice does not make the change.
- **A2, schema change, optional and deferred.** The wire cannot say why a prerequisite is
  unconfirmed (`unknown`, `unmet`, `faulted` or `stale`), and it cannot show topology on its own.
  Recovery guidance in the UI would benefit from both. Adding them is a new schema version with a
  `topology` field and a closed per-prerequisite blocker category, negotiated through `negotiate`.
  This slice doesn't need it, and it isn't proposed for implementation here.
- **Model amendment rejected.** Widening `kvm_agent_model::Readiness` to seven fields would
  change an accepted crate and the coordinator's `TEST_READINESS_FIXTURE` literal, and it would
  gain nothing, because the model reads only `is_ready()`. P1 and P2 give the same safety.

### 7. Component

Add a new crate, `crates/kvm-agent-readiness`, with no I/O, no allocation after construction, no
threads, no clock, no `unsafe` and no features. Its dependencies are `kvm-agent-model` and
`kvm-agent-api`, both by path. That adds no new external crates. `serde`, `serde_json` and
`uuid` already reach it through the API crate and are already in `Cargo.lock`. The lockfile
changes by exactly one package node.

Public surface (the names are normative, the shapes are indicative):

```rust
pub enum Fact { Configuration, Topology, Enrollment, Permissions, Inventory,
                PeerAuthentication, InputAuthority }               // Copy, Eq; `Fact::ALL: [Fact; 7]`
pub enum FactState { Unknown, Unmet, Faulted, Stale, Confirmed }    // Copy, Eq, Debug
pub struct ConfigRevision(u64); pub struct TrustRevision(u64);
pub struct HostEpoch(u64);      pub struct PeerLink { /* session, generation: private */ }
pub struct Tick(u64);           pub enum Expiry { At(Tick), UntilInvalidated }
pub struct Outcome { /* private */ }   // unmet(), faulted(); met(Expiry) is cfg(test) pub(crate)
pub struct CheckTicket { /* private; !Clone */ }  // fact() -> Fact is the only accessor
pub enum Rejected { NotNewer, AnchorUnknown, StaleCheck, ExpiryRequired, CheckExhausted }
pub struct Evaluation { pub api: kvm_agent_api::Readiness, pub gate: kvm_agent_model::Readiness,
                        pub changed: bool, /* states: private */ }  // state(Fact) -> FactState
pub struct ReadinessLedger { /* private */ }
impl ReadinessLedger {
    pub const fn new(instance: u128) -> Self;
    pub fn set_config_revision(&mut self, r: ConfigRevision) -> Result<(), Rejected>;
    pub fn set_trust_revision(&mut self, r: TrustRevision) -> Result<(), Rejected>;
    pub fn advance_host_epoch(&mut self, e: HostEpoch) -> Result<(), Rejected>;
    pub fn set_peer_link(&mut self, link: Option<PeerLink>);
    pub fn begin_check(&mut self, fact: Fact) -> Result<CheckTicket, Rejected>;
    pub fn complete_check(&mut self, t: CheckTicket, o: Outcome, now: Tick) -> Result<(), Rejected>;
    pub fn invalidate(&mut self, fact: Fact);
    pub fn evaluate(&mut self, now: Tick) -> Evaluation;
}
```

Projection is a private pure function over `[FactState; 7]`, so it can be tested exhaustively.
`ReadinessLedger`, `CheckTicket`, `PeerLink`, the revision newtypes and `Outcome` get
hand-written `Debug` that prints the fact and state categories only. No instance, anchor, check
id or tick appears in `Debug` or in any error. A rejection never mutates anything.

### 8. Acceptance matrix (software only, unit tests in the crate)

Each row asserts that a rejected call leaves the ledger `==` its clone from before the call. Tests
use `Outcome::met` only through a helper named `fixture_met`.

| # | Scenario | Required outcome |
| --- | --- | --- |
| R1 | Fresh ledger, evaluate | All seven `Unknown`. `api` equals, field for field, the literal in `Agent::snapshot()` (all six `Unconfirmed`). `gate == kvm_agent_model::Readiness::default()`, not ready. `changed == false`. |
| R2 | Exhaustive projection over all 5⁷ state vectors | P1 holds for every vector. Each wire field matches §5. `gate.is_ready()` holds for exactly one vector (all `Confirmed`). |
| R3 | Each fact alone not `Confirmed` (×7, ×4 non-confirmed states) | The wire shows exactly the mapped field `Unconfirmed` (`Topology` shows as `configuration`), and the gate is not ready. Using a real `Lifecycle::new(1)`, `resume(gate)` returns `Err(NotReady)` and leaves the lifecycle unchanged. |
| R4 | All seven confirmed through fixtures | `resume(gate)` returns `Prepare`. Then `invalidate(InputAuthority)` and re-evaluate. `prepared(t, true, gate)` drains instead of sharing (S2, P3). |
| R5 | `begin_check` on a dependent fact with an unknown anchor (each anchor, each dependent fact) | `AnchorUnknown`, no mutation. With `PeerLink` none, `PeerAuthentication` and `InputAuthority` are rejected. |
| R6 | Non-increasing config, trust or host revision | `NotNewer`, no mutation. An equal `set_peer_link` is a no-op with no sweep. |
| R7 | Config revision advances with everything confirmed | All seven facts go to `Stale`, including `Permissions` because the configuration determines the required permissions. Dependent outstanding tickets → `StaleCheck`. |
| R8 | Trust revision advances | Exactly `Enrollment`, `PeerAuthentication` and `InputAuthority` go to `Stale`. |
| R9 | Host epoch advances (wake, lock, session switch) | Exactly `Topology`, `Permissions`, `Inventory`, `PeerAuthentication` and `InputAuthority` go to `Stale`. `Configuration` and `Enrollment` stay. |
| R10 | Peer link L1 → L2, then L2 → L1 (ABA), and L1 → none | `PeerAuthentication` and `InputAuthority` are `Stale` after the first change and stay `Stale` after returning to L1. An L1 ticket issued before the change is `StaleCheck`. |
| R11 | Ticket superseded by a second `begin_check` | The first ticket is `StaleCheck`. The second is accepted. A late `faulted` on the first cannot demote a later confirmation. |
| R12 | Ticket from another instance (same fact, same check id, same anchors) | `StaleCheck`, no mutation. |
| R13 | Captured anchors differ but the id matches (forced in a unit test) | `StaleCheck`. This is the defense-in-depth check. |
| R14 | Met with `UntilInvalidated` on `Permissions`, `PeerAuthentication` or `InputAuthority` | `ExpiryRequired`, no mutation (the consumed ticket's id stays the fact's outstanding check). A fresh `begin_check` supersedes it, and a met `At(_)` on the new ticket succeeds. |
| R15 | Met with `At(t)` where `t <= now` | The fact is `Stale` and the ticket is consumed. |
| R16 | Expiry: confirm with `At(10)`, evaluate at 9, then 10 | `Confirmed`, then `Stale`. `changed` is true at 10. |
| R17 | Clock regression: evaluate at 10 (expired), then at 5 | Stays `Stale`. A `complete_check` with `now = 5` and `At(8)` is `Stale`, because the high-water mark is 10. |
| R18 | `unmet` or `faulted` on a `Confirmed` fact through a newer ticket | `Unmet` or `Faulted`. The wire field is `Unconfirmed`. |
| R19 | `invalidate` on each state | Only `Confirmed` → `Stale`. The outstanding check is cancelled (`StaleCheck`). Others are unchanged. |
| R20 | `begin_check` on a `Confirmed` fact | Still `Confirmed` until the ticket completes. |
| R21 | Check counter at `u64::MAX` (forced) | `CheckExhausted`, no mutation. `invalidate`, anchor sweeps and `evaluate` still work. |
| R22 | `changed` | True exactly when the wire projection differs from the previous evaluation. Changes in internal category only (for example `Unknown` → `Faulted`) give false. |
| R23 | Redaction | `Debug` of the ledger, ticket, link, revisions, outcome, evaluation and rejections with `u128::MAX` and `u64::MAX` values contains no decimal or hex form of them. |
| R24 | Public-API fabrication guard | A `compile_fail` doctest shows that `Outcome::met` is not reachable from outside the crate. A passing doctest shows that external code can build only `Outcome::unmet()` and `Outcome::faulted()`. |
| R25 | Tree and agent preservation | `cargo tree -p kvm-agent-readiness -e normal` lists, among workspace crates, only `kvm-agent-model` and `kvm-agent-api`. `cargo tree -p kvm-agent` does not contain `kvm-agent-readiness`, `kvm-keyboard-coordinator` or `kvm-keyboard-route`. `kvm-agent` tests are unchanged and pass, including `idle_status_never_fabricates_readiness_or_authority` and `every_mutation_is_rejected_without_changing_state`. |

No test installs a hook, opens IPC, spawns a thread or a process, sleeps, reads a clock, touches
the coordinator, or calls any native API.

### 9. Implementation scope (GLM)

Allowed:

- `crates/kvm-agent-readiness/Cargo.toml` (workspace metadata and lints, two path dependencies,
  no features, no dev-dependencies)
- `crates/kvm-agent-readiness/src/lib.rs`
- `crates/kvm-agent-readiness/src/tests.rs` (`#[cfg(test)]`)
- `Cargo.lock`: exactly one added package node. Diff the file before and after to confirm.

Forbidden: every other crate, including `kvm-agent-model`, `kvm-agent-api` (A1 included),
`kvm-agent`, `kvm-agent-ipc`, the coordinator and the route. Also forbidden: the root
`Cargo.toml`, scripts, docs, ADRs, the index and progress files. Also forbidden: any external
dependency or feature, any public met constructor, any `From` between readiness types, any
`InputDestination` output, any clock or OS read, and any method that accepts coordinator, route,
IPC, process, connection or cleanup values.

The coordinator adds the package to `scripts/check-rebuild.ps1` and `.sh` after delivery.

Validation, on Windows and on Linux (WSL):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-agent-readiness`, including doctests
- strict `cargo clippy --locked --offline -p kvm-agent-readiness --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-agent-model -p kvm-agent-api -p kvm-agent -p kvm-keyboard-coordinator`, unchanged
- the R25 tree checks
- `scripts/check-rebuild.*`, including Apple cross-clippy
- `git diff --stat`, which must list only the allowed paths

Coordinator review, then the GLM implementation, then an independent Opus review are required
before acceptance.

## Consequences

- K6 has a contract. Every fact has one named future owner, a binding, an expiry class and a
  fixed mapping to both existing types. The mapping holds P1, so the lifecycle gate and the
  displayed readiness can't disagree.
- Unknown, unmet, faulted and stale stay distinct inside the ledger, and they all project
  truthfully to `Unconfirmed`. Topology is folded into the wire `configuration` field, and that
  fold is conservative and documented (A1).
- Anchor sweeps, single-use tickets and the high-water clock mean that a late, reordered,
  ABA-recycled, cross-instance or backdated result can never confirm a fact.
- Nothing changes in the running agent. The snapshot stays all-`Unconfirmed`, `Unknown`
  destination and unsupported mutations. No production code can confirm a fact.
- Cost: one small crate and one lockfile node. Evaluation is a fixed seven-entry scan on the
  control plane, not the input path.

### Design tradeoffs

| Choice | Chosen | Rejected alternative and why |
| --- | --- | --- |
| Where the mapping lives | New pure crate depending on model and API | Inside `kvm-agent` tempts wiring and changes an accepted crate. Inside the model adds an API dependency to a dependency-free crate. Inside the API puts authority logic into a serialization crate. |
| Topology on the wire | AND-fold into `configuration`, plus doc amendment A1 | A new wire field is a schema version change, and nothing needs it yet (A2). |
| Model fields | Conservative AND-fold, gate-only | Widening the model changes an accepted crate and coordinator fixtures for no safety gain. |
| Staleness | Eager sweep plus captured anchors | Comparing anchors only at evaluation lets L1 → L2 → L1 revive old evidence. |
| Freshness of liveness facts | Required finite expiry on caller ticks | Event-only invalidation trusts every loss notice to arrive. Reading a clock makes the component impure. |
| Confirmation in this slice | Test-only constructor | A public constructor would let any caller create readiness from a connection or a simulation. |

### Still blocked (not addressed here)

- **B1, identity and enrollment.** No rebuild identity store (ADR 0005 cancelled), enrollment
  protocol or threat review exists. `Enrollment` and `TrustRevision` have no source.
- **B2, configuration and topology owner.** No rebuild committed-configuration writer or
  `ConfigRevision` source exists. `kvm-layout` validates layouts but is not wired to committed
  config or to observed displays.
- **B3, permission and inventory observation.** No native preflight, permission-change
  notification, device or display enumeration, or `HostEpoch` source exists on either platform.
- **B4, authenticated peer health.** No rebuild authenticated transport, `PeerLink` generation or
  heartbeat exists.
- **B5, native authority.** Exclusive capture ownership and the peer authority acknowledgement
  depend on 0011b (blocked) and a peer protocol. `InputDestination` stays `Unknown` until a
  separate destination owner is reviewed.
- **B6, integration.** Wiring the ledger into `kvm-agent`, enabling Resume, publishing snapshot
  revisions, enforcing P3, pausing or latching on demotion while sharing, and the drain-start
  invalidation of `InputAuthority` all need a later reviewed ADR. A1 must land before that.
- **B7, recovery.** Readiness never clears a latch or failed cleanup (ADR 0015 B2).

### Coordinator follow-ups

- [ ] Review this ADR. If it is accepted, add it to the [ADR index](README.md), mark ADR 0013 K6
  as resolved by contract, and record it in progress. This design task edits none of those files.
- [ ] Delegate §9 to GLM. Add the package to `scripts/check-rebuild.*`. Run the full host and WSL
  validation and an independent Opus review.
- [ ] **G1:** Schedule A1 (doc-only API change) with the integration ADR.
- [ ] **G2:** Decide A2 (wire blocker categories and topology) when UI recovery guidance is
  designed.
- [ ] **G3:** In the integration ADR, decide whether a `Permissions` demotion while sharing
  pauses or latches with `SafetyCause::NativePermissionLoss`, and whether a `PeerAuthentication`
  demotion uses `PeerLinkFailure` (relates to ADR 0013 K2).
