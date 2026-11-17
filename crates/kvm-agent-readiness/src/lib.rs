//! Pure readiness and authority evidence ledger for the rebuilt agent.
//!
//! This crate owns one bounded question: which session prerequisites have
//! current evidence, and how do they project onto the two existing readiness
//! types ([`kvm_agent_model::Readiness`] for the lifecycle gate and
//! [`kvm_agent_api::Readiness`] for the wire)? It performs no I/O, reads no
//! clock, spawns nothing, allocates nothing and confirms nothing: there is no
//! public path to a confirmed fact in this slice. Every public method only
//! issues non-confirming check tickets, records `Unmet` or `Faulted`
//! observations, or demotes evidence.
//!
//! Seven independent facts are tracked separately. No fact implies another,
//! and each maps to a fixed projection: the wire `configuration` field folds
//! [`Fact::Configuration`] and [`Fact::Topology`], the model `permissions`
//! field folds [`Fact::Permissions`] and [`Fact::Inventory`], and the model
//! `authenticated_peer` field folds [`Fact::Enrollment`],
//! [`Fact::PeerAuthentication`] and [`Fact::InputAuthority`]. The projection
//! is one-way: nothing converts one readiness type into the other.
//!
//! Evidence is bound to the owner's instance epoch and to four anchors
//! (configuration revision, trust revision, host epoch and peer link). An
//! anchor change eagerly demotes every dependent confirmed fact to
//! [`FactState::Stale`] and cancels its outstanding check, so a stale,
//! reordered, ABA-recycled, cross-instance or backdated observation can never
//! confirm anything. Time is caller-supplied through [`Tick`] with a
//! high-water mark, so a backwards clock can never revive expired evidence.
//!
//! The owner must use exactly one ledger per lifecycle instance epoch and
//! never reuse that epoch for another live ledger, mirroring the identity
//! obligation of [`kvm_agent_model::Lifecycle`]. A model gate value must come
//! from an [`ReadinessLedger::evaluate`] in the same owner step as the
//! `resume`/`prepared` call that consumes it.
//!
//! # Example
//!
//! ```
//! use kvm_agent_readiness::{Fact, FactState, ReadinessLedger, Tick};
//!
//! let mut ledger = ReadinessLedger::new(1);
//! // A fresh ledger has observed nothing; the honest default is Unknown.
//! let evaluation = ledger.evaluate(Tick(1));
//! assert_eq!(evaluation.state(Fact::Configuration), FactState::Unknown);
//! assert!(!evaluation.gate.is_ready());
//! assert!(!evaluation.changed);
//!
//! // Checks cannot even start while a dependent anchor is unknown.
//! assert!(matches!(
//!     ledger.begin_check(Fact::Configuration),
//!     Err(kvm_agent_readiness::Rejected::AnchorUnknown)
//! ));
//!
//! // Anchor moves are strictly increasing; nothing has been observed yet.
//! ledger.set_config_revision(kvm_agent_readiness::ConfigRevision(1)).unwrap();
//! assert!(matches!(
//!     ledger.set_config_revision(kvm_agent_readiness::ConfigRevision(1)),
//!     Err(kvm_agent_readiness::Rejected::NotNewer)
//! ));
//! assert!(ledger
//!     .set_config_revision(kvm_agent_readiness::ConfigRevision(2))
//!     .is_ok());
//! let evaluation = ledger.evaluate(Tick(2));
//! assert_eq!(evaluation.state(Fact::Configuration), FactState::Unknown);
//! assert!(!evaluation.changed);
//! ```

/// One independently owned readiness fact. No fact implies another.
///
/// The order of [`Fact::ALL`] is fixed and every internal array of fact data
/// uses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fact {
    /// The committed configuration at the current configuration revision,
    /// validated for session use by the agent's configuration writer.
    Configuration,
    /// The committed peer/display layout validated against displays seen in
    /// the current host epoch.
    Topology,
    /// The configured peer has a reviewed enrollment record at the current
    /// trust revision.
    Enrollment,
    /// A fresh native permission preflight in the current host epoch found
    /// every capture/injection permission the configuration needs.
    Permissions,
    /// The required keyboards, pointers and displays were enumerated in the
    /// current host epoch and suffice for the configuration revision.
    Inventory,
    /// An authenticated, encrypted channel to the enrolled identity exists
    /// for the exact peer link, with health observed recently.
    PeerAuthentication,
    /// This host holds an exclusive local capture-owner claim and the peer
    /// acknowledged it as the authority source for the exact peer link.
    InputAuthority,
}

impl Fact {
    /// All seven facts in fixed internal order.
    pub const ALL: [Fact; 7] = [
        Fact::Configuration,
        Fact::Topology,
        Fact::Enrollment,
        Fact::Permissions,
        Fact::Inventory,
        Fact::PeerAuthentication,
        Fact::InputAuthority,
    ];

    const fn index(self) -> usize {
        match self {
            Fact::Configuration => 0,
            Fact::Topology => 1,
            Fact::Enrollment => 2,
            Fact::Permissions => 3,
            Fact::Inventory => 4,
            Fact::PeerAuthentication => 5,
            Fact::InputAuthority => 6,
        }
    }

    const fn depends_on_trust(self) -> bool {
        matches!(
            self,
            Fact::Enrollment | Fact::PeerAuthentication | Fact::InputAuthority
        )
    }

    const fn depends_on_host(self) -> bool {
        matches!(
            self,
            Fact::Topology
                | Fact::Permissions
                | Fact::Inventory
                | Fact::PeerAuthentication
                | Fact::InputAuthority
        )
    }

    const fn depends_on_peer(self) -> bool {
        matches!(self, Fact::PeerAuthentication | Fact::InputAuthority)
    }

    /// Whether a confirmation of this fact must carry a finite expiry.
    const fn requires_finite_expiry(self) -> bool {
        matches!(
            self,
            Fact::Permissions | Fact::PeerAuthentication | Fact::InputAuthority
        )
    }
}

/// Per-fact evidence category. Every variant except `Confirmed` projects to
/// `Unconfirmed` on both readiness types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactState {
    /// Never observed by this ledger instance. The honest default.
    Unknown,
    /// A current check completed and the requirement is not satisfied.
    Unmet,
    /// The observation itself failed. Nothing is known.
    Faulted,
    /// Confirmed earlier and no longer counts: expiry, anchor change or
    /// explicit invalidation.
    Stale,
    /// A current check completed and its expiry is still ahead. Counts until
    /// expiry, an anchor change or invalidation.
    Confirmed,
}

/// Configuration revision anchor. Strictly increasing per ledger. This is a
/// configuration revision, not a snapshot revision.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConfigRevision(pub u64);

impl core::fmt::Debug for ConfigRevision {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConfigRevision([REDACTED])")
    }
}

/// Trust revision anchor. Strictly increasing per ledger.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TrustRevision(pub u64);

impl core::fmt::Debug for TrustRevision {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TrustRevision([REDACTED])")
    }
}

/// Host epoch anchor: advanced by the owner on wake, lock, unlock, session
/// switch, input-desktop change and any permission-change notice. Strictly
/// increasing per ledger.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct HostEpoch(pub u64);

impl core::fmt::Debug for HostEpoch {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HostEpoch([REDACTED])")
    }
}

/// Caller-supplied monotonic time. The ledger reads no clock; a `now` at or
/// below the high-water mark is clamped up to it, so a backwards clock can
/// never revive expired evidence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tick(pub u64);

impl core::fmt::Debug for Tick {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Tick([REDACTED])")
    }
}

/// Opaque peer link identity: the exact session and generation of the
/// authenticated channel. Any different value, including to or from none,
/// counts as an anchor change; the same value is a no-op.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PeerLink {
    session: u64,
    generation: u64,
}

impl core::fmt::Debug for PeerLink {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PeerLink([REDACTED])")
    }
}

/// How long a confirmation counts.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Expiry {
    /// Counts strictly while `now < t`.
    At(Tick),
    /// Counts until explicitly invalidated or demoted by an anchor change.
    UntilInvalidated,
}

impl core::fmt::Debug for Expiry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Expiry([REDACTED])")
    }
}

/// The result of one observation, supplied by the fact owner when completing
/// a check.
///
/// Only [`Outcome::unmet`] and [`Outcome::faulted`] are public. There is no
/// public confirmation path in this crate, so no downstream crate can produce
/// a confirmed fact through it.
///
/// ```
/// let unmet = kvm_agent_readiness::Outcome::unmet();
/// let faulted = kvm_agent_readiness::Outcome::faulted();
/// let _expiry = kvm_agent_readiness::Expiry::UntilInvalidated;
/// assert_eq!(format!("{unmet:?}"), "Outcome::unmet");
/// assert_eq!(format!("{faulted:?}"), "Outcome::faulted");
/// ```
///
/// A met outcome cannot be built from outside this crate:
///
/// ```compile_fail,E0599
/// // No public constructor confirms a fact, by design.
/// let fabricated =
///     kvm_agent_readiness::Outcome::met(kvm_agent_readiness::Expiry::UntilInvalidated);
/// ```
#[derive(Eq, PartialEq)]
pub struct Outcome {
    inner: OutcomeInner,
}

#[derive(Eq, PartialEq)]
enum OutcomeInner {
    /// Constructed only by the cfg(test) fixture; production code can never
    /// build this variant.
    #[cfg_attr(not(test), allow(dead_code))]
    Met(Expiry),
    Unmet,
    Faulted,
}

impl Outcome {
    /// The owner observed the requirement and it is not satisfied.
    #[must_use]
    pub const fn unmet() -> Self {
        Self {
            inner: OutcomeInner::Unmet,
        }
    }

    /// The observation itself failed. Nothing is known.
    #[must_use]
    pub const fn faulted() -> Self {
        Self {
            inner: OutcomeInner::Faulted,
        }
    }

    /// Test fixture only: a met observation. Never compiled into production
    /// builds, so production code cannot confirm a fact.
    #[cfg(test)]
    pub(crate) const fn met(expiry: Expiry) -> Self {
        Self {
            inner: OutcomeInner::Met(expiry),
        }
    }
}

impl core::fmt::Debug for Outcome {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner {
            OutcomeInner::Unmet => formatter.write_str("Outcome::unmet"),
            OutcomeInner::Faulted => formatter.write_str("Outcome::faulted"),
            OutcomeInner::Met(_) => formatter.write_str("Outcome::met([REDACTED])"),
        }
    }
}

/// A single-use, non-cloning handle on one outstanding check. Completing it
/// consumes it; issuing a new check for the same fact supersedes it.
#[derive(Eq, PartialEq)]
pub struct CheckTicket {
    instance: u128,
    fact: Fact,
    id: u64,
    captured: CapturedAnchors,
}

impl CheckTicket {
    /// The fact this ticket was issued for. The only accessor.
    #[must_use]
    pub const fn fact(&self) -> Fact {
        self.fact
    }
}

// Redaction: instance, check id and captured anchors never print.
#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for CheckTicket {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CheckTicket")
            .field("fact", &self.fact)
            .finish()
    }
}

/// Closed rejection set. Rejections never mutate the ledger, including its
/// high-water mark. No rejection carries an instance, anchor, check id or
/// tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejected {
    /// The new revision, epoch or link is not strictly newer than the
    /// current one.
    NotNewer,
    /// The fact depends on an anchor that is still unknown. A peer anchor of
    /// none counts as unknown.
    AnchorUnknown,
    /// The ticket is from another instance, superseded, or its captured
    /// anchors no longer match the current anchors.
    StaleCheck,
    /// A met outcome on a fact with a required finite expiry did not carry
    /// one.
    ExpiryRequired,
    /// The check id counter is exhausted; no new checks can be issued.
    /// Demotions, sweeps and evaluation keep working.
    CheckExhausted,
}

/// A pure projection of the ledger's seven fact states. `changed` means the
/// wire projection differs from the previous evaluation's; before the first
/// evaluation the previous projection is all-`Unconfirmed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evaluation {
    /// Six-field wire projection for display and snapshots.
    pub api: kvm_agent_api::Readiness,
    /// Four-field gate projection for the lifecycle. Stronger than its field
    /// names suggest; read it only through `is_ready()`.
    pub gate: kvm_agent_model::Readiness,
    /// Whether `api` differs from the previous evaluation's `api`.
    pub changed: bool,
    states: [FactState; 7],
}

impl Evaluation {
    /// The evidence category of one fact.
    #[must_use]
    pub const fn state(&self, fact: Fact) -> FactState {
        self.states[fact.index()]
    }
}

/// The fixed one-way mapping from seven fact states to both readiness types.
/// Pure, so it can be tested exhaustively.
fn project(states: [FactState; 7]) -> (kvm_agent_api::Readiness, kvm_agent_model::Readiness) {
    let c = |index: usize| states[index] == FactState::Confirmed;
    let api = |on: bool| {
        if on {
            kvm_agent_api::Prerequisite::Confirmed
        } else {
            kvm_agent_api::Prerequisite::Unconfirmed
        }
    };
    let model = |on: bool| {
        if on {
            kvm_agent_model::Prerequisite::Confirmed
        } else {
            kvm_agent_model::Prerequisite::Unconfirmed
        }
    };
    let api_readiness = kvm_agent_api::Readiness {
        configuration: api(c(Fact::Configuration.index()) && c(Fact::Topology.index())),
        enrollment: api(c(Fact::Enrollment.index())),
        permissions: api(c(Fact::Permissions.index())),
        inventory: api(c(Fact::Inventory.index())),
        peer_authentication: api(c(Fact::PeerAuthentication.index())),
        input_authority: api(c(Fact::InputAuthority.index())),
    };
    let gate = kvm_agent_model::Readiness {
        configuration: model(c(Fact::Configuration.index())),
        topology: model(c(Fact::Topology.index())),
        permissions: model(c(Fact::Permissions.index()) && c(Fact::Inventory.index())),
        authenticated_peer: model(
            c(Fact::Enrollment.index())
                && c(Fact::PeerAuthentication.index())
                && c(Fact::InputAuthority.index()),
        ),
    };
    (api_readiness, gate)
}

/// The four dependent anchors captured when a ticket was issued.
#[derive(Clone, Copy, Eq, PartialEq)]
struct CapturedAnchors {
    config: Option<u64>,
    trust: Option<u64>,
    host: Option<u64>,
    peer: Option<PeerLink>,
}

/// Private anchor kinds, used to name sweep dependencies.
#[derive(Clone, Copy)]
enum Anchor {
    Config,
    Trust,
    Host,
    Peer,
}

impl Anchor {
    const fn is_dependency_of(self, fact: Fact) -> bool {
        match self {
            // Every fact depends on the configuration revision.
            Anchor::Config => true,
            Anchor::Trust => fact.depends_on_trust(),
            Anchor::Host => fact.depends_on_host(),
            Anchor::Peer => fact.depends_on_peer(),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Entry {
    state: FactState,
    outstanding: Option<u64>,
    expiry: Option<Expiry>,
}

const UNKNOWN_ENTRY: Entry = Entry {
    state: FactState::Unknown,
    outstanding: None,
    expiry: None,
};

const ALL_UNCONFIRMED_WIRE: kvm_agent_api::Readiness = kvm_agent_api::Readiness {
    configuration: kvm_agent_api::Prerequisite::Unconfirmed,
    enrollment: kvm_agent_api::Prerequisite::Unconfirmed,
    permissions: kvm_agent_api::Prerequisite::Unconfirmed,
    inventory: kvm_agent_api::Prerequisite::Unconfirmed,
    peer_authentication: kvm_agent_api::Prerequisite::Unconfirmed,
    input_authority: kvm_agent_api::Prerequisite::Unconfirmed,
};

/// One owner-held evidence ledger. Pure: no I/O, no clock, no threads, no
/// allocation, no `unsafe`.
///
/// Use exactly one ledger per lifecycle instance epoch and never reuse that
/// epoch for another live ledger. The ledger is not publicly cloneable.
#[derive(Eq, PartialEq)]
pub struct ReadinessLedger {
    instance: u128,
    next_check: u64,
    config: Option<u64>,
    trust: Option<u64>,
    host: Option<u64>,
    peer: Option<PeerLink>,
    high_water: u64,
    entries: [Entry; 7],
    previous_wire: kvm_agent_api::Readiness,
}

// Redaction: instance, anchors, check ids, ticks and outstanding checks
// never print; only the seven state categories do.
#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for ReadinessLedger {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReadinessLedger")
            .field(
                "configuration",
                &self.entries[Fact::Configuration.index()].state,
            )
            .field("topology", &self.entries[Fact::Topology.index()].state)
            .field("enrollment", &self.entries[Fact::Enrollment.index()].state)
            .field(
                "permissions",
                &self.entries[Fact::Permissions.index()].state,
            )
            .field("inventory", &self.entries[Fact::Inventory.index()].state)
            .field(
                "peer_authentication",
                &self.entries[Fact::PeerAuthentication.index()].state,
            )
            .field(
                "input_authority",
                &self.entries[Fact::InputAuthority.index()].state,
            )
            .finish()
    }
}

/// Unit tests may snapshot the ledger to prove rejections do not mutate it.
/// This implementation never exists in production builds.
#[cfg(test)]
impl Clone for ReadinessLedger {
    fn clone(&self) -> Self {
        Self {
            instance: self.instance,
            next_check: self.next_check,
            config: self.config,
            trust: self.trust,
            host: self.host,
            peer: self.peer,
            high_water: self.high_water,
            entries: self.entries,
            previous_wire: self.previous_wire,
        }
    }
}

impl ReadinessLedger {
    /// Starts with every fact `Unknown` and every anchor unknown. Supply the
    /// same owner epoch as the paired [`kvm_agent_model::Lifecycle`]; a new
    /// agent instance means a new ledger, and nothing carries over.
    #[must_use]
    pub const fn new(instance: u128) -> Self {
        Self {
            instance,
            next_check: 0,
            config: None,
            trust: None,
            host: None,
            peer: None,
            high_water: 0,
            entries: [UNKNOWN_ENTRY; 7],
            previous_wire: ALL_UNCONFIRMED_WIRE,
        }
    }

    /// Sets the configuration revision anchor. Strictly increasing; on
    /// success it demotes every confirmed fact to `Stale` (all seven depend
    /// on the configuration, including `Permissions`, because the
    /// configuration determines which native permissions are required) and
    /// cancels every outstanding check.
    ///
    /// # Errors
    /// [`Rejected::NotNewer`] if a revision is already set and the new one is
    /// not strictly greater. Nothing changes.
    pub fn set_config_revision(&mut self, revision: ConfigRevision) -> Result<(), Rejected> {
        if self.config.is_some_and(|current| revision.0 <= current) {
            return Err(Rejected::NotNewer);
        }
        self.config = Some(revision.0);
        self.sweep(Anchor::Config);
        Ok(())
    }

    /// Sets the trust revision anchor. Strictly increasing; on success it
    /// demotes and cancels `Enrollment`, `PeerAuthentication` and
    /// `InputAuthority`.
    ///
    /// # Errors
    /// [`Rejected::NotNewer`] if a revision is already set and the new one is
    /// not strictly greater. Nothing changes.
    pub fn set_trust_revision(&mut self, revision: TrustRevision) -> Result<(), Rejected> {
        if self.trust.is_some_and(|current| revision.0 <= current) {
            return Err(Rejected::NotNewer);
        }
        self.trust = Some(revision.0);
        self.sweep(Anchor::Trust);
        Ok(())
    }

    /// Advances the host epoch anchor. Strictly increasing; on success it
    /// demotes and cancels `Topology`, `Permissions`, `Inventory`,
    /// `PeerAuthentication` and `InputAuthority`. The owner advances it on
    /// wake, lock, unlock, session switch, input-desktop change and any
    /// permission-change notice.
    ///
    /// # Errors
    /// [`Rejected::NotNewer`] if an epoch is already set and the new one is
    /// not strictly greater. Nothing changes.
    pub fn advance_host_epoch(&mut self, epoch: HostEpoch) -> Result<(), Rejected> {
        if self.host.is_some_and(|current| epoch.0 <= current) {
            return Err(Rejected::NotNewer);
        }
        self.host = Some(epoch.0);
        self.sweep(Anchor::Host);
        Ok(())
    }

    /// Sets the peer link anchor. Any different value, including to or from
    /// none, is a change and sweeps `PeerAuthentication` and `InputAuthority`;
    /// the same value is a no-op with no sweep.
    pub fn set_peer_link(&mut self, link: Option<PeerLink>) {
        if self.peer == link {
            return;
        }
        self.peer = link;
        self.sweep(Anchor::Peer);
    }

    /// Issues a new check ticket for one fact, replacing any outstanding
    /// check for it, so the older ticket goes stale. Never changes the fact's
    /// state: a confirmed fact stays confirmed while being re-checked.
    ///
    /// # Errors
    /// [`Rejected::AnchorUnknown`] if a dependent anchor is unknown (a peer
    /// anchor of none counts as unknown), or [`Rejected::CheckExhausted`] if
    /// the check id counter would overflow. Nothing changes.
    pub fn begin_check(&mut self, fact: Fact) -> Result<CheckTicket, Rejected> {
        if !self.anchors_ready(fact) {
            return Err(Rejected::AnchorUnknown);
        }
        let id = self
            .next_check
            .checked_add(1)
            .ok_or(Rejected::CheckExhausted)?;
        self.next_check = id;
        let ticket = CheckTicket {
            instance: self.instance,
            fact,
            id,
            captured: CapturedAnchors {
                config: self.config,
                trust: self.trust,
                host: self.host,
                peer: self.peer,
            },
        };
        self.entries[fact.index()].outstanding = Some(id);
        Ok(ticket)
    }

    /// Completes one check, consuming its ticket. Accepted only when the
    /// ticket's instance matches, its id is still the fact's outstanding
    /// check, its captured dependent anchors still equal the current anchors,
    /// and a met outcome on a finite-expiry fact carries `Expiry::At`.
    /// Validation runs before any mutation, including the high-water mark.
    ///
    /// On success the outstanding check is cleared, the time high-water mark
    /// advances to at least `now`, every entry whose finite expiry has passed
    /// is demoted to `Stale`, and then the fact becomes the outcome's state.
    ///
    /// # Errors
    /// [`Rejected::StaleCheck`] for a foreign-instance, superseded or
    /// anchor-mismatched ticket, or [`Rejected::ExpiryRequired`] for a met
    /// outcome missing its finite expiry. Nothing changes.
    // Taking the ticket and outcome by value is the single-use contract: a
    // consumed check can never be completed twice.
    #[allow(clippy::needless_pass_by_value)]
    pub fn complete_check(
        &mut self,
        ticket: CheckTicket,
        outcome: Outcome,
        now: Tick,
    ) -> Result<(), Rejected> {
        if ticket.instance != self.instance {
            return Err(Rejected::StaleCheck);
        }
        if self.entries[ticket.fact.index()].outstanding != Some(ticket.id) {
            return Err(Rejected::StaleCheck);
        }
        if !self.captured_matches_current(ticket.fact, &ticket.captured) {
            return Err(Rejected::StaleCheck);
        }
        if let OutcomeInner::Met(expiry) = outcome.inner {
            if ticket.fact.requires_finite_expiry() && !matches!(expiry, Expiry::At(_)) {
                return Err(Rejected::ExpiryRequired);
            }
        }
        let effective_now = self.high_water.max(now.0);
        self.high_water = effective_now;
        self.expire_all(effective_now);
        let entry = &mut self.entries[ticket.fact.index()];
        entry.outstanding = None;
        let (state, expiry) = match outcome.inner {
            OutcomeInner::Unmet => (FactState::Unmet, None),
            OutcomeInner::Faulted => (FactState::Faulted, None),
            OutcomeInner::Met(Expiry::At(tick)) if effective_now < tick.0 => {
                (FactState::Confirmed, Some(Expiry::At(tick)))
            }
            OutcomeInner::Met(Expiry::At(_)) => (FactState::Stale, None),
            OutcomeInner::Met(expiry @ Expiry::UntilInvalidated) => {
                (FactState::Confirmed, Some(expiry))
            }
        };
        entry.state = state;
        entry.expiry = expiry;
        Ok(())
    }

    /// Demotes a confirmed fact to `Stale` and cancels its outstanding check.
    /// Leaves every other state unchanged. Always allowed.
    pub fn invalidate(&mut self, fact: Fact) {
        let entry = &mut self.entries[fact.index()];
        if entry.state == FactState::Confirmed {
            entry.state = FactState::Stale;
        }
        entry.outstanding = None;
    }

    /// Advances the high-water mark to at least `now`, demotes every entry
    /// whose finite expiry has passed, then projects the seven states to both
    /// readiness types. `changed` compares the wire projection against the
    /// previous evaluation's.
    pub fn evaluate(&mut self, now: Tick) -> Evaluation {
        let effective_now = self.high_water.max(now.0);
        self.high_water = effective_now;
        self.expire_all(effective_now);
        let mut states = [FactState::Unknown; 7];
        for (slot, fact) in states.iter_mut().zip(Fact::ALL) {
            *slot = self.entries[fact.index()].state;
        }
        let (api, gate) = project(states);
        let changed = api != self.previous_wire;
        self.previous_wire = api;
        Evaluation {
            api,
            gate,
            changed,
            states,
        }
    }

    /// Demotes every confirmed fact depending on the anchor to `Stale` and
    /// cancels every dependent outstanding check. `Unknown`, `Unmet` and
    /// `Faulted` facts keep their state.
    fn sweep(&mut self, anchor: Anchor) {
        for fact in Fact::ALL {
            if !anchor.is_dependency_of(fact) {
                continue;
            }
            let entry = &mut self.entries[fact.index()];
            if entry.state == FactState::Confirmed {
                entry.state = FactState::Stale;
            }
            entry.outstanding = None;
        }
    }

    /// Demotes every confirmed entry whose finite expiry is not after
    /// `effective_now`.
    fn expire_all(&mut self, effective_now: u64) {
        for entry in &mut self.entries {
            if entry.state != FactState::Confirmed {
                continue;
            }
            if let Some(Expiry::At(tick)) = entry.expiry {
                if effective_now >= tick.0 {
                    entry.state = FactState::Stale;
                }
            }
        }
    }

    /// Whether every anchor the fact depends on is known. A peer anchor of
    /// none counts as unknown.
    fn anchors_ready(&self, fact: Fact) -> bool {
        self.config.is_some()
            && (!fact.depends_on_trust() || self.trust.is_some())
            && (!fact.depends_on_host() || self.host.is_some())
            && (!fact.depends_on_peer() || self.peer.is_some())
    }

    /// Whether the dependent anchors captured at issue still equal the
    /// current ones. A defense-in-depth repeat of the eager sweep.
    fn captured_matches_current(&self, fact: Fact, captured: &CapturedAnchors) -> bool {
        // Every fact depends on the configuration revision.
        captured.config == self.config
            && (!fact.depends_on_trust() || captured.trust == self.trust)
            && (!fact.depends_on_host() || captured.host == self.host)
            && (!fact.depends_on_peer() || captured.peer == self.peer)
    }
}

#[cfg(test)]
mod tests;
