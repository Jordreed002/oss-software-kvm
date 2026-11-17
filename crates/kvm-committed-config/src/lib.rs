//! In-memory owner of committed configuration revisions (ADR 0017).
//!
//! This crate gives committed configuration its transaction semantics: one
//! optional committed [`kvm_layout::Layout`], at most one pending commit and
//! at most one use lease, owned by a single `&mut self` owner with no threads,
//! synchronization, I/O, clock, allocation, `unsafe` or features. It is
//! `no_std` outside tests, like `kvm-layout`.
//!
//! In this slice the committed configuration holds only a layout. Keyboard,
//! failsafe, clipboard, startup, network and peer settings are not modeled;
//! every future section must share the single [`ConfigRevision`] so one
//! revision names one whole configuration.
//!
//! # What this owner proves
//!
//! * a committed layout satisfies every ADR 0006 geometry rule, by
//!   construction, because it can only be a built
//!   [`kvm_layout::LayoutDraft`],
//! * each committed revision is unique within the instance and strictly
//!   increasing, with gaps after burned revisions,
//! * a commit applies only to the exact revision and inventory generation the
//!   draft was based on,
//! * no commit happens while the committed layout is leased for use or while
//!   another commit is pending, and
//! * a rejected or failed commit leaves the previous committed record exactly
//!   as it was.
//!
//! # What this owner never proves
//!
//! Nothing here confirms anything. The committed record is **in-memory only**;
//! its durability is `Unconfirmed`, because no store read-back exists in this
//! crate. It also never proves that the layout matches displays actually
//! present on any host, that any peer has the same revision, that any host is
//! enrolled or trusted, which host is local, any permission, or any input
//! authority. The use lease (§5) is a fence the caller must honor, not
//! evidence. Nothing in this crate depends on or calls the readiness ledger,
//! the lifecycle model, the local API or the coordinator, and no method takes
//! or returns any of their types.
//!
//! [`ConfigOwner::restore`] (ADR 0018 §9) opens a fresh instance at a state a
//! caller read back by recovery. It is a **caller claim** at the same trust
//! level as [`WriteReport::Applied`]: it proves no read-back, no durability
//! and nothing for readiness, and a restored record reports
//! `inventory() == None` because it was prepared against no generation of the
//! new instance.
//!
//! # Identifiers
//!
//! [`ConfigRevision`] is a configuration revision only. It is not a snapshot
//! revision, a device-route revision, a trust revision or a `HostEpoch`, and
//! this crate defines no `From`, `Into` or `as` path between it and any other
//! revision type. [`InventoryGeneration`] is a caller-supplied fence value,
//! not an inventory: it carries no display list, and advancing it proves
//! nothing about real displays. Nothing in production advances it yet.
//!
//! # Drafts and the two-phase commit
//!
//! [`ConfigOwner::begin_draft`] takes the exact [`Base`] the draft expects to
//! replace and the current [`InventoryGeneration`]. Drafts start empty and a
//! commit replaces the whole layout; there is no rebase and no "start from
//! committed" convenience. [`ConfigOwner::prepare_commit`] re-checks
//! everything and stages the built layout in a single pending slot, reserving
//! the next revision. [`ConfigOwner::finish_commit`] consumes the token and a
//! caller-supplied [`WriteReport`] describing the caller's own store step.
//! A pure in-memory caller with no store reports
//! [`WriteReport::Applied`]; no variant is a durability claim.
//!
//! # Example
//!
//! The public commit path, end to end, with a pure in-memory `Applied`:
//!
//! ```
//! use kvm_committed_config::{
//!     Base, Finished, InventoryGeneration, StandardConfigOwner, WriteReport,
//! };
//! use kvm_layout::{DisplayId, DisplayKey, Edge, HostId, Rect};
//!
//! # fn main() {
//! let mut owner = StandardConfigOwner::new(1);
//!
//! // A draft needs a known, current inventory generation. The generation is
//! // a caller-supplied fence value only: no display list, no evidence.
//! let generation = InventoryGeneration::new(1).unwrap();
//! owner.advance_inventory_generation(generation).unwrap();
//!
//! // Drafts start empty and replace the whole layout. Every edit validates
//! // before it mutates, exactly like `kvm_layout::LayoutDraft`.
//! let mut draft = owner.begin_draft(Base::Uncommitted, generation).unwrap();
//! let west = DisplayKey::new(HostId::new(0x11).unwrap(), DisplayId::new(1).unwrap());
//! let east = DisplayKey::new(HostId::new(0x22).unwrap(), DisplayId::new(2).unwrap());
//! draft
//!     .add_display(west, Rect::new(0.0, 0.0, 1920.0, 1080.0).unwrap())
//!     .unwrap();
//! draft
//!     .add_display(east, Rect::new(1920.0, 0.0, 1920.0, 1080.0).unwrap())
//!     .unwrap();
//! // Reciprocal links are explicit: nothing infers the return direction.
//! draft.add_link(west, Edge::Right, east, Edge::Left).unwrap();
//! draft.add_link(east, Edge::Left, west, Edge::Right).unwrap();
//!
//! // Two-phase commit with the persistence boundary in between.
//! let pending = owner.prepare_commit(&draft).unwrap();
//! let finished = owner.finish_commit(pending, WriteReport::Applied).unwrap();
//!
//! assert!(matches!(finished, Finished::Committed(_)));
//! let committed = owner.committed().expect("committed record");
//! assert_eq!(committed.revision().get(), 1);
//! // A prepared commit carries its generation; only a restored record
//! // reports `None` (ADR 0018 §9).
//! assert_eq!(committed.inventory(), Some(generation));
//! assert_eq!(committed.layout().display_count(), 2);
//! assert_eq!(committed.layout().link_count(), 2);
//! # }
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::num::NonZeroU64;

use kvm_layout::{DisplayKey, Edge, Layout, LayoutDraft, LayoutError, Rect};

#[cfg(test)]
mod tests;

/// A configuration revision issued by one [`ConfigOwner`] instance.
///
/// The first revision is 1, revisions strictly increase within an instance,
/// and a revision is never reused, even after a failed commit burned it, so
/// committed revisions can have gaps. Gaps mean a revision is only an
/// identity that strictly increases: it is not a counter of commits.
///
/// There is no public constructor. Revisions are issued only by
/// [`ConfigOwner::prepare_commit`]; the only other ways to hold one are
/// [`Committed::revision`], [`PendingCommit::revision`],
/// [`UseLease::revision`] and [`Finished::Committed`]. This type is a
/// configuration revision only: this crate defines no conversion between it
/// and any other revision type.
///
/// Obtaining a revision through the owner works:
///
/// ```
/// # use kvm_committed_config::{
/// #     Base, InventoryGeneration, StandardConfigOwner, WriteReport,
/// # };
/// # let mut owner = StandardConfigOwner::new(1);
/// # let generation = InventoryGeneration::new(1).unwrap();
/// # owner.advance_inventory_generation(generation).unwrap();
/// # let draft = owner.begin_draft(Base::Uncommitted, generation).unwrap();
/// # let pending = owner.prepare_commit(&draft).unwrap();
/// let revision = pending.revision();
/// assert_eq!(revision.get(), 1);
/// # let _ = owner.finish_commit(pending, WriteReport::Applied).unwrap();
/// ```
///
/// Forging one does not, because the tuple constructor is private:
///
/// ```compile_fail,E0603
/// let forged = kvm_committed_config::ConfigRevision(1);
/// ```
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct ConfigRevision(NonZeroU64);

impl ConfigRevision {
    /// Builds a revision from a reservation value that the caller has already
    /// checked is nonzero. Private: only the owner issues revisions.
    fn from_reserved(value: u64) -> Option<Self> {
        NonZeroU64::new(value).map(Self)
    }

    /// Builds a revision from a persisted nonzero value that
    /// [`ConfigOwner::restore`] checked against the restored reservation.
    /// Private: restore is the only second issuer.
    const fn from_nonzero(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// Returns the revision value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Debug for ConfigRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): no revision value is printed.
        f.write_str("ConfigRevision")
    }
}

/// A caller-supplied inventory generation fence value.
///
/// This is not an inventory: it carries no display list. Advancing it says
/// only "whatever inventory a draft was prepared against may have changed".
/// The caller can pass any strictly increasing value, so it proves nothing
/// about real displays; nothing in production advances it in this slice.
/// Public callers can supply a generation and begin a draft, but that
/// supplies no evidence of observed inventory.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct InventoryGeneration(NonZeroU64);

impl InventoryGeneration {
    /// Creates a generation from a raw value.
    ///
    /// # Errors
    ///
    /// Returns `None` when `value` is zero.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(nonzero) => Some(Self(nonzero)),
            None => None,
        }
    }

    /// Returns the generation value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Debug for InventoryGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): no generation value is printed.
        f.write_str("InventoryGeneration")
    }
}

/// The exact committed state a draft expects to replace.
///
/// A draft based on an old revision can never be moved onto a newer one:
/// [`ConfigOwner::prepare_commit`] rejects any base that is not the current
/// committed state, so edits made against a map the user no longer sees can
/// never be silently applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Base {
    /// Nothing is committed yet.
    Uncommitted,
    /// The draft replaces the given committed revision.
    Revision(ConfigRevision),
}

/// A whole-replacement layout draft bound to one owner instance, base and
/// inventory generation.
///
/// Only [`ConfigOwner::begin_draft`] constructs a [`ConfigDraft`]. It
/// forwards every edit to an inner [`kvm_layout::LayoutDraft`], so each
/// `add_*` call validates before it mutates and leaves the draft exactly as
/// it was on error, returning [`kvm_layout::LayoutError`] unchanged. Drafts
/// start empty and a commit replaces the whole layout: the caller restates
/// the complete layout.
///
/// The draft is `Clone`, and a clone is harmless: every commit re-checks the
/// base, so replaying an already committed draft is rejected with
/// [`Rejected::RevisionMismatch`]. There is no rebase and no setter for the
/// base or the inventory generation.
#[derive(Clone)]
pub struct ConfigDraft<const DISPLAYS: usize, const LINKS: usize> {
    instance: u128,
    base: Base,
    inventory: InventoryGeneration,
    draft: LayoutDraft<DISPLAYS, LINKS>,
}

impl<const DISPLAYS: usize, const LINKS: usize> ConfigDraft<DISPLAYS, LINKS> {
    /// Stages a display rectangle, validating before mutating.
    ///
    /// # Errors
    ///
    /// Forwards [`LayoutDraft::add_display`](kvm_layout::LayoutDraft::add_display)
    /// unchanged: duplicate keys, positive-area same-host overlap and display
    /// capacity exhaustion, each leaving this draft exactly as it was.
    pub fn add_display(&mut self, key: DisplayKey, rect: Rect) -> Result<(), LayoutError> {
        self.draft.add_display(key, rect)
    }

    /// Stages one explicit directional full-edge link, validating before
    /// mutating.
    ///
    /// # Errors
    ///
    /// Forwards [`LayoutDraft::add_link`](kvm_layout::LayoutDraft::add_link)
    /// unchanged: missing endpoints, same-host endpoints, orientation
    /// mismatch, duplicate source edge and link capacity exhaustion, each
    /// leaving this draft exactly as it was.
    pub fn add_link(
        &mut self,
        source: DisplayKey,
        source_edge: Edge,
        destination: DisplayKey,
        destination_edge: Edge,
    ) -> Result<(), LayoutError> {
        self.draft
            .add_link(source, source_edge, destination, destination_edge)
    }

    /// Number of displays staged in the draft.
    #[must_use]
    pub fn display_count(&self) -> usize {
        self.draft.display_count()
    }

    /// Number of links staged in the draft.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.draft.link_count()
    }

    /// Returns the staged rectangle for a display key, if present.
    #[must_use]
    pub fn display(&self, key: DisplayKey) -> Option<Rect> {
        self.draft.display(key)
    }

    /// The exact committed state this draft expects to replace.
    #[must_use]
    pub const fn base(&self) -> Base {
        self.base
    }

    /// The inventory generation this draft was prepared against.
    #[must_use]
    pub const fn inventory(&self) -> InventoryGeneration {
        self.inventory
    }
}

// Redacted by design (ADR 0017 §11): the omitted fields are exactly the
// instance, base and generation values that must not be printed.
#[allow(clippy::missing_fields_in_debug)]
impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for ConfigDraft<DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): no instance, revision, generation, host
        // ID, display ID or rectangle is printed, only staged counts.
        f.debug_struct("ConfigDraft")
            .field("displays", &self.draft.display_count())
            .field("links", &self.draft.link_count())
            .finish()
    }
}

/// The caller's report of its own store step for exactly the pending
/// revision. The explicit, fake-able persistence boundary of ADR 0017 §4.
///
/// This is a public enum on purpose: unlike a readiness met outcome, a
/// committed layout is not readiness evidence, so letting a caller commit can
/// make nothing ready. What stops over-claiming is that nothing maps this
/// owner's state into a confirmation. No variant is "durable": the owner
/// records no durability claim, and the committed record stays in-memory with
/// durability `Unconfirmed`. A pure in-memory caller with no store reports
/// [`WriteReport::Applied`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteReport {
    /// The caller's store step completed for this revision and layout.
    Applied,
    /// The caller's store step definitely did not change stored state.
    NotApplied,
    /// The caller's store step may or may not have changed stored state.
    Indeterminate,
}

/// The outcome of [`ConfigOwner::finish_commit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finished {
    /// The pending layout became the committed record at the reserved
    /// revision.
    Committed(ConfigRevision),
    /// Nothing was applied: the committed record is unchanged and the
    /// reserved revision is burned.
    Preserved,
    /// Nothing was applied and the owner is now permanently [`Rejected::Unsettled`].
    Unsettled,
}

/// An owned token for one prepared commit.
///
/// Issued by [`ConfigOwner::prepare_commit`], consumed by
/// [`ConfigOwner::finish_commit`]. It holds the owner instance and the
/// reserved revision, and is not `Clone` or `Copy`. The owner's
/// [`ConfigOwner::pending_layout`] checks a token so a store step can write
/// exactly the layout that will be committed.
///
/// Dropping a token does not clear the pending slot, and there is no
/// cancellation or token-recovery API, because the owner cannot infer whether
/// an external write happened: a lost token permanently blocks commits and
/// use leases in that instance. Recovery is a new owner instance.
pub struct PendingCommit {
    instance: u128,
    revision: ConfigRevision,
}

impl PendingCommit {
    /// The reserved revision this token will commit at.
    #[must_use]
    pub const fn revision(&self) -> ConfigRevision {
        self.revision
    }
}

impl fmt::Debug for PendingCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): no instance or revision is printed.
        f.write_str("PendingCommit")
    }
}

/// Test-only: forges a token to force rejection paths that the public API
/// cannot reach (a same-instance stale token, or a foreign-instance token
/// that is also stale).
#[cfg(test)]
impl PendingCommit {
    pub(crate) const fn test_forge(instance: u128, revision: ConfigRevision) -> Self {
        Self { instance, revision }
    }
}

/// An owned single use lease pinning the committed revision.
///
/// Issued by [`ConfigOwner::acquire_use`], released by
/// [`ConfigOwner::release_use`], which must receive the exact outstanding
/// lease. Not `Clone` or `Copy`.
///
/// The lease is a fence the caller must honor, not evidence: it proves only
/// that no lease is outstanding when a commit is prepared. Dropping a lease
/// does not release it and there is no `Drop` hook, so a lost lease blocks
/// every later commit for the instance. That fails closed: configuration
/// stays at the map the possibly still active session used. Recovery is a new
/// instance.
pub struct UseLease {
    instance: u128,
    id: u64,
    revision: ConfigRevision,
}

impl UseLease {
    /// The pinned committed revision.
    #[must_use]
    pub const fn revision(&self) -> ConfigRevision {
        self.revision
    }
}

impl fmt::Debug for UseLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): no instance, lease id or revision is
        // printed.
        f.write_str("UseLease")
    }
}

/// Test-only: forges a lease to force the same-instance mismatched-id
/// rejection path, which the public API cannot reach because consumed lease
/// tokens cannot be replayed.
#[cfg(test)]
impl UseLease {
    pub(crate) const fn test_forge(instance: u128, id: u64, revision: ConfigRevision) -> Self {
        Self {
            instance,
            id,
            revision,
        }
    }
}

/// An immutable borrow of the committed record.
///
/// The owner hands out only `&`[`kvm_layout::Layout`], which has no mutator,
/// so the accepted map cannot be edited in place; the only way to replace it
/// is a whole-draft commit. Because this is a borrow, a caller cannot hold an
/// old map past the next `&mut self` call without copying it on purpose. A
/// caller that copies a [`kvm_layout::Layout`] must carry the revision with
/// it: that is an integration rule recorded in ADR 0017 §7.
///
/// No `&mut` layout accessor exists:
///
/// ```compile_fail,E0599
/// # let owner = kvm_committed_config::StandardConfigOwner::new(1);
/// if let Some(committed) = owner.committed() {
///     committed.layout_mut();
/// }
/// ```
#[derive(Clone, Copy)]
pub struct Committed<'a, const DISPLAYS: usize, const LINKS: usize> {
    revision: ConfigRevision,
    /// `None` only for a record installed by [`ConfigOwner::restore`].
    inventory: Option<InventoryGeneration>,
    layout: &'a Layout<DISPLAYS, LINKS>,
}

impl<const DISPLAYS: usize, const LINKS: usize> Committed<'_, DISPLAYS, LINKS> {
    /// The revision of this committed record.
    #[must_use]
    pub const fn revision(&self) -> ConfigRevision {
        self.revision
    }

    /// The inventory generation this record was prepared against, if any.
    ///
    /// It is [`Some`] for every record committed through
    /// [`ConfigOwner::finish_commit`], and can differ from
    /// [`ConfigOwner::current_inventory`] when the generation advanced while
    /// the commit was pending; any readiness integration must treat that
    /// difference as unvalidated topology.
    ///
    /// It is [`None`] exactly for a record installed by
    /// [`ConfigOwner::restore`]: a restored layout was prepared against no
    /// inventory generation of this instance, and inventing one would
    /// fabricate a fence (ADR 0017 §2). `None` therefore means **restored and
    /// unvalidated against any inventory**, and a later readiness integration
    /// must treat it like a mismatched generation (ADR 0017 §4, ADR 0018 §9).
    ///
    /// # Breaking change (ADR 0018 §9)
    ///
    /// This getter returned `InventoryGeneration` before ADR 0018; it now
    /// returns an `Option` for the restored case. The crate has no callers
    /// outside itself, and the doctest and tests changed with it.
    #[must_use]
    pub const fn inventory(&self) -> Option<InventoryGeneration> {
        self.inventory
    }

    /// The committed layout.
    #[must_use]
    pub const fn layout(&self) -> &Layout<DISPLAYS, LINKS> {
        self.layout
    }
}

impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for Committed<'_, DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): counts only, never the derived Layout
        // Debug, which prints host and display IDs and rectangles.
        f.debug_struct("Committed")
            .field("displays", &self.layout.display_count())
            .field("links", &self.layout.link_count())
            .finish()
    }
}

/// Reason an owner call was rejected.
///
/// No variant implies a state change: every rejection path leaves the owner
/// exactly as it was, except that the consumed token or lease argument of a
/// rejected call is gone (a lost token or lease keeps the owner fenced, by
/// design).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejected {
    /// The draft, pending token or lease belongs to a different owner
    /// instance.
    WrongInstance,
    /// The expected committed state is not the current one.
    RevisionMismatch,
    /// No inventory generation has been set.
    InventoryUnknown,
    /// The expected inventory generation is not the current one.
    InventoryMismatch,
    /// The inventory generation did not strictly increase.
    NotNewer,
    /// Another commit is already pending.
    CommitPending,
    /// The pending token does not match the pending commit.
    StalePending,
    /// A use lease is outstanding.
    InUse,
    /// Nothing has been committed yet.
    NothingCommitted,
    /// This is not the outstanding use lease.
    LeaseMismatch,
    /// The next configuration revision would overflow `u64`.
    RevisionExhausted,
    /// The lease id counter would overflow `u64`.
    LeaseExhausted,
    /// The owner is unsettled after an indeterminate write report.
    Unsettled,
    /// A restore supplied a committed revision above the reservation
    /// high-water mark (ADR 0018 §9). Fixed text, no payload, no values.
    RestoreInconsistent,
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::WrongInstance => {
                "the draft, pending commit or lease belongs to a different owner instance"
            }
            Self::RevisionMismatch => {
                "the expected committed state is not the current committed state"
            }
            Self::InventoryUnknown => "no inventory generation has been set",
            Self::InventoryMismatch => "the expected inventory generation is not the current one",
            Self::NotNewer => "the inventory generation must strictly increase",
            Self::CommitPending => "another commit is already pending",
            Self::StalePending => "the pending token does not match the pending commit",
            Self::InUse => "a use lease is outstanding",
            Self::NothingCommitted => "nothing has been committed yet",
            Self::LeaseMismatch => "this is not the outstanding use lease",
            Self::RevisionExhausted => "the configuration revision space is exhausted",
            Self::LeaseExhausted => "the lease id counter is exhausted",
            Self::Unsettled => "the owner is unsettled after an indeterminate write report",
            Self::RestoreInconsistent => {
                "the restored reservation is below the restored committed revision"
            }
        };
        f.write_str(text)
    }
}

impl core::error::Error for Rejected {}

/// One committed record held inline by the owner.
#[derive(Clone, Copy)]
struct CommittedRecord<const DISPLAYS: usize, const LINKS: usize> {
    revision: ConfigRevision,
    /// `None` only for a record installed by `restore` (ADR 0018 §9).
    inventory: Option<InventoryGeneration>,
    layout: Layout<DISPLAYS, LINKS>,
}

/// One prepared commit held in the owner's single pending slot.
#[derive(Clone, Copy)]
struct PendingRecord<const DISPLAYS: usize, const LINKS: usize> {
    revision: ConfigRevision,
    inventory: InventoryGeneration,
    layout: Layout<DISPLAYS, LINKS>,
}

/// One outstanding lease held by the owner.
#[derive(Clone, Copy)]
struct LeaseRecord {
    id: u64,
    /// Kept so the §12 no-mutation comparison can pin the leased revision;
    /// only tests read it (same pattern as `OutcomeInner::Met` in
    /// `kvm-agent-readiness`).
    #[cfg_attr(not(test), allow(dead_code))]
    revision: ConfigRevision,
}

/// The single owner of committed configuration revisions for one instance.
///
/// Holds one optional committed record, at most one pending commit and at
/// most one use lease. Single-owner `&mut self`: no threads, no
/// synchronization, no interior mutability. Not publicly `Clone`.
///
/// The instance value follows ADR 0016 §3: the caller supplies it, uses one
/// owner per instance epoch and never reuses it. Drafts, tokens and leases
/// carry the instance and every owner call rejects a foreign one with
/// [`Rejected::WrongInstance`].
///
/// The owner never fabricates committed state: `committed()` is `None` until
/// a commit finishes, and no default, empty or legacy layout is ever
/// invented.
pub struct ConfigOwner<const DISPLAYS: usize, const LINKS: usize> {
    instance: u128,
    inventory: Option<InventoryGeneration>,
    committed: Option<CommittedRecord<DISPLAYS, LINKS>>,
    pending: Option<PendingRecord<DISPLAYS, LINKS>>,
    /// High-water mark of reserved revisions; 0 means nothing reserved yet.
    reservation: u64,
    lease: Option<LeaseRecord>,
    /// Last issued lease id; 0 means no lease issued yet.
    lease_counter: u64,
    unsettled: bool,
}

/// Test-only snapshot support for the ADR 0017 §12 no-mutation comparison.
#[cfg(test)]
impl<const DISPLAYS: usize, const LINKS: usize> Clone for ConfigOwner<DISPLAYS, LINKS> {
    fn clone(&self) -> Self {
        Self {
            instance: self.instance,
            inventory: self.inventory,
            committed: self.committed,
            pending: self.pending,
            reservation: self.reservation,
            lease: self.lease,
            lease_counter: self.lease_counter,
            unsettled: self.unsettled,
        }
    }
}

/// Test-only presets and forced states sanctioned by ADR 0017 §11/§12.
#[cfg(test)]
impl<const DISPLAYS: usize, const LINKS: usize> ConfigOwner<DISPLAYS, LINKS> {
    /// Presets the reservation high-water mark (T16 near-exhaustion).
    pub(crate) fn test_set_reservation(&mut self, value: u64) {
        self.reservation = value;
    }

    /// Presets the lease id counter (T17 near-exhaustion).
    pub(crate) fn test_set_lease_counter(&mut self, value: u64) {
        self.lease_counter = value;
    }

    /// Forces the unsettled flag while a lease is outstanding (T10). This
    /// state is not reachable through the public API.
    pub(crate) fn test_force_unsettled(&mut self) {
        self.unsettled = true;
    }
}

impl<const DISPLAYS: usize, const LINKS: usize> ConfigOwner<DISPLAYS, LINKS> {
    /// Creates a fresh owner for one instance epoch.
    ///
    /// Nothing is committed, no inventory generation is known, no commit is
    /// pending, no lease exists and the first reserved revision will be 1.
    #[must_use]
    pub const fn new(instance: u128) -> Self {
        Self {
            instance,
            inventory: None,
            committed: None,
            pending: None,
            reservation: 0,
            lease: None,
            lease_counter: 0,
            unsettled: false,
        }
    }

    /// Opens an owner for a fresh instance at a state read back by recovery
    /// (ADR 0018 §9).
    ///
    /// `committed` is the restored committed record, if the recovered image
    /// committed anything: a revision and a [`Layout`] that decoding produced.
    /// `reserved` is the recovered reservation high-water mark. The restored
    /// owner is settled, has no pending commit, no lease, current inventory
    /// [`None`], `reservation = reserved` and `lease_counter = 0`. A restored
    /// committed record carries `inventory() == None`, because it was prepared
    /// against no generation of this instance.
    ///
    /// `restore(instance, None, 0)` is equal to [`ConfigOwner::new`] by the
    /// ADR 0017 §12 comparison helper, and `restore(instance, None, h)` with
    /// `h > 0` is allowed: the first commit is then `h + 1`. If `reserved` is
    /// `u64::MAX`, the next [`ConfigOwner::prepare_commit`] returns
    /// [`Rejected::RevisionExhausted`], which is existing behavior.
    ///
    /// # Trust level: a caller claim
    ///
    /// `restore` is a **caller claim** at the same trust level as
    /// [`WriteReport::Applied`]. It does not prove read-back, durability or
    /// anything for readiness. The constraints below are enforced by review,
    /// not by types (ADR 0018 §9):
    ///
    /// 1. The only production caller allowed in the future is the storage
    ///    adapter, immediately after a successful recovery and while holding
    ///    the store lock, with a fresh instance per ADR 0016 §3. A fresh store
    ///    uses [`ConfigOwner::new`]; a blocked store creates no owner, so
    ///    commits stay impossible.
    /// 2. Restoring never calls or implies any readiness confirmation, never
    ///    maps to a committed ledger entry, and is not `Finished::Committed`.
    ///    A future integration ADR names any ledger mapping for a restored
    ///    revision.
    /// 3. Restoring from a temp file, a legacy file, a default or a guess is
    ///    forbidden.
    /// 4. The owner does not carry a store identity; integration pairs
    ///    restored revisions with one.
    /// 5. After an in-process [`WriteReport::Indeterminate`], a restored
    ///    instance may replace the unsettled one only after the old
    ///    instance's use lease has been released (ADR 0017 §5).
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::RestoreInconsistent`] when `committed` is `Some`
    /// and its revision exceeds `reserved`. The [`Layout`] is valid by
    /// construction (G3), so that is the only caller-supplied invariant.
    pub fn restore(
        instance: u128,
        committed: Option<(NonZeroU64, Layout<DISPLAYS, LINKS>)>,
        reserved: u64,
    ) -> Result<Self, Rejected> {
        let committed_record = committed.map(|(revision, layout)| CommittedRecord {
            revision: ConfigRevision::from_nonzero(revision),
            // Restored records were prepared against no generation of this
            // instance; `None` marks them unvalidated against any inventory.
            inventory: None,
            layout,
        });
        if let Some(record) = &committed_record {
            if record.revision.get() > reserved {
                return Err(Rejected::RestoreInconsistent);
            }
        }
        Ok(Self {
            instance,
            inventory: None,
            committed: committed_record,
            pending: None,
            reservation: reserved,
            lease: None,
            lease_counter: 0,
            unsettled: false,
        })
    }

    /// Records a strictly newer inventory generation.
    ///
    /// This is never refused because of a pending commit or a lease, and it
    /// is not refused when unsettled either: refusing to record an external
    /// change would hide it. An advance while a commit is pending does not
    /// abort the commit; after [`WriteReport::Applied`] the committed record
    /// keeps the generation it was prepared against, so
    /// [`Committed::inventory`] can then differ from
    /// [`ConfigOwner::current_inventory`].
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::NotNewer`] when `generation` is equal to or lower
    /// than the current one, with no state change.
    pub fn advance_inventory_generation(
        &mut self,
        generation: InventoryGeneration,
    ) -> Result<(), Rejected> {
        if let Some(current) = self.inventory {
            if generation <= current {
                return Err(Rejected::NotNewer);
            }
        }
        self.inventory = Some(generation);
        Ok(())
    }

    /// Begins an empty whole-replacement draft against an exact base and the
    /// current inventory generation.
    ///
    /// Takes `&self` and keeps no table of open drafts, so any number of
    /// drafts can exist without the owner using more memory. Checks, in
    /// order: [`Rejected::Unsettled`], [`Rejected::RevisionMismatch`] when
    /// `expected` is not the current committed state,
    /// [`Rejected::InventoryUnknown`] when no generation has been set, and
    /// [`Rejected::InventoryMismatch`] when `expected_inventory` is not the
    /// current one.
    ///
    /// # Errors
    ///
    /// Returns the first failed check above with no state change.
    pub fn begin_draft(
        &self,
        expected: Base,
        expected_inventory: InventoryGeneration,
    ) -> Result<ConfigDraft<DISPLAYS, LINKS>, Rejected> {
        if self.unsettled {
            return Err(Rejected::Unsettled);
        }
        if expected != self.current_base() {
            return Err(Rejected::RevisionMismatch);
        }
        let Some(current) = self.inventory else {
            return Err(Rejected::InventoryUnknown);
        };
        if expected_inventory != current {
            return Err(Rejected::InventoryMismatch);
        }
        Ok(ConfigDraft {
            instance: self.instance,
            base: expected,
            inventory: expected_inventory,
            draft: LayoutDraft::default(),
        })
    }

    /// Prepares a commit: stages the draft's built layout in the single
    /// pending slot and reserves the next revision.
    ///
    /// Borrows the draft, so the caller keeps it on any outcome. Checks, in
    /// this order, and on the first failure returns the reason with no
    /// mutation:
    ///
    /// 1. [`Rejected::Unsettled`],
    /// 2. [`Rejected::WrongInstance`]: the draft's instance is not this
    ///    owner's,
    /// 3. [`Rejected::CommitPending`]: another commit is pending,
    /// 4. [`Rejected::RevisionMismatch`]: the draft's base is not the current
    ///    committed state,
    /// 5. [`Rejected::InventoryUnknown`] or [`Rejected::InventoryMismatch`]:
    ///    the draft's generation is not the current one,
    /// 6. [`Rejected::InUse`]: a use lease is outstanding,
    /// 7. [`Rejected::RevisionExhausted`]: the next revision would overflow
    ///    `u64`.
    ///
    /// # Errors
    ///
    /// Returns the first failed check above with no state change.
    pub fn prepare_commit(
        &mut self,
        draft: &ConfigDraft<DISPLAYS, LINKS>,
    ) -> Result<PendingCommit, Rejected> {
        if self.unsettled {
            return Err(Rejected::Unsettled);
        }
        if draft.instance != self.instance {
            return Err(Rejected::WrongInstance);
        }
        if self.pending.is_some() {
            return Err(Rejected::CommitPending);
        }
        if draft.base != self.current_base() {
            return Err(Rejected::RevisionMismatch);
        }
        match self.inventory {
            None => return Err(Rejected::InventoryUnknown),
            Some(current) if current != draft.inventory => {
                return Err(Rejected::InventoryMismatch);
            }
            Some(_) => {}
        }
        if self.lease.is_some() {
            return Err(Rejected::InUse);
        }
        let Some(next) = self.reservation.checked_add(1) else {
            return Err(Rejected::RevisionExhausted);
        };
        // `next` is at least 1, so this is always `Some`; the branch keeps
        // the code panic-free rather than expressing a reachable case.
        let Some(revision) = ConfigRevision::from_reserved(next) else {
            return Err(Rejected::RevisionExhausted);
        };
        self.reservation = next;
        self.pending = Some(PendingRecord {
            revision,
            inventory: draft.inventory,
            // The inner draft is `Copy`, so the caller keeps its draft while
            // this copy is built.
            layout: draft.draft.build(),
        });
        Ok(PendingCommit {
            instance: self.instance,
            revision,
        })
    }

    /// Returns the exact layout a prepared commit will commit, so a store
    /// step can write it.
    ///
    /// Checks [`Rejected::WrongInstance`] before [`Rejected::StalePending`]
    /// (the token's revision is not the pending one), with no state changes,
    /// in that order, exactly like [`ConfigOwner::finish_commit`].
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::WrongInstance`] for a token from another instance,
    /// or [`Rejected::StalePending`] when the token's revision is not the
    /// pending one.
    pub fn pending_layout(
        &self,
        pending: &PendingCommit,
    ) -> Result<&Layout<DISPLAYS, LINKS>, Rejected> {
        if pending.instance != self.instance {
            return Err(Rejected::WrongInstance);
        }
        match &self.pending {
            Some(record) if record.revision == pending.revision => Ok(&record.layout),
            _ => Err(Rejected::StalePending),
        }
    }

    /// Finishes a commit by consuming its token and the caller's store-step
    /// report.
    ///
    /// Rejects [`Rejected::WrongInstance`] or [`Rejected::StalePending`] with
    /// no mutation; through the public API that can only happen for a token
    /// from another owner, because the token is consumed and the pending slot
    /// is single. A rejected call still consumes the token: the pending slot
    /// it referred to keeps fencing the instance (ADR 0017 §4).
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::WrongInstance`] or [`Rejected::StalePending`] as
    /// above. Every [`WriteReport`] variant is accepted:
    ///
    /// * [`WriteReport::Applied`] makes the pending layout the committed
    ///   record at the reserved revision, tagged with the inventory
    ///   generation it was prepared against, and returns
    ///   [`Finished::Committed`],
    /// * [`WriteReport::NotApplied`] clears the pending slot, keeps the
    ///   committed record, burns the reserved revision and returns
    ///   [`Finished::Preserved`],
    /// * [`WriteReport::Indeterminate`] clears the pending slot, keeps the
    ///   committed record, makes the owner permanently
    ///   [`Rejected::Unsettled`] and returns [`Finished::Unsettled`].
    // Taking the token by value is the contract: it is consumed by every
    // outcome, including a rejection, which is what fences a lost token.
    #[allow(clippy::needless_pass_by_value)]
    pub fn finish_commit(
        &mut self,
        pending: PendingCommit,
        report: WriteReport,
    ) -> Result<Finished, Rejected> {
        if pending.instance != self.instance {
            return Err(Rejected::WrongInstance);
        }
        let stored = match self.pending.take() {
            Some(record) if record.revision == pending.revision => record,
            other => {
                // Put back whatever was there: net no mutation.
                self.pending = other;
                return Err(Rejected::StalePending);
            }
        };
        match report {
            WriteReport::Applied => {
                self.committed = Some(CommittedRecord {
                    revision: stored.revision,
                    inventory: Some(stored.inventory),
                    layout: stored.layout,
                });
                Ok(Finished::Committed(stored.revision))
            }
            WriteReport::NotApplied => Ok(Finished::Preserved),
            WriteReport::Indeterminate => {
                self.unsettled = true;
                Ok(Finished::Unsettled)
            }
        }
    }

    /// Acquires the single use lease, pinning the committed revision.
    ///
    /// Checks, in order: [`Rejected::Unsettled`],
    /// [`Rejected::NothingCommitted`], [`Rejected::CommitPending`] (the
    /// pending window is the commit's pause: nothing can start using a
    /// layout that is about to be replaced), [`Rejected::InUse`] and
    /// [`Rejected::LeaseExhausted`]. The lease proves only its own absence
    /// when a commit is prepared; it is not quiescence evidence.
    ///
    /// # Errors
    ///
    /// Returns the first failed check above with no state change.
    pub fn acquire_use(&mut self) -> Result<UseLease, Rejected> {
        if self.unsettled {
            return Err(Rejected::Unsettled);
        }
        let Some(revision) = self.committed.as_ref().map(|record| record.revision) else {
            return Err(Rejected::NothingCommitted);
        };
        if self.pending.is_some() {
            return Err(Rejected::CommitPending);
        }
        if self.lease.is_some() {
            return Err(Rejected::InUse);
        }
        let Some(id) = self.lease_counter.checked_add(1) else {
            return Err(Rejected::LeaseExhausted);
        };
        self.lease_counter = id;
        self.lease = Some(LeaseRecord { id, revision });
        Ok(UseLease {
            instance: self.instance,
            id,
            revision,
        })
    }

    /// Releases the exact outstanding lease.
    ///
    /// # Errors
    ///
    /// Returns [`Rejected::WrongInstance`] for a lease from another instance
    /// or [`Rejected::LeaseMismatch`] when this is not the outstanding lease;
    /// both leave the owner unchanged. Releasing an outstanding lease remains
    /// allowed while unsettled.
    // Taking the lease by value is the contract: a released or rejected
    // lease can never be replayed.
    #[allow(clippy::needless_pass_by_value)]
    pub fn release_use(&mut self, lease: UseLease) -> Result<(), Rejected> {
        if lease.instance != self.instance {
            return Err(Rejected::WrongInstance);
        }
        match self.lease {
            Some(record) if record.id == lease.id => {
                self.lease = None;
                Ok(())
            }
            _ => Err(Rejected::LeaseMismatch),
        }
    }

    /// The committed record, if anything is committed in this instance.
    #[must_use]
    pub fn committed(&self) -> Option<Committed<'_, DISPLAYS, LINKS>> {
        self.committed.as_ref().map(|record| Committed {
            revision: record.revision,
            inventory: record.inventory,
            layout: &record.layout,
        })
    }

    /// The current inventory generation, if one has been set.
    #[must_use]
    pub const fn current_inventory(&self) -> Option<InventoryGeneration> {
        self.inventory
    }

    /// Whether the in-memory record may still match what a store holds.
    ///
    /// `false` means an [`WriteReport::Indeterminate`] made the owner
    /// unsettled for the rest of the instance. No method clears it; recovery
    /// is reading the store back, which is future work outside this crate.
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        !self.unsettled
    }

    /// Whether a commit is pending in this instance.
    #[must_use]
    pub const fn has_pending_commit(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether a use lease is outstanding in this instance.
    #[must_use]
    pub const fn has_use_lease(&self) -> bool {
        self.lease.is_some()
    }

    /// The [`Base`] a draft begun now would replace.
    const fn current_base(&self) -> Base {
        match self.committed {
            None => Base::Uncommitted,
            Some(record) => Base::Revision(record.revision),
        }
    }
}

// Redacted by design (ADR 0017 §11): the omitted fields are exactly the
// instance, generation, reservation and lease id values that must not be
// printed.
#[allow(clippy::missing_fields_in_debug)]
impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for ConfigOwner<DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0017 §11): categories and counts only. No instance,
        // revision, generation, lease id, host ID, display ID or rectangle.
        let (displays, links) = match &self.committed {
            Some(record) => (record.layout.display_count(), record.layout.link_count()),
            None => (0, 0),
        };
        f.debug_struct("ConfigOwner")
            .field("settled", &self.is_settled())
            .field("committed", &self.committed.is_some())
            .field("pending", &self.pending.is_some())
            .field("leased", &self.lease.is_some())
            .field("displays", &displays)
            .field("links", &links)
            .finish()
    }
}

/// A [`ConfigOwner`] with the default `kvm-layout` capacities (16 displays,
/// 64 links).
pub type StandardConfigOwner =
    ConfigOwner<{ kvm_layout::DEFAULT_DISPLAY_CAPACITY }, { kvm_layout::DEFAULT_LINK_CAPACITY }>;
