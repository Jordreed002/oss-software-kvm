//! Acceptance matrix T1-T19 and T21 from ADR 0017 §12, plus the reviewed
//! root corrections: a lost `PendingCommit` fences the owner forever,
//! `pending_layout` checks `WrongInstance` before `StalePending`, an
//! inventory advance while pending lands the applied layout tagged with the
//! old generation, and an unsettled owner with an outstanding lease only
//! exists as a labeled forced state.
//!
//! T20 and T22 are validated by `cargo tree` and unchanged sibling-crate
//! test runs outside this file. No test here reads or writes a file, opens
//! IPC, spawns a thread or a process, sleeps, reads a clock or calls any
//! native API.

use super::*;
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, Layout, LayoutError, Rect, DEFAULT_DISPLAY_CAPACITY,
    DEFAULT_LINK_CAPACITY,
};

/// Layout type matching [`StandardConfigOwner`].
type StandardLayout = Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;

const HOST_WEST: u128 = 0x0001;
const HOST_EAST: u128 = 0x0002;

fn host(value: u128) -> HostId {
    HostId::new(value).expect("nonzero host value")
}

fn key(host_value: u128, display_value: u64) -> DisplayKey {
    DisplayKey::new(
        host(host_value),
        DisplayId::new(display_value).expect("nonzero display value"),
    )
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect::new(x, y, width, height).expect("valid rectangle")
}

fn generation(value: u64) -> InventoryGeneration {
    InventoryGeneration::new(value).expect("nonzero generation")
}

/// Stages two displays on two hosts plus two reciprocal explicit links, with
/// the east display at `east_x`.
fn stage_two_host_layout_at<const DISPLAYS: usize, const LINKS: usize>(
    draft: &mut ConfigDraft<DISPLAYS, LINKS>,
    east_x: f64,
) {
    let west = key(HOST_WEST, 1);
    let east = key(HOST_EAST, 2);
    draft
        .add_display(west, rect(0.0, 0.0, 1920.0, 1080.0))
        .expect("west display");
    draft
        .add_display(east, rect(east_x, 0.0, 1920.0, 1080.0))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west to east link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east to west link");
}

/// The reference build of the same two-host layout, used to compare the
/// committed map display by display and edge by edge (ADR 0017 §12).
fn reference_layout(east_x: f64) -> StandardLayout {
    let mut draft = kvm_layout::StandardDraft::new();
    let west = key(HOST_WEST, 1);
    let east = key(HOST_EAST, 2);
    draft
        .add_display(west, rect(0.0, 0.0, 1920.0, 1080.0))
        .expect("west display");
    draft
        .add_display(east, rect(east_x, 0.0, 1920.0, 1080.0))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west to east link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east to west link");
    draft.build()
}

/// Compares two layouts through the only public read access: `displays()`
/// and `edge_link` for every display and `Edge::ALL` (ADR 0017 §12).
fn layouts_equal<const DISPLAYS: usize, const LINKS: usize>(
    a: &Layout<DISPLAYS, LINKS>,
    b: &Layout<DISPLAYS, LINKS>,
) -> bool {
    a.display_count() == b.display_count()
        && a.link_count() == b.link_count()
        && a.displays().all(|(display_key, r)| {
            b.display(display_key) == Some(r)
                && Edge::ALL
                    .iter()
                    .all(|&edge| a.edge_link(display_key, edge) == b.edge_link(display_key, edge))
        })
        && b.displays()
            .all(|(display_key, r)| a.display(display_key) == Some(r))
}

/// The ADR 0017 §12 no-mutation comparison: two owners are equal when their
/// settled state, current generation, reservation and lease counters, pending
/// slot, lease record and committed record agree.
fn owners_equal<const DISPLAYS: usize, const LINKS: usize>(
    a: &ConfigOwner<DISPLAYS, LINKS>,
    b: &ConfigOwner<DISPLAYS, LINKS>,
) -> bool {
    let pending_equal = match (&a.pending, &b.pending) {
        (None, None) => true,
        (Some(first), Some(second)) => {
            first.revision == second.revision
                && first.inventory == second.inventory
                && layouts_equal(&first.layout, &second.layout)
        }
        _ => false,
    };
    let lease_equal = match (&a.lease, &b.lease) {
        (None, None) => true,
        (Some(first), Some(second)) => first.id == second.id && first.revision == second.revision,
        _ => false,
    };
    let committed_equal = match (&a.committed, &b.committed) {
        (None, None) => true,
        (Some(first), Some(second)) => {
            first.revision == second.revision
                && first.inventory == second.inventory
                && layouts_equal(&first.layout, &second.layout)
        }
        _ => false,
    };
    a.is_settled() == b.is_settled()
        && a.current_inventory() == b.current_inventory()
        && a.reservation == b.reservation
        && a.lease_counter == b.lease_counter
        && pending_equal
        && lease_equal
        && committed_equal
}

/// Asserts that `call` rejects with `expected` and leaves the owner equal to
/// a clone taken before the call: the ADR 0017 §12 definition of "no
/// mutation".
fn assert_rejects_no_mutation<const DISPLAYS: usize, const LINKS: usize, T>(
    owner: &mut ConfigOwner<DISPLAYS, LINKS>,
    expected: Rejected,
    call: impl FnOnce(&mut ConfigOwner<DISPLAYS, LINKS>) -> Result<T, Rejected>,
) {
    let before = owner.clone();
    let outcome = call(owner);
    assert_eq!(outcome.err(), Some(expected));
    assert!(
        owners_equal(&before, owner),
        "owner mutated by rejected call ({expected})"
    );
}

fn current_base<const DISPLAYS: usize, const LINKS: usize>(
    owner: &ConfigOwner<DISPLAYS, LINKS>,
) -> Base {
    match owner.committed() {
        None => Base::Uncommitted,
        Some(record) => Base::Revision(record.revision()),
    }
}

/// Begins a two-host draft against the owner's current base and generation,
/// with the east display at `east_x`.
fn begin_draft_at<const DISPLAYS: usize, const LINKS: usize>(
    owner: &ConfigOwner<DISPLAYS, LINKS>,
    east_x: f64,
) -> ConfigDraft<DISPLAYS, LINKS> {
    let inventory = owner.current_inventory().expect("generation set");
    let mut draft = owner
        .begin_draft(current_base(owner), inventory)
        .expect("fresh draft");
    stage_two_host_layout_at(&mut draft, east_x);
    draft
}

/// Commits one two-host layout through the public path with an `Applied`
/// report and returns the resulting revision.
fn commit_applied_at<const DISPLAYS: usize, const LINKS: usize>(
    owner: &mut ConfigOwner<DISPLAYS, LINKS>,
    east_x: f64,
) -> ConfigRevision {
    let draft = begin_draft_at(owner, east_x);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    match owner.finish_commit(pending, WriteReport::Applied) {
        Ok(Finished::Committed(revision)) => revision,
        other => panic!("expected Committed, got {other:?}"),
    }
}

/// The fake store of ADR 0017 §12: records the `(revision, layout)` it was
/// given through `pending_layout` and returns a scripted [`WriteReport`].
/// Not a public trait; a test helper only.
struct FakeStore<'script, const DISPLAYS: usize, const LINKS: usize> {
    script: &'script [WriteReport],
    next_report: usize,
    writes: Vec<(ConfigRevision, Layout<DISPLAYS, LINKS>)>,
}

impl<'script, const DISPLAYS: usize, const LINKS: usize> FakeStore<'script, DISPLAYS, LINKS> {
    fn new(script: &'script [WriteReport]) -> Self {
        Self {
            script,
            next_report: 0,
            writes: Vec::new(),
        }
    }

    /// The caller's store step: reads exactly the pending layout and returns
    /// the next scripted report.
    fn write(
        &mut self,
        owner: &ConfigOwner<DISPLAYS, LINKS>,
        pending: &PendingCommit,
    ) -> WriteReport {
        let layout = *owner
            .pending_layout(pending)
            .expect("live pending token in fake store");
        self.writes.push((pending.revision(), layout));
        let report = self
            .script
            .get(self.next_report)
            .copied()
            .expect("fake store script exhausted");
        self.next_report += 1;
        report
    }
}

/// Sets one generation and returns it.
fn with_generation<const DISPLAYS: usize, const LINKS: usize>(
    owner: &mut ConfigOwner<DISPLAYS, LINKS>,
) -> InventoryGeneration {
    let inventory = generation(1);
    owner
        .advance_inventory_generation(inventory)
        .expect("first generation");
    inventory
}

#[test]
fn t1_fresh_owner_has_nothing_and_refuses_use_and_drafts() {
    let mut owner = StandardConfigOwner::new(1);
    assert!(owner.committed().is_none());
    assert_eq!(owner.current_inventory(), None);
    assert!(owner.is_settled());
    assert!(!owner.has_pending_commit());
    assert!(!owner.has_use_lease());
    assert_rejects_no_mutation(
        &mut owner,
        Rejected::NothingCommitted,
        ConfigOwner::acquire_use,
    );
    assert_rejects_no_mutation(&mut owner, Rejected::InventoryUnknown, |o| {
        o.begin_draft(Base::Uncommitted, generation(1))
    });
}

#[test]
fn t2_first_commit_applies_exactly_the_staged_layout() {
    let mut owner = StandardConfigOwner::new(1);
    let inventory = with_generation(&mut owner);
    let mut draft = owner
        .begin_draft(Base::Uncommitted, inventory)
        .expect("fresh draft");
    stage_two_host_layout_at(&mut draft, 1920.0);
    assert_eq!(draft.display_count(), 2);
    assert_eq!(draft.link_count(), 2);

    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert_eq!(pending.revision().get(), 1);
    let staged = owner.pending_layout(&pending).expect("pending layout");
    assert_eq!(staged.display_count(), 2);
    assert_eq!(staged.link_count(), 2);

    let finished = owner
        .finish_commit(pending, WriteReport::Applied)
        .expect("applied");
    assert!(matches!(finished, Finished::Committed(_)));

    let committed = owner.committed().expect("committed record");
    assert_eq!(committed.revision().get(), 1);
    assert_eq!(committed.inventory(), Some(inventory));
    let layout = committed.layout();
    // Display by display and edge by edge, equal to what was staged.
    assert!(layouts_equal(layout, &reference_layout(1920.0)));
    assert_eq!(layout.display_count(), 2);
    assert_eq!(layout.link_count(), 2);
    assert_eq!(
        layout.display(key(HOST_WEST, 1)),
        Some(rect(0.0, 0.0, 1920.0, 1080.0))
    );
    assert_eq!(
        layout.display(key(HOST_EAST, 2)),
        Some(rect(1920.0, 0.0, 1920.0, 1080.0))
    );
    let west_to_east = layout
        .edge_link(key(HOST_WEST, 1), Edge::Right)
        .expect("staged west to east link");
    assert_eq!(west_to_east.destination, key(HOST_EAST, 2));
    assert_eq!(west_to_east.destination_edge, Edge::Left);
    let east_to_west = layout
        .edge_link(key(HOST_EAST, 2), Edge::Left)
        .expect("staged east to west link");
    assert_eq!(east_to_west.destination, key(HOST_WEST, 1));
    assert_eq!(east_to_west.destination_edge, Edge::Right);
    // No reciprocal link was inferred on any other edge.
    for edge in Edge::ALL {
        if edge != Edge::Right {
            assert_eq!(layout.edge_link(key(HOST_WEST, 1), edge), None);
        }
        if edge != Edge::Left {
            assert_eq!(layout.edge_link(key(HOST_EAST, 2), edge), None);
        }
    }
}

#[test]
fn t3_draft_edit_rejections_leave_draft_and_owner_unchanged() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let mut draft = owner
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("fresh draft");
    draft
        .add_display(key(HOST_WEST, 1), rect(0.0, 0.0, 100.0, 100.0))
        .expect("first display");
    let owner_before = owner.clone();

    // Duplicate display key.
    assert!(matches!(
        draft.add_display(key(HOST_WEST, 1), rect(1000.0, 0.0, 100.0, 100.0)),
        Err(LayoutError::DuplicateDisplay { .. })
    ));
    // Positive-area overlap on one host (touching edges stay valid).
    draft
        .add_display(key(HOST_WEST, 5), rect(100.0, 0.0, 100.0, 100.0))
        .expect("touching display");
    assert!(matches!(
        draft.add_display(key(HOST_WEST, 9), rect(50.0, 0.0, 100.0, 100.0)),
        Err(LayoutError::SameHostOverlap { .. })
    ));
    // Missing link endpoint.
    assert!(matches!(
        draft.add_link(
            key(HOST_WEST, 1),
            Edge::Right,
            key(HOST_EAST, 7),
            Edge::Left
        ),
        Err(LayoutError::UnknownLinkEndpoint { .. })
    ));
    // Same-host link: both endpoints exist and touch.
    draft
        .add_display(key(HOST_EAST, 2), rect(0.0, 0.0, 100.0, 100.0))
        .expect("east display");
    assert!(matches!(
        draft.add_link(
            key(HOST_WEST, 5),
            Edge::Right,
            key(HOST_WEST, 1),
            Edge::Left
        ),
        Err(LayoutError::SameHostLink { .. })
    ));
    // Orientation mismatch.
    assert!(matches!(
        draft.add_link(
            key(HOST_WEST, 1),
            Edge::Right,
            key(HOST_EAST, 2),
            Edge::Right
        ),
        Err(LayoutError::EdgeOrientationMismatch { .. })
    ));
    // Duplicate source edge.
    draft
        .add_link(
            key(HOST_WEST, 1),
            Edge::Right,
            key(HOST_EAST, 2),
            Edge::Left,
        )
        .expect("first link");
    assert!(matches!(
        draft.add_link(
            key(HOST_WEST, 1),
            Edge::Right,
            key(HOST_EAST, 2),
            Edge::Left
        ),
        Err(LayoutError::DuplicateEdgeLink { .. })
    ));

    // Every rejection left the draft's counts and staged rects unchanged.
    assert_eq!(draft.display_count(), 3);
    assert_eq!(draft.link_count(), 1);
    assert_eq!(
        draft.display(key(HOST_WEST, 1)),
        Some(rect(0.0, 0.0, 100.0, 100.0))
    );
    assert_eq!(
        draft.display(key(HOST_WEST, 5)),
        Some(rect(100.0, 0.0, 100.0, 100.0))
    );
    assert_eq!(
        draft.display(key(HOST_EAST, 2)),
        Some(rect(0.0, 0.0, 100.0, 100.0))
    );
    // And the owner was never touched: begin_draft takes &self and no edit
    // reaches it.
    assert!(owners_equal(&owner, &owner_before));
}

#[test]
fn t3_display_capacity_exhaustion_including_zero_capacity() {
    // One-slot capacity, exhausted by a real staging.
    let mut owner = ConfigOwner::<1, 4>::new(1);
    with_generation(&mut owner);
    let mut draft = owner
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("fresh draft");
    draft
        .add_display(key(HOST_WEST, 1), rect(0.0, 0.0, 100.0, 100.0))
        .expect("only slot");
    let owner_before = owner.clone();
    assert!(matches!(
        draft.add_display(key(HOST_EAST, 2), rect(0.0, 0.0, 100.0, 100.0)),
        Err(LayoutError::DisplayCapacityExhausted)
    ));
    assert_eq!(draft.display_count(), 1);
    assert!(owners_equal(&owner, &owner_before));

    // Zero display capacity.
    let mut zero = ConfigOwner::<0, 0>::new(2);
    with_generation(&mut zero);
    let mut empty = zero
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("fresh draft");
    assert!(matches!(
        empty.add_display(key(HOST_WEST, 1), rect(0.0, 0.0, 100.0, 100.0)),
        Err(LayoutError::DisplayCapacityExhausted)
    ));
    assert_eq!(empty.display_count(), 0);
}

#[test]
fn t3_link_capacity_exhaustion_including_zero_capacity() {
    // One-link capacity, exhausted by the first reciprocal direction.
    let mut owner = ConfigOwner::<2, 1>::new(1);
    with_generation(&mut owner);
    let mut draft = owner
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("fresh draft");
    let west = key(HOST_WEST, 1);
    let east = key(HOST_EAST, 2);
    draft
        .add_display(west, rect(0.0, 0.0, 100.0, 100.0))
        .expect("west display");
    draft
        .add_display(east, rect(100.0, 0.0, 100.0, 100.0))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("only link slot");
    let owner_before = owner.clone();
    assert!(matches!(
        draft.add_link(east, Edge::Left, west, Edge::Right),
        Err(LayoutError::LinkCapacityExhausted)
    ));
    assert_eq!(draft.link_count(), 1);
    assert!(owners_equal(&owner, &owner_before));

    // Zero link capacity.
    let mut zero = ConfigOwner::<2, 0>::new(2);
    with_generation(&mut zero);
    let mut empty_links = zero
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("fresh draft");
    empty_links
        .add_display(west, rect(0.0, 0.0, 100.0, 100.0))
        .expect("west display");
    empty_links
        .add_display(east, rect(100.0, 0.0, 100.0, 100.0))
        .expect("east display");
    assert!(matches!(
        empty_links.add_link(west, Edge::Right, east, Edge::Left),
        Err(LayoutError::LinkCapacityExhausted)
    ));
    assert_eq!(empty_links.link_count(), 0);
}

#[test]
fn t4_stale_drafts_and_clones_are_rejected_after_a_commit() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let first_revision = commit_applied_at(&mut owner, 1920.0);
    assert_eq!(first_revision.get(), 1);

    // Two drafts from base Revision(1); the first commits as revision 2.
    let first = begin_draft_at(&owner, 2000.0);
    let replay = first.clone();
    let second = begin_draft_at(&owner, 2200.0);
    let pending = owner.prepare_commit(&first).expect("prepare first");
    assert_eq!(pending.revision().get(), 2);
    owner
        .finish_commit(pending, WriteReport::Applied)
        .expect("applied");

    // The second draft and a replayed clone of the first are both stale.
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.prepare_commit(&second)
    });
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.prepare_commit(&replay)
    });
    // The committed map is still exactly the first draft's.
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(2000.0)
    ));
}

#[test]
fn t5_wrong_expected_base_is_rejected() {
    // A revision value can only be obtained from a committed owner.
    let mut source = StandardConfigOwner::new(9);
    with_generation(&mut source);
    let committed_revision = commit_applied_at(&mut source, 1920.0);

    // On a fresh owner, any Revision base is wrong: nothing is committed.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.begin_draft(Base::Revision(committed_revision), generation(1))
    });

    // After two commits the current revision is 2: Uncommitted and other
    // revisions (including the source's revision 1) are wrong, and the
    // current revision is accepted.
    commit_applied_at(&mut owner, 1920.0);
    let revision = commit_applied_at(&mut owner, 2000.0);
    assert_eq!(revision.get(), 2);
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.begin_draft(Base::Uncommitted, generation(1))
    });
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.begin_draft(Base::Revision(committed_revision), generation(1))
    });
    assert!(owner
        .begin_draft(Base::Revision(revision), generation(1))
        .is_ok());
}

#[test]
fn t6_inventory_change_before_prepare() {
    let mut owner = StandardConfigOwner::new(1);
    let first = with_generation(&mut owner);
    let draft = begin_draft_at(&owner, 1920.0);

    // Advance to a newer generation: the draft and a begin on the old one
    // are both fenced out, with no mutation.
    let second = generation(2);
    owner
        .advance_inventory_generation(second)
        .expect("newer generation");
    assert_rejects_no_mutation(&mut owner, Rejected::InventoryMismatch, |o| {
        o.prepare_commit(&draft)
    });
    assert_rejects_no_mutation(&mut owner, Rejected::InventoryMismatch, |o| {
        o.begin_draft(Base::Uncommitted, first)
    });

    // A new draft on the current generation commits.
    let fresh = begin_draft_at(&owner, 1920.0);
    assert_eq!(fresh.inventory(), second);
    let pending = owner.prepare_commit(&fresh).expect("prepare on current");
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Applied),
        Ok(Finished::Committed(_))
    ));
}

#[test]
fn t7_inventory_change_while_pending_lands_tagged_with_the_old_generation() {
    let mut owner = StandardConfigOwner::new(1);
    let first = with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");

    // The advance is accepted while a commit is pending; the commit is not
    // aborted.
    let second = generation(2);
    owner
        .advance_inventory_generation(second)
        .expect("advance while pending");
    assert!(owner.has_pending_commit());

    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Applied),
        Ok(Finished::Committed(_))
    ));
    // The applied layout is tagged with the generation it was prepared
    // against, not the current one. This difference carries no claim about
    // any observed inventory; a readiness integration must treat it as
    // unvalidated topology.
    let committed = owner.committed().expect("committed record");
    assert_eq!(committed.inventory(), Some(first));
    assert_eq!(owner.current_inventory(), Some(second));
    assert!(layouts_equal(committed.layout(), &reference_layout(2000.0)));
    assert!(owner.is_settled());
}

#[test]
fn t8_non_increasing_generation_is_rejected() {
    let mut owner = StandardConfigOwner::new(1);
    owner
        .advance_inventory_generation(generation(5))
        .expect("first generation");
    assert_rejects_no_mutation(&mut owner, Rejected::NotNewer, |o| {
        o.advance_inventory_generation(generation(5))
    });
    assert_rejects_no_mutation(&mut owner, Rejected::NotNewer, |o| {
        o.advance_inventory_generation(generation(4))
    });
    owner
        .advance_inventory_generation(generation(6))
        .expect("strictly newer");
    assert_eq!(owner.current_inventory(), Some(generation(6)));

    // Zero is not a generation.
    assert_eq!(InventoryGeneration::new(0), None);

    // From unknown, any nonzero value starts the fence.
    let mut fresh = StandardConfigOwner::new(2);
    assert!(fresh
        .advance_inventory_generation(generation(u64::MAX))
        .is_ok());
}

#[test]
fn t9_failed_commit_preserves_old_map_and_burns_revision() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert_eq!(pending.revision().get(), 2);
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::NotApplied),
        Ok(Finished::Preserved)
    ));
    assert!(!owner.has_pending_commit());

    // The committed record is revision 1 with the identical map.
    let committed = owner.committed().expect("committed record");
    assert_eq!(committed.revision().get(), 1);
    assert!(layouts_equal(committed.layout(), &reference_layout(1920.0)));

    // The next successful commit is revision 3: revision 2 is burned.
    let next = commit_applied_at(&mut owner, 2000.0);
    assert_eq!(next.get(), 3);
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(2000.0)
    ));
}

#[test]
fn t10_indeterminate_report_leaves_owner_permanently_unsettled() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let stale = begin_draft_at(&owner, 2000.0);
    let draft = begin_draft_at(&owner, 2100.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));

    // The committed record is unchanged and still readable, but flagged.
    let committed_revision = owner.committed().expect("committed record").revision();
    assert_eq!(committed_revision.get(), 1);
    assert!(layouts_equal(
        owner.committed().expect("committed record").layout(),
        &reference_layout(1920.0)
    ));
    assert!(!owner.is_settled());
    assert!(!owner.has_pending_commit());

    // Every mutating path refuses with Unsettled and no mutation.
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, |o| {
        o.begin_draft(Base::Revision(committed_revision), generation(1))
    });
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, |o| {
        o.prepare_commit(&stale)
    });
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, ConfigOwner::acquire_use);

    // No lease can coexist with a pending commit through the public API:
    // acquire refuses while a commit is pending and prepare refuses InUse,
    // so Indeterminate (which requires a pending commit) can never arrive
    // while a lease is held. The state below is FORCED for the release
    // check only.
    let mut forced = StandardConfigOwner::new(2);
    with_generation(&mut forced);
    commit_applied_at(&mut forced, 1920.0);
    let lease = forced.acquire_use().expect("lease before forcing");
    forced.test_force_unsettled();
    assert!(!forced.is_settled());
    assert!(forced.has_use_lease());
    assert!(forced.release_use(lease).is_ok());
    assert!(!forced.has_use_lease());
}

#[test]
fn t11_pending_exclusivity_and_lost_token_fence_the_owner() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");

    // pending_layout returns exactly the staged map.
    assert!(layouts_equal(
        owner.pending_layout(&pending).expect("pending layout"),
        &reference_layout(2000.0)
    ));

    let other = begin_draft_at(&owner, 2100.0);
    assert_rejects_no_mutation(&mut owner, Rejected::CommitPending, |o| {
        o.prepare_commit(&other)
    });
    assert_rejects_no_mutation(
        &mut owner,
        Rejected::CommitPending,
        ConfigOwner::acquire_use,
    );

    // Dropping the token does not clear the pending slot: the instance is
    // fenced forever, because the owner cannot infer whether an external
    // write happened. Only a new owner instance recovers.
    // Deliberately exercise abandoning this affine token, not its destructor.
    #[allow(clippy::drop_non_drop)]
    drop(pending);
    assert!(owner.has_pending_commit());
    assert_rejects_no_mutation(&mut owner, Rejected::CommitPending, |o| {
        o.prepare_commit(&other)
    });
    assert_rejects_no_mutation(
        &mut owner,
        Rejected::CommitPending,
        ConfigOwner::acquire_use,
    );
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(1920.0)
    ));
}

#[test]
fn t12_lease_blocks_commit_until_released() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let revision = commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let lease = owner.acquire_use().expect("lease");
    assert_eq!(lease.revision(), revision);

    assert_rejects_no_mutation(&mut owner, Rejected::InUse, |o| o.prepare_commit(&draft));
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(1920.0)
    ));

    // Drafts can still begin and be edited while a lease is outstanding.
    let mut editing = owner
        .begin_draft(Base::Revision(revision), generation(1))
        .expect("draft while leased");
    editing
        .add_display(key(HOST_WEST, 1), rect(0.0, 0.0, 100.0, 100.0))
        .expect("edit while leased");
    assert_eq!(editing.display_count(), 1);

    owner.release_use(lease).expect("release");
    assert!(!owner.has_use_lease());
    let pending = owner.prepare_commit(&draft).expect("prepare after release");
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Applied),
        Ok(Finished::Committed(_))
    ));
}

#[test]
fn t13_lease_misuse_is_rejected_without_mutation() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let revision = commit_applied_at(&mut owner, 1920.0);

    let lease = owner.acquire_use().expect("lease");
    let lease_id = lease.id;
    // A second acquire is refused.
    assert_rejects_no_mutation(&mut owner, Rejected::InUse, ConfigOwner::acquire_use);

    // FORCED: a same-instance lease with a mismatched id cannot be produced
    // publicly, because release consumes the outstanding token.
    let forged = UseLease::test_forge(1, lease_id + 1, revision);
    assert_rejects_no_mutation(&mut owner, Rejected::LeaseMismatch, |o| {
        o.release_use(forged)
    });
    assert!(owner.has_use_lease());

    // A lease from another owner instance is foreign. The rejected call
    // still consumes the lease argument, so this also loses the token.
    let mut other = StandardConfigOwner::new(2);
    with_generation(&mut other);
    commit_applied_at(&mut other, 1920.0);
    let other_before = other.clone();
    assert_eq!(other.release_use(lease), Err(Rejected::WrongInstance));
    assert!(owners_equal(&other, &other_before));
    // The real owner never released: the lease stays outstanding and
    // commits stay refused. Only a new instance recovers.
    assert!(owner.has_use_lease());
    let draft = begin_draft_at(&owner, 2000.0);
    assert_rejects_no_mutation(&mut owner, Rejected::InUse, |o| o.prepare_commit(&draft));

    // Dropping an outstanding lease does not release it either.
    let mut third = StandardConfigOwner::new(3);
    with_generation(&mut third);
    commit_applied_at(&mut third, 1920.0);
    let lost = third.acquire_use().expect("lease to lose");
    #[allow(clippy::drop_non_drop)] // Explicitly exercise lease abandonment.
    drop(lost);
    assert!(third.has_use_lease());
    let draft = begin_draft_at(&third, 2000.0);
    assert_rejects_no_mutation(&mut third, Rejected::InUse, |o| o.prepare_commit(&draft));
}

#[test]
fn t14_foreign_drafts_and_tokens_are_rejected() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let mut other = StandardConfigOwner::new(2);
    with_generation(&mut other);

    // A foreign draft cannot be prepared.
    let foreign = begin_draft_at(&owner, 1920.0);
    assert_rejects_no_mutation(&mut other, Rejected::WrongInstance, |o| {
        o.prepare_commit(&foreign)
    });

    // A foreign pending token cannot be read, finished or applied.
    commit_applied_at(&mut owner, 1920.0);
    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    let other_before = other.clone();
    assert!(matches!(
        other.pending_layout(&pending),
        Err(Rejected::WrongInstance)
    ));
    assert_eq!(
        other.finish_commit(pending, WriteReport::Applied),
        Err(Rejected::WrongInstance)
    );
    assert!(owners_equal(&other, &other_before));
    // The rejected finish consumed the token: the owner's pending slot is
    // orphaned and fences the instance (the lost-token rule, T11).
    assert!(owner.has_pending_commit());
    let again = begin_draft_at(&owner, 2100.0);
    assert_rejects_no_mutation(&mut owner, Rejected::CommitPending, |o| {
        o.prepare_commit(&again)
    });
}

#[test]
fn pending_layout_checks_wrong_instance_before_stale_pending() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let committed_revision = commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");

    // FORCED: a same-instance token whose revision is not the pending one
    // cannot be produced publicly, because the token is consumed by the only
    // call that changes the pending slot. pending_layout takes &self; the
    // §12 clone comparison still proves no state change.
    let stale = PendingCommit::test_forge(1, committed_revision);
    let before = owner.clone();
    assert!(matches!(
        owner.pending_layout(&stale),
        Err(Rejected::StalePending)
    ));
    assert!(owners_equal(&owner, &before));

    // Both conditions holding together: the earlier reason wins.
    assert_rejects_no_mutation(&mut owner, Rejected::StalePending, |o| {
        o.finish_commit(stale, WriteReport::Applied)
    });
    let foreign_and_stale = PendingCommit::test_forge(2, committed_revision);
    assert!(matches!(
        owner.pending_layout(&foreign_and_stale),
        Err(Rejected::WrongInstance)
    ));
    // The live token still reads.
    assert!(owner.pending_layout(&pending).is_ok());
}

#[test]
fn inventory_advance_is_never_refused_for_a_pending_commit_or_lease() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    owner
        .advance_inventory_generation(generation(2))
        .expect("advance while pending");
    owner
        .finish_commit(pending, WriteReport::Applied)
        .expect("applied");

    let lease = owner.acquire_use().expect("lease");
    owner
        .advance_inventory_generation(generation(3))
        .expect("advance while leased");
    owner.release_use(lease).expect("release");
    assert_eq!(owner.current_inventory(), Some(generation(3)));
}

#[test]
fn t15_prepare_rejection_order_prefers_the_earlier_reason() {
    // (1) Unsettled beats WrongInstance.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let mut foreign_owner = StandardConfigOwner::new(2);
    with_generation(&mut foreign_owner);
    let foreign = begin_draft_at(&foreign_owner, 1920.0);
    owner.test_force_unsettled();
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, |o| {
        o.prepare_commit(&foreign)
    });

    // (2) WrongInstance beats CommitPending.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    let held = begin_draft_at(&owner, 2000.0);
    owner.prepare_commit(&held).expect("prepare");
    assert_rejects_no_mutation(&mut owner, Rejected::WrongInstance, |o| {
        o.prepare_commit(&foreign)
    });

    // (3) CommitPending beats RevisionMismatch: the stale draft predates the
    // first commit, and a second commit is now pending.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let stale = begin_draft_at(&owner, 1920.0);
    commit_applied_at(&mut owner, 1930.0);
    let held = begin_draft_at(&owner, 2000.0);
    owner.prepare_commit(&held).expect("prepare");
    assert_rejects_no_mutation(&mut owner, Rejected::CommitPending, |o| {
        o.prepare_commit(&stale)
    });

    // (4) RevisionMismatch beats InventoryMismatch.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let stale = begin_draft_at(&owner, 1920.0);
    commit_applied_at(&mut owner, 1930.0);
    owner
        .advance_inventory_generation(generation(2))
        .expect("newer generation");
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.prepare_commit(&stale)
    });

    // (5) InventoryMismatch beats InUse.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    let draft = begin_draft_at(&owner, 2000.0);
    owner
        .advance_inventory_generation(generation(2))
        .expect("newer generation");
    let lease = owner.acquire_use().expect("lease");
    assert_rejects_no_mutation(&mut owner, Rejected::InventoryMismatch, |o| {
        o.prepare_commit(&draft)
    });
    owner.release_use(lease).expect("release");

    // (6) InUse beats RevisionExhausted.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    let draft = begin_draft_at(&owner, 2000.0);
    owner.test_set_reservation(u64::MAX);
    let lease = owner.acquire_use().expect("lease");
    assert_rejects_no_mutation(&mut owner, Rejected::InUse, |o| o.prepare_commit(&draft));
    let _ = lease;
}

#[test]
fn t15_begin_draft_and_acquire_order_prefer_the_earlier_reason() {
    // begin_draft: Unsettled beats RevisionMismatch (wrong base Uncommitted
    // while something is committed).
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    owner.test_force_unsettled();
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, |o| {
        o.begin_draft(Base::Uncommitted, generation(1))
    });

    // begin_draft: RevisionMismatch beats InventoryUnknown (no generation
    // set, wrong base).
    let mut owner = StandardConfigOwner::new(1);
    let mut source = StandardConfigOwner::new(9);
    with_generation(&mut source);
    let committed_revision = commit_applied_at(&mut source, 1920.0);
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.begin_draft(Base::Revision(committed_revision), generation(1))
    });
    // InventoryUnknown versus InventoryMismatch is vacuous: with no
    // generation set there is nothing to mismatch against.

    // acquire: Unsettled beats NothingCommitted.
    let mut owner = StandardConfigOwner::new(1);
    owner.test_force_unsettled();
    assert_rejects_no_mutation(&mut owner, Rejected::Unsettled, ConfigOwner::acquire_use);

    // acquire: NothingCommitted beats CommitPending (first-commit window).
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let draft = begin_draft_at(&owner, 1920.0);
    let _pending = owner.prepare_commit(&draft).expect("prepare");
    assert_rejects_no_mutation(
        &mut owner,
        Rejected::NothingCommitted,
        ConfigOwner::acquire_use,
    );
    // CommitPending versus InUse is unreachable: a lease blocks prepare and a
    // pending blocks acquire, so the two never coexist publicly.

    // acquire: InUse beats LeaseExhausted.
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    let lease = owner.acquire_use().expect("lease");
    owner.test_set_lease_counter(u64::MAX);
    assert_rejects_no_mutation(&mut owner, Rejected::InUse, ConfigOwner::acquire_use);
    let _ = lease;
}

#[test]
fn t16_revision_exhaustion_preserves_the_map_and_other_calls() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    owner.test_set_reservation(u64::MAX);
    let draft = begin_draft_at(&owner, 2000.0);
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionExhausted, |o| {
        o.prepare_commit(&draft)
    });
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(1920.0)
    ));

    // Lease, draft and generation calls still work.
    let lease = owner.acquire_use().expect("lease");
    owner.release_use(lease).expect("release");
    assert!(owner
        .begin_draft(
            Base::Revision(owner.committed().expect("committed").revision()),
            generation(1)
        )
        .is_ok());
    owner
        .advance_inventory_generation(generation(2))
        .expect("generation advance");
}

#[test]
fn t17_lease_exhaustion_leaves_commits_working() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    owner.test_set_lease_counter(u64::MAX);
    assert_rejects_no_mutation(
        &mut owner,
        Rejected::LeaseExhausted,
        ConfigOwner::acquire_use,
    );

    let next = commit_applied_at(&mut owner, 2000.0);
    assert_eq!(next.get(), 2);
    assert!(layouts_equal(
        owner.committed().expect("committed").layout(),
        &reference_layout(2000.0)
    ));
}

#[test]
fn t18_revisions_strictly_increase_and_never_repeat() {
    let mut owner = StandardConfigOwner::new(1);
    with_generation(&mut owner);
    let mut store = FakeStore::new(&[
        WriteReport::Applied,
        WriteReport::NotApplied,
        WriteReport::Applied,
        WriteReport::NotApplied,
        WriteReport::Applied,
    ]);

    let offsets = [1920.0, 2000.0, 2100.0, 2200.0, 2300.0];
    let mut committed_revisions = Vec::new();
    for &offset in &offsets {
        let draft = begin_draft_at(&owner, offset);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let report = store.write(&owner, &pending);
        match owner.finish_commit(pending, report) {
            Ok(Finished::Committed(revision)) => committed_revisions.push(revision.get()),
            Ok(Finished::Preserved) => {}
            other => panic!("unexpected finish outcome: {other:?}"),
        }
    }

    // Applied revisions: 1, 3, 5. Burned: 2, 4.
    assert_eq!(committed_revisions, vec![1, 3, 5]);
    for pair in committed_revisions.windows(2) {
        assert!(pair[0] < pair[1], "revisions must strictly increase");
    }
    assert_eq!(owner.committed().expect("committed").revision().get(), 5);

    // The fake store saw every reserved revision with its exact layout,
    // including the ones that were later burned.
    let written: Vec<u64> = store
        .writes
        .iter()
        .map(|(revision, _)| revision.get())
        .collect();
    assert_eq!(written, vec![1, 2, 3, 4, 5]);
    for ((revision, layout), &offset) in store.writes.iter().zip(&offsets) {
        assert_eq!(layout.display_count(), 2, "revision {revision:?}");
        assert!(layouts_equal(layout, &reference_layout(offset)));
    }
}

#[test]
fn t21_debug_output_is_redacted() {
    let mut owner = StandardConfigOwner::new(u128::MAX);
    let inventory = generation(u64::MAX);
    owner
        .advance_inventory_generation(inventory)
        .expect("first generation");
    let mut draft = owner
        .begin_draft(Base::Uncommitted, inventory)
        .expect("fresh draft");
    draft
        .add_display(key(u128::MAX, u64::MAX), rect(12345.5, 0.0, 1920.0, 1080.0))
        .expect("display with distinctive values");

    // Reserve u64::MAX as the revision so a leak would show the peak values.
    owner.test_set_reservation(u64::MAX - 1);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    let pending_debug = format!("{pending:?}");
    let finished = owner
        .finish_commit(pending, WriteReport::Applied)
        .expect("applied");
    let lease = owner.acquire_use().expect("lease");
    let committed = owner.committed().expect("committed record");

    let renderings = [
        format!("{owner:?}"),
        format!("{draft:?}"),
        pending_debug,
        format!("{lease:?}"),
        format!("{committed:?}"),
        format!("{:?}", committed.revision()),
        format!("{inventory:?}"),
        format!("{:?}", Base::Revision(committed.revision())),
        format!("{:?}", owner.committed()),
        format!("{finished:?}"),
        format!("{:?}", WriteReport::Applied),
        format!("{:?}", WriteReport::NotApplied),
        format!("{:?}", WriteReport::Indeterminate),
        format!("{:?}", Finished::Preserved),
        format!("{:?}", Finished::Unsettled),
        format!("{:?}", Rejected::Unsettled),
        format!("{:?}", Rejected::WrongInstance),
    ];

    let forbidden = [
        // u64::MAX and u128::MAX in decimal.
        "18446744073709551615",
        "340282366920938463463374607431768211455",
        // The same values in hex, with and without a 0x prefix.
        "0xffffffffffffffff",
        "ffffffffffffffff",
        "0xffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffff",
        // The distinctive rectangle origin.
        "12345.5",
        "12345",
    ];
    for rendering in &renderings {
        for leak in forbidden {
            assert!(
                !rendering.contains(leak),
                "Debug output {rendering:?} leaked {leak:?}"
            );
        }
    }
}

#[test]
fn draft_exposes_base_and_inventory_read_only() {
    let mut owner = StandardConfigOwner::new(1);
    let inventory = with_generation(&mut owner);
    let draft = owner
        .begin_draft(Base::Uncommitted, inventory)
        .expect("fresh draft");
    assert_eq!(draft.base(), Base::Uncommitted);
    assert_eq!(draft.inventory(), inventory);

    let revision = commit_applied_at(&mut owner, 1920.0);
    let second = generation(2);
    owner.advance_inventory_generation(second).expect("newer");
    let draft = owner
        .begin_draft(Base::Revision(revision), second)
        .expect("draft after commit");
    assert_eq!(draft.base(), Base::Revision(revision));
    assert_eq!(draft.inventory(), second);
    // There is no setter for either: no public method takes a new base or
    // generation on a draft, and no rebase exists (compile-time surface).
}

#[test]
fn unsettled_owner_keeps_reader_access() {
    let mut owner = StandardConfigOwner::new(1);
    let inventory = with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);

    let draft = begin_draft_at(&owner, 2000.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));

    // §6: readers still work; only the mutating paths refuse.
    assert_eq!(owner.current_inventory(), Some(inventory));
    assert!(!owner.is_settled());
    assert!(!owner.has_pending_commit());
    assert!(!owner.has_use_lease());
    let committed = owner.committed().expect("committed record");
    assert_eq!(committed.revision().get(), 1);
    assert!(layouts_equal(committed.layout(), &reference_layout(1920.0)));
    // Advancing the generation is still allowed: refusing to record an
    // external change would hide it.
    owner
        .advance_inventory_generation(generation(2))
        .expect("advance while unsettled");
}

// ADR 0018 §9 amendment tests A1-A5. `restore` is a caller claim at the same
// trust level as `WriteReport::Applied`: these tests check its state
// arithmetic and redaction only, never any durability or readiness property.

/// Builds a standalone two-host layout to restore, matching
/// [`reference_layout`] but through `kvm_layout` directly.
fn restorable_layout(east_x: f64) -> StandardLayout {
    reference_layout(east_x)
}

#[test]
fn a1_restore_of_nothing_equals_new() {
    let restored = StandardConfigOwner::restore(7, None, 0).expect("empty restore");
    let fresh = StandardConfigOwner::new(7);
    assert!(owners_equal(&restored, &fresh));
    assert!(restored.is_settled());
    assert!(!restored.has_pending_commit());
    assert!(!restored.has_use_lease());
    assert!(restored.committed().is_none());
    assert_eq!(restored.current_inventory(), None);

    // A first commit from the restored owner reserves revision 1.
    let mut owner = restored;
    with_generation(&mut owner);
    let revision = commit_applied_at(&mut owner, 1920.0);
    assert_eq!(revision.get(), 1);
}

#[test]
fn a2_restore_of_a_committed_record() {
    let revision_value = 3;
    let reserved = 5;
    let restored = StandardConfigOwner::restore(
        2,
        Some((
            NonZeroU64::new(revision_value).expect("nonzero revision"),
            restorable_layout(2000.0),
        )),
        reserved,
    )
    .expect("consistent restore");

    let committed = restored.committed().expect("committed record");
    assert_eq!(committed.revision().get(), revision_value);
    assert!(layouts_equal(committed.layout(), &reference_layout(2000.0)));
    // Restored records were prepared against no generation of this instance.
    assert_eq!(committed.inventory(), None);
    assert!(restored.is_settled());
    assert!(!restored.has_pending_commit());
    assert!(!restored.has_use_lease());
    assert_eq!(restored.current_inventory(), None);

    // A draft against the wrong base is rejected, exactly as after a real
    // commit: the restored revision fences Uncommitted drafts.
    let mut owner = restored;
    with_generation(&mut owner);
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionMismatch, |o| {
        o.begin_draft(Base::Uncommitted, generation(1))
    });

    // After the generation advances, a draft on the restored revision
    // commits at reserved + 1.
    let revision = owner.committed().expect("committed record").revision();
    let draft = owner
        .begin_draft(Base::Revision(revision), generation(1))
        .expect("draft on restored revision");
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert_eq!(pending.revision().get(), reserved + 1);
    assert!(matches!(
        owner.finish_commit(pending, WriteReport::Applied),
        Ok(Finished::Committed(_))
    ));
    // A newly committed record carries a real generation again.
    assert_eq!(
        owner.committed().expect("committed").inventory(),
        Some(generation(1))
    );
}

#[test]
fn a3_restore_rejections_and_exhaustion() {
    // committed revision above the reservation high-water mark.
    let layout = restorable_layout(1920.0);
    assert_eq!(
        StandardConfigOwner::restore(1, Some((NonZeroU64::new(5).expect("nonzero"), layout)), 4)
            .err(),
        Some(Rejected::RestoreInconsistent)
    );
    // Equal values are consistent: reserved >= committed.
    assert!(StandardConfigOwner::restore(
        1,
        Some((
            NonZeroU64::new(5).expect("nonzero"),
            restorable_layout(1920.0)
        )),
        5
    )
    .is_ok());

    // A reservation at u64::MAX leaves no next revision.
    let mut owner = StandardConfigOwner::restore(1, None, u64::MAX).expect("exhausted restore");
    with_generation(&mut owner);
    let draft = owner
        .begin_draft(Base::Uncommitted, generation(1))
        .expect("draft");
    assert_rejects_no_mutation(&mut owner, Rejected::RevisionExhausted, |o| {
        o.prepare_commit(&draft)
    });

    // The same holds with a committed record at the peak.
    let mut peaked = StandardConfigOwner::restore(
        2,
        Some((
            NonZeroU64::new(u64::MAX).expect("nonzero"),
            restorable_layout(1920.0),
        )),
        u64::MAX,
    )
    .expect("peaked restore");
    with_generation(&mut peaked);
    let revision = peaked.committed().expect("committed").revision();
    let draft = peaked
        .begin_draft(Base::Revision(revision), generation(1))
        .expect("draft");
    assert!(matches!(
        peaked.prepare_commit(&draft),
        Err(Rejected::RevisionExhausted)
    ));
}

#[test]
fn a4_prepared_commits_keep_a_generation_after_the_signature_change() {
    // A4: the T1-T22 suite still passes with `inventory()` now `Option`; this
    // pins the Some-ness for both commit paths after the change.
    let mut owner = StandardConfigOwner::new(1);
    let inventory = with_generation(&mut owner);
    commit_applied_at(&mut owner, 1920.0);
    let committed = owner.committed().expect("committed record");
    assert_eq!(committed.inventory(), Some(inventory));

    // A commit prepared after a restore also carries its real generation.
    let mut restored = StandardConfigOwner::restore(
        3,
        Some((
            NonZeroU64::new(2).expect("nonzero"),
            restorable_layout(2100.0),
        )),
        9,
    )
    .expect("restore");
    assert_eq!(
        restored.committed().expect("committed").inventory(),
        None,
        "restored record stays generationless until a new commit"
    );
    with_generation(&mut restored);
    let revision = restored.committed().expect("committed").revision();
    let draft = restored
        .begin_draft(Base::Revision(revision), generation(1))
        .expect("draft");
    let pending = restored.prepare_commit(&draft).expect("prepare");
    assert_eq!(pending.revision().get(), 10);
    restored
        .finish_commit(pending, WriteReport::Applied)
        .expect("applied");
    assert_eq!(
        restored.committed().expect("committed").inventory(),
        Some(generation(1))
    );
}

#[test]
fn a5_redaction_of_a_restored_owner_and_fixed_rejection_text() {
    let mut draft = kvm_layout::StandardDraft::new();
    draft
        .add_display(key(u128::MAX, u64::MAX), rect(12345.5, 0.0, 1920.0, 1080.0))
        .expect("display with distinctive values");
    let layout = draft.build();

    let restored = StandardConfigOwner::restore(
        u128::MAX,
        Some((NonZeroU64::new(u64::MAX - 1).expect("nonzero"), layout)),
        u64::MAX,
    )
    .expect("peak restore");
    let committed = restored.committed().expect("committed record");
    let rejected = StandardConfigOwner::restore(
        u128::MAX,
        Some((NonZeroU64::new(u64::MAX).expect("nonzero"), layout)),
        1,
    )
    .expect_err("inconsistent restore");

    let renderings = [
        format!("{restored:?}"),
        format!("{committed:?}"),
        format!("{:?}", committed.revision()),
        format!("{rejected:?}"),
        rejected.to_string(),
        format!("{:?}", Rejected::RestoreInconsistent),
    ];

    let forbidden = [
        "18446744073709551615",
        "18446744073709551614",
        "340282366920938463463374607431768211455",
        "0xffffffffffffffff",
        "ffffffffffffffff",
        "0xffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffff",
        "12345.5",
        "12345",
    ];
    for rendering in &renderings {
        for leak in forbidden {
            assert!(
                !rendering.contains(leak),
                "rendering {rendering:?} leaked {leak:?}"
            );
        }
    }

    // Fixed Display text, no payload, no values.
    assert_eq!(
        rejected.to_string(),
        "the restored reservation is below the restored committed revision"
    );
}
