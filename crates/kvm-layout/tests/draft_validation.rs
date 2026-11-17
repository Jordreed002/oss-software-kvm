//! Draft-stage validation: identifiers, rectangle invariants, duplicate and
//! overlap rejection, link rules, capacities, and unchanged state on rejected
//! edits.

// Exact float comparisons are intentional: half-open containment and extent
// invariants are defined by exact boundary comparisons on validated values.
#![allow(clippy::float_cmp)]

mod common;

use common::{display, host, key, rect, HOST_A, HOST_B, HOST_C};
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, LayoutDraft, LayoutError, Point, Rect, StandardDraft,
};

// --- identifiers ---------------------------------------------------------

#[test]
fn zero_host_and_display_ids_are_rejected() {
    assert_eq!(HostId::new(0).map(|_| ()), Err(LayoutError::ZeroHostId));
    assert_eq!(
        DisplayId::new(0).map(|_| ()),
        Err(LayoutError::ZeroDisplayId)
    );
}

#[test]
fn ids_retain_full_width_values() {
    let host_id = host(u128::MAX);
    let display_id = display(u64::MAX);
    assert_eq!(host_id.get(), u128::MAX);
    assert_eq!(display_id.get(), u64::MAX);
}

#[test]
fn display_ids_are_scoped_per_host() {
    // The same display number on different hosts is two distinct displays.
    let a = key(HOST_A, 7);
    let b = key(HOST_B, 7);
    assert_ne!(a, b);

    let mut draft = LayoutDraft::new();
    draft.add_display(a, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    assert_eq!(draft.display_count(), 2);
}

// --- rectangles ----------------------------------------------------------

#[test]
fn non_finite_rectangle_fields_are_rejected() {
    let bad = [
        Rect::new(f64::NAN, 0.0, 10.0, 10.0),
        Rect::new(0.0, f64::INFINITY, 10.0, 10.0),
        Rect::new(0.0, 0.0, f64::NAN, 10.0),
        Rect::new(0.0, 0.0, 10.0, f64::NEG_INFINITY),
        // Width so large the computed extent overflows.
        Rect::new(1.5e308, 0.0, 1.5e308, 10.0),
    ];
    for result in bad {
        assert_eq!(result.map(|_| ()), Err(LayoutError::NonFiniteExtent));
    }
}

#[test]
fn non_positive_extents_are_rejected() {
    let bad = [
        Rect::new(0.0, 0.0, 0.0, 10.0),
        Rect::new(0.0, 0.0, 10.0, 0.0),
        Rect::new(0.0, 0.0, -1.0, 10.0),
        Rect::new(0.0, 0.0, 10.0, -f64::MIN_POSITIVE),
    ];
    for result in bad {
        assert_eq!(result.map(|_| ()), Err(LayoutError::NonPositiveExtent));
    }
}

#[test]
fn extents_that_round_onto_the_origin_are_rejected() {
    // 1.0 is inrepresentable relative to f64::MAX: the sum rounds back onto
    // the origin, so the half-open rectangle would be empty in that axis.
    assert_eq!(
        Rect::new(f64::MAX, 0.0, 1.0, 10.0).map(|_| ()),
        Err(LayoutError::CollapsedExtent)
    );
    assert_eq!(
        Rect::new(0.0, -f64::MAX, 10.0, 1.0).map(|_| ()),
        Err(LayoutError::CollapsedExtent)
    );
}

#[test]
fn huge_but_representable_rectangles_are_accepted() {
    let wide = Rect::new(-f64::MAX, 0.0, f64::MAX, 10.0).unwrap();
    assert_eq!(wide.x(), -f64::MAX);
    assert!(wide.right() > wide.x());
    let tall = Rect::new(0.0, -f64::MAX, 10.0, f64::MAX).unwrap();
    assert!(tall.bottom() > tall.y());
}

#[test]
fn rectangle_containment_is_half_open() {
    let r = rect(10.0, 20.0, 100.0, 50.0);
    let inside = |x, y| r.contains(Point::new(x, y).unwrap());
    assert!(inside(10.0, 20.0)); // included origin corner
    assert!(inside(109.5, 69.5)); // interior
    assert!(!inside(110.0, 45.0)); // right boundary excluded
    assert!(!inside(45.0, 70.0)); // bottom boundary excluded
    assert!(!inside(9.5, 45.0)); // left of origin
    assert!(!inside(45.0, 19.5)); // above origin
}

#[test]
fn non_finite_points_are_rejected() {
    assert_eq!(
        Point::new(f64::NAN, 0.0).map(|_| ()),
        Err(LayoutError::NonFinitePoint)
    );
    assert_eq!(
        Point::new(0.0, f64::INFINITY).map(|_| ()),
        Err(LayoutError::NonFinitePoint)
    );
    assert_eq!(
        Point::new(f64::NEG_INFINITY, f64::NEG_INFINITY).map(|_| ()),
        Err(LayoutError::NonFinitePoint)
    );
}

#[test]
fn negative_origins_are_accepted() {
    let r = rect(-1920.0, -1080.0, 1920.0, 1080.0);
    assert_eq!(r.x(), -1920.0);
    assert!(r.contains(Point::new(-1920.0, -1079.5).unwrap()));
    assert!(!r.contains(Point::new(0.0, 0.0).unwrap()));
}

// --- display staging -----------------------------------------------------

#[test]
fn duplicate_display_keys_are_rejected() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    draft.add_display(a, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    assert_eq!(
        draft.add_display(a, rect(500.0, 0.0, 100.0, 100.0)),
        Err(LayoutError::DuplicateDisplay { existing: a })
    );
    assert_eq!(draft.display_count(), 1);
}

#[test]
fn same_host_positive_overlap_is_rejected() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_A, 2);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    let overlapping = [
        rect(960.0, 0.0, 1920.0, 1080.0),     // partial
        rect(0.0, 0.0, 1920.0, 1080.0),       // identical area
        rect(100.0, 100.0, 10.0, 10.0),       // fully contained
        rect(-100.0, -100.0, 3000.0, 3000.0), // enclosing
    ];
    for rect in overlapping {
        assert_eq!(
            draft.add_display(b, rect),
            Err(LayoutError::SameHostOverlap { a, b })
        );
    }
    assert_eq!(draft.display_count(), 1);
}

#[test]
fn touching_same_host_displays_are_valid() {
    let mut draft = LayoutDraft::new();
    draft
        .add_display(key(HOST_A, 1), rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    // Right edge touches the next display's left edge.
    draft
        .add_display(key(HOST_A, 2), rect(1920.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    // Corner-only touch.
    draft
        .add_display(key(HOST_A, 3), rect(0.0, 1080.0, 1920.0, 1080.0))
        .unwrap();
    // Touching a display with a negative origin.
    draft
        .add_display(key(HOST_A, 4), rect(-1920.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    assert_eq!(draft.display_count(), 4);
}

// --- link staging ---------------------------------------------------------

fn two_host_draft() -> (StandardDraft, DisplayKey, DisplayKey) {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft.add_display(a, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    (draft, a, b)
}

#[test]
fn link_with_missing_endpoint_is_rejected() {
    let (mut draft, a, b) = two_host_draft();
    let ghost = key(HOST_C, 9);
    assert_eq!(
        draft.add_link(ghost, Edge::Right, b, Edge::Left),
        Err(LayoutError::UnknownLinkEndpoint { key: ghost })
    );
    assert_eq!(
        draft.add_link(a, Edge::Right, ghost, Edge::Left),
        Err(LayoutError::UnknownLinkEndpoint { key: ghost })
    );
    assert_eq!(draft.link_count(), 0);
}

#[test]
fn same_host_link_is_rejected() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_A, 2);
    draft.add_display(a, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    draft
        .add_display(b, rect(100.0, 0.0, 100.0, 100.0))
        .unwrap();
    assert_eq!(
        draft.add_link(a, Edge::Right, b, Edge::Left),
        Err(LayoutError::SameHostLink {
            source: a,
            destination: b
        })
    );
    assert_eq!(draft.link_count(), 0);
}

#[test]
fn mismatched_link_orientation_is_rejected() {
    let (mut draft, a, b) = two_host_draft();
    let mismatched = [
        (Edge::Left, Edge::Left),
        (Edge::Left, Edge::Top),
        (Edge::Right, Edge::Right),
        (Edge::Right, Edge::Bottom),
        (Edge::Top, Edge::Top),
        (Edge::Top, Edge::Left),
        (Edge::Bottom, Edge::Bottom),
        (Edge::Bottom, Edge::Right),
    ];
    for (source_edge, destination_edge) in mismatched {
        assert_eq!(
            draft.add_link(a, source_edge, b, destination_edge),
            Err(LayoutError::EdgeOrientationMismatch {
                source_edge,
                destination_edge
            })
        );
    }
    assert_eq!(draft.link_count(), 0);
}

#[test]
fn every_opposite_edge_pair_is_accepted() {
    let (mut draft, a, b) = two_host_draft();
    for (source_edge, destination_edge) in [
        (Edge::Left, Edge::Right),
        (Edge::Right, Edge::Left),
        (Edge::Top, Edge::Bottom),
        (Edge::Bottom, Edge::Top),
    ] {
        draft
            .add_link(a, source_edge, b, destination_edge)
            .unwrap_or_else(|e| panic!("valid link rejected: {e}"));
        // A second link on the same source edge is the duplicate check below.
        assert_eq!(
            draft.add_link(a, source_edge, b, destination_edge),
            Err(LayoutError::DuplicateEdgeLink {
                source: a,
                edge: source_edge
            })
        );
    }
    assert_eq!(draft.link_count(), 4);
}

#[test]
fn links_are_independent_directions_not_reciprocal() {
    let (mut draft, a, b) = two_host_draft();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    // The reverse direction is a separate entry with its own source edge.
    draft.add_link(b, Edge::Left, a, Edge::Right).unwrap();
    assert_eq!(draft.link_count(), 2);
    let layout = draft.build();
    assert_eq!(layout.link_count(), 2);
    assert!(layout.edge_link(a, Edge::Right).is_some());
    assert!(layout.edge_link(b, Edge::Left).is_some());
    assert!(layout.edge_link(a, Edge::Left).is_none());
    assert!(layout.edge_link(b, Edge::Right).is_none());
}

// --- capacities -----------------------------------------------------------

#[test]
fn zero_display_capacity_reports_exhaustion_without_state_changes() {
    let mut draft: LayoutDraft<0, 2> = LayoutDraft::default();
    assert_eq!(
        draft.add_display(key(HOST_A, 1), rect(0.0, 0.0, 10.0, 10.0)),
        Err(LayoutError::DisplayCapacityExhausted)
    );
    assert_eq!(draft.display_count(), 0);
    // An empty layout still builds.
    let layout = draft.build();
    assert_eq!(layout.display_count(), 0);
    assert_eq!(layout.link_count(), 0);
}

#[test]
fn zero_link_capacity_reports_exhaustion_without_state_changes() {
    let mut draft: LayoutDraft<2, 0> = LayoutDraft::default();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft.add_display(a, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    assert_eq!(
        draft.add_link(a, Edge::Right, b, Edge::Left),
        Err(LayoutError::LinkCapacityExhausted)
    );
    assert_eq!(draft.link_count(), 0);
    let layout = draft.build();
    assert_eq!(layout.link_count(), 0);
}

#[test]
fn full_display_capacity_reports_exhaustion() {
    let mut draft: LayoutDraft<1, 0> = LayoutDraft::default();
    draft
        .add_display(key(HOST_A, 1), rect(0.0, 0.0, 10.0, 10.0))
        .unwrap();
    // A second display from another host at a non-overlapping position still
    // cannot be staged: the single slot is taken.
    assert_eq!(
        draft.add_display(key(HOST_B, 1), rect(20.0, 0.0, 10.0, 10.0)),
        Err(LayoutError::DisplayCapacityExhausted)
    );
    assert_eq!(draft.display_count(), 1);
}

#[test]
fn full_link_capacity_reports_exhaustion() {
    let mut draft: LayoutDraft<3, 1> = LayoutDraft::default();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    let c = key(HOST_C, 1);
    draft.add_display(a, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_display(c, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    assert_eq!(
        draft.add_link(b, Edge::Right, c, Edge::Left),
        Err(LayoutError::LinkCapacityExhausted)
    );
    assert_eq!(draft.link_count(), 1);
}

// --- state preservation ---------------------------------------------------

#[test]
fn rejected_edits_leave_the_draft_unchanged() {
    let (mut draft, a, b) = two_host_draft();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();

    // Every rejected mutation below must not change any observable state.
    let duplicate = draft.add_display(a, rect(50.0, 50.0, 10.0, 10.0));
    let overlap = draft.add_display(key(HOST_A, 3), rect(0.0, 0.0, 10.0, 10.0));
    let missing_endpoint = draft.add_link(key(HOST_A, 4), Edge::Right, b, Edge::Left);
    let same_host = draft.add_link(a, Edge::Top, a, Edge::Bottom);
    let orientation = draft.add_link(a, Edge::Top, b, Edge::Top);
    let duplicate_edge = draft.add_link(a, Edge::Right, b, Edge::Left);

    for result in [
        duplicate,
        overlap,
        missing_endpoint,
        same_host,
        orientation,
        duplicate_edge,
    ] {
        assert!(result.is_err());
    }

    // The duplicate/overlap rejections above prove the failed writes added
    // nothing; capacity rejection is covered by the capacity tests.
    assert_eq!(draft.display_count(), 2);
    assert_eq!(draft.link_count(), 1);
    assert_eq!(draft.display(a), Some(rect(0.0, 0.0, 100.0, 100.0)));

    // The built layout reflects exactly the accepted edits.
    let layout = draft.build();
    assert_eq!(layout.display_count(), 2);
    assert_eq!(layout.link_count(), 1);
    assert!(layout.edge_link(a, Edge::Right).is_some());
    assert!(layout.edge_link(a, Edge::Top).is_none());
    // Nothing was added under the rejected keys.
    assert!(layout.display(key(HOST_A, 3)).is_none());
    assert!(layout.display(key(HOST_A, 4)).is_none());
}

#[test]
fn draft_reports_staged_state() {
    let (mut draft, a, _b) = two_host_draft();
    draft
        .add_link(a, Edge::Right, key(HOST_B, 1), Edge::Left)
        .unwrap();
    assert_eq!(draft.display_count(), 2);
    assert_eq!(draft.link_count(), 1);
    assert_eq!(draft.display(a), Some(rect(0.0, 0.0, 100.0, 100.0)));
    assert_eq!(draft.display(key(HOST_C, 5)), None);
}

#[test]
fn layout_iterates_displays_with_rectangles() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 2);
    draft
        .add_display(a, rect(-1920.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    let layout = draft.build();
    let mut seen = layout
        .displays()
        .map(|(key, r)| (key, r.x(), r.width()))
        .collect::<Vec<_>>();
    seen.sort_by(|left, right| {
        left.0
            .host
            .get()
            .cmp(&right.0.host.get())
            .then_with(|| left.0.display.get().cmp(&right.0.display.get()))
    });
    assert_eq!(
        seen,
        vec![
            (b, 0.0, 2560.0), // host 0xB0B sorts first
            (a, -1920.0, 1920.0),
        ]
    );
}
