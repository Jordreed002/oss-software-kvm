//! Crossing semantics: first-exit detection per direction, tangent mapping,
//! corner ties, unlinked exits, containment of returned points, and numerical
//! extremes.

// Exact float equality is intentional throughout: operands are chosen exactly
// representable, and boundary values must match to the bit.
#![allow(clippy::float_cmp)]

mod common;

use common::{key, rect, HOST_A, HOST_B, HOST_C};
use kvm_layout::{DisplayKey, Edge, Handoff, LayoutDraft, Point, Rect, StandardLayout};

/// Canonical pair: A [0,0,1920,1080) linked Right -> B [0,0,2560,1440) Left.
/// The reverse direction is added only when `reciprocal`.
fn paired_layout(reciprocal: bool) -> (StandardLayout, DisplayKey, DisplayKey) {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    if reciprocal {
        draft.add_link(b, Edge::Left, a, Edge::Right).unwrap();
    }
    (draft.build(), a, b)
}

fn point(x: f64, y: f64) -> Point {
    Point::new(x, y).unwrap()
}

/// Asserts the handoff point lies inside the destination rectangle.
fn assert_inside_destination(layout: &StandardLayout, handoff: &Handoff) {
    let destination = layout
        .display(handoff.destination)
        .unwrap_or_else(|| panic!("handoff destination missing"));
    assert!(
        destination.contains(handoff.point),
        "handoff point {:?} outside destination rect {:?}",
        handoff.point,
        destination
    );
}

// --- directions -----------------------------------------------------------

#[test]
fn rounded_top_corner_exit_never_arrives_above_destination() {
    let (layout, source, _) = paired_layout(false);
    let handoff = layout
        .cross(
            source,
            point(1_871.615_532_361_453_5, 48.384_467_638_546_55),
            point(1_966.712_228_259_100_8, -46.712_228_259_100_826),
        )
        .unwrap()
        .unwrap();
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn rounded_corner_sweep_preserves_containment_for_all_edges_and_origins() {
    let mut random = 123_456_789u32;
    for origin in [0.0, 100.0, -3000.0] {
        let mut draft = LayoutDraft::new();
        let a = key(HOST_A, 1);
        let b = key(HOST_B, 1);
        draft
            .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
            .unwrap();
        draft
            .add_display(b, rect(origin, origin, 2560.0, 1440.0))
            .unwrap();
        for edge in [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom] {
            draft.add_link(a, edge, b, edge.opposite()).unwrap();
        }
        let layout = draft.build();
        for (corner_x, corner_y, sx, sy) in [
            (0.0, 0.0, 1.0, 1.0),
            (1920.0, 0.0, -1.0, 1.0),
            (0.0, 1080.0, 1.0, -1.0),
            (1920.0, 1080.0, -1.0, -1.0),
        ] {
            for _ in 0..2000 {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let distance = 0.01 + f64::from(random) / f64::from(u32::MAX) * 500.0;
                let start = point(corner_x + sx * distance, corner_y + sy * distance);
                let end = point(
                    corner_x - sx * distance * 1.91,
                    corner_y - sy * distance * 1.91,
                );
                let handoff = layout.cross(a, start, end).unwrap().unwrap();
                assert_inside_destination(&layout, &handoff);
            }
        }
    }
}

#[test]
fn segment_endpoint_obeys_included_and_excluded_boundaries() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft.add_display(a, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 100.0, 100.0)).unwrap();
    for edge in [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom] {
        draft.add_link(a, edge, b, edge.opposite()).unwrap();
    }
    let layout = draft.build();
    for end in [point(0.0, 50.0), point(50.0, 0.0), point(0.0, 0.0)] {
        assert_eq!(layout.cross(a, point(50.0, 50.0), end).unwrap(), None);
    }
    for end in [point(100.0, 50.0), point(50.0, 100.0)] {
        let handoff = layout.cross(a, point(50.0, 50.0), end).unwrap().unwrap();
        assert_inside_destination(&layout, &handoff);
    }
}

#[test]
fn right_exit_maps_onto_destination_left_edge() {
    let (layout, a, b) = paired_layout(true);
    // Exit at y = 270: fraction 270/1080 = 0.25 of the source right edge.
    let handoff = layout
        .cross(a, point(1000.0, 270.0), point(2000.0, 270.0))
        .unwrap()
        .expect("linked right exit hands off");
    assert_eq!(handoff.destination, b);
    assert_eq!(handoff.source_edge, Edge::Right);
    assert_eq!(handoff.destination_edge, Edge::Left);
    // Entry through Left uses the included origin; 0.25 * 1440 = 360 exact.
    assert_eq!(handoff.point.x(), 0.0);
    assert_eq!(handoff.point.y(), 360.0);
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn left_exit_maps_onto_destination_right_edge() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    // A sits to the right of B in virtual space; a leaves its left edge.
    draft
        .add_display(a, rect(1920.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Left, b, Edge::Right).unwrap();
    let layout = draft.build();

    let handoff = layout
        .cross(a, point(3000.0, 540.0), point(1000.0, 540.0))
        .unwrap()
        .expect("linked left exit hands off");
    assert_eq!(handoff.source_edge, Edge::Left);
    assert_eq!(handoff.destination_edge, Edge::Right);
    // Entry through Right is clamped inside: x = next_down(2560).
    assert_eq!(handoff.point.x(), 2560.0f64.next_down());
    assert!(handoff.point.x() < 2560.0);
    // fraction 0.5 of 1080 = 540 -> 0.5 * 1440 = 720.
    assert_eq!(handoff.point.y(), 720.0);
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn top_exit_maps_onto_destination_bottom_edge() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 1000.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Top, b, Edge::Bottom).unwrap();
    let layout = draft.build();

    let handoff = layout
        .cross(a, point(480.0, 1500.0), point(480.0, 500.0))
        .unwrap()
        .expect("linked top exit hands off");
    assert_eq!(handoff.source_edge, Edge::Top);
    assert_eq!(handoff.destination_edge, Edge::Bottom);
    // fraction 480/1920 = 0.25 -> 0.25 * 2560 = 640; y = next_down(1440).
    assert_eq!(handoff.point.x(), 640.0);
    assert_eq!(handoff.point.y(), 1440.0f64.next_down());
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn bottom_exit_maps_onto_destination_top_edge() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Bottom, b, Edge::Top).unwrap();
    let layout = draft.build();

    let handoff = layout
        .cross(a, point(1440.0, 500.0), point(1440.0, 2000.0))
        .unwrap()
        .expect("linked bottom exit hands off");
    assert_eq!(handoff.source_edge, Edge::Bottom);
    assert_eq!(handoff.destination_edge, Edge::Top);
    // fraction 1440/1920 = 0.75 -> 0.75 * 2560 = 1920; y = included origin.
    assert_eq!(handoff.point.x(), 1920.0);
    assert_eq!(handoff.point.y(), 0.0);
    assert_inside_destination(&layout, &handoff);
}

// --- mapping properties ---------------------------------------------------

#[test]
fn unequal_sizes_scale_the_tangent_fraction() {
    let (layout, a, b) = paired_layout(true);
    let destination_rect = layout.display(b).unwrap();
    for y in [1.0, 270.0, 540.0, 810.0, 1079.0] {
        let handoff = layout
            .cross(a, point(960.0, y), point(2500.0, y))
            .unwrap()
            .unwrap_or_else(|| panic!("exit at y={y} must hand off"));
        let expected = destination_rect.y() + (y / 1080.0) * destination_rect.height();
        assert_eq!(handoff.point.y(), expected);
        assert_inside_destination(&layout, &handoff);
    }
}

#[test]
fn negative_origin_destination_receives_entry_inside() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    // Destination lives entirely at negative coordinates.
    draft
        .add_display(b, rect(-2560.0, -1440.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    let layout = draft.build();

    let handoff = layout
        .cross(a, point(100.0, 540.0), point(5000.0, 540.0))
        .unwrap()
        .expect("linked exit hands off");
    assert_eq!(handoff.destination_edge, Edge::Left);
    assert_eq!(handoff.point.x(), -2560.0);
    // fraction 0.5 -> halfway into the negative destination: y = -1440 + 720.
    assert_eq!(handoff.point.y(), -720.0);
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn fraction_endpoint_zero_maps_to_edge_start() {
    let (layout, a, b) = paired_layout(true);
    // Exit along the very top of the right edge: fraction 0.
    let handoff = layout
        .cross(a, point(100.0, 0.0), point(1920.0, 0.0))
        .unwrap()
        .expect("endpoint exit hands off");
    assert_eq!(handoff.point.x(), 0.0);
    assert_eq!(handoff.point.y(), 0.0);
    assert!(layout.display(b).unwrap().contains(handoff.point));
}

#[test]
fn fraction_endpoint_maximum_clamps_to_next_interior_value() {
    let (layout, a, b) = paired_layout(true);
    let destination = layout.display(b).unwrap();
    // Diagonal straight at the bottom-right corner: tie, Right wins, the
    // tangent reaches the maximum and must clamp inside.
    let handoff = layout
        .cross(a, point(960.0, 540.0), point(1920.0, 1080.0))
        .unwrap()
        .expect("corner exit hands off");
    assert_eq!(handoff.source_edge, Edge::Right);
    assert_eq!(handoff.point.y(), destination.bottom().next_down());
    assert!(handoff.point.y() < destination.bottom());
    assert!(destination.contains(handoff.point));
}

// --- first-exit semantics -------------------------------------------------

#[test]
fn zero_length_movement_produces_no_handoff() {
    let (layout, a, _b) = paired_layout(true);
    let start = point(1919.999, 1079.999);
    assert_eq!(layout.cross(a, start, start).unwrap(), None);
}

#[test]
fn movement_staying_inside_produces_no_handoff() {
    let (layout, a, _b) = paired_layout(true);
    assert_eq!(
        layout
            .cross(a, point(10.0, 10.0), point(1919.0, 1079.0))
            .unwrap(),
        None
    );
    // Straight toward a linked edge but stopping short of it.
    assert_eq!(
        layout
            .cross(a, point(10.0, 540.0), point(1919.5, 540.0))
            .unwrap(),
        None
    );
}

#[test]
fn unlinked_first_exit_produces_no_handoff_even_if_a_later_edge_is_linked() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    // Only the top edge is linked; the movement exits right first.
    draft.add_link(a, Edge::Top, b, Edge::Bottom).unwrap();
    let layout = draft.build();

    // Up-right diagonal leaves through the right edge well before the top.
    assert_eq!(
        layout
            .cross(a, point(1910.0, 1070.0), point(3000.0, 500.0))
            .unwrap(),
        None
    );
    // Straight up-right through the top-right corner region: Right wins the
    // tie, so even a segment that grazes the linked top edge afterwards does
    // not hand off.
    assert_eq!(
        layout
            .cross(a, point(960.0, 540.0), point(1920.0, 1080.0))
            .unwrap(),
        None
    );
}

#[test]
fn multiple_displays_per_host_use_first_rectangle_exit() {
    let mut draft = LayoutDraft::new();
    let left = key(HOST_A, 1);
    let right = key(HOST_A, 2);
    let b = key(HOST_B, 1);
    draft
        .add_display(left, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(right, rect(1920.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    // Only the *right* display of the host links out.
    draft.add_link(right, Edge::Right, b, Edge::Left).unwrap();
    let layout = draft.build();

    // Crossing from the left display into its same-host neighbour is not a
    // handoff: the left display's own first exit carries no link.
    assert_eq!(
        layout
            .cross(left, point(100.0, 540.0), point(3000.0, 540.0))
            .unwrap(),
        None
    );
    // From the right display, the same direction hands off.
    let handoff = layout
        .cross(right, point(2000.0, 540.0), point(4000.0, 540.0))
        .unwrap()
        .expect("linked display hands off");
    assert_eq!(handoff.destination, b);
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn reciprocal_links_are_independent_directions() {
    // Only A -> B exists.
    let (layout, a, b) = paired_layout(false);
    let handoff = layout
        .cross(a, point(100.0, 270.0), point(2000.0, 270.0))
        .unwrap()
        .expect("configured direction hands off");
    assert_eq!(handoff.destination, b);
    // The reverse direction was never configured: no manufactured link.
    assert_eq!(
        layout
            .cross(b, point(100.0, 270.0), point(-100.0, 270.0))
            .unwrap(),
        None
    );
}

// --- corner ties ----------------------------------------------------------

#[test]
fn exact_corner_tie_prefers_the_vertical_boundary() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft.add_display(a, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    // All four edges of `a` link out; both tie candidates resolve.
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    draft.add_link(a, Edge::Bottom, b, Edge::Top).unwrap();
    draft.add_link(a, Edge::Left, b, Edge::Right).unwrap();
    draft.add_link(a, Edge::Top, b, Edge::Bottom).unwrap();
    let layout = draft.build();

    // Down-right diagonal exits exactly through the bottom-right corner:
    // Right (vertical boundary) wins per the documented order.
    let handoff = layout
        .cross(a, point(5.0, 5.0), point(10.0, 10.0))
        .unwrap()
        .expect("tie exits hand off");
    assert_eq!(handoff.source_edge, Edge::Right);
    assert_eq!(handoff.destination_edge, Edge::Left);

    // Up-left diagonal continues beyond the included top-left corner:
    // Left wins. Merely ending at (0, 0) is not an exit.
    let handoff = layout
        .cross(a, point(5.0, 5.0), point(-5.0, -5.0))
        .unwrap()
        .expect("tie exits hand off");
    assert_eq!(handoff.source_edge, Edge::Left);
    assert_eq!(handoff.destination_edge, Edge::Right);
}

#[test]
fn tie_uses_only_the_won_edge_for_the_link_lookup() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft.add_display(a, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_display(b, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    // Only the *losing* edge of the tie is linked.
    draft.add_link(a, Edge::Bottom, b, Edge::Top).unwrap();
    let layout = draft.build();

    assert_eq!(
        layout.cross(a, point(5.0, 5.0), point(10.0, 10.0)).unwrap(),
        None
    );
}

// --- invalid inputs -------------------------------------------------------

#[test]
fn unknown_source_display_is_rejected() {
    let (layout, _a, _b) = paired_layout(true);
    let ghost = key(HOST_C, 42);
    assert_eq!(
        layout.cross(ghost, point(1.0, 1.0), point(2.0, 2.0)),
        Err(kvm_layout::LayoutError::UnknownDisplay { key: ghost })
    );
}

#[test]
fn start_outside_source_display_is_rejected() {
    let (layout, a, _b) = paired_layout(true);
    // Outside to the upper left.
    assert_eq!(
        layout.cross(a, point(-0.5, 540.0), point(100.0, 540.0)),
        Err(kvm_layout::LayoutError::StartOutsideDisplay { key: a })
    );
    // On the excluded right boundary: not inside the half-open rectangle.
    assert_eq!(
        layout.cross(a, point(1920.0, 540.0), point(2500.0, 540.0)),
        Err(kvm_layout::LayoutError::StartOutsideDisplay { key: a })
    );
    // Inside a *different* display's area still counts as outside `a`.
    assert_eq!(
        layout.cross(a, point(100.0, -5.0), point(200.0, 5.0)),
        Err(kvm_layout::LayoutError::StartOutsideDisplay { key: a })
    );
}

#[test]
fn start_on_included_boundary_exits_immediately() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    draft
        .add_display(a, rect(0.0, 0.0, 1920.0, 1080.0))
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2560.0, 1440.0))
        .unwrap();
    draft.add_link(a, Edge::Left, b, Edge::Right).unwrap();
    let layout = draft.build();

    // Start exactly on the included left boundary, move out: exit at t = 0.
    let handoff = layout
        .cross(a, point(0.0, 270.0), point(-10.0, 270.0))
        .unwrap()
        .expect("boundary start exits");
    assert_eq!(handoff.destination, b);
    assert_eq!(handoff.source_edge, Edge::Left);
    assert_eq!(handoff.destination_edge, Edge::Right);
    // fraction 270/1080 = 0.25 -> 0.25 * 1440 = 360; x = next_down(2560).
    assert_eq!(handoff.point.x(), 2560.0f64.next_down());
    assert_eq!(handoff.point.y(), 360.0);
    assert_inside_destination(&layout, &handoff);
}

// --- numerical extremes ---------------------------------------------------

#[test]
fn derived_delta_overflow_is_rejected_explicitly() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    // A valid rectangle whose width spans nearly the full f64 range.
    draft
        .add_display(a, rect(-1.0e308, 0.0, 1.7e308, 10.0))
        .unwrap();
    draft.add_display(b, rect(0.0, 0.0, 10.0, 10.0)).unwrap();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    let layout = draft.build();

    // start + end are finite, but end - start overflows to +inf.
    let start = point(-1.0e308, 5.0);
    let end = point(1.0e308, 5.0);
    assert!((end.x() - start.x()).is_infinite());
    assert_eq!(
        layout.cross(a, start, end),
        Err(kvm_layout::LayoutError::NonFiniteDerived)
    );
}

#[test]
fn huge_but_finite_coordinates_cross_correctly() {
    let mut draft = LayoutDraft::new();
    let a = key(HOST_A, 1);
    let b = key(HOST_B, 1);
    let origin = -1.0e308;
    let width = 1.0e308;
    // right = fl(origin + width) = 0.0, strictly beyond origin: valid.
    draft
        .add_display(a, Rect::new(origin, 0.0, width, 1024.0).unwrap())
        .unwrap();
    draft
        .add_display(b, rect(0.0, 0.0, 2048.0, 2048.0))
        .unwrap();
    draft.add_link(a, Edge::Right, b, Edge::Left).unwrap();
    let layout = draft.build();

    // Move right from well inside: exits through right (= 0.0) at y = 256.
    let handoff = layout
        .cross(a, point(-5.0e307, 256.0), point(1.0e307, 256.0))
        .unwrap()
        .expect("finite extreme exit hands off");
    assert_eq!(handoff.source_edge, Edge::Right);
    // fraction 256/1024 = 0.25 -> 0.25 * 2048 = 512.
    assert_eq!(handoff.point.x(), 0.0);
    assert_eq!(handoff.point.y(), 512.0);
    assert_inside_destination(&layout, &handoff);
}

#[test]
fn nan_and_infinity_cannot_enter_through_points_or_rectangles() {
    assert!(Point::new(f64::NAN, 0.0).is_err());
    assert!(Point::new(0.0, f64::INFINITY).is_err());
    assert!(Rect::new(0.0, 0.0, f64::NAN, 1.0).is_err());
    assert!(Rect::new(f64::INFINITY, 0.0, 1.0, 1.0).is_err());
    assert!(Rect::new(0.0, 1.5e308, 10.0, 1.5e308).is_err()); // bottom overflow
                                                              // With validated constructors, no layout can hold such values to cross.
}

#[test]
fn every_handoff_point_stays_inside_its_destination() {
    // Sweep a grid of exits across the linked right edge and verify the
    // containment invariant on each returned point.
    let (layout, a, _b) = paired_layout(true);
    let destination = layout
        .display(
            layout
                .edge_link(a, Edge::Right)
                .expect("right edge linked")
                .destination,
        )
        .unwrap();
    let mut handoffs = 0;
    for step in 1..=33 {
        let y = f64::from(step) * 32.0; // 32..=1056, safely inside
        if let Some(handoff) = layout
            .cross(a, point(960.0, y), point(3000.0, y - 4.0))
            .unwrap()
        {
            assert!(destination.contains(handoff.point), "y={y}");
            handoffs += 1;
        }
    }
    assert!(handoffs > 0);
}
