//! Immutable committed layout state and the edge-crossing evaluation.
//!
//! [`Layout`] is produced only by [`LayoutDraft::build`](crate::LayoutDraft)
//! and exposes no mutation, so every rectangle and link it holds has passed
//! validation. Runtime crossing does not allocate or rebuild topology: each
//! display carries a four-edge adjacency resolved at build time.

use crate::draft::{DisplayRecord, LinkSpec};
use crate::error::LayoutError;
use crate::geometry::{Edge, Point, Rect};
use crate::id::DisplayKey;

/// Runtime target of one committed directional edge link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkTarget {
    /// Destination display of the link.
    pub destination: DisplayKey,
    /// Edge of the destination display entered through.
    pub destination_edge: Edge,
}

/// Result of a linked first-exit crossing: where the pointer arrives.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Handoff {
    /// Display the pointer arrives in.
    pub destination: DisplayKey,
    /// Source display edge that was crossed.
    pub source_edge: Edge,
    /// Destination display edge entered through.
    pub destination_edge: Edge,
    /// Arrival point, inside the destination's half-open rectangle.
    pub point: Point,
}

/// Immutable display layout with committed per-display edge adjacency.
///
/// Built from a fully validated [`LayoutDraft`](crate::LayoutDraft); no
/// public constructor or mutator exists, so geometry invariants cannot be
/// bypassed after the fact.
#[derive(Clone, Copy, Debug)]
pub struct Layout<const DISPLAYS: usize, const LINKS: usize> {
    display_slots: [Option<DisplayRecord>; DISPLAYS],
    /// Per display slot, per [`Edge::ALL`] index: the committed link leaving
    /// that edge, if any.
    adjacency: [[Option<LinkTarget>; EDGE_COUNT]; DISPLAYS],
}

/// Number of edges tracked per display.
const EDGE_COUNT: usize = 4;

impl<const DISPLAYS: usize, const LINKS: usize> Layout<DISPLAYS, LINKS> {
    /// Assembles a layout from draft records that already passed validation.
    pub(crate) fn from_validated(
        display_slots: [Option<DisplayRecord>; DISPLAYS],
        link_slots: [Option<LinkSpec>; LINKS],
    ) -> Self {
        let mut adjacency = [[None; EDGE_COUNT]; DISPLAYS];
        for link in link_slots.iter().flatten() {
            for (index, record) in display_slots.iter().enumerate() {
                if let Some(record) = record {
                    if record.key == link.source {
                        adjacency[index][link.source_edge.index()] = Some(LinkTarget {
                            destination: link.destination,
                            destination_edge: link.destination_edge,
                        });
                        break;
                    }
                }
            }
        }
        Self {
            display_slots,
            adjacency,
        }
    }

    /// Number of displays in the layout.
    #[must_use]
    pub fn display_count(&self) -> usize {
        self.display_slots
            .iter()
            .filter(|slot| slot.is_some())
            .count()
    }

    /// Number of committed directional links.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.adjacency
            .iter()
            .flatten()
            .filter(|target| target.is_some())
            .count()
    }

    /// Returns the rectangle of a display, if present.
    #[must_use]
    pub fn display(&self, key: DisplayKey) -> Option<Rect> {
        self.display_slots
            .iter()
            .find_map(|slot| slot.filter(|record| record.key == key).map(|r| r.rect))
    }

    /// Iterates all displays with their rectangles.
    pub fn displays(&self) -> impl Iterator<Item = (DisplayKey, Rect)> + '_ {
        self.display_slots
            .iter()
            .flatten()
            .map(|record| (record.key, record.rect))
    }

    /// Returns the committed link leaving one display edge, if any.
    #[must_use]
    pub fn edge_link(&self, key: DisplayKey, edge: Edge) -> Option<LinkTarget> {
        for (index, record) in self.display_slots.iter().enumerate() {
            if let Some(record) = record {
                if record.key == key {
                    return self.adjacency[index][edge.index()];
                }
            }
        }
        None
    }

    /// Evaluates a pointer movement segment against the layout.
    ///
    /// `start` must lie inside the display `source` (its included boundaries
    /// count as inside; the excluded right/bottom boundaries do not). The
    /// segment from `start` to `end` stays in the coordinates of `source`'s
    /// host; the first exit of the source rectangle is found and, when that
    /// exact edge carries a committed link, the exit's tangent fraction along
    /// the source edge is mapped onto the destination edge.
    ///
    /// Returns `Ok(None)` when:
    ///
    /// * the movement has zero length,
    /// * the movement stays inside the source rectangle (an exit parameter
    ///   beyond the segment counts as staying inside; ending exactly on an
    ///   excluded boundary is an exit), or
    /// * the first exited edge carries no link, even when the segment would
    ///   later meet a linked edge.
    ///
    /// Ties between rounded floating-point exit parameters resolve in the fixed order
    /// documented on [`Edge`]: the vertical boundary edge (`Left`/`Right`)
    /// is chosen before the horizontal boundary edge (`Top`/`Bottom`).
    ///
    /// The returned point is inside the destination's half-open rectangle:
    /// entry through `Right`/`Bottom` and the maximum tangent coordinate are
    /// clamped to the next representable interior value, so no arbitrary
    /// epsilon offset is invented and no residual movement is applied as a
    /// catch-up burst.
    ///
    /// # Errors
    ///
    /// Returns an error when:
    ///
    /// * `source` is not in the layout ([`LayoutError::UnknownDisplay`]),
    /// * `start` is not inside `source`'s rectangle
    ///   ([`LayoutError::StartOutsideDisplay`]), or
    /// * derived arithmetic that the evaluation requires to be finite —
    ///   the movement delta or an exit/fraction/coordinate value — is NaN or
    ///   infinite ([`LayoutError::NonFiniteDerived`]). An exit parameter of
    ///   infinity is not an error: it means the segment never reaches that
    ///   boundary.
    pub fn cross(
        &self,
        source: DisplayKey,
        start: Point,
        end: Point,
    ) -> Result<Option<Handoff>, LayoutError> {
        let (source_index, source_rect) = self
            .display_slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| slot.filter(|r| r.key == source).map(|r| (index, r.rect)))
            .ok_or(LayoutError::UnknownDisplay { key: source })?;
        if !source_rect.contains(start) {
            return Err(LayoutError::StartOutsideDisplay { key: source });
        }

        let dx = end.x() - start.x();
        let dy = end.y() - start.y();
        if !dx.is_finite() || !dy.is_finite() {
            // Both endpoints are finite, so only overflow of the derived
            // delta can land here.
            return Err(LayoutError::NonFiniteDerived);
        }
        // A rectangle is convex, so two contained endpoints cannot exit it.
        // In particular, ending on included Left/Top boundaries is not an
        // exit, unlike ending on the excluded Right/Bottom boundaries.
        if source_rect.contains(end) {
            return Ok(None);
        }
        if dx == 0.0 && dy == 0.0 {
            return Ok(None);
        }

        let tx = axis_exit(start.x(), source_rect.x(), source_rect.right(), dx);
        let ty = axis_exit(start.y(), source_rect.y(), source_rect.bottom(), dy);

        // Corner ties prefer the vertical boundary edge (Left/Right), matching
        // the order documented on `Edge`.
        let (exit_t, exit_edge) = if tx <= ty {
            (tx, if dx > 0.0 { Edge::Right } else { Edge::Left })
        } else {
            (ty, if dy > 0.0 { Edge::Bottom } else { Edge::Top })
        };
        if exit_t > 1.0 {
            // Both boundary parameters lie beyond the segment end: the
            // movement stays inside. `exit_t` may be infinite here.
            return Ok(None);
        }

        let link_target = self.adjacency[source_index][exit_edge.index()];
        let Some(link_target) = link_target else {
            // Unlinked first exit: no handoff, even if the segment would
            // later meet a linked edge.
            return Ok(None);
        };

        let exit_x = start.x() + exit_t * dx;
        let exit_y = start.y() + exit_t * dy;
        if !exit_x.is_finite() || !exit_y.is_finite() {
            return Err(LayoutError::NonFiniteDerived);
        }

        let fraction = match exit_edge {
            Edge::Left | Edge::Right => {
                let span = source_rect.bottom() - source_rect.y();
                tangent_fraction(exit_y, source_rect.y(), span)?
            }
            Edge::Top | Edge::Bottom => {
                let span = source_rect.right() - source_rect.x();
                tangent_fraction(exit_x, source_rect.x(), span)?
            }
        };

        let destination_rect =
            self.display(link_target.destination)
                .ok_or(LayoutError::UnknownDisplay {
                    key: link_target.destination,
                })?;

        let point = entry_point(destination_rect, link_target.destination_edge, fraction)?;

        Ok(Some(Handoff {
            destination: link_target.destination,
            source_edge: exit_edge,
            destination_edge: link_target.destination_edge,
            point,
        }))
    }
}

/// Parameter at which movement from `from` with velocity sign `delta` leaves
/// the slab `[near, far)`. Returns infinity when `delta` is zero or the
/// division overflows, meaning the segment does not reach the boundary.
fn axis_exit(from: f64, near: f64, far: f64, delta: f64) -> f64 {
    if delta == 0.0 {
        f64::INFINITY
    } else {
        let boundary = if delta > 0.0 { far } else { near };
        (boundary - from) / delta
    }
}

/// Fraction of `tangent` along an edge running from `origin` to `origin +
/// span`. Rejects non-finite derived values explicitly.
fn tangent_fraction(tangent: f64, origin: f64, span: f64) -> Result<f64, LayoutError> {
    if !span.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    let fraction = (tangent - origin) / span;
    if !fraction.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    // Separately rounded exit parameters can put a reconstructed corner
    // slightly beyond either tangent endpoint. Preserve destination containment.
    Ok(fraction.clamp(0.0, 1.0))
}

/// Maps `fraction` onto `edge` of `destination` and returns an arrival point
/// strictly inside the half-open rectangle.
///
/// Entry through `Right`/`Bottom` and the maximum tangent coordinate use the
/// next representable value inside the boundary; `Left`/`Top` entry uses the
/// included origin boundary exactly.
fn entry_point(destination: Rect, edge: Edge, fraction: f64) -> Result<Point, LayoutError> {
    let (x, y) = match edge {
        Edge::Left => (destination.x(), vertical_tangent(destination, fraction)?),
        Edge::Right => (
            next_interior(destination.right()),
            vertical_tangent(destination, fraction)?,
        ),
        Edge::Top => (horizontal_tangent(destination, fraction)?, destination.y()),
        Edge::Bottom => (
            horizontal_tangent(destination, fraction)?,
            next_interior(destination.bottom()),
        ),
    };
    Point::new(x, y)
}

/// Tangent coordinate for a vertical destination edge (`Left`/`Right`),
/// clamped below the excluded bottom boundary.
fn vertical_tangent(destination: Rect, fraction: f64) -> Result<f64, LayoutError> {
    let span = destination.bottom() - destination.y();
    if !span.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    let tangent = destination.y() + fraction * span;
    if !tangent.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    Ok(clamp_interior(
        tangent,
        destination.y(),
        destination.bottom(),
    ))
}

/// Tangent coordinate for a horizontal destination edge (`Top`/`Bottom`),
/// clamped below the excluded right boundary.
fn horizontal_tangent(destination: Rect, fraction: f64) -> Result<f64, LayoutError> {
    let span = destination.right() - destination.x();
    if !span.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    let tangent = destination.x() + fraction * span;
    if !tangent.is_finite() {
        return Err(LayoutError::NonFiniteDerived);
    }
    Ok(clamp_interior(
        tangent,
        destination.x(),
        destination.right(),
    ))
}

/// Clamps both ends into `[near, far)`, using the next representable
/// interior value at the excluded maximum.
fn clamp_interior(value: f64, near: f64, far: f64) -> f64 {
    if value < near {
        near
    } else if value < far {
        value
    } else {
        let interior = next_interior(far);
        if interior < near {
            // Cannot happen for validated rectangles (`far` is strictly
            // beyond `near`), but never return a point outside the slab.
            near
        } else {
            interior
        }
    }
}

/// Next representable value strictly inside a finite excluded boundary.
fn next_interior(boundary: f64) -> f64 {
    // Rectangles are validated, so `boundary` is finite and `next_down` is
    // strictly smaller and still representable.
    debug_assert!(boundary.is_finite());
    boundary.next_down()
}
