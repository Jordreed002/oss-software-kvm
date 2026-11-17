//! Finite points, half-open display rectangles and rectangle edges.
//!
//! Points and rectangles are constructed only through validating
//! constructors; their fields are private so no struct literal or field write
//! can bypass validation. A rectangle occupies `[x, x + width)` times
//! `[y, y + height)` in host-local physical desktop coordinates, so the right
//! and bottom boundaries are excluded and negative origins are ordinary
//! values. Nothing here infers DPI, normalizes one host against another or
//! compares host clocks.

use crate::error::LayoutError;

/// A point with finite `f64` coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    x: f64,
    y: f64,
}

impl Point {
    /// Creates a point from raw coordinates.
    ///
    /// # Errors
    ///
    /// Returns [`LayoutError::NonFinitePoint`] if either coordinate is NaN or
    /// infinite.
    pub fn new(x: f64, y: f64) -> Result<Self, LayoutError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(LayoutError::NonFinitePoint);
        }
        Ok(Self { x, y })
    }

    /// Returns the horizontal coordinate.
    #[must_use]
    pub const fn x(self) -> f64 {
        self.x
    }

    /// Returns the vertical coordinate.
    #[must_use]
    pub const fn y(self) -> f64 {
        self.y
    }
}

/// A half-open display rectangle in host-local physical desktop coordinates.
///
/// The rectangle spans `[x, x + width)` horizontally and `[y, y + height)`
/// vertically: the right and bottom boundary lines are outside the rectangle.
/// Both computed extents are validated finite and strictly beyond their
/// origin coordinates, so containment never depends on ties at an excluded
/// boundary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    right: f64,
    bottom: f64,
}

impl Rect {
    /// Creates a rectangle from an origin corner and extents.
    ///
    /// # Errors
    ///
    /// Returns an error, in this order, when:
    ///
    /// * any input field is NaN or infinite
    ///   ([`LayoutError::NonFiniteExtent`]),
    /// * `width` or `height` is not strictly positive
    ///   ([`LayoutError::NonPositiveExtent`]),
    /// * a computed extent is infinite ([`LayoutError::NonFiniteExtent`]), or
    /// * `x + width` or `y + height` rounds back onto the origin coordinate
    ///   so the extent is not strictly increasing
    ///   ([`LayoutError::CollapsedExtent`]).
    pub fn new(x: f64, y: f64, width: f64, height: f64) -> Result<Self, LayoutError> {
        if !x.is_finite() || !y.is_finite() || !width.is_finite() || !height.is_finite() {
            return Err(LayoutError::NonFiniteExtent);
        }
        if width <= 0.0 || height <= 0.0 {
            return Err(LayoutError::NonPositiveExtent);
        }
        let right = x + width;
        let bottom = y + height;
        if !right.is_finite() || !bottom.is_finite() {
            return Err(LayoutError::NonFiniteExtent);
        }
        if right <= x || bottom <= y {
            // The sum rounded back onto the origin: the stored extent cannot
            // separate the boundaries, so half-open containment would be
            // empty in that axis.
            return Err(LayoutError::CollapsedExtent);
        }
        Ok(Self {
            x,
            y,
            width,
            height,
            right,
            bottom,
        })
    }

    /// Returns the left boundary coordinate (included).
    #[must_use]
    pub const fn x(self) -> f64 {
        self.x
    }

    /// Returns the top boundary coordinate (included).
    #[must_use]
    pub const fn y(self) -> f64 {
        self.y
    }

    /// Returns the stored width.
    #[must_use]
    pub const fn width(self) -> f64 {
        self.width
    }

    /// Returns the stored height.
    #[must_use]
    pub const fn height(self) -> f64 {
        self.height
    }

    /// Returns the computed right boundary coordinate (excluded).
    #[must_use]
    pub const fn right(self) -> f64 {
        self.right
    }

    /// Returns the computed bottom boundary coordinate (excluded).
    #[must_use]
    pub const fn bottom(self) -> f64 {
        self.bottom
    }

    /// Returns whether `point` lies inside the half-open rectangle.
    #[must_use]
    pub fn contains(self, point: Point) -> bool {
        point.x() >= self.x
            && point.x() < self.right
            && point.y() >= self.y
            && point.y() < self.bottom
    }

    /// Returns whether this rectangle shares positive area with `other`.
    ///
    /// Touching edges or corners do not overlap: the boundaries are
    /// half-open, so they belong to at most one rectangle.
    #[must_use]
    pub fn overlaps_positive_area(self, other: Self) -> bool {
        self.x < other.right
            && other.x < self.right
            && self.y < other.bottom
            && other.y < self.bottom
    }
}

/// One complete edge of a display rectangle.
///
/// The discriminant order `Left`, `Right`, `Top`, `Bottom` is also the
/// documented tie-break order for equal rounded exit parameters: a left/right (vertical)
/// boundary edge is chosen before a top/bottom boundary edge when a segment
/// has equal floating-point exit parameters. Near-corner rounding can affect
/// which edge wins even for a mathematically exact corner exit.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Edge {
    /// Vertical boundary at the rectangle origin (`x`, included).
    Left,
    /// Vertical boundary at `x + width` (excluded).
    Right,
    /// Horizontal boundary at the rectangle origin (`y`, included).
    Top,
    /// Horizontal boundary at `y + height` (excluded).
    Bottom,
}

impl Edge {
    /// All edges in tie-break order.
    pub const ALL: [Edge; 4] = [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom];

    /// Returns the edge a pointer enters through when it exits via `self`.
    ///
    /// Left maps to Right, Right to Left, Top to Bottom and Bottom to Top.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Edge::Left => Edge::Right,
            Edge::Right => Edge::Left,
            Edge::Top => Edge::Bottom,
            Edge::Bottom => Edge::Top,
        }
    }

    /// Returns whether the edge is a vertical boundary line (`x` constant),
    /// crossed by horizontal movement.
    #[must_use]
    pub const fn is_vertical(self) -> bool {
        matches!(self, Edge::Left | Edge::Right)
    }

    /// Returns the fixed index of the edge in [`Edge::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Edge::Left => 0,
            Edge::Right => 1,
            Edge::Top => 2,
            Edge::Bottom => 3,
        }
    }
}
