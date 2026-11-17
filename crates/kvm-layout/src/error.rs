//! Errors produced while validating layout input and evaluating crossings.

use core::fmt;

use crate::{display_key_parts, geometry::Edge, id::DisplayKey};

/// Reason a layout input, draft edit or crossing request was rejected.
///
/// Every variant describes a rejected request; no variant implies a state
/// change. Draft edits that fail with one of the draft variants leave the
/// draft exactly as it was.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayoutError {
    /// A host ID was zero. Host IDs are nonzero `u128` values.
    ZeroHostId,
    /// A display ID was zero. Display IDs are nonzero `u64` values.
    ZeroDisplayId,
    /// A point coordinate was NaN or infinite.
    NonFinitePoint,
    /// A rectangle width, height or computed extent was NaN or infinite.
    NonFiniteExtent,
    /// A rectangle width or height was zero or negative.
    NonPositiveExtent,
    /// A computed extent did not lie strictly beyond its origin coordinate
    /// (floating-point addition rounded the extent back onto the origin).
    CollapsedExtent,
    /// The display capacity of the draft is exhausted.
    DisplayCapacityExhausted,
    /// The link capacity of the draft is exhausted.
    LinkCapacityExhausted,
    /// A display with the same host/display key already exists in the draft.
    DuplicateDisplay {
        /// Key of the display already present.
        existing: DisplayKey,
    },
    /// Two displays on one host overlap with positive area.
    SameHostOverlap {
        /// First display of the overlapping pair.
        a: DisplayKey,
        /// Second display of the overlapping pair.
        b: DisplayKey,
    },
    /// A link referenced a display that is not in the draft.
    UnknownLinkEndpoint {
        /// Key of the display that was not found.
        key: DisplayKey,
    },
    /// A link connected two edges on the same host.
    SameHostLink {
        /// Source display of the rejected link.
        source: DisplayKey,
        /// Destination display of the rejected link.
        destination: DisplayKey,
    },
    /// The destination edge is not the opposite of the source edge.
    EdgeOrientationMismatch {
        /// Source edge of the rejected link.
        source_edge: Edge,
        /// Destination edge that was supplied instead of the opposite.
        destination_edge: Edge,
    },
    /// Another link already leaves the same source display edge.
    DuplicateEdgeLink {
        /// Source display whose edge is already linked.
        source: DisplayKey,
        /// Source edge that already has a link.
        edge: Edge,
    },
    /// A lookup or crossing referenced a display that is not in the layout.
    UnknownDisplay {
        /// Key of the display that was not found.
        key: DisplayKey,
    },
    /// The crossing start point is not inside the supplied display.
    StartOutsideDisplay {
        /// Key of the display the start point was required to be inside.
        key: DisplayKey,
    },
    /// Derived arithmetic produced a NaN or infinite value that the crossing
    /// computation requires to be finite.
    NonFiniteDerived,
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroHostId => write!(f, "host ID must be nonzero"),
            Self::ZeroDisplayId => write!(f, "display ID must be nonzero"),
            Self::NonFinitePoint => write!(f, "point coordinates must be finite"),
            Self::NonFiniteExtent => {
                write!(f, "rectangle extents must be finite")
            }
            Self::NonPositiveExtent => {
                write!(f, "rectangle width and height must be strictly positive")
            }
            Self::CollapsedExtent => write!(
                f,
                "computed extent must lie strictly beyond its origin coordinate"
            ),
            Self::DisplayCapacityExhausted => {
                write!(f, "display capacity exhausted")
            }
            Self::LinkCapacityExhausted => write!(f, "link capacity exhausted"),
            Self::DuplicateDisplay { existing } => {
                let (host, display) = display_key_parts(*existing);
                write!(
                    f,
                    "display already exists (host {host:#x}, display {display:#x})"
                )
            }
            Self::SameHostOverlap { a, b } => {
                let (host_a, display_a) = display_key_parts(*a);
                let (host_b, display_b) = display_key_parts(*b);
                write!(
                    f,
                    "displays overlap on the same host \
                     (host {host_a:#x} display {display_a:#x} and \
                     host {host_b:#x} display {display_b:#x})"
                )
            }
            Self::UnknownLinkEndpoint { key } => {
                let (host, display) = display_key_parts(*key);
                write!(
                    f,
                    "link endpoint not in draft (host {host:#x}, display {display:#x})"
                )
            }
            Self::SameHostLink {
                source,
                destination,
            } => {
                let (host, display) = display_key_parts(*source);
                let (host_dst, display_dst) = display_key_parts(*destination);
                write!(
                    f,
                    "link endpoints must be on different hosts \
                     (host {host:#x} display {display:#x} and \
                     host {host_dst:#x} display {display_dst:#x})"
                )
            }
            Self::EdgeOrientationMismatch {
                source_edge,
                destination_edge,
            } => write!(
                f,
                "link destination edge {destination_edge:?} is not the opposite \
                 of source edge {source_edge:?}"
            ),
            Self::DuplicateEdgeLink { source, edge } => {
                let (host, display) = display_key_parts(*source);
                write!(
                    f,
                    "source edge already linked \
                     (host {host:#x} display {display:#x} edge {edge:?})"
                )
            }
            Self::UnknownDisplay { key } => {
                let (host, display) = display_key_parts(*key);
                write!(
                    f,
                    "display not in layout (host {host:#x}, display {display:#x})"
                )
            }
            Self::StartOutsideDisplay { key } => {
                let (host, display) = display_key_parts(*key);
                write!(
                    f,
                    "start point outside source display \
                     (host {host:#x}, display {display:#x})"
                )
            }
            Self::NonFiniteDerived => write!(
                f,
                "crossing arithmetic produced a non-finite required value"
            ),
        }
    }
}

impl core::error::Error for LayoutError {}
