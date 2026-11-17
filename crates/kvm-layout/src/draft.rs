//! Validating fixed-capacity builder that produces immutable layout state.
//!
//! Every edit is fully validated before any mutation, so a rejected edit
//! leaves the draft exactly as it was. Display capacity and link capacity are
//! const-generic so deployments can size storage at compile time, including a
//! capacity of zero; the storage is inline arrays with no allocation.

use crate::error::LayoutError;
use crate::geometry::{Edge, Rect};
use crate::id::DisplayKey;

/// One display entry staged in a draft or committed to a layout.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DisplayRecord {
    pub(crate) key: DisplayKey,
    pub(crate) rect: Rect,
}

/// One explicit directional link staged in a draft.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkSpec {
    pub(crate) source: DisplayKey,
    pub(crate) source_edge: Edge,
    pub(crate) destination: DisplayKey,
    pub(crate) destination_edge: Edge,
}

/// Default display capacity of [`LayoutDraft`].
pub const DEFAULT_DISPLAY_CAPACITY: usize = 16;
/// Default link capacity of [`LayoutDraft`].
pub const DEFAULT_LINK_CAPACITY: usize = 64;

/// Validating builder for [`crate::Layout`].
///
/// The draft holds at most `DISPLAYS` displays and `LINKS` links in inline
/// fixed-capacity storage. Each [`add_display`](Self::add_display) and
/// [`add_link`](Self::add_link) call validates the whole request and rejects
/// it without state changes on any violation:
///
/// * duplicate host/display keys and positive-area overlap between displays
///   on one host (touching edges are valid),
/// * link endpoints that are missing from the draft, same-host endpoints,
///   mismatched edge orientation, and duplicate source edges.
///
/// Reciprocal links are never inferred: each direction is an independent
/// explicit entry. Use [`build`](Self::build) to produce the immutable
/// layout.
#[derive(Clone, Copy, Debug)]
pub struct LayoutDraft<const DISPLAYS: usize, const LINKS: usize> {
    display_slots: [Option<DisplayRecord>; DISPLAYS],
    link_slots: [Option<LinkSpec>; LINKS],
}

impl<const DISPLAYS: usize, const LINKS: usize> Default for LayoutDraft<DISPLAYS, LINKS> {
    fn default() -> Self {
        Self {
            display_slots: [None; DISPLAYS],
            link_slots: [None; LINKS],
        }
    }
}

impl LayoutDraft<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY> {
    /// Creates an empty draft with the default capacities.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            display_slots: [None; DEFAULT_DISPLAY_CAPACITY],
            link_slots: [None; DEFAULT_LINK_CAPACITY],
        }
    }
}

impl<const DISPLAYS: usize, const LINKS: usize> LayoutDraft<DISPLAYS, LINKS> {
    /// Number of displays staged in the draft.
    #[must_use]
    pub fn display_count(&self) -> usize {
        self.display_slots
            .iter()
            .filter(|slot| slot.is_some())
            .count()
    }

    /// Number of links staged in the draft.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.link_slots.iter().filter(|slot| slot.is_some()).count()
    }

    /// Returns the staged rectangle for a display key, if present.
    #[must_use]
    pub fn display(&self, key: DisplayKey) -> Option<Rect> {
        self.display_slots
            .iter()
            .find_map(|slot| slot.filter(|record| record.key == key).map(|r| r.rect))
    }

    /// Stages a display rectangle.
    ///
    /// The rectangle itself is validated at construction
    /// ([`Rect::new`](crate::geometry::Rect::new)); this call additionally
    /// rejects duplicate keys and positive-area overlap with another display
    /// on the same host.
    ///
    /// # Errors
    ///
    /// Returns an error, in this order, when:
    ///
    /// * the key already exists ([`LayoutError::DuplicateDisplay`]),
    /// * the rectangle overlaps an existing same-host display with positive
    ///   area ([`LayoutError::SameHostOverlap`]), or
    /// * display storage is exhausted
    ///   ([`LayoutError::DisplayCapacityExhausted`]).
    ///
    /// On error the draft is unchanged.
    pub fn add_display(&mut self, key: DisplayKey, rect: Rect) -> Result<(), LayoutError> {
        for record in self.display_slots.iter().flatten() {
            if record.key == key {
                return Err(LayoutError::DuplicateDisplay { existing: key });
            }
        }
        for record in self.display_slots.iter().flatten() {
            if record.key.host == key.host && record.rect.overlaps_positive_area(rect) {
                return Err(LayoutError::SameHostOverlap {
                    a: record.key,
                    b: key,
                });
            }
        }
        let slot = self
            .display_slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(LayoutError::DisplayCapacityExhausted)?;
        *slot = Some(DisplayRecord { key, rect });
        Ok(())
    }

    /// Stages one explicit directional full-edge link.
    ///
    /// # Errors
    ///
    /// Returns an error, in this order, when:
    ///
    /// * the source display is missing
    ///   ([`LayoutError::UnknownLinkEndpoint`]),
    /// * the destination display is missing
    ///   ([`LayoutError::UnknownLinkEndpoint`]),
    /// * both endpoints are on one host ([`LayoutError::SameHostLink`]),
    /// * `destination_edge` is not the opposite of `source_edge`
    ///   ([`LayoutError::EdgeOrientationMismatch`]),
    /// * the source display edge already has a link
    ///   ([`LayoutError::DuplicateEdgeLink`]), or
    /// * link storage is exhausted
    ///   ([`LayoutError::LinkCapacityExhausted`]).
    ///
    /// On error the draft is unchanged. Each direction must be configured
    /// explicitly; no reciprocal link is manufactured.
    pub fn add_link(
        &mut self,
        source: DisplayKey,
        source_edge: Edge,
        destination: DisplayKey,
        destination_edge: Edge,
    ) -> Result<(), LayoutError> {
        if self.display(source).is_none() {
            return Err(LayoutError::UnknownLinkEndpoint { key: source });
        }
        if self.display(destination).is_none() {
            return Err(LayoutError::UnknownLinkEndpoint { key: destination });
        }
        if source.host == destination.host {
            return Err(LayoutError::SameHostLink {
                source,
                destination,
            });
        }
        if source_edge.opposite() != destination_edge {
            return Err(LayoutError::EdgeOrientationMismatch {
                source_edge,
                destination_edge,
            });
        }
        for link in self.link_slots.iter().flatten() {
            if link.source == source && link.source_edge == source_edge {
                return Err(LayoutError::DuplicateEdgeLink {
                    source,
                    edge: source_edge,
                });
            }
        }
        let slot = self
            .link_slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(LayoutError::LinkCapacityExhausted)?;
        *slot = Some(LinkSpec {
            source,
            source_edge,
            destination,
            destination_edge,
        });
        Ok(())
    }

    /// Consumes the draft and produces the immutable layout.
    ///
    /// The draft has already validated every entry as it was added, so this
    /// never fails; it only derives the per-display four-edge adjacency used
    /// at runtime.
    #[must_use]
    pub fn build(self) -> crate::Layout<DISPLAYS, LINKS> {
        crate::Layout::from_validated(self.display_slots, self.link_slots)
    }
}
