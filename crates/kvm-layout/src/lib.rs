//! Dependency-free display layout geometry and explicit edge handoff mapping
//! for the Software KVM Rust rebuild.
//!
//! This crate implements `docs/adr/0006-layout-and-edge-handoff.md`: a fresh
//! `no_std` geometry core with fixed-capacity inline storage, no `unsafe`
//! code, no heap allocation, no synchronization and no I/O. It models each
//! host's displays as half-open rectangles in host-local physical desktop
//! coordinates and explicit directional full-edge links between displays on
//! different hosts, then evaluates pointer movement segments to decide
//! whether a crossing hands the pointer to another host.
//!
//! # Standing invariants
//!
//! * This component never starts capture, establishes peer trust or
//!   authorizes input suppression. It computes geometry only.
//! * Host IDs are nonzero `u128` values (a full UUID, untruncated) and
//!   display IDs are nonzero `u64` values scoped to their host. Neither
//!   confers trust.
//! * Rectangles are half-open on the right and bottom with finite, strictly
//!   increasing extents, validated at construction; no public mutation path
//!   can bypass that validation.
//! * Links are explicit, directional and full-edge. Reciprocal links are
//!   never inferred, and no nearest-monitor guessing happens here.
//! * Coordinates are never normalized across hosts and host clocks are never
//!   compared. DPI is not inferred.
//! * Crossing returns destination identity and mapped points only: no native
//!   input calls, no residual catch-up movement. A returned point is always
//!   inside the destination's half-open rectangle, using next-representable
//!   interior values rather than invented epsilon offsets.
//!
//! Exact float comparison (`clippy::float_cmp`) is allowed crate-wide on
//! purpose: all operands are validated finite, and half-open containment,
//! fraction endpoints and documented corner ties are defined by exact
//! boundary comparisons.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::float_cmp)]

mod draft;
mod error;
mod geometry;
mod id;
mod layout;

pub(crate) use id::display_key_parts;

pub use draft::{LayoutDraft, DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY};
pub use error::LayoutError;
pub use geometry::{Edge, Point, Rect};
pub use id::{DisplayId, DisplayKey, HostId};
pub use layout::{Handoff, Layout, LinkTarget};

/// A [`LayoutDraft`] with the default capacities (16 displays, 64 links).
pub type StandardDraft = LayoutDraft<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;

/// A [`Layout`] with the default capacities (16 displays, 64 links).
pub type StandardLayout = Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
