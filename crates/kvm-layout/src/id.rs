//! Host and display identifiers with the invariants the layout contract needs.
//!
//! Host IDs retain a full UUID-width `u128` without truncation and are never
//! zero. Display IDs are nonzero `u64` values scoped to their host: the same
//! display number may appear on different hosts, and only the
//! [`DisplayKey`] pair identifies a display globally.

use core::num::{NonZeroU128, NonZeroU64};

use crate::error::LayoutError;

/// Nonzero identifier of one host in the layout.
///
/// The value retains a full UUID without truncation. Host IDs are opaque
/// labels: they carry no address, trust or clock relationship.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostId(NonZeroU128);

impl HostId {
    /// Creates a host ID from a raw value.
    ///
    /// # Errors
    ///
    /// Returns [`LayoutError::ZeroHostId`] if `value` is zero.
    pub fn new(value: u128) -> Result<Self, LayoutError> {
        let nonzero = NonZeroU128::new(value).ok_or(LayoutError::ZeroHostId)?;
        Ok(Self(nonzero))
    }

    /// Creates a host ID from a value already known nonzero.
    #[must_use]
    pub const fn from_nonzero(value: NonZeroU128) -> Self {
        Self(value)
    }

    /// Returns the full 128-bit identifier value.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0.get()
    }

    /// Returns the identifier as a nonzero value.
    #[must_use]
    pub const fn as_nonzero(self) -> NonZeroU128 {
        self.0
    }
}

impl From<NonZeroU128> for HostId {
    fn from(value: NonZeroU128) -> Self {
        Self(value)
    }
}

/// Nonzero identifier of one display, scoped to its host.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DisplayId(NonZeroU64);

impl DisplayId {
    /// Creates a display ID from a raw value.
    ///
    /// # Errors
    ///
    /// Returns [`LayoutError::ZeroDisplayId`] if `value` is zero.
    pub fn new(value: u64) -> Result<Self, LayoutError> {
        let nonzero = NonZeroU64::new(value).ok_or(LayoutError::ZeroDisplayId)?;
        Ok(Self(nonzero))
    }

    /// Creates a display ID from a value already known nonzero.
    #[must_use]
    pub const fn from_nonzero(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// Returns the identifier value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Returns the identifier as a nonzero value.
    #[must_use]
    pub const fn as_nonzero(self) -> NonZeroU64 {
        self.0
    }
}

impl From<NonZeroU64> for DisplayId {
    fn from(value: NonZeroU64) -> Self {
        Self(value)
    }
}

/// Global identity of one display: a host plus a display scoped to that host.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DisplayKey {
    /// Host that owns the display.
    pub host: HostId,
    /// Display number within the host.
    pub display: DisplayId,
}

impl DisplayKey {
    /// Creates a display key from its two identifiers.
    #[must_use]
    pub const fn new(host: HostId, display: DisplayId) -> Self {
        Self { host, display }
    }
}

/// Formats the raw parts of a display key for error messages.
pub(crate) const fn display_key_parts(key: DisplayKey) -> (u128, u64) {
    (key.host.get(), key.display.get())
}
