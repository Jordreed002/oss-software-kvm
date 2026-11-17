//! Physical press ownership across route changes. ADR 0009 defines adapter duties.
//! This ledger performs no native effect and confers no routing authority.
#![no_std]
#![forbid(unsafe_code)]

use core::fmt;
use kvm_keymap::WinScan;

const SLOTS: usize = 3 * 256 + 5;

/// One of the five supported physical pointer buttons.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Button {
    Primary,
    Secondary,
    Middle,
    Back,
    Forward,
}

/// Raw physical identity, including scan bytes without a supported HID mapping.
/// Injected events must be filtered before consulting the ledger.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Control {
    Keyboard(WinScan),
    Pointer(Button),
}

impl Control {
    const fn index(self) -> usize {
        match self {
            Self::Keyboard(WinScan::Plain(byte)) => byte as usize,
            Self::Keyboard(WinScan::E0(byte)) => 256 + byte as usize,
            Self::Keyboard(WinScan::E1(byte)) => 512 + byte as usize,
            Self::Pointer(button) => {
                768 + match button {
                    Button::Primary => 0,
                    Button::Secondary => 1,
                    Button::Middle => 2,
                    Button::Back => 3,
                    Button::Forward => 4,
                }
            }
        }
    }
}

/// Destination chosen for a first physical down. Epochs remain opaque.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Owner<E> {
    Local,
    Remote(E),
    Dropped,
}

/// Pure policy result. The caller still needs live admission and authorization.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Decision<E> {
    PassLocal,
    Forward(E),
    Suppress,
}

/// Evaluates retained ownership against the exact active epoch.
/// A retired remote press never acquires ownership in a later epoch.
#[must_use]
pub fn decide<E: Copy + Eq>(owner: Owner<E>, active: Option<E>) -> Decision<E> {
    match owner {
        Owner::Local => Decision::PassLocal,
        Owner::Remote(epoch) if active == Some(epoch) => Decision::Forward(epoch),
        Owner::Remote(_) | Owner::Dropped => Decision::Suppress,
    }
}

/// Single-owner fixed inline storage. No reset is exposed: retain this ledger
/// through route changes until physical releases and native cleanup finish.
/// Observations are aggregated by scan/button, not by hardware device.
/// A missed up leaves its previous owner in place: a stale Local can pass the
/// next press locally, and stale Remote can suppress it. Native policy must
/// reconcile observation loss before reactivation. This ledger is not that
/// reconciliation policy. With large epochs its inline storage is substantial;
/// construct it during preparation, never on the native callback stack.
pub struct PressLedger<E> {
    owners: [Option<Owner<E>>; SLOTS],
}

impl<E: Copy + Eq> Default for PressLedger<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Copy + Eq> PressLedger<E> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owners: [None; SLOTS],
        }
    }

    /// Inspect ownership before attempting admission of a repeated down.
    #[must_use]
    pub fn owner(&self, control: Control) -> Option<Owner<E>> {
        self.owners[control.index()]
    }

    /// Records the final disposition of a first down. Repeats retain the
    /// original owner even if the proposed owner differs. Callers must inspect
    /// `owner` before performing effects; this call is not queue admission.
    #[must_use]
    pub fn down(&mut self, control: Control, proposed: Owner<E>) -> Owner<E> {
        *self.owners[control.index()].get_or_insert(proposed)
    }

    /// Removes and returns the original owner. An unmatched up passes locally,
    /// including releases of keys already held when observation began.
    #[must_use]
    pub fn up(&mut self, control: Control) -> Owner<E> {
        self.owners[control.index()].take().unwrap_or(Owner::Local)
    }
}

impl fmt::Debug for Button {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Button([REDACTED])")
    }
}
impl fmt::Debug for Control {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Control([REDACTED])")
    }
}
impl<E> fmt::Debug for Owner<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Owner([REDACTED])")
    }
}
impl<E> fmt::Debug for Decision<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Decision([REDACTED])")
    }
}
impl<E> fmt::Debug for PressLedger<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PressLedger([REDACTED])")
    }
}

#[cfg(test)]
mod tests;
