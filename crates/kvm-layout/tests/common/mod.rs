//! Shared helpers for the kvm-layout integration tests.
#![allow(dead_code)]

use kvm_layout::{DisplayId, DisplayKey, HostId, Rect};

pub(crate) const HOST_A: u128 = 0xA11CE;
pub(crate) const HOST_B: u128 = 0xB0B;
pub(crate) const HOST_C: u128 = 0xC0C0C;

pub(crate) fn host(raw: u128) -> HostId {
    HostId::new(raw).expect("raw host id is nonzero")
}

pub(crate) fn display(raw: u64) -> DisplayId {
    DisplayId::new(raw).expect("raw display id is nonzero")
}

pub(crate) fn key(host_raw: u128, display_raw: u64) -> DisplayKey {
    DisplayKey::new(host(host_raw), display(display_raw))
}

pub(crate) fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect::new(x, y, width, height).expect("rect arguments are valid")
}
