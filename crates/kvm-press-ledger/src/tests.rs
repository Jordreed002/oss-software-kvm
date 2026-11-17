extern crate std;
use super::*;
use std::format;

const KEY: Control = Control::Keyboard(WinScan::Plain(0x1E));

#[test]
fn remote_press_and_release_forward_only_in_their_original_epoch() {
    let mut ledger = PressLedger::new();
    let owner = ledger.down(KEY, Owner::Remote(5));
    assert_eq!(decide(owner, Some(5)), Decision::Forward(5));
    assert_eq!(
        decide(ledger.owner(KEY).unwrap(), Some(6)),
        Decision::Suppress
    );
    assert_eq!(ledger.down(KEY, Owner::Remote(6)), Owner::Remote(5));
    assert_eq!(decide(ledger.up(KEY), Some(5)), Decision::Forward(5));
}

#[test]
fn no_active_epoch_preserves_local_and_dropped_policy() {
    assert_eq!(decide::<u64>(Owner::Local, None), Decision::PassLocal);
    assert_eq!(decide::<u64>(Owner::Dropped, None), Decision::Suppress);
}

#[test]
fn local_press_stays_local_across_activation() {
    let mut ledger = PressLedger::<u64>::new();
    assert_eq!(ledger.down(KEY, Owner::Local), Owner::Local);
    assert_eq!(decide(ledger.up(KEY), Some(5)), Decision::PassLocal);
}

#[test]
fn old_remote_press_is_suppressed_after_close_or_replacement() {
    for active in [None, Some(8)] {
        let mut ledger = PressLedger::new();
        assert_eq!(ledger.down(KEY, Owner::Remote(7)), Owner::Remote(7));
        assert_eq!(decide(ledger.up(KEY), active), Decision::Suppress);
        assert_eq!(ledger.owner(KEY), None);
    }
}

#[test]
fn exact_epoch_is_required_for_forwarding() {
    let owner = Owner::Remote((1, 7));
    assert_eq!(decide(owner, Some((1, 7))), Decision::Forward((1, 7)));
    assert_eq!(decide(owner, Some((2, 7))), Decision::Suppress);
    assert_eq!(decide(owner, Some((1, 8))), Decision::Suppress);
}

#[test]
fn unsupported_scan_retains_dropped_ownership_across_activation() {
    let key = Control::Keyboard(WinScan::E0(0x46));
    let mut ledger = PressLedger::<u64>::new();
    assert_eq!(ledger.down(key, Owner::Dropped), Owner::Dropped);
    assert_eq!(ledger.down(key, Owner::Remote(1)), Owner::Dropped);
    assert_eq!(decide(ledger.up(key), Some(1)), Decision::Suppress);
}

#[test]
fn repeated_downs_never_replace_the_original_destination() {
    for first in [Owner::Local, Owner::Dropped, Owner::Remote(1)] {
        for later in [Owner::Local, Owner::Dropped, Owner::Remote(2)] {
            let mut ledger = PressLedger::new();
            assert_eq!(ledger.down(KEY, first), first);
            assert_eq!(ledger.down(KEY, later), first);
            assert_eq!(ledger.owner(KEY), Some(first));
            assert_eq!(ledger.up(KEY), first);
            assert_eq!(ledger.up(KEY), Owner::Local);
        }
    }
}

#[test]
fn every_prefix_byte_and_button_has_independent_storage() {
    let mut ledger = PressLedger::new();
    let mut controls = std::vec::Vec::new();
    for byte in 0..=u8::MAX {
        for scan in [WinScan::Plain(byte), WinScan::E0(byte), WinScan::E1(byte)] {
            controls.push(Control::Keyboard(scan));
        }
    }
    for button in [
        Button::Primary,
        Button::Secondary,
        Button::Middle,
        Button::Back,
        Button::Forward,
    ] {
        controls.push(Control::Pointer(button));
    }
    assert_eq!(controls.len(), SLOTS);
    for (epoch, &control) in controls.iter().enumerate() {
        assert_eq!(ledger.owner(control), None);
        assert_eq!(
            ledger.down(control, Owner::Remote(epoch)),
            Owner::Remote(epoch)
        );
    }
    for (epoch, &control) in controls.iter().enumerate() {
        assert_eq!(ledger.up(control), Owner::Remote(epoch));
        assert_eq!(ledger.owner(control), None);
    }
}

#[test]
fn unmatched_releases_are_local() {
    assert_eq!(PressLedger::<u64>::new().up(KEY), Owner::Local);
}

#[test]
fn debug_needs_no_epoch_debug_and_exposes_no_identity() {
    struct Secret;
    assert_eq!(format!("{:?}", Owner::Remote(Secret)), "Owner([REDACTED])");
    assert_eq!(
        format!("{:?}", Decision::Forward(Secret)),
        "Decision([REDACTED])"
    );
    assert_eq!(format!("{KEY:?}"), "Control([REDACTED])");
    assert_eq!(format!("{:?}", Button::Back), "Button([REDACTED])");
    assert_eq!(
        format!("{:?}", PressLedger::<u64>::new()),
        "PressLedger([REDACTED])"
    );
}
