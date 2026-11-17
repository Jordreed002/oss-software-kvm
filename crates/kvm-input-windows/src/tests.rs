use super::*;

#[test]
fn special_keys_have_literal_scan_and_prefix_encodings() {
    for (usage, scan, extended) in [
        (0x46, 0x37, true),
        (0x55, 0x37, false),
        (0x53, 0x45, true),
        (0x54, 0x35, true),
        (0x38, 0x35, false),
        (0x58, 0x1C, true),
        (0x28, 0x1C, false),
        (0x5F, 0x47, false),
        (0x4A, 0x47, true),
        (0xE0, 0x1D, false),
        (0xE4, 0x1D, true),
        (0xE1, 0x2A, false),
        (0xE5, 0x36, false),
        (0xE2, 0x38, false),
        (0xE6, 0x38, true),
        (0xE3, 0x5B, true),
        (0xE7, 0x5C, true),
    ] {
        for transition in [Transition::Down, Transition::Up] {
            assert_eq!(
                encode(Event::Key {
                    key: HidKey::from_usage(usage).unwrap(),
                    transition
                })
                .unwrap(),
                Descriptor::Keyboard {
                    scan,
                    flags: 8
                        | u32::from(extended)
                        | if transition == Transition::Up { 2 } else { 0 }
                }
            );
        }
    }
    for transition in [Transition::Down, Transition::Up] {
        assert_eq!(
            encode(Event::Key {
                key: HidKey::from_usage(0x48).unwrap(),
                transition
            }),
            Err(InjectionError::UnsupportedKey)
        );
    }
}

#[test]
fn every_injectable_key_preserves_scan_prefix_and_direction() {
    for usage in 0..=u16::MAX {
        let Some(key) = HidKey::from_usage(usage) else {
            continue;
        };
        for transition in [Transition::Down, Transition::Up] {
            let event = Event::Key { key, transition };
            match windows_from_hid(key) {
                None => assert_eq!(encode(event), Err(InjectionError::UnsupportedKey)),
                Some(scan) => {
                    let descriptor = encode(event).unwrap();
                    let (expected_scan, extended) = match scan {
                        WinScan::Plain(byte) => (byte, false),
                        WinScan::E0(byte) => (byte, true),
                        WinScan::E1(_) => panic!("E1 must not be injectable"),
                    };
                    assert_eq!(
                        descriptor,
                        Descriptor::Keyboard {
                            scan: u16::from(expected_scan),
                            flags: 8
                                | u32::from(extended)
                                | if transition == Transition::Up { 2 } else { 0 }
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn all_five_buttons_encode_both_transitions() {
    for (button, down, up, data) in [
        (Button::Primary, 2, 4, 0),
        (Button::Secondary, 8, 16, 0),
        (Button::Middle, 32, 64, 0),
        (Button::Back, 128, 256, 1),
        (Button::Forward, 128, 256, 2),
    ] {
        for (transition, flags) in [(Transition::Down, down), (Transition::Up, up)] {
            assert_eq!(
                encode(Event::Button { button, transition }).unwrap(),
                Descriptor::Mouse {
                    dx: 0,
                    dy: 0,
                    data,
                    flags
                }
            );
        }
    }
}

#[test]
fn motion_and_wheel_preserve_signed_extremes() {
    for value in [i32::MIN, -120, 0, 120, i32::MAX] {
        assert_eq!(
            encode(Event::RelativeMotion {
                dx: value,
                dy: value
            })
            .unwrap(),
            Descriptor::Mouse {
                dx: value,
                dy: value,
                data: 0,
                flags: 1
            }
        );
        for (event, flags) in [
            (Event::VerticalWheel(value), 0x0800),
            (Event::HorizontalWheel(value), 0x1000),
        ] {
            assert_eq!(
                encode(event).unwrap(),
                Descriptor::Mouse {
                    dx: 0,
                    dy: 0,
                    data: u32::from_ne_bytes(value.to_ne_bytes()),
                    flags
                }
            );
        }
    }
}

#[test]
fn event_debug_redacts_payload() {
    assert_eq!(
        format!("{:?}", Event::HorizontalWheel(-120)),
        "Event([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", encode(Event::HorizontalWheel(-120)).unwrap()),
        "Descriptor([REDACTED])"
    );
}

// ADR 0012 R1: construction is Ok exactly for Plain/E0 mappings over every
// HidKey-constructible usage in 0..=u16::MAX, Err(UnsupportedKey) otherwise.
#[test]
fn release_construction_covers_exactly_the_injectable_keys() {
    let mut accepted = 0;
    let mut rejected = 0;
    for usage in 0..=u16::MAX {
        let Some(key) = HidKey::from_usage(usage) else {
            continue;
        };
        match windows_from_hid(key) {
            Some(WinScan::Plain(_) | WinScan::E0(_)) => {
                accepted += 1;
                let release = KeyRelease::new(key).unwrap_or_else(|_| panic!("usage {usage:#06x}"));
                assert_eq!(KeyRelease::new(key), Ok(release));
            }
            Some(WinScan::E1(_)) | None => {
                rejected += 1;
                assert_eq!(KeyRelease::new(key), Err(InjectionError::UnsupportedKey));
            }
        }
    }
    assert!(accepted > 0);
    // Pause (0x48) is a HidKey with an E1-only mapping, so it is rejected.
    assert!(rejected > 0);
}

// ADR 0012 R2: every accepted release descriptor is byte-identical to the
// accepted route Up encoding, with KEYUP/SCANCODE always set and
// EXTENDEDKEY exactly for E0.
#[test]
fn release_descriptor_is_byte_identical_to_route_up_encoding() {
    for usage in 0..=u16::MAX {
        let Some(key) = HidKey::from_usage(usage) else {
            continue;
        };
        let Ok(release) = KeyRelease::new(key) else {
            continue;
        };
        let route_up = encode(Event::Key {
            key,
            transition: Transition::Up,
        })
        .unwrap();
        assert_eq!(release_descriptor(release), Ok(route_up));
        let Descriptor::Keyboard { scan, flags } = route_up else {
            panic!("a key release must encode a keyboard descriptor");
        };
        let (mapped, extended) = match windows_from_hid(key).unwrap() {
            WinScan::Plain(byte) => (byte, false),
            WinScan::E0(byte) => (byte, true),
            WinScan::E1(_) => unreachable!("KeyRelease::new rejects E1"),
        };
        assert_eq!(scan, u16::from(mapped));
        assert_eq!(flags & 0x0008, 0x0008); // SCANCODE always set
        assert_eq!(flags & 0x0002, 0x0002); // KEYUP always set on releases
        assert_eq!(flags & 0x0001, u32::from(extended)); // EXTENDEDKEY for E0
        assert_eq!(flags & !0x000B, 0); // no other flag bits
    }
}

// ADR 0012 R3: the existing special-key table, release-only (Up flags).
#[test]
fn release_special_keys_have_exact_scan_and_up_flags() {
    for (usage, scan, extended) in [
        (0xE0, 0x1D, false), // left Ctrl
        (0xE4, 0x1D, true),  // right Ctrl
        (0xE1, 0x2A, false), // left Shift
        (0xE5, 0x36, false), // right Shift
        (0xE2, 0x38, false), // left Alt
        (0xE6, 0x38, true),  // right Alt
        (0xE3, 0x5B, true),  // left Meta
        (0xE7, 0x5C, true),  // right Meta
        (0x58, 0x1C, true),  // keypad Enter
        (0x28, 0x1C, false), // Enter
        (0x54, 0x35, true),  // keypad Divide
        (0x38, 0x35, false), // Slash
        (0x4A, 0x47, true),  // Home
        (0x5F, 0x47, false), // keypad 7
        (0x46, 0x37, true),  // PrintScreen
    ] {
        let release = KeyRelease::new(HidKey::from_usage(usage).unwrap()).unwrap();
        assert_eq!(
            release_descriptor(release).unwrap(),
            Descriptor::Keyboard {
                scan,
                flags: 8 | u32::from(extended) | 2
            }
        );
    }
}

// ADR 0012 R4 with the coordinator correction: Pause constructs a HidKey but
// is rejected by KeyRelease::new; sample unmapped usages cannot construct a
// HidKey in the first place, so they never reach the constructor.
#[test]
fn pause_is_unsupported_and_unmapped_usages_never_reach_the_constructor() {
    let pause = HidKey::from_usage(0x48).unwrap();
    assert_eq!(KeyRelease::new(pause), Err(InjectionError::UnsupportedKey));
    for usage in [
        0x00, 0x01, 0x02, 0x03, // reserved page-0x07 slots
        0x32, 0x66, 0x67, // gaps in the audited table
        0x74, 0x8C, 0xA0, 0xE8, 0xFF, // international/reserved/media-free slots
    ] {
        assert_eq!(HidKey::from_usage(usage), None, "usage {usage:#06x}");
    }
}

// ADR 0012 R6: release Debug output is redacted.
#[test]
fn key_release_debug_redacts_payload() {
    let release = KeyRelease::new(HidKey::from_usage(0x04).unwrap()).unwrap();
    assert_eq!(format!("{release:?}"), "KeyRelease([REDACTED])");
}
