use super::*;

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
