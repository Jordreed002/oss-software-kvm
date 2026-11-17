use super::{
    encode, release_descriptor, Descriptor, Event, InjectionError, KeyRelease, INJECTION_TAG,
};
use kvm_session_gate::Reservation;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    MOUSEINPUT, MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
};

fn record(descriptor: Descriptor) -> INPUT {
    match descriptor {
        Descriptor::Keyboard { scan, flags } => INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scan,
                    dwFlags: KEYBD_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: INJECTION_TAG as usize,
                },
            },
        },
        Descriptor::Mouse {
            dx,
            dy,
            data,
            flags,
        } => INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data,
                    dwFlags: MOUSE_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: INJECTION_TAG as usize,
                },
            },
        },
    }
}

/// The single production effect (ADR 0012 §1) and the crate's only non-test
/// `unsafe` block. One fully initialized record, exact size, one synchronous
/// `SendInput` call. Tests never use this function.
fn send(input: &INPUT, size: i32) -> u32 {
    // SAFETY: The one-element slice is valid and fully initialized for the
    // duration of this synchronous call, its union variant matches `type`,
    // and `size` is the exact `cbSize` computed by `submit_record`. The
    // borrowed reservation remains alive throughout effect/result handling.
    unsafe { SendInput(core::slice::from_ref(input), size) }
}

/// The one shared submission body for the route and release-only paths
/// (ADR 0012 §1). Order is fixed: size, currency check, exactly one effect,
/// outcome mapping. The borrowed reservation outlives the whole call, so a
/// close racing the check cannot confirm drain before the effect ends.
/// `effect` is a private test seam; no test passes `send`.
fn submit_record(
    reservation: &Reservation,
    input: INPUT,
    effect: impl FnOnce(&INPUT, i32) -> u32,
) -> Result<(), InjectionError> {
    let size =
        i32::try_from(core::mem::size_of::<INPUT>()).map_err(|_| InjectionError::NativeRejected)?;
    if !reservation.is_current() {
        return Err(InjectionError::StaleReservation);
    }
    let inserted = effect(&input, size);
    if inserted == 1 {
        Ok(())
    } else {
        Err(InjectionError::NativeRejected)
    }
}

/// Submits one event after a current-reservation check. Hold the reservation
/// through the effect and its outcome. Closure may race the check; the guard
/// fences drain, not atomicity with the OS. Caller owns faults and held cleanup.
/// No retry is performed. Success means one insertion, not application delivery.
/// # Errors
/// Rejects unsupported keys, stale reservations or an unexpected insertion count.
pub fn submit(reservation: &Reservation, event: Event) -> Result<(), InjectionError> {
    submit_record(reservation, record(encode(event)?), send)
}

/// Submits exactly one key-up after a current-reservation check (ADR 0012).
/// The caller must pass a reservation from a dedicated cleanup gate opened
/// after the route gate drained. This function cannot verify that.
///
/// Coordination obligations this function does not check (ADR 0012 §2): the
/// reservation must come from the dedicated cleanup gate, not the route gate;
/// that gate must have been opened only after the route gate drained; the
/// route gate is never reopened after an incomplete cleanup; retries,
/// deadlines and held-set confirmation are owned by the ADR 0011 worker.
/// A cleanup reservation must never enter normal `submit`. Confirm a held-set
/// entry only after `Ok`. A wrongly reopened Closed route gate can mint a new
/// current reservation, and this library cannot reject it based on gate role.
/// Closure can still race the currency check; the reservation fences drain,
/// not atomicity with the OS. Exactly one attempt is made and success means
/// one insertion, not application delivery.
/// # Errors
/// Returns [`InjectionError::StaleReservation`] if `!cleanup.is_current()` at
/// the check, or [`InjectionError::NativeRejected`] for an insertion count
/// other than 1. [`InjectionError::UnsupportedKey`] is not returned for a
/// value made by [`KeyRelease::new`]; it exists only as a defensive
/// non-panicking path.
pub fn submit_release(cleanup: &Reservation, release: KeyRelease) -> Result<(), InjectionError> {
    submit_record(cleanup, record(release_descriptor(release)?), send)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvm_keymap::{windows_from_hid, HidKey, WinScan};
    use kvm_session_gate::Gate;
    use std::sync::Arc;
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    use windows::Win32::UI::WindowsAndMessaging::{XBUTTON1, XBUTTON2};

    #[test]
    fn native_mouse_records_match_windows_constants_and_fields() {
        use super::super::{Button, Transition};
        let mut cases = Vec::new();
        for (button, down, up, data) in [
            (Button::Primary, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0),
            (
                Button::Secondary,
                MOUSEEVENTF_RIGHTDOWN,
                MOUSEEVENTF_RIGHTUP,
                0,
            ),
            (
                Button::Middle,
                MOUSEEVENTF_MIDDLEDOWN,
                MOUSEEVENTF_MIDDLEUP,
                0,
            ),
            (
                Button::Back,
                MOUSEEVENTF_XDOWN,
                MOUSEEVENTF_XUP,
                u32::from(XBUTTON1),
            ),
            (
                Button::Forward,
                MOUSEEVENTF_XDOWN,
                MOUSEEVENTF_XUP,
                u32::from(XBUTTON2),
            ),
        ] {
            cases.push((
                Event::Button {
                    button,
                    transition: Transition::Down,
                },
                down,
                0,
                0,
                data,
            ));
            cases.push((
                Event::Button {
                    button,
                    transition: Transition::Up,
                },
                up,
                0,
                0,
                data,
            ));
        }
        cases.push((
            Event::RelativeMotion {
                dx: i32::MIN,
                dy: i32::MAX,
            },
            MOUSEEVENTF_MOVE,
            i32::MIN,
            i32::MAX,
            0,
        ));
        cases.push((Event::VerticalWheel(120), MOUSEEVENTF_WHEEL, 0, 0, 120));
        cases.push((
            Event::HorizontalWheel(i32::MIN),
            MOUSEEVENTF_HWHEEL,
            0,
            0,
            u32::from_ne_bytes(i32::MIN.to_ne_bytes()),
        ));
        for (event, flags, dx, dy, data) in cases {
            let input = record(encode(event).unwrap());
            assert_eq!(input.r#type, INPUT_MOUSE);
            // SAFETY: Every event in cases encodes the mouse variant.
            let mouse = unsafe { input.Anonymous.mi };
            assert_eq!(mouse.dwFlags, flags);
            assert_eq!((mouse.dx, mouse.dy, mouse.mouseData), (dx, dy, data));
            assert_eq!(mouse.dwExtraInfo, INJECTION_TAG as usize);
            assert_eq!(mouse.time, 0);
        }
    }

    #[test]
    fn native_plain_key_down_has_only_scan_flag() {
        let input = record(
            encode(Event::Key {
                key: kvm_keymap::HidKey::from_usage(4).unwrap(),
                transition: super::super::Transition::Down,
            })
            .unwrap(),
        );
        assert_eq!(input.r#type, INPUT_KEYBOARD);
        // SAFETY: record initializes ki for the keyboard event above.
        let key = unsafe { input.Anonymous.ki };
        assert_eq!(key.dwFlags, KEYEVENTF_SCANCODE);
        assert_eq!(key.wScan, 0x1E);
        assert_eq!(key.wVk.0, 0);
        assert_eq!(key.time, 0);
        assert_eq!(key.dwExtraInfo, INJECTION_TAG as usize);
    }
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
    };

    #[test]
    fn keyboard_record_has_exact_flags_and_feedback_tag_without_submission() {
        let descriptor = encode(Event::Key {
            key: kvm_keymap::HidKey::from_usage(0xE4).unwrap(),
            transition: super::super::Transition::Up,
        })
        .unwrap();
        let input = record(descriptor);
        assert_eq!(input.r#type, INPUT_KEYBOARD);
        // SAFETY: record initializes ki for Descriptor::Keyboard, checked above.
        let key = unsafe { input.Anonymous.ki };
        assert_eq!(
            key.dwFlags,
            KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY
        );
        assert_eq!(key.dwExtraInfo, INJECTION_TAG as usize);
        assert_eq!(key.wVk.0, 0);
    }

    #[test]
    fn mouse_record_has_feedback_tag_without_submission() {
        let input = record(encode(Event::VerticalWheel(-120)).unwrap());
        assert_eq!(input.r#type, INPUT_MOUSE);
        // SAFETY: record initializes mi for the encoded mouse event.
        let mouse = unsafe { input.Anonymous.mi };
        assert_eq!(mouse.dwExtraInfo, INJECTION_TAG as usize);
        assert_eq!(mouse.mouseData, u32::from_ne_bytes((-120i32).to_ne_bytes()));
    }

    // ADR 0012 R8: the release-only signature is fixed by coercion, not called.
    #[test]
    fn submit_release_has_the_fixed_signature() {
        let _: fn(&Reservation, KeyRelease) -> Result<(), InjectionError> = submit_release;
    }

    // ADR 0012 R9: every accepted release record, against windows-rs constants.
    #[test]
    fn release_records_match_windows_constants_for_every_accepted_key() {
        let mut accepted = 0;
        for usage in 0..=u16::MAX {
            let Some(key) = HidKey::from_usage(usage) else {
                continue;
            };
            let Ok(release) = KeyRelease::new(key) else {
                continue;
            };
            accepted += 1;
            let input = record(release_descriptor(release).unwrap());
            assert_eq!(input.r#type, INPUT_KEYBOARD);
            // SAFETY: release_descriptor always builds the keyboard variant.
            let kb = unsafe { input.Anonymous.ki };
            let (scan, extended) = match windows_from_hid(key).unwrap() {
                WinScan::Plain(byte) => (byte, false),
                WinScan::E0(byte) => (byte, true),
                WinScan::E1(_) => unreachable!("KeyRelease::new rejects E1"),
            };
            assert_eq!(kb.wScan, u16::from(scan));
            let expected = if extended {
                KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY
            } else {
                KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP
            };
            assert_eq!(kb.dwFlags, expected);
            assert_eq!(kb.wVk.0, 0);
            assert_eq!(kb.time, 0);
            assert_eq!(kb.dwExtraInfo, INJECTION_TAG as usize);
        }
        assert!(accepted > 0);
    }

    // ADR 0012 R10: a stale reservation is rejected before the effect runs.
    #[test]
    fn submit_record_rejects_a_stale_reservation_without_running_the_effect() {
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let reservation = gate.reserve(epoch).unwrap();
        gate.close(epoch).unwrap();
        let release = KeyRelease::new(HidKey::from_usage(0xE4).unwrap()).unwrap();
        let input = record(release_descriptor(release).unwrap());
        let mut runs = 0;
        let outcome = submit_record(&reservation, input, |_, _| {
            runs += 1;
            1
        });
        assert_eq!(outcome, Err(InjectionError::StaleReservation));
        assert_eq!(runs, 0);
    }

    // ADR 0012 R11: one effect call per submission, exact record and size,
    // and 1/0/2 insertion counts map to Ok/NativeRejected/NativeRejected.
    #[test]
    fn submit_record_runs_the_effect_once_and_maps_the_insertion_count() {
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let reservation = gate.reserve(epoch).unwrap();
        let release = KeyRelease::new(HidKey::from_usage(0x04).unwrap()).unwrap();
        let input = record(release_descriptor(release).unwrap());
        let expected_size = i32::try_from(core::mem::size_of::<INPUT>()).unwrap();
        for inserted in [1u32, 0, 2] {
            let expected = if inserted == 1 {
                Ok(())
            } else {
                Err(InjectionError::NativeRejected)
            };
            let mut runs = 0;
            let outcome = submit_record(&reservation, input, |seen, size| {
                runs += 1;
                assert_eq!(size, expected_size);
                assert_eq!(seen.r#type, input.r#type);
                // SAFETY: both records hold the keyboard variant built by record.
                let (seen_kb, input_kb) = unsafe { (seen.Anonymous.ki, input.Anonymous.ki) };
                assert_eq!(seen_kb, input_kb);
                inserted
            });
            assert_eq!(outcome, expected);
            assert_eq!(runs, 1);
        }
    }

    // ADR 0012 R12: a close racing the check cannot confirm drain while the
    // reservation is alive, through the effect and the returned outcome.
    #[test]
    fn reservation_fences_drain_through_the_effect_and_outcome() {
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let reservation = gate.reserve(epoch).unwrap();
        let release = KeyRelease::new(HidKey::from_usage(0x04).unwrap()).unwrap();
        let input = record(release_descriptor(release).unwrap());
        let closing_gate = Arc::clone(&gate);
        let mut closed_inside_effect = false;
        let outcome = submit_record(&reservation, input, |_, _| {
            closing_gate.close(epoch).unwrap();
            closed_inside_effect = true;
            assert!(!closing_gate.is_drained(epoch));
            1
        });
        assert_eq!(outcome, Ok(()));
        assert!(closed_inside_effect);
        assert!(!gate.is_drained(epoch));
        drop(reservation);
        assert!(gate.is_drained(epoch));
    }

    // ADR 0012 R13: the normal route path is unchanged through submit_record,
    // checked with existing Event cases and a fake effect, never public submit.
    #[test]
    fn normal_route_outcomes_and_order_are_unchanged_through_submit_record() {
        let events = [
            Event::Key {
                key: HidKey::from_usage(0x04).unwrap(),
                transition: super::super::Transition::Down,
            },
            Event::Key {
                key: HidKey::from_usage(0xE4).unwrap(),
                transition: super::super::Transition::Up,
            },
            Event::Button {
                button: super::super::Button::Primary,
                transition: super::super::Transition::Down,
            },
            Event::Button {
                button: super::super::Button::Forward,
                transition: super::super::Transition::Up,
            },
            Event::RelativeMotion {
                dx: i32::MIN,
                dy: i32::MAX,
            },
            Event::VerticalWheel(-120),
            Event::HorizontalWheel(i32::MAX),
        ];

        // Stale: rejected before the effect, for every route event shape.
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let reservation = gate.reserve(epoch).unwrap();
        gate.close(epoch).unwrap();
        for event in events {
            let input = record(encode(event).unwrap());
            let mut runs = 0;
            let outcome = submit_record(&reservation, input, |_, _| {
                runs += 1;
                1
            });
            assert_eq!(outcome, Err(InjectionError::StaleReservation));
            assert_eq!(runs, 0);
        }
        drop(reservation);
        assert!(gate.is_drained(epoch));

        // Current: one effect call per submission receiving the exact record
        // and size, with 1/0/2 mapped to Ok/NativeRejected/NativeRejected.
        let gate = Gate::new().unwrap();
        let epoch = gate.open().unwrap();
        let reservation = gate.reserve(epoch).unwrap();
        let expected_size = i32::try_from(core::mem::size_of::<INPUT>()).unwrap();
        for event in events {
            let input = record(encode(event).unwrap());
            for inserted in [1u32, 0, 2] {
                let expected = if inserted == 1 {
                    Ok(())
                } else {
                    Err(InjectionError::NativeRejected)
                };
                let mut runs = 0;
                let outcome = submit_record(&reservation, input, |seen, size| {
                    runs += 1;
                    assert_eq!(size, expected_size);
                    assert_eq!(seen.r#type, input.r#type);
                    // SAFETY: record initialized the union variant for this event.
                    if seen.r#type == INPUT_KEYBOARD {
                        let (seen_kb, input_kb) =
                            unsafe { (seen.Anonymous.ki, input.Anonymous.ki) };
                        assert_eq!(seen_kb, input_kb);
                    } else {
                        let (seen_mi, input_mi) =
                            unsafe { (seen.Anonymous.mi, input.Anonymous.mi) };
                        assert_eq!(seen_mi, input_mi);
                    }
                    inserted
                });
                assert_eq!(outcome, expected);
                assert_eq!(runs, 1);
            }
        }
        gate.close(epoch).unwrap();
        drop(reservation);
        assert!(gate.is_drained(epoch));
    }
}
