use super::{encode, Descriptor, Event, InjectionError, INJECTION_TAG};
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

/// Submits one event after a current-reservation check. Hold the reservation
/// through the effect and its outcome. Closure may race the check; the guard
/// fences drain, not atomicity with the OS. Caller owns faults and held cleanup.
/// No retry is performed. Success means one insertion, not application delivery.
/// # Errors
/// Rejects unsupported keys, stale reservations or an unexpected insertion count.
pub fn submit(reservation: &Reservation, event: Event) -> Result<(), InjectionError> {
    let input = record(encode(event)?);
    let size =
        i32::try_from(core::mem::size_of::<INPUT>()).map_err(|_| InjectionError::NativeRejected)?;
    if !reservation.is_current() {
        return Err(InjectionError::StaleReservation);
    }
    // SAFETY: The one-element slice lives through this synchronous call. Its
    // union variant matches type, all fields are initialized, cbSize is exact,
    // and the borrowed reservation remains alive throughout effect/result handling.
    let inserted = unsafe { SendInput(&[input], size) };
    if inserted == 1 {
        Ok(())
    } else {
        Err(InjectionError::NativeRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
