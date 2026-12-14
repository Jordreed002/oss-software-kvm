//! Keyboard output for the receiving PC of an explicitly paired, user-enabled
//! session. Keys arrive as scan codes and are injected with `SendInput`.
//! Nothing here reads or hooks the local keyboard.

use std::{io, mem::size_of};

// Do not forward our own queued input during a rapid change of direction.
pub const REMOTE_TAG: usize = 0x53574233;

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP,
    KEYEVENTF_SCANCODE,
};

/// Injects keystrokes into the foreground application and tracks every key it
/// pressed, so they can all be released when a session ends.
#[derive(Debug, Default)]
pub struct Output {
    /// Bit `scan` of `held[usize::from(extended)]` is set while that key is down.
    held: [u128; 2],
}

impl Output {
    /// Injects one key event. A repeated make is forwarded, so held keys repeat
    /// in the target application. A break for a key this adapter did not press
    /// is ignored. A rejected scan or blocked input leaves the held keys as they
    /// were.
    pub fn key(&mut self, scan: u8, extended: bool, down: bool) -> io::Result<()> {
        if !(1..=127).contains(&scan) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("scan code {scan:#04x} is outside 1..=127"),
            ));
        }
        let held = &mut self.held;
        let slot = usize::from(extended);
        let bit = 1u128 << scan;
        if !down && held[slot] & bit == 0 {
            // Extended and ordinary keys can share a scan (e.g. right and left Ctrl).
            return Ok(());
        }
        send(scan, extended, down)?;
        if down {
            held[slot] |= bit;
        } else {
            held[slot] &= !bit;
        }
        Ok(())
    }

    /// Releases every held key. Keys Windows refuses to release stay tracked,
    /// so a later call retries them.
    pub fn release(&mut self) {
        for (slot, held) in self.held.iter_mut().enumerate() {
            for scan in (1..=127u8).rev() {
                let bit = 1u128 << scan;
                if *held & bit != 0 && send(scan, slot == 1, false).is_ok() {
                    *held &= !bit;
                }
            }
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.release();
    }
}

/// Injects one scan-code event. Fails when Windows blocks the input.
fn send(scan: u8, extended: bool, down: bool) -> io::Result<()> {
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: u16::from(scan),
                dwFlags: flags,
                time: 0,
                dwExtraInfo: REMOTE_TAG,
            },
        },
    };
    // SAFETY: `input` is an initialized `INPUT_KEYBOARD` record of `size_of::<INPUT>()` bytes.
    let sent = unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) };
    if sent == 1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows blocked the key event",
        ))
    }
}
