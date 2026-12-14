use std::{mem, ptr};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{LoadIconW, IDI_APPLICATION, WM_APP};

pub const CALLBACK: u32 = WM_APP + 50;

const ICON_ID: u32 = 1;
const APP_NAME: &str = "Switchboard";

fn base_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut data: NOTIFYICONDATAW = unsafe { mem::zeroed() };
    data.cbSize = mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = ICON_ID;
    data
}

fn encode_tip(text: &str) -> [u16; 128] {
    let mut tip = [0u16; 128];
    let limit = tip.len() - 1;
    let mut len = 0;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let units = ch.encode_utf16(&mut buf);
        if len + units.len() > limit {
            break;
        }
        tip[len..len + units.len()].copy_from_slice(units);
        len += units.len();
    }
    tip
}

pub fn install(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut data = base_data(hwnd);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) };
    data.szTip = encode_tip(APP_NAME);
    unsafe { Shell_NotifyIconW(NIM_ADD, &data) != 0 }
}

pub fn update(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let mut data = base_data(hwnd);
    data.uFlags = NIF_TIP;
    data.szTip = encode_tip(if text.is_empty() { APP_NAME } else { text });
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

pub fn remove(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let data = base_data(hwnd);
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &data);
    }
}
