use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr;

use windows::core::PWSTR;
use windows::Win32::Devices::Display::{
    GetDisplayConfigBufferSizes, QueryDisplayConfig, DISPLAYCONFIG_MODE_INFO,
    DISPLAYCONFIG_PATH_INFO, QDC_ONLY_ACTIVE_PATHS,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, WIN32_ERROR,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TokenUIAccess, TOKEN_QUERY};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSClientProtocolType, WTSConnectState, WTSFreeMemory,
    WTSQuerySessionInformationW,
};
use windows::Win32::System::StationsAndDesktops::{
    GetThreadDesktop, GetUserObjectInformationW, HDESK, UOI_IO,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenProcessToken,
};

use crate::lifecycle::{DisplayCounts, DisplayResult, Scalar, SessionProperty, TokenProperty};
use crate::Reason;

use super::{error_reason, status_reason};

fn display_result(status: WIN32_ERROR, paths: u32, modes: u32) -> DisplayResult {
    match status {
        ERROR_SUCCESS => DisplayResult::Counts(DisplayCounts { paths, modes }),
        ERROR_INSUFFICIENT_BUFFER => DisplayResult::Resize,
        status => DisplayResult::Failed(status_reason(status, Reason::QueryFailed)),
    }
}

pub(super) fn display_sizes() -> DisplayResult {
    let mut paths = 0;
    let mut modes = 0;
    // SAFETY: both count pointers address writable, distinct DWORDs for this call.
    let result = unsafe {
        GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &raw mut paths, &raw mut modes)
    };
    display_result(result, paths, modes)
}

pub(super) fn display_query(capacity: DisplayCounts) -> DisplayResult {
    let mut paths = capacity.paths;
    let mut modes = capacity.modes;
    // The API requires non-null buffers even for a zero count.
    let mut path_buffer = vec![DISPLAYCONFIG_PATH_INFO::default(); (paths as usize).max(1)];
    let mut mode_buffer = vec![DISPLAYCONFIG_MODE_INFO::default(); (modes as usize).max(1)];
    // SAFETY: writable counts match the storage reserved for these arrays.
    // Buffers and counts are distinct and live through the synchronous call.
    // QDC_ONLY_ACTIVE_PATHS requires a null topology pointer.
    let result = unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &raw mut paths,
            path_buffer.as_mut_ptr(),
            &raw mut modes,
            mode_buffer.as_mut_ptr(),
            None,
        )
    };
    display_result(result, paths, modes)
}

pub(super) fn open_token() -> Result<OwnedHandle, Reason> {
    let mut token = HANDLE::default();
    // SAFETY: the process handle is a borrowed pseudo-handle. The token
    // out-pointer is valid, and TOKEN_QUERY requests only read access.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) }
        .map_err(|error| error_reason(&error, Reason::QueryFailed))?;
    // SAFETY: a successful OpenProcessToken transfers one CloseHandle-owned token.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}

pub(super) fn token_scalar(token: &OwnedHandle, property: TokenProperty) -> Result<Scalar, Reason> {
    let class = match property {
        TokenProperty::Elevated => TokenElevation,
        TokenProperty::UiAccess => TokenUIAccess,
    };
    let mut value = 0_u32;
    let mut bytes = 0;
    // SAFETY: both classes return one DWORD (the sole TOKEN_ELEVATION member
    // or the UIAccess DWORD). The handle and distinct writable outputs live
    // through the synchronous call. Policy accepts the value only at that size.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            class,
            Some((&raw mut value).cast()),
            4,
            &raw mut bytes,
        )
    }
    .map_err(|error| error_reason(&error, Reason::QueryFailed))?;
    Ok(Scalar { value, bytes })
}

pub(super) fn close_token(token: OwnedHandle) -> Result<(), Reason> {
    // SAFETY: ownership transfers out of OwnedHandle for exactly one CloseHandle.
    // No read retains the handle across this call.
    unsafe { CloseHandle(HANDLE(token.into_raw_handle())) }.map_err(|_| Reason::RemovalFailed)
}

pub(super) fn bind_session() -> Result<u32, Reason> {
    let mut session = 0;
    // SAFETY: the PID is current, and the output DWORD is writable for the call.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session) }
        .map_err(|error| error_reason(&error, Reason::QueryFailed))?;
    Ok(session)
}

struct WtsBuffer(PWSTR);

impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this buffer came only from WTSQuerySessionInformationW.
            // The wrapper owns it and releases it at most once, with WTSFreeMemory.
            unsafe { WTSFreeMemory(self.0 .0.cast::<c_void>()) };
        }
    }
}

pub(super) fn session_scalar(session: u32, property: SessionProperty) -> Result<Scalar, Reason> {
    let (class, expected) = match property {
        SessionProperty::ConnectState => (WTSConnectState, 4),
        SessionProperty::Protocol => (WTSClientProtocolType, 2),
    };
    let mut pointer = PWSTR(ptr::null_mut());
    let mut bytes = 0;
    // SAFETY: None identifies the local server. Both out-pointers are live and
    // writable. Failed output is unspecified and receives no owning destructor.
    unsafe { WTSQuerySessionInformationW(None, session, class, &raw mut pointer, &raw mut bytes) }
        .map_err(|error| error_reason(&error, Reason::QueryFailed))?;
    // Only success establishes API allocation ownership. Keep the guard before
    // shape validation so malformed successful results are also released.
    let buffer = WtsBuffer(pointer);
    if buffer.0.is_null() || bytes != expected {
        return Err(Reason::Malformed);
    }
    // SAFETY: the successful class-specific query returned a live API buffer
    // of the exact scalar length above. No alignment is assumed and no borrow
    // (or identifying memory) survives the wrapper.
    let value = unsafe {
        match property {
            SessionProperty::ConnectState => buffer.0 .0.cast::<u32>().read_unaligned(),
            SessionProperty::Protocol => u32::from(buffer.0 .0.read_unaligned()),
        }
    };
    Ok(Scalar { value, bytes })
}

// This associates no ownership or destructor with the thread's desktop.
pub(super) struct BorrowedDesktop(HDESK);

pub(super) fn borrow_desktop() -> Result<BorrowedDesktop, Reason> {
    // SAFETY: query only the current thread's desktop. Win32 owns this handle
    // and requires it to remain open. It stays on H for the lifetime of H.
    unsafe { GetThreadDesktop(GetCurrentThreadId()) }
        .map(BorrowedDesktop)
        .map_err(|error| error_reason(&error, Reason::QueryFailed))
}

pub(super) fn desktop_input(desktop: &BorrowedDesktop) -> Result<Scalar, Reason> {
    let mut value = 0_u32;
    let mut bytes = 0;
    // SAFETY: the borrowed desktop is H's current thread desktop. UOI_IO
    // writes a BOOL, with storage and the returned length live for the call.
    unsafe {
        GetUserObjectInformationW(
            HANDLE(desktop.0 .0),
            UOI_IO,
            Some((&raw mut value).cast()),
            4,
            Some(&raw mut bytes),
        )
    }
    .map_err(|error| error_reason(&error, Reason::QueryFailed))?;
    Ok(Scalar { value, bytes })
}
