use crate::{
    discovery::Discovery,
    layout::{self, Placement},
    pointer::Pointer,
    style::{self, px, Tone},
};
use crate::{
    frame::{Frame, Inputs},
    output::Output,
    session::{Event, Session},
    tray,
};
const REFRESH: usize = 9;
const DISPLAYS: usize = 10;
const FORGET: usize = 8;
use std::{
    cell::{Cell, RefCell},
    io,
    mem::zeroed,
    net::{IpAddr, Ipv4Addr},
    ptr::{null, null_mut},
    sync::mpsc::TryRecvError,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    System::Threading::{
        CreateWaitableTimerExW, SetWaitableTimer, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, INFINITE,
        TIMER_ALL_ACCESS,
    },
    UI::{Controls::DRAWITEMSTRUCT, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

const NETWORK_INPUT: u32 = WM_APP + 27;
const ACTION: u32 = WM_APP + 1;
const RECEIVE: usize = 1;
const CONNECT: usize = 2;
const SWITCH: usize = 3;
const END: usize = 4;
const LOST_FOCUS: usize = 5;
const QUIT: usize = 6;
const MINIMIZE: usize = 7;
const MODE: usize = 11;

/// What the sharing side sends; wired up by the session logic separately.
const MODES: [&str; 3] = ["Keyboard + mouse", "Keyboard only", "Mouse only"];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

unsafe fn text(hwnd: HWND) -> String {
    let mut buf = [0u16; 64];
    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    String::from_utf16_lossy(&buf[..n as usize])
        .trim()
        .to_owned()
}

// ------------------------------------------------------------------ Layout
//
// All geometry is in 96-DPI logical pixels and scaled with `px` at use.

const CLIENT_W: i32 = 776;
const CLIENT_H: i32 = 568;
const MARGIN: i32 = 20;

const CONNECT_CARD: (i32, i32, i32, i32) = (MARGIN, 16, CLIENT_W - 2 * MARGIN, 88);
const MAP_CARD: (i32, i32, i32, i32) = (MARGIN, 116, CLIENT_W - 2 * MARGIN, 324);
const STATUS_BAR: (i32, i32, i32, i32) = (MARGIN, 452, CLIENT_W - 2 * MARGIN, 40);
const PEER_FIELD: (i32, i32, i32, i32) = (408, 52, 220, 34);
const FIELD_Y: i32 = 52;
const FIELD_H: i32 = 34;
const ACTION_Y: i32 = 508;
const ACTION_H: i32 = 38;

fn scaled((x, y, w, h): (i32, i32, i32, i32)) -> RECT {
    style::rect(px(x), px(y), px(w), px(h))
}

// ------------------------------------------------------------------ Chrome
//
// Presentation state shared between `App` and the window procedures. It is
// only touched on the UI thread and never borrowed across a SendMessage.

struct Fonts {
    caption: HFONT,
    body: HFONT,
    button: HFONT,
    status: HFONT,
    heading: HFONT,
}

struct Chrome {
    fonts: Fonts,
    tone: Tone,
    label: HWND,
    peer: HWND,
    captions: Vec<HWND>,
    surface: HBRUSH,
    disabled: HBRUSH,
}

thread_local! {
    static CHROME: RefCell<Option<Chrome>> = const { RefCell::new(None) };
    static SUBCLASSES: RefCell<Vec<Subclass>> = const { RefCell::new(Vec::new()) };
    static HOVER: Cell<HWND> = const { Cell::new(null_mut()) };
}

fn with_chrome<R>(f: impl FnOnce(&Chrome) -> R) -> Option<R> {
    CHROME.with(|c| c.try_borrow().ok()?.as_ref().map(f))
}

#[derive(Clone, Copy)]
struct Subclass {
    hwnd: HWND,
    original: WNDPROC,
    /// Combo boxes only: the surface they sit on and the inline prefix.
    background: u32,
    prefix: &'static str,
}

fn subclass_of(hwnd: HWND) -> Option<Subclass> {
    SUBCLASSES.with(|s| s.borrow().iter().find(|x| x.hwnd == hwnd).copied())
}

unsafe fn subclass(hwnd: HWND, procedure: WNDPROC, background: u32, prefix: &'static str) {
    let previous = SetWindowLongPtrW(
        hwnd,
        GWLP_WNDPROC,
        procedure.map_or(0, |p| p as usize as isize),
    );
    if previous != 0 {
        SUBCLASSES.with(|s| {
            s.borrow_mut().push(Subclass {
                hwnd,
                original: std::mem::transmute::<isize, WNDPROC>(previous),
                background,
                prefix,
            })
        });
    }
}

unsafe fn call_original(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match subclass_of(hwnd) {
        Some(s) => CallWindowProcW(s.original, hwnd, msg, w, l),
        None => DefWindowProcW(hwnd, msg, w, l),
    }
}

/// Hover tracking for subclassed controls: true while the cursor is over it.
unsafe fn hovered(hwnd: HWND) -> bool {
    if HOVER.get() != hwnd {
        return false;
    }
    let mut pt: POINT = zeroed();
    let mut rc: RECT = zeroed();
    GetCursorPos(&mut pt);
    GetWindowRect(hwnd, &mut rc);
    pt.x >= rc.left && pt.x < rc.right && pt.y >= rc.top && pt.y < rc.bottom
}

unsafe fn track_hover(hwnd: HWND, msg: u32) {
    match msg {
        WM_MOUSEMOVE if HOVER.get() != hwnd => {
            let old = HOVER.replace(hwnd);
            if !old.is_null() {
                InvalidateRect(old, null(), 0);
            }
            InvalidateRect(hwnd, null(), 0);
            let mut tme = TRACKMOUSEEVENT {
                cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            TrackMouseEvent(&mut tme);
        }
        style::WM_MOUSELEAVE if HOVER.get() == hwnd => {
            HOVER.set(null_mut());
            InvalidateRect(hwnd, null(), 0);
        }
        _ => (),
    }
}

unsafe extern "system" fn button_procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    track_hover(hwnd, msg);
    if msg == WM_ERASEBKGND {
        return 1;
    }
    call_original(hwnd, msg, w, l)
}

unsafe extern "system" fn combo_procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    track_hover(hwnd, msg);
    match msg {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            paint_combo(hwnd);
            return 0;
        }
        WM_CTLCOLORLISTBOX => return SendMessageW(GetParent(hwnd), msg, w, l),
        _ => (),
    }
    let result = call_original(hwnd, msg, w, l);
    // The stock control redraws its face directly on these; repaint ours over it.
    if matches!(
        msg,
        WM_SETFOCUS
            | WM_KILLFOCUS
            | WM_ENABLE
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_LBUTTONDBLCLK
            | WM_KEYDOWN
            | WM_KEYUP
            | WM_CHAR
            | WM_SYSKEYDOWN
            | WM_MOUSEWHEEL
            | WM_CAPTURECHANGED
            | WM_COMMAND
            | WM_SETTEXT
            | WM_SETFONT
            | CB_SETCURSEL
            | CB_SHOWDROPDOWN
            | CB_SELECTSTRING
            | CB_RESETCONTENT
    ) {
        InvalidateRect(hwnd, null(), 0);
    }
    result
}

unsafe fn paint_combo(hwnd: HWND) {
    let Some(sub) = subclass_of(hwnd) else { return };
    let index = CallWindowProcW(sub.original, hwnd, CB_GETCURSEL, 0, 0);
    let value = if index >= 0 {
        let len = CallWindowProcW(sub.original, hwnd, CB_GETLBTEXTLEN, index as usize, 0);
        if len > 0 {
            let mut buf = vec![0u16; len as usize + 1];
            CallWindowProcW(
                sub.original,
                hwnd,
                CB_GETLBTEXT,
                index as usize,
                buf.as_mut_ptr() as isize,
            );
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let dropped = CallWindowProcW(sub.original, hwnd, CB_GETDROPPEDSTATE, 0, 0) != 0;
    let enabled = IsWindowEnabled(hwnd) != 0;
    let focused = GetFocus() == hwnd;
    let hover = hovered(hwnd);

    let mut ps: PAINTSTRUCT = zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut rc: RECT = zeroed();
    GetClientRect(hwnd, &mut rc);
    with_chrome(|c| {
        style::buffered(hdc, rc.right, rc.bottom, |dc| {
            style::fill(dc, rc, sub.background);
            draw_field(dc, rc, enabled, focused || dropped, hover);
            let mut x = px(12);
            let right = rc.right - px(30);
            if !sub.prefix.is_empty() {
                let pw = style::text_width(dc, sub.prefix, c.fonts.caption);
                style::text(
                    dc,
                    sub.prefix,
                    RECT {
                        left: x,
                        right: x + pw + 1,
                        ..rc
                    },
                    if enabled {
                        style::MUTED()
                    } else {
                        style::DISABLED_INK()
                    },
                    c.fonts.caption,
                    DT_LEFT | DT_VCENTER,
                );
                x += pw + px(8);
            }
            style::text(
                dc,
                &value,
                RECT {
                    left: x,
                    right,
                    ..rc
                },
                if enabled {
                    style::INK()
                } else {
                    style::DISABLED_INK()
                },
                c.fonts.body,
                DT_LEFT | DT_VCENTER,
            );
            style::chevron(
                dc,
                rc.right - px(17),
                rc.bottom / 2,
                if enabled {
                    style::INK_2()
                } else {
                    style::DISABLED_INK()
                },
            );
        });
    });
    EndPaint(hwnd, &ps);
}

/// The shared input-field frame used by the edit box and the combo boxes.
unsafe fn draw_field(dc: HDC, r: RECT, enabled: bool, focused: bool, hover: bool) {
    let radius = px(4);
    if !enabled {
        style::round_rect(
            dc,
            r,
            radius,
            Some(style::DISABLED_FILL()),
            Some((style::HAIRLINE(), 1.0)),
        );
    } else if focused {
        style::round_rect(
            dc,
            r,
            radius,
            Some(style::SURFACE()),
            Some((style::ACCENT(), style::pxf(1.5))),
        );
    } else {
        let edge = if hover {
            style::BORDER_STRONG()
        } else {
            style::BORDER()
        };
        style::round_rect(dc, r, radius, Some(style::SURFACE()), Some((edge, 1.0)));
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Primary,
    Secondary,
    Danger,
}

fn button_kind(id: usize) -> Kind {
    match id {
        CONNECT | SWITCH => Kind::Primary,
        FORGET => Kind::Danger,
        _ => Kind::Secondary,
    }
}

fn button_background(id: usize) -> u32 {
    match id {
        RECEIVE | CONNECT | DISPLAYS => style::SURFACE(),
        _ => style::CANVAS(),
    }
}

const ODS_SELECTED: u32 = 0x1;
const ODS_DISABLED: u32 = 0x4;
const ODS_FOCUS: u32 = 0x10;
const ODS_NOFOCUSRECT: u32 = 0x200;

unsafe fn draw_button(d: &DRAWITEMSTRUCT) {
    let id = d.CtlID as usize;
    let kind = button_kind(id);
    let disabled = d.itemState & ODS_DISABLED != 0;
    let pressed = d.itemState & ODS_SELECTED != 0;
    let focus = d.itemState & ODS_FOCUS != 0 && d.itemState & ODS_NOFOCUSRECT == 0;
    let hover = !disabled && hovered(d.hwndItem);
    let caption = text(d.hwndItem);
    let label = caption.split_whitespace().collect::<Vec<_>>().join(" ");
    let r = d.rcItem;
    let (w, h) = (r.right - r.left, r.bottom - r.top);
    with_chrome(|c| {
        style::buffered(d.hDC, w, h, |dc| {
            let full = style::rect(0, 0, w, h);
            style::fill(dc, full, button_background(id));
            let radius = px(4);
            let (fill, edge, ink) = if disabled {
                (style::DISABLED_FILL(), None, style::DISABLED_INK())
            } else {
                match kind {
                    Kind::Primary => (
                        if pressed {
                            style::ACCENT_PRESS()
                        } else if hover {
                            style::ACCENT_HOVER()
                        } else {
                            style::ACCENT()
                        },
                        None,
                        style::SURFACE(),
                    ),
                    Kind::Secondary => (
                        if pressed {
                            style::PRESSED()
                        } else if hover {
                            style::SUNKEN()
                        } else {
                            style::SURFACE()
                        },
                        Some(if hover || pressed {
                            style::BORDER_STRONG()
                        } else {
                            style::BORDER()
                        }),
                        style::INK(),
                    ),
                    Kind::Danger => (
                        if pressed {
                            style::DANGER_PRESS()
                        } else if hover {
                            style::DANGER_TINT()
                        } else {
                            button_background(id)
                        },
                        Some(if hover || pressed {
                            style::DANGER_EDGE()
                        } else {
                            style::BORDER()
                        }),
                        style::DANGER(),
                    ),
                }
            };
            style::round_rect(dc, full, radius, Some(fill), edge.map(|e| (e, 1.0)));
            if focus {
                let ring = if kind == Kind::Primary && !disabled {
                    style::SURFACE()
                } else {
                    style::ACCENT()
                };
                style::round_rect(
                    dc,
                    style::inset(full, px(2)),
                    radius - px(2),
                    None,
                    Some((ring, style::pxf(1.5))),
                );
            }

            style::text(
                dc,
                &label,
                full,
                ink,
                c.fonts.button,
                DT_CENTER | DT_VCENTER,
            );
        });
    });
}

/// The window background: cards, field frame and status strip.
unsafe fn paint_window(hwnd: HWND, hdc: HDC, c: &Chrome) {
    let mut rc: RECT = zeroed();
    GetClientRect(hwnd, &mut rc);
    style::fill(hdc, rc, style::CANVAS());

    // Connection card with its two halves.
    let card = scaled(CONNECT_CARD);
    style::round_rect(
        hdc,
        card,
        px(8),
        Some(style::SURFACE()),
        Some((style::HAIRLINE(), 1.0)),
    );
    let mid = px(388);
    style::fill(
        hdc,
        RECT {
            left: mid,
            top: card.top + px(16),
            right: mid + 1,
            bottom: card.bottom - px(16),
        },
        style::HAIRLINE(),
    );
    let peer_enabled = IsWindowEnabled(c.peer) != 0;
    draw_field(
        hdc,
        scaled(PEER_FIELD),
        peer_enabled,
        GetFocus() == c.peer,
        false,
    );

    // Display arrangement card.
    let map = scaled(MAP_CARD);
    style::round_rect(
        hdc,
        map,
        px(8),
        Some(style::SURFACE()),
        Some((style::HAIRLINE(), 1.0)),
    );
    style::text(
        hdc,
        "Display arrangement",
        RECT {
            left: map.left + px(16),
            top: map.top + px(12),
            right: map.left + px(360),
            bottom: map.top + px(38),
        },
        style::INK(),
        c.fonts.heading,
        DT_LEFT | DT_VCENTER,
    );

    // Status strip.
    let bar = scaled(STATUS_BAR);
    style::round_rect(
        hdc,
        bar,
        px(8),
        Some(style::SURFACE()),
        Some((style::HAIRLINE(), 1.0)),
    );
    style::dot(
        hdc,
        bar.left + px(18),
        (bar.top + bar.bottom) / 2,
        px(8),
        c.tone.colors().dot,
    );
}

// Post actions to the outer loop so synchronous Win32 callbacks never reborrow App.
unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND if w & 0xffff == MODE && w >> 16 == CBN_SELCHANGE as usize => {
            PostMessageW(hwnd, ACTION, MODE, 0);
        }
        WM_COMMAND if l != 0 && w >> 16 == 0 && w != 0 => {
            PostMessageW(hwnd, ACTION, w, 0);
        }
        WM_COMMAND if l != 0 && matches!((w >> 16) as u32, EN_SETFOCUS | EN_KILLFOCUS) => {
            let field = style::inset(scaled(PEER_FIELD), -px(2));
            InvalidateRect(hwnd, &field, 0);
        }
        WM_DISPLAYCHANGE => {
            PostMessageW(hwnd, ACTION, REFRESH, 0);
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            retheme(hwnd);
            return DefWindowProcW(hwnd, msg, w, l);
        }
        WM_CLOSE => {
            PostMessageW(hwnd, ACTION, QUIT, 0);
        }
        WM_SIZE if w == SIZE_MINIMIZED as usize => {
            PostMessageW(hwnd, ACTION, MINIMIZE, 0);
        }
        WM_ACTIVATE if w & 0xffff == 0 => {
            PostMessageW(hwnd, ACTION, LOST_FOCUS, 0);
        }
        tray::CALLBACK if matches!(l as u32, WM_LBUTTONUP | WM_RBUTTONUP) => {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let painted = with_chrome(|c| {
                style::buffered(hdc, rc.right, rc.bottom, |dc| paint_window(hwnd, dc, c));
            });
            if painted.is_none() {
                style::fill(hdc, rc, style::CANVAS());
            }
            EndPaint(hwnd, &ps);
        }
        WM_LBUTTONDOWN => {
            // Clicking the field frame around the address box focuses it.
            let (x, y) = (
                (l & 0xffff) as i16 as i32,
                ((l >> 16) & 0xffff) as i16 as i32,
            );
            let field = scaled(PEER_FIELD);
            if x >= field.left && x < field.right && y >= field.top && y < field.bottom {
                if let Some(peer) = with_chrome(|c| c.peer) {
                    if IsWindowEnabled(peer) != 0 {
                        SetFocus(peer);
                    }
                }
            }
        }
        WM_DRAWITEM if l != 0 => {
            draw_button(&*(l as *const DRAWITEMSTRUCT));
            return 1;
        }
        WM_CTLCOLORBTN => {
            let id = GetDlgCtrlID(l as HWND) as usize;
            let brush = with_chrome(|c| {
                if button_background(id) == style::SURFACE() {
                    c.surface
                } else {
                    GetStockObject(NULL_BRUSH) as HBRUSH
                }
            });
            return brush.map_or_else(|| DefWindowProcW(hwnd, msg, w, l), |b| b as LRESULT);
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let dc = w as HDC;
            let child = l as HWND;
            let brush = with_chrome(|c| {
                if child == c.label {
                    let ink = match c.tone {
                        Tone::Danger | Tone::Attention => c.tone.colors().ink,
                        _ => style::INK(),
                    };
                    SetTextColor(dc, ink);
                    SetBkColor(dc, style::SURFACE());
                    c.surface
                } else if child == c.peer && IsWindowEnabled(child) == 0 {
                    SetTextColor(dc, style::DISABLED_INK());
                    SetBkColor(dc, style::DISABLED_FILL());
                    c.disabled
                } else if c.captions.contains(&child) {
                    SetTextColor(dc, style::INK_2());
                    SetBkColor(dc, style::SURFACE());
                    c.surface
                } else {
                    SetTextColor(dc, style::INK());
                    SetBkColor(dc, style::SURFACE());
                    c.surface
                }
            });
            return brush.map_or_else(|| DefWindowProcW(hwnd, msg, w, l), |b| b as LRESULT);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

struct App {
    hwnd: HWND,
    local: HWND,
    peer: HWND,
    map: HWND,
    /// "What to send" choice (index into `MODES`); read by the session wiring.
    mode: HWND,
    placement: Option<Placement>,
    advertised: Option<u8>,
    forget: HWND,
    discovery: Discovery,
    pointer: Pointer,
    height: u16,
    sent_at: Instant,
    returning: bool,
    confirming: bool,
    detected: String,
    receive: HWND,
    connect: HWND,
    switch: HWND,
    end: HWND,
    label: HWND,
    session: Option<Session>,
    active: bool,
    sending: bool,
    devices: Inputs,
    collision: bool,
    output: Output,
    last_seen: Instant,
    hotkey: bool,
    previous: HWND,
}

impl App {
    unsafe fn create(hwnd: HWND) -> Self {
        let fonts = Fonts {
            caption: style::font(13, style::REGULAR),
            body: style::font(14, style::REGULAR),
            button: style::font(14, style::REGULAR),
            status: style::font(14, style::REGULAR),
            heading: style::font(14, style::SEMIBOLD),
        };
        let control = |class: &str,
                       title: &str,
                       id: usize,
                       (x, y, w, h): (i32, i32, i32, i32),
                       style: u32,
                       font: HFONT| {
            let child = CreateWindowExW(
                0,
                wide(class).as_ptr(),
                wide(title).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                px(x),
                px(y),
                px(w),
                px(h),
                hwnd,
                id as HMENU,
                GetModuleHandleW(null_mut()),
                null_mut(),
            );
            SendMessageW(child, WM_SETFONT, font as usize, 1);
            child
        };
        let button = |title: &str, id: usize, rect: (i32, i32, i32, i32)| {
            let b = control(
                "BUTTON",
                title,
                id,
                rect,
                WS_TABSTOP | BS_OWNERDRAW as u32,
                fonts.button,
            );
            subclass(b, Some(button_procedure), 0, "");
            b
        };
        let combo =
            |id: usize, (x, y, w): (i32, i32, i32), background: u32, prefix: &'static str| {
                let c = control(
                    "COMBOBOX",
                    "",
                    id,
                    (x, y, w, 220),
                    CBS_DROPDOWNLIST as u32 | WS_TABSTOP | WS_VSCROLL,
                    fonts.body,
                );
                // Selection field to the shared field height; roomier list rows.
                SendMessageW(c, CB_SETITEMHEIGHT, usize::MAX, (px(FIELD_H) - 6) as isize);
                SendMessageW(c, CB_SETITEMHEIGHT, 0, px(26) as isize);
                let mut rc: RECT = zeroed();
                GetWindowRect(c, &mut rc);
                let actual = rc.bottom - rc.top;
                SetWindowPos(
                    c,
                    null_mut(),
                    px(x),
                    px(y) + (px(FIELD_H) - actual) / 2,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER,
                );
                subclass(c, Some(combo_procedure), background, prefix);
                c
            };
        let ss = 0x80 /* SS_NOPREFIX */ | 0x200 /* SS_CENTERIMAGE */;
        let caption_y = 26;

        // Connection card: this PC on the left, the other computer on the right.
        let this_pc = control(
            "STATIC",
            "This PC",
            0,
            (40, caption_y, 300, 20),
            ss,
            fonts.caption,
        );
        let local = combo(0, (40, FIELD_Y, 220), style::SURFACE(), "");
        for adapter in if_addrs::get_if_addrs().unwrap_or_default() {
            if let IpAddr::V4(ip) = adapter.ip() {
                if ip.is_private() {
                    let item = wide(&format!("{ip}   \u{00B7}   {}", adapter.name));
                    let index = SendMessageW(local, CB_ADDSTRING, 0, item.as_ptr() as isize);
                    if index >= 0 {
                        SendMessageW(
                            local,
                            CB_SETITEMDATA,
                            index as usize,
                            u32::from(ip) as isize,
                        );
                    }
                }
            }
        }
        SendMessageW(local, CB_SETCURSEL, 0, 0);
        let receive = button("Listen", RECEIVE, (268, FIELD_Y, 100, FIELD_H));
        let other = control(
            "STATIC",
            "Other computer",
            0,
            (PEER_FIELD.0, caption_y, 300, 20),
            ss,
            fonts.caption,
        );
        let line = px(22);
        let peer = CreateWindowExW(
            0,
            wide("EDIT").as_ptr(),
            wide("").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            px(PEER_FIELD.0 + 12),
            px(PEER_FIELD.1) + (px(PEER_FIELD.3) - line) / 2,
            px(PEER_FIELD.2 - 24),
            line,
            hwnd,
            null_mut(),
            GetModuleHandleW(null_mut()),
            null_mut(),
        );
        SendMessageW(peer, WM_SETFONT, fonts.body as usize, 1);
        let connect = button("Connect", CONNECT, (636, FIELD_Y, 100, FIELD_H));

        // Display arrangement card.
        button(
            "Arrange PC displays",
            DISPLAYS,
            (MAP_CARD.0 + MAP_CARD.2 - 16 - 172, MAP_CARD.1 + 10, 172, 30),
        );
        let map = layout::create(
            hwnd,
            px(MAP_CARD.0 + 16),
            px(MAP_CARD.1 + 50),
            px(MAP_CARD.2 - 32),
            px(MAP_CARD.3 - 50 - 14),
        );

        // Status strip and actions.
        let label = control(
            "STATIC",
            "Looking for nearby computers\u{2026}",
            0,
            (
                STATUS_BAR.0 + 36,
                STATUS_BAR.1 + 1,
                STATUS_BAR.2 - 36 - 16,
                STATUS_BAR.3 - 2,
            ),
            ss | 0x4000, /* SS_ENDELLIPSIS */
            fonts.status,
        );
        let switch = button("Share input", SWITCH, (MARGIN, ACTION_Y, 200, ACTION_H));
        let mode = combo(
            MODE,
            (MARGIN + 212, ACTION_Y + 1, 216),
            style::CANVAS(),
            "Send",
        );
        for m in MODES {
            SendMessageW(mode, CB_ADDSTRING, 0, wide(m).as_ptr() as isize);
        }
        SendMessageW(mode, CB_SETCURSEL, 0, 0);
        let end = button(
            "Disconnect",
            END,
            (CLIENT_W - MARGIN - 132 - 10 - 124, ACTION_Y, 124, ACTION_H),
        );
        let forget = button(
            "Forget device",
            FORGET,
            (CLIENT_W - MARGIN - 132, ACTION_Y, 132, ACTION_H),
        );
        for c in [switch, end] {
            EnableWindow(c, 0);
        }

        CHROME.with(|c| {
            *c.borrow_mut() = Some(Chrome {
                fonts,
                tone: Tone::Info,
                label,
                peer,
                captions: vec![this_pc, other],
                surface: CreateSolidBrush(style::SURFACE()),
                disabled: CreateSolidBrush(style::DISABLED_FILL()),
            })
        });
        RedrawWindow(
            hwnd,
            null(),
            null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
        );
        Self {
            hwnd,
            local,
            peer,
            map,
            mode,
            placement: None,
            advertised: None,
            forget,
            discovery: Discovery::new(),
            pointer: Pointer::default(),
            height: 32768,
            sent_at: Instant::now(),
            returning: false,
            confirming: false,
            detected: String::new(),
            receive,
            connect,
            switch,
            end,
            label,
            session: None,
            active: false,
            sending: false,
            devices: Inputs::Both,
            collision: false,
            output: Output::default(),
            last_seen: Instant::now(),
            hotkey: false,
            previous: null_mut(),
        }
    }

    /// Connection state, which colours the status dot.
    fn pill(&self) -> (&'static str, Tone) {
        match &self.session {
            None => ("Not connected", Tone::Neutral),
            Some(_) if self.confirming => ("Confirm code", Tone::Attention),
            Some(s) if !s.paired => {
                if s.receiver {
                    ("Listening", Tone::Info)
                } else {
                    ("Connecting", Tone::Info)
                }
            }
            Some(_) if self.active => {
                if !self.sending {
                    ("Receiving input", Tone::Live)
                } else {
                    ("Sharing input", Tone::Live)
                }
            }
            Some(_) => ("Paired", Tone::Success),
        }
    }

    /// Tone for a status sentence: problems and requests stand out, otherwise
    /// it follows the connection state.
    fn tone_of(&self, message: &str) -> Tone {
        const PROBLEMS: [&str; 9] = [
            "fail",
            "interrupt",
            "stall",
            "timed out",
            "in use",
            "unexpected",
            "blocked",
            "could not",
            "unable",
        ];
        const REQUESTS: [&str; 8] = [
            "enter ", "choose ", "join ", "open ", "update ", "select ", "changed", "do both",
        ];
        const PROGRESS: [&str; 4] = ["receiver found", "connecting", "visible", "looking"];
        let lower = message.to_lowercase();
        if PROBLEMS.iter().any(|p| lower.contains(p)) || lower.starts_with("connection closed") {
            Tone::Danger
        } else if self.session.is_none() && PROGRESS.iter().any(|p| lower.starts_with(p)) {
            Tone::Info
        } else if REQUESTS.iter().any(|p| lower.contains(p)) {
            Tone::Attention
        } else {
            self.pill().1
        }
    }

    /// Show a sentence in the status strip.
    unsafe fn show(&self, message: &str, tone: Tone) {
        let tidy = message.replace("   \u{2022}   ", "  \u{00B7}  ");
        SetWindowTextW(self.label, wide(&tidy).as_ptr());
        CHROME.with(|c| {
            if let Ok(mut c) = c.try_borrow_mut() {
                if let Some(c) = c.as_mut() {
                    c.tone = tone;
                }
            }
        });
        let bar = scaled(STATUS_BAR);
        InvalidateRect(self.hwnd, &bar, 0);
        InvalidateRect(self.label, null(), 1);
    }

    unsafe fn status(&self, message: &str) {
        self.show(message, self.tone_of(message));
        tray::update(self.hwnd, &format!("Switchboard • {message}"));
    }

    unsafe fn setup_enabled(&self, enabled: bool) {
        for c in [
            self.local,
            self.peer,
            self.forget,
            self.receive,
            self.connect,
        ] {
            EnableWindow(c, enabled as i32);
        }
        EnableWindow(self.end, (!enabled) as i32);
        // The address field frame is painted by the window itself.
        let field = style::inset(scaled(PEER_FIELD), -px(2));
        InvalidateRect(self.hwnd, &field, 0);
    }

    unsafe fn begin(&mut self, receiver: bool) {
        if self.session.is_some() {
            return;
        }
        let address: Option<Ipv4Addr> = if receiver {
            let index = SendMessageW(self.local, CB_GETCURSEL, 0, 0);
            (index >= 0).then(|| {
                Ipv4Addr::from(SendMessageW(self.local, CB_GETITEMDATA, index as usize, 0) as u32)
            })
        } else {
            text(self.peer).parse().ok()
        };
        let Some(ip) = address.filter(Ipv4Addr::is_private) else {
            self.status(if receiver {
                "Join a private LAN and reopen Switchboard."
            } else {
                "Enter the receiver's private IPv4 address."
            });
            return;
        };
        self.placement = layout::placement(self.map);
        if self.placement.is_none() {
            self.status("Choose a shared screen edge first.");
            return;
        }
        self.advertised = None;
        if receiver {
            self.discovery.announce(ip);
            self.status("Visible on your network • Waiting for a connection");
        } else {
            self.status("Connecting…");
        }
        self.setup_enabled(false);
        let window = self.hwnd as usize;
        self.session = Some(Session::begin(ip, receiver, move || {
            PostMessageW(window as HWND, NETWORK_INPUT, 0, 0);
        }));
        self.status(if receiver {
            "Listening   •   Ready to connect"
        } else {
            "Connecting…"
        });
    }

    unsafe fn restore_focus(&mut self) {
        let previous = std::mem::replace(&mut self.previous, null_mut());
        if GetForegroundWindow() == self.hwnd && IsWindow(previous) != 0 {
            SetForegroundWindow(previous);
        }
    }

    unsafe fn disconnect(&mut self, reason: &str) {
        if self.sending && self.devices.mouse() {
            if let Some(p) = self.placement {
                self.pointer.restore(p, self.height);
            }
        }
        self.pointer.release();
        self.discovery.stop();
        self.confirming = false;
        self.returning = false;
        self.sending = false;
        self.collision = false;
        EnableWindow(self.mode, 1);
        self.session = None;
        self.active = false;
        self.output.release();
        self.restore_focus();
        if self.hotkey {
            UnregisterHotKey(self.hwnd, 1);
            self.hotkey = false;
        }
        EnableWindow(self.map, 1);
        self.setup_enabled(true);
        SetWindowTextW(self.end, wide("Disconnect").as_ptr());
        EnableWindow(self.switch, 0);
        SetWindowTextW(self.switch, wide("Share input").as_ptr());
        self.status(reason);
    }

    unsafe fn selected(&self) -> Inputs {
        Inputs::from_index(SendMessageW(self.mode, CB_GETCURSEL, 0, 0) as u8)
    }

    unsafe fn ready(&mut self) {
        self.active = false;
        self.sending = false;
        self.returning = false;
        EnableWindow(self.map, 1);
        EnableWindow(self.mode, 1);
        EnableWindow(self.switch, 1);
        SetWindowTextW(
            self.switch,
            wide(if self.hotkey {
                "Share input   (F8)"
            } else {
                "Share input"
            })
            .as_ptr(),
        );
        self.status(if self.selected() == Inputs::Keyboard {
            "Connected   •   Share the keyboard and keep the mouse local"
        } else {
            "Connected   •   Move across the highlighted edge on either computer"
        });
    }

    unsafe fn toggle(&mut self) {
        let Some(s) = &self.session else { return };
        if !s.paired || self.collision || self.returning {
            return;
        }
        if self.active && !self.sending {
            self.output.release();
            self.pointer.release();
            if !s.send(Frame::Return(self.height)) {
                self.disconnect("Connection interrupted.");
                return;
            }
            self.returning = true;
            self.status("Returning control…");
            return;
        }
        if self.sending {
            if !s.send(Frame::Stop) {
                self.disconnect("Connection interrupted.");
                return;
            }
            if self.devices.mouse() {
                if let Some(p) = self.placement {
                    self.pointer.restore(p, self.height);
                }
            }
            self.ready();
            self.restore_focus();
            return;
        }
        let Some(p) = self.placement else { return };
        self.devices = self.selected();
        let foreground = GetForegroundWindow();
        ShowWindow(self.hwnd, SW_RESTORE);
        SetForegroundWindow(self.hwnd);
        SetFocus(self.hwnd);
        if GetForegroundWindow() != self.hwnd || GetFocus() != self.hwnd {
            self.status("Open Switchboard to share input.");
            return;
        }
        if self.devices.mouse() && !self.pointer.capture(self.hwnd) {
            self.pointer.release();
            self.status("Unable to capture the mouse. Try again.");
            return;
        }
        if foreground != self.hwnd {
            self.previous = foreground;
        }
        self.sending = true;
        self.sent_at = Instant::now();
        self.active = true;
        if !s.send(Frame::start(p.edge ^ 1, self.height, self.devices)) {
            self.disconnect("Connection interrupted.");
            return;
        }
        EnableWindow(self.map, 0);
        EnableWindow(self.mode, 0);
        SetWindowTextW(self.switch, wide("Return here").as_ptr());
        self.status(match self.devices {
            Inputs::Both => "Sharing mouse and keyboard   •   Esc to return",
            Inputs::Keyboard => "Sharing keyboard only   •   Esc to return",
            Inputs::Pointer => "Sharing mouse only   •   Esc to return",
        });
    }

    unsafe fn tick(&mut self) -> Result<(), &'static str> {
        if !self.active && GetCapture() != self.map {
            self.placement = layout::placement(self.map);
        }
        let nearby = if self.session.as_ref().is_some_and(|s| s.paired) {
            None
        } else {
            self.discovery.tick()
        };
        let Some(s) = self.session.as_ref() else {
            if GetFocus() != self.peer {
                let address = nearby.map(|a| a.to_string()).unwrap_or_default();
                if address != self.detected
                    && (text(self.peer) == self.detected || text(self.peer).is_empty())
                {
                    SetWindowTextW(self.peer, wide(&address).as_ptr());
                    self.detected = address;
                    if !self.detected.is_empty() {
                        self.status("Receiver found   •   Choose Connect to pair");
                    }
                }
            }
            return Ok(());
        };
        if s.paired && !self.active && GetCapture() != self.map {
            let Some(p) = self.placement else {
                return Err("Update your screen layout and reconnect.");
            };
            if self.advertised != Some(p.edge) {
                if !s.send(Frame::Layout(p.edge ^ 1)) {
                    return Err("Connection interrupted.");
                }
                self.advertised = Some(p.edge);
            }
            if let Some(y) = (!self.collision && self.selected().mouse())
                .then(|| self.pointer.edge(p))
                .flatten()
            {
                self.height = y;
                self.toggle();
                return Ok(());
            }
        }
        if self.sending
            && (GetForegroundWindow() != self.hwnd
                || (self.devices.mouse() && GetCapture() != self.hwnd))
        {
            self.toggle();
            return Ok(());
        }
        for _ in 0..128 {
            let s = self.session.as_mut().unwrap();
            let event = match s.next() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Err("Disconnected."),
            };
            match event {
                Event::Pairing(socket) => {
                    s.socket = Some(socket);
                    self.last_seen = Instant::now();
                    self.discovery.stop();
                    self.status("Checking device…");
                }
                Event::Confirm(number) => {
                    self.confirming = true;
                    self.last_seen = Instant::now();
                    let code = format!("{number:06}");
                    self.show(
                        &format!("Do both screens show  {} {}  ?", &code[..3], &code[3..]),
                        Tone::Attention,
                    );
                    EnableWindow(self.switch, 1);
                    SetWindowTextW(self.switch, wide("Numbers match").as_ptr());
                }
                Event::Connected => {
                    self.confirming = false;
                    EnableWindow(self.switch, 0);
                    SetWindowTextW(self.switch, wide("Share input").as_ptr());
                    s.paired = true;
                    self.last_seen = Instant::now();
                    self.hotkey = RegisterHotKey(self.hwnd, 1, MOD_NOREPEAT, VK_F8 as u32) != 0;
                    self.ready();
                }
                Event::Failed(error) => {
                    return Err(match error.kind() {
                        io::ErrorKind::AddrInUse => "Port 42681 is already in use.",
                        io::ErrorKind::AddrNotAvailable => {
                            "Choose an IPv4 address assigned to this PC."
                        }
                        io::ErrorKind::PermissionDenied => {
                            "Pairing failed. Forget the device on both sides to reset."
                        }
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                            "Connection timed out."
                        }
                        _ => "Connection closed. Check the address and try again.",
                    })
                }
                Event::Incoming(at, frame) => {
                    if at.elapsed() > Duration::from_secs(2) {
                        return Err("Connection stalled.");
                    }
                    self.last_seen = at;
                    // Finish pending motion before key transitions or a manual stop.
                    if matches!(frame, Frame::Key { .. } | Frame::Stop)
                        && self.pointer.next_step().is_some()
                    {
                        if let Some(y) = self
                            .pointer
                            .advance(self.placement.ok_or("Display changed.")?, true)
                        {
                            if frame != Frame::Stop {
                                self.output.release();
                                self.pointer.release();
                                self.returning = true;
                                if !s.send(Frame::Return(y)) {
                                    return Err("Connection interrupted.");
                                }
                                continue;
                            }
                        }
                    }
                    match frame {
                        Frame::Ping => (),
                        Frame::Layout(_) => (),
                        Frame::Return(y) => {
                            if self.sending {
                                // A Mac without Accessibility returns the original coordinate
                                // immediately. Older peers don't send an explicit denial reason.
                                let immediate = y == self.height
                                    && self.sent_at.elapsed() < Duration::from_millis(160);
                                self.height = y;
                                self.toggle();
                                if immediate && self.session.is_some() {
                                    self.status("Input returned immediately. Check Switchboard in Accessibility on the Mac.");
                                }
                                return Ok(());
                            }
                        }
                        Frame::Start { .. } if self.sending => {
                            self.toggle();
                            self.collision = true;
                        }
                        Frame::Stop if self.collision => self.collision = false,
                        _ if self.collision => (),
                        Frame::Start { edge, y } if !self.active => {
                            self.devices = Inputs::from_index(edge >> 2);
                            self.height = y;
                            self.active = true;
                            self.sending = false;
                            self.returning = false;
                            EnableWindow(self.map, 0);
                            EnableWindow(self.mode, 0);
                            SetWindowTextW(self.switch, wide("Stop receiving").as_ptr());
                            if self.devices.mouse() {
                                self.pointer
                                    .enter(self.placement.ok_or("Select a shared edge.")?, y);
                            }
                            self.status(match self.devices {
                                Inputs::Both => "Receiving mouse and keyboard",
                                Inputs::Keyboard => {
                                    "Receiving keyboard   •   Use this PC’s mouse normally"
                                }
                                Inputs::Pointer => {
                                    "Receiving mouse   •   Use this PC’s keyboard normally"
                                }
                            });
                        }
                        Frame::Stop if self.active && !self.sending => {
                            self.output.release();
                            self.pointer.release();
                            self.ready();
                        }
                        _ if self.returning => (),
                        Frame::Move { .. } | Frame::Button { .. } | Frame::Wheel(_)
                            if self.active && !self.sending && self.devices.mouse() =>
                        {
                            if let Some(y) = self
                                .pointer
                                .apply(frame, self.placement.ok_or("Display changed.")?)
                            {
                                self.output.release();
                                self.pointer.release();
                                self.returning = true;
                                if !s.send(Frame::Return(y)) {
                                    return Err("Connection interrupted.");
                                }
                            }
                        }
                        Frame::Key {
                            scan,
                            extended,
                            down,
                        } if self.active && !self.sending && self.devices.keys() => {
                            self.output
                                .key(scan, extended, down)
                                .map_err(|_| "Windows blocked keyboard input.")?;
                        }
                        _ => return Err("Unexpected message. Disconnected."),
                    }
                }
            }
        }
        let s = self.session.as_mut().unwrap();
        if !s.heartbeat() {
            return Err("Connection interrupted.");
        }
        let timeout = if s.paired {
            2
        } else if self.confirming {
            95
        } else {
            10
        };
        if s.socket.is_some() && self.last_seen.elapsed() > Duration::from_secs(timeout) {
            return Err("Connection stalled.");
        }
        Ok(())
    }

    unsafe fn forward(&mut self, msg: &MSG) -> bool {
        let Some(s) = self.session.as_ref() else {
            return false;
        };
        if !self.sending || msg.hwnd != self.hwnd || GetForegroundWindow() != self.hwnd {
            return false;
        }
        let down = matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN);
        if msg.wParam == VK_ESCAPE as usize {
            if down {
                self.toggle();
            }
        } else if !self.devices.keys() {
            return false;
        } else if msg.wParam != VK_F8 as usize || !self.hotkey {
            let scan = ((msg.lParam >> 16) & 255) as u8;
            let extended = msg.wParam == VK_SNAPSHOT as usize || msg.lParam & (1 << 24) != 0;
            if (1..=127).contains(&scan)
                && !s.send(Frame::Key {
                    scan,
                    extended,
                    down,
                })
            {
                self.disconnect("Connection interrupted.");
            }
        }
        true
    }

    unsafe fn messages(&mut self, tray_installed: bool) {
        let mut msg: MSG = zeroed();
        let timer = CreateWaitableTimerExW(
            null(),
            null(),
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
            TIMER_ALL_ACCESS,
        );
        loop {
            if let Some(due) = self.pointer.next_step() {
                let remaining = due.saturating_duration_since(Instant::now());
                let delay = -((remaining.as_nanos() / 100).max(1) as i64);
                let wait = !remaining.is_zero()
                    && !timer.is_null()
                    && SetWaitableTimer(timer, &delay, 0, None, null(), 0) != 0;
                let result = if wait {
                    MsgWaitForMultipleObjectsEx(
                        1,
                        &timer,
                        INFINITE,
                        QS_ALLINPUT,
                        MWMO_INPUTAVAILABLE,
                    )
                } else {
                    WAIT_FAILED
                };
                if result != WAIT_OBJECT_0 + 1 {
                    if let Some(p) = self.placement {
                        if let Some(y) = self.pointer.advance(p, !wait || result == WAIT_FAILED) {
                            self.height = y;
                            self.toggle();
                        }
                    } else {
                        self.pointer.release();
                    }
                    continue;
                }
                // An internal/sent window message may have been the only wake.
                if PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) == 0 {
                    continue;
                }
                if msg.message == WM_QUIT {
                    break;
                }
            } else if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                break;
            }
            if self.sending
                && GetMessageExtraInfo() as usize == crate::output::REMOTE_TAG
                && (matches!(
                    msg.message,
                    WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP
                ) || (WM_MOUSEFIRST..=WM_MOUSELAST).contains(&msg.message))
            {
                continue;
            }
            match msg.message {
                ACTION => match msg.wParam {
                    DISPLAYS if !self.active => {
                        use windows_sys::Win32::UI::Shell::ShellExecuteW;
                        if ShellExecuteW(
                            self.hwnd,
                            wide("open").as_ptr(),
                            wide("ms-settings:display").as_ptr(),
                            std::ptr::null(),
                            std::ptr::null(),
                            SW_SHOWNORMAL,
                        ) as isize
                            <= 32
                        {
                            self.status("Open Settings > System > Display to arrange PC monitors.");
                        }
                    }
                    REFRESH => {
                        if self.active {
                            self.disconnect("Screen arrangement changed. Reconnect to continue.");
                        }
                        layout::refresh(self.map);
                    }
                    MODE if !self.active && self.session.as_ref().is_some_and(|s| s.paired) => {
                        self.ready()
                    }
                    RECEIVE => self.begin(true),
                    CONNECT => self.begin(false),
                    SWITCH if self.confirming => {
                        if self.session.as_ref().is_some_and(|s| s.approve()) {
                            EnableWindow(self.switch, 0);
                            SetWindowTextW(self.switch, wide("Waiting for approval…").as_ptr());
                        } else {
                            self.disconnect("Pairing failed.");
                        }
                    }
                    FORGET if self.session.is_none() => {
                        if crate::session::forget().is_ok() {
                            self.status("Device forgotten.");
                        } else {
                            self.status("Could not forget device.");
                        }
                    }
                    SWITCH => self.toggle(),
                    END => self.disconnect("Disconnected   •   Keyboard is local"),
                    MINIMIZE if tray_installed && IsIconic(self.hwnd) != 0 => {
                        ShowWindow(self.hwnd, SW_HIDE);
                    }
                    LOST_FOCUS if self.sending => self.toggle(),
                    QUIT => break,
                    _ => (),
                },
                WM_HOTKEY if self.hotkey && msg.wParam == 1 => self.toggle(),
                WM_MOUSEWHEEL
                    if !self.active
                        && msg.hwnd != self.map
                        && WindowFromPoint(msg.pt) == self.map =>
                {
                    SendMessageW(self.map, WM_MOUSEWHEEL, msg.wParam, msg.lParam);
                }
                WM_TIMER | NETWORK_INPUT if msg.hwnd == self.hwnd => {
                    if let Err(reason) = self.tick() {
                        self.disconnect(reason);
                    }
                }
                _ => {
                    if (msg.message == WM_INPUT || (WM_MOUSEFIRST..=WM_MOUSELAST).contains(&msg.message))
                        && self.active
                        && self.sending
                        && self.devices.mouse()
                        && GetForegroundWindow() == self.hwnd
                    {
                        if let Some(frame) = self.pointer.input(&msg) {
                            if !self.session.as_ref().unwrap().send(frame) {
                                self.disconnect("Connection interrupted.");
                            }
                        }
                        if msg.message == WM_INPUT {
                            // DefWindowProc releases the foreground raw input packet.
                            DispatchMessageW(&msg);
                        }
                        continue;
                    }
                    if matches!(
                        msg.message,
                        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP
                    ) && self.forward(&msg)
                    {
                        continue;
                    }
                    if !self.active && IsDialogMessageW(self.hwnd, &msg) != 0 {
                        continue;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        if !timer.is_null() {
            CloseHandle(timer);
        }
        self.disconnect("Local keyboard");
    }
}

/// Match the title bar and border to the current theme (Windows 11; ignored elsewhere).
unsafe fn apply_frame(hwnd: HWND) {
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    };
    let set = |attribute: i32, value: u32| {
        DwmSetWindowAttribute(hwnd, attribute as u32, &value as *const u32 as *const _, 4);
    };
    set(DWMWA_USE_IMMERSIVE_DARK_MODE, style::dark() as u32);
    set(DWMWA_CAPTION_COLOR, style::CANVAS());
    set(DWMWA_BORDER_COLOR, style::BORDER());
}

/// Follow a Windows light/dark switch while running.
unsafe fn retheme(hwnd: HWND) {
    let dark = style::system_prefers_dark();
    if dark == style::dark() {
        return;
    }
    style::set_dark(dark);
    CHROME.with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            if let Some(c) = c.as_mut() {
                DeleteObject(c.surface as HGDIOBJ);
                DeleteObject(c.disabled as HGDIOBJ);
                c.surface = CreateSolidBrush(style::SURFACE());
                c.disabled = CreateSolidBrush(style::DISABLED_FILL());
            }
        }
    });
    apply_frame(hwnd);
    RedrawWindow(
        hwnd,
        null(),
        null_mut(),
        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME,
    );
}

pub fn run() {
    // All HWNDs and keyboard output stay on this UI thread.
    unsafe {
        use windows_sys::Win32::UI::HiDpi::*;
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        style::startup();
        style::set_dark(style::system_prefers_dark());
        let class = wide("SwitchboardWidget");
        let instance = GetModuleHandleW(null_mut());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszClassName: class.as_ptr(),
            ..zeroed()
        };
        if RegisterClassW(&wc) == 0 {
            return;
        }
        let frame = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("Switchboard").as_ptr(),
            frame,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            792,
            680,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if hwnd.is_null() || SetTimer(hwnd, 1, 16, None) == 0 {
            MessageBoxW(
                null_mut(),
                wide("Could not start Switchboard.").as_ptr(),
                class.as_ptr(),
                MB_ICONERROR,
            );
            return;
        }
        // Size the client area for the monitor the window opened on.
        let dpi = GetDpiForWindow(hwnd);
        style::set_dpi(dpi);
        let mut outer = style::rect(0, 0, px(CLIENT_W), px(CLIENT_H));
        AdjustWindowRectExForDpi(&mut outer, frame, 0, 0, style::dpi());
        SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            outer.right - outer.left,
            outer.bottom - outer.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        apply_frame(hwnd);
        let mut app = App::create(hwnd);
        let tray_installed = tray::install(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        app.messages(tray_installed);
        tray::remove(hwnd);
        DestroyWindow(hwnd);
        style::shutdown();
    }
}
