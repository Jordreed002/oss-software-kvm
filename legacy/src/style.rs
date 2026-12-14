//! Shared visual language for the Windows widget: palette, status tones,
//! DPI scaling, Segoe UI fonts and anti-aliased GDI+ shapes.
//!
//! Everything here is presentation only and runs on the UI thread. Shapes use
//! GDI+ when it started and fall back to plain GDI otherwise; text always uses
//! GDI `DrawTextW` so it keeps ClearType rendering.

use std::{
    mem::zeroed,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Gdi::*, GdiPlus::*},
};

pub const WM_MOUSELEAVE: u32 = 0x02a3;

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

// Palette. Each colour has a light and a dark value chosen by `dark()`.
// Text colours keep at least 4.5:1 on SURFACE in both themes (disabled excepted).

static DARK: AtomicBool = AtomicBool::new(false);

pub fn set_dark(dark: bool) {
    DARK.store(dark, Ordering::Relaxed);
}

pub fn dark() -> bool {
    DARK.load(Ordering::Relaxed)
}

fn pick(light: u32, dark: u32) -> u32 {
    if self::dark() {
        dark
    } else {
        light
    }
}

/// Whether Windows asks apps to use the dark theme.
pub fn system_prefers_dark() -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"
        .encode_utf16()
        .chain([0])
        .collect();
    let value: Vec<u16> = "AppsUseLightTheme".encode_utf16().chain([0]).collect();
    let mut data = 1u32;
    let mut size = 4u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            &mut data as *mut u32 as *mut _,
            &mut size,
        )
    };
    status == 0 && data == 0
}

#[allow(non_snake_case)]
pub fn CANVAS() -> u32 {
    pick(rgb(243, 244, 248), rgb(22, 23, 28))
}
#[allow(non_snake_case)]
pub fn SURFACE() -> u32 {
    pick(rgb(255, 255, 255), rgb(33, 35, 42))
}
#[allow(non_snake_case)]
pub fn SUNKEN() -> u32 {
    pick(rgb(246, 247, 250), rgb(27, 28, 34))
}
#[allow(non_snake_case)]
pub fn HAIRLINE() -> u32 {
    pick(rgb(227, 230, 237), rgb(50, 53, 63))
}
#[allow(non_snake_case)]
pub fn BORDER() -> u32 {
    pick(rgb(208, 213, 223), rgb(66, 70, 82))
}
#[allow(non_snake_case)]
pub fn BORDER_STRONG() -> u32 {
    pick(rgb(160, 168, 184), rgb(108, 114, 130))
}
#[allow(non_snake_case)]
pub fn INK() -> u32 {
    pick(rgb(20, 24, 34), rgb(236, 238, 244))
}
#[allow(non_snake_case)]
pub fn INK_2() -> u32 {
    pick(rgb(62, 69, 85), rgb(198, 202, 214))
}
#[allow(non_snake_case)]
pub fn MUTED() -> u32 {
    pick(rgb(92, 100, 117), rgb(152, 158, 174))
}
#[allow(non_snake_case)]
pub fn DISABLED_FILL() -> u32 {
    pick(rgb(236, 238, 242), rgb(42, 44, 52))
}
#[allow(non_snake_case)]
pub fn DISABLED_INK() -> u32 {
    pick(rgb(150, 156, 170), rgb(108, 114, 128))
}
#[allow(non_snake_case)]
pub fn PRESSED() -> u32 {
    pick(rgb(234, 236, 242), rgb(50, 53, 62))
}
#[allow(non_snake_case)]
pub fn ACCENT() -> u32 {
    pick(rgb(79, 70, 229), rgb(91, 82, 235))
}
#[allow(non_snake_case)]
pub fn ACCENT_HOVER() -> u32 {
    pick(rgb(67, 56, 202), rgb(108, 100, 245))
}
#[allow(non_snake_case)]
pub fn ACCENT_PRESS() -> u32 {
    pick(rgb(55, 48, 163), rgb(72, 62, 210))
}
#[allow(non_snake_case)]
pub fn ACCENT_SCREEN() -> u32 {
    pick(rgb(112, 104, 240), rgb(122, 115, 245))
}
#[allow(non_snake_case)]
pub fn ACCENT_SOFT() -> u32 {
    pick(rgb(190, 194, 250), rgb(86, 82, 175))
}
#[allow(non_snake_case)]
pub fn SEAM() -> u32 {
    pick(rgb(245, 138, 20), rgb(247, 146, 32))
}
#[allow(non_snake_case)]
pub fn LOCKED() -> u32 {
    pick(rgb(156, 162, 175), rgb(88, 93, 106))
}
#[allow(non_snake_case)]
pub fn LOCKED_DARK() -> u32 {
    pick(rgb(124, 130, 144), rgb(122, 128, 142))
}
#[allow(non_snake_case)]
pub fn LOCKED_SOFT() -> u32 {
    pick(rgb(186, 191, 201), rgb(68, 72, 84))
}
#[allow(non_snake_case)]
pub fn DANGER() -> u32 {
    pick(rgb(190, 40, 30), rgb(250, 120, 110))
}
#[allow(non_snake_case)]
pub fn DANGER_TINT() -> u32 {
    pick(rgb(253, 240, 239), rgb(64, 30, 30))
}
#[allow(non_snake_case)]
pub fn DANGER_PRESS() -> u32 {
    pick(rgb(250, 226, 224), rgb(84, 36, 34))
}
#[allow(non_snake_case)]
pub fn DANGER_EDGE() -> u32 {
    pick(rgb(236, 180, 175), rgb(130, 52, 48))
}

/// Meaning of a status message or pill.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Neutral,
    Info,
    Attention,
    Success,
    Live,
    Danger,
}

pub struct ToneColors {
    pub dot: u32,
    pub ink: u32,
}

impl Tone {
    /// Dot colour, and text colour for messages that need attention.
    pub fn colors(self) -> ToneColors {
        let light = !dark();
        let (dot, ink) = match (self, light) {
            (Tone::Neutral, true) => ((140, 147, 162), (62, 69, 85)),
            (Tone::Neutral, false) => ((140, 147, 162), (198, 202, 214)),
            (Tone::Info, true) => ((79, 70, 229), (55, 48, 163)),
            (Tone::Info, false) => ((139, 131, 255), (194, 190, 255)),
            (Tone::Attention, true) => ((217, 119, 6), (146, 64, 14)),
            (Tone::Attention, false) => ((245, 158, 11), (252, 211, 140)),
            (Tone::Success, true) => ((22, 163, 74), (20, 101, 52)),
            (Tone::Success, false) => ((34, 197, 94), (150, 230, 175)),
            (Tone::Live, true) => ((245, 138, 20), (150, 60, 10)),
            (Tone::Live, false) => ((247, 146, 32), (253, 190, 120)),
            (Tone::Danger, true) => ((220, 50, 38), (176, 32, 24)),
            (Tone::Danger, false) => ((239, 68, 68), (252, 168, 162)),
        };
        let c = |(r, g, b): (u8, u8, u8)| rgb(r, g, b);
        ToneColors {
            dot: c(dot),
            ink: c(ink),
        }
    }
}

// ---------------------------------------------------------------- DPI

static DPI: AtomicU32 = AtomicU32::new(96);

pub fn set_dpi(dpi: u32) {
    DPI.store(dpi.clamp(96, 480), Ordering::Relaxed);
}

pub fn dpi() -> u32 {
    DPI.load(Ordering::Relaxed)
}

/// Scale a 96-DPI layout value to device pixels.
pub fn px(v: i32) -> i32 {
    let dpi = DPI.load(Ordering::Relaxed) as i64;
    ((v as i64 * dpi + if v >= 0 { 48 } else { -48 }) / 96) as i32
}

pub fn pxf(v: f32) -> f32 {
    v * DPI.load(Ordering::Relaxed) as f32 / 96.0
}

// ---------------------------------------------------------------- Fonts

pub const REGULAR: i32 = 400;
pub const SEMIBOLD: i32 = 600;

/// Segoe UI at `size` logical pixels (em height), scaled for the current DPI.
pub unsafe fn font(size: i32, weight: i32) -> HFONT {
    let mut lf: LOGFONTW = zeroed();
    lf.lfHeight = -px(size);
    lf.lfWeight = weight;
    lf.lfCharSet = DEFAULT_CHARSET as _;
    lf.lfQuality = CLEARTYPE_QUALITY as _;
    for (d, s) in lf.lfFaceName.iter_mut().zip("Segoe UI".encode_utf16()) {
        *d = s;
    }
    CreateFontIndirectW(&lf)
}

pub unsafe fn text(hdc: HDC, s: &str, r: RECT, color: u32, font: HFONT, fmt: DRAW_TEXT_FORMAT) {
    let mut buf: Vec<u16> = s.encode_utf16().collect();
    let mut rc = r;
    let of = SelectObject(hdc, font as HGDIOBJ);
    SetBkMode(hdc, TRANSPARENT as _);
    SetTextColor(hdc, color);
    DrawTextW(
        hdc,
        buf.as_mut_ptr(),
        buf.len() as i32,
        &mut rc,
        fmt | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
    );
    SelectObject(hdc, of);
}

pub unsafe fn text_width(hdc: HDC, s: &str, font: HFONT) -> i32 {
    let buf: Vec<u16> = s.encode_utf16().collect();
    let of = SelectObject(hdc, font as HGDIOBJ);
    let mut size: SIZE = zeroed();
    GetTextExtentPoint32W(hdc, buf.as_ptr(), buf.len() as i32, &mut size);
    SelectObject(hdc, of);
    size.cx
}

// ---------------------------------------------------------------- GDI+

static GDIP_TOKEN: AtomicUsize = AtomicUsize::new(0);

pub fn startup() {
    unsafe {
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: 0,
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 1,
        };
        let mut token = 0usize;
        if GdiplusStartup(&mut token, &input, null_mut()) == Ok && token != 0 {
            GDIP_TOKEN.store(token, Ordering::Relaxed);
        }
    }
}

pub fn shutdown() {
    let token = GDIP_TOKEN.swap(0, Ordering::Relaxed);
    if token != 0 {
        unsafe { GdiplusShutdown(token) };
    }
}

fn argb(alpha: u8, c: u32) -> u32 {
    (alpha as u32) << 24 | (c & 0xff) << 16 | (c & 0xff00) | (c >> 16) & 0xff
}

/// A short-lived anti-aliased GDI+ surface on `hdc`. Dropped before any GDI
/// text is drawn so the two APIs never interleave on one live Graphics.
struct Canvas(*mut GpGraphics);

impl Canvas {
    unsafe fn new(hdc: HDC) -> Option<Self> {
        if GDIP_TOKEN.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut g = null_mut();
        if GdipCreateFromHDC(hdc, &mut g) != Ok || g.is_null() {
            return None;
        }
        GdipSetSmoothingMode(g, SmoothingModeAntiAlias8x8);
        GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
        Some(Canvas(g))
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe { GdipDeleteGraphics(self.0) };
    }
}

unsafe fn round_path(x: f32, y: f32, w: f32, h: f32, radius: f32) -> *mut GpPath {
    let mut path = null_mut();
    if GdipCreatePath(FillModeAlternate, &mut path) != Ok {
        return null_mut();
    }
    let d = (radius * 2.0).min(w).min(h);
    if d < 1.0 {
        GdipAddPathLine(path, x, y, x + w, y);
        GdipAddPathLine(path, x + w, y, x + w, y + h);
        GdipAddPathLine(path, x + w, y + h, x, y + h);
    } else {
        GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
        GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
        GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
        GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
    }
    GdipClosePathFigure(path);
    path
}

/// Fill and/or stroke a rounded rectangle covering exactly `r`.
pub unsafe fn round_rect(hdc: HDC, r: RECT, radius: i32, fill: Option<u32>, stroke: Option<(u32, f32)>) {
    round_rect_alpha(hdc, r, radius, fill.map(|c| (c, 255)), stroke);
}

pub unsafe fn round_rect_alpha(
    hdc: HDC,
    r: RECT,
    radius: i32,
    fill: Option<(u32, u8)>,
    stroke: Option<(u32, f32)>,
) {
    if r.right <= r.left || r.bottom <= r.top {
        return;
    }
    let Some(cv) = Canvas::new(hdc) else {
        gdi_round_rect(hdc, r, radius, fill.map(|f| f.0), stroke);
        return;
    };
    let (x, y) = (r.left as f32, r.top as f32);
    let (w, h) = ((r.right - r.left) as f32, (r.bottom - r.top) as f32);
    if let Some((color, alpha)) = fill {
        let path = round_path(x, y, w, h, radius as f32);
        let mut brush = null_mut();
        if !path.is_null() && GdipCreateSolidFill(argb(alpha, color), &mut brush) == Ok {
            GdipFillPath(cv.0, brush as *mut GpBrush, path);
            GdipDeleteBrush(brush as *mut GpBrush);
        }
        if !path.is_null() {
            GdipDeletePath(path);
        }
    }
    if let Some((color, width)) = stroke {
        let half = width / 2.0;
        let path = round_path(
            x + half,
            y + half,
            (w - width).max(1.0),
            (h - width).max(1.0),
            (radius as f32 - half).max(0.0),
        );
        let mut pen = null_mut();
        if !path.is_null() && GdipCreatePen1(argb(255, color), width, UnitPixel, &mut pen) == Ok {
            GdipDrawPath(cv.0, pen, path);
            GdipDeletePen(pen);
        }
        if !path.is_null() {
            GdipDeletePath(path);
        }
    }
}

/// A line with rounded caps.
pub unsafe fn line(hdc: HDC, x0: i32, y0: i32, x1: i32, y1: i32, color: u32, width: f32, alpha: u8) {
    if x1 < x0 || y1 < y0 {
        return;
    }
    let Some(cv) = Canvas::new(hdc) else {
        if alpha < 255 {
            return;
        }
        let pen = CreatePen(PS_SOLID, width.round() as i32, color);
        let op = SelectObject(hdc, pen as HGDIOBJ);
        MoveToEx(hdc, x0, y0, null_mut());
        LineTo(hdc, x1, y1);
        SelectObject(hdc, op);
        DeleteObject(pen as HGDIOBJ);
        return;
    };
    let mut pen = null_mut();
    if GdipCreatePen1(argb(alpha, color), width, UnitPixel, &mut pen) == Ok {
        GdipSetPenStartCap(pen, LineCapRound);
        GdipSetPenEndCap(pen, LineCapRound);
        GdipSetPenLineJoin(pen, LineJoinRound);
        GdipDrawLine(cv.0, pen, x0 as f32, y0 as f32, x1 as f32, y1 as f32);
        GdipDeletePen(pen);
    }
}

/// A two-segment chevron (▾) centred at `(cx, cy)`.
pub unsafe fn chevron(hdc: HDC, cx: i32, cy: i32, color: u32) {
    let (w, h) = (pxf(4.5), pxf(2.5));
    let Some(cv) = Canvas::new(hdc) else {
        let (w, h) = (w as i32, h as i32);
        let pen = CreatePen(PS_SOLID, px(1).max(1), color);
        let op = SelectObject(hdc, pen as HGDIOBJ);
        MoveToEx(hdc, cx - w, cy - h, null_mut());
        LineTo(hdc, cx, cy + h);
        LineTo(hdc, cx + w + 1, cy - h - 1);
        SelectObject(hdc, op);
        DeleteObject(pen as HGDIOBJ);
        return;
    };
    let mut pen = null_mut();
    if GdipCreatePen1(argb(255, color), pxf(1.6), UnitPixel, &mut pen) == Ok {
        GdipSetPenStartCap(pen, LineCapRound);
        GdipSetPenEndCap(pen, LineCapRound);
        GdipSetPenLineJoin(pen, LineJoinRound);
        let (x, y) = (cx as f32, cy as f32);
        GdipDrawLine(cv.0, pen, x - w, y - h, x, y + h);
        GdipDrawLine(cv.0, pen, x, y + h, x + w, y - h);
        GdipDeletePen(pen);
    }
}

pub unsafe fn dot(hdc: HDC, cx: i32, cy: i32, diameter: i32, color: u32) {
    let r = RECT {
        left: cx - diameter / 2,
        top: cy - diameter / 2,
        right: cx - diameter / 2 + diameter,
        bottom: cy - diameter / 2 + diameter,
    };
    round_rect(hdc, r, diameter, Some(color), None);
}

pub unsafe fn fill(hdc: HDC, r: RECT, color: u32) {
    let brush = CreateSolidBrush(color);
    FillRect(hdc, &r, brush);
    DeleteObject(brush as HGDIOBJ);
}

unsafe fn gdi_round_rect(hdc: HDC, r: RECT, radius: i32, fill: Option<u32>, stroke: Option<(u32, f32)>) {
    let brush = match fill {
        Some(c) => CreateSolidBrush(c),
        None => GetStockObject(NULL_BRUSH) as HBRUSH,
    };
    let pen = match stroke {
        Some((c, w)) => CreatePen(PS_INSIDEFRAME, w.round().max(1.0) as i32, c),
        None => CreatePen(PS_NULL, 0, 0),
    };
    let ob = SelectObject(hdc, brush as HGDIOBJ);
    let op = SelectObject(hdc, pen as HGDIOBJ);
    let extra = if stroke.is_none() { 1 } else { 0 };
    RoundRect(
        hdc,
        r.left,
        r.top,
        r.right + extra,
        r.bottom + extra,
        radius * 2,
        radius * 2,
    );
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    if fill.is_some() {
        DeleteObject(brush as HGDIOBJ);
    }
    DeleteObject(pen as HGDIOBJ);
}

/// Paint through an off-screen bitmap of `w × h` to avoid flicker.
pub unsafe fn buffered(hdc: HDC, w: i32, h: i32, paint: impl FnOnce(HDC)) {
    let mem = CreateCompatibleDC(hdc);
    let bmp = CreateCompatibleBitmap(hdc, w.max(1), h.max(1));
    let old = SelectObject(mem, bmp as HGDIOBJ);
    paint(mem);
    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp as HGDIOBJ);
    DeleteDC(mem);
}

pub fn rect(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

pub fn inset(r: RECT, d: i32) -> RECT {
    RECT {
        left: r.left + d,
        top: r.top + d,
        right: (r.right - d).max(r.left + d + 1),
        bottom: (r.bottom - d).max(r.top + d + 1),
    }
}
