//! Native Win32 monitor-map control: shows the PC displays to scale and a
//! draggable MacBook that snaps to any exposed outer edge of any display.
//!
//! The control owns its window class and procedure, keeps all state on the UI
//! thread, never touches global display settings and persists only the chosen
//! arrangement to `%LOCALAPPDATA%\Switchboard\layout.txt`.

use std::{cell::RefCell, mem::zeroed, path::PathBuf, ptr::null, ptr::null_mut, rc::Rc};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

const CLASS: &str = "SwitchboardLayoutMap";
use crate::style::WM_MOUSELEAVE;

const LEFT: u8 = 0;
const RIGHT: u8 = 1;
const TOP: u8 = 2;
const BOTTOM: u8 = 3;

/// Mac footprint width in PC screen units (landscape, 16:10).
const DEFAULT_MAC_W: i32 = 1440;
const MIN_MAC_W: i32 = 640;
const MAX_MAC_W: i32 = 3840;
/// Shortest exposed edge run the Mac may attach to.
const MIN_SEAM: i32 = 200;

use crate::style::{self, px};

#[derive(Clone, Copy)]
pub struct Placement {
    pub rect: RECT,
    pub edge: u8,
    pub start: i32,
    pub end: i32,
}

#[derive(Clone, Copy)]
struct Monitor {
    rect: RECT,
    primary: bool,
}

/// One exposed run `a..=b` on an edge, with the Mac face/depth that fits it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Cand {
    mon: usize,
    edge: u8,
    a: i32,
    b: i32,
    face: i32,
    depth: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sel {
    c: Cand,
    /// First covered coordinate; the seam is `s..s + c.face`.
    s: i32,
}

struct View {
    bx: f64,
    by: f64,
    scale: f64,
    ox: f64,
    oy: f64,
}

impl View {
    fn x(&self, x: i32) -> i32 {
        (self.ox + (x as f64 - self.bx) * self.scale).round() as i32
    }
    fn y(&self, y: i32) -> i32 {
        (self.oy + (y as f64 - self.by) * self.scale).round() as i32
    }
    fn rect(&self, r: &RECT) -> RECT {
        RECT {
            left: self.x(r.left),
            top: self.y(r.top),
            right: self.x(r.right),
            bottom: self.y(r.bottom),
        }
    }
    fn screen(&self, px: i32, py: i32) -> (f64, f64) {
        (
            self.bx + (px as f64 - self.ox) / self.scale,
            self.by + (py as f64 - self.oy) / self.scale,
        )
    }
}

struct State {
    monitors: Vec<Monitor>,
    mac_w: i32,
    sel: Option<Sel>,
    /// Grab offset (cursor minus Mac centre) in screen units while dragging.
    drag: Option<(f64, f64)>,
    hover: bool,
    tracking: bool,
    wheel: i32,
    fonts: [HFONT; 5],
}

const F_STRONG: usize = 0;
const F_SMALL: usize = 1;
const F_ID: usize = 2;
const F_MAC: usize = 3;
const F_TINY: usize = 4;

impl Drop for State {
    fn drop(&mut self) {
        for f in self.fonts {
            if !f.is_null() {
                unsafe { DeleteObject(f as HGDIOBJ) };
            }
        }
    }
}

fn mac_h(w: i32) -> i32 {
    (w * 10 + 8) / 16
}

fn overlaps(a: &RECT, b: &RECT) -> bool {
    a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
}

fn same(a: &RECT, b: &RECT) -> bool {
    a.left == b.left && a.top == b.top && a.right == b.right && a.bottom == b.bottom
}

fn center(r: &RECT) -> (f64, f64) {
    (
        (r.left + r.right) as f64 / 2.0,
        (r.top + r.bottom) as f64 / 2.0,
    )
}

fn contains(r: &RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

fn deflate(r: RECT, d: i32) -> RECT {
    RECT {
        left: r.left + d,
        top: r.top + d,
        right: (r.right - d).max(r.left + d + 1),
        bottom: (r.bottom - d).max(r.top + d + 1),
    }
}

/// Exposed inclusive runs of `edge` on monitor `m`: parts where a Mac of the
/// given depth placed outside that edge would neither touch nor cover any
/// other display. Internal seams are therefore never offered.
fn exposed(mons: &[Monitor], m: usize, edge: u8, depth: i32) -> Vec<(i32, i32)> {
    let r = mons[m].rect;
    let (slab, lo, hi) = match edge {
        LEFT => (
            RECT {
                left: r.left - depth,
                top: r.top,
                right: r.left,
                bottom: r.bottom,
            },
            r.top,
            r.bottom,
        ),
        RIGHT => (
            RECT {
                left: r.right,
                top: r.top,
                right: r.right + depth,
                bottom: r.bottom,
            },
            r.top,
            r.bottom,
        ),
        TOP => (
            RECT {
                left: r.left,
                top: r.top - depth,
                right: r.right,
                bottom: r.top,
            },
            r.left,
            r.right,
        ),
        _ => (
            RECT {
                left: r.left,
                top: r.bottom,
                right: r.right,
                bottom: r.bottom + depth,
            },
            r.left,
            r.right,
        ),
    };
    let mut blocked: Vec<(i32, i32)> = mons
        .iter()
        .enumerate()
        .filter(|(i, n)| *i != m && overlaps(&n.rect, &slab))
        .map(|(_, n)| {
            if edge < TOP {
                (n.rect.top.max(lo), n.rect.bottom.min(hi))
            } else {
                (n.rect.left.max(lo), n.rect.right.min(hi))
            }
        })
        .collect();
    blocked.sort();
    let mut out = Vec::new();
    let mut cur = lo;
    for (a, b) in blocked {
        if a > cur {
            out.push((cur, a - 1));
        }
        cur = cur.max(b);
    }
    if cur < hi {
        out.push((cur, hi - 1));
    }
    out.retain(|(a, b)| b - a + 1 >= MIN_SEAM);
    out
}

fn place(c: &Cand, axis_center: f64) -> Sel {
    let s = (axis_center - c.face as f64 / 2.0).round() as i32;
    Sel {
        c: *c,
        s: s.clamp(c.a, c.b - c.face + 1),
    }
}

fn edge_name(edge: u8) -> &'static str {
    match edge {
        LEFT => "left of",
        RIGHT => "right of",
        TOP => "above",
        _ => "below",
    }
}

unsafe extern "system" fn enum_proc(hm: HMONITOR, _: HDC, _: *mut RECT, data: LPARAM) -> BOOL {
    let out = &mut *(data as *mut Vec<Monitor>);
    let mut mi: MONITORINFO = zeroed();
    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    if GetMonitorInfoW(hm, &mut mi) != 0 {
        out.push(Monitor {
            rect: mi.rcMonitor,
            primary: mi.dwFlags & MONITORINFOF_PRIMARY != 0,
        });
    }
    1
}

unsafe fn enumerate() -> Vec<Monitor> {
    let mut v: Vec<Monitor> = Vec::new();
    EnumDisplayMonitors(
        null_mut(),
        null(),
        Some(enum_proc),
        &mut v as *mut _ as LPARAM,
    );
    v.retain(|m| m.rect.right > m.rect.left && m.rect.bottom > m.rect.top);
    v.sort_by_key(|m| (m.rect.left, m.rect.top));
    v.dedup_by(|a, b| same(&a.rect, &b.rect));
    v
}

fn store_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join("Switchboard").join("layout.txt"))
}

/// Saved preference: Mac width, monitor rect, edge, seam centre.
fn load() -> Option<(i32, RECT, u8, f64)> {
    let text = std::fs::read_to_string(store_path()?).ok()?;
    let n: Vec<i64> = text
        .split_whitespace()
        .map(|t| t.parse::<i64>())
        .collect::<Result<_, _>>()
        .ok()?;
    if n.len() != 9 || n[0] != 1 || !(0..=3).contains(&n[6]) {
        return None;
    }
    let i = |k: usize| n[k].clamp(i32::MIN as i64 / 2, i32::MAX as i64 / 2) as i32;
    let rect = RECT {
        left: i(2),
        top: i(3),
        right: i(4),
        bottom: i(5),
    };
    let axis = (n[7] as f64 + n[8] as f64 + 1.0) / 2.0;
    Some((i(1).clamp(MIN_MAC_W, MAX_MAC_W), rect, n[6] as u8, axis))
}

impl State {
    unsafe fn new() -> Self {
        let mut st = State {
            monitors: enumerate(),
            mac_w: DEFAULT_MAC_W,
            sel: None,
            drag: None,
            hover: false,
            tracking: false,
            wheel: 0,
            fonts: [
                style::font(13, style::SEMIBOLD),
                style::font(13, style::REGULAR),
                style::font(22, style::SEMIBOLD),
                style::font(13, style::SEMIBOLD),
                style::font(11, style::SEMIBOLD),
            ],
        };
        let anchor = load().map(|(w, rect, edge, axis)| {
            st.mac_w = w;
            (rect, edge, axis)
        });
        st.refit(anchor);
        st
    }

    fn candidates(&self) -> Vec<Cand> {
        let (w, h) = (self.mac_w, mac_h(self.mac_w));
        let mut out = Vec::new();
        for m in 0..self.monitors.len() {
            for edge in LEFT..=BOTTOM {
                let (face, depth) = if edge < TOP { (h, w) } else { (w, h) };
                for (a, b) in exposed(&self.monitors, m, edge, depth) {
                    let len = b - a + 1;
                    let f = face.min(len);
                    let d = if f < face {
                        ((depth as i64 * f as i64) / face as i64).max(1) as i32
                    } else {
                        depth
                    };
                    out.push(Cand {
                        mon: m,
                        edge,
                        a,
                        b,
                        face: f,
                        depth: d,
                    });
                }
            }
        }
        out
    }

    fn mac_rect(&self, sel: &Sel) -> RECT {
        let r = self.monitors[sel.c.mon].rect;
        let (s, f, d) = (sel.s, sel.c.face, sel.c.depth);
        match sel.c.edge {
            LEFT => RECT {
                left: r.left - d,
                top: s,
                right: r.left,
                bottom: s + f,
            },
            RIGHT => RECT {
                left: r.right,
                top: s,
                right: r.right + d,
                bottom: s + f,
            },
            TOP => RECT {
                left: s,
                top: r.top - d,
                right: s + f,
                bottom: r.top,
            },
            _ => RECT {
                left: s,
                top: r.bottom,
                right: s + f,
                bottom: r.bottom + d,
            },
        }
    }

    /// Nearest snapped placement for a Mac centred at `want` (screen units).
    fn snap(&self, want: (f64, f64), hyst: f64) -> Option<Sel> {
        let cur = self.sel.map(|s| (s.c.mon, s.c.edge, s.c.a));
        let mut best: Option<(f64, Sel)> = None;
        for c in self.candidates() {
            let axis = if c.edge < TOP { want.1 } else { want.0 };
            let sel = place(&c, axis);
            let (x, y) = center(&self.mac_rect(&sel));
            let mut d = ((x - want.0).powi(2) + (y - want.1).powi(2)).sqrt();
            if cur == Some((c.mon, c.edge, c.a)) {
                d -= hyst;
            }
            if best.map_or(true, |(bd, _)| d < bd) {
                best = Some((d, sel));
            }
        }
        best.map(|(_, s)| s)
    }

    fn anchor(&self) -> Option<(RECT, u8, f64)> {
        self.sel.map(|s| {
            (
                self.monitors[s.c.mon].rect,
                s.c.edge,
                s.s as f64 + s.c.face as f64 / 2.0,
            )
        })
    }

    /// Re-derive a valid placement after monitors or Mac size changed.
    fn refit(&mut self, anchor: Option<(RECT, u8, f64)>) {
        self.sel = None;
        if self.monitors.is_empty() {
            return;
        }
        let cands = self.candidates();
        if let Some((rect, edge, axis)) = anchor {
            if let Some(m) = self.monitors.iter().position(|x| same(&x.rect, &rect)) {
                let gap = |c: &Cand| {
                    if axis < c.a as f64 {
                        c.a as f64 - axis
                    } else if axis > c.b as f64 {
                        axis - c.b as f64
                    } else {
                        0.0
                    }
                };
                let best = cands
                    .iter()
                    .filter(|c| c.mon == m && c.edge == edge)
                    .min_by(|x, y| gap(x).total_cmp(&gap(y)));
                if let Some(c) = best {
                    self.sel = Some(place(c, axis));
                    return;
                }
            }
            // Edge or display gone: snap to whatever is nearest the old seam.
            let p = match edge {
                LEFT => (rect.left as f64, axis),
                RIGHT => (rect.right as f64, axis),
                TOP => (axis, rect.top as f64),
                _ => (axis, rect.bottom as f64),
            };
            self.sel = self.snap(p, 0.0);
            if self.sel.is_some() {
                return;
            }
        }
        // Default: right of the rightmost display (prefer primary, then top).
        let rightmost = (0..self.monitors.len())
            .max_by_key(|&i| {
                let m = &self.monitors[i];
                (m.rect.right, m.primary, -m.rect.top)
            })
            .unwrap_or(0);
        let best = cands
            .iter()
            .filter(|c| c.mon == rightmost && c.edge == RIGHT)
            .max_by_key(|c| c.b - c.a)
            .or_else(|| cands.first());
        self.sel = best.map(|c| place(c, (c.a + c.b + 1) as f64 / 2.0));
    }

    fn save(&self) {
        let (Some(sel), Some(path)) = (self.sel, store_path()) else {
            return;
        };
        let r = self.monitors[sel.c.mon].rect;
        let text = format!(
            "1 {} {} {} {} {} {} {} {}\n",
            self.mac_w,
            r.left,
            r.top,
            r.right,
            r.bottom,
            sel.c.edge,
            sel.s,
            sel.s + sel.c.face - 1
        );
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(path, text);
    }

    fn placement(&self) -> Option<Placement> {
        self.sel.map(|s| Placement {
            rect: self.monitors[s.c.mon].rect,
            edge: s.c.edge,
            // The whole free run of the edge hands over, not just the part the
            // Mac's drawn footprint covers.
            start: s.c.a,
            end: s.c.b,
        })
    }

    fn map_area(w: i32, h: i32) -> RECT {
        RECT {
            left: 0,
            top: 0,
            right: w,
            bottom: h - px(32),
        }
    }

    fn view(&self, w: i32, h: i32) -> Option<View> {
        let first = self.monitors.first()?;
        let mut u = first.rect;
        for m in &self.monitors {
            u.left = u.left.min(m.rect.left);
            u.top = u.top.min(m.rect.top);
            u.right = u.right.max(m.rect.right);
            u.bottom = u.bottom.max(m.rect.bottom);
        }
        // Leave room for the Mac on every side so the map never reflows mid-drag.
        let (mw, mh) = (self.mac_w as f64, mac_h(self.mac_w) as f64);
        let (x0, y0) = (u.left as f64 - mw, u.top as f64 - mh);
        let (x1, y1) = (u.right as f64 + mw, u.bottom as f64 + mh);
        let area = deflate(Self::map_area(w, h), px(14));
        let (aw, ah) = (
            (area.right - area.left) as f64,
            (area.bottom - area.top) as f64,
        );
        let scale = (aw / (x1 - x0)).min(ah / (y1 - y0));
        if !(scale.is_finite() && scale > 0.0) {
            return None;
        }
        Some(View {
            bx: x0,
            by: y0,
            scale,
            ox: area.left as f64 + (aw - (x1 - x0) * scale) / 2.0,
            oy: area.top as f64 + (ah - (y1 - y0) * scale) / 2.0,
        })
    }

    unsafe fn client_size(hwnd: HWND) -> (i32, i32) {
        let mut rc: RECT = zeroed();
        GetClientRect(hwnd, &mut rc);
        (rc.right, rc.bottom)
    }

    unsafe fn mac_client(&self, hwnd: HWND) -> Option<(View, RECT)> {
        let (w, h) = Self::client_size(hwnd);
        let v = self.view(w, h)?;
        let r = v.rect(&self.mac_rect(self.sel.as_ref()?));
        Some((v, r))
    }

    unsafe fn draw(&self, hdc: HDC, w: i32, h: i32, enabled: bool) {
        style::fill(
            hdc,
            RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            },
            style::SURFACE(),
        );
        SetBkMode(hdc, TRANSPARENT as _);

        let map = Self::map_area(w, h);
        style::round_rect(hdc, map, px(6), Some(style::SUNKEN()), Some((style::HAIRLINE(), 1.0)));

        let footer = h - px(26);
        let status_rc = RECT {
            left: px(2),
            top: footer,
            right: w * 2 / 3,
            bottom: h,
        };
        let hint_rc = RECT {
            left: w * 2 / 3,
            top: footer,
            right: w - px(2),
            bottom: h,
        };
        let hint = if !enabled {
            "Locked while sharing"
        } else if self.drag.is_some() {
            "Release to attach to the highlighted edge"
        } else {
            "Drag to any free edge \u{00B7} scroll to resize"
        };
        style::text(
            hdc,
            hint,
            hint_rc,
            style::MUTED(),
            self.fonts[F_SMALL],
            DT_RIGHT | DT_VCENTER,
        );

        let Some(v) = self.view(w, h) else {
            style::text(
                hdc,
                "No displays detected",
                map,
                style::MUTED(),
                self.fonts[F_SMALL],
                DT_CENTER | DT_VCENTER,
            );
            return;
        };

        // Displays.
        let radius = px(4);
        for (i, m) in self.monitors.iter().enumerate() {
            let r = deflate(v.rect(&m.rect), px(2));
            let chosen = self.sel.map_or(false, |s| s.c.mon == i);
            let border = if chosen && enabled {
                (style::ACCENT(), style::pxf(2.0))
            } else {
                (style::BORDER(), style::pxf(1.0))
            };
            style::round_rect(hdc, r, radius, Some(style::SURFACE()), Some(border));

            let rh = r.bottom - r.top;
            let cy = (r.top + r.bottom) / 2;
            let inner = deflate(r, px(4));
            let id = format!("{}", i + 1);
            let dims = format!(
                "{} \u{00D7} {}",
                m.rect.right - m.rect.left,
                m.rect.bottom - m.rect.top
            );
            if rh >= px(72) {
                let top = cy - if m.primary { px(36) } else { px(24) };
                style::text(
                    hdc,
                    &id,
                    RECT {
                        top,
                        bottom: top + px(30),
                        ..inner
                    },
                    style::INK(),
                    self.fonts[F_ID],
                    DT_CENTER | DT_VCENTER,
                );
                style::text(
                    hdc,
                    &dims,
                    RECT {
                        top: top + px(30),
                        bottom: top + px(48),
                        ..inner
                    },
                    style::MUTED(),
                    self.fonts[F_SMALL],
                    DT_CENTER | DT_VCENTER,
                );
                if m.primary {
                    style::text(
                        hdc,
                        "Primary",
                        RECT {
                            top: top + px(48),
                            bottom: top + px(66),
                            ..inner
                        },
                        style::MUTED(),
                        self.fonts[F_SMALL],
                        DT_CENTER | DT_VCENTER,
                    );
                }
            } else {
                style::text(
                    hdc,
                    &id,
                    inner,
                    style::INK(),
                    self.fonts[F_STRONG],
                    DT_CENTER | DT_VCENTER,
                );
            }
        }

        let active = enabled && (self.drag.is_some() || self.hover);

        // Every attachable edge, while the user is interacting.
        if active {
            let inset = px(5);
            for c in self.candidates() {
                let r = self.monitors[c.mon].rect;
                let (x0, y0, x1, y1) = match c.edge {
                    LEFT => (
                        v.x(r.left),
                        v.y(c.a) + inset,
                        v.x(r.left),
                        v.y(c.b + 1) - inset,
                    ),
                    RIGHT => (
                        v.x(r.right),
                        v.y(c.a) + inset,
                        v.x(r.right),
                        v.y(c.b + 1) - inset,
                    ),
                    TOP => (
                        v.x(c.a) + inset,
                        v.y(r.top),
                        v.x(c.b + 1) - inset,
                        v.y(r.top),
                    ),
                    _ => (
                        v.x(c.a) + inset,
                        v.y(r.bottom),
                        v.x(c.b + 1) - inset,
                        v.y(r.bottom),
                    ),
                };
                style::line(hdc, x0, y0, x1, y1, style::ACCENT_SOFT(), style::pxf(3.0), 255);
            }
        }

        let Some(sel) = self.sel else {
            style::text(
                hdc,
                "No free display edge for the MacBook",
                status_rc,
                style::MUTED(),
                self.fonts[F_SMALL],
                DT_LEFT | DT_VCENTER,
            );
            return;
        };

        // Active seam.
        let pr = self.monitors[sel.c.mon].rect;
        let (s, e) = (sel.c.a, sel.c.b + 1);
        let inset = px(3);
        let (x0, y0, x1, y1) = match sel.c.edge {
            LEFT => (v.x(pr.left), v.y(s) + inset, v.x(pr.left), v.y(e) - inset),
            RIGHT => (v.x(pr.right), v.y(s) + inset, v.x(pr.right), v.y(e) - inset),
            TOP => (v.x(s) + inset, v.y(pr.top), v.x(e) - inset, v.y(pr.top)),
            _ => (v.x(s) + inset, v.y(pr.bottom), v.x(e) - inset, v.y(pr.bottom)),
        };
        let seam = if enabled { style::SEAM() } else { style::LOCKED_DARK() };

        // MacBook.
        let mr = deflate(v.rect(&self.mac_rect(&sel)), px(2));
        let lifted = self.hover || self.drag.is_some();
        let (body, screen) = if enabled {
            (
                if lifted { style::ACCENT_HOVER() } else { style::ACCENT() },
                style::ACCENT_SCREEN(),
            )
        } else {
            (style::LOCKED(), style::LOCKED_SOFT())
        };
        style::round_rect(hdc, mr, px(5), Some(body), None);
        let sr = deflate(mr, px(4));
        if sr.right - sr.left > px(12) && sr.bottom - sr.top > px(12) {
            style::round_rect(hdc, sr, px(3), Some(screen), None);
            let cx = (mr.left + mr.right) / 2;
            style::round_rect(
                hdc,
                RECT {
                    left: cx - px(3),
                    top: mr.top + px(1),
                    right: cx + px(3),
                    bottom: mr.top + px(3),
                },
                px(1),
                Some(body),
                None,
            );
        }
        let mw = mr.right - mr.left;
        let mh = mr.bottom - mr.top;
        let label = if mw >= px(76) { "MacBook" } else { "Mac" };
        if mh >= px(48) && enabled && lifted {
            let cy = (mr.top + mr.bottom) / 2;
            style::text(
                hdc,
                label,
                RECT {
                    top: cy - px(18),
                    bottom: cy + px(1),
                    ..sr
                },
                style::rgb(255, 255, 255),
                self.fonts[F_MAC],
                DT_CENTER | DT_VCENTER,
            );
            style::text(
                hdc,
                "scroll to resize",
                RECT {
                    top: cy + px(1),
                    bottom: cy + px(17),
                    ..sr
                },
                style::rgb(228, 230, 255),
                self.fonts[F_TINY],
                DT_CENTER | DT_VCENTER,
            );
        } else {
            style::text(
                hdc,
                label,
                sr,
                style::rgb(255, 255, 255),
                self.fonts[F_MAC],
                DT_CENTER | DT_VCENTER,
            );
        }

        style::line(hdc, x0, y0, x1, y1, seam, style::pxf(4.0), 255);

        // Placement summary.
        let axis = if sel.c.edge < TOP { "y" } else { "x" };
        let full = if sel.c.edge < TOP {
            pr.bottom - pr.top
        } else {
            pr.right - pr.left
        };
        let status = format!(
            "{}MacBook {} display {}  \u{00B7}  switches anywhere on {} {}\u{2013}{} ({} of {} px)",
            if enabled { "" } else { "Locked \u{2014} " },
            edge_name(sel.c.edge),
            sel.c.mon + 1,
            axis,
            s,
            e - 1,
            e - s,
            full
        );
        style::text(
            hdc,
            &status,
            status_rc,
            if enabled { style::INK_2() } else { style::MUTED() },
            self.fonts[F_SMALL],
            DT_LEFT | DT_VCENTER,
        );
    }
}

thread_local! {
    static STATES: RefCell<Vec<(HWND, Rc<RefCell<State>>)>> = const { RefCell::new(Vec::new()) };
}

fn state(hwnd: HWND) -> Option<Rc<RefCell<State>>> {
    STATES.with(|s| {
        s.borrow()
            .iter()
            .find(|(h, _)| *h == hwnd)
            .map(|(_, p)| p.clone())
    })
}

fn lparam_point(l: LPARAM) -> (i32, i32) {
    (
        (l & 0xffff) as u16 as i16 as i32,
        ((l >> 16) & 0xffff) as u16 as i16 as i32,
    )
}

unsafe fn end_drag(hwnd: HWND, st: &mut State) {
    if st.drag.take().is_some() {
        st.save();
        InvalidateRect(hwnd, null(), 0);
    }
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            let p = Rc::new(RefCell::new(State::new()));
            STATES.with(|s| s.borrow_mut().push((hwnd, p)));
            return DefWindowProcW(hwnd, msg, w, l);
        }
        WM_NCDESTROY => {
            STATES.with(|s| s.borrow_mut().retain(|(h, _)| *h != hwnd));
            return DefWindowProcW(hwnd, msg, w, l);
        }
        WM_DISPLAYCHANGE => {
            refresh(hwnd);
            return 0;
        }
        _ => {}
    }
    let Some(cell) = state(hwnd) else {
        return DefWindowProcW(hwnd, msg, w, l);
    };
    // Win32 can re-enter this procedure during SetFocus or ReleaseCapture.
    let Ok(mut guard) = cell.try_borrow_mut() else {
        return DefWindowProcW(hwnd, msg, w, l);
    };
    let st = &mut *guard;
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let (cw, ch) = State::client_size(hwnd);
            let mem = CreateCompatibleDC(hdc);
            let bmp = CreateCompatibleBitmap(hdc, cw.max(1), ch.max(1));
            let old = SelectObject(mem, bmp as HGDIOBJ);
            st.draw(mem, cw, ch, IsWindowEnabled(hwnd) != 0);
            BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
            0
        }
        WM_LBUTTONDOWN => {
            if IsWindowEnabled(hwnd) == 0 {
                return 0;
            }
            let (px, py) = lparam_point(l);
            if let Some((v, r)) = st.mac_client(hwnd) {
                if contains(&r, px, py) {
                    let (mx, my) = v.screen(px, py);
                    let (cx, cy) = center(&st.mac_rect(&st.sel.unwrap()));
                    st.drag = Some((mx - cx, my - cy));
                    st.hover = true;
                    InvalidateRect(hwnd, null(), 0);
                    SetFocus(hwnd);
                    SetCapture(hwnd);
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            let (px, py) = lparam_point(l);
            if let Some(grab) = st.drag {
                let (cw, ch) = State::client_size(hwnd);
                if let Some(v) = st.view(cw, ch) {
                    let (mx, my) = v.screen(px, py);
                    let next = st.snap((mx - grab.0, my - grab.1), style::px(14) as f64 / v.scale);
                    if next.is_some() && next != st.sel {
                        st.sel = next;
                        InvalidateRect(hwnd, null(), 0);
                    }
                }
            } else {
                let over = IsWindowEnabled(hwnd) != 0
                    && st
                        .mac_client(hwnd)
                        .map_or(false, |(_, r)| contains(&r, px, py));
                if over != st.hover {
                    st.hover = over;
                    InvalidateRect(hwnd, null(), 0);
                }
                if !st.tracking {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    st.tracking = TrackMouseEvent(&mut tme) != 0;
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            st.tracking = false;
            if st.hover && st.drag.is_none() {
                st.hover = false;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONUP => {
            end_drag(hwnd, st);
            if GetCapture() == hwnd {
                ReleaseCapture();
            }
            0
        }
        WM_CAPTURECHANGED => {
            if l as HWND != hwnd {
                end_drag(hwnd, st);
            }
            0
        }
        WM_MOUSEWHEEL => {
            let mut pt = POINT {
                x: lparam_point(l).0,
                y: lparam_point(l).1,
            };
            ScreenToClient(hwnd, &mut pt);
            let over = IsWindowEnabled(hwnd) != 0
                && st
                    .mac_client(hwnd)
                    .map_or(false, |(_, r)| contains(&r, pt.x, pt.y));
            if !over {
                return DefWindowProcW(hwnd, msg, w, l);
            }
            st.wheel += ((w >> 16) & 0xffff) as u16 as i16 as i32;
            let steps = st.wheel / 120;
            st.wheel %= 120;
            if steps != 0 {
                let width = (st.mac_w as f64 * 1.1f64.powi(steps)).round() as i32;
                let width = width.clamp(MIN_MAC_W, MAX_MAC_W);
                if width != st.mac_w {
                    let anchor = st.anchor();
                    st.mac_w = width;
                    st.refit(anchor);
                    if st.drag.is_none() {
                        st.save();
                    }
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_SETCURSOR => {
            if IsWindowEnabled(hwnd) != 0 && (w as HWND) == hwnd {
                let mut pt: POINT = zeroed();
                GetCursorPos(&mut pt);
                ScreenToClient(hwnd, &mut pt);
                let over = st.drag.is_some()
                    || st
                        .mac_client(hwnd)
                        .map_or(false, |(_, r)| contains(&r, pt.x, pt.y));
                if over {
                    SetCursor(LoadCursorW(null_mut(), IDC_SIZEALL));
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, w, l)
        }
        WM_ENABLE => {
            if w == 0 {
                st.hover = false;
                end_drag(hwnd, st);
                if GetCapture() == hwnd {
                    ReleaseCapture();
                }
            }
            InvalidateRect(hwnd, null(), 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

/// Create the visible monitor-map child at `(x, y)` sized `w × h` in `parent`.
pub unsafe fn create(parent: HWND, x: i32, y: i32, w: i32, h: i32) -> HWND {
    let class: Vec<u16> = CLASS.encode_utf16().chain([0]).collect();
    let instance = GetModuleHandleW(null_mut());
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(procedure),
        hInstance: instance,
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        lpszClassName: class.as_ptr(),
        ..zeroed()
    };
    // Fails harmlessly when already registered.
    RegisterClassW(&wc);
    CreateWindowExW(
        0,
        class.as_ptr(),
        null(),
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
        x,
        y,
        w,
        h,
        parent,
        null_mut(),
        instance,
        null_mut(),
    )
}

/// Re-read the monitor layout (call on WM_DISPLAYCHANGE) and repaint.
pub unsafe fn refresh(child: HWND) {
    let Some(cell) = state(child) else { return };
    let Ok(mut st) = cell.try_borrow_mut() else {
        return;
    };
    if st.drag.take().is_some() && GetCapture() == child {
        ReleaseCapture();
    }
    let anchor = st.anchor();
    st.monitors = enumerate();
    st.refit(anchor);
    InvalidateRect(child, null(), 0);
}

/// The current selection: the PC display the Mac is attached to, the edge,
/// and the inclusive seam range in absolute screen coordinates.
pub unsafe fn placement(child: HWND) -> Option<Placement> {
    state(child)?.try_borrow().ok()?.placement()
}
