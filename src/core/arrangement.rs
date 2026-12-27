//! Symmetric arrangement: both machines' displays placed in one world plane.
//!
//! Each machine reports its displays in its own native desktop coordinates.
//! The shared `Doc` only stores where each machine sits in the world
//! (`world = native * scale + offset`). Every place where a display of one
//! machine touches a display of the other is a seam, usable in both
//! directions. Both peers derive identical seams from identical inputs.

use super::proto::{Display, Doc, Placement};

/// Smallest shared edge, in world units, that the snapping accepts.
const MIN_CONTACT: f64 = 120.0;
/// Two edges closer than this (world units) touch.
const TOUCH: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
    Top,
    Bottom,
}

impl Side {
    pub const ALL: [Side; 4] = [Side::Left, Side::Right, Side::Top, Side::Bottom];

    pub fn opposite(self) -> Side {
        match self {
            Side::Left => Side::Right,
            Side::Right => Side::Left,
            Side::Top => Side::Bottom,
            Side::Bottom => Side::Top,
        }
    }
    /// True when the side runs horizontally (its along-axis is x).
    pub fn horizontal(self) -> bool {
        matches!(self, Side::Top | Side::Bottom)
    }
}

/// A machine as known locally: id, name and live display list.
#[derive(Debug, Clone, PartialEq)]
pub struct Machine {
    pub id: u64,
    pub name: String,
    pub displays: Vec<Display>,
    pub scale_hint: f64,
    /// `keymap::Os` of this machine, if known.
    pub os: Option<super::keymap::Os>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorldRect {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

impl WorldRect {
    pub fn of(d: &Display, p: &Placement) -> Self {
        WorldRect {
            x0: d.x as f64 * p.scale + p.x,
            y0: d.y as f64 * p.scale + p.y,
            x1: (d.x + d.w) as f64 * p.scale + p.x,
            y1: (d.y + d.h) as f64 * p.scale + p.y,
        }
    }
    pub fn overlaps(&self, o: &WorldRect) -> bool {
        self.x0 < o.x1 - TOUCH
            && self.x1 > o.x0 + TOUCH
            && self.y0 < o.y1 - TOUCH
            && self.y1 > o.y0 + TOUCH
    }
    pub fn union(&self, o: &WorldRect) -> WorldRect {
        WorldRect {
            x0: self.x0.min(o.x0),
            y0: self.y0.min(o.y0),
            x1: self.x1.max(o.x1),
            y1: self.y1.max(o.y1),
        }
    }
    pub fn center(&self) -> (f64, f64) {
        ((self.x0 + self.x1) / 2.0, (self.y0 + self.y1) / 2.0)
    }
    fn edge(&self, side: Side) -> f64 {
        match side {
            Side::Left => self.x0,
            Side::Right => self.x1,
            Side::Top => self.y0,
            Side::Bottom => self.y1,
        }
    }
    fn span(&self, side: Side) -> (f64, f64) {
        if side.horizontal() {
            (self.x0, self.x1)
        } else {
            (self.y0, self.y1)
        }
    }
}

/// One handoff seam seen from the local machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seam {
    pub local: usize,
    pub side: Side,
    /// Half-open along-axis range on the local display, native units.
    pub local_range: (i32, i32),
    pub remote: usize,
    /// Half-open along-axis range on the remote display's opposite side.
    pub remote_range: (i32, i32),
}

/// Native along-axis span of a display side.
fn native_span(d: &Display, side: Side) -> (i32, i32) {
    if side.horizontal() {
        (d.x, d.x + d.w)
    } else {
        (d.y, d.y + d.h)
    }
}

/// Last native pixel row/column on a side.
pub fn boundary(d: &Display, side: Side) -> i32 {
    match side {
        Side::Left => d.x,
        Side::Right => d.x + d.w - 1,
        Side::Top => d.y,
        Side::Bottom => d.y + d.h - 1,
    }
}

/// Distance of a point from a side, positive inside the display.
pub fn inward(d: &Display, side: Side, (x, y): (i32, i32)) -> i32 {
    match side {
        Side::Left => x - d.x,
        Side::Right => d.x + d.w - 1 - x,
        Side::Top => y - d.y,
        Side::Bottom => d.y + d.h - 1 - y,
    }
}

pub fn contains(d: &Display, (x, y): (i32, i32)) -> bool {
    x >= d.x && x < d.x + d.w && y >= d.y && y < d.y + d.h
}

/// Parts of a side not shared with another display of the same machine.
fn exposed(displays: &[Display], i: usize, side: Side) -> Vec<(i32, i32)> {
    let d = &displays[i];
    let (lo, hi) = native_span(d, side);
    let b = boundary(d, side);
    let mut blocked: Vec<(i32, i32)> = displays
        .iter()
        .enumerate()
        .filter(|(j, _)| *j != i)
        .filter(|(_, n)| {
            // The neighbour's facing boundary sits one pixel beyond ours.
            let facing = boundary(n, side.opposite());
            match side {
                Side::Left | Side::Top => facing == b - 1,
                Side::Right | Side::Bottom => facing == b + 1,
            }
        })
        .map(|(_, n)| {
            let (a, z) = native_span(n, side);
            (a.max(lo), z.min(hi))
        })
        .filter(|(a, z)| a < z)
        .collect();
    blocked.sort();
    let mut out = Vec::new();
    let mut cur = lo;
    for (a, z) in blocked {
        if a > cur {
            out.push((cur, a));
        }
        cur = cur.max(z);
    }
    if cur < hi {
        out.push((cur, hi));
    }
    out
}

/// Clip a span to the exposed run of a side it overlaps most.
fn clip_exposed(
    displays: &[Display],
    i: usize,
    side: Side,
    span: (i32, i32),
) -> Option<(i32, i32)> {
    exposed(displays, i, side)
        .into_iter()
        .map(|(a, z)| (a.max(span.0), z.min(span.1)))
        .filter(|(a, z)| a < z)
        .max_by_key(|(a, z)| z - a)
}

struct Contact {
    local: usize,
    side: Side,
    remote: usize,
    local_span: (i32, i32),
    remote_span: (i32, i32),
}

fn to_native(world: f64, offset: f64, scale: f64) -> i32 {
    ((world - offset) / scale).round() as i32
}

/// Every seam between `local` and `remote` under `doc`, from the local view.
///
/// A contact that is alone on its exposed run widens to the whole run on that
/// side, so the full free edge hands over (as the original Windows map did).
pub fn seams(doc: &Doc, local: &Machine, remote: &Machine) -> Vec<Seam> {
    let (Some(lp), Some(rp)) = (doc.placement(local.id), doc.placement(remote.id)) else {
        return Vec::new();
    };
    let mut contacts = Vec::new();
    for (li, ld) in local.displays.iter().enumerate() {
        let lw = WorldRect::of(ld, lp);
        for (ri, rd) in remote.displays.iter().enumerate() {
            let rw = WorldRect::of(rd, rp);
            for side in Side::ALL {
                if (lw.edge(side) - rw.edge(side.opposite())).abs() > TOUCH {
                    continue;
                }
                let (a0, a1) = lw.span(side);
                let (b0, b1) = rw.span(side);
                let (s0, s1) = (a0.max(b0), a1.min(b1));
                if s1 - s0 < 1.0 {
                    continue;
                }
                let (lo, ro) = if side.horizontal() {
                    (lp.x, rp.x)
                } else {
                    (lp.y, rp.y)
                };
                // Only exposed parts of a side can hand over: elsewhere the
                // pointer continues onto a neighbouring display of its own.
                let Some(local_span) = clip_exposed(
                    &local.displays,
                    li,
                    side,
                    (to_native(s0, lo, lp.scale), to_native(s1, lo, lp.scale)),
                ) else {
                    continue;
                };
                let Some(remote_span) = clip_exposed(
                    &remote.displays,
                    ri,
                    side.opposite(),
                    (to_native(s0, ro, rp.scale), to_native(s1, ro, rp.scale)),
                ) else {
                    continue;
                };
                if local_span.0 < local_span.1 && remote_span.0 < remote_span.1 {
                    contacts.push(Contact {
                        local: li,
                        side,
                        remote: ri,
                        local_span,
                        remote_span,
                    });
                }
            }
        }
    }
    let widen = |displays: &[Display], i: usize, side: Side, span: (i32, i32), alone: bool| {
        if !alone {
            return span;
        }
        exposed(displays, i, side)
            .into_iter()
            .find(|(a, z)| *a <= span.0 && span.1 <= *z)
            .unwrap_or(span)
    };
    let run_of = |displays: &[Display], i: usize, side: Side, span: (i32, i32)| {
        exposed(displays, i, side)
            .into_iter()
            .find(|(a, z)| *a <= span.0 && span.1 <= *z)
    };
    contacts
        .iter()
        .map(|c| {
            let local_run = run_of(&local.displays, c.local, c.side, c.local_span);
            let local_alone = contacts
                .iter()
                .filter(|o| {
                    o.local == c.local
                        && o.side == c.side
                        && run_of(&local.displays, o.local, o.side, o.local_span) == local_run
                })
                .count()
                == 1;
            let rside = c.side.opposite();
            let remote_run = run_of(&remote.displays, c.remote, rside, c.remote_span);
            let remote_alone = contacts
                .iter()
                .filter(|o| {
                    o.remote == c.remote
                        && o.side == c.side
                        && run_of(&remote.displays, o.remote, rside, o.remote_span) == remote_run
                })
                .count()
                == 1;
            Seam {
                local: c.local,
                side: c.side,
                local_range: widen(&local.displays, c.local, c.side, c.local_span, local_alone),
                remote: c.remote,
                remote_range: widen(
                    &remote.displays,
                    c.remote,
                    rside,
                    c.remote_span,
                    remote_alone,
                ),
            }
        })
        .collect()
}

impl Seam {
    /// Maps a local along-axis coordinate to the remote entry point, `inset`
    /// pixels inside the remote display.
    pub fn cross(&self, along: i32, remote: &Display, inset: i32) -> (i32, i32) {
        let (a0, a1) = self.local_range;
        let (b0, b1) = self.remote_range;
        let f = (along - a0) as f64 / ((a1 - a0 - 1).max(1)) as f64;
        let to = b0 + (f.clamp(0.0, 1.0) * (b1 - b0 - 1).max(0) as f64).round() as i32;
        let rside = self.side.opposite();
        let b = boundary(remote, rside);
        let axis = match rside {
            Side::Left | Side::Top => b + inset,
            Side::Right | Side::Bottom => b - inset,
        };
        if rside.horizontal() {
            (to, axis)
        } else {
            (axis, to)
        }
    }

    /// The along-axis coordinate of `pt` if it lies within this seam's range.
    pub fn along(&self, pt: (i32, i32)) -> Option<i32> {
        let v = if self.side.horizontal() { pt.0 } else { pt.1 };
        (self.local_range.0..self.local_range.1)
            .contains(&v)
            .then_some(v)
    }
}

/// Default placement of `machine` with the given scale at the origin.
pub fn default_placement(machine: &Machine) -> Placement {
    Placement {
        machine: machine.id,
        scale: machine.scale_hint,
        x: 0.0,
        y: 0.0,
    }
}

/// World rectangles of a machine under a placement.
pub fn world(machine: &Machine, p: &Placement) -> Vec<WorldRect> {
    machine
        .displays
        .iter()
        .map(|d| WorldRect::of(d, p))
        .collect()
}

/// Snap `mover` so that it touches `fixed` as close as possible to the
/// wanted offset, without overlapping. Returns the snapped offset.
pub fn snap(
    fixed: &Machine,
    fixed_p: &Placement,
    mover: &Machine,
    scale: f64,
    want: (f64, f64),
) -> Option<(f64, f64)> {
    let fixed_rects = world(fixed, fixed_p);
    let mut best: Option<(f64, (f64, f64))> = None;
    for a in &fixed_rects {
        for d in &mover.displays {
            // The mover display's native rect scaled, relative to the group offset.
            let (bx0, by0) = (d.x as f64 * scale, d.y as f64 * scale);
            let (bw, bh) = (d.w as f64 * scale, d.h as f64 * scale);
            for side in Side::ALL {
                let (aw, ah) = (a.x1 - a.x0, a.y1 - a.y0);
                let need = |own: f64, other: f64| MIN_CONTACT.min(own.min(other) * 0.5);
                let off = match side {
                    Side::Left | Side::Right => {
                        let ox = if side == Side::Left {
                            a.x0 - bw - bx0
                        } else {
                            a.x1 - bx0
                        };
                        let n = need(ah, bh);
                        let lo = a.y0 + n - bh - by0;
                        let hi = a.y1 - n - by0;
                        if lo > hi {
                            continue;
                        }
                        (ox, want.1.clamp(lo, hi))
                    }
                    Side::Top | Side::Bottom => {
                        let oy = if side == Side::Top {
                            a.y0 - bh - by0
                        } else {
                            a.y1 - by0
                        };
                        let n = need(aw, bw);
                        let lo = a.x0 + n - bw - bx0;
                        let hi = a.x1 - n - bx0;
                        if lo > hi {
                            continue;
                        }
                        (want.0.clamp(lo, hi), oy)
                    }
                };
                let p = Placement {
                    machine: mover.id,
                    scale,
                    x: off.0,
                    y: off.1,
                };
                let moved = world(mover, &p);
                if moved
                    .iter()
                    .any(|m| fixed_rects.iter().any(|f| m.overlaps(f)))
                {
                    continue;
                }
                let dist = (off.0 - want.0).hypot(off.1 - want.1);
                if best.is_none_or(|(b, _)| dist < b) {
                    best = Some((dist, off));
                }
            }
        }
    }
    best.map(|(_, o)| o)
}

/// A fresh document: `local` at its default place, `remote` to its right.
pub fn initial_doc(local: &Machine, remote: &Machine, author: u64) -> Doc {
    let lp = default_placement(local);
    let scale = remote.scale_hint;
    // A laptop can reconnect while the dock is still enumerating screens.
    // Avoid creating an unbounded offset for an empty display group.
    let right = world(local, &lp)
        .iter()
        .map(|r| r.x1)
        .reduce(f64::max)
        .unwrap_or(0.0);
    let mid = world(local, &lp)
        .iter()
        .find(|_| true)
        .map(|r| r.center().1)
        .unwrap_or(0.0);
    let bounds = remote_bounds(remote, scale);
    let want = (right + 1.0e6, mid - (bounds.1 / 2.0));
    let (x, y) = snap(local, &lp, remote, scale, want).unwrap_or((right, 0.0));
    Doc {
        version: 1,
        author,
        placements: vec![
            lp,
            Placement {
                machine: remote.id,
                scale,
                x,
                y,
            },
        ],
    }
}

/// Size of a machine's display group at a scale.
fn remote_bounds(m: &Machine, scale: f64) -> (f64, f64) {
    let p = Placement {
        machine: m.id,
        scale,
        x: 0.0,
        y: 0.0,
    };
    world(m, &p)
        .into_iter()
        .reduce(|a, b| a.union(&b))
        .map(|r| (r.x1 - r.x0, r.y1 - r.y0))
        .unwrap_or((0.0, 0.0))
}

/// Make `doc` valid for the current displays: add missing placements and
/// re-snap the remote machine if it no longer touches or now overlaps.
/// Returns true if the document changed.
pub fn repair(doc: &mut Doc, local: &Machine, remote: &Machine) -> bool {
    let mut changed = false;
    if doc.placement(local.id).is_none() {
        doc.placements.push(default_placement(local));
        changed = true;
    }
    if doc.placement(remote.id).is_none() {
        let fresh = initial_doc(local, remote, doc.author);
        doc.placements.retain(|p| p.machine != remote.id);
        let lp = *doc.placement(local.id).unwrap();
        let mut rp = *fresh.placement(remote.id).unwrap();
        // Keep the remote relative to wherever the local machine is placed.
        rp.x += lp.x;
        rp.y += lp.y;
        doc.placements.push(rp);
        changed = true;
    }
    doc.placements
        .retain(|p| p.machine == local.id || p.machine == remote.id);
    if local.displays.is_empty() || remote.displays.is_empty() {
        return changed;
    }
    let lp = *doc.placement(local.id).unwrap();
    let rp = *doc.placement(remote.id).unwrap();
    // A hot-plugged display can leave the groups overlapping while a seam survives.
    let overlapping = world(remote, &rp)
        .iter()
        .any(|r| world(local, &lp).iter().any(|l| r.overlaps(l)));
    if !overlapping && !seams(doc, local, remote).is_empty() {
        return changed;
    }
    if let Some((x, y)) = snap(local, &lp, remote, rp.scale, (rp.x, rp.y)) {
        let p = doc.placement_mut(remote.id).unwrap();
        p.x = x;
        p.y = y;
        changed = true;
    }
    changed
}
