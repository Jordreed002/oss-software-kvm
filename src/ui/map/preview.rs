//! Read-only seam inspection. This module has no engine or platform handle.

use super::{Group, Palette, View};
use crate::core::arrangement::{self, Seam, Side};
use eframe::egui::{vec2, Align2, FontId, Painter, Pos2, Rect, Stroke};

use crate::core::engine::INSET as ENTRY_INSET;
const HIT_RADIUS: f32 = 9.0;

pub(super) struct Route {
    side: Side,
    from: Pos2,
    to: Pos2,
    local_number: usize,
    pub(super) peer_number: usize,
    pub(super) entry: (i32, i32),
}

/// Edges can widen independently on either computer. Prefer a local hit
/// where the markings overlap. Over a peer-only extension, project the
/// hovered fraction back onto the corresponding local range first.
pub(super) fn route(
    view: View,
    local: &Group<'_>,
    peer: &Group<'_>,
    seams: &[Seam],
    pos: Pos2,
) -> Option<Route> {
    let mut best = None;
    let mut closest = (HIT_RADIUS * HIT_RADIUS, false, false);
    for seam in seams {
        let Some(ld) = local.machine.displays.get(seam.local) else {
            continue;
        };
        let Some(rd) = peer.machine.displays.get(seam.remote) else {
            continue;
        };
        let side = seam.side;
        let here = view.segment(ld, local.placement, side, seam.local_range);
        let there = view.segment(rd, peer.placement, side.opposite(), seam.remote_range);
        let axis = |pt: Pos2| if side.horizontal() { pt.x } else { pt.y };
        // Two adjacent markings share an endpoint. Only the second seam
        // contains it in the engine's half-open coordinate ranges.
        let score = |[a, b]: [Pos2; 2], remote| {
            (
                Rect::from_two_pos(a, b).distance_sq_to_pos(pos),
                remote,
                !(axis(a)..axis(b)).contains(&axis(pos)),
            )
        };
        let (a, b) = (score(here, false), score(there, true));
        let hit = if a <= b { a } else { b };
        if hit >= closest {
            continue;
        }
        let [start, end] = if hit.1 { there } else { here };
        let length = axis(end) - axis(start);
        let (lo, hi) = seam.local_range;
        if length <= 0.0 || lo >= hi {
            continue;
        }
        let fraction = ((axis(pos) - axis(start)) / length).clamp(0.0, 1.0);
        let along = lo
            + ((hi - lo) as f32 * fraction)
                .floor()
                .min((hi - lo - 1) as f32) as i32;
        let boundary = arrangement::boundary(ld, side);
        let origin = if side.horizontal() {
            (along, boundary)
        } else {
            (boundary, along)
        };
        let entry = seam.cross(along, rd, ENTRY_INSET);
        closest = hit;
        best = Some(Route {
            side,
            from: view.native(local.placement, origin),
            to: view.native(peer.placement, entry),
            local_number: local.numbers[seam.local],
            peer_number: peer.numbers[seam.remote],
            entry,
        });
    }
    best
}

pub(super) fn draw(painter: &Painter, p: &Palette, area: Rect, route: Option<Route>) {
    let Some(route) = route else { return };
    let direction = match route.side {
        Side::Left => -vec2(1.0, 0.0),
        Side::Right => vec2(1.0, 0.0),
        Side::Top => -vec2(0.0, 1.0),
        Side::Bottom => vec2(0.0, 1.0),
    };
    // When both points coincide at map scale, the short arrow still
    // indicates the direction of travel. The ring marks the actual entry.
    let stroke = Stroke::new(2.0, p.ink);
    painter.arrow(route.from - direction * 28.0, direction * 20.0, stroke);
    painter.line_segment([route.from, route.to], stroke);
    painter.circle_filled(route.from, 3.0, p.ink);
    painter.circle_filled(route.to, 6.0, p.card);
    painter.circle_stroke(route.to, 6.0, stroke);
    painter.circle_filled(route.to, 2.5, p.ink);
    let (x, y) = route.entry;
    let (from, to) = (route.local_number, route.peer_number);
    let text = if area.width() >= 300.0 {
        format!("Here {from}  →  Other computer {to}  ·  ({x}, {y})")
    } else {
        format!("{from}  →  {to}  ·  ({x}, {y})")
    };
    painter.text(
        area.center_bottom() - vec2(0.0, 4.0),
        Align2::CENTER_BOTTOM,
        text,
        FontId::proportional(12.5),
        p.ink,
    );
}
