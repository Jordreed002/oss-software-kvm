//! The arrangement map: this machine's displays as the OS reports them and
//! the other machine's displays as one group. Drag the group to any free
//! edge; scroll over it to resize. Orange segments are the seams.

use super::theme::{self, Palette};
use crate::core::{
    arrangement::{self, Machine, Seam, Side, WorldRect},
    engine::{Command, Handle, Snapshot},
    proto::{Display, Placement},
};
use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, CursorIcon, FontId, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui,
};

/// World -> screen transform, frozen while dragging so the view stays put.
#[derive(Clone, Copy)]
struct View {
    origin: (f64, f64),
    scale: f64,
    offset: Pos2,
}

impl View {
    fn fit(bounds: WorldRect, area: Rect) -> View {
        let (w, h) = ((bounds.x1 - bounds.x0).max(1.0), (bounds.y1 - bounds.y0).max(1.0));
        let scale = (area.width() as f64 / w).min(area.height() as f64 / h);
        let used = vec2((w * scale) as f32, (h * scale) as f32);
        View {
            origin: (bounds.x0, bounds.y0),
            scale,
            offset: area.center() - used / 2.0,
        }
    }
    fn pos(&self, x: f64, y: f64) -> Pos2 {
        pos2(
            self.offset.x + ((x - self.origin.0) * self.scale) as f32,
            self.offset.y + ((y - self.origin.1) * self.scale) as f32,
        )
    }
    fn rect(&self, r: &WorldRect) -> Rect {
        Rect::from_min_max(self.pos(r.x0, r.y0), self.pos(r.x1, r.y1))
    }
    fn world_delta(&self, d: egui::Vec2) -> (f64, f64) {
        (d.x as f64 / self.scale, d.y as f64 / self.scale)
    }
}

#[derive(Default)]
pub struct Map {
    drag: Option<Drag>,
}

struct Drag {
    view: View,
    start: Placement,
    preview: Placement,
}

fn bounds(rects: impl Iterator<Item = WorldRect>) -> Option<WorldRect> {
    rects.reduce(|a, b| a.union(&b))
}

/// World position of a native along-axis range on a display side.
fn side_segment(d: &Display, p: &Placement, side: Side, range: (i32, i32)) -> [(f64, f64); 2] {
    let r = WorldRect::of(d, p);
    let a = |v: i32| v as f64 * p.scale + if side.horizontal() { p.x } else { p.y };
    let (s0, s1) = (a(range.0), a(range.1));
    match side {
        Side::Left => [(r.x0, s0), (r.x0, s1)],
        Side::Right => [(r.x1, s0), (r.x1, s1)],
        Side::Top => [(s0, r.y0), (s1, r.y0)],
        Side::Bottom => [(s0, r.y1), (s1, r.y1)],
    }
}

impl Map {
    pub fn show(&mut self, ui: &mut Ui, s: &Snapshot, engine: &Handle, editable: bool, peer_name: Option<&str>) {
        let p = theme::palette(ui.ctx());
        let size = vec2(ui.available_width(), ui.available_height().max(160.0));
        let (response, painter) = ui.allocate_painter(size, Sense::click_and_drag());
        let mut area = response.rect.shrink(24.0);
        if let Some(name) = peer_name {
            area.max.y -= 18.0;
            legend(&painter, p, response.rect, name);
        }

        let local_p = s
            .doc
            .as_ref()
            .and_then(|d| d.placement(s.local.id).copied())
            .unwrap_or_else(|| arrangement::default_placement(&s.local));
        let peer = s.peer.as_ref();
        let committed = match (peer, &s.doc) {
            (Some(m), Some(doc)) => doc.placement(m.id).copied(),
            _ => None,
        };
        let peer_p = self.drag.as_ref().map(|d| d.preview).or(committed);

        let local_rects = arrangement::world(&s.local, &local_p);
        let peer_rects = match (peer, peer_p) {
            (Some(m), Some(pp)) => arrangement::world(m, &pp),
            _ => Vec::new(),
        };
        // Not connected: a placeholder below this machine shows where the
        // other computer will go, so the map explains itself.
        let ghost = match (peer, bounds(local_rects.iter().copied())) {
            (None, Some(b)) => {
                let w = (b.x1 - b.x0) * 0.32;
                let h = w * 0.625;
                // Under the main display, kept within the arrangement's width.
                let main = s.local.displays.iter().position(|d| d.primary).and_then(|i| local_rects.get(i));
                let cx = main.map_or((b.x0 + b.x1) / 2.0, |m| (m.x0 + m.x1) / 2.0);
                let cx = cx.clamp(b.x0 + w / 2.0, b.x1 - w / 2.0);
                Some(WorldRect { x0: cx - w / 2.0, y0: b.y1, x1: cx + w / 2.0, y1: b.y1 + h })
            }
            _ => None,
        };
        let Some(all) = bounds(local_rects.iter().chain(peer_rects.iter()).chain(ghost.iter()).copied()) else {
            painter.text(
                response.rect.center(),
                Align2::CENTER_CENTER,
                "No displays detected",
                FontId::proportional(13.0),
                p.muted,
            );
            return;
        };
        let view = self.drag.as_ref().map(|d| d.view).unwrap_or_else(|| View::fit(all, area));

        // This machine's displays.
        // Numbered left to right, top to bottom, so the numbers read in order.
        let mut order: Vec<usize> = (0..local_rects.len()).collect();
        order.sort_by(|&a, &b| {
            let (a, b) = (&local_rects[a], &local_rects[b]);
            (a.x0, a.y0).partial_cmp(&(b.x0, b.y0)).unwrap_or(std::cmp::Ordering::Equal)
        });
        for (n, &i) in order.iter().enumerate() {
            let (d, r) = (&s.local.displays[i], &local_rects[i]);
            let rect = view.rect(r).shrink(1.0);
            painter.rect_filled(rect, CornerRadius::same(3), p.display);
            painter.rect_stroke(rect, CornerRadius::same(3), Stroke::new(1.0, p.display_edge), StrokeKind::Inside);
            let detail = if d.primary { format!("{}×{} · Main", d.w, d.h) } else { format!("{}×{}", d.w, d.h) };
            label(&painter, p, rect, &format!("{}", n + 1), &detail, p.ink, p.muted);
        }

        if let Some(g) = ghost {
            let rect = view.rect(&g).shrink(1.0);
            dashed_rect(&painter, rect.shrink(0.5), Stroke::new(1.0, p.display_edge));
            if rect.height() >= 34.0 {
                painter.text(rect.center() - vec2(0.0, 8.0), Align2::CENTER_CENTER, "Other computer", theme::strong(13.0), p.muted);
                painter.text(
                    rect.center() + vec2(0.0, 10.0),
                    Align2::CENTER_CENTER,
                    "Connect to place it",
                    FontId::proportional(11.0),
                    p.muted,
                );
            }
        }

        // The other machine, as one draggable group.
        let mut group_rect: Option<Rect> = None;
        if let (Some(m), Some(pp)) = (peer, peer_p) {
            for (d, r) in m.displays.iter().zip(&peer_rects) {
                let rect = view.rect(r).shrink(1.0);
                group_rect = Some(group_rect.map_or(rect, |g| g.union(rect)));
                painter.rect_filled(rect, CornerRadius::same(3), p.peer);
                dashed_rect(&painter, rect.shrink(0.5), Stroke::new(1.0, p.peer_edge));
                let _ = d;
            }
            if let Some(g) = group_rect {
                let name = if m.name.is_empty() { "Other computer" } else { &m.name };
                painter.text(
                    g.center(),
                    Align2::CENTER_CENTER,
                    name,
                    theme::strong(13.0),
                    p.ink,
                );
            }

            // Seams: computed from the preview while dragging.
            let seams: Vec<Seam> = if self.drag.is_some() {
                let mut doc = s.doc.clone().unwrap_or(crate::core::proto::Doc {
                    version: 0,
                    author: 0,
                    placements: vec![local_p],
                });
                if let Some(slot) = doc.placement_mut(m.id) {
                    *slot = pp;
                }
                arrangement::seams(&doc, &s.local, m)
            } else {
                s.seams.clone()
            };
            for seam in &seams {
                let ld = &s.local.displays[seam.local];
                let [a, b] = side_segment(ld, &local_p, seam.side, seam.local_range);
                painter.line_segment([view.pos(a.0, a.1), view.pos(b.0, b.1)], Stroke::new(3.0, p.seam));
                if let Some(rd) = m.displays.get(seam.remote) {
                    let [a, b] = side_segment(rd, &pp, seam.side.opposite(), seam.remote_range);
                    painter.line_segment([view.pos(a.0, a.1), view.pos(b.0, b.1)], Stroke::new(3.0, p.seam));
                }
            }
        }

        // Interaction.
        let (Some(m), Some(committed), Some(g)) = (peer, committed, group_rect) else {
            if self.drag.take().is_some() {
                engine.send(Command::Dragging(false));
            }
            return;
        };
        if !editable {
            if self.drag.take().is_some() {
                engine.send(Command::Dragging(false));
            }
            return;
        }
        let hover = response.hover_pos().is_some_and(|h| g.contains(h));
        if hover || self.drag.is_some() {
            ui.ctx().set_cursor_icon(if self.drag.is_some() {
                CursorIcon::Grabbing
            } else {
                CursorIcon::Grab
            });
        }
        if response.drag_started() && response.interact_pointer_pos().is_some_and(|h| g.contains(h)) {
            self.drag = Some(Drag {
                view,
                start: committed,
                preview: committed,
            });
            engine.send(Command::Dragging(true));
        }
        if let Some(drag) = self.drag.as_mut() {
            if response.dragged() {
                let total = response.total_drag_delta().unwrap_or_default();
                let (dx, dy) = drag.view.world_delta(total);
                let want = (drag.start.x + dx, drag.start.y + dy);
                if let Some((x, y)) = arrangement::snap(&s.local, &local_p, m, drag.start.scale, want) {
                    drag.preview = Placement { x, y, ..drag.start };
                }
            }
            if response.drag_stopped() || !response.dragged() {
                let placed = drag.preview;
                self.drag = None;
                engine.send(Command::Dragging(false));
                if placed != committed {
                    engine.send(Command::PlacePeer(placed));
                }
            }
            return;
        }
        if hover {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                resize(s, m, &local_p, committed, scroll, engine);
            }
        }
    }
}

/// Grow or shrink the other machine around its centre, then re-snap.
fn resize(s: &Snapshot, m: &Machine, local_p: &Placement, current: Placement, scroll: f32, engine: &Handle) {
    let factor = 1.0015f64.powf(scroll as f64);
    let scale = (current.scale * factor).clamp(0.2, 8.0);
    if (scale - current.scale).abs() < 1e-6 {
        return;
    }
    let Some(b) = bounds(arrangement::world(m, &current).into_iter()) else {
        return;
    };
    let (cx, cy) = b.center();
    let k = scale / current.scale;
    // Keep the group's centre where it was.
    let want = (cx - (cx - current.x) * k, cy - (cy - current.y) * k);
    if let Some((x, y)) = arrangement::snap(&s.local, local_p, m, scale, want) {
        engine.send(Command::PlacePeer(Placement {
            machine: m.id,
            scale,
            x,
            y,
        }));
    }
}

fn dashed_rect(painter: &egui::Painter, r: Rect, stroke: Stroke) {
    let path = [r.left_top(), r.right_top(), r.right_bottom(), r.left_bottom(), r.left_top()];
    painter.extend(egui::Shape::dashed_line(&path, stroke, 4.0, 3.0));
}

/// "This computer · <peer> · Pointer crosses here" along the bottom-left.
fn legend(painter: &egui::Painter, p: &Palette, area: Rect, peer: &str) {
    let y = area.bottom() - 16.0;
    let mut x = area.left() + 14.0;
    let font = FontId::proportional(12.0);
    let mut item = |swatch: &dyn Fn(Rect), text: &str| {
        let r = Rect::from_min_size(pos2(x, y - 5.0), vec2(12.0, 10.0));
        swatch(r);
        let g = painter.text(pos2(x + 18.0, y), Align2::LEFT_CENTER, text, font.clone(), p.muted);
        x = g.right() + 16.0;
    };
    item(
        &|r| {
            painter.rect_filled(r, CornerRadius::ZERO, p.display);
            painter.rect_stroke(r, CornerRadius::ZERO, Stroke::new(1.0, p.display_edge), StrokeKind::Inside);
        },
        "This computer",
    );
    item(&|r| dashed_rect(painter, r.shrink(0.5), Stroke::new(1.0, p.peer_edge)), peer);
    item(
        &|r| {
            painter.line_segment([pos2(r.left(), r.center().y), pos2(r.right() + 2.0, r.center().y)], Stroke::new(3.0, p.seam));
        },
        "Pointer crosses here",
    );
}

fn label(
    painter: &egui::Painter,
    _p: &Palette,
    rect: Rect,
    title: &str,
    detail: &str,
    ink: Color32,
    muted: Color32,
) {
    if rect.height() < 34.0 || rect.width() < 40.0 {
        return;
    }
    painter.text(rect.center() - vec2(0.0, 8.0), Align2::CENTER_CENTER, title, theme::strong(16.0), ink);
    if rect.width() > 70.0 {
        painter.text(rect.center() + vec2(0.0, 11.0), Align2::CENTER_CENTER, detail, FontId::proportional(11.0), muted);
    }
}
