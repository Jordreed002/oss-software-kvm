//! Each computer keeps its OS display layout. Only the peer group moves.
//! Editing the layout and testing edges suspend automatic handoff.

mod identify;
mod presets;
mod preview;
#[cfg(test)]
mod tests;

use super::theme::{self, Palette};
use crate::core::{
    arrangement::{self, Machine, Side, WorldRect},
    engine::{Command, Handle, Phase, Snapshot},
    proto::{Display, Placement},
    settings::Crossing,
};
use eframe::egui::{
    self, pos2, vec2, Align2, Button, Color32, CursorIcon, FontId, Painter, Pos2, Rect, RichText,
    Sense, Stroke, StrokeKind, Ui,
};
use std::time::{Duration, Instant};

/// World to map transform, frozen during a drag.
#[derive(Clone, Copy)]
struct View {
    origin: (f64, f64),
    scale: f64,
    offset: Pos2,
}

impl View {
    fn fit(bounds: WorldRect, area: Rect) -> Self {
        let w = (bounds.x1 - bounds.x0).max(1.0);
        let h = (bounds.y1 - bounds.y0).max(1.0);
        let scale = (area.width() as f64 / w).min(area.height() as f64 / h);
        let used = vec2((w * scale) as f32, (h * scale) as f32);
        Self {
            origin: (bounds.x0, bounds.y0),
            scale,
            offset: area.center() - used / 2.0,
        }
    }

    fn pos(self, x: f64, y: f64) -> Pos2 {
        pos2(
            self.offset.x + ((x - self.origin.0) * self.scale) as f32,
            self.offset.y + ((y - self.origin.1) * self.scale) as f32,
        )
    }

    fn rect(self, r: WorldRect) -> Rect {
        Rect::from_min_max(self.pos(r.x0, r.y0), self.pos(r.x1, r.y1))
    }

    fn native(self, p: Placement, (x, y): (i32, i32)) -> Pos2 {
        self.pos(x as f64 * p.scale + p.x, y as f64 * p.scale + p.y)
    }

    fn segment(self, d: &Display, p: Placement, side: Side, range: (i32, i32)) -> [Pos2; 2] {
        let r = self.rect(WorldRect::of(d, &p));
        [range.0, range.1].map(|v| {
            let at = self.native(p, (v, v));
            match side {
                Side::Left => pos2(r.left(), at.y),
                Side::Right => pos2(r.right(), at.y),
                Side::Top => pos2(at.x, r.top()),
                Side::Bottom => pos2(at.x, r.bottom()),
            }
        })
    }
}

/// Number each computer independently, left to right then top to bottom.
/// Index by OS display index, just like the seam table. Moving the group
/// never changes its numbers, and either computer can identify its own.
fn display_numbers(displays: &[Display]) -> Vec<usize> {
    let mut indices: Vec<_> = (0..displays.len()).collect();
    indices.sort_by_key(|&i| (displays[i].x, displays[i].y));
    let mut numbers = vec![0; indices.len()];
    for (n, i) in indices.into_iter().enumerate() {
        numbers[i] = n + 1;
    }
    numbers
}

struct Group<'a> {
    machine: &'a Machine,
    placement: Placement,
    numbers: Vec<usize>,
    name: &'a str,
    remote: bool,
}

impl Group<'_> {
    fn rects(&self) -> impl Iterator<Item = WorldRect> + '_ {
        self.machine
            .displays
            .iter()
            .map(|d| WorldRect::of(d, &self.placement))
    }

    fn contains(&self, view: View, pos: Pos2) -> bool {
        // Empty space in a non-rectangular group isn't a drag handle.
        self.rects().any(|r| view.rect(r).contains(pos))
    }
}

#[derive(Default)]
pub struct Map {
    action: Action,
    epoch: u64,
    identify_until: Option<Instant>,
}

#[derive(Default)]
enum Action {
    #[default]
    Idle,
    Drag(Drag),
    Test(u64),
    Layout(presets::Editor),
}

impl Action {
    fn inspecting_edges(&self) -> bool {
        matches!(self, Self::Test(_)) || matches!(self, Self::Layout(editor) if editor.previewing())
    }
}

struct Drag {
    epoch: u64,
    view: View,
    origin: Pos2,
    start: Placement,
    preview: Placement,
}

impl Map {
    /// Called when leaving the map, including when closing to the tray.
    /// Never commit a partial move or leave edge detection suspended.
    pub fn cancel(&mut self, engine: &Handle) {
        self.identify_until = None;
        self.set_action(Action::Idle, engine);
    }

    fn set_action(&mut self, next: Action, engine: &Handle) {
        let was_idle = matches!(self.action, Action::Idle);
        self.action = next;
        let idle = matches!(self.action, Action::Idle);
        if idle != was_idle {
            engine.send(Command::Dragging(!idle));
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        s: &Snapshot,
        engine: &Handle,
        editable: bool,
        peer_name: Option<&str>,
    ) {
        self.epoch = s.layout_epoch;
        let focused = ui.input(|i| i.focused && i.viewport().visible() != Some(false));
        let mut editable = editable
            && focused
            && !s.local_locked
            && !s.peer_locked
            && !ui.input(|i| i.key_pressed(egui::Key::Escape));
        if !editable {
            self.cancel(engine);
        }

        let (Some(peer), Some(doc)) = (&s.peer, &s.doc) else {
            self.cancel(engine);
            ui.centered_and_justified(|ui| ui.label("Waiting for the other computer’s displays…"));
            return;
        };
        let (Some(&lp), Some(&rp)) = (doc.placement(s.local.id), doc.placement(peer.id)) else {
            self.cancel(engine);
            ui.centered_and_justified(|ui| ui.label("Waiting for the display layout…"));
            return;
        };
        let has_displays = !s.local.displays.is_empty() && !peer.displays.is_empty();
        // A layout from the peer can arrive while we're moving its old copy.
        if !has_displays
            || match &self.action {
                Action::Idle => false,
                Action::Test(id) => *id != peer.id || s.seams.is_empty(),
                Action::Drag(d) => d.epoch != s.layout_epoch || d.start != rp,
                Action::Layout(editor) => !editor.current(s),
            }
        {
            if matches!(self.action, Action::Layout(_) | Action::Drag(_)) {
                let draft = match &self.action {
                    Action::Layout(editor) => editor.draft(),
                    _ => None,
                };
                engine.send(Command::LayoutInterrupted {
                    peer: peer.id,
                    draft,
                });
            }
            self.cancel(engine);
            editable = false;
        }
        let p = theme::palette(ui.ctx());
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                // A click closing the editor must never also move the map.
                if let Action::Layout(editor) = &mut self.action {
                    editable = false;
                    if editor.show(ui, s, engine) {
                        self.cancel(engine);
                    }
                } else {
                    if let Some(notice) = &s.interrupted_layout {
                        ui.horizontal_wrapped(|ui| {
                            let message = if notice.draft.is_some() {
                                "Layout wasn’t saved. Check the displays and reopen Save layout to continue."
                            } else {
                                "Layout edit cancelled. Check the current map and try again."
                            };
                            ui.colored_label(p.danger, message);
                            if ui.small_button("Dismiss").clicked() {
                                engine.send(Command::DismissLayoutNotice);
                            }
                        });
                    }
                    self.toolbar(ui, s, editable && has_displays, peer.id, engine);
                }
                let preview_doc = match &self.action {
                    Action::Layout(editor) => editor.preview(s),
                    _ => None,
                };
                let (lp, rp) = if let Some(preview) = preview_doc {
                    let (Some(&here), Some(&there)) =
                        (preview.placement(s.local.id), preview.placement(peer.id))
                    else {
                        self.cancel(engine);
                        return;
                    };
                    (here, there)
                } else {
                    (lp, rp)
                };
                let local = Group {
                    machine: &s.local,
                    placement: lp,
                    numbers: display_numbers(&s.local.displays),
                    name: nonempty(&s.local.name, "This computer"),
                    remote: false,
                };
                let remote = Group {
                    machine: peer,
                    placement: match &self.action {
                        Action::Drag(drag) => drag.preview,
                        _ => rp,
                    },
                    numbers: display_numbers(&peer.displays),
                    name: nonempty(peer_name.unwrap_or(&peer.name), "Other computer"),
                    remote: true,
                };
                if let Some(until) = self.identify_until {
                    identify::show(ui, &local, until);
                }

                let to_peer = types_on_peer(s.phase);
                ui.columns_const(|[here, there]| {
                    computer(here, &local, p, !to_peer, s.local_locked);
                    computer(there, &remote, p, to_peer, s.peer_locked);
                });
                if !has_displays {
                    ui.centered_and_justified(|ui| {
                        ui.label("Waiting for displays on both computers…")
                    });
                    return;
                }

                // Preview seams follow the snapped layout, never the raw cursor.
                let preview_seams;
                let seams = if let Some(preview) = preview_doc {
                    preview_seams = arrangement::seams(preview, &s.local, peer);
                    &preview_seams
                } else if matches!(self.action, Action::Drag(_)) {
                    let mut preview = doc.clone();
                    if let Some(slot) = preview.placement_mut(peer.id) {
                        *slot = remote.placement;
                    }
                    preview_seams = arrangement::seams(&preview, &s.local, peer);
                    &preview_seams
                } else {
                    &s.seams
                };
                let testing = self.action.inspecting_edges();
                let editable = editable && !matches!(self.action, Action::Layout(_));
                let Some((response, painter, color)) =
                    self.canvas(ui, s, p, editable, seams.is_empty())
                else {
                    self.cancel(engine);
                    return;
                };
                let mut area = response.rect.shrink(10.0);
                if testing {
                    area.max.y -= 24.0;
                }
                let view = match &self.action {
                    Action::Drag(d) => d.view,
                    _ => {
                        let Some(bounds) = local
                            .rects()
                            .chain(remote.rects())
                            .reduce(|a, b| a.union(&b))
                        else {
                            return;
                        };
                        View::fit(bounds, area)
                    }
                };
                let hover = response.hover_pos();
                for group in [&local, &remote] {
                    draw_group(
                        &painter,
                        p,
                        view,
                        group,
                        hover.filter(|_| !testing && matches!(self.action, Action::Idle)),
                        &response,
                    );
                }
                for seam in seams {
                    let Some(ld) = s.local.displays.get(seam.local) else {
                        continue;
                    };
                    let Some(rd) = peer.displays.get(seam.remote) else {
                        continue;
                    };
                    let stroke = Stroke::new(3.5, color);
                    painter.line_segment(view.segment(ld, lp, seam.side, seam.local_range), stroke);
                    painter.line_segment(
                        view.segment(
                            rd,
                            remote.placement,
                            seam.side.opposite(),
                            seam.remote_range,
                        ),
                        stroke,
                    );
                }
                if testing {
                    let route =
                        hover.and_then(|pos| preview::route(view, &local, &remote, seams, pos));
                    preview::draw(&painter, p, response.rect, route);
                } else if editable {
                    self.interact(&response, view, &local, &remote, engine);
                }
            });
    }

    /// Reserve the measured, wrapped footer before fitting the map. The
    /// pointer readout changes as the cursor moves and never affects the fit.
    fn canvas(
        &self,
        ui: &mut Ui,
        s: &Snapshot,
        p: &Palette,
        editable: bool,
        no_seams: bool,
    ) -> Option<(egui::Response, Painter, Color32)> {
        let testing = self.action.inspecting_edges();
        let (active, hint) = if matches!(self.action, Action::Layout(_)) {
            (
                false,
                if testing {
                    "Hover a marked edge to check the crossing. Esc cancels."
                } else {
                    "Edge crossing is paused. Press Esc to cancel."
                },
            )
        } else {
            edge_hint(s, no_seams, testing)
        };
        let color = if active {
            p.seam
        } else if testing {
            p.muted
        } else {
            p.display_edge
        };
        let editing = editable && !testing;
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            if editing {
                let instructions = if matches!(self.action, Action::Drag(_)) {
                    "Release to move the displays. Press Esc to cancel."
                } else {
                    "Drag the other computer to a free edge. Scroll over it to resize."
                };
                ui.add(
                    egui::Label::new(RichText::new(instructions).color(p.muted).size(12.0)).wrap(),
                );
            }
            edge_legend(ui, p, color, hint, !no_seams);
            let size = ui.available_size();
            if size.x < 32.0 || size.y < 48.0 {
                return None;
            }
            let sense = if editing {
                Sense::click_and_drag()
            } else {
                Sense::hover()
            };
            let (response, painter) = ui.allocate_painter(size, sense);
            Some((response, painter, color))
        })
        .inner
    }

    fn toolbar(&mut self, ui: &mut Ui, s: &Snapshot, enabled: bool, peer: u64, engine: &Handle) {
        let now = Instant::now();
        if self.identify_until.is_some_and(|deadline| deadline <= now) {
            self.identify_until = None;
        }
        let testing = matches!(self.action, Action::Test(_));
        let idle = enabled && matches!(self.action, Action::Idle);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().button_padding.x = 8.0;
            ui.spacing_mut().item_spacing = vec2(6.0, 5.0);
            if ui
                .add_enabled(idle, button("Identify displays"))
                .on_hover_text(
                    "Show matching numbers on this computer’s displays for a few seconds.",
                )
                .clicked()
            {
                self.identify_until = Some(now + Duration::from_secs(4));
            }
            let test_button =
                button(if testing { "End test" } else { "Test edge" }).selected(testing);
            if ui
                .add_enabled((idle && !s.seams.is_empty()) || testing, test_button)
                .on_hover_text("Preview where the pointer would land. No input is sent.")
                .clicked()
            {
                self.set_action(
                    if testing {
                        Action::Idle
                    } else {
                        Action::Test(peer)
                    },
                    engine,
                );
                self.identify_until = None;
            }
            if ui
                .add_enabled(idle && s.can_undo, button("Undo last move"))
                .on_hover_text("Restore the previous arrangement on both computers.")
                .clicked()
            {
                engine.send(Command::UndoLayout);
            }
            if ui
                .add_enabled(idle, button("Reset layout"))
                .on_hover_text("Restore the default arrangement on both computers.")
                .clicked()
            {
                engine.send(Command::ResetLayout);
            }
            // Keep the save and apply controls together at narrow widths.
            if ui.available_size_before_wrap().x < 194.0 {
                ui.end_row();
            }
            if let Some(editor) = presets::controls(ui, s, idle) {
                self.identify_until = None;
                if editor.draft().is_some() && s.interrupted_layout.is_some() {
                    engine.send(Command::DismissLayoutNotice);
                }
                self.set_action(Action::Layout(editor), engine);
            }
        });
    }

    fn interact(
        &mut self,
        response: &egui::Response,
        view: View,
        local: &Group<'_>,
        remote: &Group<'_>,
        engine: &Handle,
    ) {
        let ctx = &response.ctx;
        let hover = response
            .hover_pos()
            .is_some_and(|pos| remote.contains(view, pos));
        if response.drag_started_by(egui::PointerButton::Primary) {
            if let Some(origin) = ctx
                .input(|i| i.pointer.press_origin())
                .filter(|&pos| remote.contains(view, pos))
            {
                self.set_action(
                    Action::Drag(Drag {
                        epoch: self.epoch,
                        view,
                        origin,
                        start: remote.placement,
                        preview: remote.placement,
                    }),
                    engine,
                );
            }
        }
        if let Action::Drag(drag) = &mut self.action {
            ctx.set_cursor_icon(CursorIcon::Grabbing);
            let released = response.drag_stopped_by(egui::PointerButton::Primary);
            if response.dragged() || released {
                if let Some(pos) = response.interact_pointer_pos() {
                    let delta = pos - drag.origin;
                    let want = (
                        drag.start.x + delta.x as f64 / view.scale,
                        drag.start.y + delta.y as f64 / view.scale,
                    );
                    if let Some((x, y)) = arrangement::snap(
                        local.machine,
                        &local.placement,
                        remote.machine,
                        drag.start.scale,
                        want,
                    ) {
                        let preview = Placement { x, y, ..drag.start };
                        if preview != drag.preview {
                            drag.preview = preview;
                            ctx.request_repaint();
                        }
                    }
                }
            }
            if released || !response.dragged() {
                if released && drag.preview != drag.start {
                    engine.commit_drag(drag.preview, drag.epoch);
                }
                self.set_action(Action::Idle, engine);
            }
        } else if hover {
            ctx.set_cursor_icon(CursorIcon::Grab);
            let scroll = ctx.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                if let Some(placement) = resize(local, remote, scroll) {
                    engine.send(Command::ResizePeer {
                        placement,
                        epoch: self.epoch,
                    });
                }
            }
        }
    }
}

fn button(label: &'static str) -> Button<'static> {
    Button::new(RichText::new(label).size(12.5)).wrap_mode(egui::TextWrapMode::Extend)
}

/// Resize the peer about its centre and snap the whole group again.
fn resize(local: &Group<'_>, remote: &Group<'_>, scroll: f32) -> Option<Placement> {
    let current = remote.placement;
    let scale = (current.scale * 1.0015f64.powf(scroll as f64)).clamp(0.2, 8.0);
    if (scale - current.scale).abs() < 1e-6 {
        return None;
    }
    let (cx, cy) = remote.rects().reduce(|a, b| a.union(&b))?.center();
    let k = scale / current.scale;
    let want = (cx - (cx - current.x) * k, cy - (cy - current.y) * k);
    let (x, y) = arrangement::snap(local.machine, &local.placement, remote.machine, scale, want)?;
    Some(Placement {
        scale,
        x,
        y,
        ..current
    })
}

fn nonempty<'a>(name: &'a str, fallback: &'a str) -> &'a str {
    if name.trim().is_empty() {
        fallback
    } else {
        name.trim()
    }
}

fn types_on_peer(phase: Phase) -> bool {
    matches!(phase, Phase::Sending(inputs) if inputs.keys())
}

fn edge_hint(s: &Snapshot, no_seams: bool, testing: bool) -> (bool, &'static str) {
    if no_seams {
        return (
            false,
            "No shared edge. Drag the other computer closer or reset the layout.",
        );
    }
    if testing {
        return (
            false,
            "Preview only. Hover a marked edge. Press Esc to end the test.",
        );
    }
    if s.local_locked || s.peer_locked {
        return (false, "Unlock both computers to resume edge crossing.");
    }
    if !s.permitted {
        return (
            false,
            "Allow Switchboard to share input to enable edge crossing.",
        );
    }
    match s.phase {
        Phase::Sending(_) => return (false, "Sharing input. Press Esc to return here."),
        Phase::Receiving(_) => {
            return (
                false,
                "Receiving input. Press Esc on the other computer to return control.",
            )
        }
        _ => (),
    }
    if !s.supports_edges {
        return (
            false,
            "Edge tracking is unavailable on this desktop. Choose Share input to switch.",
        );
    }
    if !s.inputs.mouse() && s.stay_here {
        return (
            false,
            "Choose Both or Mouse and turn off Stay to cross edges.",
        );
    }
    if !s.inputs.mouse() {
        return (false, "Keyboard only. Choose Both or Mouse to cross edges.");
    }
    if s.stay_here {
        return (false, "Turn off Stay on this computer to cross edges.");
    }
    (
        true,
        match s.crossing {
            Crossing::Immediate => "The pointer crosses at these edges.",
            Crossing::Pause => "Pause at a marked edge to cross.",
            Crossing::DoubleTap => "Push against a marked edge twice to cross.",
        },
    )
}

fn edge_legend(ui: &mut Ui, p: &Palette, color: Color32, hint: &str, has_seams: bool) {
    ui.horizontal(|ui| {
        if has_seams {
            let (r, _) = ui.allocate_exact_size(vec2(18.0, 10.0), Sense::hover());
            ui.painter()
                .hline(r.x_range(), r.center().y, Stroke::new(3.5, color));
        }
        ui.add(egui::Label::new(RichText::new(hint).color(p.muted).size(12.5)).wrap());
    });
}

fn outline(painter: &Painter, p: &Palette, rect: Rect, remote: bool) {
    if remote {
        painter.rect_filled(rect, 3, p.peer);
        let r = rect.shrink(0.5);
        let path = [
            r.left_top(),
            r.right_top(),
            r.right_bottom(),
            r.left_bottom(),
            r.left_top(),
        ];
        painter.extend(egui::Shape::dashed_line(
            &path,
            Stroke::new(1.0, p.peer_edge),
            4.0,
            3.0,
        ));
    } else {
        painter.rect_filled(rect, 3, p.display);
        painter.rect_stroke(
            rect,
            3,
            Stroke::new(1.0, p.display_edge),
            StrokeKind::Inside,
        );
    }
}

/// Keep the names and keyboard destination legible even when the displays
/// themselves are too small to contain text.
fn computer(ui: &mut Ui, group: &Group<'_>, p: &Palette, typing: bool, locked: bool) {
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(18.0, 13.0), Sense::hover());
        outline(ui.painter(), p, r, group.remote);
        ui.add(egui::Label::new(RichText::new(group.name).font(theme::strong(14.0))).truncate())
            .on_hover_text(group.name);
    });
    let role = if group.remote {
        "Other computer"
    } else {
        "This computer"
    };
    ui.spacing_mut().interact_size.y = 20.0;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(RichText::new(role).size(12.0).color(p.muted));
        if locked {
            ui.label(RichText::new("Locked").font(theme::strong(12.0)));
        } else if typing {
            let text = "Typing here";
            let font = theme::strong(11.5);
            let width = ui
                .painter()
                .layout_no_wrap(text.into(), font.clone(), p.on_accent)
                .size()
                .x;
            if ui.available_size_before_wrap().x < width + 10.0 {
                ui.end_row();
            }
            egui::Frame::new()
                .corner_radius(3)
                .inner_margin(egui::Margin::symmetric(5, 2))
                .fill(p.accent)
                .show(ui, |ui| {
                    ui.label(RichText::new(text).font(font).color(p.on_accent));
                });
        }
    });
}

fn draw_group(
    painter: &Painter,
    p: &Palette,
    view: View,
    group: &Group<'_>,
    hover: Option<Pos2>,
    response: &egui::Response,
) {
    for (i, r) in group.rects().enumerate() {
        let d = &group.machine.displays[i];
        let rect = view.rect(r);
        let number = group.numbers[i];
        let detail = format!("{}×{}{}", d.w, d.h, if d.primary { " · Main" } else { "" });
        if hover.is_some_and(|pos| rect.contains(pos)) {
            response
                .clone()
                .on_hover_text(format!("{} · Display {number}\n{detail}", group.name));
        }
        if rect.width() < 4.0 || rect.height() < 4.0 {
            continue;
        }
        let rect = rect.shrink(1.0);
        outline(painter, p, rect, group.remote);
        if rect.height() < 22.0 || rect.width() < 22.0 {
            continue;
        }
        let label = painter.with_clip_rect(rect.shrink(2.0));
        let width = rect.width() - 12.0;
        let name = label.layout_no_wrap(group.name.to_owned(), theme::strong(13.0), p.ink);
        let detail = label.layout_no_wrap(detail, FontId::proportional(11.5), p.muted);
        let show_name = rect.height() >= 54.0 && name.size().x <= width;
        let show_detail =
            rect.height() >= if show_name { 74.0 } else { 48.0 } && detail.size().x <= width;
        let y = (u8::from(show_name) + u8::from(show_detail)) as f32 * 9.0;
        let center = rect.center() - vec2(0.0, y);
        let size = if rect.height() >= 40.0 && rect.width() >= 36.0 {
            19.0
        } else {
            13.0
        };
        label.text(
            center,
            Align2::CENTER_CENTER,
            number,
            theme::strong(size),
            p.ink,
        );
        let mut next = center + vec2(0.0, 20.0);
        if show_name {
            label.galley(next - name.size() * 0.5, name, p.ink);
            next.y += 17.0;
        }
        if show_detail {
            label.galley(next - detail.size() * 0.5, detail, p.muted);
        }
    }
}
