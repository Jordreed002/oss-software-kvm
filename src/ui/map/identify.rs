//! Temporary number badges for this computer's physical displays only.

use super::{theme, Display, Group};
use eframe::egui::{
    self, pos2, vec2, Align2, Context, Pos2, Ui, ViewportBuilder, ViewportCommand, ViewportId,
};
use std::time::Instant;

fn unavailable(ctx: &Context) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"))
    {
        return Some("Wayland controls window placement. Match the numbered displays by position and resolution on the map.");
    }
    ctx.embed_viewports().then_some(
        "Display overlays are unavailable here. Match the numbers by position and resolution on the map.",
    )
}

/// CGDisplay supplies global points. Windows and X11 report physical pixels.
/// The child's monitor may use a different scale from the main window.
fn position(ctx: &Context, d: &Display) -> Pos2 {
    let units = if cfg!(target_os = "macos") {
        ctx.zoom_factor()
    } else {
        ctx.pixels_per_point()
    };
    pos2(
        (d.x + d.w / 2) as f32 / units,
        (d.y + d.h / 2) as f32 / units,
    ) - SIZE * 0.5
}

const SIZE: egui::Vec2 = vec2(120.0, 96.0);

fn badge(position: Pos2) -> ViewportBuilder {
    ViewportBuilder::default()
        .with_title("Switchboard display number")
        .with_inner_size(SIZE)
        .with_position(position)
        .with_active(false)
        .with_mouse_passthrough(true)
        .with_drag_and_drop(false)
        .with_taskbar(false)
        .with_decorations(false)
        .with_resizable(false)
        .with_always_on_top()
        // On X11 active(false) is unsupported. Keep the window manager
        // from activating or moving this non-interactive notification.
        .with_override_redirect(true)
        .with_window_type(egui::X11WindowType::Notification)
}

pub(super) fn show(ui: &mut Ui, local: &Group<'_>, until: Instant) {
    let ctx = ui.ctx();
    ctx.request_repaint_after(until.saturating_duration_since(Instant::now()));
    if let Some(message) = unavailable(ctx) {
        ui.label(message);
        return;
    }
    for (display, &number) in local.machine.displays.iter().zip(&local.numbers) {
        let d = display.clone();
        let id = ViewportId::from_hash_of(("switchboard-identify", number));
        ctx.show_viewport_deferred(id, badge(position(ctx, &d)), move |ui, _| {
            let ctx = ui.ctx();
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                // The root may be minimized and not running a UI pass.
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                ctx.request_repaint_of(ViewportId::ROOT);
                return;
            }
            ctx.request_repaint_after(remaining);
            let target = position(ctx, &d);
            if ctx.input(|i| {
                i.viewport()
                    .outer_rect
                    .is_some_and(|r| r.min.distance(target) > 1.0)
            }) {
                ctx.send_viewport_cmd(ViewportCommand::OuterPosition(target));
            }
            let p = theme::palette(ctx);
            let r = ui.max_rect();
            ui.painter().rect_filled(r, 0, p.accent);
            ui.painter().text(
                r.center(),
                Align2::CENTER_CENTER,
                number,
                theme::strong(56.0),
                p.on_accent,
            );
        });
    }
}
