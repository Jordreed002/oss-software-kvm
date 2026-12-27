//! The one window, identical on every OS: a sidebar with the connection,
//! the share action and input settings; the arrangement map fills the rest.

mod connection;
mod diagnostics;
mod map;
mod preferences;
mod recovery;
#[cfg(test)]
mod tests;
mod theme;
mod tray;

use crate::core::{
    clipboard::ClipboardMode,
    engine::{self, Command, Handle, Phase, Snapshot},
    proto::Inputs,
    settings::{Crossing, Theme},
};
use crate::platform::{self, autostart, firewall};
use eframe::egui::{
    self, pos2, vec2, Align, Button, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke,
    TextEdit, Ui,
};
use preferences::Page;
use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Switchboard")
            .with_inner_size([880.0, 620.0])
            .with_min_inner_size([660.0, 590.0]),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Switchboard",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            let ctx = cc.egui_ctx.clone();
            let handle = engine::start(move || ctx.request_repaint());
            let tray = tray::Tray::new(&cc.egui_ctx, restorer(cc));
            let minimized = std::env::args().any(|a| a == autostart::MINIMIZED);
            Ok(Box::new(App::new(handle, tray, minimized)))
        }),
    )
}

/// Brings the main window back from the tray, independent of egui repaints.
#[cfg(windows)]
fn restorer(cc: &eframe::CreationContext) -> impl Fn() + Send + Sync + 'static {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    let hwnd = match cc.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    };
    move || {
        if hwnd == 0 {
            return;
        }
        let hwnd = hwnd as windows_sys::Win32::Foundation::HWND;
        // SAFETY: plain window-management calls on our own top-level window.
        unsafe {
            ShowWindow(
                hwnd,
                if IsIconic(hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(not(windows))]
fn restorer(_cc: &eframe::CreationContext) -> impl Fn() + Send + Sync + 'static {
    // Handled with viewport commands on the next frame.
    || {}
}

struct App {
    engine: Handle,
    tray: Option<tray::Tray>,
    map: map::Map,
    local: Option<Ipv4Addr>,
    peer: String,
    manual: bool,
    network_first: bool,
    pairing_clipboard: ClipboardMode,
    page: Page,
    health_ack: u64,
    quitting: bool,
    updates: diagnostics::Updates,
    report_copied: bool,
    /// Forget was clicked once; the sidebar asks before clearing the pairing.
    confirm_forget: bool,
    /// The settings page is showing instead of the map.
    settings: bool,
    /// Whether the OS will start Switchboard at login, as last read.
    autostart: bool,
    autostart_error: bool,
    /// The theme last handed to egui.
    theme: Option<Theme>,
    copied_at: Option<Instant>,
    /// Started at login: minimise on the first frame.
    minimize: bool,
    /// The sidebar's state and when it last changed; see `settled`.
    phase_seen: Option<std::mem::Discriminant<Phase>>,
    phase_at: Instant,
    /// Whether the firewall lets the other computer in; checked off-thread.
    firewall: Arc<Mutex<Firewall>>,
}

#[derive(Default)]
struct Firewall {
    state: Option<firewall::Report>,
    network: Option<crate::core::discovery::Address>,
    /// Ignore a result that belongs to an old adapter or check.
    generation: u64,
    checked_at: Option<Instant>,
    busy: bool,
    /// The permission prompt is open; `busy` also covers routine checks.
    fixing: bool,
    fixed: Option<firewall::Fixed>,
}

/// After the sidebar changes state, its buttons ignore clicks this long: the
/// second click of a double-click must not land on whatever button took the
/// first one's place (Make visible -> Stop waiting, Connect -> Codes match).
const SETTLE: Duration = Duration::from_millis(500);

impl App {
    fn new(engine: Handle, tray: Option<tray::Tray>, minimize: bool) -> Self {
        let s = engine.snapshot();
        App {
            engine,
            tray,
            map: map::Map::default(),
            local: connection::selected_address(
                &s.addresses,
                s.local_address.parse().ok(),
                s.all_networks,
            ),
            peer: s.peer_address.clone(),
            manual: false,
            network_first: false,
            pairing_clipboard: ClipboardMode::Off,
            page: Page::General,
            health_ack: 0,
            quitting: false,
            updates: diagnostics::Updates::default(),
            report_copied: false,
            confirm_forget: false,
            settings: false,
            autostart: !cfg!(test) && autostart::enabled(),
            autostart_error: false,
            theme: None,
            copied_at: None,
            minimize,
            phase_seen: None,
            phase_at: Instant::now(),
            firewall: Arc::default(),
        }
    }

    /// False just after the sidebar changed state; see `SETTLE`.
    fn settled(&self) -> bool {
        self.phase_at.elapsed() >= SETTLE
    }

    fn remember_addresses(&self) {
        self.engine.send(Command::SetAddresses {
            local: self.local.map(|ip| ip.to_string()).unwrap_or_default(),
            peer: self.peer.clone(),
        });
    }
}

const SIDEBAR: f32 = 248.0;

fn primary(text: &str, p: &theme::Palette) -> Button<'static> {
    Button::new(
        RichText::new(text.to_owned())
            .color(p.on_accent)
            .font(theme::strong(13.5)),
    )
    .fill(p.accent)
    .stroke(Stroke::new(1.0, p.accent))
}

/// A full-width button in the sidebar.
fn wide(ui: &mut Ui, enabled: bool, button: Button<'_>) -> egui::Response {
    ui.add_enabled(enabled, button.min_size(vec2(ui.available_width(), 34.0)))
}

fn caption(ui: &mut Ui, p: &theme::Palette, text: &str) {
    ui.label(RichText::new(text).color(p.muted).size(12.0));
}

/// A small section heading in the sidebar.
fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(theme::strong(12.5)));
}

/// A secondary action that shouldn't compete with the main one.
fn quiet(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(Button::new(RichText::new(text).size(12.5)).min_size(vec2(0.0, 26.0)))
}

/// A key cap, as in "F8 share · Esc return".
fn key(ui: &mut Ui, p: &theme::Palette, text: &str) {
    Frame::new()
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(4, 0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(p.muted).size(11.0))
        });
}

/// The status dot. While waiting it breathes, so it never looks stuck.
fn dot(ui: &mut Ui, color: egui::Color32, pulse: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
    if pulse {
        let t = ui.input(|i| i.time) as f32;
        let wave = 0.5 - 0.5 * (t * std::f32::consts::TAU / 1.6).cos();
        ui.painter().circle_filled(
            rect.center(),
            4.0 + 3.0 * wave,
            color.gamma_multiply(0.35 * (1.0 - wave)),
        );
        ui.painter()
            .circle_filled(rect.center(), 4.0, color.gamma_multiply(0.6 + 0.4 * wave));
        // Repaints stop on their own while the window is minimised.
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    } else {
        ui.painter().circle_filled(rect.center(), 4.0, color);
    }
}

/// One-of-several choice drawn as joined buttons; returns the clicked index.
fn segmented(
    ui: &mut Ui,
    p: &theme::Palette,
    labels: &[&str],
    hints: &[&str],
    selected: usize,
    enabled: bool,
) -> Option<usize> {
    let mut picked = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let width = ui.available_width() / labels.len() as f32;
        let last = labels.len() - 1;
        for (i, text) in labels.iter().enumerate() {
            let on = i == selected;
            let corners = CornerRadius {
                nw: if i == 0 { 3 } else { 0 },
                sw: if i == 0 { 3 } else { 0 },
                ne: if i == last { 3 } else { 0 },
                se: if i == last { 3 } else { 0 },
            };
            let mut button = Button::new(RichText::new(*text).size(12.5).color(if on {
                p.on_accent
            } else {
                p.ink
            }))
            .corner_radius(corners)
            .min_size(vec2(width, 26.0));
            if on {
                button = button.fill(p.accent).stroke(Stroke::new(1.0, p.accent));
            }
            let mut response = ui.add_enabled(enabled, button);
            if let Some(hint) = hints.get(i) {
                response = response.on_hover_text(*hint);
            }
            if response.clicked() && !on {
                picked = Some(i);
            }
        }
    });
    picked
}

/// Pointer speed: a thin rail and a round handle. Steps of 0.1; double-click for 1×.
fn speed_slider(ui: &mut Ui, p: &theme::Palette, value: &mut f64, enabled: bool) -> bool {
    const LO: f64 = 0.5;
    const HI: f64 = 4.0;
    let width = (ui.available_width() - 44.0).max(60.0);
    let sense = if enabled {
        Sense::click_and_drag()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, 22.0), sense);
    let response = response
        .on_hover_text("How fast the pointer moves on the other computer. Double-click for 1.0×.");
    let (x0, x1) = (rect.left() + 6.0, rect.right() - 6.0);
    let at = |v: f64| x0 + ((v - LO) / (HI - LO)) as f32 * (x1 - x0);
    let mut changed = false;
    if let Some(pos) = response.interact_pointer_pos() {
        if response.dragged() || response.clicked() {
            let t = ((pos.x - x0) / (x1 - x0)).clamp(0.0, 1.0) as f64;
            let mut v = ((LO + t * (HI - LO)) * 10.0).round() / 10.0;
            if response.double_clicked() {
                v = 1.0;
            }
            if (v - *value).abs() > 1e-9 {
                *value = v;
                changed = true;
            }
        }
    }
    let painter = ui.painter();
    let y = rect.center().y;
    let rail = |a: f32, b: f32| egui::Rect::from_min_max(pos2(a, y - 2.0), pos2(b, y + 2.0));
    painter.rect_filled(rail(x0, x1), CornerRadius::same(2), p.track);
    let hx = at(*value);
    painter.rect_filled(
        rail(x0, hx),
        CornerRadius::same(2),
        if enabled { p.accent } else { p.display_edge },
    );
    let radius = if response.hovered() || response.dragged() {
        7.0
    } else {
        6.0
    };
    painter.circle_filled(
        pos2(hx, y),
        radius,
        if enabled { p.ink } else { p.display_edge },
    );
    if enabled && (response.hovered() || response.dragged()) {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    ui.label(RichText::new(format!("{value:.1}×")).color(p.muted));
    changed
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Also called while hidden. In particular, the tray and health probe
        // must keep working without a visible window or a rendered frame.
        self.background(ctx, &self.engine.snapshot());
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let s = self.engine.snapshot();
        if ui.ctx().input(|i| i.viewport().close_requested()) && self.can_hide(&s) {
            self.map.cancel(&self.engine);
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ui.ctx().send_viewport_cmd(Self::background_window());
        }
        self.body(ui, &s);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.quit();
    }
}

fn connected(phase: Phase) -> bool {
    matches!(
        phase,
        Phase::Ready | Phase::Sending(_) | Phase::Receiving(_)
    )
}

impl App {
    fn can_hide(&self, s: &Snapshot) -> bool {
        !self.quitting && !s.closing && self.tray.is_some() && s.close_to_tray
    }

    fn background_window() -> egui::ViewportCommand {
        // A Linux D-Bus icon can be created even when no panel displays it.
        // Keep a window-switcher entry so the app always remains reachable.
        if cfg!(target_os = "linux") {
            egui::ViewportCommand::Minimized(true)
        } else {
            egui::ViewportCommand::Visible(false)
        }
    }

    fn background(&mut self, ctx: &egui::Context, s: &Snapshot) {
        use egui::ViewportCommand as Window;
        if ctx.input(|i| !i.focused || i.viewport().visible() == Some(false)) {
            self.map.cancel(&self.engine);
        }
        if s.closing {
            self.quitting = true;
            ctx.send_viewport_cmd(Window::Close);
            return;
        }
        if s.health_check != self.health_ack {
            self.health_ack = s.health_check;
            self.engine.send(Command::UiResponsive(self.health_ack));
        }
        if self.theme != Some(s.theme) {
            ctx.set_theme(match s.theme {
                Theme::System => egui::ThemePreference::System,
                Theme::Light => egui::ThemePreference::Light,
                Theme::Dark => egui::ThemePreference::Dark,
            });
            self.theme = Some(s.theme);
        }
        if std::mem::take(&mut self.minimize) {
            ctx.send_viewport_cmd(if self.can_hide(s) {
                Self::background_window()
            } else {
                Window::Minimized(true)
            });
        }
        self.sync_selection(s);
        let phase = std::mem::discriminant(&s.phase);
        if self.phase_seen != Some(phase) {
            self.phase_seen = Some(phase);
            self.phase_at = Instant::now();
            self.confirm_forget = false;
            if matches!(s.phase, Phase::Confirm(_)) {
                self.settings = false;
                self.pairing_clipboard = ClipboardMode::Off;
                ctx.send_viewport_cmd(Window::Visible(true));
                ctx.send_viewport_cmd(Window::Minimized(false));
                ctx.send_viewport_cmd(Window::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            if connected(s.phase) {
                self.peer.clone_from(&s.peer_address);
                self.manual = false;
                self.network_first = false;
            }
        }
        self.watch_firewall(ctx, s);
        if self.updates.stale() {
            self.updates.refresh();
        }
        let prompt = self.prompt(s);
        if let Some(tray) = self.tray.as_mut() {
            ctx.request_repaint_after(Duration::from_secs(60));
            // Resolve queued clicks against the labels the user actually saw.
            let actions = tray.poll();
            tray.update(
                s,
                &prompt,
                ctx.pixels_per_point(),
                self.updates.latest.as_deref(),
            );
            for action in actions {
                match action {
                    tray::Action::Show => {
                        ctx.send_viewport_cmd(Window::Visible(true));
                        ctx.send_viewport_cmd(Window::Minimized(false));
                        ctx.send_viewport_cmd(Window::Focus);
                    }
                    tray::Action::Connection(action) => {
                        use recovery::Action::*;
                        if prompt.action != Some(action) && prompt.alternative(s) != Some(action) {
                            continue;
                        }
                        self.perform(s, action);
                        if !matches!(action, Retry | Reconnect)
                            && (action != Guide || self.updates.guide_failed())
                        {
                            if let Some(tray) = &self.tray {
                                tray.restore();
                            }
                            ctx.send_viewport_cmd(Window::Visible(true));
                            ctx.send_viewport_cmd(Window::Minimized(false));
                            ctx.send_viewport_cmd(Window::Focus);
                        }
                    }
                    tray::Action::Toggle if connected(s.phase) => self.engine.send(Command::Toggle),
                    tray::Action::Toggle => (),
                    tray::Action::StayHere(on) => self.engine.send(Command::StayHere(on)),
                    tray::Action::Disconnect => self.engine.send(Command::Disconnect),
                    tray::Action::Quit => {
                        self.quitting = true;
                        ctx.send_viewport_cmd(Window::Close);
                    }
                }
            }
        }
    }

    fn open_page(&mut self, page: Page) {
        self.map.cancel(&self.engine);
        self.page = page;
        self.settings = true;
        self.autostart = autostart::enabled();
        self.report_copied = false;
        self.updates.refresh();
    }

    fn body(&mut self, ui: &mut Ui, s: &Snapshot) {
        let p = *theme::palette(ui.ctx());
        let side = egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(SIDEBAR)
            .frame(Frame::new().fill(p.side).inner_margin(Margin::same(16)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("sidebar-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.sidebar(ui, s, &p);
                    });
            });
        let r = side.response.rect;
        ui.painter()
            .vline(r.right() - 0.5, r.y_range(), Stroke::new(1.0, p.hairline));
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.canvas))
            .show(ui, |ui| {
                self.header(ui, s, &p);
                if self.settings {
                    self.settings_page(ui, s, &p);
                } else if connected(s.phase) {
                    let name = s.peer.as_ref().map(|m| m.name.as_str());
                    self.map
                        .show(ui, s, &self.engine, s.phase == Phase::Ready, name);
                } else {
                    self.map.cancel(&self.engine);
                    self.connection_page(ui, s, &p);
                }
            });
    }

    fn sidebar(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        ui.spacing_mut().item_spacing = vec2(8.0, 9.0);
        ui.label(RichText::new("Switchboard").font(theme::strong(19.0)));
        caption(ui, p, &format!("This computer   ·   {}", s.local.name));
        ui.add_space(4.0);
        self.status_box(ui, s, p);
        if s.save_failed {
            let note = if s.config_unavailable {
                "Settings couldn’t be loaded. Your existing file is untouched. Check its permissions and restart."
            } else {
                "Changes aren’t saved. Retrying… Keep Switchboard open until this clears."
            };
            ui.colored_label(p.danger, note);
        }
        if let Some(notice) = s.clipboard_notice {
            caption(ui, p, notice);
            if ui.small_button("Dismiss").clicked() {
                self.engine.send(Command::DismissNotice);
            }
        }
        ui.add_space(4.0);
        if self.settings {
            for page in Page::ALL {
                if wide(
                    ui,
                    true,
                    Button::selectable(self.page == page, page.title()),
                )
                .clicked()
                {
                    self.page = page;
                    self.report_copied = false;
                }
            }
            return;
        }
        if connected(s.phase) {
            let handoff = s.phase != Phase::Ready;
            let label = match s.phase {
                Phase::Sending(_) => "Return here",
                Phase::Receiving(_) => "Stop receiving",
                _ => "Share input",
            };
            let allowed = handoff || s.can_share();
            if wide(ui, allowed, primary(label, p)).clicked() && self.settled() {
                self.engine.send(Command::Toggle);
            }
            ui.horizontal_wrapped(|ui| {
                if let Some(f) = s.hotkey.filter(|_| !s.hotkey_conflict) {
                    key(ui, p, &format!("F{f}"));
                    caption(ui, p, if handoff { "stop   ·" } else { "share   ·" });
                }
                key(ui, p, "Esc");
                caption(
                    ui,
                    p,
                    if matches!(s.phase, Phase::Receiving(_)) {
                        "on sender"
                    } else {
                        "return"
                    },
                );
            });
            if s.hotkey_conflict && ui.link("Shortcut unavailable · Change").clicked() {
                self.open_page(Page::Shortcuts);
            }
            let mut stay = s.stay_here;
            if ui
                .checkbox(&mut stay, "Stay on this computer")
                .on_hover_text("Pause automatic crossings here. Share input still works.")
                .changed()
            {
                self.engine.send(Command::StayHere(stay));
            }
            ui.add_space(5.0);
            ui.separator();
            heading(ui, "Send to the other computer");
            self.inputs_ui(ui, s, p, !handoff);
            if s.inputs.mouse() {
                caption(ui, p, "Pointer speed");
                ui.horizontal(|ui| {
                    let mut speed = s.speed;
                    if speed_slider(ui, p, &mut speed, true) {
                        self.engine.send(Command::SetSpeed(speed));
                    }
                });
            }
            if wide(ui, !handoff, Button::new("Disconnect")).clicked() && self.settled() {
                self.engine.send(Command::Disconnect);
            }
        } else if self.manual && s.remembered {
            heading(ui, "Paired computer");
            ui.label(connection::paired_name(s));
        }
        ui.separator();
        if quiet(ui, "Connection health").clicked() {
            self.open_page(Page::Diagnostics);
        }
        if s.phase == Phase::Idle && s.remembered {
            if self.confirm_forget {
                caption(
                    ui,
                    p,
                    "Forget this computer and delete its saved layouts? You’ll need to pair again.",
                );
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Forget").color(p.danger)).clicked() {
                        self.peer.clear();
                        self.manual = false;
                        self.network_first = false;
                        self.confirm_forget = false;
                        self.engine.send(Command::Forget);
                    }
                    if ui.button("Keep").clicked() {
                        self.confirm_forget = false;
                    }
                });
            } else if quiet(ui, "Forget paired computer…").clicked() {
                self.confirm_forget = true;
            }
        }
    }

    fn status_box(&self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let prompt = self.prompt(s);
        let title = if connected(s.phase) {
            s.peer
                .as_ref()
                .map(|m| m.name.as_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("Connected")
        } else {
            prompt.reason
        };
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0, p.hairline))
            .corner_radius(CornerRadius::same(5))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                ui.horizontal(|ui| {
                    dot(
                        ui,
                        if prompt.action == Some(recovery::Action::Firewall) {
                            p.seam
                        } else {
                            theme::tone(p, s.tone)
                        },
                        matches!(
                            s.phase,
                            Phase::Listening | Phase::Connecting | Phase::Approved
                        ),
                    );
                    ui.add(if connected(s.phase) {
                        egui::Label::new(RichText::new(title).font(theme::strong(14.0))).truncate()
                    } else {
                        egui::Label::new(RichText::new(title).font(theme::strong(14.0))).wrap()
                    });
                });
                if let Some(until) = s.reconnect_until {
                    let seconds = until
                        .saturating_duration_since(Instant::now())
                        .as_secs_f32()
                        .ceil() as u64;
                    caption(
                        ui,
                        p,
                        &format!("Stops in {}:{:02}", seconds / 60, seconds % 60),
                    );
                    ui.ctx().request_repaint_after(Duration::from_secs(1));
                } else if !connected(s.phase)
                    && (s.recovery.is_some()
                        || s.reconnecting
                        || prompt.action == Some(recovery::Action::Firewall))
                {
                    caption(ui, p, "Input stays on this computer.");
                } else {
                    caption(ui, p, &s.status);
                }
                if !s.permitted {
                    if cfg!(target_os = "macos") {
                        if ui.link("Review input permissions").clicked() {
                            platform::open_permission_settings();
                        }
                    } else if s.status != platform::permission_hint() {
                        caption(ui, p, platform::permission_hint());
                    }
                }
            });
    }

    fn inputs_ui(&self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette, enabled: bool) {
        let selected = Inputs::ALL.iter().position(|i| *i == s.inputs).unwrap_or(0);
        if let Some(i) = segmented(
            ui,
            p,
            &["Both", "Keyboard", "Mouse"],
            &Inputs::ALL.map(Inputs::label),
            selected,
            enabled,
        ) {
            self.engine.send(Command::SetInputs(Inputs::ALL[i]));
        }
    }

    fn header(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let header = Frame::new()
            .inner_margin(Margin::symmetric(18, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let title = if self.settings {
                        "Settings"
                    } else if connected(s.phase) {
                        "Displays"
                    } else {
                        "Connect"
                    };
                    ui.label(RichText::new(title).font(theme::strong(15.0)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.settings {
                            if ui.add(primary("Done", p)).clicked() {
                                self.settings = false;
                            }
                        } else {
                            if ui.button("Settings").clicked() {
                                self.open_page(Page::General);
                            }
                            if connected(s.phase)
                                && ui
                                    .add_enabled(
                                        s.phase == Phase::Ready,
                                        Button::new("Arrange displays…"),
                                    )
                                    .clicked()
                            {
                                platform::open_display_settings();
                            }
                        }
                    });
                });
            });
        let r = header.response.rect;
        ui.painter()
            .hline(r.x_range(), r.bottom() - 0.5, Stroke::new(1.0, p.hairline));
    }
}
