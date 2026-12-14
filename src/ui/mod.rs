//! The one window, identical on every OS: a sidebar with the connection,
//! the share action and input settings; the arrangement map fills the rest.

mod map;
mod theme;
mod tray;

use crate::core::{
    engine::{self, Command, Handle, Phase, Snapshot},
    proto::Inputs,
};
use crate::platform;
use eframe::egui::{
    self, pos2, vec2, Align, Button, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke,
    TextEdit, Ui,
};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Switchboard")
            .with_inner_size([800.0, 560.0])
            .with_min_inner_size([640.0, 500.0]),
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
            Ok(Box::new(App::new(handle, tray)))
        }),
    )
}

/// Brings the main window back from the tray, independent of egui repaints.
#[cfg(windows)]
fn restorer(cc: &eframe::CreationContext) -> impl Fn() + Send + Sync + 'static {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW};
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
            ShowWindow(hwnd, if IsIconic(hwnd) != 0 { SW_RESTORE } else { SW_SHOW });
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
    addresses: Vec<(String, Ipv4Addr)>,
    addresses_at: Instant,
    local: String,
    peer: String,
    /// The last address discovery filled in, so typing isn't overwritten.
    detected: String,
    /// Forget was clicked once; the sidebar asks before clearing the pairing.
    confirm_forget: bool,
}

/// Private IPv4 addresses of this machine, wired/Wi-Fi first.
fn local_addresses() -> Vec<(String, Ipv4Addr)> {
    let mut list: Vec<(String, Ipv4Addr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| match a.addr {
            if_addrs::IfAddr::V4(v) if v.ip.is_private() && !a.is_loopback() => Some((a.name, v.ip)),
            _ => None,
        })
        .collect();
    let rank = |name: &str| {
        let n = name.to_lowercase();
        let physical = ["en", "eth", "wl", "wi-fi", "wifi", "ethernet", "wlan"]
            .iter()
            .any(|p| n.starts_with(p));
        let virtual_ = ["vethernet", "vmware", "virtualbox", "docker", "br-", "vbox", "wsl", "utun", "bridge"]
            .iter()
            .any(|p| n.contains(p));
        (virtual_, !physical)
    };
    list.sort_by_key(|(name, ip)| (rank(name), *ip));
    list.dedup_by_key(|(_, ip)| *ip);
    list
}

impl App {
    fn new(engine: Handle, tray: Option<tray::Tray>) -> Self {
        let s = engine.snapshot();
        let addresses = local_addresses();
        let local = if addresses.iter().any(|(_, ip)| ip.to_string() == s.local_address) {
            s.local_address.clone()
        } else {
            addresses.first().map(|(_, ip)| ip.to_string()).unwrap_or_default()
        };
        App {
            engine,
            tray,
            map: map::Map::default(),
            addresses,
            addresses_at: Instant::now(),
            local,
            peer: s.peer_address.clone(),
            detected: String::new(),
            confirm_forget: false,
        }
    }

    fn remember_addresses(&self) {
        self.engine.send(Command::SetAddresses {
            local: self.local.clone(),
            peer: self.peer.clone(),
        });
    }
}

const SIDEBAR: f32 = 248.0;

fn primary(text: &str, p: &theme::Palette) -> Button<'static> {
    Button::new(RichText::new(text.to_owned()).color(p.on_accent).font(theme::strong(13.5)))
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

/// A key cap, as in "F8 share · Esc return".
fn key(ui: &mut Ui, p: &theme::Palette, text: &str) {
    Frame::new()
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(4, 0))
        .show(ui, |ui| ui.label(RichText::new(text).color(p.muted).size(11.0)));
}

fn dot(ui: &mut Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Pointer speed: a thin rail, a tick at 1×, a round handle. Steps of 0.1.
fn speed_slider(ui: &mut Ui, p: &theme::Palette, value: &mut f64, enabled: bool) -> bool {
    const LO: f64 = 0.5;
    const HI: f64 = 4.0;
    let width = (ui.available_width() - 44.0).max(60.0);
    let sense = if enabled { Sense::click_and_drag() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, 22.0), sense);
    let (x0, x1) = (rect.left() + 6.0, rect.right() - 6.0);
    let at = |v: f64| x0 + ((v - LO) / (HI - LO)) as f32 * (x1 - x0);
    let mut changed = false;
    if let Some(pos) = response.interact_pointer_pos() {
        if response.dragged() || response.clicked() {
            let t = ((pos.x - x0) / (x1 - x0)).clamp(0.0, 1.0) as f64;
            let v = ((LO + t * (HI - LO)) * 10.0).round() / 10.0;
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
    painter.rect_filled(rail(x0, hx), CornerRadius::same(2), if enabled { p.accent } else { p.display_edge });
    let one = at(1.0);
    painter.line_segment([pos2(one, y - 6.0), pos2(one, y + 6.0)], Stroke::new(1.0, p.muted));
    let radius = if response.hovered() || response.dragged() { 7.0 } else { 6.0 };
    painter.circle_filled(pos2(hx, y), radius, if enabled { p.ink } else { p.display_edge });
    if enabled && (response.hovered() || response.dragged()) {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    ui.label(RichText::new(format!("{value:.1}×")).color(p.muted));
    changed
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let s = self.engine.snapshot();
        let p = *theme::palette(ui.ctx());
        if self.addresses_at.elapsed() > Duration::from_secs(5) && s.phase == Phase::Idle {
            self.addresses = local_addresses();
            self.addresses_at = Instant::now();
        }
        // Fill in a receiver found on the LAN unless the user typed something.
        if let Some(ip) = s.nearby {
            let found = ip.to_string();
            if found != self.detected && (self.peer.is_empty() || self.peer == self.detected) {
                self.peer = found.clone();
                self.detected = found;
            }
        }
        if s.phase != Phase::Idle {
            self.confirm_forget = false;
        }
        if let Some(tray) = self.tray.as_mut() {
            tray.update(&s, ui.ctx().pixels_per_point());
            for action in tray.poll() {
                match action {
                    tray::Action::Show => {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    tray::Action::Toggle => self.engine.send(Command::Toggle),
                    tray::Action::Disconnect => self.engine.send(Command::Disconnect),
                    tray::Action::Quit => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                }
            }
        }

        // F8 is a global hotkey owned by the platform layer while paired.
        let side = egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(SIDEBAR)
            .frame(Frame::new().fill(p.side).inner_margin(Margin::same(16)))
            .show(ui, |ui| self.sidebar(ui, &s, &p));
        let r = side.response.rect;
        ui.painter()
            .vline(r.right() - 0.5, r.y_range(), Stroke::new(1.0, p.hairline));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.canvas))
            .show(ui, |ui| self.displays(ui, &s, &p));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.send(Command::Quit);
    }
}

impl App {
    fn sidebar(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let connected = handoff || s.phase == Phase::Ready;

        self.status_box(ui, s, p, connected);
        ui.add_space(6.0);
        match s.phase {
            Phase::Idle | Phase::Listening | Phase::Connecting => self.addresses_ui(ui, s, p),
            Phase::Confirm(code) => {
                caption(ui, p, "Code");
                let code = format!("{:03} {:03}", code / 1000, code % 1000);
                ui.label(RichText::new(code).font(theme::strong(26.0)));
                caption(ui, p, "Match only if the other computer shows the same code.");
                if wide(ui, true, primary("Match", p)).clicked() {
                    self.engine.send(Command::Approve);
                }
                if wide(ui, true, Button::new("Cancel")).clicked() {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Approved => {
                if wide(ui, true, Button::new("Cancel")).clicked() {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Ready | Phase::Sending(_) | Phase::Receiving(_) => {
                let label = match s.phase {
                    Phase::Sending(_) => "Return here",
                    Phase::Receiving(_) => "Stop receiving",
                    _ => "Share input",
                };
                if wide(ui, true, primary(label, p)).clicked() {
                    self.engine.send(Command::Toggle);
                }
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    key(ui, p, "F8");
                    caption(ui, p, "share   ·");
                    key(ui, p, "Esc");
                    caption(ui, p, "return");
                });
            }
        }

        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);

        caption(ui, p, "Send");
        self.inputs_ui(ui, s, p, !handoff);
        ui.add_space(4.0);
        caption(ui, p, "Pointer speed");
        ui.horizontal(|ui| {
            let mut speed = s.speed;
            if speed_slider(ui, p, &mut speed, true) {
                self.engine.send(Command::SetSpeed(speed));
            }
        });

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            if self.confirm_forget {
                ui.horizontal(|ui| {
                    let forget = Button::new(RichText::new("Forget").color(p.danger));
                    if ui.add(forget).clicked() {
                        self.confirm_forget = false;
                        self.engine.send(Command::Forget);
                    }
                    if ui.button("Keep").clicked() {
                        self.confirm_forget = false;
                    }
                });
                ui.label(RichText::new("Forget this pairing? Both computers will compare a new code next time.").size(12.0));
                return;
            }
            ui.horizontal(|ui| {
                let idle = s.phase == Phase::Idle;
                if connected {
                    let width = ui.available_width() - 74.0;
                    if ui
                        .add_enabled(!handoff, Button::new("Disconnect").min_size(vec2(width, 28.0)))
                        .clicked()
                    {
                        self.engine.send(Command::Disconnect);
                    }
                }
                let forget = Button::new(RichText::new("Forget…").color(if idle { p.danger } else { p.muted }))
                    .frame(false);
                if ui
                    .add_enabled(idle, forget)
                    .on_hover_text("Clear the remembered pairing.")
                    .on_disabled_hover_text("Disconnect first to forget the pairing.")
                    .clicked()
                {
                    self.confirm_forget = true;
                }
            });
        });
    }

    fn status_box(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette, connected: bool) {
        let title = if connected {
            s.peer
                .as_ref()
                .map(|m| m.name.as_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("Other computer")
        } else {
            match s.phase {
                Phase::Listening => "Listening",
                Phase::Connecting => "Connecting",
                Phase::Confirm(_) => "Compare the code",
                Phase::Approved => "Waiting",
                _ => "Not connected",
            }
        };
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0, p.hairline))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = vec2(8.0, 3.0);
                ui.horizontal(|ui| {
                    dot(ui, theme::tone(p, s.tone));
                    ui.label(RichText::new(title).font(theme::strong(13.5)));
                });
                ui.label(RichText::new(&s.status).color(p.muted).size(12.0));
                if !s.permitted && ui.link(RichText::new("Open settings").size(12.0)).clicked() {
                    platform::open_permission_settings();
                }
            });
    }

    fn addresses_ui(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let idle = s.phase == Phase::Idle;
        caption(ui, p, "This computer");
        ui.add_enabled_ui(idle, |ui| {
            ui.horizontal(|ui| {
                let shown = if self.local.is_empty() { "No private network".to_owned() } else { self.local.clone() };
                egui::ComboBox::from_id_salt("local-address")
                    .selected_text(shown)
                    .width(ui.available_width() - 72.0)
                    .show_ui(ui, |ui| {
                        for (name, ip) in &self.addresses {
                            let text = ip.to_string();
                            if ui
                                .selectable_label(self.local == text, format!("{text}  ({name})"))
                                .clicked()
                            {
                                self.local = text;
                                self.remember_addresses();
                            }
                        }
                    });
                let ip = self.local.parse::<Ipv4Addr>().ok();
                let listen = Button::new("Listen").min_size(vec2(ui.available_width(), 0.0));
                if ui.add_enabled(ip.is_some(), listen).clicked() {
                    self.remember_addresses();
                    self.engine.send(Command::Listen(ip.unwrap()));
                }
            });
        });
        ui.add_space(4.0);
        caption(ui, p, "Other computer");
        let ip = self.peer.trim().parse::<Ipv4Addr>().ok();
        let edit = ui.add_enabled(
            idle,
            TextEdit::singleline(&mut self.peer)
                .hint_text("Private IPv4 address")
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(8, 6)),
        );
        if idle {
            // Primary styling only once there is an address to connect to.
            let connect = if ip.is_some() { primary("Connect", p) } else { Button::new("Connect") };
            let go = wide(ui, ip.is_some(), connect).clicked()
                || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && ip.is_some());
            if go {
                self.remember_addresses();
                self.engine.send(Command::Connect(ip.unwrap()));
            }
        } else if wide(ui, true, Button::new("Cancel")).clicked() {
            self.engine.send(Command::Disconnect);
        }
    }

    /// Both / Keyboard / Mouse as one segmented control.
    fn inputs_ui(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette, enabled: bool) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let width = ui.available_width() / Inputs::ALL.len() as f32;
            let last = Inputs::ALL.len() - 1;
            for (i, option) in Inputs::ALL.into_iter().enumerate() {
                let on = s.inputs == option;
                let text = match option {
                    Inputs::Both => "Both",
                    Inputs::Keyboard => "Keyboard",
                    Inputs::Pointer => "Mouse",
                };
                let corners = CornerRadius {
                    nw: if i == 0 { 3 } else { 0 },
                    sw: if i == 0 { 3 } else { 0 },
                    ne: if i == last { 3 } else { 0 },
                    se: if i == last { 3 } else { 0 },
                };
                let mut button = Button::new(RichText::new(text).size(12.5).color(if on { p.on_accent } else { p.ink }))
                    .corner_radius(corners)
                    .min_size(vec2(width, 26.0));
                if on {
                    button = button.fill(p.accent).stroke(Stroke::new(1.0, p.accent));
                }
                if ui
                    .add_enabled(enabled, button)
                    .on_hover_text(option.label())
                    .clicked()
                    && !on
                {
                    self.engine.send(Command::SetInputs(option));
                }
            }
        });
    }

    fn displays(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let header = Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Displays").font(theme::strong(13.5)));
                let hint = if s.peer.is_some() {
                    "Drag the other computer into place · scroll to resize"
                } else {
                    "Connect to add the other computer"
                };
                caption(ui, p, hint);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(!handoff, Button::new("Arrange displays…")).clicked() {
                        platform::open_display_settings();
                    }
                });
            });
        });
        let r = header.response.rect;
        ui.painter().hline(r.x_range(), r.bottom() - 0.5, Stroke::new(1.0, p.hairline));
        let peer_name = s
            .peer
            .as_ref()
            .map(|m| if m.name.is_empty() { "Other computer" } else { m.name.as_str() });
        self.map.show(ui, s, &self.engine, !handoff, peer_name);
    }
}
