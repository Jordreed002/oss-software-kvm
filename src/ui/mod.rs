//! The one window, identical on every OS: a sidebar with the connection,
//! the share action and input settings; the arrangement map fills the rest.

mod map;
mod theme;
mod tray;

use crate::core::{
    engine::{self, Command, Handle, Phase, Snapshot},
    proto::Inputs,
    settings::Theme,
};
use crate::platform::{self, autostart};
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
            .with_inner_size([820.0, 600.0])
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
    addresses: Vec<Address>,
    addresses_at: Instant,
    local: String,
    peer: String,
    /// The last address discovery filled in, so typing isn't overwritten.
    detected: String,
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
}

/// After the sidebar changes state, its buttons ignore clicks this long: the
/// second click of a double-click must not land on whatever button took the
/// first one's place (Wait for connection -> Stop waiting, Connect -> Match).
const SETTLE: Duration = Duration::from_millis(500);

/// A private IPv4 address of this machine and the adapter it belongs to.
struct Address {
    name: String,
    ip: Ipv4Addr,
    /// A VPN, VM, container or other adapter the other computer can't reach.
    virtual_: bool,
}

/// Private IPv4 addresses of this machine, wired/Wi-Fi first.
fn local_addresses() -> Vec<Address> {
    let mut list: Vec<Address> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| match a.addr {
            if_addrs::IfAddr::V4(v) if v.ip.is_private() && !a.is_loopback() => Some(Address {
                virtual_: is_virtual(&a.name),
                name: a.name,
                ip: v.ip,
            }),
            _ => None,
        })
        .collect();
    list.sort_by_key(|a| (a.virtual_, a.ip));
    list.dedup_by_key(|a| a.ip);
    list
}

/// Judged by adapter name: Wi-Fi and Ethernet are real, and anything that
/// names a VPN, VM or container is not, even when it calls itself Ethernet.
fn is_virtual(name: &str) -> bool {
    let n = name.to_lowercase();
    let physical = ["en", "eth", "wl", "wi-fi", "wifi", "ethernet", "wlan"]
        .iter()
        .any(|p| n.starts_with(p));
    let virtual_ = [
        "vethernet", "vmware", "vmnet", "virtualbox", "vbox", "docker", "br-", "veth", "virbr", "wsl", "hyper-v",
        "utun", "tun", "tap", "bridge", "vpn", "nord", "tailscale", "zerotier", "wireguard", "wg", "hamachi",
        "radmin", "proton", "mullvad", "virtual", "loopback", "awdl", "llw", "anpi",
    ]
    .iter()
    .any(|p| n.contains(p));
    virtual_ || !physical
}

impl App {
    fn new(engine: Handle, tray: Option<tray::Tray>, minimize: bool) -> Self {
        let s = engine.snapshot();
        let addresses = local_addresses();
        let local = if addresses.iter().any(|a| a.ip.to_string() == s.local_address) {
            s.local_address.clone()
        } else {
            addresses.first().map(|a| a.ip.to_string()).unwrap_or_default()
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
            settings: false,
            autostart: autostart::enabled(),
            autostart_error: false,
            theme: None,
            copied_at: None,
            minimize,
            phase_seen: None,
            phase_at: Instant::now(),
        }
    }

    /// False just after the sidebar changed state; see `SETTLE`.
    fn settled(&self) -> bool {
        self.phase_at.elapsed() >= SETTLE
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

/// A small section heading in the sidebar.
fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(theme::strong(12.5)));
}

/// A secondary action that shouldn't compete with the main one.
fn quiet(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(Button::new(RichText::new(text).size(12.5)).min_size(vec2(0.0, 26.0)))
}

/// A hairline with a word in the middle: "—— or ——".
fn or_divider(ui: &mut Ui, p: &theme::Palette) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 14.0), Sense::hover());
    let y = rect.center().y;
    let gap = 14.0;
    let stroke = Stroke::new(1.0, p.hairline);
    ui.painter().hline(rect.left()..=rect.center().x - gap, y, stroke);
    ui.painter().hline(rect.center().x + gap..=rect.right(), y, stroke);
    ui.painter()
        .text(rect.center(), egui::Align2::CENTER_CENTER, "or", egui::FontId::proportional(11.5), p.muted);
}

/// A key cap, as in "F8 share · Esc return".
fn key(ui: &mut Ui, p: &theme::Palette, text: &str) {
    Frame::new()
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(4, 0))
        .show(ui, |ui| ui.label(RichText::new(text).color(p.muted).size(11.0)));
}

/// The status dot. While waiting it breathes, so it never looks stuck.
fn dot(ui: &mut Ui, color: egui::Color32, pulse: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
    if pulse {
        let t = ui.input(|i| i.time) as f32;
        let wave = 0.5 - 0.5 * (t * std::f32::consts::TAU / 1.6).cos();
        ui.painter()
            .circle_filled(rect.center(), 4.0 + 3.0 * wave, color.gamma_multiply(0.35 * (1.0 - wave)));
        ui.painter().circle_filled(rect.center(), 4.0, color.gamma_multiply(0.6 + 0.4 * wave));
        // Repaints stop on their own while the window is minimised.
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    } else {
        ui.painter().circle_filled(rect.center(), 4.0, color);
    }
}

/// One-of-several choice drawn as joined buttons; returns the clicked index.
fn segmented(ui: &mut Ui, p: &theme::Palette, labels: &[&str], hints: &[&str], selected: usize, enabled: bool) -> Option<usize> {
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
            let mut button = Button::new(RichText::new(*text).size(12.5).color(if on { p.on_accent } else { p.ink }))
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
    let sense = if enabled { Sense::click_and_drag() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, 22.0), sense);
    let response = response.on_hover_text("How fast the pointer moves on the other computer. Double-click for 1.0×.");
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
    painter.rect_filled(rail(x0, hx), CornerRadius::same(2), if enabled { p.accent } else { p.display_edge });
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
        if s.closing {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.theme != Some(s.theme) {
            ui.ctx().set_theme(match s.theme {
                Theme::System => egui::ThemePreference::System,
                Theme::Light => egui::ThemePreference::Light,
                Theme::Dark => egui::ThemePreference::Dark,
            });
            self.theme = Some(s.theme);
        }
        if std::mem::take(&mut self.minimize) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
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
        let phase = std::mem::discriminant(&s.phase);
        if self.phase_seen != Some(phase) {
            self.phase_seen = Some(phase);
            self.phase_at = Instant::now();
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
            .show(ui, |ui| {
                self.header(ui, &s, &p);
                if self.settings {
                    self.settings_page(ui, &s, &p);
                } else {
                    let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
                    let peer_name = s
                        .peer
                        .as_ref()
                        .map(|m| if m.name.is_empty() { "Other computer" } else { m.name.as_str() });
                    self.map.show(ui, &s, &self.engine, !handoff, peer_name);
                }
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.quit();
    }
}

impl App {
    fn sidebar(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let connected = handoff || s.phase == Phase::Ready;
        let settled = self.settled();

        self.status_box(ui, s, p, connected);
        ui.add_space(4.0);
        match s.phase {
            Phase::Idle => self.connect_ui(ui, s, p),
            Phase::Listening => {
                caption(ui, p, "This computer's address");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.local).font(theme::strong(22.0)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let copied = self.copied_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                        if quiet(ui, if copied { "Copied" } else { "Copy" }).clicked() {
                            ui.ctx().copy_text(self.local.clone());
                            self.copied_at = Some(Instant::now());
                        }
                        if copied {
                            ui.ctx().request_repaint_after(Duration::from_millis(500));
                        }
                    });
                });
                caption(
                    ui,
                    p,
                    if s.remembered {
                        "The paired computer reconnects by itself. A new one connects with this address."
                    } else {
                        "On the other computer, enter this address and choose Connect."
                    },
                );
                if quiet(ui, "Stop waiting").clicked() && settled {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Connecting => {
                if quiet(ui, "Cancel").clicked() && settled {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Confirm(code) => {
                caption(ui, p, "Code");
                let code = format!("{:03} {:03}", code / 1000, code % 1000);
                ui.label(RichText::new(code).font(theme::strong(26.0)));
                caption(ui, p, "Match only if the other computer shows the same code.");
                if wide(ui, true, primary("Match", p)).clicked() && settled {
                    self.engine.send(Command::Approve);
                }
                if quiet(ui, "Cancel").clicked() && settled {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Approved => {
                if quiet(ui, "Cancel").clicked() && settled {
                    self.engine.send(Command::Disconnect);
                }
            }
            Phase::Ready | Phase::Sending(_) | Phase::Receiving(_) => {
                let label = match s.phase {
                    Phase::Sending(_) => "Return here",
                    Phase::Receiving(_) => "Stop receiving",
                    _ => "Share input",
                };
                if wide(ui, true, primary(label, p)).clicked() && settled {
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

        ui.add_space(2.0);
        ui.separator();
        ui.add_space(2.0);

        heading(ui, "Send to the other computer");
        self.inputs_ui(ui, s, p, !handoff);
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            caption(ui, p, "Pointer speed");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new("1.0× = same as here").color(p.muted).size(11.0));
            });
        });
        ui.horizontal(|ui| {
            let mut speed = s.speed;
            if speed_slider(ui, p, &mut speed, true) {
                self.engine.send(Command::SetSpeed(speed));
            }
        });

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            if connected {
                if wide(ui, !handoff, Button::new("Disconnect"))
                    .on_disabled_hover_text("Return input to this computer first.")
                    .clicked()
                    && settled
                {
                    self.engine.send(Command::Disconnect);
                }
                return;
            }
            if s.phase != Phase::Idle || !s.remembered {
                self.confirm_forget = false;
                return;
            }
            if self.confirm_forget {
                ui.horizontal(|ui| {
                    let forget = Button::new(RichText::new("Forget").color(p.danger));
                    if ui.add(forget).clicked() && settled {
                        self.confirm_forget = false;
                        self.engine.send(Command::Forget);
                    }
                    if ui.button("Keep").clicked() {
                        self.confirm_forget = false;
                    }
                });
                caption(ui, p, "Forget the paired computer? You'll compare a new code next time you connect.");
                return;
            }
            let forget = Button::new(RichText::new("Forget paired computer…").size(12.0).color(p.muted)).frame(false);
            if ui
                .add(forget)
                .on_hover_text("Stop trusting the computer you paired with. Connecting again asks you to compare a code.")
                .clicked()
            {
                self.confirm_forget = true;
            }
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
                Phase::Listening => "Waiting",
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
                    let waiting = matches!(s.phase, Phase::Listening | Phase::Connecting | Phase::Approved);
                    dot(ui, theme::tone(p, s.tone), waiting);
                    ui.label(RichText::new(title).font(theme::strong(13.5)));
                });
                ui.label(RichText::new(&s.status).color(p.muted).size(12.0));
                if !s.permitted && ui.link(RichText::new("Open settings").size(12.0)).clicked() {
                    platform::open_permission_settings();
                }
            });
    }

    /// Not connected: wait here, or connect to the other computer.
    fn connect_ui(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        caption(ui, p, "Do one on each computer: wait on one, connect from the other.");

        heading(ui, "Wait for the other computer");
        let shown = if self.local.is_empty() { "No private network".to_owned() } else { self.local.clone() };
        let any_real = self.addresses.iter().any(|a| !a.virtual_);
        let mut all = s.all_networks;
        egui::ComboBox::from_id_salt("local-address")
            .selected_text(shown)
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                for a in &self.addresses {
                    let text = a.ip.to_string();
                    // VPN and virtual adapters only on request, or when they're all there is.
                    if a.virtual_ && !all && any_real && self.local != text {
                        continue;
                    }
                    if ui
                        .selectable_label(self.local == text, format!("{text}  ({})", a.name))
                        .clicked()
                    {
                        self.local = text;
                        self.remember_addresses();
                    }
                }
                if self.addresses.iter().any(|a| a.virtual_) && any_real {
                    ui.separator();
                    if ui.checkbox(&mut all, "Show VPN and virtual networks").changed() {
                        self.engine.send(Command::SetAllNetworks(all));
                    }
                }
            })
            .response
            .on_hover_text("The network address the other computer connects to.");
        let chosen_virtual = self
            .addresses
            .iter()
            .any(|a| a.virtual_ && a.ip.to_string() == self.local);
        if chosen_virtual && any_real {
            ui.label(
                RichText::new("This is a VPN or virtual network. The other computer probably can't reach it.")
                    .color(p.danger)
                    .size(12.0),
            );
        }
        let local = self.local.parse::<Ipv4Addr>().ok();
        let settled = self.settled();
        if wide(ui, local.is_some(), Button::new("Wait for connection")).clicked() && settled {
            self.remember_addresses();
            self.engine.send(Command::Listen(local.unwrap()));
        }

        or_divider(ui, p);

        heading(ui, "Connect to the other computer");
        let ip = self.peer.trim().parse::<Ipv4Addr>().ok();
        let edit = ui.add(
            TextEdit::singleline(&mut self.peer)
                .hint_text("Its address, e.g. 192.168.0.10")
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(8, 6)),
        );
        // Primary styling only once there is an address to connect to.
        let connect = if ip.is_some() { primary("Connect", p) } else { Button::new("Connect") };
        let go = (wide(ui, ip.is_some(), connect).clicked() && settled)
            || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && ip.is_some());
        if go {
            self.remember_addresses();
            self.engine.send(Command::Connect(ip.unwrap()));
        }
    }

    /// Both / Keyboard / Mouse as one segmented control.
    fn inputs_ui(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette, enabled: bool) {
        let selected = Inputs::ALL.iter().position(|i| *i == s.inputs).unwrap_or(0);
        if let Some(i) = segmented(ui, p, &["Both", "Keyboard", "Mouse"], &Inputs::ALL.map(Inputs::label), selected, enabled) {
            self.engine.send(Command::SetInputs(Inputs::ALL[i]));
        }
    }

    /// The bar above the map or the settings page.
    fn header(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let header = Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(if self.settings { "Settings" } else { "Displays" }).font(theme::strong(13.5)));
                if !self.settings && s.peer.is_some() {
                    caption(ui, p, "Drag the other computer into place · scroll to resize");
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.settings {
                        if ui.add(primary("Done", p)).clicked() {
                            self.settings = false;
                        }
                    } else {
                        if ui.add_enabled(!handoff, Button::new("Arrange displays…")).clicked() {
                            platform::open_display_settings();
                        }
                        if ui.button("Settings").clicked() {
                            self.autostart = autostart::enabled();
                            self.settings = true;
                        }
                    }
                });
            });
        });
        let r = header.response.rect;
        ui.painter().hline(r.x_range(), r.bottom() - 0.5, Stroke::new(1.0, p.hairline));
    }

    fn settings_page(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(24, 18)).show(ui, |ui| {
                ui.set_max_width(420.0);
                ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                let section = |ui: &mut Ui, title: &str| {
                    ui.add_space(10.0);
                    ui.label(RichText::new(title).font(theme::strong(13.5)));
                };

                section(ui, "Startup");
                let mut on = self.autostart;
                if ui.checkbox(&mut on, "Start Switchboard when I log in").changed() {
                    self.autostart_error = autostart::set(on).is_err();
                    self.autostart = autostart::enabled();
                }
                caption(ui, p, "It starts minimised and reconnects to the paired computer on its own.");
                if self.autostart_error {
                    ui.label(RichText::new("Couldn't change the login setting.").color(p.danger).size(12.0));
                }

                section(ui, "Clipboard");
                let mut clip = s.clipboard;
                if ui.checkbox(&mut clip, "Share the clipboard").changed() {
                    self.engine.send(Command::SetClipboard(clip));
                }
                caption(
                    ui,
                    p,
                    "Text and images you copy go with you when you move to the other computer, ready to paste. Passwords copied from a password manager are never sent. Both computers need this on.",
                );

                section(ui, "Appearance");
                let selected = Theme::ALL.iter().position(|t| *t == s.theme).unwrap_or(0);
                ui.scope(|ui| {
                    ui.set_max_width(260.0);
                    if let Some(i) = segmented(ui, p, &["Match system", "Light", "Dark"], &[], selected, true) {
                        self.engine.send(Command::SetTheme(Theme::ALL[i]));
                    }
                });

                section(ui, "Network");
                let mut all = s.all_networks;
                if ui.checkbox(&mut all, "Show VPN and virtual networks").changed() {
                    self.engine.send(Command::SetAllNetworks(all));
                }
                caption(
                    ui,
                    p,
                    "When off, only Wi-Fi and Ethernet addresses are listed. Addresses from VPNs, WSL, Docker and virtual machines usually can't be reached from another computer.",
                );

                section(ui, "Keyboard shortcuts");
                egui::Grid::new("shortcuts").num_columns(2).spacing(vec2(12.0, 8.0)).show(ui, |ui| {
                    key(ui, p, "F8");
                    ui.label("Share input with the other computer, or bring it back");
                    ui.end_row();
                    key(ui, p, "Esc");
                    ui.label("Bring input back to this computer while sharing");
                    ui.end_row();
                });

                section(ui, "About");
                caption(ui, p, &format!("Switchboard {}", env!("CARGO_PKG_VERSION")));
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::is_virtual;

    #[test]
    fn only_wifi_and_ethernet_count_as_real() {
        for real in ["WiFi", "Wi-Fi", "Ethernet", "Ethernet 2", "en0", "eth0", "enp3s0", "wlp2s0", "wlan0"] {
            assert!(!is_virtual(real), "{real}");
        }
        for fake in [
            "vEthernet (WSL (Hyper-V firewall))",
            "NordLynx",
            "Tailscale",
            "OpenVPN Data Channel Offload for NordVPN",
            "docker0",
            "br-1a2b3c",
            "virbr0",
            "utun3",
            "bridge100",
            "VMware Network Adapter VMnet8",
            "VirtualBox Host-Only Network",
            "Local Area Connection* 2",
        ] {
            assert!(is_virtual(fake), "{fake}");
        }
    }
}
