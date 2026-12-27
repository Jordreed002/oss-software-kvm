//! Pairing and recovery share a single page. Network details stay available
//! even when discovery is unavailable or a trusted device has changed address.
use super::*;
use crate::core::discovery::Address;

pub(super) fn selected_address(
    addresses: &[Address],
    old: Option<Ipv4Addr>,
    all: bool,
) -> Option<Ipv4Addr> {
    let mut choices = addresses.iter().filter(|a| all || !a.virtual_);
    old.filter(|ip| choices.clone().any(|a| a.ip == *ip))
        .or_else(|| choices.next().map(|a| a.ip))
}

impl App {
    pub(super) fn sync_selection(&mut self, s: &Snapshot) {
        let listener = s.active_link.filter(|l| l.listening).map(|l| l.ip);
        let local = selected_address(&s.addresses, listener.or(self.local), s.all_networks);
        self.select_network(local, &s.addresses);
    }

    fn select_network(&mut self, local: Option<Ipv4Addr>, addresses: &[Address]) {
        let network = addresses.iter().find(|a| Some(a.ip) == local);
        let mut fw = self.firewall.lock().unwrap();
        if self.local != local || fw.network.as_ref() != network {
            self.local = local;
            fw.network = network.cloned();
            fw.generation = fw.generation.wrapping_add(1);
            fw.state = None;
            fw.checked_at = None;
            fw.fixed = None;
        }
    }

    pub(super) fn watch_firewall(&self, ctx: &egui::Context, s: &Snapshot) {
        if cfg!(target_os = "linux")
            || self.local.is_none()
            || !(s.phase == Phase::Listening
                || self.manual && s.phase == Phase::Idle
                || self.settings && matches!(self.page, Page::Network | Page::Diagnostics))
        {
            return;
        }
        let fw = self.firewall.lock().unwrap();
        if fw.busy {
            return;
        }
        let problem = fw.state.as_ref().is_some_and(firewall::Report::problem);
        let every = Duration::from_secs(if problem { 10 } else { 120 });
        if let Some(t) = fw
            .checked_at
            .filter(|t| *t >= self.phase_at && t.elapsed() < every)
        {
            ctx.request_repaint_after(
                every.saturating_sub(t.elapsed()) + Duration::from_millis(50),
            );
            return;
        }
        drop(fw);
        self.check_firewall(ctx, None);
    }

    fn check_firewall(&self, ctx: &egui::Context, repair: Option<firewall::Report>) {
        let mut fw = self.firewall.lock().unwrap();
        if fw.busy
            || repair
                .as_ref()
                .is_some_and(|report| report.local != self.local || !report.can_fix())
        {
            return;
        }
        fw.busy = true;
        fw.fixing = repair.is_some();
        let (generation, shared, ctx, local) = (
            fw.generation,
            self.firewall.clone(),
            ctx.clone(),
            self.local,
        );
        std::thread::spawn(move || {
            let fixed = repair.as_ref().map(firewall::fix);
            let state = firewall::check(local);
            let mut fw = shared.lock().unwrap();
            if generation == fw.generation {
                if fixed.is_some() {
                    fw.fixed = fixed;
                }
                fw.state = Some(state);
                fw.checked_at = Some(Instant::now());
            }
            fw.busy = false;
            fw.fixing = false;
            drop(fw);
            ctx.request_repaint();
        });
    }

    pub(super) fn firewall_card(&self, ui: &mut Ui, p: &theme::Palette, show_ok: bool) {
        if cfg!(target_os = "linux") || self.local.is_none() {
            return;
        }
        let (state, busy, fixing, fixed) = {
            let fw = self.firewall.lock().unwrap();
            (fw.state.clone(), fw.busy, fw.fixing, fw.fixed)
        };
        let Some(report) = state.filter(|state| state.local == self.local) else {
            if show_ok {
                caption(ui, p, "Checking incoming connections…");
            }
            return;
        };
        if !show_ok && !report.problem() {
            return;
        }
        let title = if report.problem() {
            "Review incoming connections"
        } else if report.tcp == firewall::State::Unknown {
            "Firewall status unavailable"
        } else {
            "Firewall allows incoming connections"
        };
        let edge = if report.problem() { p.seam } else { p.border };
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0, edge))
            .corner_radius(CornerRadius::same(5))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                heading(ui, title);
                let summary = report.summary();
                if !summary.is_empty() {
                    caption(ui, p, &summary);
                }
                ui.horizontal_wrapped(|ui| {
                    if report.can_fix() {
                        let action = if fixing {
                            "Waiting for permission…"
                        } else {
                            "Allow Switchboard…"
                        };
                        if ui.add_enabled(!busy, primary(action, p)).clicked() {
                            self.check_firewall(ui.ctx(), Some(report.clone()));
                        }
                    }
                    if ui.button("Open firewall settings").clicked() {
                        firewall::open_settings();
                    }
                    if ui.add_enabled(!busy, Button::new("Check again")).clicked() {
                        self.check_firewall(ui.ctx(), None);
                    }
                });
                match fixed {
                    Some(firewall::Fixed::Cancelled) => {
                        caption(ui, p, "Permission cancelled. No rules changed.")
                    }
                    Some(firewall::Fixed::Failed) => caption(
                        ui,
                        p,
                        "Couldn’t apply the change. Review the current rules in firewall settings.",
                    ),
                    Some(firewall::Fixed::Done) if report.problem() => caption(
                        ui,
                        p,
                        "Rules changed, but the check still found a restriction.",
                    ),
                    _ => (),
                }
            });
    }

    pub(super) fn connection_page(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        egui::ScrollArea::vertical()
            .id_salt(("connection", std::mem::discriminant(&s.phase)))
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::symmetric(26, 22))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().min(600.0));
                        ui.spacing_mut().item_spacing = vec2(10.0, 10.0);
                        if s.last_failure == Some(engine::INCOMPATIBLE)
                            && (s.reconnecting || s.status == engine::INCOMPATIBLE)
                        {
                            self.update_guide(ui, s, p);
                            ui.separator();
                        }
                        match s.phase {
                            Phase::Confirm(code) => {
                                title(ui, "Compare both screens");
                                ui.label(
                                    "Check that these six digits match on the other computer.",
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{:03}  {:03}",
                                        code / 1000,
                                        code % 1000
                                    ))
                                    .font(theme::strong(38.0)),
                                );
                                ui.add_space(6.0);
                                ui.separator();
                                heading(ui, "Clipboard sharing for this pair");
                                self.pairing_clipboard =
                                    preferences::clipboard_choice(ui, p, self.pairing_clipboard);
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui.add(primary("Codes match", p)).clicked() && self.settled()
                                    {
                                        self.engine.send(Command::Approve {
                                            code,
                                            clipboard: self.pairing_clipboard,
                                        });
                                    }
                                    if ui.button("Cancel pairing").clicked() && self.settled() {
                                        self.engine.send(Command::Disconnect);
                                    }
                                });
                            }
                            Phase::Idle => self.find_computer(ui, s, p),
                            Phase::Listening | Phase::Connecting | Phase::Approved => {
                                self.waiting(ui, s, p)
                            }
                            _ => (),
                        }
                    });
            });
    }

    fn find_computer(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        title(ui, "Find a computer");
        ui.label("Open Switchboard on both computers. Choose Make visible on one, then select it on the other.");
        ui.add_space(8.0);
        heading(ui, "Nearby computers");
        if s.nearby.is_empty() {
            let note = if !s.discovery_available {
                "Discovery is unavailable. Close other copies of Switchboard or enter an address below."
            } else if self.local.is_none() {
                "No Wi-Fi or Ethernet address found. Check the network or choose another adapter under Manual setup."
            } else {
                "Looking for computers on this network…"
            };
            Frame::new()
                .fill(p.card)
                .corner_radius(CornerRadius::same(5))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    caption(ui, p, note);
                });
        } else {
            for nearby in &s.nearby {
                let ip = nearby.ip;
                ui.push_id(ip, |ui| {
                    Frame::new()
                        .fill(p.card)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let name = nearby.name.as_deref().unwrap_or("Switchboard computer");
                                ui.allocate_ui_with_layout(
                                    vec2((ui.available_width() - 100.0).max(100.0), 36.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.y = 1.0;
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(name).font(theme::strong(14.0)),
                                            )
                                            .truncate(),
                                        );
                                        caption(ui, p, &ip.to_string());
                                    },
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.add(primary("Connect", p)).clicked() && self.settled() {
                                        self.connect(ip);
                                    }
                                });
                            });
                        });
                });
            }
            caption(
                ui,
                p,
                if s.remembered {
                    "Switchboard will verify this computer against your saved pairing."
                } else {
                    "Names are unverified until you compare the code on both screens."
                },
            );
        }
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        heading(ui, "Connect from the other computer");
        caption(
            ui,
            p,
            "Show this computer’s name on your local network for up to two minutes.",
        );
        let button = if s.nearby.is_empty() {
            primary("Make visible", p)
        } else {
            Button::new("Make visible")
        };
        if ui.add_enabled(self.local.is_some(), button).clicked() && self.settled() {
            if let Some(ip) = self.local {
                self.remember_addresses();
                self.engine.send(Command::Listen(ip));
            }
        }
        ui.add_space(8.0);
        ui.separator();
        if ui
            .button(if self.manual {
                "Hide manual setup"
            } else {
                "Manual setup"
            })
            .clicked()
        {
            self.manual = !self.manual;
        }
        if self.manual {
            self.network_picker(ui, s, p);
            heading(ui, "Other computer’s address");
            ui.horizontal(|ui| {
                let edit = ui.add(
                    TextEdit::singleline(&mut self.peer)
                        .hint_text("e.g. 192.168.1.20")
                        .desired_width((ui.available_width() - 112.0).max(130.0))
                        .margin(Margin::symmetric(8, 6)),
                );
                let ip = self
                    .peer
                    .trim()
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(|ip| ip.is_private() && !s.addresses.iter().any(|a| a.ip == *ip));
                let go = ui
                    .add_enabled(ip.is_some(), Button::new("Connect"))
                    .clicked()
                    || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if let Some(ip) = ip.filter(|_| go && self.settled()) {
                    self.connect(ip);
                }
            });
            caption(
                ui,
                p,
                "Enter the private IPv4 address shown on the other computer.",
            );
            self.firewall_card(ui, p, false);
        }
    }

    fn connect(&mut self, ip: Ipv4Addr) {
        self.peer = ip.to_string();
        self.remember_addresses();
        self.engine.send(Command::Connect(ip));
    }

    pub(super) fn network_picker(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Network for incoming connections");
        let mut all = s.all_networks;
        let label = |a: &Address| format!("{}   ·   {}", a.name, a.ip);
        let selected = s.addresses.iter().find(|a| Some(a.ip) == self.local);
        let disabled = s.phase != Phase::Idle;
        ui.add_enabled_ui(!disabled, |ui| {
            egui::ComboBox::from_id_salt("local-address")
                .selected_text(selected.map_or_else(|| "No local network".into(), label))
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for a in s.addresses.iter().filter(|a| all || !a.virtual_) {
                        if ui
                            .selectable_label(self.local == Some(a.ip), label(a))
                            .clicked()
                        {
                            self.select_network(Some(a.ip), &s.addresses);
                            self.remember_addresses();
                        }
                    }
                });
            if ui
                .checkbox(&mut all, "Show VPN and virtual networks")
                .changed()
            {
                self.engine.send(Command::SetAllNetworks(all));
                self.select_network(
                    selected_address(&s.addresses, self.local, all),
                    &s.addresses,
                );
                self.remember_addresses();
            }
        });
        if disabled {
            caption(ui, p, "Disconnect before changing the incoming network.");
        } else if selected.is_some_and(|a| a.virtual_) {
            caption(
                ui,
                p,
                "Virtual networks may be unreachable from the other computer.",
            );
        }
    }

    fn waiting(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        if s.reconnecting {
            title(ui, "Reconnecting");
            if let Some(at) = s.retry_at {
                let seconds = at
                    .saturating_duration_since(Instant::now())
                    .as_secs_f32()
                    .ceil() as u64;
                ui.label(format!("Next attempt in {seconds}s"));
                ui.ctx().request_repaint_after(Duration::from_secs(1));
            } else {
                ui.label("Waiting for your paired computer on the local network.");
            }
        } else if s.phase == Phase::Listening {
            title(ui, "Visible nearby");
            ui.label("Choose this computer on the other screen. If it doesn’t appear, use Manual setup there.");
        } else if s.phase == Phase::Approved {
            title(ui, "Waiting for approval");
            ui.label("Confirm the matching code on the other computer.");
        } else {
            title(ui, "Connecting…");
            ui.label("Leave Switchboard open on both screens.");
        }
        if let Some(link) = s.active_link.filter(|l| l.listening) {
            ui.add_space(6.0);
            heading(ui, "This computer’s address");
            let ip = link.ip.to_string();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&ip).font(theme::strong(24.0)));
                let copied = self
                    .copied_at
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                if quiet(ui, if copied { "Copied" } else { "Copy" }).clicked() {
                    ui.ctx().copy_text(ip);
                    self.copied_at = Some(Instant::now());
                }
            });
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if s.reconnecting {
                if ui
                    .add_enabled(s.retry_at.is_some(), primary("Retry now", p))
                    .clicked()
                    && self.settled()
                {
                    self.engine.send(Command::RetryNow);
                }
                if ui.button("Change network").clicked() && self.settled() {
                    self.manual = true;
                    self.engine.send(Command::Disconnect);
                }
            }
            let cancel = match s.phase {
                _ if s.reconnecting => "Disconnect",
                Phase::Listening => "Stop waiting",
                _ => "Cancel",
            };
            if ui.button(cancel).clicked() && self.settled() {
                self.engine.send(Command::Disconnect);
            }
        });
        if s.phase == Phase::Listening {
            self.firewall_card(ui, p, false);
        }
    }
}

pub(super) fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(theme::strong(22.0)));
}
