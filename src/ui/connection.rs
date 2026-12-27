//! Pairing and recovery share a single page. Network details stay available
//! even when discovery is unavailable or a trusted device has changed address.
use super::*;
use crate::core::discovery::Address;
use recovery::Action;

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
        let separate_setup = self.manual
            && (s.remembered
                || self.network_first
                || matches!(
                    s.recovery,
                    Some(engine::Recovery::DifferentPeer | engine::Recovery::AddressChanged)
                ));
        egui::ScrollArea::vertical()
            .id_salt((
                "connection",
                std::mem::discriminant(&s.phase),
                separate_setup,
                self.network_first,
            ))
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::symmetric(26, 22))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().min(600.0));
                        ui.spacing_mut().item_spacing = vec2(10.0, 10.0);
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
                            Phase::Idle if separate_setup => self.manual_page(ui, s, p),
                            Phase::Idle if s.remembered => self.paired(ui, s, p),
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
        let prompt = self.prompt(s);
        if prompt.action.is_some() {
            self.guidance(ui, s, p, &prompt);
            ui.separator();
        }
        title(ui, "Find a computer");
        ui.label("Open Switchboard on both computers. Choose Make visible on one, then select it on the other.");
        ui.add_space(8.0);
        self.nearby(ui, s, p);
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
            self.listen();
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
            self.address_entry(ui, s, p);
            self.firewall_card(ui, p, false);
        }
    }

    fn nearby(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Nearby computers");
        if s.nearby.is_empty() {
            let note = if !s.discovery_available {
                "Discovery is unavailable. Close other copies of Switchboard or enter an address manually."
            } else if self.local.is_none() {
                "No Wi-Fi or Ethernet address found. Check the network or choose another adapter."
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
                                    if ui
                                        .add(if s.remembered {
                                            Button::new("Connect")
                                        } else {
                                            primary("Connect", p)
                                        })
                                        .clicked()
                                        && self.settled()
                                    {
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
    }

    fn address_entry(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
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
                .add_enabled(ip.is_some(), primary("Connect", p))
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
    }

    pub(super) fn listen(&mut self) {
        if let Some(ip) = self.local {
            self.manual = false;
            self.network_first = false;
            self.remember_addresses();
            self.engine.send(Command::Listen(ip));
        }
    }

    fn manual_page(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        ui.horizontal_wrapped(|ui| {
            if quiet(ui, "Back").clicked() {
                self.manual = false;
                self.network_first = false;
            }
        });
        title(
            ui,
            if self.network_first {
                "Choose network"
            } else {
                "Manual setup"
            },
        );
        if self.network_first {
            self.network_picker(ui, s, p);
            if self.local.is_none() {
                caption(
                    ui,
                    p,
                    "Join the same Wi-Fi or Ethernet network as the other computer.",
                );
            }
            let label = if s.remembered {
                caption(
                    ui,
                    p,
                    "Wait up to two minutes without sharing this computer’s name.",
                );
                Action::Wait.label()
            } else {
                caption(
                    ui,
                    p,
                    "Share this computer’s name on this network for up to two minutes.",
                );
                "Make visible"
            };
            if ui
                .add_enabled(self.local.is_some(), primary(label, p))
                .clicked()
                && self.settled()
            {
                self.listen();
            }
            self.firewall_card(ui, p, false);
            if s.remembered && ui.link("Enter the other computer’s address").clicked() {
                self.network_first = false;
            }
        } else {
            self.address_entry(ui, s, p);
            let wait = if s.remembered {
                Action::Wait.label()
            } else {
                "Make this computer visible…"
            };
            if ui.link(wait).clicked() {
                self.network_first = true;
            }
            ui.add_space(6.0);
            ui.separator();
            self.nearby(ui, s, p);
        }
    }

    fn paired(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let prompt = self.prompt(s);
        caption(ui, p, "Paired computer");
        title(ui, paired_name(s));
        self.guidance(ui, s, p, &prompt);
    }

    fn guidance(
        &mut self,
        ui: &mut Ui,
        s: &Snapshot,
        p: &theme::Palette,
        prompt: &recovery::Prompt,
    ) {
        ui.label(prompt.hint);
        let now = Instant::now();
        if let Some(at) = s
            .retry_at
            .filter(|at| *at > now && s.reconnect_until.is_none_or(|until| *at < until))
        {
            let seconds = at.saturating_duration_since(now).as_secs_f32().ceil() as u64;
            caption(ui, p, &format!("Next attempt in {seconds}s"));
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if let Some(action) = prompt.action {
                if ui
                    .add(primary(action.label(), p).min_size(vec2(108.0, 34.0)))
                    .clicked()
                    && self.settled()
                {
                    self.perform(s, action);
                }
            }
            if s.phase != Phase::Idle {
                if ui.button(recovery::stop_label(s)).clicked() && self.settled() {
                    self.engine.send(Command::Disconnect);
                }
            } else if let Some(action) = prompt.alternative(s) {
                if ui.button(action.label()).clicked() && self.settled() {
                    self.perform(s, action);
                }
            }
            if s.remembered
                && !matches!(
                    prompt.action,
                    Some(Action::Address | Action::Network | Action::Connect)
                )
                && prompt.alternative(s) != Some(Action::Connect)
                && ui
                    .link("Manual setup")
                    .on_hover_text(if s.phase == Phase::Idle {
                        "Use another network or enter an address."
                    } else {
                        "Stop this attempt and change the connection details."
                    })
                    .clicked()
                && self.settled()
            {
                self.perform(
                    s,
                    if s.saved_route.is_some_and(|link| link.listening) {
                        Action::Network
                    } else {
                        Action::Connect
                    },
                );
            }
        });
        if prompt.action == Some(Action::Guide) {
            self.updates.guide_notice(ui, p);
        }
    }

    fn connect(&mut self, ip: Ipv4Addr) {
        self.manual = false;
        self.network_first = false;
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
            caption(
                ui,
                p,
                "End the current connection or attempt to change networks.",
            );
        } else if selected.is_some_and(|a| a.virtual_) {
            caption(
                ui,
                p,
                "Virtual networks may be unreachable from the other computer.",
            );
        }
    }

    fn waiting(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let prompt = self.prompt(s);
        if s.remembered {
            caption(ui, p, "Paired computer");
            title(ui, paired_name(s));
        } else {
            title(ui, prompt.reason);
        }
        self.guidance(ui, s, p, &prompt);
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
    }
}

pub(super) fn paired_name(s: &Snapshot) -> &str {
    if s.peer_name.is_empty() {
        "Other computer"
    } else {
        &s.peer_name
    }
}

pub(super) fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(theme::strong(22.0)));
}
