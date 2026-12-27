use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Page {
    General,
    Input,
    Sharing,
    Shortcuts,
    Network,
    Diagnostics,
}

impl Page {
    pub const ALL: [Self; 6] = [
        Self::General,
        Self::Input,
        Self::Sharing,
        Self::Shortcuts,
        Self::Network,
        Self::Diagnostics,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Input => "Input",
            Self::Sharing => "Sharing",
            Self::Shortcuts => "Shortcuts",
            Self::Network => "Connection",
            Self::Diagnostics => "Updates & diagnostics",
        }
    }
}

pub(super) fn clipboard_choice(
    ui: &mut Ui,
    p: &theme::Palette,
    current: ClipboardMode,
) -> ClipboardMode {
    let modes = [
        ClipboardMode::Off,
        ClipboardMode::Text,
        ClipboardMode::TextAndImages,
    ];
    let selected = modes.iter().position(|m| *m == current).unwrap_or(0);
    let choice = segmented(
        ui,
        p,
        &["Off", "Text only", "Text & images"],
        &[],
        selected,
        true,
    );
    caption(ui, p, "Copies travel when control moves. Both computers must opt in. The more restrictive choice applies.");
    caption(
        ui,
        p,
        if cfg!(target_os = "linux") {
            "Linux can’t detect private clipboard markers. Copies may include passwords and other sensitive text."
        } else {
            "Switchboard skips recognised private clipboard markers. Other copies can include passwords and sensitive text."
        },
    );
    choice.map_or(current, |i| modes[i])
}

impl App {
    pub(super) fn settings_page(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        egui::ScrollArea::vertical().id_salt(("prefs", self.page)).show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
                ui.set_width(ui.available_width().min(590.0));
                ui.spacing_mut().item_spacing = vec2(9.0, 8.0);
                connection::title(ui, self.page.title());
                ui.add_space(7.0);
                match self.page {
                    Page::General => self.general(ui, s, p),
                    Page::Input => self.input_settings(ui, s, p),
                    Page::Sharing => self.sharing_settings(ui, s, p),
                    Page::Shortcuts => self.shortcuts(ui, s, p),
                    Page::Network => {
                        self.network_picker(ui, s, p);
                        ui.add_space(12.0);
                        heading(ui, "Automatic reconnect");
                        caption(ui, p, if connected(s.phase) || s.reconnecting {
                            "Switchboard remembers this connection and looks for your paired computer after a network change. Disconnect stops automatic retries."
                        } else {
                            "Connect once to enable automatic reconnect. Switchboard verifies the saved pairing before accepting a new address."
                        });
                        ui.add_space(12.0);
                        self.firewall_card(ui, p, true);
                    }
                    Page::Diagnostics => self.diagnostics(ui, s, p),
                }
            });
        });
    }

    fn general(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Startup");
        let mut on = self.autostart;
        if ui
            .checkbox(&mut on, "Start Switchboard when I log in")
            .changed()
        {
            self.autostart_error = autostart::set(on).is_err();
            self.autostart = autostart::enabled();
        }
        caption(
            ui,
            p,
            "Start minimised and resume the last connection if it was active.",
        );
        if self.autostart_error {
            ui.colored_label(p.danger, "Couldn’t change the login setting.");
        }
        let mut close = s.close_to_tray && self.tray.is_some();
        let bar = if cfg!(target_os = "macos") {
            "menu bar"
        } else {
            "system tray"
        };
        let label = if cfg!(target_os = "linux") {
            "Minimise on close".to_owned()
        } else {
            format!("Close to the {bar}")
        };
        if ui
            .add_enabled(self.tray.is_some(), egui::Checkbox::new(&mut close, label))
            .changed()
        {
            self.engine.send(Command::SetCloseToTray(close));
        }
        if cfg!(target_os = "linux") && self.tray.is_some() {
            caption(ui, p, "When enabled, closing keeps sharing active. Reopen Switchboard with the window switcher or tray icon.");
        } else if close {
            caption(ui, p, &format!("Closing the window keeps sharing active. Use the {bar} icon to reopen or quit Switchboard."));
        } else if self.tray.is_some() {
            caption(ui, p, &format!("Closing the window quits Switchboard. Enable this to keep sharing from the {bar}."));
        } else {
            caption(
                ui,
                p,
                "A tray icon isn’t available. Closing the window quits Switchboard.",
            );
        }
        ui.add_space(14.0);
        heading(ui, "Appearance");
        let selected = Theme::ALL.iter().position(|t| *t == s.theme).unwrap_or(0);
        ui.scope(|ui| {
            ui.set_max_width(310.0);
            if let Some(i) = segmented(ui, p, &["System", "Light", "Dark"], &[], selected, true) {
                self.engine.send(Command::SetTheme(Theme::ALL[i]));
            }
        });
        ui.add_space(16.0);
        ui.separator();
        caption(
            ui,
            p,
            &format!(
                "Switchboard {}   ·   {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            ),
        );
        if ui.button("Quit Switchboard").clicked() {
            self.quitting = true;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn input_settings(&self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Send from this computer");
        self.inputs_ui(
            ui,
            s,
            p,
            !matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_)),
        );
        caption(
            ui,
            p,
            match s.inputs {
                Inputs::Both => "Typing follows the pointer onto the other computer.",
                Inputs::Keyboard => {
                    "Use Share input or your shortcut to send typing. The mouse stays here."
                }
                Inputs::Pointer => {
                    "Only the pointer crosses. Each keyboard stays on its own computer."
                }
            },
        );
        ui.add_space(14.0);
        heading(ui, "Pointer speed");
        ui.horizontal(|ui| {
            let mut value = s.speed;
            if speed_slider(ui, p, &mut value, s.inputs.mouse()) {
                self.engine.send(Command::SetSpeed(value));
            }
        });
        caption(
            ui,
            p,
            "1.0× matches local movement. Double-click the slider to reset.",
        );
        ui.add_space(14.0);
        heading(ui, "Moving between computers");
        if !s.supports_edges {
            caption(ui, p, "This desktop can’t track pointer edges. Use Share input or your shortcut to switch.");
            return;
        }
        let index = Crossing::ALL
            .iter()
            .position(|c| *c == s.crossing)
            .unwrap_or_default();
        if let Some(i) = segmented(
            ui,
            p,
            &["At the edge", "Pause at edge", "Push twice"],
            &[],
            index,
            s.inputs.mouse(),
        ) {
            self.engine.send(Command::SetCrossing(Crossing::ALL[i]));
        }
        caption(ui, p, "Pause for a quarter of a second or push twice within half a second to avoid accidental crossings.");
        let mut stay = s.stay_here;
        if ui.checkbox(&mut stay, "Stay on this computer").changed() {
            self.engine.send(Command::StayHere(stay));
        }
        caption(ui, p, "Pause edge crossings until you switch this off or restart. You can still share manually.");
    }

    fn sharing_settings(&self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Shared clipboard");
        if s.remembered {
            let choice = clipboard_choice(ui, p, s.clipboard);
            if choice != s.clipboard {
                self.engine.send(Command::SetClipboard(choice));
            }
            if connected(s.phase) {
                caption(ui, p, diagnostics::sharing(s));
            }
        } else {
            caption(
                ui,
                p,
                "Sharing is off. You can choose what to share when you compare the pairing code.",
            );
        }
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(8.0);
        heading(ui, "Sleep and locking");
        let mut lock = s.lock_together;
        let allowed = s.lock_supported && s.permitted && s.remembered;
        if ui
            .add_enabled(
                allowed || lock,
                egui::Checkbox::new(&mut lock, "Lock both computers together"),
            )
            .changed()
        {
            self.engine.send(Command::SetLockTogether(lock));
        }
        caption(ui, p, diagnostics::locking(s));
        if cfg!(not(target_os = "linux")) {
            caption(ui, p, "During a handoff, Switchboard requests that this display stay awake. Locking either screen pauses input on supported systems.");
        }
        caption(ui, p, "Unlock each computer locally. Switchboard can’t operate sign-in screens or administrator prompts.");
    }

    fn shortcuts(&self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        heading(ui, "Share or return input");
        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let label = |key: Option<u8>| key.map_or_else(|| "Disabled".into(), |k| format!("F{k}"));
        ui.add_enabled_ui(!handoff, |ui| {
            egui::ComboBox::from_id_salt("share-hotkey")
                .selected_text(label(s.hotkey))
                .show_ui(ui, |ui| {
                    for key in std::iter::once(None).chain((1..=12).map(Some)) {
                        if ui.selectable_label(s.hotkey == key, label(key)).clicked() {
                            self.engine.send(Command::SetHotkey(key));
                        }
                    }
                });
        });
        caption(ui, p, "This shortcut is active while connected. If another app uses it, choose another key or use Share input.");
        if s.hotkey_conflict {
            ui.colored_label(
                p.danger,
                "The shortcut isn’t available on this computer. Choose another key.",
            );
        }
        if handoff {
            caption(ui, p, "Return control before changing this shortcut.");
        }
        ui.add_space(14.0);
        heading(ui, "Emergency return");
        ui.horizontal(|ui| {
            key(ui, p, "Esc");
            ui.label("Press on the sending keyboard to return control.");
        });
        caption(ui, p, "Esc is fixed. On the receiving computer, choose Stop receiving or use its sharing shortcut.");
    }
}
