//! Named layouts stay on this machine. Only Apply changes the shared document.

use super::{button, theme};
use crate::core::{
    engine::{
        valid_layout_name, Command, Handle, LayoutPreset, Snapshot, MAX_LAYOUT_NAME,
        MAX_LAYOUT_PRESETS,
    },
    proto::Doc,
};
use crate::ui::{caption, primary};
use eframe::egui::{self, vec2, Button, Label, RichText, Ui};

pub(super) struct Editor {
    epoch: u64,
    screen: Screen,
}

enum Screen {
    Save { draft: String, focus: bool },
    Choose,
    Preview(String),
    Replace(String),
    Remove(String),
}

fn find<'a>(s: &'a Snapshot, name: &str) -> Option<&'a LayoutPreset> {
    s.layout_presets.iter().find(|preset| preset.name == name)
}

pub(super) fn controls(ui: &mut Ui, s: &Snapshot, idle: bool) -> Option<Editor> {
    let enabled = idle && s.layouts_available;
    let save = ui
        .add_enabled(enabled && !s.config_unavailable, button("Save layout…"))
        .on_hover_text("Name this arrangement on this computer.")
        .clicked();
    let choose = ui
        .add_enabled(
            enabled && !s.layout_presets.is_empty(),
            button("Apply layout"),
        )
        .on_hover_text("Preview or remove a saved layout.")
        .on_disabled_hover_text(if s.layout_presets.is_empty() {
            "Save a layout first."
        } else {
            "Finish editing and unlock both computers to choose a layout."
        })
        .clicked();
    let screen = if save {
        Screen::Save {
            draft: s
                .interrupted_layout
                .as_ref()
                .and_then(|notice| notice.draft.clone())
                .unwrap_or_default(),
            focus: true,
        }
    } else if choose {
        Screen::Choose
    } else {
        let name = s.suggested_layout.as_ref().filter(|_| enabled)?;
        if ui.available_size_before_wrap().x < 170.0 {
            ui.end_row();
        }
        if !ui
            .add(
                Button::new(RichText::new(format!("Suggested · {name}")).font(theme::strong(12.5)))
                    .frame(false)
                    .truncate(),
            )
            .on_hover_text(format!("Preview “{name}” for these displays."))
            .clicked()
        {
            return None;
        }
        Screen::Preview(name.clone())
    };
    Some(Editor {
        epoch: s.layout_epoch,
        screen,
    })
}

impl Editor {
    pub(super) fn draft(&self) -> Option<String> {
        match &self.screen {
            Screen::Save { draft, .. } | Screen::Replace(draft) => Some(draft.clone()),
            _ => None,
        }
    }

    pub(super) fn current(&self, s: &Snapshot) -> bool {
        s.layouts_available
            && self.epoch == s.layout_epoch
            && match &self.screen {
                Screen::Save { .. } => !s.config_unavailable,
                Screen::Choose => !s.layout_presets.is_empty(),
                Screen::Preview(name) => find(s, name).is_some(),
                Screen::Remove(name) => !s.config_unavailable && find(s, name).is_some(),
                Screen::Replace(name) => {
                    !s.config_unavailable && find(s, name).is_some_and(|preset| preset.matches)
                }
            }
    }

    pub(super) fn previewing(&self) -> bool {
        matches!(self.screen, Screen::Preview(_))
    }

    pub(super) fn preview<'a>(&self, s: &'a Snapshot) -> Option<&'a Doc> {
        match &self.screen {
            Screen::Preview(name) => Some(&find(s, name)?.doc),
            _ => None,
        }
    }

    /// Keep handoff suspended across steps. Return true to leave the editor.
    pub(super) fn show(&mut self, ui: &mut Ui, s: &Snapshot, engine: &Handle) -> bool {
        ui.push_id(std::mem::discriminant(&self.screen), |ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 5.0);
            ui.spacing_mut().button_padding.x = 9.0;
            self.content(ui, s, engine)
        })
        .inner
    }

    fn content(&mut self, ui: &mut Ui, s: &Snapshot, engine: &Handle) -> bool {
        let p = theme::palette(ui.ctx());
        let epoch = self.epoch;
        let mut close = false;
        let mut next = None;
        let replace = matches!(self.screen, Screen::Replace(_));
        match &mut self.screen {
            Screen::Save { draft, focus } => {
                ui.label(RichText::new("Save layout").font(theme::strong(15.0)));
                let edit = ui.add(
                    egui::TextEdit::singleline(draft)
                        .hint_text("Layout name, e.g. Desk")
                        .char_limit(MAX_LAYOUT_NAME)
                        .desired_width(ui.available_width()),
                );
                if std::mem::take(focus) {
                    edit.request_focus();
                }
                let name = draft.trim();
                let existing = find(s, name);
                let error = if !name.is_empty() && !valid_layout_name(name) {
                    Some("Choose a name without special control characters.")
                } else if existing.is_some_and(|preset| !preset.matches) {
                    Some("That name is saved for different displays. Choose another name.")
                } else if existing.is_none() && s.layout_presets.len() >= MAX_LAYOUT_PRESETS {
                    Some("Layout limit reached. Remove a layout or replace an existing one.")
                } else {
                    None
                };
                caption(
                    ui,
                    p,
                    error.unwrap_or("Saved on this computer for this pair."),
                );
                ui.horizontal(|ui| {
                    let label = if existing.is_some() {
                        "Replace…"
                    } else {
                        "Save"
                    };
                    let valid = !name.is_empty() && error.is_none();
                    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.add_enabled(valid, primary(label, p)).clicked() || (valid && enter) {
                        if existing.is_some() {
                            next = Some(Screen::Replace(name.to_owned()));
                        } else {
                            engine.send(Command::SaveLayout {
                                name: name.to_owned(),
                                epoch,
                                overwrite: false,
                            });
                            close = true;
                        }
                    }
                    close |= ui.button("Cancel").clicked();
                });
            }
            Screen::Choose => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Saved layouts").font(theme::strong(15.0)));
                    close = ui.button("Cancel").clicked();
                });
                next = picker(ui, s);
            }
            Screen::Preview(name) => {
                title(ui, "Preview", name);
                let (Some(preset), Some(doc)) = (find(s, name), &s.doc) else {
                    return true;
                };
                let current = preset.is_current(doc);
                caption(
                    ui,
                    p,
                    if current {
                        "Both computers already use this arrangement."
                    } else if preset.matches {
                        "This will change the layout on both computers."
                    } else {
                        "Displays have changed. Both computers will use this adjusted layout."
                    },
                );
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!current, primary("Apply layout", p))
                        .clicked()
                    {
                        engine.send(Command::ApplyLayout {
                            name: name.clone(),
                            epoch,
                        });
                        close = true;
                    }
                    if ui.button("Saved layouts").clicked() {
                        next = Some(Screen::Choose);
                    }
                    close |= ui.button("Cancel").clicked();
                });
            }
            Screen::Replace(name) | Screen::Remove(name) => {
                let verb = if replace { "Replace" } else { "Remove" };
                title(ui, verb, name);
                caption(
                    ui,
                    p,
                    if replace {
                        "The current arrangement will replace this saved layout on this computer."
                    } else {
                        "Remove this saved layout from this computer? The current arrangement stays in place."
                    },
                );
                ui.horizontal(|ui| {
                    if ui.button(RichText::new(verb).color(p.danger)).clicked() {
                        engine.send(if replace {
                            Command::SaveLayout {
                                name: name.clone(),
                                epoch,
                                overwrite: true,
                            }
                        } else {
                            Command::DeleteLayout {
                                name: name.clone(),
                                epoch,
                            }
                        });
                        close = true;
                    }
                    if ui.button("Back").clicked() {
                        next = Some(if replace {
                            Screen::Save {
                                draft: name.clone(),
                                focus: true,
                            }
                        } else {
                            Screen::Choose
                        });
                    }
                    close |= ui.button("Cancel").clicked();
                });
            }
        }
        if let Some(screen) = next {
            self.screen = screen;
            ui.ctx().request_repaint();
        }
        close
    }
}

fn picker(ui: &mut Ui, s: &Snapshot) -> Option<Screen> {
    let mut next = None;
    let p = theme::palette(ui.ctx());
    egui::ScrollArea::vertical()
        .max_height(136.0)
        .show(ui, |ui| {
            for preset in &s.layout_presets {
                let name = &preset.name;
                let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
                ui.allocate_ui_with_layout(
                    size,
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if ui
                            .add_enabled(!s.config_unavailable, Button::new("Remove…"))
                            .clicked()
                        {
                            next = Some(Screen::Remove(name.clone()));
                        }
                        if ui.button("Preview").clicked() {
                            next = Some(Screen::Preview(name.clone()));
                        }
                        if s.doc.as_ref().is_some_and(|doc| preset.is_current(doc)) {
                            caption(ui, p, "Current");
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(Label::new(name).truncate()).on_hover_text(name);
                        });
                    },
                );
            }
        });
    next
}

fn title(ui: &mut Ui, action: &str, name: &str) {
    ui.add(
        Label::new(RichText::new(format!("{action} · {name}")).font(theme::strong(15.0))).wrap(),
    );
}
