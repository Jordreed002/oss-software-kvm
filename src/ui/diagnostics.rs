//! Summaries are local. The copy action deliberately omits machine names,
//! addresses, free-form status text, update logs, clipboard and input data.
use super::*;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct Updates {
    checked: Option<Instant>,
    pub latest: Option<String>,
    history: Vec<String>,
    staged: Option<String>,
    installed: Option<String>,
    recovering: bool,
    guide_error: bool,
}

fn update_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    return std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Switchboard/update"));
    #[cfg(target_os = "macos")]
    return crate::core::trust::dir().ok().map(|p| p.join("update"));
    #[cfg(target_os = "linux")]
    None
}

fn read_file(dir: &Path, file: &str, limit: u64) -> Option<String> {
    let input = fs::File::open(dir.join(file)).ok()?;
    let mut text = String::new();
    input.take(limit).read_to_string(&mut text).ok()?;
    let text = text.trim_start_matches('\u{feff}').trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn commit(dir: &Path, file: &str) -> Option<String> {
    read_file(dir, file, 80)
        .filter(|id| id.len() >= 7 && id.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(|id| id[..7].to_owned())
}

impl Updates {
    pub fn open_guide(&mut self) {
        self.guide_error = !platform::open_update_guide();
    }

    pub fn guide_failed(&self) -> bool {
        self.guide_error
    }

    pub fn guide_notice(&self, ui: &mut Ui, p: &theme::Palette) {
        if self.guide_error {
            caption(
                ui,
                p,
                "Couldn’t open the browser. See Updating Switchboard in the project README.",
            );
        }
    }

    pub fn stale(&self) -> bool {
        self.checked
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
    }

    pub fn refresh(&mut self) {
        self.checked = Some(Instant::now());
        let Some(dir) = update_dir().filter(|p| p.is_absolute()) else {
            return;
        };
        self.history = read_file(&dir, "update.log", 256 * 1024)
            .unwrap_or_default()
            .lines()
            .rev()
            .take(8)
            .map(|line| line.chars().take(300).collect())
            .collect();
        self.latest = read_file(&dir, "status", 2048).or_else(|| self.history.first().cloned());
        self.staged = commit(&dir, "staged");
        self.installed = commit(&dir, "installed");
        self.recovering = dir.join("rollback").is_file();
    }
}

pub(super) fn sharing(s: &Snapshot) -> &'static str {
    match s.sharing {
        ClipboardMode::Off if s.clipboard == ClipboardMode::Off => "Off on this computer",
        ClipboardMode::Off if !connected(s.phase) => "Waiting for connection",
        ClipboardMode::Off if s.local_locked || s.peer_locked => {
            "Paused while a computer is locked"
        }
        ClipboardMode::Off => "Off or unavailable on the other computer",
        ClipboardMode::Text => "Sharing text only",
        ClipboardMode::TextAndImages => "Sharing text and images",
    }
}

pub(super) fn locking(s: &Snapshot) -> &'static str {
    if !s.lock_supported {
        "Locking is unavailable on this computer."
    } else if !s.permitted {
        "Allow input control on this computer before using linked locking."
    } else if !s.remembered {
        "Pair a computer to use linked locking."
    } else if !s.lock_together {
        "Off on this computer. Enable on both computers to request a lock when either one locks."
    } else if !connected(s.phase) {
        "Waiting for connection. Each computer locks independently while disconnected."
    } else if !s.peer_lock_supported {
        "Linked locking is unavailable on the other computer. Check its version and permissions."
    } else if !s.peer_lock_enabled {
        "Waiting for the other computer to enable linked locking."
    } else {
        "Ready. Both computers have enabled linked locking."
    }
}

fn phase(phase: Phase) -> &'static str {
    match phase {
        Phase::Idle => "Disconnected",
        Phase::Listening => "Waiting",
        Phase::Connecting => "Connecting",
        Phase::Confirm(_) | Phase::Approved => "Pairing",
        Phase::Ready => "Connected",
        Phase::Sending(_) => "Sending input",
        Phase::Receiving(_) => "Receiving input",
    }
}

pub(super) fn lines(
    s: &Snapshot,
    report: Option<&firewall::Report>,
) -> Vec<(&'static str, String)> {
    let mut lines = vec![
        (
            "Local build",
            format!("{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS),
        ),
        (
            "Peer build",
            s.peer_version.clone().unwrap_or_else(|| "Unknown".into()),
        ),
        ("Session", phase(s.phase).into()),
        ("LAN adapters", s.addresses.len().to_string()),
        (
            "Discovery",
            if s.discovery_available {
                "Available"
            } else {
                "Unavailable"
            }
            .into(),
        ),
        (
            "Input permission",
            if s.permitted {
                "Granted"
            } else {
                "Needs attention"
            }
            .into(),
        ),
        ("Clipboard", sharing(s).into()),
        ("Local displays", s.local.displays.len().to_string()),
    ];
    if let Some(report) = report {
        lines.push((
            "Firewall",
            format!("TCP {:?} · UDP {:?}", report.tcp, report.udp),
        ));
    }
    if let Some(start) = s.connected_at {
        let seconds = start.elapsed().as_secs();
        lines.push((
            "Connected for",
            format!(
                "{}h {:02}m {:02}s",
                seconds / 3600,
                seconds / 60 % 60,
                seconds % 60
            ),
        ));
    }
    if let Some(delay) = s.latency {
        lines.push((
            "Round trip",
            format!("{:.1} ms", delay.as_secs_f64() * 1000.0),
        ));
    }
    if s.failed_tries > 0 {
        lines.push(("Failed attempts", s.failed_tries.to_string()));
    }
    if let Some(reason) = s.last_failure {
        lines.push(("Last interruption", reason.into()));
    }
    if s.save_failed {
        lines.push(("Settings", "Couldn’t persist changes".into()));
    }
    lines
}

impl App {
    pub(super) fn update_guide(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        if s.peer_version.is_none() && s.last_failure == Some(engine::INCOMPATIBLE) {
            caption(ui, p, &format!(
                "This computer runs {}. The connection ended before the other version was available. Check Connection health on both computers and update both.",
                env!("CARGO_PKG_VERSION")
            ));
        }
        if ui.link("Open update guide").clicked() {
            self.updates.open_guide();
        }
        self.updates.guide_notice(ui, p);
    }

    pub(super) fn diagnostics(&mut self, ui: &mut Ui, s: &Snapshot, p: &theme::Palette) {
        let fw = self.firewall.lock().unwrap().state.clone();
        let lines = lines(s, fw.as_ref());
        heading(ui, "Connection health");
        if s.connected_at.is_some() {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        egui::Grid::new("health")
            .num_columns(2)
            .spacing(vec2(18.0, 8.0))
            .show(ui, |ui| {
                for (label, value) in &lines {
                    caption(ui, p, label);
                    ui.add(egui::Label::new(value.as_str()).wrap());
                    ui.end_row();
                }
            });
        caption(ui, p, locking(s));
        if !s.permitted {
            caption(ui, p, platform::permission_hint());
            if cfg!(target_os = "macos") && ui.button("Review input permissions").clicked() {
                platform::open_permission_settings();
            }
        }
        if s.peer_version
            .as_deref()
            .is_some_and(|v| v != env!("CARGO_PKG_VERSION"))
        {
            caption(
                ui,
                p,
                "The versions differ. Update both computers for the same feature set.",
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(if self.report_copied {
                    "Report copied"
                } else {
                    "Copy diagnostics"
                })
                .clicked()
            {
                let text = lines
                    .iter()
                    .map(|(key, value)| format!("{key}  {value}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.ctx().copy_text(text);
                self.report_copied = true;
            }
            if self.local.is_some()
                && !cfg!(target_os = "linux")
                && ui.button("Review firewall").clicked()
            {
                self.page = Page::Network;
            }
        });
        caption(ui, p, "The report excludes computer names, network addresses, pairing codes, logs and clipboard content.");
        ui.add_space(10.0);
        ui.separator();
        heading(ui, "Updates on this computer");
        self.update_guide(ui, s, p);
        if self.updates.recovering {
            ui.colored_label(
                p.danger,
                "Recovery pending. Keep the backup and review the updater log.",
            );
        }
        if let Some(installed) = &self.updates.installed {
            caption(ui, p, &format!("Installed revision   {installed}"));
        }
        if let Some(id) = &self.updates.staged {
            caption(
                ui,
                p,
                &format!("Staged revision   {id}   ·   Waiting for source and input checks"),
            );
        }
        if let Some(message) = &self.updates.latest {
            ui.label(message);
        } else if cfg!(target_os = "linux") {
            caption(ui, p, "Linux builds are updated manually.");
        } else {
            caption(ui, p, "No local updater history yet. Automatic updates require a configured source checkout.");
        }
        if !self.updates.history.is_empty() {
            ui.collapsing("Recent update history", |ui| {
                for line in &self.updates.history {
                    caption(ui, p, line);
                }
            });
        }
        if !cfg!(target_os = "linux") && quiet(ui, "Refresh update status").clicked() {
            self.updates.refresh();
        }
    }
}
