//! Per-user preferences and saved arrangements, stored as plain `key value`
//! lines in the Switchboard folder next to the pairing secret.

pub(super) mod presets;

use super::clipboard::ClipboardMode;
use super::proto::{Doc, Inputs, Placement};
use super::trust;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::PathBuf,
};

const FILE: &str = "settings.txt";

/// How to get back to the other computer after a restart or a lost connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub listening: bool,
    /// The address listened on, or connected to.
    pub ip: Ipv4Addr,
}

impl Link {
    fn parse(role: &str, address: &str) -> Option<Self> {
        let listening = match role {
            "listen" => true,
            "connect" => false,
            _ => return None,
        };
        let ip = address
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| ip.is_private())?;
        Some(Self { listening, ip })
    }

    fn role(self) -> &'static str {
        if self.listening {
            "listen"
        } else {
            "connect"
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub machine: u64,
    pub inputs: Inputs,
    pub speed: f64,
    pub peer_address: String,
    pub local_address: String,
    /// Automatic retry intent, cleared immediately on Disconnect.
    pub link: Option<Link>,
    /// Last authenticated route. Only an explicit Reconnect can use it by itself.
    pub saved_route: Option<Link>,
    /// Saved arrangement per peer machine id.
    pub layouts: BTreeMap<u64, Doc>,
    /// Explicit local snapshots, separate from the last shared document.
    pub(super) presets: presets::Presets,
    /// Window appearance: follow the OS, or always light or dark.
    pub theme: Theme,
    /// List VPN and virtual network addresses too.
    pub all_networks: bool,
    /// Send and accept clipboard contents.
    pub clipboard: ClipboardMode,
    /// Set only by the user. A missing tray always falls back to quitting.
    pub close_to_tray: bool,
    /// Number of the global function key, or disabled. Esc is always available.
    pub hotkey: Option<u8>,
    /// Name of the last authenticated computer, never taken from a beacon.
    pub peer_name: String,
    /// Last authenticated listening adapter. A new network needs an explicit choice.
    pub adapter: String,
    /// No destination when the existing file was unreadable. Don't replace it with defaults.
    directory: Option<PathBuf>,
    pub load_failed: bool,
    /// When either computer locks, lock the other too.
    pub lock_together: bool,
    /// How eagerly the pointer crosses to the other computer.
    pub crossing: Crossing,
}

/// Guards against crossing by accident while working near an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Crossing {
    /// As soon as the pointer reaches the edge.
    #[default]
    Immediate,
    /// After the pointer keeps pushing against the edge for a moment.
    Pause,
    /// On the second push against the edge in quick succession.
    DoubleTap,
}

impl Crossing {
    pub const ALL: [Crossing; 3] = [Crossing::Immediate, Crossing::Pause, Crossing::DoubleTap];
    fn name(self) -> &'static str {
        match self {
            Crossing::Immediate => "immediate",
            Crossing::Pause => "pause",
            Crossing::DoubleTap => "tap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub const ALL: [Theme; 3] = [Theme::System, Theme::Light, Theme::Dark];
    fn name(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            machine: rand::random::<u64>() | 1,
            inputs: Inputs::Both,
            speed: if cfg!(target_os = "macos") { 1.5 } else { 1.0 },
            peer_address: String::new(),
            local_address: String::new(),
            link: None,
            saved_route: None,
            layouts: BTreeMap::new(),
            presets: BTreeMap::new(),
            theme: Theme::System,
            all_networks: false,
            clipboard: ClipboardMode::Off,
            close_to_tray: false,
            hotkey: Some(8),
            peer_name: String::new(),
            adapter: String::new(),
            directory: None,
            load_failed: false,
            lock_together: false,
            crossing: Crossing::Immediate,
        }
    }
}

fn parse_doc(text: &str) -> Option<Doc> {
    let mut it = text.split_whitespace();
    let version = it.next()?.parse().ok()?;
    let author = it.next()?.parse().ok()?;
    let mut placements = Vec::new();
    while let Some(machine) = it.next() {
        let p = Placement {
            machine: machine.parse().ok()?,
            scale: it.next()?.parse().ok()?,
            x: it.next()?.parse().ok()?,
            y: it.next()?.parse().ok()?,
        };
        if !(p.scale.is_finite() && p.x.is_finite() && p.y.is_finite()) || p.scale <= 0.0 {
            return None;
        }
        placements.push(p);
    }
    Some(Doc {
        version,
        author,
        placements,
    })
}

impl Settings {
    pub fn load(remembered: bool) -> Settings {
        Self::load_from(trust::dir().ok(), remembered)
    }

    pub(super) fn load_from(directory: Option<PathBuf>, remembered: bool) -> Settings {
        let mut s = Settings {
            directory,
            ..Settings::default()
        };
        let Some(dir) = &s.directory else {
            s.load_failed = true;
            return s;
        };
        match fs::read_to_string(dir.join(FILE)) {
            Ok(text) => {
                // Before 0.4 a saved pair had sharing on unless explicitly disabled.
                // A fresh installation or a forgotten pair never inherits that default.
                if remembered {
                    s.clipboard = ClipboardMode::TextAndImages;
                }
                s.parse(&text);
                if !remembered {
                    s.clear_pair();
                } else {
                    // Pre-upgrade listen/connect records came from a successful
                    // session. A manually typed "peer" value conveys no role.
                    s.saved_route = s.link.or(s.saved_route);
                    if let Some(route) = s.saved_route.filter(|route| !route.listening) {
                        s.peer_address = route.ip.to_string();
                    }
                }
                if !text.lines().any(|line| {
                    line.strip_prefix("machine ")
                        .is_some_and(|v| v.trim().parse::<u64>().is_ok())
                }) {
                    return Settings {
                        load_failed: true,
                        ..Settings::default()
                    };
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                s.load_failed = s.save().is_err();
            }
            Err(_) => {
                s.directory = None;
                s.load_failed = true;
            }
        }
        s
    }

    pub fn writable_config(&self) -> bool {
        self.directory.is_some()
    }

    pub fn clear_pair(&mut self) {
        self.layouts.clear();
        self.presets.clear();
        self.clipboard = ClipboardMode::Off;
        self.lock_together = false;
        self.peer_address.clear();
        self.peer_name.clear();
        self.link = None;
        self.saved_route = None;
        self.adapter.clear();
    }

    fn parse(&mut self, text: &str) {
        let s = self;
        for line in text.lines() {
            let Some((key, value)) = line.split_once(' ') else {
                continue;
            };
            let value = value.trim();
            match key {
                "machine" => {
                    if let Ok(v) = value.parse::<u64>() {
                        s.machine = v | 1;
                    }
                }
                "inputs" => s.inputs = Inputs::from_index(value.parse().unwrap_or(0)),
                "speed" => {
                    if let Some(v) = value.parse::<f64>().ok().filter(|v| v.is_finite()) {
                        s.speed = v.clamp(0.5, 4.0);
                    }
                }
                "peer" => s.peer_address = value.to_owned(),
                "theme" => {
                    s.theme = Theme::ALL
                        .into_iter()
                        .find(|t| t.name() == value)
                        .unwrap_or_default()
                }
                "networks" => s.all_networks = value == "all",
                "clipboard" | "clipboard-mode" => {
                    s.clipboard = match value {
                        "text" => ClipboardMode::Text,
                        "on" | "images" => ClipboardMode::TextAndImages,
                        _ => ClipboardMode::Off,
                    }
                }
                "close" => s.close_to_tray = value == "tray",
                "hotkey" => s.hotkey = value.parse::<u8>().ok().filter(|k| (1..=12).contains(k)),
                "peer-name" => s.peer_name = label(value),
                "adapter" => s.adapter = label(value),
                "lock" => s.lock_together = value == "together",
                "crossing" => {
                    s.crossing = Crossing::ALL
                        .into_iter()
                        .find(|c| c.name() == value)
                        .unwrap_or_default()
                }
                "local" => s.local_address = value.to_owned(),
                "listen" | "connect" => s.link = Link::parse(key, value),
                "route" => {
                    s.saved_route = value
                        .split_once(' ')
                        .and_then(|(role, ip)| Link::parse(role, ip));
                }
                "preset" => presets::read(&mut s.presets, value),
                "layout" => {
                    if let Some((peer, doc)) = value.split_once(' ') {
                        if let (Ok(peer), Some(doc)) = (peer.parse(), parse_doc(doc)) {
                            s.layouts.insert(peer, doc);
                        }
                    }
                }
                _ => (),
            }
        }
    }

    pub fn save(&self) -> io::Result<()> {
        let dir = self
            .directory
            .as_ref()
            .ok_or_else(|| io::Error::other("settings unavailable"))?;
        fs::create_dir_all(dir)?;
        let mut text = format!(
            "machine {}\ninputs {}\nspeed {}\npeer {}\nlocal {}\n",
            self.machine,
            self.inputs as u8,
            self.speed,
            label(&self.peer_address),
            label(&self.local_address)
        );
        if self.theme != Theme::System {
            text.push_str(&format!("theme {}\n", self.theme.name()));
        }
        // Older builds understand only on/off. A rollback must never widen text-only access.
        text.push_str(match self.clipboard {
            ClipboardMode::Off => "clipboard off\n",
            ClipboardMode::Text => "clipboard off\nclipboard-mode text\n",
            ClipboardMode::TextAndImages => "clipboard on\n",
        });
        if self.close_to_tray {
            text.push_str("close tray\n");
        }
        text.push_str(&format!("hotkey {}\n", self.hotkey.unwrap_or(0)));
        if !self.peer_name.is_empty() {
            text.push_str(&format!("peer-name {}\n", label(&self.peer_name)));
        }
        if !self.adapter.is_empty() {
            text.push_str(&format!("adapter {}\n", label(&self.adapter)));
        }
        if self.lock_together {
            text.push_str("lock together\n");
        }
        if self.crossing != Crossing::Immediate {
            text.push_str(&format!("crossing {}\n", self.crossing.name()));
        }
        if self.all_networks {
            text.push_str("networks all\n");
        }
        // Older builds read only the active record. Rolling back while
        // disconnected must leave automatic retries off.
        if let Some(link) = self.link {
            text.push_str(&format!("{} {}\n", link.role(), link.ip));
        } else if let Some(route) = self.saved_route {
            text.push_str(&format!("route {} {}\n", route.role(), route.ip));
        }
        presets::write(&self.presets, &mut text);
        for (peer, doc) in &self.layouts {
            text.push_str(&format!("layout {peer} {} {}", doc.version, doc.author));
            for p in &doc.placements {
                text.push_str(&format!(" {} {} {} {}", p.machine, p.scale, p.x, p.y));
            }
            text.push('\n');
        }
        let temp = dir.join(format!("settings-{}.tmp", rand::random::<u64>()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let result = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        let result = result.and_then(|()| fs::rename(&temp, dir.join(FILE)));
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

/// Names and typed addresses must never add lines to the settings file.
pub fn label(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_pairs_keep_their_choice_and_new_pairs_start_private() {
        let dir = std::env::temp_dir().join(format!("switchboard-prefs-{}", rand::random::<u64>()));
        let load = |paired| Settings::load_from(Some(dir.clone()), paired);
        let mut s = load(false);
        assert_eq!(s.clipboard, ClipboardMode::Off);
        assert_eq!(load(true).clipboard, ClipboardMode::Off);
        fs::write(dir.join(FILE), "machine 5\n").unwrap();
        assert_eq!(load(true).clipboard, ClipboardMode::TextAndImages);
        assert_eq!(load(false).clipboard, ClipboardMode::Off);
        fs::write(
            dir.join(FILE),
            "machine 5\nclipboard on\nlock together\nconnect 192.168.1.4\n",
        )
        .unwrap();
        let partial = load(false);
        assert_eq!(partial.clipboard, ClipboardMode::Off);
        assert!(partial.link.is_none() && !partial.lock_together);
        fs::write(dir.join(FILE), "machine 5\nclipboard off\n").unwrap();
        assert_eq!(load(true).clipboard, ClipboardMode::Off);
        s.clipboard = ClipboardMode::Text;
        s.hotkey = Some(11);
        s.close_to_tray = true;
        s.peer_name = "Laptop\nlock together".into();
        s.save().unwrap();
        let copy = load(true);
        assert_eq!(copy.clipboard, ClipboardMode::Text);
        assert_eq!(copy.hotkey, Some(11));
        assert!(copy.close_to_tray && !copy.lock_together);
        assert!(fs::read_to_string(dir.join(FILE))
            .unwrap()
            .contains("clipboard off\n"));
        fs::write(dir.join(FILE), "damaged").unwrap();
        let broken = load(true);
        assert!(broken.load_failed && broken.save().is_err());
        assert_eq!(fs::read_to_string(dir.join(FILE)).unwrap(), "damaged");
        fs::remove_dir_all(dir).unwrap();
    }
}
