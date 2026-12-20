//! Per-user preferences and saved arrangements, stored as plain `key value`
//! lines in the Switchboard folder next to the pairing secret.

use super::proto::{Doc, Inputs, Placement};
use super::trust;
use std::{collections::BTreeMap, fs, io, net::Ipv4Addr};

const FILE: &str = "settings.txt";

/// How to get back to the other computer after a restart or a lost connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub listening: bool,
    /// The address listened on, or connected to.
    pub ip: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub machine: u64,
    pub inputs: Inputs,
    pub speed: f64,
    pub peer_address: String,
    pub local_address: String,
    /// Set while connected, until the user disconnects.
    pub link: Option<Link>,
    /// Saved arrangement per peer machine id.
    pub layouts: BTreeMap<u64, Doc>,
    /// Window appearance: follow the OS, or always light or dark.
    pub theme: Theme,
    /// List VPN and virtual network addresses too.
    pub all_networks: bool,
    /// Send and accept clipboard contents.
    pub clipboard: bool,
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
            layouts: BTreeMap::new(),
            theme: Theme::System,
            all_networks: false,
            clipboard: true,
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
    /// Loads settings, creating (and saving) a machine id on first use.
    pub fn load() -> Settings {
        let mut s = Settings::default();
        let Ok(dir) = trust::dir() else { return s };
        let text = match fs::read_to_string(dir.join(FILE)) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = s.save();
                return s;
            }
            // Unreadable right now: never overwrite the machine id or layouts.
            Err(_) => return s,
        };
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
                    if let Ok(v) = value.parse::<f64>() {
                        s.speed = v.clamp(0.5, 4.0);
                    }
                }
                "peer" => s.peer_address = value.to_owned(),
                "theme" => s.theme = Theme::ALL.into_iter().find(|t| t.name() == value).unwrap_or_default(),
                "networks" => s.all_networks = value == "all",
                "clipboard" => s.clipboard = value != "off",
                "local" => s.local_address = value.to_owned(),
                "listen" | "connect" => {
                    s.link = value.parse().ok().map(|ip| Link {
                        listening: key == "listen",
                        ip,
                    });
                }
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
        s
    }

    pub fn save(&self) -> io::Result<()> {
        let dir = trust::dir()?;
        fs::create_dir_all(&dir)?;
        let mut text = format!(
            "machine {}\ninputs {}\nspeed {}\npeer {}\nlocal {}\n",
            self.machine, self.inputs as u8, self.speed, self.peer_address, self.local_address
        );
        if self.theme != Theme::System {
            text.push_str(&format!("theme {}\n", self.theme.name()));
        }
        if !self.clipboard {
            text.push_str("clipboard off\n");
        }
        if self.all_networks {
            text.push_str("networks all\n");
        }
        if let Some(link) = self.link {
            let role = if link.listening { "listen" } else { "connect" };
            text.push_str(&format!("{role} {}\n", link.ip));
        }
        for (peer, doc) in &self.layouts {
            text.push_str(&format!("layout {peer} {} {}", doc.version, doc.author));
            for p in &doc.placements {
                text.push_str(&format!(" {} {} {} {}", p.machine, p.scale, p.x, p.y));
            }
            text.push('\n');
        }
        let temp = dir.join("settings.tmp");
        fs::write(&temp, text)?;
        fs::rename(temp, dir.join(FILE))
    }
}
