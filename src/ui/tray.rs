//! Tray / menu bar icon. Shows the connection state at a glance and offers the
//! main actions. Icons come from assets/tray (see its README).

use super::recovery::{self, Action as Connection, Prompt};
use crate::core::engine::{Phase, Snapshot, Tone};
use eframe::egui;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tray_icon::{
    menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Idle,
    Connected,
    Sending,
    Receiving,
    Attention,
}

impl State {
    fn of(s: &Snapshot) -> State {
        if !s.permitted
            || s.save_failed
            || s.hotkey_conflict
            || matches!(s.tone, Tone::Danger | Tone::Attention)
        {
            return State::Attention;
        }
        match s.phase {
            Phase::Sending(_) => State::Sending,
            Phase::Receiving(_) => State::Receiving,
            Phase::Ready => State::Connected,
            Phase::Confirm(_) | Phase::Approved => State::Attention,
            Phase::Idle | Phase::Listening | Phase::Connecting => State::Idle,
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// One PNG per state, in `State` order.
macro_rules! set {
    ($dir:literal, $suffix:literal) => {
        [
            include_bytes!(concat!("../../assets/tray/", $dir, "idle", $suffix, ".png")) as &[u8],
            include_bytes!(concat!(
                "../../assets/tray/",
                $dir,
                "connected",
                $suffix,
                ".png"
            )),
            include_bytes!(concat!(
                "../../assets/tray/",
                $dir,
                "sending",
                $suffix,
                ".png"
            )),
            include_bytes!(concat!(
                "../../assets/tray/",
                $dir,
                "receiving",
                $suffix,
                ".png"
            )),
            include_bytes!(concat!(
                "../../assets/tray/",
                $dir,
                "attention",
                $suffix,
                ".png"
            )),
        ]
    };
}

/// Icon bytes and the pixels-per-point they are drawn at.
#[cfg(windows)]
fn icon_png(state: State, light_taskbar: bool, scale: f32) -> (&'static [u8], f64) {
    // Windows draws tray icons at 16 px per 100% scaling.
    const DARK: [[&[u8]; 5]; 4] = [
        set!("windows/dark/", "-16"),
        set!("windows/dark/", "-20"),
        set!("windows/dark/", "-24"),
        set!("windows/dark/", "-32"),
    ];
    const LIGHT: [[&[u8]; 5]; 4] = [
        set!("windows/light/", "-16"),
        set!("windows/light/", "-20"),
        set!("windows/light/", "-24"),
        set!("windows/light/", "-32"),
    ];
    let px = 16.0 * scale;
    let size = [16.0, 20.0, 24.0, 32.0]
        .iter()
        .position(|&s| s >= px - 0.5)
        .unwrap_or(3);
    let table = if light_taskbar { &LIGHT } else { &DARK };
    (table[size][state.index()], 1.0)
}

#[cfg(target_os = "macos")]
fn icon_png(state: State, _light: bool, _scale: f32) -> (&'static [u8], f64) {
    // Template images: macOS tints them for the menu bar. 44 px drawn at 22 pt.
    const SET: [&[u8]; 5] = set!("macos/", "Template@2x");
    (SET[state.index()], 2.0)
}

#[cfg(target_os = "linux")]
fn icon_png(state: State, _light: bool, _scale: f32) -> (&'static [u8], f64) {
    // Panel theme is unknown over StatusNotifierItem; most panels are dark.
    const SET: [&[u8]; 5] = set!("linux/dark/", "-24");
    (SET[state.index()], 1.0)
}

fn decode(bytes: &[u8], scale: f64) -> Option<Icon> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::ALPHA | png::Transformations::STRIP_16,
    );
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    buf.truncate(info.buffer_size());
    Icon::from_rgba_with_scale(buf, info.width, info.height, scale).ok()
}

/// Whether the Windows taskbar uses the light theme (separate from the app theme).
#[cfg(windows)]
fn light_taskbar() -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let name = wide("SystemUsesLightTheme");
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: valid NUL-terminated strings and a u32-sized output buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    status == 0 && value != 0
}

#[cfg(not(windows))]
fn light_taskbar() -> bool {
    false
}

/// What the user chose from the tray.
pub enum Action {
    Show,
    Toggle,
    Connection(Connection),
    /// Keep the pointer on this computer, or let it cross again.
    StayHere(bool),
    Disconnect,
    Quit,
}

enum Event {
    Menu(MenuId),
    Click,
}

#[derive(PartialEq, Eq)]
struct MenuState {
    label: &'static str,
    enabled: bool,
    action: Option<Connection>,
    secondary_label: &'static str,
    secondary: Option<Connection>,
    secondary_enabled: bool,
}

pub struct Tray {
    icon: TrayIcon,
    restore: Arc<dyn Fn() + Send + Sync>,
    show: MenuItem,
    share: MenuItem,
    stay: CheckMenuItem,
    stay_shown: bool,
    disconnect: MenuItem,
    status: MenuItem,
    status_text: String,
    update_item: MenuItem,
    last_update: String,
    quit: MenuItem,
    events: mpsc::Receiver<Event>,
    shown: Option<(State, bool, f32)>,
    menu_state: Option<MenuState>,
    tooltip: String,
    light: bool,
    light_at: Instant,
}

impl Tray {
    /// `restore` brings the window forward straight from the tray event, so it
    /// works even while the window is minimised and not repainting.
    pub fn new(ctx: &egui::Context, restore: impl Fn() + Send + Sync + 'static) -> Option<Tray> {
        let status = MenuItem::new("Not connected", false, None);
        let update_item = MenuItem::new("Switchboard", false, None);
        let show = MenuItem::new("Open Switchboard", true, None);
        let share = MenuItem::new("Share input", false, None);
        let stay = CheckMenuItem::new("Stay on this computer", true, false, None);
        let disconnect = MenuItem::new("Disconnect", false, None);
        let quit = MenuItem::new("Quit Switchboard", true, None);
        let menu = Menu::new();
        menu.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &show,
            &PredefinedMenuItem::separator(),
            &share,
            &stay,
            &disconnect,
            &PredefinedMenuItem::separator(),
            &update_item,
            &quit,
        ])
        .ok()?;

        let light = light_taskbar();
        let (bytes, scale) = icon_png(State::Idle, light, ctx.pixels_per_point());
        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .with_tooltip("Switchboard");
        let first = decode(bytes, scale)?;
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(first);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(first);
        let icon = builder.build().ok()?;

        let (tx, events) = mpsc::channel();
        let restore = Arc::new(restore);
        {
            let (tx, ctx, restore, show_id) =
                (tx.clone(), ctx.clone(), restore.clone(), show.id().clone());
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
                if e.id == show_id {
                    restore();
                }
                let _ = tx.send(Event::Menu(e.id));
                ctx.request_repaint();
            })));
        }
        {
            let (ctx, restore) = (ctx.clone(), restore.clone());
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = e
                {
                    restore();
                    let _ = tx.send(Event::Click);
                    ctx.request_repaint();
                }
            }));
        }

        Some(Tray {
            icon,
            restore,
            status,
            update_item,
            last_update: String::new(),
            status_text: String::new(),
            show,
            share,
            stay,
            stay_shown: false,
            disconnect,
            quit,
            events,
            shown: None,
            menu_state: None,
            tooltip: String::new(),
            light,
            light_at: Instant::now(),
        })
    }

    pub fn restore(&self) {
        (self.restore)();
    }

    /// Mirror the engine state: icon, tooltip and which menu items apply.
    pub fn update(&mut self, s: &Snapshot, prompt: &Prompt, scale: f32, update: Option<&str>) {
        if self.light_at.elapsed() > Duration::from_secs(3) {
            self.light = light_taskbar();
            self.light_at = Instant::now();
        }
        let state = if prompt.action == Some(Connection::Firewall) {
            State::Attention
        } else {
            State::of(s)
        };
        let key = (state, self.light, scale);
        if self.shown != Some(key) {
            let (bytes, px_scale) = icon_png(state, self.light, scale);
            if let Some(icon) = decode(bytes, px_scale) {
                #[cfg(target_os = "macos")]
                let _ = self.icon.set_icon_templated(Some(icon));
                #[cfg(not(target_os = "macos"))]
                let _ = self.icon.set_icon(Some(icon));
            }
            self.shown = Some(key);
        }

        let mut status = match s.phase {
            Phase::Ready | Phase::Sending(_) | Phase::Receiving(_) => {
                let name = s
                    .peer
                    .as_ref()
                    .map(|m| m.name.as_str())
                    .filter(|n| !n.is_empty());
                let name = name.unwrap_or("the other computer");
                match s.phase {
                    Phase::Sending(_) => format!("Controlling {name}"),
                    Phase::Receiving(_) => format!("Controlled by {name}"),
                    _ => format!("Connected to {name}"),
                }
            }
            _ if s.remembered => {
                format!("{} · {}", super::connection::paired_name(s), prompt.reason)
            }
            _ => prompt.reason.to_owned(),
        };
        if s.stay_here && super::connected(s.phase) {
            status.push_str(" · Edges paused");
        }
        if s.reconnecting
            && s.saved_route.is_some()
            && matches!(
                s.recovery,
                None | Some(crate::core::engine::Recovery::Unanswered)
            )
            && (s.phase != Phase::Listening || s.saved_route.is_some_and(|link| link.listening))
            && prompt.action != Some(Connection::Firewall)
        {
            status.push_str(" · If disconnected there too, choose Reconnect there");
        }
        let tooltip = format!("Switchboard · {status}");
        if status != self.status_text {
            self.status.set_text(&status);
            self.status_text = status;
        }

        let update = match update {
            Some(text) => {
                let mut message: String =
                    text.chars().filter(|c| !c.is_control()).take(82).collect();
                if text.chars().count() > 82 {
                    message.push('…');
                }
                message
            }
            None => format!("Switchboard {}", env!("CARGO_PKG_VERSION")),
        };
        if update != self.last_update {
            self.update_item.set_text(&update);
            self.last_update = update;
        }

        if tooltip != self.tooltip {
            let _ = self.icon.set_tooltip(Some(&tooltip));
            self.tooltip = tooltip;
        }

        let handoff = matches!(s.phase, Phase::Sending(_) | Phase::Receiving(_));
        let secondary = prompt.alternative(s);
        let menu = MenuState {
            label: match s.phase {
                Phase::Sending(_) => "Return here",
                Phase::Receiving(_) => "Stop receiving",
                _ => prompt.action.map_or("Share input", Connection::label),
            },
            enabled: prompt.action.is_some() || handoff || s.can_share(),
            action: prompt.action,
            secondary,
            secondary_label: if let Some(action) = secondary {
                action.label()
            } else if s.phase == Phase::Idle {
                "Disconnect"
            } else {
                recovery::stop_label(s)
            },
            secondary_enabled: secondary.is_some() || (s.phase != Phase::Idle && !handoff),
        };
        if self.stay_shown != s.stay_here {
            self.stay.set_checked(s.stay_here);
            self.stay_shown = s.stay_here;
        }
        if self.menu_state.as_ref() != Some(&menu) {
            self.share.set_text(menu.label);
            self.share.set_enabled(menu.enabled);
            self.disconnect.set_text(menu.secondary_label);
            self.disconnect.set_enabled(menu.secondary_enabled);
            self.menu_state = Some(menu);
        }
    }

    pub fn poll(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            out.push(match e {
                Event::Click => Action::Show,
                Event::Menu(id) if id == *self.show.id() => Action::Show,
                Event::Menu(id) if id == *self.share.id() => self
                    .menu_state
                    .as_ref()
                    .and_then(|menu| menu.action)
                    .map_or(Action::Toggle, Action::Connection),
                // The menu already flipped its check mark.
                Event::Menu(id) if id == *self.stay.id() => {
                    Action::StayHere(self.stay.is_checked())
                }
                Event::Menu(id) if id == *self.disconnect.id() => self
                    .menu_state
                    .as_ref()
                    .and_then(|menu| menu.secondary)
                    .map_or(Action::Disconnect, Action::Connection),
                Event::Menu(id) if id == *self.quit.id() => Action::Quit,
                Event::Menu(_) => continue,
            });
        }
        out
    }
}
