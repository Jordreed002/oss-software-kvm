//! Graphite: near-black / near-white surfaces with monochrome controls, so the
//! orange seam is the only colour on screen. Light and dark follow the OS.

use eframe::egui::{
    self, epaint::Shadow, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId,
    Stroke, TextStyle, Theme, Visuals,
};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Palette {
    /// Main window background (the map side).
    pub canvas: Color32,
    /// Sidebar background.
    pub side: Color32,
    /// Raised box inside the sidebar (the status box).
    pub card: Color32,
    pub field: Color32,
    pub button: Color32,
    pub button_hover: Color32,
    pub hairline: Color32,
    pub border: Color32,
    pub ink: Color32,
    pub muted: Color32,
    /// Primary button fill and selected segment; the text on it is `on_accent`.
    pub accent: Color32,
    pub on_accent: Color32,
    pub track: Color32,
    pub seam: Color32,
    pub display: Color32,
    pub display_edge: Color32,
    pub peer: Color32,
    pub peer_edge: Color32,
    pub ok: Color32,
    pub danger: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

pub const SEAM: Color32 = rgb(245, 138, 20);

pub const LIGHT: Palette = Palette {
    canvas: rgb(250, 250, 249),
    side: rgb(242, 242, 240),
    card: rgb(255, 255, 255),
    field: rgb(255, 255, 255),
    button: rgb(255, 255, 255),
    button_hover: rgb(234, 234, 231),
    hairline: rgb(226, 226, 223),
    border: rgb(205, 205, 201),
    ink: rgb(22, 22, 22),
    muted: rgb(106, 106, 104),
    accent: rgb(22, 22, 22),
    on_accent: rgb(250, 250, 249),
    track: rgb(205, 205, 201),
    seam: SEAM,
    display: rgb(255, 255, 255),
    display_edge: rgb(165, 165, 162),
    peer: rgb(240, 240, 238),
    peer_edge: rgb(74, 74, 72),
    ok: rgb(26, 127, 55),
    danger: rgb(198, 40, 40),
};

pub const DARK: Palette = Palette {
    canvas: rgb(15, 16, 18),
    side: rgb(22, 23, 26),
    card: rgb(27, 28, 32),
    field: rgb(12, 13, 14),
    button: rgb(29, 31, 34),
    button_hover: rgb(40, 42, 46),
    hairline: rgb(37, 38, 42),
    border: rgb(52, 54, 59),
    ink: rgb(236, 236, 236),
    muted: rgb(139, 141, 147),
    accent: rgb(236, 236, 236),
    on_accent: rgb(17, 18, 20),
    track: rgb(52, 54, 59),
    seam: SEAM,
    display: rgb(27, 28, 32),
    display_edge: rgb(85, 87, 94),
    peer: rgb(27, 28, 32),
    peer_edge: rgb(154, 156, 163),
    ok: rgb(74, 194, 107),
    danger: rgb(255, 123, 114),
};

pub fn palette(ctx: &egui::Context) -> &'static Palette {
    match ctx.theme() {
        Theme::Dark => &DARK,
        Theme::Light => &LIGHT,
    }
}

/// Dot colour for a status tone.
pub fn tone(p: &Palette, tone: crate::core::engine::Tone) -> Color32 {
    use crate::core::engine::Tone::*;
    match tone {
        Neutral => p.display_edge,
        Info => p.muted,
        Attention | Live => SEAM,
        Success => p.ok,
        Danger => p.danger,
    }
}

fn visuals(p: &Palette, dark: bool) -> Visuals {
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    let r = CornerRadius::same(3);
    v.override_text_color = Some(p.ink);
    v.panel_fill = p.canvas;
    v.window_fill = p.card;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;
    v.window_corner_radius = CornerRadius::same(4);
    v.menu_corner_radius = CornerRadius::same(4);
    v.faint_bg_color = p.side;
    v.extreme_bg_color = p.field;
    v.text_edit_bg_color = Some(p.field);
    v.hyperlink_color = p.ink;
    v.selection.bg_fill = p.border;
    v.selection.stroke = Stroke::new(1.0, p.ink);
    v.slider_trailing_fill = true;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.card;
    w.noninteractive.weak_bg_fill = p.card;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.hairline);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.ink);
    w.noninteractive.corner_radius = r;

    w.inactive.bg_fill = p.track;
    w.inactive.weak_bg_fill = p.button;
    w.inactive.bg_stroke = Stroke::new(1.0, p.border);
    w.inactive.fg_stroke = Stroke::new(1.0, p.ink);
    w.inactive.corner_radius = r;
    w.inactive.expansion = 0.0;

    w.hovered.bg_fill = p.muted;
    w.hovered.weak_bg_fill = p.button_hover;
    w.hovered.bg_stroke = Stroke::new(1.0, p.display_edge);
    w.hovered.fg_stroke = Stroke::new(1.0, p.ink);
    w.hovered.corner_radius = r;
    w.hovered.expansion = 0.0;

    w.active.bg_fill = p.ink;
    w.active.weak_bg_fill = p.button_hover;
    w.active.bg_stroke = Stroke::new(1.0, p.ink);
    w.active.fg_stroke = Stroke::new(1.0, p.ink);
    w.active.corner_radius = r;
    w.active.expansion = 0.0;

    w.open.bg_fill = p.card;
    w.open.weak_bg_fill = p.button_hover;
    w.open.bg_stroke = Stroke::new(1.0, p.display_edge);
    w.open.fg_stroke = Stroke::new(1.0, p.ink);
    w.open.corner_radius = r;
    v
}

/// Read the OS UI font from disk, if present.
fn system_fonts() -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let read = |paths: &[&str]| paths.iter().find_map(|p| std::fs::read(p).ok());
    #[cfg(windows)]
    {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let regular = read(&[&format!(r"{dir}\Fonts\segoeui.ttf")]);
        let strong = read(&[&format!(r"{dir}\Fonts\seguisb.ttf")]);
        (regular, strong)
    }
    #[cfg(target_os = "macos")]
    {
        let regular = read(&[
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
        ]);
        (regular, None)
    }
    #[cfg(target_os = "linux")]
    {
        let matched = |pattern: &str| {
            std::process::Command::new("fc-match")
                .args(["-f", "%{file}", pattern])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .filter(|p| p.ends_with(".ttf") || p.ends_with(".otf"))
                .and_then(|p| std::fs::read(p).ok())
        };
        let regular = matched("sans-serif").or_else(|| {
            read(&[
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/TTF/DejaVuSans.ttf",
            ])
        });
        (regular, matched("sans-serif:weight=200"))
    }
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let (regular, strong) = system_fonts();
    if let Some(bytes) = regular {
        fonts
            .font_data
            .insert("system".into(), Arc::new(FontData::from_owned(bytes)));
        {
            let family = FontFamily::Proportional;
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, "system".into());
        }
    }
    let strong_name = if let Some(bytes) = strong {
        fonts.font_data.insert(
            "system-strong".into(),
            Arc::new(FontData::from_owned(bytes)),
        );
        "system-strong"
    } else if fonts.font_data.contains_key("system") {
        "system"
    } else {
        // Fall back to egui's built-in proportional font.
        fonts.families[&FontFamily::Proportional][0]
            .as_str()
            .to_owned()
            .leak()
    };
    let mut strong_list = vec![strong_name.to_owned()];
    strong_list.extend(fonts.families[&FontFamily::Proportional].iter().cloned());
    fonts
        .families
        .insert(FontFamily::Name("strong".into()), strong_list);
    ctx.set_fonts(fonts);

    for (theme, p) in [(Theme::Light, &LIGHT), (Theme::Dark, &DARK)] {
        ctx.set_visuals_of(theme, visuals(p, theme == Theme::Dark));
        ctx.style_mut_of(theme, |s| {
            s.text_styles
                .insert(TextStyle::Body, FontId::proportional(13.5));
            s.text_styles
                .insert(TextStyle::Button, FontId::proportional(13.5));
            s.text_styles
                .insert(TextStyle::Small, FontId::proportional(12.0));
            s.text_styles.insert(
                TextStyle::Heading,
                FontId::new(15.0, FontFamily::Name("strong".into())),
            );
            s.spacing.button_padding = egui::vec2(12.0, 5.0);
            s.spacing.item_spacing = egui::vec2(8.0, 8.0);
            s.spacing.interact_size.y = 28.0;
            s.spacing.combo_width = 150.0;
        });
    }
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}
