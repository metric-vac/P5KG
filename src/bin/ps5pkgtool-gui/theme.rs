//! Visual design: palette, typography and widget styling.

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke, TextStyle, Visuals};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub surface: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub dark: bool,
}

pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x0e, 0x10, 0x15),
    surface: Color32::from_rgb(0x14, 0x17, 0x1e),
    card: Color32::from_rgb(0x1a, 0x1e, 0x27),
    card_hover: Color32::from_rgb(0x22, 0x27, 0x33),
    border: Color32::from_rgb(0x2a, 0x30, 0x3c),
    text: Color32::from_rgb(0xe8, 0xeb, 0xf1),
    muted: Color32::from_rgb(0x8b, 0x94, 0xa7),
    accent: Color32::from_rgb(0x3d, 0x7d, 0xff),
    accent_soft: Color32::from_rgb(0x1b, 0x2b, 0x4f),
    ok: Color32::from_rgb(0x3d, 0xd6, 0x8c),
    warn: Color32::from_rgb(0xf5, 0xb7, 0x4a),
    err: Color32::from_rgb(0xff, 0x5f, 0x6d),
    dark: true,
};

pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xf4, 0xf6, 0xfa),
    surface: Color32::from_rgb(0xff, 0xff, 0xff),
    card: Color32::from_rgb(0xff, 0xff, 0xff),
    card_hover: Color32::from_rgb(0xee, 0xf2, 0xfa),
    border: Color32::from_rgb(0xdf, 0xe3, 0xec),
    text: Color32::from_rgb(0x15, 0x19, 0x22),
    muted: Color32::from_rgb(0x5f, 0x68, 0x7a),
    accent: Color32::from_rgb(0x1f, 0x5f, 0xe6),
    accent_soft: Color32::from_rgb(0xe3, 0xec, 0xff),
    ok: Color32::from_rgb(0x12, 0x9a, 0x5c),
    warn: Color32::from_rgb(0xb7, 0x79, 0x0b),
    err: Color32::from_rgb(0xd1, 0x2f, 0x3f),
    dark: false,
};

#[cfg(windows)]
fn fc_match(pattern: &str) -> Option<Vec<u8>> {
    let dir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    let name = if pattern.starts_with("monospace") {
        "consola.ttf"
    } else if pattern.contains("bold") {
        "segoeuib.ttf"
    } else {
        "segoeui.ttf"
    };
    std::fs::read(std::path::Path::new(&dir).join("Fonts").join(name)).ok()
}

#[cfg(not(windows))]
fn fc_match(pattern: &str) -> Option<Vec<u8>> {
    let out = std::process::Command::new("fc-match").args(["-f", "%{file}", pattern]).output().ok()?;
    let path = String::from_utf8(out.stdout).ok()?;
    if path.is_empty() {
        return None;
    }
    std::fs::read(path.trim()).ok()
}

/// Use the desktop's own sans/mono fonts (via fontconfig), falling back to egui's built-ins.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, data: Option<Vec<u8>>, family: FontFamily| {
        if let Some(d) = data {
            fonts.font_data.insert(name.to_owned(), Arc::new(FontData::from_owned(d)));
            fonts.families.entry(family).or_default().insert(0, name.to_owned());
        }
    };
    add("ui", fc_match("sans-serif:style=Regular"), FontFamily::Proportional);
    add("mono", fc_match("monospace:style=Regular"), FontFamily::Monospace);
    let bold = fc_match("sans-serif:weight=bold");
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut fam = Vec::new();
    if let Some(d) = bold {
        fonts.font_data.insert("ui-bold".into(), Arc::new(FontData::from_owned(d)));
        fam.push("ui-bold".to_string());
    }
    fam.extend(fallback);
    fonts.families.insert(FontFamily::Name("bold".into()), fam);
    ctx.set_fonts(fonts);
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn apply(ctx: &egui::Context, p: &Palette) {
    let mut v = if p.dark { Visuals::dark() } else { Visuals::light() };
    v.panel_fill = p.surface;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.bg;
    v.faint_bg_color = p.card;
    v.code_bg_color = p.bg;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.override_text_color = None;
    let r = CornerRadius::same(8);
    for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = r;
    }
    v.widgets.noninteractive.bg_fill = p.card;
    v.widgets.noninteractive.weak_bg_fill = p.card;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.bg_fill = p.card;
    v.widgets.inactive.weak_bg_fill = p.card;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.bg_fill = p.card_hover;
    v.widgets.hovered.weak_bg_fill = p.card_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.bg_fill = p.accent_soft;
    v.widgets.active.weak_bg_fill = p.accent_soft;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.weak_bg_fill = p.card_hover;
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.window_margin = Margin::same(16);
        s.spacing.menu_margin = Margin::same(8);
        s.spacing.scroll.bar_width = 8.0;
        s.spacing.scroll.floating = true;
        s.text_styles = [
            (TextStyle::Heading, FontId::new(22.0, FontFamily::Name("bold".into()))),
            (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(14.0, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        ]
        .into();
    });
}
