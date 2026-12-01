//! Small styled widgets.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Rect, Response, RichText, Sense, Stroke, Ui, Vec2, pos2, text::LayoutJob, vec2,
};
use std::path::Path;
use std::sync::atomic::Ordering;

use crate::theme::{self, Palette};
use crate::work::{Task, TaskState};
use crate::{LibEntry, kind_label};
use ps5pkgtool::util::human;

pub fn primary_button(ui: &mut Ui, p: &Palette, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).font(theme::bold(14.0)))
            .fill(p.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(0.0, 34.0)),
    )
}

pub fn ghost_button(ui: &mut Ui, p: &Palette, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(p.text))
            .fill(p.card)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(0.0, 34.0)),
    )
}

pub fn icon_button(ui: &mut Ui, p: &Palette, icon: &str, tip: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(icon).size(16.0).color(p.text)).frame(false).min_size(vec2(30.0, 30.0))).on_hover_text(tip)
}

/// Icons drawn with the painter (the bundled fonts have no trash/close/folder glyphs, so text
/// symbols render as empty boxes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Trash,
    Close,
    Folder,
    ChevronDown,
}

pub fn paint_icon(painter: &egui::Painter, icon: Icon, c: egui::Pos2, size: f32, color: Color32) {
    let s = size / 16.0;
    let st = Stroke::new(1.5 * s.max(0.9), color);
    match icon {
        Icon::Trash => {
            // lid + handle
            painter.line_segment([pos2(c.x - 6.0 * s, c.y - 4.5 * s), pos2(c.x + 6.0 * s, c.y - 4.5 * s)], st);
            painter.line_segment([pos2(c.x - 2.0 * s, c.y - 6.5 * s), pos2(c.x + 2.0 * s, c.y - 6.5 * s)], st);
            painter.line_segment([pos2(c.x - 2.0 * s, c.y - 6.5 * s), pos2(c.x - 2.0 * s, c.y - 4.5 * s)], st);
            painter.line_segment([pos2(c.x + 2.0 * s, c.y - 6.5 * s), pos2(c.x + 2.0 * s, c.y - 4.5 * s)], st);
            // can (slightly tapered) + ribs
            painter.add(egui::Shape::line(
                vec![pos2(c.x - 4.8 * s, c.y - 3.0 * s), pos2(c.x - 4.0 * s, c.y + 6.5 * s), pos2(c.x + 4.0 * s, c.y + 6.5 * s), pos2(c.x + 4.8 * s, c.y - 3.0 * s)],
                st,
            ));
            painter.line_segment([pos2(c.x - 1.6 * s, c.y - 1.0 * s), pos2(c.x - 1.4 * s, c.y + 4.5 * s)], st);
            painter.line_segment([pos2(c.x + 1.6 * s, c.y - 1.0 * s), pos2(c.x + 1.4 * s, c.y + 4.5 * s)], st);
        }
        Icon::Close => {
            let r = 4.5 * s;
            painter.line_segment([pos2(c.x - r, c.y - r), pos2(c.x + r, c.y + r)], st);
            painter.line_segment([pos2(c.x - r, c.y + r), pos2(c.x + r, c.y - r)], st);
        }
        Icon::Folder => {
            let body = Rect::from_center_size(c + vec2(0.0, 1.0 * s), vec2(14.0 * s, 10.0 * s));
            painter.add(egui::Shape::closed_line(
                vec![
                    body.left_bottom(),
                    pos2(body.left(), body.top() - 2.5 * s),
                    pos2(body.left() + 5.0 * s, body.top() - 2.5 * s),
                    pos2(body.left() + 6.5 * s, body.top()),
                    body.right_top(),
                    body.right_bottom(),
                ],
                st,
            ));
        }
        Icon::ChevronDown => {
            painter.add(egui::Shape::line(vec![pos2(c.x - 3.5 * s, c.y - 1.5 * s), pos2(c.x, c.y + 2.0 * s), pos2(c.x + 3.5 * s, c.y - 1.5 * s)], st));
        }
    }
}

/// Frameless square button showing a painted icon. Highlights on hover; `danger` colours the
/// icon red on hover (delete actions).
pub fn painted_icon_button_ex(ui: &mut Ui, p: &Palette, icon: Icon, tip: &str, size: f32, danger: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter().rect_filled(rect, CornerRadius::same(6), if danger { tint(p.err, 34) } else { p.card_hover });
    }
    let col = if hovered && danger { p.err } else if hovered { p.text } else { p.muted };
    paint_icon(ui.painter(), icon, rect.center(), 16.0, col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip)
}

pub fn painted_icon_button(ui: &mut Ui, p: &Palette, icon: Icon, tip: &str) -> Response {
    painted_icon_button_ex(ui, p, icon, tip, 30.0, false)
}

pub fn search_field(ui: &mut Ui, p: &Palette, text: &mut String, hint: &str) -> Response {
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔍").color(p.muted));
                let r = ui.add(egui::TextEdit::singleline(text).hint_text(hint).frame(false).desired_width(f32::INFINITY));
                if !text.is_empty() && painted_icon_button_ex(ui, p, Icon::Close, "Clear", 22.0, false).clicked() {
                    text.clear();
                }
                r
            })
            .inner
        })
        .inner
}

pub fn card<R>(ui: &mut Ui, p: &Palette, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn card_title(ui: &mut Ui, p: &Palette, title: &str) {
    ui.label(RichText::new(title).font(theme::bold(15.0)).color(p.text));
    ui.add_space(4.0);
}

pub fn chip(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new().fill(bg).corner_radius(CornerRadius::same(6)).inner_margin(Margin::symmetric(8, 2)).show(ui, |ui| {
        ui.label(RichText::new(text).font(theme::bold(11.5)).color(fg));
    });
}

pub fn tint(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Two-column key/value grid row.
pub fn kv(ui: &mut Ui, p: &Palette, k: &str, v: impl Into<String>) {
    ui.label(RichText::new(k).color(p.muted));
    let v = v.into();
    ui.add(egui::Label::new(RichText::new(v).color(p.text)).wrap().selectable(true));
    ui.end_row();
}

pub fn kv_mono(ui: &mut Ui, p: &Palette, k: &str, v: impl Into<String>) {
    ui.label(RichText::new(k).color(p.muted));
    ui.add(egui::Label::new(RichText::new(v.into()).monospace().color(p.text)).wrap().selectable(true));
    ui.end_row();
}

fn elided(ui: &Ui, text: &str, font: FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping { max_width: width, max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    ui.fonts(|f| f.layout_job(job))
}

pub fn paint_elided(ui: &Ui, pos: egui::Pos2, text: &str, font: FontId, color: Color32, width: f32) {
    let g = elided(ui, text, font, color, width);
    ui.painter().galley(pos, g, color);
}

pub fn placeholder_icon(ui: &Ui, rect: Rect, p: &Palette, letter: &str) {
    ui.painter().rect_filled(rect, CornerRadius::same(10), p.accent_soft);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, letter, theme::bold(rect.height() * 0.42), p.accent);
}

pub fn paint_texture(ui: &Ui, rect: Rect, tex: &egui::TextureHandle, radius: u8) {
    egui::Image::from_texture(egui::load::SizedTexture::new(tex.id(), rect.size())).corner_radius(CornerRadius::same(radius)).paint_at(ui, rect);
}

pub fn library_card(ui: &mut Ui, p: &Palette, e: &LibEntry, selected: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 64.0), Sense::click());
    let hovered = resp.hovered();
    let bg = if selected {
        p.accent_soft
    } else if hovered {
        p.card_hover
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(10), bg);
    if selected {
        painter.rect_filled(Rect::from_min_size(rect.left_top() + vec2(0.0, 14.0), vec2(3.0, rect.height() - 28.0)), CornerRadius::same(2), p.accent);
    }
    let icon = Rect::from_min_size(rect.left_top() + vec2(10.0, 8.0), Vec2::splat(48.0));
    match &e.icon {
        Some(t) => paint_texture(ui, icon, t, 10),
        None => placeholder_icon(ui, icon, p, &e.item.title.chars().next().unwrap_or('?').to_uppercase().to_string()),
    }
    let x = icon.right() + 12.0;
    let w = rect.right() - x - 10.0;
    let (badge, good) = kind_label(e.item.kind);
    let badge_font = theme::bold(10.0);
    let bg_w = ui.fonts(|f| f.layout_no_wrap(badge.to_string(), badge_font.clone(), p.text).size().x) + 12.0;
    paint_elided(ui, pos2(x, rect.top() + 11.0), &e.item.title, theme::bold(14.0), p.text, w - bg_w - 8.0);
    let br = Rect::from_min_size(pos2(rect.right() - 10.0 - bg_w, rect.top() + 12.0), vec2(bg_w, 16.0));
    let (fg, bgc) = if good { (p.ok, tint(p.ok, 30)) } else { (p.muted, tint(p.muted, 30)) };
    painter.rect_filled(br, CornerRadius::same(5), bgc);
    painter.text(br.center(), Align2::CENTER_CENTER, badge, badge_font, fg);
    let mut sub = Vec::new();
    if !e.item.title_id.is_empty() {
        sub.push(e.item.title_id.clone());
    }
    if !e.item.version.is_empty() {
        sub.push(format!("v{}", e.item.version));
    }
    sub.push(human(e.item.size));
    paint_elided(ui, pos2(x, rect.top() + 35.0), &sub.join("  ·  "), FontId::proportional(12.5), p.muted, w);
    resp.on_hover_text(e.item.path.display().to_string())
}

pub fn task_row(ui: &mut Ui, p: &Palette, t: &Task) {
    let state = t.state.lock().unwrap().clone();
    let tip = t.open_path.as_ref().map(|o| o.display().to_string()).unwrap_or_else(|| t.label.clone());
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            match &state {
                TaskState::Running => {
                    if ui.add(egui::Button::new(RichText::new("Cancel").color(p.muted)).frame(false)).clicked() {
                        t.ctl.cancel.store(true, Ordering::Relaxed);
                    }
                    let secs = t.started.elapsed().as_secs_f64().max(0.001);
                    let done = t.ctl.done.load(Ordering::Relaxed);
                    let total = t.ctl.total.load(Ordering::Relaxed);
                    let rate = done as f64 / secs;
                    let eta = if rate > 0.0 && total > done { format!("  ·  {}s left", ((total - done) as f64 / rate).ceil() as u64) } else { String::new() };
                    ui.label(RichText::new(format!("{:.0}%  ·  {} / {}  ·  {}/s{eta}", t.ctl.fraction() * 100.0, human(done), human(total), human(rate as u64))).color(p.muted).small());
                }
                TaskState::Done(m) => {
                    if let Some(path) = &t.open_path {
                        if ui.add(egui::Button::new(RichText::new("Open folder").color(p.accent)).frame(false)).clicked() {
                            open_path(path);
                        }
                    }
                    let secs = t.finished.lock().unwrap().unwrap_or(0.0);
                    ui.label(RichText::new(format!("{m}  ·  {secs:.1}s")).color(p.muted).small());
                }
                TaskState::Failed(m) => {
                    ui.add(egui::Label::new(RichText::new(m).color(p.err).small()).truncate()).on_hover_text(m);
                }
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                match &state {
                    TaskState::Running => {
                        ui.add(egui::Spinner::new().size(12.0).color(p.accent));
                    }
                    TaskState::Done(_) => {
                        ui.label(RichText::new("✔").color(p.ok));
                    }
                    TaskState::Failed(_) => {
                        ui.label(RichText::new("✖").color(p.err));
                    }
                }
                let stage = if matches!(state, TaskState::Running) { t.ctl.stage() } else { String::new() };
                let label = if stage.is_empty() { t.label.clone() } else { format!("{}  ·  {stage}", t.label) };
                ui.add(egui::Label::new(RichText::new(label).color(p.text)).truncate()).on_hover_text(&tip);
            });
        });
    });
    if matches!(state, TaskState::Running) {
        ui.add(egui::ProgressBar::new(t.ctl.fraction()).desired_height(4.0).fill(p.accent).corner_radius(CornerRadius::same(2)));
    }
}

pub fn open_path(p: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

/// Highlight a file in the desktop file manager (falls back to opening its folder).
#[cfg(windows)]
pub fn reveal(p: &Path) {
    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", p.display())).spawn();
}

/// Highlight a file in the desktop file manager (falls back to opening its folder).
#[cfg(not(windows))]
pub fn reveal(p: &Path) {
    let uri = format!("file://{}", p.display());
    let ok = std::process::Command::new("dbus-send")
        .args([
            "--session",
            "--dest=org.freedesktop.FileManager1",
            "--type=method_call",
            "/org/freedesktop/FileManager1",
            "org.freedesktop.FileManager1.ShowItems",
            &format!("array:string:{uri}"),
            "string:",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        if let Some(d) = p.parent() {
            open_path(d);
        }
    }
}

pub fn logo(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(8), p.accent);
    let c = rect.center();
    let s = 6.5;
    let stroke = Stroke::new(2.0, Color32::WHITE);
    // Four PlayStation-style glyphs: triangle, circle, cross, square.
    ui.painter().add(egui::Shape::closed_line(
        vec![pos2(c.x - s, c.y - 1.5), pos2(c.x - s - 3.0, c.y - s - 1.0), pos2(c.x - s + 3.0, c.y - s - 1.0)],
        Stroke::new(1.6, Color32::WHITE),
    ));
    ui.painter().circle_stroke(pos2(c.x + s, c.y - s + 1.5), 2.6, Stroke::new(1.6, Color32::WHITE));
    ui.painter().line_segment([pos2(c.x - s - 2.5, c.y + s - 4.0), pos2(c.x - s + 2.5, c.y + s + 1.0)], stroke);
    ui.painter().line_segment([pos2(c.x - s + 2.5, c.y + s - 4.0), pos2(c.x - s - 2.5, c.y + s + 1.0)], stroke);
    ui.painter().rect_stroke(
        Rect::from_center_size(pos2(c.x + s, c.y + s - 1.5), Vec2::splat(5.0)),
        CornerRadius::same(1),
        Stroke::new(1.6, Color32::WHITE),
        egui::StrokeKind::Middle,
    );
}

/// 64x64 window icon drawn procedurally (accent tile with a package glyph).
pub fn app_icon() -> egui::IconData {
    let n = 64usize;
    let mut rgba = vec![0u8; n * n * 4];
    let (ar, ag, ab) = (0x3d, 0x7d, 0xff);
    for y in 0..n {
        for x in 0..n {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let r = 14.0f32;
            let dx = (r - fx).max(fx - (n as f32 - r)).max(0.0);
            let dy = (r - fy).max(fy - (n as f32 - r)).max(0.0);
            let inside = (dx * dx + dy * dy).sqrt() <= r;
            let i = (y * n + x) * 4;
            if inside {
                let box_ = (18..46).contains(&x) && (20..46).contains(&y);
                let edge = box_ && (x < 21 || x >= 43 || y < 23 || y >= 43 || y == 30 || y == 31 || ((29..35).contains(&x) && y < 30));
                let (r_, g_, b_) = if edge { (255, 255, 255) } else { (ar, ag, ab) };
                rgba[i..i + 4].copy_from_slice(&[r_, g_, b_, 255]);
            }
        }
    }
    egui::IconData { rgba, width: n as u32, height: n as u32 }
}
