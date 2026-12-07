//! Central area: package hero, tabs, file browser, previews and actions.

use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, TextureOptions, Ui, pos2, vec2};
use std::path::PathBuf;

use crate::theme::{self, Palette};
use crate::widgets::{self, card, card_title, chip, kv, kv_mono, tint};
use crate::work::{self, DirNode, FileSrc, ItemKind, Pick};
use crate::{App, Current, FileSel, Preview, Tab, kind_label};
use ps5pkgtool::extract;
use ps5pkgtool::naps;
use ps5pkgtool::util::human;

pub fn display_title(c: &Current) -> String {
    work::title_name(&c.loaded.param, &c.loaded.path).0
}

fn param_str(c: &Current, k: &str) -> Option<String> {
    c.loaded.param.as_ref()?.get(k).and_then(|v| match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

/// 0x1340000000000000 -> "13.40" (BCD major.minor in the top two bytes).
fn fw_version(v: &str) -> String {
    let t = v.trim_start_matches("0x").trim_start_matches("0X");
    match u64::from_str_radix(t, 16) {
        Ok(0) => "not set".into(),
        Ok(n) => {
            let n = if t.len() <= 8 { n << 32 } else { n };
            format!("{:x}.{:02x}  ({v})", (n >> 56) & 0xFF, (n >> 48) & 0xFF)
        }
        Err(_) => v.to_string(),
    }
}

fn safe_name(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_alphanumeric() || " -_.()[]".contains(c) { c } else { '_' }).collect();
    t.trim().to_string()
}

pub fn central(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    if app.loading.is_some() && app.current.as_ref().map(|c| Some(&c.loaded.path) != app.loading.as_ref()).unwrap_or(true) {
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.4);
                ui.add(egui::Spinner::new().size(28.0).color(p.accent));
                ui.label(RichText::new("Opening…").color(p.muted));
            });
        });
        return;
    }
    if let Some((path, err)) = &app.load_error {
        let (path, err) = (path.clone(), err.clone());
        ui.add_space(60.0);
        ui.vertical_centered(|ui| {
            ui.set_max_width(560.0);
            card(ui, &p, |ui| {
                ui.label(RichText::new("Couldn't open this").font(theme::bold(18.0)).color(p.err));
                ui.label(RichText::new(path.display().to_string()).color(p.muted).small());
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(p.text));
            });
        });
        return;
    }
    if app.current.is_none() {
        welcome(app, ui, ctx);
        return;
    }
    hero(app, ui, ctx);
    // Tabs
    Frame::new().inner_margin(Margin { left: 28, right: 28, top: 4, bottom: 0 }).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 26.0;
            let has_files = app.current.as_ref().and_then(|c| c.loaded.files.as_ref()).is_some();
            let is_pkg = app.current.as_ref().and_then(|c| c.loaded.pkg.as_ref()).is_some();
            let tabs: &[(Tab, &str)] = if is_pkg {
                &[(Tab::Overview, "Overview"), (Tab::Files, "Files"), (Tab::Metadata, "param.json"), (Tab::Entries, "System entries")]
            } else {
                &[(Tab::Overview, "Overview"), (Tab::Files, "Files"), (Tab::Metadata, "param.json")]
            };
            if !is_pkg && app.tab == Tab::Entries {
                app.tab = Tab::Overview;
            }
            for &(t, name) in tabs {
                let enabled = t != Tab::Files || has_files;
                let sel = app.tab == t;
                let color = if sel {
                    p.text
                } else if enabled {
                    p.muted
                } else {
                    tint(p.muted, 90)
                };
                let r = ui.add(egui::Label::new(RichText::new(name).font(if sel { theme::bold(15.0) } else { egui::FontId::proportional(15.0) }).color(color)).sense(Sense::click()));
                let r = if enabled { r.on_hover_cursor(egui::CursorIcon::PointingHand) } else { r };
                if sel {
                    let rr = r.rect;
                    ui.painter().rect_filled(Rect::from_min_max(pos2(rr.left(), rr.bottom() + 6.0), pos2(rr.right(), rr.bottom() + 9.0)), CornerRadius::same(2), p.accent);
                }
                if r.clicked() && enabled {
                    app.tab = t;
                }
            }
        });
        ui.add_space(10.0);
        let r = ui.max_rect();
        ui.painter().hline(r.x_range(), ui.cursor().top() - 1.0, Stroke::new(1.0, p.border));
    });
    let tab = app.tab;
    Frame::new().inner_margin(Margin { left: 28, right: 28, top: 16, bottom: 16 }).show(ui, |ui| match tab {
        Tab::Overview => {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| overview(app, ui, ctx));
        }
        Tab::Files => files_tab(app, ui, ctx),
        Tab::Metadata => metadata_tab(app, ui),
        Tab::Entries => entries_tab(app, ui, ctx),
    });
}

fn welcome(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    ui.add_space((ui.available_height() * 0.28).max(40.0));
    ui.vertical_centered(|ui| {
        ui.label(RichText::new("P5KG").font(theme::bold(34.0)).color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new("Inspect, verify, extract and convert PS5 games — natively, on every core.").size(16.0).color(p.muted));
        ui.add_space(24.0);
        ui.horizontal(|ui| {
            let w = 330.0;
            ui.add_space((ui.available_width() - w).max(0.0) / 2.0);
            open_menu(app, ui, ctx);
            if widgets::ghost_button(ui, &p, "🗁  Add library folder").clicked() {
                app.pick(ctx, Pick::AddFolder, None);
            }
        });
        ui.add_space(14.0);
        ui.label(RichText::new("or drag & drop packages, game folders and images anywhere  ·  Ctrl+O").color(p.muted).small());
    });
}

/// The "Open" dropdown: package, game folder (dump), or other formats (game images).
pub fn open_menu(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let button = egui::Button::new(RichText::new("+  Open        ").color(Color32::WHITE).font(theme::bold(14.0)))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8))
        .min_size(vec2(0.0, 34.0));
    let mut pick = None;
    let mut register = false;
    let r = egui::menu::menu_custom_button(ui, button, |ui| {
        ui.set_max_width(250.0);
        let item = |ui: &mut Ui, title: &str, sub: &str| -> bool {
            let r = ui.add(egui::Button::new(RichText::new(title).color(p.text)).frame(false).min_size(vec2(230.0, 26.0)));
            let r = r.on_hover_text(sub);
            r.clicked()
        };
        if item(ui, "PS5 package (.pkg)…", "Open one or more .pkg files  (Ctrl+O)") {
            pick = Some(Pick::OpenPackages);
            ui.close_menu();
        }
        if item(ui, "Game folder (dump)…", "Open an unpacked game folder (the one containing eboot.bin and sce_sys)") {
            pick = Some(Pick::OpenGameFolder);
            ui.close_menu();
        }
        ui.separator();
        ui.menu_button(RichText::new("Other").color(p.text), |ui| {
            ui.set_min_width(230.0);
            if item(ui, "FFPKG image (.ffpkg)…", "UFS2 game image") {
                pick = Some(Pick::OpenImages("ffpkg"));
                ui.close_menu();
            }
            if item(ui, "exFAT image (.exfat)…", "exFAT game image") {
                pick = Some(Pick::OpenImages("exfat"));
                ui.close_menu();
            }
            if item(ui, "Any game image…", ".ffpkg or .exfat") {
                pick = Some(Pick::OpenImages(""));
                ui.close_menu();
            }
        });
        ui.separator();
        if app.pkg_default {
            ui.add_enabled(false, egui::Button::new(RichText::new("✔ .pkg files open in P5KG").color(p.muted)).frame(false).min_size(vec2(230.0, 26.0)));
        } else if item(ui, "Open .pkg files with P5KG", "Make P5KG the app that opens PS5 .pkg files when you double-click them") {
            register = true;
            ui.close_menu();
        }
    });
    // Dropdown chevron at the right edge of the button.
    let rr = r.response.rect;
    widgets::paint_icon(ui.painter(), widgets::Icon::ChevronDown, pos2(rr.right() - 16.0, rr.center().y), 16.0, Color32::WHITE);
    r.response.on_hover_text("Open a package, a game folder, or a game image");
    if let Some(k) = pick {
        app.pick(ctx, k, None);
    }
    if register {
        match crate::assoc::register() {
            Ok(crate::assoc::Outcome::Done) => {
                app.pkg_default = crate::assoc::is_default();
                app.toast("Double-clicking a PS5 .pkg file now opens it in P5KG", true);
            }
            Ok(crate::assoc::Outcome::ConfirmInWindows) => app.toast(
                "P5KG is registered. Windows asks once: right-click a .pkg, Open with > Choose another app, pick P5KG and tick \"Always\"",
                true,
            ),
            Err(e) => app.toast(format!("Could not set P5KG as the .pkg app: {e:#}"), false),
        }
    }
}

fn hero(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let compact = app.tab != Tab::Overview;
    let height = if compact { 156.0 } else { 248.0 };
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let painter = ui.painter_at(rect);
    let cur = app.current.as_ref().unwrap();
    // Background: pic0 as "cover", or an accent wash.
    if let Some(h) = &cur.hero {
        let [w, hh] = h.size();
        let img_aspect = w as f32 / hh as f32;
        let r_aspect = rect.width() / rect.height();
        let uv = if img_aspect > r_aspect {
            let f = r_aspect / img_aspect;
            Rect::from_min_max(pos2((1.0 - f) / 2.0, 0.0), pos2((1.0 + f) / 2.0, 1.0))
        } else {
            let f = img_aspect / r_aspect;
            Rect::from_min_max(pos2(0.0, (1.0 - f) * 0.35), pos2(1.0, (1.0 - f) * 0.35 + f))
        };
        painter.image(h.id(), rect, uv, Color32::WHITE);
    } else {
        painter.rect_filled(rect, 0.0, p.accent_soft);
    }
    // Scrims for legibility: left-to-right and bottom fade into the page background.
    let bg = p.bg;
    let mut m = egui::Mesh::default();
    m.colored_vertex(rect.left_top(), tint(bg, 235));
    m.colored_vertex(rect.right_top(), tint(bg, if cur.hero.is_some() { 40 } else { 0 }));
    m.colored_vertex(rect.right_bottom(), tint(bg, if cur.hero.is_some() { 120 } else { 0 }));
    m.colored_vertex(rect.left_bottom(), tint(bg, 250));
    m.add_triangle(0, 1, 2);
    m.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(m));
    let fade = Rect::from_min_max(pos2(rect.left(), rect.bottom() - 90.0), rect.right_bottom());
    let mut m2 = egui::Mesh::default();
    m2.colored_vertex(fade.left_top(), tint(bg, 0));
    m2.colored_vertex(fade.right_top(), tint(bg, 0));
    m2.colored_vertex(fade.right_bottom(), bg);
    m2.colored_vertex(fade.left_bottom(), bg);
    m2.add_triangle(0, 1, 2);
    m2.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(m2));

    let title = display_title(cur);
    let tid = param_str(cur, "titleId").or_else(|| param_str(cur, "TITLE_ID")).unwrap_or_default();
    let ver = param_str(cur, "contentVersion").or_else(|| param_str(cur, "APP_VER")).unwrap_or_default();
    let cid = cur.loaded.content_id.clone();
    let kind = cur.loaded.kind;
    let size = cur.loaded.size;
    let decoded = cur.loaded.decoded.is_some();
    let is_pkg = cur.loaded.pkg.is_some();
    let has_files = cur.loaded.files.is_some();
    let inner_rect = rect.shrink2(vec2(28.0, 24.0));
    let isz = if compact { 100.0 } else { 112.0 };
    let icon_rect = Rect::from_min_size(pos2(inner_rect.left(), inner_rect.bottom() - isz), vec2(isz, isz));
    painter.rect_filled(icon_rect.expand(3.0), CornerRadius::same(18), tint(Color32::BLACK, 60));
    match &cur.icon {
        Some(t) => widgets::paint_texture(ui, icon_rect, t, 16),
        None => widgets::placeholder_icon(ui, icon_rect, &p, &title.chars().next().unwrap_or('?').to_string()),
    }
    let text_rect = Rect::from_min_max(pos2(icon_rect.right() + 22.0, icon_rect.top()), inner_rect.right_bottom());
    let mut action: Option<&'static str> = None;
    ui.scope_builder(egui::UiBuilder::new().max_rect(text_rect).layout(Layout::top_down(Align::Min)), |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        if !compact { ui.horizontal(|ui| {
            let (k, good) = kind_label(kind);
            chip(ui, k, if good { p.ok } else { p.muted }, tint(if good { p.ok } else { p.muted }, 36));
            match param_str(cur, "applicationCategoryType").as_deref() {
                Some("0") => chip(ui, "GAME", p.accent, tint(p.accent, 36)),
                Some("65536") => chip(ui, "APP", p.accent, tint(p.accent, 36)),
                _ => {}
            }
            let trophies = match (&cur.loaded.pkg, &cur.loaded.game) {
                (Some(pkg), _) => pkg.entries.iter().any(|e| e.id == 5248),
                (None, Some(g)) => g.files.iter().any(|f| f.path.starts_with("sce_sys/trophy")),
                _ => false,
            };
            if trophies {
                chip(ui, "TROPHIES", p.warn, tint(p.warn, 30));
            }
        }); }
        ui.add(egui::Label::new(RichText::new(&title).font(theme::bold(if compact { 26.0 } else { 30.0 })).color(p.text)).truncate());
        let mut line = Vec::new();
        if !tid.is_empty() {
            line.push(tid.clone());
        }
        if !ver.is_empty() {
            line.push(format!("v{ver}"));
        }
        line.push(human(size));
        if !cid.is_empty() {
            line.push(cid.clone());
        }
        ui.add(egui::Label::new(RichText::new(line.join("   ·   ")).color(p.muted)).truncate());
        if !compact {
            ui.add_space(4.0);
        }
        ui.horizontal(|ui| {
            if has_files && kind != ItemKind::Folder && widgets::primary_button(ui, &p, "⬇  Extract game").clicked() {
                action = Some("extract");
            }
            if decoded && widgets::ghost_button(ui, &p, "✔  Verify").clicked() {
                action = Some("verify");
            }
            if widgets::ghost_button(ui, &p, "⟳  Convert").clicked() {
                action = Some("convert");
            }
            if is_pkg && widgets::ghost_button(ui, &p, "Export sce_sys").clicked() {
                action = Some("entries");
            }
            ui.menu_button(RichText::new("•••").size(13.0).color(p.text), |ui| {
                ui.set_min_width(220.0);
                if decoded && ui.button("Write uncompressed PFS image…").clicked() {
                    action = Some("mount");
                    ui.close_menu();
                }
                if decoded && ui.button("Decrypt pfs_image.dat…").clicked() {
                    action = Some("decrypt");
                    ui.close_menu();
                }
                if ui.button("Show in file manager").clicked() {
                    action = Some("reveal");
                    ui.close_menu();
                }
                if !cid.is_empty() && ui.button("Copy content ID").clicked() {
                    action = Some("copycid");
                    ui.close_menu();
                }
                if ui.button("Copy path").clicked() {
                    action = Some("copypath");
                    ui.close_menu();
                }
            });
        });
    });
    let stem = cur.loaded.path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let path = cur.loaded.path.clone();
    match action {
        Some("extract") => app.pick(ctx, Pick::ExtractAll, None),
        Some("verify") => app.start_verify(ctx),
        Some("convert") => app.convert = Some(crate::convert_ui::ConvertDialog::new(app.selected.clone())),
        Some("entries") => app.pick(ctx, Pick::ExtractEntries(Vec::new()), None),
        Some("mount") => app.pick(ctx, Pick::WriteMount, Some(format!("{stem}.pfs.img"))),
        Some("decrypt") => app.pick(ctx, Pick::DecryptImage, Some(format!("{stem}.pfs_image.dat"))),
        Some("reveal") => widgets::reveal(&path),
        Some("copycid") => {
            ctx.copy_text(cid);
            app.toast("Content ID copied", true);
        }
        Some("copypath") => {
            ctx.copy_text(path.display().to_string());
            app.toast("Path copied", true);
        }
        _ => {}
    }
}

fn overview(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let cur = app.current.as_ref().unwrap();
    let Some(pkg) = cur.loaded.pkg.clone() else {
        game_overview(app, ui);
        return;
    };
    let pkg = &pkg;
    // Status banner when the payload can't be opened.
    if let Some(err) = &cur.loaded.decode_error {
        Frame::new()
            .fill(tint(p.warn, 24))
            .stroke(Stroke::new(1.0, tint(p.warn, 120)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("⚠").color(p.warn));
                    ui.label(RichText::new(err).color(p.text));
                });
            });
        ui.add_space(12.0);
    }
    // Verification report.
    let mut reverify = false;
    if let Some((vp, checks)) = &app.verify_report {
        if vp == &cur.loaded.path {
            card(ui, &p, |ui| {
                ui.horizontal(|ui| {
                    let fails = checks.iter().filter(|c| c.state == Some(false)).count();
                    card_title(ui, &p, "Integrity");
                    if fails == 0 {
                        chip(ui, "PASSED", p.ok, tint(p.ok, 36));
                    } else {
                        chip(ui, &format!("{fails} FAILED"), p.err, tint(p.err, 36));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new(RichText::new("Run again").color(p.accent)).frame(false)).clicked() {
                            reverify = true;
                        }
                    });
                });
                egui::Grid::new("checks").num_columns(3).spacing([14.0, 8.0]).show(ui, |ui| {
                    for c in checks {
                        let (s, col) = match c.state {
                            Some(true) => ("✔", p.ok),
                            Some(false) => ("✖", p.err),
                            None => ("–", p.muted),
                        };
                        ui.label(RichText::new(s).color(col));
                        ui.label(RichText::new(c.name).color(p.text));
                        ui.label(RichText::new(&c.detail).color(p.muted));
                        ui.end_row();
                    }
                });
            });
            ui.add_space(14.0);
        }
    }
    let wide = ui.available_width() > 900.0;
    let left_cards = |left: &mut Ui| {
        card(left, &p, |ui| {
            card_title(ui, &p, "Title");
            egui::Grid::new("title-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                kv(ui, &p, "Name", display_title(cur));
                for (k, label) in [
                    ("titleId", "Title ID"),
                    ("contentVersion", "Version"),
                    ("masterVersion", "Master version"),
                    ("applicationCategoryType", "Category"),
                    ("requiredSystemSoftwareVersion", "Required firmware"),
                    ("sdkVersion", "SDK version"),
                    ("contentBadgeType", "Badge"),
                    ("defaultLanguage", "Default language"),
                    ("TITLE_ID", "Title ID"),
                    ("APP_VER", "App version"),
                    ("VERSION", "Version"),
                    ("SYSTEM_VER", "System version"),
                ] {
                    if let Some(v) = param_str(cur, k) {
                        let v = if matches!(k, "requiredSystemSoftwareVersion" | "sdkVersion" | "SYSTEM_VER") { fw_version(&v) } else { v };
                        kv(ui, &p, label, v);
                    }
                }
                if let Some(age) = cur.loaded.param.as_ref().and_then(|v| v.get("ageLevel")).and_then(|a| a.get("default")) {
                    kv(ui, &p, "Age level", age.to_string());
                }
                if let Some(langs) = cur.loaded.param.as_ref().and_then(|v| v.get("localizedParameters")).and_then(|v| v.as_object()) {
                    let n = langs.keys().filter(|k| k.contains('-')).count();
                    if n > 0 {
                        kv(ui, &p, "Languages", format!("{n} localized"));
                    }
                }
            });
        });
        left.add_space(14.0);
        card(left, &p, |ui| {
            card_title(ui, &p, "Package");
            egui::Grid::new("pkg-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                kv(ui, &p, "Envelope", pkg.kind.to_string());
                kv(ui, &p, "File size", format!("{}  ({} bytes)", human(pkg.file_size), pkg.file_size));
                kv_mono(ui, &p, "Content ID", pkg.cnt.content_id.clone());
                let (cat, _) = pkg.category();
                kv(ui, &p, "Category", format!("{cat} (0x{:02X})", pkg.cnt.content_type));
                kv_mono(ui, &p, "DRM type", format!("0x{:08X}", pkg.cnt.drm_type));
                kv_mono(ui, &p, "Content flags", format!("0x{:08X}", pkg.cnt.content_flags));
                if let Some(f) = &pkg.fih {
                    kv(ui, &p, "FIH", format!("version {}, signed byte 0x{:02X}", f.format_version, f.signed_byte));
                }
                kv(ui, &p, "System entries", pkg.entries.len().to_string());
                kv(ui, &p, "Opened in", format!("{} ms", cur.loaded.load_ms));
            });
        });
    };
    let right_cards = |right: &mut Ui| {
        if let Some(d) = &cur.loaded.decoded {
            payload_card(right, &p, d);
        }
        right.add_space(14.0);
        card(right, &p, |ui| {
            card_title(ui, &p, "Layout");
            let total = pkg.file_size.max(1) as f32;
            let colors = [p.muted, p.accent, p.ok, p.warn, p.err];
            let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 10.0), Sense::hover());
            ui.painter().rect_filled(bar, CornerRadius::same(5), p.bg);
            let mut x = bar.left();
            for (i, s) in pkg.segments.iter().enumerate() {
                let w = (s.size as f32 / total * bar.width()).max(if s.size > 0 { 2.0 } else { 0.0 });
                ui.painter().rect_filled(Rect::from_min_size(pos2(x, bar.top()), vec2(w, bar.height())), CornerRadius::same(5), colors[i % colors.len()]);
                x += w;
            }
            ui.add_space(6.0);
            egui::Grid::new("seg-grid").num_columns(4).spacing([16.0, 6.0]).show(ui, |ui| {
                for (i, s) in pkg.segments.iter().enumerate() {
                    let (dot, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                    ui.painter().circle_filled(dot.center(), 4.5, colors[i % colors.len()]);
                    ui.label(RichText::new(s.name).font(theme::bold(13.0)).color(p.text));
                    ui.label(RichText::new(format!("0x{:X}", s.offset)).monospace().color(p.muted));
                    ui.label(RichText::new(human(s.size)).color(p.text));
                    ui.end_row();
                }
            });
        });
        if !pkg.issues.is_empty() {
            right.add_space(14.0);
            card(right, &p, |ui| {
                card_title(ui, &p, "Notes");
                for i in &pkg.issues {
                    ui.horizontal_wrapped(|ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, if i.is_error { p.err } else { p.warn });
                        ui.label(RichText::new(&i.message).color(p.text));
                    });
                }
            });
        }
    };
    if wide {
        ui.columns(2, |c| {
            let (a, b) = c.split_at_mut(1);
            left_cards(&mut a[0]);
            right_cards(&mut b[0]);
        });
    } else {
        left_cards(ui);
        ui.add_space(14.0);
        right_cards(ui);
    }
    if reverify {
        app.start_verify(ctx);
    }
}

fn title_card(ui: &mut Ui, p: &Palette, cur: &Current) {
    card(ui, p, |ui| {
        card_title(ui, p, "Title");
        egui::Grid::new("title-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
            kv(ui, p, "Name", display_title(cur));
            for (k, label) in [
                ("titleId", "Title ID"),
                ("contentId", "Content ID"),
                ("contentVersion", "Version"),
                ("masterVersion", "Master version"),
                ("applicationCategoryType", "Category"),
                ("requiredSystemSoftwareVersion", "Required firmware"),
                ("sdkVersion", "SDK version"),
                ("defaultLanguage", "Default language"),
                ("TITLE_ID", "Title ID"),
                ("APP_VER", "App version"),
                ("VERSION", "Version"),
                ("SYSTEM_VER", "System version"),
            ] {
                if let Some(v) = param_str(cur, k) {
                    let v = if matches!(k, "requiredSystemSoftwareVersion" | "sdkVersion" | "SYSTEM_VER") { fw_version(&v) } else { v };
                    kv(ui, p, label, v);
                }
            }
        });
    });
}

/// Overview for a game folder or image.
fn game_overview(app: &mut App, ui: &mut Ui) {
    let p = app.pal;
    let cur = app.current.as_ref().unwrap();
    let Some(g) = cur.loaded.game.clone() else { return };
    if cur.loaded.param.is_none() {
        Frame::new()
            .fill(tint(p.warn, 24))
            .stroke(Stroke::new(1.0, tint(p.warn, 120)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("⚠").color(p.warn));
                    ui.label(RichText::new("No sce_sys/param.json or param.sfo found. Converting to a package needs sce_sys/param.json.").color(p.text));
                });
            });
        ui.add_space(12.0);
    }
    let wide = ui.available_width() > 900.0;
    let left = |ui: &mut Ui| {
        title_card(ui, &p, cur);
        ui.add_space(14.0);
        card(ui, &p, |ui| {
            card_title(ui, &p, "Source");
            egui::Grid::new("src-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                kv(ui, &p, "Type", cur.loaded.kind.describe());
                kv(ui, &p, "Location", cur.loaded.path.display().to_string());
                kv(ui, &p, "Size", format!("{}  ({} bytes)", human(cur.loaded.size), cur.loaded.size));
                kv(ui, &p, "Opened in", format!("{} ms", cur.loaded.load_ms));
            });
        });
    };
    let right = |ui: &mut Ui| {
        card(ui, &p, |ui| {
            card_title(ui, &p, "Contents");
            let files = g.files.len();
            let dirs = cur.loaded.tree.dirs.len();
            ui.horizontal(|ui| {
                for (v, l) in [(human(g.total), "game data"), (files.to_string(), "files"), (dirs.to_string(), "top-level folders")] {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(v).font(theme::bold(22.0)).color(p.text));
                        ui.label(RichText::new(l).color(p.muted).small());
                    });
                    ui.add_space(22.0);
                }
            });
            ui.add_space(6.0);
            egui::Grid::new("contents-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                let has = |n: &str| if g.files.iter().any(|f| f.path == n) { "present" } else { "missing" };
                kv(ui, &p, "eboot.bin", has("eboot.bin"));
                kv(ui, &p, "sce_sys/param.json", has("sce_sys/param.json"));
                let modules = g.files.iter().filter(|f| f.path.ends_with(".prx") || f.path.ends_with(".sprx")).count();
                kv(ui, &p, "Modules (.prx/.sprx)", modules.to_string());
            });
        });
    };
    if wide {
        ui.columns(2, |c| {
            let (a, b) = c.split_at_mut(1);
            left(&mut a[0]);
            right(&mut b[0]);
        });
    } else {
        left(ui);
        ui.add_space(14.0);
        right(ui);
    }
}

fn payload_card(ui: &mut Ui, p: &Palette, d: &ps5pkgtool::inner::Decoded) {
    card(ui, p, |ui| {
        card_title(ui, p, "Payload");
        let b = d.blocks();
        let stored = b.iter().filter(|x| !x.is_kraken && !x.is_zero_hole && !x.is_fill && !x.is_alias).count();
        let kr = b.iter().filter(|x| x.is_kraken).count();
        let ctot: i64 = b.iter().map(|x| x.compressed_length as i64).sum();
        let utot: i64 = b.iter().map(|x| x.uncompressed_length as i64).sum();
        let files = d.entries.iter().filter(|e| !e.is_dir).count();
        let dirs = d.entries.len() - files;
        let bytes: i64 = d.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
        // Big stats row
        ui.horizontal(|ui| {
            for (v, l) in [(human(bytes as u64), "game data"), (files.to_string(), "files"), (dirs.to_string(), "folders")] {
                ui.vertical(|ui| {
                    ui.label(RichText::new(v).font(theme::bold(22.0)).color(p.text));
                    ui.label(RichText::new(l).color(p.muted).small());
                });
                ui.add_space(22.0);
            }
        });
        ui.add_space(6.0);
        let ratio = if utot > 0 { ctot as f32 / utot as f32 } else { 1.0 };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Compression").color(p.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} to {}  ({:.0}%)", human(utot as u64), human(ctot as u64), ratio * 100.0)).color(p.text));
            });
        });
        ui.add(egui::ProgressBar::new(ratio).desired_height(8.0).fill(p.accent).corner_radius(CornerRadius::same(4)));
        ui.add_space(6.0);
        egui::Grid::new("payload-grid").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
            kv(ui, p, "Outer PFS", if d.icv_valid { "decrypted · superblock ICV valid".to_string() } else { "decrypted · ICV mismatch".to_string() });
            let c = naps::decode_header(&d.naps).ok();
            kv(ui, p, "Codec", match c.map(|c| c.compression_type) {
                Some(2) => "Kraken (Oodle)".to_string(),
                Some(0) => "none".to_string(),
                Some(x) => format!("type {x}"),
                None => "?".into(),
            });
            kv(ui, p, "Blocks", format!("{} ({} Kraken, {} stored)", b.len(), kr, stored));
            kv(ui, p, "NAPS layout", d.plan.dialect.to_string());
        });
    });
}

// ---------------------------------------------------------------------------------------------
// Files tab

fn files_tab(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let Some(cur) = app.current.as_ref() else { return };
    let Some(dec) = cur.loaded.files.clone() else { return };
    let tree = cur.loaded.tree.clone();
    let mut action: Option<Pick> = None;
    ui.horizontal(|ui| {
        ui.set_max_width(ui.available_width());
        let w = (ui.available_width() * 0.45).clamp(220.0, 460.0);
        ui.allocate_ui(vec2(w, 36.0), |ui| widgets::search_field(ui, &p, &mut app.file_filter, "Filter files"));
        ui.label(RichText::new(format!("{} files · {}", tree.count, human(tree.bytes))).color(p.muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::primary_button(ui, &p, "⬇  Extract all").clicked() {
                action = Some(Pick::ExtractAll);
            }
            match &app.file_sel {
                Some(FileSel::File(i)) => {
                    if widgets::ghost_button(ui, &p, "Extract file").clicked() {
                        action = Some(Pick::ExtractFile(dec.entries()[*i].path.clone()));
                    }
                }
                Some(FileSel::Dir(d)) => {
                    if widgets::ghost_button(ui, &p, "Extract folder").clicked() {
                        action = Some(Pick::ExtractFolder(d.clone()));
                    }
                }
                None => {}
            }
        });
    });
    ui.add_space(8.0);
    let avail = ui.available_size();
    let tree_w = (avail.x * 0.56).max(320.0);
    let mut new_sel: Option<FileSel> = None;
    ui.horizontal_top(|ui| {
        // Tree / filtered list
        ui.allocate_ui_with_layout(vec2(tree_w, avail.y), Layout::top_down(Align::Min), |ui| {
            Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(8)).show(ui, |ui| {
                ui.set_min_size(vec2(tree_w - 18.0, avail.y - 18.0));
                let q = app.file_filter.to_lowercase();
                if q.is_empty() {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        tree_node(ui, &p, &tree, &dec, "", &app.file_sel, &mut new_sel, 0);
                    });
                } else {
                    let hits: Vec<usize> = dec.entries().iter().enumerate().filter(|(_, e)| !e.is_dir && e.path.to_lowercase().contains(&q)).map(|(i, _)| i).collect();
                    if hits.is_empty() {
                        ui.label(RichText::new("No files match.").color(p.muted));
                    }
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 28.0, hits.len(), |ui, range| {
                        for &i in &hits[range] {
                            let e = &dec.entries()[i];
                            let rel = e.path.strip_prefix("/uroot/").unwrap_or(&e.path);
                            if file_row(ui, &p, file_icon(rel), rel, e.size as u64, app.file_sel == Some(FileSel::File(i)), 0).clicked() {
                                new_sel = Some(FileSel::File(i));
                            }
                        }
                    });
                }
            });
        });
        // Preview
        ui.allocate_ui_with_layout(vec2(ui.available_width(), avail.y), Layout::top_down(Align::Min), |ui| {
            Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(16)).show(ui, |ui| {
                ui.set_min_size(vec2(ui.available_width(), avail.y - 34.0));
                preview_pane(app, ui, ctx, &dec, &mut action);
            });
        });
    });
    if let Some(s) = new_sel {
        if let FileSel::File(i) = &s {
            load_preview(app, ctx, &dec, *i);
        } else {
            app.preview = None;
        }
        app.file_sel = Some(s);
    }
    if let Some(a) = action {
        let suggested = if let Pick::ExtractFile(pth) = &a { pth.rsplit('/').next().map(str::to_string) } else { None };
        app.pick(ctx, a, suggested);
    }
}

fn file_row(ui: &mut Ui, p: &Palette, icon: &str, name: &str, size: u64, selected: bool, depth: usize) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
    let painter = ui.painter();
    if selected {
        painter.rect_filled(rect, CornerRadius::same(6), p.accent_soft);
    } else if resp.hovered() {
        painter.rect_filled(rect, CornerRadius::same(6), p.card_hover);
    }
    let x = rect.left() + 8.0 + depth as f32 * 18.0;
    paint_kind_icon(painter, p, icon, pos2(x + 8.0, rect.center().y));
    let sz = human(size);
    let sz_w = 90.0;
    widgets::paint_elided(ui, pos2(x + 24.0, rect.center().y - 8.5), name, egui::FontId::proportional(14.0), p.text, rect.right() - x - 24.0 - sz_w);
    painter.text(pos2(rect.right() - 10.0, rect.center().y), egui::Align2::RIGHT_CENTER, sz, egui::FontId::proportional(12.5), p.muted);
    resp
}

#[allow(clippy::too_many_arguments)]
fn tree_node(ui: &mut Ui, p: &Palette, node: &DirNode, dec: &FileSrc, prefix: &str, sel: &Option<FileSel>, new_sel: &mut Option<FileSel>, depth: usize) {
    for (name, child) in &node.dirs {
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let id = ui.make_persistent_id(("dir", &path));
        let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, depth == 0 && node.dirs.len() <= 3);
        let open = state.is_open();
        let r = file_row(ui, p, if open { "diropen" } else { "dir" }, &format!("{name}   ({})", child.count), child.bytes, sel.as_ref() == Some(&FileSel::Dir(path.clone())), depth);
        if r.clicked() {
            state.toggle(ui);
            *new_sel = Some(FileSel::Dir(path.clone()));
        }
        state.store(ui.ctx());
        if state.is_open() {
            tree_node(ui, p, child, dec, &path, sel, new_sel, depth + 1);
        }
    }
    for &i in &node.files {
        let e = &dec.entries()[i];
        let name = e.path.rsplit('/').next().unwrap_or(&e.path);
        if file_row(ui, p, file_icon(name), name, e.size.max(0) as u64, sel.as_ref() == Some(&FileSel::File(i)), depth).clicked() {
            *new_sel = Some(FileSel::File(i));
        }
    }
}

fn file_icon(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "dds" | "bmp" => "image",
        "mp4" | "bik" | "webm" | "usm" => "video",
        "at9" | "wav" | "ogg" | "bnk" | "wem" => "audio",
        "bin" | "prx" | "sprx" | "elf" | "self" => "exec",
        "pak" | "ucas" | "utoc" | "psarc" | "arc" => "archive",
        "json" | "xml" | "txt" | "ini" | "cfg" => "text",
        _ => "file",
    }
}

/// Small vector icons for the file tree (folders and colour-coded files).
fn paint_kind_icon(painter: &egui::Painter, p: &Palette, kind: &str, c: egui::Pos2) {
    match kind {
        "dir" | "diropen" => {
            let col = Color32::from_rgb(0xf2, 0xb8, 0x4b);
            let body = Rect::from_center_size(c + vec2(0.0, 1.5), vec2(16.0, 11.0));
            let tab = Rect::from_min_size(body.left_top() - vec2(0.0, 2.5), vec2(7.0, 4.0));
            painter.rect_filled(tab, CornerRadius::same(1), col);
            painter.rect_filled(body, CornerRadius::same(2), if kind == "diropen" { tint(col, 200) } else { col });
        }
        _ => {
            let col = match kind {
                "image" => p.ok,
                "video" => Color32::from_rgb(0xb0, 0x7c, 0xff),
                "audio" => Color32::from_rgb(0xff, 0x8a, 0xc0),
                "exec" => p.accent,
                "archive" => p.warn,
                "text" => p.text,
                _ => p.muted,
            };
            let r = Rect::from_center_size(c, vec2(11.0, 14.0));
            painter.rect_stroke(r, CornerRadius::same(2), Stroke::new(1.4, col), egui::StrokeKind::Inside);
            painter.hline(r.left() + 3.0..=r.right() - 3.0, r.top() + 5.0, Stroke::new(1.2, tint(col, 170)));
            painter.hline(r.left() + 3.0..=r.right() - 3.0, r.top() + 8.5, Stroke::new(1.2, tint(col, 170)));
        }
    }
}

fn load_preview(app: &mut App, ctx: &egui::Context, dec: &FileSrc, i: usize) {
    let e = &dec.entries()[i];
    let name = e.path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let ext = name.rsplit('.').next().unwrap_or("").to_string();
    let pv = if matches!(ext.as_str(), "png" | "jpg" | "jpeg") && e.size < 32 * 1024 * 1024 {
        match dec.read_head(e, e.size as usize).ok().and_then(|b| work::decode_preview_image(&b)) {
            Some(img) => Preview::Image(ctx.load_texture("preview", img, TextureOptions::LINEAR)),
            None => Preview::Error("Couldn't decode this image.".into()),
        }
    } else {
        match dec.read_head(e, 64 * 1024) {
            Err(err) => Preview::Error(format!("{err:#}")),
            Ok(b) => {
                let printable = !b.is_empty() && b.iter().filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || (32..127).contains(&c) || c >= 0x80).count() * 100 / b.len() >= 95;
                if printable && std::str::from_utf8(&b[..b.len().saturating_sub(4)]).is_ok() {
                    Preview::Text(String::from_utf8_lossy(&b).into_owned())
                } else {
                    Preview::Hex(hexdump(&b[..b.len().min(4096)]))
                }
            }
        }
    };
    app.preview = Some((i, pv));
}

fn hexdump(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 4);
    for (row, chunk) in b.chunks(16).enumerate() {
        s.push_str(&format!("{:08X}  ", row * 16));
        for k in 0..16 {
            if k < chunk.len() {
                s.push_str(&format!("{:02X} ", chunk[k]));
            } else {
                s.push_str("   ");
            }
            if k == 7 {
                s.push(' ');
            }
        }
        s.push(' ');
        for &c in chunk {
            s.push(if (32..127).contains(&c) { c as char } else { '·' });
        }
        s.push('\n');
    }
    s
}

fn preview_pane(app: &mut App, ui: &mut Ui, ctx: &egui::Context, dec: &FileSrc, action: &mut Option<Pick>) {
    let p = app.pal;
    match &app.file_sel {
        None => {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("👆").size(32.0).color(p.muted));
                ui.label(RichText::new("Select a file to preview it").color(p.muted));
            });
        }
        Some(FileSel::Dir(d)) => {
            let d = d.clone();
            ui.label(RichText::new(format!("{}", d.rsplit('/').next().unwrap_or(&d))).font(theme::bold(18.0)).color(p.text));
            ui.label(RichText::new(format!("/{d}")).monospace().color(p.muted));
            let prefix = format!("/uroot/{d}/");
            let (n, bytes) = dec.entries().iter().filter(|e| !e.is_dir && e.path.starts_with(&prefix)).fold((0, 0i64), |a, e| (a.0 + 1, a.1 + e.size));
            ui.add_space(8.0);
            egui::Grid::new("dirinfo").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                kv(ui, &p, "Files", n.to_string());
                kv(ui, &p, "Size", human(bytes as u64));
            });
            ui.add_space(10.0);
            if widgets::primary_button(ui, &p, "⬇  Extract folder").clicked() {
                *action = Some(Pick::ExtractFolder(d));
            }
        }
        Some(FileSel::File(i)) => {
            let i = *i;
            let e = &dec.entries()[i];
            let name = e.path.rsplit('/').next().unwrap_or(&e.path).to_string();
            ui.label(RichText::new(&name).font(theme::bold(18.0)).color(p.text));
            ui.add(egui::Label::new(RichText::new(e.path.strip_prefix("/uroot").unwrap_or(&e.path)).monospace().color(p.muted)).wrap());
            ui.add_space(6.0);
            egui::Grid::new("fileinfo").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
                kv(ui, &p, "Size", format!("{}  ({} bytes)", human(e.size as u64), e.size));
                if let FileSrc::Pkg(_) = dec {
                    kv_mono(ui, &p, "Mount offset", format!("0x{:X}", e.offset));
                    kv(ui, &p, "Inode", e.inode.to_string());
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if widgets::primary_button(ui, &p, "⬇  Extract").clicked() {
                    *action = Some(Pick::ExtractFile(e.path.clone()));
                }
                if widgets::ghost_button(ui, &p, "Copy path").clicked() {
                    ctx.copy_text(e.path.strip_prefix("/uroot/").unwrap_or(&e.path).to_string());
                }
            });
            ui.add_space(10.0);
            ui.separator();
            match &app.preview {
                Some((pi, pv)) if *pi == i => match pv {
                    Preview::Image(t) => {
                        let [w, h] = t.size();
                        let maxw = ui.available_width();
                        let maxh = (ui.available_height() - 8.0).max(120.0);
                        let s = (maxw / w as f32).min(maxh / h as f32).min(1.0);
                        ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(t.id(), vec2(w as f32 * s, h as f32 * s))).corner_radius(CornerRadius::same(8)));
                        ui.label(RichText::new(format!("{w} × {h}")).color(p.muted).small());
                    }
                    Preview::Text(s) => {
                        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(s).monospace().color(p.text)).selectable(true).extend());
                        });
                    }
                    Preview::Hex(s) => {
                        ui.label(RichText::new("First 4 KiB").color(p.muted).small());
                        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(s).font(egui::FontId::monospace(11.5)).color(p.text)).selectable(true).extend());
                        });
                    }
                    Preview::Error(e) => {
                        ui.label(RichText::new(e).color(p.err));
                    }
                },
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// param.json tab

fn metadata_tab(app: &mut App, ui: &mut Ui) {
    let p = app.pal;
    let Some(cur) = app.current.as_ref() else { return };
    let text = cur.loaded.param_text.clone();
    if text.is_empty() {
        ui.label(RichText::new("No readable param.json / param.sfo.").color(p.muted));
        return;
    }
    let mut copy = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(cur.loaded.param_name).monospace().color(p.muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::ghost_button(ui, &p, "Copy").clicked() {
                copy = true;
            }
        });
    });
    if copy {
        ui.ctx().copy_text(text.clone());
        app.toast("param copied to clipboard", true);
    }
    Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(14)).show(ui, |ui| {
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            ui.add(egui::Label::new(json_job(&text, &p)).selectable(true).extend());
        });
    });
}

/// Lightweight JSON syntax colouring.
fn json_job(text: &str, p: &Palette) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let font = egui::FontId::monospace(13.0);
    let fmt = |c: Color32| egui::TextFormat { font_id: font.clone(), color: c, ..Default::default() };
    let key = p.accent;
    let string = p.ok;
    let num = p.warn;
    for line in text.lines() {
        let mut rest = line;
        while !rest.is_empty() {
            if let Some(start) = rest.find('"') {
                job.append(&rest[..start], 0.0, fmt(p.muted));
                let after = &rest[start + 1..];
                let mut end = None;
                let mut esc = false;
                for (k, ch) in after.char_indices() {
                    if esc {
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        end = Some(k);
                        break;
                    }
                }
                let end = end.unwrap_or(after.len().saturating_sub(1));
                let lit = &rest[start..start + end + 2.min(after.len() - end + 1)];
                let tail = &rest[(start + lit.len()).min(rest.len())..];
                let is_key = tail.trim_start().starts_with(':');
                job.append(lit, 0.0, fmt(if is_key { key } else { string }));
                rest = tail;
            } else {
                let c = if rest.trim().trim_end_matches(',').parse::<f64>().is_ok() || rest.contains("true") || rest.contains("false") { num } else { p.muted };
                job.append(rest, 0.0, fmt(c));
                rest = "";
            }
        }
        job.append("\n", 0.0, fmt(p.muted));
    }
    job
}

// ---------------------------------------------------------------------------------------------
// System entries tab

fn entries_tab(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let Some(cur) = app.current.as_ref() else { return };
    let Some(pkg) = cur.loaded.pkg.clone() else { return };
    let mut action = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} entries in the CNT container (sce_sys metadata)", pkg.entries.len())).color(p.muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::primary_button(ui, &p, "⬇  Export all").clicked() {
                action = Some(Pick::ExtractEntries(Vec::new()));
            }
            if !app.entry_sel.is_empty() && widgets::ghost_button(ui, &p, &format!("Export {} selected", app.entry_sel.len())).clicked() {
                action = Some(Pick::ExtractEntries(app.entry_sel.iter().copied().collect()));
            }
        });
    });
    ui.add_space(6.0);
    Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(10)).show(ui, |ui| {
        use egui_extras::{Column, TableBuilder};
        TableBuilder::new(ui)
            .striped(false)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(28.0))
            .column(Column::exact(96.0))
            .column(Column::remainder().at_least(200.0).clip(true))
            .column(Column::exact(110.0))
            .column(Column::exact(110.0))
            .column(Column::exact(100.0))
            .header(26.0, |mut h| {
                for t in ["", "ID", "Name", "Size", "Offset", "Protection"] {
                    h.col(|ui| {
                        ui.label(RichText::new(t).font(theme::bold(12.5)).color(p.muted));
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, pkg.entries.len(), |mut row| {
                    let e = &pkg.entries[row.index()];
                    let mut checked = app.entry_sel.contains(&e.id);
                    row.set_selected(checked);
                    row.col(|ui| {
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                app.entry_sel.insert(e.id);
                            } else {
                                app.entry_sel.remove(&e.id);
                            }
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(format!("0x{:04X}", e.id)).monospace().color(p.muted));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(e.output_name()).color(p.text));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(human(e.data_size as u64)).color(p.text));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(format!("0x{:X}", e.data_offset)).monospace().color(p.muted));
                    });
                    row.col(|ui| {
                        if e.is_encrypted() {
                            chip(ui, "ENCRYPTED", p.warn, tint(p.warn, 30));
                        } else {
                            ui.label(RichText::new("plain").color(p.muted));
                        }
                    });
                    if row.response().clicked() {
                        if app.entry_sel.contains(&e.id) {
                            app.entry_sel.remove(&e.id);
                        } else {
                            app.entry_sel.insert(e.id);
                        }
                    }
                });
            });
    });
    if let Some(a) = action {
        app.pick(ctx, a, None);
    }
}

// ---------------------------------------------------------------------------------------------
// Library folders

pub fn folders_popover(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = app.pal;
    let mut remove = None;
    let mut add = false;
    Frame::new().fill(p.bg).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("Library folders").font(theme::bold(13.0)).color(p.text));
        if app.settings.folders.is_empty() {
            ui.label(RichText::new("No folders yet — packages in added folders are found automatically.").color(p.muted).small());
        }
        for (i, f) in app.settings.folders.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(f.display().to_string()).color(p.text).small()).truncate()).on_hover_text(f.display().to_string());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::painted_icon_button_ex(ui, &p, widgets::Icon::Trash, "Remove folder from the library (files are not deleted)", 26.0, true).clicked() {
                        remove = Some(i);
                    }
                });
            });
        }
        if ui.add(egui::Button::new(RichText::new("+  Add folder").color(p.accent)).frame(false)).clicked() {
            add = true;
        }
    });
    ui.add_space(6.0);
    if let Some(i) = remove {
        app.settings.folders.remove(i);
        app.rescan(ctx);
    }
    if add {
        app.pick(ctx, Pick::AddFolder, None);
    }
}

// ---------------------------------------------------------------------------------------------
// File-dialog results -> actions

pub fn on_picked(app: &mut App, ctx: &egui::Context, purpose: Pick, paths: Vec<PathBuf>) {
    match purpose {
        Pick::OpenPackages | Pick::OpenImages(_) | Pick::AddFolder => {
            app.add_paths(ctx, paths);
            return;
        }
        Pick::OpenGameFolder => {
            app.add_paths_as(ctx, paths, true);
            return;
        }
        Pick::ConvertSourceFolder | Pick::ConvertSourceFile => {
            if let (Some(d), Some(p)) = (app.convert.as_mut(), paths.into_iter().next()) {
                d.source = Some(p);
                d.error = None;
            }
            return;
        }
        Pick::ConvertOutput => {
            if let (Some(d), Some(p)) = (app.convert.as_mut(), paths.into_iter().next()) {
                d.out_dir = Some(p);
            }
            return;
        }
        _ => {}
    }
    let Some(target) = paths.into_iter().next() else { return };
    let Some(cur) = app.current.as_ref() else { return };
    let title = display_title(cur);
    let pkg = cur.loaded.pkg.clone();
    let dec = cur.loaded.decoded.clone();
    let game = cur.loaded.game.clone();
    let tid = param_str(cur, "titleId").unwrap_or_default();
    let ver = param_str(cur, "contentVersion").unwrap_or_default();
    app.settings.last_output = Some(if target.is_dir() { target.clone() } else { target.parent().map(|p| p.to_path_buf()).unwrap_or_default() });
    match purpose {
        Pick::ExtractAll | Pick::ExtractFolder(_) if game.is_some() => {
            let g = game.unwrap();
            let (sel, sub) = match &purpose {
                Pick::ExtractFolder(d) => (Some(format!("/uroot/{d}")), d.rsplit('/').next().unwrap_or(d).to_string()),
                _ => (None, safe_name(&if tid.is_empty() { title.clone() } else if ver.is_empty() { tid.clone() } else { format!("{tid}-v{ver}") })),
            };
            let out = target.join(sub);
            let label = match &sel {
                Some(d) => format!("Extract {}/  ·  {title}", d.trim_start_matches("/uroot/")),
                None => format!("Extract {title}"),
            };
            app.start_task(label, Some(out.clone()), ctx, move |ctl| {
                let (n, bytes) = work::extract_game(&g, sel.as_deref(), &out, ctl)?;
                Ok(format!("{n} files, {}", human(bytes)))
            });
        }
        Pick::ExtractFile(inner) if game.is_some() => {
            let g = game.unwrap();
            let open = target.parent().map(|p| p.to_path_buf());
            let label = format!("Extract {}", inner.rsplit('/').next().unwrap_or(&inner));
            app.start_task(label, open, ctx, move |ctl| {
                let (_, bytes) = work::extract_game(&g, Some(&inner), &target, ctl)?;
                Ok(human(bytes))
            });
        }
        Pick::ExtractAll | Pick::ExtractFolder(_) => {
            let Some(dec) = dec else { return };
            let (sel, sub) = match &purpose {
                Pick::ExtractFolder(d) => (Some(d.clone()), d.rsplit('/').next().unwrap_or(d).to_string()),
                _ => (None, safe_name(&if tid.is_empty() { title.clone() } else if ver.is_empty() { tid.clone() } else { format!("{tid}-v{ver}") })),
            };
            let out = target.join(sub);
            let label = match &sel {
                Some(d) => format!("Extract {d}/  ·  {title}"),
                None => format!("Extract {title}"),
            };
            app.start_task(label, Some(out.clone()), ctx, move |ctl| {
                let jobs = work::extraction_jobs(&dec, sel.as_deref(), &out)?;
                let n = extract::extract_files(&dec, &jobs, false, Some(ctl))?;
                // A package keeps param.json and the other sce_sys files in its CNT, not in the
                // game image: add them so the folder is a complete game (convertible, loadable).
                let sys = match (&sel, &pkg) {
                    (None, Some(pkg)) => ps5pkgtool::build::tree::write_cnt_sce_sys(pkg, None, &out)?,
                    _ => 0,
                };
                Ok(format!("{} files, {}", jobs.len() + sys, human(n)))
            });
        }
        Pick::ExtractFile(inner) => {
            let Some(dec) = dec else { return };
            let open = target.parent().map(|p| p.to_path_buf());
            let label = format!("Extract {}", inner.rsplit('/').next().unwrap_or(&inner));
            app.start_task(label, open, ctx, move |ctl| {
                let jobs = work::extraction_jobs(&dec, Some(&inner), &target)?;
                let n = extract::extract_files(&dec, &jobs, false, Some(ctl))?;
                Ok(human(n))
            });
        }
        Pick::ExtractEntries(ids) => {
            let Some(pkg) = pkg else { return };
            let out = target.join(format!("{}-sce_sys", safe_name(if tid.is_empty() { &title } else { &tid })));
            let label = format!("Export system entries of {title}");
            app.start_task(label, Some(out.clone()), ctx, move |ctl| {
                let list: Vec<_> = pkg.entries.iter().filter(|e| ids.is_empty() || ids.contains(&e.id)).cloned().collect();
                ctl.total.store(list.len() as u64, std::sync::atomic::Ordering::Relaxed);
                let mut ok = 0;
                let mut failed = 0;
                for e in &list {
                    let name = e.output_name();
                    let Some(dest) = extract::dest_path(&out, &format!("/{name}"), "/")? else { continue };
                    match pkg.read_entry(e, None) {
                        Ok(d) => {
                            if let Some(par) = dest.parent() {
                                std::fs::create_dir_all(par)?;
                            }
                            std::fs::write(&dest, d)?;
                            ok += 1;
                        }
                        Err(_) => failed += 1,
                    }
                    ctl.done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(if failed == 0 { format!("{ok} entries") } else { format!("{ok} entries, {failed} skipped") })
            });
        }
        Pick::WriteMount => {
            let Some(dec) = dec else { return };
            let open = target.parent().map(|p| p.to_path_buf());
            app.start_task(format!("Write PFS image of {title}"), open, ctx, move |ctl| {
                let n = extract::write_mount(&dec, &target, false, Some(ctl))?;
                Ok(human(n))
            });
        }
        Pick::DecryptImage => {
            let Some(dec) = dec else { return };
            let open = target.parent().map(|p| p.to_path_buf());
            app.start_task(format!("Decrypt pfs_image.dat of {title}"), open, ctx, move |ctl| {
                let (n, ks) = extract::decrypt_inner(&dec.outer, Some(&target), false, Some(ctl))?;
                Ok(format!("{}{}", human(n), if ks { ", keystone present" } else { "" }))
            });
        }
        _ => {}
    }
    app.toast("Task started", true);
}

pub fn debug_preview(app: &mut App, ctx: &egui::Context, dec: &FileSrc, i: usize) {
    load_preview(app, ctx, dec, i);
}
