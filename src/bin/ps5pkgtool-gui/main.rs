#![cfg_attr(windows, windows_subsystem = "windows")]
//! ps5pkgtool-gui — native Linux desktop app for browsing and extracting PS5 packages.
#![allow(float_literal_f32_fallback, unknown_lints)]

mod assoc;
mod convert_ui;
mod instance;
mod theme;
mod views;
mod widgets;
mod work;

use eframe::egui::{self, Align2, Color32, CornerRadius, Frame, Margin, RichText, Sense, Stroke, TextureHandle, TextureOptions, vec2};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use ps5pkgtool::pkg::PackageKind;
use work::ItemKind;
use ps5pkgtool::util::human;
use theme::Palette;
use work::{Loaded, Msg, Pick, Task};

const SETTINGS_KEY: &str = "ps5pkgtool-settings";

#[derive(Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub folders: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub hidden: Vec<PathBuf>,
    pub dark: bool,
    pub last_output: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { folders: Vec::new(), files: Vec::new(), hidden: Vec::new(), dark: true, last_output: None }
    }
}

pub struct LibEntry {
    pub item: work::LibraryItem,
    pub icon: Option<TextureHandle>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Files,
    Metadata,
    Entries,
}

#[derive(Clone, PartialEq, Eq)]
pub enum FileSel {
    File(usize),
    Dir(String),
}

pub enum Preview {
    Image(TextureHandle),
    Text(String),
    Hex(String),
    Error(String),
}

pub struct Current {
    pub loaded: Loaded,
    pub icon: Option<TextureHandle>,
    pub hero: Option<TextureHandle>,
}

pub struct App {
    pub settings: Settings,
    pub pal: Palette,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub library: Vec<LibEntry>,
    scan_gen: u64,
    pub scanning: bool,
    pub search: String,
    pub selected: Option<PathBuf>,
    pub loading: Option<PathBuf>,
    pub load_error: Option<(PathBuf, String)>,
    pub current: Option<Current>,
    pub tab: Tab,
    pub tasks: Vec<Task>,
    pub toast: Option<(String, Instant, bool)>,
    pub file_filter: String,
    pub file_sel: Option<FileSel>,
    pub preview: Option<(usize, Preview)>,
    pub entry_sel: HashSet<u32>,
    pub show_folders: bool,
    pub verify_report: Option<(PathBuf, Vec<ps5pkgtool::verify::Check>)>,
    pub convert: Option<convert_ui::ConvertDialog>,
    /// P5KG opens .pkg files on double-click (checked at start and after registering).
    pub pkg_default: bool,
    verify_rx: Option<Receiver<(PathBuf, Vec<ps5pkgtool::verify::Check>)>>,
    frames: u64,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, args: Vec<PathBuf>, listener: Option<instance::Listener>) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        let settings: Settings = cc.storage.and_then(|s| eframe::get_value(s, SETTINGS_KEY)).unwrap_or_default();
        let pal = if settings.dark { theme::DARK } else { theme::LIGHT };
        theme::apply(&cc.egui_ctx, &pal);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        let (tx, rx) = channel();
        let mut app = App {
            settings,
            pal,
            tx,
            rx,
            library: Vec::new(),
            scan_gen: 0,
            scanning: false,
            search: String::new(),
            selected: None,
            loading: None,
            load_error: None,
            current: None,
            tab: Tab::Overview,
            tasks: Vec::new(),
            toast: None,
            file_filter: String::new(),
            file_sel: None,
            preview: None,
            entry_sel: HashSet::new(),
            show_folders: false,
            verify_report: None,
            convert: None,
            verify_rx: None,
            pkg_default: assoc::is_default(),
            frames: 0,
        };
        // Later launches hand their paths to this window.
        if let Some(l) = listener {
            let (tx, ctx) = (app.tx.clone(), cc.egui_ctx.clone());
            instance::serve(l, move |paths| {
                let _ = tx.send(Msg::Open(paths));
                ctx.request_repaint();
            });
        }
        // Packages passed on the command line open directly.
        app.rescan(&cc.egui_ctx);
        if !args.is_empty() {
            app.add_paths(&cc.egui_ctx, args);
        }
        app
    }

    pub fn ctx_tx(&self) -> Sender<Msg> {
        self.tx.clone()
    }

    pub fn rescan(&mut self, ctx: &egui::Context) {
        self.scan_gen += 1;
        self.library.clear();
        self.scanning = true;
        work::spawn_scan(self.settings.folders.clone(), self.settings.files.clone(), self.scan_gen, self.tx.clone(), ctx.clone());
    }

    pub fn toast(&mut self, msg: impl Into<String>, ok: bool) {
        self.toast = Some((msg.into(), Instant::now(), ok));
    }

    pub fn pick(&self, ctx: &egui::Context, p: Pick, suggested: Option<String>) {
        work::spawn_pick(p, self.tx.clone(), ctx.clone(), suggested);
    }

    /// Add dropped/opened files or folders to the library; open the first package or game.
    /// A folder holding an unpacked game (sce_sys/param.json) becomes one library entry; any
    /// other folder becomes a library folder that is scanned for games.
    pub fn add_paths(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        self.add_paths_as(ctx, paths, false);
    }

    /// `as_games`: treat every folder as a game folder (the "Game folder" picker).
    pub fn add_paths_as(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>, as_games: bool) {
        let mut first_pkg = None;
        let mut changed = false;
        for p in paths {
            let p = std::fs::canonicalize(&p).unwrap_or(p);
            // Adding something again brings back what was removed from the library under it
            // (a library folder's entries are remembered as hidden when removed one by one).
            let hidden = self.settings.hidden.len();
            self.settings.hidden.retain(|h| !h.starts_with(&p));
            changed |= self.settings.hidden.len() != hidden;
            if p.is_dir() && (as_games || work::is_game_dir(&p)) {
                if first_pkg.is_none() {
                    first_pkg = Some(p.clone());
                }
                if !self.settings.files.contains(&p) && !self.settings.folders.iter().any(|f| p.starts_with(f)) {
                    self.settings.files.push(p);
                    changed = true;
                }
            } else if p.is_dir() {
                if !self.settings.folders.contains(&p) {
                    self.settings.folders.push(p);
                }
                // Even a folder already in the library is scanned again: picking it is a request
                // to see what it holds now.
                changed = true;
            } else if p.is_file() {
                if first_pkg.is_none() {
                    first_pkg = Some(p.clone());
                }
                if !self.settings.files.contains(&p) && !self.settings.folders.iter().any(|f| p.starts_with(f)) {
                    self.settings.files.push(p);
                    changed = true;
                }
            }
        }
        if changed {
            self.rescan(ctx);
        }
        if let Some(p) = first_pkg {
            self.select(ctx, p);
        }
    }

    pub fn select(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.selected.as_ref() == Some(&path) && (self.current.is_some() || self.loading.is_some()) {
            return;
        }
        self.selected = Some(path.clone());
        self.loading = Some(path.clone());
        self.load_error = None;
        self.file_sel = None;
        self.preview = None;
        self.entry_sel.clear();
        self.file_filter.clear();
        work::spawn_load(path, self.tx.clone(), ctx.clone());
    }

    pub fn remove_from_library(&mut self, path: &Path) {
        self.settings.files.retain(|f| f != path);
        if self.settings.folders.iter().any(|f| path.starts_with(f)) && !self.settings.hidden.iter().any(|h| h == path) {
            self.settings.hidden.push(path.to_path_buf());
        }
        self.library.retain(|e| e.item.path != path);
        if self.selected.as_deref() == Some(path) {
            self.selected = None;
            self.current = None;
        }
    }

    pub fn start_task(&mut self, label: String, open: Option<PathBuf>, ctx: &egui::Context, f: impl FnOnce(&ps5pkgtool::extract::Ctl) -> anyhow::Result<String> + Send + 'static) {
        let t = work::spawn_task(label, open, ctx.clone(), f);
        self.tasks.insert(0, t);
    }

    pub fn start_verify(&mut self, ctx: &egui::Context) {
        let Some(cur) = &self.current else { return };
        let Some(pkg) = cur.loaded.pkg.clone() else { return };
        let path = cur.loaded.path.clone();
        let (tx, rx) = channel();
        self.verify_rx = Some(rx);
        self.verify_report = None;
        let name = views::display_title(cur);
        self.start_task(format!("Verify {name}"), None, ctx, move |ctl| {
            let checks = ps5pkgtool::verify::run(&pkg, None, false, Some(ctl));
            let failed = checks.iter().filter(|c| c.state == Some(false)).count();
            let msg = if failed == 0 { "All checks passed".to_string() } else { format!("{failed} check(s) failed") };
            let _ = tx.send((path, checks));
            if failed == 0 { Ok(msg) } else { Err(anyhow::anyhow!(msg)) }
        });
        self.tab = Tab::Overview;
    }

    fn handle_messages(&mut self, ctx: &egui::Context) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::LibraryItem(item) => {
                    if item.generation != self.scan_gen || self.settings.hidden.contains(&item.path) {
                        continue;
                    }
                    let icon = item.icon.clone().map(|img| ctx.load_texture(format!("icon:{}", item.path.display()), img, TextureOptions::LINEAR));
                    let pos = self.library.partition_point(|e| e.item.title.to_lowercase() < item.title.to_lowercase());
                    self.library.insert(pos, LibEntry { item, icon });
                }
                Msg::ScanDone { generation, .. } => {
                    if generation == self.scan_gen {
                        self.scanning = false;
                    }
                }
                Msg::Loaded(r) => match *r {
                    Ok(l) => {
                        if self.loading.as_ref() != Some(&l.path) {
                            continue;
                        }
                        self.loading = None;
                        let icon = l.icon.clone().map(|i| ctx.load_texture("cur-icon", i, TextureOptions::LINEAR));
                        let hero = l.hero.clone().map(|i| ctx.load_texture("cur-hero", i, TextureOptions::LINEAR));
                        let mut l = l;
                        l.icon = None;
                        l.hero = None;
                        if self.verify_report.as_ref().map(|(p, _)| p != &l.path).unwrap_or(false) {
                            self.verify_report = None;
                        }
                        self.current = Some(Current { loaded: l, icon, hero });
                    }
                    Err((p, e)) => {
                        if self.loading.as_ref() == Some(&p) {
                            self.loading = None;
                            self.current = None;
                            self.load_error = Some((p, e));
                        }
                    }
                },
                Msg::Picked { purpose, paths } => views::on_picked(self, ctx, purpose, paths),
                Msg::Open(paths) => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    if !paths.is_empty() {
                        self.add_paths(ctx, paths);
                    }
                }
            }
        }
        if let Some(rx) = &self.verify_rx {
            if let Ok(r) = rx.try_recv() {
                self.verify_report = Some(r);
                self.verify_rx = None;
            }
        }
    }

    fn header(&mut self, ctx: &egui::Context) {
        let p = self.pal;
        egui::TopBottomPanel::top("header")
            .exact_height(56.0)
            .frame(Frame::new().fill(p.surface).inner_margin(Margin::symmetric(16, 10)).stroke(Stroke::new(1.0, p.border)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    widgets::logo(ui, &p);
                    ui.label(RichText::new("P5KG").font(theme::bold(17.0)).color(p.text));
                    ui.add_space(16.0);
                    views::open_menu(self, ui, ctx);
                    if widgets::ghost_button(ui, &p, "🗁  Add library folder").on_hover_text("Add a folder; every package, game folder and image in it is listed").clicked() {
                        self.pick(ctx, Pick::AddFolder, None);
                    }
                    if widgets::ghost_button(ui, &p, "⟳  Convert game").clicked() {
                        self.convert = Some(convert_ui::ConvertDialog::new(self.selected.clone()));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let icon = if p.dark { "☀" } else { "🌙" };
                        if widgets::icon_button(ui, &p, icon, "Toggle light / dark theme").clicked() {
                            self.settings.dark = !self.settings.dark;
                            self.pal = if self.settings.dark { theme::DARK } else { theme::LIGHT };
                            theme::apply(ctx, &self.pal);
                        }
                        let running = self.tasks.iter().filter(|t| t.is_running()).count();
                        if running > 0 {
                            ui.add(egui::Spinner::new().color(p.accent));
                            ui.label(RichText::new(format!("{running} task{} running", if running == 1 { "" } else { "s" })).color(p.muted));
                        }
                    });
                });
            });
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        let p = self.pal;
        egui::SidePanel::left("library")
            .resizable(true)
            .default_width(340.0)
            .width_range(260.0..=520.0)
            .frame(Frame::new().fill(p.surface).inner_margin(Margin::same(12)).stroke(Stroke::new(1.0, p.border)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Library").font(theme::bold(15.0)).color(p.text));
                    ui.label(RichText::new(format!("{}", self.library.len())).color(p.muted));
                    if self.scanning {
                        ui.add(egui::Spinner::new().size(14.0).color(p.accent));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::icon_button(ui, &p, "⟳", "Rescan library folders").clicked() {
                            self.rescan(ctx);
                        }
                        if widgets::painted_icon_button(ui, &p, widgets::Icon::Folder, "Library folders").clicked() {
                            self.show_folders = !self.show_folders;
                        }
                    });
                });
                if self.show_folders {
                    views::folders_popover(self, ui, ctx);
                }
                widgets::search_field(ui, &p, &mut self.search, "Search title, ID or content ID");
                ui.add_space(4.0);
                if self.library.is_empty() {
                    ui.add_space(40.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("📦").size(40.0).color(p.muted));
                        ui.add_space(8.0);
                        ui.label(RichText::new(if self.scanning { "Scanning…" } else { "No packages yet" }).font(theme::bold(15.0)).color(p.text));
                        ui.label(RichText::new("Open a package, game folder or image, add a library folder, or drop them here.").color(p.muted));
                    });
                    return;
                }
                let q = self.search.to_lowercase();
                let items: Vec<usize> = (0..self.library.len())
                    .filter(|&i| {
                        let it = &self.library[i].item;
                        q.is_empty()
                            || it.title.to_lowercase().contains(&q)
                            || it.title_id.to_lowercase().contains(&q)
                            || it.content_id.to_lowercase().contains(&q)
                    })
                    .collect();
                let mut clicked = None;
                let mut remove = None;
                egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 68.0, items.len(), |ui, range| {
                    for &i in &items[range] {
                        let e = &self.library[i];
                        let sel = self.selected.as_ref() == Some(&e.item.path);
                        let r = widgets::library_card(ui, &p, e, sel);
                        if r.clicked() {
                            clicked = Some(e.item.path.clone());
                        }
                        r.context_menu(|ui| {
                            if ui.button("Show in file manager").clicked() {
                                widgets::reveal(&e.item.path);
                                ui.close_menu();
                            }
                            if ui.button("Copy path").clicked() {
                                ui.ctx().copy_text(e.item.path.display().to_string());
                                ui.close_menu();
                            }
                            if ui.button("Copy content ID").clicked() {
                                ui.ctx().copy_text(e.item.content_id.clone());
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Remove from library").clicked() {
                                remove = Some(e.item.path.clone());
                                ui.close_menu();
                            }
                        });
                    }
                });
                if let Some(c) = clicked {
                    self.select(ctx, c);
                }
                if let Some(r) = remove {
                    self.remove_from_library(&r);
                }
            });
    }

    fn activity(&mut self, ctx: &egui::Context) {
        if self.tasks.is_empty() {
            return;
        }
        let p = self.pal;
        egui::TopBottomPanel::bottom("activity")
            .resizable(false)
            .frame(Frame::new().fill(p.surface).inner_margin(Margin::symmetric(16, 10)).stroke(Stroke::new(1.0, p.border)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Activity").font(theme::bold(14.0)).color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.tasks.iter().any(|t| !t.is_running()) && widgets::ghost_button(ui, &p, "Clear finished").clicked() {
                            self.tasks.retain(|t| t.is_running());
                        }
                    });
                });
                let shown = self.tasks.len().min(4);
                for t in self.tasks.iter().take(shown) {
                    widgets::task_row(ui, &p, t);
                }
                if self.tasks.len() > shown {
                    ui.label(RichText::new(format!("+{} more", self.tasks.len() - shown)).color(p.muted).small());
                }
            });
        if self.tasks.iter().any(|t| t.is_running()) {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }

    fn toast_overlay(&mut self, ctx: &egui::Context) {
        let Some((msg, at, ok)) = &self.toast else { return };
        let age = at.elapsed().as_secs_f32();
        if age > 4.0 {
            self.toast = None;
            return;
        }
        let p = self.pal;
        let alpha = ((4.0 - age) * 2.0).clamp(0.0, 1.0);
        egui::Area::new(egui::Id::new("toast")).anchor(Align2::RIGHT_TOP, vec2(-20.0, 70.0)).order(egui::Order::Foreground).show(ctx, |ui| {
            ui.set_opacity(alpha);
            Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1.0, if *ok { p.ok } else { p.err }))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 10))
                .shadow(egui::Shadow { offset: [0, 6], blur: 24, spread: 0, color: Color32::from_black_alpha(90) })
                .show(ui, |ui| {
                    ui.set_max_width(380.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(if *ok { "✔" } else { "✖" }).color(if *ok { p.ok } else { p.err }));
                        ui.label(RichText::new(msg.as_str()).color(p.text));
                    });
                });
        });
        ctx.request_repaint_after(Duration::from_millis(50));
    }

    fn handle_drop(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() {
            self.add_paths(ctx, dropped);
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::O)) {
            self.pick(ctx, Pick::OpenPackages, None);
        }
    }

    fn drop_hint(&self, ctx: &egui::Context) {
        if !ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            return;
        }
        let p = self.pal;
        let rect = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop")));
        painter.rect_filled(rect, 0.0, Color32::from_black_alpha(160));
        painter.rect_stroke(rect.shrink(16.0), CornerRadius::same(16), Stroke::new(2.0, p.accent), egui::StrokeKind::Inside);
        painter.text(rect.center(), Align2::CENTER_CENTER, "Drop packages, game folders or images to add them", theme::bold(22.0), Color32::WHITE);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_messages(ctx);
        self.handle_drop(ctx);
        self.header(ctx);
        self.activity(ctx);
        self.sidebar(ctx);
        let p = self.pal;
        egui::CentralPanel::default().frame(Frame::new().fill(p.bg)).show(ctx, |ui| views::central(self, ui, ctx));
        convert_ui::show(self, ctx);
        self.toast_overlay(ctx);
        self.drop_hint(ctx);
        self.debug_screenshot(ctx);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, SETTINGS_KEY, &self.settings);
    }
}

impl App {
    /// Development aid: PS5PKGTOOL_SHOT=<png> renders headlessly and saves a screenshot.
    /// Optional PS5PKGTOOL_TAB=files|meta|entries and PS5PKGTOOL_PICK=<inner path substring>.
    fn debug_screenshot(&mut self, ctx: &egui::Context) {
        let Ok(out) = std::env::var("PS5PKGTOOL_SHOT") else { return };
        self.frames += 1;
        ctx.request_repaint();
        let ready = self.loading.is_none() && !self.scanning && self.verify_rx.is_none();
        if self.frames == 20 && ready {
            if std::env::var("PS5PKGTOOL_LIGHT").is_ok() {
                self.pal = theme::LIGHT;
                theme::apply(ctx, &self.pal);
            }
            match std::env::var("PS5PKGTOOL_TAB").as_deref() {
                Ok("files") => self.tab = Tab::Files,
                Ok("meta") => self.tab = Tab::Metadata,
                Ok("entries") => self.tab = Tab::Entries,
                Ok("verify") => self.start_verify(ctx),
                Ok("convert") => {
                    let src = std::env::var("PS5PKGTOOL_SRC").ok().map(PathBuf::from).or(self.selected.clone());
                    let mut d = convert_ui::ConvertDialog::new(src);
                    if std::env::var("PS5PKGTOOL_KIND").as_deref() == Ok("image") {
                        d.kind = convert_ui::Kind::Image;
                        d.exfat = true;
                    }
                    if let Ok(o) = std::env::var("PS5PKGTOOL_OUT") {
                        d.out_dir = Some(PathBuf::from(o));
                        let _ = convert_ui::launch(self, ctx, &d);
                    } else {
                        self.convert = Some(d);
                    }
                }
                Ok("extract") => {
                    let out = PathBuf::from(std::env::var("PS5PKGTOOL_OUT").unwrap_or_default());
                    views::on_picked(self, ctx, Pick::ExtractFolder("sce_module".into()), vec![out.clone()]);
                    views::on_picked(self, ctx, Pick::ExtractAll, vec![out]);
                }
                _ => {}
            }
            if let (Ok(pick), Some(cur)) = (std::env::var("PS5PKGTOOL_PICK"), self.current.as_ref()) {
                if let Some(d) = cur.loaded.files.clone() {
                    if let Some(i) = d.entries().iter().position(|e| !e.is_dir && e.path.contains(&pick)) {
                        self.file_sel = Some(FileSel::File(i));
                        views::debug_preview(self, ctx, &d, i);
                    } else if let Some(e) = d.entries().iter().find(|e| e.is_dir && e.path.ends_with(&pick)) {
                        self.file_sel = Some(FileSel::Dir(e.path.trim_start_matches("/uroot/").to_string()));
                    }
                }
            }
        }
        if self.frames < 20 && !ready {
            self.frames = 0;
        }
        if self.frames == 45 && self.verify_rx.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        if self.frames < 45 && (self.verify_rx.is_some() || std::env::var("PS5PKGTOOL_TAB").as_deref() == Ok("extract") && std::env::var("PS5PKGTOOL_NOWAIT").is_err() && self.tasks.iter().any(|t| t.is_running())) {
            self.frames = 21;
        }
        let shot = ctx.input(|i| {
            i.raw.events.iter().find_map(|e| if let egui::Event::Screenshot { image, .. } = e { Some(image.clone()) } else { None })
        });
        if let Some(img) = shot {
            let raw: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            if let Some(buf) = image::RgbaImage::from_raw(img.size[0] as u32, img.size[1] as u32, raw) {
                let _ = buf.save(&out);
            }
            std::process::exit(0);
        }
    }
}

pub fn kind_label(k: ItemKind) -> (&'static str, bool) {
    match k {
        ItemKind::Pkg(PackageKind::FinalizedDebug) => ("FPKG", true),
        ItemKind::Pkg(PackageKind::FinalizedRetail) => ("RETAIL", false),
        ItemKind::Pkg(PackageKind::FinalizedPatchDebug) => ("PATCH", false),
        ItemKind::Pkg(PackageKind::MetadataContainer) => ("CNT", false),
        ItemKind::Folder => ("FOLDER", true),
        ItemKind::Exfat => ("EXFAT", true),
        ItemKind::Ffpkg => ("FFPKG", true),
    }
}

pub fn size_str(n: u64) -> String {
    human(n)
}

/// winit has no drag-and-drop on Wayland (only X11, Windows and macOS), so on a Wayland desktop
/// the window runs through XWayland when it is available. P5KG_WAYLAND=1 keeps native Wayland
/// (no drag and drop).
#[cfg(target_os = "linux")]
fn event_loop_hook() -> Option<eframe::EventLoopBuilderHook> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    let keep = std::env::var_os("P5KG_WAYLAND").is_some_and(|v| v != "0");
    if wayland && x11 && !keep {
        Some(Box::new(|b| {
            use winit::platform::x11::EventLoopBuilderExtX11;
            b.with_x11();
        }))
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn event_loop_hook() -> Option<eframe::EventLoopBuilderHook> {
    None
}

fn main() -> eframe::Result {
    // Crash reports (the Windows GUI has no console to print a panic to).
    ps5pkgtool::crash::install_hook("ps5pkgtool-gui");
    // Builds and extraction run below normal priority (the desktop stays responsive); the
    // window's own thread keeps normal priority.
    ps5pkgtool::util::background_process(true);
    let _ = rayon::ThreadPoolBuilder::new().start_handler(|_| ps5pkgtool::util::background_thread()).build_global();
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    // A P5KG window is already open: it opens these paths instead.
    // P5KG_NEW_WINDOW=1 opens a window of its own; so do the headless screenshot runs.
    let solo = std::env::var_os("P5KG_NEW_WINDOW").is_some() || std::env::var_os("PS5PKGTOOL_SHOT").is_some();
    if !solo && instance::forward(&args) {
        return Ok(());
    }
    let listener = if solo { None } else { instance::listen() };
    let opts = eframe::NativeOptions {
        event_loop_builder: event_loop_hook(),
        viewport: egui::ViewportBuilder::default()
            .with_title("P5KG")
            .with_app_id("ps5pkgtool")
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([960.0, 600.0])
            .with_icon(widgets::app_icon()),
        ..Default::default()
    };
    let _ = Sense::hover();
    // The Windows GUI has no console, so a window that cannot open, or a crash on the window's
    // thread, would otherwise end P5KG without a word: say why in a dialog.
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eframe::run_native("ps5pkgtool", opts, Box::new(move |cc| Ok(Box::new(App::new(cc, args, listener)))))
    }));
    match run {
        Ok(Err(e)) => {
            failure_dialog("P5KG could not start", &format!("P5KG could not open its window: {e}\n\n{NO_OPENGL_HELP}"));
            Err(e)
        }
        Ok(ok) => ok,
        Err(panic) => {
            let report = ps5pkgtool::crash::last_report().map(|p| format!("\n\nA crash report was saved to {}. Please attach it to an issue at https://github.com/metric-vac/P5KG/issues", p.display())).unwrap_or_default();
            failure_dialog("P5KG stopped", &format!("P5KG stopped because of an internal error.{report}"));
            std::panic::resume_unwind(panic)
        }
    }
}

/// Why a window usually cannot open, and what to do about it.
#[cfg(windows)]
const NO_OPENGL_HELP: &str = "P5KG draws its window with OpenGL 2.0 or newer. Windows only offers an older version in a virtual \
machine, over Remote Desktop, or without a proper graphics driver.\n\n\
- Install or update the graphics driver from your GPU maker (NVIDIA, AMD or Intel).\n\
- In a virtual machine: put opengl32.dll and libgallium_wgl.dll from Mesa for Windows \
(github.com/pal1000/mesa-dist-win, the x64 folder) next to ps5pkgtool-gui.exe.\n\n\
The command-line tool, ps5pkgtool.exe, works without a window.";
#[cfg(not(windows))]
const NO_OPENGL_HELP: &str = "P5KG draws its window with OpenGL 2.0 or newer (through your graphics driver's EGL or GLX).\n\n\
- Install your distribution's Mesa OpenGL/EGL packages, or your GPU maker's driver.\n\
- Over SSH or without a desktop, use the command-line tool, ps5pkgtool, instead.";

/// Shows `text` in a native message box (Windows) or through zenity (Linux), and on stderr.
fn failure_dialog(title: &str, text: &str) {
    eprintln!("{title}: {text}");
    let _ = rfd::MessageDialog::new().set_level(rfd::MessageLevel::Error).set_title(title).set_description(text).set_buttons(rfd::MessageButtons::Ok).show();
}
