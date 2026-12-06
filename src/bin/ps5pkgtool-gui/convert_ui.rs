//! "Convert game" dialog: dump folder / package / image -> FPKG or game image (.ffpkg / .exfat).

use eframe::egui::{self, RichText, Ui};
use std::path::{Path, PathBuf};

use ps5pkgtool::build::convert::{self, Target};
use ps5pkgtool::build::{BuildCtl, Compression, PkgOptions};
use ps5pkgtool::util::human;

use crate::theme::{self, Palette};
use crate::work::Pick;
use crate::{App, widgets};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fpkg,
    Image,
}

pub struct ConvertDialog {
    pub source: Option<PathBuf>,
    pub kind: Kind,
    pub compression: Compression,
    pub ffpkg: bool,
    pub exfat: bool,
    pub out_dir: Option<PathBuf>,
    pub error: Option<String>,
}

impl ConvertDialog {
    pub fn new(source: Option<PathBuf>) -> ConvertDialog {
        ConvertDialog { source, kind: Kind::Fpkg, compression: Compression::Fast, ffpkg: true, exfat: false, out_dir: None, error: None }
    }

    fn targets(&self) -> Vec<Target> {
        match self.kind {
            Kind::Fpkg => vec![Target::Fpkg],
            Kind::Image => {
                let mut v = Vec::new();
                if self.ffpkg {
                    v.push(Target::Ffpkg);
                }
                if self.exfat {
                    v.push(Target::Exfat);
                }
                v
            }
        }
    }

    fn output_for(&self, src: &Path, t: Target) -> PathBuf {
        let def = convert::default_output(src, t);
        match &self.out_dir {
            Some(d) => d.join(def.file_name().unwrap()),
            None => def,
        }
    }
}

fn source_label(p: &Path) -> String {
    match convert::detect_source(p) {
        Ok(convert::SourceKind::Folder) => "Dump folder".into(),
        Ok(convert::SourceKind::Package) => "Package".into(),
        Ok(convert::SourceKind::Exfat) => "exFAT image".into(),
        Ok(convert::SourceKind::Ffpkg) => "FFPKG image".into(),
        Err(_) => "Unsupported source".into(),
    }
}

fn choice(ui: &mut Ui, p: &Palette, selected: bool, title: &str, sub: &str) -> bool {
    let fill = if selected { p.accent.gamma_multiply(0.18) } else { p.surface };
    let stroke = if selected { p.accent } else { p.border };
    let r = egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                let c = r.center();
                ui.painter().circle_stroke(c, 6.5, egui::Stroke::new(1.5, if selected { p.accent } else { p.muted }));
                if selected {
                    ui.painter().circle_filled(c, 3.5, p.accent);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).font(theme::bold(13.5)).color(p.text));
                    if !sub.is_empty() {
                        ui.label(RichText::new(sub).color(p.muted).small());
                    }
                });
            });
        })
        .response
        .interact(egui::Sense::click());
    r.clicked()
}

/// Draws the dialog; returns false when it should close.
pub fn show(app: &mut App, ctx: &egui::Context) {
    let Some(mut d) = app.convert.take() else { return };
    let p = app.pal;
    let mut open = true;
    let mut start = false;
    let mut close = false;
    egui::Window::new(RichText::new("Convert game").font(theme::bold(16.0)).color(p.text))
        .collapsible(false)
        .resizable(false)
        .default_width(520.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .frame(egui::Frame::window(&ctx.style()).fill(p.bg).stroke(egui::Stroke::new(1.0, p.border)).inner_margin(egui::Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_width(520.0);
            // ---- source
            widgets::card_title(ui, &p, "Source");
            match &d.source {
                Some(s) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(source_label(s)).color(p.accent).small());
                        ui.add(egui::Label::new(RichText::new(s.display().to_string()).color(p.text)).truncate()).on_hover_text(s.display().to_string());
                    });
                }
                None => {
                    ui.label(RichText::new("Pick a dump folder, a .pkg, or an .exfat / .ffpkg image.").color(p.muted));
                }
            }
            ui.horizontal(|ui| {
                if widgets::ghost_button(ui, &p, "🗁  Dump folder…").clicked() {
                    app.pick(ctx, Pick::ConvertSourceFolder, None);
                }
                if widgets::ghost_button(ui, &p, "Package or image…").clicked() {
                    app.pick(ctx, Pick::ConvertSourceFile, None);
                }
                if let Some(sel) = app.selected.clone() {
                    if d.source.as_ref() != Some(&sel) && widgets::ghost_button(ui, &p, "Use selected package").clicked() {
                        d.source = Some(sel);
                    }
                }
            });
            ui.add_space(12.0);

            // ---- target
            widgets::card_title(ui, &p, "Convert to");
            ui.columns(2, |c| {
                if choice(&mut c[0], &p, d.kind == Kind::Fpkg, "FPKG", "Installable debug package (.pkg)") {
                    d.kind = Kind::Fpkg;
                }
                if choice(&mut c[1], &p, d.kind == Kind::Image, "Game image", ".ffpkg (UFS2) and/or .exfat") {
                    d.kind = Kind::Image;
                }
            });
            ui.add_space(8.0);
            match d.kind {
                Kind::Fpkg => {
                    if let Some(s) = d.source.as_ref().filter(|s| s.is_dir()) {
                        if !s.join("sce_sys/param.json").is_file() {
                            ui.label(
                                RichText::new("This dump has no sce_sys/param.json, which an FPKG needs. Convert from the game's .pkg instead, or add its param.json to sce_sys.")
                                    .color(p.warn)
                                    .small(),
                            );
                            ui.add_space(6.0);
                        }
                    }
                    ui.label(RichText::new("Compression").color(p.muted).small());
                    let opts = [
                        (Compression::Fast, "Fast (recommended)", "Quickest build; the package is a few percent larger"),
                        (Compression::Balanced, "Balanced", "A few percent smaller, about 4x slower"),
                        (Compression::Smallest, "Smallest", "Deepest search, slowest build"),
                        (Compression::Stored, "Stored", "No compression: the package is the game's own size"),
                    ];
                    for (c, t, s) in opts {
                        if choice(ui, &p, d.compression == c, t, s) {
                            d.compression = c;
                        }
                        ui.add_space(4.0);
                    }
                }
                Kind::Image => {
                    ui.label(RichText::new("Image formats").color(p.muted).small());
                    ui.checkbox(&mut d.ffpkg, RichText::new(".ffpkg  (UFS2)").color(p.text));
                    ui.checkbox(&mut d.exfat, RichText::new(".exfat").color(p.text));
                }
            }
            ui.add_space(12.0);

            // ---- output
            widgets::card_title(ui, &p, "Save to");
            ui.horizontal(|ui| {
                let dir = d.out_dir.clone().or_else(|| d.source.as_ref().and_then(|s| s.parent().map(|x| x.to_path_buf())));
                let text = dir.map(|x| x.display().to_string()).unwrap_or_else(|| "Next to the source".into());
                ui.add(egui::Label::new(RichText::new(text).color(p.text)).truncate());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::ghost_button(ui, &p, "Change…").clicked() {
                        app.pick(ctx, Pick::ConvertOutput, None);
                    }
                });
            });
            if let Some(s) = &d.source {
                for t in d.targets() {
                    let o = d.output_for(s, t);
                    let exists = o.exists();
                    ui.label(
                        RichText::new(format!("{}{}", o.file_name().unwrap().to_string_lossy(), if exists { "   (exists, will be replaced)" } else { "" }))
                            .color(if exists { p.warn } else { p.muted })
                            .small(),
                    );
                }
            }
            if let Some(e) = &d.error {
                ui.add_space(6.0);
                ui.label(RichText::new(e).color(p.err));
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let ready = d.source.is_some() && !d.targets().is_empty();
                    if ui.add_enabled_ui(ready, |ui| widgets::primary_button(ui, &p, "Convert")).inner.clicked() {
                        start = true;
                    }
                    if widgets::ghost_button(ui, &p, "Cancel").clicked() {
                        close = true;
                    }
                });
            });
        });
    if start {
        match launch(app, ctx, &d) {
            Ok(()) => close = true,
            Err(e) => d.error = Some(e),
        }
    }
    if open && !close {
        app.convert = Some(d);
    }
}

pub fn launch(app: &mut App, ctx: &egui::Context, d: &ConvertDialog) -> Result<(), String> {
    let src = d.source.clone().ok_or("Pick a source first.")?;
    convert::detect_source(&src).map_err(|e| e.to_string())?;
    let targets = d.targets();
    if targets.is_empty() {
        return Err("Choose at least one image format.".into());
    }
    let name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    for t in targets {
        let out = d.output_for(&src, t);
        if out == src {
            return Err("The output would overwrite the source.".into());
        }
        let label = match t {
            Target::Fpkg => format!("Convert {name} to FPKG ({})", d.compression.label()),
            _ => format!("Convert {name} to .{}", out.extension().and_then(|e| e.to_str()).unwrap_or("")),
        };
        let opts = PkgOptions { compression: d.compression, ..PkgOptions::default() };
        let (src2, out2) = (src.clone(), out.clone());
        let open = out.parent().map(|x| x.to_path_buf());
        app.start_task(label, open, ctx, move |ctl| {
            let b = BuildCtl::new(Some(ctl.clone()), false, Box::new(|_| {}));
            let r = convert::convert(&src2, &out2, t, &opts, None, &b)?;
            b.end();
            Ok(format!("{} · {}", r.path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), human(r.size)))
        });
    }
    Ok(())
}
