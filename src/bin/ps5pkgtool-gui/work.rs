//! Background work for the GUI: library scanning, package loading, long-running tasks.

use anyhow::{Context, Result};
use eframe::egui::ColorImage;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ps5pkgtool::build::convert::{self as conv, SourceKind};
use ps5pkgtool::build::source::SrcFile;
use ps5pkgtool::extract::{self, Ctl, ExtractJob};
use ps5pkgtool::inner::{self, Decoded, Entry};
use ps5pkgtool::meta;
use ps5pkgtool::pkg::{Package, PackageKind};

pub const ICON_ID: u32 = 4608;
pub const PIC0_ID: u32 = 4640;
pub const PARAM_JSON_ID: u32 = 8192;
pub const PARAM_SFO_ID: u32 = 4096;

pub enum Msg {
    LibraryItem(LibraryItem),
    ScanDone { generation: u64, found: usize },
    Loaded(Box<Result<Loaded, (PathBuf, String)>>),
    Picked { purpose: Pick, paths: Vec<PathBuf> },
    /// Paths from a second launch (double-clicking a .pkg while P5KG is open).
    Open(Vec<PathBuf>),
}

#[derive(Clone, Debug)]
pub enum Pick {
    OpenPackages,
    OpenGameFolder,
    /// "ffpkg", "exfat" or "" (both).
    OpenImages(&'static str),
    AddFolder,
    ExtractAll,
    ExtractFolder(String),
    ExtractFile(String),
    ExtractEntries(Vec<u32>),
    WriteMount,
    DecryptImage,
    ConvertSourceFolder,
    ConvertSourceFile,
    ConvertOutput,
}

/// What a library entry is: a package, or an unpacked game (dump folder or game image).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Pkg(PackageKind),
    Folder,
    Exfat,
    Ffpkg,
}

impl ItemKind {
    pub fn of_source(k: SourceKind) -> ItemKind {
        match k {
            SourceKind::Folder => ItemKind::Folder,
            SourceKind::Exfat => ItemKind::Exfat,
            SourceKind::Ffpkg => ItemKind::Ffpkg,
            SourceKind::Package => ItemKind::Pkg(PackageKind::FinalizedDebug),
        }
    }
    pub fn describe(self) -> &'static str {
        match self {
            ItemKind::Pkg(_) => "PS5 package",
            ItemKind::Folder => "Game folder (dump)",
            ItemKind::Exfat => "exFAT game image",
            ItemKind::Ffpkg => "FFPKG game image (UFS2)",
        }
    }
}

/// An unpacked game opened from a dump folder or a game image (.exfat / .ffpkg).
pub struct GameSrc {
    pub kind: SourceKind,
    pub files: Vec<SrcFile>,
    /// `files` as inner-style entries ("/uroot/<path>", offset = index into `files`) so the
    /// file browser and extraction selection work the same as for packages.
    pub entries: Vec<Entry>,
    pub total: u64,
}

impl GameSrc {
    fn new(kind: SourceKind, mut files: Vec<SrcFile>) -> GameSrc {
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut entries = Vec::with_capacity(files.len() + 1);
        entries.push(Entry { path: "/uroot".into(), is_dir: true, offset: 0, size: 0, inode: 0 });
        for (i, f) in files.iter().enumerate() {
            entries.push(Entry { path: format!("/uroot/{}", f.path), is_dir: false, offset: i as i64, size: f.len as i64, inode: 0 });
        }
        let total = files.iter().map(|f| f.len).sum();
        GameSrc { kind, files, entries, total }
    }
    fn find(&self, rel: &str) -> Option<&SrcFile> {
        self.files.binary_search_by(|f| f.path.as_str().cmp(rel)).ok().map(|i| &self.files[i])
    }
}

/// Where the Files tab reads from.
#[derive(Clone)]
pub enum FileSrc {
    Pkg(Arc<Decoded>),
    Game(Arc<GameSrc>),
}

impl FileSrc {
    pub fn entries(&self) -> &[Entry] {
        match self {
            FileSrc::Pkg(d) => &d.entries,
            FileSrc::Game(g) => &g.entries,
        }
    }
    /// Read up to `max` bytes from the start of entry `e`.
    pub fn read_head(&self, e: &Entry, max: usize) -> Result<Vec<u8>> {
        match self {
            FileSrc::Pkg(d) => read_inner_head(d, e, max),
            FileSrc::Game(g) => {
                let f = &g.files[e.offset as usize];
                let n = (f.len as usize).min(max);
                let mut buf = vec![0u8; n];
                f.open()?.read_at(0, &mut buf)?;
                Ok(buf)
            }
        }
    }
}

pub struct LibraryItem {
    pub generation: u64,
    pub path: PathBuf,
    pub title: String,
    pub title_id: String,
    pub version: String,
    pub content_id: String,
    pub kind: ItemKind,
    pub size: u64,
    pub icon: Option<ColorImage>,
}

pub struct Loaded {
    pub path: PathBuf,
    pub kind: ItemKind,
    /// Set for packages; None for game folders and images.
    pub pkg: Option<Arc<Package>>,
    pub decoded: Option<Arc<Decoded>>,
    /// Set for game folders and images.
    pub game: Option<Arc<GameSrc>>,
    /// The file browser source (package payload or game files), when there is one.
    pub files: Option<FileSrc>,
    /// Size shown in the header: the package/image file, or the folder's total.
    pub size: u64,
    pub content_id: String,
    /// Name of the parameter file shown in the param tab.
    pub param_name: &'static str,
    pub decode_error: Option<String>,
    pub param: Option<serde_json::Value>,
    pub param_text: String,
    pub icon: Option<ColorImage>,
    pub hero: Option<ColorImage>,
    pub tree: Arc<DirNode>,
    pub load_ms: u128,
}

#[derive(Default)]
pub struct DirNode {
    pub dirs: BTreeMap<String, DirNode>,
    pub files: Vec<usize>,
    pub bytes: u64,
    pub count: usize,
}

impl DirNode {
    pub fn build(entries: &[Entry]) -> DirNode {
        let mut root = DirNode::default();
        // The walk starts at the PFS super-root; show only the game (under /uroot) when present.
        let has_uroot = entries.iter().any(|e| e.is_dir && e.path == "/uroot");
        for (i, e) in entries.iter().enumerate() {
            let rel = match e.path.strip_prefix("/uroot/") {
                Some(r) => r,
                None if has_uroot => continue,
                None => e.path.trim_start_matches('/'),
            };
            let parts: Vec<&str> = rel.split('/').collect();
            let mut node = &mut root;
            let n = parts.len();
            for (k, p) in parts.iter().enumerate() {
                let last = k + 1 == n;
                if last && !e.is_dir {
                    node.files.push(i);
                } else {
                    node = node.dirs.entry(p.to_string()).or_default();
                }
            }
        }
        root.finish(entries);
        root
    }
    fn finish(&mut self, entries: &[Entry]) {
        let mut bytes: u64 = self.files.iter().map(|&i| entries[i].size.max(0) as u64).sum();
        let mut count = self.files.len();
        for d in self.dirs.values_mut() {
            d.finish(entries);
            bytes += d.bytes;
            count += d.count;
        }
        self.files.sort_by(|&a, &b| entries[a].path.to_lowercase().cmp(&entries[b].path.to_lowercase()));
        self.bytes = bytes;
        self.count = count;
    }
}

fn decode_image(bytes: &[u8], max_w: u32) -> Option<ColorImage> {
    let img = image::load_from_memory(bytes).ok()?;
    let img = if img.width() > max_w { img.resize(max_w, max_w * img.height() / img.width().max(1), image::imageops::FilterType::Triangle) } else { img };
    let rgba = img.to_rgba8();
    Some(ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw()))
}

fn entry_image(pkg: &Package, id: u32, max_w: u32) -> Option<ColorImage> {
    let e = pkg.find_entry(id)?;
    let d = pkg.read_entry(e, None).ok()?;
    decode_image(&d, max_w)
}

pub fn read_param(pkg: &Package) -> (Option<serde_json::Value>, String) {
    let json = pkg.find_entry(PARAM_JSON_ID).and_then(|e| pkg.read_entry(e, None).ok());
    let sfo = if json.is_none() { pkg.find_entry(PARAM_SFO_ID).and_then(|e| pkg.read_entry(e, None).ok()) } else { None };
    parse_param(json.as_deref(), sfo.as_deref())
}

/// param.json (preferred) or param.sfo bytes -> (parsed value, display text).
fn parse_param(json: Option<&[u8]>, sfo: Option<&[u8]>) -> (Option<serde_json::Value>, String) {
    if let Some(d) = json {
        return match serde_json::from_slice::<serde_json::Value>(d) {
            Ok(v) => {
                let t = serde_json::to_string_pretty(&v).unwrap_or_default();
                (Some(v), t)
            }
            Err(_) => (None, String::from_utf8_lossy(d).into_owned()),
        };
    }
    if let Some(kv) = sfo.and_then(|d| meta::parse_sfo(d).ok()) {
        let mut map = serde_json::Map::new();
        let mut t = String::new();
        for (k, v) in kv {
            t.push_str(&format!("{k:<24} {v}\n"));
            map.insert(k, serde_json::Value::String(v));
        }
        return (Some(serde_json::Value::Object(map)), t);
    }
    (None, String::new())
}

fn param_content_id(param: &Option<serde_json::Value>) -> String {
    let p = param.as_ref();
    ["contentId", "CONTENT_ID"].iter().find_map(|k| p.and_then(|v| v.get(*k)).and_then(|x| x.as_str())).unwrap_or_default().to_string()
}

/// A folder that holds an unpacked game (has sce_sys/param.json or param.sfo).
pub fn is_game_dir(p: &Path) -> bool {
    let s = p.join("sce_sys");
    s.join("param.json").is_file() || s.join("param.sfo").is_file()
}

fn image_ext(path: &Path) -> bool {
    path.extension().map(|e| e.eq_ignore_ascii_case("exfat") || e.eq_ignore_ascii_case("ffpkg")).unwrap_or(false)
}

/// Every regular file under a dump folder. Unlike the converter's walk this accepts any file
/// name (the converter validates names when it builds).
fn folder_files(root: &Path) -> Result<Vec<SrcFile>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
            let e = e?;
            let p = e.path();
            let Ok(md) = std::fs::metadata(&p) else { continue };
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                out.push(SrcFile { path: rel, len: md.len(), src: ps5pkgtool::build::source::Source::Disk(p) });
            }
        }
    }
    Ok(out)
}

fn game_files(path: &Path, kind: SourceKind) -> Result<Vec<SrcFile>> {
    match kind {
        SourceKind::Folder => folder_files(path),
        SourceKind::Exfat => ps5pkgtool::build::image::exfat::read_tree(path),
        SourceKind::Ffpkg => ps5pkgtool::build::image::ufs2::read_tree(path),
        SourceKind::Package => anyhow::bail!("not a game folder or image"),
    }
}

/// Reads a small file of a game source (sce_sys/param.json, icon0.png ...).
fn game_file(g: &GameSrc, rel: &str, max: u64) -> Option<Vec<u8>> {
    let f = g.find(rel)?;
    if f.len > max {
        return None;
    }
    f.read_all().ok()
}

fn game_image(g: &GameSrc, rel: &str, max_w: u32) -> Option<ColorImage> {
    decode_image(&game_file(g, rel, 32 << 20)?, max_w)
}

fn game_param(g: &GameSrc) -> (Option<serde_json::Value>, String, &'static str) {
    if let Some(j) = game_file(g, "sce_sys/param.json", 16 << 20) {
        let (v, t) = parse_param(Some(&j), None);
        return (v, t, "sce_sys/param.json");
    }
    let sfo = game_file(g, "sce_sys/param.sfo", 16 << 20);
    let (v, t) = parse_param(None, sfo.as_deref());
    (v, t, "sce_sys/param.sfo")
}

fn source_size(path: &Path, g: &GameSrc) -> u64 {
    if g.kind == SourceKind::Folder { g.total } else { std::fs::metadata(path).map(|m| m.len()).unwrap_or(g.total) }
}

fn title_of(param: &Option<serde_json::Value>, path: &Path) -> (String, String, String) {
    let p = param.as_ref();
    let s = |k: &str| p.and_then(|v| v.get(k)).and_then(|x| x.as_str()).map(str::to_string);
    let mut title = s("titleName").or_else(|| s("TITLE"));
    if title.is_none() {
        if let Some(lp) = p.and_then(|v| v.get("localizedParameters")) {
            let dl = lp.get("defaultLanguage").and_then(|x| x.as_str()).unwrap_or("en-US");
            for k in [dl, "en-US", "en-GB", "default"] {
                if let Some(t) = lp.get(k).and_then(|x| x.get("titleName")).and_then(|x| x.as_str()) {
                    title = Some(t.to_string());
                    break;
                }
            }
        }
    }
    let title = title.unwrap_or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
    let id = s("titleId").or_else(|| s("TITLE_ID")).unwrap_or_default();
    let ver = s("contentVersion").or_else(|| s("APP_VER")).or_else(|| s("VERSION")).unwrap_or_default();
    (title, id, ver)
}

pub fn title_name(param: &Option<serde_json::Value>, path: &Path) -> (String, String, String) {
    title_of(param, path)
}

fn library_item(path: &Path, generation: u64) -> Option<LibraryItem> {
    if path.is_dir() || image_ext(path) {
        let kind = conv::detect_source(path).ok()?;
        if kind == SourceKind::Package {
            return pkg_library_item(path, generation);
        }
        let g = GameSrc::new(kind, game_files(path, kind).ok()?);
        let (param, _, _) = game_param(&g);
        let (title, title_id, version) = title_of(&param, path);
        return Some(LibraryItem {
            generation,
            path: path.to_path_buf(),
            title,
            title_id,
            version,
            content_id: param_content_id(&param),
            kind: ItemKind::of_source(kind),
            size: source_size(path, &g),
            icon: game_image(&g, "sce_sys/icon0.png", 128),
        });
    }
    pkg_library_item(path, generation)
}

fn pkg_library_item(path: &Path, generation: u64) -> Option<LibraryItem> {
    let pkg = Package::open(path).ok()?;
    let (param, _) = read_param(&pkg);
    let (title, title_id, version) = title_of(&param, path);
    Some(LibraryItem {
        generation,
        path: path.to_path_buf(),
        title,
        title_id,
        version,
        content_id: pkg.cnt.content_id.clone(),
        kind: ItemKind::Pkg(pkg.kind),
        size: pkg.file_size,
        icon: entry_image(&pkg, ICON_ID, 128),
    })
}

/// Files the library picks up: packages and game images.
fn is_game_file(path: &Path) -> bool {
    path.extension().map(|e| e.eq_ignore_ascii_case("pkg")).unwrap_or(false) || image_ext(path)
}

fn walk(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            // An unpacked game is one library entry; don't descend into it.
            if is_game_dir(&p) {
                out.push(p);
            } else {
                walk(&p, depth + 1, out);
            }
        } else if ft.is_file() && is_game_file(&p) {
            out.push(p);
        }
    }
}

pub fn spawn_scan(folders: Vec<PathBuf>, files: Vec<PathBuf>, generation: u64, tx: Sender<Msg>, ctx: eframe::egui::Context) {
    std::thread::spawn(move || {
        ps5pkgtool::util::background_thread();
        // A panic still ends the scan (its spinner), with a crash report.
        let done = (tx.clone(), ctx.clone());
        let found = ps5pkgtool::crash::catch(|| Ok(scan(folders, files, generation, &tx, &ctx))).unwrap_or(0);
        let _ = done.0.send(Msg::ScanDone { generation, found });
        done.1.request_repaint();
    });
}

fn scan(folders: Vec<PathBuf>, files: Vec<PathBuf>, generation: u64, tx: &Sender<Msg>, ctx: &eframe::egui::Context) -> usize {
    {
        let mut all = files;
        for f in &folders {
            if is_game_dir(f) {
                all.push(f.clone());
            } else {
                walk(f, 0, &mut all);
            }
        }
        all.sort();
        all.dedup();
        let found = std::sync::atomic::AtomicUsize::new(0);
        all.par_iter().for_each(|p| {
            if let Some(item) = library_item(p, generation) {
                found.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let _ = tx.send(Msg::LibraryItem(item));
                ctx.request_repaint();
            }
        });
        found.into_inner()
    }
}

pub fn spawn_load(path: PathBuf, tx: Sender<Msg>, ctx: eframe::egui::Context) {
    std::thread::spawn(move || {
        ps5pkgtool::util::background_thread();
        let t = Instant::now();
        let r = ps5pkgtool::crash::catch(|| -> Result<Loaded> {
            let kind = conv::detect_source(&path)?;
            if kind != SourceKind::Package {
                let g = Arc::new(GameSrc::new(kind, game_files(&path, kind)?));
                let (param, param_text, param_name) = game_param(&g);
                let icon = game_image(&g, "sce_sys/icon0.png", 256);
                let hero = game_image(&g, "sce_sys/pic0.png", 1600).or_else(|| game_image(&g, "sce_sys/pic1.png", 1600));
                let tree = Arc::new(DirNode::build(&g.entries));
                return Ok(Loaded {
                    path: path.clone(),
                    kind: ItemKind::of_source(kind),
                    pkg: None,
                    decoded: None,
                    files: Some(FileSrc::Game(g.clone())),
                    size: source_size(&path, &g),
                    content_id: param_content_id(&param),
                    param_name,
                    game: Some(g),
                    decode_error: None,
                    param,
                    param_text,
                    icon,
                    hero,
                    tree,
                    load_ms: t.elapsed().as_millis(),
                });
            }
            let pkg = Package::open(&path)?;
            let (param, param_text) = read_param(&pkg);
            let param_name = if pkg.find_entry(PARAM_JSON_ID).is_some() { "sce_sys/param.json" } else { "sce_sys/param.sfo" };
            let icon = entry_image(&pkg, ICON_ID, 256);
            let hero = entry_image(&pkg, PIC0_ID, 1600);
            let (decoded, decode_error) = match pkg.kind {
                PackageKind::FinalizedDebug => match inner::open_decoded(&pkg, None, false) {
                    Ok(d) => (Some(Arc::new(d)), None),
                    Err(e) => (None, Some(format!("{e:#}"))),
                },
                PackageKind::FinalizedRetail => (None, Some("Retail package: the payload is encrypted with console keys and cannot be opened.".into())),
                PackageKind::FinalizedPatchDebug => (None, Some("Patch packages need their base package to reconstruct the payload (not supported yet).".into())),
                PackageKind::MetadataContainer => (None, Some("This is a bare CNT metadata container; it has no file payload.".into())),
            };
            let tree = Arc::new(decoded.as_ref().map(|d| DirNode::build(&d.entries)).unwrap_or_default());
            Ok(Loaded {
                path: path.clone(),
                kind: ItemKind::Pkg(pkg.kind),
                size: pkg.file_size,
                content_id: pkg.cnt.content_id.clone(),
                param_name,
                files: decoded.clone().map(FileSrc::Pkg),
                game: None,
                pkg: Some(Arc::new(pkg)),
                decoded,
                decode_error,
                param,
                param_text,
                icon,
                hero,
                tree,
                load_ms: t.elapsed().as_millis(),
            })
        });
        let _ = tx.send(Msg::Loaded(Box::new(r.map_err(|e| (path, format!("{e:#}"))))));
        ctx.request_repaint();
    });
}

pub fn spawn_pick(purpose: Pick, tx: Sender<Msg>, ctx: eframe::egui::Context, suggested: Option<String>) {
    std::thread::spawn(move || {
        let paths: Vec<PathBuf> = match &purpose {
            Pick::OpenPackages => rfd::FileDialog::new().set_title("Open PS5 packages").add_filter("PS5 package", &["pkg", "PKG"]).pick_files().unwrap_or_default(),
            Pick::OpenGameFolder => rfd::FileDialog::new().set_title("Open game folders (dumps)").pick_folders().unwrap_or_default(),
            Pick::OpenImages(which) => {
                let d = rfd::FileDialog::new().set_title("Open game images");
                let d = match *which {
                    "ffpkg" => d.add_filter("FFPKG image (UFS2)", &["ffpkg", "FFPKG"]),
                    "exfat" => d.add_filter("exFAT image", &["exfat", "EXFAT"]),
                    _ => d.add_filter("Game image (.ffpkg, .exfat)", &["ffpkg", "FFPKG", "exfat", "EXFAT"]),
                };
                d.pick_files().unwrap_or_default()
            }
            Pick::AddFolder => rfd::FileDialog::new().set_title("Add library folder").pick_folder().into_iter().collect(),
            Pick::ConvertSourceFolder => rfd::FileDialog::new().set_title("Choose the game dump folder").pick_folder().into_iter().collect(),
            Pick::ConvertSourceFile => rfd::FileDialog::new()
                .set_title("Choose a package or game image")
                .add_filter("PS5 package or image", &["pkg", "PKG", "exfat", "EXFAT", "ffpkg", "FFPKG"])
                .pick_file()
                .into_iter()
                .collect(),
            Pick::ConvertOutput => rfd::FileDialog::new().set_title("Save converted game to").pick_folder().into_iter().collect(),
            Pick::ExtractFile(_) | Pick::WriteMount | Pick::DecryptImage => {
                let mut d = rfd::FileDialog::new().set_title("Save as");
                if let Some(s) = &suggested {
                    d = d.set_file_name(s);
                }
                d.save_file().into_iter().collect()
            }
            _ => rfd::FileDialog::new().set_title("Choose destination folder").pick_folder().into_iter().collect(),
        };
        if !paths.is_empty() {
            let _ = tx.send(Msg::Picked { purpose, paths });
            ctx.request_repaint();
        }
    });
}

#[derive(Clone)]
pub enum TaskState {
    Running,
    Done(String),
    Failed(String),
}

pub struct Task {
    pub label: String,
    pub ctl: Ctl,
    pub state: Arc<Mutex<TaskState>>,
    pub started: Instant,
    pub finished: Arc<Mutex<Option<f64>>>,
    pub open_path: Option<PathBuf>,
}

impl Task {
    pub fn is_running(&self) -> bool {
        matches!(*self.state.lock().unwrap(), TaskState::Running)
    }
}

pub fn spawn_task(label: String, open_path: Option<PathBuf>, ctx: eframe::egui::Context, f: impl FnOnce(&Ctl) -> Result<String> + Send + 'static) -> Task {
    let ctl = Ctl::default();
    let state = Arc::new(Mutex::new(TaskState::Running));
    let finished = Arc::new(Mutex::new(None));
    let (c, s, fin) = (ctl.clone(), state.clone(), finished.clone());
    let started = Instant::now();
    std::thread::spawn(move || {
        // Below normal priority, as are the threads the job starts (see `background_thread`).
        ps5pkgtool::util::background_thread();
        // A panic fails the task (with a crash report) instead of leaving it running forever.
        let r = ps5pkgtool::crash::catch(|| f(&c));
        *fin.lock().unwrap() = Some(started.elapsed().as_secs_f64());
        *s.lock().unwrap() = match r {
            Ok(m) => TaskState::Done(m),
            Err(e) => TaskState::Failed(format!("{e:#}")),
        };
        ctx.request_repaint();
    });
    Task { label, ctl, state, started, finished, open_path }
}

/// Build extraction jobs for an inner selection (None = everything under /uroot).
pub fn extraction_jobs(dec: &Decoded, selection: Option<&str>, out: &Path) -> Result<Vec<ExtractJob>> {
    let (list, strip, single) = extract::select(&dec.entries, selection)?;
    if let Some(e) = single {
        return Ok(vec![ExtractJob { entry: e.clone(), dest: out.to_path_buf() }]);
    }
    let mut v = Vec::with_capacity(list.len());
    for e in list {
        if let Some(dest) = extract::dest_path(out, &e.path, &strip)? {
            v.push(ExtractJob { entry: e.clone(), dest });
        }
    }
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    Ok(v)
}

/// Read up to `max` bytes from the start of an inner file.
pub fn read_inner_head(dec: &Decoded, e: &Entry, max: usize) -> Result<Vec<u8>> {
    let n = (e.size.max(0) as usize).min(max);
    let m = inner::MountReader::new(dec.blocks(), dec.outer.as_ref(), dec.inner_len)?;
    let mut buf = vec![0u8; n];
    m.read_at(e.offset, &mut buf)?;
    Ok(buf)
}

pub fn decode_preview_image(bytes: &[u8]) -> Option<ColorImage> {
    decode_image(bytes, 1600)
}

/// Copies files of a game folder / image to disk. `selection` follows `extract::select`
/// (None = everything, else an inner path such as "/uroot/sce_sys" or a file).
pub fn extract_game(g: &GameSrc, selection: Option<&str>, out: &Path, ctl: &Ctl) -> Result<(usize, u64)> {
    use std::io::Write;
    use std::sync::atomic::Ordering;
    let (list, strip, single) = extract::select(&g.entries, selection)?;
    let jobs: Vec<(usize, PathBuf)> = match single {
        Some(e) => vec![(e.offset as usize, out.to_path_buf())],
        None => {
            let mut v = Vec::with_capacity(list.len());
            for e in list {
                if let Some(dest) = extract::dest_path(out, &e.path, &strip)? {
                    v.push((e.offset as usize, dest));
                }
            }
            std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
            v
        }
    };
    let total: u64 = jobs.iter().map(|(i, _)| g.files[*i].len).sum();
    let reclaimed: u64 = jobs.iter().map(|(_, d)| ps5pkgtool::util::existing_len(d)).sum();
    ps5pkgtool::util::ensure_space(out, total, reclaimed)?;
    ctl.total.store(total, Ordering::Relaxed);
    jobs.par_iter().try_for_each_init(
        || vec![0u8; 4 << 20],
        |buf, (i, dest)| -> Result<()> {
            if ctl.cancelled() {
                anyhow::bail!("Cancelled");
            }
            let f = &g.files[*i];
            if let Some(d) = dest.parent() {
                std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
            }
            let r = f.open()?;
            let mut w = std::fs::File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
            let mut done = 0u64;
            while done < f.len {
                if ctl.cancelled() {
                    anyhow::bail!("Cancelled");
                }
                let n = ((f.len - done) as usize).min(buf.len());
                r.read_at(done, &mut buf[..n]).with_context(|| format!("reading {}", f.path))?;
                w.write_all(&buf[..n]).with_context(|| format!("writing {}", dest.display()))?;
                done += n as u64;
                ctl.done.fetch_add(n as u64, Ordering::Relaxed);
            }
            Ok(())
        },
    )?;
    Ok((jobs.len(), total))
}
