//! One-call game conversion: dump folder / package / image -> FPKG, exFAT or FFPKG.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

use super::source::SrcFile;
use super::{BuildCtl, PkgOptions, build_fpkg, tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Debug package (.pkg)
    Fpkg,
    /// exFAT game image (.exfat)
    Exfat,
    /// UFS2 game image (.ffpkg)
    Ffpkg,
}

impl Target {
    pub fn extension(self) -> &'static str {
        match self {
            Target::Fpkg => "pkg",
            Target::Exfat => "exfat",
            Target::Ffpkg => "ffpkg",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Target::Fpkg => "FPKG (debug package)",
            Target::Exfat => "exFAT image",
            Target::Ffpkg => "FFPKG image (UFS2)",
        }
    }
    pub fn from_path(p: &Path) -> Option<Target> {
        match p.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "pkg" => Some(Target::Fpkg),
            "exfat" => Some(Target::Exfat),
            "ffpkg" => Some(Target::Ffpkg),
            _ => None,
        }
    }
    pub fn parse(s: &str) -> Option<Target> {
        Some(match s.to_ascii_lowercase().as_str() {
            "fpkg" | "pkg" => Target::Fpkg,
            "exfat" => Target::Exfat,
            "ffpkg" | "ufs2" => Target::Ffpkg,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Folder,
    Package,
    Exfat,
    Ffpkg,
}

pub fn detect_source(p: &Path) -> Result<SourceKind> {
    if p.is_dir() {
        return Ok(SourceKind::Folder);
    }
    let mut head = [0u8; 4096];
    let f = std::fs::File::open(p)?;
    use crate::util::FileExt;
    let n = f.read_at(&mut head, 0)?;
    let h = &head[..n];
    if h.len() >= 4 && (h[..4] == [0x7F, b'F', b'I', b'H'] || h[..4] == [0x7F, b'C', b'N', b'T'] || h[..4] == [0x7F, b'L', b'I', b'H']) {
        return Ok(SourceKind::Package);
    }
    if h.len() >= 11 && &h[3..11] == b"EXFAT   " {
        return Ok(SourceKind::Exfat);
    }
    if super::image::ufs2::probe(&f)? {
        return Ok(SourceKind::Ffpkg);
    }
    bail!("{} is not a game folder, package, exFAT or FFPKG image.", p.display())
}

/// Collects the files of any supported source.
pub fn gather(src: &Path, passcode: Option<&str>) -> Result<Vec<SrcFile>> {
    match detect_source(src)? {
        SourceKind::Folder => tree::from_dir(src),
        SourceKind::Package => tree::from_pkg(src, passcode),
        SourceKind::Exfat => super::image::exfat::read_tree(src),
        SourceKind::Ffpkg => super::image::ufs2::read_tree(src),
    }
}

pub struct ConvertReport {
    pub path: PathBuf,
    pub size: u64,
    pub files: usize,
}

pub fn convert(src: &Path, out: &Path, target: Target, opts: &PkgOptions, src_passcode: Option<&str>, ctl: &BuildCtl) -> Result<ConvertReport> {
    if src.canonicalize().ok() == out.canonicalize().ok() && out.exists() {
        bail!("The output path must be different from the source.");
    }
    if target == Target::Fpkg && !opts.legacy_writer {
        let r = super::upkg::build(src, out, opts, src_passcode, ctl)?;
        return Ok(ConvertReport { path: r.path, size: r.size, files: r.files });
    }
    ctl.begin("Reading the source", 0);
    let files = gather(src, src_passcode)?;
    if files.is_empty() {
        bail!("The source contains no files.");
    }
    let volume = volume_name(src);
    if target != Target::Fpkg {
        // The image holds every file plus its file system: allow a cluster of slack per file.
        let data: u64 = files.iter().map(|f| f.len).sum();
        let slack = files.len() as u64 * (64 << 10);
        crate::util::ensure_space(out, data + slack, crate::util::existing_len(out))?;
    }
    match target {
        Target::Fpkg => {
            let r = build_fpkg(&files, out, opts, ctl)?;
            Ok(ConvertReport { path: r.path, size: r.size, files: r.files })
        }
        Target::Exfat => super::image::exfat::write(&files, out, &volume, ctl),
        Target::Ffpkg => super::image::ufs2::write(&files, out, &volume, ctl),
    }
}

fn volume_name(src: &Path) -> String {
    let n = if src.is_dir() { src.file_name() } else { src.file_stem() }.and_then(|s| s.to_str()).unwrap_or("");
    let s: String = n.chars().filter(|c| (' '..='~').contains(c) && !"\"*/:<>?\\|".contains(*c)).collect();
    let s = s.trim_matches(|c| c == ' ' || c == '.').to_string();
    if s.is_empty() { "PS5_GAME".into() } else { s }
}

/// Default output path next to the source: `<stem>.<ext>` (never the source itself).
pub fn default_output(src: &Path, target: Target) -> PathBuf {
    // A dump folder keeps its whole name (e.g. "PPSA05132-v01.024.000"); files drop their extension.
    let stem = if src.is_dir() { src.file_name() } else { src.file_stem() }.and_then(|s| s.to_str()).unwrap_or("game");
    let dir = src.parent().unwrap_or(Path::new("."));
    let mut p = dir.join(format!("{stem}.{}", target.extension()));
    if p == src {
        p = dir.join(format!("{stem}-converted.{}", target.extension()));
    }
    p
}
