//! FPKG building through PS5Upload's package pipeline (vendored in `vendor/ps5upload-fpkg`).
//!
//! Our own writer (`build_fpkg`) follows ProsperoPkgTool's inner image and NAPS dialect, and its
//! packages fail to mount on the console (CE-100096-6) even with the launch metadata and the
//! plaintext outer image fixed. PS5Upload's packages run, so the FPKG target uses its pipeline
//! whole: the data-first inner image, the Kraken block layout with a native NAPS descriptor, the
//! plaintext outer image and the container, header and SI built to match them. The image layout
//! fixes fields in each of those, so taking only the image writer would leave them out of step.
//!
//! PS5Upload is GPL-3.0-or-later, like this project (see THIRD_PARTY_NOTICES.md).

use anyhow::{Result, anyhow, bail};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use ps5upload_fpkg::build::{self, BuildControl, BuildRequest, SourceOpener, Stage};
use ps5upload_fpkg::source::{SharedRead, SourceFile, SourceTree};
use std::collections::HashMap;
use std::sync::Arc;
use ps5upload_fpkg::kraken::Level;

use super::source::SrcFile;
use super::{BuildCtl, Compression, PkgOptions};

/// A game read through P5KG's own readers, for the packages PS5Upload's reader does not know:
/// those built by ProsperoPkgTool and by earlier P5KG versions (coffset NAPS dialects).
struct P5Tree {
    files: Vec<SrcFile>,
    list: Vec<SourceFile>,
    index: HashMap<String, usize>,
    label: String,
}

impl P5Tree {
    fn new(files: Vec<SrcFile>, label: String) -> P5Tree {
        let list = files.iter().map(|f| SourceFile { path: f.path.clone(), size: f.len }).collect();
        let index = files.iter().enumerate().map(|(i, f)| (f.path.clone(), i)).collect();
        P5Tree { files, list, index, label }
    }
    fn file(&self, path: &str) -> ps5upload_fpkg::Result<&SrcFile> {
        self.index.get(path).map(|&i| &self.files[i]).ok_or_else(|| ps5upload_fpkg::Error::Format(format!("{path}: not in the source")))
    }
}

fn fmt_err(e: anyhow::Error) -> ps5upload_fpkg::Error {
    ps5upload_fpkg::Error::Format(format!("{e:#}"))
}

impl SourceTree for P5Tree {
    fn files(&self) -> &[SourceFile] {
        &self.list
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        self.file(path)?.read_all().map_err(fmt_err)
    }
    fn read_range(&mut self, path: &str, offset: u64, len: usize) -> ps5upload_fpkg::Result<Vec<u8>> {
        range_of(self.file(path)?, offset, len)
    }
    fn describe(&self) -> String {
        self.label.clone()
    }
    /// The encoder threads read their own blocks: every `SrcFile` reads through `&self`.
    fn shared_reader(&self) -> Option<SharedRead> {
        let files = Arc::new(self.files.clone());
        let index = Arc::new(self.index.clone());
        let listed = Arc::clone(&index);
        Some(SharedRead::new(
            move |p| listed.contains_key(p),
            move |p, offset, len| {
                let f = index
                    .get(p)
                    .map(|&i| &files[i])
                    .ok_or_else(|| ps5upload_fpkg::Error::Format(format!("{p}: not in the source")))?;
                range_of(f, offset, len)
            },
        ))
    }
}

/// Up to `len` bytes of `f` at `offset`, as the build reads a source file.
fn range_of(f: &SrcFile, offset: u64, len: usize) -> ps5upload_fpkg::Result<Vec<u8>> {
    let n = (len as u64).min(f.len.saturating_sub(offset)) as usize;
    let mut buf = vec![0u8; n];
    if n > 0 {
        f.open().and_then(|r| r.read_at(offset, &mut buf)).map_err(fmt_err)?;
    }
    Ok(buf)
}

pub struct Built {
    pub path: PathBuf,
    pub size: u64,
    pub files: usize,
}

fn level(c: Compression) -> Level {
    match c {
        Compression::Stored => Level::Stored,
        Compression::Fast => Level::Fast,
        Compression::Balanced => Level::Balanced,
        Compression::Smallest => Level::Smallest,
    }
}

fn stage_label(s: Stage) -> &'static str {
    match s {
        Stage::Check => "Checking the source",
        Stage::Plan => "Planning the package",
        Stage::Compress => "Compressing the game image",
        Stage::Write => "Writing the package",
        Stage::Verify => "Verifying the package",
    }
}

/// Converts any source PS5Upload can open (dump folder, .pkg, .exfat, .ffpkg) to an FPKG at `out`.
pub fn build(src: &Path, out: &Path, opts: &PkgOptions, src_passcode: Option<&str>, ctl: &BuildCtl) -> Result<Built> {
    if opts.passcode.len() != 32 {
        bail!("Passcode must be exactly 32 characters.");
    }
    let dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = out.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("Bad output file name."))?;
    let stem = name.strip_suffix(".pkg").or_else(|| name.strip_suffix(".PKG")).unwrap_or(name);
    let final_path = dir.join(format!("{stem}.pkg"));
    // The caller has already confirmed an overwrite; PS5Upload refuses an existing output.
    for p in [final_path.clone(), dir.join(format!("{stem}.pkg.partial"))] {
        if p.exists() {
            std::fs::remove_file(&p)?;
        }
    }

    let mut req = BuildRequest::new(src, dir);
    req.file_name = Some(stem.to_string());
    req.content_id = opts.content_id.clone();
    req.passcode = opts.passcode.clone();
    req.level = level(opts.compression);
    req.kraken = true;
    req.image_mode = if opts.encrypt_outer { ps5upload_fpkg::ImageMode::Native } else { ps5upload_fpkg::ImageMode::PlaintextNoAuth };
    req.seed = opts.seed;
    // Development aid: a build stamps the clock into the image's timestamps, so two builds never
    // match. Set P5KG_TEST_FIXED_TIME=1 to pin it, then build the same source with two versions
    // of P5KG and compare the packages with `cmp`: a change that should not alter the output must
    // give identical files.
    if std::env::var_os("P5KG_TEST_FIXED_TIME").is_some() {
        req.time = Some((1_700_000_000, 0));
    }
    // PS5Upload's reader first; a package it cannot read (an older P5KG or ProsperoPkgTool
    // build) is read through P5KG's own reader instead.
    let pass = src_passcode.map(str::to_string);
    req.open = Some(SourceOpener(Arc::new(move |path: &Path| {
        // PS5Upload's package reader only knows the default passcode.
        let custom = pass.as_deref().is_some_and(|p| p != crate::crypto::DEFAULT_PASSCODE);
        let first = if custom { Err(ps5upload_fpkg::Error::Format("custom passcode".into())) } else { ps5upload_fpkg::source::open(path) };
        match first {
            Ok(t) => Ok(t),
            Err(first) if matches!(super::convert::detect_source(path), Ok(super::convert::SourceKind::Package)) => {
                let files = super::tree::from_pkg(path, pass.as_deref())
                    .map_err(|e| ps5upload_fpkg::Error::Format(format!("{first}; P5KG's reader: {e:#}")))?;
                Ok(Box::new(P5Tree::new(files, format!("package {} (read by P5KG)", path.display()))) as Box<dyn SourceTree>)
            }
            Err(e) => Err(e),
        }
    })));

    let local_cancel = AtomicBool::new(false);
    let cancel_arc = ctl.cancel_flag();
    let cancel: &AtomicBool = cancel_arc.as_deref().unwrap_or(&local_cancel);

    // Byte progress arrives per stage with its own total: open a progress bar on the first report.
    let label = Cell::new("Checking the source");
    let opened = Cell::new(false);
    let last = Cell::new(0u64);
    let t0 = std::time::Instant::now();
    let mut on_stage = |s: Stage| {
        if std::env::var_os("P5KG_TIMING").is_some() { eprintln!("[timing] {:>8.3}s {}", t0.elapsed().as_secs_f64(), stage_label(s)); }
        label.set(stage_label(s));
        opened.set(false);
        last.set(0);
        ctl.begin(stage_label(s), 0);
    };
    let mut on_bytes = |done: u64, total: u64| {
        if !opened.get() || done < last.get() {
            ctl.restart(label.get(), total);
            opened.set(true);
            last.set(0);
        }
        ctl.add(done - last.get());
        last.set(done);
    };
    let mut control = BuildControl { bytes: Some(&mut on_bytes), cancel: Some(cancel), stage: Some(&mut on_stage), sample: None };
    let mut progress = |line: &str| ctl.log(&format!("  {line}"));
    let report = build::build_controlled(&req, &mut progress, &mut control).map_err(|e| match e {
        ps5upload_fpkg::Error::Cancelled => anyhow!("Cancelled"),
        e => anyhow!("{e}"),
    })?;
    if std::env::var_os("P5KG_TIMING").is_some() { eprintln!("[timing] {:>8.3}s end", t0.elapsed().as_secs_f64()); }
    ctl.end();
    for w in &report.warnings {
        ctl.log(&format!("Warning: {w}"));
    }
    if !report.verify.ok() {
        let failed: Vec<String> = report.verify.checks.iter().filter(|c| !c.ok).map(|c| format!("{c:?}")).collect();
        bail!("The package failed its own verification: {}", failed.join("; "));
    }
    let files = match &req.open {
        Some(open) => (open.0)(src).map(|t| t.files().len()).unwrap_or(0),
        None => 0,
    };
    ctl.log(&format!("Wrote {} ({} bytes)", report.path.display(), report.size));
    Ok(Built { path: report.path, size: report.size, files })
}

#[cfg(test)]
mod tests {
    /// The speed-ups in the vendored encoder (`vendor/ps5upload-fpkg/src/kraken.rs`, marked
    /// "P5KG") give PS5Upload's bytes exactly: the console has accepted those.
    #[test]
    fn vendored_encoder_matches_ps5upload() {
        ps5upload_fpkg::kraken::p5kg_parity::check().unwrap();
    }
}
