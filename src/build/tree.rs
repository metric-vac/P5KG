//! Gathering a game tree (list of files) from a dump folder or a debug package.

use anyhow::{Context, Result, bail};
use std::path::Path;
use std::sync::Arc;

use super::source::{Source, SrcFile};
use crate::inner::open_decoded;
use crate::pkg::Package;

/// Every regular file under `root`, with '/'-separated relative paths, sorted.
pub fn from_dir(root: &Path) -> Result<Vec<SrcFile>> {
    if !root.is_dir() {
        bail!("{} is not a folder.", root.display());
    }
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
            let e = e?;
            let p = e.path();
            let md = std::fs::metadata(&p)?;
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                if !rel.is_ascii() {
                    bail!("File name is not ASCII (PS5 filesystems require ASCII names): {rel}");
                }
                out.push(SrcFile { path: rel, len: md.len(), src: Source::Disk(p) });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// sce_sys entries of the CNT that a dump of the installed game contains.
fn wanted_cnt_entry(id: u32) -> bool {
    match id {
        1026 | 1027 => true,                          // nptitle.dat / npbind.dat
        1024 | 1025 | 1028..=1034 => false,           // license / selfinfo / deltas / imagedigs
        4098 | 4099 | 8208 | 8209 => false,            // PlayGo tables are regenerated
        x => x >= 1024,
    }
}

/// Files of a debug package: the inner PFS plus sce_sys entries from the CNT (param.json, icons,
/// trophies ...), so the result looks like a dump of the installed game.
pub fn from_pkg(path: &Path, passcode: Option<&str>) -> Result<Vec<SrcFile>> {
    let pkg = Package::open(path)?;
    let dec = Arc::new(open_decoded(&pkg, passcode, false)?);
    let mut out: Vec<SrcFile> = Vec::new();
    let has_uroot = dec.entries.iter().any(|e| e.is_dir && e.path == "/uroot");
    for e in &dec.entries {
        if e.is_dir {
            continue;
        }
        // The walk starts at the PFS super-root; the game itself lives under /uroot.
        let rel = match (has_uroot, e.path.strip_prefix("/uroot/")) {
            (true, Some(r)) => r.to_string(),
            (true, None) => continue,
            (false, _) => e.path.trim_start_matches('/').to_string(),
        };
        out.push(SrcFile { path: rel, len: e.size as u64, src: Source::Pkg(dec.clone(), e.offset) });
    }
    for (rel, d) in cnt_sce_sys(&pkg, passcode) {
        if !out.iter().any(|f| f.path == rel) {
            out.push(SrcFile::mem(&rel, d));
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// The CNT entries a dump of the installed game keeps in sce_sys (param.json, icons, trophies
/// ...), as `sce_sys/...` paths with their bytes. Entries that fail to read are left out.
pub fn cnt_sce_sys(pkg: &Package, passcode: Option<&str>) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for e in &pkg.entries {
        if !wanted_cnt_entry(e.id) {
            continue;
        }
        let name = e.output_name();
        // PlayGo tables are regenerated; the old chunk table and scenario are kept only so the
        // builder can read the game's languages from them (they are not packaged again).
        let lname = name.rsplit('/').next().unwrap_or(&name).to_ascii_lowercase();
        if name.starts_with("entry_0x") || (lname.contains("playgo") && !matches!(lname.as_str(), "playgo-chunk.dat" | "playgo-scenario.json")) {
            continue;
        }
        let rel = if name.starts_with("sce_sys/") { name } else { format!("sce_sys/{name}") };
        if out.iter().any(|(p, _)| *p == rel) {
            continue;
        }
        if let Ok(d) = pkg.read_entry(e, passcode) {
            out.push((rel, d));
        }
    }
    out
}

/// Writes the package's CNT sce_sys entries into an extracted game folder `out`, so it holds
/// sce_sys/param.json and the rest like a dump. Files the inner image already gave are kept.
/// Returns the number of files written.
pub fn write_cnt_sce_sys(pkg: &Package, passcode: Option<&str>, out: &Path) -> Result<usize> {
    let mut n = 0;
    for (rel, d) in cnt_sce_sys(pkg, passcode) {
        let Some(dest) = crate::extract::dest_path(out, &rel, "")? else { continue };
        if dest.exists() {
            continue;
        }
        if let Some(par) = dest.parent() {
            std::fs::create_dir_all(par).with_context(|| format!("creating {}", par.display()))?;
        }
        std::fs::write(&dest, d).with_context(|| format!("writing {}", dest.display()))?;
        n += 1;
    }
    Ok(n)
}
