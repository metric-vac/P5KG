//! Package integrity checks shared by the CLI `verify` command and the GUI.

use anyhow::{Result, bail};
use std::sync::Arc;

use crate::crypto;
use crate::extract::{self, Ctl};
use crate::inner;
use crate::outer::OuterPfs;
use crate::pkg::{Package, PackageKind};

pub struct Check {
    pub name: &'static str,
    /// Some(true)=pass, Some(false)=fail, None=unavailable
    pub state: Option<bool>,
    pub detail: String,
}

impl Check {
    fn new(name: &'static str, state: Option<bool>, detail: impl Into<String>) -> Check {
        Check { name, state, detail: detail.into() }
    }
}

/// Entry 0x1 holds SHA3-256 of every CNT entry, ordered by id.
pub fn cnt_digests(p: &Package) -> Result<Option<usize>> {
    let Some(d) = p.find_entry(1) else { return Ok(None) };
    let table = p.read_entry_raw(d, None)?;
    let mut sorted: Vec<_> = p.entries.iter().collect();
    sorted.sort_by_key(|e| e.id);
    if table.len() != sorted.len() * 32 {
        bail!("DIGESTS length does not match the CNT entry count.");
    }
    for (i, e) in sorted.iter().enumerate() {
        if e.id == 1 {
            continue;
        }
        let mut lens = vec![e.data_size as u64];
        let padded = (e.data_size as u64 + 15) & !15;
        if e.is_encrypted() && padded != e.data_size as u64 {
            lens.push(padded);
        }
        let ok = lens
            .iter()
            .any(|&l| p.read_entry_raw(e, Some(l)).map(|b| crypto::sha3_256(&b)[..] == table[i * 32..i * 32 + 32]).unwrap_or(false));
        if !ok {
            bail!("Digest mismatch for CNT entry 0x{:08X}.", e.id);
        }
    }
    Ok(Some(sorted.len() - 1))
}

/// FIH game digest = SHA3-256(plaintext outer-PFS superblock), mirrored at 0x70 and 0xD0.
pub fn fih_digest(p: &Package) -> Result<Option<bool>> {
    let Some(f) = &p.fih else { return Ok(None) };
    if f.pfs_size < 65536 {
        return Ok(None);
    }
    let base = p.lih.as_ref().map(|l| l.fih_offset).unwrap_or(0);
    let mut h = [0u8; 256];
    p.read_at(base, &mut h)?;
    let dg = &h[48..80];
    let mirrors = &h[112..144] == dg && &h[208..240] == dg;
    let outer = OuterPfs::open(Arc::new(p.file.try_clone()?), f.pfs_offset, f.pfs_size, None)?;
    Ok(Some(mirrors && crypto::sha3_256(&outer.superblock)[..] == *dg))
}

pub fn run(p: &Package, passcode: Option<&str>, progress: bool, ctl: Option<&Ctl>) -> Vec<Check> {
    let mut out = Vec::new();
    let errs: Vec<String> = p.issues.iter().filter(|i| i.is_error).map(|i| format!("{}: {}", i.code, i.message)).collect();
    out.push(Check::new(
        "Envelope",
        Some(errs.is_empty()),
        if errs.is_empty() { format!("{} structure is valid", p.kind) } else { errs.join("; ") },
    ));
    out.push(match cnt_digests(p) {
        Ok(Some(n)) => Check::new("CNT entry digests", Some(true), format!("{n} entry digests match (SHA3-256)")),
        Ok(None) => Check::new("CNT entry digests", None, "DIGESTS entry is absent"),
        Err(e) => Check::new("CNT entry digests", Some(false), format!("{e:#}")),
    });
    out.push(match fih_digest(p) {
        Ok(Some(true)) => Check::new("FIH digest", Some(true), "FIH game digest = SHA3-256(outer-PFS superblock)"),
        Ok(Some(false)) => Check::new("FIH digest", Some(false), "FIH game digest or its mirrors do not match"),
        Ok(None) => Check::new("FIH digest", None, "No FIH outer-PFS region"),
        Err(e) => Check::new("FIH digest", Some(false), format!("{e:#}")),
    });
    if p.kind != PackageKind::FinalizedDebug {
        out.push(Check::new("Payload", None, "Only finalized debug packages can be decoded"));
        return out;
    }
    let d = match inner::open_decoded(p, passcode, false) {
        Ok(d) => d,
        Err(e) => {
            out.push(Check::new("Payload", Some(false), format!("{e:#}")));
            return out;
        }
    };
    out.push(Check::new("Outer superblock ICV", Some(d.icv_valid), "SHA3-256 over the outer PFS superblock"));
    out.push(Check::new("NAPS map", Some(true), format!("{} ({} blocks)", d.plan.dialect, d.blocks().len())));
    let has_root = d.entries.iter().any(|e| e.is_dir && e.path == "/uroot");
    out.push(Check::new("Inner PFS", Some(has_root), format!("{} entries", d.entries.len())));
    let in_bounds = d.entries.iter().filter(|e| !e.is_dir).all(|e| e.offset >= 0 && e.size >= 0 && e.offset + e.size <= d.mount_len);
    out.push(Check::new("File extents", Some(in_bounds), "All files lie inside the mount"));
    let t = std::time::Instant::now();
    let (ok, fails) = extract::decode_all(&d, progress, ctl);
    if ctl.map(|c| c.cancelled()).unwrap_or(false) {
        out.push(Check::new("Block decode", None, "Cancelled"));
        return out;
    }
    let mut detail = format!("{ok} blocks decoded, {} failed in {:.2}s", fails.len(), t.elapsed().as_secs_f64());
    for f in fails.iter().take(5) {
        detail.push_str("\n  ");
        detail.push_str(f);
    }
    out.push(Check::new("Block decode", Some(fails.is_empty()), detail));
    out
}
