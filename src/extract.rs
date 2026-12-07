//! Parallel extraction: every NAPS block is decrypted + decompressed exactly once, on all cores,
//! and its bytes are written straight into the destination files with positional writes.

use anyhow::{Context, Result, anyhow, bail};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::IsTerminal;
use crate::util::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::inner::{Decoded, Entry, InnerSource, decode_block_into};
use crate::naps::InnerBlock;
use crate::outer::{BLOCK, OuterPfs};
use crate::util::human;

const UNIT_BYTES: i64 = 16 * 1024 * 1024;
/// Output files a single extraction worker keeps open at once.
const MAX_OPEN_PER_WORKER: usize = 16;

/// External progress / cancellation handle (used by the GUI).
#[derive(Clone, Default)]
pub struct Ctl {
    pub done: Arc<AtomicU64>,
    pub total: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    /// Name of the step currently running (multi-stage jobs such as package building).
    pub stage: Arc<Mutex<String>>,
}

impl Ctl {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 { 0.0 } else { (self.done.load(Ordering::Relaxed) as f64 / t as f64).min(1.0) as f32 }
    }
    pub fn stage(&self) -> String {
        self.stage.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn check_cancel(ctl: Option<&Ctl>) -> Result<()> {
    if ctl.map(|c| c.cancelled()).unwrap_or(false) {
        bail!("Cancelled");
    }
    Ok(())
}

pub struct Progress {
    total: u64,
    done: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    start: Instant,
}

impl Progress {
    pub fn new(label: &str, total: u64, enabled: bool, ctl: Option<&Ctl>) -> Progress {
        let done = match ctl {
            Some(c) => {
                c.total.store(total, Ordering::Relaxed);
                c.done.store(0, Ordering::Relaxed);
                c.done.clone()
            }
            None => Arc::new(AtomicU64::new(0)),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let handle = if enabled && std::io::stderr().is_terminal() && total > 0 {
            let (d, s, l) = (done.clone(), stop.clone(), label.to_string());
            Some(std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    let v = d.load(Ordering::Relaxed);
                    let secs = start.elapsed().as_secs_f64().max(0.001);
                    eprint!(
                        "\r\x1b[K{l}: {:5.1}%  {} / {}  {}/s",
                        v as f64 * 100.0 / total as f64,
                        human(v),
                        human(total),
                        human((v as f64 / secs) as u64)
                    );
                }
                eprint!("\r\x1b[K");
            }))
        } else {
            None
        };
        Progress { total, done, stop, handle, start }
    }
    pub fn add(&self, n: u64) {
        self.done.fetch_add(n, Ordering::Relaxed);
    }
    pub fn finish(mut self) -> (u64, Duration) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        (self.total, self.start.elapsed())
    }
}

/// Group sorted block indices into work units of roughly UNIT_BYTES of uncompressed data.
fn make_units(blocks: &[InnerBlock], needed: &[usize]) -> Vec<Vec<usize>> {
    let mut units = Vec::new();
    let mut cur = Vec::new();
    let mut acc = 0i64;
    for &i in needed {
        cur.push(i);
        acc += blocks[i].uncompressed_length as i64;
        if acc >= UNIT_BYTES {
            units.push(std::mem::take(&mut cur));
            acc = 0;
        }
    }
    if !cur.is_empty() {
        units.push(cur);
    }
    units
}

fn block_range(blocks: &[InnerBlock], off: i64, size: i64) -> (usize, usize) {
    let first = blocks.partition_point(|b| b.end() <= off);
    let last = blocks.partition_point(|b| b.uncompressed_offset < off + size);
    (first, last)
}

pub struct ExtractJob {
    pub entry: Entry,
    pub dest: PathBuf,
}

/// Extract the given inner files. Returns bytes written.
pub fn extract_files(dec: &Decoded, jobs: &[ExtractJob], progress: bool, ctl: Option<&Ctl>) -> Result<u64> {
    let blocks = dec.blocks();
    let mount_len = dec.mount_len;
    for j in jobs {
        let e = &j.entry;
        if e.offset < 0 || e.size < 0 || e.offset > mount_len || e.size > mount_len - e.offset {
            bail!("Inner PFS file '{}' lies outside the reconstructed mount.", e.path);
        }
    }
    if let Some(first) = jobs.first() {
        let needed: u64 = jobs.iter().map(|j| j.entry.size as u64).sum();
        let reclaimed: u64 = jobs.iter().map(|j| crate::util::existing_len(&j.dest)).sum();
        crate::util::ensure_space(&first.dest, needed, reclaimed)?;
    }
    // Create every output file up front (sized, sparse) so block workers only need positional writes.
    jobs.par_iter().try_for_each(|j| -> Result<()> {
        if let Some(p) = j.dest.parent() {
            fs::create_dir_all(p).with_context(|| format!("creating {}", p.display()))?;
        }
        let f = File::create(&j.dest).with_context(|| format!("creating {}", j.dest.display()))?;
        f.set_len(j.entry.size as u64)?;
        Ok(())
    })?;

    // Map blocks -> files that need them.
    let mut need: Vec<Vec<u32>> = vec![Vec::new(); blocks.len()];
    let mut total = 0u64;
    for (fi, j) in jobs.iter().enumerate() {
        if j.entry.size == 0 {
            continue;
        }
        total += j.entry.size as u64;
        let (a, b) = block_range(blocks, j.entry.offset, j.entry.size);
        for v in need.iter_mut().take(b).skip(a) {
            v.push(fi as u32);
        }
    }
    let needed: Vec<usize> = (0..blocks.len()).filter(|&i| !need[i].is_empty()).collect();
    let units = make_units(blocks, &needed);
    let prog = Progress::new("extract", total, progress, ctl);
    let src: &dyn InnerSource = dec.outer.as_ref();
    let inner_len = dec.inner_len;
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    units.par_iter().for_each(|unit| {
        if first_err.lock().unwrap().is_some() {
            return;
        }
        let r = (|| -> Result<()> {
            let mut handles: HashMap<u32, File> = HashMap::new();
            let mut buf = Vec::new();
            let mut scratch = Vec::new();
            for &bi in unit {
                check_cancel(ctl)?;
                let b = &blocks[bi];
                let bstart = b.uncompressed_offset;
                let bend = b.end();
                let zero = b.is_zero_hole;
                if !zero {
                    buf.resize(b.uncompressed_length as usize, 0);
                    decode_block_into(blocks, bi, src, inner_len, &mut buf, &mut scratch)?;
                }
                for &fi in &need[bi] {
                    let e = &jobs[fi as usize].entry;
                    let s = bstart.max(e.offset);
                    let t = bend.min(e.offset + e.size);
                    if s >= t {
                        continue;
                    }
                    if !zero {
                        // Keep few handles open: games with thousands of small files would
                        // otherwise exceed the open-file limit (often 1024 for desktop apps).
                        if handles.len() >= MAX_OPEN_PER_WORKER && !handles.contains_key(&fi) {
                            handles.clear();
                        }
                        let f = match handles.entry(fi) {
                            std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                            std::collections::hash_map::Entry::Vacant(v) => {
                                let p = &jobs[fi as usize].dest;
                                v.insert(OpenOptions::new().write(true).open(p).with_context(|| format!("opening {}", p.display()))?)
                            }
                        };
                        f.write_all_at(&buf[(s - bstart) as usize..(t - bstart) as usize], (s - e.offset) as u64)?;
                        if t == e.offset + e.size {
                            handles.remove(&fi);
                        }
                    }
                    prog.add((t - s) as u64);
                }
            }
            Ok(())
        })();
        if let Err(e) = r {
            first_err.lock().unwrap().get_or_insert(e);
        }
    });
    prog.finish();
    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }
    Ok(total)
}

/// Write the whole reconstructed (uncompressed) inner mount image.
pub fn write_mount(dec: &Decoded, out: &Path, progress: bool, ctl: Option<&Ctl>) -> Result<u64> {
    let blocks = dec.blocks();
    let len = dec.mount_len;
    crate::util::ensure_space(out, len as u64, crate::util::existing_len(out))?;
    if let Some(p) = out.parent() {
        fs::create_dir_all(p)?;
    }
    let f = File::create(out)?;
    f.set_len(len as u64)?;
    let needed: Vec<usize> = (0..blocks.len()).filter(|&i| !blocks[i].is_zero_hole && blocks[i].uncompressed_offset < len).collect();
    let units = make_units(blocks, &needed);
    let prog = Progress::new("mount", len as u64, progress, ctl);
    let src: &dyn InnerSource = dec.outer.as_ref();
    units.par_iter().try_for_each(|unit| -> Result<()> {
        let mut buf = Vec::new();
        let mut scratch = Vec::new();
        for &bi in unit {
            check_cancel(ctl)?;
            let b = &blocks[bi];
            buf.resize(b.uncompressed_length as usize, 0);
            decode_block_into(blocks, bi, src, dec.inner_len, &mut buf, &mut scratch)?;
            let n = (b.uncompressed_length as i64).min(len - b.uncompressed_offset) as usize;
            f.write_all_at(&buf[..n], b.uncompressed_offset as u64)?;
            prog.add(n as u64);
        }
        Ok(())
    })?;
    prog.finish();
    Ok(len as u64)
}

/// Decode every block without writing anything (integrity check). Returns (ok, failures).
pub fn decode_all(dec: &Decoded, progress: bool, ctl: Option<&Ctl>) -> (usize, Vec<String>) {
    let blocks = dec.blocks();
    let needed: Vec<usize> = (0..blocks.len()).filter(|&i| !blocks[i].is_zero_hole && !blocks[i].is_alias).collect();
    let units = make_units(blocks, &needed);
    let total: u64 = needed.iter().map(|&i| blocks[i].uncompressed_length as u64).sum();
    let prog = Progress::new("decode", total, progress, ctl);
    let src: &dyn InnerSource = dec.outer.as_ref();
    let fails: Mutex<Vec<String>> = Mutex::new(Vec::new());
    units.par_iter().for_each(|unit| {
        let mut buf = Vec::new();
        let mut scratch = Vec::new();
        for &bi in unit {
            if check_cancel(ctl).is_err() {
                return;
            }
            let b = &blocks[bi];
            buf.resize(b.uncompressed_length as usize, 0);
            if let Err(e) = decode_block_into(blocks, bi, src, dec.inner_len, &mut buf, &mut scratch) {
                fails.lock().unwrap().push(e.to_string());
            }
            prog.add(b.uncompressed_length as u64);
        }
    });
    prog.finish();
    let f = fails.into_inner().unwrap();
    (needed.len() - f.len(), f)
}

/// Decrypt pfs_image.dat (the inner image) in parallel. Returns (bytes, keystone_found).
pub fn decrypt_inner(outer: &OuterPfs, out: Option<&Path>, progress: bool, ctl: Option<&Ctl>) -> Result<(u64, bool)> {
    let len = outer.inner_image_len();
    let nblocks = len / BLOCK;
    let file = match out {
        Some(p) => {
            crate::util::ensure_space(p, len, crate::util::existing_len(p))?;
            if let Some(d) = p.parent() {
                fs::create_dir_all(d)?;
            }
            let f = File::create(p)?;
            f.set_len(len)?;
            Some(f)
        }
        None => None,
    };
    const PER: u64 = 64;
    let chunks: Vec<u64> = (0..nblocks.div_ceil(PER)).collect();
    let prog = Progress::new("decrypt", len, progress, ctl);
    let needle = b"keystone";
    // (found_inside, head, tail) per chunk, to also catch matches across chunk boundaries.
    let results: Vec<(bool, Vec<u8>, Vec<u8>)> = chunks
        .par_iter()
        .map(|&c| -> Result<(bool, Vec<u8>, Vec<u8>)> {
            check_cancel(ctl)?;
            let a = c * PER;
            let b = ((c + 1) * PER).min(nblocks);
            let mut buf = vec![0u8; ((b - a) * BLOCK) as usize];
            for i in a..b {
                let o = ((i - a) * BLOCK) as usize;
                outer.read_block_into(i, false, &mut buf[o..o + BLOCK as usize])?;
            }
            if let Some(f) = &file {
                f.write_all_at(&buf, a * BLOCK)?;
            }
            prog.add(buf.len() as u64);
            let found = buf.windows(needle.len()).any(|w| w == needle);
            let k = needle.len() - 1;
            Ok((found, buf[..k.min(buf.len())].to_vec(), buf[buf.len().saturating_sub(k)..].to_vec()))
        })
        .collect::<Result<_>>()?;
    prog.finish();
    let mut found = results.iter().any(|r| r.0);
    for w in results.windows(2) {
        let mut j = w[0].2.clone();
        j.extend_from_slice(&w[1].1);
        if j.windows(needle.len()).any(|x| x == needle) {
            found = true;
        }
    }
    Ok((len, found))
}

/// Resolve a user path selection to the list of inner entries plus the prefix to strip.
pub fn select<'a>(entries: &'a [Entry], selection: Option<&str>) -> Result<(Vec<&'a Entry>, String, Option<&'a Entry>)> {
    let norm = normalize_selection(selection)?;
    let exact = entries.iter().find(|e| e.path == norm);
    let has_uroot = entries.iter().any(|e| e.path == "/uroot");
    let list: Vec<&Entry> = match (selection, exact) {
        (None, _) => entries.iter().filter(|e| !e.is_dir && (!has_uroot || e.path.starts_with("/uroot/"))).collect(),
        (Some(_), Some(e)) if !e.is_dir => vec![e],
        _ => entries.iter().filter(|e| !e.is_dir && (e.path == norm || e.path.starts_with(&format!("{norm}/")))).collect(),
    };
    if let Some(s) = selection {
        if list.is_empty() {
            return Err(anyhow!("Inner path '{s}' does not exist."));
        }
    }
    let strip = if selection.is_none() { "/uroot/".to_string() } else { format!("{}/", norm.trim_end_matches('/')) };
    Ok((list, strip, exact.filter(|e| !e.is_dir)))
}

pub fn normalize_selection(sel: Option<&str>) -> Result<String> {
    let Some(s) = sel.filter(|s| !s.trim().is_empty()) else { return Ok("/uroot".into()) };
    let mut t = s.replace('\\', "/").trim().to_string();
    if !t.starts_with('/') {
        t.insert(0, '/');
    }
    if !t.starts_with("/uroot") {
        t = format!("/uroot{t}");
    }
    if t.split('/').any(|p| p == "." || p == "..") {
        bail!("Inner path must not contain '.' or '..'.");
    }
    Ok(t.trim_end_matches('/').to_string())
}

/// Map an inner path to a destination under `out`, refusing anything that escapes it.
pub fn dest_path(out: &Path, inner: &str, strip: &str) -> Result<Option<PathBuf>> {
    let rel = inner.strip_prefix(strip).unwrap_or_else(|| inner.trim_start_matches('/'));
    if rel.is_empty() {
        return Ok(None);
    }
    let mut p = out.to_path_buf();
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            bail!("Inner extraction path escapes the output directory.");
        }
        p.push(comp);
    }
    Ok(Some(p))
}
