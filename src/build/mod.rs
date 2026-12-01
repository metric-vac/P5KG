//! Game conversion: debug package (FPKG) builder and source-tree gathering.
//!
//! The package flow ports ProsperoPkgTool.Containers.ProsperoDebugPackageBuilder (file-backed
//! path) together with the PS5PKGTool.Core wrapper that feeds it from a dump folder.

pub mod cnt;
pub mod convert;
pub mod image;
pub mod inner;
pub mod kenc;
pub mod media;
pub mod napsw;
pub mod outerw;
pub mod si;
pub mod source;
pub mod tree;

use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use crate::util::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use crate::crypto::{AesXts, compute_ekpfs, derive_outer_pfs_xts_keys, sha3_256};
use crate::extract::{Ctl, Progress};
use source::SrcFile;

/// Package compression preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// No compression: the package holds the game's own bytes (largest, fastest).
    Stored,
    /// Kraken with a shallow match search.
    Fast,
    /// Kraken with the original builder's settings (recommended).
    Balanced,
    /// Kraken with a deep search and lazy matching (slowest, smallest).
    Smallest,
}

impl Compression {
    pub fn effort(self) -> kenc::Effort {
        match self {
            Compression::Fast => kenc::Effort::FAST,
            Compression::Smallest => kenc::Effort::SMALLEST,
            _ => kenc::Effort::BALANCED,
        }
    }
    /// Kraken level recorded in the PFSv3 header (Oodle naming).
    pub fn level(self) -> u8 {
        match self {
            Compression::Stored | Compression::Balanced => 7,
            Compression::Fast => 3,
            Compression::Smallest => 9,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Compression::Stored => "stored (no compression)",
            Compression::Fast => "fast",
            Compression::Balanced => "balanced",
            Compression::Smallest => "smallest",
        }
    }
    pub fn parse(s: &str) -> Option<Compression> {
        Some(match s.to_ascii_lowercase().as_str() {
            "stored" | "none" | "store" => Compression::Stored,
            "fast" => Compression::Fast,
            "balanced" | "default" => Compression::Balanced,
            "smallest" | "best" | "max" => Compression::Smallest,
            _ => return None,
        })
    }
}

pub struct PkgOptions {
    pub compression: Compression,
    pub passcode: String,
    /// Overrides the content ID from param.json.
    pub content_id: Option<String>,
    /// 16-byte outer-PFS seed; Some(..) makes the build byte-reproducible.
    pub seed: Option<[u8; 16]>,
    pub fake_sign: bool,
}

impl Default for PkgOptions {
    fn default() -> Self {
        PkgOptions { compression: Compression::Balanced, passcode: crate::crypto::DEFAULT_PASSCODE.to_string(), content_id: None, seed: None, fake_sign: true }
    }
}

/// Progress, cancellation and log sink shared by the converters.
pub struct BuildCtl {
    ctl: Option<Ctl>,
    cli_progress: bool,
    log: Box<dyn Fn(&str) + Send + Sync>,
    cur: Mutex<Option<Progress>>,
}

impl BuildCtl {
    pub fn new(ctl: Option<Ctl>, cli_progress: bool, log: Box<dyn Fn(&str) + Send + Sync>) -> BuildCtl {
        BuildCtl { ctl, cli_progress, log, cur: Mutex::new(None) }
    }
    pub fn begin(&self, stage: &str, total: u64) {
        self.end();
        if let Some(c) = &self.ctl {
            if let Ok(mut s) = c.stage.lock() {
                *s = stage.to_string();
            }
        }
        self.log(&format!("{stage}..."));
        *self.cur.lock().unwrap() = Some(Progress::new(stage, total, self.cli_progress, self.ctl.as_ref()));
    }
    pub fn add(&self, n: u64) {
        if let Some(p) = self.cur.lock().unwrap().as_ref() {
            p.add(n);
        }
    }
    pub fn end(&self) {
        if let Some(p) = self.cur.lock().unwrap().take() {
            p.finish();
        }
    }
    pub fn log(&self, s: &str) {
        (self.log)(s);
    }
    pub fn is_cancelled(&self) -> bool {
        self.ctl.as_ref().map(|c| c.cancel.load(Ordering::Relaxed)).unwrap_or(false)
    }
}

pub fn cancelled(c: &BuildCtl) -> bool {
    c.is_cancelled()
}

pub struct PkgReport {
    pub path: PathBuf,
    pub size: u64,
    pub content_id: String,
    pub files: usize,
    pub raw_bytes: u64,
    pub encoded_bytes: u64,
}

/// Removes a directory or file when dropped (temp workspace / partial output).
struct Cleanup(Option<PathBuf>, bool);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = if self.1 { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
        }
    }
}

fn content_version_hi(v: Option<&str>) -> u32 {
    let Some(v) = v else { return 0 };
    let t = v.split('.').next().unwrap_or("").trim();
    if t.is_empty() || t.len() > 2 {
        return 0;
    }
    match t.parse::<u8>() {
        Ok(b) => (((b / 10) << 4 | (b % 10)) as u32) << 24,
        Err(_) => 0,
    }
}

fn random_seed() -> [u8; 16] {
    let mut s = [0u8; 16];
    getrandom::getrandom(&mut s).expect("system RNG");
    s
}

/// Builds a PS5 debug package (FPKG) from a game tree.
pub fn build_fpkg(files: &[SrcFile], out: &Path, opts: &PkgOptions, ctl: &BuildCtl) -> Result<PkgReport> {
    if opts.passcode.len() != 32 {
        bail!("Passcode must be exactly 32 characters.");
    }
    // ---- partition the source (PS5PKGTool.Core ProsperoDebugPackageBuilder.CreateFromDirectory)
    let mut sorted: Vec<&SrcFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut sce: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut inner_files: Vec<SrcFile> = Vec::new();
    for f in sorted {
        let rel = f.path.trim_start_matches('/');
        let publishing = media::is_publishing_artifact(rel);
        let under = rel.len() > 8 && rel[..8].eq_ignore_ascii_case("sce_sys/");
        let sce_rel = if under { &rel[8..] } else { "" };
        if under {
            let mut d = f.read_all().with_context(|| format!("reading {rel}"))?;
            if media::is_repairable_ucp(sce_rel) {
                d = media::repair_ucp(d);
            }
            sce.insert(sce_rel.to_string(), d);
        }
        if publishing || (under && media::is_outer_cnt_file(sce_rel)) {
            continue;
        }
        if under && media::is_repairable_ucp(sce_rel) {
            inner_files.push(SrcFile::mem(rel, sce[sce_rel].clone()));
        } else {
            inner_files.push(f.clone());
        }
    }
    let param_json = sce.get("param.json").filter(|d| !d.is_empty()).cloned().ok_or_else(|| {
        anyhow!("The source does not contain sce_sys/param.json, which is required to build a package.")
    })?;
    if inner_files.is_empty() {
        bail!("The source does not contain any package files.");
    }
    let param = media::read_param(&param_json)?;
    let content_id = opts.content_id.clone().map(|c| c.trim().to_ascii_uppercase()).unwrap_or(param.content_id.clone());
    if content_id.len() != 36 {
        bail!("Content id must be exactly 36 characters.");
    }
    ctl.log(&format!("Content ID {content_id}, compression {}", opts.compression.label()));

    // ---- fake-sign raw ELF modules
    if opts.fake_sign {
        let mut elf_idx = Vec::new();
        for (i, f) in inner_files.iter().enumerate() {
            if media::is_fake_sign_target(&f.path) && f.len >= 64 {
                let mut m = [0u8; 4];
                f.open()?.read_at(0, &mut m)?;
                if m == [0x7F, b'E', b'L', b'F'] {
                    elf_idx.push(i);
                }
            }
        }
        if !elf_idx.is_empty() {
            let eboot_rec = inner_files.iter().find(|f| f.path == "eboot.bin").and_then(|f| f.read_all().ok()).and_then(|d| media::sceversion_record(&d));
            for i in elf_idx {
                let f = &inner_files[i];
                let data = f.read_all()?;
                let is_eboot = f.path == "eboot.bin";
                let stem = Path::new(&f.path).file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
                let (name, rec) = if !is_eboot && eboot_rec.is_some() && media::sceversion_record(&data).is_none() { (Some(stem.as_str()), eboot_rec) } else { (None, None) };
                match media::make_fself(&data, name, rec) {
                    Ok(s) => {
                        ctl.log(&format!("  Fake-signed module: /{} ({} -> {} bytes)", f.path, data.len(), s.len()));
                        inner_files[i] = SrcFile::mem(&f.path.clone(), s);
                    }
                    Err(e) => ctl.log(&format!("  warning: could not fake-sign /{}: {e}; packing it unchanged.", f.path)),
                }
            }
        }
    }
    // ---- injected files
    let has = |v: &[SrcFile], p: &str| v.iter().any(|f| f.path == p);
    if !has(&inner_files, "sce_sys/pfs-version.dat") {
        inner_files.push(SrcFile::mem("sce_sys/pfs-version.dat", param.content_version.clone().unwrap_or_else(|| "01.000.000".into()).into_bytes()));
    }
    if !has(&inner_files, "sce_sys/keystone") {
        inner_files.push(SrcFile::mem("sce_sys/keystone", cnt::keystone(&opts.passcode)));
    }
    if !has(&inner_files, "sce_sys/about/right.sprx") {
        inner_files.push(SrcFile::mem("sce_sys/about/right.sprx", media::RIGHT_SPRX.to_vec()));
    }
    let empty_files = inner_files.iter().filter(|f| f.len == 0).count() as i32;

    // ---- workspace + output
    let out = std::path::absolute(out)?;
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d)?;
    }
    let ws = out.with_file_name(format!(".{}.work-{}", out.file_name().and_then(|s| s.to_str()).unwrap_or("pkg"), std::process::id()));
    std::fs::create_dir_all(&ws)?;
    let _ws_guard = Cleanup(Some(ws.clone()), true);
    let part = out.with_file_name(format!("{}.part", out.file_name().and_then(|s| s.to_str()).unwrap_or("pkg")));
    let mut part_guard = Cleanup(Some(part.clone()), false);
    let (ts_sec, ts_nsec) = (1781638585i64, 350000000u32);

    // ---- stage 1: inner image
    let img_path = ws.join("pfs_image.dat");
    let stored = opts.compression == Compression::Stored;
    let inner = inner::build(&inner_files, &img_path, &inner::InnerParams { stored, effort: opts.compression.effort(), level: opts.compression.level(), ts_sec, ts_nsec, ctl })?;
    ctl.end();
    ctl.log(&format!(
        "  inner image {} bytes, payload {} -> {} bytes (Kraken {} blocks, stored {})",
        inner.image_len, inner.raw_bytes, inner.encoded_bytes, inner.kraken_blocks, inner.stored_blocks
    ));

    // ---- stage 2: NAPS
    let naps = napsw::generate(&inner, !stored)?;

    // ---- stage 3: outer PFS
    let ekpfs = compute_ekpfs(&content_id, &opts.passcode)?;
    let seed = opts.seed.unwrap_or_else(random_seed);
    let (tweak, data) = derive_outer_pfs_xts_keys(&ekpfs, &seed);
    let xts = AesXts::new(&data, &tweak);
    let pkg = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&part).with_context(|| format!("creating {}", part.display()))?;
    let ndblock_bytes = inner.ndblock * 65536;
    let outer_files = vec![
        outerw::OuterFile { name: "pfs_image.dat", src: SrcFile { path: "pfs_image.dat".into(), len: inner.image_len as u64, src: source::Source::Disk(img_path.clone()) }, size_compressed: Some(ndblock_bytes), signed: false },
        outerw::OuterFile { name: "naps_pkg_layout.dat", src: SrcFile::mem("naps_pkg_layout.dat", naps.bytes.clone()), size_compressed: None, signed: true },
    ];
    let outer = outerw::build_to_file(&pkg, 65536, &outer_files, &seed, &xts, ts_sec, ts_nsec, ctl)?;
    ctl.end();
    if cancelled(ctl) {
        bail!("Cancelled");
    }

    // ---- stage 4: CNT
    ctl.begin("Writing the CNT metadata", 0);
    let mut entries = cnt::standard_entries(&content_id, &opts.passcode, &ekpfs)?;
    entries.push(cnt::Entry::new(cnt::id::PARAM_JSON, Some("param.json"), param_json.clone(), cnt::flags1_for(cnt::id::PARAM_JSON), 0));
    let mut rev = outer.image_digests.clone();
    for c in rev.chunks_mut(32) {
        c.reverse();
    }
    entries.push(cnt::Entry::new(cnt::id::IMAGEDIGS, None, rev, cnt::flags1_for(cnt::id::IMAGEDIGS), 0));
    let fih_cnt_offset = 65536 + outer.image_len as u64;
    let playgo = si::playgo_single_chunk(&content_id, inner.image_len, fih_cnt_offset);
    entries.push(cnt::Entry::new(cnt::id::PLAYGO_CHUNK_DAT, Some("playgo-chunk.dat"), playgo.clone(), cnt::flags1_for(cnt::id::PLAYGO_CHUNK_DAT), 0));
    for m in media::collect(&sce, param.drm_type.as_deref(), &|s| ctl.log(s)) {
        if !entries.iter().any(|e| e.id == m.id) {
            entries.push(cnt::Entry { id: m.id, name: m.name, data: m.data, flags1: m.flags1, flags2: m.flags2, data_offset: 0 });
        }
    }
    let (ht, ficm) = si::playgo_hash_and_ficm(&inner);
    entries.push(cnt::Entry::new(cnt::id::PLAYGO_HASH_TABLE, Some("playgo-hash-table.dat"), ht, cnt::flags1_for(cnt::id::PLAYGO_HASH_TABLE), 0));
    entries.push(cnt::Entry::new(cnt::id::PLAYGO_FICM, Some("playgo-ficm.dat"), ficm, cnt::flags1_for(cnt::id::PLAYGO_FICM), 0));

    let nested_digest = sha3_256(&naps.bytes);
    let meta_blocks = naps.file_offsets_minus1 as i32;
    let fih = cnt::fih_header(&cnt::FihArgs {
        pfs_size: outer.image_len as u64,
        superblock: &outer.superblock,
        superblock_offset: outer.superblock_index as i64 * 65536,
        nested_digest: &nested_digest,
        nested_size: naps.bytes.len() as i64,
        nested_meta_base_blocks: inner.meta_base_logical / 65536,
        content_version_hi: content_version_hi(param.content_version.as_deref()),
        inner_content_inodes: inner.inner_content_inodes as i32,
        app_file_count: inner.app_file_count as i32,
        meta_block_count: meta_blocks,
        meta_block_mirror: meta_blocks + empty_files,
        empty_file_count: empty_files,
    });
    let pfs_signed = sha3_256(&fih);
    let pfs_digest = sha3_256(&outer.superblock);
    let cnt_bytes = cnt::build_metadata(&mut entries, &cnt::CntParams { content_id: &content_id, passcode: &opts.passcode }, outer.image_len, &seed, &pfs_digest, &pfs_signed)?;

    // ---- stage 5: finalize (FIH + CNT + SI)
    pkg.write_all_at(&fih, 0)?;
    pkg.write_all_at(&cnt_bytes, fih_cnt_offset)?;
    let mount_len = fih_cnt_offset + cnt_bytes.len() as u64;
    pkg.set_len(mount_len)?;
    let (pkg_digest, crcs) = si::hash_and_chunk_crc(&pkg, mount_len, ctl)?;
    ctl.end();
    let inner_image_size = u64::from_le_bytes(fih[160..168].try_into().unwrap());
    let m300 = si::meta300(inner_image_size.max(65536));
    let mut content: Vec<(u32, String, i64)> = inner.nodes.iter().filter(|n| !n.is_dir && n.parent >= 0).map(|n| (n.afid, n.full_path.trim_start_matches('/').to_string(), n.size)).collect();
    content.sort_by_key(|c| c.0);
    let content: Vec<(String, i64)> = content.into_iter().map(|c| (c.1, c.2)).collect();
    let m18 = if inner_image_size >= 65536 {
        let img = File::open(&img_path)?;
        Some(si::meta18(&inner, &img, inner_image_size, &content, outer.image_len, &pkg_digest, &outer.superblock)?)
    } else {
        None
    };
    let zip = si::write_zip(&si::si_members(&content_id, m18, m300, &playgo, crcs));
    pkg.write_all_at(&zip, mount_len)?;
    pkg.sync_all()?;
    drop(pkg);
    std::fs::rename(&part, &out)?;
    part_guard.0 = None;
    let size = std::fs::metadata(&out)?.len();
    ctl.log(&format!("Wrote {} ({} bytes)", out.display(), size));
    Ok(PkgReport { path: out, size, content_id, files: inner_files.len(), raw_bytes: inner.raw_bytes, encoded_bytes: inner.encoded_bytes })
}

