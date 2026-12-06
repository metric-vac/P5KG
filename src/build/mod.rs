//! Game conversion: debug package (FPKG) builder and source-tree gathering.
//!
//! The package flow ports ProsperoPkgTool.Containers.ProsperoDebugPackageBuilder (file-backed
//! path) together with the PS5PKGTool.Core wrapper that feeds it from a dump folder.

pub mod cnt;
pub mod convert;
pub mod image;
pub mod inner;
pub mod kenc;
pub mod launch;
pub mod upkg;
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
    /// Kraken with a lazy parse: the default, about 4x quicker than Balanced for packages about
    /// 4% larger.
    Fast,
    /// Kraken with an optimal parse (the original builder's settings).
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
            "fast" | "default" => Compression::Fast,
            "balanced" => Compression::Balanced,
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
    /// 16-byte outer-PFS seed for an encrypted outer image; Some(..) makes it byte-reproducible.
    pub seed: Option<[u8; 16]>,
    pub fake_sign: bool,
    /// AES-XTS encrypt the outer image with `seed`, as Sony's own debug packages are. Off by
    /// default: the console authenticates an encrypted outer image against Sony's keys and refuses
    /// a home-built one at mount time (CE-100096-6). A plaintext image, marked with
    /// [`PLAINTEXT_MARKER`] in the seed slots, is served by the jailbroken console's PPR read
    /// path without authentication. This is what PS5Upload builds, and its packages run.
    pub encrypt_outer: bool,
    /// Build with our own (ProsperoPkgTool-style) writer instead of PS5Upload's pipeline. Its
    /// packages do not mount on the console; kept for comparison.
    pub legacy_writer: bool,
}

/// What a plaintext package carries in the outer superblock's and container's seed slots.
pub const PLAINTEXT_MARKER: [u8; 16] = *b"PPRPLAIN-NOAUTH!";

impl Default for PkgOptions {
    fn default() -> Self {
        PkgOptions { compression: Compression::Fast, passcode: crate::crypto::DEFAULT_PASSCODE.to_string(), content_id: None, seed: None, fake_sign: true, encrypt_outer: false, legacy_writer: false }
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
        self.log(&format!("{stage}..."));
        self.restart(stage, total);
    }
    /// Reopens the current stage's progress with a new total, without logging it again.
    pub fn restart(&self, stage: &str, total: u64) {
        self.end();
        if let Some(c) = &self.ctl {
            if let Ok(mut s) = c.stage.lock() {
                *s = stage.to_string();
            }
        }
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
    /// The shared cancel flag, when a GUI job drives this build.
    pub fn cancel_flag(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.ctl.as_ref().map(|c| c.cancel.clone())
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
    // The game's old PlayGo files: not packaged again, only read for its languages.
    let (mut old_scenario, mut old_chunk) = (None, None);
    let mut left_out = 0usize;
    for f in sorted {
        let rel = f.path.trim_start_matches('/');
        let under = rel.len() > 8 && rel[..8].eq_ignore_ascii_case("sce_sys/");
        let sce_rel = if under { &rel[8..] } else { "" };
        if let Some(why) = launch::excluded(rel) {
            match sce_rel.to_ascii_lowercase().as_str() {
                "playgo-scenario.json" => old_scenario = f.read_all().ok(),
                "playgo-chunk.dat" => old_chunk = f.read_all().ok(),
                _ => {}
            }
            ctl.log(&format!("  Leaving out /{rel} ({why})"));
            left_out += 1;
            continue;
        }
        let publishing = media::is_publishing_artifact(rel);
        if under {
            let mut d = f.read_all().with_context(|| format!("reading {rel}"))?;
            if media::is_repairable_ucp(sce_rel) {
                d = media::repair_ucp(d);
            }
            sce.insert(sce_rel.to_string(), d);
        }
        // Artwork and sound live only in the CNT; param.json (rewritten below), trophy/UDS data
        // and the NP files stay in the game image too, where the game and tools read them.
        if publishing || (under && launch::container_only(sce_rel)) || sce_rel == "param.json" {
            continue;
        }
        if under && media::is_repairable_ucp(sce_rel) {
            inner_files.push(SrcFile::mem(rel, sce[sce_rel].clone()));
        } else {
            inner_files.push(f.clone());
        }
    }
    if left_out > 0 {
        ctl.log(&format!("  Left out {left_out} stale or generated file(s)"));
    }
    let src_param = sce.get("param.json").filter(|d| !d.is_empty()).cloned().ok_or_else(|| {
        anyhow!("The source does not contain sce_sys/param.json, which is required to build a package.")
    })?;
    if inner_files.is_empty() {
        bail!("The source does not contain any package files.");
    }
    let param = media::read_param(&src_param)?;
    let content_id = opts.content_id.clone().map(|c| c.trim().to_ascii_uppercase()).unwrap_or(param.content_id.clone());
    if content_id.len() != 36 {
        bail!("Content id must be exactly 36 characters.");
    }
    ctl.log(&format!("Content ID {content_id}, compression {}", opts.compression.label()));
    // param.json as the console needs it to start the game (see `launch`).
    let unpacked: u64 = inner_files.iter().map(|f| f.len).sum();
    let fix = launch::launch_param(&src_param, &content_id, unpacked, inner_files.len() as u64 + 1);
    for c in &fix.changes {
        ctl.log(&format!("  param.json: {c}"));
    }
    let param_json = fix.json;
    sce.insert("param.json".into(), param_json.clone());
    inner_files.push(SrcFile::mem("sce_sys/param.json", param_json.clone()));
    inner_files.sort_by(|a, b| a.path.cmp(&b.path));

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
    // ---- already fake-signed modules: their NPDRM block names this package's content id
    // (make_fself's --content-id repair), as in packages that launch.
    if opts.fake_sign {
        if let Some(id) = launch::content_id_prefix(&content_id) {
            for f in inner_files.iter_mut() {
                if f.len < 0x20 || !launch::is_executable_name(&f.path) {
                    continue;
                }
                let Ok(h) = f.open() else { continue };
                let mut head = [0u8; 0x10];
                if h.read_at(0, &mut head).is_err() {
                    continue;
                }
                let Some(n) = launch::fself_header_size(&head, f.len) else { continue };
                let mut hdr = vec![0u8; n];
                if h.read_at(0, &mut hdr).is_err() {
                    continue;
                }
                let Some(at) = launch::fself_content_id_at(&hdr, f.len) else { continue };
                if hdr[at..at + launch::CONTENT_ID_PREFIX] == id {
                    continue;
                }
                let mut d = f.read_all()?;
                d[at..at + launch::CONTENT_ID_PREFIX].copy_from_slice(&id);
                ctl.log(&format!("  Set the NPDRM content id of /{}", f.path));
                *f = SrcFile::mem(&f.path.clone(), d);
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
    let (ts_sec, ts_nsec) = (1781638585i64, 350000000u32);
    // Plaintext packages (PS5Upload's, and the SDK kit's plaintext output) leave every PFS
    // timestamp zero, in both images; encrypted ones carry the build time.
    let (img_sec, img_nsec) = if opts.encrypt_outer { (ts_sec, ts_nsec) } else { (0, 0) };
    // A backported title's ampr_emu.index lists every image file with its size, and the AMPR
    // runtime trusts it: rebuild it from exactly what is packaged (unless the game keeps its
    // files in LZ4/zstd packs, whose index lists the packed files and must stay as shipped).
    if let Some(ix) = inner_files.iter().position(|f| f.path.eq_ignore_ascii_case(launch::AMPR_INDEX)) {
        let mut packed = false;
        for (name, magic) in launch::PACK_INDEXES {
            if let Some(f) = inner_files.iter().find(|f| f.path.eq_ignore_ascii_case(name) && f.len >= 8) {
                let mut m = [0u8; 8];
                if f.open().and_then(|h| Ok(h.read_at(0, &mut m)?)).is_ok() && &m == magic {
                    packed = true;
                }
            }
        }
        if packed {
            ctl.log(&format!("  Keeping the packed game's {} as shipped", launch::AMPR_INDEX));
        } else {
            let listed: Vec<(String, u64)> =
                inner_files.iter().enumerate().filter(|(i, _)| *i != ix).map(|(_, f)| (f.path.clone(), f.len)).collect();
            match launch::ampr_index(&listed, ts_sec) {
                Ok(d) => {
                    ctl.log(&format!("  Regenerated {} ({} files)", launch::AMPR_INDEX, listed.len()));
                    let path = inner_files[ix].path.clone();
                    inner_files[ix] = SrcFile::mem(&path, d);
                }
                Err(e) => ctl.log(&format!("  warning: kept the source's {} ({e})", launch::AMPR_INDEX)),
            }
        }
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

    // ---- stage 1: inner image
    let img_path = ws.join("pfs_image.dat");
    let stored = opts.compression == Compression::Stored;
    let inner = inner::build(&inner_files, &img_path, &inner::InnerParams { stored, effort: opts.compression.effort(), level: opts.compression.level(), ts_sec: img_sec, ts_nsec: img_nsec, ctl })?;
    ctl.end();
    ctl.log(&format!(
        "  inner image {} bytes, payload {} -> {} bytes (Kraken {} blocks, stored {})",
        inner.image_len, inner.raw_bytes, inner.encoded_bytes, inner.kraken_blocks, inner.stored_blocks
    ));

    // ---- stage 2: NAPS
    let naps = napsw::generate(&inner, !stored)?;

    // ---- stage 3: outer PFS
    let ekpfs = compute_ekpfs(&content_id, &opts.passcode)?;
    let (seed, xts) = if opts.encrypt_outer {
        let seed = opts.seed.unwrap_or_else(random_seed);
        let (tweak, data) = derive_outer_pfs_xts_keys(&ekpfs, &seed);
        (seed, Some(AesXts::new(&data, &tweak)))
    } else {
        ctl.log("Outer image: plaintext (PPRPLAIN-NOAUTH), the form the console mounts");
        (PLAINTEXT_MARKER, None)
    };
    let pkg = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&part).with_context(|| format!("creating {}", part.display()))?;
    let ndblock_bytes = inner.ndblock * 65536;
    let outer_files = vec![
        outerw::OuterFile { name: "pfs_image.dat", src: SrcFile { path: "pfs_image.dat".into(), len: inner.image_len as u64, src: source::Source::Disk(img_path.clone()) }, size_compressed: Some(ndblock_bytes), signed: false },
        outerw::OuterFile { name: "naps_pkg_layout.dat", src: SrcFile::mem("naps_pkg_layout.dat", naps.bytes.clone()), size_compressed: None, signed: true },
    ];
    let outer = outerw::build_to_file(&pkg, 65536, &outer_files, &seed, xts.as_ref(), img_sec, img_nsec, ctl)?;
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
        // pic1.png / pic2.png stay in the game image only, as in packages that launch.
        if matches!(m.id, 0x1006 | 0x2040) {
            continue;
        }
        if !entries.iter().any(|e| e.id == m.id) {
            entries.push(cnt::Entry { id: m.id, name: m.name, data: m.data, flags1: m.flags1, flags2: m.flags2, data_offset: 0 });
        }
    }
    // The debug license, generated for this content id (a dump's own belongs to another
    // console). Without it the console refuses to start the game.
    for ((id, name, key), data) in [
        (launch::LICENSE_DAT, launch::license_dat(&content_id)),
        (launch::LICENSE_INFO, launch::license_info(&content_id)),
    ] {
        entries.retain(|e| e.id != id);
        entries.push(cnt::Entry::new(id, Some(name), data, 0x8000_0000, key << 12));
    }
    // One play-mode PlayGo scenario over the whole package, in the game's own languages.
    let scenario = launch::playgo_scenario(old_scenario.as_deref(), old_chunk.as_deref(), &param_json);
    entries.push(cnt::Entry::new(launch::PLAYGO_SCENARIO_JSON, Some("playgo-scenario.json"), scenario, cnt::flags1_for(launch::PLAYGO_SCENARIO_JSON), 0));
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
        content_version_hi: launch::content_version_word(param.content_version.as_deref()),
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
    let inner_image_size = u64::from_le_bytes(fih[160..168].try_into().unwrap());
    let img = File::open(&img_path)?;
    // The package digest (sequential SHA3) and the per-block inner-image hashes are independent:
    // compute them at the same time.
    let ((pkg_digest, crcs), block_hashes) = std::thread::scope(|s| -> Result<_> {
        let bh = (inner_image_size >= 65536).then(|| s.spawn(|| si::meta18_block_hashes(&inner, &img)));
        let pd = si::hash_and_chunk_crc(&pkg, mount_len, ctl);
        let bh = match bh {
            Some(h) => Some(h.join().map_err(|_| anyhow!("block hashing thread panicked"))??),
            None => None,
        };
        Ok((pd?, bh))
    })?;
    ctl.end();
    let m300 = si::meta300(inner_image_size.max(65536));
    let mut content: Vec<(u32, String, i64)> = inner.nodes.iter().filter(|n| !n.is_dir && n.parent >= 0).map(|n| (n.afid, n.full_path.trim_start_matches('/').to_string(), n.size)).collect();
    content.sort_by_key(|c| c.0);
    let content: Vec<(String, i64)> = content.into_iter().map(|c| (c.1, c.2)).collect();
    let m18 = match &block_hashes {
        Some(bh) => Some(si::meta18(&inner, &img, bh, inner_image_size, &content, outer.image_len, &pkg_digest, &outer.superblock)?),
        None => None,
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

