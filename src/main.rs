//! ps5pkgtool — native Linux PS5 package inspector/extractor.
//!
//! A Rust reimplementation of the read/extract path of "PS5 PKG Tool" (SvenGDK) and its
//! clean-room ProsperoPkgTool engine.

use ps5pkgtool::{extract, inner, meta, naps};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ps5pkgtool::extract::ExtractJob;
use ps5pkgtool::pkg::{Package, PackageKind};
use ps5pkgtool::util::human;

#[derive(Parser)]
#[command(name = "ps5pkgtool", version, about = "Native PS5 package (PKG/FPKG) inspector and extractor")]
struct Cli {
    /// Worker threads (default: all cores)
    #[arg(short = 'j', long, global = true)]
    threads: Option<usize>,
    /// Suppress progress output
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct Pass {
    /// 32-character package passcode (default: all zeros)
    #[arg(long)]
    passcode: Option<String>,
    /// Use the default (all-zero) passcode
    #[arg(long = "no-passcode", alias = "no_passcode")]
    no_passcode: bool,
}

impl Pass {
    fn get(&self) -> Option<&str> {
        if self.no_passcode { None } else { self.passcode.as_deref() }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Identify the package envelope (finalized debug/retail, patch, bare CNT)
    Detect { package: PathBuf },
    /// Full summary: header, segments, param.json, NAPS and inner PFS
    Info {
        package: PathBuf,
        #[command(flatten)]
        pass: Pass,
    },
    /// Structural validation of the FIH/LIH/CNT envelope
    Validate { package: PathBuf },
    /// List CNT (sce_sys metadata) entries
    Entries { package: PathBuf },
    /// Extract CNT entries (sce_sys files such as param.json, icon0.png, nptitle.dat)
    EntryExtract {
        package: PathBuf,
        out: PathBuf,
        /// Only this entry id (hex like 0x2000 or decimal); repeatable
        #[arg(long = "id")]
        ids: Vec<String>,
        #[command(flatten)]
        pass: Pass,
    },
    /// Print param.json (or param.sfo)
    Param { package: PathBuf },
    /// List files in the inner PFS
    Ls {
        package: PathBuf,
        /// Only list under this inner path
        #[arg(long)]
        path: Option<String>,
        /// Reconstruct directory offsets truncated to 32 bits by buggy generators
        #[arg(long)]
        repair_offsets: bool,
        #[command(flatten)]
        pass: Pass,
    },
    /// Extract inner files. Use <package>:<inner/path> to extract a file or folder
    Extract {
        package: String,
        out: PathBuf,
        /// Write the whole uncompressed inner mount image instead of files
        #[arg(long)]
        mount: bool,
        #[command(flatten)]
        pass: Pass,
    },
    /// Decrypt the outer PFS and optionally write pfs_image.dat
    Decrypt {
        package: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        pass: Pass,
    },
    /// Convert a game (dump folder, .pkg, .exfat or .ffpkg) to an FPKG, exFAT or FFPKG image
    Convert {
        /// Source: dump folder, debug package, exFAT or FFPKG image
        source: PathBuf,
        /// Output file; the format follows its extension (.pkg, .exfat, .ffpkg) unless --to is set
        output: Option<PathBuf>,
        /// Target format: fpkg, exfat or ffpkg
        #[arg(long)]
        to: Option<String>,
        /// FPKG compression: fast (recommended), balanced, smallest, or stored (game's own size)
        #[arg(long, default_value = "fast")]
        compression: String,
        /// Override the content ID from param.json (FPKG)
        #[arg(long)]
        content_id: Option<String>,
        /// 16-byte hex seed for a byte-reproducible encrypted outer image (with --encrypt-outer)
        #[arg(long)]
        seed: Option<String>,
        /// AES-XTS encrypt the outer image like Sony's own packages. The console refuses to
        /// mount these (CE-100096-6); the default plaintext image is what it runs.
        #[arg(long)]
        encrypt_outer: bool,
        /// Build the FPKG with P5KG's original writer instead of PS5Upload's pipeline (its
        /// packages do not mount on the console; for comparison only)
        #[arg(long)]
        legacy_writer: bool,
        /// Do not convert raw ELF modules to fake-signed SELFs (FPKG)
        #[arg(long)]
        no_fake_sign: bool,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        pass: Pass,
    },
    /// Verify structure, outer superblock ICV, NAPS map, and decode every block
    Verify {
        package: PathBuf,
        #[command(flatten)]
        pass: Pass,
    },
}

fn main() -> ExitCode {
    // Kraken decoding converts out-of-bounds panics on corrupt data into errors; keep those quiet.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let in_kraken = info.location().map(|l| l.file().ends_with("kraken.rs")).unwrap_or(false);
        if !in_kraken {
            default_hook(info);
        }
    }));
    let cli = Cli::parse();
    if let Some(n) = cli.threads {
        let _ = rayon::ThreadPoolBuilder::new().num_threads(n.max(1)).build_global();
        // The FPKG pipeline (vendored PS5Upload) runs its own threads; cap them too.
        ps5upload_fpkg::workshop::set_thread_cap(n.max(1));
    }
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn open(p: &Path) -> Result<Package> {
    Package::open(p)
}

fn print_issues(p: &Package) {
    for i in &p.issues {
        if i.is_error {
            eprintln!("Error: {}: {}", i.code, i.message);
        } else {
            println!("Warning: {}: {}", i.code, i.message);
        }
    }
}

fn run(cli: &Cli) -> Result<u8> {
    let progress = !cli.quiet;
    match &cli.cmd {
        Cmd::Detect { package } => {
            println!("Kind: {}", open(package)?.kind);
            Ok(0)
        }
        Cmd::Validate { package } => {
            let p = open(package)?;
            println!("Kind: {}", p.kind);
            print_issues(&p);
            println!("Native structural validation {}.", if p.is_valid() { "passed" } else { "failed" });
            Ok(if p.is_valid() { 0 } else { 4 })
        }
        Cmd::Entries { package } => {
            let p = open(package)?;
            for e in &p.entries {
                println!(
                    "0x{:08X} offset=0x{:08X} size=0x{:08X} {:<9} {}",
                    e.id,
                    e.data_offset,
                    e.data_size,
                    if e.is_encrypted() { "encrypted" } else { "plain" },
                    e.display_name()
                );
            }
            println!("CNT entries: {}", p.entries.len());
            Ok(if p.is_valid() { 0 } else { 4 })
        }
        Cmd::EntryExtract { package, out, ids, pass } => entry_extract(package, out, ids, pass.get()),
        Cmd::Param { package } => {
            let p = open(package)?;
            if let Some(e) = p.find_entry(8192) {
                let d = p.read_entry(e, None)?;
                match serde_json::from_slice::<serde_json::Value>(&d) {
                    Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                    Err(_) => println!("{}", String::from_utf8_lossy(&d)),
                }
            } else if let Some(e) = p.find_entry(4096) {
                for (k, v) in meta::parse_sfo(&p.read_entry(e, None)?)? {
                    println!("{k:<24} {v}");
                }
            } else {
                bail!("The package has neither param.json nor param.sfo.");
            }
            Ok(0)
        }
        Cmd::Info { package, pass } => info(package, pass.get()),
        Cmd::Ls { package, path, repair_offsets, pass } => {
            let p = open(package)?;
            let d = inner::open_decoded(&p, pass.get(), *repair_offsets)?;
            let prefix = extract::normalize_selection(path.as_deref())?;
            let want = format!("{prefix}/");
            let mut out = std::io::BufWriter::new(std::io::stdout().lock());
            use std::io::Write;
            for e in d.entries.iter().filter(|e| e.path == prefix || e.path.starts_with(&want)) {
                writeln!(out, "{:<4} {:>10} {}", if e.is_dir { "dir" } else { "file" }, e.size, e.path)?;
            }
            Ok(0)
        }
        Cmd::Extract { package, out, mount, pass } => {
            let (pkgpath, sel) = split_selection(package);
            let p = open(Path::new(&pkgpath))?;
            let d = inner::open_decoded(&p, pass.get(), false)?;
            let t = std::time::Instant::now();
            if *mount {
                let n = extract::write_mount(&d, out, progress, None)?;
                println!("Wrote uncompressed inner mount: {} ({})", out.display(), human(n));
                report_speed(n, t);
                return Ok(0);
            }
            let (list, strip, single) = extract::select(&d.entries, sel.as_deref())?;
            let jobs: Vec<ExtractJob> = if let Some(e) = single {
                vec![ExtractJob { entry: e.clone(), dest: out.clone() }]
            } else {
                let mut v = Vec::with_capacity(list.len());
                for e in list {
                    if let Some(dest) = extract::dest_path(out, &e.path, &strip)? {
                        v.push(ExtractJob { entry: e.clone(), dest });
                    }
                }
                std::fs::create_dir_all(out)?;
                v
            };
            let n = extract::extract_files(&d, &jobs, progress, None)?;
            if let Some(e) = single {
                println!("Extracted {} -> {}", e.path, out.display());
            } else {
                println!("Extracted {} file(s) to {} ({})", jobs.len(), out.display(), human(n));
            }
            // The whole game: add the CNT's sce_sys files (param.json, icons ...), which the
            // package keeps outside the game image, so the folder is a complete dump.
            if sel.is_none() {
                let sys = ps5pkgtool::build::tree::write_cnt_sce_sys(&p, pass.get(), out)?;
                if sys > 0 {
                    println!("Added {sys} sce_sys file(s) from the package's system entries");
                }
            }
            report_speed(n, t);
            Ok(0)
        }
        Cmd::Decrypt { package, out, pass } => {
            let p = open(package)?;
            if p.fih.is_none() {
                bail!("Package has no FIH header; expected a finalized image.");
            }
            if p.kind == PackageKind::FinalizedPatchDebug {
                bail!("Patch outer-PFS decryption is not supported.");
            }
            if p.cnt.content_id.is_empty() {
                bail!("Package CNT has an empty content id.");
            }
            let o = inner::open_outer(&p, pass.get())?;
            let t = std::time::Instant::now();
            let (n, keystone) = extract::decrypt_inner(&o, out.as_deref(), progress, None)?;
            println!("Content ID: {}", p.cnt.content_id);
            println!("Package kind: {}", p.kind);
            println!("Outer PFS: {} blocks, superblock at block {}", o.block_count, o.superblock_index);
            println!("Seed: {}", hex::encode(o.seed));
            let icv = o.verify_superblock_icv();
            println!("Superblock ICV: {}", if icv { "valid" } else { "INVALID" });
            println!("Inner image: {n} bytes (0x{n:X})");
            println!("Keystone present: {}", if keystone { "yes" } else { "no" });
            if let Some(o) = out {
                println!("Wrote inner image: {}", o.display());
            }
            report_speed(n, t);
            Ok(if icv && keystone { 0 } else { 5 })
        }
        Cmd::Verify { package, pass } => verify(package, pass.get(), progress),
        Cmd::Convert { source, output, to, compression, content_id, seed, encrypt_outer, legacy_writer, no_fake_sign, force, pass } => {
            use ps5pkgtool::build::{BuildCtl, Compression, PkgOptions, convert};
            let target = match (to, output) {
                (Some(t), _) => convert::Target::parse(t).ok_or_else(|| anyhow::anyhow!("Unknown target '{t}' (use fpkg, exfat or ffpkg)."))?,
                (None, Some(o)) => convert::Target::from_path(o).ok_or_else(|| anyhow::anyhow!("Cannot tell the format from '{}'; pass --to fpkg|exfat|ffpkg.", o.display()))?,
                (None, None) => bail!("Give an output file or --to fpkg|exfat|ffpkg."),
            };
            let out = output.clone().unwrap_or_else(|| convert::default_output(source, target));
            if out.exists() && !force {
                bail!("{} already exists (use --force to overwrite).", out.display());
            }
            let compression = Compression::parse(compression).ok_or_else(|| anyhow::anyhow!("Unknown compression '{compression}' (fast, balanced, smallest, stored)."))?;
            let seed = match seed {
                Some(h) => {
                    let b = hex::decode(h.trim()).context("--seed must be hex")?;
                    Some(<[u8; 16]>::try_from(b.as_slice()).map_err(|_| anyhow::anyhow!("--seed must be 16 bytes (32 hex digits)."))?)
                }
                None => None,
            };
            let opts = PkgOptions {
                compression,
                passcode: pass.passcode.clone().unwrap_or_else(|| ps5pkgtool::crypto::DEFAULT_PASSCODE.to_string()),
                content_id: content_id.clone(),
                seed,
                fake_sign: !no_fake_sign,
                encrypt_outer: *encrypt_outer,
                legacy_writer: *legacy_writer,
            };
            let quiet = cli.quiet;
            let ctl = BuildCtl::new(None, progress, Box::new(move |s: &str| if !quiet { eprintln!("{s}") }));
            let t = std::time::Instant::now();
            eprintln!("Converting {} -> {} ({})", source.display(), out.display(), target.label());
            let r = convert::convert(source, &out, target, &opts, pass.get(), &ctl)?;
            ctl.end();
            println!("Wrote {} ({}, {} files) in {:.1}s", r.path.display(), human(r.size), r.files, t.elapsed().as_secs_f64());
            Ok(0)
        }
    }
}

fn report_speed(n: u64, t: std::time::Instant) {
    let s = t.elapsed().as_secs_f64();
    eprintln!("Done in {:.2}s ({}/s)", s, human((n as f64 / s.max(1e-6)) as u64));
}

fn split_selection(arg: &str) -> (String, Option<String>) {
    // Skip index 0/1 so "C:" style or leading "/x" doesn't split; look for ':' after the path.
    if std::path::Path::new(arg).exists() {
        return (arg.to_string(), None);
    }
    match arg.char_indices().skip(2).find(|(_, c)| *c == ':') {
        Some((i, _)) => (arg[..i].to_string(), Some(arg[i + 1..].to_string())),
        None => (arg.to_string(), None),
    }
}

fn parse_id(s: &str) -> Result<u32> {
    let t = s.trim();
    Ok(if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u32::from_str_radix(h, 16)? } else { t.parse()? })
}

fn entry_extract(package: &Path, out: &Path, ids: &[String], pass: Option<&str>) -> Result<u8> {
    let p = open(package)?;
    let want: Vec<u32> = ids.iter().map(|s| parse_id(s)).collect::<Result<_>>()?;
    let mut n = 0;
    let mut failed = 0;
    for e in &p.entries {
        if !want.is_empty() && !want.contains(&e.id) {
            continue;
        }
        let name = e.output_name();
        let dest = extract::dest_path(out, &format!("/{name}"), "/")?.context("empty entry name")?;
        match p.read_entry(e, pass) {
            Ok(d) => {
                if let Some(par) = dest.parent() {
                    std::fs::create_dir_all(par)?;
                }
                std::fs::write(&dest, &d)?;
                println!("0x{:08X} -> {} ({} bytes)", e.id, dest.display(), d.len());
                n += 1;
            }
            Err(err) => {
                eprintln!("0x{:08X} skipped: {err}", e.id);
                failed += 1;
            }
        }
    }
    println!("Extracted {n} CNT entr{} to {}", if n == 1 { "y" } else { "ies" }, out.display());
    Ok(if failed > 0 && n == 0 { 4 } else { 0 })
}

fn info(package: &Path, pass: Option<&str>) -> Result<u8> {
    let p = open(package)?;
    let (cat, ev) = p.category();
    println!("Package category: {cat} (raw CNT type 0x{:08X}; {ev})", p.cnt.content_type);
    println!("Envelope: {}", p.kind);
    println!("Package size: {} bytes (0x{:X}, {})", p.file_size, p.file_size, human(p.file_size));
    println!("Content ID: {}", if p.cnt.content_id.is_empty() { "(unavailable)" } else { &p.cnt.content_id });
    println!("CNT entries: {}", p.entries.len());
    println!("DRM type: 0x{:08X}  Content type: 0x{:08X}  Content flags: 0x{:08X}", p.cnt.drm_type, p.cnt.content_type, p.cnt.content_flags);
    if let Some(f) = &p.fih {
        println!("FIH: version {}, signed byte 0x{:02X}", f.format_version, f.signed_byte);
    }
    for s in &p.segments {
        println!("  {:<3} offset=0x{:012X} size=0x{:012X} ({})", s.name, s.offset, s.size, human(s.size));
    }
    match p.find_entry(8192).map(|e| p.read_entry(e, None)) {
        Some(Ok(d)) => match meta::param_summary(&d) {
            Ok(s) => {
                println!("Title ID: {}", s.title_id);
                println!("Title name: {}", s.title_name);
                println!("Application/package version: {}", s.content_version);
            }
            Err(_) => println!("Title ID/name/version: unavailable (param.json unreadable)"),
        },
        Some(Err(_)) => println!("Title ID/name/version: unavailable (param.json unreadable)"),
        None => println!("Title ID/name/version: unavailable (param.json absent)"),
    }
    for i in &p.issues {
        println!("{}: {}: {}", if i.is_error { "Error" } else { "Warning" }, i.code, i.message);
    }
    let mut code = if p.is_valid() { 0 } else { 4 };
    if p.kind == PackageKind::FinalizedDebug {
        match inner::open_decoded(&p, pass, false) {
            Ok(d) => print_decoded(&d)?,
            Err(e) => {
                println!("Inner PFS: unavailable ({e:#})");
                code = 4;
            }
        }
    } else if p.kind == PackageKind::FinalizedRetail {
        println!("Encrypted payload: key required");
        println!("Inner PFS/PFSC: unavailable");
    }
    match p.find_entry(4097) {
        None => println!("PlayGo: not present"),
        Some(e) => match p.read_entry_raw(e, None).and_then(|d| meta::playgo_counts(&d)) {
            Ok((c, s)) => println!("PlayGo: {c} chunk(s), {s} scenario(s)"),
            Err(_) => println!("PlayGo: present, unreadable"),
        },
    }
    Ok(code)
}

fn print_decoded(d: &inner::Decoded) -> Result<()> {
    let doc = naps::decode_header(&d.naps)?;
    println!("Outer PFS superblock ICV: {}", if d.icv_valid { "valid" } else { "INVALID" });
    println!("NAPS dialect: {}", d.plan.dialect);
    for g in &d.plan.diagnostics {
        println!("NAPS probe: {g}");
    }
    let b = d.blocks();
    let stored = b.iter().filter(|x| !x.is_kraken && !x.is_zero_hole && !x.is_fill && !x.is_alias).count();
    let kr = b.iter().filter(|x| x.is_kraken).count();
    let zero = b.iter().filter(|x| x.is_zero_hole).count();
    let alias = b.iter().filter(|x| x.is_alias).count();
    println!("Block kinds: stored {stored}, Kraken {kr}, zero-fill {zero}, alias {alias}");
    let ctot: i64 = b.iter().map(|x| x.compressed_length as i64).sum();
    let utot: i64 = b.iter().map(|x| x.uncompressed_length as i64).sum();
    println!(
        "Compression type: {} ({})",
        doc.compression_type,
        if doc.compression_type == 2 { "Kraken" } else { "other" }
    );
    println!("ublocks: {}", doc.num_ublocks);
    println!("CblockInfo entries: {}", doc.num_cblock_info);
    println!("Uncompressed total: {utot} (0x{utot:X}, {})", human(utot as u64));
    println!("Compressed total: {ctot} (0x{ctot:X}, {})", human(ctot as u64));
    let files = d.entries.iter().filter(|e| !e.is_dir).count();
    let dirs = d.entries.len() - files;
    let bytes: i64 = d.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
    println!("Inner PFS: supported v2, {} logical entries ({files} files, {dirs} dirs, {})", d.entries.len(), human(bytes as u64));
    Ok(())
}

fn verify(package: &Path, pass: Option<&str>, progress: bool) -> Result<u8> {
    let p = open(package)?;
    let checks = ps5pkgtool::verify::run(&p, pass, progress, None);
    let mut fail = false;
    for c in &checks {
        let st = match c.state {
            Some(true) => "PASS",
            Some(false) => {
                fail = true;
                "FAIL"
            }
            None => "UNAVAILABLE",
        };
        println!("{st:<11} {}: {}", c.name, c.detail);
    }
    println!("Outcome: {}.", if fail { "FAIL" } else { "PASS" });
    Ok(if fail { 4 } else { 0 })
}
