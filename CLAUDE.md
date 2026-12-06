# CLAUDE.md — P5KG (ps5pkgtool), Rust port of "PS5 PKG Tool" v1.3.0

Native Linux + Windows reimplementation of PS5 PKG Tool (pearlxcore, .NET 10 WPF app; original
C# source in `../PS5PKGTool`). Published as **P5KG**. Done: read / inspect / verify / extract,
and game conversion (dump folder / .pkg / .exfat / .ffpkg -> FPKG, .exfat, .ffpkg). The rest of
the original is listed in **Missing features** below, each with the C# class to port from.

## Project state (read first)

- **GitHub:** `metric-vac/P5KG`, **public** since v0.2.0 (2026-12-06), with topics and Discussions.
  The default branch is `main`. Release v0.1.0 has Linux and Windows archives. Release v0.1.1 ships
  the extraction fix and the launchable FPKG pipeline. Commit
  only when asked, end commit messages with the Co-Authored-By trailer, and don't change
  visibility without being asked.
- **Product name:** the window title, header and .desktop entry say "P5KG". The binaries are still
  `ps5pkgtool` / `ps5pkgtool-gui`. The eframe app id and storage key stay `ps5pkgtool` so the
  user's saved settings survive.
- **After every change the user wants to use:** run `packaging/install.sh` (installs into
  `~/.local/bin` plus the app-menu entry) and copy `target/release/ps5pkgtool{,-gui}` over the
  copies in `../` (`PS5PKG/ps5pkgtool`, `PS5PKG/ps5pkgtool-gui`). The user expects both.
- **Releases:** pushing a `v*` tag runs `.github/workflows/release.yml`, which builds on
  ubuntu-22.04 (glibc 2.35) and windows-latest (MSVC) and uploads
  `P5KG-<tag>-{linux-x86_64.tar.gz,windows-x86_64.zip}` plus `.sha256`. `ci.yml` builds and
  tests both OSes on every push to main. Don't upload locally built Linux binaries: Fedora's glibc
  is too new for older distros.
- **User test data:** `~/Downloads/fpkgs/ninesols.pkg` (Nine Sols, 3.5 GB packed, 26.7 GiB
  extracted). It and Sifu (no longer on disk) launched on hardware when converted with v0.1.1+.
  The user also has two small PS5 sources for quick checks (an .exfat and a dump folder); ask
  for their paths. The user deleted the Sifu dump folder that used to sit next to it. That dump had
  no `sce_sys/param.json`, so dump -> FPKG failed by design while .pkg -> FPKG worked. The user
  also extracts other games (e.g. Minecraft, which has thousands of small files).
- **`/tmp` is a 16 GB tmpfs.** Write full-size test outputs (about 20 GB) under the project
  folder (e.g. `../test-out`) and delete them afterwards. The user once hit ENOSPC/EDQUOT there.

### History
- 2026-11-26/27: read/extract port; the user added the original C# source; roadmap written.
- 2026-12-01: game conversion. The FPKG builder was ported from the decompiled
  `ProsperoPkgTool.dll`; exFAT and UFS2 writers from `PS5PKGTool.Ffpfsc` / `.Ufs2`. Added the CLI
  `convert` and the GUI "Convert game" dialog (FPKG compression Fast / Balanced (recommended) /
  Smallest / Stored; images .ffpkg and/or .exfat; output folder picker). Windows support
  (`util::FileExt`, Segoe UI/Consolas fonts, Explorer, `windows_subsystem`). Repo, README,
  screenshots, notices and workflows. Fixes: .pkg sources must strip `/uroot/` (the walk starts
  at the PFS super-root); the GUI file tree shows only `/uroot`; extraction hit "Too many open
  files (os error 24)" on Minecraft and now keeps at most 16 output files open per worker
  (`MAX_OPEN_PER_WORKER` in extract.rs).
- 2026-12-01 (later; shipped in v0.1.1): (1) The GUI "+ Open" button is a dropdown with PS5 package (.pkg), Game
  folder (dump), and Other > FFPKG / exFAT / any image. Game folders and images are first-class
  library entries (`work::ItemKind`, `GameSrc`, `FileSrc`): overview, files tab with preview,
  extract (`work::extract_game`), convert. Library folders now also pick up .ffpkg/.exfat and
  dump folders (a dir with sce_sys/param.json|param.sfo is one entry, not recursed).
  (2) Drag and drop: winit 0.30 has none on Wayland, so `event_loop_hook()` in gui main.rs runs
  the window through XWayland when both WAYLAND_DISPLAY and DISPLAY are set
  (`P5KG_WAYLAND=1` keeps native Wayland, without drag and drop). (3) The library-folder remove
  icon (`✕`, rendered as an empty box) and the other box glyphs are painted icons
  (`widgets::Icon`, `painted_icon_button`). (4) Speed: balanced FPKG of Nine Sols (28.6 GB
  payload) went from 85.5 s to 27.4 s with byte-identical output (`--seed`). Kraken
  `find_match` uses 8-byte compares, an early reject at best_len, a min_len for lazy checks,
  and unchecked indexing (tested against the original in `find_match_matches_reference`). The
  inner-image loop is a read/encode/write pipeline that batches small files. SI: per-block
  meta18 hashes run in parallel and alongside the package SHA3, which reads on its own thread.
  GPU acceleration was looked at and not done: Kraken LZ parsing is serial and branchy, AES
  already uses AES-NI, and SHA3 over the package is one sequential stream (about 384 MB/s,
  about 11 s for 4 GB, now the floor of that stage).
- 2026-12-01 (evening, shipped in v0.1.1): the user reported a converted FPKG failing to
  start on the console with CE-100096-6 and put PS5Upload (a GPL builder whose packages launch)
  in `../ps5upload/`. Our output was a faithful ProsperoPkgTool layout and lacked several things
  PS5Upload adds; all now in `src/build/launch.rs`: debug `license.dat`/`license.info` CNT
  entries (0x400 key 3, 0x401 key 4, named; RIF debug keys) and CNT header DRM type 0x10 (also
  in the "content" general digest); `param.json` made launchable (applicationDrmType standard,
  versionFileUri cleared, origin/targetContentVersion removed, serviceIdForSharing blanked,
  contentId/titleId = package id, attributePub size class) and kept in the inner image too;
  `playgo-scenario.json` (0x3000) in the game's languages; stale leftovers left out
  (origin/target-param.json, old PlayGo tables, license files, sce_sc ...); nptitle/npbind/
  trophy/uds/pic1/pic2 kept in the image, pic1.png/pic2.png no longer CNT entries; the
  "target" general digest moved to slot 11 (0x180) and "system" over 8 ids; FIH 0x9C is the
  full BCD content version; `ampr_emu.index` regenerated from the packaged files (unless
  LZ4/zstd packed); classic-header fake SELFs get the content-id prefix in their NPDRM block.
  Check: build PS5Upload's crate standalone (copy `engine/crates/ps5upload-{fpkg,pkg}` into a
  scratch workspace, its full workspace needs a missing submodule) and run its examples
  `fpkg_verify` on our output and `fpkg_build` on an .exfat of the same game: for Nine Sols our
  CNT entries, license bytes, scenario, param.json and every inner file match PS5Upload's
  (ampr_emu.index differs only in mtime) and its verifier passes. Remaining difference: the
  inner image / NAPS layout (ours: ProsperoPkgTool's coffset dialects, inner image not padded to
  64 KiB; PS5Upload and Sony: native-span-v1, block-aligned). PS5Upload's verifier flags the
  unaligned length on Sifu. Not verified on hardware; if the console still refuses, port
  PS5Upload's image writer (`kraken_image.rs`, `naps.rs`, `plan.rs`).
- **2026-12-01, CE-100096-6 follow-up:** the launch fix alone still failed on hardware (Nine Sols
  and Sifu, installed through PS5Upload). The actual cause: we AES-XTS encrypted the outer image as
  Sony's debug packages are, and the console authenticates such an image against Sony's keys at
  mount time. PS5Upload's default (`ImageMode::PlaintextNoAuth`) stores the outer blocks in the
  clear with `PPRPLAIN-NOAUTH!` in the seed slots (outer superblock 0x370, CNT 0x4A0), which the
  jailbroken console's PPR read path serves unauthenticated; plaintext builds also zero every PFS
  timestamp. `build_fpkg` now does the same (`PkgOptions::encrypt_outer`, CLI `--encrypt-outer`
  for the old behaviour; `--seed` only applies with it). Both verifiers pass, but
  the console still refused it, which led to the image-writer port below.
- **2026-12-01, image writer:** still CE-100096-6 with the plaintext outer image. PS5Upload's
  crates `ps5upload-fpkg`/`ps5upload-pkg` are now vendored in `vendor/` (standalone
  manifests, no tests/examples) and `convert --to fpkg` builds through
  `ps5upload_fpkg::build::build_controlled` (`src/build/upkg.rs`): its data-first inner image,
  Kraken block layout with native-span NAPS, plaintext outer image, CNT/FIH/SI and its read-back
  verification. Nine Sols: 3.26 GiB in 166 s (our writer: 3.93 GiB in 27 s); our `verify` reads
  it as native-span-v1 and decodes every block. Our own writer stays behind `--legacy-writer`
  (`PkgOptions::legacy_writer`); `--no-fake-sign` and `--seed` without `--encrypt-outer` have no
  effect on the new path. To update the vendored code, recopy `src/` from
  `PS5PKG/ps5upload/engine/crates/` and keep the manifests.
  Hardware: both Nine Sols and Sifu launch (confirmed by the user 2026-12-01). The vendored
  `build.rs` carries one P5KG patch, `BuildRequest::open` (`SourceOpener`): `upkg.rs` falls back
  to our reader (`tree::from_pkg`) for packages PS5Upload's reader rejects (ProsperoPkgTool / P5KG
  0.1.0 coffset dialects, custom passcodes). Re-apply it, and the speed patches below
  ("Vendored PS5Upload patches"), when updating the vendored copy.
- **2026-12-01, fill blocks:** our NAPS parsers treated every `even=1, kde=0, 8-byte half` record
  as a zero hole. Those are bare one-symbol Kraken entropy halves, a repeated byte that need not be
  zero (Nine Sols: 0xCD and 0x22 runs in two `.resS` files). `InnerBlock::is_fill` now decodes
  them with the vendored `kraken::decode_block` (short tail blocks decode at full half size), so
  extraction and every conversion from a `.pkg` get the right bytes. P5KG 0.1.0 conversions from
  `.pkg` sources have zeros baked into such runs.
- **v0.1.1** released with all of the above.
- **2026-12-02, extract game + sce_sys:** extracting a whole package (GUI **Extract game**, CLI
  `extract <pkg> <dir>`) also writes the CNT's sce_sys entries (`tree::write_cnt_sce_sys`, the
  same set `tree::from_pkg` uses: param.json, icons, trophies, nptitle ...; files the inner image
  already gave are kept), so the folder converts and loads like a dump.
  Released as **v0.1.2**.
- **2026-12-06, FPKG speed:** the user asked for FPKG conversion as fast and light as possible
  without breaking packages. Every change keeps PS5Upload's output byte for byte (checked
  against the committed code on folder, .exfat, .pkg via both readers, all four levels and the
  encrypted outer image, on Linux and under Wine). Nine Sols: Fast 110 s -> 37 s, Balanced
  180 s -> 160 s, peak memory 0.6 -> 0.9-1.1 GB. The causes were one thread reading and
  decoding the source and SHA3-hashing every file while the encoders waited, and serial
  write/verify passes. Balanced stays slow by design: its two optimal-parse passes are ~7x the
  work of Fast for ~4% smaller packages (Fast is PS5Upload's own lazy level, same stream writer).
  `-j/--threads` now caps the pipeline too (`workshop::set_thread_cap`).
  At the user's request **Fast is now the default** (CLI, GUI dialog, `PkgOptions`); Balanced
  keeps the original builder's settings. A Nine Sols package built with v0.2.0 at Fast installs and launches on the user's PS5 (2026-12-06).
  `docs/screenshots/convert.png` was retaken from a neutral "Demo Game" package (`/tmp/p5kg-demo`).
  Released as **v0.2.0**; the repo was made public then (2026-12-06).

## Vendored PS5Upload patches

`vendor/ps5upload-fpkg` is PS5Upload's code with these P5KG changes, each marked `P5KG` in the
source. Re-apply them after recopying `src/` from `PS5PKG/ps5upload/engine/crates/`:
- `build.rs`: `BuildRequest::open` / `SourceOpener` (P5KG's reader as fallback); the
  `shared` reader handed to `stream::StreamRequest`, less param.json, generated and repaired files.
- `source.rs`: `SharedRead` and `SourceTree::shared_reader` (default `None`); folders read in
  parallel; `open()` wraps image sources in `Pooled` (at most `POOL_MAX` = 6 copies opened from
  the path; each `PkgSource` holds ~66 MB of tables, 3 copies were measurably slower).
- `fself.rs`: `Signed::shared_reader` (the files it rewrites stay serial).
- `kraken_image.rs`: `compress` reads blocks on the encoder threads (`Payload::Fetch`) and
  hashes pooled files on their own threads, largest first (`HASH_CHUNK`).
- `stream.rs`: the write stage digests/encrypts/CRCs the compressed image in 32 MiB batches on
  every thread (`WRITE_BATCH`, `FileDigester::push_block`).
- `verify.rs` (full sweep) and `si.rs` (`chunk_crc_table_with`): batched, on every thread via
  the new `par.rs` (`map_chunks`).
- `kraken.rs`: `parse_optimal` (cost array split out, run cost per position, `priced_span`),
  4-byte early reject in `Matcher::best`/`candidates`, per-thread hash tables (`TABLES`), the
  odd half reusing the even half's matcher (`fill_to`). `p5kg_parity` keeps PS5Upload's
  original parse/encode as the reference; `upkg::tests::vendored_encoder_matches_ps5upload`
  runs it. The vendored crate's own tests do not build here (missing fixtures/dev-deps).

### FPKG pipeline parity

A build stamps the clock into the image, so compare builds with `P5KG_TEST_FIXED_TIME=1` set:
build the committed code (`git archive HEAD | tar -x -C <scratch>`, its own `CARGO_TARGET_DIR`,
and the same env check patched into its `upkg.rs`) and `cmp` the packages. A Kraken benchmark
harness (sample every 24th 256 KiB block of an extracted game, encode in parallel, hash the
halves) shows encoder changes in seconds; `pprof` works for profiling where `perf` is blocked.

## Layout

```
src/lib.rs          engine crate (shared by both binaries)
  pkg.rs            FIH / LIH / CNT envelope, entry table, protected-entry decryption
  crypto.rs         EKPFS, outer-PFS XTS keys, AES-XTS (64 KiB units), entry AES-CBC, SHA3
  outer.rs          outer PFS: superblock, inode table, indirect trees, uroot, pfs_image.dat
  naps.rs           naps_pkg_layout.dat + 4 block-map dialects + PFS probe (NapsDialectRegistry)
  kraken.rs         headerless Kraken decoder (2x128 KiB sub-chunks, flags from NAPS)
  inner.rs          block decode, MountReader (8-block cache), inner PFSv2 walk, open_decoded()
  extract.rs        parallel extraction / mount writer / decode_all / decrypt_inner, Ctl (progress+cancel)
  verify.rs         integrity checks (envelope, CNT digests, FIH digest, ICV, NAPS, decode)
  meta.rs           param.json summary, param.sfo parser, PlayGo header counts
  build/            game conversion (CLI `convert`, GUI "Convert game")
    convert.rs      entry point: detect source, gather files, dispatch to FPKG / exFAT / FFPKG
    tree.rs         sources -> file list (dump folder; .pkg = /uroot files + CNT sce_sys entries);
                    write_cnt_sce_sys adds those entries to an extracted folder
    source.rs       SrcFile/Source (disk, memory, package mount range, image extents)
    mod.rs          FPKG build orchestration (ProsperoDebugPackageBuilder file-backed path + Core wrapper)
    kenc.rs         Kraken encoder (KrakenLzEncoder + KrakenHuffmanArrayEncoder), Effort presets
    inner.rs        inner PFSv2 image (ProsperoInnerImageAssembler) + PFSv3 metadata container
    napsw.rs        naps_pkg_layout.dat writer (NapsPlanGenerator + NapsLayoutBuilder)
    outerw.rs       outer PFS writer (ProsperoOuterPfsBuilder.BuildForPackageToFile)
    cnt.rs          CNT, RSA (deterministic PKCS#1 + MT19937), keystone, entry AES-CBC, FIH header
    si.rs           SI ZIP (naps_meta_18/300, playgo-chunk.crc), PlayGo single-chunk/hash/ficm
    media.rs        param.json, sce_sys -> CNT media (+PNG->BC7 DDS), fake SELF, UCP repair
    launch.rs       launch requirements (from PS5Upload): debug license, param.json rewrites,
                    PlayGo scenario, stale-file rules, ampr_emu.index, fself content id
    upkg.rs         FPKG target: drives the vendored PS5Upload pipeline (vendor/ps5upload-fpkg);
                    P5KG_TEST_FIXED_TIME pins the build time for byte comparisons
    keys/           RSA moduli, right.sprx, exFAT up-case table (from ProsperoPkgTool.dll / Ffpfsc)
    image/exfat.rs  exFAT writer (ExfatImage, byte-identical) + reader
    image/ufs2.rs   UFS2/FFPKG writer (Ufs2ImageCreator newfs+populate+patch, single pass) + reader
src/main.rs         CLI `ps5pkgtool` (clap)
src/bin/ps5pkgtool-gui/  GUI (eframe/egui 0.31): main.rs app+panels, views.rs tabs/actions,
                    widgets.rs styled widgets, theme.rs palette/fonts, work.rs background jobs
src/bin/ps5pkgtool-gui/convert_ui.rs  "Convert game" dialog (launch() spawns one task per target)
packaging/          .desktop, SVG icon, install.sh (release archive or source checkout), uninstall.sh
.github/workflows/  ci.yml (build+test Linux/Windows), release.yml (tag v* -> release archives)
docs/screenshots/   README screenshots (overview, files, convert)
THIRD_PARTY_NOTICES.md  MIT (ProsperoPkgTool), BSD-2 (UFS2Tool) notices
tools/extract_bundle.py  unpacks the .NET single-file bundle inside the .exe
```

## Build / run / test

```sh
cargo build --release
target/release/ps5pkgtool info <pkg>          # CLI
target/release/ps5pkgtool-gui [pkg ...]       # GUI
cargo test --release
```

Headless GUI screenshots (development aid, see `App::debug_screenshot` in gui main.rs). Always
use a throwaway XDG dir so the user's real library settings are not touched. `TAB=convert` opens
the dialog; with `PS5PKGTOOL_OUT=<dir>` it starts the conversion right away. For screenshots
that will be published: no game artwork (use a package built without icon0/pic0) and no paths
containing the username (copy the package to e.g. `/tmp/p5kg-demo/Games/` first).

```sh
XDG_DATA_HOME=/tmp/x XDG_CONFIG_HOME=/tmp/x WAYLAND_DISPLAY= PS5PKGTOOL_SHOT=out.png \
  PS5PKGTOOL_TAB=files|meta|entries|verify|extract|convert PS5PKGTOOL_PICK=<inner path substring> \
  [PS5PKGTOOL_KIND=image PS5PKGTOOL_SRC=<source>] \
  [PS5PKGTOOL_LIGHT=1] [PS5PKGTOOL_OUT=<dir> PS5PKGTOOL_NOWAIT=1] \
  xvfb-run -a -s "-screen 0 1440x900x24" target/release/ps5pkgtool-gui <pkg>
```

Windows build/test from Linux: `cargo build --release --target x86_64-pc-windows-gnu` (MinGW is
installed). Run the .exe with `WINEPREFIX=<scratch prefix> WINEDEBUG=-all wine64 ...`; Linux
paths are `Z:/...`. Use a throwaway prefix, not the user's default one.

### Conversion parity checks

- FPKG: build the same folder with the original `img_create` (ProsperoPkgTool CLI, see below) and
  compare `ps5pkgtool decrypt --out` of both: the inner image must be byte-identical (the CLI keeps
  the source `sce_sys/keystone`, the GUI path ported here regenerates it). Run the original
  `img_verify` on our output. A .NET 10 runtime can be installed locally with `dotnet-install.sh
  --runtime dotnet --channel 10.0 --install-dir <dir>`.
- exFAT: compare with `ExfatImage.WriteDirectoryAsync` (byte-identical) and `fsck.exfat -n`.
- FFPKG: `PS5PKGTool.Ufs2`/`Ffpfsc` build on .NET 8 after retargeting the csproj to net8.0 and
  replacing `ZLibCompressionOptions` in PfscCodec.cs; `Ufs2Operations.VerifyAsync` must report
  0 fsck errors and the same ManifestSha256 as the source.

### Reference implementation (for parity checks)

The original engine runs on Linux under .NET 10, which makes it the source of truth for behaviour:

```sh
python3 -I tools/extract_bundle.py "../PS5 PKG Tool.exe" /tmp/bundle   # .NET single-file bundle
# ProsperoPkgTool.dll is a console exe; give it a runtimeconfig and run with a .NET 10 runtime:
echo '{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.NETCore.App","version":"10.0.0"}}}' \
  > /tmp/bundle/ProsperoPkgTool.runtimeconfig.json
dotnet ProsperoPkgTool.dll img_info|img_file_list|img_extract|img_verify|... <pkg>
```

Decompile with `ilspycmd` **9.1** (8.x crashes on net10 assemblies; needs `DOTNET_ROLL_FORWARD=Major`
on a .NET 8 host): `ilspycmd -p -o src/<Name> <Name>.dll` for `PS5 PKG Tool.dll`,
`PS5PKGTool.Core.dll`, `PS5PKGTool.Ffpfsc.dll`, `PS5PKGTool.Ufs2.dll`, `ProsperoPkgTool.dll`,
`Oodle.NET.dll`, and `../LibProsperoPkg12/LibProsperoPkg.dll`. Decompiled output is ~130k lines
and is not kept in the repo; regenerate it when porting.

Test data used so far: a 9 GB Kraken FPKG (Sifu, PPSA05132, FinalizedDebug, native-span-v1
NAPS) and a retail YouTube package. **Parity bar: identical `img_info` numbers, identical
`img_file_list`, byte-identical extraction (`diff -r`) against the original.**
Benchmarks (24 cores): full extract 12.7 s vs 52.5 s; decode-all 2.5 s vs 48.5 s.

## Conventions

- Port faithfully from the decompiled C#: keep its validation rules and error text where
  practical. Mind C# semantics: masked shift counts (`wrapping_shl/shr`), `>>>` unsigned shifts,
  operator precedence (`a - b >> 3` means `(a - b) >> 3`), truncating vs flooring division.
- Never load whole images into memory; read via `pread` (`util::read_at`) and parallelise over
  NAPS blocks with rayon. Each block is decoded once.
- Long operations take `Option<&extract::Ctl>` for progress/cancel (the GUI depends on it).
  Converters take a `build::BuildCtl`: `begin(stage, total)` sets `Ctl.stage`, which the
  Activity row shows.
- **Cross-platform:** never use `std::os::unix`. Use `crate::util::FileExt` (`read_at`,
  `read_exact_at`, `write_all_at`), which maps to pread/pwrite or seek_read/seek_write. Wrap
  OS-specific GUI actions (xdg-open/D-Bus vs Explorer, fontconfig vs Windows\Fonts) in
  `#[cfg(windows)]`.
- **Open files:** never hold one handle per output file across a parallel job. Desktop apps often
  get a limit of 1024. Close files when done and cap cached handles per worker.
- **Large reads from a package:** use `build::source::read_mount_parallel` or batched reads
  (MB-sized). Small reads through it re-decode 256 KiB blocks. Sequential consumers buffer with
  a chunked reader (see `Chunked` in image/ufs2.rs, and watch its end-of-buffer condition).
- `kraken::decode_block` turns out-of-bounds panics into `Status::Malformed`; the panic hook in
  both binaries silences panics originating in kraken.rs.
- GUI: egui **0.31** API (`CornerRadius`, `Margin` is i8, `Frame::new()`, `scope_builder`).
  Fonts lack many symbols; only use glyphs known to render (✔ ✖ ⬇ 🔍 🗁 ⟳ ☀ 🌙 · ⚠ •••) or paint
  icons (`widgets::Icon`: Trash, Close, Folder, ChevronDown). `→ ◉ ○ ✕ 🗀` render as boxes.
- GUI testing with clicks: no xdotool here; drive Xvfb with XTest via Python ctypes
  (libXtst `XTestFakeMotionEvent`/`XTestFakeButtonEvent`) and capture with `import -window root`.
  Never `pkill -f`/`pgrep -f` a pattern that also occurs in your own command line: it kills
  the shell.
- License: GPL-3.0-or-later (derived from LibOrbisPkg and ooz via the original engine).

## Missing features

C# class names refer to the decompiled assemblies (namespace in parentheses).

**Source is now available:** the original's real C# source (GUI, `PS5PKGTool.Core`,
`PS5PKGTool.Ffpfsc`, `PS5PKGTool.Ufs2`) is in `../PS5PKGTool`; port sections 3–5 from it rather
than from decompiled output. Only `ProsperoPkgTool.dll` (sections 1–2, MIT, with `.pdb`) still
needs decompiling. Remaining priorities: patch (LIH) packages, GUI passcode entry, then the rest of this list (README.md → "Status and roadmap" is the user-facing summary).

### 1. Package building (done except the items below; see `src/build/`)
Not ported yet: SDK/DRM/title-ID/title overrides (`ProsperoPublisherParamJson`), multi-chunk PlayGo
from a source `playgo-chunk.dat` (`PlayGoChunkReader`, `ProsperoPlayGoChunkBuilder` multi-chunk
path), GP5 projects, AMPR index for exFAT (`AmprIndex`), FFPFSC.
Original notes:
- **`img_create`**: build a debug base package from a source folder or a GP5 project.
  `ProsperoDebugPackageBuilder`, `ProsperoInnerImageAssembler` (inner PFSv2 image),
  `ProsperoPfsv3Writer`, `ProsperoPfscWriter`, `ProsperoOuterPfsBuilder`,
  `ProsperoNapsLayoutBuilder`, `ProsperoNapsPlanGenerator`, `ProsperoNapsMeta`,
  `ProsperoCntBuilder`, `ProsperoCntEntryPolicy`/`Profile`, `ProsperoFihBuilder`,
  `ProsperoSiArchive` (SI ZIP), `ProsperoPlayGoChunkBuilder`, `ProsperoPlayGoRecordBuilder`,
  `TempWorkspace`, `DiskSpaceGuard` (ProsperoPkgTool.Containers); CLI flow in
  `CliApplication.RunInnerImageCreate`. Needs encryption direction of `AesXts`/entry cipher
  (encrypt already exists in crypto.rs) and `ProsperoRsaKeys` / `Keystone` (ProsperoPkgTool.Crypto).
- **Kraken encoder**: `KrakenEncoder`, `KrakenLzEncoder`, `KrakenHuffmanArrayEncoder`,
  `KrakenTuning` (ProsperoPkgTool.Compression). Must round-trip through `kraken.rs`.
- **GP5 projects**: `gp5gen`, `gp5info`, `gp5validate`, `gp5format`, `source-validate`:
  `Gp5Generator`, `Gp5Manifest`, `Gp5Validator`, `Gp5Xml`, `PlayGoProjectFactory`,
  `SourceFolderValidator`, `ProsperoParamReader` (ProsperoPkgTool.Gp5).
- **Fake-signing (`fself`)**: raw ELF to debug SELF. `ProsperoSelfBuilder`, `ProsperoSelfImage`,
  `ProsperoSelfExtInfo`, `FselfOptions`, `ProsperoSdkVersions`, `ProsperoRightSprx` (inject
  debug right.sprx), `ProsperoDebugLicense` (ProsperoPkgTool.Content).
- **Backup to package (`convert`)**: `ProsperoBackupConverter`, `ProsperoBackupConversionOptions`,
  `ProsperoLaunchReadiness` + report, `ModuleLaunchReadiness`, `ProsperoSceSysMedia`
  (icon/pic DDS generation via `ProsperoDdsEncoder` + `ProsperoPngReader`), `ProsperoUcpArchive`.
- Alternative GUI builder backends: `LppBackend`, `LibProsperoPkg12` (loads
  `../LibProsperoPkg12/LibProsperoPkg.dll` 1.2.0, GPL), `SonyDebugPackageBuilder` /
  `SonyDebugPackageCredentials` / `VolumeDebugPackageBuilder` (PS5PKGTool.Core.Builders). The
  Sony variant drives Sony's proprietary `libScePubTools.dll`; **do not port**, only the clean-room
  path.

### 2. Reading gaps in the existing engine
- **Patch (LIH) packages**: payload reconstruction against a base package
  (`ProsperoPackageContent.ReadPatch`, `ProsperoPatchRelocation`,
  `ProsperoPs5InnerImageReader.ReconstructRunEncryptedMount` / `DecryptRunRange` /
  `DecodeSonyCodecFlags`). CLI flag `--ref_pkg_path`. Currently `open_decoded` bails on
  FinalizedPatchDebug.
- **Kraken entropy types**: only raw and Huffman (types 0/2/4) are decoded, same as the
  original. TANS/RLE/advanced-Huffman (`-2` → `UnsupportedEntropy`) are not; port from ooz
  `kraken.cpp` if a package needs them.
- **Full verifier parity**: `ProsperoPackageVerifier` policies (Structural/DebugPackage/
  BuildAcceptance/FullAvailableChecks), `GeneralDigests`, SI ZIP readability, `--strict`.
  verify.rs only has a subset.
- **`compare`**: field-by-field container diff, `ProsperoContainerComparer`.
- **Full PlayGo parsing**: chunks, scenarios, labels, extents, hash table + ficm assignments
  (`PlayGoChunkReader`, ProsperoPkgTool.Gp5; `Ps5PlayGoReader`, Core.Parsers). meta.rs only reads
  the header counts.
- **Package split / merge / image conversion**: `SonyPackageSplit*`, `SonyPackageMerge*`,
  `SonyPackageImageConversion` (PS5PKGTool.Core.Services).
- **Retail decryption** is impossible without console keys; no action.

### 3. Disk images (FFPKG / FFPFSC / exFAT / UFS2), assembly PS5PKGTool.Ffpfsc and PS5PKGTool.Ufs2
- FFPFSC images: `FfpfscImage`, `FfpfscVolume`, `PfscCodec`, `PfscReadStream`,
  `PfscCompressionOptions`, `Ps5ImageFormatProbe`.
- exFAT images: build/edit/verify/repair, `ExfatImage`, `ExfatVolume`, `ExfatImageMaintenance`,
  `ExfatUpcaseTable`, `ExfatAmprPatcher`, `AmprIndex` (AMPR index generation).
- UFS2 images: `Ufs2Image`, `Ufs2ImageCreator`, `Ufs2Volume`, `Ufs2Operations`, `Ufs2Superblock`,
  `Ufs2Inode`, `Ufs1Inode`, `Ufs2FileStream` (UFS2Tool namespace).
- Format conversion between them: `Ps5ImageConversionService`.
- Library readers for these sources: `FfpkgGameReader`, `FfpfscGameReader`,
  `FilesystemImageGameReader`, `GameFileSystem` (Core.Services).

### 4. Metadata parsers (Core.Parsers / Core.Services) used by the original details pane
- Trophies: `Ps5TrophyReader`, `UcpReader`/`UcpWriter`/`UcpArchive` (trophy00.ucp).
- Activities / UDS: `Ps5UdsReader` (uds00.ucp).
- Modules: `Ps5SelfReader` (eboot.bin / .prx SELF headers, authority, SDK), `Ps5ElfHeaderEditor`,
  `Ps5LaunchReadiness`, `Ps5ModuleAuthority`, `Ps5SdkVersions`.
- `Ps5ParamReader` / `Ps5ParamDocument` (full param.json model), `Ps5SiReader` (SI ZIP members),
  `Ps5SystemFileValidator`, `Ps5Crc32C`.
- DDS decoding for icon0/pic0/pic1/pic2 `.dds` previews: `Ps5ImageCodec` (BCnEncoder in the
  original; use a Rust BCn decoder).

### 5. GUI features of the original (PS5PKGTool.Forms.MainForm, ~16k lines) not yet in ps5pkgtool-gui
- ~~Dump folders as library sources~~ done (2026-12-01), along with .ffpkg/.exfat images.
- Details tabs: **Trophies** (bronze/silver/gold lists), **Activities & UDS**, **Modules**
  (inspect eboot.bin and modules, fake-sign modules), **Chunks / PlayGo**, **Keystone / NP**,
  **Artwork** gallery (all pics incl. DDS), File chunks view.
- Library: group by title / title ID / category / region / source; column layouts and saved
  views (`SavedLibraryView`, `AppStateStore`); **Find duplicates**; **Export library CSV**;
  **Copy title / ID / filename**; **Rename** using format tokens (`Ps5RenameFormatter`, `Ps5RenameTokens`);
  **Move to folder** (`LibraryFileMover`); **Delete package to trash**; Open Recent;
  library cache between runs (rescan is currently always live).
- Builder UI: package type, compression/Kraken level/threads, passcode, deterministic build,
  min-free-space %, AMPR, inject debug right.sprx, fake-sign modules (`SettingsForm`, task plans
  in `PackageTaskPlans` / `PackageTaskQueue` / `QueuedPackageTask`).
- Editors: **FFPKG editor** (`FfpkgEditorForm`), **exFAT editor** (`ExfatEditorForm`),
  **Convert image** (`ConvertImageForm`), file preview window, text report export.
- Task queue extras: filters, follow running, clear successful, log panel with auto-scroll,
  open log folder (`Logger`).
- **Passcode entry** in the GUI (engine supports `--passcode`; GUI always uses the default zeros).
- Settings dialog (`AppSettings`, `AppSettingsNormalizer`), update checker (`UpdateChecker`,
  points at the author's GitHub; probably skip), About dialog, shell integration
  (`ShellIntegration`: file association; equivalent is a MIME type + `.desktop` entry).
- Disk-space pre-checks before extraction/build (`Ps5DiskSpace`).

### 6. Engineering debt
- No automated tests with real data; add fixtures (a small self-built FPKG once `img_create`
  exists) and parity tests against the .NET reference.
- The GUI was only exercised under Xvfb/X11; verify on Wayland, including the xdg-portal file
  dialogs.
- `MountReader` cache is a simple 8-entry FIFO; previewing large files reads only the head.
- Remove or feature-gate the `PS5PKGTOOL_*` screenshot hook before any release build.
