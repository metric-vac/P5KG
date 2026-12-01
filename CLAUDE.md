# CLAUDE.md — P5KG (ps5pkgtool), Rust port of "PS5 PKG Tool" v1.3.0

Native Linux reimplementation of `../PS5 PKG Tool.exe` (SvenGDK, .NET 10 WPF single-file app).
The read / inspect / verify / extract path is done; the rest of the original is listed in
**Missing features** below, each with the decompiled C# class to port from.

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
    tree.rs         sources -> file list (dump folder; .pkg = /uroot files + CNT sce_sys entries)
    source.rs       SrcFile/Source (disk, memory, package mount range, image extents)
    mod.rs          FPKG build orchestration (ProsperoDebugPackageBuilder file-backed path + Core wrapper)
    kenc.rs         Kraken encoder (KrakenLzEncoder + KrakenHuffmanArrayEncoder), Effort presets
    inner.rs        inner PFSv2 image (ProsperoInnerImageAssembler) + PFSv3 metadata container
    napsw.rs        naps_pkg_layout.dat writer (NapsPlanGenerator + NapsLayoutBuilder)
    outerw.rs       outer PFS writer (ProsperoOuterPfsBuilder.BuildForPackageToFile)
    cnt.rs          CNT, RSA (deterministic PKCS#1 + MT19937), keystone, entry AES-CBC, FIH header
    si.rs           SI ZIP (naps_meta_18/300, playgo-chunk.crc), PlayGo single-chunk/hash/ficm
    media.rs        param.json, sce_sys -> CNT media (+PNG->BC7 DDS), fake SELF, UCP repair
    keys/           RSA moduli, right.sprx, exFAT up-case table (from ProsperoPkgTool.dll / Ffpfsc)
    image/exfat.rs  exFAT writer (ExfatImage, byte-identical) + reader
    image/ufs2.rs   UFS2/FFPKG writer (Ufs2ImageCreator newfs+populate+patch, single pass) + reader
src/main.rs         CLI `ps5pkgtool` (clap)
src/bin/ps5pkgtool-gui/  GUI (eframe/egui 0.31): main.rs app+panels, views.rs tabs/actions,
                    widgets.rs styled widgets, theme.rs palette/fonts, work.rs background jobs
packaging/          .desktop, SVG icon, install.sh (user-local install)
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
use a throwaway XDG dir so the user's real library settings are not touched:

```sh
XDG_DATA_HOME=/tmp/x XDG_CONFIG_HOME=/tmp/x WAYLAND_DISPLAY= PS5PKGTOOL_SHOT=out.png \
  PS5PKGTOOL_TAB=files|meta|entries|verify|extract PS5PKGTOOL_PICK=<inner path substring> \
  [PS5PKGTOOL_LIGHT=1] [PS5PKGTOOL_OUT=<dir> PS5PKGTOOL_NOWAIT=1] \
  xvfb-run -a -s "-screen 0 1440x900x24" target/release/ps5pkgtool-gui <pkg>
```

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
- `kraken::decode_block` turns out-of-bounds panics into `Status::Malformed`; the panic hook in
  both binaries silences panics originating in kraken.rs.
- GUI: egui **0.31** API (`CornerRadius`, `Margin` is i8, `Frame::new()`, `scope_builder`).
  Fonts lack many symbols; only use glyphs known to render (✔ ✖ ⬇ 🔍 🗁 ⟳ ☀ 🌙 ·) or paint icons.
- License: GPL-3.0-or-later (derived from LibOrbisPkg and ooz via the original engine).

## Missing features

C# class names refer to the decompiled assemblies (namespace in parentheses).

**Source is now available:** the original's real C# source (GUI, `PS5PKGTool.Core`,
`PS5PKGTool.Ffpfsc`, `PS5PKGTool.Ufs2`) is in `../PS5PKGTool`; port sections 3–5 from it rather
than from decompiled output. Only `ProsperoPkgTool.dll` (sections 1–2, MIT, with `.pdb`) still
needs decompiling. Remaining priorities: patch (LIH) packages, dump folders as library sources,
GUI passcode entry, then the rest of this list (README.md → "Status and roadmap" is the user-facing summary).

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
- **Dump folders** (unpacked games) as library sources: `Ps5DumpLocator`, `Ps5LibraryScanner`,
  "Open Dump Folder…".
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
