# P5KG

**A fast, native PS5 package tool for Linux and Windows.** Browse, verify and extract PS5
debug packages (FPKG), and convert games between dump folders, FPKG packages and
`.ffpkg` / `.exfat` game images, with no .NET, Wine or Sony tools needed.

P5KG is a Rust rewrite of [PS5 PKG Tool](https://github.com/pearlxcore/PS5PKGTool) and its
clean-room ProsperoPkgTool engine. It runs as a desktop app (`ps5pkgtool-gui`) or from the
command line (`ps5pkgtool`). Both are single self-contained programs.

> **This is not software for obtaining free PS5 games.** It works with packages and dumps you
> already have. Retail packages stay encrypted (console keys are not available).

> **Still young.** FPKGs converted by P5KG install and launch on a jailbroken PS5 (tested with
> Nine Sols and Sifu). `.ffpkg` and `.exfat` images pass the original tool's verifiers and `fsck`
> but have not been tried on a console yet. Keep backups and use the output at your own risk.

![Overview](docs/screenshots/overview.png)

## Contents

- [Features](#features)
- [Download and install](#download-and-install)
  - [Windows](#windows)
  - [Linux](#linux)
- [Using the app](#using-the-app)
- [Converting games](#converting-games)
- [Command line](#command-line)
- [Building from source](#building-from-source)
- [Performance](#performance)
- [Status and roadmap](#status-and-roadmap)
- [Credits and license](#credits-and-license)

## Features

- **Library.** Add folders (scanned recursively) or open and drag-drop `.pkg` files. Search by
  title, title ID or content ID; icons and artwork come from the package.
- **Package details.** Title and `param.json` info, payload size and compression ratio, segment
  layout and a one-click **Verify** report: outer PFS integrity, the NAPS block map, and a test
  decode of every compressed block.
- **File browser.** Explore the game inside a package, preview images, text and hex, and
  extract one file, one folder or everything.
- **Convert game.** Turn a dump folder, `.pkg`, `.exfat` or `.ffpkg` into:
  - an **FPKG** (installable debug package) with your choice of compression: **Fast
    (recommended)**, **Balanced**, **Smallest**, or **Stored** (no compression, the game's own size);
  - a **game image**: `.ffpkg` (UFS2), `.exfat`, or both.
- **System entries.** List and export the package's `sce_sys` entries (param.json, icons,
  trophies, npbind, ...).
- **Fast.** Every block is decrypted and decompressed once, on all CPU cores. Extracting a 9 GB
  package takes about 13 s instead of 52 s in the original.
- Dark and light themes, native file dialogs, background tasks with progress, ETA and cancel.

## Download and install

Get the latest version from the **[Releases page](../../releases/latest)**:

| System | File |
|---|---|
| Windows 10/11 (64-bit) | `P5KG-<version>-windows-x86_64.zip` |
| Linux (64-bit, glibc 2.35 or newer: Ubuntu 22.04+, Debian 12+, Fedora 36+, Arch, ...) | `P5KG-<version>-linux-x86_64.tar.gz` |

Each download has a matching `.sha256` file if you want to check it.

### Windows

1. Download `P5KG-<version>-windows-x86_64.zip` from the
   [Releases page](../../releases/latest).
2. Right-click the zip, choose **Extract All...**, and pick a folder such as
   `C:\Tools\P5KG`.
3. Open the folder and double-click **`ps5pkgtool-gui.exe`** to start the app.
   - Windows may show "Windows protected your PC" because the program is not code-signed.
     Click **More info**, then **Run anyway**.
4. Optional: right-click `ps5pkgtool-gui.exe`, choose **Send to > Desktop (create shortcut)**,
   or pin it to Start.

**Command line on Windows.** Open PowerShell in the extracted folder (Shift + right-click in
the folder, then **Open PowerShell window here**) and run:

```powershell
.\ps5pkgtool.exe --help
.\ps5pkgtool.exe info "D:\Games\MyGame.pkg"
.\ps5pkgtool.exe convert "D:\Games\MyGame.pkg" "D:\Games\MyGame.ffpkg"
```

To call `ps5pkgtool` from any folder, add the P5KG folder to your PATH: **Start > "Edit the
system environment variables" > Environment Variables > Path > Edit > New**, paste the folder
path, then open a new terminal.

No other software is needed. To uninstall, delete the folder.

### Linux

1. Download `P5KG-<version>-linux-x86_64.tar.gz` from the
   [Releases page](../../releases/latest), or from a terminal:

   ```sh
   # replace v0.1.0 with the latest version
   curl -LO https://github.com/metric-vac/P5KG/releases/download/v0.1.0/P5KG-v0.1.0-linux-x86_64.tar.gz
   ```

2. Extract it and run the installer:

   ```sh
   tar -xzf P5KG-v0.1.0-linux-x86_64.tar.gz
   cd P5KG-v0.1.0-linux-x86_64
   ./install.sh
   ```

   This puts `ps5pkgtool` and `ps5pkgtool-gui` in `~/.local/bin` and adds **P5KG** to your
   application menu. Nothing is installed system-wide and no root access is needed.

3. Start **P5KG** from the app menu, or run `ps5pkgtool-gui` in a terminal.

If `ps5pkgtool` is not found in a terminal, `~/.local/bin` is not on your PATH yet. Add this
line to `~/.bashrc` (or `~/.zshrc`) and open a new terminal:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

**Without installing.** You can also run the programs straight from the extracted folder:
`./ps5pkgtool-gui` or `./ps5pkgtool --help`.

**Requirements.** A desktop session (X11 or Wayland) with OpenGL for the app. The CLI runs
anywhere, including servers and SSH sessions. File dialogs use the XDG desktop portal, which
GNOME, KDE and most desktops already ship (package `xdg-desktop-portal` plus
`xdg-desktop-portal-gtk` or `-kde`).

**Uninstall:** run `./uninstall.sh` from the extracted folder.

## Using the app

![File browser](docs/screenshots/files.png)

1. **Open a package** (`+ Open package`), drag `.pkg` files onto the window, or click
   **Add folder** to add a whole folder of packages to the library.
2. Select a game in the library to see its details. The tabs at the top switch between
   **Overview**, **Files**, **param.json** and **System entries**.
3. **Extract game** writes the whole game to a folder you choose, including `sce_sys/param.json`
   and the other system files a package keeps in its system entries, so the folder is a
   complete game. In **Files** you can extract single files or folders, or preview them.
4. **Verify** checks the package's integrity and decodes every block.
5. Long jobs appear in the **Activity** bar at the bottom with progress, speed, time left and a
   **Cancel** button.

## Converting games

![Convert dialog](docs/screenshots/convert.png)

Click **Convert game** in the top bar (or **Convert** on a selected package):

1. **Source:** choose a **Dump folder...** or a **Package or image...** (`.pkg`, `.exfat`,
   `.ffpkg`). The selected package is filled in for you.
2. **Convert to:**
   - **FPKG:** pick the compression.

     | Option | What you get |
     |---|---|
     | **Fast (recommended)** | Quickest build; the package is a few percent larger |
     | Balanced | A few percent smaller, about 4x slower (the original builder's settings) |
     | Smallest | Deepest search, slowest build |
     | Stored | No compression: the package is the size of the game itself |

   - **Game image:** tick **.ffpkg (UFS2)**, **.exfat**, or both.
3. **Save to:** by default the output goes next to the source. Click **Change...** to pick
   another folder.
4. Click **Convert**. Progress and the current step appear in the Activity bar.

**Things to know**

- An FPKG needs `sce_sys/param.json`. Converting from a `.pkg` always works. A dump folder must
  include `sce_sys/param.json`; the dialog warns you if it is missing. A folder written by
  **Extract game** (or `ps5pkgtool extract <pkg> <dir>`) already has it.
- FPKGs are built with [PS5Upload](https://github.com/phantomptr/ps5upload)'s packaging
  pipeline (vendored in `vendor/`), which makes packages the console installs and launches:
  a plaintext outer image, a native block layout, a debug license and launch-safe `param.json`.
  Packages made by P5KG 0.1.0 do not launch (error CE-100096-6); convert them again.
- Raw ELF modules are fake-signed automatically, and already signed ones get the package's
  content id.
- Converting needs free disk space for the output.
- File names must be ASCII (a limit of the PS5 file systems).

## Command line

```
ps5pkgtool convert <source> [output] [options]   convert a dump folder, .pkg, .exfat or .ffpkg
    --to fpkg|exfat|ffpkg                         target (default: from the output extension)
    --compression fast|balanced|smallest|stored   FPKG compression (default: fast)
    --content-id <ID>      override the content ID from param.json
    --legacy-writer        use P5KG 0.1.0's own FPKG writer (its packages do not launch)
    --force                overwrite an existing output file

ps5pkgtool info     <pkg>                  header, segments, param.json, NAPS map, inner PFS, PlayGo
ps5pkgtool verify   <pkg>                  integrity checks + decode every block
ps5pkgtool ls       <pkg> [--path sce_sys]  list files
ps5pkgtool extract  <pkg> <outdir>         extract the whole game (with its sce_sys entries)
ps5pkgtool extract  <pkg>:eboot.bin out.bin   one file      (also <pkg>:sce_module outdir for a folder)
ps5pkgtool extract  <pkg> mount.img --mount   uncompressed inner PFS image
ps5pkgtool entries  <pkg>                  list sce_sys (CNT) entries
ps5pkgtool entry-extract <pkg> <dir> [--id 0x2000 ...]   export sce_sys entries
ps5pkgtool param    <pkg>                  print param.json / param.sfo
ps5pkgtool decrypt  <pkg> [--out pfs_image.dat]   decrypt the outer PFS
ps5pkgtool detect | validate <pkg>         package type / structural validation
```

Global options: `-j/--threads N`, `-q/--quiet`. Commands that read the payload accept
`--passcode <32 chars>` (default: 32 zeros, as fake packages use).

Examples:

```sh
# package -> FPKG with the smallest output
ps5pkgtool convert MyGame.pkg MyGame-small.pkg --compression smallest

# dump folder -> both image formats
ps5pkgtool convert ./PPSA01234-app ./PPSA01234.ffpkg
ps5pkgtool convert ./PPSA01234-app ./PPSA01234.exfat

# image -> FPKG (output next to the source, named after it)
ps5pkgtool convert MyGame.exfat --to fpkg
```

## Building from source

You need [Rust](https://rustup.rs) 1.85 or newer (edition 2024).

**Linux**

```sh
git clone https://github.com/metric-vac/P5KG.git
cd P5KG
cargo build --release
./packaging/install.sh        # optional: install into ~/.local (builds first if needed)
```

Binaries end up in `target/release/`. No extra system libraries are needed to build; a C
compiler (gcc or clang) must be present, as for most Rust projects.

**Windows**

1. Install the [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
   with the **Desktop development with C++** workload.
2. Install Rust from [rustup.rs](https://rustup.rs) (`rustup-init.exe`, default options).
3. In PowerShell:

   ```powershell
   git clone https://github.com/metric-vac/P5KG.git
   cd P5KG
   cargo build --release
   ```

   The programs are `target\release\ps5pkgtool.exe` and `target\release\ps5pkgtool-gui.exe`.

**Cross-compiling Windows binaries from Linux:** `rustup target add x86_64-pc-windows-gnu`,
install MinGW-w64 (e.g. `mingw64-gcc` on Fedora, `gcc-mingw-w64-x86-64` on Debian/Ubuntu),
then `cargo build --release --target x86_64-pc-windows-gnu`.

Run the tests with `cargo test --release`.

## Performance

Measured on Sifu (a 9 GB Kraken FPKG with 19.5 GB of game data, 114 files) on a 24-core PC:

| Task | Original PS5 PKG Tool | P5KG |
|---|---:|---:|
| Extract the whole game | 52.5 s | 12.7 s |
| Decode / verify every block | 48.5 s | 2.5 s |
| `info` | 0.15 s | 0.01 s |
| Dump folder to `.exfat` | | 10 s |
| Dump folder to `.ffpkg` | | 26 s |

Building an FPKG, measured on Nine Sols (a 3.5 GB package holding 26.7 GB of game data) on the
same PC:

| Compression | Time | Package |
|---|---:|---:|
| Fast | 37 s | 3.38 GiB |
| Balanced | 160 s | 3.26 GiB |

Reading, verifying and extracting use tens of megabytes whatever the package size. Building an
FPKG uses up to about 1 GB.

How the output was checked against the original tool:

- Extracted files are byte-identical to the original's extraction.
- An FPKG built from a folder contains an inner file system that is byte-identical to the one
  the original `img_create` builds, and the original `img_verify` passes on P5KG's packages.
- `.exfat` images are byte-identical to the original's and `fsck.exfat` reports them clean.
- `.ffpkg` images pass the original UFS2 verifier with 0 fsck errors and 0 warnings and the same
  content manifest as the source.

## Status and roadmap

Done: reading, verifying and extracting debug packages; building FPKGs; creating and reading
`.exfat` and `.ffpkg` images; conversion between all of these.

Not done yet:

- Patch / update packages (they need their base package to reconstruct the payload).
- Dump folders as library entries, passcode entry in the app.
- SDK / DRM / title overrides and multi-chunk PlayGo when building packages (a single-chunk
  PlayGo layout is generated).
- AMPR index for exFAT images, FFPFSC images, in-place image editing, GP5 projects.
- Trophies, modules/SELF info and artwork tabs.

Not planned: retail package decryption (needs console keys) and Sony's proprietary
`libScePubTools` backend.

## Credits and license

P5KG is licensed under the **GNU GPL v3.0 or later** (see [LICENSE](LICENSE)).

It builds on the work of:

- **pearlxcore**: [PS5 PKG Tool](https://github.com/pearlxcore/PS5PKGTool) (GPL-3.0) and the
  ProsperoPkgTool engine (MIT);
- **SvenGDK**: UFS2Tool (BSD-2-Clause), the basis of the FFPKG writer;
- **maxton**: LibOrbisPkg (GPL-3.0); **Powzix**: ooz Kraken decoder (GPL-3.0).
- **phantomptr**: [PS5Upload](https://github.com/phantomptr/ps5upload) (GPL-3.0), whose FPKG
  pipeline P5KG builds packages with.

Their license notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). P5KG is not
affiliated with Sony Interactive Entertainment. PlayStation and PS5 are trademarks of Sony
Interactive Entertainment Inc.
