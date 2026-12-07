//! Makes P5KG the app that opens PS5 .pkg files (double-click in the file manager), for the
//! current user only, with no admin rights.
//!
//! Linux: the `application/x-ps5-pkg` MIME type (packaging/ps5pkgtool-mime.xml tells PS5
//! packages from macOS .pkg installers by their header), the .desktop entry, and the default
//! application for that type. Windows: a per-user `P5KG.pkg` ProgID for `.pkg`.

use anyhow::{Context, Result};

/// What happened, for the toast.
pub enum Outcome {
    Done,
    /// Windows keeps the user's own earlier choice; P5KG is now offered and the user picks it.
    #[cfg_attr(not(windows), allow(dead_code))]
    ConfirmInWindows,
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    const DESKTOP_ID: &str = "ps5pkgtool.desktop";
    const MIME: &str = "application/x-ps5-pkg";
    const MIME_XML: &str = include_str!("../../../packaging/ps5pkgtool-mime.xml");
    const ICON_SVG: &str = include_str!("../../../packaging/ps5pkgtool.svg");
    const DESKTOP: &str = include_str!("../../../packaging/ps5pkgtool.desktop");

    fn write_if_changed(path: &Path, data: &str) -> Result<()> {
        if std::fs::read_to_string(path).ok().as_deref() == Some(data) {
            return Ok(());
        }
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))
    }

    fn run(cmd: &str, args: &[&str]) -> Result<()> {
        let st = Command::new(cmd).args(args).status().with_context(|| format!("running {cmd} (is it installed?)"))?;
        anyhow::ensure!(st.success(), "{cmd} failed ({st})");
        Ok(())
    }

    pub fn is_default() -> bool {
        Command::new("xdg-mime")
            .args(["query", "default", MIME])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == DESKTOP_ID)
    }

    pub fn register() -> Result<Outcome> {
        let data = dirs::data_dir().context("no data directory (~/.local/share)")?;
        let apps = data.join("applications");
        // Keep a .desktop entry from install.sh or a distro package; otherwise add one that
        // starts this very binary (a release archive run in place).
        let have_desktop = apps.join(DESKTOP_ID).exists()
            || std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into()).split(':').any(|d| Path::new(d).join("applications").join(DESKTOP_ID).exists());
        if !have_desktop {
            let exe = std::env::current_exe().context("finding P5KG's own path")?;
            let exe = exe.to_str().context("P5KG's path is not UTF-8")?;
            // Desktop Entry quoting: the path in double quotes, with ", `, $ and \ escaped.
            let quoted = format!("\"{}\"", exe.replace('\\', "\\\\\\\\").replace('"', "\\\\\"").replace('`', "\\\\`").replace('$', "\\\\$"));
            let entry = DESKTOP.replace("Exec=ps5pkgtool-gui %F", &format!("Exec={quoted} %F"));
            write_if_changed(&apps.join(DESKTOP_ID), &entry)?;
        }
        let icons = data.join("icons/hicolor/scalable");
        write_if_changed(&icons.join("apps/ps5pkgtool.svg"), ICON_SVG)?;
        write_if_changed(&icons.join("mimetypes/application-x-ps5-pkg.svg"), ICON_SVG)?;
        write_if_changed(&data.join("mime/packages/ps5pkgtool.xml"), MIME_XML)?;

        let mime_dir = data.join("mime");
        run("update-mime-database", &[mime_dir.to_str().context("data path is not UTF-8")?])?;
        let _ = run("update-desktop-database", &[apps.to_str().unwrap_or_default()]);
        let _ = run("gtk-update-icon-cache", &["-q", data.join("icons/hicolor").to_str().unwrap_or_default()]);
        run("xdg-mime", &["default", DESKTOP_ID, MIME])?;
        Ok(Outcome::Done)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, RegType};

    const PROG_ID: &str = "P5KG.pkg";

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHChangeNotify(event: i32, flags: u32, item1: *const core::ffi::c_void, item2: *const core::ffi::c_void);
    }

    /// The ProgID Explorer actually uses for .pkg: the user's own choice wins over Classes.
    fn current_prog_id() -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        hkcu.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.pkg\UserChoice", KEY_READ)
            .and_then(|k| k.get_value::<String, _>("ProgId"))
            .ok()
            .or_else(|| hkcu.open_subkey(r"Software\Classes\.pkg").and_then(|k| k.get_value::<String, _>("")).ok())
    }

    pub fn is_default() -> bool {
        current_prog_id().as_deref() == Some(PROG_ID)
    }

    pub fn register() -> Result<Outcome> {
        let exe = std::env::current_exe().context("finding P5KG's own path")?;
        let exe = exe.to_string_lossy();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let classes = hkcu.create_subkey(r"Software\Classes").context("opening HKCU\\Software\\Classes")?.0;

        let (prog, _) = classes.create_subkey(PROG_ID)?;
        prog.set_value("", &"PS5 package")?;
        prog.create_subkey("DefaultIcon")?.0.set_value("", &format!("\"{exe}\",0"))?;
        prog.create_subkey(r"shell\open")?.0.set_value("FriendlyAppName", &"P5KG")?;
        prog.create_subkey(r"shell\open\command")?.0.set_value("", &format!("\"{exe}\" \"%1\""))?;

        let (ext, _) = classes.create_subkey(".pkg")?;
        ext.set_value("", &PROG_ID)?;
        let none = winreg::RegValue { vtype: RegType::REG_NONE, bytes: Vec::new().into() };
        ext.create_subkey("OpenWithProgids")?.0.set_raw_value(PROG_ID, &none)?;

        let (app, _) = classes.create_subkey(r"Applications\ps5pkgtool-gui.exe")?;
        app.set_value("FriendlyAppName", &"P5KG")?;
        app.create_subkey("SupportedTypes")?.0.set_value(".pkg", &"")?;
        app.create_subkey(r"shell\open\command")?.0.set_value("", &format!("\"{exe}\" \"%1\""))?;

        // SHCNE_ASSOCCHANGED, SHCNF_IDLIST: Explorer reloads its associations.
        unsafe { SHChangeNotify(0x0800_0000, 0, core::ptr::null(), core::ptr::null()) };
        Ok(if is_default() { Outcome::Done } else { Outcome::ConfirmInWindows })
    }
}

pub use imp::{is_default, register};
