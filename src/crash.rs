//! Crash reports: when P5KG panics, a text report (version, OS, message, location, backtrace)
//! goes to the user's data folder, so a bug report can carry it, even from the Windows GUI,
//! which has no console. The user's home folder is written as `~` in it.
//!
//! The Kraken decoders turn out-of-bounds panics on corrupt data into errors; those panics are
//! expected and stay silent.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const ISSUES: &str = "https://github.com/metric-vac/P5KG/issues";
/// Reports written per run, and kept in the folder, at most.
const PER_RUN: usize = 5;
const KEEP: usize = 20;

static LAST: Mutex<Option<PathBuf>> = Mutex::new(None);
static WRITTEN: AtomicUsize = AtomicUsize::new(0);

/// Where reports go: ~/.local/share/P5KG/crash-reports, %LOCALAPPDATA%\P5KG\crash-reports,
/// or `P5KG_CRASH_DIR` when set.
pub fn reports_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("P5KG_CRASH_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    Some(dirs::data_local_dir()?.join("P5KG").join("crash-reports"))
}

/// Installs the panic hook. `app` names the binary in reports ("ps5pkgtool", "ps5pkgtool-gui").
pub fn install_hook(app: &'static str) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if info.location().is_some_and(|l| l.file().contains("kraken")) {
            return;
        }
        default_hook(info);
        if let Some(path) = write_report(app, info) {
            eprintln!("P5KG crashed. A crash report was saved to {}\nPlease attach it to an issue: {ISSUES}", path.display());
            if let Ok(mut last) = LAST.lock() {
                *last = Some(path);
            }
        }
    }));
}

/// The report the most recent panic wrote, if any.
pub fn last_report() -> Option<PathBuf> {
    LAST.lock().ok()?.clone()
}

/// Runs `f`, turning a panic into an error that points at the crash report (for background
/// jobs, which otherwise die silently and leave their task "running").
pub fn catch<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(payload) => {
            let what = payload_text(payload.as_ref());
            let report = match last_report() {
                Some(p) => format!(" A crash report was saved to {}; please attach it to an issue at {ISSUES}", p.display()),
                None => format!(" Please report it at {ISSUES}"),
            };
            Err(anyhow::anyhow!("P5KG hit an internal error ({what}).{report}"))
        }
    }
}

fn payload_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "unknown panic".into())
}

fn write_report(app: &str, info: &std::panic::PanicHookInfo<'_>) -> Option<PathBuf> {
    if WRITTEN.fetch_add(1, Ordering::Relaxed) >= PER_RUN {
        return None;
    }
    let dir = reports_dir()?;
    std::fs::create_dir_all(&dir).ok()?;
    prune(&dir);
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let path = dir.join(format!("crash-{secs}-{}-{}.txt", std::process::id(), WRITTEN.load(Ordering::Relaxed)));
    let thread = std::thread::current();
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let text = format!(
        "P5KG crash report\n\
         Please attach this file to an issue at {ISSUES}\n\
         (Your home folder is shown as ~. Check the paths below before sharing.)\n\n\
         app:       {app} {}\n\
         os:        {} {}\n\
         time:      {secs} (Unix seconds)\n\
         thread:    {}\n\
         message:   {}\n\
         location:  {}\n\
         command:   {}\n\n\
         backtrace:\n{}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        thread.name().unwrap_or("unnamed"),
        payload_text(info.payload()),
        info.location().map(|l| l.to_string()).unwrap_or_default(),
        args.join(" "),
        std::backtrace::Backtrace::force_capture(),
    );
    std::fs::write(&path, scrub_home(&text)).ok()?;
    Some(path)
}

/// Writes the home folder as `~`, in every form it shows up in: as is, with `/` separators, and
/// on Windows its 8.3 short form too (`C:\Users\JOHNSM~1`), which still carries the user name.
fn scrub_home(text: &str) -> String {
    let Some(home) = dirs::home_dir() else { return text.to_string() };
    #[cfg(windows)]
    let short = short_path(&home);
    #[cfg(not(windows))]
    let short = None;
    let forms: Vec<String> = std::iter::once(home.display().to_string()).chain(short).collect();
    let mut out = text.to_string();
    for form in forms.iter().flat_map(|f| [f.clone(), f.replace('\\', "/")]) {
        if form.len() > 1 {
            out = replace_path(&out, &form, "~");
        }
    }
    out
}

/// `text` with `from` replaced by `to`: ignoring ASCII case on Windows, where paths do.
fn replace_path(text: &str, from: &str, to: &str) -> String {
    if !cfg!(windows) {
        return text.replace(from, to);
    }
    // ASCII lowercasing keeps every byte where it was, so positions carry over.
    let (hay, needle) = (text.to_ascii_lowercase(), from.to_ascii_lowercase());
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(i) = hay[at..].find(&needle) {
        out.push_str(&text[at..at + i]);
        out.push_str(to);
        at += i + needle.len();
    }
    out.push_str(&text[at..]);
    out
}

/// The 8.3 short form of `p`, when the volume keeps one and it differs.
#[cfg(windows)]
fn short_path(p: &Path) -> Option<String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
    }
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated; `buf` holds `buf.len()` u16s.
    let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let short = std::ffi::OsString::from_wide(&buf[..n]).to_string_lossy().into_owned();
    (short != p.display().to_string()).then_some(short)
}

/// Keeps the newest [`KEEP`] reports.
fn prune(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut reports: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("crash-"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    if reports.len() < KEEP {
        return;
    }
    reports.sort();
    for (_, p) in &reports[..reports.len() + 1 - KEEP] {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_panic_in_a_job_becomes_an_error() {
        let r: anyhow::Result<()> = super::catch(|| panic!("boom"));
        let e = r.unwrap_err().to_string();
        assert!(e.contains("internal error (boom)"), "{e}");
        assert_eq!(super::catch(|| Ok(7)).unwrap(), 7);
    }

    #[test]
    fn home_is_scrubbed() {
        let Some(home) = dirs::home_dir() else { return };
        let s = super::scrub_home(&format!("open {}/Games/x.pkg", home.display()));
        assert_eq!(s, "open ~/Games/x.pkg");
    }

    /// The short form a Windows path can take is written as `~` too.
    #[cfg(windows)]
    #[test]
    fn short_home_is_scrubbed() {
        let Some(home) = dirs::home_dir() else { return };
        let Some(short) = super::short_path(&home) else { return };
        let s = super::scrub_home(&format!(r"open {short}\AppData\Local\Temp\x.pkg"));
        assert_eq!(s, r"open ~\AppData\Local\Temp\x.pkg");
    }

    #[test]
    fn path_replacement_follows_the_platform_case_rules() {
        let s = super::replace_path(r"a C:\Users\Ann\x and c:\users\ann\y", r"C:\Users\Ann", "~");
        if cfg!(windows) {
            assert_eq!(s, r"a ~\x and ~\y");
        } else {
            assert_eq!(s, r"a ~\x and c:\users\ann\y");
        }
    }
}
