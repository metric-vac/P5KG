//! One window per user: a second launch (double-clicking another .pkg, say) hands its paths to
//! the running P5KG over a local socket and exits, and that window opens them.
//!
//! Protocol: one UTF-8 path per line, then EOF. An empty message just raises the window.

use interprocess::local_socket::{ListenerOptions, Name, Stream, prelude::*};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

pub use interprocess::local_socket::Listener;

fn name() -> std::io::Result<Name<'static>> {
    #[cfg(windows)]
    {
        use interprocess::local_socket::GenericNamespaced;
        let user = std::env::var("USERNAME").unwrap_or_default();
        format!("p5kg-gui-{user}").to_ns_name::<GenericNamespaced>()
    }
    #[cfg(not(windows))]
    {
        use interprocess::local_socket::GenericFilePath;
        // The per-user runtime dir (mode 0700); the cache dir if there is none.
        let dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(PathBuf::from).or_else(dirs::cache_dir).unwrap_or_else(std::env::temp_dir);
        dir.join("p5kg-gui.sock").to_fs_name::<GenericFilePath>()
    }
}

/// Hands `paths` to a running P5KG. True if one took them (this process should then exit).
pub fn forward(paths: &[PathBuf]) -> bool {
    // A path that is not UTF-8 cannot be sent; open it in a window of its own instead.
    let Some(lines) = paths.iter().map(|p| std::path::absolute(p).ok()?.to_str().map(str::to_string)).collect::<Option<Vec<_>>>() else {
        return false;
    };
    let Ok(name) = name() else { return false };
    let Ok(mut conn) = Stream::connect(name) else { return false };
    let mut msg = String::new();
    for l in lines {
        msg.push_str(&l);
        msg.push('\n');
    }
    conn.write_all(msg.as_bytes()).and_then(|_| conn.flush()).is_ok()
}

/// Becomes the window that later launches hand their paths to. None if the name cannot be taken
/// (then every launch simply opens its own window, as before).
pub fn listen() -> Option<Listener> {
    let name = name().ok()?;
    // try_overwrite replaces a socket file left behind by a P5KG that crashed: `forward` has
    // already found that nothing answers on it.
    ListenerOptions::new().name(name).try_overwrite(true).create_sync().ok()
}

/// Serves `listener` on a thread: each launch's paths go to `on_open`.
pub fn serve(listener: Listener, on_open: impl Fn(Vec<PathBuf>) + Send + 'static) {
    std::thread::Builder::new()
        .name("p5kg-instance".into())
        .spawn(move || {
            for conn in listener.incoming().flatten() {
                let paths: Vec<PathBuf> = BufReader::new(conn).lines().map_while(Result::ok).filter(|l| !l.is_empty()).map(PathBuf::from).collect();
                on_open(paths);
            }
        })
        .ok();
}
