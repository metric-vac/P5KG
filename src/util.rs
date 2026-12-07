use anyhow::{Result, bail};
use std::fs::File;

/// Positional file I/O that works on Linux (pread/pwrite) and Windows (seek_read/seek_write).
/// Callers never share a cursor, so concurrent use from several threads is safe on both.
pub trait FileExt {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize>;
    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<usize>;
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
        while !buf.is_empty() {
            match self.read_at(buf, offset) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "failed to fill whole buffer")),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn write_all_at(&self, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
        while !buf.is_empty() {
            match self.write_at(buf, offset) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "failed to write whole buffer")),
                Ok(n) => {
                    buf = &buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl FileExt for File {
    #[cfg(unix)]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, buf, offset)
    }
    #[cfg(unix)]
    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(self, buf, offset)
    }
    #[cfg(windows)]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(self, buf, offset)
    }
    #[cfg(windows)]
    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<usize> {
        std::os::windows::fs::FileExt::seek_write(self, buf, offset)
    }
}

#[inline]
pub fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
#[inline]
pub fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
#[inline]
pub fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
#[inline]
pub fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes(b[o..o + 2].try_into().unwrap())
}
#[inline]
pub fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
#[inline]
pub fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

/// Positional read that fills the whole buffer (thread-safe, no shared cursor).
pub fn read_at(f: &File, offset: u64, buf: &mut [u8]) -> Result<()> {
    match f.read_exact_at(buf, offset) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            bail!("unexpected end of file reading 0x{:X} bytes at 0x{:X}", buf.len(), offset)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.2} {}", U[i]) }
}

/// Refuses up front when the volume that will hold `dest` (a file or folder, created or not)
/// has less room than `needed` bytes plus a margin (1% and 64 MiB), instead of filling the disk
/// and failing partway. `reclaimed` is what the job frees by overwriting existing files.
/// Does nothing where the platform does not report free space.
pub fn ensure_space(dest: &std::path::Path, needed: u64, reclaimed: u64) -> Result<()> {
    let Some(free) = ps5upload_fpkg::build::free_bytes(dest) else {
        return Ok(());
    };
    let want = needed.saturating_add(needed / 100).saturating_add(64 << 20);
    let have = free.saturating_add(reclaimed);
    if have < want {
        let at = dest.ancestors().find(|a| a.exists()).unwrap_or(dest);
        bail!(
            "Not enough free space on the drive holding {}: this needs about {}, and {} is free. \
             Free up some space or choose another folder.",
            at.display(),
            human(want),
            human(have)
        );
    }
    Ok(())
}

/// The size of `p` if it is an existing file, else 0 (for [`ensure_space`]'s `reclaimed`).
pub fn existing_len(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).ok().filter(|m| m.is_file()).map_or(0, |m| m.len())
}


/// The niceness builds run at on Linux: below the desktop, above idle work.
#[cfg(target_os = "linux")]
const BUILD_NICE: libc::c_int = 10;

/// Runs this thread, and on Linux every thread it starts later, below normal priority: builds
/// and extraction use every core, and the desktop stays responsive while they do. Nothing is
/// lost when the PC is otherwise idle. On Windows threads do not inherit a priority, so there
/// [`background_process`] lowers the whole process instead and this does nothing.
pub fn background_thread() {
    #[cfg(target_os = "linux")]
    // SAFETY: plain syscalls on the calling thread (Linux keeps a niceness per thread).
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, BUILD_NICE);
    }
}

/// Lowers this process's priority for its builds. `keep_this_thread`: the calling thread (the
/// GUI's window thread) keeps normal priority, so the window stays as responsive as before.
/// Linux: without it, the calling thread is lowered and every thread started later inherits that;
/// with it, nothing changes here and the GUI lowers its worker threads with [`background_thread`].
/// Windows: the process gets the below-normal class, and the calling thread, if kept, the highest
/// priority within it, which is where a normal app's threads run.
pub fn background_process(keep_this_thread: bool) {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn GetCurrentThread() -> *mut core::ffi::c_void;
            fn SetPriorityClass(process: *mut core::ffi::c_void, class: u32) -> i32;
            fn SetThreadPriority(thread: *mut core::ffi::c_void, priority: i32) -> i32;
        }
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
        const THREAD_PRIORITY_HIGHEST: i32 = 2;
        // SAFETY: pseudo-handles of the current process and thread; failures are harmless.
        unsafe {
            SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
            if keep_this_thread {
                SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            }
        }
    }
    #[cfg(not(windows))]
    if !keep_this_thread {
        background_thread();
    }
}

#[cfg(test)]
mod tests {
    /// A full drive is named as one in the vendored pipeline's write errors (/dev/full answers
    /// every write with ENOSPC).
    #[cfg(target_os = "linux")]
    #[test]
    fn full_drive_is_named() {
        use std::io::Write;
        let e = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap().write_all(&[0; 4096]).unwrap_err();
        assert!(ps5upload_fpkg::finish::is_full(&e));
        let msg = ps5upload_fpkg::finish::write_error(std::path::Path::new("out.pkg.partial"), &e);
        assert!(msg.contains("the drive is full"), "{msg}");
    }

    /// The space check refuses what cannot fit and passes what can.
    #[test]
    fn ensure_space_refuses_what_cannot_fit() {
        let here = std::env::temp_dir();
        let Some(free) = ps5upload_fpkg::build::free_bytes(&here) else { return };
        assert!(super::ensure_space(&here, 1 << 20, 0).is_ok());
        let err = super::ensure_space(&here.join("not-yet/made"), free.saturating_mul(2), 0).unwrap_err();
        assert!(err.to_string().contains("Not enough free space"), "{err}");
        // Overwriting files frees their room.
        assert!(super::ensure_space(&here, free, free).is_ok());
    }
}
