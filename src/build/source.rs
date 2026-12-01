//! Where the bytes of a file going into a package or image come from.

use anyhow::{Result, bail};
use rayon::prelude::*;
use std::fs::File;
use crate::util::FileExt;
use std::path::PathBuf;
use std::sync::Arc;

use crate::inner::{Decoded, decode_block_into};

#[derive(Clone)]
pub enum Source {
    /// A regular file on disk.
    Disk(PathBuf),
    /// Bytes held in memory (generated files, sce_sys entries).
    Mem(Arc<Vec<u8>>),
    /// A file inside a decoded package's inner PFS, starting at this mount offset.
    Pkg(Arc<Decoded>, i64),
    /// A file stored as byte extents (offset, length) inside an image file.
    Extents(Arc<File>, Arc<Vec<(u64, u64)>>),
}

/// One file of a game tree. `path` is relative, uses '/', and has no leading slash.
#[derive(Clone)]
pub struct SrcFile {
    pub path: String,
    pub len: u64,
    pub src: Source,
}

impl SrcFile {
    pub fn mem(path: &str, data: Vec<u8>) -> SrcFile {
        SrcFile { path: path.to_string(), len: data.len() as u64, src: Source::Mem(Arc::new(data)) }
    }

    pub fn open(&self) -> Result<Reader> {
        Ok(match &self.src {
            Source::Disk(p) => Reader::Disk(File::open(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?),
            Source::Mem(d) => Reader::Mem(d.clone()),
            Source::Pkg(d, off) => Reader::Pkg(d.clone(), *off),
            Source::Extents(f, e) => Reader::Extents(f.clone(), e.clone()),
        })
    }

    pub fn read_all(&self) -> Result<Vec<u8>> {
        let mut v = vec![0u8; self.len as usize];
        self.open()?.read_at(0, &mut v)?;
        Ok(v)
    }
}

pub enum Reader {
    Disk(File),
    Mem(Arc<Vec<u8>>),
    Pkg(Arc<Decoded>, i64),
    Extents(Arc<File>, Arc<Vec<(u64, u64)>>),
}

impl Reader {
    /// Fills `buf` from file offset `off` (the range must lie inside the file).
    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Reader::Disk(f) => {
                f.read_exact_at(buf, off).map_err(|e| anyhow::anyhow!("A source file ended before its declared length ({e})."))
            }
            Reader::Mem(d) => {
                let s = off as usize;
                if s + buf.len() > d.len() {
                    bail!("A source file ended before its declared length.");
                }
                buf.copy_from_slice(&d[s..s + buf.len()]);
                Ok(())
            }
            Reader::Pkg(dec, base) => read_mount_parallel(dec, *base + off as i64, buf),
            Reader::Extents(f, ex) => {
                let mut pos = off;
                let mut done = 0usize;
                let mut start = 0u64;
                for &(eo, el) in ex.iter() {
                    if done == buf.len() {
                        break;
                    }
                    if pos < start + el {
                        let inner = pos - start;
                        let n = ((el - inner) as usize).min(buf.len() - done);
                        f.read_exact_at(&mut buf[done..done + n], eo + inner)?;
                        done += n;
                        pos += n as u64;
                    }
                    start += el;
                }
                if done != buf.len() {
                    bail!("A source file ended before its declared length.");
                }
                Ok(())
            }
        }
    }
}

/// Reads a mount range, decoding the covering NAPS blocks in parallel.
pub fn read_mount_parallel(dec: &Decoded, pos: i64, buf: &mut [u8]) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let blocks = dec.blocks();
    let end = pos + buf.len() as i64;
    if pos < 0 || end > dec.mount_len {
        bail!("read beyond end of inner mount");
    }
    let first = blocks.partition_point(|b| b.end() <= pos);
    let last = blocks.partition_point(|b| b.uncompressed_offset < end);
    if first >= last {
        bail!("Inner mount offset 0x{pos:X} is not covered by any NAPS block.");
    }
    // Split the output buffer along block boundaries.
    let mut parts: Vec<(usize, &mut [u8], usize)> = Vec::with_capacity(last - first);
    let mut rest = buf;
    let mut cur = pos;
    for idx in first..last {
        let b = &blocks[idx];
        if b.uncompressed_offset > cur {
            bail!("Inner mount offset 0x{cur:X} is not covered by any NAPS block.");
        }
        let inb = (cur - b.uncompressed_offset) as usize;
        let n = ((b.end() - cur) as usize).min(rest.len());
        let (a, r) = rest.split_at_mut(n);
        parts.push((idx, a, inb));
        rest = r;
        cur += n as i64;
        if rest.is_empty() {
            break;
        }
    }
    if !rest.is_empty() {
        bail!("Inner mount range 0x{pos:X}+0x{:X} is not fully covered.", end - pos);
    }
    parts.into_par_iter().try_for_each_init(
        || (Vec::new(), Vec::new()),
        |(data, scratch), (idx, out, inb)| -> Result<()> {
            let b = &blocks[idx];
            if inb == 0 && out.len() == b.uncompressed_length as usize {
                return decode_block_into(blocks, idx, dec.outer.as_ref(), dec.inner_len, out, scratch);
            }
            data.resize(b.uncompressed_length as usize, 0);
            decode_block_into(blocks, idx, dec.outer.as_ref(), dec.inner_len, data, scratch)?;
            let n = out.len();
            out.copy_from_slice(&data[inb..inb + n]);
            Ok(())
        },
    )
}
