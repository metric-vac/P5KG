//! FFPKG (UFS2) game images.
//!
//! Writer: single-pass port of PS5PKGTool.Ufs2 `Ufs2ImageCreator` as driven by
//! `Ufs2Operations.CreateFromDirectoryAsync` (newfs layout + PopulateFromDirectory +
//! PatchCgAndSuperblock): 32 KiB blocks, 4 KiB fragments, 256 KiB per inode, minfree 0,
//! optimisation "space", no soft updates, no .snap. Reader: walks inodes/directories so an
//! .ffpkg can be used as a conversion source.

use anyhow::{Context, Result, bail};
use std::fs::File;
use crate::util::FileExt;
use std::path::Path;
use std::sync::Arc;

use crate::build::convert::ConvertReport;
use crate::build::source::{Reader, Source, SrcFile};
use crate::build::{BuildCtl, cancelled};

const MAGIC: i32 = 0x19540119;
const CG_MAGIC: i32 = 0x090255;
const SB_OFF: i64 = 65536;
const SB_SIZE: i64 = 8192;
const BSIZE: i64 = 32768;
const FSIZE: i64 = 4096;
const FRAG: i64 = BSIZE / FSIZE;
const INODE: i64 = 256;
const INOPB: i64 = BSIZE / INODE;
const BYTES_PER_INODE: i64 = 262144;
const DEFAULT_IPG: i64 = 2048;
const NDIRECT: usize = 12;
const NINDIR: i64 = BSIZE / 8;
const DIRBLK: usize = 512;
const ROOT_INO: u32 = 2;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const MODE_DIR: u16 = 0x4000 | 0x16D;
const MODE_REG: u16 = 0x8000 | 0x16D;
const CG_HDR: i64 = 168;
const CSUM: i64 = 16;

fn align(v: i64, a: i64) -> i64 {
    (v + a - 1) / a * a
}

// ------------------------------------------------------------------ tree

struct Node {
    name: String,
    is_dir: bool,
    size: i64,
    src: Option<usize>,
    children: Vec<usize>,
}

fn build_tree(files: &[SrcFile]) -> Result<Vec<Node>> {
    let mut nodes = vec![Node { name: String::new(), is_dir: true, size: 0, src: None, children: vec![] }];
    let mut dirs = std::collections::HashMap::new();
    dirs.insert(String::new(), 0usize);
    for (i, f) in files.iter().enumerate() {
        let parts: Vec<&str> = f.path.split('/').filter(|s| !s.is_empty()).collect();
        for p in &parts {
            if p.len() > 255 || !p.is_ascii() {
                bail!("File name cannot be stored in UFS2: {p}");
            }
        }
        let mut cur = 0;
        let mut path = String::new();
        for p in &parts[..parts.len() - 1] {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(p);
            cur = match dirs.get(&path) {
                Some(&d) => d,
                None => {
                    let d = nodes.len();
                    nodes.push(Node { name: p.to_string(), is_dir: true, size: 0, src: None, children: vec![] });
                    nodes[cur].children.push(d);
                    dirs.insert(path.clone(), d);
                    d
                }
            };
        }
        let n = nodes.len();
        nodes.push(Node { name: parts[parts.len() - 1].to_string(), is_dir: false, size: f.len as i64, src: Some(i), children: vec![] });
        nodes[cur].children.push(n);
    }
    for i in 0..nodes.len() {
        let mut c = std::mem::take(&mut nodes[i].children);
        c.sort_by(|a, b| nodes[*a].name.cmp(&nodes[*b].name));
        nodes[i].children = c;
    }
    Ok(nodes)
}

// ------------------------------------------------------------------ sizing

fn ipg_for(size: i64) -> i64 {
    let total_inodes = size / BYTES_PER_INODE;
    let fpg = DEFAULT_IPG * FRAG;
    let frags = size / FSIZE;
    let ncg = ((frags + fpg - 1) / fpg).max(1);
    let ipg = total_inodes / ncg;
    align(ipg, INOPB).max(INOPB)
}

fn layout_consts() -> (i64, i64, i64) {
    let sblkno = align((SB_OFF + SB_SIZE + FSIZE - 1) / FSIZE, FRAG);
    let cblkno = sblkno + align((SB_SIZE + FSIZE - 1) / FSIZE, FRAG);
    let iblkno = cblkno + FRAG;
    (sblkno, cblkno, iblkno)
}

/// CalculateImageSize (2 % + 2 MiB slack)
fn image_size(disk: i64) -> i64 {
    let s = (disk as f64 * 1.02) as i64 + 2 * 1024 * 1024;
    align(s.max(BSIZE * 16), FSIZE)
}

fn image_size_cg(disk: i64, entries: i64) -> i64 {
    let (_, _, iblkno) = layout_consts();
    let need_inodes = entries + 3;
    let data_frags = (disk + FSIZE - 1) / FSIZE;
    let mut size = image_size(disk).max(BSIZE * 16);
    for _ in 0..16 {
        let ipg = ipg_for(size);
        let fpg = ipg * FRAG;
        let inodeblks = ((ipg + INOPB - 1) / INOPB) * FRAG;
        let dblkno = iblkno + inodeblks;
        let dpc = (fpg - dblkno).max(FRAG);
        let mut req = (data_frags * fpg + dpc - 1) / dpc;
        let ncg = ((req + fpg - 1) / fpg).max(1);
        if ncg * ipg < need_inodes {
            req = req.max(((need_inodes + ipg - 1) / ipg) * fpg);
        }
        let mut required = align(req * FSIZE + BSIZE, FSIZE);
        required = align(required + fpg * FSIZE, FSIZE);
        if required <= size {
            return size;
        }
        size = required;
    }
    size
}

/// Estimate used by CreateImageFromDirectory (block granular).
fn estimate(nodes: &[Node]) -> (i64, i64) {
    let mut disk = 0i64;
    let mut entries = 0i64;
    for (i, n) in nodes.iter().enumerate() {
        if i == 0 {
            continue;
        }
        entries += 1;
        if n.is_dir {
            let est = (2 + n.children.len() as i64) * 24;
            disk += ((est + BSIZE - 1) / BSIZE).max(1) * BSIZE;
        } else if n.size > 0 {
            let fb = (n.size + BSIZE - 1) / BSIZE;
            disk += fb * BSIZE;
            if fb > NDIRECT as i64 {
                disk += BSIZE;
                let mut rem = fb - NDIRECT as i64;
                if rem > NINDIR {
                    rem -= NINDIR;
                    disk += (1 + (rem + NINDIR - 1) / NINDIR) * BSIZE;
                    if rem > NINDIR * NINDIR {
                        rem -= NINDIR * NINDIR;
                        let l2 = (rem + NINDIR - 1) / NINDIR;
                        let l1 = (l2 + NINDIR - 1) / NINDIR;
                        disk += (1 + l1 + l2) * BSIZE;
                    }
                }
            }
        }
    }
    let root_est = (2 + nodes[0].children.len() as i64) * 24;
    disk += ((root_est + BSIZE - 1) / BSIZE).max(1) * BSIZE;
    (disk, entries)
}

/// FreeBSD ffs_size_dir-style estimate used by the retry path.
fn estimate_exact(nodes: &[Node]) -> (i64, i64) {
    let dirsiz = |n: usize| ((8 + n + 1 + 3) & !3) as i64;
    let add_dirent = |cur: i64, n: usize| {
        let e = dirsiz(n);
        let r = (cur + 511) / 512 * 512;
        (if e + cur > r { r } else { cur }) + e
    };
    let indirect = |n: i64| -> i64 {
        if n <= 0 {
            return 0;
        }
        let mut b = 1;
        if n > NINDIR {
            let k2 = n - NINDIR;
            b += 1 + (k2 + NINDIR - 1) / NINDIR;
            if k2 > NINDIR * NINDIR {
                let k3 = k2 - NINDIR * NINDIR;
                b += 1 + (k3 + NINDIR * NINDIR - 1) / (NINDIR * NINDIR) + (k3 + NINDIR - 1) / NINDIR;
            }
        }
        b
    };
    let add_size = |x: i64| -> i64 {
        let db = (x + BSIZE - 1) / BSIZE;
        db * BSIZE + indirect(db - NDIRECT as i64) * BSIZE
    };
    let mut disk = 0;
    let mut entries = 0;
    for (i, n) in nodes.iter().enumerate() {
        if n.is_dir {
            let mut c = add_dirent(add_dirent(0, 1), 2);
            for &ch in &n.children {
                c = add_dirent(c, nodes[ch].name.len());
            }
            disk += add_size(c);
        } else if n.size > 0 {
            disk += add_size(n.size);
        }
        if i != 0 {
            entries += 1;
        }
    }
    (disk, entries)
}

// ------------------------------------------------------------------ directory packing

fn rec_len(n: usize) -> usize {
    (8 + n + 1 + 3) & !3
}

fn dir_blocks_needed(names: &[&str]) -> usize {
    let bs = BSIZE as usize;
    let all: Vec<(usize, usize)> = names.iter().map(|n| (rec_len(n.len()), 8 + n.len() + 1)).collect();
    let mut blocks = 0;
    let mut idx = 0;
    while idx < all.len() {
        blocks += 1;
        let mut pos = 0usize;
        while idx < all.len() {
            let (rl, min) = all[idx];
            let rem = DIRBLK - pos % DIRBLK;
            if min > rem {
                pos += rem;
                if pos >= bs {
                    break;
                }
            }
            if pos + min > bs {
                break;
            }
            let mut last = idx == all.len() - 1;
            if !last {
                let nm = all[idx + 1].1;
                let after = pos + rl;
                let npc = after % DIRBLK;
                last = (nm > DIRBLK - npc && npc != 0) || after + nm > bs;
            }
            if last {
                pos += DIRBLK - pos % DIRBLK;
            } else {
                pos += rl;
            }
            idx += 1;
            if last && pos >= bs {
                break;
            }
        }
    }
    blocks.max(1)
}

fn put_dirent(b: &mut Vec<u8>, ino: u32, reclen: usize, ty: u8, name: &str) {
    b.extend_from_slice(&ino.to_le_bytes());
    b.extend_from_slice(&(reclen as u16).to_le_bytes());
    b.push(ty);
    b.push(name.len() as u8);
    let mut nb = vec![0u8; reclen - 8];
    nb[..name.len()].copy_from_slice(name.as_bytes());
    b.extend_from_slice(&nb);
}

/// WriteDirBlocks: returns one Vec per block.
fn dir_block_data(entries: &[(u32, u8, String)], nblocks: usize) -> Result<Vec<Vec<u8>>> {
    let bs = BSIZE as usize;
    let mut out = Vec::new();
    let mut idx = 0;
    for _ in 0..nblocks {
        let mut b: Vec<u8> = Vec::with_capacity(bs);
        while idx < entries.len() {
            let (ino, ty, name) = &entries[idx];
            let mut rl = rec_len(name.len());
            let min = 8 + name.len() + 1;
            let rem = DIRBLK - b.len() % DIRBLK;
            if min > rem {
                if b.len() + rem >= bs {
                    break;
                }
                put_dirent(&mut b, 0, rem, 0, "");
            }
            if b.len() + min > bs {
                break;
            }
            let mut last = idx == entries.len() - 1;
            if !last {
                let nm = 8 + entries[idx + 1].2.len() + 1;
                let after = b.len() + rl;
                let npc = after % DIRBLK;
                last = (nm > DIRBLK - npc && npc != 0) || after + nm > bs;
            }
            if last {
                rl = DIRBLK - b.len() % DIRBLK;
            }
            put_dirent(&mut b, *ino, rl, *ty, name);
            idx += 1;
            if last && idx < entries.len() {
                if b.len() >= bs {
                    break;
                }
            } else if last {
                break;
            }
        }
        if b.is_empty() {
            bail!("Directory block allocation error: no entries fit in block.");
        }
        let off = b.len() % DIRBLK;
        if off != 0 {
            put_dirent(&mut b, 0, DIRBLK - off, 0, "");
        }
        while b.len() + DIRBLK <= bs {
            put_dirent(&mut b, 0, DIRBLK, 0, "");
        }
        b.resize(bs, 0);
        out.push(b);
    }
    if idx < entries.len() {
        bail!("Directory entry write error: only {idx} of {} entries fit.", entries.len());
    }
    Ok(out)
}

// ------------------------------------------------------------------ writer

struct Geo {
    total_frags: i64,
    ipg: i64,
    fpg: i64,
    ncg: i64,
    sblkno: i64,
    cblkno: i64,
    iblkno: i64,
    dblkno: i64,
    cs_size: i64,
    cs_frags: i64,
    cs_frags_blk: i64,
    cg_size: i64,
    contig: i64,
}

fn geometry(size: i64) -> Geo {
    let total_frags = size / FSIZE;
    let ipg = ipg_for(size);
    let fpg = ipg * FRAG;
    let ncg = ((total_frags + fpg - 1) / fpg).max(1);
    let (sblkno, cblkno, iblkno) = layout_consts();
    let dblkno = iblkno + ((ipg + INOPB - 1) / INOPB) * FRAG;
    let contig = (65536 / BSIZE).max(1).min(16);
    let mut raw = CG_HDR + (ipg + 7) / 8 + (fpg + 7) / 8 + 4;
    raw += contig * 4 + (fpg / FRAG + 7) / 8;
    let cg_size = align(raw, FSIZE);
    let cs_size = align(ncg * CSUM, FSIZE);
    let cs_frags = (cs_size + FSIZE - 1) / FSIZE;
    let cs_frags_blk = ((cs_size + BSIZE - 1) / BSIZE) * FRAG;
    Geo { total_frags, ipg, fpg, ncg, sblkno, cblkno, iblkno, dblkno, cs_size, cs_frags, cs_frags_blk, cg_size, contig }
}

struct Alloc<'a> {
    g: &'a Geo,
    cg: i64,
    next: i64,
    high: Vec<i64>,
}

#[derive(Debug)]
struct TooSmall(String);
impl std::fmt::Display for TooSmall {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for TooSmall {}

impl Alloc<'_> {
    fn limit(&self, cg: i64) -> i64 {
        if cg == self.g.ncg - 1 { (self.g.total_frags - cg * self.g.fpg).min(self.g.fpg) } else { self.g.fpg }
    }
    /// Absolute fragment number of a newly allocated block.
    fn block(&mut self) -> Result<i64> {
        if self.next + FRAG > self.limit(self.cg) {
            self.cg += 1;
            if self.cg >= self.g.ncg {
                return Err(TooSmall("Image is too small: no more cylinder groups available for data.".into()).into());
            }
            self.next = self.g.dblkno;
            if self.next + FRAG > self.limit(self.cg) {
                return Err(TooSmall("Image is too small.".into()).into());
            }
        }
        let f = self.next;
        self.next += FRAG;
        self.high[self.cg as usize] = self.next;
        Ok(self.cg * self.g.fpg + f)
    }
}

struct InodeRec {
    mode: u16,
    nlink: u16,
    size: i64,
    blocks: i64,
    direct: Vec<i64>,
    ind: [i64; 3],
    depth: u32,
}

/// Coalescing positional writer for data blocks.
struct DataOut<'a> {
    f: &'a File,
    start: i64,
    buf: Vec<u8>,
}

impl DataOut<'_> {
    fn put(&mut self, frag: i64, data: &[u8]) -> Result<()> {
        let off = frag * FSIZE;
        if self.buf.is_empty() || self.start + self.buf.len() as i64 != off || self.buf.len() >= 16 << 20 {
            self.flush()?;
            self.start = off;
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            self.f.write_all_at(&self.buf, self.start as u64)?;
            self.buf.clear();
        }
        Ok(())
    }
}

/// Sequential chunked reader over a source file.
struct Chunked {
    r: Reader,
    len: u64,
    pos: u64,
    buf: Vec<u8>,
    bpos: usize,
}

impl Chunked {
    fn next_block(&mut self, out: &mut [u8]) -> Result<usize> {
        out.fill(0);
        let mut done = 0;
        while done < out.len() && (self.bpos < self.buf.len() || self.pos < self.len) {
            if self.bpos >= self.buf.len() {
                let n = ((self.len - self.pos) as usize).min(8 << 20);
                self.buf.resize(n, 0);
                self.r.read_at(self.pos, &mut self.buf)?;
                self.pos += n as u64;
                self.bpos = 0;
            }
            let k = (self.buf.len() - self.bpos).min(out.len() - done);
            out[done..done + k].copy_from_slice(&self.buf[self.bpos..self.bpos + k]);
            self.bpos += k;
            done += k;
        }
        Ok(done)
    }
}

struct State<'a> {
    nodes: &'a [Node],
    files: &'a [SrcFile],
    g: &'a Geo,
    a: Alloc<'a>,
    next_ino: u32,
    inodes: std::collections::BTreeMap<u32, InodeRec>,
    dirs_per_cg: Vec<i64>,
    dir_count: i64,
    tail_free: Vec<i64>,
    out: DataOut<'a>,
    ctl: &'a BuildCtl,
}

impl State<'_> {
    fn alloc_ino(&mut self) -> Result<u32> {
        if self.next_ino as i64 >= self.g.ncg * self.g.ipg {
            return Err(TooSmall("Image is too small: no more inodes available.".into()).into());
        }
        let i = self.next_ino;
        self.next_ino += 1;
        Ok(i)
    }

    fn write_indirect(&mut self, frag: i64, ptrs: &[i64]) -> Result<()> {
        let mut b = vec![0u8; BSIZE as usize];
        for (i, p) in ptrs.iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&p.to_le_bytes());
        }
        self.out.put(frag, &b)
    }

    fn data_blocks(&mut self, rd: &mut Chunked, count: i64, last: &mut i64, buf: &mut [u8]) -> Result<Vec<i64>> {
        let mut v = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let f = self.a.block()?;
            *last = f;
            let n = rd.next_block(buf)?;
            self.out.put(f, buf)?;
            self.ctl.add(n as u64);
            v.push(f);
        }
        Ok(v)
    }

    fn write_file(&mut self, n: &Node) -> Result<InodeRec> {
        let size = n.size;
        let mut rec = InodeRec { mode: MODE_REG, nlink: 1, size, blocks: 0, direct: vec![], ind: [0; 3], depth: 0 };
        if size == 0 {
            return Ok(rec);
        }
        let need = (size + BSIZE - 1) / BSIZE;
        let f = &self.files[n.src.unwrap()];
        let mut rd = Chunked { r: f.open()?, len: f.len, pos: 0, buf: Vec::new(), bpos: 0 };
        let mut buf = vec![0u8; BSIZE as usize];
        let mut last = 0i64;
        let mut meta = 0i64;
        let nd = need.min(NDIRECT as i64);
        rec.direct = self.data_blocks(&mut rd, nd, &mut last, &mut buf)?;
        let mut rem = need - nd;
        if rem > 0 {
            let c = rem.min(NINDIR);
            let ind = self.a.block()?;
            rec.ind[0] = ind;
            meta += 1;
            let p = self.data_blocks(&mut rd, c, &mut last, &mut buf)?;
            self.write_indirect(ind, &p)?;
            rem -= c;
        }
        if rem > 0 {
            let dind = self.a.block()?;
            rec.ind[1] = dind;
            meta += 1;
            let second = (rem + NINDIR - 1) / NINDIR;
            let mut ptrs = Vec::new();
            for _ in 0..second {
                let c = rem.min(NINDIR);
                let s = self.a.block()?;
                meta += 1;
                ptrs.push(s);
                let p = self.data_blocks(&mut rd, c, &mut last, &mut buf)?;
                self.write_indirect(s, &p)?;
                rem -= c;
            }
            self.write_indirect(dind, &ptrs)?;
        }
        if rem > 0 {
            let tind = self.a.block()?;
            rec.ind[2] = tind;
            meta += 1;
            let third = ((rem + NINDIR * NINDIR - 1) / (NINDIR * NINDIR)).min(NINDIR);
            let mut tptrs = Vec::new();
            for _ in 0..third {
                let d = self.a.block()?;
                meta += 1;
                tptrs.push(d);
                let second = ((rem + NINDIR - 1) / NINDIR).min(NINDIR);
                let mut dptrs = Vec::new();
                for _ in 0..second {
                    let c = rem.min(NINDIR);
                    let s = self.a.block()?;
                    meta += 1;
                    dptrs.push(s);
                    let p = self.data_blocks(&mut rd, c, &mut last, &mut buf)?;
                    self.write_indirect(s, &p)?;
                    rem -= c;
                }
                self.write_indirect(d, &dptrs)?;
            }
            self.write_indirect(tind, &tptrs)?;
        }
        if need <= NDIRECT as i64 {
            let used = (size + FSIZE - 1) / FSIZE;
            let mut in_last = used % FRAG;
            if in_last == 0 {
                in_last = FRAG;
            }
            for t in in_last..FRAG {
                self.tail_free.push(last + t);
            }
        }
        rec.blocks = data_sectors(size) + meta * FRAG * (FSIZE / 512);
        Ok(rec)
    }

    /// Writes a directory's blocks (+ single indirect) and returns its inode.
    fn write_dir_blocks(&mut self, blocks: &[i64], data: &[Vec<u8>], self_ino: u32, nsub: usize, depth: u32) -> Result<InodeRec> {
        let _ = self_ino;
        for (b, d) in blocks.iter().zip(data) {
            self.out.put(*b, d)?;
        }
        let mut rec = InodeRec { mode: MODE_DIR, nlink: (2 + nsub) as u16, size: blocks.len() as i64 * BSIZE, blocks: 0, direct: blocks[..blocks.len().min(NDIRECT)].to_vec(), ind: [0; 3], depth };
        let mut meta = 0;
        if blocks.len() > NDIRECT {
            let ind = self.a.block()?;
            self.write_indirect(ind, &blocks[NDIRECT..])?;
            rec.ind[0] = ind;
            meta = 1;
        }
        rec.blocks = data_sectors(rec.size) + meta * FRAG * (FSIZE / 512);
        Ok(rec)
    }

    fn process(&mut self, dir: usize, dir_ino: u32, parent_ino: u32, depth: u32) -> Result<Vec<(u32, u8, String)>> {
        let mut entries = Vec::new();
        for &c in &self.nodes[dir].children {
            if cancelled(self.ctl) {
                bail!("Cancelled");
            }
            let n = &self.nodes[c];
            if n.is_dir {
                let ino = self.alloc_ino()?;
                let sub = self.process(c, ino, dir_ino, depth + 1)?;
                let rec = self.finish_dir(ino, dir_ino, &sub, depth + 1, None)?;
                self.inodes.insert(ino, rec);
                entries.push((ino, DT_DIR, n.name.clone()));
                self.dir_count += 1;
                let cg = (ino as i64 / self.g.ipg) as usize;
                if cg < self.dirs_per_cg.len() {
                    self.dirs_per_cg[cg] += 1;
                }
            } else {
                let ino = self.alloc_ino()?;
                let rec = self.write_file(n)?;
                self.inodes.insert(ino, rec);
                entries.push((ino, DT_REG, n.name.clone()));
            }
        }
        let _ = parent_ino;
        Ok(entries)
    }

    fn finish_dir(&mut self, ino: u32, parent: u32, sub: &[(u32, u8, String)], depth: u32, first_block: Option<i64>) -> Result<InodeRec> {
        let mut all: Vec<(u32, u8, String)> = vec![(ino, DT_DIR, ".".into()), (parent, DT_DIR, "..".into())];
        all.extend(sub.iter().cloned());
        let names: Vec<&str> = all.iter().map(|e| e.2.as_str()).collect();
        let nb = dir_blocks_needed(&names);
        let mut blocks = Vec::with_capacity(nb);
        if let Some(f) = first_block {
            blocks.push(f);
        }
        while blocks.len() < nb {
            blocks.push(self.a.block()?);
        }
        let data = dir_block_data(&all, nb)?;
        let nsub = sub.iter().filter(|e| e.1 == DT_DIR).count();
        self.write_dir_blocks(&blocks, &data, ino, nsub, depth)
    }
}

fn data_sectors(size: i64) -> i64 {
    let need = if size > 0 { (size + BSIZE - 1) / BSIZE } else { 0 };
    let frags = if need > NDIRECT as i64 {
        need * FRAG
    } else {
        let full = size / BSIZE;
        let tail = size % BSIZE;
        full * FRAG + if tail > 0 { (tail + FSIZE - 1) / FSIZE } else { 0 }
    };
    frags * (FSIZE / 512)
}

fn inode_bytes(r: &InodeRec, ts: i64) -> [u8; 256] {
    let mut b = [0u8; 256];
    b[0..2].copy_from_slice(&r.mode.to_le_bytes());
    b[2..4].copy_from_slice(&r.nlink.to_le_bytes());
    b[0x0C..0x10].copy_from_slice(&(BSIZE as u32).to_le_bytes());
    b[0x10..0x18].copy_from_slice(&r.size.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&r.blocks.to_le_bytes());
    for o in [0x20, 0x28, 0x30, 0x38] {
        b[o..o + 8].copy_from_slice(&ts.to_le_bytes());
    }
    b[0x50..0x54].copy_from_slice(&1i32.to_le_bytes());
    for (i, d) in r.direct.iter().enumerate().take(NDIRECT) {
        b[0x70 + i * 8..0x78 + i * 8].copy_from_slice(&d.to_le_bytes());
    }
    for (i, d) in r.ind.iter().enumerate() {
        b[0xD0 + i * 8..0xD8 + i * 8].copy_from_slice(&d.to_le_bytes());
    }
    b[0xF0..0xF4].copy_from_slice(&r.depth.to_le_bytes());
    b
}

#[allow(clippy::too_many_arguments)]
fn superblock(g: &Geo, now: i64, dirs: i64, nbfree: i64, nifree: i64, nffree: i64, volume: &str, fsid: (i32, i32)) -> Vec<u8> {
    let mut b = vec![0u8; SB_SIZE as usize];
    let w32 = |b: &mut [u8], o: usize, v: i32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |b: &mut [u8], o: usize, v: i64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let dsize = g.total_frags - g.sblkno - g.ncg * (g.dblkno - g.sblkno) - g.cs_frags;
    w32(&mut b, 0x08, g.sblkno as i32);
    w32(&mut b, 0x0C, g.cblkno as i32);
    w32(&mut b, 0x10, g.iblkno as i32);
    w32(&mut b, 0x14, g.dblkno as i32);
    w32(&mut b, 0x20, now as i32);
    w32(&mut b, 0x24, g.total_frags as i32);
    w32(&mut b, 0x28, dsize as i32);
    w32(&mut b, 0x2C, g.ncg as i32);
    w32(&mut b, 0x30, BSIZE as i32);
    w32(&mut b, 0x34, FSIZE as i32);
    w32(&mut b, 0x38, FRAG as i32);
    w32(&mut b, 0x3C, 0);
    w32(&mut b, 0x48, !(BSIZE as i32 - 1));
    w32(&mut b, 0x4C, !(FSIZE as i32 - 1));
    w32(&mut b, 0x50, BSIZE.trailing_zeros() as i32);
    w32(&mut b, 0x54, FSIZE.trailing_zeros() as i32);
    w32(&mut b, 0x58, g.contig as i32);
    w32(&mut b, 0x5C, g.ipg as i32);
    w32(&mut b, 0x60, FRAG.trailing_zeros() as i32);
    w32(&mut b, 0x64, (FSIZE / 512).trailing_zeros() as i32);
    w32(&mut b, 0x68, SB_SIZE as i32);
    w32(&mut b, 0x74, NINDIR as i32);
    w32(&mut b, 0x78, INOPB as i32);
    w32(&mut b, 0x7C, (FSIZE / 512) as i32);
    w32(&mut b, 0x80, 1);
    w32(&mut b, 0x90, fsid.0);
    w32(&mut b, 0x94, fsid.1);
    w32(&mut b, 0x98, g.dblkno as i32);
    w32(&mut b, 0x9C, g.cs_size as i32);
    w32(&mut b, 0xA0, g.cg_size as i32);
    w32(&mut b, 0xB0, g.ncg as i32);
    w32(&mut b, 0xB4, 1);
    w32(&mut b, 0xB8, g.ipg as i32);
    w32(&mut b, 0xBC, g.fpg as i32);
    w32(&mut b, 0xC0, dirs as i32);
    w32(&mut b, 0xC4, nbfree as i32);
    w32(&mut b, 0xC8, nifree as i32);
    w32(&mut b, 0xCC, nffree as i32);
    b[0xD1] = 1;
    b[0xD3] = 0x80;
    b[0xD4] = b'/';
    let v = volume.as_bytes();
    let n = v.len().min(31);
    b[0x2A8..0x2A8 + n].copy_from_slice(&v[..n]);
    w32(&mut b, 0x35C, 65536);
    w64(&mut b, 0x368, g.total_frags);
    w64(&mut b, 0x3E0, SB_OFF);
    w64(&mut b, 0x3E8, SB_OFF);
    w64(&mut b, 0x3F0, dirs);
    w64(&mut b, 0x3F8, nbfree);
    w64(&mut b, 0x400, nifree);
    w64(&mut b, 0x408, nffree);
    w64(&mut b, 0x430, now);
    w64(&mut b, 0x438, g.total_frags);
    w64(&mut b, 0x440, dsize);
    w64(&mut b, 0x448, g.dblkno);
    w32(&mut b, 0x4AC, 16384);
    w32(&mut b, 0x4B0, 64);
    w64(&mut b, 0x4B8, now);
    w32(&mut b, 0x524, g.contig as i32);
    w32(&mut b, 0x528, ((NDIRECT + 3) * 8) as i32);
    w32(&mut b, 0x52C, 2);
    let mut maxfile = BSIZE * NDIRECT as i64 - 1;
    let mut spb = BSIZE;
    for _ in 0..3 {
        spb = spb.saturating_mul(NINDIR);
        maxfile = maxfile.saturating_add(spb);
    }
    w64(&mut b, 0x530, maxfile);
    w64(&mut b, 0x538, BSIZE - 1);
    w64(&mut b, 0x540, FSIZE - 1);
    w32(&mut b, 0x54C, -1);
    w32(&mut b, 0x550, 1);
    w32(&mut b, 0x55C, MAGIC);
    b
}

fn bit(b: &[u8], i: i64) -> bool {
    b[(i / 8) as usize] & (1 << (i % 8)) != 0
}
fn set(b: &mut [u8], i: i64) {
    b[(i / 8) as usize] |= 1 << (i % 8);
}

pub fn write(files: &[SrcFile], out: &Path, volume: &str, ctl: &BuildCtl) -> Result<ConvertReport> {
    let nodes = build_tree(files)?;
    let (disk, entries) = estimate(&nodes);
    let mut size = image_size(disk).max(image_size_cg(disk, entries));
    {
        let need = entries + 3;
        let ipg = ipg_for(size);
        let fpg = ipg * FRAG;
        let ncg = ((size / FSIZE + fpg - 1) / fpg).max(1);
        if need > ncg * ipg {
            let req = ((need + ipg - 1) / ipg) * fpg * FSIZE;
            if req > size {
                size = align(req, FSIZE);
            }
        }
    }
    let out = std::path::absolute(out)?;
    let part = out.with_file_name(format!("{}.part", out.file_name().unwrap().to_string_lossy()));
    let mut attempt = 0;
    let (ex_disk, ex_entries) = estimate_exact(&nodes);
    let mut retry_size = image_size_cg(ex_disk, ex_entries);
    loop {
        match write_sized(&nodes, files, &part, size, volume, ctl) {
            Ok(nfiles) => {
                ctl.end();
                std::fs::rename(&part, &out)?;
                ctl.log(&format!("Wrote {} ({} bytes)", out.display(), size));
                return Ok(ConvertReport { path: out, size: size as u64, files: nfiles });
            }
            Err(e) if e.downcast_ref::<TooSmall>().is_some() && attempt < 3 => {
                attempt += 1;
                retry_size = align(retry_size * 5 / 4, FSIZE);
                size = retry_size;
                ctl.log("  Retrying FFPKG with a larger image");
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(e);
            }
        }
    }
}

fn write_sized(nodes: &[Node], files: &[SrcFile], part: &Path, size: i64, volume: &str, ctl: &BuildCtl) -> Result<usize> {
    if size < BSIZE * 16 || size % FSIZE != 0 {
        bail!("Invalid UFS2 image size {size}.");
    }
    let g = geometry(size);
    let total: u64 = nodes.iter().filter(|n| !n.is_dir).map(|n| n.size as u64).sum();
    ctl.begin("Writing the FFPKG (UFS2) image", total);
    let f = File::create(part).with_context(|| format!("creating {}", part.display()))?;
    f.set_len(size as u64)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let root_block = g.dblkno + g.cs_frags_blk;
    let mut high = vec![0i64; g.ncg as usize];
    high[0] = root_block + FRAG;
    let mut st = State {
        nodes,
        files,
        g: &g,
        a: Alloc { g: &g, cg: 0, next: root_block + FRAG, high },
        next_ino: 3,
        inodes: std::collections::BTreeMap::new(),
        dirs_per_cg: vec![0; g.ncg as usize],
        dir_count: 0,
        tail_free: Vec::new(),
        out: DataOut { f: &f, start: 0, buf: Vec::new() },
        ctl,
    };
    st.dirs_per_cg[(ROOT_INO as i64 / g.ipg) as usize] = 1;
    let root_entries = st.process(0, ROOT_INO, ROOT_INO, 0)?;
    let root = st.finish_dir(ROOT_INO, ROOT_INO, &root_entries, 0, Some(root_block))?;
    st.inodes.insert(ROOT_INO, root);
    st.out.flush()?;
    let next_ino = st.next_ino as i64;
    let tail_free = std::mem::take(&mut st.tail_free);
    let high = st.a.high.clone();
    let dirs_per_cg = st.dirs_per_cg.clone();
    let dir_count = st.dir_count;
    let inodes = std::mem::take(&mut st.inodes);
    let nfiles = nodes.iter().filter(|n| !n.is_dir).count();
    drop(st);

    // ---- cylinder groups
    let mut tail_by_cg: std::collections::HashMap<i64, Vec<i64>> = std::collections::HashMap::new();
    for t in tail_free {
        tail_by_cg.entry(t / g.fpg).or_default().push(t % g.fpg);
    }
    let fsid = ((now & 0xFFFF_FFFF) as i32, ((now >> 16) as i32) ^ std::process::id() as i32);
    let mut cs = vec![0u8; (g.cs_frags_blk * FSIZE) as usize];
    let (mut t_nb, mut t_nf, mut t_ni) = (0i64, 0i64, 0i64);
    let ibm = ((g.ipg + 7) / 8) as usize;
    let fbm = ((g.fpg + 7) / 8) as usize;
    let iuse_off = CG_HDR as usize;
    let free_off = iuse_off + ibm;
    let csum_off = (((free_off + fbm) + 3) & !3) - 4;
    let clus_off = csum_off + (g.contig as usize + 1) * 4;
    let next_free = clus_off + ((g.fpg / FRAG + 7) / 8) as usize;
    let cg_buf_len = align(next_free as i64, FSIZE).max(FSIZE) as usize;
    let sb_tmp = superblock(&g, now, 0, 0, 0, 0, volume, fsid);
    let mut seed: u32 = 0x1234_5678;
    for cg in 0..g.ncg {
        if cancelled(ctl) {
            bail!("Cancelled");
        }
        let start = cg * g.fpg;
        let usable = if cg == g.ncg - 1 { g.total_frags - start } else { g.fpg };
        let first_ino = cg * g.ipg;
        let used_ino = if next_ino > first_ino { (next_ino - first_ino).min(g.ipg) } else { 0 };
        let free_ino = g.ipg - used_ino;
        t_ni += free_ino;
        let used_data = if high[cg as usize] > 0 { high[cg as usize] - g.dblkno } else { 0 };
        let mut fb = vec![0u8; fbm];
        if cg > 0 {
            for i in 0..g.sblkno.min(usable) {
                set(&mut fb, i);
            }
        }
        for i in (g.dblkno + used_data)..usable {
            set(&mut fb, i);
        }
        if cg == 0 {
            for i in (g.dblkno + g.cs_frags)..(g.dblkno + g.cs_frags_blk).min(usable) {
                set(&mut fb, i);
            }
        }
        if let Some(v) = tail_by_cg.get(&cg) {
            for &i in v {
                if i < usable {
                    set(&mut fb, i);
                }
            }
        }
        let nblk = usable / FRAG;
        let blk_free = |b: i64| (0..FRAG).all(|k| bit(&fb, b * FRAG + k));
        let mut nbfree = 0i64;
        let mut nffree = 0i64;
        let mut frsum = [0i32; 8];
        let mut clmap = vec![0u8; ((usable / FRAG + 7) / 8) as usize];
        for blk in 0..nblk {
            if blk_free(blk) {
                nbfree += 1;
                set(&mut clmap, blk);
                continue;
            }
            let mut run = 0;
            for k in 0..FRAG {
                if bit(&fb, blk * FRAG + k) {
                    nffree += 1;
                    run += 1;
                } else {
                    if run > 0 && run < 8 {
                        frsum[run as usize] += 1;
                    }
                    run = 0;
                }
            }
            if run > 0 && run < 8 {
                frsum[run as usize] += 1;
            }
        }
        let mut run = 0;
        for i in nblk * FRAG..usable {
            if bit(&fb, i) {
                nffree += 1;
                run += 1;
            } else {
                if run > 0 && run < 8 {
                    frsum[run as usize] += 1;
                }
                run = 0;
            }
        }
        if run > 0 && run < 8 {
            frsum[run as usize] += 1;
        }
        let mut clsum = vec![0i32; g.contig as usize + 1];
        let mut r = 0i64;
        for blk in 0..nblk {
            if bit(&clmap, blk) {
                r += 1;
            } else if r != 0 {
                clsum[r.min(g.contig) as usize] += 1;
                r = 0;
            }
        }
        if r != 0 {
            clsum[r.min(g.contig) as usize] += 1;
        }
        t_nb += nbfree;
        t_nf += nffree;
        let dirs = dirs_per_cg[cg as usize];
        // header
        let mut h = vec![0u8; cg_buf_len];
        let w32 = |h: &mut [u8], o: usize, v: i32| h[o..o + 4].copy_from_slice(&v.to_le_bytes());
        w32(&mut h, 0x04, CG_MAGIC);
        w32(&mut h, 0x08, now as i32);
        w32(&mut h, 0x0C, cg as i32);
        w32(&mut h, 0x14, usable as i32);
        w32(&mut h, 0x18, dirs as i32);
        w32(&mut h, 0x1C, nbfree as i32);
        w32(&mut h, 0x20, free_ino as i32);
        w32(&mut h, 0x24, nffree as i32);
        for (k, v) in frsum.iter().enumerate() {
            w32(&mut h, 0x34 + k * 4, *v);
        }
        w32(&mut h, 0x5C, iuse_off as i32);
        w32(&mut h, 0x60, free_off as i32);
        w32(&mut h, 0x64, next_free as i32);
        w32(&mut h, 0x68, csum_off as i32);
        w32(&mut h, 0x6C, clus_off as i32);
        w32(&mut h, 0x70, (usable / FRAG) as i32);
        w32(&mut h, 0x74, g.ipg as i32);
        let initedi = if used_ino > 0 { (align(used_ino, INOPB)).min(g.ipg) } else { g.ipg.min(2 * INOPB) };
        w32(&mut h, 0x78, initedi as i32);
        h[0x88..0x90].copy_from_slice(&now.to_le_bytes());
        for i in 0..used_ino {
            h[iuse_off + (i / 8) as usize] |= 1 << (i % 8);
        }
        h[free_off..free_off + fbm].copy_from_slice(&fb);
        h[clus_off..clus_off + clmap.len()].copy_from_slice(&clmap);
        for k in 1..=g.contig as usize {
            w32(&mut h, csum_off + k * 4, clsum[k]);
        }
        f.write_all_at(&h, ((start + g.cblkno) * FSIZE) as u64)?;
        let co = (cg * CSUM) as usize;
        if co + 16 <= cs.len() {
            cs[co..co + 4].copy_from_slice(&(dirs as i32).to_le_bytes());
            cs[co + 4..co + 8].copy_from_slice(&(nbfree as i32).to_le_bytes());
            cs[co + 8..co + 12].copy_from_slice(&(free_ino as i32).to_le_bytes());
            cs[co + 12..co + 16].copy_from_slice(&(nffree as i32).to_le_bytes());
        }
        // inode table
        let mut it = vec![0u8; (g.ipg * INODE) as usize];
        let inited = g.ipg.min(2 * INOPB);
        for i in 0..g.ipg {
            let ino = (first_ino + i) as u32;
            let o = (i * INODE) as usize;
            if let Some(rec) = inodes.get(&ino) {
                it[o..o + 256].copy_from_slice(&inode_bytes(rec, now));
            } else if i < inited {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let gn = (seed % 0x7FFF_FFFE) as i32 + 1;
                it[o + 0x50..o + 0x54].copy_from_slice(&gn.to_le_bytes());
            }
        }
        f.write_all_at(&it, ((start + g.iblkno) * FSIZE) as u64)?;
        if cg > 0 && (start + g.sblkno) * FSIZE + SB_SIZE <= (start + usable) * FSIZE {
            // placeholder, rewritten below with final counts
            f.write_all_at(&sb_tmp, ((start + g.sblkno) * FSIZE) as u64)?;
        }
    }
    f.write_all_at(&cs, (g.dblkno * FSIZE) as u64)?;
    let sb = superblock(&g, now, 1 + dir_count, t_nb, t_ni, t_nf, volume, fsid);
    f.write_all_at(&sb, SB_OFF as u64)?;
    for cg in 1..g.ncg {
        let start = cg * g.fpg;
        let usable = if cg == g.ncg - 1 { g.total_frags - start } else { g.fpg };
        if (start + g.sblkno) * FSIZE + SB_SIZE <= (start + usable) * FSIZE {
            f.write_all_at(&sb, ((start + g.sblkno) * FSIZE) as u64)?;
        }
    }
    // recovery block (struct fsrecovery) at the end of the sector before the superblock
    let mut rec = [0u8; 20];
    rec[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    rec[4..8].copy_from_slice(&(g.fpg as i32).to_le_bytes());
    rec[8..12].copy_from_slice(&3i32.to_le_bytes());
    rec[12..16].copy_from_slice(&(g.sblkno as i32).to_le_bytes());
    rec[16..20].copy_from_slice(&(g.ncg as i32).to_le_bytes());
    f.write_all_at(&rec, (SB_OFF - 20) as u64)?;
    f.sync_all()?;
    Ok(nfiles)
}

// ------------------------------------------------------------------ reader

pub fn probe(f: &File) -> Result<bool> {
    let mut m = [0u8; 4];
    if f.metadata()?.len() < (SB_OFF + SB_SIZE) as u64 {
        return Ok(false);
    }
    f.read_exact_at(&mut m, (SB_OFF + 0x55C) as u64)?;
    Ok(i32::from_le_bytes(m) == MAGIC)
}

struct Vol {
    f: Arc<File>,
    bsize: i64,
    fsize: i64,
    ipg: i64,
    fpg: i64,
    iblkno: i64,
}

struct Ino {
    mode: u16,
    size: i64,
    direct: [i64; 12],
    ind: [i64; 3],
}

impl Vol {
    fn inode(&self, n: u32) -> Result<Ino> {
        let cg = n as i64 / self.ipg;
        let off = (cg * self.fpg + self.iblkno) * self.fsize + (n as i64 % self.ipg) * INODE;
        let mut b = [0u8; 256];
        self.f.read_exact_at(&mut b, off as u64)?;
        let mut direct = [0i64; 12];
        for (i, d) in direct.iter_mut().enumerate() {
            *d = i64::from_le_bytes(b[0x70 + i * 8..0x78 + i * 8].try_into().unwrap());
        }
        let mut ind = [0i64; 3];
        for (i, d) in ind.iter_mut().enumerate() {
            *d = i64::from_le_bytes(b[0xD0 + i * 8..0xD8 + i * 8].try_into().unwrap());
        }
        Ok(Ino { mode: u16::from_le_bytes([b[0], b[1]]), size: i64::from_le_bytes(b[0x10..0x18].try_into().unwrap()), direct, ind })
    }
    fn ptrs(&self, frag: i64) -> Result<Vec<i64>> {
        let mut b = vec![0u8; self.bsize as usize];
        self.f.read_exact_at(&mut b, (frag * self.fsize) as u64)?;
        Ok(b.chunks(8).map(|c| i64::from_le_bytes(c.try_into().unwrap())).collect())
    }
    fn collect(&self, frag: i64, level: u32, need: &mut i64, out: &mut Vec<i64>) -> Result<()> {
        if *need <= 0 {
            return Ok(());
        }
        for p in self.ptrs(frag)? {
            if *need <= 0 {
                break;
            }
            if level == 0 {
                out.push(p);
                *need -= 1;
            } else {
                if p == 0 {
                    bail!("UFS2 indirect block is missing.");
                }
                self.collect(p, level - 1, need, out)?;
            }
        }
        Ok(())
    }
    fn extents(&self, ino: &Ino) -> Result<Vec<(u64, u64)>> {
        let nblocks = (ino.size + self.bsize - 1) / self.bsize;
        let mut blocks: Vec<i64> = ino.direct.iter().take(nblocks.min(12) as usize).copied().collect();
        let mut need = nblocks - blocks.len() as i64;
        for (lvl, &p) in ino.ind.iter().enumerate() {
            if need <= 0 {
                break;
            }
            if p == 0 {
                bail!("UFS2 file is missing an indirect block.");
            }
            self.collect(p, lvl as u32, &mut need, &mut blocks)?;
        }
        let mut ex: Vec<(u64, u64)> = Vec::new();
        let mut rem = ino.size;
        for b in blocks {
            let n = rem.min(self.bsize);
            let off = (b * self.fsize) as u64;
            match ex.last_mut() {
                Some(l) if l.0 + l.1 == off => l.1 += n as u64,
                _ => ex.push((off, n as u64)),
            }
            rem -= n;
        }
        Ok(ex)
    }
}

pub fn read_tree(p: &Path) -> Result<Vec<SrcFile>> {
    let f = Arc::new(File::open(p)?);
    if !probe(&f)? {
        bail!("{} is not a UFS2 (FFPKG) image.", p.display());
    }
    let mut sb = vec![0u8; SB_SIZE as usize];
    f.read_exact_at(&mut sb, SB_OFF as u64)?;
    let r32 = |o: usize| i32::from_le_bytes(sb[o..o + 4].try_into().unwrap()) as i64;
    let v = Vol { f: f.clone(), bsize: r32(0x30), fsize: r32(0x34), ipg: r32(0xB8), fpg: r32(0xBC), iblkno: r32(0x10) };
    if v.bsize <= 0 || v.fsize <= 0 || v.ipg <= 0 || v.fpg <= 0 {
        bail!("UFS2 superblock geometry is invalid.");
    }
    let mut out = Vec::new();
    walk(&v, ROOT_INO, "", &mut out, 0)?;
    out.sort_by(|a: &SrcFile, b| a.path.cmp(&b.path));
    Ok(out)
}

fn walk(v: &Vol, dir: u32, prefix: &str, out: &mut Vec<SrcFile>, depth: u32) -> Result<()> {
    if depth > 64 {
        bail!("UFS2 directory nesting is too deep.");
    }
    let ino = v.inode(dir)?;
    if ino.mode & 0xF000 != 0x4000 {
        bail!("UFS2 inode {dir} is not a directory.");
    }
    let ex = v.extents(&ino)?;
    let r = Reader::Extents(v.f.clone(), Arc::new(ex));
    let mut d = vec![0u8; ino.size as usize];
    r.read_at(0, &mut d)?;
    let mut i = 0;
    while i + 8 <= d.len() {
        let child = u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
        let rl = u16::from_le_bytes([d[i + 4], d[i + 5]]) as usize;
        let ty = d[i + 6];
        let nl = d[i + 7] as usize;
        if rl < 8 || i + rl > d.len() {
            bail!("UFS2 directory entry is malformed.");
        }
        if child != 0 && nl > 0 && 8 + nl <= rl {
            let name = String::from_utf8_lossy(&d[i + 8..i + 8 + nl]).into_owned();
            if name != "." && name != ".." {
                let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
                let ci = v.inode(child)?;
                if ty == DT_DIR || ci.mode & 0xF000 == 0x4000 {
                    walk(v, child, &path, out, depth + 1)?;
                } else if ci.mode & 0xF000 == 0x8000 {
                    let ex = v.extents(&ci)?;
                    out.push(SrcFile { path, len: ci.size as u64, src: Source::Extents(v.f.clone(), Arc::new(ex)) });
                }
            }
        }
        i += rl;
    }
    Ok(())
}
