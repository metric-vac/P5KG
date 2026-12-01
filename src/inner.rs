//! Decoding the inner image (NAPS blocks -> uncompressed mount) and walking the inner PFS.
//!
//! Ported from ProsperoPs5InnerImageReader, ProsperoInnerMountStream, ProsperoInnerPfsReader
//! and ProsperoPackageContent.ReadFileBacked.

use anyhow::{Context, Result, anyhow, bail};
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::Arc;

use crate::crypto::{AesXts, DEFAULT_PASSCODE, compute_ekpfs, derive_outer_pfs_xts_keys};
use crate::kraken;
use crate::naps::{self, BlockPlan, InnerBlock};
use crate::outer::OuterPfs;
use crate::pkg::{Package, PackageKind};
use crate::util::{le32, le64};

const SB_MAGIC: i64 = 20130315;
const INODE_SIZE: u64 = 168;
const INODES_PER_BLOCK: u64 = 390;

/// Source of inner-image (pfs_image.dat) bytes.
pub trait InnerSource: Sync {
    fn read_inner(&self, offset: u64, out: &mut [u8]) -> Result<()>;
}

impl InnerSource for OuterPfs {
    fn read_inner(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        self.read_inner_region(offset, out)
    }
}

fn kraken_fail(b: &InnerBlock, detail: &str) -> anyhow::Error {
    anyhow!(
        "Kraken decode failed for NAPS block at logical 0x{:X}, source 0x{:X}+0x{:X} ({detail}).",
        b.uncompressed_offset,
        b.compressed_offset,
        b.compressed_length
    )
}

/// Decode NAPS block `idx` into `out` (`out.len() == uncompressed_length`). `scratch` is reused across calls.
pub fn decode_block_into(blocks: &[InnerBlock], idx: usize, src: &dyn InnerSource, inner_len: i64, out: &mut [u8], scratch: &mut Vec<u8>) -> Result<()> {
    decode_rec(blocks, idx, src, inner_len, out, scratch, 0)
}

fn decode_rec(blocks: &[InnerBlock], idx: usize, src: &dyn InnerSource, inner_len: i64, out: &mut [u8], scratch: &mut Vec<u8>, depth: u32) -> Result<()> {
    if depth > 32 {
        bail!("NAPS dedup alias chain is too deep to resolve.");
    }
    let b = &blocks[idx];
    let ulen = b.uncompressed_length as usize;
    debug_assert_eq!(out.len(), ulen);
    if ulen == 0 || b.is_zero_hole {
        out.fill(0);
        return Ok(());
    }
    if b.is_fill {
        let clen = b.compressed_length as usize;
        let even = (b.even_compressed_length as usize).min(clen);
        let mut raw = vec![0u8; clen];
        src.read_inner(b.compressed_offset as u64, &mut raw)?;
        use ps5upload_fpkg::kraken::{Half, decode_block};
        let mut halves = vec![Half::Entropy(raw[..even].to_vec())];
        if clen > even {
            halves.push(Half::Entropy(raw[even..].to_vec()));
        }
        // A short tail block may carry full 128 KiB halves (Sony's all-zero half is one fixed
        // 8-byte form): decode at the halves' own size and keep the block's bytes.
        let data = decode_block(&halves, ulen)
            .or_else(|_| decode_block(&halves, halves.len() * 0x20000))
            .map_err(|e| anyhow!("fill block at logical 0x{:X}: {e}", b.uncompressed_offset))?;
        if data.len() < ulen {
            bail!("fill block at logical 0x{:X} is short", b.uncompressed_offset);
        }
        out.copy_from_slice(&data[..ulen]);
        return Ok(());
    }
    if b.is_alias {
        out.fill(0);
        let s = b.source_block_index;
        if s < 0 || s as usize >= blocks.len() {
            return Ok(());
        }
        let sb = &blocks[s as usize];
        let n = ulen.min(sb.uncompressed_length as usize);
        if n > 0 {
            let mut tmp = vec![0u8; sb.uncompressed_length as usize];
            decode_rec(blocks, s as usize, src, inner_len, &mut tmp, scratch, depth + 1)?;
            out[..n].copy_from_slice(&tmp[..n]);
        }
        return Ok(());
    }
    if !b.is_kraken {
        if b.compressed_offset < 0 || (b.compressed_length as usize) < ulen || b.compressed_offset + ulen as i64 > inner_len {
            bail!(
                "Stored NAPS block at logical 0x{:X} reads outside pfs_image.dat (source 0x{:X}, length 0x{:X}).",
                b.uncompressed_offset,
                b.compressed_offset,
                ulen
            );
        }
        return src.read_inner(b.compressed_offset as u64, out);
    }
    if b.compressed_offset < 0 || b.compressed_length <= 0 || b.compressed_offset + b.compressed_length as i64 > inner_len {
        bail!(
            "Kraken NAPS block at logical 0x{:X} has invalid source range 0x{:X}+0x{:X}.",
            b.uncompressed_offset,
            b.compressed_offset,
            b.compressed_length
        );
    }
    scratch.resize(b.compressed_length as usize, 0);
    src.read_inner(b.compressed_offset as u64, scratch)?;
    let first = if b.uncompressed_length > 131072 { b.even_compressed_length } else { 0 };
    match kraken::decode_block(scratch, b.kraken_flags, first, out) {
        kraken::Status::Success => Ok(()),
        s => Err(kraken_fail(b, &format!("status {s:?}, flags 0x{:02X}", b.kraken_flags))),
    }
}

/// Random-access reader over the reconstructed (uncompressed) inner mount, with a tiny block cache.
pub struct MountReader<'a> {
    pub blocks: &'a [InnerBlock],
    pub src: &'a dyn InnerSource,
    pub inner_len: i64,
    pub len: i64,
    cache: RefCell<Vec<(usize, Vec<u8>)>>,
    scratch: RefCell<Vec<u8>>,
    budget: Option<std::cell::Cell<i64>>,
}

impl<'a> MountReader<'a> {
    pub fn new(blocks: &'a [InnerBlock], src: &'a dyn InnerSource, inner_len: i64) -> Result<Self> {
        if blocks.is_empty() {
            bail!("The inner image has no decodable blocks.");
        }
        let len = naps::mount_size(blocks);
        if len <= 0 {
            bail!("The inner mount has no addressable bytes.");
        }
        Ok(MountReader { blocks, src, inner_len, len, cache: RefCell::new(Vec::new()), scratch: RefCell::new(Vec::new()), budget: None })
    }

    fn with_budget(mut self, bytes: i64) -> Self {
        self.budget = Some(std::cell::Cell::new(bytes));
        self
    }

    pub fn find_block(&self, pos: i64) -> Result<usize> {
        let i = self.blocks.partition_point(|b| b.end() <= pos);
        if i < self.blocks.len() && self.blocks[i].uncompressed_offset <= pos {
            Ok(i)
        } else {
            Err(anyhow!("Inner mount offset 0x{pos:X} is not covered by any NAPS block."))
        }
    }

    fn with_block<R>(&self, idx: usize, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        {
            let c = self.cache.borrow();
            if let Some((_, d)) = c.iter().find(|(i, _)| *i == idx) {
                return Ok(f(d));
            }
        }
        let b = &self.blocks[idx];
        if let Some(budget) = &self.budget {
            let cost = if b.is_kraken { b.compressed_length as i64 } else { b.uncompressed_length as i64 };
            if cost > budget.get() {
                bail!("NAPS interpretation remains ambiguous: metadata probe exceeded its 32 MiB source-read budget.");
            }
            budget.set(budget.get() - cost);
        }
        let mut data = vec![0u8; b.uncompressed_length as usize];
        decode_block_into(self.blocks, idx, self.src, self.inner_len, &mut data, &mut self.scratch.borrow_mut())?;
        let r = f(&data);
        let mut c = self.cache.borrow_mut();
        if c.len() >= 8 {
            c.remove(0);
        }
        c.push((idx, data));
        Ok(r)
    }

    pub fn read_at(&self, mut pos: i64, buf: &mut [u8]) -> Result<()> {
        if pos < 0 || pos + buf.len() as i64 > self.len {
            bail!("read beyond end of inner mount");
        }
        let mut done = 0usize;
        while done < buf.len() {
            let idx = self.find_block(pos)?;
            let b = &self.blocks[idx];
            let inb = (pos - b.uncompressed_offset) as usize;
            let n = (b.uncompressed_length as usize - inb).min(buf.len() - done);
            if n == 0 {
                bail!("Inner mount offset 0x{pos:X} maps to an empty NAPS block.");
            }
            self.with_block(idx, |d| buf[done..done + n].copy_from_slice(&d[inb..inb + n]))?;
            done += n;
            pos += n as i64;
        }
        Ok(())
    }

    fn read_vec(&self, pos: i64, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.read_at(pos, &mut v)?;
        Ok(v)
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub path: String,
    pub is_dir: bool,
    pub offset: i64,
    pub size: i64,
    #[allow(dead_code)]
    pub inode: u32,
}

#[derive(Clone, Copy)]
struct Inode {
    is_dir: bool,
    size: i64,
    offset: u64,
}

fn probe_sb(m: &MountReader, off: i64) -> bool {
    let mut p = [0u8; 40];
    if off + 65536 > m.len || m.read_at(off, &mut p).is_err() {
        return false;
    }
    le64(&p, 0) as i64 == 2 && le64(&p, 8) as i64 == SB_MAGIC && le32(&p, 32) == 65536
}

/// ProsperoInnerPfsReader.Enumerate(Stream, ...)
pub fn enumerate(m: &MountReader, hint: i64, repair: bool) -> Result<(Vec<Entry>, bool)> {
    let sb = if hint >= 0 && probe_sb(m, hint) {
        hint
    } else {
        let mut f = None;
        let mut o = 0i64;
        while o + 65536 <= m.len {
            if probe_sb(m, o) {
                f = Some(o);
                break;
            }
            o += 65536;
        }
        f.ok_or_else(|| anyhow!("No supported inner PFSv2 superblock was found in the reconstructed mount."))?
    };
    let count = le64(&m.read_vec(sb + 48, 8)?, 0) as i64;
    if !(1..=i32::MAX as i64).contains(&count) {
        bail!("Inner PFS inode count is invalid.");
    }
    let tbl = sb + 65536;
    let nblk = (count as u64).div_ceil(INODES_PER_BLOCK) as i64;
    if tbl + nblk * 65536 > m.len {
        bail!("Inner PFS inode table is outside the reconstructed mount.");
    }
    let mut inodes = Vec::with_capacity(count as usize);
    for bi in 0..nblk {
        let blk = m.read_vec(tbl + bi * 65536, 65536)?;
        for k in 0..INODES_PER_BLOCK {
            let i = bi as u64 * INODES_PER_BLOCK + k;
            if i >= count as u64 {
                break;
            }
            let s = &blk[(k * INODE_SIZE) as usize..((k + 1) * INODE_SIZE) as usize];
            let mode = u16::from_le_bytes([s[0], s[1]]);
            inodes.push(Inode { is_dir: mode == 16744 || mode == 16749, size: le64(s, 8) as i64, offset: le64(s, 96) });
        }
    }
    let repaired = repair_truncated(&mut inodes, sb, nblk, m.len, repair)?;
    let mut result = Vec::new();
    let mut active = HashSet::new();
    walk(m, &inodes, 0, String::new(), &mut result, &mut active)?;
    Ok((result, repaired))
}

fn walk(m: &MountReader, inodes: &[Inode], idx: u32, prefix: String, out: &mut Vec<Entry>, active: &mut HashSet<u32>) -> Result<()> {
    let Some(&ino) = inodes.get(idx as usize) else { bail!("Inner PFS directory references an invalid inode.") };
    if !active.insert(idx) {
        bail!("Inner PFS directory graph contains a cycle.");
    }
    if !ino.is_dir {
        bail!("Inner PFS directory entry points to a regular inode.");
    }
    let off = i64::try_from(ino.offset).map_err(|_| anyhow!("Inner PFS offset is invalid."))?;
    if ino.size < 0 || off > m.len || ino.size > m.len - off {
        bail!("Inner PFS directory bytes lie outside the reconstructed mount.");
    }
    if ino.size > i32::MAX as i64 {
        bail!("Inner PFS directory is too large to enumerate.");
    }
    let d = m.read_vec(off, ino.size as usize)?;
    let mut subdirs = Vec::new();
    let mut i = 0usize;
    while i + 16 <= d.len() {
        let child = le32(&d, i);
        let typ = le32(&d, i + 4) as i32;
        let nlen = le32(&d, i + 8) as i32;
        let elen = le32(&d, i + 12) as i32;
        if elen == 0 {
            break;
        }
        if elen < 16 || elen as usize > d.len() - i || nlen < 0 || nlen > elen - 16 {
            bail!("Inner PFS directory record is malformed.");
        }
        let name = String::from_utf8_lossy(&d[i + 16..i + 16 + nlen as usize]).into_owned();
        i += elen as usize;
        if name == "." || name == ".." {
            continue;
        }
        if name.is_empty() || name.contains('/') || child as usize >= inodes.len() {
            bail!("Inner PFS directory contains an invalid name or inode.");
        }
        let path = format!("{prefix}/{name}");
        let c = inodes[child as usize];
        let is_dir = typ == 3;
        if is_dir != c.is_dir {
            bail!("Inner PFS dirent type disagrees with its inode.");
        }
        if is_dir {
            subdirs.push((child, path));
        } else {
            let off = i64::try_from(c.offset).map_err(|_| anyhow!("Inner PFS offset is invalid."))?;
            out.push(Entry { path, is_dir: false, offset: off, size: c.size, inode: child });
        }
    }
    for (child, path) in subdirs {
        let c = inodes[child as usize];
        out.push(Entry { path: path.clone(), is_dir: true, offset: c.offset as i64, size: c.size, inode: child });
        walk(m, inodes, child, path, out, active)?;
    }
    active.remove(&idx);
    Ok(())
}

fn repair_truncated(inodes: &mut [Inode], sb: i64, nblk: i64, mount_len: i64, repair: bool) -> Result<bool> {
    let meta_end = sb + (1 + nblk) * 65536;
    if meta_end <= u32::MAX as i64 {
        return Ok(false);
    }
    let high = (meta_end as u64) & 0xFFFF_FFFF_0000_0000;
    let mut any = false;
    for (i, ino) in inodes.iter_mut().enumerate() {
        if !ino.is_dir || ino.offset >= meta_end as u64 {
            continue;
        }
        if !repair {
            bail!(
                "Inner PFS inode {i} DataOffset 0x{:X} lies below the inner metadata region 0x{meta_end:X}: the inode's 64-bit offset was truncated to 32 bits. Re-run with --repair-offsets to reconstruct the directory offsets for listing.",
                ino.offset
            );
        }
        let fixed = high | (ino.offset & 0xFFFF_FFFF);
        if fixed < meta_end as u64 || fixed >= mount_len as u64 {
            bail!("Inner PFS inode {i} DataOffset 0x{:X} cannot be repaired.", ino.offset);
        }
        ino.offset = fixed;
        any = true;
    }
    Ok(any)
}

/// A finalized debug package opened down to its inner PFS.
pub struct Decoded {
    pub outer: Arc<OuterPfs>,
    pub naps: Vec<u8>,
    pub plan: BlockPlan,
    pub inner_len: i64,
    pub mount_len: i64,
    pub icv_valid: bool,
    pub entries: Vec<Entry>,
    #[allow(dead_code)]
    pub repaired: bool,
}

impl Decoded {
    pub fn blocks(&self) -> &[InnerBlock] {
        &self.plan.blocks
    }
    #[allow(dead_code)]
    pub fn mount(&self) -> Result<MountReader<'_>> {
        MountReader::new(&self.plan.blocks, self.outer.as_ref(), self.inner_len)
    }
}

fn outer_sb_hint(pkg: &Package, pfs_size: u64) -> Result<Option<u64>> {
    let mut b = [0u8; 96];
    pkg.read_at(0, &mut b)?;
    let v = le64(&b, 32);
    if v < 65536 || (v - 65536) % 65536 != 0 {
        return Ok(None);
    }
    let i = (v - 65536) / 65536;
    Ok(if i < pfs_size / 65536 { Some(i) } else { None })
}

fn inner_sb_hint(pkg: &Package) -> Result<i64> {
    let mut b = [0u8; 88];
    pkg.read_at(0, &mut b)?;
    let v = le64(&b, 80);
    Ok(if v == 0 { -1 } else { (v * 65536) as i64 })
}

pub fn open_outer(pkg: &Package, passcode: Option<&str>) -> Result<OuterPfs> {
    let fih = pkg.fih.as_ref().ok_or_else(|| anyhow!("The package has no finalized FIH/PFS payload."))?;
    let file = Arc::new(pkg.file.try_clone()?);
    let mut outer = OuterPfs::open(file, fih.pfs_offset, fih.pfs_size, outer_sb_hint(pkg, fih.pfs_size)?)?;
    let pass = passcode.unwrap_or(DEFAULT_PASSCODE);
    let ekpfs = compute_ekpfs(&pkg.cnt.content_id, pass)?;
    let (tweak, data) = derive_outer_pfs_xts_keys(&ekpfs, &outer.seed);
    outer.set_keys(AesXts::new(&data, &tweak));
    Ok(outer)
}

/// ProsperoPackageContent.ReadFileBacked equivalent (always streams; nothing is loaded whole).
pub fn open_decoded(pkg: &Package, passcode: Option<&str>, repair: bool) -> Result<Decoded> {
    match pkg.kind {
        PackageKind::FinalizedDebug => {}
        PackageKind::FinalizedRetail => {
            bail!("Encrypted payload: key required (retail payload keys are not available to this clean-room reader).")
        }
        PackageKind::FinalizedPatchDebug => {
            bail!("Patch (LIH) payload reconstruction is not supported by this build; inspect it with `info`/`entries`.")
        }
        PackageKind::MetadataContainer => bail!("The package has no finalized FIH/PFS payload."),
    }
    if pkg.cnt.content_id.len() != 36 {
        bail!("The package CNT has no usable content ID for outer-PFS key derivation.");
    }
    let outer = Arc::new(open_outer(pkg, passcode)?);
    let naps_blob = outer.read_naps().context("reading naps_pkg_layout.dat")?;
    let inner_len = outer.inner_image_len() as i64;
    let sb_hint = inner_sb_hint(pkg)?;
    let probe = |cand: &[InnerBlock]| -> Result<()> {
        let m = MountReader::new(cand, outer.as_ref(), inner_len)?.with_budget(32 * 1024 * 1024);
        let (e, _) = enumerate(&m, sb_hint, false)?;
        if !e.iter().any(|x| x.is_dir && x.path == "/uroot") {
            bail!("NAPS metadata probe found no /uroot directory.");
        }
        Ok(())
    };
    let plan = naps::select(&naps_blob, inner_len, &probe)?;
    let mount_len = naps::mount_size(&plan.blocks);
    let (entries, repaired) = {
        let m = MountReader::new(&plan.blocks, outer.as_ref(), inner_len)?;
        enumerate(&m, sb_hint, repair)?
    };
    Ok(Decoded { icv_valid: outer.verify_superblock_icv(), outer, naps: naps_blob, plan, inner_len, mount_len, entries, repaired })
}

