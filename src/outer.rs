//! Outer (encrypted) PFS reader: superblock, inode table, uroot, and pfs_image.dat access.
//!
//! Ported from ProsperoPkgTool.Containers.OuterPfsReader.

use anyhow::{Result, anyhow, bail};
use std::collections::HashMap;
use std::fs::File;
use std::sync::Arc;

use crate::crypto::{AesXts, sha3_256};
use crate::util::{le16, le32, le64, read_at};

pub const BLOCK: u64 = 0x10000;
const SB_MAGIC: i64 = 20130315;
const SIGNED_FLAG: u64 = 0x8000_0000_0000;
const PLAIN_NOAUTH_SEED: &[u8; 16] = b"PPRPLAIN-NOAUTH!";

struct S32Inode {
    mode: u16,
    size: i64,
    blocks: u32,
    direct: [i32; 12],
    indirect: [i32; 5],
}

pub struct OuterFile {
    pub size: i64,
    pub blocks: Vec<i32>,
    pub signed: bool,
}

pub struct OuterPfs {
    file: Arc<File>,
    pfs_offset: u64,
    pub superblock_index: u64,
    pub block_count: u64,
    pub seed: [u8; 16],
    pub superblock: Vec<u8>,
    pub plain_noauth: bool,
    xts: Option<AesXts>,
}

impl OuterPfs {
    pub fn open(file: Arc<File>, pfs_offset: u64, pfs_size: u64, hint: Option<u64>) -> Result<OuterPfs> {
        if pfs_size < BLOCK {
            bail!("PFS region is too small to contain a superblock.");
        }
        let n = pfs_size / BLOCK;
        let mut buf = vec![0u8; BLOCK as usize];
        let probe = |i: u64, buf: &mut Vec<u8>| -> Result<bool> {
            read_at(&file, pfs_offset + i * BLOCK, buf)?;
            Ok(le64(buf, 8) as i64 == SB_MAGIC)
        };
        let mut found = None;
        if let Some(h) = hint.filter(|&h| h < n) {
            if probe(h, &mut buf)? {
                found = Some(h);
            }
        }
        if found.is_none() {
            for i in 0..n {
                if probe(i, &mut buf)? {
                    found = Some(i);
                    break;
                }
            }
        }
        let idx = found.ok_or_else(|| anyhow!("No plaintext PFS superblock found in the outer image."))?;
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&buf[880..896]);
        Ok(OuterPfs {
            file,
            pfs_offset,
            superblock_index: idx,
            block_count: n,
            plain_noauth: &seed == PLAIN_NOAUTH_SEED,
            seed,
            superblock: buf,
            xts: None,
        })
    }

    pub fn set_keys(&mut self, xts: AesXts) {
        self.xts = Some(xts);
    }

    /// Length of pfs_image.dat (the inner image), in bytes.
    pub fn inner_image_len(&self) -> u64 {
        self.superblock_index.saturating_sub(1) * BLOCK
    }

    pub fn verify_superblock_icv(&self) -> bool {
        if self.plain_noauth {
            return true;
        }
        let mut a = self.superblock[..1440].to_vec();
        a[896..928].fill(0);
        sha3_256(&a)[..] == self.superblock[896..928]
    }

    /// Read and decrypt one outer block into `out` (must be 64 KiB).
    pub fn read_block_into(&self, index: u64, signed: bool, out: &mut [u8]) -> Result<()> {
        if index >= self.block_count {
            bail!("outer block {index} out of range");
        }
        read_at(&self.file, self.pfs_offset + index * BLOCK, out)?;
        if index == self.superblock_index || self.plain_noauth {
            return Ok(());
        }
        let sector = if signed { (index as u32 as u64) | SIGNED_FLAG } else { index as u32 as u64 };
        self.xts.as_ref().expect("keys not set").decrypt_in_place(out, sector);
        Ok(())
    }

    pub fn read_block(&self, index: u64, signed: bool) -> Result<Vec<u8>> {
        let mut v = vec![0u8; BLOCK as usize];
        self.read_block_into(index, signed, &mut v)?;
        Ok(v)
    }

    /// Read a byte range of the decrypted inner image (pfs_image.dat).
    pub fn read_inner_region(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let len = out.len() as u64;
        if offset + len > self.inner_image_len() {
            bail!("Inner-image region 0x{offset:X}+0x{len:X} is outside pfs_image.dat.");
        }
        if len == 0 {
            return Ok(());
        }
        let first = offset / BLOCK;
        let last = (offset + len - 1) / BLOCK;
        let mut tmp = vec![0u8; BLOCK as usize];
        let mut done = 0usize;
        for b in first..=last {
            let start = if b == first { (offset - b * BLOCK) as usize } else { 0 };
            let n = ((BLOCK as usize) - start).min(out.len() - done);
            if start == 0 && n == BLOCK as usize {
                self.read_block_into(b, false, &mut out[done..done + n])?;
            } else {
                self.read_block_into(b, false, &mut tmp)?;
                out[done..done + n].copy_from_slice(&tmp[start..start + n]);
            }
            done += n;
        }
        Ok(())
    }

    fn read_inode_table(&self) -> Result<Vec<S32Inode>> {
        let sb = &self.superblock;
        let sig = &sb[80..80 + 784];
        let mut extra = 0u64;
        for i in 0..5 {
            if (le64(sig, 580 + i * 40 + 8) as i64) > 0 {
                extra += 1;
            }
        }
        let ninodes = le64(sb, 48) as i64;
        let nblocks = le64(sb, 64) as i64;
        if !(0..=i32::MAX as i64).contains(&ninodes) || !(0..=4096).contains(&nblocks) {
            bail!("The outer PFS superblock declares an implausible inode table.");
        }
        let start = self.superblock_index + 1 + extra;
        let mut table = vec![0u8; nblocks as usize * BLOCK as usize];
        for j in 0..nblocks as u64 {
            self.read_block_into(start + j, true, &mut table[(j * BLOCK) as usize..((j + 1) * BLOCK) as usize])?;
        }
        let mut inodes = Vec::with_capacity(ninodes as usize);
        for k in 0..ninodes as usize {
            let off = k * 712;
            if off + 712 > table.len() {
                bail!("The outer PFS inode table is truncated.");
            }
            let s = &table[off..off + 712];
            let mut direct = [0i32; 12];
            for (i, d) in direct.iter_mut().enumerate() {
                *d = le32(s, 100 + i * 36 + 32) as i32;
            }
            let mut indirect = [0i32; 5];
            for (i, d) in indirect.iter_mut().enumerate() {
                *d = le32(s, 532 + i * 36 + 32) as i32;
            }
            inodes.push(S32Inode { mode: le16(s, 0), size: le64(s, 8) as i64, blocks: le32(s, 96), direct, indirect });
        }
        if inodes.len() <= 2 {
            bail!("The outer PFS inode table is missing its uroot inode.");
        }
        let r = &inodes[2];
        if (r.mode & 0xF000) != 0x4000
            || r.size <= 0
            || r.size as u64 > self.block_count * BLOCK
            || r.blocks == 0
            || r.blocks as u64 > self.block_count
        {
            bail!(
                "The outer PFS inode table did not yield a valid uroot directory: the passcode is wrong, the outer-PFS layout is unsupported, or the package is corrupt."
            );
        }
        Ok(inodes)
    }

    fn collect_indirect(&self, root: i64, depth: u32, max: usize, out: &mut Vec<i32>) -> Result<()> {
        if !(1..=5).contains(&depth) {
            bail!("Outer indirect tree depth {depth} is out of range.");
        }
        if out.len() >= max {
            return Ok(());
        }
        if root < 0 || root as u64 >= self.block_count {
            bail!("An outer inode references an out-of-range metadata block: the passcode is wrong, the outer-PFS layout is unsupported, or the package is corrupt.");
        }
        let blk = self.read_block(root as u64, true)?;
        for i in 0..1820 {
            if out.len() >= max {
                break;
            }
            let n = le32(&blk, i * 36 + 32) as i32;
            if depth == 1 {
                out.push(n);
            } else if n > 0 {
                self.collect_indirect(n as i64, depth - 1, max, out)?;
            } else {
                bail!("Outer indirect block {root} entry {i} has no child.");
            }
        }
        Ok(())
    }

    fn resolve_blocks(&self, ino: &S32Inode) -> Result<Vec<i32>> {
        if ino.blocks as u64 > self.block_count {
            bail!(
                "Outer inode declares {} blocks, more than the image's {} blocks: the passcode is wrong, the outer-PFS layout is unsupported, or the package is corrupt.",
                ino.blocks,
                self.block_count
            );
        }
        let want = ino.blocks as usize;
        let mut list = Vec::with_capacity(want);
        for &d in ino.direct.iter() {
            if list.len() >= want {
                break;
            }
            list.push(d);
        }
        for (j, &ind) in ino.indirect.iter().enumerate() {
            if list.len() >= want {
                break;
            }
            if ind <= 0 {
                continue;
            }
            self.collect_indirect(ind as i64, j as u32 + 1, want, &mut list)?;
        }
        if list.len() < want {
            bail!("Outer inode resolves {} blocks but declares {}; the indirect tree is incomplete.", list.len(), want);
        }
        Ok(list)
    }

    pub fn read_file(&self, f: &OuterFile) -> Result<Vec<u8>> {
        let total = (f.size.max(0) as u64).min(f.blocks.len() as u64 * BLOCK) as usize;
        let mut out = vec![0u8; total];
        let mut done = 0usize;
        let mut tmp = vec![0u8; BLOCK as usize];
        for &b in &f.blocks {
            if done >= total {
                break;
            }
            if b < 0 {
                bail!("Outer file references a negative block index.");
            }
            self.read_block_into(b as u64, f.signed, &mut tmp)?;
            let n = (BLOCK as usize).min(total - done);
            out[done..done + n].copy_from_slice(&tmp[..n]);
            done += n;
        }
        Ok(out)
    }

    pub fn enumerate_files(&self) -> Result<HashMap<String, OuterFile>> {
        let inodes = self.read_inode_table()?;
        let root = &inodes[2];
        let rb = self.resolve_blocks(root)?;
        let dir = self.read_file(&OuterFile { size: root.size, blocks: rb, signed: true })?;
        let n = (root.size as usize).min(dir.len());
        let mut out = HashMap::new();
        let mut i = 0usize;
        while i + 16 <= n {
            let ino = le32(&dir, i) as usize;
            let cnt = le32(&dir, i + 8) as usize;
            let ent = le32(&dir, i + 12) as usize;
            if ent < 16 || i + ent > n {
                break;
            }
            let name_end = (i + 16 + cnt).min(dir.len());
            let name = String::from_utf8_lossy(&dir[i + 16..name_end]).into_owned();
            i += ent;
            if name == "." || name == ".." {
                continue;
            }
            let Some(node) = inodes.get(ino) else { bail!("Outer directory references an invalid inode.") };
            let signed = !name.eq_ignore_ascii_case("pfs_image.dat");
            let blocks = self.resolve_blocks(node)?;
            out.insert(name.to_ascii_lowercase(), OuterFile { size: node.size, blocks, signed });
        }
        Ok(out)
    }

    pub fn read_naps(&self) -> Result<Vec<u8>> {
        let files = self.enumerate_files()?;
        let f = files.get("naps_pkg_layout.dat").ok_or_else(|| anyhow!("Outer PFS uroot is missing naps_pkg_layout.dat."))?;
        self.read_file(f)
    }
}
