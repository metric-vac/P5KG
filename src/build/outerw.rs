//! Outer PFS image writer (ProsperoOuterPfsBuilder.BuildForPackageToFile).

use anyhow::{Result, bail};
use rayon::prelude::*;
use std::fs::File;
use crate::util::FileExt;

use super::inner::{flt_hash, serialize_dirents};
use super::source::SrcFile;
use super::{BuildCtl, cancelled};
use crate::crypto::{AesXts, sha3_256};

const BS: usize = 65536;
const SIGNED: u64 = 0x8000_0000_0000;
const INODE: usize = 712;
const FANOUT: i64 = 1820;

pub struct OuterFile {
    pub name: &'static str,
    pub src: SrcFile,
    pub size_compressed: Option<i64>,
    pub signed: bool,
}

struct Node {
    block: usize,
    depth: u32,
    first: usize,
    count: usize,
    children: Vec<Node>,
}

pub struct OuterResult {
    pub image_len: i64,
    pub block_count: usize,
    pub superblock_index: usize,
    pub superblock: Vec<u8>,
    pub image_digests: Vec<u8>,
    pub file_first_block: Vec<usize>,
    pub file_block_count: Vec<usize>,
}

fn capacity(depth: u32) -> i64 {
    let mut n = 1i64;
    for _ in 0..depth {
        if n > 5067786833436690 {
            return i64::MAX;
        }
        n *= FANOUT;
    }
    n
}

fn alloc_node(depth: u32, first: usize, count: usize, next: &mut usize, allocated: &mut usize) -> Node {
    let block = *next;
    *next += 1;
    *allocated += 1;
    let mut children = Vec::new();
    if depth > 1 {
        let cap = capacity(depth - 1);
        let (mut rem, mut f) = (count, first);
        while rem > 0 {
            let n = (rem as i64).min(cap) as usize;
            children.push(alloc_node(depth - 1, f, n, next, allocated));
            f += n;
            rem -= n;
        }
    }
    Node { block, depth, first, count, children }
}

fn plan_tree(name: &str, blocks: usize, next: &mut usize, allocated: &mut usize) -> Result<Vec<(usize, Node)>> {
    let mut v = Vec::new();
    let mut rem = blocks.saturating_sub(12);
    let mut first = 12;
    for level in 0..5 {
        if rem == 0 {
            break;
        }
        let depth = level as u32 + 1;
        let n = (rem as i64).min(capacity(depth)) as usize;
        v.push((level, alloc_node(depth, first, n, next, allocated)));
        first += n;
        rem -= n;
    }
    if rem > 0 {
        bail!("Outer file '{name}' spans {blocks} blocks; one inode cannot address it.");
    }
    Ok(v)
}

fn serialize_node(n: &Node, file_first: usize, digests: &mut [u8], region: &mut [u8], region_start: usize) -> [u8; 32] {
    let mut blk = vec![0u8; BS];
    if n.depth == 1 {
        for i in 0..n.count {
            let db = file_first + n.first + i;
            blk[i * 36..i * 36 + 32].copy_from_slice(&digests[db * 32..db * 32 + 32]);
            blk[i * 36 + 32..i * 36 + 36].copy_from_slice(&(db as i32).to_le_bytes());
        }
    } else {
        for (j, c) in n.children.iter().enumerate() {
            let h = serialize_node(c, file_first, digests, region, region_start);
            blk[j * 36..j * 36 + 32].copy_from_slice(&h);
            blk[j * 36 + 32..j * 36 + 36].copy_from_slice(&(c.block as i32).to_le_bytes());
        }
    }
    let h = sha3_256(&blk);
    digests[n.block * 32..n.block * 32 + 32].copy_from_slice(&h);
    let o = (n.block - region_start) * BS;
    region[o..o + BS].copy_from_slice(&blk);
    h
}

fn write_dirent(block: &mut [u8], pos: usize, inode: u32, ty: i32, name: &str) -> usize {
    let d = serialize_dirents(&[(inode, ty, name.to_string())]);
    block[pos..pos + d.len()].copy_from_slice(&d);
    pos + d.len()
}

fn stamp_times(b: &mut [u8], ts: i64, ns: u32) {
    for k in 0..4 {
        b[24 + k * 8..32 + k * 8].copy_from_slice(&ts.to_le_bytes());
        b[56 + k * 4..60 + k * 4].copy_from_slice(&ns.to_le_bytes());
    }
}

pub fn superblock_icv(sb: &[u8]) -> [u8; 32] {
    let mut s = sb[..1440].to_vec();
    s[896..928].fill(0);
    sha3_256(&s)
}

#[allow(clippy::too_many_arguments)]
pub fn build_to_file(out: &File, out_off: u64, files: &[OuterFile], seed: &[u8; 16], xts: Option<&AesXts>, ts: i64, ns: u32, ctl: &BuildCtl) -> Result<OuterResult> {
    let nf = files.len();
    let mut first = vec![0usize; nf];
    let mut count = vec![0usize; nf];
    let mut lens = vec![0i64; nf];
    let mut nb = 0usize;
    for (i, f) in files.iter().enumerate() {
        lens[i] = f.src.len as i64;
        let c = (f.src.len as usize).div_ceil(BS).max(1);
        first[i] = nb;
        count[i] = c;
        nb += c;
    }
    let sb_i = nb;
    let ino_i = nb + 1;
    let sr_i = nb + 2;
    let flt_i = nb + 3;
    let region_start = flt_i + 1;
    let mut next = region_start;
    let mut allocated = 0usize;
    let mut plans = Vec::new();
    for (i, f) in files.iter().enumerate() {
        plans.push(plan_tree(f.name, count[i], &mut next, &mut allocated)?);
    }
    let uroot_i = next;
    let total_blocks = uroot_i + 1;
    let image_len = total_blocks as i64 * BS as i64;
    out.set_len(out_off + image_len as u64)?;
    let mut digests = vec![0u8; total_blocks * 32];

    // data blocks
    ctl.begin(if xts.is_some() { "Building and AES-XTS encrypting the outer PFS" } else { "Building the outer PFS" }, (nb * BS) as u64);
    const BATCH: usize = 256;
    for (i, f) in files.iter().enumerate() {
        let r = f.src.open()?;
        let sector_flag = if f.signed { SIGNED } else { 0 };
        let mut b = 0;
        while b < count[i] {
            if cancelled(ctl) {
                bail!("Cancelled");
            }
            let n = BATCH.min(count[i] - b);
            let mut buf = vec![0u8; n * BS];
            let start = (b * BS) as u64;
            let avail = (lens[i] as u64).saturating_sub(start).min(buf.len() as u64) as usize;
            r.read_at(start, &mut buf[..avail])?;
            let base = first[i] + b;
            let hashes: Vec<[u8; 32]> = buf
                .par_chunks_mut(BS)
                .enumerate()
                .map(|(k, blk)| {
                    let h = sha3_256(blk);
                    if let Some(xts) = xts {
                        xts.encrypt_in_place(blk, (base + k) as u64 | sector_flag);
                    }
                    h
                })
                .collect();
            for (k, h) in hashes.iter().enumerate() {
                digests[(base + k) * 32..(base + k) * 32 + 32].copy_from_slice(h);
            }
            out.write_all_at(&buf, out_off + (base * BS) as u64)?;
            ctl.add((n * BS) as u64);
            b += n;
        }
    }

    // metadata blocks
    let mut sr = vec![0u8; BS];
    let p = write_dirent(&mut sr, 0, 1, 2, "inode_flat_path_table");
    write_dirent(&mut sr, p, 2, 3, "uroot");
    digests[sr_i * 32..sr_i * 32 + 32].copy_from_slice(&sha3_256(&sr));

    let mut flt = vec![0u8; BS];
    flt[0..4].copy_from_slice(&1u32.to_le_bytes());
    flt[4..8].copy_from_slice(&16u32.to_le_bytes());
    flt[8..12].copy_from_slice(&64u32.to_le_bytes());
    flt[32..36].copy_from_slice(&[0x7F, b'F', b'L', b'T']);
    flt[44..48].copy_from_slice(&(nf as u32).to_le_bytes());
    flt[48..56].copy_from_slice(&super::inner::FLT_SEED0.to_le_bytes());
    flt[56..64].copy_from_slice(&super::inner::FLT_SEED1.to_le_bytes());
    for (i, f) in files.iter().enumerate() {
        let o = 64 + i * 16;
        flt[o..o + 8].copy_from_slice(&flt_hash(f.name).to_le_bytes());
        let packed = (3 + i) as u64 | ((i as u64) << 40);
        flt[o + 8..o + 16].copy_from_slice(&packed.to_le_bytes());
    }
    digests[flt_i * 32..flt_i * 32 + 32].copy_from_slice(&sha3_256(&flt));

    let mut ur = vec![0u8; BS];
    let mut p = write_dirent(&mut ur, 0, 2, 4, ".");
    p = write_dirent(&mut ur, p, 2, 5, "..");
    for (i, f) in files.iter().enumerate() {
        p = write_dirent(&mut ur, p, (3 + i) as u32, 2, f.name);
    }
    digests[uroot_i * 32..uroot_i * 32 + 32].copy_from_slice(&sha3_256(&ur));

    let mut region = vec![0u8; allocated * BS];
    for (i, pl) in plans.iter().enumerate() {
        for (_, root) in pl {
            serialize_node(root, first[i], &mut digests, &mut region, region_start);
        }
    }

    let mut it = vec![0u8; BS];
    let hash_inode = |it: &mut [u8], digests: &[u8], num: usize, mode: u16, nlink: u16, flags: u32, size: i64, owned: usize| {
        let b = &mut it[num * INODE..(num + 1) * INODE];
        b.fill(0);
        b[0..2].copy_from_slice(&mode.to_le_bytes());
        b[2..4].copy_from_slice(&nlink.to_le_bytes());
        b[4..8].copy_from_slice(&flags.to_le_bytes());
        b[8..16].copy_from_slice(&size.to_le_bytes());
        b[16..24].copy_from_slice(&size.to_le_bytes());
        stamp_times(b, ts, ns);
        b[96..100].copy_from_slice(&1u32.to_le_bytes());
        b[100..132].copy_from_slice(&digests[owned * 32..owned * 32 + 32]);
        b[132..136].copy_from_slice(&(owned as i32).to_le_bytes());
    };
    hash_inode(&mut it, &digests, 0, 16749, 1, 131084, 65536, sr_i);
    let flt_size = 64 + nf as i64 * 16;
    hash_inode(&mut it, &digests, 1, 33133, 1, 131084, flt_size, flt_i);
    hash_inode(&mut it, &digests, 2, 16749, 3, 12, 65536, uroot_i);
    for (i, f) in files.iter().enumerate() {
        let b = &mut it[(3 + i) * INODE..(4 + i) * INODE];
        b[0..2].copy_from_slice(&33133u16.to_le_bytes());
        b[2..4].copy_from_slice(&1u16.to_le_bytes());
        b[4..8].copy_from_slice(&13u32.to_le_bytes());
        b[8..16].copy_from_slice(&lens[i].to_le_bytes());
        b[16..24].copy_from_slice(&f.size_compressed.unwrap_or(lens[i]).to_le_bytes());
        stamp_times(b, ts, ns);
        b[96..100].copy_from_slice(&(count[i] as u32).to_le_bytes());
        for j in 0..count[i].min(12) {
            let db = first[i] + j;
            b[100 + j * 36..132 + j * 36].copy_from_slice(&digests[db * 32..db * 32 + 32]);
            b[132 + j * 36..136 + j * 36].copy_from_slice(&(db as i32).to_le_bytes());
        }
        for (level, root) in &plans[i] {
            let o = 532 + level * 36;
            b[o..o + 32].copy_from_slice(&digests[root.block * 32..root.block * 32 + 32]);
            b[o + 32..o + 36].copy_from_slice(&(root.block as i32).to_le_bytes());
        }
    }
    let it_hash = sha3_256(&it);
    digests[ino_i * 32..ino_i * 32 + 32].copy_from_slice(&it_hash);

    let mut sb = vec![0u8; BS];
    sb[0..8].copy_from_slice(&2i64.to_le_bytes());
    sb[8..16].copy_from_slice(&20130315i64.to_le_bytes());
    sb[26] = 1;
    sb[28..30].copy_from_slice(&13u16.to_le_bytes());
    sb[32..36].copy_from_slice(&65536u32.to_le_bytes());
    sb[40..48].copy_from_slice(&1i64.to_le_bytes());
    sb[48..56].copy_from_slice(&((3 + nf) as i64).to_le_bytes());
    sb[56..64].copy_from_slice(&(total_blocks as i64).to_le_bytes());
    sb[64..72].copy_from_slice(&1i64.to_le_bytes());
    {
        let s = &mut sb[80..80 + 784];
        s[2..4].copy_from_slice(&1u16.to_le_bytes());
        s[8..16].copy_from_slice(&65536i64.to_le_bytes());
        s[16..24].copy_from_slice(&65536i64.to_le_bytes());
        stamp_times(s, ts, ns);
        s[96..100].copy_from_slice(&1u32.to_le_bytes());
        s[104..136].copy_from_slice(&it_hash);
        s[136..144].copy_from_slice(&(ino_i as i64).to_le_bytes());
    }
    sb[876..880].copy_from_slice(&1i32.to_le_bytes());
    sb[880..896].copy_from_slice(seed);
    let icv = superblock_icv(&sb);
    sb[896..928].copy_from_slice(&icv);
    digests[sb_i * 32..sb_i * 32 + 32].copy_from_slice(&sha3_256(&sb));

    let wblock = |idx: usize, data: &[u8], encrypt: bool| -> Result<()> {
        let mut b = data.to_vec();
        if let (true, Some(xts)) = (encrypt, xts) {
            xts.encrypt_in_place(&mut b, idx as u64 | SIGNED);
        }
        out.write_all_at(&b, out_off + (idx * BS) as u64)?;
        Ok(())
    };
    wblock(sb_i, &sb, false)?;
    wblock(ino_i, &it, true)?;
    wblock(sr_i, &sr, true)?;
    wblock(flt_i, &flt, true)?;
    for k in 0..allocated {
        wblock(region_start + k, &region[k * BS..(k + 1) * BS], true)?;
    }
    wblock(uroot_i, &ur, true)?;
    Ok(OuterResult {
        image_len,
        block_count: total_blocks,
        superblock_index: sb_i,
        superblock: sb,
        image_digests: digests,
        file_first_block: first,
        file_block_count: count,
    })
}
