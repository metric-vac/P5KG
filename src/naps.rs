//! naps_pkg_layout.dat decoding and the logical block map of the inner image.
//!
//! Ported from ProsperoPkgTool.Containers: ProsperoNapsLayout, ProsperoPs5InnerImageReader.WalkBlocksCore,
//! NapsDialectRegistry, NapsIndexedLogicalMap and NapsSparseFidxDialect.

use anyhow::{Result, anyhow, bail};
use std::collections::{HashMap, HashSet};

use crate::util::le64;

const PAGE: i64 = 262144;
const CHUNK: i64 = 131072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerBlock {
    pub compressed_offset: i64,
    pub compressed_length: i32,
    pub even_compressed_length: i32,
    pub uncompressed_offset: i64,
    pub uncompressed_length: i32,
    pub is_kraken: bool,
    pub is_zero_hole: bool,
    /// One repeated byte, stored as bare one-symbol Kraken entropy halves (8 bytes per half at
    /// `compressed_offset`). Sony's zero blocks take this form, but the byte can be any value.
    pub is_fill: bool,
    pub is_alias: bool,
    pub source_block_index: i32,
    pub run_index: i32,
    pub kraken_flags: i32,
}

impl InnerBlock {
    fn zero(off: i64, len: i32) -> Self {
        InnerBlock {
            compressed_offset: 0,
            compressed_length: 0,
            even_compressed_length: 0,
            uncompressed_offset: off,
            uncompressed_length: len,
            is_kraken: false,
            is_zero_hole: true,
            is_fill: false,
            is_alias: false,
            source_block_index: -1,
            run_index: -1,
            kraken_flags: 0,
        }
    }
    pub fn end(&self) -> i64 {
        self.uncompressed_offset + self.uncompressed_length as i64
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Counts {
    pub num_files: i32,
    pub compression_type: u8,
    #[allow(dead_code)]
    pub num_keys: i32,
    pub num_shuffle_patterns: i32,
    pub num_ublocks: i32,
    pub num_outer_blocks: i32,
    pub num_cblock_info: i32,
}

impl Counts {
    pub fn num_u2c(&self) -> i32 {
        (self.num_ublocks + 8) >> 3
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Cblock {
    pub raw8: u8,
    pub is_run: bool,
    pub coff_mod: u32,
    pub uoff: u32,
    pub clen_even_m1: u32,
    pub even: u8,
    pub odd: u8,
    pub kde: u8,
    pub coff_end_mod: u32,
    #[allow(dead_code)]
    pub tweak_start: u32,
    pub key_idx: u8,
    pub coff_start_256k: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FileOffset {
    pub kind: u8,
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct U2c {
    pub base: u32,
    pub delta: [u8; 7],
}

pub struct Layout {
    pub counts: Counts,
    pub file_offsets: Vec<FileOffset>,
    pub u2c: Vec<U2c>,
    pub cblocks: Vec<Cblock>,
}

pub fn decode_header(b: &[u8]) -> Result<Counts> {
    if b.len() < 16 {
        bail!("NAPS header needs 16 bytes.");
    }
    let a = le64(b, 0);
    let c = le64(b, 8);
    Ok(Counts {
        num_files: (a & 0xFFFFFF) as i32 + 1,
        compression_type: ((a >> 24) & 3) as u8,
        num_keys: ((a >> 26) & 3) as i32 + 1,
        num_shuffle_patterns: ((a >> 28) & 0xF) as i32,
        num_ublocks: ((a >> 32) & 0xFFFFFF) as i32,
        num_outer_blocks: (c & 0xFFFFFF) as i32,
        num_cblock_info: ((c >> 24) & 0xFFFFFF) as i32 + 2,
    })
}

fn cblock_base_raw(b: &[u8]) -> i64 {
    let a = le64(b, 0);
    let c = le64(b, 8);
    let n3 = (a & 0xFFFFFF) as i64;
    let n4 = ((a >> 28) & 0xF) as i64;
    let n5 = ((a >> 32) & 0xFFFFFF) as i64;
    let n6 = (c & 0xFFFFFF) as i64;
    ((n4 + n6) * 8 + 10 * ((n5 + 8) >> 3) + 6 * n3 + 29) & -8
}

fn decode_cblock(e: &[u8]) -> Cblock {
    let mut n = 0u64;
    for (i, &b) in e[..8].iter().enumerate() {
        n |= (b as u64) << (8 * i);
    }
    let n2 = e[8] as u64;
    let low = (n & 0x3FFFF) as u32;
    if (n >> 18) & 1 == 0 {
        Cblock {
            raw8: e[8],
            is_run: false,
            coff_mod: low,
            uoff: ((n >> 20) & 0x3FFFF) as u32,
            clen_even_m1: ((n >> 38) & 0x1FFFF) as u32,
            even: ((n >> 55) & 7) as u8,
            odd: ((n >> 58) & 7) as u8,
            kde: (((n2 & 7) << 3) | ((n >> 61) & 7)) as u8,
            ..Default::default()
        }
    } else {
        Cblock {
            raw8: e[8],
            is_run: true,
            coff_end_mod: low,
            tweak_start: ((n >> 20) & 0xFFFFFFF) as u32,
            key_idx: ((n >> 48) & 3) as u8,
            coff_start_256k: (((n2 & 0xFF) << 14) | ((n >> 50) & 0x3FFF)) as u32,
            ..Default::default()
        }
    }
}

fn decode_cblocks(naps: &[u8]) -> Result<Vec<Cblock>> {
    let c = decode_header(naps)?;
    let base = cblock_base_raw(naps);
    let n = c.num_cblock_info as i64;
    if base < 0 || base > naps.len() as i64 || n * 9 > naps.len() as i64 - base {
        bail!("Truncated NAPS CblockInfo table: declared {n} records at 0x{base:X}.");
    }
    Ok((0..n as usize).map(|i| decode_cblock(&naps[base as usize + i * 9..base as usize + i * 9 + 9])).collect())
}

/// Full NAPS parse (ProsperoNapsLayout.Parse).
pub fn parse(naps: &[u8]) -> Result<Layout> {
    let counts = decode_header(naps)?;
    let fo_off = 16 + counts.num_outer_blocks as usize * 8 + counts.num_shuffle_patterns as usize * 8;
    let u2c_off = fo_off + counts.num_files as usize * 6;
    let nu2c = counts.num_u2c() as usize;
    let cb_off = ((counts.num_shuffle_patterns + counts.num_outer_blocks) as i64 * 8
        + 10 * ((counts.num_ublocks as i64 + 8) >> 3)
        + 6 * (counts.num_files as i64 - 1)
        + 29)
        & -8;
    let total = cb_off as usize + counts.num_cblock_info as usize * 9;
    if naps.len() < total {
        bail!("NAPS blob is {} bytes but the counts require {}.", naps.len(), total);
    }
    let tail = (total + 7) & !7;
    if naps.len() > tail && naps[tail..].iter().any(|&b| b != 0) {
        bail!("NAPS trailing footer contains non-zero bytes.");
    }
    let file_offsets = (0..counts.num_files as usize)
        .map(|i| {
            let e = &naps[fo_off + i * 6..fo_off + i * 6 + 6];
            let mut v = 0u64;
            for (k, &b) in e[..5].iter().enumerate() {
                v |= (b as u64) << (8 * k);
            }
            FileOffset { kind: e[5], offset: v }
        })
        .collect();
    let u2c = (0..nu2c)
        .map(|i| {
            let e = &naps[u2c_off + i * 10..u2c_off + i * 10 + 10];
            U2c { base: e[0] as u32 | (e[1] as u32) << 8 | (e[2] as u32) << 16, delta: e[3..10].try_into().unwrap() }
        })
        .collect();
    let cblocks = (0..counts.num_cblock_info as usize)
        .map(|i| decode_cblock(&naps[cb_off as usize + i * 9..cb_off as usize + i * 9 + 9]))
        .collect();
    Ok(Layout { counts, file_offsets, u2c, cblocks })
}

fn derive_kraken_flags(even: u8, odd: u8, multi: bool) -> i32 {
    let mut f = 0;
    if even & 4 != 0 {
        f |= 2;
    }
    if even & 2 != 0 {
        f |= 1;
    }
    if multi {
        if odd & 4 != 0 {
            f |= 0x20;
        }
        if odd & 2 != 0 {
            f |= 0x10;
        }
    }
    f
}

struct Std {
    e: Cblock,
    run: Option<Cblock>,
    run_index: i32,
    entry_index: usize,
    end_coff_mod: u32,
}

fn std_list(cb: &[Cblock]) -> Vec<Std> {
    let mut list = Vec::new();
    let mut run = None;
    let mut run_idx = -1i32;
    for i in 0..cb.len() {
        if cb[i].is_run {
            run = Some(cb[i]);
            run_idx = i as i32;
        } else {
            let end = if i + 1 >= cb.len() {
                cb[i].coff_mod
            } else if cb[i + 1].is_run {
                cb[i + 1].coff_end_mod
            } else {
                cb[i + 1].coff_mod
            };
            list.push(Std { e: cb[i], run, run_index: run_idx, entry_index: i, end_coff_mod: end });
        }
    }
    list
}

/// ProsperoPs5InnerImageReader.WalkBlocksCore
fn walk_blocks_core(naps: &[u8], image_len: i64, native: bool) -> Result<Vec<InnerBlock>> {
    let cb = decode_cblocks(naps)?;
    let header = decode_header(naps)?;
    if native {
        let ok = !cb.iter().any(|e| !e.is_run && ((e.raw8 & 8) != 0 || e.kde != 0))
            && cb.len() >= 3
            && cb[0].is_run
            && !cb[cb.len() - 1].is_run
            && cb[cb.len() - 1].even == 0
            && cb[cb.len() - 1].odd == 0;
        if !ok {
            bail!("Native span layout requires unmarked KDE=0 records, an initial RUN and a terminator.");
        }
        if cb.windows(2).any(|w| w[0].is_run && w[1].is_run) {
            bail!("Consecutive NAPS RUN records have no STD span.");
        }
    }
    let list = std_list(&cb);
    if list.len() < 2 {
        bail!("NAPS CblockInfo does not contain a STD block and terminator.");
    }
    let flat = !native
        && header.compression_type != 0
        && !list.iter().any(|s| s.e.raw8 & 8 != 0)
        && !list.iter().any(|s| s.run.map(|r| r.coff_start_256k != 0).unwrap_or(false));

    let mut out: Vec<InnerBlock> = Vec::with_capacity(list.len() - 1);
    let mut uoff: i64 = 0;
    let mut coff: i64 = 0;
    let mut cur_run = -1i32;
    let mut by_coff: HashMap<i64, usize> = HashMap::new();
    for k in 0..list.len() - 1 {
        let a = &list[k].e;
        let b = &list[k + 1].e;
        if flat {
            coff = a.coff_mod as i64;
        } else if let Some(r) = list[k].run {
            if list[k].run_index != cur_run {
                coff = (((r.coff_start_256k as u64) << 18) | a.coff_mod as u64) as i64;
                cur_run = list[k].run_index;
            }
        }
        let ulen = ((b.uoff.wrapping_sub(a.uoff).wrapping_sub(1) & 0x3FFFF) + 1) as i32;
        let mut clen = if flat {
            (b.coff_mod.wrapping_sub(a.coff_mod) & 0x3FFFF) as i32
        } else {
            (list[k].end_coff_mod.wrapping_sub(a.coff_mod) & 0x3FFFF) as i32
        };
        let even_len = (a.clen_even_m1 + 1) as i32;
        let zero = (a.even == 0 && a.odd == 0 && a.kde == 0)
            || (a.even == 1
                && a.kde == 0
                && a.clen_even_m1 == 7
                && ((a.odd == 1 && clen == 16 && ulen > 16) || (a.odd == 0 && clen == 8 && ulen > 8)));
        let mut stored_marked = (a.raw8 & 8) != 0 && !zero;
        if native
            && !zero
            && a.even == 1
            && a.odd as u32 == if ulen as i64 > CHUNK { 1 } else { 0 }
            && even_len as i64 == (ulen as i64).min(CHUNK)
            && clen as i64 == (ulen as i64 & 0x3FFFF)
        {
            stored_marked = true;
        }
        if stored_marked {
            clen = ulen;
        }
        let alias = if !flat {
            !stored_marked && !zero && clen == 0
        } else {
            !zero && (clen == 0 || (a.kde == 0 && a.even == 1 && a.odd == 1 && clen < ulen))
        };
        let kraken = !stored_marked && !alias && !zero && clen < ulen;
        if native {
            if (coff & 0x3FFFF) != a.coff_mod as i64 {
                bail!("NAPS source cursor disagrees with STD record {}.", list[k].entry_index);
            }
            let ei = list[k].entry_index;
            if list[k].run.is_none() || (ei > 0 && cb[ei - 1].is_run && cb[ei - 1].key_idx != 0) {
                bail!("Unsupported NAPS RUN at record {ei}.");
            }
            if !alias && (coff < 0 || coff > image_len || clen as i64 > image_len - coff) {
                bail!("NAPS source outside image at record {ei}.");
            }
            if !zero && !alias && !stored_marked && !kraken {
                bail!("Invalid native stored span at record {ei}.");
            }
            if kraken && (clen <= 0 || even_len > clen || (ulen as i64 > CHUNK && even_len == clen)) {
                bail!("Invalid compressed range at record {ei}.");
            }
        }
        let mut src_idx: i32 = -1;
        if alias {
            src_idx = by_coff.get(&coff).map(|&v| v as i32).unwrap_or(-1);
            if !flat && (src_idx < 0 || src_idx as usize >= out.len() || out[src_idx as usize].compressed_offset != coff) {
                bail!("NAPS dedup alias at logical 0x{uoff:X} references compressed offset 0x{coff:X} with no matching source block.");
            }
            if native && out[src_idx as usize].uncompressed_length < ulen {
                bail!("NAPS alias at logical 0x{uoff:X} exceeds its source block.");
            }
        }
        let kflags = if kraken { derive_kraken_flags(a.even, a.odd, ulen as i64 > CHUNK) } else { 0 };
        // An 8-byte-half record is a one-byte fill, not a hole, when its halves are in the image.
        let fill = zero && a.even == 1 && coff >= 0 && coff + clen as i64 <= image_len;
        out.push(InnerBlock {
            compressed_offset: coff,
            compressed_length: clen,
            even_compressed_length: even_len,
            uncompressed_offset: uoff,
            uncompressed_length: ulen,
            is_kraken: kraken,
            is_zero_hole: zero && !fill,
            is_fill: fill,
            is_alias: alias,
            source_block_index: src_idx,
            run_index: cur_run,
            kraken_flags: kflags,
        });
        if !zero && !alias {
            by_coff.insert(coff, out.len() - 1);
        }
        uoff += ulen as i64;
        if (!zero || native) && !alias {
            coff += clen as i64;
        }
    }
    if native {
        let nu = header.num_ublocks as i64;
        if uoff <= (nu - 1) * PAGE || uoff > nu * PAGE {
            bail!("Native span logical coverage disagrees with the NAPS ublock count.");
        }
    }
    Ok(out)
}

/// Exact mount end from the fidx sentinel (type 0x40), if present.
pub fn read_mount_end(naps: &[u8]) -> Result<Option<i64>> {
    let c = decode_header(naps)?;
    let fo_off = 16 + c.num_outer_blocks as i64 * 8 + c.num_shuffle_patterns as i64 * 8;
    let off = fo_off + (c.num_files as i64 - 1) * 6;
    if off < 0 || off > naps.len() as i64 - 6 {
        bail!("NAPS fidx mount sentinel lies outside the layout.");
    }
    let e = &naps[off as usize..off as usize + 6];
    if e[5] != 64 {
        return Ok(None);
    }
    let mut v = 0u64;
    for (k, &b) in e[..5].iter().enumerate() {
        v |= (b as u64) << (8 * k);
    }
    Ok(Some(v as i64))
}

/// Shared page-restoration logic of NapsIndexedLogicalMap.Restore and NapsSparseFidxDialect.RestoreSparsePages.
fn restore_pages(doc: &Layout, blocks: &[InnerBlock], walked_end: i64, declared_end: i64, sparse: bool) -> Result<Vec<InnerBlock>> {
    let stds: Vec<(Cblock, usize)> = doc.cblocks.iter().enumerate().filter(|(_, e)| !e.is_run).map(|(i, e)| (*e, i)).collect();
    if stds.len() != blocks.len() + 1 {
        bail!("NAPS page map requires one STD per payload block and a terminator.");
    }
    let nu = doc.counts.num_ublocks as i64;
    if declared_end <= (nu - 1) * PAGE || declared_end > nu * PAGE {
        bail!("NAPS fidx mount end disagrees with the header ublock count.");
    }
    let mut anchor_of: HashMap<usize, i64> = HashMap::new();
    let mut page_anchor = vec![0usize; nu as usize];
    let mut prev: i64 = -1;
    for p in 0..nu as usize {
        let u = doc.u2c.get(p / 8).ok_or_else(|| anyhow!("NAPS u2c table is truncated."))?;
        let idx = u.base as i64 + if p % 8 == 0 { 0 } else { u.delta[p % 8 - 1] as i64 };
        if idx < prev || idx >= doc.cblocks.len() as i64 || doc.cblocks[idx as usize].is_run {
            bail!("Invalid NAPS u2c STD anchor for logical page {p}.");
        }
        prev = idx;
        page_anchor[p] = idx as usize;
        anchor_of.insert(idx as usize, p as i64 * PAGE);
    }
    let mut list = Vec::with_capacity(blocks.len());
    let mut starts = vec![0i64; stds.len()];
    let mut remap = vec![0usize; blocks.len()];
    let mut inserted: i64 = 0;
    for k in 0..stds.len() {
        let mut pos = if k < blocks.len() { blocks[k].uncompressed_offset } else { walked_end } + inserted;
        if let Some(&want) = anchor_of.get(&stds[k].1) {
            if pos < want {
                let add = (want - pos + PAGE - 1) / PAGE * PAGE;
                if add > declared_end - walked_end - inserted {
                    bail!("NAPS u2c anchors demand more sparse pages than the fidx mount allows.");
                }
                let mut z = 0;
                while z < add {
                    list.push(InnerBlock::zero(pos + z, PAGE as i32));
                    z += PAGE;
                }
                inserted += add;
                pos += add;
            }
        }
        if (pos & 0x3FFFF) != stds[k].0.uoff as i64 {
            bail!("NAPS restored logical offset disagrees with STD {}.", stds[k].1);
        }
        starts[k] = pos;
        if k == blocks.len() {
            break;
        }
        let mut b = blocks[k];
        let mut si = b.source_block_index;
        if b.is_alias && si >= 0 {
            if si as usize >= k {
                bail!("NAPS alias must reference an earlier payload block.");
            }
            si = remap[si as usize] as i32;
        }
        remap[k] = list.len();
        b.uncompressed_offset = pos;
        b.source_block_index = si;
        list.push(b);
    }
    if *starts.last().unwrap() != declared_end {
        bail!("NAPS restored logical coverage does not reach the exact fidx mount end.");
    }
    let mut j = 0usize;
    for p in 0..nu as usize {
        while j + 1 < starts.len() && starts[j] < p as i64 * PAGE {
            j += 1;
        }
        if stds[j].1 != page_anchor[p] {
            bail!("NAPS u2c page {p} disagrees with the restored STD boundaries.");
        }
    }
    let starts_set: HashSet<i64> = starts.iter().copied().collect();
    let holes: HashSet<i64> = list.iter().filter(|b| b.is_zero_hole || b.is_fill).map(|b| b.uncompressed_offset).collect();
    let mut last = 0u64;
    let n = if sparse { doc.file_offsets.len().saturating_sub(1) } else { doc.file_offsets.len() };
    for fo in &doc.file_offsets[..n] {
        let ok = if sparse && fo.kind == 64 { holes.contains(&(fo.offset as i64)) } else { starts_set.contains(&(fo.offset as i64)) };
        if fo.offset < last || fo.offset > declared_end as u64 || !ok {
            bail!("NAPS fidx entry disagrees with the restored logical block boundaries.");
        }
        last = fo.offset;
    }
    Ok(list)
}

fn indexed_dialect(naps: &[u8], image_len: i64) -> Result<Vec<InnerBlock>> {
    let blocks = walk_blocks_core(naps, image_len, false)?;
    let end = blocks.last().unwrap().end();
    let declared = read_mount_end(naps)?.unwrap_or(0);
    if declared <= end || (declared - end) % PAGE != 0 {
        bail!("Indexed NAPS map requires an exact fidx mount sentinel and missing whole logical pages.");
    }
    let doc = parse(naps)?;
    restore_pages(&doc, &blocks, end, declared, false)
}

/// NapsSparseFidxDialect.WalkUnmarkedStoredSpans
fn walk_sparse(naps: &[u8], image_len: i64) -> Result<Vec<InnerBlock>> {
    let cb = decode_cblocks(naps)?;
    let list = std_list(&cb);
    if list.len() < 2 {
        bail!("NAPS CblockInfo does not contain a STD block and terminator.");
    }
    let mut out: Vec<InnerBlock> = Vec::with_capacity(list.len() - 1);
    let mut uoff = 0i64;
    let mut coff = 0i64;
    let mut cur_run = -1i32;
    let mut by_coff: HashMap<i64, usize> = HashMap::new();
    for k in 0..list.len() - 1 {
        let a = &list[k].e;
        let b = &list[k + 1].e;
        if let Some(r) = list[k].run {
            if list[k].run_index != cur_run {
                coff = (((r.coff_start_256k as u64) << 18) | a.coff_mod as u64) as i64;
                cur_run = list[k].run_index;
            }
        }
        let ulen = ((b.uoff.wrapping_sub(a.uoff).wrapping_sub(1) & 0x3FFFF) + 1) as i32;
        let mut clen = (list[k].end_coff_mod.wrapping_sub(a.coff_mod) & 0x3FFFF) as i32;
        let even_len = (a.clen_even_m1 + 1) as i32;
        let zero = (a.even == 0 && a.odd == 0 && a.kde == 0)
            || (a.even == 1
                && a.kde == 0
                && a.clen_even_m1 == 7
                && ((a.odd == 1 && clen == 16 && ulen > 16) || (a.odd == 0 && clen == 8 && ulen > 8)));
        let mut stored = (a.raw8 & 8) != 0 && !zero;
        if !zero
            && a.even == 1
            && a.odd as u32 == if ulen as i64 > CHUNK { 1 } else { 0 }
            && even_len as i64 == (ulen as i64).min(CHUNK)
            && clen as i64 == (ulen as i64 & 0x3FFFF)
        {
            stored = true;
        }
        if stored {
            clen = ulen;
        }
        let alias = !stored && !zero && clen == 0;
        let kraken = !stored && !alias && !zero && clen < ulen;
        let ei = list[k].entry_index;
        if !zero && !alias && (coff < 0 || coff > image_len || clen as i64 > image_len - coff) {
            bail!("NAPS source outside image at record {ei}.");
        }
        if !zero && !alias && !stored && !kraken {
            bail!("Invalid NAPS span at record {ei}.");
        }
        if kraken && (clen <= 0 || even_len > clen || (ulen as i64 > CHUNK && even_len == clen)) {
            bail!("Invalid compressed range at record {ei}.");
        }
        let mut src = -1i32;
        if alias {
            match by_coff.get(&coff) {
                Some(&v) if out[v].compressed_offset == coff => src = v as i32,
                _ => bail!("NAPS dedup alias at logical 0x{uoff:X} references compressed offset 0x{coff:X} with no matching source block."),
            }
        }
        let kflags = if kraken { derive_kraken_flags(a.even, a.odd, ulen as i64 > CHUNK) } else { 0 };
        // An 8-byte-half record is a one-byte fill, not a hole, when its halves are in the image.
        let fill = zero && a.even == 1 && coff >= 0 && coff + clen as i64 <= image_len;
        out.push(InnerBlock {
            compressed_offset: coff,
            compressed_length: clen,
            even_compressed_length: even_len,
            uncompressed_offset: uoff,
            uncompressed_length: ulen,
            is_kraken: kraken,
            is_zero_hole: zero && !fill,
            is_fill: fill,
            is_alias: alias,
            source_block_index: src,
            run_index: cur_run,
            kraken_flags: kflags,
        });
        let advance = (!zero || (a.even == 1 && a.clen_even_m1 == 7)) && !alias;
        if !zero && !alias {
            by_coff.insert(coff, out.len() - 1);
        }
        uoff += ulen as i64;
        if advance {
            coff += clen as i64;
        }
    }
    Ok(out)
}

fn sparse_dialect(naps: &[u8], image_len: i64) -> Result<Vec<InnerBlock>> {
    let doc = parse(naps)?;
    let marked = doc.file_offsets.iter().take(doc.file_offsets.len().saturating_sub(1)).filter(|f| f.kind == 64).count();
    if marked == 0 {
        bail!("Sparse-fidx layout requires a non-sentinel fidx entry carrying the 0x40 sparse marker.");
    }
    let declared = read_mount_end(naps)?.ok_or_else(|| anyhow!("Sparse-fidx layout requires an exact fidx mount sentinel."))?;
    let blocks = walk_sparse(naps, image_len)?;
    let end = blocks.last().unwrap().end();
    if declared <= end || (declared - end) % PAGE != 0 {
        bail!("Sparse-fidx layout requires whole missing logical pages between the walk and the mount end.");
    }
    restore_pages(&doc, &blocks, end, declared, true)
}

pub struct BlockPlan {
    pub dialect: &'static str,
    pub blocks: Vec<InnerBlock>,
    pub diagnostics: Vec<String>,
}

fn normalize(blocks: &[InnerBlock], i: usize) -> InnerBlock {
    let mut b = blocks[i];
    if b.is_alias
        && (b.source_block_index < 0
            || b.source_block_index as usize >= i
            || blocks[b.source_block_index as usize].uncompressed_length < b.uncompressed_length)
    {
        b.is_zero_hole = true;
    }
    if b.is_zero_hole {
        return InnerBlock::zero(b.uncompressed_offset, b.uncompressed_length);
    }
    b.run_index = -1;
    if b.is_fill {
        return b;
    }
    if !b.is_kraken {
        b.even_compressed_length = 0;
    }
    if !b.is_kraken && !b.is_alias {
        b.compressed_length = b.uncompressed_length;
    }
    b
}

fn equivalent(a: &[InnerBlock], b: &[InnerBlock]) -> bool {
    a.len() == b.len() && (0..a.len()).all(|i| normalize(a, i) == normalize(b, i))
}

type Decoder = fn(&[u8], i64) -> Result<Vec<InnerBlock>>;

/// NapsDialectRegistry.Select. `probe` validates a candidate map by walking the inner PFS metadata.
pub fn select(naps: &[u8], image_len: i64, probe: &dyn Fn(&[InnerBlock]) -> Result<()>) -> Result<BlockPlan> {
    let mount_end = read_mount_end(naps)?;
    let mut diags = Vec::new();
    let mut cands: Vec<(&'static str, Vec<InnerBlock>)> = Vec::new();
    let primary: [(&'static str, Decoder); 3] = [
        ("compatible-coffset-v1", |n, l| walk_blocks_core(n, l, false)),
        ("native-span-v1", |n, l| walk_blocks_core(n, l, true)),
        ("indexed-coffset-v1", indexed_dialect),
    ];
    let fallback: [(&'static str, Decoder); 1] = [("sparse-fidx-v1", sparse_dialect)];
    let try_set = |set: &[(&'static str, Decoder)], cands: &mut Vec<(&'static str, Vec<InnerBlock>)>, diags: &mut Vec<String>| {
        for (id, f) in set {
            let r = f(naps, image_len).and_then(|b| {
                let end = b.last().map(|x| x.end()).unwrap_or(0);
                if let Some(me) = mount_end {
                    if end != me {
                        bail!("Logical coverage {end} disagrees with the exact NAPS fidx mount end {me}.");
                    }
                }
                Ok(b)
            });
            match r {
                Ok(b) if !b.is_empty() => cands.push((id, b)),
                Ok(_) => diags.push(format!("{id}: empty block map.")),
                Err(e) => diags.push(format!("{id}: {e}")),
            }
        }
    };
    try_set(&primary, &mut cands, &mut diags);
    if cands.is_empty() {
        try_set(&fallback, &mut cands, &mut diags);
    }
    if cands.iter().skip(1).any(|c| !equivalent(&cands[0].1, &c.1)) {
        let mut i = cands.len();
        while i > 0 {
            i -= 1;
            if let Err(e) = probe(&cands[i].1) {
                diags.push(format!("{}: PFS probe: {e}", cands[i].0));
                cands.remove(i);
            }
        }
        if cands.iter().skip(1).any(|c| !equivalent(&cands[0].1, &c.1)) {
            bail!("Ambiguous NAPS interpretations: incompatible maps both passed PFS metadata validation.");
        }
    }
    if cands.is_empty() {
        bail!("No supported NAPS interpretation. {}", diags.join(" | "));
    }
    for c in cands.iter().skip(1) {
        diags.push(format!("{}: equivalent logical map.", c.0));
    }
    let (dialect, blocks) = cands.swap_remove(0);
    Ok(BlockPlan { dialect, blocks, diagnostics: diags })
}

pub fn mount_size(blocks: &[InnerBlock]) -> i64 {
    let m = blocks.iter().map(|b| b.end()).max().unwrap_or(0);
    (m + 65535) & -65536
}
