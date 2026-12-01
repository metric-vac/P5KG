//! naps_pkg_layout.dat generation (ProsperoNapsPlanGenerator + ProsperoNapsLayoutBuilder).

use anyhow::{Result, bail};

use super::inner::{InnerResult, MetaBlock};

const UBLOCK: i64 = 262144;

#[derive(Clone, Copy, Default)]
struct Plan {
    stored_raw: bool,
    start_run: bool,
    on_disk: i64,
    logical: i64,
    even_len: i64,
    stream: i64,
    even: u8,
    odd: u8,
    terminator: bool,
}

struct Emitter {
    out: Vec<Plan>,
    prev_end: i64,
    first: bool,
}

impl Emitter {
    fn needs_run(&mut self, on_disk: i64) -> bool {
        let r = self.first || on_disk != self.prev_end;
        self.first = false;
        r
    }
    fn emit(&mut self, p: Plan) {
        if !p.terminator {
            self.prev_end = p.on_disk + p.stream;
        }
        self.out.push(p);
    }
    fn stored_full(&mut self, on_disk: i64, logical: i64) {
        let sr = self.needs_run(on_disk);
        self.emit(Plan { start_run: sr, on_disk, logical, even_len: 131072, stream: 262144, even: 1, odd: 1, stored_raw: true, terminator: false });
    }
    fn stored_tail(&mut self, on_disk: i64, logical: i64, size: i64, stream: i64) -> Result<()> {
        if size <= 0 || size > UBLOCK {
            bail!("Stored NAPS tail must fit one 256KiB ublock.");
        }
        let sr = self.needs_run(on_disk);
        self.emit(Plan { start_run: sr, on_disk, logical, even_len: size.min(131072), stream, even: 1, odd: (size > 131072) as u8, stored_raw: true, terminator: false });
        Ok(())
    }
    fn encoded(&mut self, on_disk: i64, logical: i64, raw: i64, stored: i64, flags: i32, first: i64) -> Result<()> {
        if stored <= 0 || stored >= raw {
            bail!("Kraken block must be strictly smaller than its raw block.");
        }
        let multi = raw > 131072;
        let (even, odd) = codec_modes(flags, multi);
        let sr = self.needs_run(on_disk);
        self.emit(Plan { start_run: sr, on_disk, logical, even_len: if multi { first } else { stored }, stream: stored, even, odd, stored_raw: false, terminator: false });
        Ok(())
    }
    fn hole(&mut self, on_disk: i64, logical: i64, stream: i64, full: bool, start_run: bool) {
        let nr = self.needs_run(on_disk);
        self.emit(Plan { start_run: start_run || nr, on_disk, logical, even_len: 8, stream, even: 1, odd: full as u8, stored_raw: false, terminator: false });
    }
}

fn codec_modes(flags: i32, multi: bool) -> (u8, u8) {
    let even = (1 | if flags & 2 != 0 { 4 } else { 0 } | if flags & 1 != 0 { 2 } else { 0 }) as u8;
    let odd = if multi { ((if flags & 0x20 == 0 { 1 } else { 4 }) | if flags & 0x10 != 0 { 2 } else { 0 }) as u8 } else { 0 };
    (even, odd)
}

pub struct NapsOut {
    pub bytes: Vec<u8>,
    /// Count of fidx entries minus one (FIH meta-block count).
    pub file_offsets_minus1: usize,
}

pub fn generate(inner: &InnerResult, compressed: bool) -> Result<NapsOut> {
    let mut e = Emitter { out: Vec::new(), prev_end: -1, first: true };
    for b in &inner.encoded {
        if b.raw_len <= 0 {
            continue;
        }
        if b.is_stored {
            if b.raw_len as i64 == UBLOCK && b.stored_len as i64 == UBLOCK {
                e.stored_full(b.physical, b.logical);
            } else {
                e.stored_tail(b.physical, b.logical, b.raw_len as i64, b.stored_len as i64)?;
            }
        } else {
            e.encoded(b.physical, b.logical, b.raw_len as i64, b.stored_len as i64, b.flags, b.first_chunk_len as i64)?;
        }
    }
    let gap = inner.meta_base_logical - inner.data_end_logical;
    if gap > 0 {
        let n = (gap + UBLOCK - 1) / UBLOCK;
        let base = inner.block_info_on_disk;
        let mut cur = base;
        for k in 0..n {
            let last = k == n - 1;
            let od = if last { cur } else { base };
            let full = (UBLOCK).min(gap - k * UBLOCK) > 131072;
            let stream = if full { 16 } else { 8 };
            e.hole(od, inner.data_end_logical + k * UBLOCK, stream, full, !last);
            cur = od + stream;
        }
    }
    let mut logical = inner.meta_base_logical;
    let mut od = inner.metadata_on_disk + inner.meta_data_offset;
    for b in &inner.meta_blocks {
        let MetaBlock { compressed: c, uncompressed: u, multi_chunk, first_chunk, flags } = *b;
        if flags != 0 && c < u {
            if u > 0 {
                let (even, odd) = codec_modes(if multi_chunk { 34 } else { 2 }, multi_chunk);
                let sr = e.needs_run(od);
                e.emit(Plan { start_run: sr, on_disk: od, logical, even_len: if multi_chunk { first_chunk } else { c } as i64, stream: c as i64, even, odd, stored_raw: false, terminator: false });
            }
        } else if c as i64 >= UBLOCK {
            e.stored_full(od, logical);
        } else {
            e.stored_tail(od, logical, u as i64, c as i64)?;
        }
        logical += u as i64;
        od += c as i64;
    }
    let mount = inner.ndblock * 65536;
    e.out.push(Plan { start_run: true, on_disk: od, logical: mount, terminator: true, ..Default::default() });

    let mut fidx: Vec<i64> = inner.placements.iter().filter(|p| p.size > 0).map(|p| p.logical).collect();
    fidx.push(inner.data_end_logical);
    fidx.push(inner.meta_base_logical);
    fidx.push(mount);
    let num_ublocks = ((mount + UBLOCK - 1) / UBLOCK) as usize;
    let num_outer = ((inner.image_len + 65535) / 65536) as usize;
    let bytes = build_layout(&e.out, &fidx, if compressed { 2 } else { 0 }, num_ublocks, num_outer)?;
    Ok(NapsOut { bytes, file_offsets_minus1: fidx.len() - 1 })
}

fn build_layout(blocks: &[Plan], fidx: &[i64], ctype: u8, num_ublocks: usize, num_outer: usize) -> Result<Vec<u8>> {
    for i in 1..fidx.len() {
        if fidx[i] < fidx[i - 1] {
            bail!("fidx logical offset {i}/{} ({}) is less than offset {} ({}).", fidx.len(), fidx[i], i - 1, fidx[i - 1]);
        }
    }
    // walk -> 9-byte cblock infos
    let mut infos: Vec<[u8; 9]> = Vec::with_capacity(blocks.len() * 2);
    let mut std_logical: Vec<(usize, i64)> = Vec::new();
    let mut cur = 0i64;
    for b in blocks {
        if b.start_run {
            let end_mod = (cur & 0x3FFFF) as u64;
            let tweak = if b.terminator { 0 } else { (b.on_disk >> 16) as u64 };
            let start256 = (b.on_disk >> 18) as u64;
            let mut v = end_mod | 0x40000;
            v |= (tweak & 0xFFF_FFFF) << 20;
            v |= (start256 & 0x3FFF) << 50;
            let mut r = [0u8; 9];
            r[..8].copy_from_slice(&v.to_le_bytes());
            r[8] = ((start256 >> 14) & 0xFF) as u8;
            infos.push(r);
            cur = b.on_disk;
        }
        let mut v = (cur & 0x3FFFF) as u64;
        let mut hi = 0u8;
        let uoff = (b.logical & 0x3FFFF) as u64;
        let clen = if b.terminator { 0 } else { (b.even_len - 1).min(131071) as u64 };
        v |= uoff << 20;
        v |= (clen & 0x1FFFF) << 38;
        v |= ((b.even & 7) as u64) << 55;
        v |= ((b.odd & 7) as u64) << 58;
        if b.terminator {
            v |= 8 << 16;
        } else if b.stored_raw {
            hi |= 8;
        }
        let mut r = [0u8; 9];
        r[..8].copy_from_slice(&v.to_le_bytes());
        r[8] = hi;
        std_logical.push((infos.len(), b.logical));
        infos.push(r);
        cur += if b.terminator { 0 } else { b.stream };
    }
    let num_files = fidx.len();
    let num_cblock = infos.len();
    // u2c
    let mut sorted = std_logical.clone();
    sorted.sort_by_key(|t| t.1);
    let mut start = vec![0usize; num_ublocks];
    let mut j = 0;
    for (u, s) in start.iter_mut().enumerate() {
        let lo = u as i64 * UBLOCK;
        while j < sorted.len() && sorted[j].1 < lo {
            j += 1;
        }
        *s = if j < sorted.len() { sorted[j].0 } else { num_cblock - 1 };
    }
    let n_u2c = (num_ublocks + 8) / 8;
    // section map
    let off_outer = 16usize;
    let off_shuffle = off_outer + num_outer * 8;
    let off_fidx = off_shuffle;
    let off_u2c = off_fidx + num_files * 6;
    let cbase = (((num_outer as i64) * 8 + 10 * n_u2c as i64 + 6 * (num_files as i64 - 1) + 29) & -8) as usize;
    let total = cbase + num_cblock * 9;
    let mut out = vec![0u8; total.div_ceil(16) * 16];
    let h0 = ((num_files as u64 - 1) & 0xFF_FFFF) | (((ctype & 3) as u64) << 24) | (((num_ublocks as u64) & 0xFF_FFFF) << 32);
    let h1 = ((num_outer as u64) & 0xFF_FFFF) | ((((num_cblock - 2) as u64) & 0xFF_FFFF) << 24);
    out[0..8].copy_from_slice(&h0.to_le_bytes());
    out[8..16].copy_from_slice(&h1.to_le_bytes());
    for (i, &f) in fidx.iter().enumerate() {
        let o = off_fidx + i * 6;
        out[o..o + 5].copy_from_slice(&(f as u64).to_le_bytes()[..5]);
        out[o + 5] = if i == num_files - 1 { 64 } else { 0 };
    }
    for k in 0..n_u2c {
        let base_i = 8 * k;
        let base = if base_i < num_ublocks { start[base_i] } else { num_cblock - 1 };
        let o = off_u2c + k * 10;
        out[o..o + 3].copy_from_slice(&(base as u32).to_le_bytes()[..3]);
        for m in 0..7 {
            let idx = base_i + 1 + m;
            let v = if idx < num_ublocks { start[idx] } else { num_cblock - 1 };
            let d = v as i64 - base as i64;
            if !(0..=255).contains(&d) {
                bail!("NAPS u2c delta value {d} exceeds the single-byte delta field; this layout size is unsupported.");
            }
            out[o + 3 + m] = d as u8;
        }
    }
    if off_u2c + n_u2c * 10 > cbase {
        bail!("NAPS section map overlaps the cblock table.");
    }
    for (i, r) in infos.iter().enumerate() {
        out[cbase + i * 9..cbase + i * 9 + 9].copy_from_slice(r);
    }
    Ok(out)
}
