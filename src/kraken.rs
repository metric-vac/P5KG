//! Headerless Kraken (Oodle newLZ) block decoder as used by PS5 NAPS/PFSC.
//!
//! Index-based port of ProsperoPkgTool.Compression.KrakenDecoder, itself a translation of
//! Powzix's "ooz" (GPL-3.0). The NAPS record supplies per-chunk mode flags instead of the
//! usual 3-byte Kraken chunk headers.
//!
//! Malformed input can trip slice bounds checks; `decode_block` converts such panics to errors.

#![allow(clippy::too_many_arguments)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    Malformed,
    UnsupportedEntropy,
}

const CHUNK: usize = 131072;
const CODE_PREFIX_BASE: [u32; 12] = [0, 0, 2, 6, 14, 30, 62, 126, 254, 510, 766, 1022];

#[inline]
fn msb(x: u32) -> i32 {
    if x != 0 { 31 - x.leading_zeros() as i32 } else { 0 }
}
#[inline]
fn lsb(x: u32) -> i32 {
    if x != 0 { x.trailing_zeros() as i32 } else { 0 }
}
#[inline]
fn clz(x: u32) -> i32 {
    if x != 0 { x.leading_zeros() as i32 } else { 31 }
}

#[derive(Clone)]
struct BitReader<'a> {
    data: &'a [u8],
    p: i32,
    bound: i32,
    bits: u32,
    bitpos: i32,
    backward: bool,
}

impl<'a> BitReader<'a> {
    fn forward(data: &'a [u8], start: i32, end: i32) -> Self {
        let mut r = BitReader { data, p: start, bound: end, bits: 0, bitpos: 24, backward: false };
        r.refill_fwd();
        r
    }
    fn backward(data: &'a [u8], low: i32, high: i32) -> Self {
        let mut r = BitReader { data, p: high, bound: low, bits: 0, bitpos: 24, backward: true };
        r.refill_bwd();
        r
    }
    #[inline]
    fn refill(&mut self) {
        if self.backward { self.refill_bwd() } else { self.refill_fwd() }
    }
    #[inline]
    fn refill_fwd(&mut self) {
        while self.bitpos > 0 {
            let b = if self.p < self.bound { self.data[self.p as usize] as u32 } else { 0 };
            self.bits |= b.wrapping_shl(self.bitpos as u32);
            self.bitpos -= 8;
            self.p += 1;
        }
    }
    #[inline]
    fn refill_bwd(&mut self) {
        while self.bitpos > 0 {
            self.p -= 1;
            let b = if self.p >= self.bound { self.data[self.p as usize] as u32 } else { 0 };
            self.bits |= b.wrapping_shl(self.bitpos as u32);
            self.bitpos -= 8;
        }
    }
    #[inline]
    fn read_bit(&mut self) -> i32 {
        self.refill();
        let r = self.bits >> 31;
        self.bits <<= 1;
        self.bitpos += 1;
        r as i32
    }
    #[inline]
    fn read_bit_nr(&mut self) -> i32 {
        let r = self.bits >> 31;
        self.bits <<= 1;
        self.bitpos += 1;
        r as i32
    }
    #[inline]
    fn read_bits_nr(&mut self, n: i32) -> u32 {
        let r = self.bits.wrapping_shr((32 - n) as u32);
        self.bits = self.bits.wrapping_shl(n as u32);
        self.bitpos += n;
        r
    }
    #[inline]
    fn read_bits_nr_zero(&mut self, n: i32) -> u32 {
        let r = (self.bits >> 1).wrapping_shr((31 - n) as u32);
        self.bits = self.bits.wrapping_shl(n as u32);
        self.bitpos += n;
        r
    }
    fn read_fluff(&mut self, num_symbols: i32) -> i32 {
        if num_symbols == 256 {
            return 0;
        }
        let mut x = 257 - num_symbols;
        if x > num_symbols {
            x = num_symbols;
        }
        x *= 2;
        let y = msb((x - 1) as u32) + 1;
        let v = self.bits.wrapping_shr((32 - y) as u32);
        let z = ((1u32 << y) as i64 - x as i64) as u32;
        if (v >> 1) >= z {
            self.bits = self.bits.wrapping_shl(y as u32);
            self.bitpos += y;
            return v.wrapping_sub(z) as i32;
        }
        self.bits = self.bits.wrapping_shl((y - 1) as u32);
        self.bitpos += y - 1;
        (v >> 1) as i32
    }
    #[inline]
    fn read_extra(&mut self, n: i32, back: bool) -> u32 {
        let r = if n <= 24 {
            self.read_bits_nr_zero(n)
        } else {
            let hi = self.read_bits_nr(24).wrapping_shl((n - 24) as u32);
            if back { self.refill_bwd() } else { self.refill_fwd() }
            hi.wrapping_add(self.read_bits_nr(n - 24))
        };
        if back { self.refill_bwd() } else { self.refill_fwd() }
        r
    }
    #[inline]
    fn read_distance(&mut self, v: u32, back: bool) -> u32 {
        let r;
        if v < 240 {
            let n = ((v >> 4) + 4) as i32;
            let w = (self.bits | 1).rotate_left(n as u32);
            self.bitpos += n;
            let m = (2u32 << n).wrapping_sub(1);
            self.bits = w & !m;
            r = ((w & m) << 4).wrapping_add(v & 0xF).wrapping_sub(248);
        } else {
            let n = (v - 240 + 4) as i32;
            let w = (self.bits | 1).rotate_left(n as u32);
            self.bitpos += n;
            let m = (2u32 << n).wrapping_sub(1);
            self.bits = w & !m;
            let mut t = 8322816u32.wrapping_add((w & m) << 12);
            if back { self.refill_bwd() } else { self.refill_fwd() }
            t = t.wrapping_add(self.bits >> 20);
            self.bitpos += 12;
            self.bits <<= 12;
            r = t;
        }
        if back { self.refill_bwd() } else { self.refill_fwd() }
        r
    }
    #[inline]
    fn read_length(&mut self, back: bool) -> Option<u32> {
        let mut n = 31 - msb(self.bits);
        if n > 12 {
            return None;
        }
        self.bitpos += n;
        self.bits = self.bits.wrapping_shl(n as u32);
        if back { self.refill_bwd() } else { self.refill_fwd() }
        n += 7;
        self.bitpos += n;
        let v = self.bits.wrapping_shr((32 - n) as u32).wrapping_sub(64);
        self.bits = self.bits.wrapping_shl(n as u32);
        if back { self.refill_bwd() } else { self.refill_fwd() }
        Some(v)
    }
}

#[derive(Default)]
struct LzStreams {
    literals: Vec<u8>,
    commands: Vec<u8>,
    distances: Vec<i32>,
    lengths: Vec<i32>,
}

/// Decode one NAPS Kraken block (<= 256 KiB, split into two 128 KiB sub-chunks when larger than 128 KiB).
pub fn decode_block(payload: &[u8], flags: i32, first_chunk_comp: i32, dst: &mut [u8]) -> Status {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode_block_inner(payload, flags, first_chunk_comp, dst))) {
        Ok(s) => s,
        Err(_) => Status::Malformed,
    }
}

fn decode_block_inner(payload: &[u8], flags: i32, first_chunk_comp: i32, dst: &mut [u8]) -> Status {
    if dst.is_empty() {
        return if payload.is_empty() { Status::Success } else { Status::Malformed };
    }
    let new_lz = flags & 2 != 0;
    let lit_mode = if flags & 1 == 0 { 1 } else { 0 };
    if dst.len() <= CHUNK {
        return sub_chunk(payload, 0, payload.len() as i32, dst, 0, dst.len() as i32, new_lz, true, lit_mode);
    }
    if first_chunk_comp <= 0 || first_chunk_comp as usize > payload.len() {
        return Status::Malformed;
    }
    let new_lz2 = flags & 0x20 != 0;
    let lit2 = if flags & 0x10 == 0 { 1 } else { 0 };
    let s = sub_chunk(payload, 0, first_chunk_comp, dst, 0, CHUNK as i32, new_lz, true, lit_mode);
    if s != Status::Success {
        return s;
    }
    sub_chunk(
        payload,
        first_chunk_comp,
        payload.len() as i32 - first_chunk_comp,
        dst,
        CHUNK as i32,
        (dst.len() - CHUNK) as i32,
        new_lz2,
        flags & 0x40 != 0,
        lit2,
    )
}

fn sub_chunk(src: &[u8], ss: i32, sl: i32, out: &mut [u8], ds: i32, dl: i32, new_lz: bool, restart: bool, lit: i32) -> Status {
    if sl < 0 || (ss + sl) as usize > src.len() || dl < 0 || (ds + dl) as usize > out.len() {
        return Status::Malformed;
    }
    if sl == dl {
        out[ds as usize..(ds + dl) as usize].copy_from_slice(&src[ss as usize..(ss + sl) as usize]);
        return Status::Success;
    }
    if !new_lz {
        let mut o = Vec::new();
        let n = decode_bytes(src, ss, ss + sl, dl, &mut o);
        if n < 0 {
            return if n == -2 { Status::UnsupportedEntropy } else { Status::Malformed };
        }
        if n != sl || o.len() as i32 != dl {
            return Status::Malformed;
        }
        out[ds as usize..(ds + dl) as usize].copy_from_slice(&o);
        return Status::Success;
    }
    decode_chunk(src, ss, sl, out, ds, dl, restart, lit)
}

fn decode_chunk(src: &[u8], ss: i32, sl: i32, dst: &mut [u8], ds: i32, dsize: i32, with_seed: bool, lit: i32) -> Status {
    if dsize <= 0 || (ds + dsize) as usize > dst.len() || sl < 0 || (ss + sl) as usize > src.len() {
        return Status::Malformed;
    }
    let mut sp = ss;
    let offset = if with_seed { 0 } else { ds };
    let mut lzt = LzStreams::default();
    let r = read_lz_table(src, &mut sp, ss + sl, dst, ds, dsize, offset, &mut lzt);
    if r < 0 {
        return if r == -2 { Status::UnsupportedEntropy } else { Status::Malformed };
    }
    let end = (ds + dsize) as usize;
    let pos = (ds + if offset == 0 { 8 } else { 0 }) as usize;
    let start = (ds - offset) as usize;
    let ok = match lit {
        1 => lz_runs::<false>(&lzt, dst, pos, end, start),
        0 => lz_runs::<true>(&lzt, dst, pos, end, start),
        _ => false,
    };
    if ok { Status::Success } else { Status::Malformed }
}

fn read_lz_table(src: &[u8], sp: &mut i32, mut src_end: i32, dst: &mut [u8], ds: i32, dsize: i32, offset: i32, lzt: &mut LzStreams) -> i32 {
    if offset == 0 {
        if src_end - *sp < 8 {
            return -1;
        }
        dst[ds as usize..ds as usize + 8].copy_from_slice(&src[*sp as usize..*sp as usize + 8]);
        *sp += 8;
    }
    let mut excess = false;
    let mut excess_n = 0i32;
    if *sp < src_end && src[*sp as usize] & 0x80 != 0 {
        let b = src[*sp as usize];
        *sp += 1;
        if b & 0xC0 != 0x80 {
            return -1;
        }
        excess = true;
        excess_n = (b & 0x3F) as i32;
        if excess_n > 31 {
            if *sp >= src_end {
                return -1;
            }
            excess_n += src[*sp as usize] as i32 * 32;
            *sp += 1;
        }
        src_end -= excess_n;
        if src_end < *sp {
            return -1;
        }
    }
    let n = decode_bytes(src, *sp, src_end, dsize, &mut lzt.literals);
    if n < 0 {
        return n;
    }
    *sp += n;
    let n = decode_bytes(src, *sp, src_end, dsize, &mut lzt.commands);
    if n < 0 {
        return n;
    }
    *sp += n;
    let cmd_count = lzt.commands.len() as i32;
    if src_end - *sp < 3 {
        return -1;
    }
    let mut scaling = 0i32;
    let mut offs_extra: Vec<u8> = Vec::new();
    let mut packed_offs: Vec<u8> = Vec::new();
    if src[*sp as usize] & 0x80 != 0 {
        scaling = src[*sp as usize] as i32 - 127;
        *sp += 1;
        let n = decode_bytes(src, *sp, src_end, cmd_count, &mut packed_offs);
        if n < 0 {
            return n;
        }
        *sp += n;
        if scaling != 1 {
            let n = decode_bytes(src, *sp, src_end, packed_offs.len() as i32, &mut offs_extra);
            if n < 0 {
                return n;
            }
            if offs_extra.len() != packed_offs.len() {
                return -1;
            }
            *sp += n;
        }
    } else {
        let n = decode_bytes(src, *sp, src_end, cmd_count, &mut packed_offs);
        if n < 0 {
            return n;
        }
        *sp += n;
    }
    let mut packed_len: Vec<u8> = Vec::new();
    let n = decode_bytes(src, *sp, src_end, dsize >> 2, &mut packed_len);
    if n < 0 {
        return n;
    }
    *sp += n;
    lzt.distances = vec![0; packed_offs.len()];
    lzt.lengths = vec![0; packed_len.len()];
    if !unpack_offsets(src, *sp, src_end, excess, excess_n, &packed_offs, scaling, &offs_extra, &packed_len, &mut lzt.distances, &mut lzt.lengths) {
        return -1;
    }
    *sp
}

fn unpack_offsets(
    src: &[u8],
    bs_begin: i32,
    bs_end: i32,
    excess: bool,
    excess_n: i32,
    packed_offs: &[u8],
    scaling: i32,
    offs_extra: &[u8],
    packed_len: &[u8],
    offs: &mut [i32],
    lens: &mut [i32],
) -> bool {
    let mut f = BitReader::forward(src, bs_begin, bs_end);
    let mut b = BitReader::backward(src, bs_begin, bs_end);
    let nlong: i32;
    if !excess {
        if b.bits < 0x2000 {
            return false;
        }
        let mut n = 31 - msb(b.bits);
        b.bitpos += n;
        b.bits = b.bits.wrapping_shl(n as u32);
        b.refill_bwd();
        n += 1;
        nlong = (b.bits.wrapping_shr((32 - n) as u32)).wrapping_sub(1) as i32;
        b.bitpos += n;
        b.bits = b.bits.wrapping_shl(n as u32);
        b.refill_bwd();
    } else {
        nlong = packed_len.iter().filter(|&&x| x == 255).count() as i32;
    }
    let oc = packed_offs.len();
    if scaling == 0 {
        let mut i = 0;
        while i < oc {
            offs[i] = 0u32.wrapping_sub(f.read_distance(packed_offs[i] as u32, false)) as i32;
            i += 1;
            if i >= oc {
                break;
            }
            offs[i] = 0u32.wrapping_sub(b.read_distance(packed_offs[i] as u32, true)) as i32;
            i += 1;
        }
    } else {
        let mut i = 0;
        while i < oc {
            let v = packed_offs[i] as u32;
            if v >> 3 > 26 {
                return false;
            }
            let x = ((8 + (v & 7)) << (v >> 3)) | f.read_extra((v >> 3) as i32, false);
            offs[i] = 8u32.wrapping_sub(x) as i32;
            i += 1;
            if i >= oc {
                break;
            }
            let v = packed_offs[i] as u32;
            if v >> 3 > 26 {
                return false;
            }
            let x = ((8 + (v & 7)) << (v >> 3)) | b.read_extra((v >> 3) as i32, true);
            offs[i] = 8u32.wrapping_sub(x) as i32;
            i += 1;
        }
        if scaling != 1 {
            for i in 0..oc {
                offs[i] = (offs_extra[i] as i8 as i32).wrapping_sub(offs[i].wrapping_mul(scaling));
            }
        }
    }
    if !(0..=512).contains(&nlong) {
        return false;
    }
    let mut long = vec![0u32; nlong as usize];
    let nl = nlong as usize;
    if excess {
        let mut f2 = BitReader::forward(src, bs_end, bs_end + excess_n);
        let mut b2 = BitReader::backward(src, bs_end, bs_end + excess_n);
        let mut j = 0;
        while j + 1 < nl {
            match f2.read_length(false) {
                Some(v) => long[j] = v,
                None => return false,
            }
            match b2.read_length(true) {
                Some(v) => long[j + 1] = v,
                None => return false,
            }
            j += 2;
        }
        if j < nl {
            match f2.read_length(false) {
                Some(v) => long[j] = v,
                None => return false,
            }
        }
    } else {
        let mut j = 0;
        while j + 1 < nl {
            match f.read_length(false) {
                Some(v) => long[j] = v,
                None => return false,
            }
            match b.read_length(true) {
                Some(v) => long[j + 1] = v,
                None => return false,
            }
            j += 2;
        }
        if j < nl {
            match f.read_length(false) {
                Some(v) => long[j] = v,
                None => return false,
            }
        }
    }
    let fp = f.p - ((24 - f.bitpos) >> 3);
    let bp = b.p + ((24 - b.bitpos) >> 3);
    if fp != bp && !excess {
        return false;
    }
    let mut k = 0usize;
    for (i, &pl) in packed_len.iter().enumerate() {
        let mut v = pl as u32;
        if v == 255 {
            if k >= nl {
                return false;
            }
            v = long[k].wrapping_add(255);
            k += 1;
        }
        lens[i] = v.wrapping_add(3) as i32;
    }
    k == nl
}

/// Decode one entropy-coded byte stream. Returns bytes consumed, -1 malformed, -2 unsupported.
fn decode_bytes(src: &[u8], mut sp: i32, src_end: i32, cap: i32, out: &mut Vec<u8>) -> i32 {
    out.clear();
    let start = sp;
    if src_end - sp < 2 {
        return -1;
    }
    let s = |i: i32| src[i as usize] as i32;
    let kind = (s(sp) >> 4) & 7;
    if kind == 0 {
        let n;
        if s(sp) >= 128 {
            n = ((s(sp) << 8) | s(sp + 1)) & 0xFFF;
            sp += 2;
        } else {
            if src_end - sp < 3 {
                return -1;
            }
            n = (s(sp) << 16) | (s(sp + 1) << 8) | s(sp + 2);
            if n & -262144 != 0 {
                return -1;
            }
            sp += 3;
        }
        if n > cap || src_end - sp < n {
            return -1;
        }
        out.extend_from_slice(&src[sp as usize..(sp + n) as usize]);
        return sp + n - start;
    }
    let (csize, dsize);
    if s(sp) >= 128 {
        if src_end - sp < 3 {
            return -1;
        }
        let v = ((s(sp) << 16) | (s(sp + 1) << 8) | s(sp + 2)) as u32;
        csize = (v & 0x3FF) as i32;
        dsize = csize + ((v >> 10) & 0x3FF) as i32 + 1;
        sp += 3;
    } else {
        if src_end - sp < 5 {
            return -1;
        }
        let v = ((s(sp + 1) << 24) | (s(sp + 2) << 16) | (s(sp + 3) << 8) | s(sp + 4)) as u32;
        csize = (v & 0x3FFFF) as i32;
        dsize = ((((v >> 18) as i32) | (s(sp) << 14)) & 0x3FFFF) + 1;
        if csize >= dsize {
            return -1;
        }
        sp += 5;
    }
    if src_end - sp < csize || dsize > cap {
        return -1;
    }
    if kind == 2 || kind == 4 {
        out.resize(dsize as usize, 0);
        let r = decode_huffman(src, sp, csize, out, dsize, kind >> 1);
        if r != csize {
            return -1;
        }
        return sp + csize - start;
    }
    -2
}

struct HuffLut {
    bits2len: [u8; 2064],
    bits2sym: [u8; 2064],
}

fn reverse11(mut v: usize) -> usize {
    let mut r = 0;
    for _ in 0..11 {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

fn huff_build_lut(prefix_cur: &[u32; 12], lut: &mut HuffLut, syms: &[u8]) -> bool {
    let mut cur = 0u32;
    for len in 1u32..11 {
        let base = CODE_PREFIX_BASE[len as usize];
        let cnt = prefix_cur[len as usize].wrapping_sub(base);
        if cnt != 0 {
            let step = 1u32 << (11 - len);
            let total = cnt << (11 - len);
            if cur + total > 2048 {
                return false;
            }
            lut.bits2len[cur as usize..(cur + total) as usize].fill(len as u8);
            let mut p = cur as usize;
            for k in 0..cnt {
                lut.bits2sym[p..p + step as usize].fill(syms[(base + k) as usize]);
                p += step as usize;
            }
            cur += total;
        }
    }
    let c11 = prefix_cur[11].wrapping_sub(CODE_PREFIX_BASE[11]);
    if c11 != 0 {
        if cur + c11 > 2048 {
            return false;
        }
        lut.bits2len[cur as usize..(cur + c11) as usize].fill(11);
        let b = CODE_PREFIX_BASE[11] as usize;
        lut.bits2sym[cur as usize..(cur + c11) as usize].copy_from_slice(&syms[b..b + c11 as usize]);
        cur += c11;
    }
    cur == 2048
}

fn decode_huffman(src: &[u8], ss: i32, size: i32, out: &mut [u8], osize: i32, kind: i32) -> i32 {
    let end = ss + size;
    let mut bits = BitReader::forward(src, ss, end);
    let mut prefix = CODE_PREFIX_BASE;
    let mut syms = [0u8; 1280];
    let n = if bits.read_bit_nr() == 0 {
        huff_lengths_old(&mut bits, &mut syms, &mut prefix)
    } else {
        if bits.read_bit_nr() != 0 {
            return -1;
        }
        huff_lengths_new(&mut bits, &mut syms, &mut prefix)
    };
    if n < 1 {
        return -1;
    }
    let mut p = bits.p - (24 - bits.bitpos) / 8;
    if n == 1 {
        out[..osize as usize].fill(syms[0]);
        return size;
    }
    let mut lut = HuffLut { bits2len: [0; 2064], bits2sym: [0; 2064] };
    if !huff_build_lut(&prefix, &mut lut, &syms) {
        return -1;
    }
    let mut rev = HuffLut { bits2len: [0; 2064], bits2sym: [0; 2064] };
    for i in 0..2048 {
        let r = reverse11(i);
        rev.bits2len[i] = lut.bits2len[r];
        rev.bits2sym[i] = lut.bits2sym[r];
    }
    let b = |i: i32| src[i as usize] as i32;
    if kind == 1 {
        if p + 3 > end {
            return -1;
        }
        let mid = b(p) | (b(p + 1) << 8);
        p += 2;
        if !huff_core(src, out, &rev, p, end, p + mid, 0, osize) {
            return -1;
        }
    } else {
        if p + 6 > end {
            return -1;
        }
        let half = (osize + 1) >> 1;
        let split = b(p) | (b(p + 1) << 8) | (b(p + 2) << 16);
        p += 3;
        if split > end - p {
            return -1;
        }
        let s2 = p + split;
        let m1 = b(p) | (b(p + 1) << 8);
        p += 2;
        if s2 - p < m1 + 2 || end - s2 < 3 {
            return -1;
        }
        let m2 = b(s2) | (b(s2 + 1) << 8);
        if end - (s2 + 2) < m2 + 2 {
            return -1;
        }
        if !huff_core(src, out, &rev, p, s2, p + m1, 0, half) {
            return -1;
        }
        if !huff_core(src, out, &rev, s2 + 2, end, s2 + 2 + m2, half, osize) {
            return -1;
        }
    }
    size
}

/// Three-stream Huffman decode (forward from `src`, backward from `src_end`, forward from `mid`).
fn huff_core(data: &[u8], out: &mut [u8], lut: &HuffLut, mut src: i32, mut src_end: i32, mut mid: i32, mut o: i32, oend: i32) -> bool {
    let mid_orig = mid;
    let (mut b0, mut b1, mut b2) = (0u32, 0u32, 0u32);
    let (mut p0, mut p1, mut p2) = (0i32, 0i32, 0i32);
    if src > mid {
        return false;
    }
    let d = |i: i32| data[i as usize] as u32;
    while o < oend {
        if mid - src <= 1 {
            if mid - src == 1 {
                b0 |= d(src).wrapping_shl(p0 as u32);
            }
        } else {
            b0 |= (d(src) | (d(src + 1) << 8)).wrapping_shl(p0 as u32);
        }
        let idx = (b0 & 0x7FF) as usize;
        let l = lut.bits2len[idx] as i32;
        p0 -= l;
        b0 = b0.wrapping_shr(l as u32);
        out[o as usize] = lut.bits2sym[idx];
        o += 1;
        src += (7 - p0) >> 3;
        p0 &= 7;
        if o < oend {
            if src_end - mid <= 1 {
                if src_end - mid == 1 {
                    b2 |= d(mid).wrapping_shl(p2 as u32);
                    b1 |= d(mid).wrapping_shl(p1 as u32);
                }
            } else {
                let x = d(src_end - 2) | (d(src_end - 1) << 8);
                b2 |= (((x >> 8) | (x << 8)) & 0xFFFF).wrapping_shl(p2 as u32);
                b1 |= (d(mid) | (d(mid + 1) << 8)).wrapping_shl(p1 as u32);
            }
            let idx = (b2 & 0x7FF) as usize;
            let l = lut.bits2len[idx] as i32;
            out[o as usize] = lut.bits2sym[idx];
            o += 1;
            p2 -= l;
            b2 = b2.wrapping_shr(l as u32);
            src_end -= (7 - p2) >> 3;
            p2 &= 7;
            if o < oend {
                let idx = (b1 & 0x7FF) as usize;
                let l = lut.bits2len[idx] as i32;
                out[o as usize] = lut.bits2sym[idx];
                o += 1;
                p1 -= l;
                b1 = b1.wrapping_shr(l as u32);
                mid += (7 - p1) >> 3;
                p1 &= 7;
            }
        }
        if src > mid || mid > src_end {
            return false;
        }
    }
    src == mid_orig && src_end == mid
}

fn huff_lengths_old(bits: &mut BitReader, syms: &mut [u8; 1280], prefix: &mut [u32; 12]) -> i32 {
    if bits.read_bit_nr() != 0 {
        let mut sym = 0i32;
        let mut total = 0i32;
        let mut avg = 32i32;
        let fwd = bits.read_bits_nr(2) as i32;
        let thres = 1u32 << (31 - (20 >> fwd));
        let mut skip_initial = bits.read_bit() != 0;
        loop {
            if !skip_initial {
                if bits.bits & 0xFF00_0000 == 0 {
                    return -1;
                }
                let k = 2 * (clz(bits.bits) + 1);
                sym += bits.read_bits_nr(k).wrapping_sub(2).wrapping_add(1) as i32;
                if sym >= 256 {
                    break;
                }
            }
            skip_initial = false;
            bits.refill();
            if bits.bits & 0xFF00_0000 == 0 {
                return -1;
            }
            let k = 2 * (clz(bits.bits) + 1);
            let mut run = bits.read_bits_nr(k).wrapping_sub(2).wrapping_add(1) as i32;
            if sym + run > 256 {
                return -1;
            }
            bits.refill();
            total += run;
            loop {
                if bits.bits < thres {
                    return -1;
                }
                let lz = clz(bits.bits);
                let v = bits.read_bits_nr(lz + fwd + 1) as i32 + ((lz - 1) << fwd);
                let nb = (-(v & 1) ^ (v >> 1)) + ((avg + 2) >> 2);
                if !(1..=11).contains(&nb) {
                    return -1;
                }
                avg = nb + ((3 * avg + 2) >> 2);
                bits.refill();
                let slot = &mut prefix[nb as usize];
                syms[*slot as usize] = sym as u8;
                *slot += 1;
                sym += 1;
                run -= 1;
                if run == 0 {
                    break;
                }
            }
            if sym == 256 {
                break;
            }
        }
        if sym != 256 || total < 2 {
            return -1;
        }
        return total;
    }
    let n = bits.read_bits_nr(8) as i32;
    match n {
        0 => return -1,
        1 => syms[0] = bits.read_bits_nr(8) as u8,
        _ => {
            let cb = bits.read_bits_nr(3) as i32;
            if cb > 4 {
                return -1;
            }
            for _ in 0..n {
                bits.refill();
                let s = bits.read_bits_nr(8) as u8;
                let l = (bits.read_bits_nr_zero(cb) + 1) as usize;
                if l > 11 {
                    return -1;
                }
                syms[prefix[l] as usize] = s;
                prefix[l] += 1;
            }
        }
    }
    n
}

static RICE_VALUE: [u32; 256] = [
    2147483648, 7, 268435462, 6, 536870917, 261, 268435461, 5, 805306372, 516, 268435716, 260, 536870916, 65540, 268435460, 4,
    1073741827, 771, 268435971, 515, 536871171, 65795, 268435715, 259, 805306371, 131075, 268500995, 65539, 536870915, 16777219,
    268435459, 3, 1342177282, 1026, 268436226, 770, 536871426, 66050, 268435970, 514, 805306626, 131330, 268501250, 65794,
    536871170, 16777474, 268435714, 258, 1073741826, 196610, 268566530, 131074, 536936450, 16842754, 268500994, 65538, 805306370,
    33554434, 285212674, 16777218, 536870914, 18, 268435458, 2, 1610612737, 1281, 268436481, 1025, 536871681, 66305, 268436225,
    769, 805306881, 131585, 268501505, 66049, 536871425, 16777729, 268435969, 513, 1073742081, 196865, 268566785, 131329,
    536936705, 16843009, 268501249, 65793, 805306625, 33554689, 285212929, 16777473, 536871169, 273, 268435713, 257, 1342177281,
    262145, 268632065, 196609, 537001985, 16908289, 268566529, 131073, 805371905, 33619969, 285278209, 16842753, 536936449, 65553,
    268500993, 65537, 1073741825, 50331649, 301989889, 33554433, 553648129, 16777233, 285212673, 16777217, 805306369, 33, 268435473,
    17, 536870913, 4097, 268435457, 1, 1879048192, 1536, 268436736, 1280, 536871936, 66560, 268436480, 1024, 805307136, 131840,
    268501760, 66304, 536871680, 16777984, 268436224, 768, 1073742336, 197120, 268567040, 131584, 536936960, 16843264, 268501504,
    66048, 805306880, 33554944, 285213184, 16777728, 536871424, 528, 268435968, 512, 1342177536, 262400, 268632320, 196864,
    537002240, 16908544, 268566784, 131328, 805372160, 33620224, 285278464, 16843008, 536936704, 65808, 268501248, 65792,
    1073742080, 50331904, 301990144, 33554688, 553648384, 16777488, 285212928, 16777472, 805306624, 288, 268435728, 272,
    536871168, 4352, 268435712, 256, 1610612736, 327680, 268697600, 262144, 537067520, 16973824, 268632064, 196608, 805437440,
    33685504, 285343744, 16908288, 537001984, 131088, 268566528, 131072, 1073807360, 50397184, 302055424, 33619968, 553713664,
    16842768, 285278208, 16842752, 805371904, 65568, 268501008, 65552, 536936448, 69632, 268500992, 65536, 1342177280, 67108864,
    318767104, 50331648, 570425344, 33554448, 301989888, 33554432, 822083584, 16777248, 285212688, 16777232, 553648128, 16781312,
    285212672, 16777216, 1073741824, 48, 268435488, 32, 536870928, 4112, 268435472, 16, 805306368, 8192, 268439552, 4096,
    536870912, 1048576, 268435456, 0,
];

fn rice_len(x: u32) -> i32 {
    x.count_ones() as i32
}

#[inline]
fn rd32(b: &[u8], off: i32) -> u32 {
    let mut v = 0u32;
    for i in 0..4 {
        let k = off + i;
        if k >= 0 && (k as usize) < b.len() {
            v |= (b[k as usize] as u32) << (8 * i);
        }
    }
    v
}
#[inline]
fn rd64(b: &[u8], off: i32) -> u64 {
    let mut v = 0u64;
    for i in 0..8 {
        let k = off + i;
        if k >= 0 && (k as usize) < b.len() {
            v |= (b[k as usize] as u64) << (8 * i);
        }
    }
    v
}
#[inline]
fn wr32(b: &mut [u8], off: i32, v: u32) {
    for i in 0..4 {
        let k = off + i;
        if k >= 0 && (k as usize) < b.len() {
            b[k as usize] = (v >> (8 * i)) as u8;
        }
    }
}
#[inline]
fn wr64(b: &mut [u8], off: i32, v: u64) {
    for i in 0..8 {
        let k = off + i;
        if k >= 0 && (k as usize) < b.len() {
            b[k as usize] = (v >> (8 * i)) as u8;
        }
    }
}

struct Golomb<'a> {
    data: &'a [u8],
    p: i32,
    end: i32,
    bitpos: i32,
}

fn golomb_lengths(dst: &mut [u8], size: i32, br: &mut Golomb) -> bool {
    let mut p = br.p;
    let end = br.end;
    let mut n = 0i32;
    if p >= end {
        return false;
    }
    let at = |i: i32| if i >= 0 && (i as usize) < br.data.len() { br.data[i as usize] as u32 } else { 0 };
    let mut count = -br.bitpos;
    let mut v = at(p) & (255u32 >> br.bitpos);
    p += 1;
    loop {
        if v == 0 {
            count += 8;
        } else {
            let x = RICE_VALUE[v as usize];
            wr32(dst, n, (count as u32).wrapping_add(x & 0x0F0F0F0F));
            wr32(dst, n + 4, (x >> 4) & 0x0F0F0F0F);
            n += rice_len(v);
            if n >= size {
                break;
            }
            count = (x >> 28) as i32;
        }
        if p >= end {
            return false;
        }
        v = at(p);
        p += 1;
    }
    if n > size {
        let mut k = n - size;
        loop {
            v &= v.wrapping_sub(1);
            k -= 1;
            if k == 0 {
                break;
            }
        }
    }
    let mut bitpos = 0;
    if v & 1 == 0 {
        p -= 1;
        bitpos = 8 - lsb(v);
    }
    br.p = p;
    br.bitpos = bitpos;
    true
}

fn golomb_bits(dst: &mut [u8], size: i32, bitcount: i32, br: &mut Golomb) -> bool {
    if bitcount == 0 {
        return true;
    }
    let mut n = 0i32;
    let mut p = br.p;
    let bitpos = br.bitpos;
    let total = bitpos + bitcount * size;
    if (total + 7) >> 3 > br.end - p {
        return false;
    }
    br.p = p + (total >> 3);
    br.bitpos = total & 7;
    let saved = rd64(dst, size);
    match bitcount {
        1 => loop {
            let mut x = ((rd32(br.data, p).swap_bytes() >> (24 - bitpos)) as u8) as u64;
            p += 1;
            x = (x | (x << 28)) & 0xF0000000F;
            x = (x | (x << 14)) & 0x3000300030003;
            x = (x | (x << 7)) & 0x101010101010101;
            let d = rd64(dst, n);
            wr64(dst, n, d.wrapping_mul(2).wrapping_add(x.swap_bytes()));
            n += 8;
            if n >= size {
                break;
            }
        },
        2 => loop {
            let mut x = ((rd32(br.data, p).swap_bytes() >> (16 - bitpos)) as u16) as u64;
            p += 2;
            x = (x | (x << 24)) & 0xFF000000FF;
            x = (x | (x << 12)) & 0xF000F000F000F;
            x = (x | (x << 6)) & 0x303030303030303;
            let d = rd64(dst, n);
            wr64(dst, n, d.wrapping_mul(4).wrapping_add(x.swap_bytes()));
            n += 8;
            if n >= size {
                break;
            }
        },
        _ => loop {
            let mut x = ((rd32(br.data, p).swap_bytes() >> (8 - bitpos)) & 0xFFFFFF) as u64;
            p += 3;
            x = (x | (x << 20)) & 0xFFF00000FFF;
            x = (x | (x << 10)) & 0x3F003F003F003F;
            x = (x | (x << 5)) & 0x707070707070707;
            let d = rd64(dst, n);
            wr64(dst, n, d.wrapping_mul(8).wrapping_add(x.swap_bytes()));
            n += 8;
            if n >= size {
                break;
            }
        },
    }
    wr64(dst, size, saved);
    true
}

fn huff_lengths_new(bits: &mut BitReader, syms: &mut [u8; 1280], prefix: &mut [u32; 12]) -> i32 {
    let bitcount = bits.read_bits_nr(2) as i32;
    let num = bits.read_bits_nr(8) as i32 + 1;
    let fluff = bits.read_fluff(num);
    let mut arr = [0u8; 528];
    let mut br = Golomb { data: bits.data, bitpos: (bits.bitpos - 24) & 7, end: bits.bound, p: bits.p - ((24 - bits.bitpos + 7) >> 3) };
    if !golomb_lengths(&mut arr, num + fluff, &mut br) {
        return -1;
    }
    for i in 0..16 {
        arr[(num + fluff + i) as usize] = 0;
    }
    if !golomb_bits(&mut arr, num, bitcount, &mut br) {
        return -1;
    }
    bits.bitpos = 24;
    bits.p = br.p;
    bits.bits = 0;
    bits.refill();
    bits.bits = bits.bits.wrapping_shl(br.bitpos as u32);
    bits.bitpos += br.bitpos;
    let mut avg = 30u32;
    for item in arr.iter_mut().take(num as usize) {
        let mut v = *item as i32;
        v = -(v & 1) ^ (v >> 1);
        let len = v + (avg >> 2) as i32 + 1;
        if !(1..=11).contains(&len) {
            return -1;
        }
        *item = len as u8;
        avg = avg.wrapping_add(v as u32);
    }
    let mut ranges = [(0i32, 0i32); 128];
    let nr = huff_ranges(&mut ranges, num, fluff, &arr, num as usize, bits);
    if nr <= 0 {
        return -1;
    }
    let mut k = 0usize;
    for &(mut symbol, mut cnt) in ranges.iter().take(nr as usize) {
        loop {
            let slot = &mut prefix[arr[k] as usize];
            k += 1;
            syms[*slot as usize] = symbol as u8;
            *slot += 1;
            symbol += 1;
            cnt -= 1;
            if cnt == 0 {
                break;
            }
        }
    }
    num
}

fn huff_ranges(range: &mut [(i32, i32); 128], num_symbols: i32, p: i32, symlen: &[u8], mut off: usize, bits: &mut BitReader) -> i32 {
    let half = p >> 1;
    let mut sym = 0i32;
    if p & 1 != 0 {
        bits.refill();
        let v = symlen[off] as i32;
        off += 1;
        if v >= 8 {
            return -1;
        }
        sym = bits.read_bits_nr(v + 1) as i32 + (1 << (v + 1)) - 1;
    }
    let mut used = 0i32;
    for i in 0..half as usize {
        bits.refill();
        let v = symlen[off] as i32;
        if v >= 9 {
            return -1;
        }
        let num = bits.read_bits_nr_zero(v) as i32 + (1 << v);
        let v = symlen[off + 1] as i32;
        if v >= 8 {
            return -1;
        }
        let space = bits.read_bits_nr(v + 1) as i32 + (1 << (v + 1)) - 1;
        range[i] = (sym, num);
        used += num;
        sym += num + space;
        off += 2;
    }
    if sym >= 256 || used >= num_symbols || sym + num_symbols - used > 256 {
        return -1;
    }
    range[half as usize] = (sym, num_symbols - used);
    half + 1
}

#[inline(always)]
fn copy_match(dst: &mut [u8], pos: usize, src: usize, len: usize) {
    if src + len <= pos {
        dst.copy_within(src..src + len, pos);
    } else {
        for i in 0..len {
            dst[pos + i] = dst[src + i];
        }
    }
}

/// ProcessLzRunsRaw (SUB=false) / ProcessLzRunsSub (SUB=true).
fn lz_runs<const SUB: bool>(lzt: &LzStreams, dst: &mut [u8], mut pos: usize, end: usize, start: usize) -> bool {
    let cmds = &lzt.commands;
    let lens = &lzt.lengths;
    let lits = &lzt.literals;
    let dists = &lzt.distances;
    let (mut li, mut lit_i, mut di) = (0usize, 0usize, 0usize);
    let mut recent = [0i32; 7];
    recent[3] = -8;
    recent[4] = -8;
    recent[5] = -8;
    let mut last = -8i32;
    for &cmd in cmds.iter() {
        let mut litlen = (cmd & 3) as usize;
        let oi = (cmd >> 6) as usize;
        let mlen_code = ((cmd >> 2) & 0xF) as usize;
        if litlen == 3 {
            if li >= lens.len() {
                return false;
            }
            litlen = lens[li] as u32 as usize;
            li += 1;
        }
        recent[6] = if di < dists.len() { dists[di] } else { 0 };
        if litlen != 0 {
            if lit_i + litlen > lits.len() || pos + litlen > end {
                return false;
            }
            if SUB {
                for i in 0..litlen {
                    let r = (pos as isize + i as isize + last as isize) as usize;
                    dst[pos + i] = lits[lit_i + i].wrapping_add(dst[r]);
                }
            } else {
                dst[pos..pos + litlen].copy_from_slice(&lits[lit_i..lit_i + litlen]);
            }
            pos += litlen;
            lit_i += litlen;
        }
        let d = recent[oi + 3];
        recent[oi + 3] = recent[oi + 2];
        recent[oi + 2] = recent[oi + 1];
        recent[oi + 1] = recent[oi];
        recent[3] = d;
        if SUB {
            last = d;
        }
        di += ((oi + 1) & 4) >> 2;
        let src = pos as i64 + d as i64;
        if src < start as i64 {
            return false;
        }
        let mlen = if mlen_code != 15 {
            mlen_code + 2
        } else {
            if li >= lens.len() {
                return false;
            }
            let v = 14i64 + lens[li] as i64;
            li += 1;
            if v < 0 {
                return false;
            }
            v as usize
        };
        if pos + mlen > end {
            return false;
        }
        copy_match(dst, pos, src as usize, mlen);
        pos += mlen;
    }
    if di != dists.len() || li != lens.len() {
        return false;
    }
    let rem = end - pos;
    if rem != lits.len() - lit_i {
        return false;
    }
    if SUB {
        for i in 0..rem {
            let r = (pos as isize + i as isize + last as isize) as usize;
            dst[pos + i] = lits[lit_i + i].wrapping_add(dst[r]);
        }
    } else {
        dst[pos..end].copy_from_slice(&lits[lit_i..]);
    }
    true
}
