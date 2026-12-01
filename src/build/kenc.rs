//! Kraken (Oodle newLZ) block encoder for PS5 NAPS blocks.
//!
//! Port of ProsperoPkgTool.Compression.KrakenLzEncoder and KrakenHuffmanArrayEncoder. The
//! match finder is a hash chain; `Effort` sets how hard it searches (the stream format is the
//! same at every effort, so all levels decode with `crate::kraken`).

const CHUNK: usize = 131072;
const MAX_BLOCK: usize = 262144;
const SEED: usize = 8;
const MIN_MATCH: usize = 4;
const NO_MATCH_ZONE: usize = 16;
const LITERAL_TAIL: usize = 8;
const MAX_ESCAPES: usize = 512;
const HASH_SIZE: usize = 1 << 18;

/// Match-search effort. `Balanced` reproduces the original builder (chain 128, one-step lazy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Effort {
    pub max_chain: usize,
    pub lazy: usize,
}

impl Effort {
    pub const FAST: Effort = Effort { max_chain: 8, lazy: 0 };
    pub const BALANCED: Effort = Effort { max_chain: 128, lazy: 1 };
    pub const SMALLEST: Effort = Effort { max_chain: 2048, lazy: 2 };
}

pub struct Encoded {
    pub payload: Vec<u8>,
    /// NAPS/Kraken flags: 2 = one newLZ chunk, 34 = two newLZ chunks.
    pub flags: i32,
    pub first_chunk_len: i32,
}

thread_local! {
    static TABLES: std::cell::RefCell<(Vec<i32>, Vec<i32>)> = std::cell::RefCell::new((vec![-1; HASH_SIZE], Vec::new()));
}

/// KrakenEncoder.TryEncodeNewLz. Returns None when the block does not shrink.
pub fn encode(input: &[u8], effort: Effort) -> Option<Encoded> {
    let n = input.len();
    if !(SEED..=MAX_BLOCK).contains(&n) {
        return None;
    }
    TABLES.with(|t| {
        let mut t = t.borrow_mut();
        let (head, prev) = &mut *t;
        head.fill(-1);
        if prev.len() < n {
            prev.resize(n, 0);
        }
        let mut next_insert = 0usize;
        let first_end = n.min(CHUNK);
        let a = encode_chunk(input, head, prev, &mut next_insert, 0, first_end, true, effort)?;
        if n <= CHUNK {
            if a.len() >= n {
                return None;
            }
            return Some(Encoded { payload: a, flags: 2, first_chunk_len: 0 });
        }
        let b = encode_chunk(input, head, prev, &mut next_insert, CHUNK, n, false, effort)?;
        if a.len() + b.len() >= n {
            return None;
        }
        let first = a.len() as i32;
        let mut payload = a;
        payload.extend_from_slice(&b);
        Some(Encoded { payload, flags: 34, first_chunk_len: first })
    })
}

struct MsbWriter {
    bytes: Vec<u8>,
    cur: u32,
    bits: u32,
}

impl MsbWriter {
    fn new() -> Self {
        MsbWriter { bytes: Vec::new(), cur: 0, bits: 0 }
    }
    #[inline]
    fn bit(&mut self, b: u32) {
        self.cur = (self.cur << 1) | (b & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.bytes.push(self.cur as u8);
            self.cur = 0;
            self.bits = 0;
        }
    }
    #[inline]
    fn write(&mut self, v: u32, count: u32) {
        for i in (0..count).rev() {
            self.bit((v >> i) & 1);
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.bytes.push((self.cur << (8 - self.bits)) as u8);
        }
        self.bytes
    }
}

#[inline]
fn hash(d: &[u8], p: usize) -> usize {
    let v = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]);
    (v.wrapping_mul(0x9E37_79B1) >> 14) as usize
}

#[inline]
fn ensure_inserted(d: &[u8], head: &mut [i32], prev: &mut [i32], next: &mut usize, upto: usize) {
    let n = d.len();
    while *next < upto && *next + 3 < n {
        let h = hash(d, *next);
        prev[*next] = head[h];
        head[h] = *next as i32;
        *next += 1;
    }
    if *next < upto {
        *next = upto;
    }
}

#[inline]
fn find_match(d: &[u8], head: &[i32], prev: &[i32], pos: usize, limit: usize, max_chain: usize) -> (usize, usize) {
    let mut best_len = 0usize;
    let mut best_dist = 0usize;
    if limit < pos + MIN_MATCH {
        return (0, 0);
    }
    let avail = limit - pos;
    let mut cand = head[hash(d, pos)];
    let mut steps = 0;
    let first4 = u32::from_le_bytes([d[pos], d[pos + 1], d[pos + 2], d[pos + 3]]);
    while cand >= 0 && steps < max_chain {
        let c = cand as usize;
        let dist = pos - c;
        if dist >= SEED && u32::from_le_bytes([d[c], d[c + 1], d[c + 2], d[c + 3]]) == first4 {
            let mut l = 4;
            while l < avail && d[c + l] == d[pos + l] {
                l += 1;
            }
            if l > best_len {
                best_len = l;
                best_dist = dist;
                if l >= avail {
                    break;
                }
            }
        }
        cand = prev[c];
        steps += 1;
    }
    (best_len, best_dist)
}

fn encode_offset(dist: usize) -> (u8, u32, u32) {
    let v = dist + 8;
    let mut i = 0;
    while (v >> i) >= 16 {
        i += 1;
    }
    let top = (v >> i) - 8;
    let extra = (v - ((8 + top) << i)) as u32;
    (((i << 3) | top) as u8, i as u32, extra)
}

#[allow(clippy::too_many_arguments)]
fn encode_chunk(
    data: &[u8],
    head: &mut [i32],
    prev: &mut [i32],
    next: &mut usize,
    start: usize,
    end: usize,
    with_seed: bool,
    effort: Effort,
) -> Option<Vec<u8>> {
    let first = if with_seed { SEED } else { start };
    let scan_end = end.saturating_sub(NO_MATCH_ZONE);
    let match_limit = end - LITERAL_TAIL;
    let mut lits: Vec<u8> = Vec::with_capacity(end - start);
    let mut cmds: Vec<u8> = Vec::new();
    let mut offs: Vec<u8> = Vec::new();
    let mut lens: Vec<u8> = Vec::new();
    let mut escapes: Vec<u32> = Vec::new();
    let mut extra_a = MsbWriter::new();
    let mut extra_b = MsbWriter::new();
    let mut nmatch = 0usize;
    let mut lit_start = first;
    let mut pos = first;
    while pos < scan_end {
        ensure_inserted(data, head, prev, next, pos);
        let (len, dist) = find_match(data, head, prev, pos, match_limit, effort.max_chain);
        if len < MIN_MATCH {
            pos += 1;
            continue;
        }
        let mut defer = false;
        for k in 1..=effort.lazy {
            if pos + k >= scan_end {
                break;
            }
            ensure_inserted(data, head, prev, next, pos + k);
            let (l2, _) = find_match(data, head, prev, pos + k, match_limit, effort.max_chain);
            if l2 > len + k {
                defer = true;
                break;
            }
        }
        if defer {
            pos += 1;
            continue;
        }
        let lit_len = pos - lit_start;
        lits.extend_from_slice(&data[lit_start..pos]);
        let lit_code = if lit_len <= 2 { lit_len as u8 } else { 3 };
        let len_code = if len <= 16 { (len - 2) as u8 } else { 15 };
        cmds.push(0xC0 | (len_code << 2) | lit_code);
        let (packed, ebits, evalue) = encode_offset(dist);
        offs.push(packed);
        if ebits > 0 {
            if nmatch & 1 == 0 {
                extra_a.write(evalue, ebits);
            } else {
                extra_b.write(evalue, ebits);
            }
        }
        nmatch += 1;
        if lit_len >= 3 {
            let v = lit_len - 3;
            if v < 255 {
                lens.push(v as u8);
            } else {
                lens.push(255);
                escapes.push((lit_len - 258) as u32);
            }
        }
        if len > 16 {
            let v = len - 17;
            if v < 255 {
                lens.push(v as u8);
            } else {
                lens.push(255);
                escapes.push((len - 272) as u32);
            }
        }
        if escapes.len() > MAX_ESCAPES {
            return None;
        }
        pos += len;
        lit_start = pos;
    }
    ensure_inserted(data, head, prev, next, end);
    lits.extend_from_slice(&data[lit_start..end]);

    let excess = encode_excess(&escapes)?;
    let excess_count = encode_excess_count(excess.len());
    let a_lits = encode_array(&lits);
    let a_cmds = encode_array(&cmds);
    let a_offs = encode_array(&offs);
    let a_lens = encode_array(&lens);
    let ea = extra_a.finish();
    let eb = extra_b.finish();
    let mut extra = vec![0u8; ea.len() + eb.len()];
    extra[..ea.len()].copy_from_slice(&ea);
    let el = extra.len();
    for (k, b) in eb.iter().enumerate() {
        extra[el - 1 - k] = *b;
    }
    let mut out = Vec::with_capacity(
        if with_seed { SEED } else { 0 } + excess_count.len() + a_lits.len() + a_cmds.len() + 1 + a_offs.len() + a_lens.len() + extra.len() + excess.len(),
    );
    if with_seed {
        out.extend_from_slice(&data[..SEED]);
    }
    out.extend_from_slice(&excess_count);
    out.extend_from_slice(&a_lits);
    out.extend_from_slice(&a_cmds);
    out.push(0x80);
    out.extend_from_slice(&a_offs);
    out.extend_from_slice(&a_lens);
    out.extend_from_slice(&extra);
    out.extend_from_slice(&excess);
    Some(out)
}

fn encode_array(data: &[u8]) -> Vec<u8> {
    let raw = raw_array(data);
    if data.len() < 2 {
        return raw;
    }
    match huffman_encode(data) {
        Some(h) if h.len() < raw.len() => h,
        _ => raw,
    }
}

fn raw_array(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut v = Vec::with_capacity(3 + n);
    v.push((n >> 16) as u8);
    v.push((n >> 8) as u8);
    v.push(n as u8);
    v.extend_from_slice(data);
    v
}

fn encode_excess_count(count: usize) -> Vec<u8> {
    if count > 31 {
        let hi = (count - 32) / 32;
        let lo = count - hi * 32;
        vec![(0x80 | lo) as u8, hi as u8]
    } else {
        vec![(0x80 | count) as u8]
    }
}

fn encode_excess(values: &[u32]) -> Option<Vec<u8>> {
    let mut a = MsbWriter::new();
    let mut b = MsbWriter::new();
    for (i, &v) in values.iter().enumerate() {
        let w = if i & 1 == 0 { &mut a } else { &mut b };
        let x = v + 64;
        let n = (31 - x.leading_zeros()) as i32 - 6;
        if !(0..=12).contains(&n) {
            return None;
        }
        for _ in 0..n {
            w.bit(0);
        }
        w.bit(1);
        let nb = (n + 6) as u32;
        w.write(x - (1 << nb), nb);
    }
    let a = a.finish();
    let b = b.finish();
    let mut out = vec![0u8; a.len() + b.len()];
    out[..a.len()].copy_from_slice(&a);
    let l = out.len();
    for (k, x) in b.iter().enumerate() {
        out[l - 1 - k] = *x;
    }
    Some(out)
}

// ---------------------------------------------------------------- Huffman array encoder

struct LsbWriter {
    bytes: Vec<u8>,
    acc: u32,
    bits: u32,
}

impl LsbWriter {
    fn new() -> Self {
        LsbWriter { bytes: Vec::new(), acc: 0, bits: 0 }
    }
    #[inline]
    fn write(&mut self, v: u32, count: u32) {
        if count == 0 {
            return;
        }
        self.acc |= (v & ((1u32 << count) - 1)) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.bytes.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.bytes.push(self.acc as u8);
        }
        self.bytes
    }
}

const MAX_BITS: usize = 11;

/// KrakenHuffmanArrayEncoder.TryEncode
fn huffman_encode(data: &[u8]) -> Option<Vec<u8>> {
    let n = data.len();
    if !(2..=262143).contains(&n) {
        return None;
    }
    let mut freq = [0i64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let mut distinct = freq.iter().filter(|&&f| f != 0).count();
    if distinct == 1 {
        let sym = freq.iter().position(|&f| f != 0).unwrap();
        freq[if sym == 0 { 1 } else { 0 }] = 1;
        distinct = 2;
    }
    let lengths = length_limited(&freq)?;
    let codes = canonical_codes(&lengths);
    let mut rev = [0u32; 256];
    for s in 0..256 {
        if lengths[s] != 0 {
            rev[s] = reverse_bits(codes[s] as u32, lengths[s] as u32);
        }
    }
    let table = code_length_table(&lengths, distinct)?;
    let mut w = [LsbWriter::new(), LsbWriter::new(), LsbWriter::new()];
    for (i, &b) in data.iter().enumerate() {
        w[i % 3].write(rev[b as usize], lengths[b as usize] as u32);
    }
    let [w0, w1, w2] = w;
    let s0 = w0.finish();
    let s1 = w1.finish();
    let s2 = w2.finish();
    if s0.len() > 65535 {
        return None;
    }
    let src_size = table.len() + 2 + s0.len() + s2.len() + s1.len();
    if src_size >= n {
        return None;
    }
    let mut out = Vec::with_capacity(5 + src_size);
    let m = n - 1;
    out.push((0x20 | ((m >> 14) & 0xF)) as u8);
    let hdr = (src_size as u32) | (((m & 0x3FFF) as u32) << 18);
    out.extend_from_slice(&hdr.to_be_bytes());
    out.extend_from_slice(&table);
    out.push((s0.len() & 0xFF) as u8);
    out.push(((s0.len() >> 8) & 0xFF) as u8);
    out.extend_from_slice(&s0);
    out.extend_from_slice(&s2);
    out.extend(s1.iter().rev());
    Some(out)
}

fn code_length_table(lengths: &[u8; 256], distinct: usize) -> Option<Vec<u8>> {
    if !(2..256).contains(&distinct) {
        return None;
    }
    let maxlen = *lengths.iter().max().unwrap() as u32;
    let width = 32 - (maxlen.saturating_sub(1)).leading_zeros();
    let width = if maxlen <= 1 { 0 } else { width };
    if width > 4 {
        return None;
    }
    let mut w = MsbWriter::new();
    w.write(0, 1);
    w.write(0, 1);
    w.write(distinct as u32, 8);
    w.write(width, 3);
    for (s, &l) in lengths.iter().enumerate() {
        if l != 0 {
            w.write(s as u32, 8);
            if width > 0 {
                w.write(l as u32 - 1, width);
            }
        }
    }
    Some(w.finish())
}

/// Package-merge length limiting to 11 bits (BuildLengthLimitedLengths).
fn length_limited(freq: &[i64; 256]) -> Option<[u8; 256]> {
    let mut syms: Vec<usize> = (0..256).filter(|&s| freq[s] > 0).collect();
    let count = syms.len();
    if count == 0 {
        return None;
    }
    let mut out = [0u8; 256];
    if count == 1 {
        out[syms[0]] = 1;
        return Some(out);
    }
    syms.sort_by(|&a, &b| freq[a].cmp(&freq[b]).then(a.cmp(&b)));
    let mut weight: Vec<i64> = Vec::new();
    let mut left: Vec<i32> = Vec::new();
    let mut right: Vec<i32> = Vec::new();
    let mut leaf: Vec<i32> = Vec::new();
    let mut leaves: Vec<usize> = Vec::with_capacity(count);
    for &s in &syms {
        weight.push(freq[s]);
        left.push(-1);
        right.push(-1);
        leaf.push(s as i32);
        leaves.push(weight.len() - 1);
    }
    let mut cur = leaves.clone();
    for _ in 1..MAX_BITS {
        let mut packaged = Vec::new();
        let mut k = 0;
        while k + 1 < cur.len() {
            let (a, b) = (cur[k], cur[k + 1]);
            weight.push(weight[a] + weight[b]);
            left.push(a as i32);
            right.push(b as i32);
            leaf.push(-1);
            packaged.push(weight.len() - 1);
            k += 2;
        }
        // merge by weight, preferring the leaf list on ties
        let mut merged = Vec::with_capacity(leaves.len() + packaged.len());
        let (mut i, mut j) = (0, 0);
        while i < leaves.len() && j < packaged.len() {
            if weight[leaves[i]] <= weight[packaged[j]] {
                merged.push(leaves[i]);
                i += 1;
            } else {
                merged.push(packaged[j]);
                j += 1;
            }
        }
        merged.extend_from_slice(&leaves[i..]);
        merged.extend_from_slice(&packaged[j..]);
        cur = merged;
    }
    let take = 2 * count - 2;
    let mut counts = [0i32; 256];
    let mut stack: Vec<usize> = Vec::new();
    for &item in cur.iter().take(take) {
        stack.push(item);
        while let Some(x) = stack.pop() {
            if leaf[x] >= 0 {
                counts[leaf[x] as usize] += 1;
            } else {
                stack.push(left[x] as usize);
                stack.push(right[x] as usize);
            }
        }
    }
    let mut kraft = 0i64;
    for s in 0..256 {
        let c = counts[s];
        if freq[s] > 0 && !(1..=MAX_BITS as i32).contains(&c) {
            return None;
        }
        out[s] = c as u8;
        if freq[s] > 0 {
            kraft += 1i64 << (MAX_BITS as i32 - c);
        }
    }
    if kraft != 1 << MAX_BITS {
        return None;
    }
    Some(out)
}

fn canonical_codes(lengths: &[u8; 256]) -> [u16; 256] {
    let mut codes = [0u16; 256];
    let mut code = 0u32;
    for len in 1..=MAX_BITS {
        let step = 1u32 << (MAX_BITS - len);
        for s in 0..256 {
            if lengths[s] as usize == len {
                codes[s] = (code >> (MAX_BITS - len)) as u16;
                code += step;
            }
        }
    }
    codes
}

fn reverse_bits(mut v: u32, n: u32) -> u32 {
    let mut r = 0;
    for _ in 0..n {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kraken;

    fn roundtrip(data: &[u8], effort: Effort) -> bool {
        match encode(data, effort) {
            None => false,
            Some(e) => {
                let mut out = vec![0u8; data.len()];
                let st = kraken::decode_block(&e.payload, e.flags, e.first_chunk_len, &mut out);
                assert_eq!(st, kraken::Status::Success, "decode failed len {}", data.len());
                assert!(out == data, "mismatch len {}", data.len());
                true
            }
        }
    }

    fn sample(n: usize, seed: u32) -> Vec<u8> {
        let words = [&b"alpha "[..], b"beta ", b"gamma ", b"delta\n", b"{\"key\": 12345}, ", b"\x00\x00\x00\x01"];
        let mut s = seed;
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            s = s.wrapping_mul(1103515245).wrapping_add(12345);
            let w = words[(s >> 16) as usize % words.len()];
            v.extend_from_slice(w);
            if (s >> 8) & 7 == 0 {
                v.push((s >> 24) as u8);
            }
        }
        v.truncate(n);
        v
    }

    #[test]
    fn roundtrip_sizes_and_efforts() {
        for &n in &[1000usize, 4096, 65536, 131072, 131073, 200000, 262144] {
            for (i, e) in [Effort::FAST, Effort::BALANCED, Effort::SMALLEST].iter().enumerate() {
                assert!(roundtrip(&sample(n, n as u32 + i as u32), *e), "did not compress n={n}");
            }
        }
        // highly repetitive data with long matches (escapes)
        let z = vec![7u8; 262144];
        assert!(roundtrip(&z, Effort::BALANCED));
        let mut z2 = vec![0u8; 131072];
        for (i, b) in z2.iter_mut().enumerate() {
            *b = (i / 3000) as u8;
        }
        assert!(roundtrip(&z2, Effort::FAST));
    }
}
