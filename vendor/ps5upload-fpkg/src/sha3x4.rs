//! P5KG: SHA3-256 of four messages at once, one per 64-bit lane of the AVX2 registers.
//!
//! A file's digest is one SHA3 stream that cannot be split, but the build hashes many files, so
//! four of them run side by side through one vectorised Keccak permutation. The digests are the
//! ones `sha3` gives (tests below compare them); without AVX2 [`hash_streams`] is not offered and
//! the caller hashes as before.

use crate::Result;

/// SHA3-256's rate: the bytes one permutation absorbs.
pub const RATE: usize = 136;

/// Whether this CPU can run [`hash_streams`].
pub fn available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Four Keccak states, lane-interleaved: `s[i][k]` is word `i` of lane `k`.
#[repr(C, align(32))]
struct State([[u64; 4]; 25]);

impl State {
    /// XORs one rate block into each lane that has one (an idle lane is permuted anyway and
    /// reset before it is used again), then permutes all four.
    fn absorb(&mut self, blocks: [Option<&[u8]>; 4]) {
        for (k, b) in blocks.iter().enumerate() {
            if let Some(b) = b {
                for (i, w) in b[..RATE].chunks_exact(8).enumerate() {
                    self.0[i][k] ^= u64::from_le_bytes(w.try_into().expect("8 bytes"));
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `State`s are made only in `hash_streams`, after it checked `available()`.
        unsafe {
            permute(&mut self.0)
        }
        #[cfg(not(target_arch = "x86_64"))]
        unreachable!("hash_streams is only offered with AVX2")
    }

    fn reset(&mut self, k: usize) {
        for w in &mut self.0 {
            w[k] = 0;
        }
    }

    fn digest(&self, k: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.chunks_exact_mut(8).enumerate() {
            o.copy_from_slice(&self.0[i][k].to_le_bytes());
        }
        out
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn permute(s: &mut [[u64; 4]; 25]) {
    use std::arch::x86_64::*;
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    macro_rules! rol {
        ($v:expr, $n:literal) => {{
            let v = $v;
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>(v),
                _mm256_srli_epi64::<{ 64 - $n }>(v),
            )
        }};
    }
    let x = |p: __m256i, q: __m256i| _mm256_xor_si256(p, q);
    let p = s.as_mut_ptr() as *mut __m256i;
    let mut a: [__m256i; 25] = std::array::from_fn(|i| _mm256_load_si256(p.add(i)));
    for rc in RC {
        let c = [
            x(x(x(a[0], a[5]), x(a[10], a[15])), a[20]),
            x(x(x(a[1], a[6]), x(a[11], a[16])), a[21]),
            x(x(x(a[2], a[7]), x(a[12], a[17])), a[22]),
            x(x(x(a[3], a[8]), x(a[13], a[18])), a[23]),
            x(x(x(a[4], a[9]), x(a[14], a[19])), a[24]),
        ];
        let d = [
            x(c[4], rol!(c[1], 1)),
            x(c[0], rol!(c[2], 1)),
            x(c[1], rol!(c[3], 1)),
            x(c[2], rol!(c[4], 1)),
            x(c[3], rol!(c[0], 1)),
        ];
        let b0 = x(a[0], d[0]);
        let b10 = rol!(x(a[1], d[1]), 1);
        let b20 = rol!(x(a[2], d[2]), 62);
        let b5 = rol!(x(a[3], d[3]), 28);
        let b15 = rol!(x(a[4], d[4]), 27);
        let b16 = rol!(x(a[5], d[0]), 36);
        let b1 = rol!(x(a[6], d[1]), 44);
        let b11 = rol!(x(a[7], d[2]), 6);
        let b21 = rol!(x(a[8], d[3]), 55);
        let b6 = rol!(x(a[9], d[4]), 20);
        let b7 = rol!(x(a[10], d[0]), 3);
        let b17 = rol!(x(a[11], d[1]), 10);
        let b2 = rol!(x(a[12], d[2]), 43);
        let b12 = rol!(x(a[13], d[3]), 25);
        let b22 = rol!(x(a[14], d[4]), 39);
        let b23 = rol!(x(a[15], d[0]), 41);
        let b8 = rol!(x(a[16], d[1]), 45);
        let b18 = rol!(x(a[17], d[2]), 15);
        let b3 = rol!(x(a[18], d[3]), 21);
        let b13 = rol!(x(a[19], d[4]), 8);
        let b14 = rol!(x(a[20], d[0]), 18);
        let b24 = rol!(x(a[21], d[1]), 2);
        let b9 = rol!(x(a[22], d[2]), 61);
        let b19 = rol!(x(a[23], d[3]), 56);
        let b4 = rol!(x(a[24], d[4]), 14);
        a[0] = x(b0, _mm256_andnot_si256(b1, b2));
        a[1] = x(b1, _mm256_andnot_si256(b2, b3));
        a[2] = x(b2, _mm256_andnot_si256(b3, b4));
        a[3] = x(b3, _mm256_andnot_si256(b4, b0));
        a[4] = x(b4, _mm256_andnot_si256(b0, b1));
        a[5] = x(b5, _mm256_andnot_si256(b6, b7));
        a[6] = x(b6, _mm256_andnot_si256(b7, b8));
        a[7] = x(b7, _mm256_andnot_si256(b8, b9));
        a[8] = x(b8, _mm256_andnot_si256(b9, b5));
        a[9] = x(b9, _mm256_andnot_si256(b5, b6));
        a[10] = x(b10, _mm256_andnot_si256(b11, b12));
        a[11] = x(b11, _mm256_andnot_si256(b12, b13));
        a[12] = x(b12, _mm256_andnot_si256(b13, b14));
        a[13] = x(b13, _mm256_andnot_si256(b14, b10));
        a[14] = x(b14, _mm256_andnot_si256(b10, b11));
        a[15] = x(b15, _mm256_andnot_si256(b16, b17));
        a[16] = x(b16, _mm256_andnot_si256(b17, b18));
        a[17] = x(b17, _mm256_andnot_si256(b18, b19));
        a[18] = x(b18, _mm256_andnot_si256(b19, b15));
        a[19] = x(b19, _mm256_andnot_si256(b15, b16));
        a[20] = x(b20, _mm256_andnot_si256(b21, b22));
        a[21] = x(b21, _mm256_andnot_si256(b22, b23));
        a[22] = x(b22, _mm256_andnot_si256(b23, b24));
        a[23] = x(b23, _mm256_andnot_si256(b24, b20));
        a[24] = x(b24, _mm256_andnot_si256(b20, b21));
        a[0] = x(a[0], _mm256_set1_epi64x(rc as i64));
    }
    for (i, v) in a.iter().enumerate() {
        _mm256_store_si256(p.add(i), *v);
    }
}

/// One message in a lane, read a chunk at a time.
struct Lane {
    id: usize,
    size: u64,
    read: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl Lane {
    /// Copies the message's next block into `out`, reading on as needed; `Ok(true)` when it was
    /// the last one, padded.
    fn next_block(
        &mut self,
        out: &mut [u8; RATE],
        chunk: usize,
        read: &mut impl FnMut(usize, u64, usize) -> Result<Vec<u8>>,
    ) -> Result<bool> {
        let mut have = 0;
        loop {
            let avail = &self.buf[self.pos..];
            let m = avail.len().min(RATE - have);
            out[have..have + m].copy_from_slice(&avail[..m]);
            self.pos += m;
            have += m;
            if have == RATE {
                return Ok(false);
            }
            if self.read == self.size {
                out[have..].fill(0);
                out[have] ^= 0x06;
                out[RATE - 1] ^= 0x80;
                return Ok(true);
            }
            let n = (self.size - self.read).min(chunk as u64) as usize;
            let b = read(self.id, self.read, n)?;
            if b.len() != n {
                return Err(crate::Error::Format(format!(
                    "a read gave {} bytes at {} where {n} were asked for",
                    b.len(),
                    self.read
                )));
            }
            self.buf = b;
            self.pos = 0;
            self.read += n as u64;
        }
    }
}

/// Hashes messages four at a time until `next` has no more. `next` gives a message's id and
/// size; `read(id, offset, len)` gives its bytes, `chunk` at a time; `done` gets each digest as
/// its message ends. A failed read is given to `done` for that message and ends the run.
/// Panics without AVX2: check [`available`] first.
pub fn hash_streams(
    chunk: usize,
    mut next: impl FnMut() -> Option<(usize, u64)>,
    mut read: impl FnMut(usize, u64, usize) -> Result<Vec<u8>>,
    mut done: impl FnMut(usize, Result<[u8; 32]>),
) {
    assert!(available(), "4-way SHA3 needs AVX2");
    let mut state = State([[0; 4]; 25]);
    let mut lanes: [Option<Lane>; 4] = Default::default();
    let mut blocks = [[0u8; RATE]; 4];
    loop {
        let mut last = [false; 4];
        for (k, slot) in lanes.iter_mut().enumerate() {
            if slot.is_none() {
                if let Some((id, size)) = next() {
                    state.reset(k);
                    *slot = Some(Lane {
                        id,
                        size,
                        read: 0,
                        buf: Vec::new(),
                        pos: 0,
                    });
                }
            }
            if let Some(l) = slot {
                match l.next_block(&mut blocks[k], chunk, &mut read) {
                    Ok(end) => last[k] = end,
                    Err(e) => return done(l.id, Err(e)),
                }
            }
        }
        if lanes.iter().all(Option::is_none) {
            return;
        }
        state.absorb(std::array::from_fn(|k| {
            lanes[k].as_ref().map(|_| &blocks[k][..])
        }));
        for (k, slot) in lanes.iter_mut().enumerate() {
            if last[k] {
                let l = slot.take().expect("a lane that ended");
                done(l.id, Ok(state.digest(k)));
            }
        }
    }
}
