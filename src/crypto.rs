//! Key derivation and ciphers used by PS5 debug (fake) packages.
//!
//! Ported from ProsperoPkgTool.Crypto (ProsperoKeys, AesXts, ProsperoEntryCipher).

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

pub const DEFAULT_PASSCODE: &str = "00000000000000000000000000000000";

type Block = GenericArray<u8, aes::cipher::consts::U16>;

fn hash(use_sha3: bool, data: &[u8]) -> [u8; 32] {
    if use_sha3 {
        Sha3_256::digest(data).into()
    } else {
        Sha256::digest(data).into()
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

/// ProsperoKeys.ComputeKeys
pub fn compute_keys(content_id: &str, passcode: &str, index: u32, use_sha3: bool) -> Result<[u8; 32]> {
    let pass = passcode.as_bytes();
    if pass.len() != 32 {
        bail!("Passcode must be exactly 32 ASCII characters.");
    }
    let mut cid = [0u8; 48];
    let c = content_id.as_bytes();
    let n = c.len().min(48);
    cid[..n].copy_from_slice(&c[..n]);
    let a = hash(use_sha3, &index.to_be_bytes());
    let b = hash(use_sha3, &cid);
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(&a);
    buf[32..64].copy_from_slice(&b);
    buf[64..].copy_from_slice(pass);
    Ok(hash(use_sha3, &buf))
}

pub fn compute_ekpfs(content_id: &str, passcode: &str) -> Result<[u8; 32]> {
    compute_keys(content_id, passcode, 1, true)
}

/// Returns (tweak_key, data_key).
pub fn derive_outer_pfs_xts_keys(ekpfs: &[u8; 32], seed: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(ekpfs).unwrap();
    m.update(seed);
    let key = m.finalize().into_bytes();
    let mut m2 = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    m2.update(&1u32.to_le_bytes());
    m2.update(seed);
    let out = m2.finalize().into_bytes();
    let mut tweak = [0u8; 16];
    let mut data = [0u8; 16];
    tweak.copy_from_slice(&out[..16]);
    data.copy_from_slice(&out[16..32]);
    (tweak, data)
}

/// AES-128-XTS where each call is one data unit (a 64 KiB PFS block in practice).
#[derive(Clone)]
pub struct AesXts {
    data: Aes128,
    tweak: Aes128,
}

#[inline]
fn as_blocks(buf: &mut [u8]) -> &mut [Block] {
    debug_assert!(buf.len() % 16 == 0);
    // SAFETY: GenericArray<u8, U16> is a transparent wrapper over [u8; 16] (align 1).
    unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut Block, buf.len() / 16) }
}

#[inline]
fn mul_x(t: &mut [u8; 16]) {
    let lo = u64::from_le_bytes(t[..8].try_into().unwrap());
    let hi = u64::from_le_bytes(t[8..].try_into().unwrap());
    let carry = hi >> 63;
    let nhi = (hi << 1) | (lo >> 63);
    let nlo = (lo << 1) ^ (carry * 0x87);
    t[..8].copy_from_slice(&nlo.to_le_bytes());
    t[8..].copy_from_slice(&nhi.to_le_bytes());
}

impl AesXts {
    pub fn new(data_key: &[u8; 16], tweak_key: &[u8; 16]) -> Self {
        Self {
            data: Aes128::new(GenericArray::from_slice(data_key)),
            tweak: Aes128::new(GenericArray::from_slice(tweak_key)),
        }
    }

    fn xor_tweaks(&self, buf: &mut [u8], sector: u64) {
        let mut t = Block::default();
        t[..8].copy_from_slice(&sector.to_le_bytes());
        self.tweak.encrypt_block(&mut t);
        let mut tw: [u8; 16] = t.into();
        for chunk in buf.chunks_exact_mut(16) {
            let a = u128::from_ne_bytes(chunk.try_into().unwrap()) ^ u128::from_ne_bytes(tw);
            chunk.copy_from_slice(&a.to_ne_bytes());
            mul_x(&mut tw);
        }
    }

    /// In-place XTS decryption of a whole data unit.
    pub fn decrypt_in_place(&self, buf: &mut [u8], sector: u64) {
        assert!(!buf.is_empty() && buf.len() % 16 == 0);
        self.xor_tweaks(buf, sector);
        self.data.decrypt_blocks(as_blocks(buf));
        self.xor_tweaks(buf, sector);
    }

    #[allow(dead_code)]
    pub fn encrypt_in_place(&self, buf: &mut [u8], sector: u64) {
        assert!(!buf.is_empty() && buf.len() % 16 == 0);
        self.xor_tweaks(buf, sector);
        self.data.encrypt_blocks(as_blocks(buf));
        self.xor_tweaks(buf, sector);
    }
}

/// ProsperoEntryCipher: AES-128-CBC over CNT entry payloads.
pub fn entry_decrypt(
    ciphertext: &[u8],
    meta_row: &[u8; 32],
    content_id: &str,
    passcode: &str,
    key_index: u32,
    publisher_profile: bool,
) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        bail!("Ciphertext length must be a non-zero multiple of 16.");
    }
    let keys = compute_keys(content_id, passcode, key_index, publisher_profile)?;
    let mut seed_in = [0u8; 64];
    seed_in[..32].copy_from_slice(meta_row);
    seed_in[32..].copy_from_slice(&keys);
    let seed = hash(publisher_profile, &seed_in);
    let iv: [u8; 16] = seed[..16].try_into().unwrap();
    let key: [u8; 16] = seed[16..32].try_into().unwrap();
    let aes = Aes128::new(GenericArray::from_slice(&key));
    let mut out = ciphertext.to_vec();
    aes.decrypt_blocks(as_blocks(&mut out));
    let mut prev = iv;
    for (i, chunk) in out.chunks_exact_mut(16).enumerate() {
        let c: [u8; 16] = ciphertext[i * 16..i * 16 + 16].try_into().unwrap();
        for j in 0..16 {
            chunk[j] ^= prev[j];
        }
        prev = c;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xts_roundtrip() {
        let x = AesXts::new(&[1u8; 16], &[2u8; 16]);
        let mut buf: Vec<u8> = (0..65536u32).map(|i| (i * 7) as u8).collect();
        let orig = buf.clone();
        x.encrypt_in_place(&mut buf, 0x8000_0000_0005);
        assert_ne!(buf, orig);
        x.decrypt_in_place(&mut buf, 0x8000_0000_0005);
        assert_eq!(buf, orig);
    }
}
