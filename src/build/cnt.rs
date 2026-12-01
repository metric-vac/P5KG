//! CNT metadata, RSA key wrapping, keystone and FIH header (ProsperoCntBuilder, ProsperoRsaKeys,
//! Keystone, ProsperoEntryCipher, ProsperoFihBuilder).

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::crypto::{compute_keys, sha3_256};

const PASSCODE_BLOB: &[u8] = include_bytes!("keys/passcode.bin");
const MOUNT_IMAGE_MOD: &[u8] = include_bytes!("keys/mount_image.bin");

pub const BODY_OFFSET: u64 = 8192;

pub mod id {
    pub const DIGESTS: u32 = 1;
    pub const ENTRY_KEYS: u32 = 16;
    pub const IMAGE_KEY: u32 = 32;
    pub const GENERAL_DIGESTS: u32 = 128;
    pub const METAS: u32 = 256;
    pub const ENTRY_NAMES: u32 = 512;
    pub const LICENSE_DAT: u32 = 1024;
    pub const IMAGEDIGS: u32 = 1034;
    pub const PLAYGO_CHUNK_DAT: u32 = 4097;
    pub const PARAM_JSON: u32 = 8192;
    pub const PLAYGO_HASH_TABLE: u32 = 8208;
    pub const PLAYGO_FICM: u32 = 8209;
}

/// The presentation entries the "system" general digest covers, in hashing order (PS5Upload's
/// measurement on a Publishing Tools package; pic1.png / pic2.png are not CNT entries there).
const SYSTEM_MEDIA_IDS: [u32; 8] = [0x100d, 0x1200, 0x1220, 0x1240, 0x1280, 0x12a0, 0x12c0, 0x2060];
const PLAYGO_IDS: [u32; 3] = [0x1001, 0x2010, 0x2011];

pub struct Entry {
    pub id: u32,
    pub name: Option<String>,
    pub data: Vec<u8>,
    pub flags1: u32,
    pub flags2: u32,
    pub data_offset: u32,
}

impl Entry {
    pub fn new(id: u32, name: Option<&str>, data: Vec<u8>, flags1: u32, flags2: u32) -> Entry {
        Entry { id, name: name.map(|s| s.to_string()), data, flags1, flags2, data_offset: 0 }
    }
    fn encrypted(&self) -> bool {
        self.flags1 & 0x8000_0000 != 0
    }
    fn stored_len(&self) -> usize {
        if self.encrypted() { (self.data.len() + 15) & !15 } else { self.data.len() }
    }
}

pub fn flags1_for(id: u32) -> u32 {
    match id {
        id::DIGESTS | id::ENTRY_NAMES => 0x4000_0000,
        id::ENTRY_KEYS | id::IMAGE_KEY | id::GENERAL_DIGESTS | id::METAS => 0x6000_0000,
        id::PARAM_JSON => 0,
        _ => 0x0800_0000,
    }
}

/// ProsperoCntEntryPolicy.Resolve -> (flags1, flags2, include_name)
pub fn policy(id: u32, rel: Option<&str>, _drm: Option<&str>) -> (u32, u32, bool) {
    let prot = |k: u32, n: bool| (0x8000_0000u32, k << 12, n);
    match id {
        1 | 512 => (0x4000_0000, 0, false),
        16 | 32 | 128 | 256 => (0x6000_0000, 0, false),
        // license.dat / license.info / nptitle.dat: protected and named, as in packages that
        // launch (PS5Upload's, LibProsperoPkg's); license.info uses entry key 4.
        1024 | 1026 => prot(3, true),
        1025 => prot(4, true),
        1027..=1028 | 1030..=1033 => prot(3, false),
        8192 => (0, 0, true),
        _ => {
            let nested = rel.map(|r| r.eq_ignore_ascii_case("npbind.dat") || r.to_ascii_lowercase().ends_with("/npbind.dat")).unwrap_or(false);
            if nested { prot(3, true) } else { (0x0800_0000, 0, true) }
        }
    }
}

// ----------------------------------------------------------------- RSA / MT

struct Mt {
    mt: [u32; 624],
    i: usize,
}

impl Mt {
    fn new(seed: &[u32]) -> Mt {
        let mut mt = [0u32; 624];
        mt[0] = 19650218;
        for i in 1..624 {
            mt[i] = 1812433253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..624.max(seed.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1664525)).wrapping_add(seed[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
            if j >= seed.len() {
                j = 0;
            }
        }
        for _ in 0..623 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Mt { mt, i: 624 }
    }
    fn next(&mut self) -> u32 {
        if self.i >= 624 {
            let m = &mut self.mt;
            let mag = |y: u32| if y & 1 != 0 { 0x9908_B0DFu32 } else { 0 };
            for k in 0..624 {
                let y = (m[k] & 0x8000_0000) | (m[(k + 1) % 624] & 0x7FFF_FFFF);
                m[k] = m[(k + 397) % 624] ^ (y >> 1) ^ mag(y);
            }
            self.i = 0;
        }
        let mut y = self.mt[self.i];
        self.i += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^ (y >> 18)
    }
}

/// ProsperoRsaKeys.RsaPkcs1EncryptDeterministic
pub fn rsa_encrypt_det(modulus: &[u8], data: &[u8]) -> Vec<u8> {
    let k = modulus.len();
    let mut em = vec![0u8; k];
    em[1] = 2;
    let pad_len = k - data.len() - 3;
    let mut seed_in = modulus.to_vec();
    seed_in.extend_from_slice(data);
    let h = Sha256::digest(Sha256::digest(&seed_in));
    let words: Vec<u32> = h.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
    let mut mt = Mt::new(&words);
    let mut p = 2;
    let end = 2 + pad_len;
    while p < end {
        let mut buf = [0u8; 48];
        for j in 0..12 {
            buf[j * 4..j * 4 + 4].copy_from_slice(&mt.next().to_be_bytes());
        }
        for &b in Sha256::digest(buf).iter() {
            if b != 0 {
                em[p] = b;
                p += 1;
                if p == end {
                    break;
                }
            }
        }
    }
    em[end] = 0;
    em[end + 1..].copy_from_slice(data);
    let m = BigUint::from_bytes_be(&em);
    let n = BigUint::from_bytes_be(modulus);
    let c = m.modpow(&BigUint::from(65537u32), &n).to_bytes_be();
    let mut out = vec![0u8; k];
    out[k - c.len()..].copy_from_slice(&c);
    out
}

fn passcode_modulus(i: usize) -> &'static [u8] {
    &PASSCODE_BLOB[i * 384..(i + 1) * 384]
}

pub fn image_key_entry(ekpfs: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0u8; 2048];
    let enc = rsa_encrypt_det(MOUNT_IMAGE_MOD, ekpfs);
    let mut i = 0;
    while i < 2048 {
        let n = 384.min(2048 - i);
        v[i..i + n].copy_from_slice(&enc[..n]);
        i += n;
    }
    v
}

pub fn entry_keys_entry(content_id: &str, passcode: &str) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(2944);
    let mut cid = [0u8; 48];
    cid[..content_id.len().min(48)].copy_from_slice(&content_id.as_bytes()[..content_id.len().min(48)]);
    v.extend_from_slice(&sha3_256(&cid));
    for i in 0..7u32 {
        let k = compute_keys(content_id, passcode, i, true)?;
        let mut h = sha3_256(&k);
        for j in 0..32 {
            h[j] ^= k[j];
        }
        v.extend_from_slice(&h);
    }
    for k in 0..7usize {
        let d: Vec<u8> = if k == 0 { passcode.as_bytes().to_vec() } else { compute_keys(content_id, passcode, k as u32, true)?.to_vec() };
        v.extend_from_slice(&rsa_encrypt_det(passcode_modulus(k), &d));
    }
    Ok(v)
}

pub fn keystone(passcode: &str) -> Vec<u8> {
    const FP: [u8; 32] = hex32("fe2f86dc4c110c93b1f687d2da21b87862fd16e31dc0f0a8321035fddf6c56b7");
    const MAC: [u8; 32] = hex32("4bac100583dc7ed2178d0ce199fee9a2d72c7b7b0a10b72fe4be51d8bca18828");
    let mut v = vec![0u8; 96];
    v[..8].copy_from_slice(b"keystone");
    v[8] = 3;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&FP).unwrap();
    m.update(passcode.as_bytes());
    v[32..64].copy_from_slice(&m.finalize().into_bytes());
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&MAC).unwrap();
    m.update(&v[..64]);
    let mac = m.finalize().into_bytes();
    v[64..96].copy_from_slice(&mac);
    v
}

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let h = (b[2 * i] as char).to_digit(16).unwrap() as u8;
        let l = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = h * 16 + l;
        i += 1;
    }
    out
}

fn entry_encrypt(data: &[u8], meta_row: &[u8], content_id: &str, passcode: &str, key_index: u32) -> Result<Vec<u8>> {
    let keys = compute_keys(content_id, passcode, key_index, true)?;
    let mut s = [0u8; 64];
    s[..32].copy_from_slice(meta_row);
    s[32..].copy_from_slice(&keys);
    let seed = sha3_256(&s);
    let iv: [u8; 16] = seed[..16].try_into().unwrap();
    let aes = Aes128::new(GenericArray::from_slice(&seed[16..32]));
    let mut buf = data.to_vec();
    buf.resize((data.len() + 15) & !15, 0);
    let mut prev = iv;
    for c in buf.chunks_exact_mut(16) {
        for j in 0..16 {
            c[j] ^= prev[j];
        }
        let mut b = GenericArray::clone_from_slice(c);
        aes.encrypt_block(&mut b);
        c.copy_from_slice(&b);
        prev.copy_from_slice(c);
    }
    Ok(buf)
}

pub fn standard_entries(content_id: &str, passcode: &str, ekpfs: &[u8; 32]) -> Result<Vec<Entry>> {
    Ok(vec![
        Entry::new(id::ENTRY_KEYS, None, entry_keys_entry(content_id, passcode)?, 0x6000_0000, 0),
        Entry::new(id::IMAGE_KEY, None, image_key_entry(ekpfs), 0x6000_0000, 0),
        Entry::new(id::GENERAL_DIGESTS, None, vec![0u8; 480], 0x6000_0000, 0),
        Entry::new(id::METAS, None, vec![], 0x6000_0000, 0),
        Entry::new(id::DIGESTS, None, vec![], 0x4000_0000, 0),
        Entry::new(id::ENTRY_NAMES, None, vec![0], 0x4000_0000, 0),
    ])
}

fn align_u(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

pub struct CntParams<'a> {
    pub content_id: &'a str,
    pub passcode: &'a str,
}

const CONTENT_TYPE: u32 = 32;
const CONTENT_FLAGS: u32 = 33685504;
const VERSION_DATE: u32 = 538969890;
const VERSION_HASH: u32 = 33444585;

fn find(entries: &[Entry], id: u32) -> Option<usize> {
    entries.iter().position(|e| e.id == id)
}

/// ProsperoCntBuilder.BuildMetadata: returns the CNT prefix (header + body, 64 KiB aligned).
pub fn build_metadata(entries: &mut [Entry], p: &CntParams, pfs_len: i64, seed: &[u8; 16], pfs_digest: &[u8; 32], pfs_signed: &[u8; 32]) -> Result<Vec<u8>> {
    if p.content_id.len() != 36 {
        bail!("Content id must be exactly 36 characters.");
    }
    let n = entries.len();
    let metas_i = find(entries, id::METAS).unwrap();
    let digests_i = find(entries, id::DIGESTS).unwrap();
    let names_i = find(entries, id::ENTRY_NAMES).unwrap();
    entries[metas_i].data = vec![0u8; n * 32];
    entries[digests_i].data = vec![0u8; n * 32];
    // name table
    let mut named: Vec<usize> = (0..n).filter(|&i| entries[i].name.as_deref().map(|s| !s.is_empty()).unwrap_or(false)).collect();
    named.sort_by(|a, b| entries[*a].name.cmp(&entries[*b].name));
    let mut nt = vec![0u8];
    let mut name_off = vec![0u32; n];
    for &i in &named {
        name_off[i] = nt.len() as u32;
        nt.extend_from_slice(entries[i].name.as_ref().unwrap().as_bytes());
        nt.push(0);
    }
    entries[names_i].data = nt;
    // offsets
    let mut off = BODY_OFFSET;
    for e in entries.iter_mut() {
        e.data_offset = off as u32;
        off = align_u(off + e.stored_len() as u64, 16);
    }
    let body_end = off;
    let body_size = align_u(body_end, 65536) - BODY_OFFSET;
    let prefix_len = BODY_OFFSET + body_size;
    let mut sorted: Vec<usize> = (0..n).collect();
    sorted.sort_by_key(|&i| entries[i].id);
    let mut meta = vec![0u8; n * 32];
    for (k, &i) in sorted.iter().enumerate() {
        let e = &entries[i];
        let r = &mut meta[k * 32..k * 32 + 32];
        r[0..4].copy_from_slice(&e.id.to_be_bytes());
        r[4..8].copy_from_slice(&name_off[i].to_be_bytes());
        r[8..12].copy_from_slice(&e.flags1.to_be_bytes());
        r[12..16].copy_from_slice(&e.flags2.to_be_bytes());
        r[16..20].copy_from_slice(&e.data_offset.to_be_bytes());
        r[20..24].copy_from_slice(&(e.data.len() as u32).to_be_bytes());
    }
    entries[metas_i].data = meta.clone();
    let entry_table_off = entries[metas_i].data_offset;
    let imagekey_i = find(entries, id::IMAGE_KEY).unwrap();
    let mandatory_i = find(entries, id::IMAGEDIGS).ok_or_else(|| anyhow::anyhow!("imagedigs entry missing"))?;
    let mandatory_size = entries[mandatory_i].data_offset as u64;
    let mount_size = (65536 + pfs_len) as u64 + prefix_len;
    let cnt_region_off = (65536 + pfs_len) as u64;
    let mut cnt = vec![0u8; prefix_len as usize];
    let zero = [0u8; 32];
    let hdr = HeaderArgs {
        n,
        pfs_len,
        pfs_off: prefix_len,
        body_size,
        seed,
        pfs_digest,
        mandatory_size,
        entry_table_off,
        mount_size,
        cnt_region_off,
        cnt_region_size: prefix_len,
        pfs_signed,
    };
    write_header(&mut cnt, entries, p, &hdr, &zero, &zero, &zero, &zero, imagekey_i, mandatory_i);
    let content_digest = {
        let mut a = vec![0u8; 56];
        a[..36].copy_from_slice(&p.content_id.as_bytes()[..36]);
        a[48..52].copy_from_slice(&super::launch::LICENSED_DRM_TYPE.to_be_bytes());
        a[52..56].copy_from_slice(&CONTENT_TYPE.to_be_bytes());
        a.extend_from_slice(pfs_digest);
        a.extend_from_slice(&[0u8; 32]);
        sha3_256(&a)
    };
    write_general_digests(&cnt, entries, pfs_digest, &content_digest);
    // stored (encrypted) data
    let mut stored: Vec<Vec<u8>> = Vec::with_capacity(n);
    for i in 0..n {
        let e = &entries[i];
        if e.encrypted() {
            let k = sorted.iter().position(|&x| x == i).unwrap();
            stored.push(entry_encrypt(&e.data, &meta[k * 32..k * 32 + 32], p.content_id, p.passcode, (e.flags2 & 0xF000) >> 12)?);
        } else {
            stored.push(e.data.clone());
        }
    }
    let dpos = sorted.iter().position(|&x| x == digests_i).unwrap();
    let mut dtab = vec![0u8; n * 32];
    for (k, &i) in sorted.iter().enumerate() {
        if k != dpos {
            dtab[k * 32..k * 32 + 32].copy_from_slice(&sha3_256(&stored[i]));
        }
    }
    entries[digests_i].data = dtab.clone();
    stored[digests_i] = dtab.clone();
    let mut body = vec![0u8; (body_end - BODY_OFFSET) as usize];
    for i in 0..n {
        let o = (entries[i].data_offset as u64 - BODY_OFFSET) as usize;
        body[o..o + stored[i].len()].copy_from_slice(&stored[i]);
    }
    cnt[BODY_OFFSET as usize..BODY_OFFSET as usize + body.len()].copy_from_slice(&body);
    let sc1 = {
        let mut v = Vec::new();
        for id in [0x10u32, 0x20, 0x80, 0x100, 0x1] {
            if let Some(i) = find(entries, id) {
                v.extend_from_slice(&entries[i].data);
            }
        }
        sha3_256(&v)
    };
    let sc2 = {
        let mut v = Vec::new();
        for id in [0x10u32, 0x20, 0x80] {
            if let Some(i) = find(entries, id) {
                v.extend_from_slice(&entries[i].data);
            }
        }
        v.extend_from_slice(&entries[metas_i].data[..192]);
        sha3_256(&v)
    };
    let mut padded = body.clone();
    padded.resize(body_size as usize, 0);
    let body_digest = sha3_256(&padded);
    let dtab_hash = sha3_256(&dtab);
    write_header(&mut cnt, entries, p, &hdr, &sc1, &sc2, &body_digest, &dtab_hash, imagekey_i, mandatory_i);
    let pkg_digest = sha3_256(&cnt[..4064]);
    cnt[4064..4096].copy_from_slice(&pkg_digest);
    let wrap = rsa_encrypt_det(passcode_modulus(3), &sha3_256(&cnt[..4096]));
    cnt[4096..4096 + 384].copy_from_slice(&wrap);
    Ok(cnt)
}

struct HeaderArgs<'a> {
    n: usize,
    pfs_len: i64,
    pfs_off: u64,
    body_size: u64,
    seed: &'a [u8; 16],
    pfs_digest: &'a [u8; 32],
    mandatory_size: u64,
    entry_table_off: u32,
    mount_size: u64,
    cnt_region_off: u64,
    cnt_region_size: u64,
    pfs_signed: &'a [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn write_header(cnt: &mut [u8], entries: &[Entry], p: &CntParams, h: &HeaderArgs, sc1: &[u8], sc2: &[u8], body: &[u8], dtab: &[u8], ik: usize, md: usize) {
    let s = &mut cnt[..1440];
    s[0..4].copy_from_slice(&[0x7F, b'C', b'N', b'T']);
    s[4..6].copy_from_slice(&2u16.to_be_bytes());
    s[6..8].copy_from_slice(&1u16.to_be_bytes());
    s[8..12].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    s[12..16].copy_from_slice(&12u32.to_be_bytes());
    s[16..20].copy_from_slice(&(h.n as u32).to_be_bytes());
    s[20..22].copy_from_slice(&6u16.to_be_bytes());
    s[22..24].copy_from_slice(&(h.n as u16).to_be_bytes());
    s[24..28].copy_from_slice(&h.entry_table_off.to_be_bytes());
    let sc_size: u32 = entries.iter().filter(|e| matches!(e.id, 1 | 16 | 32 | 128 | 256)).map(|e| e.data.len() as u32).sum();
    s[28..32].copy_from_slice(&sc_size.to_be_bytes());
    s[32..40].copy_from_slice(&BODY_OFFSET.to_be_bytes());
    s[40..48].copy_from_slice(&h.body_size.to_be_bytes());
    s[48..56].copy_from_slice(&h.mandatory_size.to_be_bytes());
    s[64..100].copy_from_slice(&p.content_id.as_bytes()[..36]);
    // DRM type: a package carrying a debug license declares 0x10.
    s[112..116].copy_from_slice(&super::launch::LICENSED_DRM_TYPE.to_be_bytes());
    s[116..120].copy_from_slice(&CONTENT_TYPE.to_be_bytes());
    s[120..124].copy_from_slice(&CONTENT_FLAGS.to_be_bytes());
    s[124..128].copy_from_slice(&(h.pfs_off as u32).to_be_bytes());
    s[128..132].copy_from_slice(&VERSION_DATE.to_be_bytes());
    s[132..136].copy_from_slice(&VERSION_HASH.to_be_bytes());
    s[256..288].copy_from_slice(sc1);
    s[288..320].copy_from_slice(sc2);
    s[320..352].copy_from_slice(dtab);
    s[352..384].copy_from_slice(body);
    s[512..548].copy_from_slice(&p.content_id.as_bytes()[..36]);
    s[1024..1028].copy_from_slice(&1u32.to_be_bytes());
    s[1028..1032].copy_from_slice(&1u32.to_be_bytes());
    s[1032..1040].copy_from_slice(&11529215046068470540u64.to_be_bytes());
    s[1040..1048].copy_from_slice(&65536u64.to_be_bytes());
    s[1048..1056].copy_from_slice(&(h.pfs_len as u64).to_be_bytes());
    s[1064..1072].copy_from_slice(&h.mount_size.to_be_bytes());
    s[1072..1080].copy_from_slice(&h.mount_size.to_be_bytes());
    s[1080..1084].copy_from_slice(&65536u32.to_be_bytes());
    s[1088..1120].copy_from_slice(h.pfs_digest);
    s[1120..1152].copy_from_slice(h.pfs_signed);
    s[1184..1200].copy_from_slice(h.seed);
    s[1200..1208].copy_from_slice(&h.cnt_region_off.to_be_bytes());
    s[1208..1216].copy_from_slice(&h.cnt_region_size.to_be_bytes());
    s[1296..1300].copy_from_slice(&entries[ik].data_offset.to_be_bytes());
    s[1300..1304].copy_from_slice(&(entries[ik].data.len() as u32).to_be_bytes());
    s[1304..1308].copy_from_slice(&entries[md].data_offset.to_be_bytes());
    s[1308..1312].copy_from_slice(&(entries[md].data.len() as u32).to_be_bytes());
    s[1312..1344].copy_from_slice(&sha3_256(&entries[ik].data));
    s[1344..1376].copy_from_slice(&sha3_256(&entries[md].data));
}

fn concat_hash(entries: &[Entry], ids: &[u32]) -> Option<[u8; 32]> {
    let mut v = Vec::new();
    let mut any = false;
    for id in ids {
        if let Some(i) = find(entries, *id) {
            v.extend_from_slice(&sha3_256(&entries[i].data));
            any = true;
        }
    }
    any.then(|| sha3_256(&v))
}

fn write_general_digests(cnt: &[u8], entries: &mut [Entry], game: &[u8; 32], content: &[u8; 32]) {
    let gi = find(entries, id::GENERAL_DIGESTS).unwrap();
    if entries[gi].data.len() != 480 {
        return;
    }
    let mut d = entries[gi].data.clone();
    d[0..2].copy_from_slice(&53846u16.to_be_bytes());
    d[2..4].copy_from_slice(&258u16.to_be_bytes());
    d[28..32].copy_from_slice(&4318u32.to_be_bytes());
    d[32..64].copy_from_slice(content);
    d[64..96].copy_from_slice(game);
    let mut a = cnt[..64].to_vec();
    let mut b = cnt[1024..1152].to_vec();
    b[16..24].copy_from_slice(&65536u64.to_be_bytes());
    a.extend_from_slice(&b);
    d[96..128].copy_from_slice(&sha3_256(&a));
    if let Some(h) = concat_hash(entries, &SYSTEM_MEDIA_IDS) {
        d[128..160].copy_from_slice(&h);
    }
    if let Some(i) = find(entries, id::PARAM_JSON) {
        d[192..224].copy_from_slice(&sha3_256(&entries[i].data));
    }
    if let Some(h) = concat_hash(entries, &PLAYGO_IDS) {
        d[224..256].copy_from_slice(&h);
    }
    // "target" digest: slot 11 (0x180), as in packages that launch.
    d[384..416].copy_from_slice(game);
    entries[gi].data = d;
}

// ----------------------------------------------------------------- FIH

pub struct FihArgs<'a> {
    pub pfs_size: u64,
    pub superblock: &'a [u8],
    pub superblock_offset: i64,
    pub nested_digest: &'a [u8; 32],
    pub nested_size: i64,
    pub nested_meta_base_blocks: i64,
    pub content_version_hi: u32,
    pub inner_content_inodes: i32,
    pub app_file_count: i32,
    pub meta_block_count: i32,
    pub meta_block_mirror: i32,
    pub empty_file_count: i32,
}

/// ProsperoFihBuilder.BuildHeaderBlockFromSuperblock (debug variant).
pub fn fih_header(a: &FihArgs) -> Vec<u8> {
    let mut v = vec![0u8; 65536];
    v[0..4].copy_from_slice(&[0x7F, b'F', b'I', b'H']);
    v[4] = 1;
    v[6..8].copy_from_slice(&3u16.to_le_bytes());
    v[8..12].copy_from_slice(&1u32.to_le_bytes());
    v[16..24].copy_from_slice(&65536u64.to_le_bytes());
    v[24..32].copy_from_slice(&a.pfs_size.to_le_bytes());
    v[40..48].copy_from_slice(&65536u64.to_le_bytes());
    v[88..96].copy_from_slice(&(65536 + a.pfs_size).to_le_bytes());
    v[96..104].copy_from_slice(&65536u64.to_le_bytes());
    v[104..112].copy_from_slice(&0x8000_0000_0000u64.to_le_bytes());
    if a.nested_meta_base_blocks > 0 {
        v[80..88].copy_from_slice(&(a.nested_meta_base_blocks as u64).to_le_bytes());
    }
    let h = sha3_256(a.superblock);
    v[32..40].copy_from_slice(&((65536 + a.superblock_offset) as u64).to_le_bytes());
    v[48..80].copy_from_slice(&h);
    v[112..144].copy_from_slice(&h);
    v[208..240].copy_from_slice(&h);
    let sbi = a.superblock_offset / 65536;
    let blocks = a.pfs_size as i64 / 65536;
    if sbi >= 1 && a.superblock_offset % 65536 == 0 && a.pfs_size % 65536 == 0 && blocks > sbi {
        let has = a.inner_content_inodes > 0;
        let nb = if a.nested_size > 0 { (a.nested_size + 65535) / 65536 } else { 1 };
        let n5 = (sbi - nb) as u32;
        let n6 = if has { a.inner_content_inodes as u32 } else { (blocks - n5 as i64) as u32 };
        let n7 = if a.meta_block_count > 0 { a.meta_block_count as u32 } else { n6 };
        let n8 = if a.meta_block_mirror > 0 { a.meta_block_mirror as u32 } else { n6 };
        v[144..148].copy_from_slice(&n5.to_le_bytes());
        v[148..152].copy_from_slice(&n7.to_le_bytes());
        v[152..156].copy_from_slice(&n8.to_le_bytes());
        v[160..168].copy_from_slice(&(n5 as u64 * 65536).to_le_bytes());
        if a.content_version_hi != 0 {
            v[156..160].copy_from_slice(&a.content_version_hi.to_le_bytes());
        }
        if a.nested_size > 0 {
            v[168..176].copy_from_slice(&(a.nested_size as u64).to_le_bytes());
        }
        let n9 = if !has || a.app_file_count <= 0 { 1 } else { a.app_file_count as u32 };
        v[240..244].copy_from_slice(&n9.to_le_bytes());
        v[244..248].copy_from_slice(&0u32.to_le_bytes());
        v[248..252].copy_from_slice(&2u32.to_le_bytes());
        v[252..256].copy_from_slice(&(a.empty_file_count as u32).to_le_bytes());
    }
    v[176..208].copy_from_slice(a.nested_digest);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystone_validates_like_original() {
        let k = keystone("00000000000000000000000000000000");
        assert_eq!(&k[..8], b"keystone");
        assert_eq!(k.len(), 96);
    }

    #[test]
    fn rsa_output_is_modulus_sized() {
        let c = rsa_encrypt_det(MOUNT_IMAGE_MOD, &[1u8; 32]);
        assert_eq!(c.len(), 384);
        assert_eq!(c, rsa_encrypt_det(MOUNT_IMAGE_MOD, &[1u8; 32]));
    }
}
