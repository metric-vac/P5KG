//! SI segment (ProsperoSiArchive debug path, ProsperoNapsMeta) and PlayGo files
//! (ProsperoPlayGoChunkBuilder single-chunk profile, hash table, ficm).

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use anyhow::Result;
use std::fs::File;
use crate::util::FileExt;

use super::inner::{InnerResult, flt_hash};
use crate::crypto::sha3_256;

const META18_DATA_KEY: [u8; 16] = [0x02, 0x2d, 0xca, 0xf6, 0xd1, 0x11, 0xe5, 0x8f, 0x25, 0x93, 0x6e, 0xf5, 0x46, 0x93, 0x45, 0xab];
const META18_TWEAK_KEY: [u8; 16] = [0xad, 0xac, 0x16, 0x37, 0x60, 0xda, 0x51, 0x46, 0x98, 0xc2, 0x45, 0xab, 0x4c, 0x9c, 0x42, 0x6c];
const META18_TWEAK: [u8; 16] = [0x3c, 0xba, 0x10, 0x7d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const META300_IDS: [u32; 4] = [300, 301, 302, 308];

pub fn meta300(inner_image_size: u64) -> Vec<u8> {
    let s = inner_image_size - 65536;
    let mut v = vec![0u8; 48];
    v[16..24].copy_from_slice(&s.to_le_bytes());
    v[24..32].copy_from_slice(&1001u64.to_le_bytes());
    v[32..40].copy_from_slice(&s.to_le_bytes());
    v[40..48].copy_from_slice(&65536u64.to_le_bytes());
    v
}

fn record(dst: &mut Vec<u8>, tag: &str, payload: &[u8]) {
    let t = tag.as_bytes();
    dst.extend_from_slice(&[t[3], t[2], t[1], t[0], 1, 0, 0, 0]);
    dst.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    dst.extend_from_slice(payload);
}

struct M18 {
    co: u64,
    cs: u32,
    ps: u32,
    c0: u32,
    c1: u32,
    flag: u32,
    hole: bool,
    owner: u32,
    tail: u64,
}

fn inner_blocks(inner: &InnerResult) -> Vec<M18> {
    let mut v = Vec::new();
    for (i, p) in inner.placements.iter().enumerate() {
        let cs = p.on_disk_size as u32;
        v.push(M18 { co: p.on_disk as u64, cs, ps: p.size as u32, c0: cs, c1: 0, flag: 1074331648, hole: false, owner: (i != 0) as u32, tail: 0 });
    }
    let gap = inner.meta_base_logical - inner.data_end_logical;
    if gap > 0 {
        let n = (gap + 262143) / 262144;
        let mut seen: Vec<(u32, u64)> = Vec::new();
        let mut next = inner.block_info_on_disk as u64;
        for j in 0..n {
            let sz = 262144i64.min(gap - j * 262144) as u32;
            let co = match seen.iter().find(|s| s.0 == sz) {
                Some(s) => s.1,
                None => {
                    seen.push((sz, next));
                    next += 16;
                    next - 16
                }
            };
            v.push(M18 { co, cs: 16, ps: sz, c0: 8, c1: 8, flag: 1074855936, hole: true, owner: 0, tail: 0 });
        }
    }
    let mut od = (inner.metadata_on_disk + inner.meta_data_offset) as u64;
    for b in &inner.meta_blocks {
        let comp = b.flags != 0 && b.compressed < b.uncompressed;
        let (c0, c1, flag) = if comp && b.multi_chunk {
            (b.first_chunk as u32, (b.compressed - b.first_chunk) as u32, 1078263808)
        } else if comp {
            (b.compressed as u32, 0, 1074069504)
        } else {
            (b.compressed as u32, 0, 1074069504)
        };
        v.push(M18 { co: od, cs: b.compressed as u32, ps: b.uncompressed as u32, c0, c1, flag, hole: false, owner: 0, tail: 1001 });
        od += b.compressed as u64;
    }
    v
}

/// ProsperoNapsMeta.BuildMeta18WithMetadataEntry (stream variant used by the file-backed build).
/// SHA3-256 of every NAPS block of the inner image (the "ihsh" record of meta18). Independent of
/// the package digest, so it runs in parallel with `hash_and_chunk_crc`.
pub fn meta18_block_hashes(inner: &InnerResult, inner_image: &File) -> Result<Vec<[u8; 32]>> {
    use rayon::prelude::*;
    let blocks = inner_blocks(inner);
    let img_len = inner_image.metadata()?.len();
    let zero_hash = |n: u32| sha3_256(&vec![0u8; n as usize]);
    blocks
        .par_iter()
        .map(|b| -> Result<[u8; 32]> {
            if b.hole {
                return Ok(zero_hash(b.ps));
            }
            let len = b.cs as i32;
            if len <= 0 || b.co >= img_len {
                return Ok(sha3_256(&[]));
            }
            let n = (len as u64).min(img_len - b.co);
            sha3_file(inner_image, b.co, n)
        })
        .collect()
}

/// ProsperoNapsMeta.BuildMeta18WithMetadataEntry (stream variant used by the file-backed build).
/// `block_hashes` comes from `meta18_block_hashes`.
#[allow(clippy::too_many_arguments)]
pub fn meta18(inner: &InnerResult, inner_image: &File, block_hashes: &[[u8; 32]], inner_image_size: u64, content_files: &[(String, i64)], pfs_image_size: i64, package_digest: &[u8; 32], superblock: &[u8]) -> Result<Vec<u8>> {
    let _ = inner_image;
    let mut files: Vec<(String, i64)> = content_files.to_vec();
    files.push(("*PFSmetadata".into(), pfs_image_size));
    let blocks = inner_blocks(inner);
    let meta_idx = blocks.iter().position(|b| b.tail == 1001).map(|x| x as i64).unwrap_or(-1);
    let mut out = Vec::with_capacity(4096);
    let mut ph = [0u8; 24];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    ph[4..8].copy_from_slice(&48u32.to_le_bytes());
    ph[8..12].copy_from_slice(&((inner_image_size / 65536) as u32).to_le_bytes());
    ph[12..16].copy_from_slice(&(inner_image_size as u32).to_le_bytes());
    ph[16..20].copy_from_slice(&1u32.to_le_bytes());
    ph[20..24].copy_from_slice(&65536u32.to_le_bytes());
    record(&mut out, "phdr", &ph);
    let mut f = vec![0u8; files.len().max(1) * 24];
    for (i, (name, size)) in files.iter().enumerate() {
        let is_meta = name == "*PFSmetadata";
        let idx = if is_meta && meta_idx >= 0 { meta_idx as u32 } else { i as u32 };
        let d = &mut f[i * 24..i * 24 + 24];
        d[0..8].copy_from_slice(&((*size).max(0) as u64).to_le_bytes());
        d[8..12].copy_from_slice(&idx.to_le_bytes());
        d[12..16].copy_from_slice(&(if is_meta { 3u32 } else { 1 }).to_le_bytes());
        d[16..20].copy_from_slice(&(if is_meta { 1001u32 } else { 0 }).to_le_bytes());
        d[20..24].copy_from_slice(&((!is_meta && i != 0) as u32).to_le_bytes());
    }
    record(&mut out, "file", &f);
    let ibcl: Vec<u8> = blocks.iter().map(|b| if b.owner == 1 { 1 } else { 15 }).collect();
    record(&mut out, "ibcl", &ibcl);
    let mut i2ob = vec![0u8; blocks.len() * 40];
    let mut i2op = vec![0u8; blocks.len() * 16];
    for (i, b) in blocks.iter().enumerate() {
        let d = &mut i2ob[i * 40..i * 40 + 40];
        d[0..8].copy_from_slice(&b.co.to_le_bytes());
        d[8..12].copy_from_slice(&b.cs.to_le_bytes());
        d[12..16].copy_from_slice(&b.ps.to_le_bytes());
        d[16..20].copy_from_slice(&b.c0.to_le_bytes());
        d[20..24].copy_from_slice(&b.c1.to_le_bytes());
        d[24..28].copy_from_slice(&((b.co >> 16) as u32).to_le_bytes());
        d[32..36].copy_from_slice(&1u32.to_le_bytes());
        d[36..40].copy_from_slice(&b.flag.to_le_bytes());
        let p = &mut i2op[i * 16..i * 16 + 16];
        p[0..8].copy_from_slice(&b.co.to_le_bytes());
        p[8..16].copy_from_slice(&(b.co >> 16).to_le_bytes());
    }
    record(&mut out, "i2ob", &i2ob);
    record(&mut out, "i2op", &i2op);
    if block_hashes.len() != blocks.len() {
        anyhow::bail!("internal error: meta18 block hash count mismatch");
    }
    let mut ihsh = vec![0u8; blocks.len() * 48];
    for (i, b) in blocks.iter().enumerate() {
        let d = &mut ihsh[i * 48..i * 48 + 48];
        if b.hole {
            d[4..8].copy_from_slice(&b.ps.to_le_bytes());
            d[8..40].copy_from_slice(&block_hashes[i]);
        } else {
            d[8..40].copy_from_slice(&block_hashes[i]);
            d[40..48].copy_from_slice(&b.tail.to_le_bytes());
        }
    }
    record(&mut out, "ihsh", &ihsh);
    let mut rhsh = vec![0u8; 176];
    rhsh[..32].copy_from_slice(&sha3_256(superblock));
    record(&mut out, "rhsh", &rhsh);
    let mut fstr = Vec::new();
    for (n, _) in &files {
        fstr.extend_from_slice(n.replace('\\', "/").as_bytes());
        fstr.push(0);
    }
    record(&mut out, "fstr", &fstr);
    let mut twek = [0u8; 20];
    twek[4..8].copy_from_slice(&4u32.to_le_bytes());
    record(&mut out, "twek", &twek);
    let mut obdg = vec![0u8; 128];
    obdg[..32].copy_from_slice(package_digest);
    record(&mut out, "obdg", &obdg);
    let m3 = meta300(inner_image_size);
    for t in ["pgpl", "pgil", "pgpi", "pgpu"] {
        record(&mut out, t, &m3);
    }
    let pad = (16 - out.len() % 16) % 16;
    record(&mut out, "zero", &vec![0u8; pad]);
    Ok(meta18_xts(&out))
}

fn meta18_xts(input: &[u8]) -> Vec<u8> {
    let data = Aes128::new(GenericArray::from_slice(&META18_DATA_KEY));
    let tw = Aes128::new(GenericArray::from_slice(&META18_TWEAK_KEY));
    let mut t = GenericArray::clone_from_slice(&META18_TWEAK);
    tw.encrypt_block(&mut t);
    let mut tweak: [u8; 16] = t.into();
    let mut out = vec![0u8; input.len()];
    for (i, c) in input.chunks(16).enumerate() {
        let mut b = [0u8; 16];
        for j in 0..16 {
            b[j] = c[j] ^ tweak[j];
        }
        let mut g = GenericArray::from(b);
        data.encrypt_block(&mut g);
        for j in 0..16 {
            out[i * 16 + j] = g[j] ^ tweak[j];
        }
        let mut carry = 0u8;
        for x in tweak.iter_mut() {
            let v = *x;
            *x = (v << 1) | carry;
            carry = v >> 7;
        }
        if carry != 0 {
            tweak[0] ^= 0x87;
        }
    }
    out
}

fn sha3_file(f: &File, off: u64, len: u64) -> Result<[u8; 32]> {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    let mut buf = vec![0u8; (len as usize).min(4 << 20)];
    let mut done = 0u64;
    while done < len {
        let n = ((len - done) as usize).min(buf.len());
        f.read_exact_at(&mut buf[..n], off + done)?;
        h.update(&buf[..n]);
        done += n as u64;
    }
    Ok(h.finalize().into())
}

fn zip_crc(d: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        table[i as usize] = c;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

pub fn write_zip(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut info = Vec::new();
    for (path, data) in members {
        let crc = zip_crc(data);
        info.push((crc, data.len() as u32, v.len() as u32));
        v.extend_from_slice(&0x04034b50u32.to_le_bytes());
        for x in [20u16, 0, 0, 0, 33] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(path.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(path.as_bytes());
        v.extend_from_slice(data);
    }
    let cd = v.len();
    for ((path, _), (crc, len, off)) in members.iter().zip(info) {
        v.extend_from_slice(&0x02014b50u32.to_le_bytes());
        for x in [0u16, 20, 0, 0, 0, 33] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&(path.len() as u16).to_le_bytes());
        for _ in 0..4 {
            v.extend_from_slice(&0u16.to_le_bytes());
        }
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&off.to_le_bytes());
        v.extend_from_slice(path.as_bytes());
    }
    let cd_len = v.len() - cd;
    v.extend_from_slice(&0x06054b50u32.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&(members.len() as u16).to_le_bytes());
    v.extend_from_slice(&(members.len() as u16).to_le_bytes());
    v.extend_from_slice(&(cd_len as u32).to_le_bytes());
    v.extend_from_slice(&(cd as u32).to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v
}

/// SHA3-256 of the first `len` bytes of the package plus CRC32C of every 64 KiB chunk.
pub fn hash_and_chunk_crc(f: &File, len: u64, ctl: &super::BuildCtl) -> Result<([u8; 32], Vec<u8>)> {
    use sha3::Digest;
    use std::sync::mpsc::sync_channel;
    ctl.begin("Hashing the package for the SI segment", len);
    // SHA3 over the whole file is inherently sequential; keep that thread busy by reading and
    // computing the per-64 KiB CRC32C on a second thread, with a few buffers in flight.
    const BUF: usize = 8 << 20;
    let (full_tx, full_rx) = sync_channel::<Result<(Vec<u8>, usize)>>(4);
    let (free_tx, free_rx) = sync_channel::<Vec<u8>>(6);
    for _ in 0..6 {
        free_tx.send(vec![0u8; BUF]).unwrap();
    }
    std::thread::scope(|s| -> Result<([u8; 32], Vec<u8>)> {
        let reader = s.spawn(move || -> Vec<u8> {
            let mut crcs = Vec::with_capacity((len.div_ceil(65536) * 4) as usize);
            let mut done = 0u64;
            while done < len {
                let Ok(mut buf) = free_rx.recv() else { break };
                let n = ((len - done) as usize).min(BUF);
                if let Err(e) = f.read_exact_at(&mut buf[..n], done) {
                    let _ = full_tx.send(Err(e.into()));
                    break;
                }
                for c in buf[..n].chunks(65536) {
                    crcs.extend_from_slice(&crc32c::crc32c(c).to_le_bytes());
                }
                done += n as u64;
                if full_tx.send(Ok((buf, n))).is_err() {
                    break;
                }
            }
            crcs
        });
        let mut h = sha3::Sha3_256::new();
        let mut done = 0u64;
        while done < len {
            if super::cancelled(ctl) {
                drop(full_rx);
                drop(free_tx);
                let _ = reader.join();
                anyhow::bail!("Cancelled");
            }
            let (buf, n) = full_rx.recv().map_err(|_| anyhow::anyhow!("package hashing stopped unexpectedly"))??;
            h.update(&buf[..n]);
            done += n as u64;
            ctl.add(n as u64);
            let _ = free_tx.send(buf);
        }
        drop(free_tx);
        let crcs = reader.join().map_err(|_| anyhow::anyhow!("package hashing thread panicked"))?;
        Ok((h.finalize().into(), crcs))
    })
}

// ----------------------------------------------------------------- PlayGo

pub fn playgo_single_chunk(content_id: &str, inner_image_len: i64, fih_cnt_offset: u64) -> Vec<u8> {
    let n2 = if inner_image_len <= 0 { 0 } else { (inner_image_len + 65535) / 65536 * 65536 };
    let mchunk0 = if n2 > 0 && (n2 as u64) < fih_cnt_offset { n2 as u64 } else { fih_cnt_offset - 65536 };
    let mchunk1 = fih_cnt_offset - mchunk0;
    let mut a = vec![0u8; 416];
    a[0..4].copy_from_slice(&2020043888u32.to_le_bytes());
    a[4..6].copy_from_slice(&4096u16.to_le_bytes());
    a[8..10].copy_from_slice(&1u16.to_le_bytes());
    a[10..12].copy_from_slice(&1u16.to_le_bytes());
    a[14..16].copy_from_slice(&1u16.to_le_bytes());
    a[16..20].copy_from_slice(&416u32.to_le_bytes());
    a[22..24].copy_from_slice(&1u16.to_le_bytes());
    a[30] = 133;
    a[32] = 2;
    a[36] = 1;
    a[48] = 17;
    a[56..64].fill(255);
    a[64..64 + content_id.len()].copy_from_slice(content_id.as_bytes());
    for (o, s, l) in [(192, 256u32, 32u32), (200, 288, 8), (208, 304, 9), (216, 320, 32), (224, 352, 32), (232, 384, 2), (240, 400, 12)] {
        a[o..o + 4].copy_from_slice(&s.to_le_bytes());
        a[o + 4..o + 8].copy_from_slice(&l.to_le_bytes());
    }
    a[256] = 128;
    a[258] = 3;
    a[260] = 2;
    a[264] = 17;
    a[272..280].copy_from_slice(&u64::MAX.to_le_bytes());
    a[292..296].copy_from_slice(&1u32.to_le_bytes());
    a[304..313].copy_from_slice(b"Chunk #0\0");
    a[328..336].copy_from_slice(&mchunk0.to_le_bytes());
    a[336..344].copy_from_slice(&mchunk0.to_le_bytes());
    a[344..352].copy_from_slice(&mchunk1.to_le_bytes());
    a[352..360].copy_from_slice(&33u64.to_le_bytes());
    a[372] = 1;
    a[374] = 1;
    a[400..412].copy_from_slice(b"Scenario #0\0");
    a
}

fn normalize_path(p: &str) -> String {
    let t = p.replace('\\', "/");
    let t = t.trim_start_matches('/');
    let mut v = String::new();
    for c in t.chars() {
        if c == '/' {
            if !v.is_empty() && !v.ends_with('/') {
                v.push('/');
            }
            continue;
        }
        let c = c.to_ascii_uppercase();
        v.push(if (c as u32) <= 0x7F { c } else { '?' });
    }
    while v.ends_with('/') {
        v.pop();
    }
    v
}

/// (playgo-hash-table.dat, playgo-ficm.dat) with every file in chunk 0.
pub fn playgo_hash_and_ficm(inner: &InnerResult) -> (Vec<u8>, Vec<u8>) {
    let mut recs: Vec<u64> = inner.nodes.iter().filter(|n| !n.is_dir && !n.full_path.is_empty()).map(|n| flt_hash(&normalize_path(&n.full_path))).collect();
    recs.sort_unstable();
    recs.dedup();
    let n = recs.len();
    let mut ht = vec![0u8; 56 + n * 8];
    ht[0..4].copy_from_slice(&1u32.to_le_bytes());
    ht[4..8].copy_from_slice(&134217728u32.to_le_bytes());
    ht[8..12].copy_from_slice(&56u32.to_le_bytes());
    ht[12..16].copy_from_slice(&((n * 8) as u32).to_le_bytes());
    ht[24..28].copy_from_slice(&1414284927u32.to_le_bytes());
    ht[36..40].copy_from_slice(&(n as u32).to_le_bytes());
    ht[40..48].copy_from_slice(&super::inner::FLT_SEED0.to_le_bytes());
    ht[48..56].copy_from_slice(&super::inner::FLT_SEED1.to_le_bytes());
    for (i, h) in recs.iter().enumerate() {
        ht[56 + i * 8..64 + i * 8].copy_from_slice(&h.to_le_bytes());
    }
    let mut fi = vec![0u8; 16 + n * 2];
    fi[0..4].copy_from_slice(&1u32.to_le_bytes());
    fi[8..12].copy_from_slice(&16u32.to_le_bytes());
    fi[12..16].copy_from_slice(&((n * 2) as u32).to_le_bytes());
    (ht, fi)
}

pub fn si_members(content_id: &str, meta18: Option<Vec<u8>>, meta300: Vec<u8>, playgo_chunk: &[u8], chunk_crc: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    let mut m = Vec::new();
    if let Some(x) = meta18 {
        m.push(("common/etc/naps_meta_18.dat".to_string(), x));
    }
    for id in META300_IDS {
        m.push((format!("common/etc/naps_meta_{id}.dat"), meta300.clone()));
    }
    m.push(("common/etc/playgo-chunk.dat".to_string(), playgo_chunk.to_vec()));
    m.push((format!("config/{content_id}/playgo-chunk.crc"), chunk_crc));
    m
}

#[cfg(test)]
mod tests {
    #[test]
    fn zip_crc_known() {
        assert_eq!(super::zip_crc(b"123456789"), 0xCBF43926);
        assert_eq!(crc32c::crc32c(b"123456789"), 0xE3069283);
    }
}
