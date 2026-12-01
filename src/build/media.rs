//! sce_sys handling for the package builder: param.json, CNT media entries (ProsperoSceSysMedia,
//! ProsperoDdsEncoder), fake-signing (ProsperoSelfBuilder) and UCP digest repair.

use anyhow::{Result, anyhow, bail};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;

use super::cnt::policy;

pub struct Param {
    pub content_id: String,
    pub content_version: Option<String>,
    pub drm_type: Option<String>,
    pub title_name: Option<String>,
}

pub fn read_param(json: &[u8]) -> Result<Param> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| anyhow!("param.json is not valid JSON: {e}"))?;
    let o = v.as_object().ok_or_else(|| anyhow!("param.json root must be an object."))?;
    let s = |k: &str| o.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
    let cid = s("contentId").filter(|c| !c.trim().is_empty()).ok_or_else(|| anyhow!("param.json is missing string property 'contentId'."))?;
    let cid = cid.trim().to_ascii_uppercase();
    if !valid_content_id(&cid) {
        bail!("param.json contentId '{cid}' must use the 36-character Sony content ID form.");
    }
    Ok(Param { content_id: cid, content_version: s("contentVersion"), drm_type: s("applicationDrmType"), title_name: s("titleName") })
}

pub fn valid_content_id(c: &str) -> bool {
    let b = c.as_bytes();
    b.len() == 36
        && b[..2].iter().all(|x| x.is_ascii_uppercase())
        && b[2..6].iter().all(|x| x.is_ascii_digit())
        && b[6] == b'-'
        && b[7..16].iter().all(|x| x.is_ascii_alphanumeric())
        && b[16] == b'_'
        && b[17..19].iter().all(|x| x.is_ascii_digit())
        && b[19] == b'-'
        && b[20..].iter().all(|x| x.is_ascii_alphanumeric())
}

/// SourceFolderValidator.IsPublishingArtifact
pub fn is_publishing_artifact(rel: &str) -> bool {
    let t = rel.replace('\\', "/");
    let t = t.trim_start_matches('/');
    let l = t.to_ascii_lowercase();
    l.starts_with("sce_suppl/")
        || l.starts_with("sce_sys/about/")
        || l.ends_with(".esbak")
        || l.ends_with(".gp4")
        || matches!(
            l.as_str(),
            "sce_sys/playgo-ficm.dat"
                | "sce_sys/pfs-version.dat"
                | "sce_sys/playgo-chunk.dat"
                | "sce_sys/playgo-hash-table.dat"
                | "sce_sys/imagedigs.dat"
                | "sce_sys/keystone"
                | "sce_sys/npbind.dat"
                | "sce_sys/nptitle.dat"
                | "sce_sys/ext_info.dat"
                | "disc_info.dat"
        )
}

fn name_map() -> BTreeMap<String, u32> {
    let mut m: BTreeMap<String, u32> = [
        (".digests", 1),
        (".entry_keys", 16),
        (".image_key", 32),
        (".general_digests", 128),
        (".metas", 256),
        (".entry_names", 512),
        ("license.dat", 1024),
        ("license.info", 1025),
        ("nptitle.dat", 1026),
        ("npbind.dat", 1027),
        ("selfinfo.dat", 1028),
        ("imageinfo.dat", 1030),
        ("target-deltainfo.dat", 1031),
        ("origin-deltainfo.dat", 1032),
        ("psreserved.dat", 1033),
        ("param.sfo", 4096),
        ("playgo-chunk.dat", 4097),
        ("playgo-chunk.sha", 4098),
        ("playgo-manifest.xml", 4099),
        ("pronunciation.sig", 4101),
        ("pronunciation.xml", 4100),
        ("pic1.png", 4102),
        ("pubtoolinfo.dat", 4103),
        ("app/playgo-chunk.dat", 4104),
        ("app/playgo-chunk.sha", 4105),
        ("app/playgo-manifest.xml", 4106),
        ("shareparam.json", 4107),
        ("shareoverlayimage.png", 4108),
        ("save_data.png", 4109),
        ("shareprivacyguardimage.png", 4110),
        ("icon0.png", 4608),
        ("pic0.png", 4640),
        ("snd0.at9", 4672),
        ("changeinfo/changeinfo.xml", 4704),
        ("icon0.dds", 4736),
        ("pic0.dds", 4768),
        ("pic1.dds", 4800),
        ("trophy2/trophy00.ucp", 5248),
        ("uds/uds00.ucp", 5280),
        ("uds/npbind.dat", 8224),
        ("trophy2/npbind.dat", 8225),
        ("pic2.png", 8256),
        ("pic2.dds", 8288),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), *v))
    .collect();
    for i in 0..31u32 {
        m.insert(format!("icon0_{i:02}.png"), 4609 + i);
        m.insert(format!("icon0_{i:02}.dds"), 4737 + i);
        m.insert(format!("pic1_{i:02}.png"), 4673 + i);
        m.insert(format!("pic1_{i:02}.dds"), 4801 + i);
        m.insert(format!("changeinfo/changeinfo_{i:02}.xml"), 4705 + i);
        if i < 10 {
            m.insert(format!("keymap_rp/{:02}.png", i + 1), 5632 + i);
        }
        for j in 0..10u32 {
            m.insert(format!("keymap_rp/{i:02}/{:02}.png", j + 1), 5648 + 16 * i + j);
        }
    }
    for k in 0..100u32 {
        m.insert(format!("trophy/trophy{k:02}.trp"), 5120 + k);
    }
    m
}

/// ProsperoSceSysMedia.IsOuterCntFile
pub fn is_outer_cnt_file(rel: &str) -> bool {
    rel == "param.json" || rel == "pic2.png" || name_map().contains_key(rel)
}

pub struct MediaEntry {
    pub id: u32,
    pub name: Option<String>,
    pub data: Vec<u8>,
    pub flags1: u32,
    pub flags2: u32,
}

/// ProsperoSceSysMedia.Collect (sce_sys-relative names -> CNT entries).
pub fn collect(sce: &BTreeMap<String, Vec<u8>>, drm: Option<&str>, log: &dyn Fn(&str)) -> Vec<MediaEntry> {
    let map = name_map();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let add = |out: &mut Vec<MediaEntry>, id: u32, name: &str, data: Vec<u8>| {
        let (f1, f2, inc) = policy(id, Some(name), drm);
        out.push(MediaEntry { id, name: inc.then(|| name.to_string()), data, flags1: f1, flags2: f2 });
    };
    for (n, id) in [("icon0.png", 4608u32), ("pic0.png", 4640), ("pic1.png", 4102), ("pic2.png", 8256), ("snd0.at9", 4672), ("save_data.png", 4109)] {
        if let Some(d) = sce.get(n) {
            if seen.insert(id) {
                add(&mut out, id, n, d.clone());
            }
        }
    }
    for (png, dds, id) in [("icon0.png", "icon0.dds", 4736u32), ("pic0.png", "pic0.dds", 4768), ("pic1.png", "pic1.dds", 4800), ("pic2.png", "pic2.dds", 8288)] {
        if !seen.insert(id) {
            continue;
        }
        if let Some(d) = sce.get(dds) {
            add(&mut out, id, dds, d.clone());
        } else if let Some(p) = sce.get(png) {
            match png_to_dds(p) {
                Ok(d) => add(&mut out, id, dds, d),
                Err(e) => log(&format!("  warning: skipped {dds} (could not encode {png}: {e})")),
            }
        }
    }
    let mut keys: Vec<&String> = sce.keys().collect();
    keys.sort_by_key(|k| k.to_ascii_lowercase());
    for k in keys {
        if k.ends_with(".dds") || k == "param.sfo" {
            continue;
        }
        if let Some(&id) = map.get(k.as_str()) {
            if seen.insert(id) {
                add(&mut out, id, k, sce[k].clone());
            }
        }
    }
    out
}

// ----------------------------------------------------------------- DDS (BC7 mode 6)

const WEIGHTS4: [i32; 16] = [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64];

pub fn png_to_dds(png: &[u8]) -> Result<Vec<u8>> {
    let img = image::load_from_memory(png)?.to_rgba8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let rgba = img.into_raw();
    let bw = w.div_ceil(4);
    let bh = h.div_ceil(4);
    let lin = bw * bh * 16;
    let mut d = vec![0u8; 148 + lin];
    let put = |d: &mut [u8], o: usize, v: u32| d[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut d, 0, 542327876);
    put(&mut d, 4, 124);
    put(&mut d, 8, 659463);
    put(&mut d, 12, h as u32);
    put(&mut d, 16, w as u32);
    put(&mut d, 20, lin as u32);
    put(&mut d, 28, 1);
    put(&mut d, 76, 32);
    put(&mut d, 80, 4);
    d[84..88].copy_from_slice(b"DX10");
    put(&mut d, 108, 4096);
    put(&mut d, 128, 98);
    put(&mut d, 132, 3);
    put(&mut d, 140, 1);
    let mut blk = [0u8; 64];
    for by in 0..bh {
        for bx in 0..bw {
            for y in 0..4 {
                let sy = (by * 4 + y).min(h - 1);
                for x in 0..4 {
                    let sx = (bx * 4 + x).min(w - 1);
                    let s = (sy * w + sx) * 4;
                    blk[(y * 4 + x) * 4..(y * 4 + x) * 4 + 4].copy_from_slice(&rgba[s..s + 4]);
                }
            }
            let o = 148 + (by * bw + bx) * 16;
            bc7_mode6(&blk, &mut d[o..o + 16]);
        }
    }
    Ok(d)
}

fn quantize(v: &[u8; 4]) -> ([u8; 4], u32, [i32; 4]) {
    let mut best = (i64::MAX, [0u8; 4], 0u32, [0i32; 4]);
    for p in 0..=1i32 {
        let mut err = 0i64;
        let mut q = [0u8; 4];
        let mut r = [0i32; 4];
        for j in 0..4 {
            let qq = ((v[j] as i32 - p + 1) >> 1).clamp(0, 127);
            let rr = (qq << 1) | p;
            let e = (rr - v[j] as i32) as i64;
            err += e * e;
            q[j] = qq as u8;
            r[j] = rr;
        }
        if err < best.0 {
            best = (err, q, p as u32, r);
        }
    }
    (best.1, best.2, best.3)
}

fn bc7_mode6(block: &[u8; 64], dst: &mut [u8]) {
    let mut lo = [255u8; 4];
    let mut hi = [0u8; 4];
    for i in 0..16 {
        for j in 0..4 {
            let b = block[i * 4 + j];
            lo[j] = lo[j].min(b);
            hi[j] = hi[j].max(b);
        }
    }
    let (mut q0, mut p0, mut r0) = quantize(&lo);
    let (mut q1, mut p1, mut r1) = quantize(&hi);
    let mut idx = [0u8; 16];
    for (k, ix) in idx.iter_mut().enumerate() {
        let mut best = (i64::MAX, 0u8);
        for (i, &w) in WEIGHTS4.iter().enumerate() {
            let mut e = 0i64;
            for j in 0..4 {
                let d = ((r0[j] * (64 - w) + r1[j] * w + 32) >> 6) - block[k * 4 + j] as i32;
                e += (d as i64) * (d as i64);
            }
            if e < best.0 {
                best = (e, i as u8);
            }
        }
        *ix = best.1;
    }
    if idx[0] >= 8 {
        std::mem::swap(&mut q0, &mut q1);
        std::mem::swap(&mut p0, &mut p1);
        std::mem::swap(&mut r0, &mut r1);
        for i in idx.iter_mut() {
            *i = 15 - *i;
        }
    }
    let mut bits: u128 = 0;
    let mut pos = 0u32;
    let mut put = |v: u32, n: u32| {
        bits |= ((v as u128) & ((1u128 << n) - 1)) << pos;
        pos += n;
    };
    put(64, 7);
    for j in 0..4 {
        put(q0[j] as u32, 7);
        put(q1[j] as u32, 7);
    }
    put(p0, 1);
    put(p1, 1);
    put(idx[0] as u32, 3);
    for &i in &idx[1..] {
        put(i as u32, 4);
    }
    dst.copy_from_slice(&bits.to_le_bytes());
}

// ----------------------------------------------------------------- fake SELF

pub fn is_fake_sign_target(path: &str) -> bool {
    let n = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    n == "eboot.bin" || n.ends_with(".elf") || n.ends_with(".prx") || n.ends_with(".sprx")
}

pub fn is_elf(d: &[u8]) -> bool {
    d.len() >= 64 && d[..4] == [0x7F, b'E', b'L', b'F']
}

fn le16(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn find_section<'a>(elf: &'a [u8], name: &str) -> Result<&'a [u8]> {
    let shoff = le64(elf, 40);
    let shentsize = le16(elf, 58);
    let shnum = le16(elf, 60);
    let shstrndx = le16(elf, 62);
    if shoff == 0 || shnum == 0 || shentsize < 64 || shstrndx >= shnum || shoff > i32::MAX as u64 {
        return Ok(&[]);
    }
    let shoff = shoff as usize;
    if shoff + shnum * shentsize > elf.len() {
        bail!("ELF section headers overrun the file.");
    }
    let payload = |h: usize| -> Result<&'a [u8]> {
        let o = le64(elf, h + 24);
        let s = le64(elf, h + 32);
        if o > i32::MAX as u64 || s > i32::MAX as u64 || o + s > elf.len() as u64 {
            bail!("ELF section payload overruns the file.");
        }
        Ok(&elf[o as usize..(o + s) as usize])
    };
    let strtab = payload(shoff + shstrndx * shentsize)?;
    for i in 0..shnum {
        let h = shoff + i * shentsize;
        let no = u32::from_le_bytes(elf[h..h + 4].try_into().unwrap()) as usize;
        if no < strtab.len() {
            let s = &strtab[no..];
            if let Some(z) = s.iter().position(|&c| c == 0) {
                if &s[..z] == name.as_bytes() {
                    return payload(h);
                }
            }
        }
    }
    Ok(&[])
}

pub fn sceversion_record(image: &[u8]) -> Option<[u8; 8]> {
    let recs: &[u8] = if is_elf(image) {
        find_section(image, ".sceversion").ok()?
    } else if image.len() >= 32 && matches!(u32::from_le_bytes(image[..4].try_into().unwrap()), 0x1D3D154F | 0xEEF51454) {
        let o = le64(image, 16);
        if o <= image.len() as u64 { &image[o as usize..] } else { &[] }
    } else {
        &[]
    };
    if recs.len() >= 4 {
        let n = le16(recs, 2);
        if n >= 17 && n + 4 <= recs.len() {
            return recs[n - 12..n - 4].try_into().ok();
        }
    }
    None
}

/// ProsperoSelfBuilder.MakeFself (no SDK override).
pub fn make_fself(elf: &[u8], sceversion_name: Option<&str>, sceversion_record: Option<[u8; 8]>) -> Result<Vec<u8>> {
    if !is_elf(elf) {
        bail!("Input is not an ELF file.");
    }
    if elf[4] != 2 {
        bail!("Only 64-bit ELF modules are supported.");
    }
    let e_type = le16(elf, 16) as u16;
    let phoff = le64(elf, 32);
    let phentsize = le16(elf, 54);
    let phnum = le16(elf, 56);
    if phoff != 64 {
        bail!("The ELF program-header table must follow the ELF header at 0x40 (e_phoff is 0x{phoff:X}).");
    }
    if phentsize != 56 {
        bail!("Unexpected ELF program-header size {phentsize}.");
    }
    if 64 + phnum * 56 > elf.len() {
        bail!("ELF program headers overrun the file.");
    }
    let mut segs: Vec<(usize, usize, usize)> = Vec::new();
    for i in 0..phnum {
        let h = 64 + i * 56;
        let ty = u32::from_le_bytes(elf[h..h + 4].try_into().unwrap());
        let off = le64(elf, h + 8) as i64;
        let sz = le64(elf, h + 32) as i64;
        if sz > 0 && off + sz <= elf.len() as i64 && matches!(ty, 1 | 0x6100_0000 | 0x6100_0010 | 0x6FFF_FF00) {
            segs.push((i, off as usize, sz as usize));
        }
    }
    if segs.is_empty() {
        bail!("The ELF has no loadable segment content.");
    }
    let nent = segs.len() * 2;
    let ehdr_off = 32 + nent * 32;
    let elf_hdr_len = 64 + phnum * 56;
    let ext_off = (ehdr_off + elf_hdr_len + 15) & !15;
    let header_size = ext_off + 64 + 48;
    let meta_size = nent * 80 + 80 + 544;
    let data_start = header_size + meta_size;
    if header_size > 65535 || meta_size > 65535 {
        bail!("The ELF has too many segments to fake-sign.");
    }
    let mut sig_len = vec![0usize; segs.len()];
    let mut offs = vec![0usize; nent];
    let mut cur = data_start;
    for (i, s) in segs.iter().enumerate() {
        sig_len[i] = s.2.div_ceil(16384) * 32;
        offs[i * 2] = cur;
        offs[i * 2 + 1] = cur + sig_len[i];
        cur = offs[i * 2 + 1] + s.2;
        if i + 1 < segs.len() {
            cur = (cur + 15) & !15;
        }
    }
    let body_end = cur;
    let existing = find_section(elf, ".sceversion")?;
    let synth;
    let trailer: &[u8] = if existing.is_empty() {
        match (sceversion_name, sceversion_record) {
            (Some(n), Some(r)) if !n.trim().is_empty() => {
                let name = if n.ends_with(':') { n.to_string() } else { format!("{n}:") };
                let len = 1 + name.len() + 16;
                let mut a = vec![0u8; len + 4];
                a[2..4].copy_from_slice(&(len as u16).to_le_bytes());
                a[4] = 8;
                a[5..5 + name.len()].copy_from_slice(name.as_bytes());
                a[5 + name.len()..13 + name.len()].copy_from_slice(&r);
                a[13 + name.len()..21 + name.len()].copy_from_slice(&r);
                synth = a;
                &synth
            }
            _ => &[],
        }
    } else {
        existing
    };
    let mut o = vec![0u8; body_end + trailer.len()];
    o[0..4].copy_from_slice(&0xEEF51454u32.to_le_bytes());
    o[4..8].copy_from_slice(&[16, 1, 1, 18]);
    o[8..12].copy_from_slice(&268435713u32.to_le_bytes());
    o[12..14].copy_from_slice(&(header_size as u16).to_le_bytes());
    o[14..16].copy_from_slice(&(meta_size as u16).to_le_bytes());
    o[16..24].copy_from_slice(&(body_end as u64).to_le_bytes());
    o[24..26].copy_from_slice(&(nent as u16).to_le_bytes());
    o[26..28].copy_from_slice(&50u16.to_le_bytes());
    let wseg = |o: &mut [u8], e: usize, flags: u64, off: usize, size: usize| {
        o[e..e + 8].copy_from_slice(&flags.to_le_bytes());
        o[e + 8..e + 16].copy_from_slice(&(off as u64).to_le_bytes());
        o[e + 16..e + 24].copy_from_slice(&(size as u64).to_le_bytes());
        o[e + 24..e + 32].copy_from_slice(&(size as u64).to_le_bytes());
    };
    for (j, s) in segs.iter().enumerate() {
        wseg(&mut o, 32 + j * 2 * 32, (((j * 2 + 1) as u64) << 20) | 0x10004, offs[j * 2], sig_len[j]);
        wseg(&mut o, 32 + (j * 2 + 1) * 32, ((s.0 as u64) << 20) | 0x2804, offs[j * 2 + 1], s.2);
    }
    o[ehdr_off..ehdr_off + elf_hdr_len].copy_from_slice(&elf[..elf_hdr_len]);
    let is_exec = matches!(e_type, 2 | 0xFE00 | 0xFE10);
    let auth: u64 = match elf.get(16128).copied().unwrap_or(0) {
        64 => if is_exec { 3530822107858473217 } else { 3530822107858473218 },
        128 => if is_exec { 3530822107858472961 } else { 3530822107858472962 },
        _ => if is_exec { 3530822107858468865 } else { 3530822107858468866 },
    };
    o[ext_off..ext_off + 8].copy_from_slice(&auth.to_le_bytes());
    o[ext_off + 8..ext_off + 16].copy_from_slice(&1u64.to_le_bytes());
    o[ext_off + 32..ext_off + 64].copy_from_slice(&Sha256::digest(elf));
    o[ext_off + 64..ext_off + 72].copy_from_slice(&3u64.to_le_bytes());
    let m = header_size + nent * 80 + 48;
    o[m..m + 4].copy_from_slice(&65536u32.to_le_bytes());
    for (k, s) in segs.iter().enumerate() {
        o[offs[k * 2 + 1]..offs[k * 2 + 1] + s.2].copy_from_slice(&elf[s.1..s.1 + s.2]);
    }
    o[body_end..].copy_from_slice(trailer);
    Ok(o)
}

// ----------------------------------------------------------------- UCP

pub fn is_repairable_ucp(rel: &str) -> bool {
    (rel.starts_with("trophy2/") || rel.starts_with("uds/")) && rel.to_ascii_lowercase().ends_with(".ucp")
}

pub fn repair_ucp(mut d: Vec<u8>) -> Vec<u8> {
    if d.len() < 96 || u32::from_be_bytes(d[..4].try_into().unwrap()) != 2989016586 {
        return d;
    }
    let stored: [u8; 20] = d[28..48].try_into().unwrap();
    d[28..48].fill(0);
    let h = Sha1::digest(&d);
    if h.as_slice() == stored {
        d[28..48].copy_from_slice(&stored);
    } else {
        d[28..48].copy_from_slice(&h);
    }
    d
}

pub const RIGHT_SPRX: &[u8] = include_bytes!("keys/right.sprx");
