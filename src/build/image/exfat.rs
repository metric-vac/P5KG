//! exFAT game images: writer (port of PS5PKGTool.Ffpfsc.ExfatImage, a forward-only serializer)
//! and a reader used when an .exfat image is the conversion source.

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{BufWriter, Write};
use crate::util::FileExt;
use std::path::Path;
use std::sync::Arc;

use crate::build::convert::ConvertReport;
use crate::build::source::{Source, SrcFile};
use crate::build::{BuildCtl, cancelled};

const SECTOR: usize = 512;
const FAT_OFFSET_SECTORS: usize = 128;
const FIRST_CLUSTER: usize = 2;
const VOLUME_SERIAL: u32 = 0x4D6B5046;
const UPCASE: &[u8] = include_bytes!("../keys/exfat_upcase.bin");

struct Node {
    name: String,
    is_dir: bool,
    size: u64,
    src: Option<usize>,
    children: Vec<usize>,
    first_cluster: usize,
    cluster_count: usize,
}

fn lower_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

fn div_up(v: u64, d: usize) -> usize {
    if v == 0 { 0 } else { ((v - 1) / d as u64 + 1) as usize }
}

fn ignored(name: &str) -> bool {
    const IGN: [&str; 14] = [
        ".ds_store", ".spotlight-v100", ".trashes", ".fseventsd", ".temporaryitems", ".documentrevisions-v100", ".apdisk", "__macosx",
        ".volumeicon.icns", "thumbs.db", "ehthumbs.db", "desktop.ini", "$recycle.bin", "system volume information",
    ];
    name.starts_with("._") || IGN.contains(&name.to_lowercase().as_str())
}

fn walk(nodes: &[Node], i: usize, out: &mut Vec<usize>) {
    out.push(i);
    for &c in &nodes[i].children {
        if nodes[c].is_dir {
            walk(nodes, c, out);
        } else {
            out.push(c);
        }
    }
}

fn build_tree(files: &[SrcFile]) -> Result<Vec<Node>> {
    let mut nodes = vec![Node { name: String::new(), is_dir: true, size: 0, src: None, children: vec![], first_cluster: 0, cluster_count: 0 }];
    let mut dirs: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    dirs.insert(String::new(), 0);
    for (i, f) in files.iter().enumerate() {
        let parts: Vec<&str> = f.path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.iter().any(|p| ignored(p)) {
            continue;
        }
        for p in &parts {
            if p.is_empty() || p.chars().count() > 255 || *p == "." || *p == ".." || p.chars().any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c)) {
                bail!("The filename cannot be represented safely in exFAT: {p}");
            }
        }
        let mut cur = 0usize;
        let mut path = String::new();
        for p in &parts[..parts.len() - 1] {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(p);
            cur = match dirs.get(&path) {
                Some(&d) => d,
                None => {
                    let d = nodes.len();
                    nodes.push(Node { name: p.to_string(), is_dir: true, size: 0, src: None, children: vec![], first_cluster: 0, cluster_count: 0 });
                    nodes[cur].children.push(d);
                    dirs.insert(path.clone(), d);
                    d
                }
            };
        }
        let n = nodes.len();
        nodes.push(Node { name: parts[parts.len() - 1].to_string(), is_dir: false, size: f.len, src: Some(i), children: vec![], first_cluster: 0, cluster_count: 0 });
        nodes[cur].children.push(n);
    }
    for i in 0..nodes.len() {
        let mut c = std::mem::take(&mut nodes[i].children);
        c.sort_by(|a, b| lower_cmp(&nodes[*a].name, &nodes[*b].name));
        nodes[i].children = c;
    }
    Ok(nodes)
}

fn upcase_map() -> Vec<u16> {
    let mut m = vec![0u16; 65536];
    let (mut s, mut cp) = (0usize, 0usize);
    while s < UPCASE.len() && cp < m.len() {
        let v = u16::from_le_bytes([UPCASE[s], UPCASE[s + 1]]);
        s += 2;
        if v != 0xFFFF {
            m[cp] = v;
            cp += 1;
            continue;
        }
        if s == UPCASE.len() && cp == 0xFFFF {
            m[cp] = 0xFFFF;
            cp += 1;
            continue;
        }
        let count = u16::from_le_bytes([UPCASE[s], UPCASE[s + 1]]) as usize;
        s += 2;
        for _ in 0..count {
            m[cp] = cp as u16;
            cp += 1;
        }
    }
    m
}

fn rot32(c: u32, b: u8) -> u32 {
    c.rotate_right(1).wrapping_add(b as u32)
}
fn rot16(c: u16, b: u8) -> u16 {
    c.rotate_right(1).wrapping_add(b as u16)
}

fn name_hash(name: &str, up: &[u16]) -> u16 {
    let mut h = 0u16;
    for c in name.encode_utf16() {
        let u = up[c as usize];
        h = rot16(h, u as u8);
        h = rot16(h, (u >> 8) as u8);
    }
    h
}

fn entry_set(n: &Node, cluster: usize, up: &[u16]) -> Vec<u8> {
    let name16: Vec<u16> = n.name.encode_utf16().collect();
    let name_entries = name16.len().div_ceil(15);
    let secondary = 1 + name_entries;
    let mut r = vec![0u8; (secondary + 1) * 32];
    r[0] = 0x85;
    r[1] = secondary as u8;
    r[4..6].copy_from_slice(&(if n.is_dir { 0x10u16 } else { 0x20 }).to_le_bytes());
    let ts: u32 = ((2024 - 1980) << 25) | (1 << 21) | (1 << 16);
    for o in [8usize, 12, 16] {
        r[o..o + 4].copy_from_slice(&ts.to_le_bytes());
    }
    let alloc = n.first_cluster >= FIRST_CLUSTER;
    r[32] = 0xC0;
    r[33] = alloc as u8;
    r[35] = name16.len() as u8;
    r[36..38].copy_from_slice(&name_hash(&n.name, up).to_le_bytes());
    let dl = if n.is_dir { (n.cluster_count * cluster) as u64 } else { n.size };
    r[40..48].copy_from_slice(&dl.to_le_bytes());
    r[52..56].copy_from_slice(&(if alloc { n.first_cluster as u32 } else { 0 }).to_le_bytes());
    r[56..64].copy_from_slice(&dl.to_le_bytes());
    for i in 0..name_entries {
        let e = (2 + i) * 32;
        r[e] = 0xC1;
        for (k, c) in name16.iter().skip(i * 15).take(15).enumerate() {
            r[e + 2 + k * 2..e + 4 + k * 2].copy_from_slice(&c.to_le_bytes());
        }
    }
    let mut ck = 0u16;
    for (i, &b) in r.iter().enumerate() {
        if i != 2 && i != 3 {
            ck = rot16(ck, b);
        }
    }
    r[2..4].copy_from_slice(&ck.to_le_bytes());
    r
}

fn zeros(w: &mut impl Write, mut n: u64) -> Result<()> {
    let z = vec![0u8; (1 << 20).min(n as usize)];
    while n > 0 {
        let k = (n as usize).min(z.len());
        w.write_all(&z[..k])?;
        n -= k as u64;
    }
    Ok(())
}

/// Writes an exFAT image of `files` (ExfatImage.WriteDirectoryAsync layout).
pub fn write(files: &[SrcFile], out: &Path, _volume: &str, ctl: &BuildCtl) -> Result<ConvertReport> {
    let mut nodes = build_tree(files)?;
    let order = {
        let mut v = Vec::new();
        walk(&nodes, 0, &mut v);
        v
    };
    let file_nodes: Vec<usize> = order.iter().copied().filter(|&i| !nodes[i].is_dir).collect();
    let total: u64 = file_nodes.iter().map(|&i| nodes[i].size).sum();
    let avg = if file_nodes.is_empty() { 0 } else { total / file_nodes.len() as u64 };
    let cluster: usize = if avg >= 1024 * 1024 { 0x10000 } else { 0x8000 };
    let up = upcase_map();
    // layout
    let upcase_clusters = div_up(UPCASE.len() as u64, cluster);
    let mut content = upcase_clusters;
    for &i in &order {
        let n = &nodes[i];
        let cc = if n.is_dir {
            let mut cnt = if i == 0 { 3 } else { 0 };
            for &c in &n.children {
                cnt += 2 + nodes[c].name.encode_utf16().count().div_ceil(15);
            }
            div_up(cnt as u64 * 32, cluster).max(1)
        } else {
            div_up(n.size, cluster)
        };
        nodes[i].cluster_count = cc;
        content += cc;
    }
    let spc = cluster / SECTOR;
    let mut bitmap_clusters = 1usize;
    loop {
        let t = content + bitmap_clusters;
        let need = div_up(div_up(t as u64, 8) as u64, cluster);
        if need == bitmap_clusters {
            break;
        }
        bitmap_clusters = need;
    }
    let cluster_count = content + bitmap_clusters;
    let fat_len = div_up((cluster_count as u64 + 2) * 4, SECTOR).div_ceil(spc) * spc;
    let heap = (FAT_OFFSET_SECTORS + fat_len).div_ceil(spc) * spc;
    let vol_sectors = heap as u64 + cluster_count as u64 * spc as u64;
    if cluster_count > u32::MAX as usize - 16 {
        bail!("The dump is too large for this exFAT layout.");
    }
    let mut next = FIRST_CLUSTER + bitmap_clusters + upcase_clusters;
    for &i in &order {
        if nodes[i].cluster_count == 0 {
            continue;
        }
        nodes[i].first_cluster = next;
        next += nodes[i].cluster_count;
    }
    let image_len = vol_sectors * SECTOR as u64;
    let up_ck = UPCASE.iter().fold(0u32, |c, &b| rot32(c, b));

    ctl.begin("Writing the exFAT image", image_len);
    let out = std::path::absolute(out)?;
    let part = out.with_file_name(format!("{}.part", out.file_name().unwrap().to_string_lossy()));
    let f = File::create(&part).with_context(|| format!("creating {}", part.display()))?;
    let res = (|| -> Result<()> {
        let mut w = BufWriter::with_capacity(8 << 20, &f);
        // boot region (main + backup)
        let mut boot = vec![0u8; 12 * SECTOR];
        boot[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[0x48..0x50].copy_from_slice(&vol_sectors.to_le_bytes());
        boot[0x50..0x54].copy_from_slice(&(FAT_OFFSET_SECTORS as u32).to_le_bytes());
        boot[0x54..0x58].copy_from_slice(&(fat_len as u32).to_le_bytes());
        boot[0x58..0x5C].copy_from_slice(&(heap as u32).to_le_bytes());
        boot[0x5C..0x60].copy_from_slice(&(cluster_count as u32).to_le_bytes());
        boot[0x60..0x64].copy_from_slice(&(nodes[0].first_cluster as u32).to_le_bytes());
        boot[0x64..0x68].copy_from_slice(&VOLUME_SERIAL.to_le_bytes());
        boot[0x68..0x6A].copy_from_slice(&0x0100u16.to_le_bytes());
        boot[0x6C] = 9;
        boot[0x6D] = spc.trailing_zeros() as u8;
        boot[0x6E] = 1;
        boot[0x6F] = 0x80;
        boot[0x70] = 0xFF;
        boot[0x1FE] = 0x55;
        boot[0x1FF] = 0xAA;
        for s in 1..=8 {
            let o = (s + 1) * SECTOR - 4;
            boot[o..o + 4].copy_from_slice(&0xAA550000u32.to_le_bytes());
        }
        let mut ck = 0u32;
        for (i, &b) in boot[..11 * SECTOR].iter().enumerate() {
            if i != 106 && i != 107 && i != 112 {
                ck = rot32(ck, b);
            }
        }
        for o in (11 * SECTOR..12 * SECTOR).step_by(4) {
            boot[o..o + 4].copy_from_slice(&ck.to_le_bytes());
        }
        w.write_all(&boot)?;
        w.write_all(&boot)?;
        zeros(&mut w, ((FAT_OFFSET_SECTORS - 24) * SECTOR) as u64)?;
        // FAT
        let mut ends = std::collections::HashSet::new();
        ends.insert(FIRST_CLUSTER + bitmap_clusters - 1);
        ends.insert(FIRST_CLUSTER + bitmap_clusters + upcase_clusters - 1);
        for &i in &order {
            if nodes[i].cluster_count > 0 {
                ends.insert(nodes[i].first_cluster + nodes[i].cluster_count - 1);
            }
        }
        let fat_entries = fat_len * SECTOR / 4;
        let mut fat = Vec::with_capacity(fat_entries * 4);
        for c in 0..fat_entries {
            let v: u32 = match c {
                0 => 0xFFFFFFF8,
                1 => 0xFFFFFFFF,
                _ if c > cluster_count + 1 => 0,
                _ if ends.contains(&c) => 0xFFFFFFFF,
                _ => (c + 1) as u32,
            };
            fat.extend_from_slice(&v.to_le_bytes());
        }
        w.write_all(&fat)?;
        zeros(&mut w, ((heap - (FAT_OFFSET_SECTORS + fat_len)) * SECTOR) as u64)?;
        // bitmap
        let mut bm = vec![0u8; bitmap_clusters * cluster];
        let used = div_up(cluster_count as u64, 8);
        bm[..used].fill(0xFF);
        if cluster_count & 7 != 0 {
            bm[used - 1] = ((1u32 << (cluster_count & 7)) - 1) as u8;
        }
        w.write_all(&bm)?;
        w.write_all(UPCASE)?;
        zeros(&mut w, (upcase_clusters * cluster - UPCASE.len()) as u64)?;
        // directories and files in walk order
        let mut buf = vec![0u8; 8 << 20];
        for (k, &i) in order.iter().enumerate() {
            if cancelled(ctl) {
                bail!("Cancelled");
            }
            let n = &nodes[i];
            if n.is_dir {
                let mut emitted = 0usize;
                if k == 0 {
                    let mut label = [0u8; 32];
                    label[0] = 0x83;
                    let mut bme = [0u8; 32];
                    bme[0] = 0x81;
                    bme[0x14..0x18].copy_from_slice(&(FIRST_CLUSTER as u32).to_le_bytes());
                    bme[0x18..0x20].copy_from_slice(&(div_up(cluster_count as u64, 8) as u64).to_le_bytes());
                    let mut uce = [0u8; 32];
                    uce[0] = 0x82;
                    uce[0x04..0x08].copy_from_slice(&up_ck.to_le_bytes());
                    uce[0x14..0x18].copy_from_slice(&((FIRST_CLUSTER + bitmap_clusters) as u32).to_le_bytes());
                    uce[0x18..0x20].copy_from_slice(&(UPCASE.len() as u64).to_le_bytes());
                    for e in [label, bme, uce] {
                        w.write_all(&e)?;
                        emitted += 32;
                    }
                }
                for &c in &n.children {
                    let e = entry_set(&nodes[c], cluster, &up);
                    w.write_all(&e)?;
                    emitted += e.len();
                }
                zeros(&mut w, (n.cluster_count * cluster - emitted) as u64)?;
                continue;
            }
            if n.size == 0 {
                continue;
            }
            let r = files[n.src.unwrap()].open()?;
            let mut done = 0u64;
            while done < n.size {
                let take = ((n.size - done) as usize).min(buf.len());
                r.read_at(done, &mut buf[..take]).with_context(|| format!("reading {}", files[n.src.unwrap()].path))?;
                w.write_all(&buf[..take])?;
                done += take as u64;
                ctl.add(take as u64);
            }
            zeros(&mut w, n.cluster_count as u64 * cluster as u64 - n.size)?;
        }
        w.flush()?;
        drop(w);
        let len = f.metadata()?.len();
        if len != image_len {
            bail!("exFAT layout accounting failed ({len} != {image_len}).");
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    ctl.end();
    std::fs::rename(&part, &out)?;
    ctl.log(&format!("Wrote {} ({} bytes)", out.display(), image_len));
    Ok(ConvertReport { path: out, size: image_len, files: file_nodes.len() })
}

// ------------------------------------------------------------------ reader

struct Vol {
    f: Arc<File>,
    cluster: u64,
    heap: u64,
    fat_off: u64,
    count: u64,
}

impl Vol {
    fn cluster_off(&self, c: u64) -> u64 {
        self.heap + (c - 2) * self.cluster
    }
    fn fat(&self, c: u64) -> Result<u64> {
        let mut b = [0u8; 4];
        self.f.read_exact_at(&mut b, self.fat_off + c * 4)?;
        Ok(u32::from_le_bytes(b) as u64)
    }
    /// Byte extents of a stream.
    fn extents(&self, first: u64, len: u64, contiguous: bool) -> Result<Vec<(u64, u64)>> {
        let mut v: Vec<(u64, u64)> = Vec::new();
        if len == 0 || first < 2 {
            return Ok(v);
        }
        if contiguous {
            v.push((self.cluster_off(first), len));
            return Ok(v);
        }
        let mut c = first;
        let mut rem = len;
        let mut guard = 0u64;
        while rem > 0 {
            if c < 2 || c >= self.count + 2 {
                bail!("exFAT cluster chain is broken.");
            }
            let n = rem.min(self.cluster);
            let off = self.cluster_off(c);
            match v.last_mut() {
                Some(last) if last.0 + last.1 == off => last.1 += n,
                _ => v.push((off, n)),
            }
            rem -= n;
            if rem > 0 {
                c = self.fat(c)?;
            }
            guard += 1;
            if guard > self.count + 2 {
                bail!("exFAT cluster chain loops.");
            }
        }
        Ok(v)
    }
    fn read_extents(&self, ex: &[(u64, u64)]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for &(o, l) in ex {
            let s = out.len();
            out.resize(s + l as usize, 0);
            self.f.read_exact_at(&mut out[s..], o)?;
        }
        Ok(out)
    }
}

pub fn read_tree(p: &Path) -> Result<Vec<SrcFile>> {
    let f = Arc::new(File::open(p)?);
    let mut b = [0u8; 512];
    f.read_exact_at(&mut b, 0)?;
    if &b[3..11] != b"EXFAT   " {
        bail!("{} is not an exFAT image.", p.display());
    }
    let bps = 1u64 << b[0x6C];
    let cluster = bps << b[0x6D];
    let v = Vol {
        f: f.clone(),
        cluster,
        heap: u32::from_le_bytes(b[0x58..0x5C].try_into().unwrap()) as u64 * bps,
        fat_off: u32::from_le_bytes(b[0x50..0x54].try_into().unwrap()) as u64 * bps,
        count: u32::from_le_bytes(b[0x5C..0x60].try_into().unwrap()) as u64,
    };
    let root = u32::from_le_bytes(b[0x60..0x64].try_into().unwrap()) as u64;
    let mut out = Vec::new();
    let root_ex = {
        // root directory length is unknown: follow its FAT chain
        let mut ex = Vec::new();
        let mut c = root;
        let mut n = 0;
        while c >= 2 && c < v.count + 2 && n <= v.count {
            ex.push((v.cluster_off(c), cluster));
            c = v.fat(c)?;
            n += 1;
        }
        ex
    };
    read_dir(&v, &root_ex, "", &mut out, p, 0)?;
    out.sort_by(|a: &SrcFile, b| a.path.cmp(&b.path));
    Ok(out)
}

fn read_dir(v: &Vol, ex: &[(u64, u64)], prefix: &str, out: &mut Vec<SrcFile>, img: &Path, depth: u32) -> Result<()> {
    if depth > 64 {
        bail!("exFAT directory nesting is too deep.");
    }
    let d = v.read_extents(ex)?;
    let mut i = 0;
    while i + 32 <= d.len() {
        let t = d[i];
        if t == 0 {
            break;
        }
        if t != 0x85 {
            i += 32;
            continue;
        }
        let sec = d[i + 1] as usize;
        if i + (sec + 1) * 32 > d.len() || sec < 2 {
            break;
        }
        let attr = u16::from_le_bytes([d[i + 4], d[i + 5]]);
        let s = i + 32;
        let flags = d[s + 1];
        let name_len = d[s + 3] as usize;
        let len = u64::from_le_bytes(d[s + 8..s + 16].try_into().unwrap());
        let first = u32::from_le_bytes(d[s + 20..s + 24].try_into().unwrap()) as u64;
        let mut name16 = Vec::new();
        for k in 0..sec - 1 {
            let e = i + 64 + k * 32;
            if d[e] != 0xC1 {
                break;
            }
            for j in 0..15 {
                name16.push(u16::from_le_bytes([d[e + 2 + j * 2], d[e + 3 + j * 2]]));
            }
        }
        name16.truncate(name_len);
        let name = String::from_utf16_lossy(&name16);
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let ex2 = v.extents(first, len, flags & 2 != 0)?;
        if attr & 0x10 != 0 {
            read_dir(v, &ex2, &path, out, img, depth + 1)?;
        } else {
            out.push(SrcFile { path, len, src: Source::Extents(v.f.clone(), Arc::new(ex2)) });
        }
        i += (sec + 1) * 32;
    }
    let _ = img;
    Ok(())
}
