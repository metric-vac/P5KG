//! Inner PFSv2 image (pfs_image.dat) assembly with per-128 KiB Kraken compression.
//!
//! Port of ProsperoPkgTool.Containers.ProsperoInnerImageAssembler (file-backed path) and
//! ProsperoPfsv3Writer (the compressed metadata container).

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use super::kenc::{self, Effort};
use super::source::SrcFile;
use super::{BuildCtl, cancelled};
use crate::crypto::sha3_256;

pub const BLOCK: i64 = 65536;
const UBLOCK: i64 = 262144;
const CHUNK: usize = 131072;
const INODES_PER_BLOCK: usize = 390;
const INODE_SIZE: usize = 168;
const META_RESERVE_BLOCKS: i64 = 60;

#[derive(Clone, Copy, Debug)]
pub struct EncodedBlock {
    pub logical: i64,
    pub raw_len: i32,
    pub stored_len: i32,
    pub is_stored: bool,
    pub flags: i32,
    pub first_chunk_len: i32,
    pub physical: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct MetaBlock {
    pub compressed: i32,
    pub uncompressed: i32,
    pub multi_chunk: bool,
    pub first_chunk: i32,
    pub flags: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct Placement {
    pub afid: u32,
    pub on_disk: i64,
    pub logical: i64,
    pub on_disk_size: i64,
    pub size: i64,
}

#[derive(Clone, Debug)]
pub struct NodeInfo {
    pub full_path: String,
    pub inode: u32,
    pub is_dir: bool,
    pub afid: u32,
    pub size: i64,
    pub parent: i32,
}

pub struct InnerResult {
    pub image_len: i64,
    pub encoded: Vec<EncodedBlock>,
    pub meta_blocks: Vec<MetaBlock>,
    pub meta_data_offset: i64,
    pub nodes: Vec<NodeInfo>,
    pub ndblock: i64,
    pub meta_base_logical: i64,
    pub data_end_logical: i64,
    pub block_info_on_disk: i64,
    pub metadata_on_disk: i64,
    pub placements: Vec<Placement>,
    pub inode_count: usize,
    pub inner_content_inodes: usize,
    pub app_file_count: usize,
    pub raw_bytes: u64,
    pub encoded_bytes: u64,
    pub kraken_blocks: usize,
    pub stored_blocks: usize,
}

struct Dir {
    name: String,
    full: String,
    parent: Option<usize>,
    subdirs: Vec<usize>,
    files: Vec<usize>,
    inode: u32,
    dirent_off: i32,
    dirents: Vec<(u32, i32, String)>,
}

struct FNode {
    name: String,
    full: String, // with leading '/'
    src: usize,
    len: i64,
    parent: usize,
    inode: u32,
    afid: u32,
    whole_block_raw: bool,
    exec: bool,
    logical: i64,
    on_disk: i64,
    encoded_len: i64,
    dirent_off: i32,
}

fn is_exec_magic(m: &[u8]) -> bool {
    if m.len() < 4 {
        return false;
    }
    matches!(u32::from_le_bytes([m[0], m[1], m[2], m[3]]), 0x1D3D154F | 0x464C457F | 0xEEF51454)
}

fn dirent_size(name_len: usize) -> usize {
    (name_len + 17).div_ceil(8) * 8
}

fn alloc_blocks(len: usize) -> usize {
    len.div_ceil(65536).max(1)
}

fn round_up(v: i64, g: i64) -> i64 {
    (v + g - 1) / g * g
}

fn rotl(x: u64, n: u32) -> u64 {
    x.rotate_left(n)
}
fn rotr(x: u64, n: u32) -> u64 {
    x.rotate_right(n)
}

pub const FLT_SEED0: u64 = 10577419142525243217;
pub const FLT_SEED1: u64 = 701355796979237965;

/// PFS flat-path-table hash (ASCII upper-cased, no leading slash).
pub fn flt_hash(path: &str) -> u64 {
    let p = path.strip_prefix('/').unwrap_or(path);
    let s: Vec<u8> = p.bytes().map(|c| c.to_ascii_uppercase()).collect();
    let len = s.len();
    let (mut a, mut b, mut c) = (FLT_SEED0, rotl(FLT_SEED0, 11), rotl(FLT_SEED0, 23));
    let mut tail = 0u64;
    if len != 0 {
        let blocks = (len - 1) >> 3;
        let mut o = 0;
        for _ in 0..blocks {
            a ^= u64::from_le_bytes(s[o..o + 8].try_into().unwrap());
            o += 8;
            let x = rotr(rotl(c ^ b, 5) ^ a, 11);
            let y = rotl(rotl(c ^ a, 17) ^ b, 11);
            let z = rotr(rotl(b ^ a, 1) ^ c, 5);
            a = (!y & z) ^ x ^ 0x8000000080008081;
            b = (!z & x) ^ y;
            c = (!x & y) ^ z;
        }
        let rem = ((len - 1) & 7) + 1;
        for j in 0..rem {
            tail |= (s[o + j] as u64) << (8 * j);
        }
    }
    let d = tail ^ a ^ 0x09BBB761A41BC44D;
    let x = rotl(c ^ b, 5) ^ d;
    let x2 = rotl(c ^ d, 17) ^ b;
    let c2 = rotl(b ^ d, 1) ^ c;
    (!rotl(x2, 11) & rotr(c2, 5)) ^ rotr(x, 11) ^ 0x8000000080008081
}

pub fn serialize_flt(mut entries: Vec<(u64, u64)>) -> Vec<u8> {
    entries.sort_by_key(|e| e.0);
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(&1u32.to_le_bytes());
    v[4] = 16;
    v[8..12].copy_from_slice(&64u32.to_le_bytes());
    v[32..36].copy_from_slice(&[0x7F, b'F', b'L', b'T']);
    v[44..48].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    v[48..56].copy_from_slice(&FLT_SEED0.to_le_bytes());
    v[56..64].copy_from_slice(&FLT_SEED1.to_le_bytes());
    for (h, p) in entries {
        v.extend_from_slice(&h.to_le_bytes());
        v.extend_from_slice(&p.to_le_bytes());
    }
    v
}

pub fn serialize_dirents(d: &[(u32, i32, String)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (ino, ty, name) in d {
        let sz = dirent_size(name.len());
        let st = v.len();
        v.resize(st + sz, 0);
        v[st..st + 4].copy_from_slice(&ino.to_le_bytes());
        v[st + 4..st + 8].copy_from_slice(&ty.to_le_bytes());
        v[st + 8..st + 12].copy_from_slice(&(name.len() as i32).to_le_bytes());
        v[st + 12..st + 16].copy_from_slice(&(sz as i32).to_le_bytes());
        v[st + 16..st + 16 + name.len()].copy_from_slice(name.as_bytes());
    }
    v
}

struct Tree {
    dirs: Vec<Dir>,
    files: Vec<FNode>,
}

impl Tree {
    fn get_dir(&mut self, map: &mut std::collections::HashMap<String, usize>, full: &str) -> usize {
        if let Some(&i) = map.get(full) {
            return i;
        }
        let (parent_path, name) = match full.rfind('/') {
            Some(k) if k > 0 => (&full[..k], &full[k + 1..]),
            _ => ("", full),
        };
        let p = self.get_dir(map, parent_path);
        let i = self.dirs.len();
        self.dirs.push(Dir {
            name: name.to_string(),
            full: full.to_string(),
            parent: Some(p),
            subdirs: vec![],
            files: vec![],
            inode: 0,
            dirent_off: -1,
            dirents: vec![],
        });
        self.dirs[p].subdirs.push(i);
        map.insert(full.to_string(), i);
        i
    }
    fn sorted_subdirs(&self, d: usize) -> Vec<usize> {
        let mut v = self.dirs[d].subdirs.clone();
        v.sort_by(|a, b| self.dirs[*a].name.cmp(&self.dirs[*b].name));
        v
    }
    fn sorted_files(&self, d: usize) -> Vec<usize> {
        let mut v = self.dirs[d].files.clone();
        v.sort_by(|a, b| self.files[*a].name.cmp(&self.files[*b].name));
        v
    }
    fn pre_order(&self, d: usize, out: &mut Vec<usize>) {
        out.push(d);
        for s in self.sorted_subdirs(d) {
            self.pre_order(s, out);
        }
    }
    fn post_order(&self, d: usize, out: &mut Vec<usize>) {
        for s in self.sorted_subdirs(d) {
            self.post_order(s, out);
        }
        out.push(d);
    }
    fn files_pre_order(&self, d: usize, out: &mut Vec<usize>) {
        out.extend(self.sorted_files(d));
        for s in self.sorted_subdirs(d) {
            self.files_pre_order(s, out);
        }
    }
    fn files_entry_order(&self, d: usize, excluded: Option<usize>, out: &mut Vec<usize>) {
        let mut items: Vec<(&str, Option<usize>, Option<usize>)> = Vec::new();
        for &s in &self.dirs[d].subdirs {
            if Some(s) != excluded && !self.is_under(s, excluded) {
                items.push((&self.dirs[s].name, Some(s), None));
            }
        }
        for &f in &self.dirs[d].files {
            items.push((&self.files[f].name, None, Some(f)));
        }
        items.sort_by(|a, b| a.0.cmp(b.0));
        for (_, dd, ff) in items {
            if let Some(f) = ff {
                out.push(f);
            } else if let Some(s) = dd {
                self.files_entry_order(s, excluded, out);
            }
        }
    }
    fn is_under(&self, d: usize, anc: Option<usize>) -> bool {
        let Some(a) = anc else { return false };
        let mut c = Some(d);
        while let Some(x) = c {
            if x == a {
                return true;
            }
            c = self.dirs[x].parent;
        }
        false
    }
}

pub struct InnerParams<'a> {
    pub stored: bool,
    pub effort: Effort,
    pub level: u8,
    pub ts_sec: i64,
    pub ts_nsec: u32,
    pub ctl: &'a BuildCtl,
}

/// Builds pfs_image.dat into `out` from `files` (paths relative, no leading slash).
pub fn build(files: &[SrcFile], out: &Path, p: &InnerParams) -> Result<InnerResult> {
    if files.is_empty() {
        bail!("At least one inner file is required.");
    }
    // ---- tree
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by(|a, b| files[*a].path.cmp(&files[*b].path));
    let mut t = Tree { dirs: Vec::new(), files: Vec::new() };
    t.dirs.push(Dir { name: "uroot".into(), full: String::new(), parent: None, subdirs: vec![], files: vec![], inode: 0, dirent_off: -1, dirents: vec![] });
    let mut map = std::collections::HashMap::new();
    map.insert(String::new(), 0usize);
    for &i in &order {
        let path = files[i].path.trim_start_matches('/');
        let (dp, name) = match path.rfind('/') {
            Some(k) => (&path[..k], &path[k + 1..]),
            None => ("", path),
        };
        let d = t.get_dir(&mut map, dp);
        let fi = t.files.len();
        t.files.push(FNode {
            name: name.to_string(),
            full: format!("/{path}"),
            src: i,
            len: files[i].len as i64,
            parent: d,
            inode: 0,
            afid: 0,
            whole_block_raw: false,
            exec: false,
            logical: 0,
            on_disk: 0,
            encoded_len: 0,
            dirent_off: -1,
        });
        t.dirs[d].files.push(fi);
    }
    // ---- executable detection (first 4 bytes)
    for f in t.files.iter_mut() {
        if f.len >= 4 {
            let mut m = [0u8; 4];
            files[f.src].open()?.read_at(0, &mut m)?;
            f.exec = is_exec_magic(&m);
        }
    }
    // ---- inodes
    let mut dirs_pre = Vec::new();
    t.pre_order(0, &mut dirs_pre);
    let mut next_ino = 4u32;
    for &d in &dirs_pre {
        t.dirs[d].inode = next_ino;
        next_ino += 1;
    }
    let mut dirs_post = Vec::new();
    t.post_order(0, &mut dirs_post);
    let mut file_nodes = Vec::new();
    for &d in &dirs_post {
        for f in t.sorted_files(d) {
            t.files[f].inode = next_ino;
            next_ino += 1;
            file_nodes.push(f);
        }
    }
    // ---- afid order
    let sce = t.dirs[0].subdirs.iter().copied().find(|&d| t.dirs[d].name == "sce_sys");
    let mut afid_order: Vec<usize> = Vec::new();
    if let Some(s) = sce {
        let mut v = Vec::new();
        t.files_pre_order(s, &mut v);
        let rank = |f: &FNode| -> i32 {
            if f.full == "/sce_sys/keystone" {
                0
            } else if f.exec {
                1
            } else if f.full == "/sce_sys/pfs-version.dat" {
                3
            } else {
                2
            }
        };
        v.sort_by(|a, b| rank(&t.files[*a]).cmp(&rank(&t.files[*b])).then(t.files[*a].full.cmp(&t.files[*b].full)));
        afid_order.extend(v);
    }
    t.files_entry_order(0, sce, &mut afid_order);
    let empty: Vec<usize> = afid_order.iter().copied().filter(|&f| t.files[f].len == 0).collect();
    afid_order.retain(|&f| t.files[f].len != 0);

    let mut slots: Vec<Option<usize>> = Vec::new();
    let mut afid_logical: Vec<i64> = Vec::new();
    let mut logical = 0i64;
    let mut cur_blk = -1i64;
    let mut in_blk = 0;
    for &f in &afid_order {
        let blk = logical / UBLOCK;
        if blk != cur_blk {
            cur_blk = blk;
            in_blk = 0;
        }
        if in_blk >= if cur_blk == 0 { 28 } else { 30 } {
            afid_logical.push(logical);
            slots.push(None);
            logical += UBLOCK;
            cur_blk = logical / UBLOCK;
            in_blk = 0;
        }
        t.files[f].afid = slots.len() as u32;
        t.files[f].logical = logical;
        slots.push(Some(f));
        afid_logical.push(logical);
        logical += t.files[f].len;
        in_blk += 1;
    }
    let empty_afid = (slots.len() + empty.len() + 1) as u32;
    for &f in &empty {
        t.files[f].afid = empty_afid;
    }
    for &f in &afid_order {
        let fl = &mut t.files[f];
        fl.whole_block_raw = fl.full == "/sce_sys/keystone" || fl.exec;
    }

    // ---- payload rendering
    let total: u64 = afid_order.iter().map(|&f| t.files[f].len as u64).sum();
    p.ctl.begin("Building and compressing the inner image", total);
    let file = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(out).with_context(|| format!("creating {}", out.display()))?;
    let mut w = std::io::BufWriter::with_capacity(8 << 20, &file);
    let mut disk = 0i64;
    let mut encoded: Vec<EncodedBlock> = Vec::new();
    // Three-stage pipeline: a reader thread fills batches (several small files share a batch so
    // every core gets work), an encoder thread compresses each batch in parallel, and this thread
    // lays the results out on disk in afid order. All three stages overlap.
    struct Seg {
        f: usize,
        off: i64,
        len: i64,
        store_raw: bool,
        buf: Vec<u8>,
    }
    type Batch = Vec<Seg>;
    const BATCH_BYTES: usize = 256 * CHUNK;
    let plan: Vec<(usize, i64, usize, bool)> = afid_order.iter().map(|&f| (f, t.files[f].len, t.files[f].src, p.stored || t.files[f].whole_block_raw)).collect();
    let effort = p.effort;
    let ctl = p.ctl;
    std::thread::scope(|scope| -> Result<()> {
        let (raw_tx, raw_rx) = std::sync::mpsc::sync_channel::<Result<Batch>>(1);
        let (enc_tx, enc_rx) = std::sync::mpsc::sync_channel::<Result<(Batch, Vec<Option<kenc::Encoded>>)>>(1);
        let plan = &plan;
        scope.spawn(move || {
            let mut batch: Batch = Vec::new();
            let mut bytes = 0usize;
            for &(f, len, src, store_raw) in plan {
                if cancelled(ctl) {
                    return;
                }
                let reader = match files[src].open() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = raw_tx.send(Err(e));
                        return;
                    }
                };
                let mut done = 0i64;
                while done < len {
                    let take = ((len - done) as usize).min(BATCH_BYTES);
                    let mut buf = vec![0u8; take];
                    if let Err(e) = reader.read_at(done as u64, &mut buf).with_context(|| format!("reading {}", files[src].path)) {
                        let _ = raw_tx.send(Err(e));
                        return;
                    }
                    batch.push(Seg { f, off: done, len, store_raw, buf });
                    bytes += take;
                    done += take as i64;
                    if bytes >= BATCH_BYTES {
                        if raw_tx.send(Ok(std::mem::take(&mut batch))).is_err() {
                            return;
                        }
                        bytes = 0;
                    }
                }
            }
            if !batch.is_empty() {
                let _ = raw_tx.send(Ok(batch));
            }
        });
        scope.spawn(move || {
            for b in raw_rx {
                let msg = b.map(|batch| {
                    let jobs: Vec<(usize, usize)> = batch.iter().enumerate().flat_map(|(si, s)| (0..s.buf.len().div_ceil(CHUNK)).map(move |k| (si, k))).collect();
                    let res: Vec<Option<kenc::Encoded>> = jobs
                        .par_iter()
                        .map(|&(si, k)| {
                            let s = &batch[si];
                            let chunk = &s.buf[k * CHUNK..((k + 1) * CHUNK).min(s.buf.len())];
                            let last = s.off + (k * CHUNK + chunk.len()) as i64 >= s.len;
                            if s.store_raw || last { None } else { kenc::encode(chunk, effort) }
                        })
                        .collect();
                    (batch, res)
                });
                if enc_tx.send(msg).is_err() {
                    return;
                }
            }
        });
        let mut cur_enc = 0i64;
        for msg in enc_rx {
            if cancelled(ctl) {
                bail!("Cancelled");
            }
            let (batch, results) = msg?;
            let mut results = results.into_iter();
            for seg in &batch {
                let f = seg.f;
                let (len, wbr, store_raw) = (seg.len, t.files[f].whole_block_raw, seg.store_raw);
                if seg.off == 0 {
                    if wbr || (store_raw && disk % BLOCK != 0 && len > BLOCK - disk % BLOCK) {
                        let n = round_up(disk, BLOCK);
                        pad(&mut w, n - disk)?;
                        disk = n;
                    }
                    t.files[f].on_disk = disk;
                    cur_enc = 0;
                }
                let flog = t.files[f].logical;
                for (k, chunk) in seg.buf.chunks(CHUNK).enumerate() {
                    let r = results.next().ok_or_else(|| anyhow::anyhow!("internal error: encoder result count mismatch"))?;
                    let lg = flog + seg.off + (k * CHUNK) as i64;
                    let phys = disk + cur_enc;
                    match r {
                        Some(e) => {
                            w.write_all(&e.payload)?;
                            cur_enc += e.payload.len() as i64;
                            encoded.push(EncodedBlock { logical: lg, raw_len: chunk.len() as i32, stored_len: e.payload.len() as i32, is_stored: false, flags: e.flags, first_chunk_len: e.first_chunk_len, physical: phys });
                        }
                        None => {
                            w.write_all(chunk)?;
                            cur_enc += chunk.len() as i64;
                            encoded.push(EncodedBlock { logical: lg, raw_len: chunk.len() as i32, stored_len: chunk.len() as i32, is_stored: true, flags: 0, first_chunk_len: 0, physical: phys });
                        }
                    }
                }
                ctl.add(seg.buf.len() as u64);
                if seg.off + seg.buf.len() as i64 >= len {
                    t.files[f].encoded_len = cur_enc;
                    disk += cur_enc;
                    if wbr {
                        let n = round_up(disk, BLOCK);
                        pad(&mut w, n - disk)?;
                        disk = n;
                    }
                }
            }
        }
        if cancelled(ctl) {
            bail!("Cancelled");
        }
        Ok(())
    })?;
    let data_end = afid_order.iter().map(|&f| t.files[f].logical + t.files[f].len).max().unwrap_or(0);
    for &f in &empty {
        t.files[f].logical = data_end;
    }
    let num13 = round_up(data_end.max(1), UBLOCK) / BLOCK;

    // ---- dirents
    for &d in &dirs_pre {
        let mut de: Vec<(u32, i32, String)> = Vec::new();
        de.push((t.dirs[d].inode, 4, ".".into()));
        let pino = t.dirs[d].parent.map(|p| t.dirs[p].inode).unwrap_or(t.dirs[d].inode);
        de.push((pino, 5, "..".into()));
        for s in t.sorted_subdirs(d) {
            de.push((t.dirs[s].inode, 3, t.dirs[s].name.clone()));
        }
        for f in t.sorted_files(d) {
            de.push((t.files[f].inode, 2, t.files[f].name.clone()));
        }
        let mut off = 0usize;
        let mut pos = std::collections::HashMap::new();
        for (_, _, n) in &de {
            pos.insert(n.clone(), off as i32);
            off += dirent_size(n.len());
        }
        for s in t.dirs[d].subdirs.clone() {
            t.dirs[s].dirent_off = pos[&t.dirs[s].name];
        }
        for f in t.dirs[d].files.clone() {
            t.files[f].dirent_off = pos[&t.files[f].name];
        }
        t.dirs[d].dirents = de;
    }

    // ---- metadata content blocks
    let is_sce_dir = |full: &str| full == "sce_sys" || full.starts_with("sce_sys/");
    let mut inode_flt = Vec::new();
    let mut apr_flt = Vec::new();
    for &d in &dirs_pre {
        if d != 0 {
            let sub = is_sce_dir(&t.dirs[d].full);
            inode_flt.push((flt_hash(&t.dirs[d].full), pack_inode(t.dirs[d].inode, true, sub, 0)));
        }
    }
    for &f in &file_nodes {
        let fl = &t.files[f];
        let app = !fl.full.starts_with("/sce_sys/");
        inode_flt.push((flt_hash(&fl.full), pack_inode(fl.inode, false, !app, fl.afid)));
        if app {
            apr_flt.push((flt_hash(&fl.full), (fl.len as u64 & 0xFF_FFFF_FFFF) | ((fl.afid as u64) << 40)));
        }
    }
    let mut afid_tab: Vec<i32> = vec![(slots.len() + 2) as i32];
    afid_tab.extend(slots.iter().map(|s| s.map(|f| t.files[f].inode as i32).unwrap_or(-1)));
    afid_tab.push(-1);
    afid_tab.push(-1);
    let afid_bytes: Vec<u8> = afid_tab.iter().flat_map(|v| v.to_le_bytes()).collect();
    let mut contents: Vec<Vec<u8>> = vec![
        serialize_dirents(&[
            (1, 2, "inode_flat_path_table".into()),
            (2, 2, "apr_flat_path_table".into()),
            (3, 2, "afid_to_ino_table".into()),
            (t.dirs[0].inode, 3, "uroot".into()),
        ]),
        serialize_flt(inode_flt),
        serialize_flt(apr_flt),
        afid_bytes,
    ];
    for &d in &dirs_pre {
        contents.push(serialize_dirents(&t.dirs[d].dirents));
    }
    let inode_blocks = (4 + dirs_pre.len() + file_nodes.len()).div_ceil(INODES_PER_BLOCK);
    let content_blocks: usize = contents.iter().map(|c| alloc_blocks(c.len())).sum();
    let num16 = (1 + inode_blocks + content_blocks) as i64;
    if num16 & 1 != 0 {
        contents.push(Vec::new());
    }
    let meta_base_block = num13 + META_RESERVE_BLOCKS;
    let ndblock = meta_base_block + num16 + (num16 & 1);
    let mut offsets = Vec::with_capacity(contents.len());
    let mut o = meta_base_block * BLOCK + (1 + inode_blocks as i64) * BLOCK;
    for c in &contents {
        offsets.push(o);
        o += alloc_blocks(c.len()) as i64 * BLOCK;
    }

    // ---- nodes
    struct MetaNode {
        full: String,
        inode: u32,
        is_dir: bool,
        afid: u32,
        logical: u64,
        size: i64,
        mode: u16,
        nlink: u16,
        flags: u32,
        parent: i32,
        dirent: i32,
    }
    let bsize = |i: usize| alloc_blocks(contents[i].len()) as i64 * BLOCK;
    let mut nodes: Vec<MetaNode> = vec![
        MetaNode { full: String::new(), inode: 0, is_dir: true, afid: 0, logical: offsets[0] as u64, size: bsize(0), mode: 16749, nlink: 1, flags: 131088, parent: -1, dirent: -1 },
    ];
    for k in 1..4 {
        nodes.push(MetaNode { full: String::new(), inode: k as u32, is_dir: false, afid: 0, logical: offsets[k] as u64, size: contents[k].len() as i64, mode: 33133, nlink: 1, flags: 131088, parent: -1, dirent: -1 });
    }
    for (i, &d) in dirs_pre.iter().enumerate() {
        let root = d == 0;
        let sc = !root && is_sce_dir(&t.dirs[d].full);
        nodes.push(MetaNode {
            full: String::new(),
            inode: t.dirs[d].inode,
            is_dir: true,
            afid: 0,
            logical: offsets[4 + i] as u64,
            size: bsize(4 + i),
            mode: if sc { 16744 } else { 16749 },
            nlink: (2 + t.dirs[d].subdirs.len() + root as usize) as u16,
            flags: if sc { 131088 } else { 16 },
            parent: if root { -1 } else { t.dirs[t.dirs[d].parent.unwrap()].inode as i32 },
            dirent: if root { -1 } else { t.dirs[d].dirent_off },
        });
    }
    for &f in &file_nodes {
        let fl = &t.files[f];
        let sc = fl.full.starts_with("/sce_sys/");
        nodes.push(MetaNode {
            full: fl.full.clone(),
            inode: fl.inode,
            is_dir: false,
            afid: fl.afid,
            logical: fl.logical as u64,
            size: fl.len,
            mode: if sc { 33128 } else { 33133 },
            nlink: 1,
            flags: 0x10 | if fl.exec { 64 } else { 32 } | if sc { 131072 } else { 0 },
            parent: t.dirs[fl.parent].inode as i32,
            dirent: fl.dirent_off,
        });
    }
    nodes.sort_by_key(|n| n.inode);

    // ---- metadata plaintext
    let all_content: usize = contents.iter().map(|c| alloc_blocks(c.len())).sum();
    let mut meta = vec![0u8; (1 + inode_blocks + all_content) * 65536];
    {
        let sb = &mut meta[..65536];
        sb[0..8].copy_from_slice(&2i64.to_le_bytes());
        sb[8..16].copy_from_slice(&20130315i64.to_le_bytes());
        sb[26] = 1;
        sb[28..30].copy_from_slice(&24u16.to_le_bytes());
        sb[32..36].copy_from_slice(&65536u32.to_le_bytes());
        sb[40..48].copy_from_slice(&1i64.to_le_bytes());
        sb[48..56].copy_from_slice(&(nodes.len() as i64).to_le_bytes());
        sb[56..64].copy_from_slice(&ndblock.to_le_bytes());
        sb[64..72].copy_from_slice(&(inode_blocks as i64).to_le_bytes());
        sb[80..84].copy_from_slice(&65536u32.to_le_bytes());
        sb[84..88].copy_from_slice(&16u32.to_le_bytes());
        sb[88..92].copy_from_slice(&65536u32.to_le_bytes());
        sb[96..100].copy_from_slice(&65536u32.to_le_bytes());
        for i in 0..4 {
            sb[104 + i * 8..112 + i * 8].copy_from_slice(&p.ts_sec.to_le_bytes());
            sb[136 + i * 4..140 + i * 4].copy_from_slice(&p.ts_nsec.to_le_bytes());
        }
        sb[176..184].copy_from_slice(&1i64.to_le_bytes());
        sb[216..224].copy_from_slice(&(meta_base_block + 1).to_le_bytes());
        sb[872] = 1;
    }
    for (i, n) in nodes.iter().enumerate() {
        let off = (1 + i / INODES_PER_BLOCK) * 65536 + (i % INODES_PER_BLOCK) * INODE_SIZE;
        let d = &mut meta[off..off + INODE_SIZE];
        d[0..2].copy_from_slice(&n.mode.to_le_bytes());
        d[2..4].copy_from_slice(&n.nlink.to_le_bytes());
        d[4..8].copy_from_slice(&n.flags.to_le_bytes());
        d[8..16].copy_from_slice(&n.size.to_le_bytes());
        d[16..24].copy_from_slice(&n.size.to_le_bytes());
        for k in 0..4 {
            d[24 + k * 8..32 + k * 8].copy_from_slice(&p.ts_sec.to_le_bytes());
            d[56 + k * 4..60 + k * 4].copy_from_slice(&p.ts_nsec.to_le_bytes());
        }
        d[96..104].copy_from_slice(&n.logical.to_le_bytes());
        let af: i32 = if n.parent < 0 || n.is_dir { -1 } else { n.afid as i32 };
        d[104..108].copy_from_slice(&af.to_le_bytes());
        d[108..112].copy_from_slice(&n.parent.to_le_bytes());
        d[112..116].copy_from_slice(&n.dirent.to_le_bytes());
    }
    let mut o = (1 + inode_blocks) * 65536;
    for c in &contents {
        meta[o..o + c.len()].copy_from_slice(c);
        o += alloc_blocks(c.len()) * 65536;
    }

    // ---- block info table
    let bi = {
        let n = ((data_end & 0xFFFF) * 4) as u32;
        let x = 2621436u32.wrapping_sub(n) & 0xFF_FFFF;
        let val = ((x & 0xFF) << 16) | (x & 0xFF00) | ((x >> 16) & 0xFF);
        let mut a = [0u8; 32];
        for (k, v) in [16580391u32, 16580391, 16580391, val].iter().enumerate() {
            a[k * 8..k * 8 + 4].copy_from_slice(&v.to_le_bytes());
            a[k * 8 + 4..k * 8 + 8].copy_from_slice(&4194307u32.to_le_bytes());
        }
        a
    };
    let n = round_up(disk, BLOCK);
    pad(&mut w, n - disk)?;
    disk = n;
    let block_info_on_disk = disk;
    w.write_all(&bi)?;
    disk += bi.len() as i64;
    let (container, meta_blocks) = pfsv3_write(&meta, 262144, p.level, !p.stored, p.effort);
    let n = round_up(disk, BLOCK);
    pad(&mut w, n - disk)?;
    disk = n;
    let metadata_on_disk = disk;
    w.write_all(&container)?;
    disk += container.len() as i64;
    w.flush()?;
    drop(w);
    file.set_len(disk as u64)?;

    let meta_base_logical = ndblock * BLOCK - meta.len() as i64;
    let inner_content_inodes = nodes.iter().filter(|n| n.parent >= 0).count();
    let app_file_count = file_nodes.iter().filter(|&&f| !t.files[f].full.starts_with("/sce_sys/")).count();
    let placements = afid_order
        .iter()
        .map(|&f| {
            let fl = &t.files[f];
            Placement { afid: fl.afid, on_disk: fl.on_disk, logical: fl.logical, on_disk_size: fl.encoded_len, size: fl.len }
        })
        .collect();
    let raw_bytes = encoded.iter().map(|b| b.raw_len as u64).sum();
    let encoded_bytes = encoded.iter().map(|b| b.stored_len as u64).sum();
    let kraken_blocks = encoded.iter().filter(|b| !b.is_stored).count();
    let stored_blocks = encoded.len() - kraken_blocks;
    let _ = afid_logical;
    Ok(InnerResult {
        image_len: disk,
        encoded,
        meta_blocks,
        meta_data_offset: u32::from_le_bytes(container[170..174].try_into().unwrap()) as i64,
        nodes: nodes
            .iter()
            .map(|n| NodeInfo { full_path: n.full.clone(), inode: n.inode, is_dir: n.is_dir, afid: n.afid, size: n.size, parent: n.parent })
            .collect(),
        ndblock,
        meta_base_logical,
        data_end_logical: data_end,
        block_info_on_disk,
        metadata_on_disk,
        placements,
        inode_count: nodes.len(),
        inner_content_inodes,
        app_file_count,
        raw_bytes,
        encoded_bytes,
        kraken_blocks,
        stored_blocks,
    })
}

fn pad(w: &mut impl Write, n: i64) -> Result<()> {
    if n > 0 {
        w.write_all(&vec![0u8; n as usize])?;
    }
    Ok(())
}

fn pack_inode(inode: u32, is_dir: bool, subtree: bool, afid: u32) -> u64 {
    let mut v = inode as u64 & 0xFF_FFFF;
    if is_dir {
        v |= 0x4000_0000;
    }
    if subtree {
        v |= 0x8000_0000;
    }
    v | ((if is_dir { 0xFF_FFFF } else { afid as u64 }) << 40)
}

// ------------------------------------------------------------------ PFSv3 metadata container

const GIT_HASH: [u8; 20] = [0x23, 0x98, 0x7d, 0x16, 0xc9, 0x20, 0x9a, 0xc7, 0x28, 0x37, 0x19, 0x32, 0x7e, 0x0f, 0x50, 0x6b, 0xbc, 0xf4, 0x59, 0xf4];
const SHUFFLE: [u8; 64] = [
    0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x08, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x06, 0x02, 0x02, 0x04, 0x00, 0x00, 0x01, 0x01, 0x06, 0x01, 0x01, 0x06,
    0x00, 0x00, 0x04, 0x04, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
];

fn align(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// ProsperoPfsv3Writer.WriteCompressed / WriteStored (stored == every block kept raw).
pub fn pfsv3_write(payload: &[u8], block: usize, level: u8, compress: bool, effort: Effort) -> (Vec<u8>, Vec<MetaBlock>) {
    let n = if payload.is_empty() { 1 } else { payload.len().div_ceil(block) };
    let pieces: Vec<&[u8]> = (0..n).map(|i| &payload[(i * block).min(payload.len())..((i + 1) * block).min(payload.len())]).collect();
    let enc: Vec<Option<kenc::Encoded>> = pieces
        .par_iter()
        .map(|p| if compress && !p.is_empty() { kenc::encode(p, effort).filter(|e| e.payload.len() < p.len()) } else { None })
        .collect();
    let mut blocks = Vec::with_capacity(n);
    let mut datas: Vec<&[u8]> = Vec::with_capacity(n);
    for (p, e) in pieces.iter().zip(enc.iter()) {
        match e {
            Some(e) => {
                blocks.push(MetaBlock { compressed: e.payload.len() as i32, uncompressed: p.len() as i32, multi_chunk: e.flags == 34, first_chunk: e.first_chunk_len, flags: e.flags });
                datas.push(&e.payload);
            }
            None => {
                blocks.push(MetaBlock { compressed: p.len() as i32, uncompressed: p.len() as i32, multi_chunk: false, first_chunk: 0, flags: 0 });
                datas.push(p);
            }
        }
    }
    let data_total: usize = datas.iter().map(|d| d.len()).sum();
    let s_boundary = (n + 1) * 16;
    let s_hash = n * 32;
    let s_5 = n * 16;
    let o1 = 184;
    let o2 = align(o1 + GIT_HASH.len(), 8);
    let o3 = align(o2 + SHUFFLE.len(), 8);
    let o4 = align(o3 + s_boundary, 8);
    let o5 = align(o4 + s_hash, 8);
    let o6 = align(o5 + s_5, 8);
    let o7 = align(o6, 1024);
    let total = o7 + data_total;
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&1129530960u32.to_le_bytes());
    v[4..6].copy_from_slice(&3u16.to_le_bytes());
    v[6..8].copy_from_slice(&7u16.to_le_bytes());
    v[8..12].copy_from_slice(&(block as u32).to_le_bytes());
    v[12..16].copy_from_slice(&2050u32.to_le_bytes());
    let param = 2u64 | ((level as u64) << 8) | 0x120000;
    v[16..24].copy_from_slice(&param.to_le_bytes());
    v[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    v[32..40].copy_from_slice(&(total as u64).to_le_bytes());
    let dir = [(1u16, o1, GIT_HASH.len()), (2, o2, SHUFFLE.len()), (3, o3, s_boundary), (4, o4, s_hash), (5, o5, s_5), (6, o6, 0), (7, o7, data_total)];
    for (i, (id, off, size)) in dir.iter().enumerate() {
        let e = 72 + i * 16;
        v[e..e + 2].copy_from_slice(&id.to_le_bytes());
        v[e + 2..e + 6].copy_from_slice(&(*off as u32).to_le_bytes());
        v[e + 10..e + 14].copy_from_slice(&(*size as u32).to_le_bytes());
    }
    v[o1..o1 + 20].copy_from_slice(&GIT_HASH);
    v[o2..o2 + 64].copy_from_slice(&SHUFFLE);
    let half = block / 2;
    let (mut coff, mut uoff) = (0u64, 0u64);
    for k in 0..n {
        let b = blocks[k];
        let dl = datas[k].len();
        let (fl, hint) = if enc[k].is_some() {
            (b.flags as u64, ((if b.multi_chunk { b.first_chunk } else { dl as i32 }) - 1).clamp(0, 131071) as u64)
        } else {
            (0xC | if b.uncompressed as usize > half { 192 } else { 0 }, (b.uncompressed - 1).clamp(0, 131071) as u64)
        };
        let e = o3 + k * 16;
        v[e..e + 8].copy_from_slice(&(coff | (fl << 48)).to_le_bytes());
        v[e + 8..e + 16].copy_from_slice(&(uoff | (hint << 44)).to_le_bytes());
        let h = sha3_256(pieces[k]);
        v[o4 + k * 32..o4 + k * 32 + 32].copy_from_slice(&h);
        v[o7 + coff as usize..o7 + coff as usize + dl].copy_from_slice(datas[k]);
        coff += dl as u64;
        uoff += b.uncompressed as u64;
    }
    let e = o3 + n * 16;
    v[e..e + 8].copy_from_slice(&(data_total as u64).to_le_bytes());
    v[e + 8..e + 16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    // file digest
    let mut d = Vec::with_capacity(32 + 64 + s_boundary + s_hash);
    let mut hdr = [0u8; 32];
    hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    hdr[4..12].copy_from_slice(&v[8..16]);
    hdr[16..32].copy_from_slice(&v[16..32]);
    d.extend_from_slice(&hdr);
    d.extend_from_slice(&v[o2..o2 + 64]);
    d.extend_from_slice(&v[o3..o3 + s_boundary]);
    d.extend_from_slice(&v[o4..o4 + s_hash]);
    let fd = sha3_256(&d);
    v[40..72].copy_from_slice(&fd);
    (v, blocks)
}

#[cfg(test)]
mod tests {
    #[test]
    fn hash_matches_known_layout() {
        // case-insensitive and leading slash agnostic
        assert_eq!(super::flt_hash("/sce_sys/keystone"), super::flt_hash("SCE_SYS/KEYSTONE"));
    }
}

