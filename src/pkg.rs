//! Structural PS5 package reader (FIH / LIH / bare CNT).
//!
//! Ported from ProsperoPkgTool.Containers.ProsperoPackageReader.

use anyhow::{Context, Result, bail};
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use crate::util::{be16, be32, be64, le16, le32, le64};

pub const CNT_HEADER_SIZE: usize = 1440;
pub const REGION: u64 = 0x10000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    FinalizedDebug,
    FinalizedRetail,
    FinalizedPatchDebug,
    MetadataContainer,
}

impl fmt::Display for PackageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Debug, Clone)]
pub struct FihHeader {
    pub signed_byte: u8,
    pub format_version: u16,
    pub pfs_offset: u64,
    pub pfs_size: u64,
    pub cnt_offset: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LihHeader {
    pub format_version: u16,
    pub lih_size: u32,
    pub fih_offset: u64,
    pub fih_size: u64,
    pub cnt_offset: u64,
    pub cnt_size: u64,
    pub si_offset: u64,
    pub si_size: u64,
    pub package_size: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CntHeader {
    pub version: u16,
    pub flags: u16,
    pub unk0c: u32,
    pub entry_count: u32,
    pub sc_entry_count: u16,
    pub entry_count2: u16,
    pub entry_table_offset: u32,
    pub main_ent_data_size: u32,
    pub body_offset: u64,
    pub body_size: u64,
    pub content_id: String,
    pub drm_type: u32,
    pub content_type: u32,
    pub content_flags: u32,
}

#[derive(Debug, Clone)]
pub struct CntEntry {
    pub id: u32,
    pub name_offset: u32,
    pub flags1: u32,
    pub flags2: u32,
    pub data_offset: u32,
    pub data_size: u32,
    pub name: Option<String>,
}

impl CntEntry {
    pub fn is_encrypted(&self) -> bool {
        self.flags1 & 0x8000_0000 != 0
    }
    pub fn key_index(&self) -> u32 {
        (self.flags2 >> 12) & 0xF
    }
    pub fn display_name(&self) -> String {
        if let Some(n) = &self.name {
            return n.clone();
        }
        match self.id {
            1 => "digests",
            16 => "entry-keys",
            32 => "image-key",
            128 => "general-digests",
            256 => "metas",
            512 => "entry-names",
            1034 => "imagedigs.dat",
            4097 => "playgo-chunk.dat",
            4608 => "icon0.png",
            4640 => "pic0.png",
            4672 => "snd0.at9",
            4736 => "icon0.dds",
            4768 => "pic0.dds",
            4800 => "pic1.dds",
            8192 => "param.json",
            8208 => "playgo-hash-table.dat",
            8209 => "playgo-ficm.dat",
            8288 => "pic2.dds",
            _ => "(unnamed)",
        }
        .to_string()
    }
    /// The `sce_sys/...` path the GUI uses for well-known entries.
    pub fn content_path(&self) -> Option<&'static str> {
        Some(match self.id {
            1026 => "sce_sys/nptitle.dat",
            1027 => "sce_sys/npbind.dat",
            1034 => "sce_sys/imagedigs.dat",
            4096 => "sce_sys/param.sfo",
            4097 => "sce_sys/playgo-chunk.dat",
            4608 => "sce_sys/icon0.png",
            4640 => "sce_sys/pic0.png",
            4672 => "sce_sys/snd0.at9",
            4736 => "sce_sys/icon0.dds",
            4768 => "sce_sys/pic0.dds",
            4800 => "sce_sys/pic1.dds",
            5248 => "sce_sys/trophy2/trophy00.ucp",
            5280 => "sce_sys/uds/uds00.ucp",
            8192 => "sce_sys/param.json",
            8208 => "sce_sys/playgo-hash-table.dat",
            8209 => "sce_sys/playgo-ficm.dat",
            8224 => "sce_sys/uds/npbind.dat",
            8225 => "sce_sys/trophy2/npbind.dat",
            8288 => "sce_sys/pic2.dds",
            _ => return None,
        })
    }
    pub fn output_name(&self) -> String {
        if let Some(p) = self.content_path() {
            return p.to_string();
        }
        if let Some(n) = &self.name {
            if !n.trim().is_empty() {
                return n.clone();
            }
        }
        let d = self.display_name();
        if d != "(unnamed)" {
            return d;
        }
        format!("entry_0x{:04X}.bin", self.id)
    }
    pub fn meta_row(&self) -> [u8; 32] {
        let mut r = [0u8; 32];
        r[0..4].copy_from_slice(&self.id.to_be_bytes());
        r[4..8].copy_from_slice(&self.name_offset.to_be_bytes());
        r[8..12].copy_from_slice(&self.flags1.to_be_bytes());
        r[12..16].copy_from_slice(&self.flags2.to_be_bytes());
        r[16..20].copy_from_slice(&self.data_offset.to_be_bytes());
        r[20..24].copy_from_slice(&self.data_size.to_be_bytes());
        r
    }
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub name: &'static str,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Issue {
    pub code: &'static str,
    pub message: String,
    pub is_error: bool,
}

pub struct Package {
    #[allow(dead_code)]
    pub path: PathBuf,
    pub file: File,
    pub file_size: u64,
    pub kind: PackageKind,
    pub fih: Option<FihHeader>,
    pub lih: Option<LihHeader>,
    pub cnt: CntHeader,
    pub entries: Vec<CntEntry>,
    pub segments: Vec<Segment>,
    pub issues: Vec<Issue>,
}

fn err(code: &'static str, msg: impl Into<String>) -> Issue {
    Issue { code, message: msg.into(), is_error: true }
}

fn range_within(offset: u64, size: u64, file_size: u64) -> bool {
    offset <= file_size && size <= file_size - offset
}

fn read_ascii(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}

impl Package {
    pub fn open(path: &Path) -> Result<Package> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let file_size = file.metadata()?.len();
        if file_size < 4 {
            bail!("File is too small to contain a PS5 package header.");
        }
        let mut magic = [0u8; 4];
        crate::util::read_at(&file, 0, &mut magic)?;
        let mut pkg = Package {
            path: path.to_path_buf(),
            file,
            file_size,
            kind: PackageKind::MetadataContainer,
            fih: None,
            lih: None,
            cnt: CntHeader {
                version: 0,
                flags: 0,
                unk0c: 0,
                entry_count: 0,
                sc_entry_count: 0,
                entry_count2: 0,
                entry_table_offset: 0,
                main_ent_data_size: 0,
                body_offset: 0,
                body_size: 0,
                content_id: String::new(),
                drm_type: 0,
                content_type: 0,
                content_flags: 0,
            },
            entries: Vec::new(),
            segments: Vec::new(),
            issues: Vec::new(),
        };
        match &magic {
            b"\x7fFIH" => pkg.read_finalized()?,
            b"\x7fLIH" => pkg.read_patch()?,
            b"\x7fCNT" => pkg.read_metadata()?,
            _ => bail!("Unknown package magic; expected FIH, LIH, or CNT."),
        }
        Ok(pkg)
    }

    pub fn is_valid(&self) -> bool {
        self.issues.iter().all(|i| !i.is_error)
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        crate::util::read_at(&self.file, offset, buf)
    }

    fn read_vec(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; len];
        self.read_at(offset, &mut v)?;
        Ok(v)
    }

    fn read_finalized(&mut self) -> Result<()> {
        if self.file_size < REGION {
            bail!("Finalized image is smaller than the 0x10000-byte FIH region.");
        }
        let h = self.read_vec(0, 256)?;
        let sb = h[5];
        self.kind = match sb {
            0 => PackageKind::FinalizedDebug,
            0x80 => PackageKind::FinalizedRetail,
            _ => bail!("Unsupported FIH signed byte 0x{sb:02X}."),
        };
        let fih = FihHeader {
            signed_byte: sb,
            format_version: le16(&h, 6),
            pfs_offset: le64(&h, 16),
            pfs_size: le64(&h, 24),
            cnt_offset: le64(&h, 88),
        };
        let fs = self.file_size;
        if fih.format_version != 3 {
            self.issues.push(err("FIH_VERSION", format!("FIH format version is {}; expected 3.", fih.format_version)));
        }
        if fih.pfs_offset != REGION {
            self.issues.push(err("PFS_OFFSET", format!("PFS starts at 0x{:X}; expected 0x10000.", fih.pfs_offset)));
        }
        let pfs_ok = range_within(fih.pfs_offset, fih.pfs_size, fs);
        if !pfs_ok {
            self.issues.push(err("PFS_RANGE", "PFS segment lies outside the package."));
        }
        if fih.cnt_offset > fs.saturating_sub(CNT_HEADER_SIZE as u64) {
            bail!("Embedded CNT header lies outside the package.");
        }
        if pfs_ok && fih.pfs_offset + fih.pfs_size != fih.cnt_offset {
            self.issues.push(err("SEGMENT_GAP", "PFS end does not equal the embedded CNT offset."));
        }
        let cnt_off = fih.cnt_offset;
        self.cnt = self.read_cnt_header(cnt_off)?;
        let logical = self.read_cnt_entries(cnt_off)?;
        let mut sc_size = logical.div_ceil(REGION) * REGION;
        if !range_within(cnt_off, sc_size, fs) {
            self.issues.push(err("CNT_RANGE", "Aligned embedded CNT segment lies outside the package."));
            sc_size = fs.saturating_sub(cnt_off);
        }
        let si_off = cnt_off + sc_size;
        let si_size = fs.saturating_sub(si_off);
        if si_size >= 4 {
            let m = self.read_vec(si_off, 4)?;
            if m != b"PK\x03\x04" {
                self.issues.push(Issue {
                    code: "SI_MAGIC",
                    message: "Trailing SI segment does not begin with a ZIP local-file header.".into(),
                    is_error: false,
                });
            }
        } else if si_size > 0 {
            self.issues.push(err("SI_RANGE", "Trailing SI segment is too small to contain a ZIP header."));
        } else {
            self.issues.push(Issue {
                code: "SI_MISSING",
                message: "Finalized image has no trailing SI segment.".into(),
                is_error: false,
            });
        }
        let (po, ps) = if pfs_ok { (fih.pfs_offset, fih.pfs_size) } else { (0, 0) };
        self.segments = vec![
            Segment { name: "FIH", offset: 0, size: REGION },
            Segment { name: "PFS", offset: po, size: ps },
            Segment { name: "SC", offset: cnt_off, size: sc_size },
            Segment { name: "SI", offset: si_off, size: si_size },
        ];
        self.fih = Some(fih);
        Ok(())
    }

    fn read_patch(&mut self) -> Result<()> {
        if self.file_size < REGION {
            bail!("Patch image is smaller than the 0x10000-byte LIH region.");
        }
        let a = self.read_vec(0, 80)?;
        let lih = LihHeader {
            format_version: le16(&a, 6),
            fih_offset: le32(&a, 16) as u64,
            package_size: le64(&a, 24),
            lih_size: le64(&a, 32) as u32,
            fih_size: le64(&a, 40),
            cnt_offset: le64(&a, 48),
            cnt_size: le64(&a, 56),
            si_offset: le64(&a, 64),
            si_size: le64(&a, 72),
        };
        let fs = self.file_size;
        if lih.format_version != 1 {
            self.issues.push(err("LIH_VERSION", format!("LIH format version is {}; expected 1.", lih.format_version)));
        }
        if le64(&a, 32) != REGION || lih.fih_offset != le64(&a, 32) {
            self.issues.push(err("LIH_FIH_OFFSET", "LIH does not place the FIH immediately after its 0x10000-byte region."));
        }
        if !range_within(lih.fih_offset, lih.fih_size, fs) {
            bail!("LIH FIH segment lies outside the package.");
        }
        if lih.package_size != fs {
            self.issues.push(err("LIH_PACKAGE_SIZE", "LIH package size does not match the physical file length."));
        }
        if !range_within(lih.cnt_offset, lih.cnt_size, fs) {
            bail!("LIH SC/CNT segment lies outside the package.");
        }
        if !range_within(lih.si_offset, lih.si_size, fs) {
            bail!("LIH SI segment lies outside the package.");
        }
        let fih_end = lih.fih_offset + lih.fih_size;
        if lih.cnt_offset < fih_end {
            bail!("LIH SC/CNT begins before the end of FIH.");
        }
        let pfs_size = lih.cnt_offset - fih_end;
        if lih.si_offset != lih.cnt_offset + lih.cnt_size {
            self.issues.push(err("LIH_SEGMENT_GAP", "LIH SI offset does not immediately follow SC/CNT."));
        }
        if lih.si_offset + lih.si_size != fs {
            self.issues.push(err("LIH_SI_SIZE", "LIH SI segment does not end at the physical package length."));
        }
        let fh = self.read_vec(lih.fih_offset, 8)?;
        if &fh[..4] != b"\x7fFIH" {
            bail!("LIH FIH segment does not begin with FIH magic.");
        }
        if fh[5] != 0 {
            bail!("Unsupported patch FIH signed byte 0x{:02X}; only observed debug patches are supported structurally.", fh[5]);
        }
        self.kind = PackageKind::FinalizedPatchDebug;
        self.cnt = self.read_cnt_header(lih.cnt_offset)?;
        let logical = self.read_cnt_entries(lih.cnt_offset)?;
        if logical > lih.cnt_size {
            self.issues.push(err("CNT_RANGE", "CNT entry payloads extend beyond the LIH SC/CNT segment."));
        }
        if lih.si_size >= 4 {
            let m = self.read_vec(lih.si_offset, 4)?;
            if m != b"PK\x03\x04" {
                self.issues.push(Issue {
                    code: "SI_MAGIC",
                    message: "LIH SI segment does not begin with a ZIP local-file header.".into(),
                    is_error: false,
                });
            }
        }
        self.segments = vec![
            Segment { name: "LIH", offset: 0, size: lih.lih_size as u64 },
            Segment { name: "FIH", offset: lih.fih_offset, size: lih.fih_size },
            Segment { name: "PFS", offset: fih_end, size: pfs_size },
            Segment { name: "SC", offset: lih.cnt_offset, size: lih.cnt_size },
            Segment { name: "SI", offset: lih.si_offset, size: lih.si_size },
        ];
        self.fih = Some(FihHeader {
            signed_byte: fh[5],
            format_version: le16(&fh, 6),
            pfs_offset: fih_end,
            pfs_size,
            cnt_offset: lih.cnt_offset,
        });
        self.lih = Some(lih);
        Ok(())
    }

    fn read_metadata(&mut self) -> Result<()> {
        self.cnt = self.read_cnt_header(0)?;
        if (self.cnt.entry_table_offset as usize) < CNT_HEADER_SIZE {
            self.issues.push(err("ENTRY_TABLE_OFFSET", "CNT entry table overlaps the fixed header."));
        }
        let logical = self.read_cnt_entries(0)?;
        if logical > self.file_size {
            self.issues.push(err("CNT_RANGE", "CNT body lies outside the file."));
        }
        self.kind = PackageKind::MetadataContainer;
        self.segments = vec![Segment { name: "CNT", offset: 0, size: self.file_size }];
        Ok(())
    }

    fn read_cnt_header(&self, offset: u64) -> Result<CntHeader> {
        if !range_within(offset, CNT_HEADER_SIZE as u64, self.file_size) {
            bail!("CNT header lies outside the package.");
        }
        let a = self.read_vec(offset, CNT_HEADER_SIZE)?;
        if &a[..4] != b"\x7fCNT" {
            bail!("Embedded container does not have CNT magic.");
        }
        Ok(CntHeader {
            version: be16(&a, 4),
            flags: be16(&a, 6),
            unk0c: be32(&a, 12),
            entry_count: be32(&a, 16),
            sc_entry_count: be16(&a, 20),
            entry_count2: be16(&a, 22),
            entry_table_offset: be32(&a, 24),
            main_ent_data_size: be32(&a, 28),
            body_offset: be64(&a, 32),
            body_size: be64(&a, 40),
            content_id: read_ascii(&a[64..100]),
            drm_type: be32(&a, 112),
            content_type: be32(&a, 116),
            content_flags: be32(&a, 120),
        })
    }

    /// Reads the CNT entry table; returns the logical CNT size (end of the furthest payload).
    fn read_cnt_entries(&mut self, cnt_offset: u64) -> Result<u64> {
        let avail = self.file_size.saturating_sub(cnt_offset);
        let count = self.cnt.entry_count;
        if count > 65536 {
            self.issues.push(err("ENTRY_COUNT", format!("CNT entry count {count} exceeds the safety limit.")));
            return Ok(avail.min(CNT_HEADER_SIZE as u64));
        }
        let tbl_size = count as u64 * 32;
        let tbl_off = self.cnt.entry_table_offset as u64;
        if !range_within(tbl_off, tbl_size, avail) {
            self.issues.push(err("ENTRY_TABLE_RANGE", "CNT entry table lies outside the container."));
            return Ok(avail.min(CNT_HEADER_SIZE as u64));
        }
        let tbl = self.read_vec(cnt_offset + tbl_off, tbl_size as usize)?;
        let mut logical = CNT_HEADER_SIZE as u64;
        let mut list = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let r = &tbl[i * 32..i * 32 + 32];
            let e = CntEntry {
                id: be32(r, 0),
                name_offset: be32(r, 4),
                flags1: be32(r, 8),
                flags2: be32(r, 12),
                data_offset: be32(r, 16),
                data_size: be32(r, 20),
                name: None,
            };
            if !range_within(e.data_offset as u64, e.data_size as u64, avail) {
                self.issues.push(err("ENTRY_DATA_RANGE", format!("CNT entry 0x{:08X} data lies outside the container.", e.id)));
            } else {
                logical = logical.max(e.data_offset as u64 + e.data_size as u64);
            }
            list.push(e);
        }
        if let Some(names) = list.iter().find(|e| e.id == 512).cloned() {
            if names.data_size != 0
                && names.data_size <= 16 * 1024 * 1024
                && range_within(names.data_offset as u64, names.data_size as u64, avail)
            {
                let blob = self.read_vec(cnt_offset + names.data_offset as u64, names.data_size as usize)?;
                for e in list.iter_mut() {
                    if e.name_offset != u32::MAX && (e.name_offset as usize) < blob.len() {
                        let s = &blob[e.name_offset as usize..];
                        match s.iter().position(|&c| c == 0) {
                            None => self.issues.push(err("ENTRY_NAME", format!("CNT entry 0x{:08X} name is not NUL-terminated.", e.id))),
                            Some(n) => {
                                let t = String::from_utf8_lossy(&s[..n]).into_owned();
                                e.name = if t.is_empty() { None } else { Some(t) };
                            }
                        }
                    }
                }
            }
        }
        self.entries = list;
        Ok(logical)
    }

    pub fn find_entry(&self, id: u32) -> Option<&CntEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    fn cnt_base(&self) -> u64 {
        self.fih.as_ref().map(|f| f.cnt_offset).unwrap_or(0)
    }

    /// Raw (possibly encrypted) bytes of a CNT entry.
    pub fn read_entry_raw(&self, e: &CntEntry, len: Option<u64>) -> Result<Vec<u8>> {
        let off = self.cnt_base() + e.data_offset as u64;
        let n = len.unwrap_or(e.data_size as u64);
        if !range_within(off, n, self.file_size) {
            bail!("CNT entry 0x{:08X} is outside the package.", e.id);
        }
        self.read_vec(off, n as usize)
    }

    /// Plaintext bytes of a CNT entry, decrypting protected entries with the passcode.
    pub fn read_entry(&self, e: &CntEntry, passcode: Option<&str>) -> Result<Vec<u8>> {
        if !e.is_encrypted() {
            return self.read_entry_raw(e, None);
        }
        let pass = passcode.unwrap_or(crate::crypto::DEFAULT_PASSCODE);
        if pass.len() != 32 {
            bail!("CNT entry 0x{:08X} is encrypted and needs the 32-character passcode.", e.id);
        }
        if self.cnt.content_id.trim().is_empty() {
            bail!("CNT entry 0x{:08X} is encrypted but the package content id is unavailable.", e.id);
        }
        let padded = (e.data_size as u64 + 15) & !15;
        let raw = self.read_entry_raw(e, Some(padded))?;
        let meta = e.meta_row();
        for publisher in [true, false] {
            let Ok(plain) = crate::crypto::entry_decrypt(&raw, &meta, &self.cnt.content_id, pass, e.key_index(), publisher) else {
                continue;
            };
            if plain.len() >= e.data_size as usize && recognized_protected(e.id, &plain) {
                let mut p = plain;
                p.truncate(e.data_size as usize);
                return Ok(p);
            }
        }
        bail!(
            "CNT entry 0x{:08X} is encrypted and could not be decrypted with the supplied passcode, or it uses an encryption profile this build does not support yet.",
            e.id
        )
    }

    pub fn category(&self) -> (&'static str, &'static str) {
        match self.cnt.content_type {
            32 => ("BaseGame", "PubCmdConfirmed"),
            33 => ("Dlc", "Hypothesis"),
            _ => ("Unknown", "Unknown"),
        }
    }
}

fn recognized_protected(id: u32, p: &[u8]) -> bool {
    match id {
        1026 => p.len() >= 4 && &p[..4] == b"NPTD",
        1027 | 8224 | 8225 => p.len() >= 4 && p[..4] == [0xD2, 0x94, 0xA0, 0x18],
        _ => true,
    }
}
