//! What a debug package needs before the console will start the game, beyond the original
//! ProsperoPkgTool layout: the debug license entries, a launch-safe `param.json`, a PlayGo
//! scenario, and leaving stale packaging leftovers out.
//!
//! Learned from PS5Upload (github.com/phantomptr/ps5upload, GPL-3.0-or-later,
//! `engine/crates/ps5upload-fpkg`: `license.rs`, `cnt_write.rs`, `source.rs`, `sdk_rules.rs`),
//! whose packages were checked on hardware; this is an independent implementation of the same
//! rules. The debug RIF keys are the well-known ones every fake-package tool carries.

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

// ------------------------------------------------------------------ debug license

/// AES-128 key of the encrypted block in a debug `license.dat`.
const RIF_DEBUG_KEY: [u8; 16] = [
    0x96, 0xc2, 0x26, 0x8d, 0x69, 0x26, 0x1c, 0x8b, 0x1e, 0x3b, 0x6b, 0xff, 0x2f, 0xe0, 0x4e, 0x12,
];

/// Debug RIF signing key (RSA-2048), modulus.
const DEBUG_RIF_MODULUS: [u8; 256] = [
    0xc2, 0xd2, 0x44, 0xbc, 0xdd, 0x84, 0x3f, 0xd9, 0xc5, 0x22, 0xaf, 0xf7, 0xfc, 0x88, 0x8a, 0x33,
    0x80, 0xed, 0x8e, 0xe2, 0xcc, 0x81, 0xf7, 0xec, 0xf8, 0x1c, 0x79, 0xbf, 0x02, 0xbb, 0x12, 0x8e,
    0x61, 0x68, 0x29, 0x1b, 0x15, 0xb6, 0x5e, 0xc6, 0xf8, 0xbf, 0x5a, 0xe0, 0x3b, 0x6a, 0x6c, 0xd9,
    0xd6, 0xf5, 0x75, 0xab, 0xa0, 0x6f, 0x34, 0x81, 0x34, 0x9a, 0x5b, 0xad, 0xed, 0x31, 0xe3, 0xc6,
    0xea, 0x1a, 0xd1, 0x13, 0x22, 0xbb, 0xb3, 0xda, 0xb3, 0xb2, 0x53, 0xbd, 0x45, 0x79, 0x87, 0xad,
    0x0a, 0x01, 0x72, 0x18, 0x10, 0x29, 0x49, 0xf4, 0x41, 0x7f, 0xd6, 0x47, 0x0c, 0x72, 0x92, 0x9e,
    0xe9, 0xbb, 0x95, 0xa9, 0x5d, 0x79, 0xeb, 0xe4, 0x30, 0x76, 0x90, 0x45, 0x4b, 0x9d, 0x9c, 0xcf,
    0x92, 0x03, 0x60, 0x8c, 0x4b, 0x6c, 0xb3, 0x7a, 0x3a, 0x05, 0x39, 0xa0, 0x66, 0xa9, 0x35, 0xcf,
    0xb9, 0xfa, 0xad, 0x9c, 0xab, 0xeb, 0xe4, 0x6a, 0x8c, 0xe9, 0x3b, 0xcc, 0x72, 0x12, 0x62, 0x63,
    0xbd, 0x80, 0xc4, 0xee, 0x37, 0x2b, 0x32, 0x03, 0xa3, 0x09, 0xf7, 0xa0, 0x61, 0x57, 0xad, 0x0d,
    0xcf, 0x15, 0x98, 0x9e, 0x4e, 0x49, 0xf8, 0xb5, 0xa3, 0x5c, 0x27, 0xee, 0x45, 0x04, 0xea, 0xe4,
    0x4b, 0xbc, 0x8f, 0x87, 0xed, 0x19, 0x1e, 0x46, 0x75, 0x63, 0xc4, 0x5b, 0xd5, 0xbc, 0x09, 0x2f,
    0x02, 0x73, 0x19, 0x3c, 0x58, 0x55, 0x49, 0x66, 0x4c, 0x11, 0xec, 0x0f, 0x09, 0xfa, 0xa5, 0x56,
    0x0a, 0x5a, 0x63, 0x56, 0xad, 0xa0, 0x0d, 0x86, 0x08, 0xc1, 0xe6, 0xb6, 0x13, 0x22, 0x49, 0x2f,
    0x7c, 0xdb, 0x4c, 0x56, 0x97, 0x0e, 0xc2, 0xd9, 0x2e, 0x87, 0xbc, 0x0e, 0x67, 0xc0, 0x1b, 0x58,
    0xbc, 0x64, 0x2b, 0xc2, 0x6e, 0xe2, 0x93, 0x2e, 0xb5, 0x6b, 0x70, 0xa4, 0x42, 0x9f, 0x64, 0xc1,
];

/// Debug RIF signing key, private exponent.
const DEBUG_RIF_PRIVATE_EXPONENT: [u8; 256] = [
    0x01, 0x61, 0xad, 0xd8, 0x9c, 0x06, 0x89, 0xd0, 0x60, 0xc8, 0x41, 0xf0, 0xb3, 0x83, 0x01, 0x5d,
    0xe3, 0xa2, 0x6b, 0xa2, 0xba, 0x9a, 0x0a, 0x58, 0xcd, 0x1a, 0xa0, 0x97, 0x64, 0xec, 0xd0, 0x31,
    0x1f, 0xca, 0x36, 0x0e, 0x69, 0xdd, 0x40, 0xf7, 0x4e, 0xc0, 0xc6, 0xa3, 0x73, 0xf0, 0x69, 0x84,
    0xb2, 0xf4, 0x4b, 0x29, 0x14, 0x2a, 0x6d, 0xb8, 0x23, 0xd8, 0x1b, 0x61, 0xd4, 0x9e, 0x87, 0xb3,
    0xbb, 0xa9, 0xc4, 0x85, 0x4a, 0xf8, 0x03, 0x4a, 0xbf, 0xfe, 0xf9, 0xfe, 0x8b, 0xdd, 0x54, 0x83,
    0xba, 0xe0, 0x2f, 0x3f, 0xb1, 0xef, 0xa5, 0x05, 0x5d, 0x28, 0x8b, 0xab, 0xb5, 0xd0, 0x23, 0x2f,
    0x8a, 0xcf, 0x48, 0x7c, 0xaa, 0xbb, 0xc8, 0x5b, 0x36, 0x27, 0xc5, 0x16, 0xa4, 0xb6, 0x61, 0xac,
    0x0c, 0x28, 0x47, 0x79, 0x3f, 0x38, 0xae, 0x5e, 0x25, 0xc6, 0xaf, 0x35, 0xae, 0xbc, 0xb0, 0xf3,
    0xbc, 0xbd, 0xfd, 0xa4, 0x87, 0x0d, 0x14, 0x3d, 0x90, 0xe4, 0xde, 0x5d, 0x1d, 0x46, 0x81, 0xf1,
    0x28, 0x6d, 0x2f, 0x2c, 0x5e, 0x97, 0x2d, 0x89, 0x2a, 0x51, 0x72, 0x3c, 0x20, 0x02, 0x59, 0xb1,
    0x98, 0x93, 0x05, 0x1e, 0x3f, 0xa1, 0x8a, 0x69, 0x30, 0x0e, 0x70, 0x84, 0x8b, 0xae, 0x97, 0xa1,
    0x08, 0x95, 0x63, 0x4c, 0xc7, 0xe8, 0x5d, 0x59, 0xca, 0x78, 0x2a, 0x23, 0x87, 0xac, 0x6f, 0x04,
    0x33, 0xb1, 0x61, 0xb9, 0xf0, 0x95, 0xda, 0x33, 0xcc, 0xe0, 0x4c, 0x82, 0x68, 0x82, 0x14, 0x51,
    0xbe, 0x49, 0x1c, 0x58, 0xa2, 0x8b, 0x05, 0x4e, 0x98, 0x37, 0xeb, 0x94, 0x0b, 0x01, 0x22, 0xdc,
    0xb3, 0x19, 0xca, 0x77, 0xa6, 0x6e, 0x97, 0xff, 0x8a, 0x53, 0x5a, 0xc5, 0x24, 0xe4, 0xaf, 0x6e,
    0xa8, 0x2b, 0x53, 0xa4, 0xbe, 0x96, 0xa5, 0x7b, 0xce, 0x22, 0x56, 0xa3, 0xf1, 0xcf, 0x14, 0xa5,
];

/// SHA-256 DigestInfo prefix of a PKCS#1 v1.5 signature.
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// License content type of an application, and the DRM type a PS5 application's license names.
const APPLICATION: u16 = 32;
const PS5_DRM: u16 = 16;

/// The DRM type the CNT header of a package carrying a debug license declares.
pub const LICENSED_DRM_TYPE: u32 = 0x10;

/// CNT ids, entry names and entry-key indexes of the two license entries.
pub const LICENSE_DAT: (u32, &str, u32) = (0x0400, "license.dat", 3);
pub const LICENSE_INFO: (u32, &str, u32) = (0x0401, "license.info", 4);

/// A debug `license.dat` (RIF, 1024 bytes) for an application with `content_id`. Without it
/// the console refuses to start the installed game.
pub fn license_dat(content_id: &str) -> Vec<u8> {
    let cid = content_id.as_bytes();
    let mut d = vec![0u8; 1024];
    d[0..4].copy_from_slice(b"RIF\0");
    d[4..8].copy_from_slice(&[0x00, 0x01, 0xff, 0xff]);
    d[20..32].copy_from_slice(&[0x51, 0x50, 0x61, 0x43, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    d[32..32 + cid.len().min(48)].copy_from_slice(&cid[..cid.len().min(48)]);
    d[80..82].copy_from_slice(&512u16.to_be_bytes());
    d[82..84].copy_from_slice(&PS5_DRM.to_be_bytes());
    d[84..86].copy_from_slice(&APPLICATION.to_be_bytes());
    d[86..88].copy_from_slice(&3u16.to_be_bytes());
    d[103] = 1;
    // Key block: the second half of SHA-256(content id padded to 48), AES-CBC encrypted under
    // the debug key with the first half as IV (also stored in the clear before it).
    let mut padded = [0u8; 48];
    padded[..cid.len().min(48)].copy_from_slice(&cid[..cid.len().min(48)]);
    let h = Sha256::digest(padded);
    let mut block = [0u8; 144];
    block[..16].copy_from_slice(&h[16..32]);
    let aes = Aes128::new(GenericArray::from_slice(&RIF_DEBUG_KEY));
    let mut prev: [u8; 16] = h[..16].try_into().unwrap();
    for c in block.chunks_mut(16) {
        for (b, p) in c.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        aes.encrypt_block(GenericArray::from_mut_slice(c));
        prev.copy_from_slice(c);
    }
    d[608..624].copy_from_slice(&h[..16]);
    d[624..768].copy_from_slice(&block);
    let sig = sign_sha256(&Sha256::digest(&d[..768]));
    d[768..].copy_from_slice(&sig);
    d
}

/// The matching `license.info` (512 bytes).
pub fn license_info(content_id: &str) -> Vec<u8> {
    let cid = content_id.as_bytes();
    let mut d = vec![0u8; 512];
    d[..cid.len().min(64)].copy_from_slice(&cid[..cid.len().min(64)]);
    d[68..72].copy_from_slice(&u32::from(APPLICATION).to_be_bytes());
    d[76..80].copy_from_slice(&1u32.to_be_bytes());
    d
}

fn sign_sha256(digest: &[u8]) -> [u8; 256] {
    let mut em = [0xffu8; 256];
    em[0] = 0;
    em[1] = 1;
    let t = 256 - SHA256_DIGEST_INFO.len() - digest.len();
    em[t - 1] = 0;
    em[t..t + SHA256_DIGEST_INFO.len()].copy_from_slice(&SHA256_DIGEST_INFO);
    em[t + SHA256_DIGEST_INFO.len()..].copy_from_slice(digest);
    let n = BigUint::from_bytes_be(&DEBUG_RIF_MODULUS);
    let d = BigUint::from_bytes_be(&DEBUG_RIF_PRIVATE_EXPONENT);
    let s = BigUint::from_bytes_be(&em).modpow(&d, &n).to_bytes_be();
    let mut out = [0u8; 256];
    out[256 - s.len()..].copy_from_slice(&s);
    out
}

// ------------------------------------------------------------------ stale leftovers

/// `sce_sys/<name>` files the packaging step generates; a dump or extracted package carries
/// stale copies of them that do not belong in a new package.
const GENERATED_SCE_SYS: &[&str] = &[
    "disc_info.dat",
    "ext_info.dat",
    "imagedigs.dat",
    "license.info",
    "license.dat",
    "playgo-chunk.dat",
    "playgo-hash-table.dat",
    "playgo-ficm.dat",
    "playgo-scenario.json",
    "playgo-manifest.xml",
    "playgo-chunk.crc",
    "pfsimage.xml",
    "pfs-region-hints.json",
    "param.sfo",
    "param_cp_values.json",
    "pronunciation.sig",
    "origin-deltainfo.dat",
    "target-deltainfo.dat",
    "origin-param.json",
    "target-param.json",
    "origin-relocinfo.dat",
    "target-relocinfo.dat",
];

/// Why `rel` (source-relative, `/`-separated) stays out of the package, or `None`.
pub fn excluded(rel: &str) -> Option<&'static str> {
    let lower = rel.trim_start_matches('/').to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    if parts.len() > 1 && ["sce_suppl", "sce_sc", "decrypted", ".gp5-assets", "playgo-languages"].contains(&parts[0]) {
        return Some("reserved or generated directory");
    }
    if [".gp4", ".gp5", ".esbak"].iter().any(|s| lower.ends_with(s)) {
        return Some("build-project file");
    }
    if parts.len() == 1 && ["entitlements.txt", "entitlement_key.dat"].contains(&parts[0]) {
        return Some("a dumper's entitlement record");
    }
    if lower.ends_with(".playgo-scenario.json") {
        return Some("build-project scenario sidecar");
    }
    if parts.len() == 2 && parts[0] == "sce_sys" && GENERATED_SCE_SYS.contains(&parts[1]) {
        return Some("generated by packaging; a stale copy");
    }
    if parts[0] == "sce_sys" && lower.ends_with(".auth_info") {
        return Some("decryption sidecar");
    }
    None
}

/// Artwork and sound only the CNT carries (the installer copies the CNT's copies to the
/// system's app metadata). Every other `sce_sys` file, `param.json`, trophy/UDS data and the
/// NP files included, also stays in the game image.
pub fn container_only(sce_rel: &str) -> bool {
    matches!(
        sce_rel,
        "icon0.png" | "icon0.dds" | "pic0.png" | "pic0.dds" | "pic1.dds" | "pic2.dds" | "snd0.at9" | "save_data.png"
    )
}

// ------------------------------------------------------------------ param.json

/// Byte span of the string value of the first `key` (with quotes) in `text`, quotes excluded.
fn string_span(text: &str, key: &str) -> Option<(usize, usize)> {
    let at = text.find(key)? + key.len();
    let rest = &text[at..];
    let colon = at + rest.find(|c: char| !c.is_whitespace())?;
    if text.as_bytes()[colon] != b':' {
        return None;
    }
    let after = colon + 1;
    let open = after + text[after..].find(|c: char| !c.is_whitespace())?;
    if text.as_bytes()[open] != b'"' {
        return None;
    }
    let b = text.as_bytes();
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some((open + 1, i)),
            _ => i += 1,
        }
    }
    None
}

fn set_string(p: &[u8], key: &str, value: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(p).ok()?;
    let (s, e) = string_span(text, key)?;
    let mut out = p[..s].to_vec();
    out.extend_from_slice(value.as_bytes());
    out.extend_from_slice(&p[e..]);
    Some(out)
}

/// `p` without the first `key` and its string value, plus one separating comma.
fn remove_string_field(p: &[u8], key: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(p).ok()?;
    let key_at = text.find(key)?;
    let (_, value_end) = string_span(text, key)?;
    let mut end = value_end + 1;
    let after = &text[end..];
    let trimmed = after.trim_start();
    if trimmed.starts_with(',') {
        end += after.len() - trimmed.len() + 1;
        // Swallow the line break and indentation of the removed line.
        let mut start = key_at;
        while start > 0 && matches!(text.as_bytes()[start - 1], b' ' | b'\t') {
            start -= 1;
        }
        let tail = &text[end..];
        let ws = tail.len() - tail.trim_start_matches([' ', '\t']).len();
        let tail2 = &tail[ws..];
        if tail2.starts_with("\r\n") || tail2.starts_with('\n') {
            // keep the line break of the line before; drop this line's own
            let nl = if tail2.starts_with("\r\n") { 2 } else { 1 };
            end += ws + nl;
        }
        let mut out = p[..start].to_vec();
        out.extend_from_slice(&p[end..]);
        Some(out)
    } else {
        // Last field: drop the comma before it instead.
        let before = text[..key_at].trim_end();
        let comma = before.strip_suffix(',')?;
        let mut out = comma.as_bytes().to_vec();
        out.extend_from_slice(&p[end..]);
        Some(out)
    }
}

/// Insert `"name": raw` as the first field of the root object, in the file's own style.
fn insert_raw_field(p: &[u8], name: &str, raw: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(p).ok()?;
    let at = text.find('{')? + 1;
    let nl = if text[at..].starts_with("\r\n") {
        "\r\n"
    } else if text[at..].starts_with('\n') {
        "\n"
    } else {
        ""
    };
    let pad: String = text[at..].chars().skip_while(|c| *c != '\n').skip(1).take_while(|c| *c == ' ' || *c == '\t').collect();
    let sep = if nl.is_empty() { ":" } else { ": " };
    let mut out = text[..at].as_bytes().to_vec();
    out.extend_from_slice(format!("{nl}{pad}\"{name}\"{sep}{raw},").as_bytes());
    out.extend_from_slice(text[at..].as_bytes());
    Some(out)
}

fn set_number(p: &[u8], key: &str, value: u64) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(p).ok()?;
    let at = text.find(key)? + key.len();
    let colon = at + text[at..].find(':')? + 1;
    let start = colon + (text[colon..].len() - text[colon..].trim_start().len());
    let len = text[start..].find(|c: char| !(c.is_ascii_digit() || c == '-')).unwrap_or(text.len() - start);
    if len == 0 {
        return None;
    }
    let mut out = p[..start].to_vec();
    out.extend_from_slice(value.to_string().as_bytes());
    out.extend_from_slice(&p[start + len..]);
    Some(out)
}

/// Every string in the array value of `key` blanked to spaces of the same length.
fn blank_string_array(p: &[u8], key: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(p).ok()?;
    let at = text.find(key)? + key.len();
    let open = at + text[at..].find('[')?;
    let close = open + text[open..].find(']')?;
    let mut out = p.to_vec();
    let mut changed = false;
    let mut i = open + 1;
    let mut inside = false;
    while i < close {
        match out[i] {
            b'"' => inside = !inside,
            b'\\' if inside => i += 1,
            c if inside && c != b' ' => {
                out[i] = b' ';
                changed = true;
            }
            _ => {}
        }
        i += 1;
    }
    changed.then_some(out)
}

/// What [`launch_param`] changed, for the log.
pub struct ParamFix {
    pub json: Vec<u8>,
    pub changes: Vec<String>,
}

const STANDARD_PACKAGE_LIMIT: u64 = 162_514_599_936;
const LARGE_PACKAGE_LV1_LIMIT: u64 = 195_878_191_104;
const ADDCONT_MOUNT_LV2_LIMIT: u64 = 97_945_387_008;

/// `param.json` as a debug package needs it to launch:
///
/// - `applicationDrmType` `standard` (any other value shows a lock and refuses to start);
/// - `versionFileUri` cleared (otherwise the game checks Sony's update server at start);
/// - `originContentVersion` / `targetContentVersion` removed (they mark a patch over a base);
/// - `addcont.serviceIdForSharing` ids blanked;
/// - `contentId` / `titleId` naming the package's content id;
/// - for a game (`applicationCategoryType` 0): `attributePub` declaring the size class that
///   fits `unpacked` bytes in `files` files, with `kernel.addcontMountLevel` lowered to match.
///
/// Only the affected values' bytes change; the rest of the file keeps its formatting.
pub fn launch_param(src: &[u8], content_id: &str, unpacked: u64, files: u64) -> ParamFix {
    let mut p = src.to_vec();
    let mut changes = Vec::new();
    let json = || serde_json::from_slice::<serde_json::Value>(src).ok();
    let v = json();
    let get = |k: &str| v.as_ref().and_then(|j| j.get(k)).and_then(|x| x.as_str()).map(str::to_string);
    let mut apply = |p: &mut Vec<u8>, next: Option<Vec<u8>>, what: String| {
        if let Some(n) = next {
            *p = n;
            changes.push(what);
        }
    };
    if let Some(d) = get("applicationDrmType").filter(|d| !d.eq_ignore_ascii_case("standard")) {
        let n = set_string(&p, "\"applicationDrmType\"", "standard");
        apply(&mut p, n, format!("applicationDrmType {d} -> standard"));
    }
    if get("versionFileUri").is_some_and(|u| !u.trim().is_empty()) {
        let n = set_string(&p, "\"versionFileUri\"", "");
        apply(&mut p, n, "versionFileUri cleared".into());
    }
    for key in ["originContentVersion", "targetContentVersion"] {
        if get(key).is_some() {
            let n = remove_string_field(&p, &format!("\"{key}\""));
            apply(&mut p, n, format!("{key} removed"));
        }
    }
    if v.as_ref().and_then(|j| j.get("addcont")).and_then(|a| a.get("serviceIdForSharing")).is_some() {
        let n = blank_string_array(&p, "\"serviceIdForSharing\"");
        apply(&mut p, n, "addcont.serviceIdForSharing blanked".into());
    }
    if content_id.len() == 36 {
        let title_id = &content_id[7..16];
        for (key, value) in [("contentId", content_id), ("titleId", title_id)] {
            match get(key) {
                Some(cur) if cur == value => {}
                Some(_) => {
                    let n = set_string(&p, &format!("\"{key}\""), value);
                    apply(&mut p, n, format!("{key} -> {value}"));
                }
                None => {
                    let n = insert_raw_field(&p, key, &format!("\"{value}\""));
                    apply(&mut p, n, format!("{key} added"));
                }
            }
        }
    }
    // Size class (games only).
    if let Some(j) = v.as_ref().filter(|j| j.get("applicationCategoryType").and_then(|x| x.as_u64()) == Some(0)) {
        let mount_level = j.get("kernel").and_then(|k| k.get("addcontMountLevel")).and_then(|x| x.as_u64()).unwrap_or(0).min(2);
        let allowance = (512u64 << 20).max(unpacked.div_ceil(100)) + files * 4096;
        let estimated = unpacked + allowance;
        let mut level = mount_level;
        if level == 2 && estimated > ADDCONT_MOUNT_LV2_LIMIT {
            level = 1;
        }
        if level == 1 && estimated > LARGE_PACKAGE_LV1_LIMIT {
            level = 0;
        }
        let attribute: u64 = if level == 2 || estimated <= STANDARD_PACKAGE_LIMIT {
            0
        } else if estimated <= LARGE_PACKAGE_LV1_LIMIT {
            1
        } else {
            2
        };
        let current = j.get("attributePub").and_then(|x| x.as_u64());
        if current != Some(attribute) {
            let n = match current {
                Some(_) => set_number(&p, "\"attributePub\"", attribute),
                None => insert_raw_field(&p, "attributePub", &attribute.to_string()),
            };
            apply(&mut p, n, format!("attributePub={attribute}"));
        }
        if level != mount_level {
            let n = set_number(&p, "\"addcontMountLevel\"", level);
            apply(&mut p, n, format!("kernel.addcontMountLevel {mount_level} -> {level}"));
        }
    }
    // Never hand on a document that no longer parses.
    if serde_json::from_slice::<serde_json::Value>(&p).is_err() {
        return ParamFix { json: src.to_vec(), changes: vec!["(param.json rewrite skipped: the result did not parse)".into()] };
    }
    ParamFix { json: p, changes }
}

/// The 2-3-3 BCD word of `contentVersion` (`MM.mmm.ppp`), as the FIH header echoes it.
pub fn content_version_word(v: Option<&str>) -> u32 {
    let Some(v) = v else { return 0 };
    let d: Vec<u32> = v.chars().filter(|c| c.is_ascii_digit()).map(|c| c as u32 - '0' as u32).collect();
    if d.len() != 8 {
        return 0;
    }
    d.iter().fold(0u32, |acc, x| (acc << 4) | x)
}

// ------------------------------------------------------------------ PlayGo scenario

/// CNT id of `playgo-scenario.json`.
pub const PLAYGO_SCENARIO_JSON: u32 = 0x3000;

/// The languages a scenario may name, in the order of the PlayGo language mask bits.
const LANGUAGES: [&str; 31] = [
    "ja-JP", "en-US", "fr-FR", "es-ES", "de-DE", "it-IT", "nl-NL", "pt-PT", "ru-RU", "ko-KR", "zh-Hant", "zh-Hans", "fi-FI", "sv-SE",
    "da-DK", "no-NO", "pl-PL", "pt-BR", "en-GB", "tr-TR", "es-419", "ar-AE", "fr-CA", "cs-CZ", "hu-HU", "el-GR", "ro-RO", "th-TH",
    "vi-VN", "id-ID", "uk-UA",
];

fn known(code: &str) -> Option<&'static str> {
    LANGUAGES.iter().copied().find(|k| *k == code)
}

/// `playgo-scenario.json`: one play-mode scenario over the whole package. Without it the
/// console finds no PlayGo scenario at launch and some games wait on PlayGo forever.
///
/// The languages are the game's own: from its old scenario, else the language mask of its old
/// chunk table, else all 31 starting in `param.json`'s default language (or `en-US`).
pub fn playgo_scenario(old_scenario: Option<&[u8]>, old_chunk_dat: Option<&[u8]>, param_json: &[u8]) -> Vec<u8> {
    let param_default = serde_json::from_slice::<serde_json::Value>(param_json)
        .ok()
        .and_then(|p| p.get("localizedParameters")?.get("defaultLanguage")?.as_str().and_then(known));
    let mut supported: Vec<&'static str> = Vec::new();
    let mut default = None;
    if let Some(v) = old_scenario.and_then(|s| serde_json::from_slice::<serde_json::Value>(s).ok()) {
        for code in v.get("chunkSupportedLanguages").and_then(|a| a.as_array()).into_iter().flatten().filter_map(|l| l.as_str()) {
            if let Some(k) = known(code) {
                if !supported.contains(&k) {
                    supported.push(k);
                }
            }
        }
        default = ["chunkDefaultLanguage", "scenarioDefaultLanguage"]
            .iter()
            .filter_map(|k| v.get(*k)?.as_str().and_then(known))
            .find(|d| supported.contains(d));
    }
    if supported.is_empty() {
        if let Some(mask) = old_chunk_dat.filter(|d| d.len() >= 0x40 && &d[..4] == b"plgx").map(|d| u64::from_le_bytes(d[0x38..0x40].try_into().unwrap())) {
            if mask != u64::MAX {
                supported = LANGUAGES.iter().enumerate().filter(|(i, _)| mask & (1u64 << (63 - i)) != 0).map(|(_, l)| *l).collect();
                default = param_default.filter(|d| supported.contains(d));
            }
        }
    }
    if supported.is_empty() {
        supported = LANGUAGES.to_vec();
        default = param_default;
    }
    let default = default.unwrap_or(supported[0]);
    let default = if supported.contains(&default) { default } else { supported[0] };
    let names = supported.iter().map(|l| format!(r#""{l}":{{"title":"Scenario #0","description":"Scenario #0"}}"#)).collect::<Vec<_>>().join(",");
    let langs = supported.iter().map(|l| format!(r#""{l}""#)).collect::<Vec<_>>().join(",");
    format!(
        r#"{{"scenarioCount":1,"scenarioDefaultId":0,"scenarioDefaultLanguage":"{default}","scenarios":[{{"id":0,"type":"playmode",{names}}}],"chunkDefaultLanguage":"{default}","chunkSupportedLanguages":[{langs}]}}"#
    )
    .into_bytes()
}

// ------------------------------------------------------------------ ampr_emu.index

/// The AMPR emulation file table at the image root of a backported (libSceAmpr) title.
pub const AMPR_INDEX: &str = "ampr_emu.index";

/// Pack indexes of games whose files live inside LZ4 / zstd packs: their `ampr_emu.index`
/// lists the files inside the packs and has to stay exactly as shipped.
pub const PACK_INDEXES: [(&str, &[u8; 8]); 2] = [("ampr_assets.index", b"AMPRPAK4"), ("ampr_zstd.index", b"AMPRZPK1")];

fn fold(b: u8) -> u8 {
    match b {
        b'\\' => b'/',
        b'A'..=b'Z' => b + 0x20,
        _ => b,
    }
}

/// 64-bit FNV-1a of a path's key with the format's offset basis (0 stored as 1).
fn ampr_hash(path: &str) -> u64 {
    path.bytes().fold(1_469_598_103_934_665_603u64, |h, b| (h ^ u64::from(fold(b))).wrapping_mul(0x0100_0000_01b3)).max(1)
}

/// `ampr_emu.index` (`AMPRIDX3`) listing exactly `files` (image-relative path, size). The AMPR
/// runtime trusts these sizes, so a dump's own copy goes stale as soon as the package changes a
/// file (the rewritten `param.json`, regenerated `keystone`, left-out leftovers) and is rebuilt.
pub fn ampr_index(files: &[(String, u64)], mtime: i64) -> std::result::Result<Vec<u8>, String> {
    if files.is_empty() {
        return Err("no file to list".into());
    }
    let mut rows: Vec<(Vec<u8>, String, u64)> = files
        .iter()
        .map(|(p, size)| {
            let path = format!("/app0/{}", p.trim_start_matches('/'));
            (path.bytes().map(fold).collect(), path, *size)
        })
        .collect();
    for (_, path, _) in &rows {
        let bad = path.len() >= 1024
            || path.contains('\\')
            || path.contains('\0')
            || path[6..].split('/').any(|c| c.is_empty() || c == "." || c == ".." || c.len() > 255);
        if bad {
            return Err(format!("{path} is a path the AMPR runtime does not take"));
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(w) = rows.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(format!("{} and {} differ only in case", w[0].1, w[1].1));
    }
    let mut records = Vec::with_capacity(rows.len() * 24);
    let mut paths = Vec::new();
    for (_, path, size) in &rows {
        records.extend_from_slice(&(paths.len() as u32).to_le_bytes());
        records.extend_from_slice(&(path.len() as u32).to_le_bytes());
        records.extend_from_slice(&size.to_le_bytes());
        records.extend_from_slice(&mtime.to_le_bytes());
        paths.extend_from_slice(path.as_bytes());
        paths.push(0);
    }
    let count = (rows.len() * 2).next_power_of_two().max(2);
    let mask = count - 1;
    let mut slots = vec![(0u64, 0u32, 0u32); count];
    for (i, (_, path, _)) in rows.iter().enumerate() {
        let h = ampr_hash(path);
        let mut at = h as usize & mask;
        let mut shared = false;
        while slots[at].1 != 0 {
            if slots[at].0 == h {
                slots[at].2 |= 1;
                shared = true;
            }
            at = (at + 1) & mask;
        }
        slots[at] = (h, i as u32 + 1, u32::from(shared));
    }
    let slots_at = (0x30 + records.len() + paths.len()).next_multiple_of(16);
    let mut out = Vec::with_capacity(slots_at + count * 16);
    out.extend_from_slice(b"AMPRIDX3");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u64).to_le_bytes());
    out.extend_from_slice(&(paths.len() as u64).to_le_bytes());
    out.extend_from_slice(&(slots_at as u64).to_le_bytes());
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&records);
    out.extend_from_slice(&paths);
    out.resize(slots_at, 0);
    for (h, idx, flags) in slots {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&idx.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
    }
    Ok(out)
}

// ------------------------------------------------------------------ fake SELF content id

/// The bytes of a content id an NPDRM control block holds (`UP0000-PPSA00000_00`).
pub const CONTENT_ID_PREFIX: usize = 0x13;

/// The NPDRM prefix of `content_id`, or `None` when it is too short or not printable ASCII.
pub fn content_id_prefix(content_id: &str) -> Option<[u8; CONTENT_ID_PREFIX]> {
    let b = content_id.as_bytes().get(..CONTENT_ID_PREFIX)?;
    b.iter().all(|c| (0x21..=0x7E).contains(c)).then(|| b.try_into().ok()).flatten()
}

/// An executable by name: `.elf`, `.self`, `.prx`, `.sprx`, and `.bin` only for `eboot*`.
pub fn is_executable_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = name.rsplit_once('.') else { return false };
    if ext.eq_ignore_ascii_case("bin") {
        return name.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("eboot"));
    }
    ["elf", "self", "prx", "sprx"].iter().any(|e| ext.eq_ignore_ascii_case(e))
}

/// The header size of a fake SELF in the classic layout (version 0, key type 0x101), from its
/// first 0x10 bytes; `None` for anything else (a newer-header or Sony-signed one included).
pub fn fself_header_size(head: &[u8], size: u64) -> Option<usize> {
    let m = head.get(..4)?;
    if m != [0x54, 0x14, 0xF5, 0xEE] && m != [0x4F, 0x15, 0x3D, 0x1D] {
        return None;
    }
    if head.get(4..8)? != [0x00, 0x01, 0x01, 0x12] || u32::from_le_bytes(head.get(8..12)?.try_into().ok()?) != 0x101 {
        return None;
    }
    let n = u16::from_le_bytes(head.get(0xC..0xE)?.try_into().ok()?) as usize;
    (n >= 0x30 + 0x40 && n as u64 <= size).then_some(n)
}

/// Where a fake SELF's NPDRM content id sits, from its first `header size` bytes: the NPDRM
/// block (type 3) closes the header, right after an ex-info whose program type is fake (1).
pub fn fself_content_id_at(head: &[u8], size: u64) -> Option<usize> {
    let block = fself_header_size(head, size)?.checked_sub(0x30)?;
    let ptype = u64::from_le_bytes(head.get(block - 0x40 + 8..block - 0x40 + 16)?.try_into().ok()?);
    let ty = u16::from_le_bytes(head.get(block..block + 2)?.try_into().ok()?);
    (ptype == 1 && ty == 3).then_some(block + 0x10)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CID: &str = "UP4433-PPSA17221_00-MINECRAFTPS50000";

    #[test]
    fn license_signature_verifies() {
        let lic = license_dat(CID);
        let n = BigUint::from_bytes_be(&DEBUG_RIF_MODULUS);
        let m = BigUint::from_bytes_be(&lic[768..]).modpow(&BigUint::from(65537u32), &n).to_bytes_be();
        assert_eq!(m[0], 0x01);
        assert!(m.ends_with(&Sha256::digest(&lic[..768])));
        assert_eq!(&lic[..8], b"RIF\0\x00\x01\xff\xff");
        assert_eq!(&lic[32..68], CID.as_bytes());
        assert_eq!(&lic[80..88], &[0x02, 0x00, 0x00, 0x10, 0x00, 0x20, 0x00, 0x03]);
        let info = license_info(CID);
        assert_eq!(&info[..36], CID.as_bytes());
        assert_eq!(&info[68..72], &[0, 0, 0, 32]);
    }

    #[test]
    fn param_is_made_launchable() {
        let src = b"{\r\n  \"addcont\": {\r\n    \"serviceIdForSharing\": [\"UP4433-CUSA00744_00\"]\r\n  },\r\n  \"applicationCategoryType\": 0,\r\n  \"applicationDrmType\": \"upgradable\",\r\n  \"contentId\": \"UP4433-PPSA17221_00-MINECRAFTPS50000\",\r\n  \"originContentVersion\": \"01.000.000\",\r\n  \"targetContentVersion\": \"01.043.000\",\r\n  \"titleId\": \"PPSA17221\",\r\n  \"versionFileUri\": \"https://example/version.xml\"\r\n}\r\n";
        let fix = launch_param(src, CID, 1 << 30, 10);
        let v: serde_json::Value = serde_json::from_slice(&fix.json).unwrap();
        assert_eq!(v["applicationDrmType"], "standard");
        assert_eq!(v["versionFileUri"], "");
        assert!(v.get("originContentVersion").is_none() && v.get("targetContentVersion").is_none());
        assert_eq!(v["addcont"]["serviceIdForSharing"][0].as_str().unwrap().trim(), "");
        assert_eq!(v["attributePub"], 0);
        assert_eq!(v["contentId"], CID);
        // Idempotent.
        assert!(launch_param(&fix.json, CID, 1 << 30, 10).changes.is_empty());
    }

    #[test]
    fn content_version_is_bcd() {
        assert_eq!(content_version_word(Some("01.600.000")), 0x0160_0000);
        assert_eq!(content_version_word(Some("bad")), 0);
    }

    #[test]
    fn scenario_falls_back_to_all_languages() {
        let s = playgo_scenario(None, None, br#"{"localizedParameters":{"defaultLanguage":"en-US"}}"#);
        let v: serde_json::Value = serde_json::from_slice(&s).unwrap();
        assert_eq!(v["chunkSupportedLanguages"].as_array().unwrap().len(), 31);
        assert_eq!(v["chunkDefaultLanguage"], "en-US");
    }
}
