//! param.json / param.sfo / playgo-chunk.dat helpers.

use anyhow::{Result, bail};
use serde_json::Value;

use crate::util::{le16, le32};

pub struct ParamSummary {
    pub title_id: String,
    pub title_name: String,
    pub content_version: String,
}

pub fn param_summary(json: &[u8]) -> Result<ParamSummary> {
    let v: Value = serde_json::from_slice(json)?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("(unavailable)").to_string();
    let mut name = get("titleName");
    if name == "(unavailable)" {
        if let Some(lp) = v.get("localizedParameters").and_then(|x| x.as_object()) {
            for k in ["default", "en-US"] {
                if let Some(s) = lp.get(k).and_then(|x| x.get("titleName")).and_then(|x| x.as_str()) {
                    name = s.to_string();
                    break;
                }
            }
        }
    }
    Ok(ParamSummary { title_id: get("titleId"), title_name: name, content_version: get("contentVersion") })
}

/// (chunks, scenarios) from a PS5 playgo-chunk.dat header.
pub fn playgo_counts(d: &[u8]) -> Result<(u16, u16)> {
    if d.len() < 256 {
        bail!("playgo-chunk.dat is shorter than its 0x100-byte header.");
    }
    if le32(d, 0) != 2020043888 {
        bail!("playgo-chunk.dat does not contain PS5 'plgx' magic.");
    }
    let chunks = le16(d, 10);
    let scen = le16(d, 14);
    if !(1..=1000).contains(&chunks) || !(1..=32).contains(&scen) {
        bail!("implausible PlayGo header");
    }
    Ok((chunks, scen))
}

/// Parse a PS4-style param.sfo into (key, display value) pairs.
pub fn parse_sfo(d: &[u8]) -> Result<Vec<(String, String)>> {
    if d.len() < 20 || &d[..4] != b"\0PSF" {
        bail!("not a PSF (param.sfo) file");
    }
    let key_tbl = le32(d, 8) as usize;
    let data_tbl = le32(d, 12) as usize;
    let n = le32(d, 16) as usize;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let e = 20 + i * 16;
        if e + 16 > d.len() {
            bail!("truncated PSF index table");
        }
        let koff = key_tbl + le16(d, e) as usize;
        let fmt = le16(d, e + 2);
        let len = le32(d, e + 4) as usize;
        let doff = data_tbl + le32(d, e + 12) as usize;
        let key_end = d[koff.min(d.len())..].iter().position(|&c| c == 0).map(|p| koff + p).unwrap_or(d.len());
        let key = String::from_utf8_lossy(&d[koff.min(d.len())..key_end]).into_owned();
        let raw = d.get(doff..doff + len).unwrap_or(&[]);
        let val = match fmt {
            0x0404 if raw.len() >= 4 => format!("0x{:08X}", le32(raw, 0)),
            0x0204 | 0x0004 => {
                let s = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                String::from_utf8_lossy(&raw[..s]).into_owned()
            }
            _ => hex::encode(raw),
        };
        out.push((key, val));
    }
    Ok(out)
}
