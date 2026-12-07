//! Golden-hash regression test for the conversion pipeline.
//!
//! Builds a small synthetic game (generated here, no real game data) into an FPKG at every
//! compression level and into an exFAT image, with the build clock pinned, and checks the SHA-256
//! of each output against hashes recorded from P5KG v0.2.0, whose Fast FPKGs launch on hardware.
//!
//! A speed change to the pipeline must keep these hashes. If a change is *meant* to alter the
//! output, test the new packages on a console first, then update the hashes: run with
//! `P5KG_GOLDEN_PRINT=1 cargo test --release --test golden -- --nocapture` and copy them in.

use ps5pkgtool::build::convert::{Target, convert};
use ps5pkgtool::build::{BuildCtl, Compression, PkgOptions};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

const EXPECTED: &[(&str, &str)] = &[
    ("fpkg-stored", "1c69d9dfb0c3def570324cbe3593b767e6a4c5d66196441e4b4dd731f52be890"),
    ("fpkg-fast", "ba01841a47c01a7ca297737cbd3e3f66751760cfc02c5a0ae7ff100ff0a68ca8"),
    ("fpkg-balanced", "ea6376424cb6af8a7a496dceb29b451cbbc2193e8b6011f54bbcc6c12cfc7a99"),
    ("fpkg-smallest", "a6c407b9d4c7ea54540baf3265abf343e547e0b0513332bc4459c2332915cf7c"),
    ("exfat", "f8b6c260944068d4d45598d5962a9e17a9046db08605b1d274888b6065275752"),
    ("fpkg-from-pkg", "ba01841a47c01a7ca297737cbd3e3f66751760cfc02c5a0ae7ff100ff0a68ca8"),
    ("fpkg-from-exfat", "ba01841a47c01a7ca297737cbd3e3f66751760cfc02c5a0ae7ff100ff0a68ca8"),
];

/// xorshift64*: deterministic bytes on every platform.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next().to_le_bytes());
        }
        v.truncate(n);
        v
    }
}

/// Text-like data that Kraken compresses well: words drawn from a small vocabulary.
fn text(rng: &mut Rng, n: usize) -> Vec<u8> {
    const WORDS: &[&str] = &["sprite", "level", "shader", "texture", "audio", "player", "enemy", "save", "menu", "boss", "\n", "{", "}", "0.5", "true"];
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        v.extend_from_slice(WORDS[(rng.next() % WORDS.len() as u64) as usize].as_bytes());
        v.push(b' ');
    }
    v.truncate(n);
    v
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    // Pin mtimes too, in case any writer carries them into the image.
    let f = fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000)).unwrap();
}

fn make_game(root: &Path) {
    let mut rng = Rng(0x5035_4B47_0000_0001);
    let param = r#"{
  "applicationCategoryType": 0,
  "applicationDrmType": "standard",
  "attribute": 0,
  "contentId": "UP9999-PPSA99999_00-P5KGGOLDENTEST00",
  "contentVersion": "01.000.000",
  "defaultLanguage": "en-US",
  "localizedParameters": {
    "defaultLanguage": "en-US",
    "en-US": { "titleName": "P5KG Golden Test" }
  },
  "masterVersion": "01.00",
  "requiredSystemSoftwareVersion": "0x0100000000000000",
  "sdkVersion": "0x0100000000000000",
  "titleId": "PPSA99999"
}
"#;
    put(root, "sce_sys/param.json", param.as_bytes());
    // Not an ELF, so fake signing leaves it as is.
    put(root, "eboot.bin", &rng.bytes(40_000));
    // Compressible, incompressible, zero-filled and one-byte-run data, across several blocks.
    put(root, "data/text.json", &text(&mut rng, 700_000));
    put(root, "data/noise.bin", &rng.bytes(300_000));
    put(root, "data/zeros.bin", &vec![0u8; 200_000]);
    put(root, "data/fill_cd.bin", &vec![0xCDu8; 150_000]);
    put(root, "data/empty.txt", b"");
    // Many small files, nested.
    for i in 0..40 {
        let n = 100 + (rng.next() % 3000) as usize;
        let body = if i % 2 == 0 { text(&mut rng, n) } else { rng.bytes(n) };
        put(root, &format!("assets/dir{}/file{:02}.dat", i % 5, i), &body);
    }
}

fn sha256(p: &Path) -> String {
    let mut h = Sha256::new();
    let mut f = fs::File::open(p).unwrap();
    std::io::copy(&mut f, &mut h).unwrap();
    hex::encode(h.finalize())
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("p5kg-golden-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn conversions_match_golden_hashes() {
    // SAFETY: the only test in this binary, set before any thread is started.
    unsafe { std::env::set_var("P5KG_TEST_FIXED_TIME", "1") };
    let dir = scratch();
    let game = dir.join("PPSA99999-app");
    make_game(&game);

    // (name, source: "game" or an earlier case's output, target, compression, extension)
    let cases: &[(&str, &str, Target, Compression, &str)] = &[
        ("fpkg-stored", "game", Target::Fpkg, Compression::Stored, "pkg"),
        ("fpkg-fast", "game", Target::Fpkg, Compression::Fast, "pkg"),
        ("fpkg-balanced", "game", Target::Fpkg, Compression::Balanced, "pkg"),
        ("fpkg-smallest", "game", Target::Fpkg, Compression::Smallest, "pkg"),
        ("exfat", "game", Target::Exfat, Compression::Fast, "exfat"),
        // Round trips through the package and image readers.
        ("fpkg-from-pkg", "fpkg-fast.pkg", Target::Fpkg, Compression::Fast, "pkg"),
        ("fpkg-from-exfat", "exfat.exfat", Target::Fpkg, Compression::Fast, "pkg"),
    ];
    let print = std::env::var_os("P5KG_GOLDEN_PRINT").is_some();
    let mut failures = Vec::new();
    for &(name, src, target, compression, ext) in cases {
        let src = if src == "game" { game.clone() } else { dir.join(src) };
        // Each output in its own folder: the FPKG builder names the package after its content ID.
        let out = dir.join(name).join(format!("{name}.{ext}"));
        fs::create_dir_all(out.parent().unwrap()).unwrap();
        let opts = PkgOptions { compression, ..Default::default() };
        let ctl = BuildCtl::new(None, false, Box::new(|_| {}));
        let r = convert(&src, &out, target, &opts, None, &ctl).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        let got = sha256(&r.path);
        fs::copy(&r.path, dir.join(format!("{name}.{ext}"))).unwrap();
        if print {
            println!("    (\"{name}\", \"{got}\"),");
        }
        let want = EXPECTED.iter().find(|(n, _)| *n == name).map(|(_, h)| *h).unwrap();
        if got != want {
            failures.push(format!("{name}: got {got}, want {want}"));
        }
    }
    let _ = fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "output changed:\n{}", failures.join("\n"));
}
