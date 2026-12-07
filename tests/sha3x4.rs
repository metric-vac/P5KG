//! The 4-way SHA3 in the vendored pipeline gives the digests `sha3` does.
use ps5upload_fpkg::sha3x4::{available, hash_streams};
use sha3::Digest;

#[test]
fn digests_match_sha3() {
    if !available() {
        return;
    }
    let data: Vec<u8> = (0..3_000_000u64)
        .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
        .collect();
    // Sizes around the rate and the chunk, more messages than lanes, uneven lengths.
    let sizes = [
        1usize, 0, 135, 136, 137, 271, 272, 273, 4096, 65_535, 65_536, 65_537, 1_000_003,
        2_500_000, 7, 300_001,
    ];
    let mut got = vec![None; sizes.len()];
    let mut k = 0;
    hash_streams(
        65_536,
        || {
            let r = sizes.get(k).map(|&n| (k, n as u64));
            k += 1;
            r
        },
        |id, off, n| Ok(data[id * 11 + off as usize..id * 11 + off as usize + n].to_vec()),
        |id, r| got[id] = Some(r.expect("hashed")),
    );
    for (id, &n) in sizes.iter().enumerate() {
        let want: [u8; 32] = sha3::Sha3_256::digest(&data[id * 11..id * 11 + n]).into();
        assert_eq!(got[id], Some(want), "message {id} of {n} bytes");
    }
}
