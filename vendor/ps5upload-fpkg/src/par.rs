//! P5KG: per-chunk work over a buffer on every thread, for the passes that digest or checksum
//! a package block by block. Results come back in chunk order, so a caller records exactly what
//! the one-at-a-time loop it replaces would have.

/// `f(i, piece)` of each `chunk`-byte piece of `data` (`i` counting from 0; the last piece may
/// be shorter), in order.
pub fn map_chunks<T: Send + Default + Clone>(
    data: &[u8],
    chunk: usize,
    f: impl Fn(usize, &[u8]) -> T + Sync,
) -> Vec<T> {
    let pieces = data.len().div_ceil(chunk);
    let mut out = vec![T::default(); pieces];
    let threads = crate::workshop::workshop_threads().max(1);
    let per = pieces.div_ceil(threads).max(1);
    let lane = crate::workshop::Lane::current();
    std::thread::scope(|s| {
        for (c, (part, out)) in data.chunks(per * chunk).zip(out.chunks_mut(per)).enumerate() {
            let f = &f;
            s.spawn(move || {
                lane.enter();
                for (k, (piece, slot)) in part.chunks(chunk).zip(out.iter_mut()).enumerate() {
                    *slot = f(c * per + k, piece);
                }
            });
        }
    });
    out
}

/// How many bytes the batched passes read at a time (512 blocks of 64 KiB).
pub const BATCH: u64 = 512 * crate::BLOCK;
