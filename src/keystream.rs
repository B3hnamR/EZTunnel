//! The two mask streams of the tunnel formats, computed eight blocks at a time.
//!
//! The bytes are exactly those of the plain definitions (BLAKE2s in counter mode for the stream
//! mask of wire version 2, BLAKE3's extended output for the record mask of wire version 3); the
//! tests compare them with the hash libraries. Only the speed differs: every tunnelled byte passes
//! through these, and one block after the other they took most of a processor core.

const LANES: usize = 8;
type Word = [u32; LANES];

const IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// BLAKE3's message order for each of its rounds.
const SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

#[inline(always)]
fn add(a: Word, b: Word) -> Word {
    std::array::from_fn(|i| a[i].wrapping_add(b[i]))
}
#[inline(always)]
fn xor(a: Word, b: Word) -> Word {
    std::array::from_fn(|i| a[i] ^ b[i])
}
#[inline(always)]
fn turn<const N: u32>(a: Word) -> Word {
    std::array::from_fn(|i| a[i].rotate_right(N))
}

#[inline(always)]
fn mix(v: &mut [Word; 16], a: usize, b: usize, c: usize, d: usize, x: Word, y: Word) {
    v[a] = add(add(v[a], v[b]), x);
    v[d] = turn::<16>(xor(v[d], v[a]));
    v[c] = add(v[c], v[d]);
    v[b] = turn::<12>(xor(v[b], v[c]));
    v[a] = add(add(v[a], v[b]), y);
    v[d] = turn::<8>(xor(v[d], v[a]));
    v[c] = add(v[c], v[d]);
    v[b] = turn::<7>(xor(v[b], v[c]));
}

/// One round; BLAKE2s and BLAKE3 share it.
#[inline(always)]
fn round(v: &mut [Word; 16], m: &[Word; 16], order: &[usize; 16]) {
    mix(v, 0, 4, 8, 12, m[order[0]], m[order[1]]);
    mix(v, 1, 5, 9, 13, m[order[2]], m[order[3]]);
    mix(v, 2, 6, 10, 14, m[order[4]], m[order[5]]);
    mix(v, 3, 7, 11, 15, m[order[6]], m[order[7]]);
    mix(v, 0, 5, 10, 15, m[order[8]], m[order[9]]);
    mix(v, 1, 6, 11, 12, m[order[10]], m[order[11]]);
    mix(v, 2, 7, 8, 13, m[order[12]], m[order[13]]);
    mix(v, 3, 4, 9, 14, m[order[14]], m[order[15]]);
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut out = [0; N];
    for (word, bytes) in out.iter_mut().zip(bytes.chunks(4)) {
        let mut four = [0; 4];
        four[..bytes.len()].copy_from_slice(bytes);
        *word = u32::from_le_bytes(four);
    }
    out
}

/// What makes one stream: a single-block message in which only the block number changes.
#[derive(Clone)]
pub(crate) enum Stream {
    /// `BLAKE2s-256(key || nonce || block number)`, 32 bytes per block.
    Counter { message: [u32; 16] },
    /// The extended output of a keyed BLAKE3 over a message of at most 64 bytes, 64 per block.
    Extended { key: [u32; 8], message: [u32; 16], length: u32 },
}

/// Bytes one call of `Stream::batch` makes at most.
const BATCH: usize = LANES * 64;

impl Stream {
    pub(crate) fn counter(key: &[u8; 32], nonce: &[u8; 16]) -> Self {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(key);
        bytes[32..48].copy_from_slice(nonce);
        Self::Counter { message: words(&bytes) }
    }

    /// `message` must fit one block (64 bytes).
    pub(crate) fn extended(key: &[u8; 32], message: &[u8]) -> Self {
        assert!(message.len() <= 64, "one-block message");
        Self::Extended { key: words(key), message: words(message), length: message.len() as u32 }
    }

    fn block_size(&self) -> usize {
        match self {
            Self::Counter { .. } => 32,
            Self::Extended { .. } => 64,
        }
    }

    /// Eight consecutive blocks from block number `first`.
    #[inline(always)]
    fn batch_inner(&self, first: u64, out: &mut [u8; BATCH]) {
        let low: Word = std::array::from_fn(|i| first.wrapping_add(i as u64) as u32);
        let high: Word = std::array::from_fn(|i| (first.wrapping_add(i as u64) >> 32) as u32);
        let mut v = [[0; LANES]; 16];
        match self {
            Self::Counter { message } => {
                let mut m = message.map(|word| [word; LANES]);
                m[12] = low;
                m[13] = high;
                let mut state = IV;
                state[0] ^= 0x0101_0020;
                for i in 0..8 {
                    v[i] = [state[i]; LANES];
                    v[i + 8] = [IV[i]; LANES];
                }
                // 56 message bytes, and this is the last block.
                v[12] = [IV[4] ^ 56; LANES];
                v[14] = [!IV[6]; LANES];
                for order in &SIGMA {
                    round(&mut v, &m, order);
                }
                for word in 0..8 {
                    let sum = xor(xor(v[word], v[word + 8]), [state[word]; LANES]);
                    for (lane, value) in sum.iter().enumerate() {
                        let at = lane * 32 + word * 4;
                        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
            Self::Extended { key, message, length } => {
                let m = message.map(|word| [word; LANES]);
                for i in 0..8 {
                    v[i] = [key[i]; LANES];
                }
                for i in 0..4 {
                    v[i + 8] = [IV[i]; LANES];
                }
                v[12] = low;
                v[13] = high;
                v[14] = [*length; LANES];
                // First and last block of the only chunk, root, keyed.
                v[15] = [1 | 2 | 8 | 16; LANES];
                for order in &SCHEDULE {
                    round(&mut v, &m, order);
                }
                for word in 0..8 {
                    let near = xor(v[word], v[word + 8]);
                    let far = xor(v[word + 8], [key[word]; LANES]);
                    for lane in 0..LANES {
                        let at = lane * 64 + word * 4;
                        out[at..at + 4].copy_from_slice(&near[lane].to_le_bytes());
                        out[at + 32..at + 36].copy_from_slice(&far[lane].to_le_bytes());
                    }
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn batch_avx2(&self, first: u64, out: &mut [u8; BATCH]) {
        self.batch_inner(first, out);
    }

    fn batch(&self, first: u64, out: &mut [u8; BATCH]) {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: this processor has AVX2, the function's only requirement.
            unsafe { self.batch_avx2(first, out) };
            return;
        }
        self.batch_inner(first, out);
    }

    /// XORs `data` with the stream, starting at its byte `position`.
    pub(crate) fn apply(&self, mut position: u64, mut data: &mut [u8]) {
        let size = self.block_size();
        let mut blocks = [0; BATCH];
        while !data.is_empty() {
            self.batch(position / size as u64, &mut blocks);
            let skip = (position % size as u64) as usize;
            let mask = &blocks[skip..size * LANES];
            let take = mask.len().min(data.len());
            let (now, rest) = data.split_at_mut(take);
            for (byte, mask) in now.iter_mut().zip(mask) {
                *byte ^= mask;
            }
            position += take as u64;
            data = rest;
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Counter { message } => message.zeroize(),
            Self::Extended { key, .. } => key.zeroize(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::{Blake2s256, Digest};

    #[test]
    fn the_stream_mask_is_blake2s_in_counter_mode() {
        let (key, nonce) = ([7; 32], *b"0123456789abcdef");
        let stream = Stream::counter(&key, &nonce);
        // Across the point where the block number no longer fits 32 bits, too.
        for start in [0u64, 1, 31, 32, 255, 256, 5000, (1 << 37) - 100] {
            for length in [0usize, 1, 2, 31, 32, 33, 255, 256, 257, 3000] {
                let mut got = vec![0; length];
                stream.apply(start, &mut got);
                let expected: Vec<u8> = (start..start + length as u64)
                    .map(|at| {
                        Blake2s256::new().chain_update(key).chain_update(nonce).chain_update((at / 32).to_le_bytes()).finalize()[(at % 32) as usize]
                    })
                    .collect();
                assert_eq!(got, expected, "start {start}, length {length}");
            }
        }
    }

    #[test]
    fn the_record_mask_is_blake3s_extended_output() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8 * 3);
        for message in [&b""[..], b"abc", &[9; 36], &[1; 64]] {
            let mut hasher = blake3::Hasher::new_keyed(&key);
            hasher.update(message);
            for length in [1usize, 63, 64, 65, 512, 513, 20_000] {
                let mut expected = vec![0; length];
                hasher.finalize_xof().fill(&mut expected);
                let mut got = vec![0; length];
                Stream::extended(&key, message).apply(0, &mut got);
                assert_eq!(got, expected, "message {}, length {length}", message.len());
            }
        }
    }

    #[test]
    fn processors_without_avx2_get_the_same_bytes() {
        for stream in [Stream::counter(&[3; 32], &[4; 16]), Stream::extended(&[5; 32], b"message")] {
            let (mut plain, mut chosen) = ([0; BATCH], [0; BATCH]);
            stream.batch_inner(77, &mut plain);
            stream.batch(77, &mut chosen);
            assert_eq!(plain, chosen);
        }
    }

    /// `cargo test --release -- --ignored --nocapture mask_speed`
    #[test]
    #[ignore = "a measurement"]
    fn mask_speed() {
        let mut data = vec![0; 16 * 1024];
        for (name, stream) in [("stream", Stream::counter(&[3; 32], &[4; 16])), ("record", Stream::extended(&[5; 32], b"message"))] {
            let started = std::time::Instant::now();
            for i in 0..20_000 {
                stream.apply(i * 16_384, &mut data);
            }
            let rate = 20_000.0 * 16_384.0 / started.elapsed().as_secs_f64() / 1e6;
            println!("{name} mask: {rate:.0} MB/s ({})", data[0]);
        }
    }
}
