//! Tests for the 64-bit block counter of the legacy "djb" ChaCha20 variant.
//!
//! Regression tests for <https://github.com/RustCrypto/stream-ciphers/issues/582>:
//! existing legacy cipher tests never exercised counters above `u32::MAX`, so a
//! backend which saved only the low 32 counter bits passed them.
#![cfg(feature = "legacy")]

use chacha20::{ChaCha20Legacy, KeyIvInit, LegacyNonce};
use cipher::{StreamCipher, StreamCipherSeek};

const KEY: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const NONCE: [u8; 8] = [0x03, 0x01, 0x04, 0x01, 0x05, 0x09, 0x02, 0x06];

/// First 64 keystream bytes for `KEY`/`NONCE` (Bernstein's legacy test vector,
/// also used in `kats.rs`).
const EXPECTED_START: [u8; 64] = [
    0xde, 0xeb, 0x6b, 0x9d, 0x06, 0xdf, 0xf3, 0xe0, 0x91, 0xbf, 0x3a, 0xd4, 0xf4, 0xd4, 0x92, 0xb6,
    0xdd, 0x98, 0x24, 0x6f, 0x69, 0x69, 0x18, 0x02, 0xe4, 0x66, 0xe0, 0x3b, 0xad, 0x23, 0x57, 0x87,
    0x0f, 0x1c, 0x6c, 0x01, 0x0b, 0x6c, 0x2e, 0x65, 0x0c, 0x4b, 0xf5, 0x8d, 0x2d, 0x35, 0xc7, 0x2a,
    0xb6, 0x39, 0x43, 0x70, 0x69, 0xa3, 0x84, 0xe0, 0x31, 0x00, 0x07, 0x8c, 0xc1, 0xd7, 0x35, 0xa0,
];

fn cipher() -> ChaCha20Legacy {
    ChaCha20Legacy::new(&KEY.into(), &LegacyNonce::from(NONCE))
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Independent reference: one legacy ChaCha20 block (64-bit counter, 64-bit nonce).
fn ref_block(counter: u64) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for (i, chunk) in KEY.chunks_exact(4).enumerate() {
        state[4 + i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let [c0, c1, c2, c3, ..] = counter.to_le_bytes();
    state[12] = u32::from_le_bytes([c0, c1, c2, c3]);
    state[13] = (counter >> 32) as u32;
    state[14] = u32::from_le_bytes([NONCE[0], NONCE[1], NONCE[2], NONCE[3]]);
    state[15] = u32::from_le_bytes([NONCE[4], NONCE[5], NONCE[6], NONCE[7]]);

    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for (i, (x, s)) in w.iter().zip(state.iter()).enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.wrapping_add(*s).to_le_bytes());
    }
    out
}

/// Reference keystream starting at byte position `pos`.
fn ref_keystream(pos: u128, out: &mut [u8]) {
    let mut block = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        let p = pos + i as u128;
        let off = (p % 64) as usize;
        if i == 0 || off == 0 {
            block = ref_block(u64::try_from(p / 64).expect("block counter fits in u64"));
        }
        *byte = block[off];
    }
}

fn check(pos: u128, got: &[u8], ctx: &str) {
    let mut want = vec![0u8; got.len()];
    ref_keystream(pos, &mut want);
    assert!(
        got == want.as_slice(),
        "keystream mismatch at byte {pos} ({ctx})"
    );
}

/// Generate `total` bytes starting at `pos` using calls of `chunk` bytes each,
/// so the counter is saved and reloaded between calls.
fn gen_chunked(pos: u128, total: usize, chunk: usize) -> Vec<u8> {
    let mut c = cipher();
    c.seek(pos);
    assert_eq!(c.current_pos::<u128>(), pos);
    let mut out = vec![0u8; total];
    for part in out.chunks_mut(chunk) {
        c.apply_keystream(part);
    }
    assert_eq!(
        c.current_pos::<u128>(),
        pos + total as u128,
        "current_pos after generating {total} bytes from {pos} in {chunk}-byte calls"
    );
    out
}

#[test]
fn reference_matches_known_vector() {
    let mut got = [0u8; 64];
    ref_keystream(0, &mut got);
    assert_eq!(got, EXPECTED_START);
    let mut c = cipher();
    got = [0u8; 64];
    c.apply_keystream(&mut got);
    assert_eq!(got, EXPECTED_START);
}

/// Chunk sizes: 1 (byte-wise), 13 (unaligned), 64 (single block), 100 (partial
/// tail), 256 (4 blocks), 512 (8 blocks), 1024 (16 blocks), and the whole span.
const CHUNKS: [usize; 8] = [1, 13, 64, 100, 256, 512, 1024, 4096];

#[test]
fn counter_crosses_32_bit_boundary() {
    for start_block in [
        u64::from(u32::MAX) - 15,
        u64::from(u32::MAX) - 7,
        u64::from(u32::MAX) - 1,
        u64::from(u32::MAX),
    ] {
        for offset in [0u128, 1, 13, 63] {
            let pos = u128::from(start_block) * 64 + offset;
            // 40 blocks: crosses 0xFFFF_FFFF -> 0x1_0000_0000 well inside the span.
            let total = 40 * 64;
            for chunk in CHUNKS {
                let out = gen_chunked(pos, total, chunk);
                check(pos, &out, &format!("chunk {chunk}, offset {offset}"));
            }
        }
    }
}

#[test]
fn high_32_bits_nonzero() {
    let counters: [u64; 6] = [
        1 << 32,
        (1 << 32) + 1,
        (0x1234_5678 << 32) | 0xFFFF_FFFE,
        (0x1234_5678 << 32) | 0xFFFF_FFFF,
        0xFFFF_FFFF_FFFF_FF00,
        u64::MAX - 40,
    ];
    for ctr in counters {
        for offset in [0u128, 7] {
            let pos = u128::from(ctr) * 64 + offset;
            for chunk in CHUNKS {
                let out = gen_chunked(pos, 32 * 64, chunk);
                check(pos, &out, &format!("ctr {ctr:#x}, chunk {chunk}"));
            }

            // Seeking to block `ctr` and reading one block must equal seeking
            // `k` blocks earlier and skipping those `k` blocks.
            let mut direct = [0u8; 64];
            let mut c = cipher();
            c.seek(u128::from(ctr) * 64);
            c.apply_keystream(&mut direct);
            check(u128::from(ctr) * 64, &direct, "direct");
            for k in [1u64, 3, 4, 6, 8, 16] {
                let mut c = cipher();
                c.seek(u128::from(ctr - k) * 64);
                let mut skip = vec![0u8; usize::try_from(k * 64).expect("small")];
                c.apply_keystream(&mut skip);
                assert_eq!(c.current_pos::<u128>(), u128::from(ctr) * 64);
                let mut got = [0u8; 64];
                c.apply_keystream(&mut got);
                assert_eq!(got, direct, "seek-by-{k} mismatch at counter {ctr:#x}");
                check(u128::from(ctr) * 64, &got, "seek-by-k");
            }
        }
    }
}

#[test]
fn position_tracking_around_boundaries() {
    let mut c = cipher();

    // Just below the 32-bit boundary, unaligned.
    let pos = u128::from(u32::MAX - 1) * 64 + 5;
    c.seek(pos);
    assert_eq!(c.current_pos::<u128>(), pos);
    let mut buf = [0u8; 200];
    c.apply_keystream(&mut buf);
    check(pos, &buf, "boundary pos");
    assert_eq!(c.current_pos::<u128>(), pos + 200);
    assert_eq!(u128::from(c.current_pos::<u64>()), pos + 200);

    // Positions above 2^58 blocks need a `u128` byte position.
    let pos = u128::from((1u64 << 60) + 0xFFFF_FFFF) * 64 + 17;
    assert!(c.try_seek(pos).is_ok());
    assert_eq!(c.current_pos::<u128>(), pos);
    assert!(c.try_current_pos::<u64>().is_err());
    let mut buf = [0u8; 300];
    c.apply_keystream(&mut buf);
    check(pos, &buf, "2^60");
    buf = [0u8; 300];
    c.apply_keystream(&mut buf);
    check(pos + 300, &buf, "2^60 second call");
    assert_eq!(c.current_pos::<u128>(), pos + 600);

    let last_block = u128::from(u64::MAX) * 64;
    // Keystream near the end of the counter space (high 32 bits all ones).
    let mut tail = [0u8; 64 * 8 + 9];
    let near_end = last_block - 64 * 32 + 3;
    c.seek(near_end);
    c.apply_keystream(&mut tail);
    check(near_end, &tail, "near end of counter space");
    tail = [0u8; 64 * 8 + 9];
    c.apply_keystream(&mut tail);
    check(near_end + (64 * 8 + 9), &tail, "near end, second call");
    // End of the 64-bit counter space: the last block is `u64::MAX`.
    assert!(c.try_seek(last_block).is_ok());
    assert_eq!(c.current_pos::<u128>(), last_block);
    // A non-zero byte offset inside the last block is rejected.
    assert!(c.try_seek(last_block + 1).is_err());
    // Seeking past the end is rejected.
    assert!(c.try_seek(last_block + 64).is_err());
}
