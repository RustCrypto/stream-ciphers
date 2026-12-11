//! Keystream of every request size against a scalar ChaCha reference.
#![cfg(feature = "cipher")]

use chacha20::{ChaCha8, ChaCha12, ChaCha20, KeyIvInit};
use cipher::{
    StreamCipher,
    consts::{U12, U32},
};
use hex_literal::hex;

const KEY: [u8; 32] = hex!("750e3ba1528f6c04d927e04b9138aa6d1fc4805e33b709f26ad1489c2e75bb13");
const NONCE: [u8; 12] = hex!("4a00913ce8075db2661fc328");

fn le_words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Returns one block of the ChaCha block function of RFC 8439 section 2.3.
fn reference_block(state: &[u32], double_rounds: usize) -> Vec<u8> {
    fn quarter_round(x: &mut [u32], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }

    let mut x = state.to_vec();
    for _ in 0..double_rounds {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    x.iter()
        .zip(state)
        .flat_map(|(word, initial)| word.wrapping_add(*initial).to_le_bytes())
        .collect()
}

fn reference_state(key: &[u8; 32], counter_and_nonce: &[u32]) -> Vec<u32> {
    let mut state = vec![0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    state.extend(le_words(key));
    state.extend_from_slice(counter_and_nonce);
    state
}

fn request_sizes() -> impl Iterator<Item = usize> {
    (1..=17)
        .map(|blocks| 64 * blocks)
        .chain([1, 17, 63, 65, 100, 1000])
}

fn assert_matches_reference<C: KeyIvInit<KeySize = U32, IvSize = U12> + StreamCipher>(
    double_rounds: usize,
) {
    let nonce = le_words(&NONCE);
    let mut expected = Vec::new();
    for counter in 0..22 {
        let state = reference_state(&KEY, &[counter, nonce[0], nonce[1], nonce[2]]);
        expected.extend(reference_block(&state, double_rounds));
    }
    expected.truncate(21 * 64 + 17);

    for size in request_sizes() {
        let mut cipher = C::new(&KEY.into(), &NONCE.into());
        let mut keystream = vec![0; expected.len()];
        for request in keystream.chunks_mut(size) {
            cipher.apply_keystream(request);
        }
        assert_eq!(keystream, expected, "requests of {size} bytes");
    }
}

#[test]
fn chacha20_matches_reference() {
    assert_matches_reference::<ChaCha20>(10);
}

#[test]
fn chacha12_matches_reference() {
    assert_matches_reference::<ChaCha12>(6);
}

#[test]
fn chacha8_matches_reference() {
    assert_matches_reference::<ChaCha8>(4);
}

#[test]
fn reference_matches_rfc8439_2_3_2() {
    let key = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let state = reference_state(&key, &[1, 0x0900_0000, 0x4a00_0000, 0]);
    let block = reference_block(&state, 10);
    assert_eq!(block[..8], hex!("10f1e7e4d13b5915"));
    assert_eq!(block[56..], hex!("cbd083e8a2503c4e"));
}

#[cfg(feature = "legacy")]
#[test]
fn chacha20_legacy_carries_into_the_high_counter_word() {
    use chacha20::{ChaCha20Legacy, LegacyNonce};
    use cipher::StreamCipherSeek;

    let nonce = hex!("9e3107c562d84bf0");
    let nonce_words = le_words(&nonce);
    let first: u64 = (1 << 32) - 5;
    let mut expected = Vec::new();
    for counter in first..first + 19 {
        let mut counter_and_nonce = le_words(&counter.to_le_bytes());
        counter_and_nonce.extend_from_slice(&nonce_words);
        expected.extend(reference_block(
            &reference_state(&KEY, &counter_and_nonce),
            10,
        ));
    }

    for size in request_sizes() {
        let mut cipher = ChaCha20Legacy::new(&KEY.into(), &LegacyNonce::from(nonce));
        cipher.seek(first * 64);
        let mut keystream = vec![0; expected.len()];
        for request in keystream.chunks_mut(size) {
            cipher.apply_keystream(request);
        }
        assert_eq!(keystream, expected, "requests of {size} bytes");
    }
}
