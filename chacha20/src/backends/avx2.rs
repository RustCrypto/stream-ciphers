//! AVX2 backend.
use crate::{Rounds, Variant};
use core::marker::PhantomData;

#[cfg(feature = "rng")]
use crate::ChaChaCore;

#[cfg(feature = "cipher")]
use crate::{STATE_WORDS, chacha::Block};

#[cfg(feature = "cipher")]
use cipher::{
    BlockSizeUser, ParBlocks, ParBlocksSizeUser, StreamCipherBackend, StreamCipherClosure,
    consts::{U6, U64},
};

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// Number of `__m256i` used to store the blocks that the cipher processes in parallel.
///
/// Each one holds two blocks. Six blocks need twelve of the sixteen AVX2 registers for
/// their state, which leaves enough for the temporaries; eight blocks would have to
/// spill state to the stack on every round.
#[cfg(feature = "cipher")]
const CIPHER_N: usize = 3;

/// Number of `__m256i` used to store the blocks that the RNG generates in parallel.
#[cfg(feature = "rng")]
const RNG_N: usize = 2;

#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
#[cfg_attr(chacha20_backend = "avx512", expect(unused))]
pub(crate) fn inner<R, F, V>(state: &mut [u32; STATE_WORDS], f: F)
where
    R: Rounds,
    F: StreamCipherClosure<BlockSize = U64>,
    V: Variant,
{
    let (chunks, tail) = state.as_chunks();
    assert!(tail.is_empty());

    let v = [
        broadcast_load(&chunks[0]),
        broadcast_load(&chunks[1]),
        broadcast_load(&chunks[2]),
    ];
    let mut c = broadcast_load(&chunks[3]);

    c = match size_of::<V::Counter>() {
        4 => _mm256_add_epi32(c, _mm256_set_epi32(0, 0, 0, 1, 0, 0, 0, 0)),
        8 => _mm256_add_epi64(c, _mm256_set_epi64x(0, 1, 0, 0)),
        _ => unreachable!(),
    };
    let mut ctr = [c; CIPHER_N];
    for i in 0..CIPHER_N {
        ctr[i] = c;
        c = match size_of::<V::Counter>() {
            4 => _mm256_add_epi32(c, _mm256_set_epi32(0, 0, 0, 2, 0, 0, 0, 2)),
            8 => _mm256_add_epi64(c, _mm256_set_epi64x(0, 2, 0, 2)),
            _ => unreachable!(),
        };
    }
    let mut backend = Backend::<R, V, CIPHER_N> {
        v,
        ctr,
        _pd: PhantomData,
    };

    f.call(&mut backend);

    state[12] = _mm256_extract_epi32(backend.ctr[0], 0).cast_unsigned();
    match size_of::<V::Counter>() {
        4 => {}
        8 => state[13] = _mm256_extract_epi32(backend.ctr[0], 1).cast_unsigned(),
        _ => unreachable!(),
    }
}

#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "rng")]
pub(crate) fn rng_inner<R, V>(core: &mut ChaChaCore<R, V>, buffer: &mut [u32; 64])
where
    R: Rounds,
    V: Variant,
{
    let (chunks, tail) = core.state.as_chunks();
    assert!(tail.is_empty());

    let v = [
        broadcast_load(&chunks[0]),
        broadcast_load(&chunks[1]),
        broadcast_load(&chunks[2]),
    ];
    let mut c = broadcast_load(&chunks[3]);

    c = _mm256_add_epi64(c, _mm256_set_epi64x(0, 1, 0, 0));
    let mut ctr = [c; RNG_N];
    for i in 0..RNG_N {
        ctr[i] = c;
        c = _mm256_add_epi64(c, _mm256_set_epi64x(0, 2, 0, 2));
    }
    let mut backend = Backend::<R, V, RNG_N> {
        v,
        ctr,
        _pd: PhantomData,
    };

    backend.rng_gen_par_ks_blocks(buffer);

    core.state[12] = _mm256_extract_epi32(backend.ctr[0], 0).cast_unsigned();
    core.state[13] = _mm256_extract_epi32(backend.ctr[0], 1).cast_unsigned();
}

struct Backend<R: Rounds, V: Variant, const N: usize> {
    v: [__m256i; 3],
    ctr: [__m256i; N],
    _pd: PhantomData<(R, V)>,
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> BlockSizeUser for Backend<R, V, CIPHER_N> {
    type BlockSize = U64;
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> ParBlocksSizeUser for Backend<R, V, CIPHER_N> {
    type ParBlocksSize = U6;
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> Backend<R, V, CIPHER_N> {
    #[inline]
    #[target_feature(enable = "avx2")]
    fn gen_ks_block_inner(&mut self, block: &mut Block) {
        let [v] = rounds::<R, 1>(&self.v, &[self.ctr[0]]);
        advance::<V, CIPHER_N>(&mut self.ctr, 1);

        let block_ptr: *mut __m128i = block.as_mut_ptr().cast();
        for i in 0..4 {
            let vh = _mm256_extracti128_si256::<0>(v[i]);
            // SAFETY: we do not write outside of the `block` allocation and
            // the intrinsic supports unaligned stores
            unsafe { _mm_storeu_si128(block_ptr.add(i), vh) };
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn gen_par_ks_blocks_inner(&mut self, blocks: &mut ParBlocks<Self>) {
        let vs = rounds::<R, CIPHER_N>(&self.v, &self.ctr);
        let n = 2 * i32::try_from(CIPHER_N).expect("CIPHER_N fits into i32");
        advance::<V, CIPHER_N>(&mut self.ctr, n);
        store(vs, &mut blocks.0);
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn gen_tail_blocks_inner(&mut self, mut blocks: &mut [Block]) {
        assert!(blocks.len() < 2 * CIPHER_N);
        // Only run the rounds over as many registers as the tail needs.
        if let Some((quad, rest)) = blocks.split_first_chunk_mut::<4>() {
            let vs = rounds::<R, 2>(&self.v, &[self.ctr[0], self.ctr[1]]);
            advance::<V, CIPHER_N>(&mut self.ctr, 4);
            store(vs, quad);
            blocks = rest;
        };
        if let Some((pair, rest)) = blocks.split_first_chunk_mut::<2>() {
            let vs = rounds::<R, 1>(&self.v, &[self.ctr[0]]);
            advance::<V, CIPHER_N>(&mut self.ctr, 2);
            store(vs, pair);
            blocks = rest;
        };

        if let [block] = blocks {
            self.gen_ks_block(block);
        }
    }
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> StreamCipherBackend for Backend<R, V, CIPHER_N> {
    #[inline(always)]
    fn gen_ks_block(&mut self, block: &mut Block) {
        // SAFETY: the backend is used only after required target feature check
        unsafe {
            self.gen_ks_block_inner(block);
        }
    }

    #[inline(always)]
    fn gen_par_ks_blocks(&mut self, blocks: &mut ParBlocks<Self>) {
        // SAFETY: the backend is used only after required target feature check
        unsafe {
            self.gen_par_ks_blocks_inner(blocks);
        }
    }

    #[inline(always)]
    fn gen_tail_blocks(&mut self, blocks: &mut [Block]) {
        // SAFETY: the backend is used only after required target feature check
        unsafe {
            self.gen_tail_blocks_inner(blocks);
        }
    }
}

/// Advances every block counter by the given number of blocks.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
fn advance<V: Variant, const N: usize>(ctr: &mut [__m256i; N], blocks: i32) {
    for c in ctr.iter_mut() {
        *c = match size_of::<V::Counter>() {
            4 => _mm256_add_epi32(*c, _mm256_set_epi32(0, 0, 0, blocks, 0, 0, 0, blocks)),
            8 => _mm256_add_epi64(
                *c,
                _mm256_set_epi64x(0, i64::from(blocks), 0, i64::from(blocks)),
            ),
            _ => unreachable!(),
        }
    }
}

#[cfg(feature = "rng")]
impl<R: Rounds, V: Variant> Backend<R, V, RNG_N> {
    #[inline]
    #[target_feature(enable = "avx2")]
    fn rng_gen_par_ks_blocks(&mut self, blocks: &mut [u32; 64]) {
        let vs = rounds::<R, RNG_N>(&self.v, &self.ctr);

        let pb = 2 * i64::try_from(RNG_N).expect("RNG_N fits into i64");

        for c in self.ctr.iter_mut() {
            *c = _mm256_add_epi64(*c, _mm256_set_epi64x(0, pb, 0, pb));
        }

        assert_eq!(size_of_val(&vs), size_of_val(blocks));

        let mut blocks_ptr: *mut __m128i = blocks.as_mut_ptr().cast();

        for v in vs {
            for j in 0..4 {
                // SAFETY: we do not write outside of the `blocks` allocation and
                // the intrinsic supports unaligned stores
                unsafe { _mm256_storeu2_m128i(blocks_ptr.add(4 + j), blocks_ptr.add(j), v[j]) }
            }
            blocks_ptr = blocks_ptr.wrapping_add(8);
        }
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn rounds<R: Rounds, const N: usize>(v: &[__m256i; 3], c: &[__m256i; N]) -> [[__m256i; 4]; N] {
    let mut vs: [[__m256i; 4]; N] = [[_mm256_setzero_si256(); 4]; N];
    for i in 0..N {
        vs[i] = [v[0], v[1], v[2], c[i]];
    }
    let rol16_mask = _mm256_set_epi64x(
        0x0d0c_0f0e_0908_0b0a,
        0x0504_0706_0100_0302,
        0x0d0c_0f0e_0908_0b0a,
        0x0504_0706_0100_0302,
    );
    let rol8_mask = _mm256_set_epi64x(
        0x0e0d_0c0f_0a09_080b,
        0x0605_0407_0201_0003,
        0x0e0d_0c0f_0a09_080b,
        0x0605_0407_0201_0003,
    );

    // The masks are hidden from the optimizer so that each rotation stays a single byte
    // shuffle, instead of being split into a pair of word shuffles.
    let rol16_mask = core::hint::black_box(rol16_mask);
    let rol8_mask = core::hint::black_box(rol8_mask);

    for _ in 0..R::COUNT {
        double_quarter_round(&mut vs, rol16_mask, rol8_mask);
    }

    for i in 0..N {
        for j in 0..3 {
            vs[i][j] = _mm256_add_epi32(vs[i][j], v[j]);
        }
        vs[i][3] = _mm256_add_epi32(vs[i][3], c[i]);
    }

    vs
}

#[inline]
#[target_feature(enable = "avx2")]
fn double_quarter_round<const N: usize>(
    v: &mut [[__m256i; 4]; N],
    rol16_mask: __m256i,
    rol8_mask: __m256i,
) {
    add_xor_rot(v, rol16_mask, rol8_mask);
    rows_to_cols(v);
    add_xor_rot(v, rol16_mask, rol8_mask);
    cols_to_rows(v);
}

/// The goal of this function is to transform the state words from:
/// ```text
/// [a0, a1, a2, a3]    [ 0,  1,  2,  3]
/// [b0, b1, b2, b3] == [ 4,  5,  6,  7]
/// [c0, c1, c2, c3]    [ 8,  9, 10, 11]
/// [d0, d1, d2, d3]    [12, 13, 14, 15]
/// ```
///
/// to:
/// ```text
/// [a0, a1, a2, a3]    [ 0,  1,  2,  3]
/// [b1, b2, b3, b0] == [ 5,  6,  7,  4]
/// [c2, c3, c0, c1]    [10, 11,  8,  9]
/// [d3, d0, d1, d2]    [15, 12, 13, 14]
/// ```
///
/// so that we can apply [`add_xor_rot`] to the resulting columns, and have it compute the
/// "diagonal rounds" (as defined in RFC 7539) in parallel. In practice, this shuffle is
/// non-optimal: the last state word to be altered in `add_xor_rot` is `b`, so the shuffle
/// blocks on the result of `b` being calculated.
///
/// We can optimize this by observing that the four quarter rounds in `add_xor_rot` are
/// data-independent: they only access a single column of the state, and thus the order of
/// the columns does not matter. We therefore instead shuffle the other three state words,
/// to obtain the following equivalent layout:
/// ```text
/// [a3, a0, a1, a2]    [ 3,  0,  1,  2]
/// [b0, b1, b2, b3] == [ 4,  5,  6,  7]
/// [c1, c2, c3, c0]    [ 9, 10, 11,  8]
/// [d2, d3, d0, d1]    [14, 15, 12, 13]
/// ```
///
/// See https://github.com/sneves/blake2-avx2/pull/4 for additional details. The earliest
/// known occurrence of this optimization is in floodyberry's SSE4 ChaCha code from 2014:
/// - https://github.com/floodyberry/chacha-opt/blob/0ab65cb99f5016633b652edebaf3691ceb4ff753/chacha_blocks_ssse3-64.S#L639-L643
#[inline]
#[target_feature(enable = "avx2")]
fn rows_to_cols<const N: usize>(vs: &mut [[__m256i; 4]; N]) {
    // c >>>= 32; d >>>= 64; a >>>= 96;
    for [a, _, c, d] in vs {
        *c = _mm256_shuffle_epi32(*c, 0b_00_11_10_01); // _MM_SHUFFLE(0, 3, 2, 1)
        *d = _mm256_shuffle_epi32(*d, 0b_01_00_11_10); // _MM_SHUFFLE(1, 0, 3, 2)
        *a = _mm256_shuffle_epi32(*a, 0b_10_01_00_11); // _MM_SHUFFLE(2, 1, 0, 3)
    }
}

/// The goal of this function is to transform the state words from:
/// ```text
/// [a3, a0, a1, a2]    [ 3,  0,  1,  2]
/// [b0, b1, b2, b3] == [ 4,  5,  6,  7]
/// [c1, c2, c3, c0]    [ 9, 10, 11,  8]
/// [d2, d3, d0, d1]    [14, 15, 12, 13]
/// ```
///
/// to:
/// ```text
/// [a0, a1, a2, a3]    [ 0,  1,  2,  3]
/// [b0, b1, b2, b3] == [ 4,  5,  6,  7]
/// [c0, c1, c2, c3]    [ 8,  9, 10, 11]
/// [d0, d1, d2, d3]    [12, 13, 14, 15]
/// ```
///
/// reversing the transformation of [`rows_to_cols`].
#[inline]
#[target_feature(enable = "avx2")]
fn cols_to_rows<const N: usize>(vs: &mut [[__m256i; 4]; N]) {
    // c <<<= 32; d <<<= 64; a <<<= 96;
    for [a, _, c, d] in vs {
        *c = _mm256_shuffle_epi32(*c, 0b_10_01_00_11); // _MM_SHUFFLE(2, 1, 0, 3)
        *d = _mm256_shuffle_epi32(*d, 0b_01_00_11_10); // _MM_SHUFFLE(1, 0, 3, 2)
        *a = _mm256_shuffle_epi32(*a, 0b_00_11_10_01); // _MM_SHUFFLE(0, 3, 2, 1)
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn add_xor_rot<const N: usize>(
    vs: &mut [[__m256i; 4]; N],
    rol16_mask: __m256i,
    rol8_mask: __m256i,
) {
    // a += b; d ^= a; d <<<= (16, 16, 16, 16);
    for [a, b, _, d] in vs.iter_mut() {
        *a = _mm256_add_epi32(*a, *b);
        *d = _mm256_xor_si256(*d, *a);
        *d = _mm256_shuffle_epi8(*d, rol16_mask);
    }

    // c += d; b ^= c; b <<<= (12, 12, 12, 12);
    for [_, b, c, d] in vs.iter_mut() {
        *c = _mm256_add_epi32(*c, *d);
        *b = _mm256_xor_si256(*b, *c);
        *b = _mm256_xor_si256(_mm256_slli_epi32(*b, 12), _mm256_srli_epi32(*b, 20));
    }

    // a += b; d ^= a; d <<<= (8, 8, 8, 8);
    for [a, b, _, d] in vs.iter_mut() {
        *a = _mm256_add_epi32(*a, *b);
        *d = _mm256_xor_si256(*d, *a);
        *d = _mm256_shuffle_epi8(*d, rol8_mask);
    }

    // c += d; b ^= c; b <<<= (7, 7, 7, 7);
    for [_, b, c, d] in vs.iter_mut() {
        *c = _mm256_add_epi32(*c, *d);
        *b = _mm256_xor_si256(*b, *c);
        *b = _mm256_xor_si256(_mm256_slli_epi32(*b, 7), _mm256_srli_epi32(*b, 25));
    }
}

/// Writes `2 * N` keystream blocks to `block_ptr`.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
fn store<const N: usize, const M: usize>(vs: [[__m256i; 4]; N], blocks: &mut [Block; M]) {
    const { assert!(size_of::<[[__m256i; 4]; N]>() == size_of::<[Block; M]>()) };

    let mut blocks_ptr: *mut __m128i = blocks.as_mut_ptr().cast();

    for v in vs {
        for j in 0..4 {
            // SAFETY: we do not write outside of the `blocks` allocation and
            // the intrinsic supports unaligned stores
            unsafe { _mm256_storeu2_m128i(blocks_ptr.add(4 + j), blocks_ptr.add(j), v[j]) }
        }
        blocks_ptr = blocks_ptr.wrapping_add(8);
    }
}

#[target_feature(enable = "avx2")]
fn broadcast_load(state: &[u32; 4]) -> __m256i {
    const { assert!(size_of::<[u32; 4]>() == size_of::<__m128i>()) }

    // SAFETY: any bit pattern is valid for `__m128i`,
    // sizes of `[u32; 4]` and `__m128i` are equal, and
    // `_mm_loadu_si128` supports unaligned loads
    let val = unsafe { _mm_loadu_si128(state.as_ptr().cast()) };
    _mm256_broadcastsi128_si256(val)
}
