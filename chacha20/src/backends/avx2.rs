//! AVX2 backend.

#![allow(unsafe_op_in_unsafe_fn, reason = "needs triage")]
#![allow(clippy::cast_possible_truncation, reason = "needs triage")]
#![allow(clippy::cast_possible_wrap, reason = "needs triage")]
#![allow(clippy::cast_sign_loss, reason = "needs triage")]
#![allow(clippy::undocumented_unsafe_blocks, reason = "TODO")]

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
pub(crate) unsafe fn inner<R, F, V>(state: &mut [u32; STATE_WORDS], f: F)
where
    R: Rounds,
    F: StreamCipherClosure<BlockSize = U64>,
    V: Variant,
{
    let state_ptr = state.as_ptr().cast::<__m128i>();
    let v = [
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(0))),
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(1))),
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(2))),
    ];
    let mut c = _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(3)));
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

    state[12] = _mm256_extract_epi32(backend.ctr[0], 0) as u32;
    match size_of::<V::Counter>() {
        4 => {}
        8 => state[13] = _mm256_extract_epi32(backend.ctr[0], 1) as u32,
        _ => unreachable!(),
    }
}

#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "rng")]
pub(crate) unsafe fn rng_inner<R, V>(core: &mut ChaChaCore<R, V>, buffer: &mut [u32; 64])
where
    R: Rounds,
    V: Variant,
{
    let state_ptr = core.state.as_ptr().cast::<__m128i>();
    let v = [
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(0))),
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(1))),
        _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(2))),
    ];
    let mut c = _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(3)));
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

    core.state[12] = _mm256_extract_epi32(backend.ctr[0], 0) as u32;
    core.state[13] = _mm256_extract_epi32(backend.ctr[0], 1) as u32;
}

/// Work that a caller runs in between the rounds of [`ParState::gen_ks_blocks`].
///
/// This is for work that uses different execution resources of the CPU than the
/// cipher's vector instructions, such as scalar multiplications, so that the two
/// overlap. Implementations should mark the method `#[inline(always)]`, and have it do
/// a small, fixed amount of straight-line work for each round: the cipher's state is
/// held in registers across it.
#[cfg(feature = "cipher")]
pub trait Interleave {
    /// Runs the work that is scheduled after double round `ROUND`, counted from zero.
    fn after_double_round<const ROUND: usize>(&mut self);
}

/// No work in between the rounds.
#[cfg(feature = "cipher")]
#[derive(Clone, Copy, Debug)]
pub struct NoWork;

#[cfg(feature = "cipher")]
impl Interleave for NoWork {
    #[inline(always)]
    fn after_double_round<const ROUND: usize>(&mut self) {}
}

/// The state of a ChaCha cipher with a 32-bit block counter that generates
/// [`Self::PAR_BLOCKS`] blocks of keystream at a time.
#[cfg(feature = "cipher")]
#[derive(Clone)]
pub struct ParState<R: Rounds> {
    v: [__m256i; 3],
    ctr: [__m256i; CIPHER_N],
    _pd: PhantomData<R>,
}

#[cfg(feature = "cipher")]
impl<R: Rounds> core::fmt::Debug for ParState<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ParState").finish_non_exhaustive()
    }
}

#[cfg(feature = "cipher")]
impl<R: Rounds> ParState<R> {
    /// The number of blocks that [`Self::gen_ks_blocks`] generates.
    pub const PAR_BLOCKS: usize = 2 * CIPHER_N;

    /// The number of bytes of keystream that [`Self::gen_ks_blocks`] generates.
    pub const PAR_SIZE: usize = 64 * Self::PAR_BLOCKS;

    /// Creates the state from the 16 words of a ChaCha state. The first block that is
    /// generated is the one for the block counter in word 12.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[must_use]
    #[target_feature(enable = "avx2")]
    pub unsafe fn new(state: &[u32; STATE_WORDS]) -> Self {
        let state_ptr = state.as_ptr().cast::<__m128i>();
        let v = [
            _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(0))),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(1))),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(2))),
        ];
        let mut c = _mm256_broadcastsi128_si256(_mm_loadu_si128(state_ptr.add(3)));
        c = _mm256_add_epi32(c, _mm256_set_epi32(0, 0, 0, 1, 0, 0, 0, 0));
        let mut ctr = [c; CIPHER_N];
        for slot in &mut ctr {
            *slot = c;
            c = _mm256_add_epi32(c, _mm256_set_epi32(0, 0, 0, 2, 0, 0, 0, 2));
        }
        Self {
            v,
            ctr,
            _pd: PhantomData,
        }
    }

    /// Writes the next [`Self::PAR_SIZE`] bytes of keystream to `keystream`, running
    /// `work` after each double round.
    ///
    /// The caller is responsible for not generating more blocks than the 32-bit block
    /// counter allows.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, and `keystream` must be valid for writes of
    /// [`Self::PAR_SIZE`] bytes.
    #[target_feature(enable = "avx2")]
    pub unsafe fn gen_ks_blocks(&mut self, keystream: *mut u8, work: impl Interleave) {
        let vs = rounds_interleaved::<R, CIPHER_N>(&self.v, &self.ctr, work);
        store(vs, keystream.cast());

        let blocks = 2 * CIPHER_N as i32;
        for c in &mut self.ctr {
            *c = _mm256_add_epi32(*c, _mm256_set_epi32(0, 0, 0, blocks, 0, 0, 0, blocks));
        }
    }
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
impl<R: Rounds, V: Variant> StreamCipherBackend for Backend<R, V, CIPHER_N> {
    #[inline(always)]
    fn gen_ks_block(&mut self, block: &mut Block) {
        unsafe {
            let vs = rounds::<R, 1>(&self.v, &[self.ctr[0]]);
            advance::<V, CIPHER_N>(&mut self.ctr, 1);

            let t: [__m128i; 8] = core::mem::transmute(vs[0]);
            let block_ptr = block.as_mut_ptr().cast::<__m128i>();
            for i in 0..4 {
                _mm_storeu_si128(block_ptr.add(i), t[2 * i]);
            }
        }
    }

    #[inline(always)]
    fn gen_par_ks_blocks(&mut self, blocks: &mut ParBlocks<Self>) {
        unsafe {
            let vs = rounds::<R, CIPHER_N>(&self.v, &self.ctr);
            advance::<V, CIPHER_N>(&mut self.ctr, 2 * CIPHER_N as i32);
            store(vs, blocks.as_mut_ptr().cast());
        }
    }

    #[inline(always)]
    fn gen_tail_blocks(&mut self, blocks: &mut [Block]) {
        assert!(blocks.len() < 2 * CIPHER_N);
        // Only run the rounds over as many registers as the tail needs.
        let (quad, blocks) = match blocks.split_first_chunk_mut::<4>() {
            Some((quad, rest)) => (Some(quad), rest),
            None => (None, blocks),
        };
        let (pair, blocks) = match blocks.split_first_chunk_mut::<2>() {
            Some((pair, rest)) => (Some(pair), rest),
            None => (None, blocks),
        };
        unsafe {
            if let Some(quad) = quad {
                let vs = rounds::<R, 2>(&self.v, &[self.ctr[0], self.ctr[1]]);
                advance::<V, CIPHER_N>(&mut self.ctr, 4);
                store(vs, quad.as_mut_ptr().cast());
            }
            if let Some(pair) = pair {
                let vs = rounds::<R, 1>(&self.v, &[self.ctr[0]]);
                advance::<V, CIPHER_N>(&mut self.ctr, 2);
                store(vs, pair.as_mut_ptr().cast());
            }
        }
        if let [block] = blocks {
            self.gen_ks_block(block);
        }
    }
}

/// Advances every block counter by the given number of blocks.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
unsafe fn advance<V: Variant, const N: usize>(ctr: &mut [__m256i; N], blocks: i32) {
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

/// Writes `2 * N` keystream blocks to `block_ptr`.
///
/// # Safety
///
/// `block_ptr` must be valid for writes of `2 * N` blocks.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
unsafe fn store<const N: usize>(vs: [[__m256i; 4]; N], mut block_ptr: *mut __m128i) {
    for v in vs {
        let t: [__m128i; 8] = core::mem::transmute(v);
        for i in 0..4 {
            _mm_storeu_si128(block_ptr.add(i), t[2 * i]);
            _mm_storeu_si128(block_ptr.add(4 + i), t[2 * i + 1]);
        }
        block_ptr = block_ptr.add(8);
    }
}

#[cfg(feature = "rng")]
impl<R: Rounds, V: Variant> Backend<R, V, RNG_N> {
    #[inline(always)]
    fn rng_gen_par_ks_blocks(&mut self, blocks: &mut [u32; 64]) {
        unsafe {
            let vs = rounds::<R, RNG_N>(&self.v, &self.ctr);

            let pb = 2 * RNG_N as i32;
            for c in self.ctr.iter_mut() {
                *c = _mm256_add_epi64(*c, _mm256_set_epi64x(0, i64::from(pb), 0, i64::from(pb)));
            }

            let mut block_ptr = blocks.as_mut_ptr().cast::<__m128i>();
            for v in vs {
                let t: [__m128i; 8] = core::mem::transmute(v);
                for i in 0..4 {
                    _mm_storeu_si128(block_ptr.add(i), t[2 * i]);
                    _mm_storeu_si128(block_ptr.add(4 + i), t[2 * i + 1]);
                }
                block_ptr = block_ptr.add(8);
            }
        }
    }
}

/// Runs the rounds over `2 * N` blocks.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn rounds<R: Rounds, const N: usize>(
    v: &[__m256i; 3],
    c: &[__m256i; N],
) -> [[__m256i; 4]; N] {
    let mut vs = initial_rows(v, c);
    let (rol16_mask, rol8_mask) = rotation_masks();

    for _ in 0..R::COUNT {
        double_quarter_round(&mut vs, rol16_mask, rol8_mask);
    }

    add_initial_rows(&mut vs, v, c);
    vs
}

/// Runs the rounds over `2 * N` blocks, with `work` after each double round.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
unsafe fn rounds_interleaved<R: Rounds, const N: usize>(
    v: &[__m256i; 3],
    c: &[__m256i; N],
    mut work: impl Interleave,
) -> [[__m256i; 4]; N] {
    let mut vs = initial_rows(v, c);
    let (rol16_mask, rol8_mask) = rotation_masks();

    // The rounds are written out instead of looped over so that the work after each is
    // straight-line code specialized to its round. With a loop, the compiler spills the
    // cipher's state to the stack around the work. Without any work, the loop in
    // `rounds` is faster.
    macro_rules! double_rounds {
        ($($round:literal)*) => {$(
            if R::COUNT > $round {
                double_quarter_round(&mut vs, rol16_mask, rol8_mask);
                order_before_work(&mut vs);
                work.after_double_round::<$round>();
            }
        )*};
    }
    double_rounds!(0 1 2 3 4 5 6 7 8 9);
    const { assert!(R::COUNT <= 10) };

    add_initial_rows(&mut vs, v, c);
    vs
}

/// Makes the compiler finish the rounds so far before the work that follows.
///
/// The cipher's rounds and the caller's work don't depend on each other, so the compiler
/// is otherwise free to move all of the work ahead of the rounds or behind them, which
/// removes the benefit of interleaving them without changing any result. Passing a
/// register of each pair of blocks through an empty assembly block hides its value from
/// the compiler at this point, which pins the rounds before it in place.
#[inline]
#[target_feature(enable = "avx2")]
#[cfg(feature = "cipher")]
unsafe fn order_before_work<const N: usize>(vs: &mut [[__m256i; 4]; N]) {
    for row in vs.iter_mut() {
        core::arch::asm!(
            "/* {0} */",
            inout(ymm_reg) row[0],
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// The state at the start of the rounds.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn initial_rows<const N: usize>(v: &[__m256i; 3], c: &[__m256i; N]) -> [[__m256i; 4]; N] {
    let mut vs: [[__m256i; 4]; N] = [[_mm256_setzero_si256(); 4]; N];
    for i in 0..N {
        vs[i] = [v[0], v[1], v[2], c[i]];
    }
    vs
}

/// The byte shuffles that rotate each word left by 16 and by 8 bits.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn rotation_masks() -> (__m256i, __m256i) {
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
    (
        core::hint::black_box(rol16_mask),
        core::hint::black_box(rol8_mask),
    )
}

/// Adds the state from the start of the rounds to the state at the end of them.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn add_initial_rows<const N: usize>(
    vs: &mut [[__m256i; 4]; N],
    v: &[__m256i; 3],
    c: &[__m256i; N],
) {
    for i in 0..N {
        for j in 0..3 {
            vs[i][j] = _mm256_add_epi32(vs[i][j], v[j]);
        }
        vs[i][3] = _mm256_add_epi32(vs[i][3], c[i]);
    }
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn double_quarter_round<const N: usize>(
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
unsafe fn rows_to_cols<const N: usize>(vs: &mut [[__m256i; 4]; N]) {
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
unsafe fn cols_to_rows<const N: usize>(vs: &mut [[__m256i; 4]; N]) {
    // c <<<= 32; d <<<= 64; a <<<= 96;
    for [a, _, c, d] in vs {
        *c = _mm256_shuffle_epi32(*c, 0b_10_01_00_11); // _MM_SHUFFLE(2, 1, 0, 3)
        *d = _mm256_shuffle_epi32(*d, 0b_01_00_11_10); // _MM_SHUFFLE(1, 0, 3, 2)
        *a = _mm256_shuffle_epi32(*a, 0b_00_11_10_01); // _MM_SHUFFLE(0, 3, 2, 1)
    }
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn add_xor_rot<const N: usize>(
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
