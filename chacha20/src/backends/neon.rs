//! NEON-optimized implementation for aarch64 CPUs.
//!
//! Requests of up to three blocks use the row layout of the Crypto++
//! `chacha_simd` implementation by Jack Lloyd and Jeffrey Walton (public
//! domain), with one row of a block in each vector. Requests of four to eight
//! blocks hold one state word of four blocks in each vector instead. The
//! aarch64 ChaCha20-Poly1305 assembly of ring and aws-lc credits this layout to
//! Andrew Moon.

#![allow(unsafe_op_in_unsafe_fn, reason = "needs triage")]

use crate::{Rounds, STATE_WORDS, Variant};
use core::{arch::aarch64::*, marker::PhantomData};

#[cfg(feature = "rng")]
use crate::ChaChaCore;

#[cfg(feature = "cipher")]
use crate::chacha::Block;

#[cfg(feature = "cipher")]
use cipher::{
    BlockSizeUser, ParBlocks, ParBlocksSizeUser, StreamCipherBackend, StreamCipherClosure,
    consts::{U8, U64},
};

struct Backend<R: Rounds, V: Variant> {
    state: [uint32x4_t; 4],
    ctrs: [uint32x4_t; 8],
    _pd: PhantomData<(R, V)>,
}

macro_rules! add_counter {
    ($a:expr, $b:expr, $variant:ty) => {
        match size_of::<<$variant>::Counter>() {
            4 => vaddq_u32($a, $b),
            8 => vreinterpretq_u32_u64(vaddq_u64(
                vreinterpretq_u64_u32($a),
                vreinterpretq_u64_u32($b),
            )),
            _ => unreachable!(),
        }
    };
}

impl<R: Rounds, V: Variant> Backend<R, V> {
    #[inline]
    unsafe fn new(state: &mut [u32; STATE_WORDS]) -> Self {
        let state = [
            vld1q_u32(state.as_ptr().offset(0)),
            vld1q_u32(state.as_ptr().offset(4)),
            vld1q_u32(state.as_ptr().offset(8)),
            vld1q_u32(state.as_ptr().offset(12)),
        ];
        let ctrs = [
            vld1q_u32([1, 0, 0, 0].as_ptr()),
            vld1q_u32([2, 0, 0, 0].as_ptr()),
            vld1q_u32([3, 0, 0, 0].as_ptr()),
            vld1q_u32([4, 0, 0, 0].as_ptr()),
            vld1q_u32([5, 0, 0, 0].as_ptr()),
            vld1q_u32([6, 0, 0, 0].as_ptr()),
            vld1q_u32([7, 0, 0, 0].as_ptr()),
            vld1q_u32([8, 0, 0, 0].as_ptr()),
        ];
        Backend::<R, V> {
            state,
            ctrs,
            _pd: PhantomData,
        }
    }
}

#[inline]
#[cfg(feature = "cipher")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn inner<R, F, V>(state: &mut [u32; STATE_WORDS], f: F)
where
    R: Rounds,
    F: StreamCipherClosure<BlockSize = U64>,
    V: Variant,
{
    let mut backend = Backend::<R, V>::new(state);

    f.call(&mut backend);

    match size_of::<V::Counter>() {
        4 => state[12] = vgetq_lane_u32(backend.state[3], 0),
        8 => vst1q_u64(
            state.as_mut_ptr().offset(12).cast::<u64>(),
            vreinterpretq_u64_u32(backend.state[3]),
        ),
        _ => unreachable!(),
    }
}

/// Sets up backend and blindly writes 4 blocks to dest_ptr.
#[cfg(feature = "rng")]
#[inline]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn rng_inner<R, V>(core: &mut ChaChaCore<R, V>, buffer: &mut [u32; 64])
where
    R: Rounds,
    V: Variant,
{
    let mut backend = Backend::<R, V>::new(&mut core.state);

    backend.write_par_ks_blocks(buffer);

    vst1q_u64(
        core.state.as_mut_ptr().offset(12).cast::<u64>(),
        vreinterpretq_u64_u32(backend.state[3]),
    );
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> BlockSizeUser for Backend<R, V> {
    type BlockSize = U64;
}
#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> ParBlocksSizeUser for Backend<R, V> {
    /// Match OpenSSL's large-buffer path: 8 blocks
    type ParBlocksSize = U8;
}

/// Evaluates to `a = a + b`, where the operands are u32x4s
macro_rules! add_assign_vec {
    ($a:expr, $b:expr) => {
        $a = vaddq_u32($a, $b)
    };
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> StreamCipherBackend for Backend<R, V> {
    #[inline(always)]
    fn gen_ks_block(&mut self, block: &mut Block) {
        // SAFETY: we have used conditional compilation to ensure NEON is available
        unsafe { self.write_row_blocks::<1>(core::slice::from_mut(block)) }
    }

    #[inline(always)]
    fn gen_par_ks_blocks(&mut self, dest: &mut ParBlocks<Self>) {
        // SAFETY: we have used conditional compilation to ensure NEON is available
        unsafe { self.write_ks_blocks(dest) }
    }

    #[inline(always)]
    fn gen_tail_blocks(&mut self, blocks: &mut [Block]) {
        // SAFETY: we have used conditional compilation to ensure NEON is available
        unsafe {
            match blocks.len() {
                0 => {}
                1 => self.write_row_blocks::<1>(blocks),
                2 => self.write_row_blocks::<2>(blocks),
                3 => self.write_row_blocks::<3>(blocks),
                _ => self.write_ks_blocks(blocks),
            }
        }
    }
}

#[cfg(feature = "cipher")]
impl<R: Rounds, V: Variant> Backend<R, V> {
    /// Writes the keystream of `N` blocks in row layout to `blocks` and advances
    /// the counter past them.
    ///
    /// Up to three blocks finish sooner this way than as one set of [`Words`].
    #[inline(always)]
    unsafe fn write_row_blocks<const N: usize>(&mut self, blocks: &mut [Block]) {
        let [s0, s1, s2, s3] = self.state;
        let initial: [[uint32x4_t; 4]; N] = core::array::from_fn(|i| {
            match i.checked_sub(1).and_then(|offset| self.ctrs.get(offset)) {
                Some(&offset) => [s0, s1, s2, add_counter!(s3, offset, V)],
                None => self.state,
            }
        });
        let mut rows = initial;
        // LLVM unrolls each half of ChaCha20's ten double rounds, but not one loop of all ten.
        for _ in 0..R::COUNT / 2 {
            double_quarter_round(&mut rows);
        }
        for _ in R::COUNT / 2..R::COUNT {
            double_quarter_round(&mut rows);
        }
        for ((block, rows), initial) in blocks.iter_mut().zip(rows).zip(initial) {
            for (i, (row, start)) in rows.into_iter().zip(initial).enumerate() {
                vst1q_u8(
                    block.as_mut_ptr().add(i << 4),
                    vreinterpretq_u8_u32(vaddq_u32(row, start)),
                );
            }
        }
        self.advance(N);
    }

    /// Writes the keystream of `blocks.len()` blocks, at most 8, and advances
    /// the counter past them.
    ///
    /// The blocks are computed four at a time as [`Words`].
    #[inline(always)]
    unsafe fn write_ks_blocks(&mut self, blocks: &mut [Block]) {
        let (low, high) = blocks.split_at_mut(blocks.len().min(4));
        let low_initial = broadcast_state::<V>(&self.state, 0);
        let mut low_words = low_initial;
        if high.is_empty() {
            for _ in 0..R::COUNT {
                low_words = double_quarter_round_words(low_words);
            }
        } else {
            let high_initial = broadcast_state::<V>(&self.state, 4);
            let mut high_words = high_initial;
            for _ in 0..R::COUNT {
                low_words = double_quarter_round_words(low_words);
                high_words = double_quarter_round_words(high_words);
            }
            add_and_store_words(high_words, high_initial, high);
        }
        add_and_store_words(low_words, low_initial, low);
        self.advance(blocks.len());
    }

    /// Advances the counter by `blocks`, at most 8.
    #[inline(always)]
    unsafe fn advance(&mut self, blocks: usize) {
        #[allow(clippy::cast_possible_truncation, reason = "at most 8 blocks")]
        let count = vsetq_lane_u32::<0>(blocks as u32, vdupq_n_u32(0));
        self.state[3] = add_counter!(self.state[3], count, V);
    }
}

macro_rules! rotate_left {
    ($v:expr, 8) => {{
        let maskb = [3u8, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
        let mask = vld1q_u8(maskb.as_ptr());

        $v = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32($v), mask))
    }};
    ($v:expr, 16) => {
        $v = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32($v)))
    };
    ($v:expr, $r:literal) => {
        $v = vorrq_u32(vshlq_n_u32($v, $r), vshrq_n_u32($v, 32 - $r))
    };
}

macro_rules! extract {
    ($v:expr, $s:literal) => {
        $v = vextq_u32($v, $v, $s)
    };
}

impl<R: Rounds, V: Variant> Backend<R, V> {
    #[inline(always)]
    /// Generates `num_blocks` blocks and blindly writes them to `dest_ptr`
    ///
    /// `num_blocks` must be greater than 0, and less than or equal to 4.
    ///
    /// # Safety
    /// `dest_ptr` must have at least `64 * num_blocks` bytes available to be
    /// overwritten, or else it could produce undefined behavior
    #[cfg(feature = "rng")]
    unsafe fn write_par_ks_blocks(&mut self, buffer: &mut [u32; 64]) {
        let mut blocks = [
            [self.state[0], self.state[1], self.state[2], self.state[3]],
            [
                self.state[0],
                self.state[1],
                self.state[2],
                add_counter!(self.state[3], self.ctrs[0], V),
            ],
            [
                self.state[0],
                self.state[1],
                self.state[2],
                add_counter!(self.state[3], self.ctrs[1], V),
            ],
            [
                self.state[0],
                self.state[1],
                self.state[2],
                add_counter!(self.state[3], self.ctrs[2], V),
            ],
        ];

        for _ in 0..R::COUNT {
            double_quarter_round(&mut blocks);
        }

        let mut dest_ptr = buffer.as_mut_ptr().cast::<u8>();
        for block in 0..4 {
            // add state to block
            for state_row in 0..3 {
                add_assign_vec!(blocks[block][state_row], self.state[state_row]);
            }
            if block > 0 {
                add_assign_vec!(
                    blocks[block][3],
                    add_counter!(self.state[3], self.ctrs[block - 1], V)
                );
            } else {
                add_assign_vec!(blocks[block][3], self.state[3]);
            }
            // write blocks to buffer
            for state_row in 0..4 {
                #[allow(clippy::cast_sign_loss)]
                vst1q_u8(
                    dest_ptr.offset(state_row << 4),
                    vreinterpretq_u8_u32(blocks[block][state_row as usize]),
                );
            }
            dest_ptr = dest_ptr.add(64);
        }
        self.state[3] = add_counter!(self.state[3], self.ctrs[3], V);
    }
}

#[inline]
unsafe fn double_quarter_round<const N: usize>(blocks: &mut [[uint32x4_t; 4]; N]) {
    add_xor_rot(blocks);
    rows_to_cols(blocks);
    add_xor_rot(blocks);
    cols_to_rows(blocks);
}

#[inline]
unsafe fn add_xor_rot<const N: usize>(blocks: &mut [[uint32x4_t; 4]; N]) {
    /// Evaluates to `a = a ^ b`, where the operands are u32x4s
    macro_rules! xor_assign_vec {
        ($a:expr, $b:expr) => {
            $a = veorq_u32($a, $b)
        };
    }
    for block in blocks.iter_mut() {
        // this part of the code cannot be reduced much more without having
        // to deal with some problems regarding `rotate_left` requiring the second
        // argument to be a const, and const arrays cannot be indexed by non-consts
        add_assign_vec!(block[0], block[1]);
        xor_assign_vec!(block[3], block[0]);
        rotate_left!(block[3], 16);

        add_assign_vec!(block[2], block[3]);
        xor_assign_vec!(block[1], block[2]);
        rotate_left!(block[1], 12);

        add_assign_vec!(block[0], block[1]);
        xor_assign_vec!(block[3], block[0]);
        rotate_left!(block[3], 8);

        add_assign_vec!(block[2], block[3]);
        xor_assign_vec!(block[1], block[2]);
        rotate_left!(block[1], 7);
    }
}

#[inline]
unsafe fn rows_to_cols<const N: usize>(blocks: &mut [[uint32x4_t; 4]; N]) {
    for block in blocks.iter_mut() {
        extract!(block[1], 1);
        extract!(block[2], 2);
        extract!(block[3], 3);
    }
}

#[inline]
unsafe fn cols_to_rows<const N: usize>(blocks: &mut [[uint32x4_t; 4]; N]) {
    for block in blocks.iter_mut() {
        extract!(block[1], 3);
        extract!(block[2], 2);
        extract!(block[3], 1);
    }
}

/// The state of four consecutive blocks with a single word of all four in each
/// vector, so that the quarter rounds need no shuffles between them.
#[cfg(feature = "cipher")]
type Words = [uint32x4_t; 16];

/// Returns the state of the four blocks from `offset` blocks past the counter
/// in `rows`, with each word broadcast to all four lanes.
#[cfg(feature = "cipher")]
#[inline(always)]
unsafe fn broadcast_state<V: Variant>(rows: &[uint32x4_t; 4], offset: u32) -> Words {
    let [r0, r1, r2, r3] = *rows;
    let lanes = vaddq_u32(vdupq_n_u32(offset), vld1q_u32([0, 1, 2, 3].as_ptr()));
    let base = vdupq_laneq_u32::<0>(r3);
    let counter = vaddq_u32(base, lanes);
    let mut word13 = vdupq_laneq_u32::<1>(r3);
    if size_of::<V::Counter>() == 8 {
        // A lane whose low counter word wrapped is below `base`, and
        // subtracting its all-ones comparison mask adds the carry.
        word13 = vsubq_u32(word13, vcltq_u32(counter, base));
    }
    [
        vdupq_laneq_u32::<0>(r0),
        vdupq_laneq_u32::<1>(r0),
        vdupq_laneq_u32::<2>(r0),
        vdupq_laneq_u32::<3>(r0),
        vdupq_laneq_u32::<0>(r1),
        vdupq_laneq_u32::<1>(r1),
        vdupq_laneq_u32::<2>(r1),
        vdupq_laneq_u32::<3>(r1),
        vdupq_laneq_u32::<0>(r2),
        vdupq_laneq_u32::<1>(r2),
        vdupq_laneq_u32::<2>(r2),
        vdupq_laneq_u32::<3>(r2),
        counter,
        word13,
        vdupq_laneq_u32::<2>(r3),
        vdupq_laneq_u32::<3>(r3),
    ]
}

#[cfg(feature = "cipher")]
macro_rules! quarter_round_words {
    ($a:ident, $b:ident, $c:ident, $d:ident) => {
        $a = vaddq_u32($a, $b);
        $d = veorq_u32($d, $a);
        rotate_left!($d, 16);
        $c = vaddq_u32($c, $d);
        $b = veorq_u32($b, $c);
        rotate_left!($b, 12);
        $a = vaddq_u32($a, $b);
        $d = veorq_u32($d, $a);
        rotate_left!($d, 8);
        $c = vaddq_u32($c, $d);
        $b = veorq_u32($b, $c);
        rotate_left!($b, 7);
    };
}

#[cfg(feature = "cipher")]
#[inline(always)]
unsafe fn double_quarter_round_words(words: Words) -> Words {
    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
        mut x8,
        mut x9,
        mut x10,
        mut x11,
        mut x12,
        mut x13,
        mut x14,
        mut x15,
    ] = words;
    quarter_round_words!(x0, x4, x8, x12);
    quarter_round_words!(x1, x5, x9, x13);
    quarter_round_words!(x2, x6, x10, x14);
    quarter_round_words!(x3, x7, x11, x15);
    quarter_round_words!(x0, x5, x10, x15);
    quarter_round_words!(x1, x6, x11, x12);
    quarter_round_words!(x2, x7, x8, x13);
    quarter_round_words!(x3, x4, x9, x14);
    [
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
    ]
}

/// Returns the rows of the four blocks whose words `a`, `b`, `c` and `d` hold.
#[cfg(feature = "cipher")]
#[inline(always)]
unsafe fn transpose(a: uint32x4_t, b: uint32x4_t, c: uint32x4_t, d: uint32x4_t) -> [uint32x4_t; 4] {
    let ab_even = vreinterpretq_u64_u32(vtrn1q_u32(a, b));
    let ab_odd = vreinterpretq_u64_u32(vtrn2q_u32(a, b));
    let cd_even = vreinterpretq_u64_u32(vtrn1q_u32(c, d));
    let cd_odd = vreinterpretq_u64_u32(vtrn2q_u32(c, d));
    [
        vreinterpretq_u32_u64(vtrn1q_u64(ab_even, cd_even)),
        vreinterpretq_u32_u64(vtrn1q_u64(ab_odd, cd_odd)),
        vreinterpretq_u32_u64(vtrn2q_u64(ab_even, cd_even)),
        vreinterpretq_u32_u64(vtrn2q_u64(ab_odd, cd_odd)),
    ]
}

/// Adds `initial` to `words` and writes the first `blocks.len()` of the four
/// blocks to `blocks`.
#[cfg(feature = "cipher")]
#[inline(always)]
unsafe fn add_and_store_words(words: Words, initial: Words, blocks: &mut [Block]) {
    let mut sum = words;
    for (word, start) in sum.iter_mut().zip(initial) {
        *word = vaddq_u32(*word, start);
    }
    let [
        x0,
        x1,
        x2,
        x3,
        x4,
        x5,
        x6,
        x7,
        x8,
        x9,
        x10,
        x11,
        x12,
        x13,
        x14,
        x15,
    ] = sum;
    let [a0, a1, a2, a3] = transpose(x0, x1, x2, x3);
    let [b0, b1, b2, b3] = transpose(x4, x5, x6, x7);
    let [c0, c1, c2, c3] = transpose(x8, x9, x10, x11);
    let [d0, d1, d2, d3] = transpose(x12, x13, x14, x15);
    let rows = [
        [a0, b0, c0, d0],
        [a1, b1, c1, d1],
        [a2, b2, c2, d2],
        [a3, b3, c3, d3],
    ];
    for (block, rows) in blocks.iter_mut().zip(rows) {
        for (i, row) in rows.into_iter().enumerate() {
            vst1q_u8(block.as_mut_ptr().add(i << 4), vreinterpretq_u8_u32(row));
        }
    }
}
