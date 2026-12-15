//! Range encoder: C: liblzma/rangecoder/range_encoder.h
//!
//! Symbols are queued (as in liblzma 5.4) and written by `encode`. A queued probability is
//! identified by its index into the owning encoder's flat probability array.
use crate::common::rc::*;

pub const RC_SYMBOLS_MAX: usize = 53;

const RC_BIT_0: u8 = 0;
const RC_BIT_1: u8 = 1;
const RC_DIRECT_0: u8 = 2;
const RC_DIRECT_1: u8 = 3;
const RC_FLUSH: u8 = 4;

#[derive(Clone)]
pub struct RangeEncoder {
    pub low: u64,
    pub cache_size: u64,
    pub range: u32,
    pub cache: u8,
    pub out_total: u64,
    pub count: usize,
    pub pos: usize,
    symbols: [u8; RC_SYMBOLS_MAX],
    probs: [u32; RC_SYMBOLS_MAX],
}

impl RangeEncoder {
    pub fn new() -> Self {
        RangeEncoder {
            low: 0,
            cache_size: 1,
            range: u32::MAX,
            cache: 0,
            out_total: 0,
            count: 0,
            pos: 0,
            symbols: [0; RC_SYMBOLS_MAX],
            probs: [0; RC_SYMBOLS_MAX],
        }
    }

    // C: range_encoder.h:rc_reset
    pub fn reset(&mut self) {
        self.low = 0;
        self.cache_size = 1;
        self.range = u32::MAX;
        self.cache = 0;
        self.out_total = 0;
        self.count = 0;
        self.pos = 0;
    }

    // C: range_encoder.h:rc_forget
    pub fn forget(&mut self) {
        debug_assert!(self.pos == 0);
        self.count = 0;
    }

    // C: range_encoder.h:rc_bit
    #[inline(always)]
    pub fn bit(&mut self, prob: usize, bit: u32) {
        self.symbols[self.count] = bit as u8;
        self.probs[self.count] = prob as u32;
        self.count += 1;
    }

    // C: range_encoder.h:rc_bittree. `base` is the index of probs[0] of the tree.
    #[inline]
    pub fn bittree(&mut self, base: usize, mut bit_count: u32, symbol: u32) {
        let mut model_index: u32 = 1;
        loop {
            bit_count -= 1;
            let bit = (symbol >> bit_count) & 1;
            self.bit(base + model_index as usize, bit);
            model_index = (model_index << 1) + bit;
            if bit_count == 0 {
                break;
            }
        }
    }

    // C: range_encoder.h:rc_bittree_reverse. `base + 1` is the probability of model index 1
    // (`base` may be "-1" relative to an array start; callers pass an isize-derived usize).
    #[inline]
    pub fn bittree_reverse(&mut self, base: isize, mut bit_count: u32, mut symbol: u32) {
        let mut model_index: u32 = 1;
        loop {
            let bit = symbol & 1;
            symbol >>= 1;
            self.bit((base + model_index as isize) as usize, bit);
            model_index = (model_index << 1) + bit;
            bit_count -= 1;
            if bit_count == 0 {
                break;
            }
        }
    }

    // C: range_encoder.h:rc_direct
    #[inline]
    pub fn direct(&mut self, value: u32, mut bit_count: u32) {
        loop {
            bit_count -= 1;
            self.symbols[self.count] = RC_DIRECT_0 + ((value >> bit_count) & 1) as u8;
            self.count += 1;
            if bit_count == 0 {
                break;
            }
        }
    }

    // C: range_encoder.h:rc_flush
    pub fn flush(&mut self) {
        for _ in 0..5 {
            self.symbols[self.count] = RC_FLUSH;
            self.count += 1;
        }
    }

    // C: range_encoder.h:rc_shift_low
    #[inline]
    fn shift_low(&mut self, out: &mut [u8], out_pos: &mut usize, out_size: usize) -> bool {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) as u32 != 0 {
            loop {
                if *out_pos == out_size {
                    return true;
                }
                out[*out_pos] = self.cache.wrapping_add((self.low >> 32) as u8);
                *out_pos += 1;
                self.out_total += 1;
                self.cache = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low >> 24) & 0xFF) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << RC_SHIFT_BITS;
        false
    }

    // C: range_encoder.h:rc_encode. Returns true if the output buffer is full.
    pub fn encode(
        &mut self,
        probs: &mut [u16],
        out: &mut [u8],
        out_pos: &mut usize,
        out_size: usize,
    ) -> bool {
        debug_assert!(self.count <= RC_SYMBOLS_MAX);
        while self.pos < self.count {
            if self.range < RC_TOP_VALUE {
                if self.shift_low(out, out_pos, out_size) {
                    return true;
                }
                self.range <<= RC_SHIFT_BITS;
            }
            match self.symbols[self.pos] {
                RC_BIT_0 => {
                    let pi = self.probs[self.pos] as usize;
                    let mut prob = probs[pi] as u32;
                    self.range = (self.range >> RC_BIT_MODEL_TOTAL_BITS) * prob;
                    prob += (RC_BIT_MODEL_TOTAL - prob) >> RC_MOVE_BITS;
                    probs[pi] = prob as u16;
                }
                RC_BIT_1 => {
                    let pi = self.probs[self.pos] as usize;
                    let mut prob = probs[pi] as u32;
                    let bound = prob * (self.range >> RC_BIT_MODEL_TOTAL_BITS);
                    self.low += bound as u64;
                    self.range -= bound;
                    prob -= prob >> RC_MOVE_BITS;
                    probs[pi] = prob as u16;
                }
                RC_DIRECT_0 => {
                    self.range >>= 1;
                }
                RC_DIRECT_1 => {
                    self.range >>= 1;
                    self.low += self.range as u64;
                }
                RC_FLUSH => {
                    self.range = u32::MAX;
                    loop {
                        if self.shift_low(out, out_pos, out_size) {
                            return true;
                        }
                        self.pos += 1;
                        if self.pos >= self.count {
                            break;
                        }
                    }
                    self.reset();
                    return false;
                }
                _ => unreachable!(),
            }
            self.pos += 1;
        }
        self.count = 0;
        self.pos = 0;
        false
    }

    // C: range_encoder.h:rc_encode_dummy. Returns true if the output would exceed `out_limit`.
    pub fn encode_dummy(&self, probs: &[u16], out_limit: u64) -> bool {
        debug_assert!(self.count <= RC_SYMBOLS_MAX);
        let mut low = self.low;
        let mut cache_size = self.cache_size;
        let mut range = self.range;
        let mut cache = self.cache;
        let mut out_pos = self.out_total;
        let mut pos = self.pos;

        fn shift_low_dummy(
            low: &mut u64,
            cache_size: &mut u64,
            cache: &mut u8,
            out_pos: &mut u64,
            out_size: u64,
        ) -> bool {
            if (*low as u32) < 0xFF00_0000 || (*low >> 32) as u32 != 0 {
                loop {
                    if *out_pos == out_size {
                        return true;
                    }
                    *out_pos += 1;
                    *cache = 0xFF;
                    *cache_size -= 1;
                    if *cache_size == 0 {
                        break;
                    }
                }
                *cache = ((*low >> 24) & 0xFF) as u8;
            }
            *cache_size += 1;
            *low = (*low & 0x00FF_FFFF) << RC_SHIFT_BITS;
            false
        }

        loop {
            if range < RC_TOP_VALUE {
                if shift_low_dummy(
                    &mut low,
                    &mut cache_size,
                    &mut cache,
                    &mut out_pos,
                    out_limit,
                ) {
                    return true;
                }
                range <<= RC_SHIFT_BITS;
            }
            if pos == self.count {
                break;
            }
            match self.symbols[pos] {
                RC_BIT_0 => {
                    let prob = probs[self.probs[pos] as usize] as u32;
                    range = (range >> RC_BIT_MODEL_TOTAL_BITS) * prob;
                }
                RC_BIT_1 => {
                    let prob = probs[self.probs[pos] as usize] as u32;
                    let bound = prob * (range >> RC_BIT_MODEL_TOTAL_BITS);
                    low += bound as u64;
                    range -= bound;
                }
                RC_DIRECT_0 => {
                    range >>= 1;
                }
                RC_DIRECT_1 => {
                    range >>= 1;
                    low += range as u64;
                }
                _ => unreachable!(),
            }
            pos += 1;
        }
        for _ in 0..5 {
            if shift_low_dummy(
                &mut low,
                &mut cache_size,
                &mut cache,
                &mut out_pos,
                out_limit,
            ) {
                return true;
            }
        }
        false
    }

    // C: range_encoder.h:rc_pending
    pub fn pending(&self) -> u64 {
        self.cache_size + 5 - 1
    }
}

impl Default for RangeEncoder {
    fn default() -> Self {
        Self::new()
    }
}
