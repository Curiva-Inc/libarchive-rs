//! LZMA1 encoder: C: liblzma/lzma/lzma_encoder.c, lzma_encoder_private.h
use super::fastpos::get_dist_slot;
use super::lz::{
    lzma_lz_encoder_memusage, mf_get_hash_bytes, LzCode, LzEncoder, LzOptions, Match, Mf,
};
use super::price::*;
use super::rc::RangeEncoder;
use crate::common::lzma_common::*;
use crate::common::rc::*;
use crate::common::types::*;
use crate::common::NextCoder;

/// Optimal - number of entries in the optimum array.
pub const OPTS: usize = 1 << 12;

/// Number of bytes a single encoding loop of `lzma_lzma_encode` can consume from the dictionary.
pub const LOOP_INPUT_MAX: usize = OPTS + 1;

pub const LZMA2_CHUNK_MAX: u32 = 1 << 16;

// Flat probability array layout (all offsets are in units of `Probability`).
pub const LITERAL_OFF: usize = 0;
pub const IS_MATCH_OFF: usize = LITERAL_OFF + LITERAL_CODERS_MAX * LITERAL_CODER_SIZE;
pub const IS_REP_OFF: usize = IS_MATCH_OFF + STATES * POS_STATES_MAX;
pub const IS_REP0_OFF: usize = IS_REP_OFF + STATES;
pub const IS_REP1_OFF: usize = IS_REP0_OFF + STATES;
pub const IS_REP2_OFF: usize = IS_REP1_OFF + STATES;
pub const IS_REP0_LONG_OFF: usize = IS_REP2_OFF + STATES;
pub const DIST_SLOT_OFF: usize = IS_REP0_LONG_OFF + STATES * POS_STATES_MAX;
pub const DIST_SPECIAL_OFF: usize = DIST_SLOT_OFF + DIST_STATES * DIST_SLOTS;
pub const DIST_SPECIAL_LEN: usize = FULL_DISTANCES - DIST_MODEL_END as usize;
pub const DIST_ALIGN_OFF: usize = DIST_SPECIAL_OFF + DIST_SPECIAL_LEN;
pub const MATCH_LEN_OFF: usize = DIST_ALIGN_OFF + ALIGN_SIZE;
pub const LEN_PROBS: usize =
    2 + POS_STATES_MAX * LEN_LOW_SYMBOLS + POS_STATES_MAX * LEN_MID_SYMBOLS + LEN_HIGH_SYMBOLS;
pub const REP_LEN_OFF: usize = MATCH_LEN_OFF + LEN_PROBS;
pub const PROBS_TOTAL: usize = REP_LEN_OFF + LEN_PROBS;

#[derive(Clone, Copy, Default)]
pub struct Optimal {
    pub state: u32,
    pub prev_1_is_literal: bool,
    pub prev_2: bool,
    pub pos_prev_2: u32,
    pub back_prev_2: u32,
    pub price: u32,
    pub pos_prev: u32,
    pub back_prev: u32,
    pub backs: [u32; REPS],
}

/// `lzma_length_encoder` (probabilities live in the flat array at `base`).
pub struct LengthEncoder {
    pub base: usize,
    pub prices: Vec<u32>, // [POS_STATES_MAX][LEN_SYMBOLS]
    pub table_size: u32,
    pub counters: [u32; POS_STATES_MAX],
}

impl LengthEncoder {
    fn new(base: usize) -> Self {
        LengthEncoder {
            base,
            prices: vec![0; POS_STATES_MAX * LEN_SYMBOLS],
            table_size: 0,
            counters: [0; POS_STATES_MAX],
        }
    }
    #[inline(always)]
    fn choice(&self) -> usize {
        self.base
    }
    #[inline(always)]
    fn choice2(&self) -> usize {
        self.base + 1
    }
    #[inline(always)]
    fn low(&self, ps: usize) -> usize {
        self.base + 2 + ps * LEN_LOW_SYMBOLS
    }
    #[inline(always)]
    fn mid(&self, ps: usize) -> usize {
        self.base + 2 + POS_STATES_MAX * LEN_LOW_SYMBOLS + ps * LEN_MID_SYMBOLS
    }
    #[inline(always)]
    fn high(&self) -> usize {
        self.base + 2 + POS_STATES_MAX * (LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS)
    }
    #[inline(always)]
    pub fn price(&self, len: u32, pos_state: u32) -> u32 {
        self.prices[pos_state as usize * LEN_SYMBOLS + (len - MATCH_LEN_MIN) as usize]
    }

    // C: lzma_encoder.c:length_update_prices
    fn update_prices(&mut self, probs: &[u16], pos_state: usize) {
        let table_size = self.table_size;
        self.counters[pos_state] = table_size;
        let a0 = rc_bit_0_price(probs[self.choice()]);
        let a1 = rc_bit_1_price(probs[self.choice()]);
        let b0 = a1 + rc_bit_0_price(probs[self.choice2()]);
        let b1 = a1 + rc_bit_1_price(probs[self.choice2()]);
        let low = self.low(pos_state);
        let mid = self.mid(pos_state);
        let high = self.high();
        let prices = &mut self.prices[pos_state * LEN_SYMBOLS..(pos_state + 1) * LEN_SYMBOLS];
        let mut i: u32 = 0;
        while i < table_size && (i as usize) < LEN_LOW_SYMBOLS {
            prices[i as usize] = a0 + rc_bittree_price(&probs[low..], LEN_LOW_BITS, i);
            i += 1;
        }
        while i < table_size && (i as usize) < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
            prices[i as usize] =
                b0 + rc_bittree_price(&probs[mid..], LEN_MID_BITS, i - LEN_LOW_SYMBOLS as u32);
            i += 1;
        }
        while i < table_size {
            prices[i as usize] = b1
                + rc_bittree_price(
                    &probs[high..],
                    LEN_HIGH_BITS,
                    i - (LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS) as u32,
                );
            i += 1;
        }
    }
}

/// `lzma_lzma1_encoder`.
pub struct Lzma1Encoder {
    pub rc: RangeEncoder,
    pub uncomp_size: u64,
    pub out_limit: u64,
    pub uncomp_size_out: u64,
    pub report_uncomp_size: bool,
    pub state: u32,
    pub reps: [u32; REPS],
    pub matches: [Match; MATCH_LEN_MAX as usize + 1],
    pub matches_count: u32,
    pub longest_match_length: u32,
    pub fast_mode: bool,
    pub is_initialized: bool,
    pub is_flushed: bool,
    pub use_eopm: bool,
    pub pos_mask: u32,
    pub literal_context_bits: u32,
    pub literal_pos_mask: u32,
    pub probs: Vec<u16>,
    pub match_len_encoder: LengthEncoder,
    pub rep_len_encoder: LengthEncoder,
    pub dist_slot_prices: [[u32; DIST_SLOTS]; DIST_STATES],
    pub dist_prices: [[u32; FULL_DISTANCES]; DIST_STATES],
    pub dist_table_size: u32,
    pub match_price_count: u32,
    pub align_prices: [u32; ALIGN_SIZE],
    pub align_price_count: u32,
    pub opts_end_index: u32,
    pub opts_current_index: u32,
    pub opts: Vec<Optimal>,
}

#[inline(always)]
pub fn is_options_valid(o: &LzmaOptions) -> bool {
    is_lclppb_valid(o) && o.nice_len >= MATCH_LEN_MIN && o.nice_len <= MATCH_LEN_MAX
}

// C: lzma_encoder.c:set_lz_options
fn set_lz_options(o: &LzmaOptions) -> LzOptions {
    LzOptions {
        before_size: OPTS,
        dict_size: o.dict_size as usize,
        after_size: LOOP_INPUT_MAX,
        match_len_max: MATCH_LEN_MAX as usize,
        nice_len: mf_get_hash_bytes(o.mf).max(o.nice_len) as usize,
        match_finder: o.mf,
        depth: o.depth,
        preset_dict: o.preset_dict.clone(),
    }
}

// C: lzma_encoder.c:lzma_lzma_lclppb_encode. Returns true on error.
pub fn lzma_lzma_lclppb_encode(o: &LzmaOptions, byte: &mut u8) -> bool {
    if !is_lclppb_valid(o) {
        return true;
    }
    *byte = ((o.pb * 5 + o.lp) * 9 + o.lc) as u8;
    false
}

// C: lzma_encoder.c:lzma_lzma_props_encode
pub fn lzma_lzma_props_encode(o: &LzmaOptions, out: &mut [u8]) -> Ret {
    if lzma_lzma_lclppb_encode(o, &mut out[0]) {
        return Ret::ProgError;
    }
    out[1..5].copy_from_slice(&o.dict_size.to_le_bytes());
    Ret::Ok
}

// C: lzma_encoder.c:lzma_lzma_encoder_memusage
pub fn lzma_lzma_encoder_memusage(o: &LzmaOptions) -> u64 {
    if !is_options_valid(o) {
        return u64::MAX;
    }
    let lz_options = set_lz_options(o);
    let lz_memusage = lzma_lz_encoder_memusage(&lz_options);
    if lz_memusage == u64::MAX {
        return u64::MAX;
    }
    super::sizes::LZMA1_ENCODER_SIZE + lz_memusage
}

impl Lzma1Encoder {
    // C: lzma_encoder.c:lzma_lzma_encoder_create (allocation + options part)
    pub fn create(id: u64, options: &LzmaOptions) -> Result<(Box<Lzma1Encoder>, LzOptions), Ret> {
        debug_assert!(id == LZMA_FILTER_LZMA1 || id == LZMA_FILTER_LZMA2);
        let mut c = Box::new(Lzma1Encoder {
            rc: RangeEncoder::new(),
            uncomp_size: 0,
            out_limit: 0,
            uncomp_size_out: 0,
            report_uncomp_size: false,
            state: 0,
            reps: [0; REPS],
            matches: [Match::default(); MATCH_LEN_MAX as usize + 1],
            matches_count: 0,
            longest_match_length: 0,
            fast_mode: false,
            is_initialized: false,
            is_flushed: false,
            use_eopm: false,
            pos_mask: 0,
            literal_context_bits: 0,
            literal_pos_mask: 0,
            probs: vec![0u16; PROBS_TOTAL],
            match_len_encoder: LengthEncoder::new(MATCH_LEN_OFF),
            rep_len_encoder: LengthEncoder::new(REP_LEN_OFF),
            dist_slot_prices: [[0; DIST_SLOTS]; DIST_STATES],
            dist_prices: [[0; FULL_DISTANCES]; DIST_STATES],
            dist_table_size: 0,
            match_price_count: 0,
            align_prices: [0; ALIGN_SIZE],
            align_price_count: 0,
            opts_end_index: 0,
            opts_current_index: 0,
            opts: vec![Optimal::default(); OPTS],
        });
        match options.mode {
            Mode::Fast => c.fast_mode = true,
            Mode::Normal => {
                c.fast_mode = false;
                if options.dict_size > (1u32 << 30) + (1u32 << 29) {
                    return Err(Ret::OptionsError);
                }
                let mut log_size = 0u32;
                while (1u32 << log_size) < options.dict_size {
                    log_size += 1;
                }
                c.dist_table_size = log_size * 2;
                let nice_len = mf_get_hash_bytes(options.mf).max(options.nice_len);
                c.match_len_encoder.table_size = nice_len + 1 - MATCH_LEN_MIN;
                c.rep_len_encoder.table_size = nice_len + 1 - MATCH_LEN_MIN;
            }
        }
        c.is_initialized = !options.preset_dict.is_empty();
        c.is_flushed = false;
        c.uncomp_size = 0;
        c.out_limit = 0;
        c.use_eopm = id == LZMA_FILTER_LZMA1;
        let lz_options = set_lz_options(options);
        let r = c.reset(options);
        if r != Ret::Ok {
            return Err(r);
        }
        Ok((c, lz_options))
    }

    // C: lzma_encoder.c:lzma_lzma_encoder_reset
    pub fn reset(&mut self, options: &LzmaOptions) -> Ret {
        if !is_options_valid(options) {
            return Ret::OptionsError;
        }
        self.pos_mask = (1u32 << options.pb) - 1;
        self.literal_context_bits = options.lc;
        self.literal_pos_mask = (1u32 << options.lp) - 1;
        self.rc.reset();
        self.state = STATE_LIT_LIT;
        self.reps = [0; REPS];

        let coders = 1usize << (options.lc + options.lp);
        for p in &mut self.probs[LITERAL_OFF..LITERAL_OFF + coders * LITERAL_CODER_SIZE] {
            *p = PROB_INIT;
        }
        for i in 0..STATES {
            for j in 0..=self.pos_mask as usize {
                self.probs[IS_MATCH_OFF + i * POS_STATES_MAX + j] = PROB_INIT;
                self.probs[IS_REP0_LONG_OFF + i * POS_STATES_MAX + j] = PROB_INIT;
            }
            self.probs[IS_REP_OFF + i] = PROB_INIT;
            self.probs[IS_REP0_OFF + i] = PROB_INIT;
            self.probs[IS_REP1_OFF + i] = PROB_INIT;
            self.probs[IS_REP2_OFF + i] = PROB_INIT;
        }
        for p in &mut self.probs[DIST_SPECIAL_OFF..DIST_SPECIAL_OFF + DIST_SPECIAL_LEN] {
            *p = PROB_INIT;
        }
        for p in &mut self.probs[DIST_SLOT_OFF..DIST_SLOT_OFF + DIST_STATES * DIST_SLOTS] {
            *p = PROB_INIT;
        }
        for p in &mut self.probs[DIST_ALIGN_OFF..DIST_ALIGN_OFF + ALIGN_SIZE] {
            *p = PROB_INIT;
        }
        let num_pos_states = 1usize << options.pb;
        let fast_mode = self.fast_mode;
        length_encoder_reset(
            &mut self.match_len_encoder,
            &mut self.probs,
            num_pos_states,
            fast_mode,
        );
        length_encoder_reset(
            &mut self.rep_len_encoder,
            &mut self.probs,
            num_pos_states,
            fast_mode,
        );

        self.match_price_count = u32::MAX / 2;
        self.align_price_count = u32::MAX / 2;
        self.opts_end_index = 0;
        self.opts_current_index = 0;
        Ret::Ok
    }

    // C: lzma_encoder.c:literal_matched
    fn literal_matched(&mut self, subcoder: usize, mut match_byte: u32, mut symbol: u32) {
        let mut offset: u32 = 0x100;
        symbol += 1u32 << 8;
        loop {
            match_byte <<= 1;
            let match_bit = match_byte & offset;
            let subcoder_index = offset + match_bit + (symbol >> 8);
            let bit = (symbol >> 7) & 1;
            self.rc.bit(subcoder + subcoder_index as usize, bit);
            symbol <<= 1;
            offset &= !(match_byte ^ symbol);
            if symbol >= (1u32 << 16) {
                break;
            }
        }
    }

    // C: lzma_encoder.c:literal
    fn literal(&mut self, mf: &Mf, position: u32) {
        let base = (mf.read_pos - mf.read_ahead) as usize;
        let cur_byte = mf.buffer[base];
        let prev = mf.buffer[base - 1];
        let subcoder = LITERAL_OFF
            + literal_subcoder_index(
                self.literal_context_bits,
                self.literal_pos_mask,
                position,
                prev,
            );
        if is_literal_state(self.state) {
            self.rc.bittree(subcoder, 8, cur_byte as u32);
        } else {
            let match_byte = mf.buffer[base - self.reps[0] as usize - 1];
            self.literal_matched(subcoder, match_byte as u32, cur_byte as u32);
        }
        self.state = update_literal(self.state);
    }

    // C: lzma_encoder.c:length
    fn length(&mut self, is_rep: bool, pos_state: u32, mut len: u32) {
        debug_assert!(len <= MATCH_LEN_MAX);
        len -= MATCH_LEN_MIN;
        let fast_mode = self.fast_mode;
        let lc = if is_rep {
            &mut self.rep_len_encoder
        } else {
            &mut self.match_len_encoder
        };
        let ps = pos_state as usize;
        if (len as usize) < LEN_LOW_SYMBOLS {
            self.rc.bit(lc.choice(), 0);
            self.rc.bittree(lc.low(ps), LEN_LOW_BITS, len);
        } else {
            self.rc.bit(lc.choice(), 1);
            len -= LEN_LOW_SYMBOLS as u32;
            if (len as usize) < LEN_MID_SYMBOLS {
                self.rc.bit(lc.choice2(), 0);
                self.rc.bittree(lc.mid(ps), LEN_MID_BITS, len);
            } else {
                self.rc.bit(lc.choice2(), 1);
                len -= LEN_MID_SYMBOLS as u32;
                self.rc.bittree(lc.high(), LEN_HIGH_BITS, len);
            }
        }
        if !fast_mode {
            lc.counters[ps] -= 1;
            if lc.counters[ps] == 0 {
                lc.update_prices(&self.probs, ps);
            }
        }
    }

    // C: lzma_encoder.c:match
    fn match_(&mut self, pos_state: u32, distance: u32, len: u32) {
        self.state = update_match(self.state);
        self.length(false, pos_state, len);
        let dist_slot = get_dist_slot(distance);
        let dist_state = get_dist_state(len);
        self.rc.bittree(
            DIST_SLOT_OFF + dist_state * DIST_SLOTS,
            DIST_SLOT_BITS,
            dist_slot,
        );
        if dist_slot >= DIST_MODEL_START {
            let footer_bits = (dist_slot >> 1) - 1;
            let base = (2 | (dist_slot & 1)) << footer_bits;
            let dist_reduced = distance.wrapping_sub(base);
            if dist_slot < DIST_MODEL_END {
                self.rc.bittree_reverse(
                    DIST_SPECIAL_OFF as isize + base as isize - dist_slot as isize - 1,
                    footer_bits,
                    dist_reduced,
                );
            } else {
                self.rc
                    .direct(dist_reduced >> ALIGN_BITS, footer_bits - ALIGN_BITS);
                self.rc.bittree_reverse(
                    DIST_ALIGN_OFF as isize,
                    ALIGN_BITS,
                    dist_reduced & ALIGN_MASK,
                );
                self.align_price_count += 1;
            }
        }
        self.reps[3] = self.reps[2];
        self.reps[2] = self.reps[1];
        self.reps[1] = self.reps[0];
        self.reps[0] = distance;
        self.match_price_count += 1;
    }

    // C: lzma_encoder.c:rep_match
    fn rep_match(&mut self, pos_state: u32, rep: u32, len: u32) {
        let st = self.state as usize;
        if rep == 0 {
            self.rc.bit(IS_REP0_OFF + st, 0);
            self.rc.bit(
                IS_REP0_LONG_OFF + st * POS_STATES_MAX + pos_state as usize,
                (len != 1) as u32,
            );
        } else {
            let distance = self.reps[rep as usize];
            self.rc.bit(IS_REP0_OFF + st, 1);
            if rep == 1 {
                self.rc.bit(IS_REP1_OFF + st, 0);
            } else {
                self.rc.bit(IS_REP1_OFF + st, 1);
                self.rc.bit(IS_REP2_OFF + st, rep - 2);
                if rep == 3 {
                    self.reps[3] = self.reps[2];
                }
                self.reps[2] = self.reps[1];
            }
            self.reps[1] = self.reps[0];
            self.reps[0] = distance;
        }
        if len == 1 {
            self.state = update_short_rep(self.state);
        } else {
            self.length(true, pos_state, len);
            self.state = update_long_rep(self.state);
        }
    }

    // C: lzma_encoder.c:encode_symbol
    fn encode_symbol(&mut self, mf: &mut Mf, back: u32, len: u32, position: u32) {
        let pos_state = position & self.pos_mask;
        let st = self.state as usize;
        if back == u32::MAX {
            debug_assert!(len == 1);
            self.rc
                .bit(IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize, 0);
            self.literal(mf, position);
        } else {
            self.rc
                .bit(IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize, 1);
            if (back as usize) < REPS {
                self.rc.bit(IS_REP_OFF + st, 1);
                self.rep_match(pos_state, back, len);
            } else {
                self.rc.bit(IS_REP_OFF + st, 0);
                self.match_(pos_state, back - REPS as u32, len);
            }
        }
        debug_assert!(mf.read_ahead >= len);
        mf.read_ahead -= len;
    }

    // C: lzma_encoder.c:encode_init
    fn encode_init(&mut self, mf: &mut Mf) -> bool {
        debug_assert!(mf.position() == 0);
        debug_assert!(self.uncomp_size == 0);
        if mf.read_pos == mf.read_limit {
            if mf.action == Action::Run {
                return false;
            }
            debug_assert!(mf.write_pos == mf.read_pos);
            debug_assert!(mf.action == Action::Finish);
        } else {
            mf.skip_n(1);
            mf.read_ahead = 0;
            self.rc.bit(IS_MATCH_OFF, 0);
            self.rc.bittree(LITERAL_OFF, 8, mf.buffer[0] as u32);
            self.uncomp_size += 1;
        }
        self.is_initialized = true;
        true
    }

    // C: lzma_encoder.c:encode_eopm
    fn encode_eopm(&mut self, position: u32) {
        let pos_state = position & self.pos_mask;
        let st = self.state as usize;
        self.rc
            .bit(IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize, 1);
        self.rc.bit(IS_REP_OFF + st, 0);
        self.match_(pos_state, u32::MAX, MATCH_LEN_MIN);
    }

    // C: lzma_encoder.c:lzma_lzma_encode
    pub fn encode(
        &mut self,
        mf: &mut Mf,
        out: &mut [u8],
        out_pos: &mut usize,
        out_size: usize,
        limit: u32,
    ) -> Ret {
        if !self.is_initialized && !self.encode_init(mf) {
            return Ret::Ok;
        }
        if self.rc.encode(&mut self.probs, out, out_pos, out_size) {
            debug_assert!(limit == u32::MAX);
            return Ret::Ok;
        }
        if self.is_flushed {
            debug_assert!(limit == u32::MAX);
            return Ret::StreamEnd;
        }
        loop {
            if limit != u32::MAX
                && (mf.read_pos - mf.read_ahead >= limit
                    || *out_pos as u64 + self.rc.pending()
                        >= (LZMA2_CHUNK_MAX as u64) - LOOP_INPUT_MAX as u64)
            {
                break;
            }
            if mf.read_pos >= mf.read_limit {
                if mf.action == Action::Run {
                    return Ret::Ok;
                }
                if mf.read_ahead == 0 {
                    break;
                }
            }
            let mut len = 0u32;
            let mut back = 0u32;
            if self.fast_mode {
                self.optimum_fast(mf, &mut back, &mut len);
            } else {
                self.optimum_normal(mf, &mut back, &mut len, self.uncomp_size as u32);
            }
            self.encode_symbol(mf, back, len, self.uncomp_size as u32);
            if self.out_limit != 0 && self.rc.encode_dummy(&self.probs, self.out_limit) {
                self.rc.forget();
                break;
            }
            self.uncomp_size += len as u64;
            if self.rc.encode(&mut self.probs, out, out_pos, out_size) {
                debug_assert!(limit == u32::MAX);
                return Ret::Ok;
            }
        }
        if self.report_uncomp_size {
            self.uncomp_size_out = self.uncomp_size;
        }
        if self.use_eopm {
            self.encode_eopm(self.uncomp_size as u32);
        }
        self.rc.flush();
        if self.rc.encode(&mut self.probs, out, out_pos, out_size) {
            debug_assert!(limit == u32::MAX);
            self.is_flushed = true;
            return Ret::Ok;
        }
        Ret::StreamEnd
    }

    // C: lzma_encoder_optimum_normal.c:fill_dist_prices
    pub(super) fn fill_dist_prices(&mut self) {
        for dist_state in 0..DIST_STATES {
            for dist_slot in 0..self.dist_table_size as usize {
                self.dist_slot_prices[dist_state][dist_slot] = rc_bittree_price(
                    &self.probs[DIST_SLOT_OFF + dist_state * DIST_SLOTS..],
                    DIST_SLOT_BITS,
                    dist_slot as u32,
                );
            }
            for dist_slot in DIST_MODEL_END as usize..self.dist_table_size as usize {
                self.dist_slot_prices[dist_state][dist_slot] +=
                    rc_direct_price(((dist_slot as u32 >> 1) - 1) - ALIGN_BITS);
            }
            for i in 0..DIST_MODEL_START as usize {
                self.dist_prices[dist_state][i] = self.dist_slot_prices[dist_state][i];
            }
        }
        for i in DIST_MODEL_START as usize..FULL_DISTANCES {
            let dist_slot = get_dist_slot(i as u32);
            let footer_bits = (dist_slot >> 1) - 1;
            let base = (2 | (dist_slot & 1)) << footer_bits;
            let price = rc_bittree_reverse_price(
                &self.probs,
                DIST_SPECIAL_OFF as isize + base as isize - dist_slot as isize - 1,
                footer_bits,
                i as u32 - base,
            );
            for dist_state in 0..DIST_STATES {
                self.dist_prices[dist_state][i] =
                    price + self.dist_slot_prices[dist_state][dist_slot as usize];
            }
        }
        self.match_price_count = 0;
    }

    // C: lzma_encoder_optimum_normal.c:fill_align_prices
    pub(super) fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_SIZE {
            self.align_prices[i] = rc_bittree_reverse_price(
                &self.probs,
                DIST_ALIGN_OFF as isize,
                ALIGN_BITS,
                i as u32,
            );
        }
        self.align_price_count = 0;
    }
}

// C: lzma_encoder.c:length_encoder_reset
fn length_encoder_reset(
    lencoder: &mut LengthEncoder,
    probs: &mut [u16],
    num_pos_states: usize,
    fast_mode: bool,
) {
    probs[lencoder.choice()] = PROB_INIT;
    probs[lencoder.choice2()] = PROB_INIT;
    for ps in 0..num_pos_states {
        for p in &mut probs[lencoder.low(ps)..lencoder.low(ps) + LEN_LOW_SYMBOLS] {
            *p = PROB_INIT;
        }
        for p in &mut probs[lencoder.mid(ps)..lencoder.mid(ps) + LEN_MID_SYMBOLS] {
            *p = PROB_INIT;
        }
    }
    let h = lencoder.high();
    for p in &mut probs[h..h + LEN_HIGH_SYMBOLS] {
        *p = PROB_INIT;
    }
    if !fast_mode {
        for ps in 0..num_pos_states {
            lencoder.update_prices(probs, ps);
        }
    }
}

/// `lzma_encode` (plain LZMA1 as an LZ coder).
pub struct Lzma1Coder(pub Box<Lzma1Encoder>);

impl LzCode for Lzma1Coder {
    // C: lzma_encoder.c:lzma_encode
    fn code(&mut self, mf: &mut Mf, out: &mut [u8], out_pos: &mut usize, out_size: usize) -> Ret {
        if mf.action == Action::SyncFlush {
            return Ret::OptionsError;
        }
        self.0.encode(mf, out, out_pos, out_size, u32::MAX)
    }

    // C: lzma_encoder.c:lzma_lzma_set_out_limit
    fn set_out_limit(&mut self, uncomp_size: &mut u64, out_limit: u64) -> Ret {
        let _ = uncomp_size;
        if out_limit < 6 {
            return Ret::BufError;
        }
        self.0.out_limit = out_limit;
        self.0.report_uncomp_size = true;
        self.0.use_eopm = false;
        Ret::Ok
    }
}

/// `lzma_lzma_encoder_init` as a standalone coder (raw LZMA1 with `LZMA_FILTER_LZMA1`).
pub fn lzma_lzma_encoder_init(
    options: &LzmaOptions,
    next: Option<Box<dyn NextCoder>>,
) -> Result<LzEncoder, Ret> {
    let (c, lz_options) = Lzma1Encoder::create(LZMA_FILTER_LZMA1, options)?;
    LzEncoder::new(Box::new(Lzma1Coder(c)), &lz_options, next)
}

/// Used by the `.lzma` / raw layers for `lzma_mode_is_supported`.
pub fn lzma_mode_is_supported(m: u32) -> bool {
    m == Mode::Fast as u32 || m == Mode::Normal as u32
}

/// `lzma_mf_is_supported`.
pub fn lzma_mf_is_supported(mf: u32) -> bool {
    matches!(mf, 0x03 | 0x04 | 0x12 | 0x13 | 0x14)
}
