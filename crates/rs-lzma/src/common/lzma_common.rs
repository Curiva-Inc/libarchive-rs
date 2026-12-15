//! `lzma/lzma_common.h`: model sizes and state machine shared by LZMA encoder and decoder.
use super::rc::Probability;
use super::types::*;

pub const POS_STATES_MAX: usize = 1 << LZMA_PB_MAX;

/// `is_lclppb_valid`.
pub fn is_lclppb_valid(o: &LzmaOptions) -> bool {
    o.lc <= LZMA_LCLP_MAX
        && o.lp <= LZMA_LCLP_MAX
        && o.lc + o.lp <= LZMA_LCLP_MAX
        && o.pb <= LZMA_PB_MAX
}

pub const STATE_LIT_LIT: u32 = 0;
pub const STATE_MATCH_LIT_LIT: u32 = 1;
pub const STATE_REP_LIT_LIT: u32 = 2;
pub const STATE_SHORTREP_LIT_LIT: u32 = 3;
pub const STATE_MATCH_LIT: u32 = 4;
pub const STATE_REP_LIT: u32 = 5;
pub const STATE_SHORTREP_LIT: u32 = 6;
pub const STATE_LIT_MATCH: u32 = 7;
pub const STATE_LIT_LONGREP: u32 = 8;
pub const STATE_LIT_SHORTREP: u32 = 9;
pub const STATE_NONLIT_MATCH: u32 = 10;
pub const STATE_NONLIT_REP: u32 = 11;
pub const STATES: usize = 12;
pub const LIT_STATES: u32 = 7;

pub fn update_literal(s: u32) -> u32 {
    if s <= STATE_SHORTREP_LIT_LIT {
        STATE_LIT_LIT
    } else if s <= STATE_LIT_SHORTREP {
        s - 3
    } else {
        s - 6
    }
}
pub fn update_match(s: u32) -> u32 {
    if s < LIT_STATES {
        STATE_LIT_MATCH
    } else {
        STATE_NONLIT_MATCH
    }
}
pub fn update_long_rep(s: u32) -> u32 {
    if s < LIT_STATES {
        STATE_LIT_LONGREP
    } else {
        STATE_NONLIT_REP
    }
}
pub fn update_short_rep(s: u32) -> u32 {
    if s < LIT_STATES {
        STATE_LIT_SHORTREP
    } else {
        STATE_NONLIT_REP
    }
}
pub fn is_literal_state(s: u32) -> bool {
    s < LIT_STATES
}

pub const LITERAL_CODER_SIZE: usize = 0x300;
pub const LITERAL_CODERS_MAX: usize = 1 << LZMA_LCLP_MAX;

/// Index of the first probability of the literal subcoder (`literal_subcoder`), in units of `LITERAL_CODER_SIZE`.
pub fn literal_subcoder_index(lc: u32, lp_mask: u32, pos: u32, prev_byte: u8) -> usize {
    ((((pos & lp_mask) << lc) + (prev_byte as u32 >> (8 - lc))) as usize) * LITERAL_CODER_SIZE
}

pub const MATCH_LEN_MIN: u32 = 2;
pub const LEN_LOW_BITS: u32 = 3;
pub const LEN_LOW_SYMBOLS: usize = 1 << LEN_LOW_BITS;
pub const LEN_MID_BITS: u32 = 3;
pub const LEN_MID_SYMBOLS: usize = 1 << LEN_MID_BITS;
pub const LEN_HIGH_BITS: u32 = 8;
pub const LEN_HIGH_SYMBOLS: usize = 1 << LEN_HIGH_BITS;
pub const LEN_SYMBOLS: usize = LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS + LEN_HIGH_SYMBOLS;
pub const MATCH_LEN_MAX: u32 = MATCH_LEN_MIN + LEN_SYMBOLS as u32 - 1;

pub const DIST_STATES: usize = 4;
pub fn get_dist_state(len: u32) -> usize {
    if len < DIST_STATES as u32 + MATCH_LEN_MIN {
        (len - MATCH_LEN_MIN) as usize
    } else {
        DIST_STATES - 1
    }
}
pub const DIST_SLOT_BITS: u32 = 6;
pub const DIST_SLOTS: usize = 1 << DIST_SLOT_BITS;
pub const DIST_MODEL_START: u32 = 4;
pub const DIST_MODEL_END: u32 = 14;
pub const FULL_DISTANCES_BITS: u32 = DIST_MODEL_END / 2;
pub const FULL_DISTANCES: usize = 1 << FULL_DISTANCES_BITS;
pub const ALIGN_BITS: u32 = 4;
pub const ALIGN_SIZE: usize = 1 << ALIGN_BITS;
pub const ALIGN_MASK: u32 = ALIGN_SIZE as u32 - 1;
pub const REPS: usize = 4;

/// Probability model of a match/rep length coder (`lzma_length_decoder` / encoder layout).
#[derive(Clone)]
pub struct LengthProbs {
    pub choice: Probability,
    pub choice2: Probability,
    pub low: [[Probability; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
    pub mid: [[Probability; LEN_MID_SYMBOLS]; POS_STATES_MAX],
    pub high: [Probability; LEN_HIGH_SYMBOLS],
}

impl LengthProbs {
    pub fn new() -> Self {
        let p = super::rc::PROB_INIT;
        LengthProbs {
            choice: p,
            choice2: p,
            low: [[p; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
            mid: [[p; LEN_MID_SYMBOLS]; POS_STATES_MAX],
            high: [p; LEN_HIGH_SYMBOLS],
        }
    }
}

impl Default for LengthProbs {
    fn default() -> Self {
        Self::new()
    }
}
