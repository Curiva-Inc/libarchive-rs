//! `lzma/lzma_decoder.c` + `rangecoder/range_decoder.h`: the LZMA1 decoder as a resumable state machine.
//!
//! The control flow is the C one (`HAVE_SMALL` flavour of the bit-tree loops, which is observably identical to the
//! unrolled flavour): input is consumed byte by byte exactly where the C `rc_normalize` consumes it, and the
//! decoder suspends at the same points (`sequence`), so status codes and consumed/produced counts match.
use super::lz_decoder::{dict_get, dict_repeat, Dict, LzCode};
use crate::common::lzma_common::*;
use crate::common::rc::*;
use crate::common::types::*;

// Flat probability layout (mirrors the member order of `lzma_lzma1_decoder`).
const LITERAL: usize = 0;
const IS_MATCH: usize = LITERAL + LITERAL_CODERS_MAX * LITERAL_CODER_SIZE;
const IS_REP: usize = IS_MATCH + STATES * POS_STATES_MAX;
const IS_REP0: usize = IS_REP + STATES;
const IS_REP1: usize = IS_REP0 + STATES;
const IS_REP2: usize = IS_REP1 + STATES;
const IS_REP0_LONG: usize = IS_REP2 + STATES;
const DIST_SLOT: usize = IS_REP0_LONG + STATES * POS_STATES_MAX;
const POS_SPECIAL: usize = DIST_SLOT + DIST_STATES * DIST_SLOTS;
const POS_ALIGN: usize = POS_SPECIAL + (FULL_DISTANCES - DIST_MODEL_END as usize);
const MATCH_LEN: usize = POS_ALIGN + ALIGN_SIZE;
// length decoder layout
const LEN_CHOICE: usize = 0;
const LEN_CHOICE2: usize = 1;
const LEN_LOW: usize = 2;
const LEN_MID: usize = LEN_LOW + POS_STATES_MAX * LEN_LOW_SYMBOLS;
const LEN_HIGH: usize = LEN_MID + POS_STATES_MAX * LEN_MID_SYMBOLS;
const LEN_SIZE: usize = LEN_HIGH + LEN_HIGH_SYMBOLS;
const REP_LEN: usize = MATCH_LEN + LEN_SIZE;
const PROBS_TOTAL: usize = REP_LEN + LEN_SIZE;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Seq {
    Normalize,
    IsMatch,
    Literal,
    LiteralMatched,
    LiteralWrite,
    IsRep,
    MatchLenChoice,
    MatchLenChoice2,
    MatchLenBittree,
    DistSlot,
    DistModel,
    Direct,
    Align,
    Eopm,
    IsRep0,
    ShortRep,
    IsRep0Long,
    IsRep1,
    IsRep2,
    RepLenChoice,
    RepLenChoice2,
    RepLenBittree,
    Copy,
}

/// `lzma_lzma1_decoder`.
pub struct LzmaDecoder {
    probs: Vec<Probability>,
    range: u32,
    code: u32,
    init_bytes_left: u32,
    state: u32,
    rep0: u32,
    rep1: u32,
    rep2: u32,
    rep3: u32,
    pos_mask: u32,
    literal_context_bits: u32,
    literal_pos_mask: u32,
    uncompressed_size: u64,
    allow_eopm: bool,
    sequence: Seq,
    probs_base: isize,
    symbol: u32,
    limit: u32,
    offset: u32,
    len: u32,
    // lzma_lz_options
    dict_size: usize,
    preset_dict: Vec<u8>,
}

/// Memory usage of everything except the dictionary: `sizeof(lzma_lzma1_decoder) + sizeof(lz coder)` on LP64,
/// measured against liblzma 5.4.5 (`lzma_raw_decoder_memusage`).
pub const LZMA1_DECODER_STRUCT_SIZE: u64 = 32640;

/// `lzma_lzma_lclppb_decode`: returns `true` on error.
pub fn lzma_lzma_lclppb_decode(options: &mut LzmaOptions, byte: u8) -> bool {
    if byte > (4 * 5 + 4) * 9 + 8 {
        return true;
    }
    let mut byte = byte as u32;
    options.pb = byte / (9 * 5);
    byte -= options.pb * 9 * 5;
    options.lp = byte / 9;
    options.lc = byte - options.lp * 9;
    options.lc + options.lp > LZMA_LCLP_MAX
}

/// `lzma_lzma_decoder_memusage_nocheck`.
pub fn lzma_lzma_decoder_memusage_nocheck(o: &LzmaOptions) -> u64 {
    LZMA1_DECODER_STRUCT_SIZE + o.dict_size as u64
}

/// `lzma_lzma_decoder_memusage`.
pub fn lzma_lzma_decoder_memusage(o: &LzmaOptions) -> u64 {
    if !is_lclppb_valid(o) {
        return u64::MAX;
    }
    lzma_lzma_decoder_memusage_nocheck(o)
}

impl LzmaDecoder {
    /// `lzma_lzma_decoder_create` + `lzma_decoder_reset` + `lzma_decoder_uncompressed`.
    pub fn new(o: &LzmaOptions, uncompressed_size: u64, allow_eopm: bool) -> LzmaDecoder {
        let mut d = LzmaDecoder {
            probs: vec![PROB_INIT; PROBS_TOTAL],
            range: u32::MAX,
            code: 0,
            init_bytes_left: 5,
            state: STATE_LIT_LIT,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
            pos_mask: 0,
            literal_context_bits: 0,
            literal_pos_mask: 0,
            uncompressed_size,
            allow_eopm,
            sequence: Seq::IsMatch,
            probs_base: 0,
            symbol: 0,
            limit: 0,
            offset: 0,
            len: 0,
            dict_size: o.dict_size as usize,
            preset_dict: o.preset_dict.clone(),
        };
        d.reset(o);
        d
    }

    /// `lzma_decoder_reset`.
    pub fn reset(&mut self, o: &LzmaOptions) {
        self.pos_mask = (1u32 << o.pb) - 1;
        self.literal_context_bits = o.lc;
        self.literal_pos_mask = (1u32 << o.lp) - 1;
        self.state = STATE_LIT_LIT;
        self.rep0 = 0;
        self.rep1 = 0;
        self.rep2 = 0;
        self.rep3 = 0;
        self.range = u32::MAX;
        self.code = 0;
        self.init_bytes_left = 5;
        for p in self.probs.iter_mut() {
            *p = PROB_INIT;
        }
        self.sequence = Seq::IsMatch;
        self.probs_base = 0;
        self.symbol = 0;
        self.limit = 0;
        self.offset = 0;
        self.len = 0;
    }

    /// `lzma_decoder_uncompressed`.
    pub fn set_uncompressed(&mut self, uncompressed_size: u64, allow_eopm: bool) {
        self.uncompressed_size = uncompressed_size;
        self.allow_eopm = allow_eopm;
    }

    fn rc_reset(&mut self) {
        self.range = u32::MAX;
        self.code = 0;
        self.init_bytes_left = 5;
    }

    /// `rc_read_init`.
    fn rc_read_init(&mut self, input: &[u8], in_pos: &mut usize) -> Ret {
        while self.init_bytes_left > 0 {
            if *in_pos == input.len() {
                return Ret::Ok;
            }
            if self.init_bytes_left == 5 && input[*in_pos] != 0x00 {
                return Ret::DataError;
            }
            self.code = (self.code << 8) | input[*in_pos] as u32;
            *in_pos += 1;
            self.init_bytes_left -= 1;
        }
        Ret::StreamEnd
    }

    /// `lzma_decode`.
    pub fn decode(&mut self, dict: &mut Dict, input: &[u8], in_pos_out: &mut usize) -> Ret {
        match self.rc_read_init(input, in_pos_out) {
            Ret::StreamEnd => {}
            r => return r,
        }

        let in_size = input.len();
        let mut in_pos = *in_pos_out;
        let mut range = self.range;
        let mut code = self.code;

        let mut dpos = dict.pos;
        let mut dfull = dict.full;
        let mut dlimit = dict.limit;
        let dsize = dict.size;
        let dict_start = dpos;

        let mut state = self.state;
        let mut rep0 = self.rep0;
        let mut rep1 = self.rep1;
        let mut rep2 = self.rep2;
        let mut rep3 = self.rep3;
        let pos_mask = self.pos_mask;
        let mut probs_base = self.probs_base;
        let mut symbol = self.symbol;
        let mut limit = self.limit;
        let mut offset = self.offset;
        let mut len = self.len;
        let literal_pos_mask = self.literal_pos_mask;
        let literal_context_bits = self.literal_context_bits;

        let mut ret = Ret::Ok;
        let mut eopm_is_valid = self.uncompressed_size == VLI_UNKNOWN;
        let mut might_finish_without_eopm = false;
        if self.uncompressed_size != VLI_UNKNOWN && self.uncompressed_size <= (dlimit - dpos) as u64
        {
            dlimit = dpos + self.uncompressed_size as usize;
            might_finish_without_eopm = true;
        }

        let mut seq = self.sequence;
        let probs = &mut self.probs;
        let buf = &mut dict.buf;

        'main: loop {
            // `rc_normalize(seq)`: suspend (resume at `$seq`) when the input is exhausted.
            macro_rules! normalize {
                ($seq:expr) => {
                    if range < RC_TOP_VALUE {
                        if in_pos == in_size {
                            seq = $seq;
                            break 'main;
                        }
                        range <<= RC_SHIFT_BITS;
                        code = (code << RC_SHIFT_BITS) | input[in_pos] as u32;
                        in_pos += 1;
                    }
                };
            }
            // `rc_if_0` + update: evaluates to the decoded bit.
            macro_rules! bit {
                ($idx:expr, $seq:expr) => {{
                    normalize!($seq);
                    let idx = $idx;
                    let p = probs[idx] as u32;
                    let bound = (range >> RC_BIT_MODEL_TOTAL_BITS) * p;
                    if code < bound {
                        range = bound;
                        probs[idx] =
                            (p + ((RC_BIT_MODEL_TOTAL - p) >> RC_MOVE_BITS)) as Probability;
                        false
                    } else {
                        range -= bound;
                        code -= bound;
                        probs[idx] = (p - (p >> RC_MOVE_BITS)) as Probability;
                        true
                    }
                }};
            }
            macro_rules! bit_at {
                ($base:expr, $off:expr, $seq:expr) => {
                    bit!((($base) + ($off) as isize) as usize, $seq)
                };
            }

            let pos_state = (dpos as u32) & pos_mask;
            match seq {
                Seq::Normalize | Seq::IsMatch => {
                    if might_finish_without_eopm && dpos == dlimit {
                        normalize!(Seq::Normalize);
                        if code == 0 {
                            ret = Ret::StreamEnd;
                            break 'main;
                        }
                        if !self.allow_eopm {
                            ret = Ret::DataError;
                            break 'main;
                        }
                        eopm_is_valid = true;
                    }
                    let b = bit!(
                        IS_MATCH + (state as usize) * POS_STATES_MAX + pos_state as usize,
                        Seq::IsMatch
                    );
                    if !b {
                        let prev = dict_get(buf, dsize, dpos, dfull, 0);
                        probs_base = (LITERAL
                            + literal_subcoder_index(
                                literal_context_bits,
                                literal_pos_mask,
                                dpos as u32,
                                prev,
                            )) as isize;
                        symbol = 1;
                        if is_literal_state(state) {
                            seq = Seq::Literal;
                        } else {
                            len = (dict_get(buf, dsize, dpos, dfull, rep0) as u32) << 1;
                            offset = 0x100;
                            seq = Seq::LiteralMatched;
                        }
                    } else {
                        seq = Seq::IsRep;
                    }
                }
                Seq::Literal => {
                    while symbol < 0x100 {
                        let b = bit_at!(probs_base, symbol, Seq::Literal);
                        symbol = (symbol << 1) + b as u32;
                    }
                    state = NEXT_STATE[state as usize];
                    seq = Seq::LiteralWrite;
                }
                Seq::LiteralMatched => {
                    while symbol < 0x100 {
                        let match_bit = len & offset;
                        let sub = offset + match_bit + symbol;
                        let b = bit_at!(probs_base, sub, Seq::LiteralMatched);
                        if !b {
                            offset &= !match_bit;
                        } else {
                            offset &= match_bit;
                        }
                        symbol = (symbol << 1) + b as u32;
                        len <<= 1;
                    }
                    state = NEXT_STATE[state as usize];
                    seq = Seq::LiteralWrite;
                }
                Seq::LiteralWrite => {
                    if dpos == dlimit {
                        seq = Seq::LiteralWrite;
                        break 'main;
                    }
                    buf[dpos] = symbol as u8;
                    dpos += 1;
                    if dpos > dfull {
                        dfull = dpos;
                    }
                    seq = Seq::Normalize;
                }
                Seq::IsRep => {
                    let b = bit!(IS_REP + state as usize, Seq::IsRep);
                    if !b {
                        state = update_match(state);
                        rep3 = rep2;
                        rep2 = rep1;
                        rep1 = rep0;
                        seq = Seq::MatchLenChoice;
                    } else {
                        if dfull == 0 {
                            ret = Ret::DataError;
                            break 'main;
                        }
                        seq = Seq::IsRep0;
                    }
                }
                Seq::MatchLenChoice | Seq::RepLenChoice => {
                    let (base, is_match) = if seq == Seq::MatchLenChoice {
                        (MATCH_LEN, true)
                    } else {
                        (REP_LEN, false)
                    };
                    let me = if is_match {
                        Seq::MatchLenChoice
                    } else {
                        Seq::RepLenChoice
                    };
                    let b = bit!(base + LEN_CHOICE, me);
                    if !b {
                        probs_base =
                            (base + LEN_LOW + pos_state as usize * LEN_LOW_SYMBOLS) as isize;
                        limit = LEN_LOW_SYMBOLS as u32;
                        len = MATCH_LEN_MIN;
                        symbol = 1;
                        seq = if is_match {
                            Seq::MatchLenBittree
                        } else {
                            Seq::RepLenBittree
                        };
                    } else {
                        seq = if is_match {
                            Seq::MatchLenChoice2
                        } else {
                            Seq::RepLenChoice2
                        };
                    }
                }
                Seq::MatchLenChoice2 | Seq::RepLenChoice2 => {
                    let is_match = seq == Seq::MatchLenChoice2;
                    let base = if is_match { MATCH_LEN } else { REP_LEN };
                    let b = bit!(base + LEN_CHOICE2, seq);
                    if !b {
                        probs_base =
                            (base + LEN_MID + pos_state as usize * LEN_MID_SYMBOLS) as isize;
                        limit = LEN_MID_SYMBOLS as u32;
                        len = MATCH_LEN_MIN + LEN_LOW_SYMBOLS as u32;
                    } else {
                        probs_base = (base + LEN_HIGH) as isize;
                        limit = LEN_HIGH_SYMBOLS as u32;
                        len = MATCH_LEN_MIN + (LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS) as u32;
                    }
                    symbol = 1;
                    seq = if is_match {
                        Seq::MatchLenBittree
                    } else {
                        Seq::RepLenBittree
                    };
                }
                Seq::MatchLenBittree | Seq::RepLenBittree => {
                    let me = seq;
                    loop {
                        let b = bit_at!(probs_base, symbol, me);
                        symbol = (symbol << 1) + b as u32;
                        if symbol >= limit {
                            break;
                        }
                    }
                    len += symbol - limit;
                    if me == Seq::MatchLenBittree {
                        probs_base = (DIST_SLOT + get_dist_state(len) * DIST_SLOTS) as isize;
                        symbol = 1;
                        seq = Seq::DistSlot;
                    } else {
                        seq = Seq::Copy;
                    }
                }
                Seq::DistSlot => {
                    loop {
                        let b = bit_at!(probs_base, symbol, Seq::DistSlot);
                        symbol = (symbol << 1) + b as u32;
                        if symbol >= DIST_SLOTS as u32 {
                            break;
                        }
                    }
                    symbol -= DIST_SLOTS as u32;
                    if symbol < DIST_MODEL_START {
                        rep0 = symbol;
                        seq = Seq::Copy; // after the distance check below
                        if !(dfull > rep0 as usize) {
                            ret = Ret::DataError;
                            break 'main;
                        }
                    } else {
                        limit = (symbol >> 1) - 1;
                        rep0 = 2 + (symbol & 1);
                        if symbol < DIST_MODEL_END {
                            rep0 <<= limit;
                            probs_base = POS_SPECIAL as isize + rep0 as isize - symbol as isize - 1;
                            symbol = 1;
                            offset = 0;
                            seq = Seq::DistModel;
                        } else {
                            limit -= ALIGN_BITS;
                            seq = Seq::Direct;
                        }
                    }
                }
                Seq::DistModel => {
                    loop {
                        let b = bit_at!(probs_base, symbol, Seq::DistModel);
                        symbol = (symbol << 1) + b as u32;
                        if b {
                            rep0 = rep0.wrapping_add(1u32 << offset);
                        }
                        offset += 1;
                        if offset >= limit {
                            break;
                        }
                    }
                    if !(dfull > rep0 as usize) {
                        ret = Ret::DataError;
                        break 'main;
                    }
                    seq = Seq::Copy;
                }
                Seq::Direct => {
                    loop {
                        normalize!(Seq::Direct);
                        range >>= 1;
                        code = code.wrapping_sub(range);
                        let bound = 0u32.wrapping_sub(code >> 31);
                        code = code.wrapping_add(range & bound);
                        rep0 = (rep0 << 1).wrapping_add(bound.wrapping_add(1));
                        limit -= 1;
                        if limit == 0 {
                            break;
                        }
                    }
                    rep0 <<= ALIGN_BITS;
                    symbol = 1;
                    offset = 0;
                    seq = Seq::Align;
                }
                Seq::Align => {
                    loop {
                        let b = bit!(POS_ALIGN + symbol as usize, Seq::Align);
                        symbol = (symbol << 1) + b as u32;
                        if b {
                            rep0 = rep0.wrapping_add(1u32 << offset);
                        }
                        offset += 1;
                        if offset >= ALIGN_BITS {
                            break;
                        }
                    }
                    if rep0 == u32::MAX {
                        if !eopm_is_valid {
                            ret = Ret::DataError;
                            break 'main;
                        }
                        seq = Seq::Eopm;
                        continue 'main;
                    }
                    if !(dfull > rep0 as usize) {
                        ret = Ret::DataError;
                        break 'main;
                    }
                    seq = Seq::Copy;
                }
                Seq::Eopm => {
                    normalize!(Seq::Eopm);
                    ret = if code == 0 {
                        Ret::StreamEnd
                    } else {
                        Ret::DataError
                    };
                    break 'main;
                }
                Seq::IsRep0 => {
                    let b = bit!(IS_REP0 + state as usize, Seq::IsRep0);
                    seq = if !b { Seq::IsRep0Long } else { Seq::IsRep1 };
                }
                Seq::IsRep0Long => {
                    let b = bit!(
                        IS_REP0_LONG + (state as usize) * POS_STATES_MAX + pos_state as usize,
                        Seq::IsRep0Long
                    );
                    if !b {
                        state = update_short_rep(state);
                        seq = Seq::ShortRep;
                    } else {
                        state = update_long_rep(state);
                        seq = Seq::RepLenChoice;
                    }
                }
                Seq::ShortRep => {
                    let byte = dict_get(buf, dsize, dpos, dfull, rep0);
                    if dpos == dlimit {
                        seq = Seq::ShortRep;
                        break 'main;
                    }
                    buf[dpos] = byte;
                    dpos += 1;
                    if dpos > dfull {
                        dfull = dpos;
                    }
                    seq = Seq::Normalize;
                }
                Seq::IsRep1 => {
                    let b = bit!(IS_REP1 + state as usize, Seq::IsRep1);
                    if !b {
                        let distance = rep1;
                        rep1 = rep0;
                        rep0 = distance;
                        state = update_long_rep(state);
                        seq = Seq::RepLenChoice;
                    } else {
                        seq = Seq::IsRep2;
                    }
                }
                Seq::IsRep2 => {
                    let b = bit!(IS_REP2 + state as usize, Seq::IsRep2);
                    if !b {
                        let distance = rep2;
                        rep2 = rep1;
                        rep1 = rep0;
                        rep0 = distance;
                    } else {
                        let distance = rep3;
                        rep3 = rep2;
                        rep2 = rep1;
                        rep1 = rep0;
                        rep0 = distance;
                    }
                    state = update_long_rep(state);
                    seq = Seq::RepLenChoice;
                }
                Seq::Copy => {
                    if dict_repeat(buf, dsize, &mut dpos, &mut dfull, dlimit, rep0, &mut len) {
                        seq = Seq::Copy;
                        break 'main;
                    }
                    seq = Seq::Normalize;
                }
            }
        }

        // out:
        dict.pos = dpos;
        dict.full = dfull;
        *in_pos_out = in_pos;
        self.range = range;
        self.code = code;
        self.state = state;
        self.rep0 = rep0;
        self.rep1 = rep1;
        self.rep2 = rep2;
        self.rep3 = rep3;
        self.probs_base = probs_base;
        self.symbol = symbol;
        self.limit = limit;
        self.offset = offset;
        self.len = len;
        // The C only writes `coder->sequence` at the suspension points; errors/stream end leave it untouched.
        if ret == Ret::Ok {
            self.sequence = seq;
        }

        if self.uncompressed_size != VLI_UNKNOWN {
            self.uncompressed_size -= (dpos - dict_start) as u64;
            if self.uncompressed_size == 0
                && ret == Ret::Ok
                && matches!(self.sequence, Seq::LiteralWrite | Seq::ShortRep | Seq::Copy)
            {
                ret = Ret::DataError;
            }
        }
        if ret == Ret::StreamEnd {
            self.rc_reset();
            self.sequence = Seq::IsMatch;
        }
        ret
    }
}

const NEXT_STATE: [u32; 12] = [
    STATE_LIT_LIT,
    STATE_LIT_LIT,
    STATE_LIT_LIT,
    STATE_LIT_LIT,
    STATE_MATCH_LIT_LIT,
    STATE_REP_LIT_LIT,
    STATE_SHORTREP_LIT_LIT,
    STATE_MATCH_LIT,
    STATE_REP_LIT,
    STATE_SHORTREP_LIT,
    STATE_MATCH_LIT,
    STATE_REP_LIT,
];

impl LzCode for LzmaDecoder {
    fn lz_code(&mut self, dict: &mut Dict, input: &[u8], in_pos: &mut usize) -> Ret {
        self.decode(dict, input, in_pos)
    }
    fn lz_options(&self) -> (usize, Vec<u8>) {
        (self.dict_size, self.preset_dict.clone())
    }
}
