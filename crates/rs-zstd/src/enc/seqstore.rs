//! Sequence store. C: seqStore_t, ZSTD_storeSeq, ZSTD_updateRep, ZSTD_seqToCodes.

use super::sequences::SeqDef;
use super::util::highbit32;
use crate::common::consts::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LongLengthType {
    None,
    LiteralLength,
    MatchLength,
}

#[derive(Clone)]
pub struct SeqStore {
    pub sequences: Vec<SeqDef>,
    pub lit: Vec<u8>,
    pub ll_code: Vec<u8>,
    pub ml_code: Vec<u8>,
    pub of_code: Vec<u8>,
    pub max_nb_seq: usize,
    pub max_nb_lit: usize,
    pub long_length_type: LongLengthType,
    pub long_length_pos: u32,
}

impl SeqStore {
    pub fn new(max_nb_seq: usize, max_nb_lit: usize) -> SeqStore {
        SeqStore {
            sequences: Vec::with_capacity(max_nb_seq),
            lit: Vec::with_capacity(max_nb_lit),
            ll_code: Vec::new(),
            ml_code: Vec::new(),
            of_code: Vec::new(),
            max_nb_seq,
            max_nb_lit,
            long_length_type: LongLengthType::None,
            long_length_pos: 0,
        }
    }

    /// C: ZSTD_resetSeqStore
    pub fn reset(&mut self) {
        self.lit.clear();
        self.sequences.clear();
        self.long_length_type = LongLengthType::None;
    }

    pub fn nb_seq(&self) -> usize {
        self.sequences.len()
    }

    /// C: ZSTD_storeSeq. `literals` holds exactly the `litLength` literal bytes.
    #[inline]
    pub fn store_seq(&mut self, literals: &[u8], off_base: u32, match_length: usize) {
        let lit_length = literals.len();
        self.lit.extend_from_slice(literals);
        let mut sd = SeqDef::default();
        if lit_length > 0xFFFF {
            self.long_length_type = LongLengthType::LiteralLength;
            self.long_length_pos = self.sequences.len() as u32;
        }
        sd.lit_length = lit_length as u16;
        sd.off_base = off_base;
        let ml_base = match_length - MINMATCH;
        if ml_base > 0xFFFF {
            self.long_length_type = LongLengthType::MatchLength;
            self.long_length_pos = self.sequences.len() as u32;
        }
        sd.ml_base = ml_base as u16;
        self.sequences.push(sd);
    }

    /// C: ZSTD_storeLastLiterals
    pub fn store_last_literals(&mut self, anchor: &[u8]) {
        self.lit.extend_from_slice(anchor);
    }

    /// C: ZSTD_seqToCodes. Returns `longOffsets` (always false on 64-bit).
    pub fn seq_to_codes(&mut self) -> bool {
        let nb_seq = self.sequences.len();
        self.ll_code.resize(nb_seq, 0);
        self.ml_code.resize(nb_seq, 0);
        self.of_code.resize(nb_seq, 0);
        for (u, s) in self.sequences.iter().enumerate() {
            self.ll_code[u] = ll_code(s.lit_length as u32) as u8;
            self.of_code[u] = highbit32(s.off_base) as u8;
            self.ml_code[u] = ml_code(s.ml_base as u32) as u8;
        }
        if self.long_length_type == LongLengthType::LiteralLength {
            self.ll_code[self.long_length_pos as usize] = MAX_LL as u8;
        }
        if self.long_length_type == LongLengthType::MatchLength {
            self.ml_code[self.long_length_pos as usize] = MAX_ML as u8;
        }
        false
    }

    /// C: ZSTD_countSeqStoreLiteralsBytes
    pub fn count_literals_bytes(&self) -> usize {
        let mut n = 0usize;
        for (i, s) in self.sequences.iter().enumerate() {
            n += s.lit_length as usize;
            if i as u32 == self.long_length_pos
                && self.long_length_type == LongLengthType::LiteralLength
            {
                n += 0x10000;
            }
        }
        n
    }

    /// C: ZSTD_countSeqStoreMatchBytes
    pub fn count_match_bytes(&self) -> usize {
        let mut n = 0usize;
        for (i, s) in self.sequences.iter().enumerate() {
            n += s.ml_base as usize + MINMATCH;
            if i as u32 == self.long_length_pos
                && self.long_length_type == LongLengthType::MatchLength
            {
                n += 0x10000;
            }
        }
        n
    }
}

static LL_CODE: [u8; 64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20,
    20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23, 24, 24,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
];

/// C: ZSTD_LLcode
#[inline]
pub fn ll_code(lit_length: u32) -> u32 {
    if lit_length > 63 {
        highbit32(lit_length) + 19
    } else {
        LL_CODE[lit_length as usize] as u32
    }
}

static ML_CODE: [u8; 128] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37, 38, 38,
    38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
    40, 40, 40, 40, 40, 40, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 42, 42,
    42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
    42, 42, 42, 42, 42, 42,
];

/// C: ZSTD_MLcode
#[inline]
pub fn ml_code(ml_base: u32) -> u32 {
    if ml_base > 127 {
        highbit32(ml_base) + 36
    } else {
        ML_CODE[ml_base as usize] as u32
    }
}

pub const REPCODE1_TO_OFFBASE: u32 = 1;
pub const REPCODE2_TO_OFFBASE: u32 = 2;
pub const REPCODE3_TO_OFFBASE: u32 = 3;

#[inline(always)]
pub fn offset_to_offbase(o: u32) -> u32 {
    o + ZSTD_REP_NUM as u32
}
#[inline(always)]
pub fn offbase_is_offset(o: u32) -> bool {
    o > ZSTD_REP_NUM as u32
}
#[inline(always)]
pub fn offbase_to_offset(o: u32) -> u32 {
    o - ZSTD_REP_NUM as u32
}

/// C: ZSTD_updateRep
#[inline]
pub fn update_rep(rep: &mut [u32; 3], off_base: u32, ll0: u32) {
    if offbase_is_offset(off_base) {
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = offbase_to_offset(off_base);
    } else {
        let rep_code = off_base - 1 + ll0;
        if rep_code > 0 {
            let current_offset = if rep_code == ZSTD_REP_NUM as u32 {
                rep[0].wrapping_sub(1)
            } else {
                rep[rep_code as usize]
            };
            rep[2] = if rep_code >= 2 { rep[1] } else { rep[2] };
            rep[1] = rep[0];
            rep[0] = current_offset;
        }
    }
}

/// C: ZSTD_newRep
#[inline]
pub fn new_rep(rep: &[u32; 3], off_base: u32, ll0: u32) -> [u32; 3] {
    let mut r = *rep;
    update_rep(&mut r, off_base, ll0);
    r
}
