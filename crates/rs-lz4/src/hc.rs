//! LZ4 HC compression (`lib/lz4hc.c`): levels 1-12 (hash chain for <= 9,
//! optimal parser for 10-12), streaming with dictionaries, `destSize` mode.
//!
//! Memory model: see [`crate::block`]. The stream owns the bytes of its
//! prefix (all contiguous data since `prefixStart`, only a tail is stored) and
//! of the external dictionary. Positions are logical indices exactly like the
//! indices stored in the C hash/chain tables.
//!
//! DEVIATION: the "overlapping input/dictionary space" fix-up of
//! `LZ4_compressHC_continue_generic` (ring buffer overwriting its own
//! dictionary) is not modelled; `LZ4_slideInputBufferHC` and the deprecated
//! 1.x entry points are not provided.

use crate::block::{LASTLITERALS, MFLIMIT, MINMATCH};
use std::sync::Arc;

pub const CLEVEL_MIN: i32 = 3;
pub const CLEVEL_DEFAULT: i32 = 9;
pub const CLEVEL_OPT_MIN: i32 = 10;
pub const CLEVEL_MAX: i32 = 12;

const HC_HASH_LOG: u32 = 15;
const HC_HASHTABLESIZE: usize = 1 << HC_HASH_LOG;
const HC_MAXD: usize = 1 << 16;
const HC_MAXD_MASK: u32 = (HC_MAXD - 1) as u32;
const DISTANCE_MAX: u32 = 65535;
const ML_BITS: u32 = 4;
const ML_MASK: u32 = (1 << ML_BITS) - 1;
const RUN_MASK: u32 = (1 << (8 - ML_BITS)) - 1;
const OPTIMAL_ML: i32 = ((ML_MASK - 1) as usize + MINMATCH) as i32;
const LZ4_OPT_NUM: usize = 1 << 12;
const KB64: u32 = 64 * 1024;
const KEEP: usize = 65536 + 16;
const GB1: usize = 1 << 30;
const GB2: usize = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Limit {
    NotLimited,
    Limited,
    Fill,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictCtxDir {
    NoDictCtx,
    UsingDictCtxHc,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repeat {
    Untested,
    Not,
    Confirmed,
}

#[derive(Clone)]
struct HcCore {
    hash: Box<[u32; HC_HASHTABLESIZE]>,
    chain: Box<[u16; HC_MAXD]>,
    /// `end - prefixStart` (logical size of the prefix region)
    prefix_len: usize,
    /// `prefixStart != NULL`
    has_prefix: bool,
    dict_limit: u32,
    low_limit: u32,
    next_to_update: u32,
    compression_level: i16,
    favor_dec_speed: bool,
    dirty: bool,
}

impl HcCore {
    fn new() -> HcCore {
        HcCore {
            hash: Box::new([0u32; HC_HASHTABLESIZE]),
            chain: Box::new([0u16; HC_MAXD]),
            prefix_len: 0,
            has_prefix: false,
            dict_limit: 0,
            low_limit: 0,
            next_to_update: 0,
            compression_level: 0,
            favor_dec_speed: false,
            dirty: false,
        }
    }
    fn clear_tables(&mut self) {
        self.hash.fill(0);
        self.chain.fill(0xFFFF);
    }
}

/// `LZ4_streamHC_t`.
#[derive(Clone)]
pub struct StreamHc {
    core: HcCore,
    /// tail of `[prefixStart, end)`, right-aligned to `dict_limit + prefix_len`
    prefix: Vec<u8>,
    /// tail of `[lowLimit, dictLimit)`, right-aligned to `dict_limit`
    dict: Vec<u8>,
    dict_ctx: Option<Arc<StreamHc>>,
}

impl Default for StreamHc {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn hash_ptr(v: u32) -> u32 {
    v.wrapping_mul(2_654_435_761) >> (32 - HC_HASH_LOG)
}

/// Two-segment view over the HC memory (extDict then prefix).
struct Mem<'a> {
    prefix: &'a [u8],
    end_idx: u32,
    dict: &'a [u8],
    dict_limit: u32,
}

impl Mem<'_> {
    #[inline]
    fn b(&self, i: u32) -> u8 {
        if i >= self.dict_limit {
            self.prefix[self.prefix.len() - (self.end_idx - i) as usize]
        } else {
            self.dict[self.dict.len() - (self.dict_limit - i) as usize]
        }
    }
    #[inline]
    fn r16(&self, i: u32) -> u16 {
        u16::from_le_bytes([self.b(i), self.b(i.wrapping_add(1))])
    }
    #[inline]
    fn r32(&self, i: u32) -> u32 {
        if i >= self.dict_limit {
            let o = self.prefix.len() - (self.end_idx - i) as usize;
            u32::from_le_bytes([
                self.prefix[o],
                self.prefix[o + 1],
                self.prefix[o + 2],
                self.prefix[o + 3],
            ])
        } else if self.dict_limit - i >= 4 {
            let o = self.dict.len() - (self.dict_limit - i) as usize;
            u32::from_le_bytes([
                self.dict[o],
                self.dict[o + 1],
                self.dict[o + 2],
                self.dict[o + 3],
            ])
        } else {
            u32::from_le_bytes([self.b(i), self.b(i + 1), self.b(i + 2), self.b(i + 3)])
        }
    }
    #[inline]
    fn r64(&self, i: u32) -> u64 {
        let lo = self.r32(i) as u64;
        let hi = self.r32(i + 4) as u64;
        lo | (hi << 32)
    }
    /// `LZ4_count(a, b, limit_a)` over logical indices; `b` may lie in the
    /// dictionary and run on into the prefix.
    fn count(&self, a: u32, b: u32, limit_a: u32) -> u32 {
        let mut a = a;
        let mut b = b;
        let start = a;
        if b >= self.dict_limit {
            while (a as u64) + 8 <= limit_a as u64 {
                let diff = self.r64(b) ^ self.r64(a);
                if diff != 0 {
                    return a - start + (diff.trailing_zeros() >> 3);
                }
                a += 8;
                b += 8;
            }
            if (a as u64) + 4 <= limit_a as u64 && self.r32(b) == self.r32(a) {
                a += 4;
                b += 4;
            }
            if (a as u64) + 2 <= limit_a as u64
                && self.b(b) == self.b(a)
                && self.b(b + 1) == self.b(a + 1)
            {
                a += 2;
                b += 2;
            }
            if a < limit_a && self.b(b) == self.b(a) {
                a += 1;
            }
            return a - start;
        }
        while a < limit_a && self.b(a) == self.b(b) {
            a += 1;
            b += 1;
        }
        a - start
    }
}

/// `LZ4HC_countPattern`
fn count_pattern(mem: &Mem, ip: u32, i_end: u32, pattern32: u32) -> u32 {
    let start = ip;
    let mut ip = ip as i64;
    let i_end = i_end as i64;
    let pattern: u64 = (pattern32 as u64) + ((pattern32 as u64) << 32);
    while ip < i_end - 7 {
        let diff = mem.r64(ip as u32) ^ pattern;
        if diff == 0 {
            ip += 8;
            continue;
        }
        ip += (diff.trailing_zeros() >> 3) as i64;
        return (ip - start as i64) as u32;
    }
    let mut pattern_byte = pattern;
    while ip < i_end && mem.b(ip as u32) == (pattern_byte as u8) {
        ip += 1;
        pattern_byte >>= 8;
    }
    (ip - start as i64) as u32
}

/// `LZ4HC_reverseCountPattern`
fn reverse_count_pattern(mem: &Mem, ip: u32, i_low: u32, pattern: u32) -> u32 {
    let start = ip as i64;
    let mut ip = ip as i64;
    let i_low = i_low as i64;
    while ip >= i_low + 4 {
        if mem.r32((ip - 4) as u32) != pattern {
            break;
        }
        ip -= 4;
    }
    let pbytes = pattern.to_le_bytes();
    let mut bp: i32 = 3;
    while ip > i_low {
        if bp < 0 || mem.b((ip - 1) as u32) != pbytes[bp as usize] {
            break;
        }
        ip -= 1;
        bp -= 1;
    }
    (start - ip) as u32
}

#[inline]
fn rotate_pattern(rotate: usize, pattern: u32) -> u32 {
    let bits = ((rotate & 3) << 3) as u32;
    if bits == 0 {
        pattern
    } else {
        pattern.rotate_left(bits)
    }
}

#[inline]
fn protect_dict_end(dict_limit: u32, match_index: u32) -> bool {
    dict_limit.wrapping_sub(1).wrapping_sub(match_index) >= 3
}

/// `LZ4HC_countBack` over logical indices. `ip`/`match` are logical, `i_min`
/// and `m_min` are the lower bounds. Returns a value <= 0.
fn count_back(mem: &Mem, ip: u32, mt: u32, i_min: u32, m_min: u32) -> i32 {
    let mut back: i32 = 0;
    let min = std::cmp::max(i_min as i64 - ip as i64, m_min as i64 - mt as i64) as i32;
    while back > min
        && mem.b((ip as i64 + back as i64 - 1) as u32)
            == mem.b((mt as i64 + back as i64 - 1) as u32)
    {
        back -= 1;
    }
    back
}

impl HcCore {
    /// `LZ4HC_Insert`: update chains up to `ip` (a logical index, excluded).
    fn insert(&mut self, mem: &Mem, ip: u32) {
        let prefix_idx = self.dict_limit;
        let target = ip;
        let mut idx = self.next_to_update;
        while idx < target {
            let h = hash_ptr(mem.r32(idx));
            let mut delta = idx.wrapping_sub(self.hash[h as usize]) as usize;
            if delta > DISTANCE_MAX as usize {
                delta = DISTANCE_MAX as usize;
            }
            self.chain[(idx & HC_MAXD_MASK) as usize] = delta as u16;
            self.hash[h as usize] = idx;
            idx += 1;
        }
        let _ = prefix_idx;
        self.next_to_update = target;
    }
}

/// Result of a wider-match search: new `longest`, match position and start position
/// (both logical indices).
struct Wider {
    longest: i32,
    matchpos: i64,
    startpos: i64,
}

/// `LZ4HC_InsertAndGetWiderMatch`. `ip`, `i_low`, `i_high` are logical indices.
#[allow(clippy::too_many_arguments)]
fn insert_and_get_wider_match(
    hc4: &mut HcCore,
    mem: &Mem,
    dict_ctx: Option<&StreamHc>,
    ip: u32,
    i_low: u32,
    i_high: u32,
    longest_in: i32,
    matchpos_in: i64,
    startpos_in: i64,
    max_nb_attempts: i32,
    pattern_analysis: bool,
    chain_swap: bool,
    dict: DictCtxDir,
    favor_dec_speed: bool,
) -> Wider {
    let mut longest = longest_in;
    let mut matchpos = matchpos_in;
    let mut startpos = startpos_in;
    let prefix_idx = hc4.dict_limit;
    let ip_index = ip;
    let within_start_distance = hc4.low_limit.wrapping_add(DISTANCE_MAX + 1) > ip_index;
    let lowest_match_index = if within_start_distance {
        hc4.low_limit
    } else {
        ip_index.wrapping_sub(DISTANCE_MAX)
    };
    let dict_idx = hc4.low_limit;
    let look_back_length = ip as i64 - i_low as i64;
    let mut nb_attempts = max_nb_attempts;
    let mut match_chain_pos: u32 = 0;
    let pattern = mem.r32(ip);
    let mut repeat = Repeat::Untested;
    let mut src_pattern_length: usize = 0;

    // First match
    hc4.insert(mem, ip);
    let mut match_index: u32 = hc4.hash[hash_ptr(mem.r32(ip)) as usize];

    while match_index >= lowest_match_index && nb_attempts > 0 {
        let mut match_length: i32 = 0;
        nb_attempts -= 1;
        if favor_dec_speed && ip_index.wrapping_sub(match_index) < 8 {
            // do nothing
        } else if match_index >= prefix_idx {
            // within current prefix
            let a = (i_low as i64 + longest as i64 - 1) as u32;
            let b = (match_index as i64 - look_back_length + longest as i64 - 1) as u32;
            if mem.r16(a) == mem.r16(b) && mem.r32(match_index) == pattern {
                let back = if look_back_length != 0 {
                    count_back(mem, ip, match_index, i_low, prefix_idx)
                } else {
                    0
                };
                match_length = MINMATCH as i32
                    + mem.count(ip + MINMATCH as u32, match_index + MINMATCH as u32, i_high) as i32;
                match_length -= back;
                if match_length > longest {
                    longest = match_length;
                    matchpos = match_index as i64 + back as i64;
                    startpos = ip as i64 + back as i64;
                }
            }
        } else {
            // lowestMatchIndex <= matchIndex < dictLimit
            if match_index <= prefix_idx.wrapping_sub(4) && mem.r32(match_index) == pattern {
                let mut vlimit = ip as i64 + (prefix_idx - match_index) as i64;
                if vlimit > i_high as i64 {
                    vlimit = i_high as i64;
                }
                match_length = mem.count(
                    ip + MINMATCH as u32,
                    match_index + MINMATCH as u32,
                    vlimit as u32,
                ) as i32
                    + MINMATCH as i32;
                if ip as i64 + match_length as i64 == vlimit && vlimit < i_high as i64 {
                    match_length += mem.count(ip + match_length as u32, prefix_idx, i_high) as i32;
                }
                let back = if look_back_length != 0 {
                    count_back(mem, ip, match_index, i_low, dict_idx)
                } else {
                    0
                };
                match_length -= back;
                if match_length > longest {
                    longest = match_length;
                    matchpos = match_index as i64 + back as i64;
                    startpos = ip as i64 + back as i64;
                }
            }
        }

        if chain_swap && match_length == longest {
            // better match => select a better chain
            if match_index.wrapping_add(longest as u32) <= ip_index {
                const K_TRIGGER: i32 = 4;
                let mut distance_to_next_match: u32 = 1;
                let end = longest - MINMATCH as i32 + 1;
                let mut step: i32;
                let mut accel: i32 = 1 << K_TRIGGER;
                let mut pos: i32 = 0;
                while pos < end {
                    let candidate_dist =
                        hc4.chain[(match_index.wrapping_add(pos as u32) & 0xFFFF) as usize] as u32;
                    step = accel >> K_TRIGGER;
                    accel += 1;
                    if candidate_dist > distance_to_next_match {
                        distance_to_next_match = candidate_dist;
                        match_chain_pos = pos as u32;
                        accel = 1 << K_TRIGGER;
                    }
                    pos += step;
                }
                if distance_to_next_match > 1 {
                    if distance_to_next_match > match_index {
                        break;
                    }
                    match_index -= distance_to_next_match;
                    continue;
                }
            }
        }

        {
            let dist_next_match = hc4.chain[(match_index & 0xFFFF) as usize] as u32;
            if pattern_analysis && dist_next_match == 1 && match_chain_pos == 0 {
                let match_candidate_idx = match_index.wrapping_sub(1);
                // may be a repeated pattern
                if repeat == Repeat::Untested {
                    if ((pattern & 0xFFFF) == (pattern >> 16))
                        & ((pattern & 0xFF) == (pattern >> 24))
                    {
                        repeat = Repeat::Confirmed;
                        src_pattern_length =
                            count_pattern(mem, ip + 4, i_high, pattern) as usize + 4;
                    } else {
                        repeat = Repeat::Not;
                    }
                }
                if repeat == Repeat::Confirmed
                    && match_candidate_idx >= lowest_match_index
                    && protect_dict_end(prefix_idx, match_candidate_idx)
                {
                    let ext_dict = match_candidate_idx < prefix_idx;
                    if mem.r32(match_candidate_idx) == pattern {
                        // good candidate
                        let dict_end = prefix_idx; // dictStart + prefixIdx - dictIdx, as a logical index
                        let i_limit = if ext_dict { dict_end } else { i_high };
                        let mut forward_pattern_length =
                            count_pattern(mem, match_candidate_idx + 4, i_limit, pattern) as usize
                                + 4;
                        if ext_dict
                            && match_candidate_idx as usize + forward_pattern_length
                                == i_limit as usize
                        {
                            let rotated = rotate_pattern(forward_pattern_length, pattern);
                            forward_pattern_length +=
                                count_pattern(mem, prefix_idx, i_high, rotated) as usize;
                        }
                        {
                            let lowest_match_ptr = if ext_dict { dict_idx } else { prefix_idx };
                            let mut back_length = reverse_count_pattern(
                                mem,
                                match_candidate_idx,
                                lowest_match_ptr
                                    .max(lowest_match_index)
                                    .min(match_candidate_idx),
                                pattern,
                            ) as usize;
                            if !ext_dict
                                && match_candidate_idx as usize - back_length == prefix_idx as usize
                                && dict_idx < prefix_idx
                            {
                                let rotated = rotate_pattern(
                                    (back_length as i32).wrapping_neg() as u32 as usize,
                                    pattern,
                                );
                                back_length += reverse_count_pattern(
                                    mem,
                                    dict_end,
                                    dict_idx.max(lowest_match_index).min(dict_end),
                                    rotated,
                                ) as usize;
                            }
                            // Limit backLength not go further than lowestMatchIndex
                            back_length = (match_candidate_idx
                                - std::cmp::max(
                                    match_candidate_idx.wrapping_sub(back_length as u32),
                                    lowest_match_index,
                                )) as usize;
                            let current_segment_length = back_length + forward_pattern_length;
                            // Adjust to end of pattern if the source pattern fits, otherwise the beginning of the pattern
                            if current_segment_length >= src_pattern_length
                                && forward_pattern_length <= src_pattern_length
                            {
                                let new_match_index = match_candidate_idx
                                    .wrapping_add(forward_pattern_length as u32)
                                    .wrapping_sub(src_pattern_length as u32);
                                if protect_dict_end(prefix_idx, new_match_index) {
                                    match_index = new_match_index;
                                } else {
                                    match_index = prefix_idx;
                                }
                            } else {
                                let new_match_index =
                                    match_candidate_idx.wrapping_sub(back_length as u32);
                                if !protect_dict_end(prefix_idx, new_match_index) {
                                    match_index = prefix_idx;
                                } else {
                                    match_index = new_match_index;
                                    if look_back_length == 0 {
                                        // no back possible
                                        let max_ml = std::cmp::min(
                                            current_segment_length,
                                            src_pattern_length,
                                        );
                                        if (longest as usize) < max_ml {
                                            if (ip as usize).wrapping_sub(match_index as usize)
                                                > DISTANCE_MAX as usize
                                            {
                                                break;
                                            }
                                            longest = max_ml as i32;
                                            matchpos = match_index as i64;
                                            startpos = ip as i64;
                                        }
                                        let dist_to_next_pattern =
                                            hc4.chain[(match_index & 0xFFFF) as usize] as u32;
                                        if dist_to_next_pattern > match_index {
                                            break;
                                        }
                                        match_index -= dist_to_next_pattern;
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }
        }

        // follow current chain
        match_index = match_index.wrapping_sub(
            hc4.chain[(match_index.wrapping_add(match_chain_pos) & 0xFFFF) as usize] as u32,
        );
    }

    if dict == DictCtxDir::UsingDictCtxHc
        && nb_attempts > 0
        && ip_index.wrapping_sub(lowest_match_index) < DISTANCE_MAX
    {
        let ctx = dict_ctx.expect("dictCtx");
        let dict_end_offset: u32 = (ctx.core.prefix_len as u32).wrapping_add(ctx.core.dict_limit);
        let ctx_mem = Mem {
            prefix: &ctx.prefix,
            end_idx: dict_end_offset,
            dict: &[],
            dict_limit: ctx.core.dict_limit,
        };
        let mut dict_match_index: u32 = ctx.core.hash[hash_ptr(mem.r32(ip)) as usize];
        match_index = dict_match_index
            .wrapping_add(lowest_match_index)
            .wrapping_sub(dict_end_offset);
        while ip_index.wrapping_sub(match_index) <= DISTANCE_MAX && {
            let c = nb_attempts > 0;
            nb_attempts -= 1;
            c
        } {
            if ctx_mem.r32(dict_match_index) == pattern {
                let mut vlimit = ip as i64 + (dict_end_offset as i64 - dict_match_index as i64);
                if vlimit > i_high as i64 {
                    vlimit = i_high as i64;
                }
                // match in ctx memory, source in current memory
                let mut n: i64 = 0;
                let mut a = ip as i64 + MINMATCH as i64;
                let mut bpos = dict_match_index as i64 + MINMATCH as i64;
                while a < vlimit && mem.b(a as u32) == ctx_mem.b(bpos as u32) {
                    a += 1;
                    bpos += 1;
                    n += 1;
                }
                let mut mlt = n as i32 + MINMATCH as i32;
                let back = if look_back_length != 0 {
                    // LZ4HC_countBack(ip, matchPtr, iLowLimit, dictCtx->prefixStart)
                    let mut back: i32 = 0;
                    let m_min = ctx.core.dict_limit as i64;
                    let min =
                        std::cmp::max(i_low as i64 - ip as i64, m_min - dict_match_index as i64)
                            as i32;
                    while back > min
                        && mem.b((ip as i64 + back as i64 - 1) as u32)
                            == ctx_mem.b((dict_match_index as i64 + back as i64 - 1) as u32)
                    {
                        back -= 1;
                    }
                    back
                } else {
                    0
                };
                mlt -= back;
                if mlt > longest {
                    longest = mlt;
                    matchpos = match_index as i64 + back as i64;
                    startpos = ip as i64 + back as i64;
                }
            }
            let next_offset = ctx.core.chain[(dict_match_index & 0xFFFF) as usize] as u32;
            dict_match_index = dict_match_index.wrapping_sub(next_offset);
            match_index = match_index.wrapping_sub(next_offset);
        }
    }

    Wider {
        longest,
        matchpos,
        startpos,
    }
}

/// `LZ4HC_encodeSequence`. Returns true on buffer issue. `ip`, `anchor` are
/// offsets in `src`; `offset` is `ip - match`.
#[allow(clippy::too_many_arguments)]
fn encode_sequence(
    src: &[u8],
    dst: &mut [u8],
    ip: &mut usize,
    op: &mut usize,
    anchor: &mut usize,
    match_length: i32,
    offset: u32,
    limit: Limit,
    oend: isize,
) -> bool {
    let token = *op;
    *op += 1;
    let mut length = *ip - *anchor;
    if limit != Limit::NotLimited
        && (*op + length / 255 + length + (2 + 1 + LASTLITERALS)) as isize > oend
    {
        return true;
    }
    if length >= RUN_MASK as usize {
        let mut len = length - RUN_MASK as usize;
        dst[token] = (RUN_MASK << ML_BITS) as u8;
        while len >= 255 {
            dst[*op] = 255;
            *op += 1;
            len -= 255;
        }
        dst[*op] = len as u8;
        *op += 1;
    } else {
        dst[token] = (length as u8) << ML_BITS;
    }
    // copy literals
    let ll = *ip - *anchor;
    dst[*op..*op + ll].copy_from_slice(&src[*anchor..*anchor + ll]);
    *op += ll;
    // offset
    dst[*op] = offset as u8;
    dst[*op + 1] = (offset >> 8) as u8;
    *op += 2;
    // match length
    length = (match_length as usize).wrapping_sub(MINMATCH);
    if limit != Limit::NotLimited
        && (*op as isize + (length / 255) as isize + (1 + LASTLITERALS) as isize) > oend
    {
        return true;
    }
    if length >= ML_MASK as usize {
        dst[token] = dst[token].wrapping_add(ML_MASK as u8);
        length -= ML_MASK as usize;
        while length >= 510 {
            dst[*op] = 255;
            dst[*op + 1] = 255;
            *op += 2;
            length -= 510;
        }
        if length >= 255 {
            length -= 255;
            dst[*op] = 255;
            *op += 1;
        }
        dst[*op] = length as u8;
        *op += 1;
    } else {
        dst[token] = dst[token].wrapping_add(length as u8);
    }
    *ip += match_length as usize;
    *anchor = *ip;
    false
}

/// Encodes the final literal run (shared by both parsers); returns `None` for "return 0".
fn last_literals(
    src: &[u8],
    dst: &mut [u8],
    op: &mut usize,
    anchor: usize,
    iend: usize,
    limit: Limit,
    oend_restored: isize,
) -> Option<usize> {
    let mut last_run = iend - anchor;
    let mut ll_add = (last_run + 255 - RUN_MASK as usize) / 255;
    let total = 1 + ll_add + last_run;
    if limit != Limit::NotLimited && (*op + total) as isize > oend_restored {
        if limit == Limit::Limited {
            return None;
        }
        last_run = (oend_restored as usize).wrapping_sub(*op).wrapping_sub(1);
        ll_add = (last_run + 256 - RUN_MASK as usize) / 256;
        last_run -= ll_add;
    }
    let ip = anchor + last_run;
    if last_run >= RUN_MASK as usize {
        let mut acc = last_run - RUN_MASK as usize;
        dst[*op] = (RUN_MASK << ML_BITS) as u8;
        *op += 1;
        while acc >= 255 {
            dst[*op] = 255;
            *op += 1;
            acc -= 255;
        }
        dst[*op] = acc as u8;
        *op += 1;
    } else {
        dst[*op] = (last_run as u8) << ML_BITS;
        *op += 1;
    }
    dst[*op..*op + last_run].copy_from_slice(&src[anchor..anchor + last_run]);
    *op += last_run;
    Some(ip)
}

/// `LZ4HC_compress_hashChain`. `src_idx0` is the logical index of `src[0]`.
#[allow(clippy::too_many_arguments)]
#[allow(unused_assignments)]
fn compress_hash_chain(
    ctx: &mut HcCore,
    mem: &Mem,
    dict_ctx: Option<&StreamHc>,
    src: &[u8],
    src_idx0: u32,
    dst: &mut [u8],
    src_size_ptr: &mut i32,
    max_output_size: i32,
    max_nb_attempts: i32,
    limit: Limit,
    dict: DictCtxDir,
) -> i32 {
    let input_size = *src_size_ptr;
    let pattern_analysis = max_nb_attempts > 128;
    let iend = input_size as usize;
    let mflimit: isize = iend as isize - MFLIMIT as isize;
    let matchlimit: i64 = iend as i64 - LASTLITERALS as i64;
    let base = src_idx0 as i64;

    let mut ip: usize = 0;
    let mut anchor: usize = 0;
    let mut op: usize = 0;
    let mut optr: usize = 0;
    let mut oend: isize = max_output_size as isize;

    let (mut ml, mut ml0, mut ml2, mut ml3): (i32, i32, i32, i32) = (0, 0, 0, 0);
    let (mut start0, mut start2, mut start3): (i64, i64, i64) = (0, 0, 0);
    let (mut ref_, mut ref0, mut ref2, mut ref3): (i64, i64, i64, i64) = (0, 0, 0, 0);
    let mut overflow_ml: i32 = 0;
    let mut overflow_ref: i64 = 0;
    let favor = ctx.favor_dec_speed;
    let _ = favor;

    *src_size_ptr = 0;
    if limit == Limit::Fill {
        oend -= LASTLITERALS as isize;
    }
    let mut dest_overflow = false;

    'main: {
        if (input_size as usize) < MFLIMIT + 1 {
            break 'main;
        }
        while (ip as isize) <= mflimit {
            let r = insert_and_get_wider_match(
                ctx,
                mem,
                dict_ctx,
                base as u32 + ip as u32,
                base as u32 + ip as u32,
                (base + matchlimit) as u32,
                (MINMATCH - 1) as i32,
                0,
                0,
                max_nb_attempts,
                pattern_analysis,
                false,
                dict,
                false,
            );
            ml = r.longest;
            ref_ = r.matchpos;
            if ml < MINMATCH as i32 {
                ip += 1;
                continue;
            }
            // saved, in case we would skip too much
            start0 = ip as i64;
            ref0 = ref_;
            ml0 = ml;

            let mut state_search2 = true;
            loop {
                if state_search2 {
                    // _Search2
                    if (ip as isize) + (ml as isize) <= mflimit {
                        let r = insert_and_get_wider_match(
                            ctx,
                            mem,
                            dict_ctx,
                            (base + ip as i64 + ml as i64 - 2) as u32,
                            (base + ip as i64) as u32,
                            (base + matchlimit) as u32,
                            ml,
                            0,
                            0,
                            max_nb_attempts,
                            pattern_analysis,
                            false,
                            dict,
                            false,
                        );
                        ml2 = r.longest;
                        ref2 = r.matchpos;
                        start2 = r.startpos - base;
                    } else {
                        ml2 = ml;
                    }
                    if ml2 == ml {
                        // No better match => encode ML1
                        optr = op;
                        let off = (base + ip as i64 - ref_) as u32;
                        if encode_sequence(
                            src,
                            dst,
                            &mut ip,
                            &mut op,
                            &mut anchor,
                            ml,
                            off,
                            limit,
                            oend,
                        ) {
                            overflow_ml = ml;
                            overflow_ref = ref_;
                            dest_overflow = true;
                            break 'main;
                        }
                        break;
                    }
                    if start0 < ip as i64 && start2 < ip as i64 + ml0 as i64 {
                        // squeezing ML1 between ML0(original ML1) and ML2
                        ip = start0 as usize;
                        ref_ = ref0;
                        ml = ml0;
                    }
                    // Here, start0==ip
                    if (start2 - ip as i64) < 3 {
                        // First Match too small : removed
                        ml = ml2;
                        ip = start2 as usize;
                        ref_ = ref2;
                        continue; // goto _Search2
                    }
                }
                state_search2 = false;
                // _Search3
                if (start2 - ip as i64) < OPTIMAL_ML as i64 {
                    let mut new_ml = ml;
                    if new_ml > OPTIMAL_ML {
                        new_ml = OPTIMAL_ML;
                    }
                    if ip as i64 + new_ml as i64 > start2 + ml2 as i64 - MINMATCH as i64 {
                        new_ml = (start2 - ip as i64) as i32 + ml2 - MINMATCH as i32;
                    }
                    let correction = new_ml - (start2 - ip as i64) as i32;
                    if correction > 0 {
                        start2 += correction as i64;
                        ref2 += correction as i64;
                        ml2 -= correction;
                    }
                }
                if start2 + ml2 as i64 <= mflimit as i64 {
                    let r = insert_and_get_wider_match(
                        ctx,
                        mem,
                        dict_ctx,
                        (base + start2 + ml2 as i64 - 3) as u32,
                        (base + start2) as u32,
                        (base + matchlimit) as u32,
                        ml2,
                        0,
                        0,
                        max_nb_attempts,
                        pattern_analysis,
                        false,
                        dict,
                        false,
                    );
                    ml3 = r.longest;
                    ref3 = r.matchpos;
                    start3 = r.startpos - base;
                } else {
                    ml3 = ml2;
                }

                if ml3 == ml2 {
                    // No better match => encode ML1 and ML2
                    if start2 < ip as i64 + ml as i64 {
                        ml = (start2 - ip as i64) as i32;
                    }
                    optr = op;
                    let off = (base + ip as i64 - ref_) as u32;
                    if encode_sequence(
                        src,
                        dst,
                        &mut ip,
                        &mut op,
                        &mut anchor,
                        ml,
                        off,
                        limit,
                        oend,
                    ) {
                        overflow_ml = ml;
                        overflow_ref = ref_;
                        dest_overflow = true;
                        break 'main;
                    }
                    ip = start2 as usize;
                    optr = op;
                    let off = (base + ip as i64 - ref2) as u32;
                    if encode_sequence(
                        src,
                        dst,
                        &mut ip,
                        &mut op,
                        &mut anchor,
                        ml2,
                        off,
                        limit,
                        oend,
                    ) {
                        overflow_ml = ml2;
                        overflow_ref = ref2;
                        dest_overflow = true;
                        break 'main;
                    }
                    break;
                }

                if start3 < ip as i64 + ml as i64 + 3 {
                    // Not enough space for match 2 : remove it
                    if start3 >= ip as i64 + ml as i64 {
                        // can write Seq1 immediately ==> Seq2 is removed, so Seq3 becomes Seq1
                        if start2 < ip as i64 + ml as i64 {
                            let correction = (ip as i64 + ml as i64 - start2) as i32;
                            start2 += correction as i64;
                            ref2 += correction as i64;
                            ml2 -= correction;
                            if ml2 < MINMATCH as i32 {
                                start2 = start3;
                                ref2 = ref3;
                                ml2 = ml3;
                            }
                        }
                        optr = op;
                        let off = (base + ip as i64 - ref_) as u32;
                        if encode_sequence(
                            src,
                            dst,
                            &mut ip,
                            &mut op,
                            &mut anchor,
                            ml,
                            off,
                            limit,
                            oend,
                        ) {
                            overflow_ml = ml;
                            overflow_ref = ref_;
                            dest_overflow = true;
                            break 'main;
                        }
                        ip = start3 as usize;
                        ref_ = ref3;
                        ml = ml3;
                        start0 = start2;
                        ref0 = ref2;
                        ml0 = ml2;
                        state_search2 = true;
                        continue; // goto _Search2
                    }
                    start2 = start3;
                    ref2 = ref3;
                    ml2 = ml3;
                    continue; // goto _Search3
                }

                // OK, now we have 3 ascending matches; write the first one ML1.
                if start2 < ip as i64 + ml as i64 {
                    if (start2 - ip as i64) < OPTIMAL_ML as i64 {
                        if ml > OPTIMAL_ML {
                            ml = OPTIMAL_ML;
                        }
                        if ip as i64 + ml as i64 > start2 + ml2 as i64 - MINMATCH as i64 {
                            ml = (start2 - ip as i64) as i32 + ml2 - MINMATCH as i32;
                        }
                        let correction = ml - (start2 - ip as i64) as i32;
                        if correction > 0 {
                            start2 += correction as i64;
                            ref2 += correction as i64;
                            ml2 -= correction;
                        }
                    } else {
                        ml = (start2 - ip as i64) as i32;
                    }
                }
                optr = op;
                let off = (base + ip as i64 - ref_) as u32;
                if encode_sequence(
                    src,
                    dst,
                    &mut ip,
                    &mut op,
                    &mut anchor,
                    ml,
                    off,
                    limit,
                    oend,
                ) {
                    overflow_ml = ml;
                    overflow_ref = ref_;
                    dest_overflow = true;
                    break 'main;
                }
                // ML2 becomes ML1
                ip = start2 as usize;
                ref_ = ref2;
                ml = ml2;
                // ML3 becomes ML2
                start2 = start3;
                ref2 = ref3;
                ml2 = ml3;
                // let's find a new ML3
                continue; // goto _Search3
            }
        }
    }

    if dest_overflow {
        if limit == Limit::Fill {
            // Assumption : ip, anchor, ml and ref must be set correctly
            let ll = ip - anchor;
            let ll_addbytes = (ll + 240) / 255;
            let ll_total_cost = 1 + ll_addbytes + ll;
            let max_lit_pos: isize = oend - 3; // 2 for offset, 1 for token
            op = optr;
            if (op + ll_total_cost) as isize <= max_lit_pos {
                let bytes_left_for_ml = (max_lit_pos - (op + ll_total_cost) as isize) as usize;
                let max_ml_size = MINMATCH + (ML_MASK as usize - 1) + bytes_left_for_ml * 255;
                let mut ml_o = overflow_ml;
                if ml_o as usize > max_ml_size {
                    ml_o = max_ml_size as i32;
                }
                if (oend + LASTLITERALS as isize) - (op + ll_total_cost + 2) as isize - 1
                    + ml_o as isize
                    >= MFLIMIT as isize
                {
                    let off = (base + ip as i64 - overflow_ref) as u32;
                    encode_sequence(
                        src,
                        dst,
                        &mut ip,
                        &mut op,
                        &mut anchor,
                        ml_o,
                        off,
                        Limit::NotLimited,
                        oend,
                    );
                }
            }
        } else {
            return 0;
        }
    }

    // _last_literals
    if limit == Limit::Fill {
        oend += LASTLITERALS as isize;
    }
    match last_literals(src, dst, &mut op, anchor, iend, limit, oend) {
        None => 0,
        Some(ip_end) => {
            *src_size_ptr = ip_end as i32;
            op as i32
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Opt {
    price: i32,
    off: i32,
    mlen: i32,
    litlen: i32,
}

/// `LZ4HC_literalsPrice`
#[inline]
fn literals_price(litlen: i32) -> i32 {
    let mut price = litlen;
    if litlen >= RUN_MASK as i32 {
        price += 1 + ((litlen - RUN_MASK as i32) / 255);
    }
    price
}

/// `LZ4HC_sequencePrice`
#[inline]
fn sequence_price(litlen: i32, mlen: i32) -> i32 {
    let mut price = 1 + 2;
    price += literals_price(litlen);
    if mlen >= (ML_MASK as usize + MINMATCH) as i32 {
        price += 1 + ((mlen - (ML_MASK as usize + MINMATCH) as i32) / 255);
    }
    price
}

#[derive(Clone, Copy, Default)]
struct HcMatch {
    off: i32,
    len: i32,
}

/// `LZ4HC_FindLongerMatch`
#[allow(clippy::too_many_arguments)]
fn find_longer_match(
    ctx: &mut HcCore,
    mem: &Mem,
    dict_ctx: Option<&StreamHc>,
    ip: u32,
    i_high: u32,
    min_len: i32,
    nb_searches: i32,
    dict: DictCtxDir,
    favor_dec_speed: bool,
) -> HcMatch {
    let r = insert_and_get_wider_match(
        ctx,
        mem,
        dict_ctx,
        ip,
        ip,
        i_high,
        min_len,
        0,
        ip as i64,
        nb_searches,
        true,
        true,
        dict,
        favor_dec_speed,
    );
    let mut match_length = r.longest;
    if match_length <= min_len {
        return HcMatch::default();
    }
    if favor_dec_speed && (match_length > 18) & (match_length <= 36) {
        match_length = 18; // favor shortcut
    }
    // ip is updated through startpos (== ip here since iLowLimit == ip)
    HcMatch {
        len: match_length,
        off: (r.startpos - r.matchpos) as i32,
    }
}

/// `LZ4HC_compress_optimal`
#[allow(clippy::too_many_arguments)]
fn compress_optimal(
    ctx: &mut HcCore,
    mem: &Mem,
    dict_ctx: Option<&StreamHc>,
    src: &[u8],
    src_idx0: u32,
    dst: &mut [u8],
    src_size_ptr: &mut i32,
    dst_capacity: i32,
    nb_searches: i32,
    mut sufficient_len: usize,
    limit: Limit,
    full_update: bool,
    dict: DictCtxDir,
    favor_dec_speed: bool,
) -> i32 {
    const TRAILING_LITERALS: usize = 3;
    let mut opt: Vec<Opt> = vec![Opt::default(); LZ4_OPT_NUM + TRAILING_LITERALS];
    let base = src_idx0 as i64;

    let mut ip: usize = 0;
    let mut anchor: usize = 0;
    let iend = *src_size_ptr as usize;
    let mflimit: isize = iend as isize - MFLIMIT as isize;
    let matchlimit: i64 = iend as i64 - LASTLITERALS as i64;
    let mut op: usize = 0;
    let mut op_saved: usize = 0;
    let mut oend: isize = dst_capacity as isize;
    let mut ovml: i32 = MINMATCH as i32;
    let mut ovref: i64 = 0;

    *src_size_ptr = 0;
    if limit == Limit::Fill {
        oend -= LASTLITERALS as isize;
    }
    if sufficient_len >= LZ4_OPT_NUM {
        sufficient_len = LZ4_OPT_NUM - 1;
    }
    let mut dest_overflow = false;

    'main: while (ip as isize) <= mflimit {
        let llen = (ip - anchor) as i32;
        let best_mlen: i32;
        let best_off: i32;
        let mut cur: i32;
        let mut last_match_pos: i32;

        let first_match = find_longer_match(
            ctx,
            mem,
            dict_ctx,
            (base + ip as i64) as u32,
            (base + matchlimit) as u32,
            MINMATCH as i32 - 1,
            nb_searches,
            dict,
            favor_dec_speed,
        );
        if first_match.len == 0 {
            ip += 1;
            continue;
        }

        if first_match.len as usize > sufficient_len {
            // good enough solution : immediate encoding
            let first_ml = first_match.len;
            let match_pos = base + ip as i64 - first_match.off as i64;
            op_saved = op;
            let off = (base + ip as i64 - match_pos) as u32;
            if encode_sequence(
                src,
                dst,
                &mut ip,
                &mut op,
                &mut anchor,
                first_ml,
                off,
                limit,
                oend,
            ) {
                ovml = first_ml;
                ovref = match_pos;
                dest_overflow = true;
                break 'main;
            }
            continue;
        }

        // set prices for first positions (literals)
        for r_pos in 0..MINMATCH as i32 {
            let cost = literals_price(llen + r_pos);
            let o = &mut opt[r_pos as usize];
            o.mlen = 1;
            o.off = 0;
            o.litlen = llen + r_pos;
            o.price = cost;
        }
        // set prices using initial match
        {
            let match_ml = first_match.len;
            let offset = first_match.off;
            let mut mlen = MINMATCH as i32;
            while mlen <= match_ml {
                let cost = sequence_price(llen, mlen);
                let o = &mut opt[mlen as usize];
                o.mlen = mlen;
                o.off = offset;
                o.litlen = llen;
                o.price = cost;
                mlen += 1;
            }
        }
        last_match_pos = first_match.len;
        for add_lit in 1..=TRAILING_LITERALS as i32 {
            let p = opt[last_match_pos as usize].price + literals_price(add_lit);
            let o = &mut opt[(last_match_pos + add_lit) as usize];
            o.mlen = 1;
            o.off = 0;
            o.litlen = add_lit;
            o.price = p;
        }

        // check further positions
        let mut immediate: Option<(i32, i32)> = None;
        cur = 1;
        while cur < last_match_pos {
            let cur_ptr = ip as i64 + cur as i64;
            if cur_ptr > mflimit as i64 {
                break;
            }
            if full_update {
                // not useful to search here if next position has same (or lower) cost
                if opt[(cur + 1) as usize].price <= opt[cur as usize].price
                    && opt[cur as usize + MINMATCH].price < opt[cur as usize].price + 3
                {
                    cur += 1;
                    continue;
                }
            } else if opt[(cur + 1) as usize].price <= opt[cur as usize].price {
                cur += 1;
                continue;
            }

            let new_match = if full_update {
                find_longer_match(
                    ctx,
                    mem,
                    dict_ctx,
                    (base + cur_ptr) as u32,
                    (base + matchlimit) as u32,
                    MINMATCH as i32 - 1,
                    nb_searches,
                    dict,
                    favor_dec_speed,
                )
            } else {
                find_longer_match(
                    ctx,
                    mem,
                    dict_ctx,
                    (base + cur_ptr) as u32,
                    (base + matchlimit) as u32,
                    last_match_pos - cur,
                    nb_searches,
                    dict,
                    favor_dec_speed,
                )
            };
            if new_match.len == 0 {
                cur += 1;
                continue;
            }

            if new_match.len as usize > sufficient_len
                || new_match.len as usize + cur as usize >= LZ4_OPT_NUM
            {
                // immediate encoding
                immediate = Some((new_match.len, new_match.off));
                last_match_pos = cur + 1;
                break;
            }

            // before match : set price with literals at beginning
            {
                let base_litlen = opt[cur as usize].litlen;
                for litlen in 1..MINMATCH as i32 {
                    let price = opt[cur as usize].price - literals_price(base_litlen)
                        + literals_price(base_litlen + litlen);
                    let pos = (cur + litlen) as usize;
                    if price < opt[pos].price {
                        opt[pos].mlen = 1;
                        opt[pos].off = 0;
                        opt[pos].litlen = base_litlen + litlen;
                        opt[pos].price = price;
                    }
                }
            }

            // set prices using match at position = cur
            {
                let match_ml = new_match.len;
                let mut ml = MINMATCH as i32;
                while ml <= match_ml {
                    let pos = cur + ml;
                    let offset = new_match.off;
                    let ll: i32;
                    let price: i32;
                    if opt[cur as usize].mlen == 1 {
                        ll = opt[cur as usize].litlen;
                        price = (if cur > ll {
                            opt[(cur - ll) as usize].price
                        } else {
                            0
                        }) + sequence_price(ll, ml);
                    } else {
                        ll = 0;
                        price = opt[cur as usize].price + sequence_price(0, ml);
                    }
                    if pos > last_match_pos + TRAILING_LITERALS as i32
                        || price <= opt[pos as usize].price - favor_dec_speed as i32
                    {
                        if ml == match_ml && last_match_pos < pos {
                            last_match_pos = pos;
                        }
                        let o = &mut opt[pos as usize];
                        o.mlen = ml;
                        o.off = offset;
                        o.litlen = ll;
                        o.price = price;
                    }
                    ml += 1;
                }
            }
            // complete following positions with literals
            for add_lit in 1..=TRAILING_LITERALS as i32 {
                let p = opt[last_match_pos as usize].price + literals_price(add_lit);
                let o = &mut opt[(last_match_pos + add_lit) as usize];
                o.mlen = 1;
                o.off = 0;
                o.litlen = add_lit;
                o.price = p;
            }
            cur += 1;
        }

        if let Some((bm, bo)) = immediate {
            best_mlen = bm;
            best_off = bo;
        } else {
            best_mlen = opt[last_match_pos as usize].mlen;
            best_off = opt[last_match_pos as usize].off;
            cur = last_match_pos - best_mlen;
        }

        // encode: cur, last_match_pos, best_mlen, best_off must be set
        {
            let mut candidate_pos = cur;
            let mut selected_match_length = best_mlen;
            let mut selected_offset = best_off;
            loop {
                let next_match_length = opt[candidate_pos as usize].mlen;
                let next_offset = opt[candidate_pos as usize].off;
                opt[candidate_pos as usize].mlen = selected_match_length;
                opt[candidate_pos as usize].off = selected_offset;
                selected_match_length = next_match_length;
                selected_offset = next_offset;
                if next_match_length > candidate_pos {
                    break;
                }
                candidate_pos -= next_match_length;
            }
        }

        // encode all recorded sequences in order
        {
            let mut r_pos: i32 = 0;
            while r_pos < last_match_pos {
                let ml = opt[r_pos as usize].mlen;
                let offset = opt[r_pos as usize].off;
                if ml == 1 {
                    ip += 1;
                    r_pos += 1;
                    continue;
                }
                r_pos += ml;
                op_saved = op;
                if encode_sequence(
                    src,
                    dst,
                    &mut ip,
                    &mut op,
                    &mut anchor,
                    ml,
                    offset as u32,
                    limit,
                    oend,
                ) {
                    ovml = ml;
                    ovref = base + ip as i64 - offset as i64;
                    dest_overflow = true;
                    break 'main;
                }
            }
        }
    }

    if dest_overflow {
        if limit == Limit::Fill {
            let ll = ip - anchor;
            let ll_addbytes = (ll + 240) / 255;
            let ll_total_cost = 1 + ll_addbytes + ll;
            let max_lit_pos: isize = oend - 3;
            op = op_saved;
            if (op + ll_total_cost) as isize <= max_lit_pos {
                let bytes_left_for_ml = (max_lit_pos - (op + ll_total_cost) as isize) as usize;
                let max_ml_size = MINMATCH + (ML_MASK as usize - 1) + bytes_left_for_ml * 255;
                if ovml as usize > max_ml_size {
                    ovml = max_ml_size as i32;
                }
                if (oend + LASTLITERALS as isize) - (op + ll_total_cost + 2) as isize - 1
                    + ovml as isize
                    >= MFLIMIT as isize
                {
                    let off = (base + ip as i64 - ovref) as u32;
                    encode_sequence(
                        src,
                        dst,
                        &mut ip,
                        &mut op,
                        &mut anchor,
                        ovml,
                        off,
                        Limit::NotLimited,
                        oend,
                    );
                }
            }
        } else {
            return 0;
        }
    }

    // _last_literals
    if limit == Limit::Fill {
        oend += LASTLITERALS as isize;
    }
    match last_literals(src, dst, &mut op, anchor, iend, limit, oend) {
        None => 0,
        Some(ip_end) => {
            *src_size_ptr = ip_end as i32;
            op as i32
        }
    }
}

fn cap(dst: &[u8]) -> i32 {
    if dst.len() > i32::MAX as usize {
        i32::MAX
    } else {
        dst.len() as i32
    }
}

struct CParams {
    optimal: bool,
    nb_searches: i32,
    target_length: u32,
}

fn cl_table(level: i32) -> CParams {
    let (optimal, nb_searches, target_length) = match level {
        0..=2 => (false, 2, 16),
        3 => (false, 4, 16),
        4 => (false, 8, 16),
        5 => (false, 16, 16),
        6 => (false, 32, 16),
        7 => (false, 64, 16),
        8 => (false, 128, 16),
        9 => (false, 256, 16),
        10 => (true, 96, 64),
        11 => (true, 512, 128),
        _ => (true, 16384, LZ4_OPT_NUM as u32),
    };
    CParams {
        optimal,
        nb_searches,
        target_length,
    }
}

impl StreamHc {
    /// `LZ4_createStreamHC`: compression level starts at `CLEVEL_DEFAULT`.
    pub fn new() -> StreamHc {
        let mut s = StreamHc {
            core: HcCore::new(),
            prefix: Vec::new(),
            dict: Vec::new(),
            dict_ctx: None,
        };
        s.set_compression_level(CLEVEL_DEFAULT);
        s
    }

    /// `LZ4_initStreamHC`.
    // C: lib/lz4hc.c:1011 LZ4_initStreamHC
    fn init(&mut self) {
        self.core.hash.fill(0);
        self.core.chain.fill(0);
        self.core.prefix_len = 0;
        self.core.has_prefix = false;
        self.core.dict_limit = 0;
        self.core.low_limit = 0;
        self.core.next_to_update = 0;
        self.core.compression_level = 0;
        self.core.favor_dec_speed = false;
        self.core.dirty = false;
        self.prefix.clear();
        self.dict.clear();
        self.dict_ctx = None;
        self.set_compression_level(CLEVEL_DEFAULT);
    }

    /// `LZ4_resetStreamHC`.
    // C: lib/lz4hc.c:1027 LZ4_resetStreamHC
    pub fn reset(&mut self, compression_level: i32) {
        self.init();
        self.set_compression_level(compression_level);
    }

    /// `LZ4_resetStreamHC_fast`.
    // C: lib/lz4hc.c:1033 LZ4_resetStreamHC_fast
    pub fn reset_fast(&mut self, compression_level: i32) {
        if self.core.dirty {
            self.init();
        } else {
            // preserve end - prefixStart : can trigger clearTable's threshold
            self.core.has_prefix = false;
            self.prefix.clear();
            self.dict_ctx = None;
        }
        self.set_compression_level(compression_level);
    }

    /// `LZ4_setCompressionLevel`.
    // C: lib/lz4hc.c:1051 LZ4_setCompressionLevel
    pub fn set_compression_level(&mut self, compression_level: i32) {
        let mut l = compression_level;
        if l < 1 {
            l = CLEVEL_DEFAULT;
        }
        if l > CLEVEL_MAX {
            l = CLEVEL_MAX;
        }
        self.core.compression_level = l as i16;
    }

    /// `LZ4_favorDecompressionSpeed`.
    pub fn favor_decompression_speed(&mut self, favor: bool) {
        self.core.favor_dec_speed = favor;
    }

    pub fn compression_level(&self) -> i32 {
        self.core.compression_level as i32
    }

    /// `LZ4HC_init_internal` (the new start pointer carries no information here).
    // C: lib/lz4hc.c:100 LZ4HC_init_internal
    fn init_internal(&mut self) {
        let buffer_size = self.core.prefix_len;
        let mut new_starting_offset = buffer_size + self.core.dict_limit as usize;
        if new_starting_offset > GB1 {
            self.core.clear_tables();
            new_starting_offset = 0;
        }
        new_starting_offset += KB64 as usize;
        self.core.next_to_update = new_starting_offset as u32;
        self.core.has_prefix = true;
        self.core.prefix_len = 0;
        self.prefix.clear();
        self.dict.clear();
        self.core.dict_limit = new_starting_offset as u32;
        self.core.low_limit = new_starting_offset as u32;
    }

    fn end_idx(&self) -> u32 {
        self.core
            .dict_limit
            .wrapping_add(self.core.prefix_len as u32)
    }

    /// `LZ4_loadDictHC`.
    // C: lib/lz4hc.c:1066 LZ4_loadDictHC
    pub fn load_dict(&mut self, dictionary: &[u8]) -> i32 {
        let mut dict = dictionary;
        if dict.len() > KB64 as usize {
            dict = &dict[dict.len() - KB64 as usize..];
        }
        let dict_size = dict.len();
        let c_level = self.core.compression_level as i32;
        self.init();
        self.set_compression_level(c_level);
        self.init_internal();
        self.prefix.extend_from_slice(dict);
        self.core.prefix_len = dict_size;
        if dict_size >= 4 {
            let end_idx = self.end_idx();
            let StreamHc {
                core,
                prefix,
                dict: d,
                ..
            } = self;
            let mem = Mem {
                prefix,
                end_idx,
                dict: d,
                dict_limit: core.dict_limit,
            };
            core.insert(&mem, end_idx - 3);
        }
        dict_size as i32
    }

    /// `LZ4_attach_HC_dictionary`.
    pub fn attach_dictionary(&mut self, dictionary_stream: Option<Arc<StreamHc>>) {
        self.dict_ctx = dictionary_stream;
    }

    /// `LZ4HC_setExternalDict`
    // C: lib/lz4hc.c:1093 LZ4HC_setExternalDict
    fn set_external_dict(&mut self) {
        if self.core.prefix_len >= 4 {
            let end_idx = self.end_idx();
            let StreamHc {
                core, prefix, dict, ..
            } = self;
            let mem = Mem {
                prefix,
                end_idx,
                dict,
                dict_limit: core.dict_limit,
            };
            core.insert(&mem, end_idx - 3);
        }
        self.core.low_limit = self.core.dict_limit;
        self.core.dict_limit = self
            .core
            .dict_limit
            .wrapping_add(self.core.prefix_len as u32);
        self.dict = std::mem::take(&mut self.prefix);
        self.core.prefix_len = 0;
        self.core.next_to_update = self.core.dict_limit;
        self.dict_ctx = None;
    }

    /// Drop prefix bytes that can no longer be referenced.
    fn trim_prefix(&mut self) {
        let end_idx = self.end_idx() as i64;
        let need_from = std::cmp::min(self.core.next_to_update as i64, end_idx - KEEP as i64);
        let keep = (end_idx - need_from).max(KEEP as i64) as usize;
        if self.prefix.len() > keep + KEEP {
            let cut = self.prefix.len() - keep;
            self.prefix.drain(..cut);
        }
    }

    /// `LZ4HC_compress_generic_internal`
    // C: lib/lz4hc.c:800 LZ4HC_compress_generic_internal
    #[allow(clippy::too_many_arguments)]
    fn generic_internal(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        src_size_ptr: &mut i32,
        dst_capacity: i32,
        c_level: i32,
        limit: Limit,
        dict: DictCtxDir,
    ) -> i32 {
        if limit == Limit::Fill && dst_capacity < 1 {
            return 0;
        }
        if (*src_size_ptr as u32) > (crate::MAX_INPUT_SIZE as u32) {
            return 0;
        }
        let n = *src_size_ptr as usize;
        let src = &src[..n];
        self.core.prefix_len += n;
        self.prefix.extend_from_slice(src);
        let mut c_level = c_level;
        if c_level < 1 {
            c_level = CLEVEL_DEFAULT;
        }
        c_level = c_level.min(CLEVEL_MAX);
        let cp = cl_table(c_level);
        let favor = self.core.favor_dec_speed;
        let end_idx = self.end_idx();
        let src_idx0 = end_idx.wrapping_sub(n as u32);
        let result;
        {
            let StreamHc {
                core,
                prefix,
                dict: d,
                dict_ctx,
            } = self;
            let mem = Mem {
                prefix,
                end_idx,
                dict: d,
                dict_limit: core.dict_limit,
            };
            let dctx = dict_ctx.as_deref();
            if !cp.optimal {
                result = compress_hash_chain(
                    core,
                    &mem,
                    dctx,
                    src,
                    src_idx0,
                    dst,
                    src_size_ptr,
                    dst_capacity,
                    cp.nb_searches,
                    limit,
                    dict,
                );
            } else {
                result = compress_optimal(
                    core,
                    &mem,
                    dctx,
                    src,
                    src_idx0,
                    dst,
                    src_size_ptr,
                    dst_capacity,
                    cp.nb_searches,
                    cp.target_length as usize,
                    limit,
                    c_level == CLEVEL_MAX,
                    dict,
                    favor,
                );
            }
        }
        if result <= 0 {
            self.core.dirty = true;
        }
        self.trim_prefix();
        result
    }

    /// `LZ4HC_compress_generic`
    // C: lib/lz4hc.c:907 LZ4HC_compress_generic
    fn generic(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        src_size_ptr: &mut i32,
        dst_capacity: i32,
        c_level: i32,
        limit: Limit,
    ) -> i32 {
        let ctx = match self.dict_ctx.clone() {
            None => {
                return self.generic_internal(
                    src,
                    dst,
                    src_size_ptr,
                    dst_capacity,
                    c_level,
                    limit,
                    DictCtxDir::NoDictCtx,
                )
            }
            Some(c) => c,
        };
        let position = self.core.prefix_len + (self.core.dict_limit - self.core.low_limit) as usize;
        if position >= KB64 as usize {
            self.dict_ctx = None;
            self.generic_internal(
                src,
                dst,
                src_size_ptr,
                dst_capacity,
                c_level,
                limit,
                DictCtxDir::NoDictCtx,
            )
        } else if position == 0 && *src_size_ptr > 4096 {
            self.core = ctx.core.clone();
            self.prefix = ctx.prefix.clone();
            self.dict = ctx.dict.clone();
            self.dict_ctx = ctx.dict_ctx.clone();
            self.set_external_dict();
            self.core.compression_level = c_level as i16;
            self.generic_internal(
                src,
                dst,
                src_size_ptr,
                dst_capacity,
                c_level,
                limit,
                DictCtxDir::NoDictCtx,
            )
        } else {
            self.generic_internal(
                src,
                dst,
                src_size_ptr,
                dst_capacity,
                c_level,
                limit,
                DictCtxDir::UsingDictCtxHc,
            )
        }
    }

    /// `LZ4_compressHC_continue_generic`. `contiguous`: `src` directly follows `end`.
    // C: lib/lz4hc.c:1112 LZ4_compressHC_continue_generic
    fn continue_generic(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        src_size_ptr: &mut i32,
        dst_capacity: i32,
        limit: Limit,
        contiguous: bool,
    ) -> i32 {
        let mut contiguous = contiguous;
        if !self.core.has_prefix {
            self.init_internal();
            contiguous = true;
        }
        // Check overflow
        if self.core.prefix_len + self.core.dict_limit as usize > GB2 {
            let mut dict_size = self.core.prefix_len;
            if dict_size > KB64 as usize {
                dict_size = KB64 as usize;
            }
            let tail = self.prefix[self.prefix.len() - dict_size..].to_vec();
            self.load_dict(&tail);
        }
        // Check if blocks follow each other
        if !contiguous {
            self.set_external_dict();
        }
        let level = self.core.compression_level as i32;
        self.generic(src, dst, src_size_ptr, dst_capacity, level, limit)
    }

    /// `LZ4_compress_HC_continue`. `contiguous` states that `src` follows the
    /// previous block directly in the caller's memory (C: `src == end`).
    // C: lib/lz4hc.c:1151 LZ4_compress_HC_continue
    pub fn compress_continue(&mut self, src: &[u8], dst: &mut [u8], contiguous: bool) -> i32 {
        let mut n = src.len() as i32;
        let c = cap(dst);
        let limit = if c < crate::compress_bound(n) {
            Limit::Limited
        } else {
            Limit::NotLimited
        };
        self.continue_generic(src, dst, &mut n, c, limit, contiguous)
    }

    /// `LZ4_compress_HC_continue_destSize`.
    // C: lib/lz4hc.c:1159 LZ4_compress_HC_continue_destSize
    pub fn compress_continue_dest_size(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        src_size: &mut i32,
        contiguous: bool,
    ) -> i32 {
        let c = cap(dst);
        let n = (*src_size).clamp(0, src.len().min(i32::MAX as usize) as i32);
        *src_size = n;
        let s = &src[..n as usize];
        self.continue_generic(s, dst, src_size, c, Limit::Fill, contiguous)
    }

    /// `LZ4_saveDictHC`.
    // C: lib/lz4hc.c:1171 LZ4_saveDictHC
    pub fn save_dict(&mut self, safe_buffer: &mut [u8], dict_size: i32) -> i32 {
        let prefix_size = self.core.prefix_len as i32;
        let mut dict_size = dict_size;
        if dict_size > KB64 as i32 {
            dict_size = KB64 as i32;
        }
        if dict_size < 4 {
            dict_size = 0;
        }
        if dict_size > prefix_size {
            dict_size = prefix_size;
        }
        let n = dict_size as usize;
        if n > 0 {
            let from = self.prefix.len() - n;
            safe_buffer[..n].copy_from_slice(&self.prefix[from..]);
        }
        let end_index = self.end_idx();
        self.prefix.clear();
        self.prefix.extend_from_slice(&safe_buffer[..n]);
        self.core.prefix_len = n;
        self.core.has_prefix = true;
        self.core.dict_limit = end_index.wrapping_sub(n as u32);
        self.core.low_limit = end_index.wrapping_sub(n as u32);
        self.dict.clear();
        if self.core.next_to_update < self.core.dict_limit {
            self.core.next_to_update = self.core.dict_limit;
        }
        dict_size
    }
}

/// `LZ4_compress_HC_extStateHC_fastReset`.
// C: lib/lz4hc.c:939 LZ4_compress_HC_extStateHC_fastReset
pub fn compress_hc_ext_state_fast_reset(
    state: &mut StreamHc,
    src: &[u8],
    dst: &mut [u8],
    compression_level: i32,
) -> i32 {
    state.reset_fast(compression_level);
    state.init_internal();
    let mut n = src.len() as i32;
    let c = cap(dst);
    let limit = if c < crate::compress_bound(n) {
        Limit::Limited
    } else {
        Limit::NotLimited
    };
    let level = compression_level;
    state.generic(src, dst, &mut n, c, level, limit)
}

/// `LZ4_compress_HC_extStateHC`.
// C: lib/lz4hc.c:951 LZ4_compress_HC_extStateHC
pub fn compress_hc_ext_state(
    state: &mut StreamHc,
    src: &[u8],
    dst: &mut [u8],
    compression_level: i32,
) -> i32 {
    state.init();
    compress_hc_ext_state_fast_reset(state, src, dst, compression_level)
}

/// `LZ4_compress_HC`.
// C: lib/lz4hc.c:958 LZ4_compress_HC
pub fn compress_hc(src: &[u8], dst: &mut [u8], compression_level: i32) -> i32 {
    let mut state = StreamHc::new();
    compress_hc_ext_state(&mut state, src, dst, compression_level)
}

/// `LZ4_compress_HC_destSize`.
// C: lib/lz4hc.c:976 LZ4_compress_HC_destSize
pub fn compress_hc_dest_size(
    state: &mut StreamHc,
    src: &[u8],
    dst: &mut [u8],
    src_size: &mut i32,
    c_level: i32,
) -> i32 {
    state.init();
    state.init_internal();
    state.set_compression_level(c_level);
    let c = cap(dst);
    let n = (*src_size).clamp(0, src.len().min(i32::MAX as usize) as i32);
    *src_size = n;
    let s = &src[..n as usize];
    state.generic(s, dst, src_size, c, c_level, Limit::Fill)
}
