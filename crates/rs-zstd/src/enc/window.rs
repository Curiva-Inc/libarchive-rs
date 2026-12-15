//! Window / match-state management. C: zstd_compress_internal.h (round buffer management),
//! hashes and match counters.
//!
//! C addresses the history through raw pointers `base`/`dictBase`/`nextSrc`. Here the same
//! virtual addresses are kept as `usize` (so contiguity and overlap decisions are identical to
//! C), while the bytes live in two owned buffers: `prefix` (indexes >= dictLimit) and `ext`
//! (indexes in [lowLimit, dictLimit)).

use super::params::*;
use super::util::*;
use super::Strategy;
use std::sync::Arc;

pub const WINDOW_START_INDEX: u32 = 2;
pub const HASH_READ_SIZE: usize = 8;
pub const DUBT_UNSORTED_MARK: u32 = 1;
pub const ROW_HASH_CACHE_SIZE: usize = 8;

const FAKE_BASE: usize = 0x1000;

#[derive(Clone, Default)]
pub struct Window {
    pub next_src: usize,
    pub base: usize,
    pub dict_base: usize,
    pub dict_limit: u32,
    pub low_limit: u32,
    pub nb_overflow_corrections: u32,
    /// bytes for indexes >= dict_limit (starting at index `prefix_start`)
    pub prefix: Vec<u8>,
    pub prefix_start: i64,
    /// bytes for indexes in [low_limit, dict_limit) (starting at index `ext_start`)
    pub ext: Vec<u8>,
    pub ext_start: i64,
}

impl Window {
    /// C: ZSTD_window_init
    pub fn new() -> Window {
        Window {
            next_src: FAKE_BASE + WINDOW_START_INDEX as usize,
            base: FAKE_BASE,
            dict_base: FAKE_BASE,
            dict_limit: WINDOW_START_INDEX,
            low_limit: WINDOW_START_INDEX,
            nb_overflow_corrections: 0,
            prefix: Vec::new(),
            prefix_start: WINDOW_START_INDEX as i64,
            ext: Vec::new(),
            ext_start: WINDOW_START_INDEX as i64,
        }
    }

    /// View of the prefix buffer in index space.
    #[inline(always)]
    pub fn pre(&self) -> Seg<'_> {
        Seg::new(&self.prefix, self.prefix_start)
    }

    /// View of the ext-dict buffer in index space.
    #[inline(always)]
    pub fn extseg(&self) -> Seg<'_> {
        Seg::new(&self.ext, self.ext_start)
    }

    /// Index of the end of the data (`nextSrc - base`).
    #[inline]
    pub fn end_index(&self) -> u32 {
        self.next_src.wrapping_sub(self.base) as u32
    }

    /// C: ZSTD_window_clear
    pub fn clear(&mut self) {
        let end = self.end_index();
        self.low_limit = end;
        self.dict_limit = end;
    }

    /// C: ZSTD_window_isEmpty
    pub fn is_empty(&self) -> bool {
        self.dict_limit == WINDOW_START_INDEX
            && self.low_limit == WINDOW_START_INDEX
            && self.next_src.wrapping_sub(self.base) == WINDOW_START_INDEX as usize
    }

    /// C: ZSTD_window_hasExtDict
    #[inline]
    pub fn has_ext_dict(&self) -> bool {
        self.low_limit < self.dict_limit
    }

    /// Byte position inside `prefix` for index `idx`.
    #[inline(always)]
    pub fn ppos(&self, idx: u32) -> usize {
        (idx as i64 - self.prefix_start) as usize
    }

    /// Byte position inside `ext` for index `idx`.
    #[inline(always)]
    pub fn epos(&self, idx: u32) -> usize {
        (idx as i64 - self.ext_start) as usize
    }

    /// C: ZSTD_window_update. Appends `src` to the window; returns whether it was contiguous.
    pub fn update(&mut self, src: &[u8], force_non_contiguous: bool) -> bool {
        if src.is_empty() {
            return true;
        }
        let ip = src.as_ptr() as usize;
        let mut contiguous = true;
        if ip != self.next_src || force_non_contiguous {
            let distance_from_base = self.next_src.wrapping_sub(self.base);
            self.low_limit = self.dict_limit;
            self.dict_limit = distance_from_base as u32;
            self.dict_base = self.base;
            self.base = ip.wrapping_sub(distance_from_base);
            if self.dict_limit.wrapping_sub(self.low_limit) < HASH_READ_SIZE as u32 {
                self.low_limit = self.dict_limit;
            }
            contiguous = false;
            self.ext = std::mem::take(&mut self.prefix);
            self.ext_start = self.prefix_start;
            self.prefix = src.to_vec();
            self.prefix_start = self.dict_limit as i64;
        } else {
            self.prefix.extend_from_slice(src);
        }
        self.next_src = ip.wrapping_add(src.len());
        let hi = ip.wrapping_add(src.len());
        let ext_lo = self.dict_base.wrapping_add(self.low_limit as usize);
        let ext_hi = self.dict_base.wrapping_add(self.dict_limit as usize);
        if hi > ext_lo && ip < ext_hi {
            let high_input_idx = hi.wrapping_sub(self.dict_base) as isize;
            let low_limit_max = if high_input_idx > self.dict_limit as isize {
                self.dict_limit
            } else {
                high_input_idx as u32
            };
            self.low_limit = low_limit_max;
        }
        contiguous
    }

    /// Releases history bytes that can no longer be referenced (below `dict_limit` in the prefix
    /// buffer, and the whole ext-dict buffer once no ext dict is active). Amortised O(1) per byte.
    pub fn trim(&mut self) {
        if !self.has_ext_dict() && !self.ext.is_empty() {
            self.ext = Vec::new();
            self.ext_start = self.dict_limit as i64;
        }
        let dropable = self.dict_limit as i64 - self.prefix_start;
        if dropable > 0 {
            let drop = dropable as usize;
            if drop <= self.prefix.len() && drop >= (1usize << 23).max(self.prefix.len() - drop) {
                self.prefix.drain(..drop);
                self.prefix_start = self.dict_limit as i64;
            }
        }
    }

    /// C: ZSTD_window_correctOverflow. `src_idx` = index of `src` (curr).
    pub fn correct_overflow(&mut self, cycle_log: u32, max_dist: u32, src_idx: u32) -> u32 {
        let cycle_size = 1u32 << cycle_log;
        let cycle_mask = cycle_size - 1;
        let curr = src_idx;
        let current_cycle = curr & cycle_mask;
        let current_cycle_correction = if current_cycle < WINDOW_START_INDEX {
            cycle_size.max(WINDOW_START_INDEX)
        } else {
            0
        };
        let new_current = current_cycle
            .wrapping_add(current_cycle_correction)
            .wrapping_add(max_dist.max(cycle_size));
        let correction = curr.wrapping_sub(new_current);
        self.base = self.base.wrapping_add(correction as usize);
        self.dict_base = self.dict_base.wrapping_add(correction as usize);
        if self.low_limit < correction.wrapping_add(WINDOW_START_INDEX) {
            self.low_limit = WINDOW_START_INDEX;
        } else {
            self.low_limit -= correction;
        }
        if self.dict_limit < correction.wrapping_add(WINDOW_START_INDEX) {
            self.dict_limit = WINDOW_START_INDEX;
        } else {
            self.dict_limit -= correction;
        }
        self.prefix_start -= correction as i64;
        self.ext_start -= correction as i64;
        self.nb_overflow_corrections += 1;
        correction
    }

    /// C: ZSTD_window_needOverflowCorrection (OVERFLOW_CORRECT_FREQUENTLY == 0).
    pub fn need_overflow_correction(&self, src_end_idx: u32) -> bool {
        src_end_idx > ZSTD_CURRENT_MAX
    }

    /// C: ZSTD_window_enforceMaxDist. Returns true if the dictionary got invalidated
    /// (caller resets loadedDictEnd and dictMatchState).
    pub fn enforce_max_dist(
        &mut self,
        block_end_idx: u32,
        max_dist: u32,
        loaded_dict_end: u32,
    ) -> bool {
        if block_end_idx > max_dist.wrapping_add(loaded_dict_end) {
            let new_low_limit = block_end_idx - max_dist;
            if self.low_limit < new_low_limit {
                self.low_limit = new_low_limit;
            }
            if self.dict_limit < self.low_limit {
                self.dict_limit = self.low_limit;
            }
            return true;
        }
        false
    }
}

/// Entropy statistics used by the optimal parser (C: optState_t).
#[derive(Clone)]
pub struct OptState {
    pub lit_freq: Vec<u32>,
    pub lit_length_freq: Vec<u32>,
    pub match_length_freq: Vec<u32>,
    pub off_code_freq: Vec<u32>,
    pub lit_sum: u32,
    pub lit_length_sum: u32,
    pub match_length_sum: u32,
    pub off_code_sum: u32,
    pub lit_sum_base_price: u32,
    pub lit_length_sum_base_price: u32,
    pub match_length_sum_base_price: u32,
    pub off_code_sum_base_price: u32,
    pub price_type_predef: bool,
    pub literal_compression_mode: ParamSwitch,
}

impl Default for OptState {
    fn default() -> Self {
        OptState {
            lit_freq: Vec::new(),
            lit_length_freq: Vec::new(),
            match_length_freq: Vec::new(),
            off_code_freq: Vec::new(),
            lit_sum: 0,
            lit_length_sum: 0,
            match_length_sum: 0,
            off_code_sum: 0,
            lit_sum_base_price: 0,
            lit_length_sum_base_price: 0,
            match_length_sum_base_price: 0,
            off_code_sum_base_price: 0,
            price_type_predef: false,
            literal_compression_mode: ParamSwitch::Auto,
        }
    }
}

/// Raw LDM sequence (C: rawSeq).
#[derive(Clone, Copy, Default, Debug)]
pub struct RawSeq {
    pub offset: u32,
    pub lit_length: u32,
    pub match_length: u32,
}

/// C: rawSeqStore_t (sequences owned here).
#[derive(Clone, Default, Debug)]
pub struct RawSeqStore {
    pub seq: Vec<RawSeq>,
    pub pos: usize,
    pub pos_in_sequence: usize,
    pub size: usize,
    pub capacity: usize,
}

/// C: ZSTD_matchState_t. For a CDict this is the dictionary's match state.
#[derive(Clone, Default)]
pub struct MatchState {
    pub window: Window,
    pub loaded_dict_end: u32,
    pub next_to_update: u32,
    pub hash_log3: u32,
    pub row_hash_log: u32,
    pub tag_table: Vec<u8>,
    pub hash_cache: [u32; ROW_HASH_CACHE_SIZE],
    pub hash_salt: u64,
    pub hash_salt_entropy: u32,
    pub hash_table: Vec<u32>,
    pub hash_table3: Vec<u32>,
    pub chain_table: Vec<u32>,
    pub force_non_contiguous: bool,
    pub dedicated_dict_search: bool,
    pub opt: OptState,
    pub dict_match_state: Option<Arc<super::cdict::CDict>>,
    pub c_params: Option<CParams>,
    pub ldm_seq_store: Option<RawSeqStore>,
    pub prefetch_cdict_tables: bool,
    pub lazy_skipping: bool,
}

impl MatchState {
    pub fn cp(&self) -> &CParams {
        self.c_params.as_ref().unwrap()
    }

    /// C: ZSTD_matchState_dictMode
    pub fn dict_mode(&self) -> DictMode {
        if self.window.has_ext_dict() {
            DictMode::ExtDict
        } else if let Some(d) = &self.dict_match_state {
            if d.ms.dedicated_dict_search {
                DictMode::DedicatedDictSearch
            } else {
                DictMode::DictMatchState
            }
        } else {
            DictMode::NoDict
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DictMode {
    NoDict = 0,
    ExtDict = 1,
    DictMatchState = 2,
    DedicatedDictSearch = 3,
}

/// C: ZSTD_getLowestMatchIndex
#[inline]
pub fn get_lowest_match_index(ms: &MatchState, curr: u32, window_log: u32) -> u32 {
    let max_distance = 1u32 << window_log;
    let lowest_valid = ms.window.low_limit;
    let within_window = if curr.wrapping_sub(lowest_valid) > max_distance {
        curr.wrapping_sub(max_distance)
    } else {
        lowest_valid
    };
    if ms.loaded_dict_end != 0 {
        lowest_valid
    } else {
        within_window
    }
}

/// C: ZSTD_getLowestPrefixIndex
#[inline]
pub fn get_lowest_prefix_index(ms: &MatchState, curr: u32, window_log: u32) -> u32 {
    let max_distance = 1u32 << window_log;
    let lowest_valid = ms.window.dict_limit;
    let within_window = if curr.wrapping_sub(lowest_valid) > max_distance {
        curr.wrapping_sub(max_distance)
    } else {
        lowest_valid
    };
    if ms.loaded_dict_end != 0 {
        lowest_valid
    } else {
        within_window
    }
}

// ---------------------------------------------------------------------------
// hashes (C: zstd_compress_internal.h)

const PRIME3BYTES: u32 = 506832829;
const PRIME4BYTES: u32 = 2654435761;
const PRIME5BYTES: u64 = 889523592379;
const PRIME6BYTES: u64 = 227718039650203;
const PRIME7BYTES: u64 = 58295818150454627;
pub const PRIME8BYTES: u64 = 0xCF1BBCDCB7A56463;

#[inline(always)]
pub fn hash3(u: u32, h: u32, s: u32) -> usize {
    ((((u << (32 - 24)).wrapping_mul(PRIME3BYTES)) ^ s) >> (32 - h)) as usize
}
#[inline(always)]
pub fn hash4(u: u32, h: u32, s: u32) -> usize {
    (((u.wrapping_mul(PRIME4BYTES)) ^ s) >> (32 - h)) as usize
}
#[inline(always)]
pub fn hash5(u: u64, h: u32, s: u64) -> usize {
    ((((u << (64 - 40)).wrapping_mul(PRIME5BYTES)) ^ s) >> (64 - h)) as usize
}
#[inline(always)]
pub fn hash6(u: u64, h: u32, s: u64) -> usize {
    ((((u << (64 - 48)).wrapping_mul(PRIME6BYTES)) ^ s) >> (64 - h)) as usize
}
#[inline(always)]
pub fn hash7(u: u64, h: u32, s: u64) -> usize {
    ((((u << (64 - 56)).wrapping_mul(PRIME7BYTES)) ^ s) >> (64 - h)) as usize
}
#[inline(always)]
pub fn hash8(u: u64, h: u32, s: u64) -> usize {
    (((u.wrapping_mul(PRIME8BYTES)) ^ s) >> (64 - h)) as usize
}

/// A view of a byte buffer in index space: `buf[0]` is the byte at index `start`.
#[derive(Clone, Copy)]
pub struct Seg<'a> {
    pub buf: &'a [u8],
    pub start: i64,
}

impl<'a> Seg<'a> {
    #[inline(always)]
    pub fn new(buf: &'a [u8], start: i64) -> Seg<'a> {
        Seg { buf, start }
    }
    #[inline(always)]
    pub fn pos(&self, idx: usize) -> usize {
        (idx as i64 - self.start) as usize
    }
    /// One past the last valid index.
    #[inline(always)]
    pub fn end(&self) -> usize {
        (self.start + self.buf.len() as i64) as usize
    }
    #[inline(always)]
    pub fn at(&self, idx: usize) -> u8 {
        self.buf.get(self.pos(idx)).copied().unwrap_or(0)
    }
    #[inline(always)]
    pub fn rd32(&self, idx: usize) -> u32 {
        rd32z(self.buf, self.pos(idx))
    }
    #[inline(always)]
    pub fn rd64(&self, idx: usize) -> u64 {
        rd64z(self.buf, self.pos(idx))
    }
    /// Slice of `len` bytes starting at `idx`.
    #[inline(always)]
    pub fn slice(&self, idx: usize, len: usize) -> &'a [u8] {
        let p = self.pos(idx);
        &self.buf[p..p + len]
    }
}

#[inline(always)]
pub fn hash3_ptr(b: &Seg, idx: usize, h: u32) -> usize {
    hash3(b.rd32(idx), h, 0)
}

/// C: ZSTD_hashPtr
#[inline(always)]
pub fn hash_ptr(b: &Seg, idx: usize, h_bits: u32, mls: u32) -> usize {
    match mls {
        5 => hash5(b.rd64(idx), h_bits, 0),
        6 => hash6(b.rd64(idx), h_bits, 0),
        7 => hash7(b.rd64(idx), h_bits, 0),
        8 => hash8(b.rd64(idx), h_bits, 0),
        _ => hash4(b.rd32(idx), h_bits, 0),
    }
}

/// C: ZSTD_hashPtrSalted
#[inline(always)]
pub fn hash_ptr_salted(b: &Seg, idx: usize, h_bits: u32, mls: u32, salt: u64) -> usize {
    match mls {
        5 => hash5(b.rd64(idx), h_bits, salt),
        6 => hash6(b.rd64(idx), h_bits, salt),
        7 => hash7(b.rd64(idx), h_bits, salt),
        8 => hash8(b.rd64(idx), h_bits, salt),
        _ => hash4(b.rd32(idx), h_bits, salt as u32),
    }
}

pub fn ipow(mut base: u64, mut exponent: u64) -> u64 {
    let mut power: u64 = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            power = power.wrapping_mul(base);
        }
        exponent >>= 1;
        base = base.wrapping_mul(base);
    }
    power
}

pub const ROLL_HASH_CHAR_OFFSET: u64 = 10;

pub fn rolling_hash_append(mut hash: u64, buf: &[u8]) -> u64 {
    for &b in buf {
        hash = hash.wrapping_mul(PRIME8BYTES);
        hash = hash.wrapping_add(b as u64 + ROLL_HASH_CHAR_OFFSET);
    }
    hash
}

pub fn rolling_hash_compute(buf: &[u8]) -> u64 {
    rolling_hash_append(0, buf)
}

pub fn rolling_hash_prime_power(length: u32) -> u64 {
    ipow(PRIME8BYTES, (length - 1) as u64)
}

pub fn rolling_hash_rotate(mut hash: u64, to_remove: u8, to_add: u8, prime_power: u64) -> u64 {
    hash = hash.wrapping_sub((to_remove as u64 + ROLL_HASH_CHAR_OFFSET).wrapping_mul(prime_power));
    hash = hash.wrapping_mul(PRIME8BYTES);
    hash.wrapping_add(to_add as u64 + ROLL_HASH_CHAR_OFFSET)
}

/// C: ZSTD_count. `ip` in `a`, `m` in `b`; counts up to index `i_limit` (exclusive) in `a`.
#[inline]
pub fn count(a: &Seg, ip: usize, b: &Seg, m: usize, i_limit: usize) -> usize {
    if ip >= i_limit {
        return 0;
    }
    common_prefix(a.buf, a.pos(ip), b.buf, b.pos(m), i_limit - ip)
}

/// C: ZSTD_count_2segments. `ip` in `cur` (ends at `i_end`), `m` in `ext` (segment ending at
/// index `m_end`); when `m_end` is reached counting continues from `i_start` in `cur`.
#[inline]
pub fn count_2segments(
    cur: &Seg,
    ip: usize,
    ext: &Seg,
    m: usize,
    i_end: usize,
    m_end: usize,
    i_start: usize,
) -> usize {
    let v_end = (ip + m_end.wrapping_sub(m)).min(i_end);
    let match_length = if m > m_end {
        0
    } else {
        count(cur, ip, ext, m, v_end)
    };
    if m + match_length != m_end {
        return match_length;
    }
    match_length + count(cur, ip + match_length, cur, i_start, i_end)
}

/// C: ZSTD_cycleLog is in params.rs; strategy helper.
pub fn use_chain_table(strategy: Strategy) -> bool {
    strategy != Strategy::Fast
}

pub const SHORT_CACHE_TAG_BITS: u32 = 8;
pub const SHORT_CACHE_TAG_MASK: u32 = (1u32 << SHORT_CACHE_TAG_BITS) - 1;

/// C: ZSTD_writeTaggedIndex
#[inline]
pub fn write_tagged_index(hash_table: &mut [u32], hash_and_tag: usize, index: u32) {
    let hash = hash_and_tag >> SHORT_CACHE_TAG_BITS;
    let tag = (hash_and_tag as u32) & SHORT_CACHE_TAG_MASK;
    hash_table[hash] = (index << SHORT_CACHE_TAG_BITS) | tag;
}

/// C: ZSTD_comparePackedTags
#[inline]
pub fn compare_packed_tags(a: usize, b: usize) -> bool {
    ((a as u32) & SHORT_CACHE_TAG_MASK) == ((b as u32) & SHORT_CACHE_TAG_MASK)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dtlm {
    Fast,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableFillPurpose {
    ForCCtx,
    ForCDict,
}

/// Scalar form of `ZSTD_getLowestPrefixIndex`.
#[inline]
pub fn lowest_prefix_index(
    dict_limit: u32,
    loaded_dict_end: u32,
    curr: u32,
    window_log: u32,
) -> u32 {
    let max_distance = 1u32 << window_log;
    let within_window = if curr.wrapping_sub(dict_limit) > max_distance {
        curr.wrapping_sub(max_distance)
    } else {
        dict_limit
    };
    if loaded_dict_end != 0 {
        dict_limit
    } else {
        within_window
    }
}
