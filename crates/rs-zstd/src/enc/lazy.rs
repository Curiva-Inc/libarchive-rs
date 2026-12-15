//! Hash-chain, binary-tree (btlazy2 / DUBT) and row-based match finders and the
//! greedy / lazy / lazy2 / btlazy2 block compressors. C: lib/compress/zstd_lazy.c
//!
//! Pointers of the C code become indexes ("index space", see window.rs). Bytes with index
//! at or above `dict_limit` live in the window prefix, bytes in `[low_limit, dict_limit)`
//! in the ext-dict segment; a dictMatchState dictionary lives in its own match state and
//! index space.
//!
//! DedicatedDictSearch is not ported (the caller never selects it).

use super::params::*;
use super::seqstore::*;
use super::util::highbit32;
use super::window::*;
use super::Strategy;

const K_LAZY_SKIPPING_STEP: usize = 8;
const K_SEARCH_STRENGTH: usize = 8;
const ROW_HASH_TAG_BITS: u32 = 8;
const ROW_HASH_TAG_MASK: u32 = (1u32 << ROW_HASH_TAG_BITS) - 1;
const ROW_HASH_CACHE_MASK: usize = ROW_HASH_CACHE_SIZE - 1;
const ROW_HASH_MAX_ENTRIES: usize = 64;
/// Marker for "write to a dummy location" (C: `&dummy32`).
const DUMMY: usize = usize::MAX;
/// Initial value of the offBase out-parameter in the parsers (C: 999999999).
const OFFBASE_INIT: usize = 999_999_999;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    HashChain,
    BinaryTree,
    RowHash,
}

#[inline(always)]
fn put(ct: &mut [u32], p: usize, v: u32) {
    if p != DUMMY {
        ct[p] = v;
    }
}

/// C: ZSTD_row_nextIndex. `rel` is the offset of the tag row (head byte) in the tag table.
#[inline(always)]
fn row_next_index(tag: &mut [u8], rel: usize, row_mask: u32) -> u32 {
    let mut next = (tag[rel] as u32).wrapping_sub(1) & row_mask;
    if next == 0 {
        next += row_mask; /* skip first position */
    }
    tag[rel] = next as u8;
    next
}

/// C: ZSTD_row_getMatchMask (any of the SIMD / SWAR variants: same logical result with
/// a group width of 1). Bit `j` is set when the entry at row position `(head + j) % entries`
/// has the tag.
#[inline(always)]
fn row_get_match_mask(tag_row: &[u8], tag: u8, head: u32, entries: u32) -> u64 {
    let mut m: u64 = 0;
    for (i, &t) in tag_row.iter().take(entries as usize).enumerate() {
        if t == tag {
            m |= 1u64 << i;
        }
    }
    match entries {
        16 => (m as u16).rotate_right(head) as u64,
        32 => (m as u32).rotate_right(head) as u64,
        _ => m.rotate_right(head),
    }
}

/// The parts of a `MatchState` the match finders work on, split into disjoint borrows so
/// the window bytes (shared) and the tables (mutable) can be used together.
struct Srch<'a> {
    cp: CParams,
    pre: Seg<'a>,
    ext: Seg<'a>,
    dict_limit: u32,
    low_limit: u32,
    loaded_dict_end: u32,
    ht: &'a mut [u32],
    ct: &'a mut [u32],
    tag: &'a mut [u8],
    cache: &'a mut [u32; ROW_HASH_CACHE_SIZE],
    ntu: &'a mut u32,
    lazy_skipping: &'a mut bool,
    entropy: &'a mut u32,
    salt: u64,
    row_hash_log: u32,
    dms: Option<&'a MatchState>,
}

impl<'a> Srch<'a> {
    fn new(ms: &'a mut MatchState, dms: Option<&'a MatchState>) -> Srch<'a> {
        let cp = *ms.cp();
        let MatchState {
            window,
            loaded_dict_end,
            next_to_update,
            row_hash_log,
            tag_table,
            hash_cache,
            hash_salt,
            hash_salt_entropy,
            hash_table,
            chain_table,
            lazy_skipping,
            ..
        } = ms;
        let window: &'a Window = window;
        Srch {
            cp,
            pre: window.pre(),
            ext: window.extseg(),
            dict_limit: window.dict_limit,
            low_limit: window.low_limit,
            loaded_dict_end: *loaded_dict_end,
            ht: hash_table,
            ct: chain_table,
            tag: tag_table,
            cache: hash_cache,
            ntu: next_to_update,
            lazy_skipping,
            entropy: hash_salt_entropy,
            salt: *hash_salt,
            row_hash_log: *row_hash_log,
            dms,
        }
    }

    /// Byte at an index, whichever segment holds it.
    #[inline(always)]
    fn byte(&self, idx: usize) -> u8 {
        if idx >= self.dict_limit as usize {
            self.pre.at(idx)
        } else {
            self.ext.at(idx)
        }
    }

    /// 4 bytes at an index, whichever segment holds it.
    #[inline(always)]
    fn rd32_any(&self, idx: usize) -> u32 {
        if idx >= self.dict_limit as usize {
            self.pre.rd32(idx)
        } else {
            self.ext.rd32(idx)
        }
    }

    /// C: ZSTD_getLowestMatchIndex
    #[inline(always)]
    fn lowest_match_index(&self, curr: u32) -> u32 {
        let max_distance = 1u32 << self.cp.window_log;
        let lowest_valid = self.low_limit;
        let within = if curr.wrapping_sub(lowest_valid) > max_distance {
            curr.wrapping_sub(max_distance)
        } else {
            lowest_valid
        };
        if self.loaded_dict_end != 0 {
            lowest_valid
        } else {
            within
        }
    }

    // -------------------------------------------------------------------------
    // Binary tree search (DUBT)

    /// C: ZSTD_updateDUBT
    fn update_dubt(&mut self, ip: usize, mls: u32) {
        let hash_log = self.cp.hash_log;
        let bt_log = self.cp.chain_log - 1;
        let bt_mask = (1u32 << bt_log) - 1;
        let target = ip as u32;
        let mut idx = *self.ntu;
        while idx < target {
            let h = hash_ptr(&self.pre, idx as usize, hash_log, mls);
            let match_index = self.ht[h];
            let next_candidate = 2 * (idx & bt_mask) as usize;
            self.ht[h] = idx;
            self.ct[next_candidate] = match_index;
            self.ct[next_candidate + 1] = DUBT_UNSORTED_MARK;
            idx += 1;
        }
        *self.ntu = target;
    }

    /// C: ZSTD_insertDUBT1
    fn insert_dubt1(
        &mut self,
        curr: u32,
        input_end: usize,
        mut nb_compares: u32,
        bt_low: u32,
        ext_mode: bool,
    ) {
        let cp = self.cp;
        let bt_log = cp.chain_log - 1;
        let bt_mask = (1u32 << bt_log) - 1;
        let mut common_smaller = 0usize;
        let mut common_larger = 0usize;
        let dict_limit = self.dict_limit;
        let dl = dict_limit as usize;
        let ip = curr as usize;
        let ip_seg = if curr >= dict_limit {
            self.pre
        } else {
            self.ext
        };
        let iend = if curr >= dict_limit { input_end } else { dl };
        let mut smaller = 2 * (curr & bt_mask) as usize;
        let mut larger = smaller + 1;
        let mut match_index = self.ct[smaller];
        let window_valid = self.low_limit;
        let max_distance = 1u32 << cp.window_log;
        let window_low = if curr.wrapping_sub(window_valid) > max_distance {
            curr.wrapping_sub(max_distance)
        } else {
            window_valid
        };
        while nb_compares != 0 && match_index > window_low {
            let mi = match_index as usize;
            let next_ptr = 2 * (match_index & bt_mask) as usize;
            let mut match_length = common_smaller.min(common_larger);
            if !ext_mode || mi + match_length >= dl || curr < dict_limit {
                let mseg = if !ext_mode || mi + match_length >= dl {
                    self.pre
                } else {
                    self.ext
                };
                match_length += count(&ip_seg, ip + match_length, &mseg, mi + match_length, iend);
            } else {
                match_length += count_2segments(
                    &ip_seg,
                    ip + match_length,
                    &self.ext,
                    mi + match_length,
                    iend,
                    dl,
                    dl,
                );
            }
            if ip + match_length == iend {
                break; /* equal : no way to know if inf or sup */
            }
            if self.byte(mi + match_length) < ip_seg.at(ip + match_length) {
                put(self.ct, smaller, match_index);
                common_smaller = match_length;
                if match_index <= bt_low {
                    smaller = DUMMY;
                    break;
                }
                smaller = next_ptr + 1;
                match_index = self.ct[next_ptr + 1];
            } else {
                put(self.ct, larger, match_index);
                common_larger = match_length;
                if match_index <= bt_low {
                    larger = DUMMY;
                    break;
                }
                larger = next_ptr;
                match_index = self.ct[next_ptr];
            }
            nb_compares -= 1;
        }
        put(self.ct, smaller, 0);
        put(self.ct, larger, 0);
    }

    /// C: ZSTD_DUBT_findBetterDictMatch (dictMatchState only)
    #[allow(clippy::too_many_arguments)]
    fn dubt_find_better_dict_match(
        &mut self,
        ip: usize,
        iend: usize,
        off: &mut usize,
        mut best_length: usize,
        mut nb_compares: u32,
        mls: u32,
    ) -> usize {
        let dms = self.dms.expect("dictMatchState without dictionary");
        let dms_cp = *dms.cp();
        let dict_hash_table = &dms.hash_table;
        let h = hash_ptr(&self.pre, ip, dms_cp.hash_log, mls);
        let mut dict_match_index = dict_hash_table[h];
        let prefix_start = self.dict_limit as usize;
        let curr = ip as u32;
        let dpre = dms.window.pre();
        let dict_end = dms.window.end_index() as usize;
        let dict_high_limit = dms.window.end_index();
        let dict_low_limit = dms.window.low_limit;
        let dict_index_delta = self.low_limit.wrapping_sub(dict_high_limit);
        let dict_bt = &dms.chain_table;
        let bt_log = dms_cp.chain_log - 1;
        let bt_mask = (1u32 << bt_log) - 1;
        let bt_low = if bt_mask >= dict_high_limit.wrapping_sub(dict_low_limit) {
            dict_low_limit
        } else {
            dict_high_limit - bt_mask
        };
        let mut common_smaller = 0usize;
        let mut common_larger = 0usize;
        while nb_compares != 0 && dict_match_index > dict_low_limit {
            let dmi = dict_match_index as usize;
            let next_ptr = 2 * (dict_match_index & bt_mask) as usize;
            let mut match_length = common_smaller.min(common_larger);
            match_length += count_2segments(
                &self.pre,
                ip + match_length,
                &dpre,
                dmi + match_length,
                iend,
                dict_end,
                prefix_start,
            );
            let m_byte = if dict_match_index.wrapping_add(match_length as u32) >= dict_high_limit {
                /* match = base + dictMatchIndex + dictIndexDelta */
                self.pre.at((dict_match_index
                    .wrapping_add(match_length as u32)
                    .wrapping_add(dict_index_delta)) as usize)
            } else {
                dpre.at(dmi + match_length)
            };
            if match_length > best_length {
                let match_index = dict_match_index.wrapping_add(dict_index_delta);
                let lhs = 4i32.wrapping_mul((match_length - best_length) as i32);
                let rhs = highbit32(curr.wrapping_sub(match_index).wrapping_add(1))
                    .wrapping_sub(highbit32((*off as u32).wrapping_add(1)))
                    as i32;
                if lhs > rhs {
                    best_length = match_length;
                    *off = offset_to_offbase(curr.wrapping_sub(match_index)) as usize;
                }
                if ip + match_length == iend {
                    break;
                }
            }
            if m_byte < self.pre.at(ip + match_length) {
                if dict_match_index <= bt_low {
                    break;
                }
                common_smaller = match_length;
                dict_match_index = dict_bt[next_ptr + 1];
            } else {
                if dict_match_index <= bt_low {
                    break;
                }
                common_larger = match_length;
                dict_match_index = dict_bt[next_ptr];
            }
            nb_compares -= 1;
        }
        best_length
    }

    /// C: ZSTD_DUBT_findBestMatch
    fn dubt_find_best_match(
        &mut self,
        ip: usize,
        iend: usize,
        off: &mut usize,
        mls: u32,
        dict_mode: DictMode,
    ) -> usize {
        let cp = self.cp;
        let ext_mode = dict_mode == DictMode::ExtDict;
        let h = hash_ptr(&self.pre, ip, cp.hash_log, mls);
        let mut match_index = self.ht[h];
        let curr = ip as u32;
        let window_low = self.lowest_match_index(curr);
        let bt_log = cp.chain_log - 1;
        let bt_mask = (1u32 << bt_log) - 1;
        let bt_low = curr.saturating_sub(bt_mask);
        let unsort_limit = bt_low.max(window_low);
        let mut next_candidate = 2 * (match_index & bt_mask) as usize;
        let mut unsorted_mark = next_candidate + 1;
        let mut nb_compares = 1u32 << cp.search_log;
        let mut nb_candidates = nb_compares;
        let mut previous_candidate = 0u32;

        /* reach end of unsorted candidates list */
        while match_index > unsort_limit
            && self.ct[unsorted_mark] == DUBT_UNSORTED_MARK
            && nb_candidates > 1
        {
            self.ct[unsorted_mark] = previous_candidate;
            previous_candidate = match_index;
            match_index = self.ct[next_candidate];
            next_candidate = 2 * (match_index & bt_mask) as usize;
            unsorted_mark = next_candidate + 1;
            nb_candidates -= 1;
        }
        /* nullify last candidate if it's still unsorted */
        if match_index > unsort_limit && self.ct[unsorted_mark] == DUBT_UNSORTED_MARK {
            self.ct[next_candidate] = 0;
            self.ct[unsorted_mark] = 0;
        }
        /* batch sort stacked candidates */
        match_index = previous_candidate;
        while match_index != 0 {
            let next_candidate_idx = self.ct[2 * (match_index & bt_mask) as usize + 1];
            self.insert_dubt1(match_index, iend, nb_candidates, unsort_limit, ext_mode);
            match_index = next_candidate_idx;
            nb_candidates += 1;
        }

        /* find longest match */
        let dict_limit = self.dict_limit;
        let dl = dict_limit as usize;
        let mut common_smaller = 0usize;
        let mut common_larger = 0usize;
        let mut smaller = 2 * (curr & bt_mask) as usize;
        let mut larger = smaller + 1;
        let mut match_end_idx = curr + 8 + 1;
        let mut best_length = 0usize;
        match_index = self.ht[h];
        self.ht[h] = curr;
        while nb_compares != 0 && match_index > window_low {
            let mi = match_index as usize;
            let next_ptr = 2 * (match_index & bt_mask) as usize;
            let mut match_length = common_smaller.min(common_larger);
            if !ext_mode || mi + match_length >= dl {
                match_length += count(
                    &self.pre,
                    ip + match_length,
                    &self.pre,
                    mi + match_length,
                    iend,
                );
            } else {
                match_length += count_2segments(
                    &self.pre,
                    ip + match_length,
                    &self.ext,
                    mi + match_length,
                    iend,
                    dl,
                    dl,
                );
            }
            if match_length > best_length {
                if match_length > match_end_idx.wrapping_sub(match_index) as usize {
                    match_end_idx = match_index + match_length as u32;
                }
                let lhs = 4i32.wrapping_mul((match_length - best_length) as i32);
                let rhs = highbit32(curr.wrapping_sub(match_index).wrapping_add(1))
                    .wrapping_sub(highbit32(*off as u32)) as i32;
                if lhs > rhs {
                    best_length = match_length;
                    *off = offset_to_offbase(curr.wrapping_sub(match_index)) as usize;
                }
                if ip + match_length == iend {
                    if dict_mode == DictMode::DictMatchState {
                        nb_compares = 0; /* skip checking in the dictionary */
                    }
                    break;
                }
            }
            if self.byte(mi + match_length) < self.pre.at(ip + match_length) {
                put(self.ct, smaller, match_index);
                common_smaller = match_length;
                if match_index <= bt_low {
                    smaller = DUMMY;
                    break;
                }
                smaller = next_ptr + 1;
                match_index = self.ct[next_ptr + 1];
            } else {
                put(self.ct, larger, match_index);
                common_larger = match_length;
                if match_index <= bt_low {
                    larger = DUMMY;
                    break;
                }
                larger = next_ptr;
                match_index = self.ct[next_ptr];
            }
            nb_compares -= 1;
        }
        put(self.ct, smaller, 0);
        put(self.ct, larger, 0);

        if dict_mode == DictMode::DictMatchState && nb_compares != 0 {
            best_length =
                self.dubt_find_better_dict_match(ip, iend, off, best_length, nb_compares, mls);
        }
        *self.ntu = match_end_idx - 8; /* skip repetitive patterns */
        best_length
    }

    /// C: ZSTD_BtFindBestMatch
    fn bt_find_best_match(
        &mut self,
        ip: usize,
        i_limit: usize,
        off: &mut usize,
        mls: u32,
        dict_mode: DictMode,
    ) -> usize {
        if ip < *self.ntu as usize {
            return 0; /* skipped area */
        }
        self.update_dubt(ip, mls);
        self.dubt_find_best_match(ip, i_limit, off, mls, dict_mode)
    }

    // -------------------------------------------------------------------------
    // Hash chain

    /// C: ZSTD_insertAndFindFirstIndex_internal
    fn insert_and_find_first_index_internal(
        &mut self,
        ip: usize,
        mls: u32,
        lazy_skipping: bool,
    ) -> u32 {
        let hash_log = self.cp.hash_log;
        let chain_mask = (1u32 << self.cp.chain_log) - 1;
        let target = ip as u32;
        let mut idx = *self.ntu;
        while idx < target {
            let h = hash_ptr(&self.pre, idx as usize, hash_log, mls);
            self.ct[(idx & chain_mask) as usize] = self.ht[h];
            self.ht[h] = idx;
            idx += 1;
            /* Stop inserting every position when in the lazy skipping mode. */
            if lazy_skipping {
                break;
            }
        }
        *self.ntu = target;
        self.ht[hash_ptr(&self.pre, ip, hash_log, mls)]
    }

    /// C: ZSTD_HcFindBestMatch
    fn hc_find_best_match(
        &mut self,
        ip: usize,
        i_limit: usize,
        off: &mut usize,
        mls: u32,
        dict_mode: DictMode,
    ) -> usize {
        let cp = self.cp;
        let chain_size = 1u32 << cp.chain_log;
        let chain_mask = chain_size - 1;
        let dict_limit = self.dict_limit;
        let dl = dict_limit as usize;
        let curr = ip as u32;
        let low_limit = self.lowest_match_index(curr);
        let min_chain = curr.saturating_sub(chain_size);
        let mut nb_attempts = 1u32 << cp.search_log;
        let mut ml = 4usize - 1;

        let mut match_index =
            self.insert_and_find_first_index_internal(ip, mls, *self.lazy_skipping);
        while match_index >= low_limit && nb_attempts > 0 {
            let mi = match_index as usize;
            let mut current_ml = 0usize;
            if dict_mode != DictMode::ExtDict || match_index >= dict_limit {
                /* read 4B starting from (match + ml + 1 - sizeof(U32)) */
                if self.pre.rd32(mi + ml - 3) == self.pre.rd32(ip + ml - 3) {
                    current_ml = count(&self.pre, ip, &self.pre, mi, i_limit);
                }
            } else if self.ext.rd32(mi) == self.pre.rd32(ip) {
                current_ml =
                    count_2segments(&self.pre, ip + 4, &self.ext, mi + 4, i_limit, dl, dl) + 4;
            }
            /* save best solution */
            if current_ml > ml {
                ml = current_ml;
                *off = offset_to_offbase(curr.wrapping_sub(match_index)) as usize;
                if ip + current_ml == i_limit {
                    break; /* best possible, avoids read overflow on next attempt */
                }
            }
            if match_index <= min_chain {
                break;
            }
            match_index = self.ct[(match_index & chain_mask) as usize];
            nb_attempts -= 1;
        }

        if dict_mode == DictMode::DictMatchState {
            let dms = self.dms.expect("dictMatchState without dictionary");
            let dms_cp = *dms.cp();
            let dms_chain_table = &dms.chain_table;
            let dms_chain_size = 1u32 << dms_cp.chain_log;
            let dms_chain_mask = dms_chain_size - 1;
            let dms_lowest_index = dms.window.dict_limit;
            let dpre = dms.window.pre();
            let dms_end = dms.window.end_index() as usize;
            let dms_size = dms.window.end_index();
            let dms_index_delta = dict_limit.wrapping_sub(dms_size);
            let dms_min_chain = dms_size.saturating_sub(dms_chain_size);
            match_index = dms.hash_table[hash_ptr(&self.pre, ip, dms_cp.hash_log, mls)];
            while match_index >= dms_lowest_index && nb_attempts > 0 {
                let mi = match_index as usize;
                let mut current_ml = 0usize;
                if dpre.rd32(mi) == self.pre.rd32(ip) {
                    current_ml =
                        count_2segments(&self.pre, ip + 4, &dpre, mi + 4, i_limit, dms_end, dl) + 4;
                }
                if current_ml > ml {
                    ml = current_ml;
                    *off = offset_to_offbase(
                        curr.wrapping_sub(match_index.wrapping_add(dms_index_delta)),
                    ) as usize;
                    if ip + current_ml == i_limit {
                        break;
                    }
                }
                if match_index <= dms_min_chain {
                    break;
                }
                match_index = dms_chain_table[(match_index & dms_chain_mask) as usize];
                nb_attempts -= 1;
            }
        }
        ml
    }

    // -------------------------------------------------------------------------
    // Row-based match finder

    /// C: ZSTD_row_fillHashCache
    fn row_fill_hash_cache(&mut self, mls: u32, mut idx: u32, i_limit: usize) {
        let hash_log = self.row_hash_log;
        let max_elems_to_prefetch = if idx as usize > i_limit {
            0
        } else {
            (i_limit - idx as usize + 1) as u32
        };
        let lim = idx + (ROW_HASH_CACHE_SIZE as u32).min(max_elems_to_prefetch);
        while idx < lim {
            let hash = hash_ptr_salted(
                &self.pre,
                idx as usize,
                hash_log + ROW_HASH_TAG_BITS,
                mls,
                self.salt,
            ) as u32;
            self.cache[idx as usize & ROW_HASH_CACHE_MASK] = hash;
            idx += 1;
        }
    }

    /// C: ZSTD_row_nextCachedHash
    #[inline(always)]
    fn row_next_cached_hash(&mut self, idx: u32, mls: u32) -> u32 {
        let new_hash = hash_ptr_salted(
            &self.pre,
            idx as usize + ROW_HASH_CACHE_SIZE,
            self.row_hash_log + ROW_HASH_TAG_BITS,
            mls,
            self.salt,
        ) as u32;
        let slot = idx as usize & ROW_HASH_CACHE_MASK;
        let hash = self.cache[slot];
        self.cache[slot] = new_hash;
        hash
    }

    /// C: ZSTD_row_update_internalImpl
    fn row_update_internal_impl(
        &mut self,
        mut start: u32,
        end: u32,
        mls: u32,
        row_log: u32,
        row_mask: u32,
        use_cache: bool,
    ) {
        while start < end {
            let hash = if use_cache {
                self.row_next_cached_hash(start, mls)
            } else {
                hash_ptr_salted(
                    &self.pre,
                    start as usize,
                    self.row_hash_log + ROW_HASH_TAG_BITS,
                    mls,
                    self.salt,
                ) as u32
            };
            let rel_row = ((hash >> ROW_HASH_TAG_BITS) << row_log) as usize;
            let pos = row_next_index(self.tag, rel_row, row_mask) as usize;
            self.tag[rel_row + pos] = (hash & ROW_HASH_TAG_MASK) as u8;
            self.ht[rel_row + pos] = start;
            start += 1;
        }
    }

    /// C: ZSTD_row_update_internal
    fn row_update_internal(
        &mut self,
        ip: usize,
        mls: u32,
        row_log: u32,
        row_mask: u32,
        use_cache: bool,
    ) {
        let mut idx = *self.ntu;
        let target = ip as u32;
        const K_SKIP_THRESHOLD: u32 = 384;
        const K_MAX_MATCH_START_POSITIONS_TO_UPDATE: u32 = 96;
        const K_MAX_MATCH_END_POSITIONS_TO_UPDATE: u32 = 32;
        if use_cache && target.wrapping_sub(idx) > K_SKIP_THRESHOLD {
            let bound = idx + K_MAX_MATCH_START_POSITIONS_TO_UPDATE;
            self.row_update_internal_impl(idx, bound, mls, row_log, row_mask, use_cache);
            idx = target - K_MAX_MATCH_END_POSITIONS_TO_UPDATE;
            self.row_fill_hash_cache(mls, idx, ip + 1);
        }
        self.row_update_internal_impl(idx, target, mls, row_log, row_mask, use_cache);
        *self.ntu = target;
    }

    /// C: ZSTD_RowFindBestMatch
    fn row_find_best_match(
        &mut self,
        ip: usize,
        i_limit: usize,
        off: &mut usize,
        mls: u32,
        dict_mode: DictMode,
        row_log: u32,
    ) -> usize {
        let cp = self.cp;
        let hash_log = self.row_hash_log;
        let dict_limit = self.dict_limit;
        let dl = dict_limit as usize;
        let curr = ip as u32;
        let low_limit = self.lowest_match_index(curr);
        let row_entries = 1u32 << row_log;
        let row_mask = row_entries - 1;
        let capped_search_log = cp.search_log.min(row_log);
        let mut nb_attempts = 1u32 << capped_search_log;
        let mut ml = 4usize - 1;

        let mut dms_tag = 0u32;
        let mut dms_rel_row = 0usize;
        if dict_mode == DictMode::DictMatchState {
            let dms = self.dms.expect("dictMatchState without dictionary");
            let dms_hash =
                hash_ptr(&self.pre, ip, dms.row_hash_log + ROW_HASH_TAG_BITS, mls) as u32;
            dms_rel_row = ((dms_hash >> ROW_HASH_TAG_BITS) << row_log) as usize;
            dms_tag = dms_hash & ROW_HASH_TAG_MASK;
        }

        /* Update the hashTable and tagTable up to (but not including) ip */
        let hash: u32;
        if !*self.lazy_skipping {
            self.row_update_internal(ip, mls, row_log, row_mask, true);
            hash = self.row_next_cached_hash(curr, mls);
        } else {
            hash =
                hash_ptr_salted(&self.pre, ip, hash_log + ROW_HASH_TAG_BITS, mls, self.salt) as u32;
            *self.ntu = curr;
        }
        *self.entropy = self.entropy.wrapping_add(hash); /* collect salt entropy */

        {
            let rel_row = ((hash >> ROW_HASH_TAG_BITS) << row_log) as usize;
            let tag = hash & ROW_HASH_TAG_MASK;
            let head = (self.tag[rel_row] as u32) & row_mask;
            let mut match_buffer = [0u32; ROW_HASH_MAX_ENTRIES];
            let mut num_matches = 0usize;
            let mut matches = row_get_match_mask(
                &self.tag[rel_row..rel_row + row_entries as usize],
                tag as u8,
                head,
                row_entries,
            );
            while matches > 0 && nb_attempts > 0 {
                let match_pos = ((head + matches.trailing_zeros()) & row_mask) as usize;
                let match_index = self.ht[rel_row + match_pos];
                matches &= matches - 1;
                if match_pos == 0 {
                    continue;
                }
                if match_index < low_limit {
                    break;
                }
                match_buffer[num_matches] = match_index;
                num_matches += 1;
                nb_attempts -= 1;
            }
            /* Speed opt: insert current byte into hashtable too. */
            {
                let pos = row_next_index(self.tag, rel_row, row_mask) as usize;
                self.tag[rel_row + pos] = tag as u8;
                self.ht[rel_row + pos] = *self.ntu;
                *self.ntu += 1;
            }
            /* Return the longest match */
            for &match_index in match_buffer.iter().take(num_matches) {
                let mi = match_index as usize;
                let mut current_ml = 0usize;
                if dict_mode != DictMode::ExtDict || match_index >= dict_limit {
                    if self.pre.rd32(mi + ml - 3) == self.pre.rd32(ip + ml - 3) {
                        current_ml = count(&self.pre, ip, &self.pre, mi, i_limit);
                    }
                } else if self.ext.rd32(mi) == self.pre.rd32(ip) {
                    current_ml =
                        count_2segments(&self.pre, ip + 4, &self.ext, mi + 4, i_limit, dl, dl) + 4;
                }
                if current_ml > ml {
                    ml = current_ml;
                    *off = offset_to_offbase(curr.wrapping_sub(match_index)) as usize;
                    if ip + current_ml == i_limit {
                        break;
                    }
                }
            }
        }

        if dict_mode == DictMode::DictMatchState {
            let dms = self.dms.expect("dictMatchState without dictionary");
            let dms_lowest_index = dms.window.dict_limit;
            let dpre = dms.window.pre();
            let dms_end = dms.window.end_index() as usize;
            let dms_size = dms.window.end_index();
            let dms_index_delta = dict_limit.wrapping_sub(dms_size);
            let dms_tag_row = &dms.tag_table[dms_rel_row..dms_rel_row + row_entries as usize];
            let dms_row = &dms.hash_table[dms_rel_row..dms_rel_row + row_entries as usize];
            let head = (dms_tag_row[0] as u32) & row_mask;
            let mut match_buffer = [0u32; ROW_HASH_MAX_ENTRIES];
            let mut num_matches = 0usize;
            let mut matches = row_get_match_mask(dms_tag_row, dms_tag as u8, head, row_entries);
            while matches > 0 && nb_attempts > 0 {
                let match_pos = ((head + matches.trailing_zeros()) & row_mask) as usize;
                let match_index = dms_row[match_pos];
                matches &= matches - 1;
                if match_pos == 0 {
                    continue;
                }
                if match_index < dms_lowest_index {
                    break;
                }
                match_buffer[num_matches] = match_index;
                num_matches += 1;
                nb_attempts -= 1;
            }
            for &match_index in match_buffer.iter().take(num_matches) {
                let mi = match_index as usize;
                let mut current_ml = 0usize;
                if dpre.rd32(mi) == self.pre.rd32(ip) {
                    current_ml =
                        count_2segments(&self.pre, ip + 4, &dpre, mi + 4, i_limit, dms_end, dl) + 4;
                }
                if current_ml > ml {
                    ml = current_ml;
                    *off = offset_to_offbase(
                        curr.wrapping_sub(match_index.wrapping_add(dms_index_delta)),
                    ) as usize;
                    if ip + current_ml == i_limit {
                        break;
                    }
                }
            }
        }
        ml
    }

    /// C: ZSTD_searchMax
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn search_max(
        &mut self,
        ip: usize,
        iend: usize,
        off: &mut usize,
        mls: u32,
        row_log: u32,
        method: Method,
        dict_mode: DictMode,
    ) -> usize {
        match method {
            Method::HashChain => self.hc_find_best_match(ip, iend, off, mls, dict_mode),
            Method::BinaryTree => self.bt_find_best_match(ip, iend, off, mls, dict_mode),
            Method::RowHash => self.row_find_best_match(ip, iend, off, mls, dict_mode, row_log),
        }
    }
}

/// C: ZSTD_insertBt1. `ip` assumed <= iend-8. Returns the number of positions added.
fn insert_bt1(s: &mut Srch, ip: usize, iend: usize, target: u32, mls: u32, ext_dict: bool) -> u32 {
    let cp = s.cp;
    let hash_log = cp.hash_log;
    let h = hash_ptr(&s.pre, ip, hash_log, mls);
    let bt_log = cp.chain_log - 1;
    let bt_mask = (1u32 << bt_log) - 1;
    let mut match_index = s.ht[h];
    let mut common_smaller = 0usize;
    let mut common_larger = 0usize;
    let dict_limit = s.dict_limit;
    let dl = dict_limit as usize;
    let curr = ip as u32;
    let bt_low = curr.saturating_sub(bt_mask);
    let mut smaller = 2 * (curr & bt_mask) as usize;
    let mut larger = smaller + 1;
    /* windowLow is based on target because we only need positions that will be in
     * the window at the end of the tree update. */
    let window_low = s.lowest_match_index(target);
    let mut match_end_idx = curr + 8 + 1;
    let mut best_length = 8usize;
    let mut nb_compares = 1u32 << cp.search_log;

    s.ht[h] = curr; /* Update Hash Table */
    while nb_compares != 0 && match_index >= window_low {
        let mi = match_index as usize;
        let next_ptr = 2 * (match_index & bt_mask) as usize;
        let mut match_length = common_smaller.min(common_larger);
        if !ext_dict || mi + match_length >= dl {
            match_length += count(&s.pre, ip + match_length, &s.pre, mi + match_length, iend);
        } else {
            match_length += count_2segments(
                &s.pre,
                ip + match_length,
                &s.ext,
                mi + match_length,
                iend,
                dl,
                dl,
            );
        }
        if match_length > best_length {
            best_length = match_length;
            if match_length > match_end_idx.wrapping_sub(match_index) as usize {
                match_end_idx = match_index + match_length as u32;
            }
        }
        if ip + match_length == iend {
            break; /* equal : no way to know if inf or sup */
        }
        if s.byte(mi + match_length) < s.pre.at(ip + match_length) {
            put(s.ct, smaller, match_index);
            common_smaller = match_length;
            if match_index <= bt_low {
                smaller = DUMMY;
                break;
            }
            smaller = next_ptr + 1;
            match_index = s.ct[next_ptr + 1];
        } else {
            put(s.ct, larger, match_index);
            common_larger = match_length;
            if match_index <= bt_low {
                larger = DUMMY;
                break;
            }
            larger = next_ptr;
            match_index = s.ct[next_ptr];
        }
        nb_compares -= 1;
    }
    put(s.ct, smaller, 0);
    put(s.ct, larger, 0);
    let mut positions = 0u32;
    if best_length > 384 {
        positions = 192.min((best_length - 384) as u32); /* speed optimization */
    }
    positions.max(match_end_idx - (curr + 8))
}

/// C: ZSTD_updateTree_internal (zstd_opt.c). `ip`/`iend` are indexes.
pub fn update_tree_internal(
    ms: &mut MatchState,
    ip: usize,
    iend: usize,
    mls: u32,
    dict_mode: DictMode,
) {
    let mut s = Srch::new(ms, None);
    let target = ip as u32;
    let mut idx = *s.ntu;
    while idx < target {
        let forward = insert_bt1(
            &mut s,
            idx as usize,
            iend,
            target,
            mls,
            dict_mode == DictMode::ExtDict,
        );
        idx += forward;
    }
    *s.ntu = target;
}

/// C: ZSTD_updateTree (mls = cParams.minMatch). `ip`/`iend` are indexes.
pub fn update_tree(ms: &mut MatchState, ip: usize, iend: usize) {
    let mls = ms.cp().min_match;
    update_tree_internal(ms, ip, iend, mls, DictMode::NoDict);
}

/// C: ZSTD_insertAndFindFirstIndex. `ip` is an index.
pub fn insert_and_find_first_index(ms: &mut MatchState, ip: usize) -> u32 {
    let mls = ms.cp().min_match;
    let mut s = Srch::new(ms, None);
    s.insert_and_find_first_index_internal(ip, mls, false)
}

/// C: ZSTD_row_update
pub fn row_update(ms: &mut MatchState, ip: usize) {
    let cp = *ms.cp();
    let row_log = cp.search_log.clamp(4, 6);
    let row_mask = (1u32 << row_log) - 1;
    let mls = cp.min_match.min(6); /* mls caps out at 6 */
    let mut s = Srch::new(ms, None);
    s.row_update_internal(ip, mls, row_log, row_mask, false);
}

// ---------------------------------------------------------------------------
// Parsers

#[inline(always)]
fn gain_i32(v: usize, sub: u32, add: i32) -> i32 {
    /* (int)(v - sub) + add, with size_t wrap then truncation, as C */
    (v.wrapping_sub(sub as usize) as i32).wrapping_add(add)
}

/// C: ZSTD_compressBlock_lazy_generic (noDict and dictMatchState)
#[allow(clippy::too_many_arguments)]
fn lazy_generic(
    s: &mut Srch,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    method: Method,
    depth: u32,
    dict_mode: DictMode,
) -> usize {
    let cp = s.cp;
    let istart = src;
    let mut ip = istart;
    let mut anchor = istart;
    let iend = istart + src_size;
    let ilimit = if method == Method::RowHash {
        iend.saturating_sub(8 + ROW_HASH_CACHE_SIZE)
    } else {
        iend.saturating_sub(8)
    };
    let prefix_lowest_index = s.dict_limit;
    let prefix_lowest = prefix_lowest_index as usize;
    let mls = cp.min_match.clamp(4, 6);
    let row_log = cp.search_log.clamp(4, 6);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;
    let is_dms = dict_mode == DictMode::DictMatchState;
    let pre = s.pre;
    let dms: Option<&MatchState> = if is_dms { s.dms } else { None };
    let dict_lowest_index: u32 = dms.map_or(0, |d| d.window.dict_limit);
    let dpre: Seg = dms.map_or(Seg::new(&[], 0), |d| d.window.pre());
    let dict_end: usize = dms.map_or(0, |d| d.window.end_index() as usize);
    let dict_lowest = dict_lowest_index as usize;
    let dict_index_delta: u32 = if is_dms {
        prefix_lowest_index.wrapping_sub(dict_end as u32)
    } else {
        0
    };
    let dict_and_prefix_length =
        (ip - prefix_lowest).wrapping_add(dict_end.wrapping_sub(dict_lowest)) as u32;
    if dict_and_prefix_length == 0 {
        ip += 1;
    }
    if dict_mode == DictMode::NoDict {
        let curr = ip as u32;
        let window_low = lowest_prefix_index(s.dict_limit, s.loaded_dict_end, curr, cp.window_log);
        let max_rep = curr.wrapping_sub(window_low);
        if offset_2 > max_rep {
            offset_saved2 = offset_2;
            offset_2 = 0;
        }
        if offset_1 > max_rep {
            offset_saved1 = offset_1;
            offset_1 = 0;
        }
    }

    /* Reset the lazy skipping state */
    *s.lazy_skipping = false;
    if method == Method::RowHash {
        let ntu = *s.ntu;
        s.row_fill_hash_cache(mls, ntu, ilimit);
    }

    // DMS repcode candidate: returns (matchLength) if the rep at `at` with `offset` matches.
    // `mult`: not used here; the gain logic stays in the loop.
    let dms_rep = |s: &Srch, at: usize, offset: u32| -> Option<usize> {
        let rep_index = (at as u32).wrapping_sub(offset);
        if (prefix_lowest_index.wrapping_sub(1)).wrapping_sub(rep_index) >= 3 {
            let (rd, end, seg, m) = if rep_index < prefix_lowest_index {
                (
                    dpre.rd32(rep_index.wrapping_sub(dict_index_delta) as usize),
                    dict_end,
                    dpre,
                    rep_index.wrapping_sub(dict_index_delta) as usize,
                )
            } else {
                (
                    s.pre.rd32(rep_index as usize),
                    iend,
                    s.pre,
                    rep_index as usize,
                )
            };
            if rd == s.pre.rd32(at) {
                return Some(
                    count_2segments(&s.pre, at + 4, &seg, m + 4, iend, end, prefix_lowest) + 4,
                );
            }
        }
        None
    };

    'outer: while ip < ilimit {
        let mut match_length = 0usize;
        let mut off_base = REPCODE1_TO_OFFBASE as usize;
        let mut start = ip + 1;
        let mut goto_store = false;

        /* check repCode */
        if is_dms {
            if let Some(ml) = dms_rep(s, ip + 1, offset_1) {
                match_length = ml;
                if depth == 0 {
                    goto_store = true;
                }
            }
        }
        if !goto_store
            && dict_mode == DictMode::NoDict
            && offset_1 > 0
            && pre.rd32(ip + 1 - offset_1 as usize) == pre.rd32(ip + 1)
        {
            match_length = count(&pre, ip + 1 + 4, &pre, ip + 1 + 4 - offset_1 as usize, iend) + 4;
            if depth == 0 {
                goto_store = true;
            }
        }

        if !goto_store {
            /* first search (depth 0) */
            {
                let mut offbase_found = OFFBASE_INIT;
                let ml2 = s.search_max(
                    ip,
                    iend,
                    &mut offbase_found,
                    mls,
                    row_log,
                    method,
                    dict_mode,
                );
                if ml2 > match_length {
                    match_length = ml2;
                    start = ip;
                    off_base = offbase_found;
                }
            }
            if match_length < 4 {
                let step = ((ip - anchor) >> K_SEARCH_STRENGTH) + 1; /* jump faster over incompressible sections */
                ip += step;
                /* Enter the lazy skipping mode once we are skipping more than 8 bytes at a time. */
                *s.lazy_skipping = step > K_LAZY_SKIPPING_STEP;
                continue 'outer;
            }

            /* let's try to find a better solution */
            if depth >= 1 {
                while ip < ilimit {
                    ip += 1;
                    if dict_mode == DictMode::NoDict
                        && off_base != 0
                        && offset_1 > 0
                        && pre.rd32(ip) == pre.rd32(ip - offset_1 as usize)
                    {
                        let ml_rep =
                            count(&pre, ip + 4, &pre, ip + 4 - offset_1 as usize, iend) + 4;
                        let gain2 = (ml_rep * 3) as i32;
                        let gain1 = gain_i32(match_length * 3, highbit32(off_base as u32), 1);
                        if ml_rep >= 4 && gain2 > gain1 {
                            match_length = ml_rep;
                            off_base = REPCODE1_TO_OFFBASE as usize;
                            start = ip;
                        }
                    }
                    if is_dms {
                        if let Some(ml_rep) = dms_rep(s, ip, offset_1) {
                            let gain2 = (ml_rep * 3) as i32;
                            let gain1 = gain_i32(match_length * 3, highbit32(off_base as u32), 1);
                            if ml_rep >= 4 && gain2 > gain1 {
                                match_length = ml_rep;
                                off_base = REPCODE1_TO_OFFBASE as usize;
                                start = ip;
                            }
                        }
                    }
                    {
                        let mut ofb_candidate = OFFBASE_INIT;
                        let ml2 = s.search_max(
                            ip,
                            iend,
                            &mut ofb_candidate,
                            mls,
                            row_log,
                            method,
                            dict_mode,
                        );
                        let gain2 = gain_i32(ml2 * 4, highbit32(ofb_candidate as u32), 0);
                        let gain1 = gain_i32(match_length * 4, highbit32(off_base as u32), 4);
                        if ml2 >= 4 && gain2 > gain1 {
                            match_length = ml2;
                            off_base = ofb_candidate;
                            start = ip;
                            continue; /* search a better one */
                        }
                    }
                    /* let's find an even better one */
                    if depth == 2 && ip < ilimit {
                        ip += 1;
                        if dict_mode == DictMode::NoDict
                            && off_base != 0
                            && offset_1 > 0
                            && pre.rd32(ip) == pre.rd32(ip - offset_1 as usize)
                        {
                            let ml_rep =
                                count(&pre, ip + 4, &pre, ip + 4 - offset_1 as usize, iend) + 4;
                            let gain2 = (ml_rep * 4) as i32;
                            let gain1 = gain_i32(match_length * 4, highbit32(off_base as u32), 1);
                            if ml_rep >= 4 && gain2 > gain1 {
                                match_length = ml_rep;
                                off_base = REPCODE1_TO_OFFBASE as usize;
                                start = ip;
                            }
                        }
                        if is_dms {
                            if let Some(ml_rep) = dms_rep(s, ip, offset_1) {
                                let gain2 = (ml_rep * 4) as i32;
                                let gain1 =
                                    gain_i32(match_length * 4, highbit32(off_base as u32), 1);
                                if ml_rep >= 4 && gain2 > gain1 {
                                    match_length = ml_rep;
                                    off_base = REPCODE1_TO_OFFBASE as usize;
                                    start = ip;
                                }
                            }
                        }
                        {
                            let mut ofb_candidate = OFFBASE_INIT;
                            let ml2 = s.search_max(
                                ip,
                                iend,
                                &mut ofb_candidate,
                                mls,
                                row_log,
                                method,
                                dict_mode,
                            );
                            let gain2 = gain_i32(ml2 * 4, highbit32(ofb_candidate as u32), 0);
                            let gain1 = gain_i32(match_length * 4, highbit32(off_base as u32), 7);
                            if ml2 >= 4 && gain2 > gain1 {
                                match_length = ml2;
                                off_base = ofb_candidate;
                                start = ip;
                                continue;
                            }
                        }
                    }
                    break; /* nothing found : store previous solution */
                }
            }

            /* catch up */
            if off_base > 3 {
                let offset = off_base - 3;
                if dict_mode == DictMode::NoDict {
                    while start > anchor
                        && start.wrapping_sub(offset) > prefix_lowest
                        && pre.at(start - 1) == pre.at(start.wrapping_sub(offset).wrapping_sub(1))
                    {
                        start -= 1;
                        match_length += 1;
                    }
                }
                if is_dms {
                    let match_index = (start as u32).wrapping_sub(offset as u32);
                    let in_dict = match_index < prefix_lowest_index;
                    let (mseg, mut m, m_start) = if in_dict {
                        (
                            dpre,
                            match_index.wrapping_sub(dict_index_delta) as usize,
                            dict_lowest,
                        )
                    } else {
                        (pre, match_index as usize, prefix_lowest)
                    };
                    while start > anchor && m > m_start && pre.at(start - 1) == mseg.at(m - 1) {
                        start -= 1;
                        m -= 1;
                        match_length += 1;
                    }
                }
                offset_2 = offset_1;
                offset_1 = offset as u32;
            }
        }

        /* _storeSequence */
        {
            seq.store_seq(
                pre.slice(anchor, start - anchor),
                off_base as u32,
                match_length,
            );
            ip = start + match_length;
            anchor = ip;
        }
        if *s.lazy_skipping {
            /* We've found a match, disable lazy skipping mode, and refill the hash cache. */
            if method == Method::RowHash {
                let ntu = *s.ntu;
                s.row_fill_hash_cache(mls, ntu, ilimit);
            }
            *s.lazy_skipping = false;
        }

        /* check immediate repcode */
        if is_dms {
            while ip <= ilimit {
                if let Some(ml) = dms_rep(s, ip, offset_2) {
                    match_length = ml;
                    std::mem::swap(&mut offset_1, &mut offset_2); /* swap offset_2 <=> offset_1 */
                    seq.store_seq(&[], REPCODE1_TO_OFFBASE, match_length);
                    ip += match_length;
                    anchor = ip;
                    continue;
                }
                break;
            }
        }
        if dict_mode == DictMode::NoDict {
            while ip <= ilimit && offset_2 > 0 && pre.rd32(ip) == pre.rd32(ip - offset_2 as usize) {
                /* store sequence */
                match_length = count(&pre, ip + 4, &pre, ip + 4 - offset_2 as usize, iend) + 4;
                std::mem::swap(&mut offset_1, &mut offset_2); /* swap repcodes */
                seq.store_seq(&[], REPCODE1_TO_OFFBASE, match_length);
                ip += match_length;
                anchor = ip;
            }
        }
    }

    /* If offset_1 started invalid (offsetSaved1 != 0) and became valid (offset_1 != 0),
     * rotate saved offsets. */
    offset_saved2 = if offset_saved1 != 0 && offset_1 != 0 {
        offset_saved1
    } else {
        offset_saved2
    };
    /* save reps for next block */
    rep[0] = if offset_1 != 0 {
        offset_1
    } else {
        offset_saved1
    };
    rep[1] = if offset_2 != 0 {
        offset_2
    } else {
        offset_saved2
    };
    iend - anchor
}

/// C: ZSTD_compressBlock_lazy_extDict_generic
#[allow(clippy::too_many_arguments)]
fn lazy_ext_dict_generic(
    s: &mut Srch,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    method: Method,
    depth: u32,
) -> usize {
    let cp = s.cp;
    let istart = src;
    let mut ip = istart;
    let mut anchor = istart;
    let iend = istart + src_size;
    let ilimit = if method == Method::RowHash {
        iend.saturating_sub(8 + ROW_HASH_CACHE_SIZE)
    } else {
        iend.saturating_sub(8)
    };
    let dict_limit = s.dict_limit;
    let dl = dict_limit as usize;
    let prefix_start = dl;
    let dict_end = dl;
    let dict_start = s.low_limit as usize;
    let mls = cp.min_match.clamp(4, 6);
    let row_log = cp.search_log.clamp(4, 6);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let pre = s.pre;
    let ext = s.ext;

    /* Reset the lazy skipping state */
    *s.lazy_skipping = false;
    /* init */
    if ip == prefix_start {
        ip += 1;
    }
    if method == Method::RowHash {
        let ntu = *s.ntu;
        s.row_fill_hash_cache(mls, ntu, ilimit);
    }

    // rep check at index `at` (the position being tested) with `offset`; the C `curr` is `at`.
    let ext_rep = |s: &Srch, at: usize, offset: u32| -> Option<usize> {
        let window_low = s.lowest_match_index(at as u32);
        let rep_index = (at as u32).wrapping_sub(offset);
        if dict_limit.wrapping_sub(1).wrapping_sub(rep_index) >= 3
            && offset <= (at as u32).wrapping_sub(window_low)
        {
            let rd = if rep_index < dict_limit {
                ext.rd32(rep_index as usize)
            } else {
                pre.rd32(rep_index as usize)
            };
            if pre.rd32(at) == rd {
                let rl = if rep_index < dict_limit {
                    count_2segments(
                        &pre,
                        at + 4,
                        &ext,
                        rep_index as usize + 4,
                        iend,
                        dict_end,
                        prefix_start,
                    )
                } else {
                    count_2segments(
                        &pre,
                        at + 4,
                        &pre,
                        rep_index as usize + 4,
                        iend,
                        iend,
                        prefix_start,
                    )
                };
                return Some(rl + 4);
            }
        }
        None
    };

    'outer: while ip < ilimit {
        let mut match_length = 0usize;
        let mut off_base = REPCODE1_TO_OFFBASE as usize;
        let mut start = ip + 1;
        let mut goto_store = false;

        /* check repCode */
        if let Some(ml) = ext_rep(s, ip + 1, offset_1) {
            match_length = ml;
            if depth == 0 {
                goto_store = true;
            }
        }

        if !goto_store {
            /* first search (depth 0) */
            {
                let mut ofb_candidate = OFFBASE_INIT;
                let ml2 = s.search_max(
                    ip,
                    iend,
                    &mut ofb_candidate,
                    mls,
                    row_log,
                    method,
                    DictMode::ExtDict,
                );
                if ml2 > match_length {
                    match_length = ml2;
                    start = ip;
                    off_base = ofb_candidate;
                }
            }
            if match_length < 4 {
                let step = (ip - anchor) >> K_SEARCH_STRENGTH;
                ip += step + 1; /* jump faster over incompressible sections */
                *s.lazy_skipping = step > K_LAZY_SKIPPING_STEP;
                continue 'outer;
            }

            /* let's try to find a better solution */
            if depth >= 1 {
                while ip < ilimit {
                    ip += 1;
                    /* check repCode */
                    if off_base != 0 {
                        if let Some(rep_length) = ext_rep(s, ip, offset_1) {
                            let gain2 = (rep_length * 3) as i32;
                            let gain1 = gain_i32(match_length * 3, highbit32(off_base as u32), 1);
                            if rep_length >= 4 && gain2 > gain1 {
                                match_length = rep_length;
                                off_base = REPCODE1_TO_OFFBASE as usize;
                                start = ip;
                            }
                        }
                    }
                    /* search match, depth 1 */
                    {
                        let mut ofb_candidate = OFFBASE_INIT;
                        let ml2 = s.search_max(
                            ip,
                            iend,
                            &mut ofb_candidate,
                            mls,
                            row_log,
                            method,
                            DictMode::ExtDict,
                        );
                        let gain2 = gain_i32(ml2 * 4, highbit32(ofb_candidate as u32), 0);
                        let gain1 = gain_i32(match_length * 4, highbit32(off_base as u32), 4);
                        if ml2 >= 4 && gain2 > gain1 {
                            match_length = ml2;
                            off_base = ofb_candidate;
                            start = ip;
                            continue; /* search a better one */
                        }
                    }
                    /* let's find an even better one */
                    if depth == 2 && ip < ilimit {
                        ip += 1;
                        if off_base != 0 {
                            if let Some(rep_length) = ext_rep(s, ip, offset_1) {
                                let gain2 = (rep_length * 4) as i32;
                                let gain1 =
                                    gain_i32(match_length * 4, highbit32(off_base as u32), 1);
                                if rep_length >= 4 && gain2 > gain1 {
                                    match_length = rep_length;
                                    off_base = REPCODE1_TO_OFFBASE as usize;
                                    start = ip;
                                }
                            }
                        }
                        /* search match, depth 2 */
                        {
                            let mut ofb_candidate = OFFBASE_INIT;
                            let ml2 = s.search_max(
                                ip,
                                iend,
                                &mut ofb_candidate,
                                mls,
                                row_log,
                                method,
                                DictMode::ExtDict,
                            );
                            let gain2 = gain_i32(ml2 * 4, highbit32(ofb_candidate as u32), 0);
                            let gain1 = gain_i32(match_length * 4, highbit32(off_base as u32), 7);
                            if ml2 >= 4 && gain2 > gain1 {
                                match_length = ml2;
                                off_base = ofb_candidate;
                                start = ip;
                                continue;
                            }
                        }
                    }
                    break; /* nothing found : store previous solution */
                }
            }

            /* catch up */
            if off_base > 3 {
                let offset = off_base - 3;
                let match_index = (start as u32).wrapping_sub(offset as u32);
                let (mseg, mut m, m_start) = if match_index < dict_limit {
                    (ext, match_index as usize, dict_start)
                } else {
                    (pre, match_index as usize, prefix_start)
                };
                while start > anchor && m > m_start && pre.at(start - 1) == mseg.at(m - 1) {
                    start -= 1;
                    m -= 1;
                    match_length += 1;
                }
                offset_2 = offset_1;
                offset_1 = offset as u32;
            }
        }

        /* _storeSequence */
        {
            seq.store_seq(
                pre.slice(anchor, start - anchor),
                off_base as u32,
                match_length,
            );
            ip = start + match_length;
            anchor = ip;
        }
        if *s.lazy_skipping {
            if method == Method::RowHash {
                let ntu = *s.ntu;
                s.row_fill_hash_cache(mls, ntu, ilimit);
            }
            *s.lazy_skipping = false;
        }

        /* check immediate repcode */
        while ip <= ilimit {
            if let Some(ml) = ext_rep(s, ip, offset_2) {
                match_length = ml;
                std::mem::swap(&mut offset_1, &mut offset_2); /* swap offset history */
                seq.store_seq(&[], REPCODE1_TO_OFFBASE, match_length);
                ip += match_length;
                anchor = ip;
                continue;
            }
            break;
        }
    }

    /* Save reps for next block */
    rep[0] = offset_1;
    rep[1] = offset_2;
    iend - anchor
}

/// C: ZSTD_compressBlock_{greedy,lazy,lazy2,btlazy2}[_row][_extDict|_dictMatchState].
/// `use_row` = row match finder in use (only for greedy/lazy/lazy2). Returns the last literals size.
#[allow(clippy::too_many_arguments)]
pub fn compress_block(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    strategy: Strategy,
    use_row: bool,
    dict_mode: DictMode,
    src: usize,
    src_size: usize,
) -> usize {
    let (method, depth) = match strategy {
        Strategy::Greedy => (
            if use_row {
                Method::RowHash
            } else {
                Method::HashChain
            },
            0,
        ),
        Strategy::Lazy => (
            if use_row {
                Method::RowHash
            } else {
                Method::HashChain
            },
            1,
        ),
        Strategy::Lazy2 => (
            if use_row {
                Method::RowHash
            } else {
                Method::HashChain
            },
            2,
        ),
        Strategy::BtLazy2 => (Method::BinaryTree, 2),
        _ => unreachable!("lazy::compress_block called with strategy {:?}", strategy),
    };
    let dms_rc = if dict_mode == DictMode::DictMatchState {
        ms.dict_match_state.clone()
    } else {
        None
    };
    let dms: Option<&MatchState> = dms_rc.as_deref().map(|d| &d.ms);
    let mut s = Srch::new(ms, dms);
    match dict_mode {
        DictMode::NoDict | DictMode::DictMatchState => {
            lazy_generic(&mut s, seq, rep, src, src_size, method, depth, dict_mode)
        }
        DictMode::ExtDict => lazy_ext_dict_generic(&mut s, seq, rep, src, src_size, method, depth),
        DictMode::DedicatedDictSearch => {
            unreachable!("DedicatedDictSearch is not supported by the lazy port")
        }
    }
}
