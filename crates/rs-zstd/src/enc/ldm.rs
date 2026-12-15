//! Long distance matching. C: lib/compress/zstd_ldm.c, zstd_ldm_geartab.h
//!
//! Everything here works in "index space" like `window.rs`: C pointers become `usize`
//! indexes, the LDM state owns its own [`Window`] (separate from the match state's) whose
//! byte buffers are filled by [`LdmState::window_update`].
//!
//! Glue map (C call site -> this module):
//!
//! * `ZSTD_resetCCtx_internal`            -> [`adjust_parameters`] (on the applied params, when LDM is
//!   enabled, *before* `getMaxNbSeq`/block size are used) and [`LdmState::reset`].
//! * `ZSTD_compressContinue_internal`     -> [`LdmState::window_update`] right after the match state's
//!   `ZSTD_window_update` (whole `src`, `forceNonContiguous = 0`), when LDM is enabled.
//! * `ZSTD_buildSeqStore` (LDM branch)    -> [`block_compress`].
//! * `ZSTD_buildSeqStore` (externSeqStore)-> [`block_compress_raw`] (same machinery, caller-owned store).
//! * `ZSTD_loadDictionaryContent`         -> [`LdmState::load_dictionary`].
//!
//! The LDM window is overflow-corrected / max-distance-enforced inside
//! [`LdmState::generate_sequences`] itself (as in C); `ZSTD_overflowCorrectIfNeeded` and
//! `ZSTD_compress_frameChunk` never touch it, so no glue is needed there.

use super::params::*;
use super::seqstore::*;
use super::window::*;
use super::{Res, Strategy, ZErr};
use crate::common::xxhash64::xxh64;

const LDM_BUCKET_SIZE_LOG: u32 = 3;
const LDM_MIN_MATCH_LENGTH: u32 = 64;
const LDM_HASH_RLOG: u32 = 7;
/// C: LDM_BATCH_SIZE
const LDM_BATCH_SIZE: usize = 64;
/// C: kMaxChunkSize in ZSTD_ldm_generateSequences
const K_MAX_CHUNK_SIZE: usize = 1 << 20;

/// C: ldmEntry_t
#[derive(Clone, Copy, Default, Debug)]
pub struct LdmEntry {
    pub offset: u32,
    pub checksum: u32,
}

/// C: ldmState_t (+ the `ldmSequences` buffer owned by the CCtx).
#[derive(Clone, Default)]
pub struct LdmState {
    /// Window of the LDM matchfinder (separate from the match state window).
    pub window: Window,
    pub hash_table: Vec<LdmEntry>,
    pub loaded_dict_end: u32,
    /// Next position in each bucket to insert an entry.
    pub bucket_offsets: Vec<u8>,
    /// C: `zc->maxNbLdmSequences`
    pub max_nb_seq: usize,
    /// C: `zc->ldmSequences` (recycled between blocks).
    seq_buf: Vec<RawSeq>,
}

/// C: ldmRollingHashState_t
struct RollingHashState {
    rolling: u64,
    stop_mask: u64,
}

impl RollingHashState {
    /// C: ZSTD_ldm_gear_init
    fn new(params: &LdmParams) -> RollingHashState {
        let max_bits_in_mask = params.min_match_length.min(64);
        let hash_rate_log = params.hash_rate_log;
        let stop_mask = if hash_rate_log > 0 && hash_rate_log <= max_bits_in_mask {
            ((1u64 << hash_rate_log) - 1) << (max_bits_in_mask - hash_rate_log)
        } else {
            (1u64 << hash_rate_log) - 1
        };
        RollingHashState {
            rolling: !0u32 as u64,
            stop_mask,
        }
    }

    /// C: ZSTD_ldm_gear_reset. Quirk kept bit-exact: libzstd 1.5.5 hashes
    /// `data[..min_match_length]` into a *local* copy of the rolling hash and never stores it
    /// back, so this function leaves the state untouched.
    fn reset(&mut self, _data: &[u8], _min_match_length: usize) {}

    /// C: ZSTD_ldm_gear_feed. Appends split offsets (1-based, relative to `data`) to `splits`
    /// until all data is consumed or `LDM_BATCH_SIZE` splits are present.
    /// Returns the number of bytes processed.
    fn feed(&mut self, data: &[u8], splits: &mut Vec<usize>) -> usize {
        let mut hash = self.rolling;
        let mask = self.stop_mask;
        let mut n = 0usize;
        while n < data.len() {
            hash = (hash << 1).wrapping_add(LDM_GEAR_TAB[data[n] as usize]);
            n += 1;
            if (hash & mask) == 0 {
                splits.push(n);
                if splits.len() == LDM_BATCH_SIZE {
                    break;
                }
            }
        }
        self.rolling = hash;
        n
    }
}

/// C: ZSTD_ldm_adjustParameters. Call on the applied params when LDM is enabled.
pub fn adjust_parameters(params: &mut LdmParams, c_params: &CParams) {
    params.window_log = c_params.window_log;
    if params.bucket_size_log == 0 {
        params.bucket_size_log = LDM_BUCKET_SIZE_LOG;
    }
    if params.min_match_length == 0 {
        params.min_match_length = LDM_MIN_MATCH_LENGTH;
    }
    if params.hash_log == 0 {
        params.hash_log = ZSTD_HASHLOG_MIN.max(params.window_log.wrapping_sub(LDM_HASH_RLOG));
    }
    if params.hash_rate_log == 0 {
        params.hash_rate_log = params.window_log.saturating_sub(params.hash_log);
    }
    params.bucket_size_log = params.bucket_size_log.min(params.hash_log);
}

/// C: ZSTD_ldm_getTableSize (workspace bytes; informational only here).
pub fn get_table_size(params: &LdmParams) -> usize {
    if params.enable_ldm != ParamSwitch::Enable {
        return 0;
    }
    let h_size = 1usize << params.hash_log;
    let bucket_size_log = params.bucket_size_log.min(params.hash_log);
    let bucket_size = 1usize << (params.hash_log - bucket_size_log);
    bucket_size + h_size * std::mem::size_of::<LdmEntry>()
}

/// C: ZSTD_ldm_getMaxNbSeq
pub fn get_max_nb_seq(params: &LdmParams, max_chunk_size: usize) -> usize {
    if params.enable_ldm == ParamSwitch::Enable {
        max_chunk_size / params.min_match_length as usize
    } else {
        0
    }
}

/// C: ZSTD_ldm_countBackwardsMatch. Positions are indexes; `p_in` reads from `a`, `p_match`
/// from `b`.
#[inline]
fn count_backwards_match(
    a: &Seg,
    mut p_in: usize,
    p_anchor: usize,
    b: &Seg,
    mut p_match: usize,
    p_match_base: usize,
) -> usize {
    let mut match_length = 0usize;
    while p_in > p_anchor && p_match > p_match_base && a.at(p_in - 1) == b.at(p_match - 1) {
        p_in -= 1;
        p_match -= 1;
        match_length += 1;
    }
    match_length
}

/// C: ZSTD_ldm_countBackwardsMatch_2segments
#[allow(clippy::too_many_arguments)]
#[inline]
fn count_backwards_match_2segments(
    cur: &Seg,
    p_in: usize,
    p_anchor: usize,
    mseg: &Seg,
    p_match: usize,
    p_match_base: usize,
    ext: &Seg,
    p_ext_dict_start: usize,
    p_ext_dict_end: usize,
) -> usize {
    let mut match_length = count_backwards_match(cur, p_in, p_anchor, mseg, p_match, p_match_base);
    if p_match - match_length != p_match_base || p_match_base == p_ext_dict_start {
        return match_length;
    }
    match_length += count_backwards_match(
        cur,
        p_in - match_length,
        p_anchor,
        ext,
        p_ext_dict_end,
        p_ext_dict_start,
    );
    match_length
}

impl LdmState {
    pub fn new() -> LdmState {
        LdmState {
            window: Window::new(),
            ..Default::default()
        }
    }

    /// C: the LDM part of ZSTD_resetCCtx_internal (hash table + bucketOffsets zeroing,
    /// `ZSTD_window_init(&ldmState.window)`, `loadedDictEnd = 0`, `maxNbLdmSequences`).
    /// `params` must be the *adjusted* applied params; `block_size` is the CCtx block size
    /// (`MIN(maxBlockSize, windowSize)`). Does nothing when LDM is not enabled.
    pub fn reset(&mut self, params: &LdmParams, block_size: usize) {
        if params.enable_ldm != ParamSwitch::Enable {
            return;
        }
        let h_size = 1usize << params.hash_log;
        self.hash_table.clear();
        self.hash_table.resize(h_size, LdmEntry::default());
        self.max_nb_seq = get_max_nb_seq(params, block_size);
        self.seq_buf.clear();
        self.seq_buf.resize(self.max_nb_seq, RawSeq::default());
        self.window = Window::new();
        self.loaded_dict_end = 0;
        let num_buckets = 1usize << (params.hash_log - params.bucket_size_log);
        self.bucket_offsets.clear();
        self.bucket_offsets.resize(num_buckets, 0);
    }

    /// C: `ZSTD_window_update(&cctx->ldmState.window, src, srcSize, /* forceNonContiguous */ 0)`
    /// in ZSTD_compressContinue_internal (only when LDM is enabled).
    pub fn window_update(&mut self, src: &[u8]) {
        self.window.update(src, false);
    }

    /// C: the `loadLdmDict` block of ZSTD_loadDictionaryContent:
    /// `ZSTD_window_update(&ls->window, src, ...); ls->loadedDictEnd = forceWindow ? 0 :
    /// iend - base; ZSTD_ldm_fillHashTable(ls, ip, iend, &params->ldmParams);`
    /// `dict` is the dictionary slice after the first (maxDictSize) truncation, the same
    /// slice that is passed to the match state's window update. Call only when LDM is enabled.
    pub fn load_dictionary(&mut self, dict: &[u8], force_window: bool, params: &LdmParams) {
        self.window.update(dict, false);
        let iend_idx = (dict.as_ptr() as usize)
            .wrapping_add(dict.len())
            .wrapping_sub(self.window.base) as u32;
        self.loaded_dict_end = if force_window { 0 } else { iend_idx };
        self.fill_hash_table(dict, params);
    }

    #[inline]
    fn index_of(&self, src: &[u8]) -> usize {
        (src.as_ptr() as usize).wrapping_sub(self.window.base)
    }

    /// C: ZSTD_ldm_fillHashTable(ldmState, ip = src start, iend = src end, params).
    /// `src` must already be present in `self.window` (see [`LdmState::window_update`]).
    pub fn fill_hash_table(&mut self, src: &[u8], params: &LdmParams) {
        let min_match_length = params.min_match_length as usize;
        let h_bits = params.hash_log - params.bucket_size_log;
        let istart = self.index_of(src);
        let mut hash_state = RollingHashState::new(params);
        let mut splits: Vec<usize> = Vec::with_capacity(LDM_BATCH_SIZE);
        let mut ip = 0usize;
        while ip < src.len() {
            splits.clear();
            let hashed = hash_state.feed(&src[ip..], &mut splits);
            for &sp in &splits {
                if ip + sp >= min_match_length {
                    let split = ip + sp - min_match_length;
                    let xxhash = xxh64(&src[split..split + min_match_length], 0);
                    let hash = (xxhash & ((1u64 << h_bits) - 1)) as usize;
                    let entry = LdmEntry {
                        offset: (istart + split) as u32,
                        checksum: (xxhash >> 32) as u32,
                    };
                    self.insert_entry(hash, entry, params);
                }
            }
            ip += hashed;
        }
    }

    /// C: ZSTD_ldm_insertEntry
    #[inline]
    fn insert_entry(&mut self, hash: usize, entry: LdmEntry, params: &LdmParams) {
        insert_entry(
            &mut self.hash_table,
            &mut self.bucket_offsets,
            hash,
            entry,
            params,
        );
    }

    /// C: ZSTD_ldm_reduceTable
    fn reduce_table(&mut self, reducer_value: u32) {
        for e in self.hash_table.iter_mut() {
            e.offset = e.offset.saturating_sub(reducer_value);
        }
    }

    /// C: ZSTD_ldm_generateSequences. `src` must have been passed to
    /// [`LdmState::window_update`] first. Appends to `sequences` (`size`/`capacity` as in C).
    pub fn generate_sequences(
        &mut self,
        sequences: &mut RawSeqStore,
        params: &LdmParams,
        src: &[u8],
    ) -> Res<()> {
        let max_dist = 1u32 << params.window_log;
        let src_size = src.len();
        let nb_chunks = src_size.div_ceil(K_MAX_CHUNK_SIZE);
        let mut leftover_size = 0usize;
        let mut chunk = 0usize;
        while chunk < nb_chunks && sequences.size < sequences.capacity {
            let chunk_off = chunk * K_MAX_CHUNK_SIZE;
            let remaining = src_size - chunk_off;
            let chunk_size = remaining.min(K_MAX_CHUNK_SIZE);
            let chunk_slice = &src[chunk_off..chunk_off + chunk_size];
            let prev_size = sequences.size;
            // 1. Overflow correction if necessary.
            let chunk_end_idx = self.index_of(chunk_slice).wrapping_add(chunk_size) as u32;
            if self.window.need_overflow_correction(chunk_end_idx) {
                let chunk_start_idx = self.index_of(chunk_slice) as u32;
                let correction = self.window.correct_overflow(0, max_dist, chunk_start_idx);
                self.reduce_table(correction);
                // invalidate dictionaries on overflow correction
                self.loaded_dict_end = 0;
            }
            // 2. Enforce the maximum offset allowed.
            let chunk_end_idx = self.index_of(chunk_slice).wrapping_add(chunk_size) as u32;
            if self
                .window
                .enforce_max_dist(chunk_end_idx, max_dist, self.loaded_dict_end)
            {
                self.loaded_dict_end = 0;
            }
            // 3. Generate the sequences for the chunk, and get newLeftoverSize.
            let new_leftover_size =
                self.generate_sequences_internal(sequences, params, chunk_slice)?;
            // 4. Add the leftover literals from previous iterations to the first newly
            //    generated sequence, or add `newLeftoverSize` if none are generated.
            if prev_size < sequences.size {
                sequences.seq[prev_size].lit_length += leftover_size as u32;
                leftover_size = new_leftover_size;
            } else {
                leftover_size += chunk_size;
            }
            chunk += 1;
        }
        Ok(())
    }

    /// C: ZSTD_ldm_generateSequences_internal. Returns the number of trailing literals.
    fn generate_sequences_internal(
        &mut self,
        raw: &mut RawSeqStore,
        params: &LdmParams,
        src: &[u8],
    ) -> Res<usize> {
        let istart = self.index_of(src);
        let LdmState {
            window,
            hash_table,
            bucket_offsets,
            ..
        } = self;
        let ext_dict = window.has_ext_dict();
        let min_match_length = params.min_match_length as usize;
        let ents_per_bucket = 1usize << params.bucket_size_log;
        let h_bits = params.hash_log - params.bucket_size_log;
        let dict_limit = window.dict_limit as usize;
        let lowest_index = if ext_dict {
            window.low_limit
        } else {
            window.dict_limit
        } as usize;
        let dict_start = lowest_index;
        let dict_end = dict_limit;
        let low_prefix = dict_limit;
        let iend = istart + src.len();
        let mut anchor = istart;
        let mut ip = istart;
        let pre = window.pre();
        let ext = window.extseg();

        if src.len() < min_match_length {
            return Ok(iend - anchor);
        }
        let mut hash_state = RollingHashState::new(params);
        hash_state.reset(src, min_match_length);
        ip += min_match_length;

        let mut splits: Vec<usize> = Vec::with_capacity(LDM_BATCH_SIZE);
        let mut candidates: Vec<(usize, usize, u32)> = Vec::with_capacity(LDM_BATCH_SIZE);
        // C: while (ip < ilimit) with ilimit = iend - HASH_READ_SIZE
        while ip + HASH_READ_SIZE < iend {
            splits.clear();
            let ilimit = iend - HASH_READ_SIZE;
            let hashed = hash_state.feed(&src[ip - istart..ilimit - istart], &mut splits);

            candidates.clear();
            for &sp in &splits {
                let split = ip + sp - min_match_length;
                let xxhash = xxh64(&src[split - istart..split - istart + min_match_length], 0);
                let hash = (xxhash & ((1u64 << h_bits) - 1)) as usize;
                candidates.push((split, hash, (xxhash >> 32) as u32));
            }

            for &(split, hash, checksum) in &candidates {
                let mut forward_match_length = 0usize;
                let mut backward_match_length = 0usize;
                let mut best_match_length = 0usize;
                let mut best_entry: Option<LdmEntry> = None;
                let new_entry = LdmEntry {
                    offset: split as u32,
                    checksum,
                };

                // A split point that would overlap the previous sequence is only registered.
                if split < anchor {
                    insert_entry(hash_table, bucket_offsets, hash, new_entry, params);
                    continue;
                }

                let bucket = hash << params.bucket_size_log;
                for k in 0..ents_per_bucket {
                    let cur = hash_table[bucket + k];
                    if cur.checksum != checksum || cur.offset as usize <= lowest_index {
                        continue;
                    }
                    let off = cur.offset as usize;
                    let (cur_forward, cur_backward) = if ext_dict {
                        let in_ext = off < dict_limit;
                        let mseg = if in_ext { &ext } else { &pre };
                        let match_end = if in_ext { dict_end } else { iend };
                        let low_match_ptr = if in_ext { dict_start } else { low_prefix };
                        let fwd =
                            count_2segments(&pre, split, mseg, off, iend, match_end, low_prefix);
                        if fwd < min_match_length {
                            continue;
                        }
                        let bwd = count_backwards_match_2segments(
                            &pre,
                            split,
                            anchor,
                            mseg,
                            off,
                            low_match_ptr,
                            &ext,
                            dict_start,
                            dict_end,
                        );
                        (fwd, bwd)
                    } else {
                        let fwd = count(&pre, split, &pre, off, iend);
                        if fwd < min_match_length {
                            continue;
                        }
                        let bwd = count_backwards_match(&pre, split, anchor, &pre, off, low_prefix);
                        (fwd, bwd)
                    };
                    let cur_total = cur_forward + cur_backward;
                    if cur_total > best_match_length {
                        best_match_length = cur_total;
                        forward_match_length = cur_forward;
                        backward_match_length = cur_backward;
                        best_entry = Some(cur);
                    }
                }

                // No match found -- insert an entry and process the next candidate.
                let best_entry = match best_entry {
                    None => {
                        insert_entry(hash_table, bucket_offsets, hash, new_entry, params);
                        continue;
                    }
                    Some(e) => e,
                };

                // Match found
                let offset = (split as u32).wrapping_sub(best_entry.offset);
                let m_length = forward_match_length + backward_match_length;
                {
                    // Out of sequence storage
                    if raw.size == raw.capacity {
                        return Err(ZErr::DstSizeTooSmall);
                    }
                    raw.seq[raw.size] = RawSeq {
                        lit_length: (split - backward_match_length - anchor) as u32,
                        match_length: m_length as u32,
                        offset,
                    };
                    raw.size += 1;
                }

                // Insert the current entry after the sequence is recorded (bestEntry is a copy
                // here, but keep C's order).
                insert_entry(hash_table, bucket_offsets, hash, new_entry, params);

                anchor = split + forward_match_length;

                // A match ending after the data already hashed is a repeating, overlapping
                // pattern: skip over it.
                if anchor > ip + hashed {
                    hash_state.reset(&src[anchor - min_match_length - istart..], min_match_length);
                    ip = anchor - hashed;
                    break;
                }
            }

            ip += hashed;
        }

        Ok(iend - anchor)
    }
}

/// C: ZSTD_ldm_insertEntry
#[inline]
fn insert_entry(
    hash_table: &mut [LdmEntry],
    bucket_offsets: &mut [u8],
    hash: usize,
    entry: LdmEntry,
    params: &LdmParams,
) {
    let offset = bucket_offsets[hash] as usize;
    hash_table[(hash << params.bucket_size_log) + offset] = entry;
    bucket_offsets[hash] = ((offset as u32 + 1) & ((1u32 << params.bucket_size_log) - 1)) as u8;
}

/// C: ZSTD_ldm_skipSequences. Must be called for data that is not passed to
/// [`block_compress_raw`].
pub fn skip_sequences(raw: &mut RawSeqStore, mut src_size: usize, min_match: u32) {
    while src_size > 0 && raw.pos < raw.size {
        let pos = raw.pos;
        if src_size <= raw.seq[pos].lit_length as usize {
            raw.seq[pos].lit_length -= src_size as u32;
            return;
        }
        src_size -= raw.seq[pos].lit_length as usize;
        raw.seq[pos].lit_length = 0;
        if src_size < raw.seq[pos].match_length as usize {
            raw.seq[pos].match_length -= src_size as u32;
            if raw.seq[pos].match_length < min_match {
                // The match is too short, omit it
                if raw.pos + 1 < raw.size {
                    let ml = raw.seq[pos].match_length;
                    raw.seq[pos + 1].lit_length += ml;
                }
                raw.pos += 1;
            }
            return;
        }
        src_size -= raw.seq[pos].match_length as usize;
        raw.seq[pos].match_length = 0;
        raw.pos += 1;
    }
}

/// C: maybeSplitSequence
fn maybe_split_sequence(raw: &mut RawSeqStore, remaining: u32, min_match: u32) -> RawSeq {
    let mut sequence = raw.seq[raw.pos];
    // Likely: No partial sequence
    if remaining >= sequence.lit_length + sequence.match_length {
        raw.pos += 1;
        return sequence;
    }
    // Cut the sequence short (offset == 0 ==> rest is literals).
    if remaining <= sequence.lit_length {
        sequence.offset = 0;
    } else if remaining < sequence.lit_length + sequence.match_length {
        sequence.match_length = remaining - sequence.lit_length;
        if sequence.match_length < min_match {
            sequence.offset = 0;
        }
    }
    // Skip past `remaining` bytes for the future sequences.
    skip_sequences(raw, remaining as usize, min_match);
    sequence
}

/// C: ZSTD_ldm_skipRawSeqStoreBytes
pub fn skip_raw_seq_store_bytes(raw: &mut RawSeqStore, nb_bytes: usize) {
    let mut curr_pos = (raw.pos_in_sequence + nb_bytes) as u32;
    while curr_pos != 0 && raw.pos < raw.size {
        let curr_seq = raw.seq[raw.pos];
        let l = curr_seq.lit_length + curr_seq.match_length;
        if curr_pos >= l {
            curr_pos -= l;
            raw.pos += 1;
        } else {
            raw.pos_in_sequence = curr_pos as usize;
            break;
        }
    }
    if curr_pos == 0 || raw.pos == raw.size {
        raw.pos_in_sequence = 0;
    }
}

/// C: ZSTD_ldm_limitTableUpdate
fn limit_table_update(ms: &mut MatchState, anchor_idx: usize) {
    let curr = anchor_idx as u32;
    if curr > ms.next_to_update.wrapping_add(1024) {
        ms.next_to_update =
            curr.wrapping_sub(512.min(curr.wrapping_sub(ms.next_to_update).wrapping_sub(1024)));
    }
}

/// C: ZSTD_ldm_fillFastTables. Needs `dfast::fill_double_hash_table(ms, end_idx, Dtlm, TableFillPurpose)`
/// (C: ZSTD_fillDoubleHashTable) from the double-fast port.
fn fill_fast_tables(ms: &mut MatchState, end_idx: usize) {
    // C iterates `ip + fillStep < (end - HASH_READ_SIZE) + 2` on pointers; with indexes the
    // subtraction would wrap for `end < HASH_READ_SIZE`, so skip the (empty) fill explicitly.
    if ms.next_to_update as usize + HASH_READ_SIZE + 1 >= end_idx {
        return;
    }
    match ms.cp().strategy {
        Strategy::Fast => {
            super::fast::fill_hash_table(ms, end_idx, Dtlm::Fast, TableFillPurpose::ForCCtx)
        }
        Strategy::DFast => {
            super::dfast::fill_double_hash_table(ms, end_idx, Dtlm::Fast, TableFillPurpose::ForCCtx)
        }
        _ => {}
    }
}

/// Block compressor callback: `(ms, seq_store, rep, ip_index, length) -> last literals size`
/// (C: ZSTD_blockCompressor already selected for the strategy/row/dictMode of `ms`).
pub type BlockCompressor<'a> =
    dyn FnMut(&mut MatchState, &mut SeqStore, &mut [u32; 3], usize, usize) -> usize + 'a;

/// C: ZSTD_ldm_blockCompress. `src_idx` is the index of `src[0]` in the match state window
/// (`src - ms->window.base`); `src` is the block.
pub fn block_compress_raw(
    raw: &mut RawSeqStore,
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    compressor: &mut BlockCompressor,
    src_idx: usize,
    src: &[u8],
) -> usize {
    let min_match = ms.cp().min_match;
    let src_size = src.len();
    let istart = src_idx;
    let iend = istart + src_size;
    let mut ip = istart;

    // If using opt parser, use LDMs only as candidates rather than always accepting them
    if ms.cp().strategy >= Strategy::BtOpt {
        ms.ldm_seq_store = Some(std::mem::take(raw));
        let last_ll_size = compressor(ms, seq, rep, src_idx, src_size);
        *raw = ms.ldm_seq_store.take().unwrap();
        skip_raw_seq_store_bytes(raw, src_size);
        return last_ll_size;
    }

    // Loop through each sequence and apply the block compressor to the literals
    while raw.pos < raw.size && ip < iend {
        // maybeSplitSequence updates raw.pos
        let sequence = maybe_split_sequence(raw, (iend - ip) as u32, min_match);
        // End signal
        if sequence.offset == 0 {
            break;
        }
        // Fill tables for block compressor
        limit_table_update(ms, ip);
        fill_fast_tables(ms, ip);
        // Run the block compressor
        let new_lit_length = compressor(ms, seq, rep, ip, sequence.lit_length as usize);
        ip += sequence.lit_length as usize;
        // Update the repcodes
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = sequence.offset;
        // Store the sequence
        let lits = &src[ip - new_lit_length - istart..ip - istart];
        seq.store_seq(
            lits,
            offset_to_offbase(sequence.offset),
            sequence.match_length as usize,
        );
        ip += sequence.match_length as usize;
    }
    // Fill the tables for the block compressor
    limit_table_update(ms, ip);
    fill_fast_tables(ms, ip);
    // Compress the last literals
    compressor(ms, seq, rep, ip, iend - ip)
}

/// Replaces the LDM branch of C ZSTD_buildSeqStore:
/// `ZSTD_ldm_generateSequences(&zc->ldmState, &ldmSeqStore, &appliedParams.ldmParams, src, srcSize)`
/// followed by `ZSTD_ldm_blockCompress(&ldmSeqStore, ms, &zc->seqStore, nextCBlock->rep, ...)`.
///
/// Preconditions: `src` (the block) was already passed to [`LdmState::window_update`] (as part of
/// the whole `ZSTD_compressContinue_internal` input, like C); `ldm_params` is the adjusted applied
/// LDM params; `src_idx` is the index of `src[0]` in `ms.window`. Returns the last-literals size.
#[allow(clippy::too_many_arguments)]
pub fn block_compress(
    ms: &mut MatchState,
    ldm: &mut LdmState,
    ldm_params: &LdmParams,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    compressor: &mut BlockCompressor,
    src_idx: usize,
    src: &[u8],
) -> Res<usize> {
    let mut raw = RawSeqStore {
        seq: std::mem::take(&mut ldm.seq_buf),
        pos: 0,
        pos_in_sequence: 0,
        size: 0,
        capacity: ldm.max_nb_seq,
    };
    let res = ldm.generate_sequences(&mut raw, ldm_params, src);
    let out = match res {
        Ok(()) => Ok(block_compress_raw(
            &mut raw, ms, seq, rep, compressor, src_idx, src,
        )),
        Err(e) => Err(e),
    };
    ldm.seq_buf = std::mem::take(&mut raw.seq);
    out
}

/// C: ZSTD_ldm_gearTab (zstd_ldm_geartab.h)
static LDM_GEAR_TAB: [u64; 256] = [
    0xf5b8f72c5f77775c,
    0x84935f266b7ac412,
    0xb647ada9ca730ccc,
    0xb065bb4b114fb1de,
    0x34584e7e8c3a9fd0,
    0x4e97e17c6ae26b05,
    0x3a03d743bc99a604,
    0xcecd042422c4044f,
    0x76de76c58524259e,
    0x9c8528f65badeaca,
    0x86563706e2097529,
    0x2902475fa375d889,
    0xafb32a9739a5ebe6,
    0xce2714da3883e639,
    0x21eaf821722e69e,
    0x37b628620b628,
    0x49a8d455d88caf5,
    0x8556d711e6958140,
    0x4f7ae74fc605c1f,
    0x829f0c3468bd3a20,
    0x4ffdc885c625179e,
    0x8473de048a3daf1b,
    0x51008822b05646b2,
    0x69d75d12b2d1cc5f,
    0x8c9d4a19159154bc,
    0xc3cc10f4abbd4003,
    0xd06ddc1cecb97391,
    0xbe48e6e7ed80302e,
    0x3481db31cee03547,
    0xacc3f67cdaa1d210,
    0x65cb771d8c7f96cc,
    0x8eb27177055723dd,
    0xc789950d44cd94be,
    0x934feadc3700b12b,
    0x5e485f11edbdf182,
    0x1e2e2a46fd64767a,
    0x2969ca71d82efa7c,
    0x9d46e9935ebbba2e,
    0xe056b67e05e6822b,
    0x94d73f55739d03a0,
    0xcd7010bdb69b5a03,
    0x455ef9fcd79b82f4,
    0x869cb54a8749c161,
    0x38d1a4fa6185d225,
    0xb475166f94bbe9bb,
    0xa4143548720959f1,
    0x7aed4780ba6b26ba,
    0xd0ce264439e02312,
    0x84366d746078d508,
    0xa8ce973c72ed17be,
    0x21c323a29a430b01,
    0x9962d617e3af80ee,
    0xab0ce91d9c8cf75b,
    0x530e8ee6d19a4dbc,
    0x2ef68c0cf53f5d72,
    0xc03a681640a85506,
    0x496e4e9f9c310967,
    0x78580472b59b14a0,
    0x273824c23b388577,
    0x66bf923ad45cb553,
    0x47ae1a5a2492ba86,
    0x35e304569e229659,
    0x4765182a46870b6f,
    0x6cbab625e9099412,
    0xddac9a2e598522c1,
    0x7172086e666624f2,
    0xdf5003ca503b7837,
    0x88c0c1db78563d09,
    0x58d51865acfc289d,
    0x177671aec65224f1,
    0xfb79d8a241e967d7,
    0x2be1e101cad9a49a,
    0x6625682f6e29186b,
    0x399553457ac06e50,
    0x35dffb4c23abb74,
    0x429db2591f54aade,
    0xc52802a8037d1009,
    0x6acb27381f0b25f3,
    0xf45e2551ee4f823b,
    0x8b0ea2d99580c2f7,
    0x3bed519cbcb4e1e1,
    0xff452823dbb010a,
    0x9d42ed614f3dd267,
    0x5b9313c06257c57b,
    0xa114b8008b5e1442,
    0xc1fe311c11c13d4b,
    0x66e8763ea34c5568,
    0x8b982af1c262f05d,
    0xee8876faaa75fbb7,
    0x8a62a4d0d172bb2a,
    0xc13d94a3b7449a97,
    0x6dbbba9dc15d037c,
    0xc786101f1d92e0f1,
    0xd78681a907a0b79b,
    0xf61aaf2962c9abb9,
    0x2cfd16fcd3cb7ad9,
    0x868c5b6744624d21,
    0x25e650899c74ddd7,
    0xba042af4a7c37463,
    0x4eb1a539465a3eca,
    0xbe09dbf03b05d5ca,
    0x774e5a362b5472ba,
    0x47a1221229d183cd,
    0x504b0ca18ef5a2df,
    0xdffbdfbde2456eb9,
    0x46cd2b2fbee34634,
    0xf2aef8fe819d98c3,
    0x357f5276d4599d61,
    0x24a5483879c453e3,
    0x88026889192b4b9,
    0x28da96671782dbec,
    0x4ef37c40588e9aaa,
    0x8837b90651bc9fb3,
    0xc164f741d3f0e5d6,
    0xbc135a0a704b70ba,
    0x69cd868f7622ada,
    0xbc37ba89e0b9c0ab,
    0x47c14a01323552f6,
    0x4f00794bacee98bb,
    0x7107de7d637a69d5,
    0x88af793bb6f2255e,
    0xf3c6466b8799b598,
    0xc288c616aa7f3b59,
    0x81ca63cf42fca3fd,
    0x88d85ace36a2674b,
    0xd056bd3792389e7,
    0xe55c396c4e9dd32d,
    0xbefb504571e6c0a6,
    0x96ab32115e91e8cc,
    0xbf8acb18de8f38d1,
    0x66dae58801672606,
    0x833b6017872317fb,
    0xb87c16f2d1c92864,
    0xdb766a74e58b669c,
    0x89659f85c61417be,
    0xc8daad856011ea0c,
    0x76a4b565b6fe7eae,
    0xa469d085f6237312,
    0xaaf0365683a3e96c,
    0x4dbb746f8424f7b8,
    0x638755af4e4acc1,
    0x3d7807f5bde64486,
    0x17be6d8f5bbb7639,
    0x903f0cd44dc35dc,
    0x67b672eafdf1196c,
    0xa676ff93ed4c82f1,
    0x521d1004c5053d9d,
    0x37ba9ad09ccc9202,
    0x84e54d297aacfb51,
    0xa0b4b776a143445,
    0x820d471e20b348e,
    0x1874383cb83d46dc,
    0x97edeec7a1efe11c,
    0xb330e50b1bdc42aa,
    0x1dd91955ce70e032,
    0xa514cdb88f2939d5,
    0x2791233fd90db9d3,
    0x7b670a4cc50f7a9b,
    0x77c07d2a05c6dfa5,
    0xe3778b6646d0a6fa,
    0xb39c8eda47b56749,
    0x933ed448addbef28,
    0xaf846af6ab7d0bf4,
    0xe5af208eb666e49,
    0x5e6622f73534cd6a,
    0x297daeca42ef5b6e,
    0x862daef3d35539a6,
    0xe68722498f8e1ea9,
    0x981c53093dc0d572,
    0xfa09b0bfbf86fbf5,
    0x30b1e96166219f15,
    0x70e7d466bdc4fb83,
    0x5a66736e35f2a8e9,
    0xcddb59d2b7c1baef,
    0xd6c7d247d26d8996,
    0xea4e39eac8de1ba3,
    0x539c8bb19fa3aff2,
    0x9f90e4c5fd508d8,
    0xa34e5956fbaf3385,
    0x2e2f8e151d3ef375,
    0x173691e9b83faec1,
    0xb85a8d56bf016379,
    0x8382381267408ae3,
    0xb90f901bbdc0096d,
    0x7c6ad32933bcec65,
    0x76bb5e2f2c8ad595,
    0x390f851a6cf46d28,
    0xc3e6064da1c2da72,
    0xc52a0c101cfa5389,
    0xd78eaf84a3fbc530,
    0x3781b9e2288b997e,
    0x73c2f6dea83d05c4,
    0x4228e364c5b5ed7,
    0x9d7a3edf0da43911,
    0x8edcfeda24686756,
    0x5e7667a7b7a9b3a1,
    0x4c4f389fa143791d,
    0xb08bc1023da7cddc,
    0x7ab4be3ae529b1cc,
    0x754e6132dbe74ff9,
    0x71635442a839df45,
    0x2f6fb1643fbe52de,
    0x961e0a42cf7a8177,
    0xf3b45d83d89ef2ea,
    0xee3de4cf4a6e3e9b,
    0xcd6848542c3295e7,
    0xe4cee1664c78662f,
    0x9947548b474c68c4,
    0x25d73777a5ed8b0b,
    0xc915b1d636b7fc,
    0x21c2ba75d9b0d2da,
    0x5f6b5dcf608a64a1,
    0xdcf333255ff9570c,
    0x633b922418ced4ee,
    0xc136dde0b004b34a,
    0x58cc83b05d4b2f5a,
    0x5eb424dda28e42d2,
    0x62df47369739cd98,
    0xb4e0b42485e4ce17,
    0x16e1f0c1f9a8d1e7,
    0x8ec3916707560ebf,
    0x62ba6e2df2cc9db3,
    0xcbf9f4ff77d83a16,
    0x78d9d7d07d2bbcc4,
    0xef554ce1e02c41f4,
    0x8d7581127eccf94d,
    0xa9b53336cb3c8a05,
    0x38c42c0bf45c4f91,
    0x640893cdf4488863,
    0x80ec34bc575ea568,
    0x39f324f5b48eaa40,
    0xe9d9ed1f8eff527f,
    0x9224fc058cc5a214,
    0xbaba00b04cfe7741,
    0x309a9f120fcf52af,
    0xa558f3ec65626212,
    0x424bec8b7adabe2f,
    0x41622513a6aea433,
    0xb88da2d5324ca798,
    0xd287733b245528a4,
    0x9a44697e6d68aec3,
    0x7b1093be2f49bb28,
    0x50bbec632e3d8aad,
    0x6cd90723e1ea8283,
    0x897b9e7431b02bf3,
    0x219efdcb338a7047,
    0x3b0311f0a27c0656,
    0xdb17bf91c0db96e7,
    0x8cd4fd6b4e85a5b2,
    0xfab071054ba6409d,
    0x40d6fe831fa9dfd9,
    0xaf358debad7d791e,
    0xeb8d0e25a65e3e58,
    0xbbcbd3df14e08580,
    0xcf751f27ecdab2b,
    0x2b4da14f2613d8f4,
];
