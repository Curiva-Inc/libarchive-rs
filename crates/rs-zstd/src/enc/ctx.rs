//! Compression context. C: zstd_compress.c (CCtx, frame/block driver, streaming).

use super::cdict::CDict;
use super::entropy::*;
use super::fast;
use super::params::*;
use super::seqstore::*;
use super::sequences::{FseRepeat, SeqDef};
use super::util::*;
use super::window::*;
use super::{Res, Strategy, ZErr};
use crate::common::consts::*;
use crate::common::xxhash64::Xxh64;
use std::sync::Arc;

pub const ZSTD_USE_CDICT_PARAMS_SRCSIZE_CUTOFF: u64 = 128 << 10;
pub const ZSTD_USE_CDICT_PARAMS_DICTSIZE_MULTIPLIER: u64 = 6;

pub const MIN_SEQUENCES_BLOCK_SPLITTING: usize = 300;
pub const ZSTD_MAX_NB_BLOCK_SPLITS: usize = 196;
const RLE_MAX_LENGTH: usize = 25;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CompressionStage {
    Created,
    Init,
    Ongoing,
    Ending,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamStage {
    Init,
    Load,
    Flush,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EndOp {
    Continue = 0,
    Flush = 1,
    End = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BufferedPolicy {
    NotBuffered,
    Buffered,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DictContentType {
    Auto = 0,
    RawContent = 1,
    FullDict = 2,
}

/// `ZSTD_compressBound`.
pub fn compress_bound(src_size: usize) -> usize {
    let max_input: u64 = 0xFF00_FF00_FF00_FF00;
    if src_size as u64 >= max_input {
        return 0;
    }
    src_size
        + (src_size >> 8)
        + if src_size < (128 << 10) {
            ((128usize << 10) - src_size) >> 11
        } else {
            0
        }
}

/// C: ZSTD_isRLE
fn is_rle(src: &[u8]) -> bool {
    let v = src[0];
    src.iter().all(|&b| b == v)
}

/// C: ZSTD_noCompressBlock
pub fn no_compress_block(dst: &mut [u8], src: &[u8], last_block: bool) -> Res<usize> {
    let hdr = last_block as u32 + ((BlockType::Raw as u32) << 1) + ((src.len() as u32) << 3);
    if src.len() + ZSTD_BLOCKHEADERSIZE > dst.len() {
        return Err(ZErr::DstSizeTooSmall);
    }
    wr24(dst, 0, hdr);
    dst[3..3 + src.len()].copy_from_slice(src);
    Ok(ZSTD_BLOCKHEADERSIZE + src.len())
}

/// C: ZSTD_rleCompressBlock
pub fn rle_compress_block(dst: &mut [u8], b: u8, src_size: usize, last_block: bool) -> Res<usize> {
    let hdr = last_block as u32 + ((BlockType::Rle as u32) << 1) + ((src_size as u32) << 3);
    if dst.len() < 4 {
        return Err(ZErr::DstSizeTooSmall);
    }
    wr24(dst, 0, hdr);
    dst[3] = b;
    Ok(4)
}

fn write_block_header(dst: &mut [u8], c_size: usize, block_size: usize, last_block: bool) {
    let hdr = if c_size == 1 {
        last_block as u32 + ((BlockType::Rle as u32) << 1) + ((block_size as u32) << 3)
    } else {
        last_block as u32 + ((BlockType::Compressed as u32) << 1) + ((c_size as u32) << 3)
    };
    wr24(dst, 0, hdr);
}

/// C: ZSTD_CCtxParams_init_internal + stream init resolution.
pub fn resolve_params(base: &CCtxParams, c: CParams, level: i32) -> AppliedParams {
    let mut ldm = base.ldm_params;
    ldm.enable_ldm = resolve_enable_ldm(ldm.enable_ldm, &c);
    AppliedParams {
        format: base.format,
        c_params: c,
        f_params: base.f_params,
        compression_level: level,
        force_window: base.force_window,
        target_cblock_size: base.target_cblock_size,
        literal_compression_mode: base.literal_compression_mode,
        ldm_params: ldm,
        attach_dict_pref: base.attach_dict_pref,
        use_block_splitter: resolve_block_splitter_mode(base.use_block_splitter, &c),
        use_row_match_finder: resolve_row_match_finder_mode(base.use_row_match_finder, &c),
        max_block_size: resolve_max_block_size(base.max_block_size),
        in_buffer_mode: base.in_buffer_mode,
        out_buffer_mode: base.out_buffer_mode,
        deterministic_ref_prefix: base.deterministic_ref_prefix,
        prefetch_cdict_tables: base.prefetch_cdict_tables,
        enable_dedicated_dict_search: base.enable_dedicated_dict_search,
        search_for_external_repcodes: resolve_external_repcode_search(
            base.search_for_external_repcodes,
            level,
        ),
        validate_sequences: base.validate_sequences,
    }
}

/// C: ZSTD_reduceTable_internal
fn reduce_table(table: &mut [u32], size: usize, reducer_value: u32, preserve_mark: bool) {
    let reducer_threshold = reducer_value.wrapping_add(WINDOW_START_INDEX);
    for cell in table[..size].iter_mut() {
        if preserve_mark && *cell == DUBT_UNSORTED_MARK {
            continue;
        } else if *cell < reducer_threshold {
            *cell = 0;
        } else {
            *cell -= reducer_value;
        }
    }
}

/// C: ZSTD_reduceIndex
fn reduce_index(ms: &mut MatchState, params: &AppliedParams, reducer_value: u32) {
    let c = &params.c_params;
    let h_size = 1usize << c.hash_log;
    reduce_table(&mut ms.hash_table, h_size, reducer_value, false);
    if allocate_chain_table(
        c.strategy,
        params.use_row_match_finder,
        ms.dedicated_dict_search,
    ) {
        let chain_size = 1usize << c.chain_log;
        reduce_table(
            &mut ms.chain_table,
            chain_size,
            reducer_value,
            c.strategy == Strategy::BtLazy2,
        );
    }
    if ms.hash_log3 != 0 {
        let h3 = 1usize << ms.hash_log3;
        reduce_table(&mut ms.hash_table3, h3, reducer_value, false);
    }
}

/// C: ZSTD_overflowCorrectIfNeeded (index form; `ip_idx`/`iend_idx` are window indexes).
pub(crate) fn overflow_correct_ms(
    ms: &mut MatchState,
    params: &AppliedParams,
    ip_idx: u32,
    iend_idx: u32,
) {
    let c = params.c_params;
    let cycle = cycle_log(c.chain_log, c.strategy);
    let max_dist = 1u32 << c.window_log;
    if ms.window.need_overflow_correction(iend_idx) {
        let correction = ms.window.correct_overflow(cycle, max_dist, ip_idx);
        reduce_index(ms, params, correction);
        if ms.next_to_update < correction {
            ms.next_to_update = 0;
        } else {
            ms.next_to_update -= correction;
        }
        ms.loaded_dict_end = 0;
        ms.dict_match_state = None;
    }
}

/// Simulated repcode state (C: repcodes_t).
type Rep = [u32; 3];

fn resolve_repcode_to_raw_offset(rep: &Rep, off_base: u32, ll0: u32) -> u32 {
    let adjusted = off_base - 1 + ll0;
    if adjusted == ZSTD_REP_NUM as u32 {
        return rep[0].wrapping_sub(1);
    }
    rep[adjusted as usize]
}

/// C: ZSTD_seqStore_resolveOffCodes
fn seq_store_resolve_off_codes(d_rep: &mut Rep, c_rep: &mut Rep, ss: &mut SeqStore, nb_seq: usize) {
    let long_lit_len_idx = if ss.long_length_type == LongLengthType::LiteralLength {
        ss.long_length_pos as usize
    } else {
        nb_seq
    };
    for idx in 0..nb_seq {
        let seq = &mut ss.sequences[idx];
        let ll0 = (seq.lit_length == 0 && idx != long_lit_len_idx) as u32;
        let off_base = seq.off_base;
        if (1..=3).contains(&off_base) {
            let d_raw = resolve_repcode_to_raw_offset(d_rep, off_base, ll0);
            let c_raw = resolve_repcode_to_raw_offset(c_rep, off_base, ll0);
            if d_raw != c_raw {
                seq.off_base = offset_to_offbase(c_raw);
            }
        }
        update_rep(d_rep, seq.off_base, ll0);
        update_rep(c_rep, off_base, ll0);
    }
}

/// C: ZSTD_deriveSeqStoreChunk (returns an owned chunk).
fn derive_seq_store_chunk(orig: &SeqStore, start: usize, end: usize) -> SeqStore {
    let nb = orig.sequences.len();
    let lit_start = if start > 0 {
        count_lit_range(orig, 0, start, orig.long_length_type, orig.long_length_pos)
    } else {
        0
    };
    let mut long_type = orig.long_length_type;
    let mut long_pos = orig.long_length_pos;
    if long_type != LongLengthType::None {
        if (long_pos as usize) < start || (long_pos as usize) > end {
            long_type = LongLengthType::None;
        } else {
            long_pos -= start as u32;
        }
    }
    let sequences = orig.sequences[start..end].to_vec();
    let lit = if end == nb {
        orig.lit[lit_start..].to_vec()
    } else {
        let mut tmp = SeqStore::new(0, 0);
        tmp.sequences = sequences.clone();
        tmp.long_length_type = long_type;
        tmp.long_length_pos = long_pos;
        let lb = tmp.count_literals_bytes();
        orig.lit[lit_start..lit_start + lb].to_vec()
    };
    SeqStore {
        sequences,
        lit,
        ll_code: Vec::new(),
        ml_code: Vec::new(),
        of_code: Vec::new(),
        max_nb_seq: orig.max_nb_seq,
        max_nb_lit: orig.max_nb_lit,
        long_length_type: long_type,
        long_length_pos: long_pos,
    }
}

fn count_lit_range(ss: &SeqStore, from: usize, to: usize, lt: LongLengthType, lp: u32) -> usize {
    let mut n = 0usize;
    for i in from..to {
        n += ss.sequences[i].lit_length as usize;
        if i as u32 == lp && lt == LongLengthType::LiteralLength {
            n += 0x10000;
        }
    }
    n
}

/// C: ZSTD_compressSeqStore_singleBlock
#[allow(clippy::too_many_arguments)]
fn compress_seq_store_single_block(
    prev: &mut CBlockState,
    next: &mut CBlockState,
    params: &AppliedParams,
    is_first_block: bool,
    seq: &mut SeqStore,
    d_rep: &mut Rep,
    c_rep: &mut Rep,
    dst: &mut [u8],
    src: &[u8],
    last_block: bool,
    is_partition: bool,
) -> Res<usize> {
    let d_rep_original = *d_rep;
    if is_partition {
        let nb = seq.sequences.len();
        seq_store_resolve_off_codes(d_rep, c_rep, seq, nb);
    }
    if dst.len() < ZSTD_BLOCKHEADERSIZE {
        return Err(ZErr::DstSizeTooSmall);
    }
    let src_size = src.len();
    let (hdr, body) = dst.split_at_mut(ZSTD_BLOCKHEADERSIZE);
    let _ = hdr;
    let mut c_seqs_size = entropy_compress_seq_store(
        seq,
        &prev.entropy,
        &mut next.entropy,
        params,
        body,
        src_size,
    )?;
    if !is_first_block && c_seqs_size < RLE_MAX_LENGTH && is_rle(src) {
        c_seqs_size = 1;
    }
    let c_size;
    if c_seqs_size == 0 {
        c_size = no_compress_block(dst, src, last_block)?;
        *d_rep = d_rep_original;
    } else if c_seqs_size == 1 {
        c_size = rle_compress_block(dst, src[0], src_size, last_block)?;
        *d_rep = d_rep_original;
    } else {
        std::mem::swap(prev, next);
        write_block_header(dst, c_seqs_size, src_size, last_block);
        c_size = ZSTD_BLOCKHEADERSIZE + c_seqs_size;
    }
    if prev.entropy.fse.offcode_repeat == FseRepeat::Valid {
        prev.entropy.fse.offcode_repeat = FseRepeat::Check;
    }
    Ok(c_size)
}

pub struct CCtx {
    pub requested: CCtxParams,
    pub applied: AppliedParams,
    pub(crate) stage: CompressionStage,
    pub dict_id: u32,
    pub dict_content_size: usize,
    pub(crate) block_size: usize,
    pub(crate) pledged_src_size_plus_one: u64,
    pub(crate) consumed_src_size: u64,
    pub(crate) produced_csize: u64,
    pub(crate) xxh: Xxh64,
    pub(crate) is_first_block: bool,
    pub(crate) initialized: bool,
    pub(crate) seq_store: SeqStore,
    pub(crate) ms: MatchState,
    pub(crate) prev_cblock: CBlockState,
    pub(crate) next_cblock: CBlockState,
    // streaming
    pub(crate) buffered_policy: BufferedPolicy,
    pub(crate) in_buff: Vec<u8>,
    pub(crate) in_buff_size: usize,
    pub(crate) in_to_compress: usize,
    pub(crate) in_buff_pos: usize,
    pub(crate) in_buff_target: usize,
    pub(crate) out_buff: Vec<u8>,
    pub(crate) out_buff_size: usize,
    pub(crate) out_buff_content_size: usize,
    pub(crate) out_buff_flushed_size: usize,
    pub(crate) stream_stage: StreamStage,
    pub(crate) frame_ended: bool,
    pub(crate) expected_in_buffer_addr: usize,
    pub(crate) expected_in_buffer_pos: usize,
    pub(crate) expected_in_buffer_size: usize,
    pub(crate) stable_in_not_consumed: usize,
    pub(crate) expected_out_buffer_size: usize,
    // dictionaries
    pub(crate) local_dict: Option<(Vec<u8>, DictContentType)>,
    pub(crate) local_cdict: Option<Arc<CDict>>,
    pub(crate) cdict: Option<Arc<CDict>>,
    pub(crate) prefix_dict: Option<(Vec<u8>, DictContentType)>,
    pub(crate) c_params_changed: bool,
    pub(crate) ldm: super::ldm::LdmState,
}

impl Default for CCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl CCtx {
    pub fn new() -> CCtx {
        let requested = CCtxParams::new(ZSTD_CLEVEL_DEFAULT);
        let c = get_cparams(ZSTD_CLEVEL_DEFAULT, 0, 0);
        let applied = resolve_params(&requested, c, ZSTD_CLEVEL_DEFAULT);
        CCtx {
            requested,
            applied,
            stage: CompressionStage::Created,
            dict_id: 0,
            dict_content_size: 0,
            block_size: 0,
            pledged_src_size_plus_one: 0,
            consumed_src_size: 0,
            produced_csize: 0,
            xxh: Xxh64::new(0),
            is_first_block: true,
            initialized: false,
            seq_store: SeqStore::new(0, 0),
            ms: MatchState::default(),
            prev_cblock: CBlockState::new(),
            next_cblock: CBlockState::new(),
            buffered_policy: BufferedPolicy::NotBuffered,
            in_buff: Vec::new(),
            in_buff_size: 0,
            in_to_compress: 0,
            in_buff_pos: 0,
            in_buff_target: 0,
            out_buff: Vec::new(),
            out_buff_size: 0,
            out_buff_content_size: 0,
            out_buff_flushed_size: 0,
            stream_stage: StreamStage::Init,
            frame_ended: false,
            expected_in_buffer_addr: 0,
            expected_in_buffer_pos: 0,
            expected_in_buffer_size: 0,
            stable_in_not_consumed: 0,
            expected_out_buffer_size: 0,
            local_dict: None,
            local_cdict: None,
            cdict: None,
            prefix_dict: None,
            c_params_changed: false,
            ldm: super::ldm::LdmState::new(),
        }
    }

    // -----------------------------------------------------------------
    // reset

    /// C: ZSTD_resetCCtx_internal
    fn reset_cctx_internal(
        &mut self,
        params: &AppliedParams,
        pledged_src_size: u64,
        _loaded_dict_size: usize,
        zbuff: BufferedPolicy,
    ) -> Res<()> {
        self.is_first_block = true;
        self.applied = params.clone();
        if self.applied.ldm_params.enable_ldm == ParamSwitch::Enable {
            let cp = self.applied.c_params;
            super::ldm::adjust_parameters(&mut self.applied.ldm_params, &cp);
        }
        let p = &self.applied;
        let window_size = (1usize << p.c_params.window_log)
            .min(pledged_src_size.min(usize::MAX as u64) as usize)
            .max(1);
        let block_size = p.max_block_size.min(window_size);
        let max_nb_seq = block_size / if p.c_params.min_match == 3 { 3 } else { 4 };
        let buff_out_size = if zbuff == BufferedPolicy::Buffered && p.out_buffer_mode == 0 {
            compress_bound(block_size) + 1
        } else {
            0
        };
        let buff_in_size = if zbuff == BufferedPolicy::Buffered && p.in_buffer_mode == 0 {
            window_size + block_size
        } else {
            0
        };
        self.pledged_src_size_plus_one = pledged_src_size.wrapping_add(1);
        self.consumed_src_size = 0;
        self.produced_csize = 0;
        if pledged_src_size == ZSTD_CONTENTSIZE_UNKNOWN {
            self.applied.f_params.content_size_flag = false;
        }
        self.block_size = block_size;
        let ldm_params = self.applied.ldm_params;
        self.ldm.reset(&ldm_params, block_size);
        self.xxh.reset(0);
        self.stage = CompressionStage::Init;
        self.dict_id = 0;
        self.dict_content_size = 0;
        self.prev_cblock.reset();
        let (c2, row2) = (self.applied.c_params, self.applied.use_row_match_finder);
        super::dict::reset_match_state(&mut self.ms, &c2, row2, super::dict::ResetTarget::CCtx);
        self.seq_store = SeqStore::new(max_nb_seq, block_size);
        self.buffered_policy = zbuff;
        self.in_buff_size = buff_in_size;
        self.in_buff = vec![0u8; buff_in_size];
        self.out_buff_size = buff_out_size;
        self.out_buff = vec![0u8; buff_out_size];
        self.initialized = true;
        Ok(())
    }

    // -----------------------------------------------------------------
    // block driver

    #[inline]
    fn addr_idx(&self, addr: usize) -> u32 {
        addr.wrapping_sub(self.ms.window.base) as u32
    }

    /// C: ZSTD_overflowCorrectIfNeeded
    fn overflow_correct_if_needed(&mut self, ip_addr: usize, iend_addr: usize) {
        let ip_idx = self.addr_idx(ip_addr);
        let iend_idx = self.addr_idx(iend_addr);
        let params = self.applied.clone();
        overflow_correct_ms(&mut self.ms, &params, ip_idx, iend_idx);
    }

    /// C: ZSTD_buildSeqStore. Returns true if the block should be compressed.
    fn build_seq_store(&mut self, src_idx: usize, blk: &[u8]) -> Res<bool> {
        let src_size = blk.len();
        if src_size < MIN_CBLOCK_SIZE + ZSTD_BLOCKHEADERSIZE + 1 + 1 {
            return Ok(false);
        }
        self.seq_store.reset();
        self.ms.opt.literal_compression_mode = self.applied.literal_compression_mode;
        {
            let curr = src_idx as u32;
            if curr > self.ms.next_to_update.wrapping_add(384) {
                let d = curr.wrapping_sub(self.ms.next_to_update).wrapping_sub(384);
                self.ms.next_to_update = curr.wrapping_sub(192.min(d));
            }
        }
        let dict_mode = self.ms.dict_mode();
        let dict_limit_before = self.ms.window.dict_limit;
        self.next_cblock.rep = self.prev_cblock.rep;
        let last_ll_size: usize;
        if self.applied.ldm_params.enable_ldm == ParamSwitch::Enable {
            let strategy = self.applied.c_params.strategy;
            let use_row = self.applied.use_row_match_finder;
            let prev = &self.prev_cblock.entropy;
            let mut comp = |ms: &mut MatchState,
                            seq: &mut SeqStore,
                            rep: &mut [u32; 3],
                            ip: usize,
                            len: usize|
             -> usize {
                let dm = ms.dict_mode();
                run_block_compressor(ms, seq, rep, prev, strategy, use_row, dm, ip, len)
                    .expect("block compressor")
            };
            last_ll_size = super::ldm::block_compress(
                &mut self.ms,
                &mut self.ldm,
                &self.applied.ldm_params,
                &mut self.seq_store,
                &mut self.next_cblock.rep,
                &mut comp,
                src_idx,
                blk,
            )?;
        } else {
            self.ms.ldm_seq_store = None;
            last_ll_size = run_block_compressor(
                &mut self.ms,
                &mut self.seq_store,
                &mut self.next_cblock.rep,
                &self.prev_cblock.entropy,
                self.applied.c_params.strategy,
                self.applied.use_row_match_finder,
                dict_mode,
                src_idx,
                src_size,
            )?;
        }
        {
            // btultra2 first-pass stats rebase the window (C: base -= srcSize); follow the block's index.
            let src_idx = src_idx
                .wrapping_add(self.ms.window.dict_limit.wrapping_sub(dict_limit_before) as usize);
            let start = src_idx + src_size - last_ll_size;
            let pre = self.ms.window.pre();
            let lits = pre.slice(start, last_ll_size);
            self.seq_store.store_last_literals(lits);
        }
        Ok(true)
    }

    /// C: ZSTD_compressBlock_internal
    fn compress_block_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        src_idx: usize,
        frame: bool,
    ) -> Res<usize> {
        let src_size = src.len();
        let mut c_size: Res<usize>;
        let compress = self.build_seq_store(src_idx, src)?;
        if !compress {
            c_size = Ok(0);
        } else {
            c_size = entropy_compress_seq_store(
                &mut self.seq_store,
                &self.prev_cblock.entropy,
                &mut self.next_cblock.entropy,
                &self.applied,
                dst,
                src_size,
            );
            if frame {
                if let Ok(cs) = c_size {
                    if !self.is_first_block && cs < RLE_MAX_LENGTH && is_rle(src) {
                        c_size = Ok(1);
                        dst[0] = src[0];
                    }
                }
            }
        }
        if let Ok(cs) = c_size {
            if cs > 1 {
                std::mem::swap(&mut self.prev_cblock, &mut self.next_cblock);
            }
        }
        if self.prev_cblock.entropy.fse.offcode_repeat == FseRepeat::Valid {
            self.prev_cblock.entropy.fse.offcode_repeat = FseRepeat::Check;
        }
        c_size
    }

    /// C: ZSTD_deriveBlockSplitsHelper
    fn derive_block_splits_helper(&mut self, splits: &mut Vec<u32>, start: usize, end: usize) {
        let mid = (start + end) / 2;
        if end - start < MIN_SEQUENCES_BLOCK_SPLITTING || splits.len() >= ZSTD_MAX_NB_BLOCK_SPLITS {
            return;
        }
        let mut full = derive_seq_store_chunk(&self.seq_store, start, end);
        let mut first = derive_seq_store_chunk(&self.seq_store, start, mid);
        let mut second = derive_seq_store_chunk(&self.seq_store, mid, end);
        let mut meta = EntropyCTablesMetadata::default();
        let mut est = |ss: &mut SeqStore, s: &mut CCtx| {
            build_entropy_statistics_and_estimate_sub_block_size(
                ss,
                &s.prev_cblock.entropy,
                &mut s.next_cblock.entropy,
                &s.applied,
                &mut meta,
            )
        };
        let e_orig = est(&mut full, self);
        let e_first = est(&mut first, self);
        let e_second = est(&mut second, self);
        let (e_orig, e_first, e_second) = match (e_orig, e_first, e_second) {
            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
            _ => return,
        };
        if e_first + e_second < e_orig {
            self.derive_block_splits_helper(splits, start, mid);
            splits.push(mid as u32);
            self.derive_block_splits_helper(splits, mid, end);
        }
    }

    /// C: ZSTD_deriveBlockSplits. Returns the split locations (last element = nbSeq).
    fn derive_block_splits(&mut self, nb_seq: usize) -> Vec<u32> {
        let mut splits: Vec<u32> = Vec::new();
        if nb_seq <= 4 {
            return splits;
        }
        self.derive_block_splits_helper(&mut splits, 0, nb_seq);
        splits.push(nb_seq as u32);
        splits
    }

    /// C: ZSTD_compressBlock_splitBlock_internal
    fn compress_block_split_block_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        last_block: bool,
        nb_seq: usize,
    ) -> Res<usize> {
        let block_size = src.len();
        let partitions = self.derive_block_splits(nb_seq);
        let num_splits = if partitions.is_empty() {
            0
        } else {
            partitions.len() - 1
        };
        let mut d_rep: Rep = self.prev_cblock.rep;
        let mut c_rep: Rep = self.prev_cblock.rep;
        if num_splits == 0 {
            let mut ss = std::mem::replace(&mut self.seq_store, SeqStore::new(0, 0));
            let r = compress_seq_store_single_block(
                &mut self.prev_cblock,
                &mut self.next_cblock,
                &self.applied,
                self.is_first_block,
                &mut ss,
                &mut d_rep,
                &mut c_rep,
                dst,
                src,
                last_block,
                false,
            );
            self.seq_store = ss;
            return r;
        }
        let mut c_size = 0usize;
        let mut ip = 0usize;
        let mut op = 0usize;
        let mut src_bytes_total = 0usize;
        let mut curr = derive_seq_store_chunk(&self.seq_store, 0, partitions[0] as usize);
        for i in 0..=num_splits {
            let last_partition = i == num_splits;
            let mut last_block_entire_src = false;
            let mut src_bytes = curr.count_literals_bytes() + curr.count_match_bytes();
            src_bytes_total += src_bytes;
            let next_chunk;
            if last_partition {
                src_bytes += block_size - src_bytes_total;
                last_block_entire_src = last_block;
                next_chunk = None;
            } else {
                next_chunk = Some(derive_seq_store_chunk(
                    &self.seq_store,
                    partitions[i] as usize,
                    partitions[i + 1] as usize,
                ));
            }
            let c_chunk = compress_seq_store_single_block(
                &mut self.prev_cblock,
                &mut self.next_cblock,
                &self.applied,
                self.is_first_block,
                &mut curr,
                &mut d_rep,
                &mut c_rep,
                &mut dst[op..],
                &src[ip..ip + src_bytes],
                last_block_entire_src,
                true,
            )?;
            ip += src_bytes;
            op += c_chunk;
            c_size += c_chunk;
            if let Some(n) = next_chunk {
                curr = n;
            }
        }
        self.prev_cblock.rep = d_rep;
        Ok(c_size)
    }

    /// C: ZSTD_compressBlock_splitBlock
    fn compress_block_split_block(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        src_idx: usize,
        last_block: bool,
    ) -> Res<usize> {
        let compress = self.build_seq_store(src_idx, src)?;
        if !compress {
            if self.prev_cblock.entropy.fse.offcode_repeat == FseRepeat::Valid {
                self.prev_cblock.entropy.fse.offcode_repeat = FseRepeat::Check;
            }
            return no_compress_block(dst, src, last_block);
        }
        let nb_seq = self.seq_store.sequences.len();
        self.compress_block_split_block_internal(dst, src, last_block, nb_seq)
    }

    /// C: ZSTD_compress_frameChunk
    fn compress_frame_chunk(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        last_frame_chunk: bool,
    ) -> Res<usize> {
        let mut block_size = self.block_size;
        let mut remaining = src.len();
        let mut ip = 0usize;
        let mut op = 0usize;
        let max_dist = 1u32 << self.applied.c_params.window_log;
        if self.applied.f_params.checksum_flag && !src.is_empty() {
            self.xxh.update(src);
        }
        while remaining > 0 {
            let last_block = last_frame_chunk && block_size >= remaining;
            if dst.len() - op < ZSTD_BLOCKHEADERSIZE + MIN_CBLOCK_SIZE + 1 {
                return Err(ZErr::DstSizeTooSmall);
            }
            if remaining < block_size {
                block_size = remaining;
            }
            let ip_addr = src.as_ptr() as usize + ip;
            self.overflow_correct_if_needed(ip_addr, ip_addr + block_size);
            // ZSTD_checkDictValidity
            {
                let block_end_idx = self.addr_idx(ip_addr + block_size);
                let lde = self.ms.loaded_dict_end;
                if block_end_idx > lde.wrapping_add(max_dist) || lde != self.ms.window.dict_limit {
                    self.ms.loaded_dict_end = 0;
                    self.ms.dict_match_state = None;
                }
            }
            // ZSTD_window_enforceMaxDist
            {
                let block_start_idx = self.addr_idx(ip_addr);
                let lde = self.ms.loaded_dict_end;
                if self
                    .ms
                    .window
                    .enforce_max_dist(block_start_idx, max_dist, lde)
                {
                    self.ms.loaded_dict_end = 0;
                    self.ms.dict_match_state = None;
                }
            }
            if self.ms.next_to_update < self.ms.window.low_limit {
                self.ms.next_to_update = self.ms.window.low_limit;
            }
            let src_idx = self.addr_idx(ip_addr) as usize;
            let blk = &src[ip..ip + block_size];
            let c_size: usize;
            if self.applied.target_cblock_size != 0 {
                return Err(ZErr::ParameterUnsupported);
            } else if self.applied.use_block_splitter == ParamSwitch::Enable {
                c_size =
                    self.compress_block_split_block(&mut dst[op..], blk, src_idx, last_block)?;
            } else {
                let cs = self.compress_block_internal(
                    &mut dst[op + ZSTD_BLOCKHEADERSIZE..],
                    blk,
                    src_idx,
                    true,
                )?;
                if cs == 0 {
                    c_size = no_compress_block(&mut dst[op..], blk, last_block)?;
                } else {
                    write_block_header(&mut dst[op..], cs, block_size, last_block);
                    c_size = cs + ZSTD_BLOCKHEADERSIZE;
                }
            }
            ip += block_size;
            remaining -= block_size;
            op += c_size;
            self.is_first_block = false;
            self.ms.window.trim();
        }
        if last_frame_chunk && op > 0 {
            self.stage = CompressionStage::Ending;
        }
        Ok(op)
    }

    /// C: ZSTD_writeFrameHeader
    fn write_frame_header(
        dst: &mut [u8],
        params: &AppliedParams,
        pledged_src_size: u64,
        dict_id: u32,
    ) -> Res<usize> {
        let dict_id_size_code_length =
            (dict_id > 0) as u32 + (dict_id >= 256) as u32 + (dict_id >= 65536) as u32;
        let dict_id_size_code = if params.f_params.no_dict_id_flag {
            0
        } else {
            dict_id_size_code_length
        };
        let checksum_flag = params.f_params.checksum_flag as u32;
        let window_size = 1u64 << params.c_params.window_log;
        let single_segment = params.f_params.content_size_flag && window_size >= pledged_src_size;
        let window_log_byte =
            ((params.c_params.window_log - ZSTD_WINDOWLOG_ABSOLUTEMIN) << 3) as u8;
        let fcs_code = if params.f_params.content_size_flag {
            (pledged_src_size >= 256) as u32
                + (pledged_src_size >= 65536 + 256) as u32
                + (pledged_src_size >= 0xFFFF_FFFF) as u32
        } else {
            0
        };
        let fhd = (dict_id_size_code
            + (checksum_flag << 2)
            + ((single_segment as u32) << 5)
            + (fcs_code << 6)) as u8;
        if dst.len() < ZSTD_FRAMEHEADERSIZE_MAX {
            return Err(ZErr::DstSizeTooSmall);
        }
        let mut pos = 0usize;
        if params.format == FormatE::Zstd1 {
            wr32(dst, 0, ZSTD_MAGICNUMBER);
            pos = 4;
        }
        dst[pos] = fhd;
        pos += 1;
        if !single_segment {
            dst[pos] = window_log_byte;
            pos += 1;
        }
        match dict_id_size_code {
            1 => {
                dst[pos] = dict_id as u8;
                pos += 1;
            }
            2 => {
                wr16(dst, pos, dict_id as u16);
                pos += 2;
            }
            3 => {
                wr32(dst, pos, dict_id);
                pos += 4;
            }
            _ => {}
        }
        match fcs_code {
            0 => {
                if single_segment {
                    dst[pos] = pledged_src_size as u8;
                    pos += 1;
                }
            }
            1 => {
                wr16(dst, pos, (pledged_src_size - 256) as u16);
                pos += 2;
            }
            2 => {
                wr32(dst, pos, pledged_src_size as u32);
                pos += 4;
            }
            _ => {
                wr64(dst, pos, pledged_src_size);
                pos += 8;
            }
        }
        Ok(pos)
    }

    /// C: ZSTD_compressContinue_internal (frame mode)
    fn compress_continue_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        last_frame_chunk: bool,
    ) -> Res<usize> {
        if self.stage == CompressionStage::Created {
            return Err(ZErr::StageWrong);
        }
        let mut fh_size = 0usize;
        let mut dst = dst;
        if self.stage == CompressionStage::Init {
            fh_size = Self::write_frame_header(
                dst,
                &self.applied,
                self.pledged_src_size_plus_one.wrapping_sub(1),
                self.dict_id,
            )?;
            dst = &mut dst[fh_size..];
            self.stage = CompressionStage::Ongoing;
        }
        if src.is_empty() {
            return Ok(fh_size);
        }
        {
            let force = self.ms.force_non_contiguous;
            if !self.ms.window.update(src, force) {
                self.ms.force_non_contiguous = false;
                self.ms.next_to_update = self.ms.window.dict_limit;
            }
        }
        if self.applied.ldm_params.enable_ldm == ParamSwitch::Enable {
            self.ldm.window_update(src);
        }
        let c_size = self.compress_frame_chunk(dst, src, last_frame_chunk)?;
        self.consumed_src_size += src.len() as u64;
        self.produced_csize += (c_size + fh_size) as u64;
        if self.pledged_src_size_plus_one != 0
            && self.consumed_src_size + 1 > self.pledged_src_size_plus_one
        {
            return Err(ZErr::SrcSizeWrong);
        }
        Ok(c_size + fh_size)
    }

    /// C: ZSTD_compressContinue_public
    pub fn compress_continue(&mut self, dst: &mut [u8], src: &[u8]) -> Res<usize> {
        self.compress_continue_internal(dst, src, false)
    }

    /// C: ZSTD_writeEpilogue
    fn write_epilogue(&mut self, dst: &mut [u8]) -> Res<usize> {
        if self.stage == CompressionStage::Created {
            return Err(ZErr::StageWrong);
        }
        let mut op = 0usize;
        if self.stage == CompressionStage::Init {
            let fh = Self::write_frame_header(dst, &self.applied, 0, 0)?;
            op += fh;
            self.stage = CompressionStage::Ongoing;
        }
        if self.stage != CompressionStage::Ending {
            let hdr: u32 = 1 + ((BlockType::Raw as u32) << 1);
            if dst.len() - op < 4 {
                return Err(ZErr::DstSizeTooSmall);
            }
            wr32(dst, op, hdr);
            op += ZSTD_BLOCKHEADERSIZE;
        }
        if self.applied.f_params.checksum_flag {
            let checksum = self.xxh.digest() as u32;
            if dst.len() - op < 4 {
                return Err(ZErr::DstSizeTooSmall);
            }
            wr32(dst, op, checksum);
            op += 4;
        }
        self.stage = CompressionStage::Created;
        Ok(op)
    }

    /// C: ZSTD_compressEnd_public
    pub fn compress_end(&mut self, dst: &mut [u8], src: &[u8]) -> Res<usize> {
        let c_size = self.compress_continue_internal(dst, src, true)?;
        let end = self.write_epilogue(&mut dst[c_size..])?;
        if self.pledged_src_size_plus_one != 0
            && self.pledged_src_size_plus_one != self.consumed_src_size + 1
        {
            return Err(ZErr::SrcSizeWrong);
        }
        Ok(c_size + end)
    }

    /// C: ZSTD_compressBegin_internal
    pub(crate) fn compress_begin_internal(
        &mut self,
        dict: Option<(&[u8], DictContentType)>,
        dtlm: Dtlm,
        cdict: Option<Arc<CDict>>,
        params: &AppliedParams,
        pledged_src_size: u64,
        zbuff: BufferedPolicy,
    ) -> Res<()> {
        check_cparams(&params.c_params)?;
        let dict_content_size = match (&cdict, &dict) {
            (Some(cd), _) => cd.dict_content_size,
            (None, Some((d, _))) => d.len(),
            _ => 0,
        };
        if let Some(cd) = &cdict {
            if cd.dict_content_size > 0
                && (pledged_src_size < ZSTD_USE_CDICT_PARAMS_SRCSIZE_CUTOFF
                    || pledged_src_size
                        < (cd.dict_content_size as u64)
                            .wrapping_mul(ZSTD_USE_CDICT_PARAMS_DICTSIZE_MULTIPLIER)
                    || pledged_src_size == ZSTD_CONTENTSIZE_UNKNOWN
                    || cd.compression_level == 0)
                && params.attach_dict_pref != DictAttachPref::ForceLoad
            {
                return self.reset_cctx_using_cdict(cd.clone(), params, pledged_src_size, zbuff);
            }
        }
        self.reset_cctx_internal(params, pledged_src_size, dict_content_size, zbuff)?;
        let applied = self.applied.clone();
        let dict_id = if let Some(cd) = &cdict {
            super::dict::compress_insert_dictionary(
                &mut self.prev_cblock,
                &mut self.ms,
                Some(&mut self.ldm),
                &applied,
                &cd.dict_content,
                cd.dict_content_type,
                dtlm,
                TableFillPurpose::ForCCtx,
            )?
        } else if let Some((d, t)) = dict {
            super::dict::compress_insert_dictionary(
                &mut self.prev_cblock,
                &mut self.ms,
                Some(&mut self.ldm),
                &applied,
                d,
                t,
                dtlm,
                TableFillPurpose::ForCCtx,
            )?
        } else {
            0
        };
        self.dict_id = dict_id;
        self.dict_content_size = dict_content_size;
        Ok(())
    }

    /// C: ZSTD_resetCCtx_usingCDict
    fn reset_cctx_using_cdict(
        &mut self,
        cdict: Arc<CDict>,
        params: &AppliedParams,
        pledged: u64,
        zbuff: BufferedPolicy,
    ) -> Res<()> {
        if should_attach_dict(&cdict, params, pledged) {
            self.reset_cctx_by_attaching_cdict(cdict, params.clone(), pledged, zbuff)
        } else {
            self.reset_cctx_by_copying_cdict(cdict, params.clone(), pledged, zbuff)
        }
    }

    /// C: ZSTD_resetCCtx_byAttachingCDict
    fn reset_cctx_by_attaching_cdict(
        &mut self,
        cdict: Arc<CDict>,
        mut params: AppliedParams,
        pledged: u64,
        zbuff: BufferedPolicy,
    ) -> Res<()> {
        let window_log = params.c_params.window_log;
        params.c_params = adjust_cparams_internal(
            *cdict.ms.cp(),
            pledged,
            cdict.dict_content_size,
            CParamMode::AttachDict,
            params.use_row_match_finder,
        );
        params.c_params.window_log = window_log;
        params.use_row_match_finder = cdict.use_row_match_finder;
        self.reset_cctx_internal(&params, pledged, 0, zbuff)?;
        let cdict_end = cdict.ms.window.end_index();
        let cdict_len = cdict_end - cdict.ms.window.dict_limit;
        if cdict_len != 0 {
            self.ms.dict_match_state = Some(cdict.clone());
            if self.ms.window.dict_limit < cdict_end {
                self.ms.window.next_src = self.ms.window.base.wrapping_add(cdict_end as usize);
                self.ms.window.clear();
            }
            self.ms.loaded_dict_end = self.ms.window.dict_limit;
        }
        self.dict_id = cdict.dict_id;
        self.dict_content_size = cdict.dict_content_size;
        self.prev_cblock = cdict.c_block_state.clone();
        Ok(())
    }

    /// C: ZSTD_resetCCtx_byCopyingCDict
    fn reset_cctx_by_copying_cdict(
        &mut self,
        cdict: Arc<CDict>,
        mut params: AppliedParams,
        pledged: u64,
        zbuff: BufferedPolicy,
    ) -> Res<()> {
        let cdict_cp = *cdict.ms.cp();
        let window_log = params.c_params.window_log;
        params.c_params = cdict_cp;
        params.c_params.window_log = window_log;
        params.use_row_match_finder = cdict.use_row_match_finder;
        self.reset_cctx_internal(&params, pledged, 0, zbuff)?;
        let tagged = cdict_indices_are_tagged(&cdict_cp);
        let copy = |dst: &mut [u32], src: &[u32]| {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d = if tagged {
                    *s >> SHORT_CACHE_TAG_BITS
                } else {
                    *s
                };
            }
        };
        let h_size = 1usize << cdict_cp.hash_log;
        copy(
            &mut self.ms.hash_table[..h_size],
            &cdict.ms.hash_table[..h_size],
        );
        if allocate_chain_table(
            self.applied.c_params.strategy,
            self.applied.use_row_match_finder,
            false,
        ) {
            let chain_size =
                if allocate_chain_table(cdict_cp.strategy, cdict.use_row_match_finder, false) {
                    1usize << cdict_cp.chain_log
                } else {
                    0
                };
            copy(
                &mut self.ms.chain_table[..chain_size],
                &cdict.ms.chain_table[..chain_size],
            );
        }
        if row_match_finder_used(cdict_cp.strategy, cdict.use_row_match_finder) {
            self.ms.tag_table[..h_size].copy_from_slice(&cdict.ms.tag_table[..h_size]);
            self.ms.hash_salt = cdict.ms.hash_salt;
        }
        for v in self.ms.hash_table3.iter_mut() {
            *v = 0;
        }
        self.ms.window = cdict.ms.window.clone();
        self.ms.next_to_update = cdict.ms.next_to_update;
        self.ms.loaded_dict_end = cdict.ms.loaded_dict_end;
        self.dict_id = cdict.dict_id;
        self.dict_content_size = cdict.dict_content_size;
        self.prev_cblock = cdict.c_block_state.clone();
        Ok(())
    }

    // -----------------------------------------------------------------
    // one-shot API

    /// C: ZSTD_compressBegin (unknown content size, no dictionary).
    pub fn compress_begin(&mut self, level: i32) -> Res<()> {
        let cparams =
            get_cparams_internal(level, ZSTD_CONTENTSIZE_UNKNOWN, 0, CParamMode::NoAttachDict);
        let base = CCtxParams::new(0);
        let lvl = if level == 0 {
            ZSTD_CLEVEL_DEFAULT
        } else {
            level
        };
        let params = resolve_params(&base, cparams, lvl);
        self.compress_begin_internal(
            None,
            Dtlm::Fast,
            None,
            &params,
            ZSTD_CONTENTSIZE_UNKNOWN,
            BufferedPolicy::NotBuffered,
        )
    }

    /// C: ZSTD_compressBegin_usingDict
    pub fn compress_begin_using_dict(&mut self, dict: &[u8], level: i32) -> Res<()> {
        let cparams = get_cparams_internal(
            level,
            ZSTD_CONTENTSIZE_UNKNOWN,
            dict.len(),
            CParamMode::NoAttachDict,
        );
        let base = CCtxParams::new(0);
        let lvl = if level == 0 {
            ZSTD_CLEVEL_DEFAULT
        } else {
            level
        };
        let params = resolve_params(&base, cparams, lvl);
        self.compress_begin_internal(
            Some((dict, DictContentType::Auto)),
            Dtlm::Fast,
            None,
            &params,
            ZSTD_CONTENTSIZE_UNKNOWN,
            BufferedPolicy::NotBuffered,
        )
    }

    /// C: ZSTD_compress_usingDict
    pub fn compress_using_dict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dict: &[u8],
        level: i32,
    ) -> Res<usize> {
        let cparams = get_cparams_internal(
            level,
            src.len() as u64,
            dict.len(),
            CParamMode::NoAttachDict,
        );
        let base = CCtxParams::new(0);
        let lvl = if level == 0 {
            ZSTD_CLEVEL_DEFAULT
        } else {
            level
        };
        let params = resolve_params(&base, cparams, lvl);
        self.compress_begin_internal(
            Some((dict, DictContentType::Auto)),
            Dtlm::Fast,
            None,
            &params,
            src.len() as u64,
            BufferedPolicy::NotBuffered,
        )?;
        self.compress_end(dst, src)
    }

    /// C: ZSTD_compressBegin_usingCDict (default fParams: no content size, no checksum).
    pub fn compress_begin_using_cdict(&mut self, cdict: &Arc<CDict>) -> Res<()> {
        let f = FParams {
            content_size_flag: false,
            checksum_flag: false,
            no_dict_id_flag: false,
        };
        self.compress_begin_using_cdict_internal(cdict, f, ZSTD_CONTENTSIZE_UNKNOWN)
    }

    /// C: ZSTD_compress_usingCDict
    pub fn compress_using_cdict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        cdict: &Arc<CDict>,
    ) -> Res<usize> {
        let f = FParams {
            content_size_flag: true,
            checksum_flag: false,
            no_dict_id_flag: false,
        };
        self.compress_begin_using_cdict_internal(cdict, f, src.len() as u64)?;
        self.compress_end(dst, src)
    }

    /// C: ZSTD_compressBegin_usingCDict_internal
    pub fn compress_begin_using_cdict_internal(
        &mut self,
        cdict: &Arc<CDict>,
        f: FParams,
        pledged: u64,
    ) -> Res<()> {
        let mut c = if pledged < ZSTD_USE_CDICT_PARAMS_SRCSIZE_CUTOFF
            || pledged
                < (cdict.dict_content_size as u64)
                    .wrapping_mul(ZSTD_USE_CDICT_PARAMS_DICTSIZE_MULTIPLIER)
            || pledged == ZSTD_CONTENTSIZE_UNKNOWN
            || cdict.compression_level == 0
        {
            *cdict.ms.cp()
        } else {
            get_cparams(cdict.compression_level, pledged, cdict.dict_content_size)
        };
        if pledged != ZSTD_CONTENTSIZE_UNKNOWN {
            let limited_src_size = pledged.min(1 << 19) as u32;
            let limited_src_log = if limited_src_size > 1 {
                highbit32(limited_src_size - 1) + 1
            } else {
                1
            };
            c.window_log = c.window_log.max(limited_src_log);
        }
        let mut base = CCtxParams::new(cdict.compression_level);
        base.f_params = f;
        let params = resolve_params(&base, c, cdict.compression_level);
        self.compress_begin_internal(
            None,
            Dtlm::Fast,
            Some(cdict.clone()),
            &params,
            pledged,
            BufferedPolicy::NotBuffered,
        )
    }

    /// C: ZSTD_compressCCtx / ZSTD_compress
    pub fn compress_level(&mut self, dst: &mut [u8], src: &[u8], level: i32) -> Res<usize> {
        let cparams = get_cparams_internal(level, src.len() as u64, 0, CParamMode::NoAttachDict);
        let base = CCtxParams::new(0);
        let lvl = if level == 0 {
            ZSTD_CLEVEL_DEFAULT
        } else {
            level
        };
        let params = resolve_params(&base, cparams, lvl);
        self.compress_begin_internal(
            None,
            Dtlm::Fast,
            None,
            &params,
            src.len() as u64,
            BufferedPolicy::NotBuffered,
        )?;
        self.compress_end(dst, src)
    }
}

/// C: ZSTD_bitmix
fn bitmix(mut val: u64, len: u64) -> u64 {
    val ^= val.rotate_right(49) ^ val.rotate_right(24);
    val = val.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    val ^= (val >> 35).wrapping_add(len);
    val = val.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    val ^ (val >> 28)
}

/// C: ZSTD_selectBlockCompressor + call. Returns the last literals size.
#[allow(clippy::too_many_arguments)]
fn run_block_compressor(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    prev_entropy: &EntropyCTables,
    strategy: Strategy,
    use_row: ParamSwitch,
    dict_mode: DictMode,
    src_idx: usize,
    src_size: usize,
) -> Res<usize> {
    Ok(match (strategy, dict_mode) {
        (Strategy::Fast, DictMode::NoDict) => {
            fast::compress_block_fast(ms, seq, rep, src_idx, src_size)
        }
        (Strategy::Fast, DictMode::ExtDict) => {
            fast::compress_block_fast_ext_dict(ms, seq, rep, src_idx, src_size)
        }
        (Strategy::Fast, DictMode::DictMatchState) => {
            fast::compress_block_fast_dict_match_state(ms, seq, rep, src_idx, src_size)
        }
        (_, DictMode::DedicatedDictSearch) => return Err(ZErr::ParameterUnsupported),
        (Strategy::DFast, dm) => super::dfast::compress_block(ms, seq, rep, dm, src_idx, src_size),
        (Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2 | Strategy::BtLazy2, dm) => {
            let row = row_match_finder_used(strategy, use_row);
            super::lazy::compress_block(ms, seq, rep, strategy, row, dm, src_idx, src_size)
        }
        (_, dm) => {
            super::opt::compress_block(ms, seq, rep, prev_entropy, strategy, dm, src_idx, src_size)
        }
    })
}

/// One-shot compression (C: ZSTD_compress).
pub fn compress(dst: &mut [u8], src: &[u8], level: i32) -> Res<usize> {
    let mut cctx = CCtx::new();
    cctx.compress_level(dst, src, level)
}

#[allow(unused)]
fn _unused(_: SeqDef) {}

/// C: attachDictSizeCutoffs / ZSTD_shouldAttachDict
pub(crate) fn should_attach_dict_pub(cdict: &CDict, params: &AppliedParams, pledged: u64) -> bool {
    should_attach_dict(cdict, params, pledged)
}

fn should_attach_dict(cdict: &CDict, params: &AppliedParams, pledged: u64) -> bool {
    let cutoff: u64 = match cdict.ms.cp().strategy {
        Strategy::Fast => 8 << 10,
        Strategy::DFast => 16 << 10,
        Strategy::Greedy
        | Strategy::Lazy
        | Strategy::Lazy2
        | Strategy::BtLazy2
        | Strategy::BtOpt => 32 << 10,
        Strategy::BtUltra | Strategy::BtUltra2 => 8 << 10,
    };
    (pledged <= cutoff
        || pledged == ZSTD_CONTENTSIZE_UNKNOWN
        || params.attach_dict_pref == DictAttachPref::ForceAttach)
        && params.attach_dict_pref != DictAttachPref::ForceCopy
        && !params.force_window
}
