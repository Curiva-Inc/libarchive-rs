//! Block entropy coding of a seqStore. C: zstd_compress.c (ZSTD_entropyCompressSeqStore*,
//! ZSTD_buildSequencesStatistics, ZSTD_buildBlockEntropyStats*, block-size estimation).

use super::fse::FseCTable;
use super::hist;
use super::huf::{self, HufCTable, HufRepeat};
use super::literals::{self, HufCTables, HufRepeatMode};
use super::params::*;
use super::seqstore::SeqStore;
use super::sequences::{self, DefaultPolicy, FseRepeat};
use super::util::*;
use super::{Res, Strategy, ZErr};
use crate::common::consts::*;

pub const ZSTD_MAX_FSE_HEADERS_SIZE: usize =
    (((MAX_ML + 1) * 9 + (MAX_LL + 1) * 9 + (MAX_OFF + 1) * 8 + 7) / 8) as usize;
pub const SUSPECT_UNCOMPRESSIBLE_LITERAL_RATIO: usize = 20;
pub const COMPRESS_LITERALS_SIZE_MIN: usize = 63;
pub const HUF_OPTIMAL_DEPTH_THRESHOLD: Strategy = Strategy::BtUltra;

#[derive(Clone)]
pub struct FseCTables {
    pub offcode: FseCTable,
    pub matchlength: FseCTable,
    pub litlength: FseCTable,
    pub offcode_repeat: FseRepeat,
    pub matchlength_repeat: FseRepeat,
    pub litlength_repeat: FseRepeat,
}

impl FseCTables {
    pub fn new() -> FseCTables {
        FseCTables {
            offcode: FseCTable::new(OFF_FSE_LOG, MAX_OFF as u32),
            matchlength: FseCTable::new(ML_FSE_LOG, MAX_ML as u32),
            litlength: FseCTable::new(LL_FSE_LOG, MAX_LL as u32),
            offcode_repeat: FseRepeat::None,
            matchlength_repeat: FseRepeat::None,
            litlength_repeat: FseRepeat::None,
        }
    }
}

impl Default for FseCTables {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Default)]
pub struct EntropyCTables {
    pub huf: HufCTables,
    pub fse: FseCTables,
}

/// C: ZSTD_compressedBlockState_t
#[derive(Clone, Default)]
pub struct CBlockState {
    pub entropy: EntropyCTables,
    pub rep: [u32; 3],
}

impl CBlockState {
    pub fn new() -> CBlockState {
        CBlockState {
            entropy: EntropyCTables::default(),
            rep: REP_START_VALUE,
        }
    }
    /// C: ZSTD_reset_compressedBlockState
    pub fn reset(&mut self) {
        self.rep = REP_START_VALUE;
        self.entropy.huf.repeat_mode = HufRepeatMode(HufRepeat::None);
        self.entropy.fse.offcode_repeat = FseRepeat::None;
        self.entropy.fse.matchlength_repeat = FseRepeat::None;
        self.entropy.fse.litlength_repeat = FseRepeat::None;
    }
}

/// C: ZSTD_literalsCompressionIsDisabled
pub fn literals_compression_is_disabled(mode: ParamSwitch, c: &CParams) -> bool {
    match mode {
        ParamSwitch::Enable => false,
        ParamSwitch::Disable => true,
        ParamSwitch::Auto => c.strategy == Strategy::Fast && c.target_length > 0,
    }
}

pub struct SymbolEncodingTypeStats {
    pub ll_type: SymbolEncodingType,
    pub of_type: SymbolEncodingType,
    pub ml_type: SymbolEncodingType,
    pub size: usize,
    pub last_count_size: usize,
    pub long_offsets: bool,
}

/// C: ZSTD_buildSequencesStatistics (nb_seq > 0). `dst` is the room for the table headers.
pub fn build_sequences_statistics(
    ss: &mut SeqStore,
    nb_seq: usize,
    prev: &FseCTables,
    next: &mut FseCTables,
    dst: &mut [u8],
    strategy: Strategy,
) -> Res<SymbolEncodingTypeStats> {
    let mut op = 0usize;
    let long_offsets = ss.seq_to_codes();
    let mut stats = SymbolEncodingTypeStats {
        ll_type: SymbolEncodingType::Basic,
        of_type: SymbolEncodingType::Basic,
        ml_type: SymbolEncodingType::Basic,
        size: 0,
        last_count_size: 0,
        long_offsets,
    };
    let mut count = [0u32; MAX_SEQ + 1];
    // literal lengths
    {
        let mut max = MAX_LL as u32;
        let most_frequent =
            hist::count_simple(&mut count, &mut max, &ss.ll_code[..nb_seq]) as usize;
        next.litlength_repeat = prev.litlength_repeat;
        stats.ll_type = sequences::select_encoding_type(
            &mut next.litlength_repeat,
            &count,
            max,
            most_frequent,
            nb_seq,
            LL_FSE_LOG,
            &prev.litlength,
            &LL_DEFAULT_NORM,
            LL_DEFAULT_NORM_LOG,
            DefaultPolicy::Allowed,
            strategy,
        )?;
        let count_size = sequences::build_ctable(
            &mut dst[op..],
            &mut next.litlength,
            LL_FSE_LOG,
            stats.ll_type,
            &mut count,
            max,
            &ss.ll_code,
            nb_seq,
            &LL_DEFAULT_NORM,
            LL_DEFAULT_NORM_LOG,
            MAX_LL as u32,
            &prev.litlength,
        )?;
        if stats.ll_type == SymbolEncodingType::Compressed {
            stats.last_count_size = count_size;
        }
        op += count_size;
    }
    // offsets
    {
        let mut max = MAX_OFF as u32;
        let most_frequent =
            hist::count_simple(&mut count, &mut max, &ss.of_code[..nb_seq]) as usize;
        let default_policy = if max <= DEFAULT_MAX_OFF as u32 {
            DefaultPolicy::Allowed
        } else {
            DefaultPolicy::Disallowed
        };
        next.offcode_repeat = prev.offcode_repeat;
        stats.of_type = sequences::select_encoding_type(
            &mut next.offcode_repeat,
            &count,
            max,
            most_frequent,
            nb_seq,
            OFF_FSE_LOG,
            &prev.offcode,
            &OF_DEFAULT_NORM,
            OF_DEFAULT_NORM_LOG,
            default_policy,
            strategy,
        )?;
        let count_size = sequences::build_ctable(
            &mut dst[op..],
            &mut next.offcode,
            OFF_FSE_LOG,
            stats.of_type,
            &mut count,
            max,
            &ss.of_code,
            nb_seq,
            &OF_DEFAULT_NORM,
            OF_DEFAULT_NORM_LOG,
            DEFAULT_MAX_OFF as u32,
            &prev.offcode,
        )?;
        if stats.of_type == SymbolEncodingType::Compressed {
            stats.last_count_size = count_size;
        }
        op += count_size;
    }
    // match lengths
    {
        let mut max = MAX_ML as u32;
        let most_frequent =
            hist::count_simple(&mut count, &mut max, &ss.ml_code[..nb_seq]) as usize;
        next.matchlength_repeat = prev.matchlength_repeat;
        stats.ml_type = sequences::select_encoding_type(
            &mut next.matchlength_repeat,
            &count,
            max,
            most_frequent,
            nb_seq,
            ML_FSE_LOG,
            &prev.matchlength,
            &ML_DEFAULT_NORM,
            ML_DEFAULT_NORM_LOG,
            DefaultPolicy::Allowed,
            strategy,
        )?;
        let count_size = sequences::build_ctable(
            &mut dst[op..],
            &mut next.matchlength,
            ML_FSE_LOG,
            stats.ml_type,
            &mut count,
            max,
            &ss.ml_code,
            nb_seq,
            &ML_DEFAULT_NORM,
            ML_DEFAULT_NORM_LOG,
            MAX_ML as u32,
            &prev.matchlength,
        )?;
        if stats.ml_type == SymbolEncodingType::Compressed {
            stats.last_count_size = count_size;
        }
        op += count_size;
    }
    stats.size = op;
    Ok(stats)
}

/// C: ZSTD_entropyCompressSeqStore_internal
pub fn entropy_compress_seq_store_internal(
    ss: &mut SeqStore,
    prev: &EntropyCTables,
    next: &mut EntropyCTables,
    params: &AppliedParams,
    dst: &mut [u8],
) -> Res<usize> {
    let strategy = params.c_params.strategy;
    let nb_seq = ss.sequences.len();
    let oend = dst.len();
    let mut op = 0usize;

    // literals
    {
        let num_sequences = nb_seq;
        let num_literals = ss.lit.len();
        let suspect = num_sequences == 0
            || (num_literals / num_sequences >= SUSPECT_UNCOMPRESSIBLE_LITERAL_RATIO);
        let c_size = literals::compress_literals(
            &mut dst[op..],
            &ss.lit,
            &prev.huf,
            &mut next.huf,
            strategy,
            literals_compression_is_disabled(params.literal_compression_mode, &params.c_params),
            suspect,
        )?;
        op += c_size;
    }
    // sequences header
    if oend - op < 3 + 1 {
        return Err(ZErr::DstSizeTooSmall);
    }
    if nb_seq < 128 {
        dst[op] = nb_seq as u8;
        op += 1;
    } else if nb_seq < LONGNBSEQ {
        dst[op] = ((nb_seq >> 8) + 0x80) as u8;
        dst[op + 1] = nb_seq as u8;
        op += 2;
    } else {
        dst[op] = 0xFF;
        wr16(dst, op + 1, (nb_seq - LONGNBSEQ) as u16);
        op += 3;
    }
    if nb_seq == 0 {
        next.fse = prev.fse.clone();
        return Ok(op);
    }
    let seq_head = op;
    op += 1;
    let stats = build_sequences_statistics(
        ss,
        nb_seq,
        &prev.fse,
        &mut next.fse,
        &mut dst[op..],
        strategy,
    )?;
    dst[seq_head] = (((stats.ll_type as u32) << 6)
        + ((stats.of_type as u32) << 4)
        + ((stats.ml_type as u32) << 2)) as u8;
    let last_count_size = stats.last_count_size;
    op += stats.size;
    let long_offsets = stats.long_offsets;
    let bitstream_size = sequences::encode_sequences(
        &mut dst[op..],
        &next.fse.matchlength,
        &ss.ml_code,
        &next.fse.offcode,
        &ss.of_code,
        &next.fse.litlength,
        &ss.ll_code,
        &ss.sequences,
        nb_seq,
        long_offsets,
    )?;
    op += bitstream_size;
    if last_count_size != 0 && (last_count_size + bitstream_size) < 4 {
        return Ok(0);
    }
    Ok(op)
}

/// C: ZSTD_entropyCompressSeqStore. Returns 0 when the block should be stored raw.
pub fn entropy_compress_seq_store(
    ss: &mut SeqStore,
    prev: &EntropyCTables,
    next: &mut EntropyCTables,
    params: &AppliedParams,
    dst: &mut [u8],
    src_size: usize,
) -> Res<usize> {
    let dst_capacity = dst.len();
    let c_size = match entropy_compress_seq_store_internal(ss, prev, next, params, dst) {
        Ok(0) => return Ok(0),
        Ok(n) => n,
        Err(ZErr::DstSizeTooSmall) if src_size <= dst_capacity => return Ok(0),
        Err(e) => return Err(e),
    };
    let max_c_size = src_size - literals::min_gain(src_size, params.c_params.strategy);
    if c_size >= max_c_size {
        return Ok(0);
    }
    Ok(c_size)
}

// ---------------------------------------------------------------------------
// Block-splitter size estimation

#[derive(Clone)]
pub struct HufCTablesMetadata {
    pub h_type: SymbolEncodingType,
    pub huf_des_buffer: [u8; ZSTD_MAX_HUF_HEADER_SIZE],
    pub huf_des_size: usize,
}

#[derive(Clone)]
pub struct FseCTablesMetadata {
    pub ll_type: SymbolEncodingType,
    pub of_type: SymbolEncodingType,
    pub ml_type: SymbolEncodingType,
    pub fse_tables_size: usize,
    pub last_count_size: usize,
}

#[derive(Clone)]
pub struct EntropyCTablesMetadata {
    pub huf: HufCTablesMetadata,
    pub fse: FseCTablesMetadata,
}

impl Default for EntropyCTablesMetadata {
    fn default() -> Self {
        EntropyCTablesMetadata {
            huf: HufCTablesMetadata {
                h_type: SymbolEncodingType::Basic,
                huf_des_buffer: [0; ZSTD_MAX_HUF_HEADER_SIZE],
                huf_des_size: 0,
            },
            fse: FseCTablesMetadata {
                ll_type: SymbolEncodingType::Basic,
                of_type: SymbolEncodingType::Basic,
                ml_type: SymbolEncodingType::Basic,
                fse_tables_size: 0,
                last_count_size: 0,
            },
        }
    }
}

/// C: ZSTD_buildBlockEntropyStats_literals
fn build_block_entropy_stats_literals(
    src: &[u8],
    prev_huf: &HufCTables,
    next_huf: &mut HufCTables,
    meta: &mut HufCTablesMetadata,
    disabled: bool,
    huf_flags: i32,
) -> Res<usize> {
    let src_size = src.len();
    let mut count = [0u32; HUF_SYMBOLVALUE_MAX + 1];
    let mut max_symbol_value = HUF_SYMBOLVALUE_MAX as u32;
    let mut huff_log = literals::LIT_HUF_LOG;
    let mut repeat = prev_huf.repeat_mode.0;

    *next_huf = prev_huf.clone();
    if disabled {
        meta.h_type = SymbolEncodingType::Basic;
        return Ok(0);
    }
    let min_lit_size = if prev_huf.repeat_mode.0 == HufRepeat::Valid {
        6
    } else {
        COMPRESS_LITERALS_SIZE_MIN
    };
    if src_size <= min_lit_size {
        meta.h_type = SymbolEncodingType::Basic;
        return Ok(0);
    }
    {
        let largest = hist::count_wksp(&mut count, &mut max_symbol_value, src)?;
        if largest == src_size {
            meta.h_type = SymbolEncodingType::Rle;
            return Ok(0);
        }
        if largest <= (src_size >> 7) + 4 {
            meta.h_type = SymbolEncodingType::Basic;
            return Ok(0);
        }
    }
    if repeat == HufRepeat::Check
        && !huf::validate_ctable(&prev_huf.ctable, &count, max_symbol_value)
    {
        repeat = HufRepeat::None;
    }
    next_huf.ctable = HufCTable::default();
    huff_log = huf::optimal_table_log(
        huff_log,
        src_size,
        max_symbol_value,
        &mut next_huf.ctable,
        &count,
        huf_flags,
    );
    let max_bits = huf::build_ctable(&mut next_huf.ctable, &count, max_symbol_value, huff_log)?;
    huff_log = max_bits;
    let new_c_size = huf::estimate_compressed_size(&next_huf.ctable, &count, max_symbol_value);
    let h_size = match huf::write_ctable(
        &mut meta.huf_des_buffer,
        &next_huf.ctable,
        max_symbol_value,
        huff_log,
    ) {
        Ok(n) => n,
        Err(_) => usize::MAX,
    };
    if repeat != HufRepeat::None {
        let old_c_size = huf::estimate_compressed_size(&prev_huf.ctable, &count, max_symbol_value);
        if old_c_size < src_size
            && (old_c_size <= h_size.wrapping_add(new_c_size)
                || h_size.wrapping_add(12) >= src_size)
        {
            *next_huf = prev_huf.clone();
            meta.h_type = SymbolEncodingType::Repeat;
            return Ok(0);
        }
    }
    if new_c_size.wrapping_add(h_size) >= src_size {
        *next_huf = prev_huf.clone();
        meta.h_type = SymbolEncodingType::Basic;
        return Ok(0);
    }
    meta.h_type = SymbolEncodingType::Compressed;
    next_huf.repeat_mode = HufRepeatMode(HufRepeat::Check);
    Ok(h_size)
}

/// C: ZSTD_buildBlockEntropyStats_sequences
fn build_block_entropy_stats_sequences(
    ss: &mut SeqStore,
    prev: &FseCTables,
    next: &mut FseCTables,
    params: &AppliedParams,
    meta: &mut FseCTablesMetadata,
) -> Res<usize> {
    let strategy = params.c_params.strategy;
    let nb_seq = ss.sequences.len();
    let mut buf = [0u8; ZSTD_MAX_FSE_HEADERS_SIZE];
    let (ll, of, ml, size, lcs);
    if nb_seq != 0 {
        let st = build_sequences_statistics(ss, nb_seq, prev, next, &mut buf, strategy)?;
        ll = st.ll_type;
        of = st.of_type;
        ml = st.ml_type;
        size = st.size;
        lcs = st.last_count_size;
    } else {
        next.litlength_repeat = FseRepeat::None;
        next.offcode_repeat = FseRepeat::None;
        next.matchlength_repeat = FseRepeat::None;
        ll = SymbolEncodingType::Basic;
        of = SymbolEncodingType::Basic;
        ml = SymbolEncodingType::Basic;
        size = 0;
        lcs = 0;
    }
    meta.ll_type = ll;
    meta.of_type = of;
    meta.ml_type = ml;
    meta.last_count_size = lcs;
    Ok(size)
}

/// C: ZSTD_buildBlockEntropyStats
pub fn build_block_entropy_stats(
    ss: &mut SeqStore,
    prev: &EntropyCTables,
    next: &mut EntropyCTables,
    params: &AppliedParams,
    meta: &mut EntropyCTablesMetadata,
) -> Res<()> {
    let huf_use_opt_depth = params.c_params.strategy >= HUF_OPTIMAL_DEPTH_THRESHOLD;
    let huf_flags = if huf_use_opt_depth {
        huf::FLAG_OPTIMAL_DEPTH
    } else {
        0
    };
    meta.huf.huf_des_size = build_block_entropy_stats_literals(
        &ss.lit,
        &prev.huf,
        &mut next.huf,
        &mut meta.huf,
        literals_compression_is_disabled(params.literal_compression_mode, &params.c_params),
        huf_flags,
    )?;
    meta.fse.fse_tables_size =
        build_block_entropy_stats_sequences(ss, &prev.fse, &mut next.fse, params, &mut meta.fse)?;
    Ok(())
}

/// C: ZSTD_estimateBlockSize_literal
fn estimate_block_size_literal(
    literals: &[u8],
    huf: &HufCTables,
    meta: &HufCTablesMetadata,
    write_entropy: bool,
) -> usize {
    let lit_size = literals.len();
    let header_size = 3 + (lit_size >= 1024) as usize + (lit_size >= 16 * 1024) as usize;
    let single_stream = lit_size < 256;
    match meta.h_type {
        SymbolEncodingType::Basic => lit_size,
        SymbolEncodingType::Rle => 1,
        _ => {
            let mut count = [0u32; HUF_SYMBOLVALUE_MAX + 1];
            let mut max_symbol_value = HUF_SYMBOLVALUE_MAX as u32;
            if hist::count_wksp(&mut count, &mut max_symbol_value, literals).is_err() {
                return lit_size;
            }
            let mut est = huf::estimate_compressed_size(&huf.ctable, &count, max_symbol_value);
            if write_entropy {
                est += meta.huf_des_size;
            }
            if !single_stream {
                est += 6;
            }
            est + header_size
        }
    }
}

/// C: ZSTD_estimateBlockSize_symbolType
#[allow(clippy::too_many_arguments)]
fn estimate_block_size_symbol_type(
    ty: SymbolEncodingType,
    code_table: &[u8],
    nb_seq: usize,
    max_code: u32,
    fse_ctable: &FseCTable,
    additional_bits: Option<&[u8]>,
    default_norm: &[i16],
    default_norm_log: u32,
) -> usize {
    let mut count = [0u32; MAX_SEQ + 1];
    let mut max = max_code;
    hist::count_simple(&mut count, &mut max, &code_table[..nb_seq]);
    let mut bits: usize = match ty {
        SymbolEncodingType::Basic => {
            sequences::cross_entropy_cost(default_norm, default_norm_log, &count, max)
        }
        SymbolEncodingType::Rle => 0,
        _ => match sequences::fse_bit_cost(fse_ctable, &count, max) {
            Ok(v) => v,
            Err(_) => return nb_seq * 10,
        },
    };
    for &c in &code_table[..nb_seq] {
        match additional_bits {
            Some(ab) => bits += ab[c as usize] as usize,
            None => bits += c as usize,
        }
    }
    bits >> 3
}

/// C: ZSTD_estimateBlockSize_sequences
fn estimate_block_size_sequences(
    ss: &SeqStore,
    fse: &FseCTables,
    meta: &FseCTablesMetadata,
    write_entropy: bool,
) -> usize {
    let nb_seq = ss.sequences.len();
    let header = 1 + 1 + (nb_seq >= 128) as usize + (nb_seq >= LONGNBSEQ) as usize;
    let mut est = 0usize;
    est += estimate_block_size_symbol_type(
        meta.of_type,
        &ss.of_code,
        nb_seq,
        MAX_OFF as u32,
        &fse.offcode,
        None,
        &OF_DEFAULT_NORM,
        OF_DEFAULT_NORM_LOG,
    );
    est += estimate_block_size_symbol_type(
        meta.ll_type,
        &ss.ll_code,
        nb_seq,
        MAX_LL as u32,
        &fse.litlength,
        Some(&LL_BITS),
        &LL_DEFAULT_NORM,
        LL_DEFAULT_NORM_LOG,
    );
    est += estimate_block_size_symbol_type(
        meta.ml_type,
        &ss.ml_code,
        nb_seq,
        MAX_ML as u32,
        &fse.matchlength,
        Some(&ML_BITS),
        &ML_DEFAULT_NORM,
        ML_DEFAULT_NORM_LOG,
    );
    if write_entropy {
        est += meta.fse_tables_size;
    }
    est + header
}

/// C: ZSTD_buildEntropyStatisticsAndEstimateSubBlockSize
pub fn build_entropy_statistics_and_estimate_sub_block_size(
    ss: &mut SeqStore,
    prev: &EntropyCTables,
    next: &mut EntropyCTables,
    params: &AppliedParams,
    meta: &mut EntropyCTablesMetadata,
) -> Res<usize> {
    build_block_entropy_stats(ss, prev, next, params, meta)?;
    let literals_size = estimate_block_size_literal(
        &ss.lit,
        &next.huf,
        &meta.huf,
        meta.huf.h_type == SymbolEncodingType::Compressed,
    );
    let seq_size = estimate_block_size_sequences(ss, &next.fse, &meta.fse, true);
    Ok(seq_size + literals_size + ZSTD_BLOCKHEADERSIZE)
}
