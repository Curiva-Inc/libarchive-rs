//! Compression parameters, level tables and parameter plumbing
//! (C: zstd_compress.c params section, clevels.h).

use super::{Res, Strategy, ZErr};
use crate::common::consts::*;
use util_hl::highbit32;

use super::util as util_hl;

pub const ZSTD_MAX_CLEVEL: i32 = 22;
pub const ZSTD_CLEVEL_DEFAULT: i32 = 3;
pub const ZSTD_HASHLOG_MIN: u32 = 6;
pub const ZSTD_HASHLOG_MAX: u32 = 30;
pub const ZSTD_CHAINLOG_MIN: u32 = ZSTD_HASHLOG_MIN;
pub const ZSTD_CHAINLOG_MAX: u32 = 30;
pub const ZSTD_SEARCHLOG_MIN: u32 = 1;
pub const ZSTD_SEARCHLOG_MAX: u32 = ZSTD_WINDOWLOG_MAX - 1;
pub const ZSTD_MINMATCH_MAX: u32 = 7;
pub const ZSTD_MINMATCH_MIN: u32 = 3;
pub const ZSTD_TARGETLENGTH_MAX: u32 = ZSTD_BLOCKSIZE_MAX as u32;
pub const ZSTD_TARGETLENGTH_MIN: u32 = 0;
pub const ZSTD_BLOCKSIZE_MAX_MIN: i32 = 1 << 10;
pub const ZSTD_OVERLAPLOG_MIN: i32 = 0;
pub const ZSTD_OVERLAPLOG_MAX: i32 = 9;
pub const ZSTD_LDM_HASHLOG_MIN: u32 = ZSTD_HASHLOG_MIN;
pub const ZSTD_LDM_HASHLOG_MAX: u32 = ZSTD_HASHLOG_MAX;
pub const ZSTD_LDM_MINMATCH_MIN: u32 = 4;
pub const ZSTD_LDM_MINMATCH_MAX: u32 = 4096;
pub const ZSTD_LDM_BUCKETSIZELOG_MIN: u32 = 1;
pub const ZSTD_LDM_BUCKETSIZELOG_MAX: u32 = 8;
pub const ZSTD_LDM_HASHRATELOG_MIN: u32 = 0;
pub const ZSTD_LDM_HASHRATELOG_MAX: u32 = ZSTD_WINDOWLOG_MAX - ZSTD_HASHLOG_MIN;
pub const ZSTD_TARGETCBLOCKSIZE_MIN: i32 = 64;
pub const ZSTD_TARGETCBLOCKSIZE_MAX: i32 = ZSTD_BLOCKSIZE_MAX as i32;
pub const ZSTD_SRCSIZEHINT_MIN: i32 = 0;
pub const ZSTD_SRCSIZEHINT_MAX: i32 = i32::MAX;
pub const ZSTD_SHORT_CACHE_TAG_BITS: u32 = 8;
pub const ZSTD_ROW_HASH_TAG_BITS: u32 = 8;
pub const ZSTD_LAZY_DDSS_BUCKET_LOG: u32 = 2;
pub const ZSTD_LDM_DEFAULT_WINDOW_LOG: u32 = ZSTD_WINDOWLOG_LIMIT_DEFAULT;
/// `ZSTD_CURRENT_MAX`.
pub const ZSTD_CURRENT_MAX: u32 = (3u32 << 29) + (1u32 << ZSTD_WINDOWLOG_MAX);
/// `ZSTD_CHUNKSIZE_MAX`.
pub const ZSTD_CHUNKSIZE_MAX: usize = (u32::MAX - ZSTD_CURRENT_MAX) as usize;

// ZSTD_cParameter values.
pub const C_COMPRESSION_LEVEL: i32 = 100;
pub const C_WINDOW_LOG: i32 = 101;
pub const C_HASH_LOG: i32 = 102;
pub const C_CHAIN_LOG: i32 = 103;
pub const C_SEARCH_LOG: i32 = 104;
pub const C_MIN_MATCH: i32 = 105;
pub const C_TARGET_LENGTH: i32 = 106;
pub const C_STRATEGY: i32 = 107;
pub const C_ENABLE_LDM: i32 = 160;
pub const C_LDM_HASH_LOG: i32 = 161;
pub const C_LDM_MIN_MATCH: i32 = 162;
pub const C_LDM_BUCKET_SIZE_LOG: i32 = 163;
pub const C_LDM_HASH_RATE_LOG: i32 = 164;
pub const C_CONTENT_SIZE_FLAG: i32 = 200;
pub const C_CHECKSUM_FLAG: i32 = 201;
pub const C_DICT_ID_FLAG: i32 = 202;
pub const C_NB_WORKERS: i32 = 400;
pub const C_JOB_SIZE: i32 = 401;
pub const C_OVERLAP_LOG: i32 = 402;
pub const C_RSYNCABLE: i32 = 500;
pub const C_FORMAT: i32 = 10;
pub const C_FORCE_MAX_WINDOW: i32 = 1000;
pub const C_FORCE_ATTACH_DICT: i32 = 1001;
pub const C_LITERAL_COMPRESSION_MODE: i32 = 1002;
pub const C_TARGET_CBLOCK_SIZE: i32 = 130;
pub const C_SRC_SIZE_HINT: i32 = 1004;
pub const C_ENABLE_DEDICATED_DICT_SEARCH: i32 = 1005;
pub const C_STABLE_IN_BUFFER: i32 = 1006;
pub const C_STABLE_OUT_BUFFER: i32 = 1007;
pub const C_BLOCK_DELIMITERS: i32 = 1008;
pub const C_VALIDATE_SEQUENCES: i32 = 1009;
pub const C_USE_BLOCK_SPLITTER: i32 = 1010;
pub const C_USE_ROW_MATCH_FINDER: i32 = 1011;
pub const C_DETERMINISTIC_REF_PREFIX: i32 = 1012;
pub const C_PREFETCH_CDICT_TABLES: i32 = 1013;
pub const C_ENABLE_SEQ_PRODUCER_FALLBACK: i32 = 1014;
pub const C_MAX_BLOCK_SIZE: i32 = 1015;
pub const C_SEARCH_FOR_EXTERNAL_REPCODES: i32 = 1016;

/// `ZSTD_paramSwitch_e`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParamSwitch {
    Auto = 0,
    Enable = 1,
    Disable = 2,
}

impl ParamSwitch {
    pub fn from_i32(v: i32) -> ParamSwitch {
        match v {
            1 => ParamSwitch::Enable,
            2 => ParamSwitch::Disable,
            _ => ParamSwitch::Auto,
        }
    }
}

/// `ZSTD_dictAttachPref_e` (default 0, attach 1, copy 2, force-load 3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DictAttachPref {
    Default = 0,
    ForceAttach = 1,
    ForceCopy = 2,
    ForceLoad = 3,
}

/// `ZSTD_cParamMode_e`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CParamMode {
    Unknown,
    NoAttachDict,
    AttachDict,
    CreateCDict,
}

/// `ZSTD_compressionParameters`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CParams {
    pub window_log: u32,
    pub chain_log: u32,
    pub hash_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub strategy: Strategy,
}

/// cParams as stored in `ZSTD_CCtx_params` (zero means "unset").
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CParamsRaw {
    pub window_log: u32,
    pub chain_log: u32,
    pub hash_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub strategy: u32,
}

const fn cp(w: u32, c: u32, h: u32, s: u32, l: u32, t: u32, st: Strategy) -> CParams {
    CParams {
        window_log: w,
        chain_log: c,
        hash_log: h,
        search_log: s,
        min_match: l,
        target_length: t,
        strategy: st,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FParams {
    pub content_size_flag: bool,
    pub checksum_flag: bool,
    pub no_dict_id_flag: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LdmParams {
    pub enable_ldm: ParamSwitch,
    pub hash_log: u32,
    pub bucket_size_log: u32,
    pub min_match_length: u32,
    pub hash_rate_log: u32,
    pub window_log: u32,
}

/// `ZSTD_format_e`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormatE {
    Zstd1 = 0,
    Zstd1Magicless = 1,
}

/// `ZSTD_CCtx_params`.
#[derive(Clone, Debug)]
pub struct CCtxParams {
    pub format: FormatE,
    pub c_params: CParamsRaw,
    pub f_params: FParams,
    pub compression_level: i32,
    pub force_window: bool,
    pub target_cblock_size: usize,
    pub attach_dict_pref: DictAttachPref,
    pub literal_compression_mode: ParamSwitch,
    pub nb_workers: i32,
    pub job_size: usize,
    pub overlap_log: i32,
    pub rsyncable: i32,
    pub ldm_params: LdmParams,
    pub enable_dedicated_dict_search: bool,
    pub in_buffer_mode: i32,
    pub out_buffer_mode: i32,
    pub src_size_hint: i32,
    pub block_delimiters: i32,
    pub validate_sequences: i32,
    pub use_block_splitter: ParamSwitch,
    pub use_row_match_finder: ParamSwitch,
    pub deterministic_ref_prefix: bool,
    pub prefetch_cdict_tables: ParamSwitch,
    pub enable_match_finder_fallback: i32,
    pub max_block_size: usize,
    pub search_for_external_repcodes: ParamSwitch,
}

/// Fully resolved params (C: `ZSTD_CCtx_params` after `ZSTD_getCParamsFromCCtxParams`
/// and the `resolve*` calls); cParams are concrete.
#[derive(Clone, Debug)]
pub struct AppliedParams {
    pub format: FormatE,
    pub c_params: CParams,
    pub f_params: FParams,
    pub compression_level: i32,
    pub force_window: bool,
    pub target_cblock_size: usize,
    pub literal_compression_mode: ParamSwitch,
    pub ldm_params: LdmParams,
    pub attach_dict_pref: DictAttachPref,
    pub use_block_splitter: ParamSwitch,
    pub use_row_match_finder: ParamSwitch,
    pub max_block_size: usize,
    pub in_buffer_mode: i32,
    pub out_buffer_mode: i32,
    pub deterministic_ref_prefix: bool,
    pub prefetch_cdict_tables: ParamSwitch,
    pub enable_dedicated_dict_search: bool,
    pub search_for_external_repcodes: ParamSwitch,
    pub validate_sequences: i32,
}

impl CCtxParams {
    /// C: `ZSTD_CCtxParams_init`.
    pub fn new(compression_level: i32) -> CCtxParams {
        CCtxParams {
            format: FormatE::Zstd1,
            c_params: CParamsRaw::default(),
            f_params: FParams {
                content_size_flag: true,
                checksum_flag: false,
                no_dict_id_flag: false,
            },
            compression_level,
            force_window: false,
            target_cblock_size: 0,
            attach_dict_pref: DictAttachPref::Default,
            literal_compression_mode: ParamSwitch::Auto,
            nb_workers: 0,
            job_size: 0,
            overlap_log: 0,
            rsyncable: 0,
            ldm_params: LdmParams {
                enable_ldm: ParamSwitch::Auto,
                hash_log: 0,
                bucket_size_log: 0,
                min_match_length: 0,
                hash_rate_log: 0,
                window_log: 0,
            },
            enable_dedicated_dict_search: false,
            in_buffer_mode: 0,
            out_buffer_mode: 0,
            src_size_hint: 0,
            block_delimiters: 0,
            validate_sequences: 0,
            use_block_splitter: ParamSwitch::Auto,
            use_row_match_finder: ParamSwitch::Auto,
            deterministic_ref_prefix: false,
            prefetch_cdict_tables: ParamSwitch::Auto,
            enable_match_finder_fallback: 0,
            max_block_size: 0,
            search_for_external_repcodes: ParamSwitch::Auto,
        }
    }
}

/// `ZSTD_bounds` (lower, upper); `Err` for unknown parameters.
pub fn cparam_bounds(param: i32) -> Res<(i32, i32)> {
    Ok(match param {
        C_COMPRESSION_LEVEL => (zstd_min_clevel(), ZSTD_MAX_CLEVEL),
        C_WINDOW_LOG => (ZSTD_WINDOWLOG_MIN as i32, ZSTD_WINDOWLOG_MAX as i32),
        C_HASH_LOG => (ZSTD_HASHLOG_MIN as i32, ZSTD_HASHLOG_MAX as i32),
        C_CHAIN_LOG => (ZSTD_CHAINLOG_MIN as i32, ZSTD_CHAINLOG_MAX as i32),
        C_SEARCH_LOG => (ZSTD_SEARCHLOG_MIN as i32, ZSTD_SEARCHLOG_MAX as i32),
        C_MIN_MATCH => (ZSTD_MINMATCH_MIN as i32, ZSTD_MINMATCH_MAX as i32),
        C_TARGET_LENGTH => (ZSTD_TARGETLENGTH_MIN as i32, ZSTD_TARGETLENGTH_MAX as i32),
        C_STRATEGY => (1, 9),
        C_CONTENT_SIZE_FLAG | C_CHECKSUM_FLAG | C_DICT_ID_FLAG => (0, 1),
        C_NB_WORKERS => (0, 256),
        C_JOB_SIZE => (0, 1 << 30),
        C_OVERLAP_LOG => (0, 9),
        C_ENABLE_DEDICATED_DICT_SEARCH => (0, 1),
        C_ENABLE_LDM => (0, 2),
        C_LDM_HASH_LOG => (ZSTD_LDM_HASHLOG_MIN as i32, ZSTD_LDM_HASHLOG_MAX as i32),
        C_LDM_MIN_MATCH => (ZSTD_LDM_MINMATCH_MIN as i32, ZSTD_LDM_MINMATCH_MAX as i32),
        C_LDM_BUCKET_SIZE_LOG => (
            ZSTD_LDM_BUCKETSIZELOG_MIN as i32,
            ZSTD_LDM_BUCKETSIZELOG_MAX as i32,
        ),
        C_LDM_HASH_RATE_LOG => (
            ZSTD_LDM_HASHRATELOG_MIN as i32,
            ZSTD_LDM_HASHRATELOG_MAX as i32,
        ),
        C_RSYNCABLE | C_FORCE_MAX_WINDOW => (0, 1),
        C_FORMAT => (0, 1),
        C_FORCE_ATTACH_DICT => (0, 3),
        C_LITERAL_COMPRESSION_MODE => (0, 2),
        C_TARGET_CBLOCK_SIZE => (ZSTD_TARGETCBLOCKSIZE_MIN, ZSTD_TARGETCBLOCKSIZE_MAX),
        C_SRC_SIZE_HINT => (ZSTD_SRCSIZEHINT_MIN, ZSTD_SRCSIZEHINT_MAX),
        C_STABLE_IN_BUFFER | C_STABLE_OUT_BUFFER => (0, 1),
        C_BLOCK_DELIMITERS => (0, 1),
        C_VALIDATE_SEQUENCES => (0, 1),
        C_USE_BLOCK_SPLITTER | C_USE_ROW_MATCH_FINDER => (0, 2),
        C_DETERMINISTIC_REF_PREFIX => (0, 1),
        C_PREFETCH_CDICT_TABLES => (0, 2),
        C_ENABLE_SEQ_PRODUCER_FALLBACK => (0, 1),
        C_MAX_BLOCK_SIZE => (ZSTD_BLOCKSIZE_MAX_MIN, ZSTD_BLOCKSIZE_MAX as i32),
        C_SEARCH_FOR_EXTERNAL_REPCODES => (0, 2),
        _ => return Err(ZErr::ParameterUnsupported),
    })
}

pub fn cparam_within_bounds(param: i32, value: i32) -> bool {
    match cparam_bounds(param) {
        Ok((lo, hi)) => value >= lo && value <= hi,
        Err(_) => false,
    }
}

fn boundcheck(param: i32, value: i32) -> Res<()> {
    if cparam_within_bounds(param, value) {
        Ok(())
    } else {
        Err(ZErr::ParameterOutOfBound)
    }
}

pub fn zstd_min_clevel() -> i32 {
    -(ZSTD_TARGETLENGTH_MAX as i32)
}

/// C: `ZSTD_CCtxParams_setParameter`. Returns the C return value (as usize, or 0).
pub fn set_parameter(p: &mut CCtxParams, param: i32, value: i32) -> Res<usize> {
    let mut value = value;
    match param {
        C_FORMAT => {
            boundcheck(param, value)?;
            p.format = if value == 1 {
                FormatE::Zstd1Magicless
            } else {
                FormatE::Zstd1
            };
            Ok(value as usize)
        }
        C_COMPRESSION_LEVEL => {
            let (lo, hi) = cparam_bounds(param)?;
            value = value.clamp(lo, hi);
            p.compression_level = if value == 0 {
                ZSTD_CLEVEL_DEFAULT
            } else {
                value
            };
            Ok(if p.compression_level >= 0 {
                p.compression_level as usize
            } else {
                0
            })
        }
        C_WINDOW_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.window_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_HASH_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.hash_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_CHAIN_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.chain_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_SEARCH_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.search_log = value as u32;
            Ok(value as usize)
        }
        C_MIN_MATCH => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.min_match = value as u32;
            Ok(value as u32 as usize)
        }
        C_TARGET_LENGTH => {
            boundcheck(param, value)?;
            p.c_params.target_length = value as u32;
            Ok(value as u32 as usize)
        }
        C_STRATEGY => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.c_params.strategy = value as u32;
            Ok(value as u32 as usize)
        }
        C_CONTENT_SIZE_FLAG => {
            p.f_params.content_size_flag = value != 0;
            Ok((value != 0) as usize)
        }
        C_CHECKSUM_FLAG => {
            p.f_params.checksum_flag = value != 0;
            Ok((value != 0) as usize)
        }
        C_DICT_ID_FLAG => {
            p.f_params.no_dict_id_flag = value == 0;
            Ok((value != 0) as usize)
        }
        C_FORCE_MAX_WINDOW => {
            p.force_window = value != 0;
            Ok((value != 0) as usize)
        }
        C_FORCE_ATTACH_DICT => {
            boundcheck(param, value)?;
            p.attach_dict_pref = match value {
                1 => DictAttachPref::ForceAttach,
                2 => DictAttachPref::ForceCopy,
                3 => DictAttachPref::ForceLoad,
                _ => DictAttachPref::Default,
            };
            Ok(value as usize)
        }
        C_LITERAL_COMPRESSION_MODE => {
            boundcheck(param, value)?;
            p.literal_compression_mode = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        // DEVIATION: multithreaded compression is accepted and recorded but not executed
        // (the single-threaded encoder produces the frame); see docs/deviations.md.
        C_NB_WORKERS => {
            p.nb_workers = value.clamp(0, 256);
            Ok(p.nb_workers as usize)
        }
        C_JOB_SIZE => {
            if value != 0 && value < (512 << 10) {
                value = 512 << 10;
            }
            boundcheck(param, value)?;
            p.job_size = value as usize;
            Ok(value as usize)
        }
        C_OVERLAP_LOG => {
            boundcheck(param, value)?;
            p.overlap_log = value;
            Ok(value as usize)
        }
        C_RSYNCABLE => {
            boundcheck(param, value)?;
            p.rsyncable = value;
            Ok(value as usize)
        }
        C_ENABLE_DEDICATED_DICT_SEARCH => {
            p.enable_dedicated_dict_search = value != 0;
            Ok((value != 0) as usize)
        }
        C_ENABLE_LDM => {
            boundcheck(param, value)?;
            p.ldm_params.enable_ldm = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        C_LDM_HASH_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.ldm_params.hash_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_LDM_MIN_MATCH => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.ldm_params.min_match_length = value as u32;
            Ok(value as u32 as usize)
        }
        C_LDM_BUCKET_SIZE_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.ldm_params.bucket_size_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_LDM_HASH_RATE_LOG => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.ldm_params.hash_rate_log = value as u32;
            Ok(value as u32 as usize)
        }
        C_TARGET_CBLOCK_SIZE => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.target_cblock_size = value as u32 as usize;
            Ok(value as u32 as usize)
        }
        C_SRC_SIZE_HINT => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.src_size_hint = value;
            Ok(value as usize)
        }
        C_STABLE_IN_BUFFER => {
            boundcheck(param, value)?;
            p.in_buffer_mode = value;
            Ok(value as usize)
        }
        C_STABLE_OUT_BUFFER => {
            boundcheck(param, value)?;
            p.out_buffer_mode = value;
            Ok(value as usize)
        }
        C_BLOCK_DELIMITERS => {
            boundcheck(param, value)?;
            p.block_delimiters = value;
            Ok(value as usize)
        }
        C_VALIDATE_SEQUENCES => {
            boundcheck(param, value)?;
            p.validate_sequences = value;
            Ok(value as usize)
        }
        C_USE_BLOCK_SPLITTER => {
            boundcheck(param, value)?;
            p.use_block_splitter = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        C_USE_ROW_MATCH_FINDER => {
            boundcheck(param, value)?;
            p.use_row_match_finder = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        C_DETERMINISTIC_REF_PREFIX => {
            boundcheck(param, value)?;
            p.deterministic_ref_prefix = value != 0;
            Ok((value != 0) as usize)
        }
        C_PREFETCH_CDICT_TABLES => {
            boundcheck(param, value)?;
            p.prefetch_cdict_tables = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        C_ENABLE_SEQ_PRODUCER_FALLBACK => {
            boundcheck(param, value)?;
            p.enable_match_finder_fallback = value;
            Ok(value as usize)
        }
        C_MAX_BLOCK_SIZE => {
            if value != 0 {
                boundcheck(param, value)?;
            }
            p.max_block_size = value as usize;
            Ok(value as usize)
        }
        C_SEARCH_FOR_EXTERNAL_REPCODES => {
            boundcheck(param, value)?;
            p.search_for_external_repcodes = ParamSwitch::from_i32(value);
            Ok(value as usize)
        }
        _ => Err(ZErr::ParameterUnsupported),
    }
}

/// C: `ZSTD_isUpdateAuthorized` (parameters changeable mid-stream).
pub fn is_update_authorized(param: i32) -> Res<bool> {
    match param {
        C_COMPRESSION_LEVEL | C_HASH_LOG | C_CHAIN_LOG | C_SEARCH_LOG | C_MIN_MATCH
        | C_TARGET_LENGTH | C_STRATEGY => Ok(true),
        C_FORMAT
        | C_WINDOW_LOG
        | C_CONTENT_SIZE_FLAG
        | C_CHECKSUM_FLAG
        | C_DICT_ID_FLAG
        | C_FORCE_MAX_WINDOW
        | C_NB_WORKERS
        | C_JOB_SIZE
        | C_OVERLAP_LOG
        | C_RSYNCABLE
        | C_ENABLE_DEDICATED_DICT_SEARCH
        | C_ENABLE_LDM
        | C_LDM_HASH_LOG
        | C_LDM_MIN_MATCH
        | C_LDM_BUCKET_SIZE_LOG
        | C_LDM_HASH_RATE_LOG
        | C_FORCE_ATTACH_DICT
        | C_LITERAL_COMPRESSION_MODE
        | C_TARGET_CBLOCK_SIZE
        | C_SRC_SIZE_HINT
        | C_STABLE_IN_BUFFER
        | C_STABLE_OUT_BUFFER
        | C_BLOCK_DELIMITERS
        | C_VALIDATE_SEQUENCES
        | C_USE_BLOCK_SPLITTER
        | C_USE_ROW_MATCH_FINDER
        | C_DETERMINISTIC_REF_PREFIX
        | C_PREFETCH_CDICT_TABLES
        | C_ENABLE_SEQ_PRODUCER_FALLBACK
        | C_MAX_BLOCK_SIZE
        | C_SEARCH_FOR_EXTERNAL_REPCODES => Ok(false),
        _ => Err(ZErr::ParameterUnsupported),
    }
}

// ---------------------------------------------------------------------------
// resolve* helpers

/// C: `ZSTD_rowMatchFinderSupported`.
pub fn row_match_finder_supported(strategy: Strategy) -> bool {
    strategy >= Strategy::Greedy && strategy <= Strategy::Lazy2
}

/// C: `ZSTD_rowMatchFinderUsed`.
pub fn row_match_finder_used(strategy: Strategy, mode: ParamSwitch) -> bool {
    row_match_finder_supported(strategy) && mode == ParamSwitch::Enable
}

/// C: `ZSTD_resolveRowMatchFinderMode` (SIMD128 assumed: NEON/SSE2 build).
pub fn resolve_row_match_finder_mode(mode: ParamSwitch, c: &CParams) -> ParamSwitch {
    if mode != ParamSwitch::Auto {
        return mode;
    }
    if !row_match_finder_supported(c.strategy) {
        return ParamSwitch::Disable;
    }
    if c.window_log > 14 {
        ParamSwitch::Enable
    } else {
        ParamSwitch::Disable
    }
}

/// C: `ZSTD_resolveBlockSplitterMode`.
pub fn resolve_block_splitter_mode(mode: ParamSwitch, c: &CParams) -> ParamSwitch {
    if mode != ParamSwitch::Auto {
        return mode;
    }
    if c.strategy >= Strategy::BtOpt && c.window_log >= 17 {
        ParamSwitch::Enable
    } else {
        ParamSwitch::Disable
    }
}

/// C: `ZSTD_allocateChainTable`.
pub fn allocate_chain_table(strategy: Strategy, use_row: ParamSwitch, for_dds_dict: bool) -> bool {
    for_dds_dict || (strategy != Strategy::Fast && !row_match_finder_used(strategy, use_row))
}

/// C: `ZSTD_resolveEnableLdm`.
pub fn resolve_enable_ldm(mode: ParamSwitch, c: &CParams) -> ParamSwitch {
    if mode != ParamSwitch::Auto {
        return mode;
    }
    if c.strategy >= Strategy::BtOpt && c.window_log >= 27 {
        ParamSwitch::Enable
    } else {
        ParamSwitch::Disable
    }
}

pub fn resolve_max_block_size(m: usize) -> usize {
    if m == 0 {
        ZSTD_BLOCKSIZE_MAX
    } else {
        m
    }
}

/// C: `ZSTD_resolveExternalRepcodeSearch`.
pub fn resolve_external_repcode_search(v: ParamSwitch, clevel: i32) -> ParamSwitch {
    if v != ParamSwitch::Auto {
        return v;
    }
    if clevel < 10 {
        ParamSwitch::Disable
    } else {
        ParamSwitch::Enable
    }
}

/// C: `ZSTD_CDictIndicesAreTagged`.
pub fn cdict_indices_are_tagged(c: &CParams) -> bool {
    c.strategy == Strategy::Fast || c.strategy == Strategy::DFast
}

/// C: `ZSTD_cycleLog`.
pub fn cycle_log(hash_log: u32, strat: Strategy) -> u32 {
    hash_log - (strat >= Strategy::BtLazy2) as u32
}

/// C: `ZSTD_checkCParams`.
pub fn check_cparams(c: &CParams) -> Res<()> {
    boundcheck(C_WINDOW_LOG, c.window_log as i32)?;
    boundcheck(C_CHAIN_LOG, c.chain_log as i32)?;
    boundcheck(C_HASH_LOG, c.hash_log as i32)?;
    boundcheck(C_SEARCH_LOG, c.search_log as i32)?;
    boundcheck(C_MIN_MATCH, c.min_match as i32)?;
    boundcheck(C_TARGET_LENGTH, c.target_length as i32)?;
    boundcheck(C_STRATEGY, c.strategy as i32)?;
    Ok(())
}

fn dict_and_window_log(window_log: u32, src_size: u64, dict_size: u64) -> u32 {
    let max_window_size: u64 = 1u64 << ZSTD_WINDOWLOG_MAX;
    if dict_size == 0 {
        return window_log;
    }
    let window_size = 1u64 << window_log;
    let dict_and_window_size = dict_size + window_size;
    if window_size >= dict_size + src_size {
        window_log
    } else if dict_and_window_size >= max_window_size {
        ZSTD_WINDOWLOG_MAX
    } else {
        highbit32((dict_and_window_size as u32).wrapping_sub(1)) + 1
    }
}

/// C: `ZSTD_adjustCParams_internal`.
pub fn adjust_cparams_internal(
    mut c: CParams,
    mut src_size: u64,
    mut dict_size: usize,
    mode: CParamMode,
    use_row: ParamSwitch,
) -> CParams {
    let min_src_size: u64 = 513;
    let max_window_resize: u64 = 1u64 << (ZSTD_WINDOWLOG_MAX - 1);
    match mode {
        CParamMode::Unknown | CParamMode::NoAttachDict => {}
        CParamMode::CreateCDict => {
            if dict_size != 0 && src_size == ZSTD_CONTENTSIZE_UNKNOWN {
                src_size = min_src_size;
            }
        }
        CParamMode::AttachDict => dict_size = 0,
    }
    if src_size <= max_window_resize && (dict_size as u64) <= max_window_resize {
        let t_size = (src_size.wrapping_add(dict_size as u64)) as u32;
        let hash_size_min: u32 = 1 << ZSTD_HASHLOG_MIN;
        let src_log = if t_size < hash_size_min {
            ZSTD_HASHLOG_MIN
        } else {
            highbit32(t_size - 1) + 1
        };
        if c.window_log > src_log {
            c.window_log = src_log;
        }
    }
    if src_size != ZSTD_CONTENTSIZE_UNKNOWN {
        let daw = dict_and_window_log(c.window_log, src_size, dict_size as u64);
        let cl = cycle_log(c.chain_log, c.strategy);
        if c.hash_log > daw + 1 {
            c.hash_log = daw + 1;
        }
        if cl > daw {
            c.chain_log -= cl - daw;
        }
    }
    if c.window_log < ZSTD_WINDOWLOG_ABSOLUTEMIN {
        c.window_log = ZSTD_WINDOWLOG_ABSOLUTEMIN;
    }
    if mode == CParamMode::CreateCDict && cdict_indices_are_tagged(&c) {
        let max_short_cache_hash_log = 32 - ZSTD_SHORT_CACHE_TAG_BITS;
        if c.hash_log > max_short_cache_hash_log {
            c.hash_log = max_short_cache_hash_log;
        }
        if c.chain_log > max_short_cache_hash_log {
            c.chain_log = max_short_cache_hash_log;
        }
    }
    let use_row = if use_row == ParamSwitch::Auto {
        ParamSwitch::Enable
    } else {
        use_row
    };
    if row_match_finder_used(c.strategy, use_row) {
        let row_log = c.search_log.clamp(4, 6);
        let max_row_hash_log = 32 - ZSTD_ROW_HASH_TAG_BITS;
        let max_hash_log = max_row_hash_log + row_log;
        if c.hash_log > max_hash_log {
            c.hash_log = max_hash_log;
        }
    }
    c
}

/// C: `ZSTD_clampCParams`.
pub fn clamp_cparams(mut c: CParams) -> CParams {
    let cl = |v: u32, p: i32| -> u32 {
        let (lo, hi) = cparam_bounds(p).unwrap();
        (v as i32).clamp(lo, hi) as u32
    };
    // Note: C compares `(int)val < lower` (unsigned values > INT_MAX wrap negative).
    c.window_log = cl(c.window_log, C_WINDOW_LOG);
    c.chain_log = cl(c.chain_log, C_CHAIN_LOG);
    c.hash_log = cl(c.hash_log, C_HASH_LOG);
    c.search_log = cl(c.search_log, C_SEARCH_LOG);
    c.min_match = cl(c.min_match, C_MIN_MATCH);
    c.target_length = cl(c.target_length, C_TARGET_LENGTH);
    let s = cl(c.strategy as u32, C_STRATEGY);
    c.strategy = strategy_from_u32(s);
    c
}

pub fn strategy_from_u32(s: u32) -> Strategy {
    match s {
        1 => Strategy::Fast,
        2 => Strategy::DFast,
        3 => Strategy::Greedy,
        4 => Strategy::Lazy,
        5 => Strategy::Lazy2,
        6 => Strategy::BtLazy2,
        7 => Strategy::BtOpt,
        8 => Strategy::BtUltra,
        _ => Strategy::BtUltra2,
    }
}

/// C: `ZSTD_adjustCParams` (public).
pub fn adjust_cparams(c: CParams, mut src_size: u64, dict_size: usize) -> CParams {
    let c = clamp_cparams(c);
    if src_size == 0 {
        src_size = ZSTD_CONTENTSIZE_UNKNOWN;
    }
    adjust_cparams_internal(
        c,
        src_size,
        dict_size,
        CParamMode::Unknown,
        ParamSwitch::Auto,
    )
}

fn get_cparam_row_size(src_size_hint: u64, mut dict_size: usize, mode: CParamMode) -> u64 {
    if mode == CParamMode::AttachDict {
        dict_size = 0;
    }
    let unknown = src_size_hint == ZSTD_CONTENTSIZE_UNKNOWN;
    let added = if unknown && dict_size > 0 { 500 } else { 0 };
    if unknown && dict_size == 0 {
        ZSTD_CONTENTSIZE_UNKNOWN
    } else {
        src_size_hint
            .wrapping_add(dict_size as u64)
            .wrapping_add(added)
    }
}

/// C: `ZSTD_getCParams_internal`.
pub fn get_cparams_internal(
    compression_level: i32,
    src_size_hint: u64,
    dict_size: usize,
    mode: CParamMode,
) -> CParams {
    let r_size = get_cparam_row_size(src_size_hint, dict_size, mode);
    let kb = 1024u64;
    let table_id = ((r_size <= 256 * kb) as usize)
        + ((r_size <= 128 * kb) as usize)
        + ((r_size <= 16 * kb) as usize);
    let row = if compression_level == 0 {
        ZSTD_CLEVEL_DEFAULT as usize
    } else if compression_level < 0 {
        0
    } else if compression_level > ZSTD_MAX_CLEVEL {
        ZSTD_MAX_CLEVEL as usize
    } else {
        compression_level as usize
    };
    let mut cp = DEFAULT_CPARAMS[table_id][row];
    if compression_level < 0 {
        let clamped = compression_level.max(zstd_min_clevel());
        cp.target_length = (-clamped) as u32;
    }
    adjust_cparams_internal(cp, src_size_hint, dict_size, mode, ParamSwitch::Auto)
}

/// C: `ZSTD_getCParams`.
pub fn get_cparams(compression_level: i32, mut src_size_hint: u64, dict_size: usize) -> CParams {
    if src_size_hint == 0 {
        src_size_hint = ZSTD_CONTENTSIZE_UNKNOWN;
    }
    get_cparams_internal(
        compression_level,
        src_size_hint,
        dict_size,
        CParamMode::Unknown,
    )
}

fn override_cparams(c: &mut CParams, o: &CParamsRaw) {
    if o.window_log != 0 {
        c.window_log = o.window_log;
    }
    if o.hash_log != 0 {
        c.hash_log = o.hash_log;
    }
    if o.chain_log != 0 {
        c.chain_log = o.chain_log;
    }
    if o.search_log != 0 {
        c.search_log = o.search_log;
    }
    if o.min_match != 0 {
        c.min_match = o.min_match;
    }
    if o.target_length != 0 {
        c.target_length = o.target_length;
    }
    if o.strategy != 0 {
        c.strategy = strategy_from_u32(o.strategy);
    }
}

/// C: `ZSTD_getCParamsFromCCtxParams`.
pub fn get_cparams_from_cctx_params(
    p: &CCtxParams,
    mut src_size_hint: u64,
    dict_size: usize,
    mode: CParamMode,
) -> CParams {
    if src_size_hint == ZSTD_CONTENTSIZE_UNKNOWN && p.src_size_hint > 0 {
        src_size_hint = p.src_size_hint as u64;
    }
    let mut c = get_cparams_internal(p.compression_level, src_size_hint, dict_size, mode);
    if p.ldm_params.enable_ldm == ParamSwitch::Enable {
        c.window_log = ZSTD_LDM_DEFAULT_WINDOW_LOG;
    }
    override_cparams(&mut c, &p.c_params);
    adjust_cparams_internal(c, src_size_hint, dict_size, mode, p.use_row_match_finder)
}

pub const DEFAULT_CPARAMS: [[CParams; 23]; 4] = [
    [
        cp(19, 12, 13, 1, 6, 1, Strategy::Fast),
        cp(19, 13, 14, 1, 7, 0, Strategy::Fast),
        cp(20, 15, 16, 1, 6, 0, Strategy::Fast),
        cp(21, 16, 17, 1, 5, 0, Strategy::DFast),
        cp(21, 18, 18, 1, 5, 0, Strategy::DFast),
        cp(21, 18, 19, 3, 5, 2, Strategy::Greedy),
        cp(21, 18, 19, 3, 5, 4, Strategy::Lazy),
        cp(21, 19, 20, 4, 5, 8, Strategy::Lazy),
        cp(21, 19, 20, 4, 5, 16, Strategy::Lazy2),
        cp(22, 20, 21, 4, 5, 16, Strategy::Lazy2),
        cp(22, 21, 22, 5, 5, 16, Strategy::Lazy2),
        cp(22, 21, 22, 6, 5, 16, Strategy::Lazy2),
        cp(22, 22, 23, 6, 5, 32, Strategy::Lazy2),
        cp(22, 22, 22, 4, 5, 32, Strategy::BtLazy2),
        cp(22, 22, 23, 5, 5, 32, Strategy::BtLazy2),
        cp(22, 23, 23, 6, 5, 32, Strategy::BtLazy2),
        cp(22, 22, 22, 5, 5, 48, Strategy::BtOpt),
        cp(23, 23, 22, 5, 4, 64, Strategy::BtOpt),
        cp(23, 23, 22, 6, 3, 64, Strategy::BtUltra),
        cp(23, 24, 22, 7, 3, 256, Strategy::BtUltra2),
        cp(25, 25, 23, 7, 3, 256, Strategy::BtUltra2),
        cp(26, 26, 24, 7, 3, 512, Strategy::BtUltra2),
        cp(27, 27, 25, 9, 3, 999, Strategy::BtUltra2),
    ],
    [
        cp(18, 12, 13, 1, 5, 1, Strategy::Fast),
        cp(18, 13, 14, 1, 6, 0, Strategy::Fast),
        cp(18, 14, 14, 1, 5, 0, Strategy::DFast),
        cp(18, 16, 16, 1, 4, 0, Strategy::DFast),
        cp(18, 16, 17, 3, 5, 2, Strategy::Greedy),
        cp(18, 17, 18, 5, 5, 2, Strategy::Greedy),
        cp(18, 18, 19, 3, 5, 4, Strategy::Lazy),
        cp(18, 18, 19, 4, 4, 4, Strategy::Lazy),
        cp(18, 18, 19, 4, 4, 8, Strategy::Lazy2),
        cp(18, 18, 19, 5, 4, 8, Strategy::Lazy2),
        cp(18, 18, 19, 6, 4, 8, Strategy::Lazy2),
        cp(18, 18, 19, 5, 4, 12, Strategy::BtLazy2),
        cp(18, 19, 19, 7, 4, 12, Strategy::BtLazy2),
        cp(18, 18, 19, 4, 4, 16, Strategy::BtOpt),
        cp(18, 18, 19, 4, 3, 32, Strategy::BtOpt),
        cp(18, 18, 19, 6, 3, 128, Strategy::BtOpt),
        cp(18, 19, 19, 6, 3, 128, Strategy::BtUltra),
        cp(18, 19, 19, 8, 3, 256, Strategy::BtUltra),
        cp(18, 19, 19, 6, 3, 128, Strategy::BtUltra2),
        cp(18, 19, 19, 8, 3, 256, Strategy::BtUltra2),
        cp(18, 19, 19, 10, 3, 512, Strategy::BtUltra2),
        cp(18, 19, 19, 12, 3, 512, Strategy::BtUltra2),
        cp(18, 19, 19, 13, 3, 999, Strategy::BtUltra2),
    ],
    [
        cp(17, 12, 12, 1, 5, 1, Strategy::Fast),
        cp(17, 12, 13, 1, 6, 0, Strategy::Fast),
        cp(17, 13, 15, 1, 5, 0, Strategy::Fast),
        cp(17, 15, 16, 2, 5, 0, Strategy::DFast),
        cp(17, 17, 17, 2, 4, 0, Strategy::DFast),
        cp(17, 16, 17, 3, 4, 2, Strategy::Greedy),
        cp(17, 16, 17, 3, 4, 4, Strategy::Lazy),
        cp(17, 16, 17, 3, 4, 8, Strategy::Lazy2),
        cp(17, 16, 17, 4, 4, 8, Strategy::Lazy2),
        cp(17, 16, 17, 5, 4, 8, Strategy::Lazy2),
        cp(17, 16, 17, 6, 4, 8, Strategy::Lazy2),
        cp(17, 17, 17, 5, 4, 8, Strategy::BtLazy2),
        cp(17, 18, 17, 7, 4, 12, Strategy::BtLazy2),
        cp(17, 18, 17, 3, 4, 12, Strategy::BtOpt),
        cp(17, 18, 17, 4, 3, 32, Strategy::BtOpt),
        cp(17, 18, 17, 6, 3, 256, Strategy::BtOpt),
        cp(17, 18, 17, 6, 3, 128, Strategy::BtUltra),
        cp(17, 18, 17, 8, 3, 256, Strategy::BtUltra),
        cp(17, 18, 17, 10, 3, 512, Strategy::BtUltra),
        cp(17, 18, 17, 5, 3, 256, Strategy::BtUltra2),
        cp(17, 18, 17, 7, 3, 512, Strategy::BtUltra2),
        cp(17, 18, 17, 9, 3, 512, Strategy::BtUltra2),
        cp(17, 18, 17, 11, 3, 999, Strategy::BtUltra2),
    ],
    [
        cp(14, 12, 13, 1, 5, 1, Strategy::Fast),
        cp(14, 14, 15, 1, 5, 0, Strategy::Fast),
        cp(14, 14, 15, 1, 4, 0, Strategy::Fast),
        cp(14, 14, 15, 2, 4, 0, Strategy::DFast),
        cp(14, 14, 14, 4, 4, 2, Strategy::Greedy),
        cp(14, 14, 14, 3, 4, 4, Strategy::Lazy),
        cp(14, 14, 14, 4, 4, 8, Strategy::Lazy2),
        cp(14, 14, 14, 6, 4, 8, Strategy::Lazy2),
        cp(14, 14, 14, 8, 4, 8, Strategy::Lazy2),
        cp(14, 15, 14, 5, 4, 8, Strategy::BtLazy2),
        cp(14, 15, 14, 9, 4, 8, Strategy::BtLazy2),
        cp(14, 15, 14, 3, 4, 12, Strategy::BtOpt),
        cp(14, 15, 14, 4, 3, 24, Strategy::BtOpt),
        cp(14, 15, 14, 5, 3, 32, Strategy::BtUltra),
        cp(14, 15, 15, 6, 3, 64, Strategy::BtUltra),
        cp(14, 15, 15, 7, 3, 256, Strategy::BtUltra),
        cp(14, 15, 15, 5, 3, 48, Strategy::BtUltra2),
        cp(14, 15, 15, 6, 3, 128, Strategy::BtUltra2),
        cp(14, 15, 15, 7, 3, 256, Strategy::BtUltra2),
        cp(14, 15, 15, 8, 3, 256, Strategy::BtUltra2),
        cp(14, 15, 15, 8, 3, 512, Strategy::BtUltra2),
        cp(14, 15, 15, 9, 3, 512, Strategy::BtUltra2),
        cp(14, 15, 15, 10, 3, 999, Strategy::BtUltra2),
    ],
];
