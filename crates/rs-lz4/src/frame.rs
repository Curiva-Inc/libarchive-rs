//! LZ4 frame format (`lib/lz4frame.c`, v1.9.4): compression contexts, one-shot
//! frame compression, dictionary (`CDict`) support, the streaming decoder and
//! the error-code vocabulary.
//!
//! Differences from the C API (all intentional, all documented in the crate
//! report):
//! * Results are `Result<usize, Error>`; [`Error::code`] gives the C `size_t`
//!   encoding and [`is_error`] / [`get_error_name`] / [`get_error_code`] accept it.
//! * No custom allocators, no version check at context creation (C has none either).
//! * C compression streams keep pointers into user memory. Here the streams own
//!   their history; where C decides between "prefix" and "external dictionary"
//!   mode by comparing addresses, this port tracks an abstract address
//!   (internal buffer offset, or "src of this call") and, only for
//!   `stable_src` input spread over several calls, relies on
//!   [`CompressOptions::src_contiguous`] to say that the new `src` directly
//!   follows the previous one in memory.
//! * Invalid `blockSizeID` values (1..=3, >7) are rejected by `compress_begin`
//!   with `maxBlockSize_invalid` (C stores the error code as a block size and
//!   behaves unpredictably).

use crate::block::Stream;
use crate::decode::{decompress_safe_using_dict, Dict};
use crate::hc::{compress_hc_ext_state_fast_reset, StreamHc};
use crate::xxh32::{xxh32, Xxh32State};
use std::sync::Arc;

/// `LZ4F_VERSION`
pub const VERSION: u32 = 100;
/// `LZ4F_MAGICNUMBER`
pub const MAGICNUMBER: u32 = 0x184D_2204;
/// `LZ4F_MAGIC_SKIPPABLE_START`
pub const MAGIC_SKIPPABLE_START: u32 = 0x184D_2A50;
/// `LZ4F_HEADER_SIZE_MIN`
pub const HEADER_SIZE_MIN: usize = 7;
/// `LZ4F_HEADER_SIZE_MAX`
pub const HEADER_SIZE_MAX: usize = 19;
/// `LZ4F_BLOCK_HEADER_SIZE`
pub const BLOCK_HEADER_SIZE: usize = 4;
/// `LZ4F_BLOCK_CHECKSUM_SIZE`
pub const BLOCK_CHECKSUM_SIZE: usize = 4;
/// `LZ4F_MIN_SIZE_TO_KNOW_HEADER_LENGTH`
pub const MIN_SIZE_TO_KNOW_HEADER_LENGTH: usize = 5;

const BLOCKUNCOMPRESSED_FLAG: u32 = 0x8000_0000;
const KB64: usize = 64 * 1024;
const HC_CLEVEL_MIN: i32 = 3;
const HC_CLEVEL_MAX: i32 = 12;
const HC_CLEVEL_DEFAULT: i32 = 9;

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// `LZ4F_errorCodes` (without `OK_NoError` and `maxCode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Error {
    Generic = 1,
    MaxBlockSizeInvalid,
    BlockModeInvalid,
    ContentChecksumFlagInvalid,
    CompressionLevelInvalid,
    HeaderVersionWrong,
    BlockChecksumInvalid,
    ReservedFlagSet,
    AllocationFailed,
    SrcSizeTooLarge,
    DstMaxSizeTooSmall,
    FrameHeaderIncomplete,
    FrameTypeUnknown,
    FrameSizeWrong,
    SrcPtrWrong,
    DecompressionFailed,
    HeaderChecksumInvalid,
    ContentChecksumInvalid,
    FrameDecodingAlreadyStarted,
    CompressionStateUninitialized,
    ParameterNull,
}

/// `LZ4F_ERROR_maxCode`
pub const ERROR_MAX_CODE: usize = 22;

static ERROR_STRINGS: [&str; 23] = [
    "OK_NoError",
    "ERROR_GENERIC",
    "ERROR_maxBlockSize_invalid",
    "ERROR_blockMode_invalid",
    "ERROR_contentChecksumFlag_invalid",
    "ERROR_compressionLevel_invalid",
    "ERROR_headerVersion_wrong",
    "ERROR_blockChecksum_invalid",
    "ERROR_reservedFlag_set",
    "ERROR_allocation_failed",
    "ERROR_srcSize_tooLarge",
    "ERROR_dstMaxSize_tooSmall",
    "ERROR_frameHeader_incomplete",
    "ERROR_frameType_unknown",
    "ERROR_frameSize_wrong",
    "ERROR_srcPtr_wrong",
    "ERROR_decompressionFailed",
    "ERROR_headerChecksum_invalid",
    "ERROR_contentChecksum_invalid",
    "ERROR_frameDecoding_alreadyStarted",
    "ERROR_compressionState_uninitialized",
    "ERROR_parameter_null",
    "ERROR_maxCode",
];

impl Error {
    /// The C `size_t` encoding of this error (`-(ptrdiff_t)code`).
    pub fn code(self) -> usize {
        (self as usize).wrapping_neg()
    }

    /// Decode a C `size_t` result into an error, if it is one.
    pub fn from_code(code: usize) -> Option<Error> {
        if !is_error(code) {
            return None;
        }
        Some(ERRORS[code.wrapping_neg()])
    }

    /// `LZ4F_getErrorName` for this error.
    pub fn name(self) -> &'static str {
        ERROR_STRINGS[self as usize]
    }
}

static ERRORS: [Error; 22] = [
    Error::Generic, // index 0 is OK_NoError and never used
    Error::Generic,
    Error::MaxBlockSizeInvalid,
    Error::BlockModeInvalid,
    Error::ContentChecksumFlagInvalid,
    Error::CompressionLevelInvalid,
    Error::HeaderVersionWrong,
    Error::BlockChecksumInvalid,
    Error::ReservedFlagSet,
    Error::AllocationFailed,
    Error::SrcSizeTooLarge,
    Error::DstMaxSizeTooSmall,
    Error::FrameHeaderIncomplete,
    Error::FrameTypeUnknown,
    Error::FrameSizeWrong,
    Error::SrcPtrWrong,
    Error::DecompressionFailed,
    Error::HeaderChecksumInvalid,
    Error::ContentChecksumInvalid,
    Error::FrameDecodingAlreadyStarted,
    Error::CompressionStateUninitialized,
    Error::ParameterNull,
];

/// `LZ4F_isError`
// C: lib/lz4frame.c:290 LZ4F_isError
pub fn is_error(code: usize) -> bool {
    code > ERROR_MAX_CODE.wrapping_neg()
}

/// `LZ4F_getErrorName`
// C: lib/lz4frame.c:295 LZ4F_getErrorName
pub fn get_error_name(code: usize) -> &'static str {
    if is_error(code) {
        ERROR_STRINGS[code.wrapping_neg()]
    } else {
        "Unspecified error code"
    }
}

/// `LZ4F_getErrorCode`: 0 (`OK_NoError`) when `function_result` is not an error,
/// otherwise the positive `LZ4F_errorCodes` value.
// C: lib/lz4frame.c:302 LZ4F_getErrorCode
pub fn get_error_code(function_result: usize) -> i32 {
    if !is_error(function_result) {
        return 0;
    }
    function_result.wrapping_neg() as i32
}

/// Encode a frame result the way C returns it (`size_t`).
pub fn result_to_code(r: Result<usize>) -> usize {
    match r {
        Ok(n) => n,
        Err(e) => e.code(),
    }
}

/// Frame API result.
pub type Result<T> = std::result::Result<T, Error>;

/// `LZ4F_getVersion`
pub fn get_version() -> u32 {
    VERSION
}

/// `LZ4F_compressionLevel_max`
pub fn compression_level_max() -> i32 {
    HC_CLEVEL_MAX
}

// ---------------------------------------------------------------------------------------------
// Public parameter structures (field-for-field the C structs)
// ---------------------------------------------------------------------------------------------

/// `LZ4F_blockSizeID_t` values.
pub const MAX_64KB: u32 = 4;
pub const MAX_256KB: u32 = 5;
pub const MAX_1MB: u32 = 6;
pub const MAX_4MB: u32 = 7;
/// `LZ4F_blockMode_t`
pub const BLOCK_LINKED: u32 = 0;
pub const BLOCK_INDEPENDENT: u32 = 1;
/// `LZ4F_frameType_t`
pub const FRAME: u32 = 0;
pub const SKIPPABLE_FRAME: u32 = 1;

/// `LZ4F_frameInfo_t`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameInfo {
    pub block_size_id: u32,
    pub block_mode: u32,
    pub content_checksum_flag: u32,
    pub frame_type: u32,
    pub content_size: u64,
    pub dict_id: u32,
    pub block_checksum_flag: u32,
}

/// `LZ4F_preferences_t`. `Default` is all zero (what C gets from `memset`); use
/// [`Preferences::init`] for `LZ4F_INIT_PREFERENCES`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Preferences {
    pub frame_info: FrameInfo,
    pub compression_level: i32,
    pub auto_flush: u32,
    pub favor_dec_speed: u32,
}

impl Preferences {
    /// `LZ4F_INIT_PREFERENCES`
    pub fn init() -> Preferences {
        Preferences {
            frame_info: FrameInfo {
                block_size_id: MAX_64KB,
                block_mode: BLOCK_LINKED,
                content_checksum_flag: 0,
                frame_type: FRAME,
                content_size: 0,
                dict_id: 0,
                block_checksum_flag: 0,
            },
            compression_level: 0,
            auto_flush: 0,
            favor_dec_speed: 0,
        }
    }
}

/// `LZ4F_compressOptions_t` plus one port-specific field.
#[derive(Clone, Copy, Debug, Default)]
pub struct CompressOptions {
    /// `stableSrc`: the source buffer stays valid and unmodified for the rest of the frame.
    pub stable_src: u32,
    /// Port-specific. Only meaningful with `stable_src != 0`: this call's `src` starts exactly
    /// where the previous call's `src` ended in memory (C detects this by comparing addresses).
    pub src_contiguous: bool,
}

/// `LZ4F_decompressOptions_t`
#[derive(Clone, Copy, Debug, Default)]
pub struct DecompressOptions {
    /// `stableDst` (history is kept by the decoder anyway; accepted for compatibility).
    pub stable_dst: u32,
    /// `skipChecksums`
    pub skip_checksums: u32,
}

// ---------------------------------------------------------------------------------------------
// Little helpers
// ---------------------------------------------------------------------------------------------

fn read_le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn write_le32(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_le_bytes());
}

fn read_le64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

fn header_checksum(h: &[u8]) -> u8 {
    (xxh32(h, 0) >> 8) as u8
}

/// `LZ4F_getBlockSize` as a raw `size_t` (an error code on invalid input).
fn get_block_size_raw(id: u32) -> usize {
    let mut id = id;
    if id == 0 {
        id = MAX_64KB;
    }
    if !(MAX_64KB..=MAX_4MB).contains(&id) {
        return Error::MaxBlockSizeInvalid.code();
    }
    [64 << 10, 256 << 10, 1 << 20, 4 << 20][(id - MAX_64KB) as usize]
}

/// `LZ4F_getBlockSize`
// C: lib/lz4frame.c:325 LZ4F_getBlockSize
pub fn get_block_size(block_size_id: u32) -> Result<usize> {
    let r = get_block_size_raw(block_size_id);
    if is_error(r) {
        Err(Error::MaxBlockSizeInvalid)
    } else {
        Ok(r)
    }
}

fn optimal_bsid(requested: u32, src_size: usize) -> u32 {
    let mut proposed = MAX_64KB;
    let mut max_block_size: usize = 64 << 10;
    while requested > proposed {
        if src_size <= max_block_size {
            return proposed;
        }
        proposed += 1;
        max_block_size <<= 2;
    }
    requested
}

// C: lib/lz4frame.c:371 LZ4F_compressBound_internal
fn compress_bound_internal(src_size: usize, prefs: &Preferences, already_buffered: usize) -> usize {
    let flush = (prefs.auto_flush | (src_size == 0) as u32) != 0;
    let block_size = get_block_size_raw(prefs.frame_info.block_size_id);
    let max_buffered = block_size.wrapping_sub(1);
    let buffered_size = already_buffered.min(max_buffered);
    let max_src_size = src_size.wrapping_add(buffered_size);
    let nb_full_blocks = (max_src_size / block_size) as u32;
    let partial_block_size = max_src_size & block_size.wrapping_sub(1);
    let last_block_size = if flush { partial_block_size } else { 0 };
    let nb_blocks = nb_full_blocks.wrapping_add((last_block_size > 0) as u32);

    let block_crc_size =
        BLOCK_CHECKSUM_SIZE.wrapping_mul(prefs.frame_info.block_checksum_flag as usize);
    let frame_end = BLOCK_HEADER_SIZE.wrapping_add(
        (prefs.frame_info.content_checksum_flag as usize).wrapping_mul(BLOCK_CHECKSUM_SIZE),
    );

    (BLOCK_HEADER_SIZE.wrapping_add(block_crc_size))
        .wrapping_mul(nb_blocks as usize)
        .wrapping_add(block_size.wrapping_mul(nb_full_blocks as usize))
        .wrapping_add(last_block_size)
        .wrapping_add(frame_end)
}

/// `LZ4F_compressFrameBound`
// C: lib/lz4frame.c:398 LZ4F_compressFrameBound
pub fn compress_frame_bound(src_size: usize, prefs: Option<&Preferences>) -> usize {
    let mut p = prefs.copied().unwrap_or_default();
    p.auto_flush = 1;
    HEADER_SIZE_MAX.wrapping_add(compress_bound_internal(src_size, &p, 0))
}

/// `LZ4F_compressBound`
// C: lib/lz4frame.c:809 LZ4F_compressBound
pub fn compress_bound(src_size: usize, prefs: Option<&Preferences>) -> usize {
    if let Some(p) = prefs {
        if p.auto_flush != 0 {
            return compress_bound_internal(src_size, p, 0);
        }
    }
    let mut null = Preferences::init();
    null.frame_info.content_checksum_flag = 1;
    null.frame_info.block_checksum_flag = 1;
    compress_bound_internal(src_size, prefs.unwrap_or(&null), usize::MAX)
}

// ---------------------------------------------------------------------------------------------
// Dictionary compression
// ---------------------------------------------------------------------------------------------

/// `LZ4F_CDict`: a digested dictionary, shareable between compression contexts.
pub struct CDict {
    fast: Arc<Stream>,
    hc: Arc<StreamHc>,
}

impl CDict {
    /// `LZ4F_createCDict`: only the last 64 KiB of `dict` are used.
    // C: lib/lz4frame.c:529 LZ4F_createCDict_advanced
    pub fn new(dict: &[u8]) -> Arc<CDict> {
        let content = if dict.len() > KB64 {
            &dict[dict.len() - KB64..]
        } else {
            dict
        };
        let mut fast = Stream::new();
        fast.load_dict(content);
        let mut hc = StreamHc::new();
        hc.set_compression_level(HC_CLEVEL_DEFAULT);
        hc.load_dict(content);
        Arc::new(CDict {
            fast: Arc::new(fast),
            hc: Arc::new(hc),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Compression context
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlockCompression {
    Compressed,
    Uncompressed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CompressFn {
    Fast,
    FastContinue,
    Hc,
    HcContinue,
    DoNot,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LastBlock {
    NotDone,
    FromTmpBuffer,
    FromSrcBuffer,
}

/// Abstract memory address: (address space, offset). Space 0 is the context's internal buffer.
type Loc = (u64, usize);

/// `LZ4F_cctx`
pub struct Cctx {
    prefs: Preferences,
    version: u32,
    c_stage: u32,
    cdict: Option<Arc<CDict>>,
    max_block_size: usize,
    max_buffer_size: usize,
    tmp_in: usize,
    tmp_in_size: usize,
    buffered: Vec<u8>,
    total_in_size: u64,
    xxh: Xxh32State,
    fast: Option<Stream>,
    hc: Option<StreamHc>,
    ctx_alloc: u16,
    ctx_state: u16,
    block_compression: BlockCompression,
    // abstract address bookkeeping (replaces pointer comparisons)
    dict_end: Option<Loc>,
    src_space: u64,
    src_end_off: usize,
    scratch: Vec<u8>,
}

impl Default for Cctx {
    fn default() -> Self {
        Cctx::new(VERSION)
    }
}

fn select_compression(block_mode: u32, level: i32, mode: BlockCompression) -> CompressFn {
    if mode == BlockCompression::Uncompressed {
        return CompressFn::DoNot;
    }
    if level < HC_CLEVEL_MIN {
        if block_mode == BLOCK_INDEPENDENT {
            return CompressFn::Fast;
        }
        return CompressFn::FastContinue;
    }
    if block_mode == BLOCK_INDEPENDENT {
        return CompressFn::Hc;
    }
    CompressFn::HcContinue
}

impl Cctx {
    /// `LZ4F_createCompressionContext`
    pub fn new(version: u32) -> Cctx {
        Cctx {
            prefs: Preferences::default(),
            version,
            c_stage: 0,
            cdict: None,
            max_block_size: 0,
            max_buffer_size: 0,
            tmp_in: 0,
            tmp_in_size: 0,
            buffered: Vec::new(),
            total_in_size: 0,
            xxh: Xxh32State::new(0),
            fast: None,
            hc: None,
            ctx_alloc: 0,
            ctx_state: 0,
            block_compression: BlockCompression::Compressed,
            dict_end: None,
            src_space: 0,
            src_end_off: 0,
            scratch: Vec::new(),
        }
    }

    /// The `version` given at creation.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// `LZ4F_initStream`
    // C: lib/lz4frame.c:639 LZ4F_initStream
    fn init_stream(&mut self, level: i32, block_mode: u32) {
        let cdict = self.cdict.clone();
        if level < HC_CLEVEL_MIN {
            let f = self.fast.as_mut().expect("fast stream");
            if cdict.is_some() || block_mode == BLOCK_LINKED {
                f.reset_fast();
            }
            f.attach_dictionary(cdict.map(|c| c.fast.clone()));
        } else {
            let h = self.hc.as_mut().expect("hc stream");
            h.reset_fast(level);
            h.attach_dictionary(cdict.map(|c| c.hc.clone()));
        }
    }

    /// `LZ4F_compressBegin`
    // C: lib/lz4frame.c:795 LZ4F_compressBegin
    pub fn compress_begin(&mut self, dst: &mut [u8], prefs: Option<&Preferences>) -> Result<usize> {
        self.compress_begin_using_cdict(dst, None, prefs)
    }

    /// `LZ4F_compressBegin_usingCDict`
    // C: lib/lz4frame.c:677 LZ4F_compressBegin_usingCDict
    pub fn compress_begin_using_cdict(
        &mut self,
        dst: &mut [u8],
        cdict: Option<&Arc<CDict>>,
        prefs: Option<&Preferences>,
    ) -> Result<usize> {
        let pref_null = Preferences::init();
        if dst.len() < HEADER_SIZE_MAX {
            return Err(Error::DstMaxSizeTooSmall);
        }
        let preferences = prefs.unwrap_or(&pref_null);
        self.prefs = *preferences;

        // cctx management
        {
            let ctx_type: u16 = if self.prefs.compression_level < HC_CLEVEL_MIN {
                1
            } else {
                2
            };
            if self.ctx_alloc < ctx_type {
                if ctx_type == 1 {
                    self.fast = Some(Stream::new());
                    self.hc = None;
                } else {
                    self.hc = Some(StreamHc::new());
                    self.fast = None;
                }
                self.ctx_alloc = ctx_type;
                self.ctx_state = ctx_type;
            } else if self.ctx_state != ctx_type {
                if self.prefs.compression_level < HC_CLEVEL_MIN {
                    self.fast = Some(Stream::new());
                } else {
                    let mut h = StreamHc::new();
                    h.set_compression_level(self.prefs.compression_level);
                    self.hc = Some(h);
                }
                self.ctx_state = ctx_type;
            }
        }

        // buffer management
        if self.prefs.frame_info.block_size_id == 0 {
            self.prefs.frame_info.block_size_id = MAX_64KB;
        }
        self.max_block_size = get_block_size_raw(self.prefs.frame_info.block_size_id);
        {
            let linked = self.prefs.frame_info.block_mode == BLOCK_LINKED;
            let required = if preferences.auto_flush != 0 {
                if linked {
                    KB64
                } else {
                    0
                }
            } else {
                self.max_block_size
                    .wrapping_add(if linked { 128 << 10 } else { 0 })
            };
            if self.max_buffer_size < required {
                // C callocs `required`; an invalid block size id makes it ~2^64 and calloc fails.
                if required > isize::MAX as usize {
                    return Err(Error::AllocationFailed);
                }
                self.max_buffer_size = required;
            }
        }
        self.tmp_in = 0;
        self.tmp_in_size = 0;
        self.buffered.clear();
        self.xxh.reset(0);

        // context init
        self.cdict = cdict.cloned();
        self.dict_end = None;
        if self.prefs.frame_info.block_mode == BLOCK_LINKED {
            let level = self.prefs.compression_level;
            self.init_stream(level, BLOCK_LINKED);
        }
        if preferences.compression_level >= HC_CLEVEL_MIN {
            self.hc
                .as_mut()
                .expect("hc")
                .favor_decompression_speed(preferences.favor_dec_speed != 0);
        }

        // header
        let mut p = 0usize;
        write_le32(&mut dst[p..], MAGICNUMBER);
        p += 4;
        let header_start = p;
        let fi = self.prefs.frame_info;
        dst[p] = ((1u32 << 6)
            + ((fi.block_mode & 1) << 5)
            + ((fi.block_checksum_flag & 1) << 4)
            + (((fi.content_size > 0) as u32) << 3)
            + ((fi.content_checksum_flag & 1) << 2)
            + (fi.dict_id > 0) as u32) as u8;
        p += 1;
        dst[p] = ((fi.block_size_id & 7) << 4) as u8;
        p += 1;
        if fi.content_size != 0 {
            dst[p..p + 8].copy_from_slice(&fi.content_size.to_le_bytes());
            p += 8;
            self.total_in_size = 0;
        }
        if fi.dict_id != 0 {
            write_le32(&mut dst[p..], fi.dict_id);
            p += 4;
        }
        dst[p] = header_checksum(&dst[header_start..p]);
        p += 1;

        self.c_stage = 1;
        Ok(p)
    }

    /// `LZ4F_localSaveDict`
    fn local_save_dict(&mut self) -> usize {
        if self.scratch.len() < KB64 {
            self.scratch.resize(KB64, 0);
        }
        let n = if self.prefs.compression_level < HC_CLEVEL_MIN {
            self.fast
                .as_mut()
                .expect("fast")
                .save_dict(&mut self.scratch, KB64 as i32)
        } else {
            self.hc
                .as_mut()
                .expect("hc")
                .save_dict(&mut self.scratch, KB64 as i32)
        };
        let n = n.max(0) as usize;
        self.dict_end = Some((0, n));
        n
    }

    /// `LZ4F_makeBlock`: compress `src` (located at `loc`) into `dst`, with header and optional checksum.
    // C: lib/lz4frame.c:825 LZ4F_makeBlock
    fn make_block(&mut self, dst: &mut [u8], src: &[u8], loc: Loc, compress: CompressFn) -> usize {
        let n = src.len();
        let level = self.prefs.compression_level;
        let crc_flag = self.prefs.frame_info.block_checksum_flag;
        let c = {
            let cap = n.saturating_sub(1);
            let out = &mut dst[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + cap];
            self.compress_block(compress, src, out, loc, level)
        };
        let mut c_size = c as u32;
        if c_size == 0 || (c_size as usize) >= n {
            c_size = n as u32;
            write_le32(dst, c_size | BLOCKUNCOMPRESSED_FLAG);
            dst[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + n].copy_from_slice(src);
        } else {
            write_le32(dst, c_size);
        }
        let cs = c_size as usize;
        if crc_flag != 0 {
            let crc = xxh32(&dst[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + cs], 0);
            write_le32(&mut dst[BLOCK_HEADER_SIZE + cs..], crc);
        }
        BLOCK_HEADER_SIZE + cs + (crc_flag as usize) * BLOCK_CHECKSUM_SIZE
    }

    fn compress_block(
        &mut self,
        f: CompressFn,
        src: &[u8],
        dst: &mut [u8],
        loc: Loc,
        level: i32,
    ) -> i32 {
        let accel = if level < 0 { -level + 1 } else { 1 };
        match f {
            CompressFn::DoNot => 0,
            CompressFn::Fast => {
                // LZ4F_compressBlock
                self.init_stream(level, BLOCK_INDEPENDENT);
                let has_cdict = self.cdict.is_some();
                let s = self.fast.as_mut().expect("fast");
                if has_cdict {
                    s.compress_fast_continue(src, dst, accel, false)
                } else {
                    s.compress_fast_ext_state_fast_reset(src, dst, accel)
                }
            }
            CompressFn::FastContinue => {
                let contiguous = self.dict_end == Some(loc);
                let r = self
                    .fast
                    .as_mut()
                    .expect("fast")
                    .compress_fast_continue(src, dst, accel, contiguous);
                self.dict_end = Some((loc.0, loc.1 + src.len()));
                r
            }
            CompressFn::Hc => {
                self.init_stream(level, BLOCK_INDEPENDENT);
                let has_cdict = self.cdict.is_some();
                let h = self.hc.as_mut().expect("hc");
                if has_cdict {
                    h.compress_continue(src, dst, false)
                } else {
                    compress_hc_ext_state_fast_reset(h, src, dst, level)
                }
            }
            CompressFn::HcContinue => {
                let contiguous = self.dict_end == Some(loc);
                let r = self
                    .hc
                    .as_mut()
                    .expect("hc")
                    .compress_continue(src, dst, contiguous);
                self.dict_end = Some((loc.0, loc.1 + src.len()));
                r
            }
        }
    }

    /// `LZ4F_compressUpdate`
    // C: lib/lz4frame.c:1060 LZ4F_compressUpdate
    pub fn compress_update(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&CompressOptions>,
    ) -> Result<usize> {
        self.compress_update_impl(dst, src, opts, BlockCompression::Compressed)
    }

    /// `LZ4F_uncompressedUpdate`
    // C: lib/lz4frame.c:1084 LZ4F_uncompressedUpdate
    pub fn uncompressed_update(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&CompressOptions>,
    ) -> Result<usize> {
        if self.prefs.frame_info.block_mode != BLOCK_INDEPENDENT {
            return Err(Error::BlockModeInvalid);
        }
        self.compress_update_impl(dst, src, opts, BlockCompression::Uncompressed)
    }

    // C: lib/lz4frame.c:930 LZ4F_compressUpdateImpl
    fn compress_update_impl(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&CompressOptions>,
        bc: BlockCompression,
    ) -> Result<usize> {
        let block_size = self.max_block_size;
        let compress = select_compression(
            self.prefs.frame_info.block_mode,
            self.prefs.compression_level,
            bc,
        );
        let mut dst_pos = 0usize;
        let mut last = LastBlock::NotDone;

        if self.c_stage != 1 {
            return Err(Error::CompressionStateUninitialized);
        }
        if dst.len() < compress_bound_internal(src.len(), &self.prefs, self.tmp_in_size) {
            return Err(Error::DstMaxSizeTooSmall);
        }
        if bc == BlockCompression::Uncompressed && dst.len() < src.len() {
            return Err(Error::DstMaxSizeTooSmall);
        }

        // flush currently written block, to continue with new block compression
        if self.block_compression != bc {
            let n = self.flush(dst, opts)?;
            dst_pos += n;
            self.block_compression = bc;
        }

        let opts = opts.copied().unwrap_or_default();

        // address bookkeeping for `src` of this call
        if !(opts.stable_src != 0 && opts.src_contiguous) {
            self.src_space += 1;
            self.src_end_off = 0;
        }
        let space = self.src_space;
        let base_off = self.src_end_off;
        let linked = self.prefs.frame_info.block_mode == BLOCK_LINKED;

        let mut src_pos = 0usize;

        // complete tmp buffer
        if self.tmp_in_size > 0 {
            let size_to_copy = block_size.wrapping_sub(self.tmp_in_size);
            if size_to_copy > src.len() {
                self.buffered.extend_from_slice(src);
                src_pos = src.len();
                self.tmp_in_size += src.len();
            } else {
                last = LastBlock::FromTmpBuffer;
                self.buffered.extend_from_slice(&src[..size_to_copy]);
                src_pos = size_to_copy;
                let tmp = std::mem::take(&mut self.buffered);
                let loc = (0u64, self.tmp_in);
                dst_pos += self.make_block(&mut dst[dst_pos..], &tmp[..block_size], loc, compress);
                self.buffered = tmp;
                self.buffered.clear();
                if linked {
                    self.tmp_in += block_size;
                }
                self.tmp_in_size = 0;
            }
        }

        while src.len() - src_pos >= block_size {
            last = LastBlock::FromSrcBuffer;
            let loc = (space, base_off + src_pos);
            dst_pos += self.make_block(
                &mut dst[dst_pos..],
                &src[src_pos..src_pos + block_size],
                loc,
                compress,
            );
            src_pos += block_size;
        }

        if self.prefs.auto_flush != 0 && src_pos < src.len() {
            last = LastBlock::FromSrcBuffer;
            let loc = (space, base_off + src_pos);
            dst_pos += self.make_block(&mut dst[dst_pos..], &src[src_pos..], loc, compress);
            src_pos = src.len();
        }

        // preserve dictionary within tmpBuff whenever necessary
        if linked && last == LastBlock::FromSrcBuffer {
            if opts.stable_src != 0 {
                self.tmp_in = 0;
            } else {
                let real = self.local_save_dict();
                self.tmp_in = real;
            }
        }

        // keep tmpIn within limits
        if self.prefs.auto_flush == 0 && self.tmp_in.wrapping_add(block_size) > self.max_buffer_size
        {
            let real = self.local_save_dict();
            self.tmp_in = real;
        }

        // some input data left, necessarily < blockSize
        if src_pos < src.len() {
            self.buffered.clear();
            self.buffered.extend_from_slice(&src[src_pos..]);
            self.tmp_in_size = src.len() - src_pos;
        }

        if self.prefs.frame_info.content_checksum_flag == 1 {
            self.xxh.update(src);
        }

        self.total_in_size = self.total_in_size.wrapping_add(src.len() as u64);
        self.src_end_off = base_off + src.len();
        Ok(dst_pos)
    }

    /// `LZ4F_flush`
    // C: lib/lz4frame.c:1104 LZ4F_flush
    pub fn flush(&mut self, dst: &mut [u8], _opts: Option<&CompressOptions>) -> Result<usize> {
        if self.tmp_in_size == 0 {
            return Ok(0);
        }
        if self.c_stage != 1 {
            return Err(Error::CompressionStateUninitialized);
        }
        if dst.len() < self.tmp_in_size + BLOCK_HEADER_SIZE + BLOCK_CHECKSUM_SIZE {
            return Err(Error::DstMaxSizeTooSmall);
        }
        let compress = select_compression(
            self.prefs.frame_info.block_mode,
            self.prefs.compression_level,
            self.block_compression,
        );
        let tmp = std::mem::take(&mut self.buffered);
        let loc = (0u64, self.tmp_in);
        let n = self.make_block(dst, &tmp[..self.tmp_in_size], loc, compress);
        self.buffered = tmp;
        self.buffered.clear();
        if self.prefs.frame_info.block_mode == BLOCK_LINKED {
            self.tmp_in += self.tmp_in_size;
        }
        self.tmp_in_size = 0;
        if self.tmp_in.wrapping_add(self.max_block_size) > self.max_buffer_size {
            let real = self.local_save_dict();
            self.tmp_in = real;
        }
        Ok(n)
    }

    /// `LZ4F_compressEnd`
    // C: lib/lz4frame.c:1151 LZ4F_compressEnd
    pub fn compress_end(
        &mut self,
        dst: &mut [u8],
        opts: Option<&CompressOptions>,
    ) -> Result<usize> {
        let flush_size = self.flush(dst, opts)?;
        let mut p = flush_size;
        let mut capacity = dst.len() - flush_size;
        if capacity < 4 {
            return Err(Error::DstMaxSizeTooSmall);
        }
        write_le32(&mut dst[p..], 0);
        p += 4;
        if self.prefs.frame_info.content_checksum_flag == 1 {
            let xxh = self.xxh.digest();
            if capacity < 8 {
                return Err(Error::DstMaxSizeTooSmall);
            }
            write_le32(&mut dst[p..], xxh);
            p += 4;
        }
        capacity = 0;
        let _ = capacity;
        self.c_stage = 0;
        self.max_buffer_size = 0;
        if self.prefs.frame_info.content_size != 0
            && self.prefs.frame_info.content_size != self.total_in_size
        {
            return Err(Error::FrameSizeWrong);
        }
        Ok(p)
    }

    /// `LZ4F_compressFrame_usingCDict`
    // C: lib/lz4frame.c:420 LZ4F_compressFrame_usingCDict
    pub fn compress_frame_using_cdict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        cdict: Option<&Arc<CDict>>,
        prefs: Option<&Preferences>,
    ) -> Result<usize> {
        let mut p = prefs.copied().unwrap_or_default();
        if p.frame_info.content_size != 0 {
            p.frame_info.content_size = src.len() as u64;
        }
        p.frame_info.block_size_id = optimal_bsid(p.frame_info.block_size_id, src.len());
        p.auto_flush = 1;
        if src.len() <= get_block_size_raw(p.frame_info.block_size_id) {
            p.frame_info.block_mode = BLOCK_INDEPENDENT;
        }
        let options = CompressOptions {
            stable_src: 1,
            src_contiguous: false,
        };
        if dst.len() < compress_frame_bound(src.len(), Some(&p)) {
            return Err(Error::DstMaxSizeTooSmall);
        }
        let mut pos = self.compress_begin_using_cdict(dst, cdict, Some(&p))?;
        pos += self.compress_update(&mut dst[pos..], src, Some(&options))?;
        pos += self.compress_end(&mut dst[pos..], Some(&options))?;
        Ok(pos)
    }
}

/// `LZ4F_compressFrame`
// C: lib/lz4frame.c:475 LZ4F_compressFrame
pub fn compress_frame(dst: &mut [u8], src: &[u8], prefs: Option<&Preferences>) -> Result<usize> {
    let mut cctx = Cctx::new(VERSION);
    cctx.compress_frame_using_cdict(dst, src, None, prefs)
}

// ---------------------------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum DStage {
    GetFrameHeader = 0,
    StoreFrameHeader,
    Init,
    GetBlockHeader,
    StoreBlockHeader,
    CopyDirect,
    GetBlockChecksum,
    GetCBlock,
    StoreCBlock,
    FlushOut,
    GetSuffix,
    StoreSuffix,
    GetSFrameSize,
    StoreSFrameSize,
    SkipSkippable,
}

/// Result of one [`Dctx::decompress`] call (`*srcSizePtr`, `*dstSizePtr` and the return value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decompressed {
    /// Hint for the next input size (0 = frame complete), or the error.
    pub hint: Result<usize>,
    /// Bytes read from `src`.
    pub src_consumed: usize,
    /// Bytes written to `dst`.
    pub dst_written: usize,
}

/// `LZ4F_dctx`
pub struct Dctx {
    frame_info: FrameInfo,
    version: u32,
    d_stage: DStage,
    frame_remaining_size: u64,
    max_block_size: usize,
    tmp_in: Vec<u8>,
    tmp_in_size: usize,
    tmp_in_target: usize,
    tmp_out: Vec<u8>,
    tmp_out_start: usize,
    tmp_out_size: usize,
    xxh: Xxh32State,
    block_checksum: Xxh32State,
    skip_checksum: bool,
    header: [u8; HEADER_SIZE_MAX],
    hist: Vec<u8>,
}

impl Default for Dctx {
    fn default() -> Self {
        Dctx::new(VERSION)
    }
}

#[derive(Clone, Copy)]
enum Sel {
    None,
    Src(usize),
    Tmp,
}

impl Dctx {
    /// `LZ4F_createDecompressionContext`
    pub fn new(version: u32) -> Dctx {
        Dctx {
            frame_info: FrameInfo::default(),
            version,
            d_stage: DStage::GetFrameHeader,
            frame_remaining_size: 0,
            max_block_size: 0,
            tmp_in: Vec::new(),
            tmp_in_size: 0,
            tmp_in_target: 0,
            tmp_out: Vec::new(),
            tmp_out_start: 0,
            tmp_out_size: 0,
            xxh: Xxh32State::new(0),
            block_checksum: Xxh32State::new(0),
            skip_checksum: false,
            header: [0; HEADER_SIZE_MAX],
            hist: Vec::new(),
        }
    }

    /// The `version` given at creation.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// `LZ4F_freeDecompressionContext`: the decoding stage (0 once a frame is complete or not started).
    pub fn free(self) -> usize {
        self.d_stage as usize
    }

    /// `LZ4F_resetDecompressionContext`
    // C: lib/lz4frame.c:1274 LZ4F_resetDecompressionContext
    pub fn reset(&mut self) {
        self.d_stage = DStage::GetFrameHeader;
        self.hist.clear();
        self.skip_checksum = false;
    }

    /// `LZ4F_decodeHeader`; `from_header_buf` stands for `src == dctx->header`.
    // C: lib/lz4frame.c:1291 LZ4F_decodeHeader
    fn decode_header(&mut self, src: &[u8], from_header_buf: bool) -> Result<usize> {
        let src_size = src.len();
        if src_size < HEADER_SIZE_MIN {
            return Err(Error::FrameHeaderIncomplete);
        }
        self.frame_info = FrameInfo::default();

        if (read_le32(src) & 0xFFFF_FFF0) == MAGIC_SKIPPABLE_START {
            self.frame_info.frame_type = SKIPPABLE_FRAME;
            if from_header_buf {
                self.tmp_in_size = src_size;
                self.tmp_in_target = 8;
                self.d_stage = DStage::StoreSFrameSize;
                return Ok(src_size);
            }
            self.d_stage = DStage::GetSFrameSize;
            return Ok(4);
        }

        if read_le32(src) != MAGICNUMBER {
            return Err(Error::FrameTypeUnknown);
        }
        self.frame_info.frame_type = FRAME;

        let flg = src[4] as u32;
        let version = (flg >> 6) & 3;
        let block_checksum_flag = (flg >> 4) & 1;
        let block_mode = (flg >> 5) & 1;
        let content_size_flag = (flg >> 3) & 1;
        let content_checksum_flag = (flg >> 2) & 1;
        let dict_id_flag = flg & 1;
        if ((flg >> 1) & 1) != 0 {
            return Err(Error::ReservedFlagSet);
        }
        if version != 1 {
            return Err(Error::HeaderVersionWrong);
        }

        let frame_header_size = HEADER_SIZE_MIN
            + if content_size_flag != 0 { 8 } else { 0 }
            + if dict_id_flag != 0 { 4 } else { 0 };

        if src_size < frame_header_size {
            if !from_header_buf {
                self.header[..src_size].copy_from_slice(src);
            }
            self.tmp_in_size = src_size;
            self.tmp_in_target = frame_header_size;
            self.d_stage = DStage::StoreFrameHeader;
            return Ok(src_size);
        }

        let bd = src[5] as u32;
        let block_size_id = (bd >> 4) & 7;
        if ((bd >> 7) & 1) != 0 {
            return Err(Error::ReservedFlagSet);
        }
        if block_size_id < 4 {
            return Err(Error::MaxBlockSizeInvalid);
        }
        if (bd & 0xF) != 0 {
            return Err(Error::ReservedFlagSet);
        }

        let hc = header_checksum(&src[4..frame_header_size - 1]);
        if hc != src[frame_header_size - 1] {
            return Err(Error::HeaderChecksumInvalid);
        }

        self.frame_info.block_mode = block_mode;
        self.frame_info.block_checksum_flag = block_checksum_flag;
        self.frame_info.content_checksum_flag = content_checksum_flag;
        self.frame_info.block_size_id = block_size_id;
        self.max_block_size = get_block_size_raw(block_size_id);
        if content_size_flag != 0 {
            let v = read_le64(&src[6..]);
            self.frame_info.content_size = v;
            self.frame_remaining_size = v;
        }
        if dict_id_flag != 0 {
            self.frame_info.dict_id = read_le32(&src[frame_header_size - 5..]);
        }

        self.d_stage = DStage::Init;
        Ok(frame_header_size)
    }

    /// `LZ4F_getFrameInfo`: returns `(bytes consumed, hint-or-error, frame info if C writes it)`.
    // C: lib/lz4frame.c:1428 LZ4F_getFrameInfo
    pub fn get_frame_info(&mut self, src: &[u8]) -> (usize, Result<usize>, Option<FrameInfo>) {
        if self.d_stage > DStage::StoreFrameHeader {
            let info = self.frame_info;
            let r = self.decompress(&mut [], &[], None);
            return (0, r.hint, Some(info));
        }
        if self.d_stage == DStage::StoreFrameHeader {
            return (0, Err(Error::FrameDecodingAlreadyStarted), None);
        }
        let h_size = match header_size(src) {
            Ok(h) => h,
            Err(e) => return (0, Err(e), None),
        };
        if src.len() < h_size {
            return (0, Err(Error::FrameHeaderIncomplete), None);
        }
        match self.decode_header(&src[..h_size], false) {
            Err(e) => (0, Err(e), Some(self.frame_info)),
            Ok(n) => (n, Ok(BLOCK_HEADER_SIZE), Some(self.frame_info)),
        }
    }

    fn update_dict(&mut self, data: &[u8]) {
        self.hist.extend_from_slice(data);
        if self.hist.len() > 2 * KB64 {
            let cut = self.hist.len() - KB64;
            self.hist.drain(..cut);
        }
    }

    fn dict_for_decode(&self) -> Dict<'_> {
        if self.hist.is_empty() {
            Dict::None
        } else {
            Dict::Ext(&self.hist)
        }
    }

    /// `LZ4F_decompress_usingDict`
    // C: lib/lz4frame.c:2065 LZ4F_decompress_usingDict
    pub fn decompress_using_dict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dict: &[u8],
        opts: Option<&DecompressOptions>,
    ) -> Decompressed {
        if self.d_stage <= DStage::Init {
            self.hist.clear();
            self.hist.extend_from_slice(if dict.len() > KB64 {
                &dict[dict.len() - KB64..]
            } else {
                dict
            });
        }
        self.decompress(dst, src, opts)
    }

    /// `LZ4F_decompress`
    pub fn decompress(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&DecompressOptions>,
    ) -> Decompressed {
        match self.decompress_inner(dst, src, opts) {
            Ok((hint, c, w)) => Decompressed {
                hint: Ok(hint),
                src_consumed: c,
                dst_written: w,
            },
            Err(e) => Decompressed {
                hint: Err(e),
                src_consumed: 0,
                dst_written: 0,
            },
        }
    }

    // C: lib/lz4frame.c:1556 LZ4F_decompress
    fn decompress_inner(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&DecompressOptions>,
    ) -> Result<(usize, usize, usize)> {
        let src_end = src.len();
        let mut src_ptr = 0usize;
        let dst_end = dst.len();
        let mut dst_ptr = 0usize;
        let mut selected = Sel::None;
        let mut do_another_stage = true;
        let mut next_src_size_hint = 1usize;

        let options = opts.copied().unwrap_or_default();
        if options.skip_checksums != 0 {
            self.skip_checksum = true;
        }

        while do_another_stage {
            match self.d_stage {
                DStage::GetFrameHeader | DStage::StoreFrameHeader => {
                    if self.d_stage == DStage::GetFrameHeader {
                        if src_end - src_ptr >= HEADER_SIZE_MAX {
                            let h = self.decode_header(&src[src_ptr..], false)?;
                            src_ptr += h;
                            continue;
                        }
                        self.tmp_in_size = 0;
                        if src_end - src_ptr == 0 {
                            return Ok((HEADER_SIZE_MIN, 0, 0));
                        }
                        self.tmp_in_target = HEADER_SIZE_MIN;
                        self.d_stage = DStage::StoreFrameHeader;
                    }
                    let size_to_copy =
                        (self.tmp_in_target - self.tmp_in_size).min(src_end - src_ptr);
                    self.header[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                        .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                    self.tmp_in_size += size_to_copy;
                    src_ptr += size_to_copy;
                    if self.tmp_in_size < self.tmp_in_target {
                        next_src_size_hint =
                            (self.tmp_in_target - self.tmp_in_size) + BLOCK_HEADER_SIZE;
                        do_another_stage = false;
                        continue;
                    }
                    let hdr = self.header;
                    let target = self.tmp_in_target;
                    self.decode_header(&hdr[..target], true)?;
                }

                DStage::Init => {
                    if self.frame_info.content_checksum_flag != 0 {
                        self.xxh.reset(0);
                    }
                    self.tmp_in.clear();
                    self.tmp_in
                        .resize(self.max_block_size + BLOCK_CHECKSUM_SIZE, 0);
                    self.tmp_in_size = 0;
                    self.tmp_in_target = 0;
                    self.tmp_out_start = 0;
                    self.tmp_out_size = 0;
                    self.d_stage = DStage::GetBlockHeader;
                }

                DStage::GetBlockHeader | DStage::StoreBlockHeader => {
                    if self.d_stage == DStage::GetBlockHeader {
                        if src_end - src_ptr >= BLOCK_HEADER_SIZE {
                            selected = Sel::Src(src_ptr);
                            src_ptr += BLOCK_HEADER_SIZE;
                        } else {
                            self.tmp_in_size = 0;
                            self.d_stage = DStage::StoreBlockHeader;
                        }
                    }
                    if self.d_stage == DStage::StoreBlockHeader {
                        let remaining_input = src_end - src_ptr;
                        let wanted = BLOCK_HEADER_SIZE - self.tmp_in_size;
                        let size_to_copy = wanted.min(remaining_input);
                        self.tmp_in[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        src_ptr += size_to_copy;
                        self.tmp_in_size += size_to_copy;
                        if self.tmp_in_size < BLOCK_HEADER_SIZE {
                            next_src_size_hint = BLOCK_HEADER_SIZE - self.tmp_in_size;
                            do_another_stage = false;
                            continue;
                        }
                        selected = Sel::Tmp;
                    }

                    // decode block header
                    let block_header = match selected {
                        Sel::Src(p) => read_le32(&src[p..]),
                        _ => read_le32(&self.tmp_in),
                    };
                    let next_cblock_size = (block_header & 0x7FFF_FFFF) as usize;
                    let crc_size = (self.frame_info.block_checksum_flag as usize)
                        .wrapping_mul(BLOCK_CHECKSUM_SIZE);
                    if block_header == 0 {
                        self.d_stage = DStage::GetSuffix;
                        continue;
                    }
                    if next_cblock_size > self.max_block_size {
                        return Err(Error::MaxBlockSizeInvalid);
                    }
                    if block_header & BLOCKUNCOMPRESSED_FLAG != 0 {
                        self.tmp_in_target = next_cblock_size;
                        if self.frame_info.block_checksum_flag != 0 {
                            self.block_checksum.reset(0);
                        }
                        self.d_stage = DStage::CopyDirect;
                        continue;
                    }
                    self.tmp_in_target = next_cblock_size + crc_size;
                    self.d_stage = DStage::GetCBlock;
                    if dst_ptr == dst_end || src_ptr == src_end {
                        next_src_size_hint = BLOCK_HEADER_SIZE + next_cblock_size + crc_size;
                        do_another_stage = false;
                    }
                }

                DStage::CopyDirect => {
                    let min_buff = (src_end - src_ptr).min(dst_end - dst_ptr);
                    let size_to_copy = self.tmp_in_target.min(min_buff);
                    if dst_end > 0 || size_to_copy > 0 {
                        dst[dst_ptr..dst_ptr + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        if !self.skip_checksum {
                            if self.frame_info.block_checksum_flag != 0 {
                                self.block_checksum
                                    .update(&src[src_ptr..src_ptr + size_to_copy]);
                            }
                            if self.frame_info.content_checksum_flag != 0 {
                                self.xxh.update(&src[src_ptr..src_ptr + size_to_copy]);
                            }
                        }
                        if self.frame_info.content_size != 0 {
                            self.frame_remaining_size =
                                self.frame_remaining_size.wrapping_sub(size_to_copy as u64);
                        }
                        if self.frame_info.block_mode == BLOCK_LINKED {
                            self.update_dict(&src[src_ptr..src_ptr + size_to_copy]);
                        }
                    }
                    src_ptr += size_to_copy;
                    dst_ptr += size_to_copy;
                    if size_to_copy == self.tmp_in_target {
                        if self.frame_info.block_checksum_flag != 0 {
                            self.tmp_in_size = 0;
                            self.d_stage = DStage::GetBlockChecksum;
                        } else {
                            self.d_stage = DStage::GetBlockHeader;
                        }
                        continue;
                    }
                    self.tmp_in_target -= size_to_copy;
                    next_src_size_hint = self.tmp_in_target
                        + if self.frame_info.block_checksum_flag != 0 {
                            BLOCK_CHECKSUM_SIZE
                        } else {
                            0
                        }
                        + BLOCK_HEADER_SIZE;
                    do_another_stage = false;
                }

                DStage::GetBlockChecksum => {
                    let crc_src: u32;
                    if src_end - src_ptr >= 4 && self.tmp_in_size == 0 {
                        crc_src = read_le32(&src[src_ptr..]);
                        src_ptr += 4;
                    } else {
                        let still_to_copy = 4 - self.tmp_in_size;
                        let size_to_copy = still_to_copy.min(src_end - src_ptr);
                        self.header[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        self.tmp_in_size += size_to_copy;
                        src_ptr += size_to_copy;
                        if self.tmp_in_size < 4 {
                            do_another_stage = false;
                            continue;
                        }
                        crc_src = read_le32(&self.header);
                    }
                    if !self.skip_checksum {
                        let calc = self.block_checksum.digest();
                        if crc_src != calc {
                            return Err(Error::BlockChecksumInvalid);
                        }
                    }
                    self.d_stage = DStage::GetBlockHeader;
                }

                DStage::GetCBlock | DStage::StoreCBlock => {
                    if self.d_stage == DStage::GetCBlock {
                        if src_end - src_ptr < self.tmp_in_target {
                            self.tmp_in_size = 0;
                            self.d_stage = DStage::StoreCBlock;
                            continue;
                        }
                        selected = Sel::Src(src_ptr);
                        src_ptr += self.tmp_in_target;
                    } else {
                        let wanted = self.tmp_in_target - self.tmp_in_size;
                        let input_left = src_end - src_ptr;
                        let size_to_copy = wanted.min(input_left);
                        self.tmp_in[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        self.tmp_in_size += size_to_copy;
                        src_ptr += size_to_copy;
                        if self.tmp_in_size < self.tmp_in_target {
                            next_src_size_hint = (self.tmp_in_target - self.tmp_in_size)
                                + if self.frame_info.block_checksum_flag != 0 {
                                    BLOCK_CHECKSUM_SIZE
                                } else {
                                    0
                                }
                                + BLOCK_HEADER_SIZE;
                            do_another_stage = false;
                            continue;
                        }
                        selected = Sel::Tmp;
                    }

                    // block checksum
                    if self.frame_info.block_checksum_flag != 0 {
                        self.tmp_in_target -= 4;
                        let t = self.tmp_in_target;
                        let (read_crc, calc_crc) = {
                            let cb: &[u8] = match selected {
                                Sel::Src(p) => &src[p..p + t + 4],
                                _ => &self.tmp_in[..t + 4],
                            };
                            (read_le32(&cb[t..]), xxh32(&cb[..t], 0))
                        };
                        if read_crc != calc_crc {
                            return Err(Error::BlockChecksumInvalid);
                        }
                    }

                    let t = self.tmp_in_target;
                    let max_block = self.max_block_size;
                    // decode directly into the destination if there is enough room
                    if dst_end - dst_ptr >= max_block {
                        let decoded = {
                            let cb: &[u8] = match selected {
                                Sel::Src(p) => &src[p..p + t],
                                _ => &self.tmp_in[..t],
                            };
                            let dict = self.dict_for_decode();
                            decompress_safe_using_dict(
                                cb,
                                &mut dst[dst_ptr..dst_ptr + max_block],
                                0,
                                dict,
                            )
                        };
                        if decoded < 0 {
                            return Err(Error::DecompressionFailed);
                        }
                        let decoded = decoded as usize;
                        if self.frame_info.content_checksum_flag != 0 && !self.skip_checksum {
                            self.xxh.update(&dst[dst_ptr..dst_ptr + decoded]);
                        }
                        if self.frame_info.content_size != 0 {
                            self.frame_remaining_size =
                                self.frame_remaining_size.wrapping_sub(decoded as u64);
                        }
                        if self.frame_info.block_mode == BLOCK_LINKED {
                            let chunk = dst[dst_ptr..dst_ptr + decoded].to_vec();
                            self.update_dict(&chunk);
                        }
                        dst_ptr += decoded;
                        self.d_stage = DStage::GetBlockHeader;
                        continue;
                    }

                    // not enough place into dst : decode into tmpOut
                    self.tmp_out.clear();
                    self.tmp_out.resize(max_block, 0);
                    let decoded = {
                        let cb: &[u8] = match selected {
                            Sel::Src(p) => &src[p..p + t],
                            _ => &self.tmp_in[..t],
                        };
                        let dict = if self.hist.is_empty() {
                            Dict::None
                        } else {
                            Dict::Ext(&self.hist)
                        };
                        decompress_safe_using_dict(cb, &mut self.tmp_out, 0, dict)
                    };
                    if decoded < 0 {
                        return Err(Error::DecompressionFailed);
                    }
                    let decoded = decoded as usize;
                    if self.frame_info.content_checksum_flag != 0 && !self.skip_checksum {
                        self.xxh.update(&self.tmp_out[..decoded]);
                    }
                    if self.frame_info.content_size != 0 {
                        self.frame_remaining_size =
                            self.frame_remaining_size.wrapping_sub(decoded as u64);
                    }
                    self.tmp_out_size = decoded;
                    self.tmp_out_start = 0;
                    self.d_stage = DStage::FlushOut;
                }

                DStage::FlushOut => {
                    let size_to_copy =
                        (self.tmp_out_size - self.tmp_out_start).min(dst_end - dst_ptr);
                    if size_to_copy > 0 {
                        let from = self.tmp_out_start;
                        dst[dst_ptr..dst_ptr + size_to_copy]
                            .copy_from_slice(&self.tmp_out[from..from + size_to_copy]);
                        if self.frame_info.block_mode == BLOCK_LINKED {
                            let chunk = self.tmp_out[from..from + size_to_copy].to_vec();
                            self.update_dict(&chunk);
                        }
                    }
                    self.tmp_out_start += size_to_copy;
                    dst_ptr += size_to_copy;
                    if self.tmp_out_start == self.tmp_out_size {
                        self.d_stage = DStage::GetBlockHeader;
                        continue;
                    }
                    do_another_stage = false;
                    next_src_size_hint = BLOCK_HEADER_SIZE;
                }

                DStage::GetSuffix | DStage::StoreSuffix => {
                    if self.d_stage == DStage::GetSuffix {
                        if self.frame_remaining_size != 0 {
                            return Err(Error::FrameSizeWrong);
                        }
                        if self.frame_info.content_checksum_flag == 0 {
                            next_src_size_hint = 0;
                            self.reset();
                            do_another_stage = false;
                            continue;
                        }
                        if src_end - src_ptr < 4 {
                            self.tmp_in_size = 0;
                            self.d_stage = DStage::StoreSuffix;
                        } else {
                            selected = Sel::Src(src_ptr);
                            src_ptr += 4;
                        }
                    }
                    if self.d_stage == DStage::StoreSuffix {
                        let remaining_input = src_end - src_ptr;
                        let wanted = 4 - self.tmp_in_size;
                        let size_to_copy = wanted.min(remaining_input);
                        self.tmp_in[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        src_ptr += size_to_copy;
                        self.tmp_in_size += size_to_copy;
                        if self.tmp_in_size < 4 {
                            next_src_size_hint = 4 - self.tmp_in_size;
                            do_another_stage = false;
                            continue;
                        }
                        selected = Sel::Tmp;
                    }
                    if !self.skip_checksum {
                        let read_crc = match selected {
                            Sel::Src(p) => read_le32(&src[p..]),
                            _ => read_le32(&self.tmp_in),
                        };
                        let result_crc = self.xxh.digest();
                        if read_crc != result_crc {
                            return Err(Error::ContentChecksumInvalid);
                        }
                    }
                    next_src_size_hint = 0;
                    self.reset();
                    do_another_stage = false;
                }

                DStage::GetSFrameSize | DStage::StoreSFrameSize => {
                    if self.d_stage == DStage::GetSFrameSize {
                        if src_end - src_ptr >= 4 {
                            selected = Sel::Src(src_ptr);
                            src_ptr += 4;
                        } else {
                            self.tmp_in_size = 4;
                            self.tmp_in_target = 8;
                            self.d_stage = DStage::StoreSFrameSize;
                        }
                    }
                    if self.d_stage == DStage::StoreSFrameSize {
                        let size_to_copy =
                            (self.tmp_in_target - self.tmp_in_size).min(src_end - src_ptr);
                        self.header[self.tmp_in_size..self.tmp_in_size + size_to_copy]
                            .copy_from_slice(&src[src_ptr..src_ptr + size_to_copy]);
                        src_ptr += size_to_copy;
                        self.tmp_in_size += size_to_copy;
                        if self.tmp_in_size < self.tmp_in_target {
                            next_src_size_hint = self.tmp_in_target - self.tmp_in_size;
                            do_another_stage = false;
                            continue;
                        }
                        selected = Sel::None;
                    }
                    let sframe_size = match selected {
                        Sel::Src(p) => read_le32(&src[p..]),
                        _ => read_le32(&self.header[4..]),
                    } as usize;
                    self.frame_info.content_size = sframe_size as u64;
                    self.tmp_in_target = sframe_size;
                    self.d_stage = DStage::SkipSkippable;
                }

                DStage::SkipSkippable => {
                    let skip_size = self.tmp_in_target.min(src_end - src_ptr);
                    src_ptr += skip_size;
                    self.tmp_in_target -= skip_size;
                    do_another_stage = false;
                    next_src_size_hint = self.tmp_in_target;
                    if next_src_size_hint != 0 {
                        continue;
                    }
                    self.reset();
                }
            }
        }

        Ok((next_src_size_hint, src_ptr, dst_ptr))
    }
}

/// `LZ4F_headerSize`
// C: lib/lz4frame.c:1387 LZ4F_headerSize
pub fn header_size(src: &[u8]) -> Result<usize> {
    if src.len() < MIN_SIZE_TO_KNOW_HEADER_LENGTH {
        return Err(Error::FrameHeaderIncomplete);
    }
    // C reads 4 magic bytes after the length test above; at exactly 4 or 5 bytes that is in range.
    if (read_le32(src) & 0xFFFF_FFF0) == MAGIC_SKIPPABLE_START {
        return Ok(8);
    }
    if read_le32(src) != MAGICNUMBER {
        return Err(Error::FrameTypeUnknown);
    }
    let flg = src[4];
    let content_size_flag = (flg >> 3) & 1;
    let dict_id_flag = flg & 1;
    Ok(HEADER_SIZE_MIN
        + if content_size_flag != 0 { 8 } else { 0 }
        + if dict_id_flag != 0 { 4 } else { 0 })
}

/// Decode a whole frame (or concatenation of frames, skippable frames included) in one call;
/// convenience for callers that have the full input. Not part of the C API. Bytes after the
/// last frame that do not start another frame are an error, as is a truncated frame.
pub fn decompress_all(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut d = Dctx::new(VERSION);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut pos = 0;
    loop {
        let r = d.decompress(&mut buf, &src[pos..], None);
        pos += r.src_consumed;
        out.extend_from_slice(&buf[..r.dst_written]);
        if out.len() > max_out {
            return Err(Error::Generic);
        }
        match r.hint? {
            // A frame ended; the context is ready for the next one, if any input is left.
            0 if pos >= src.len() => return Ok(out),
            _ if r.src_consumed == 0 && r.dst_written == 0 => {
                return Err(Error::FrameHeaderIncomplete)
            }
            _ => {}
        }
    }
}
