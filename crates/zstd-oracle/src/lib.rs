//! Raw FFI prototypes to libzstd 1.5.5 (linked by absolute path in build.rs). Dev-only.
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use std::os::raw::{c_char, c_int, c_uint, c_ulonglong, c_void};

pub enum ZSTD_DCtx {}
pub enum ZSTD_CCtx {}
pub enum ZSTD_DDict {}
pub enum ZSTD_CDict {}

#[repr(C)]
pub struct ZSTD_inBuffer {
    pub src: *const c_void,
    pub size: usize,
    pub pos: usize,
}

#[repr(C)]
pub struct ZSTD_outBuffer {
    pub dst: *mut c_void,
    pub size: usize,
    pub pos: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ZSTD_frameHeader {
    pub frameContentSize: c_ulonglong,
    pub windowSize: c_ulonglong,
    pub blockSizeMax: c_uint,
    pub frameType: c_int,
    pub headerSize: c_uint,
    pub dictID: c_uint,
    pub checksumFlag: c_uint,
    pub _reserved1: c_uint,
    pub _reserved2: c_uint,
}

// ZSTD_dParameter
pub const ZSTD_d_windowLogMax: c_int = 100;
pub const ZSTD_d_format: c_int = 1000;
pub const ZSTD_d_stableOutBuffer: c_int = 1001;
pub const ZSTD_d_forceIgnoreChecksum: c_int = 1002;
pub const ZSTD_d_refMultipleDDicts: c_int = 1003;
// ZSTD_cParameter
pub const ZSTD_c_compressionLevel: c_int = 100;
pub const ZSTD_c_windowLog: c_int = 101;
pub const ZSTD_c_hashLog: c_int = 102;
pub const ZSTD_c_chainLog: c_int = 103;
pub const ZSTD_c_searchLog: c_int = 104;
pub const ZSTD_c_minMatch: c_int = 105;
pub const ZSTD_c_targetLength: c_int = 106;
pub const ZSTD_c_strategy: c_int = 107;
pub const ZSTD_c_enableLongDistanceMatching: c_int = 160;
pub const ZSTD_c_ldmHashLog: c_int = 161;
pub const ZSTD_c_ldmMinMatch: c_int = 162;
pub const ZSTD_c_ldmBucketSizeLog: c_int = 163;
pub const ZSTD_c_ldmHashRateLog: c_int = 164;
pub const ZSTD_c_contentSizeFlag: c_int = 200;
pub const ZSTD_c_checksumFlag: c_int = 201;
pub const ZSTD_c_dictIDFlag: c_int = 202;
pub const ZSTD_c_nbWorkers: c_int = 400;
pub const ZSTD_c_format: c_int = 10;
// ZSTD_EndDirective
pub const ZSTD_e_continue: c_int = 0;
pub const ZSTD_e_flush: c_int = 1;
pub const ZSTD_e_end: c_int = 2;

extern "C" {
    pub fn ZSTD_versionNumber() -> c_uint;
    pub fn ZSTD_isError(code: usize) -> c_uint;
    pub fn ZSTD_getErrorName(code: usize) -> *const c_char;
    pub fn ZSTD_getErrorCode(code: usize) -> c_int;
    pub fn ZSTD_getErrorString(code: c_int) -> *const c_char;
    pub fn ZSTD_minCLevel() -> c_int;
    pub fn ZSTD_maxCLevel() -> c_int;
    pub fn ZSTD_compressBound(src_size: usize) -> usize;

    // one-shot
    pub fn ZSTD_compress(
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        level: c_int,
    ) -> usize;
    pub fn ZSTD_decompress(dst: *mut c_void, cap: usize, src: *const c_void, size: usize) -> usize;
    pub fn ZSTD_getFrameContentSize(src: *const c_void, size: usize) -> c_ulonglong;
    pub fn ZSTD_getDecompressedSize(src: *const c_void, size: usize) -> c_ulonglong;
    pub fn ZSTD_findFrameCompressedSize(src: *const c_void, size: usize) -> usize;
    pub fn ZSTD_isFrame(buf: *const c_void, size: usize) -> c_uint;
    pub fn ZSTD_isSkippableFrame(buf: *const c_void, size: usize) -> c_uint;
    pub fn ZSTD_getDictID_fromFrame(src: *const c_void, size: usize) -> c_uint;
    pub fn ZSTD_getDictID_fromDict(dict: *const c_void, size: usize) -> c_uint;
    pub fn ZSTD_getFrameHeader(
        zfh: *mut ZSTD_frameHeader,
        src: *const c_void,
        size: usize,
    ) -> usize;
    pub fn ZSTD_frameHeaderSize(src: *const c_void, size: usize) -> usize;
    pub fn ZSTD_decompressBound(src: *const c_void, size: usize) -> c_ulonglong;
    pub fn ZSTD_readSkippableFrame(
        dst: *mut c_void,
        cap: usize,
        magic_variant: *mut c_uint,
        src: *const c_void,
        size: usize,
    ) -> usize;

    // dctx
    pub fn ZSTD_createDCtx() -> *mut ZSTD_DCtx;
    pub fn ZSTD_freeDCtx(d: *mut ZSTD_DCtx) -> usize;
    pub fn ZSTD_DCtx_reset(d: *mut ZSTD_DCtx, reset: c_int) -> usize;
    pub fn ZSTD_DCtx_setParameter(d: *mut ZSTD_DCtx, p: c_int, v: c_int) -> usize;
    pub fn ZSTD_DCtx_setMaxWindowSize(d: *mut ZSTD_DCtx, max: usize) -> usize;
    pub fn ZSTD_DCtx_loadDictionary(d: *mut ZSTD_DCtx, dict: *const c_void, size: usize) -> usize;
    pub fn ZSTD_DCtx_loadDictionary_byReference(
        d: *mut ZSTD_DCtx,
        dict: *const c_void,
        size: usize,
    ) -> usize;
    pub fn ZSTD_DCtx_refPrefix(d: *mut ZSTD_DCtx, prefix: *const c_void, size: usize) -> usize;
    pub fn ZSTD_DCtx_refDDict(d: *mut ZSTD_DCtx, dd: *const ZSTD_DDict) -> usize;
    pub fn ZSTD_createDDict(dict: *const c_void, size: usize) -> *mut ZSTD_DDict;
    pub fn ZSTD_freeDDict(dd: *mut ZSTD_DDict) -> usize;
    pub fn ZSTD_decompressDCtx(
        d: *mut ZSTD_DCtx,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
    ) -> usize;
    pub fn ZSTD_decompress_usingDict(
        d: *mut ZSTD_DCtx,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        dict: *const c_void,
        dsize: usize,
    ) -> usize;
    pub fn ZSTD_decompress_usingDDict(
        d: *mut ZSTD_DCtx,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        dd: *const ZSTD_DDict,
    ) -> usize;
    pub fn ZSTD_decompressStream(
        d: *mut ZSTD_DCtx,
        out: *mut ZSTD_outBuffer,
        inb: *mut ZSTD_inBuffer,
    ) -> usize;
    pub fn ZSTD_initDStream(d: *mut ZSTD_DCtx) -> usize;
    pub fn ZSTD_DStreamInSize() -> usize;
    pub fn ZSTD_DStreamOutSize() -> usize;
    pub fn ZSTD_sizeof_DCtx(d: *const ZSTD_DCtx) -> usize;

    // cctx (for generating valid frames)
    pub fn ZSTD_createCCtx() -> *mut ZSTD_CCtx;
    pub fn ZSTD_freeCCtx(c: *mut ZSTD_CCtx) -> usize;
    pub fn ZSTD_CCtx_reset(c: *mut ZSTD_CCtx, reset: c_int) -> usize;
    pub fn ZSTD_CCtx_setParameter(c: *mut ZSTD_CCtx, p: c_int, v: c_int) -> usize;
    pub fn ZSTD_CCtx_setPledgedSrcSize(c: *mut ZSTD_CCtx, size: c_ulonglong) -> usize;
    pub fn ZSTD_CCtx_loadDictionary(c: *mut ZSTD_CCtx, dict: *const c_void, size: usize) -> usize;
    pub fn ZSTD_CCtx_refPrefix(c: *mut ZSTD_CCtx, prefix: *const c_void, size: usize) -> usize;
    pub fn ZSTD_CCtx_refCDict(c: *mut ZSTD_CCtx, cd: *const ZSTD_CDict) -> usize;
    pub fn ZSTD_createCDict(dict: *const c_void, size: usize, level: c_int) -> *mut ZSTD_CDict;
    pub fn ZSTD_freeCDict(cd: *mut ZSTD_CDict) -> usize;
    pub fn ZSTD_compress2(
        c: *mut ZSTD_CCtx,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
    ) -> usize;
    pub fn ZSTD_compress_usingDict(
        c: *mut ZSTD_CCtx,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        dict: *const c_void,
        dsize: usize,
        level: c_int,
    ) -> usize;
    pub fn ZSTD_compressStream2(
        c: *mut ZSTD_CCtx,
        out: *mut ZSTD_outBuffer,
        inb: *mut ZSTD_inBuffer,
        op: c_int,
    ) -> usize;
    pub fn ZSTD_CStreamInSize() -> usize;
    pub fn ZSTD_CStreamOutSize() -> usize;
    pub fn ZSTD_findDecompressedSize(src: *const c_void, size: usize) -> c_ulonglong;
    pub fn ZSTD_DCtx_getParameter(d: *mut ZSTD_DCtx, p: c_int, v: *mut c_int) -> usize;

    // dictionary training (libzstd.so bundles ZDICT)
    pub fn ZDICT_trainFromBuffer(
        dict: *mut c_void,
        cap: usize,
        samples: *const c_void,
        sizes: *const usize,
        nb: c_uint,
    ) -> usize;
    pub fn ZDICT_isError(code: usize) -> c_uint;
}

/// Name of a `size_t` result as the C library reports it.
pub fn error_name(code: usize) -> String {
    // SAFETY: ZSTD_getErrorName returns a pointer to a static NUL-terminated string.
    unsafe {
        std::ffi::CStr::from_ptr(ZSTD_getErrorName(code))
            .to_string_lossy()
            .into_owned()
    }
}

pub mod safe;
