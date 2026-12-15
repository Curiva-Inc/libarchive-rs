//! Dev-only bindings to the system `liblz4.so.1` (lz4 1.9.4), the differential
//! oracle for `rs-lz4`. The prototypes are declared by hand (no lz4 headers are
//! installed). Safe, slice-based wrappers sit on top of the raw `ffi` module.
#![allow(non_camel_case_types, non_snake_case, clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_uint, c_ulonglong, c_void};

pub type LZ4F_errorCode_t = usize;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameInfo {
    pub block_size_id: c_uint,
    pub block_mode: c_uint,
    pub content_checksum_flag: c_uint,
    pub frame_type: c_uint,
    pub content_size: c_ulonglong,
    pub dict_id: c_uint,
    pub block_checksum_flag: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Preferences {
    pub frame_info: FrameInfo,
    pub compression_level: c_int,
    pub auto_flush: c_uint,
    pub favor_dec_speed: c_uint,
    pub reserved: [c_uint; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CompressOptions {
    pub stable_src: c_uint,
    pub reserved: [c_uint; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DecompressOptions {
    pub stable_dst: c_uint,
    pub skip_checksums: c_uint,
    pub reserved1: c_uint,
    pub reserved0: c_uint,
}

pub mod ffi {
    use super::*;
    pub enum LZ4_stream_t {}
    pub enum LZ4_streamHC_t {}
    pub enum LZ4_streamDecode_t {}
    pub enum LZ4F_cctx {}
    pub enum LZ4F_dctx {}
    pub enum LZ4F_CDict {}
    extern "C" {
        pub fn LZ4_versionNumber() -> c_int;
        pub fn LZ4_compressBound(isize: c_int) -> c_int;
        pub fn LZ4_compress_default(
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_compress_fast(
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
            acceleration: c_int,
        ) -> c_int;
        pub fn LZ4_compress_destSize(
            src: *const c_char,
            dst: *mut c_char,
            srcSizePtr: *mut c_int,
            targetDstSize: c_int,
        ) -> c_int;
        pub fn LZ4_compress_fast_extState(
            state: *mut c_void,
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
            acceleration: c_int,
        ) -> c_int;
        pub fn LZ4_createStream() -> *mut LZ4_stream_t;
        pub fn LZ4_freeStream(s: *mut LZ4_stream_t) -> c_int;
        pub fn LZ4_resetStream_fast(s: *mut LZ4_stream_t);
        pub fn LZ4_resetStream(s: *mut LZ4_stream_t);
        pub fn LZ4_loadDict(s: *mut LZ4_stream_t, dict: *const c_char, size: c_int) -> c_int;
        pub fn LZ4_saveDict(s: *mut LZ4_stream_t, safe: *mut c_char, size: c_int) -> c_int;
        pub fn LZ4_compress_fast_continue(
            s: *mut LZ4_stream_t,
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
            acceleration: c_int,
        ) -> c_int;

        pub fn LZ4_decompress_safe(
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_safe_partial(
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            targetOutputSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_safe_usingDict(
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            dstCapacity: c_int,
            dictStart: *const c_char,
            dictSize: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_safe_partial_usingDict(
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            targetOutputSize: c_int,
            dstCapacity: c_int,
            dictStart: *const c_char,
            dictSize: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_safe_withPrefix64k(
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_fast(
            src: *const c_char,
            dst: *mut c_char,
            originalSize: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_fast_usingDict(
            src: *const c_char,
            dst: *mut c_char,
            originalSize: c_int,
            dictStart: *const c_char,
            dictSize: c_int,
        ) -> c_int;
        pub fn LZ4_createStreamDecode() -> *mut LZ4_streamDecode_t;
        pub fn LZ4_freeStreamDecode(s: *mut LZ4_streamDecode_t) -> c_int;
        pub fn LZ4_setStreamDecode(
            s: *mut LZ4_streamDecode_t,
            dict: *const c_char,
            size: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_safe_continue(
            s: *mut LZ4_streamDecode_t,
            src: *const c_char,
            dst: *mut c_char,
            compressedSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_decompress_fast_continue(
            s: *mut LZ4_streamDecode_t,
            src: *const c_char,
            dst: *mut c_char,
            originalSize: c_int,
        ) -> c_int;
        pub fn LZ4_decoderRingBufferSize(maxBlockSize: c_int) -> c_int;

        pub fn LZ4_compress_HC(
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
            level: c_int,
        ) -> c_int;
        pub fn LZ4_compress_HC_extStateHC(
            state: *mut c_void,
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
            level: c_int,
        ) -> c_int;
        pub fn LZ4_compress_HC_destSize(
            state: *mut c_void,
            src: *const c_char,
            dst: *mut c_char,
            srcSizePtr: *mut c_int,
            targetDstSize: c_int,
            level: c_int,
        ) -> c_int;
        pub fn LZ4_createStreamHC() -> *mut LZ4_streamHC_t;
        pub fn LZ4_freeStreamHC(s: *mut LZ4_streamHC_t) -> c_int;
        pub fn LZ4_resetStreamHC(s: *mut LZ4_streamHC_t, level: c_int);
        pub fn LZ4_resetStreamHC_fast(s: *mut LZ4_streamHC_t, level: c_int);
        pub fn LZ4_loadDictHC(s: *mut LZ4_streamHC_t, dict: *const c_char, size: c_int) -> c_int;
        pub fn LZ4_saveDictHC(s: *mut LZ4_streamHC_t, safe: *mut c_char, size: c_int) -> c_int;
        pub fn LZ4_compress_HC_continue(
            s: *mut LZ4_streamHC_t,
            src: *const c_char,
            dst: *mut c_char,
            srcSize: c_int,
            dstCapacity: c_int,
        ) -> c_int;
        pub fn LZ4_compress_HC_continue_destSize(
            s: *mut LZ4_streamHC_t,
            src: *const c_char,
            dst: *mut c_char,
            srcSizePtr: *mut c_int,
            targetDstSize: c_int,
        ) -> c_int;
        pub fn LZ4_sizeofStateHC() -> c_int;
        pub fn LZ4_sizeofState() -> c_int;

        pub fn LZ4F_isError(code: usize) -> c_uint;
        pub fn LZ4F_getErrorName(code: usize) -> *const c_char;
        pub fn LZ4F_getErrorCode(functionResult: usize) -> c_int;
        pub fn LZ4F_getVersion() -> c_uint;
        pub fn LZ4F_compressionLevel_max() -> c_int;
        pub fn LZ4F_getBlockSize(id: c_uint) -> usize;
        pub fn LZ4F_compressFrameBound(srcSize: usize, prefs: *const Preferences) -> usize;
        pub fn LZ4F_compressFrame(
            dst: *mut c_void,
            dstCapacity: usize,
            src: *const c_void,
            srcSize: usize,
            prefs: *const Preferences,
        ) -> usize;
        pub fn LZ4F_createCompressionContext(
            cctxPtr: *mut *mut LZ4F_cctx,
            version: c_uint,
        ) -> usize;
        pub fn LZ4F_freeCompressionContext(cctx: *mut LZ4F_cctx) -> usize;
        pub fn LZ4F_compressBegin(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            prefs: *const Preferences,
        ) -> usize;
        pub fn LZ4F_compressBound(srcSize: usize, prefs: *const Preferences) -> usize;
        pub fn LZ4F_compressUpdate(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            src: *const c_void,
            srcSize: usize,
            opt: *const CompressOptions,
        ) -> usize;
        pub fn LZ4F_uncompressedUpdate(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            src: *const c_void,
            srcSize: usize,
            opt: *const CompressOptions,
        ) -> usize;
        pub fn LZ4F_flush(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            opt: *const CompressOptions,
        ) -> usize;
        pub fn LZ4F_compressEnd(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            opt: *const CompressOptions,
        ) -> usize;
        pub fn LZ4F_createCDict(dictBuffer: *const c_void, dictSize: usize) -> *mut LZ4F_CDict;
        pub fn LZ4F_freeCDict(cd: *mut LZ4F_CDict);
        pub fn LZ4F_compressBegin_usingCDict(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            cdict: *const LZ4F_CDict,
            prefs: *const Preferences,
        ) -> usize;
        pub fn LZ4F_compressFrame_usingCDict(
            cctx: *mut LZ4F_cctx,
            dst: *mut c_void,
            dstCapacity: usize,
            src: *const c_void,
            srcSize: usize,
            cdict: *const LZ4F_CDict,
            prefs: *const Preferences,
        ) -> usize;

        pub fn LZ4F_createDecompressionContext(
            dctxPtr: *mut *mut LZ4F_dctx,
            version: c_uint,
        ) -> usize;
        pub fn LZ4F_freeDecompressionContext(dctx: *mut LZ4F_dctx) -> usize;
        pub fn LZ4F_headerSize(src: *const c_void, srcSize: usize) -> usize;
        pub fn LZ4F_getFrameInfo(
            dctx: *mut LZ4F_dctx,
            info: *mut FrameInfo,
            src: *const c_void,
            srcSizePtr: *mut usize,
        ) -> usize;
        pub fn LZ4F_decompress(
            dctx: *mut LZ4F_dctx,
            dst: *mut c_void,
            dstSizePtr: *mut usize,
            src: *const c_void,
            srcSizePtr: *mut usize,
            opt: *const DecompressOptions,
        ) -> usize;
        pub fn LZ4F_decompress_usingDict(
            dctx: *mut LZ4F_dctx,
            dst: *mut c_void,
            dstSizePtr: *mut usize,
            src: *const c_void,
            srcSizePtr: *mut usize,
            dict: *const c_void,
            dictSize: usize,
            opt: *const DecompressOptions,
        ) -> usize;
        pub fn LZ4F_resetDecompressionContext(dctx: *mut LZ4F_dctx);
    }
}

use ffi::*;

/// A real, non-trivial address for empty slices: `Vec::new().as_ptr()` is 0x1 and the C
/// optimal parser computes `iend - MFLIMIT` on it, which wraps; no real C caller passes that.
fn dummy_ptr() -> *mut c_char {
    static ADDR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *ADDR.get_or_init(|| Box::leak(vec![0u8; 4096].into_boxed_slice()).as_mut_ptr() as usize + 2048)
        as *mut c_char
}

#[inline]
pub fn p(b: &[u8]) -> *const c_char {
    if b.is_empty() {
        dummy_ptr()
    } else {
        b.as_ptr() as *const c_char
    }
}
#[inline]
pub fn pm(b: &mut [u8]) -> *mut c_char {
    if b.is_empty() {
        dummy_ptr()
    } else {
        b.as_mut_ptr() as *mut c_char
    }
}

pub fn version_number() -> i32 {
    unsafe { LZ4_versionNumber() }
}
pub fn compress_bound(n: i32) -> i32 {
    unsafe { LZ4_compressBound(n) }
}
pub fn compress_default(src: &[u8], dst: &mut [u8]) -> i32 {
    unsafe { LZ4_compress_default(p(src), pm(dst), src.len() as c_int, dst.len() as c_int) }
}
pub fn compress_fast(src: &[u8], dst: &mut [u8], accel: i32) -> i32 {
    unsafe {
        LZ4_compress_fast(
            p(src),
            pm(dst),
            src.len() as c_int,
            dst.len() as c_int,
            accel,
        )
    }
}
pub fn compress_dest_size(src: &[u8], dst: &mut [u8], src_size: &mut i32) -> i32 {
    unsafe { LZ4_compress_destSize(p(src), pm(dst), src_size as *mut i32, dst.len() as c_int) }
}
pub fn compress_hc(src: &[u8], dst: &mut [u8], level: i32) -> i32 {
    unsafe {
        LZ4_compress_HC(
            p(src),
            pm(dst),
            src.len() as c_int,
            dst.len() as c_int,
            level,
        )
    }
}
pub fn compress_hc_dest_size(src: &[u8], dst: &mut [u8], src_size: &mut i32, level: i32) -> i32 {
    let mut state = vec![0u64; (unsafe { LZ4_sizeofStateHC() } as usize).div_ceil(8) + 8];
    unsafe {
        LZ4_compress_HC_destSize(
            state.as_mut_ptr() as *mut c_void,
            p(src),
            pm(dst),
            src_size as *mut i32,
            dst.len() as c_int,
            level,
        )
    }
}
pub fn decompress_safe(src: &[u8], dst: &mut [u8]) -> i32 {
    unsafe { LZ4_decompress_safe(p(src), pm(dst), src.len() as c_int, dst.len() as c_int) }
}
pub fn decompress_safe_partial(src: &[u8], dst: &mut [u8], target: i32) -> i32 {
    unsafe {
        LZ4_decompress_safe_partial(
            p(src),
            pm(dst),
            src.len() as c_int,
            target,
            dst.len() as c_int,
        )
    }
}
pub fn decompress_fast(src: &[u8], dst: &mut [u8]) -> i32 {
    unsafe { LZ4_decompress_fast(p(src), pm(dst), dst.len() as c_int) }
}

/// Block stream (`LZ4_stream_t`) owned by the oracle.
pub struct Stream(pub *mut LZ4_stream_t);
impl Stream {
    pub fn new() -> Stream {
        Stream(unsafe { LZ4_createStream() })
    }
    pub fn reset(&mut self) {
        unsafe { LZ4_resetStream(self.0) }
    }
    pub fn reset_fast(&mut self) {
        unsafe { LZ4_resetStream_fast(self.0) }
    }
    pub unsafe fn load_dict(&mut self, dict: &[u8]) -> i32 {
        LZ4_loadDict(self.0, p(dict), dict.len() as c_int)
    }
    pub unsafe fn save_dict(&mut self, safe: *mut u8, size: i32) -> i32 {
        LZ4_saveDict(self.0, safe as *mut c_char, size)
    }
    /// `src` must stay valid (the stream keeps pointers into it).
    pub unsafe fn compress_fast_continue(
        &mut self,
        src: *const u8,
        n: i32,
        dst: &mut [u8],
        accel: i32,
    ) -> i32 {
        LZ4_compress_fast_continue(
            self.0,
            src as *const c_char,
            pm(dst),
            n,
            dst.len() as c_int,
            accel,
        )
    }
}
impl Default for Stream {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        unsafe { LZ4_freeStream(self.0) };
    }
}

/// HC stream (`LZ4_streamHC_t`) owned by the oracle.
pub struct StreamHc(pub *mut LZ4_streamHC_t);
impl StreamHc {
    pub fn new() -> StreamHc {
        StreamHc(unsafe { LZ4_createStreamHC() })
    }
    pub fn reset(&mut self, level: i32) {
        unsafe { LZ4_resetStreamHC(self.0, level) }
    }
    pub fn reset_fast(&mut self, level: i32) {
        unsafe { LZ4_resetStreamHC_fast(self.0, level) }
    }
    pub unsafe fn load_dict(&mut self, dict: *const u8, size: i32) -> i32 {
        LZ4_loadDictHC(self.0, dict as *const c_char, size)
    }
    pub unsafe fn save_dict(&mut self, safe: *mut u8, size: i32) -> i32 {
        LZ4_saveDictHC(self.0, safe as *mut c_char, size)
    }
    pub unsafe fn compress_continue(&mut self, src: *const u8, n: i32, dst: &mut [u8]) -> i32 {
        LZ4_compress_HC_continue(self.0, src as *const c_char, pm(dst), n, dst.len() as c_int)
    }
    pub unsafe fn compress_continue_dest_size(
        &mut self,
        src: *const u8,
        src_size: &mut i32,
        dst: &mut [u8],
    ) -> i32 {
        LZ4_compress_HC_continue_destSize(
            self.0,
            src as *const c_char,
            pm(dst),
            src_size as *mut i32,
            dst.len() as c_int,
        )
    }
}
impl Default for StreamHc {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for StreamHc {
    fn drop(&mut self) {
        unsafe { LZ4_freeStreamHC(self.0) };
    }
}

/// Dictionary arrangement for the oracle decoder wrappers.
#[derive(Clone, Copy, Debug)]
pub enum DictKind<'a> {
    None,
    /// last `n` bytes of the buffer before the output offset
    Prefix(usize),
    Ext(&'a [u8]),
}

const LEAD: usize = 131072;

/// Runs the oracle decoder on `buf[dst_off..]`; `buf` is copied into a zero-padded arena
/// (zeros before and after, as is the input) so out-of-bounds reads of the C code are deterministic.
pub fn decompress_safe_ex(
    src: &[u8],
    buf: &mut [u8],
    dst_off: usize,
    kind: DictKind,
    partial_target: Option<i32>,
) -> i32 {
    let mut arena = vec![0u8; LEAD + buf.len() + 4096];
    arena[LEAD..LEAD + buf.len()].copy_from_slice(buf);
    let mut psrc = src.to_vec();
    psrc.extend_from_slice(&[0u8; 512]);
    let cap = (buf.len() - dst_off) as c_int;
    let dst = unsafe { arena.as_mut_ptr().add(LEAD + dst_off) } as *mut c_char;
    let r = unsafe {
        let (dp, ds): (*const c_char, c_int) = match kind {
            DictKind::None => (dst as *const c_char, 0),
            DictKind::Prefix(n) => (dst.sub(n) as *const c_char, n as c_int),
            DictKind::Ext(d) => (
                if d.is_empty() {
                    dummy_ptr() as *const c_char
                } else {
                    d.as_ptr() as *const c_char
                },
                d.len() as c_int,
            ),
        };
        match partial_target {
            None => LZ4_decompress_safe_usingDict(
                psrc.as_ptr() as *const c_char,
                dst,
                src.len() as c_int,
                cap,
                dp,
                ds,
            ),
            Some(t) => LZ4_decompress_safe_partial_usingDict(
                psrc.as_ptr() as *const c_char,
                dst,
                src.len() as c_int,
                t,
                cap,
                dp,
                ds,
            ),
        }
    };
    buf.copy_from_slice(&arena[LEAD..LEAD + buf.len()]);
    r
}

/// `LZ4_decompress_safe_withPrefix64k` through the arena.
pub fn decompress_safe_with_prefix64k(src: &[u8], buf: &mut [u8], dst_off: usize) -> i32 {
    let mut arena = vec![0u8; LEAD + buf.len() + 4096];
    arena[LEAD..LEAD + buf.len()].copy_from_slice(buf);
    let mut psrc = src.to_vec();
    psrc.extend_from_slice(&[0u8; 512]);
    let cap = (buf.len() - dst_off) as c_int;
    let r = unsafe {
        let dst = arena.as_mut_ptr().add(LEAD + dst_off) as *mut c_char;
        LZ4_decompress_safe_withPrefix64k(
            psrc.as_ptr() as *const c_char,
            dst,
            src.len() as c_int,
            cap,
        )
    };
    buf.copy_from_slice(&arena[LEAD..LEAD + buf.len()]);
    r
}

/// `LZ4_decompress_fast[_usingDict]` through the arena (input zero-padded).
pub fn decompress_fast_ex(src: &[u8], buf: &mut [u8], dst_off: usize, kind: DictKind) -> i32 {
    let mut arena = vec![0u8; LEAD + buf.len() + 4096];
    arena[LEAD..LEAD + buf.len()].copy_from_slice(buf);
    let mut psrc = src.to_vec();
    psrc.extend_from_slice(&vec![0u8; buf.len() + 4096]);
    let n = (buf.len() - dst_off) as c_int;
    let dst = unsafe { arena.as_mut_ptr().add(LEAD + dst_off) } as *mut c_char;
    let r = unsafe {
        let (dp, ds): (*const c_char, c_int) = match kind {
            DictKind::None => (dst as *const c_char, 0),
            DictKind::Prefix(k) => (dst.sub(k) as *const c_char, k as c_int),
            DictKind::Ext(d) => (
                if d.is_empty() {
                    dummy_ptr() as *const c_char
                } else {
                    d.as_ptr() as *const c_char
                },
                d.len() as c_int,
            ),
        };
        LZ4_decompress_fast_usingDict(psrc.as_ptr() as *const c_char, dst, n, dp, ds)
    };
    buf.copy_from_slice(&arena[LEAD..LEAD + buf.len()]);
    r
}

// ---------------------------------------------------------------------------------------------
// LZ4F (frame) wrappers. Every function returns the raw `size_t` result of the C call.
// ---------------------------------------------------------------------------------------------

#[inline]
fn opt_ptr<T>(o: Option<&T>) -> *const T {
    match o {
        Some(r) => r as *const T,
        None => std::ptr::null(),
    }
}

pub fn f_is_error(code: usize) -> bool {
    unsafe { LZ4F_isError(code) != 0 }
}
pub fn f_error_name(code: usize) -> String {
    unsafe { std::ffi::CStr::from_ptr(LZ4F_getErrorName(code)) }
        .to_string_lossy()
        .into_owned()
}
pub fn f_error_code(code: usize) -> i32 {
    unsafe { LZ4F_getErrorCode(code) }
}
pub fn f_version() -> u32 {
    unsafe { LZ4F_getVersion() }
}
pub fn f_level_max() -> i32 {
    unsafe { LZ4F_compressionLevel_max() }
}
pub fn f_block_size(id: u32) -> usize {
    unsafe { LZ4F_getBlockSize(id) }
}
pub fn f_compress_frame_bound(n: usize, prefs: Option<&Preferences>) -> usize {
    unsafe { LZ4F_compressFrameBound(n, opt_ptr(prefs)) }
}
pub fn f_compress_bound(n: usize, prefs: Option<&Preferences>) -> usize {
    unsafe { LZ4F_compressBound(n, opt_ptr(prefs)) }
}
pub fn f_compress_frame(dst: &mut [u8], src: &[u8], prefs: Option<&Preferences>) -> usize {
    unsafe {
        LZ4F_compressFrame(
            pm(dst) as *mut c_void,
            dst.len(),
            p(src) as *const c_void,
            src.len(),
            opt_ptr(prefs),
        )
    }
}
pub fn f_header_size(src: &[u8]) -> usize {
    unsafe { LZ4F_headerSize(p(src) as *const c_void, src.len()) }
}

/// `LZ4F_CDict`
pub struct FCDict(pub *mut LZ4F_CDict);
impl FCDict {
    pub fn new(dict: &[u8]) -> FCDict {
        FCDict(unsafe { LZ4F_createCDict(p(dict) as *const c_void, dict.len()) })
    }
}
impl Drop for FCDict {
    fn drop(&mut self) {
        unsafe { LZ4F_freeCDict(self.0) }
    }
}

/// `LZ4F_cctx`
pub struct FCctx(pub *mut LZ4F_cctx);
impl FCctx {
    pub fn new() -> FCctx {
        let mut c: *mut LZ4F_cctx = std::ptr::null_mut();
        let r = unsafe { LZ4F_createCompressionContext(&mut c, 100) };
        assert!(!f_is_error(r));
        FCctx(c)
    }
    pub fn begin(&mut self, dst: &mut [u8], prefs: Option<&Preferences>) -> usize {
        unsafe { LZ4F_compressBegin(self.0, pm(dst) as *mut c_void, dst.len(), opt_ptr(prefs)) }
    }
    pub fn begin_using_cdict(
        &mut self,
        dst: &mut [u8],
        cdict: Option<&FCDict>,
        prefs: Option<&Preferences>,
    ) -> usize {
        let cd = cdict.map_or(std::ptr::null(), |c| c.0 as *const LZ4F_CDict);
        unsafe {
            LZ4F_compressBegin_usingCDict(
                self.0,
                pm(dst) as *mut c_void,
                dst.len(),
                cd,
                opt_ptr(prefs),
            )
        }
    }
    /// With `stable_src` the caller keeps `src` alive and unmodified for the rest of the frame.
    pub fn update(&mut self, dst: &mut [u8], src: &[u8], opts: Option<&CompressOptions>) -> usize {
        unsafe {
            LZ4F_compressUpdate(
                self.0,
                pm(dst) as *mut c_void,
                dst.len(),
                p(src) as *const c_void,
                src.len(),
                opt_ptr(opts),
            )
        }
    }
    pub fn uncompressed_update(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&CompressOptions>,
    ) -> usize {
        unsafe {
            LZ4F_uncompressedUpdate(
                self.0,
                pm(dst) as *mut c_void,
                dst.len(),
                p(src) as *const c_void,
                src.len(),
                opt_ptr(opts),
            )
        }
    }
    pub fn flush(&mut self, dst: &mut [u8], opts: Option<&CompressOptions>) -> usize {
        unsafe { LZ4F_flush(self.0, pm(dst) as *mut c_void, dst.len(), opt_ptr(opts)) }
    }
    pub fn end(&mut self, dst: &mut [u8], opts: Option<&CompressOptions>) -> usize {
        unsafe { LZ4F_compressEnd(self.0, pm(dst) as *mut c_void, dst.len(), opt_ptr(opts)) }
    }
    pub fn compress_frame_using_cdict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        cdict: Option<&FCDict>,
        prefs: Option<&Preferences>,
    ) -> usize {
        let cd = cdict.map_or(std::ptr::null(), |c| c.0 as *const LZ4F_CDict);
        unsafe {
            LZ4F_compressFrame_usingCDict(
                self.0,
                pm(dst) as *mut c_void,
                dst.len(),
                p(src) as *const c_void,
                src.len(),
                cd,
                opt_ptr(prefs),
            )
        }
    }
}
impl Default for FCctx {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for FCctx {
    fn drop(&mut self) {
        unsafe { LZ4F_freeCompressionContext(self.0) };
    }
}

/// Result of one decoder call: `(size_t return, src consumed, dst written)`. On a C error
/// the two sizes are the unchanged input capacities (not meaningful).
pub type FDecRes = (usize, usize, usize);

/// `LZ4F_dctx`
pub struct FDctx(pub *mut LZ4F_dctx);
impl FDctx {
    pub fn new() -> FDctx {
        let mut c: *mut LZ4F_dctx = std::ptr::null_mut();
        let r = unsafe { LZ4F_createDecompressionContext(&mut c, 100) };
        assert!(!f_is_error(r));
        FDctx(c)
    }
    pub fn reset(&mut self) {
        unsafe { LZ4F_resetDecompressionContext(self.0) }
    }
    /// Returns `(size_t return, bytes consumed, optional info)`.
    pub fn get_frame_info(&mut self, src: &[u8]) -> (usize, usize, FrameInfo) {
        let mut info = FrameInfo::default();
        let mut n = src.len();
        let r = unsafe { LZ4F_getFrameInfo(self.0, &mut info, p(src) as *const c_void, &mut n) };
        (r, n, info)
    }
    pub fn decompress(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        opts: Option<&DecompressOptions>,
    ) -> FDecRes {
        let mut dn = dst.len();
        let mut sn = src.len();
        let r = unsafe {
            LZ4F_decompress(
                self.0,
                pm(dst) as *mut c_void,
                &mut dn,
                p(src) as *const c_void,
                &mut sn,
                opt_ptr(opts),
            )
        };
        (r, sn, dn)
    }
    pub fn decompress_using_dict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dict: &[u8],
        opts: Option<&DecompressOptions>,
    ) -> FDecRes {
        let mut dn = dst.len();
        let mut sn = src.len();
        let r = unsafe {
            LZ4F_decompress_usingDict(
                self.0,
                pm(dst) as *mut c_void,
                &mut dn,
                p(src) as *const c_void,
                &mut sn,
                p(dict) as *const c_void,
                dict.len(),
                opt_ptr(opts),
            )
        };
        (r, sn, dn)
    }
}
impl Default for FDctx {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for FDctx {
    fn drop(&mut self) {
        unsafe { LZ4F_freeDecompressionContext(self.0) };
    }
}
