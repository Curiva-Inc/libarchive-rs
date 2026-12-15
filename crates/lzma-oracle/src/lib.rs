//! Dev-only FFI declarations for the system `liblzma.so.5` (xz-utils 5.4.5), used as a differential oracle.
//!
//! No headers are installed, so every prototype is hand-declared from the 5.4.5 `lzma/*.h` headers.
//! Layouts are for LP64 (aarch64/x86_64 Linux).
#![allow(non_camel_case_types, clippy::missing_safety_doc, clippy::too_many_arguments)]

use std::os::raw::{c_int, c_void};

pub const LZMA_OK: c_int = 0;
pub const LZMA_STREAM_END: c_int = 1;
pub const LZMA_NO_CHECK: c_int = 2;
pub const LZMA_UNSUPPORTED_CHECK: c_int = 3;
pub const LZMA_GET_CHECK: c_int = 4;
pub const LZMA_MEM_ERROR: c_int = 5;
pub const LZMA_MEMLIMIT_ERROR: c_int = 6;
pub const LZMA_FORMAT_ERROR: c_int = 7;
pub const LZMA_OPTIONS_ERROR: c_int = 8;
pub const LZMA_DATA_ERROR: c_int = 9;
pub const LZMA_BUF_ERROR: c_int = 10;
pub const LZMA_PROG_ERROR: c_int = 11;
pub const LZMA_SEEK_NEEDED: c_int = 12;

pub const LZMA_RUN: c_int = 0;
pub const LZMA_SYNC_FLUSH: c_int = 1;
pub const LZMA_FULL_FLUSH: c_int = 2;
pub const LZMA_FINISH: c_int = 3;
pub const LZMA_FULL_BARRIER: c_int = 4;

pub const LZMA_VLI_UNKNOWN: u64 = u64::MAX;

#[repr(C)]
pub struct lzma_stream {
    pub next_in: *const u8,
    pub avail_in: usize,
    pub total_in: u64,
    pub next_out: *mut u8,
    pub avail_out: usize,
    pub total_out: u64,
    pub allocator: *const c_void,
    pub internal: *mut c_void,
    pub reserved_ptr1: *mut c_void,
    pub reserved_ptr2: *mut c_void,
    pub reserved_ptr3: *mut c_void,
    pub reserved_ptr4: *mut c_void,
    pub reserved_int1: u64,
    pub reserved_int2: u64,
    pub reserved_int3: usize,
    pub reserved_int4: usize,
    pub reserved_enum1: c_int,
    pub reserved_enum2: c_int,
}

impl lzma_stream {
    pub fn new() -> lzma_stream {
        // SAFETY: LZMA_STREAM_INIT is all-zero.
        unsafe { std::mem::zeroed() }
    }
}
impl Default for lzma_stream {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lzma_options_lzma {
    pub dict_size: u32,
    pub preset_dict: *const u8,
    pub preset_dict_size: u32,
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
    pub mode: u32,
    pub nice_len: u32,
    pub mf: u32,
    pub depth: u32,
    pub ext_flags: u32,
    pub ext_size_low: u32,
    pub ext_size_high: u32,
    pub reserved_int4: u32,
    pub reserved_int5: u32,
    pub reserved_int6: u32,
    pub reserved_int7: u32,
    pub reserved_int8: u32,
    pub reserved_enum1: u32,
    pub reserved_enum2: u32,
    pub reserved_enum3: u32,
    pub reserved_enum4: u32,
    pub reserved_ptr1: *mut c_void,
    pub reserved_ptr2: *mut c_void,
}

impl lzma_options_lzma {
    pub fn zeroed() -> Self {
        // SAFETY: plain-old-data, all-zero is valid (null pointers).
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lzma_options_bcj {
    pub start_offset: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lzma_options_delta {
    pub type_: u32,
    pub dist: u32,
    pub reserved_int1: u32,
    pub reserved_int2: u32,
    pub reserved_int3: u32,
    pub reserved_int4: u32,
    pub reserved_ptr1: *mut c_void,
    pub reserved_ptr2: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lzma_filter {
    pub id: u64,
    pub options: *mut c_void,
}

#[repr(C)]
pub struct lzma_block {
    pub version: u32,
    pub header_size: u32,
    pub check: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub filters: *mut lzma_filter,
    pub raw_check: [u8; 64],
    pub reserved_ptr1: *mut c_void,
    pub reserved_ptr2: *mut c_void,
    pub reserved_ptr3: *mut c_void,
    pub reserved_int1: u32,
    pub reserved_int2: u32,
    pub reserved_int3: u64,
    pub reserved_int4: u64,
    pub reserved_int5: u64,
    pub reserved_int6: u64,
    pub reserved_int7: u64,
    pub reserved_int8: u64,
    pub reserved_enum1: u32,
    pub reserved_enum2: u32,
    pub reserved_enum3: u32,
    pub reserved_enum4: u32,
    pub ignore_check: u8,
    pub reserved_bool2: u8,
    pub reserved_bool3: u8,
    pub reserved_bool4: u8,
    pub reserved_bool5: u8,
    pub reserved_bool6: u8,
    pub reserved_bool7: u8,
    pub reserved_bool8: u8,
}

extern "C" {
    pub fn lzma_code(strm: *mut lzma_stream, action: c_int) -> c_int;
    pub fn lzma_end(strm: *mut lzma_stream);
    pub fn lzma_get_check(strm: *const lzma_stream) -> c_int;
    pub fn lzma_memusage(strm: *const lzma_stream) -> u64;
    pub fn lzma_memlimit_get(strm: *const lzma_stream) -> u64;
    pub fn lzma_memlimit_set(strm: *mut lzma_stream, memlimit: u64) -> c_int;
    pub fn lzma_get_progress(strm: *mut lzma_stream, progress_in: *mut u64, progress_out: *mut u64);

    pub fn lzma_check_is_supported(check: c_int) -> u8;
    pub fn lzma_check_size(check: c_int) -> u32;
    pub fn lzma_crc32(buf: *const u8, size: usize, crc: u32) -> u32;
    pub fn lzma_crc64(buf: *const u8, size: usize, crc: u64) -> u64;

    pub fn lzma_lzma_preset(options: *mut lzma_options_lzma, preset: u32) -> u8;

    pub fn lzma_easy_decoder_memusage(preset: u32) -> u64;
    pub fn lzma_easy_encoder_memusage(preset: u32) -> u64;
    pub fn lzma_raw_decoder_memusage(filters: *const lzma_filter) -> u64;
    pub fn lzma_raw_encoder_memusage(filters: *const lzma_filter) -> u64;

    pub fn lzma_stream_decoder(strm: *mut lzma_stream, memlimit: u64, flags: u32) -> c_int;
    pub fn lzma_auto_decoder(strm: *mut lzma_stream, memlimit: u64, flags: u32) -> c_int;
    pub fn lzma_alone_decoder(strm: *mut lzma_stream, memlimit: u64) -> c_int;
    pub fn lzma_raw_decoder(strm: *mut lzma_stream, filters: *const lzma_filter) -> c_int;

    pub fn lzma_easy_encoder(strm: *mut lzma_stream, preset: u32, check: c_int) -> c_int;
    pub fn lzma_stream_encoder(strm: *mut lzma_stream, filters: *const lzma_filter, check: c_int) -> c_int;
    pub fn lzma_alone_encoder(strm: *mut lzma_stream, options: *const lzma_options_lzma) -> c_int;
    pub fn lzma_raw_encoder(strm: *mut lzma_stream, filters: *const lzma_filter) -> c_int;

    pub fn lzma_stream_buffer_bound(uncompressed_size: usize) -> usize;
    pub fn lzma_easy_buffer_encode(
        preset: u32,
        check: c_int,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_stream_buffer_encode(
        filters: *mut lzma_filter,
        check: c_int,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_stream_buffer_decode(
        memlimit: *mut u64,
        flags: u32,
        allocator: *const c_void,
        input: *const u8,
        in_pos: *mut usize,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_raw_buffer_encode(
        filters: *const lzma_filter,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_raw_buffer_decode(
        filters: *const lzma_filter,
        allocator: *const c_void,
        input: *const u8,
        in_pos: *mut usize,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_properties_size(size: *mut u32, filter: *const lzma_filter) -> c_int;
    pub fn lzma_properties_encode(filter: *const lzma_filter, props: *mut u8) -> c_int;
    pub fn lzma_properties_decode(
        filter: *mut lzma_filter,
        allocator: *const c_void,
        props: *const u8,
        props_size: usize,
    ) -> c_int;
    pub fn lzma_vli_decode(
        vli: *mut u64,
        vli_pos: *mut usize,
        input: *const u8,
        in_pos: *mut usize,
        in_size: usize,
    ) -> c_int;
    pub fn lzma_vli_encode(
        vli: u64,
        vli_pos: *mut usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_vli_size(vli: u64) -> u32;
    pub fn lzma_version_number() -> u32;
}

/// Result of driving a `lzma_stream` through [`drive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ret: c_int,
    pub consumed: usize,
    pub produced: usize,
    pub output: Vec<u8>,
    pub check: c_int,
    /// Sequence of every return code of `lzma_code` (for finer-grained comparison).
    pub rets: Vec<c_int>,
}

/// Drives an already initialised stream: feeds `input` in `in_chunk`-byte slices (`in_chunk == 0` means all at
/// once) into an output window of `out_chunk` bytes (`0` = all at once, `max_out` total capacity), calling
/// `lzma_code` with `RUN` until the whole input is consumed and then `FINISH`, stopping at the first return value
/// other than `LZMA_OK` (with the special handling the xz tool uses: `GET_CHECK`/`NO_CHECK`/`UNSUPPORTED_CHECK`
/// are recorded and decoding continues).
pub fn drive(strm: &mut lzma_stream, input: &[u8], in_chunk: usize, out_chunk: usize, max_out: usize) -> Outcome {
    let in_chunk = if in_chunk == 0 { input.len().max(1) } else { in_chunk };
    let out_chunk = if out_chunk == 0 { max_out.max(1) } else { out_chunk };
    let mut output = Vec::new();
    let mut rets = Vec::new();
    let mut in_off = 0usize;
    let mut buf = vec![0u8; out_chunk];
    let mut ret;
    let mut check = 0;
    let mut guard = 0u64;
    loop {
        guard += 1;
        if guard > 50_000_000 {
            panic!("oracle drive: no progress");
        }
        let take = in_chunk.min(input.len() - in_off);
        // Feed only a window so tiny chunk sizes are exercised; refill when the window is consumed.
        let window = &input[in_off..in_off + take];
        let action = if in_off + take == input.len() { LZMA_FINISH } else { LZMA_RUN };
        strm.next_in = window.as_ptr();
        strm.avail_in = window.len();
        strm.next_out = buf.as_mut_ptr();
        strm.avail_out = buf.len().min(max_out.saturating_sub(output.len()).max(0));
        let want_out = strm.avail_out;
        // SAFETY: pointers/lengths describe live slices; strm was initialised by an lzma_*_decoder call.
        ret = unsafe { lzma_code(strm, action) };
        rets.push(ret);
        let used_in = window.len() - strm.avail_in;
        let used_out = want_out - strm.avail_out;
        in_off += used_in;
        output.extend_from_slice(&buf[..used_out]);
        if ret == LZMA_GET_CHECK || ret == LZMA_NO_CHECK || ret == LZMA_UNSUPPORTED_CHECK {
            // SAFETY: valid stream.
            check = unsafe { lzma_get_check(strm) };
            continue;
        }
        if ret != LZMA_OK {
            break;
        }
        if want_out == 0 && used_in == 0 {
            // out of output capacity: stop like a caller with a bounded buffer would.
            ret = LZMA_BUF_ERROR;
            rets.push(ret);
            break;
        }
    }
    Outcome { ret, consumed: in_off, produced: output.len(), output, check, rets }
}

/// Safe wrapper that owns a stream and ends it on drop.
pub struct Stream {
    pub s: Box<lzma_stream>,
}
impl Stream {
    pub fn new() -> Stream {
        Stream { s: Box::new(lzma_stream::new()) }
    }
}
impl Default for Stream {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: lzma_end accepts a zeroed or initialised stream.
        unsafe { lzma_end(&mut *self.s) }
    }
}
