//! Dev-only FFI declarations for the system `liblzma.so.5` (xz-utils 5.4.5), used as a differential oracle.
//!
//! No headers are installed, so every prototype is hand-declared from the 5.4.5 `lzma/*.h` headers.
//! Layouts are for LP64 (aarch64/x86_64 Linux).
#![allow(
    non_camel_case_types,
    clippy::missing_safety_doc,
    clippy::too_many_arguments
)]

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
    pub fn lzma_lzip_decoder(strm: *mut lzma_stream, memlimit: u64, flags: u32) -> c_int;
    pub fn lzma_raw_decoder(strm: *mut lzma_stream, filters: *const lzma_filter) -> c_int;

    pub fn lzma_easy_encoder(strm: *mut lzma_stream, preset: u32, check: c_int) -> c_int;
    pub fn lzma_stream_encoder(
        strm: *mut lzma_stream,
        filters: *const lzma_filter,
        check: c_int,
    ) -> c_int;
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

use std::ptr;

/// Description of one filter of a chain (plain data, convertible to either implementation by the tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spec {
    /// LZMA1 (id 0x4000000000000001) / LZMA2 (0x21) built from `lzma_lzma_preset(preset)` with optional tweaks.
    Lzma {
        id: u64,
        preset: u32,
        dict_size: Option<u32>,
        lc_lp_pb: Option<(u32, u32, u32)>,
    },
    /// Like `Lzma` with a preset dictionary.
    LzmaDict {
        id: u64,
        preset: u32,
        dict_size: Option<u32>,
        dict: Vec<u8>,
    },
    /// BCJ filter with `start_offset`.
    Bcj {
        id: u64,
        start_offset: u32,
    },
    Delta {
        dist: u32,
    },
}

/// An owned `lzma_filter[]` (terminated by `LZMA_VLI_UNKNOWN`).
#[allow(clippy::vec_box)] // boxed so the option structs keep a stable address while the filter array points at them
pub struct Chain {
    _lzma: Vec<Box<lzma_options_lzma>>,
    _dicts: Vec<Vec<u8>>,
    _bcj: Vec<Box<lzma_options_bcj>>,
    _delta: Vec<Box<lzma_options_delta>>,
    pub filters: Vec<lzma_filter>,
}

impl Chain {
    pub fn new(specs: &[Spec]) -> Chain {
        let mut lz = Vec::new();
        let mut dicts: Vec<Vec<u8>> = Vec::new();
        let mut bcj = Vec::new();
        let mut dl = Vec::new();
        let mut filters = Vec::new();
        for s in specs {
            match s {
                Spec::Lzma {
                    id,
                    preset,
                    dict_size,
                    lc_lp_pb,
                } => {
                    let mut o = Box::new(lzma_options_lzma::zeroed());
                    // SAFETY: valid options pointer.
                    let bad = unsafe { lzma_lzma_preset(&mut *o, *preset) };
                    assert_eq!(bad, 0, "bad preset {preset}");
                    if let Some(d) = dict_size {
                        o.dict_size = *d;
                    }
                    if let Some((lc, lp, pb)) = lc_lp_pb {
                        o.lc = *lc;
                        o.lp = *lp;
                        o.pb = *pb;
                    }
                    filters.push(lzma_filter {
                        id: *id,
                        options: &mut *o as *mut _ as *mut c_void,
                    });
                    lz.push(o);
                }
                Spec::LzmaDict {
                    id,
                    preset,
                    dict_size,
                    dict,
                } => {
                    let mut o = Box::new(lzma_options_lzma::zeroed());
                    // SAFETY: valid options pointer.
                    let bad = unsafe { lzma_lzma_preset(&mut *o, *preset) };
                    assert_eq!(bad, 0, "bad preset {preset}");
                    if let Some(d) = dict_size {
                        o.dict_size = *d;
                    }
                    dicts.push(dict.clone());
                    let dd = dicts.last().unwrap();
                    o.preset_dict = dd.as_ptr();
                    o.preset_dict_size = dd.len() as u32;
                    filters.push(lzma_filter {
                        id: *id,
                        options: &mut *o as *mut _ as *mut c_void,
                    });
                    lz.push(o);
                }
                Spec::Bcj { id, start_offset } => {
                    let mut o = Box::new(lzma_options_bcj {
                        start_offset: *start_offset,
                    });
                    let p = if *start_offset == 0 {
                        ptr::null_mut()
                    } else {
                        &mut *o as *mut _ as *mut c_void
                    };
                    filters.push(lzma_filter {
                        id: *id,
                        options: p,
                    });
                    bcj.push(o);
                }
                Spec::Delta { dist } => {
                    let mut o = Box::new(lzma_options_delta {
                        type_: 0,
                        dist: *dist,
                        reserved_int1: 0,
                        reserved_int2: 0,
                        reserved_int3: 0,
                        reserved_int4: 0,
                        reserved_ptr1: ptr::null_mut(),
                        reserved_ptr2: ptr::null_mut(),
                    });
                    filters.push(lzma_filter {
                        id: 3,
                        options: &mut *o as *mut _ as *mut c_void,
                    });
                    dl.push(o);
                }
            }
        }
        filters.push(lzma_filter {
            id: LZMA_VLI_UNKNOWN,
            options: ptr::null_mut(),
        });
        Chain {
            _lzma: lz,
            _dicts: dicts,
            _bcj: bcj,
            _delta: dl,
            filters,
        }
    }
    pub fn ptr(&self) -> *const lzma_filter {
        self.filters.as_ptr()
    }
}

/// `lzma_easy_buffer_encode`.
pub fn easy_encode(preset: u32, check: c_int, data: &[u8]) -> Vec<u8> {
    // SAFETY: buffers sized by lzma_stream_buffer_bound.
    unsafe {
        let cap = lzma_stream_buffer_bound(data.len()) + 64;
        let mut out = vec![0u8; cap];
        let mut pos = 0usize;
        let r = lzma_easy_buffer_encode(
            preset,
            check,
            ptr::null(),
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut pos,
            cap,
        );
        assert_eq!(r, LZMA_OK, "easy encode");
        out.truncate(pos);
        out
    }
}

/// `lzma_stream_buffer_encode` with an explicit chain.
pub fn stream_encode(chain: &Chain, check: c_int, data: &[u8]) -> Vec<u8> {
    // SAFETY: as above.
    unsafe {
        let cap = lzma_stream_buffer_bound(data.len()) + 64;
        let mut out = vec![0u8; cap];
        let mut pos = 0usize;
        let r = lzma_stream_buffer_encode(
            chain.filters.as_ptr() as *mut lzma_filter,
            check,
            ptr::null(),
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut pos,
            cap,
        );
        assert_eq!(r, LZMA_OK, "stream encode");
        out.truncate(pos);
        out
    }
}

/// `lzma_stream_encoder` + one `LZMA_FULL_BARRIER` after each chunk: a multi-Block `.xz` stream.
pub fn stream_encode_blocks(chain: &Chain, check: c_int, chunks: &[&[u8]]) -> Vec<u8> {
    // SAFETY: standard streaming loop over owned buffers.
    unsafe {
        let mut st = Stream::new();
        let r = lzma_stream_encoder(&mut *st.s, chain.ptr(), check);
        assert_eq!(r, LZMA_OK);
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let action = if last { LZMA_FINISH } else { LZMA_FULL_BARRIER };
            st.s.next_in = c.as_ptr();
            st.s.avail_in = c.len();
            loop {
                st.s.next_out = buf.as_mut_ptr();
                st.s.avail_out = buf.len();
                let r = lzma_code(&mut *st.s, action);
                out.extend_from_slice(&buf[..buf.len() - st.s.avail_out]);
                if r == LZMA_STREAM_END {
                    if last {
                        return out;
                    }
                    break;
                }
                assert_eq!(r, LZMA_OK, "multi-block encode");
            }
        }
        out
    }
}

/// `lzma_raw_buffer_encode`.
pub fn raw_encode(chain: &Chain, data: &[u8]) -> Vec<u8> {
    // SAFETY: as above.
    unsafe {
        let cap = lzma_stream_buffer_bound(data.len()) + 64;
        let mut out = vec![0u8; cap];
        let mut pos = 0usize;
        let r = lzma_raw_buffer_encode(
            chain.ptr(),
            ptr::null(),
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut pos,
            cap,
        );
        assert_eq!(r, LZMA_OK, "raw encode");
        out.truncate(pos);
        out
    }
}

/// `lzma_alone_encoder` over the whole buffer (`.lzma`).
pub fn alone_encode(preset: u32, dict_size: Option<u32>, data: &[u8]) -> Vec<u8> {
    // SAFETY: as above.
    unsafe {
        let mut o = lzma_options_lzma::zeroed();
        assert_eq!(lzma_lzma_preset(&mut o, preset), 0);
        if let Some(d) = dict_size {
            o.dict_size = d;
        }
        let mut st = Stream::new();
        let r = lzma_alone_encoder(&mut *st.s, &o);
        assert_eq!(r, LZMA_OK);
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        st.s.next_in = data.as_ptr();
        st.s.avail_in = data.len();
        loop {
            st.s.next_out = buf.as_mut_ptr();
            st.s.avail_out = buf.len();
            let r = lzma_code(&mut *st.s, LZMA_FINISH);
            out.extend_from_slice(&buf[..buf.len() - st.s.avail_out]);
            if r == LZMA_STREAM_END {
                return out;
            }
            assert_eq!(r, LZMA_OK);
        }
    }
}

/// `lzma_raw_decoder_memusage`.
pub fn raw_decoder_memusage(chain: &Chain) -> u64 {
    // SAFETY: valid chain.
    unsafe { lzma_raw_decoder_memusage(chain.ptr()) }
}

/// A `lzma_stream` configured as a decoder.
pub struct Decoder {
    st: Stream,
    _chain: Option<Chain>,
}

impl Decoder {
    fn from(st: Stream, r: c_int, chain: Option<Chain>) -> Result<Decoder, c_int> {
        if r == LZMA_OK {
            Ok(Decoder { st, _chain: chain })
        } else {
            Err(r)
        }
    }
    pub fn stream(memlimit: u64, flags: u32) -> Result<Decoder, c_int> {
        let mut st = Stream::new();
        // SAFETY: zeroed stream is a valid LZMA_STREAM_INIT.
        let r = unsafe { lzma_stream_decoder(&mut *st.s, memlimit, flags) };
        Decoder::from(st, r, None)
    }
    pub fn auto(memlimit: u64, flags: u32) -> Result<Decoder, c_int> {
        let mut st = Stream::new();
        // SAFETY: as above.
        let r = unsafe { lzma_auto_decoder(&mut *st.s, memlimit, flags) };
        Decoder::from(st, r, None)
    }
    pub fn lzip(memlimit: u64, flags: u32) -> Result<Decoder, c_int> {
        let mut st = Stream::new();
        // SAFETY: as above.
        let r = unsafe { lzma_lzip_decoder(&mut *st.s, memlimit, flags) };
        Decoder::from(st, r, None)
    }
    pub fn alone(memlimit: u64) -> Result<Decoder, c_int> {
        let mut st = Stream::new();
        // SAFETY: as above.
        let r = unsafe { lzma_alone_decoder(&mut *st.s, memlimit) };
        Decoder::from(st, r, None)
    }
    pub fn raw(chain: Chain) -> Result<Decoder, c_int> {
        let mut st = Stream::new();
        // SAFETY: as above.
        let r = unsafe { lzma_raw_decoder(&mut *st.s, chain.ptr()) };
        Decoder::from(st, r, Some(chain))
    }
    /// One `lzma_code` call: `(ret, consumed, produced)`.
    pub fn code(&mut self, input: &[u8], out: &mut [u8], action: c_int) -> (c_int, usize, usize) {
        self.st.s.next_in = input.as_ptr();
        self.st.s.avail_in = input.len();
        self.st.s.next_out = out.as_mut_ptr();
        self.st.s.avail_out = out.len();
        // SAFETY: pointers describe live slices for the duration of the call.
        let r = unsafe { lzma_code(&mut *self.st.s, action) };
        (
            r,
            input.len() - self.st.s.avail_in,
            out.len() - self.st.s.avail_out,
        )
    }
    pub fn get_check(&self) -> c_int {
        // SAFETY: valid stream.
        unsafe { lzma_get_check(&*self.st.s) }
    }
    pub fn memusage(&self) -> u64 {
        // SAFETY: valid stream.
        unsafe { lzma_memusage(&*self.st.s) }
    }
    pub fn memlimit_get(&self) -> u64 {
        // SAFETY: valid stream.
        unsafe { lzma_memlimit_get(&*self.st.s) }
    }
    pub fn memlimit_set(&mut self, v: u64) -> c_int {
        // SAFETY: valid stream.
        unsafe { lzma_memlimit_set(&mut *self.st.s, v) }
    }
    pub fn totals(&self) -> (u64, u64) {
        (self.st.s.total_in, self.st.s.total_out)
    }
}

/// `lzma_stream_buffer_decode`: `(ret, in_pos, out_pos, memlimit_after)`.
pub fn stream_buffer_decode(
    memlimit: u64,
    flags: u32,
    input: &[u8],
    out: &mut [u8],
) -> (c_int, usize, usize, u64) {
    let mut ml = memlimit;
    let (mut ip, mut op) = (0usize, 0usize);
    // SAFETY: valid slices.
    let r = unsafe {
        lzma_stream_buffer_decode(
            &mut ml,
            flags,
            ptr::null(),
            input.as_ptr(),
            &mut ip,
            input.len(),
            out.as_mut_ptr(),
            &mut op,
            out.len(),
        )
    };
    (r, ip, op, ml)
}

/// `lzma_raw_buffer_decode`: `(ret, in_pos, out_pos)`.
pub fn raw_buffer_decode(chain: &Chain, input: &[u8], out: &mut [u8]) -> (c_int, usize, usize) {
    let (mut ip, mut op) = (0usize, 0usize);
    // SAFETY: valid slices.
    let r = unsafe {
        lzma_raw_buffer_decode(
            chain.ptr(),
            ptr::null(),
            input.as_ptr(),
            &mut ip,
            input.len(),
            out.as_mut_ptr(),
            &mut op,
            out.len(),
        )
    };
    (r, ip, op)
}

/// Safe wrapper that owns a stream and ends it on drop.
pub struct Stream {
    pub s: Box<lzma_stream>,
}
impl Stream {
    pub fn new() -> Stream {
        Stream {
            s: Box::new(lzma_stream::new()),
        }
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
