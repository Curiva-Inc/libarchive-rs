//! Dev-only oracle for `rs-bzip2`: hand-declared prototypes for the system
//! `libbz2.so.1` (bzip2 1.0.8) and thin safe wrappers with the same call shape
//! as `rs_bzip2::{Compressor, Decompressor}`.  This crate is test-side only;
//! it is the one place in the bzip2 port that uses `unsafe`.

use std::os::raw::{c_char, c_int, c_uint, c_void};

pub use rs_bzip2::StreamResult;

#[repr(C)]
struct BzStream {
    next_in: *mut c_char,
    avail_in: c_uint,
    total_in_lo32: c_uint,
    total_in_hi32: c_uint,
    next_out: *mut c_char,
    avail_out: c_uint,
    total_out_lo32: c_uint,
    total_out_hi32: c_uint,
    state: *mut c_void,
    bzalloc: *mut c_void,
    bzfree: *mut c_void,
    opaque: *mut c_void,
}

extern "C" {
    fn BZ2_bzCompressInit(
        strm: *mut BzStream,
        block_size_100k: c_int,
        verbosity: c_int,
        work_factor: c_int,
    ) -> c_int;
    fn BZ2_bzCompress(strm: *mut BzStream, action: c_int) -> c_int;
    fn BZ2_bzCompressEnd(strm: *mut BzStream) -> c_int;
    fn BZ2_bzDecompressInit(strm: *mut BzStream, verbosity: c_int, small: c_int) -> c_int;
    fn BZ2_bzDecompress(strm: *mut BzStream) -> c_int;
    fn BZ2_bzDecompressEnd(strm: *mut BzStream) -> c_int;
    fn BZ2_bzBuffToBuffCompress(
        dest: *mut c_char,
        dest_len: *mut c_uint,
        source: *mut c_char,
        source_len: c_uint,
        block_size_100k: c_int,
        verbosity: c_int,
        work_factor: c_int,
    ) -> c_int;
    fn BZ2_bzBuffToBuffDecompress(
        dest: *mut c_char,
        dest_len: *mut c_uint,
        source: *mut c_char,
        source_len: c_uint,
        small: c_int,
        verbosity: c_int,
    ) -> c_int;
    fn BZ2_bzlibVersion() -> *const c_char;
}

fn new_stream() -> Box<BzStream> {
    Box::new(BzStream {
        next_in: std::ptr::null_mut(),
        avail_in: 0,
        total_in_lo32: 0,
        total_in_hi32: 0,
        next_out: std::ptr::null_mut(),
        avail_out: 0,
        total_out_lo32: 0,
        total_out_hi32: 0,
        state: std::ptr::null_mut(),
        bzalloc: std::ptr::null_mut(),
        bzfree: std::ptr::null_mut(),
        opaque: std::ptr::null_mut(),
    })
}

/// Run one call on `strm` with the given in/out windows.
fn run(
    strm: &mut BzStream,
    input: &[u8],
    output: &mut [u8],
    call: impl FnOnce(*mut BzStream) -> c_int,
) -> StreamResult {
    strm.next_in = input.as_ptr() as *mut c_char;
    strm.avail_in = input.len() as c_uint;
    strm.next_out = output.as_mut_ptr() as *mut c_char;
    strm.avail_out = output.len() as c_uint;
    // SAFETY: the windows point into live slices of exactly the advertised
    // length for the duration of the call; the C never writes to `next_in`.
    let status = call(strm as *mut BzStream);
    StreamResult {
        status,
        consumed: input.len() - strm.avail_in as usize,
        produced: output.len() - strm.avail_out as usize,
    }
}

/// libbz2 compressor.
pub struct CCompressor {
    strm: Box<BzStream>,
}

impl CCompressor {
    pub fn new(block_size_100k: i32, verbosity: i32, work_factor: i32) -> Result<CCompressor, i32> {
        let mut strm = new_stream();
        // SAFETY: `strm` is a valid zeroed bz_stream; alloc callbacks are NULL (defaults).
        let r = unsafe { BZ2_bzCompressInit(&mut *strm, block_size_100k, verbosity, work_factor) };
        if r != 0 {
            return Err(r);
        }
        Ok(CCompressor { strm })
    }

    pub fn compress(&mut self, input: &[u8], output: &mut [u8], action: i32) -> StreamResult {
        // SAFETY: stream initialised by BZ2_bzCompressInit; see `run`.
        run(&mut self.strm, input, output, |p| unsafe {
            BZ2_bzCompress(p, action)
        })
    }

    pub fn total_in(&self) -> u64 {
        u64::from(self.strm.total_in_hi32) << 32 | u64::from(self.strm.total_in_lo32)
    }

    pub fn total_out(&self) -> u64 {
        u64::from(self.strm.total_out_hi32) << 32 | u64::from(self.strm.total_out_lo32)
    }
}

impl Drop for CCompressor {
    fn drop(&mut self) {
        // SAFETY: stream was initialised and not yet ended.
        unsafe {
            BZ2_bzCompressEnd(&mut *self.strm);
        }
    }
}

/// libbz2 decompressor.
pub struct CDecompressor {
    strm: Box<BzStream>,
}

impl CDecompressor {
    pub fn new(small: bool) -> Result<CDecompressor, i32> {
        let mut strm = new_stream();
        // SAFETY: valid zeroed bz_stream, default allocators.
        let r = unsafe { BZ2_bzDecompressInit(&mut *strm, 0, i32::from(small)) };
        if r != 0 {
            return Err(r);
        }
        Ok(CDecompressor { strm })
    }

    pub fn decompress(&mut self, input: &[u8], output: &mut [u8]) -> StreamResult {
        // SAFETY: stream initialised by BZ2_bzDecompressInit; see `run`.
        run(&mut self.strm, input, output, |p| unsafe {
            BZ2_bzDecompress(p)
        })
    }

    pub fn total_in(&self) -> u64 {
        u64::from(self.strm.total_in_hi32) << 32 | u64::from(self.strm.total_in_lo32)
    }

    pub fn total_out(&self) -> u64 {
        u64::from(self.strm.total_out_hi32) << 32 | u64::from(self.strm.total_out_lo32)
    }
}

impl Drop for CDecompressor {
    fn drop(&mut self) {
        // SAFETY: stream was initialised and not yet ended.
        unsafe {
            BZ2_bzDecompressEnd(&mut *self.strm);
        }
    }
}

/// `BZ2_bzBuffToBuffCompress`; `Ok(len)` or `Err(status)`.
pub fn c_buff_to_buff_compress(
    dest: &mut [u8],
    source: &[u8],
    block_size_100k: i32,
    verbosity: i32,
    work_factor: i32,
) -> Result<usize, i32> {
    let mut dest_len = dest.len() as c_uint;
    // SAFETY: pointers are valid for the given lengths; libbz2 does not write to `source`.
    let r = unsafe {
        BZ2_bzBuffToBuffCompress(
            dest.as_mut_ptr() as *mut c_char,
            &mut dest_len,
            source.as_ptr() as *mut c_char,
            source.len() as c_uint,
            block_size_100k,
            verbosity,
            work_factor,
        )
    };
    if r == 0 {
        Ok(dest_len as usize)
    } else {
        Err(r)
    }
}

/// `BZ2_bzBuffToBuffDecompress`; `Ok(len)` or `Err(status)`.
pub fn c_buff_to_buff_decompress(
    dest: &mut [u8],
    source: &[u8],
    small: i32,
    verbosity: i32,
) -> Result<usize, i32> {
    let mut dest_len = dest.len() as c_uint;
    // SAFETY: pointers are valid for the given lengths; libbz2 does not write to `source`.
    let r = unsafe {
        BZ2_bzBuffToBuffDecompress(
            dest.as_mut_ptr() as *mut c_char,
            &mut dest_len,
            source.as_ptr() as *mut c_char,
            source.len() as c_uint,
            small,
            verbosity,
        )
    };
    if r == 0 {
        Ok(dest_len as usize)
    } else {
        Err(r)
    }
}

/// `BZ2_bzlibVersion()`.
pub fn c_version() -> String {
    // SAFETY: returns a pointer to a static NUL-terminated string.
    unsafe { std::ffi::CStr::from_ptr(BZ2_bzlibVersion()) }
        .to_string_lossy()
        .into_owned()
}
