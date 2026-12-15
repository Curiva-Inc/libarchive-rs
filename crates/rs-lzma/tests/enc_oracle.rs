//! FFI declarations of the system liblzma.so.5 (xz 5.4.5) used as the byte-exact oracle by the
//! encoder tests. Included with `#[path = "enc_oracle.rs"] mod oracle;`.
#![allow(dead_code, non_camel_case_types)]
use std::os::raw::{c_int, c_void};

#[repr(C)]
#[derive(Clone)]
pub struct LzmaOptionsC {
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

#[repr(C)]
#[derive(Clone)]
pub struct DeltaOptionsC {
    pub typ: u32,
    pub dist: u32,
    pub reserved: [u32; 4],
    pub reserved_enum: [u32; 2],
    pub reserved_ptr: [*mut c_void; 2],
}

#[repr(C)]
#[derive(Clone)]
pub struct BcjOptionsC {
    pub start_offset: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FilterC {
    pub id: u64,
    pub options: *mut c_void,
}

#[repr(C)]
pub struct StreamC {
    pub next_in: *const u8,
    pub avail_in: usize,
    pub total_in: u64,
    pub next_out: *mut u8,
    pub avail_out: usize,
    pub total_out: u64,
    pub allocator: *const c_void,
    pub internal: *mut c_void,
    pub reserved_ptr: [*mut c_void; 4],
    pub seek_pos: u64,
    pub reserved_int2: u64,
    pub reserved_int3: usize,
    pub reserved_int4: usize,
    pub reserved_enum1: u32,
    pub reserved_enum2: u32,
}

impl Default for StreamC {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamC {
    pub fn new() -> StreamC {
        // SAFETY: LZMA_STREAM_INIT is all zeroes.
        unsafe { std::mem::zeroed() }
    }
}

#[link(name = "liblzma.so.5", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    pub fn lzma_lzma_preset(options: *mut LzmaOptionsC, preset: u32) -> u8;
    pub fn lzma_raw_buffer_encode(
        filters: *const FilterC,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_raw_encoder(strm: *mut StreamC, filters: *const FilterC) -> c_int;
    pub fn lzma_raw_encoder_memusage(filters: *const FilterC) -> u64;
    pub fn lzma_stream_buffer_encode(
        filters: *mut FilterC,
        check: u32,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_stream_buffer_bound(uncompressed_size: usize) -> usize;
    pub fn lzma_easy_buffer_encode(
        preset: u32,
        check: u32,
        allocator: *const c_void,
        input: *const u8,
        in_size: usize,
        out: *mut u8,
        out_pos: *mut usize,
        out_size: usize,
    ) -> c_int;
    pub fn lzma_easy_encoder(strm: *mut StreamC, preset: u32, check: u32) -> c_int;
    pub fn lzma_easy_encoder_memusage(preset: u32) -> u64;
    pub fn lzma_stream_encoder(strm: *mut StreamC, filters: *const FilterC, check: u32) -> c_int;
    pub fn lzma_alone_encoder(strm: *mut StreamC, options: *const LzmaOptionsC) -> c_int;
    pub fn lzma_code(strm: *mut StreamC, action: u32) -> c_int;
    pub fn lzma_end(strm: *mut StreamC);
    pub fn lzma_properties_size(size: *mut u32, filter: *const FilterC) -> c_int;
    pub fn lzma_properties_encode(filter: *const FilterC, props: *mut u8) -> c_int;
}

/// Reference-side description of a filter chain (owns the C option structs).
#[allow(clippy::vec_box)] // boxes keep the option structs at stable addresses
pub struct OracleChain {
    pub filters: Vec<FilterC>,
    _lzma: Vec<Box<LzmaOptionsC>>,
    _delta: Vec<Box<DeltaOptionsC>>,
    _bcj: Vec<Box<BcjOptionsC>>,
}

pub fn lzma_opts_c(o: &rs_lzma::common::LzmaOptions) -> LzmaOptionsC {
    LzmaOptionsC {
        dict_size: o.dict_size,
        preset_dict: if o.preset_dict.is_empty() {
            std::ptr::null()
        } else {
            o.preset_dict.as_ptr()
        },
        preset_dict_size: o.preset_dict.len() as u32,
        lc: o.lc,
        lp: o.lp,
        pb: o.pb,
        mode: o.mode as u32,
        nice_len: o.nice_len,
        mf: o.mf as u32,
        depth: o.depth,
        ext_flags: 0,
        ext_size_low: 0,
        ext_size_high: 0,
        reserved_int4: 0,
        reserved_int5: 0,
        reserved_int6: 0,
        reserved_int7: 0,
        reserved_int8: 0,
        reserved_enum1: 0,
        reserved_enum2: 0,
        reserved_enum3: 0,
        reserved_enum4: 0,
        reserved_ptr1: std::ptr::null_mut(),
        reserved_ptr2: std::ptr::null_mut(),
    }
}

impl OracleChain {
    pub fn new(chain: &[rs_lzma::common::Filter]) -> OracleChain {
        use rs_lzma::common::FilterOptions;
        let mut c = OracleChain {
            filters: Vec::new(),
            _lzma: Vec::new(),
            _delta: Vec::new(),
            _bcj: Vec::new(),
        };
        for f in chain {
            let p: *mut c_void = match &f.options {
                FilterOptions::None => std::ptr::null_mut(),
                FilterOptions::Lzma(o) => {
                    let mut b = Box::new(lzma_opts_c(o));
                    let p = &mut *b as *mut LzmaOptionsC as *mut c_void;
                    c._lzma.push(b);
                    p
                }
                FilterOptions::Delta(d) => {
                    let mut b = Box::new(DeltaOptionsC {
                        typ: d.delta_type,
                        dist: d.dist,
                        reserved: [0; 4],
                        reserved_enum: [0; 2],
                        reserved_ptr: [std::ptr::null_mut(); 2],
                    });
                    let p = &mut *b as *mut DeltaOptionsC as *mut c_void;
                    c._delta.push(b);
                    p
                }
                FilterOptions::Bcj(o) => {
                    let mut b = Box::new(BcjOptionsC {
                        start_offset: o.start_offset,
                    });
                    let p = &mut *b as *mut BcjOptionsC as *mut c_void;
                    c._bcj.push(b);
                    p
                }
            };
            c.filters.push(FilterC {
                id: f.id,
                options: p,
            });
        }
        c.filters.push(FilterC {
            id: u64::MAX,
            options: std::ptr::null_mut(),
        });
        c
    }
}

/// Oracle `lzma_raw_buffer_encode`; `Err(code)` when the oracle returned an error.
pub fn raw_buffer_encode(
    chain: &[rs_lzma::common::Filter],
    input: &[u8],
    out_cap: usize,
) -> Result<Vec<u8>, i32> {
    let c = OracleChain::new(chain);
    let mut out = vec![0u8; out_cap];
    let mut pos = 0usize;
    // SAFETY: pointers are valid for the lengths passed; filters are NULL-id terminated.
    let r = unsafe {
        lzma_raw_buffer_encode(
            c.filters.as_ptr(),
            std::ptr::null(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            &mut pos,
            out_cap,
        )
    };
    if r != 0 {
        return Err(r);
    }
    out.truncate(pos);
    Ok(out)
}
