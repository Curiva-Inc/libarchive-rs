//! Safe-ish RAII wrappers around the libzstd C API, used by the differential tests.

use crate::*;
use std::os::raw::{c_int, c_void};

/// A `ZSTD_DDict`.
pub struct DDict(pub *mut ZSTD_DDict);
impl DDict {
    pub fn new(dict: &[u8]) -> Option<DDict> {
        // SAFETY: pointer/len come from a live slice.
        let p = unsafe { ZSTD_createDDict(dict.as_ptr() as *const c_void, dict.len()) };
        if p.is_null() {
            None
        } else {
            Some(DDict(p))
        }
    }
}
impl Drop for DDict {
    fn drop(&mut self) {
        // SAFETY: created by ZSTD_createDDict.
        unsafe { ZSTD_freeDDict(self.0) };
    }
}

/// A `ZSTD_DCtx`.
pub struct Dec(pub *mut ZSTD_DCtx);
impl Default for Dec {
    fn default() -> Self {
        Self::new()
    }
}
impl Dec {
    pub fn new() -> Dec {
        // SAFETY: plain constructor.
        Dec(unsafe { ZSTD_createDCtx() })
    }
    pub fn set_param(&mut self, p: c_int, v: c_int) -> usize {
        // SAFETY: valid dctx.
        unsafe { ZSTD_DCtx_setParameter(self.0, p, v) }
    }
    pub fn max_window(&mut self, n: usize) -> usize {
        // SAFETY: valid dctx.
        unsafe { ZSTD_DCtx_setMaxWindowSize(self.0, n) }
    }
    pub fn load_dict(&mut self, d: &[u8]) -> usize {
        // SAFETY: slice is live for the call (dictionary is copied).
        unsafe { ZSTD_DCtx_loadDictionary(self.0, d.as_ptr() as *const c_void, d.len()) }
    }
    pub fn reset(&mut self, how: c_int) -> usize {
        // SAFETY: valid dctx.
        unsafe { ZSTD_DCtx_reset(self.0, how) }
    }
    pub fn ref_ddict(&mut self, d: &DDict) -> usize {
        // SAFETY: both valid.
        unsafe { ZSTD_DCtx_refDDict(self.0, d.0) }
    }
    /// Reference-only prefix: `prefix` must outlive the next stream use.
    pub fn ref_prefix(&mut self, prefix: &[u8]) -> usize {
        // SAFETY: caller keeps `prefix` alive.
        unsafe { ZSTD_DCtx_refPrefix(self.0, prefix.as_ptr() as *const c_void, prefix.len()) }
    }
    pub fn decompress_dctx(&mut self, dst: &mut [u8], src: &[u8]) -> usize {
        // SAFETY: slices are live.
        unsafe {
            ZSTD_decompressDCtx(
                self.0,
                dst.as_mut_ptr() as *mut c_void,
                dst.len(),
                src.as_ptr() as *const c_void,
                src.len(),
            )
        }
    }
    pub fn decompress_using_dict(&mut self, dst: &mut [u8], src: &[u8], dict: &[u8]) -> usize {
        // SAFETY: slices are live.
        unsafe {
            ZSTD_decompress_usingDict(
                self.0,
                dst.as_mut_ptr() as *mut c_void,
                dst.len(),
                src.as_ptr() as *const c_void,
                src.len(),
                dict.as_ptr() as *const c_void,
                dict.len(),
            )
        }
    }
    pub fn decompress_using_ddict(&mut self, dst: &mut [u8], src: &[u8], dd: &DDict) -> usize {
        // SAFETY: slices are live.
        unsafe {
            ZSTD_decompress_usingDDict(
                self.0,
                dst.as_mut_ptr() as *mut c_void,
                dst.len(),
                src.as_ptr() as *const c_void,
                src.len(),
                dd.0,
            )
        }
    }
    /// One `ZSTD_decompressStream` call. Returns (ret, in_pos, out_pos).
    pub fn stream(
        &mut self,
        out: &mut [u8],
        out_pos: usize,
        inp: &[u8],
        in_pos: usize,
    ) -> (usize, usize, usize) {
        let mut ob = ZSTD_outBuffer {
            dst: out.as_mut_ptr() as *mut c_void,
            size: out.len(),
            pos: out_pos,
        };
        let mut ib = ZSTD_inBuffer {
            src: inp.as_ptr() as *const c_void,
            size: inp.len(),
            pos: in_pos,
        };
        // SAFETY: buffers describe live slices.
        let r = unsafe { ZSTD_decompressStream(self.0, &mut ob, &mut ib) };
        (r, ib.pos, ob.pos)
    }
}
impl Drop for Dec {
    fn drop(&mut self) {
        // SAFETY: created by ZSTD_createDCtx.
        unsafe { ZSTD_freeDCtx(self.0) };
    }
}

/// Compression request used to generate valid frames.
#[derive(Clone, Default)]
pub struct CParams {
    pub level: i32,
    pub params: Vec<(c_int, c_int)>,
    pub dict: Option<Vec<u8>>,
    pub prefix: Option<Vec<u8>>,
}

/// Compress with the oracle (`ZSTD_compress2` with the given parameters).
pub fn compress(data: &[u8], cp: &CParams) -> Vec<u8> {
    // SAFETY: standard CCtx usage with live slices.
    unsafe {
        let c = ZSTD_createCCtx();
        let r = ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, cp.level);
        assert_eq!(ZSTD_isError(r), 0, "level {} rejected", cp.level);
        for &(p, v) in &cp.params {
            let r = ZSTD_CCtx_setParameter(c, p, v);
            assert_eq!(
                ZSTD_isError(r),
                0,
                "param {p}={v} rejected: {}",
                error_name(r)
            );
        }
        if let Some(d) = &cp.dict {
            let r = ZSTD_CCtx_loadDictionary(c, d.as_ptr() as *const c_void, d.len());
            assert_eq!(ZSTD_isError(r), 0);
        }
        if let Some(p) = &cp.prefix {
            let r = ZSTD_CCtx_refPrefix(c, p.as_ptr() as *const c_void, p.len());
            assert_eq!(ZSTD_isError(r), 0);
        }
        let mut out = vec![0u8; ZSTD_compressBound(data.len())];
        let n = ZSTD_compress2(
            c,
            out.as_mut_ptr() as *mut c_void,
            out.len(),
            data.as_ptr() as *const c_void,
            data.len(),
        );
        assert_eq!(ZSTD_isError(n), 0, "compress2 failed: {}", error_name(n));
        out.truncate(n);
        ZSTD_freeCCtx(c);
        out
    }
}

/// Train a zstd-format dictionary from samples; `None` if training fails.
pub fn train_dict(samples: &[Vec<u8>], cap: usize) -> Option<Vec<u8>> {
    let flat: Vec<u8> = samples.iter().flatten().copied().collect();
    let sizes: Vec<usize> = samples.iter().map(|s| s.len()).collect();
    let mut dict = vec![0u8; cap];
    // SAFETY: buffers are live and sized as declared.
    unsafe {
        let n = ZDICT_trainFromBuffer(
            dict.as_mut_ptr() as *mut c_void,
            cap,
            flat.as_ptr() as *const c_void,
            sizes.as_ptr(),
            sizes.len() as u32,
        );
        if ZDICT_isError(n) != 0 {
            return None;
        }
        dict.truncate(n);
    }
    Some(dict)
}

/// `ZSTD_getFrameHeader` through the oracle: (ret, header).
pub fn get_frame_header(src: &[u8]) -> (usize, ZSTD_frameHeader) {
    let mut h = ZSTD_frameHeader::default();
    // SAFETY: live slice, valid out pointer.
    let r = unsafe { ZSTD_getFrameHeader(&mut h, src.as_ptr() as *const c_void, src.len()) };
    (r, h)
}
