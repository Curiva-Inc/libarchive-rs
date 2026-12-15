//! Shared helpers for encoder differential tests: libzstd 1.5.5 oracle FFI + corpus generators.
#![allow(dead_code)]
use std::os::raw::{c_int, c_uint, c_ulonglong, c_void};

#[repr(C)]
pub struct InBuf {
    pub src: *const c_void,
    pub size: usize,
    pub pos: usize,
}
#[repr(C)]
pub struct OutBuf {
    pub dst: *mut c_void,
    pub size: usize,
    pub pos: usize,
}

#[link(name = "libzstd.so.1", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    pub fn ZSTD_createCCtx() -> *mut c_void;
    pub fn ZSTD_freeCCtx(c: *mut c_void) -> usize;
    pub fn ZSTD_compress(
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        level: c_int,
    ) -> usize;
    pub fn ZSTD_decompress_usingDict(
        d: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        dict: *const c_void,
        dn: usize,
    ) -> usize;
    pub fn ZSTD_createDCtx() -> *mut c_void;
    pub fn ZSTD_freeDCtx(d: *mut c_void) -> usize;
    pub fn ZSTD_decompress(dst: *mut c_void, cap: usize, src: *const c_void, size: usize) -> usize;
    pub fn ZSTD_compressBound(size: usize) -> usize;
    pub fn ZSTD_isError(code: usize) -> c_uint;
    pub fn ZSTD_CCtx_setParameter(c: *mut c_void, p: c_int, v: c_int) -> usize;
    pub fn ZSTD_CCtx_setPledgedSrcSize(c: *mut c_void, n: c_ulonglong) -> usize;
    pub fn ZSTD_CCtx_reset(c: *mut c_void, d: c_int) -> usize;
    pub fn ZSTD_CCtx_loadDictionary(c: *mut c_void, d: *const c_void, n: usize) -> usize;
    pub fn ZSTD_CCtx_refCDict(c: *mut c_void, cd: *const c_void) -> usize;
    pub fn ZSTD_CCtx_refPrefix(c: *mut c_void, d: *const c_void, n: usize) -> usize;
    pub fn ZSTD_compressStream2(
        c: *mut c_void,
        out: *mut OutBuf,
        inp: *mut InBuf,
        op: c_int,
    ) -> usize;
    pub fn ZSTD_compress2(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
    ) -> usize;
    pub fn ZSTD_compress_usingDict(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
        d: *const c_void,
        dn: usize,
        level: c_int,
    ) -> usize;
    pub fn ZSTD_createCDict(d: *const c_void, n: usize, level: c_int) -> *mut c_void;
    pub fn ZSTD_freeCDict(c: *mut c_void) -> usize;
    pub fn ZSTD_compress_usingCDict(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
        cd: *const c_void,
    ) -> usize;
    pub fn ZDICT_trainFromBuffer(
        dict: *mut c_void,
        cap: usize,
        samples: *const c_void,
        sizes: *const usize,
        nb: c_uint,
    ) -> usize;
    pub fn ZDICT_isError(code: usize) -> c_uint;
}

pub const P_LEVEL: i32 = 100;
pub const P_WINDOW_LOG: i32 = 101;
pub const P_HASH_LOG: i32 = 102;
pub const P_CHAIN_LOG: i32 = 103;
pub const P_SEARCH_LOG: i32 = 104;
pub const P_MIN_MATCH: i32 = 105;
pub const P_TARGET_LENGTH: i32 = 106;
pub const P_STRATEGY: i32 = 107;
pub const P_ENABLE_LDM: i32 = 160;
pub const P_LDM_HASH_LOG: i32 = 161;
pub const P_LDM_MIN_MATCH: i32 = 162;
pub const P_LDM_BUCKET_SIZE_LOG: i32 = 163;
pub const P_LDM_HASH_RATE_LOG: i32 = 164;
pub const P_CONTENT_SIZE: i32 = 200;
pub const P_CHECKSUM: i32 = 201;
pub const P_DICT_ID: i32 = 202;
pub const P_NB_WORKERS: i32 = 400;
pub const P_USE_ROW: i32 = 1011;
pub const P_USE_BLOCK_SPLITTER: i32 = 1010;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

pub fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = [
        "the ",
        "quick ",
        "brown ",
        "fox ",
        "jumps ",
        "over ",
        "lazy ",
        "dog ",
        "compression ",
        "zstandard ",
        "archive ",
        "entropy ",
        "block ",
        "match ",
        "literal ",
        "sequence ",
        "\n",
    ];
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        v.extend_from_slice(words[(r.next() % words.len() as u64) as usize].as_bytes());
    }
    v.truncate(n);
    v
}
pub fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| r.next() as u8).collect()
}
pub fn runs(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::new();
    while v.len() < n {
        let b = r.next() as u8;
        let l = (r.next() % 300) as usize + 1;
        v.extend(std::iter::repeat(b).take(l));
    }
    v.truncate(n);
    v
}
pub fn repeated(n: usize) -> Vec<u8> {
    let pat = random(1000, 7);
    (0..n).map(|i| pat[i % 1000]).collect()
}
/// Skewed byte distribution (compressible literals) with some structure.
pub fn skewed(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n)
        .map(|_| {
            let x = r.next();
            let a = (x & 0xff) as u8;
            let b = ((x >> 8) & 0xff) as u8;
            (a & b & 0x3f) | ((x >> 20) as u8 & 1) << 6
        })
        .collect()
}
pub fn mixed(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut k = 0;
    while v.len() < n {
        let part = 50_000 + (k * 7919) % 200_000;
        match k % 5 {
            0 => v.extend(text(part, k as u64 + 1)),
            1 => v.extend(random(part / 4, k as u64 + 1)),
            2 => v.extend(runs(part, k as u64 + 1)),
            3 => v.extend(skewed(part, k as u64 + 1)),
            _ => v.extend(repeated(part)),
        }
        k += 1;
    }
    v.truncate(n);
    v
}

pub fn corpus(sizes: &[usize]) -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![]), ("1byte".into(), vec![42])];
    for &n in sizes {
        c.push((format!("text{n}"), text(n, 3)));
        c.push((format!("random{n}"), random(n, 5)));
        c.push((format!("runs{n}"), runs(n, 9)));
        c.push((format!("repeat{n}"), repeated(n)));
        c.push((format!("skewed{n}"), skewed(n, 11)));
    }
    c
}

pub fn decode(c: &[u8], n: usize) -> Vec<u8> {
    unsafe {
        let mut o = vec![0u8; n.max(1)];
        let r = ZSTD_decompress(o.as_mut_ptr().cast(), o.len(), c.as_ptr().cast(), c.len());
        assert_eq!(
            ZSTD_isError(r),
            0,
            "oracle cannot decode our output (err {r:x})"
        );
        o.truncate(r);
        o
    }
}

pub fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    a.iter()
        .zip(b.iter())
        .position(|(x, y)| x != y)
        .or(if a.len() != b.len() {
            Some(a.len().min(b.len()))
        } else {
            None
        })
}

pub fn decode_dict(c: &[u8], n: usize, dict: &[u8]) -> Vec<u8> {
    unsafe {
        let d = ZSTD_createDCtx();
        let mut o = vec![0u8; n.max(1)];
        let r = ZSTD_decompress_usingDict(
            d,
            o.as_mut_ptr().cast(),
            o.len(),
            c.as_ptr().cast(),
            c.len(),
            dict.as_ptr().cast(),
            dict.len(),
        );
        assert_eq!(
            ZSTD_isError(r),
            0,
            "oracle cannot decode our output with dict (err {r:x})"
        );
        ZSTD_freeDCtx(d);
        o.truncate(r);
        o
    }
}
