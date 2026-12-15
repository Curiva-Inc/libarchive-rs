#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests of the begin/continue/end API (extDict, multi-chunk) vs libzstd 1.5.5.
use rs_zstd::enc::ctx::CCtx;
use std::os::raw::{c_int, c_void};

#[link(name = "libzstd.so.1", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn ZSTD_createCCtx() -> *mut c_void;
    fn ZSTD_freeCCtx(c: *mut c_void) -> usize;
    fn ZSTD_compressBegin(c: *mut c_void, level: c_int) -> usize;
    fn ZSTD_compressContinue(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
    ) -> usize;
    fn ZSTD_compressEnd(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
    ) -> usize;
    fn ZSTD_decompress(dst: *mut c_void, cap: usize, src: *const c_void, size: usize) -> usize;
    fn ZSTD_isError(code: usize) -> u32;
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn text(n: usize, seed: u64) -> Vec<u8> {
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

fn oracle_chunks(chunks: &[Vec<u8>], level: i32) -> Vec<u8> {
    unsafe {
        let c = ZSTD_createCCtx();
        assert_eq!(ZSTD_isError(ZSTD_compressBegin(c, level)), 0);
        let total: usize = chunks.iter().map(|x| x.len()).sum();
        let mut out = vec![0u8; total * 2 + 4096];
        let mut op = 0;
        for (i, ch) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let n = if last {
                ZSTD_compressEnd(
                    c,
                    out[op..].as_mut_ptr().cast(),
                    out.len() - op,
                    ch.as_ptr().cast(),
                    ch.len(),
                )
            } else {
                ZSTD_compressContinue(
                    c,
                    out[op..].as_mut_ptr().cast(),
                    out.len() - op,
                    ch.as_ptr().cast(),
                    ch.len(),
                )
            };
            assert_eq!(ZSTD_isError(n), 0);
            op += n;
        }
        ZSTD_freeCCtx(c);
        out.truncate(op);
        out
    }
}

fn rs_chunks(chunks: &[Vec<u8>], level: i32) -> Vec<u8> {
    let mut c = CCtx::new();
    c.compress_begin(level).unwrap();
    let total: usize = chunks.iter().map(|x| x.len()).sum();
    let mut out = vec![0u8; total * 2 + 4096];
    let mut op = 0;
    for (i, ch) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let n = if last {
            c.compress_end(&mut out[op..], ch)
        } else {
            c.compress_continue(&mut out[op..], ch)
        }
        .unwrap();
        op += n;
    }
    out.truncate(op);
    out
}

fn decode(c: &[u8], n: usize) -> Vec<u8> {
    unsafe {
        let mut o = vec![0u8; n.max(1)];
        let r = ZSTD_decompress(o.as_mut_ptr().cast(), o.len(), c.as_ptr().cast(), c.len());
        assert_eq!(ZSTD_isError(r), 0, "oracle cannot decode");
        o.truncate(r);
        o
    }
}

fn run(levels: &[i32], sizes: &[usize]) {
    let mut diffs = Vec::new();
    for &level in levels {
        for &sz in sizes {
            // chunks living in separate allocations (extDict), repeated content across chunks
            let base = text(sz, 11);
            let chunks: Vec<Vec<u8>> = vec![base.clone(), text(sz / 2 + 1, 12), base.clone(), {
                let mut v = base[..sz / 3].to_vec();
                v.extend(text(sz / 5, 13));
                v
            }];
            let all: Vec<u8> = chunks.concat();
            let o = oracle_chunks(&chunks, level);
            let r = rs_chunks(&chunks, level);
            if o != r {
                diffs.push(format!(
                    "level {level} size {sz}: oracle {} rs {}",
                    o.len(),
                    r.len()
                ));
            }
            assert_eq!(decode(&r, all.len()), all);
        }
    }
    assert!(
        diffs.is_empty(),
        "{} diffs:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

#[test]
fn ext_fast() {
    run(&[1, 2, 3], &[1000, 30_000, 200_000, 700_000]);
}
