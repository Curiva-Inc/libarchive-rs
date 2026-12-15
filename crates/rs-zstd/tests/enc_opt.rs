#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests for the optimal parser (btopt / btultra / btultra2): rs-zstd encoder vs libzstd 1.5.5.
use rs_zstd::enc::ctx::{self, CCtx};
use std::os::raw::{c_int, c_void};

#[link(name = "libzstd.so.1", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn ZSTD_compress(
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
        level: c_int,
    ) -> usize;
    fn ZSTD_decompress(dst: *mut c_void, cap: usize, src: *const c_void, size: usize) -> usize;
    fn ZSTD_compressBound(size: usize) -> usize;
    fn ZSTD_isError(code: usize) -> u32;
    fn ZSTD_createCCtx() -> *mut c_void;
    fn ZSTD_freeCCtx(cctx: *mut c_void) -> usize;
    fn ZSTD_compressBegin(cctx: *mut c_void, level: c_int) -> usize;
    fn ZSTD_compressContinue(
        cctx: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
    ) -> usize;
    fn ZSTD_compressEnd(
        cctx: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
    ) -> usize;
}

fn oracle_compress(src: &[u8], level: i32) -> Vec<u8> {
    unsafe {
        let mut dst = vec![0u8; ZSTD_compressBound(src.len())];
        let n = ZSTD_compress(
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
            level,
        );
        assert_eq!(ZSTD_isError(n), 0);
        dst.truncate(n);
        dst
    }
}

fn oracle_stream(chunks: &[Vec<u8>], level: i32) -> Vec<u8> {
    unsafe {
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        let mut dst = vec![0u8; ZSTD_compressBound(total) + 1024];
        let cctx = ZSTD_createCCtx();
        assert_eq!(ZSTD_isError(ZSTD_compressBegin(cctx, level)), 0);
        let mut op = 0usize;
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let n = if last {
                ZSTD_compressEnd(
                    cctx,
                    dst[op..].as_mut_ptr().cast(),
                    dst.len() - op,
                    c.as_ptr().cast(),
                    c.len(),
                )
            } else {
                ZSTD_compressContinue(
                    cctx,
                    dst[op..].as_mut_ptr().cast(),
                    dst.len() - op,
                    c.as_ptr().cast(),
                    c.len(),
                )
            };
            assert_eq!(ZSTD_isError(n), 0);
            op += n;
        }
        ZSTD_freeCCtx(cctx);
        dst.truncate(op);
        dst
    }
}

fn oracle_decompress(c: &[u8], size: usize) -> Vec<u8> {
    unsafe {
        let mut out = vec![0u8; size.max(1)];
        let n = ZSTD_decompress(
            out.as_mut_ptr().cast(),
            out.len(),
            c.as_ptr().cast(),
            c.len(),
        );
        assert_eq!(ZSTD_isError(n), 0, "oracle failed to decode our output");
        out.truncate(n);
        out
    }
}

fn rs_compress(src: &[u8], level: i32) -> Vec<u8> {
    let mut dst = vec![0u8; ctx::compress_bound(src.len())];
    let n = ctx::compress(&mut dst, src, level).expect("rs compress");
    dst.truncate(n);
    dst
}

fn rs_stream(chunks: &[Vec<u8>], level: i32) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.len()).sum();
    let mut dst = vec![0u8; ctx::compress_bound(total) + 1024];
    let mut cctx = CCtx::new();
    cctx.compress_begin(level).expect("begin");
    let mut op = 0usize;
    for (i, c) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let n = if last {
            cctx.compress_end(&mut dst[op..], c).expect("end")
        } else {
            cctx.compress_continue(&mut dst[op..], c).expect("continue")
        };
        op += n;
    }
    dst.truncate(op);
    dst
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
fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| r.next() as u8).collect()
}
fn runs(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::new();
    while v.len() < n {
        let b = r.next() as u8;
        let l = (r.next() % 300) as usize + 1;
        v.resize(v.len() + l, b);
    }
    v.truncate(n);
    v
}
fn repeated(n: usize) -> Vec<u8> {
    let pat = random(1000, 7);
    (0..n).map(|i| pat[i % 1000]).collect()
}
/// text with sparse random noise: many short/medium matches at varied distances
fn noisy_text(n: usize, seed: u64) -> Vec<u8> {
    let mut v = text(n, seed);
    let mut r = Rng(seed.wrapping_mul(31) | 1);
    for _ in 0..n / 40 {
        let p = (r.next() % n as u64) as usize;
        v[p] = r.next() as u8;
    }
    v
}
fn mixed(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut k = 0;
    while v.len() < n {
        let part = 50_000 + (k * 7919) % 200_000;
        match k % 4 {
            0 => v.extend(text(part, k as u64 + 1)),
            1 => v.extend(random(part / 4, k as u64 + 1)),
            2 => v.extend(runs(part, k as u64 + 1)),
            _ => v.extend(repeated(part)),
        }
        k += 1;
    }
    v.truncate(n);
    v
}

fn kinds(n: usize) -> Vec<(String, Vec<u8>)> {
    vec![
        (format!("text{n}"), text(n, 3)),
        (format!("random{n}"), random(n, 5)),
        (format!("runs{n}"), runs(n, 9)),
        (format!("repeat{n}"), repeated(n)),
        (format!("noisy{n}"), noisy_text(n, 11)),
        (format!("mixed{n}"), mixed(n)),
    ]
}

fn check(name: &str, src: &[u8], level: i32, diffs: &mut Vec<String>) {
    let o = oracle_compress(src, level);
    let r = rs_compress(src, level);
    if o != r {
        let first = o.iter().zip(r.iter()).position(|(a, b)| a != b);
        diffs.push(format!(
            "{name} level {level}: oracle {} bytes, rs {} bytes, first diff at {:?}",
            o.len(),
            r.len(),
            first
        ));
    } else {
        assert_eq!(
            oracle_decompress(&r, src.len()),
            src,
            "{name} level {level}: round trip"
        );
    }
}

fn run_level(level: i32, sizes: &[usize]) {
    let mut diffs = Vec::new();
    for &n in sizes {
        for (name, d) in kinds(n) {
            check(&name, &d, level, &mut diffs);
        }
    }
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

const SIZES: [usize; 6] = [100, 1_000, 10_000, 100_000, 300_000, 1_000_000];

macro_rules! level_test {
    ($name:ident, $level:expr) => {
        #[test]
        fn $name() {
            run_level($level, &SIZES);
        }
    };
}
level_test!(opt_level16_btopt, 16);
level_test!(opt_level17_btopt, 17);
level_test!(opt_level18_btultra, 18);
level_test!(opt_level19_btultra, 19);
level_test!(opt_level20_btultra2, 20);
level_test!(opt_level21_btultra2, 21);
level_test!(opt_level22_btultra2, 22);

#[test]
fn opt_tiny_sizes() {
    let mut diffs = Vec::new();
    for level in [16, 19, 22] {
        for n in [0usize, 1, 3, 7, 8, 9, 15, 16, 17, 31, 64] {
            for (name, d) in kinds(n) {
                check(&name, &d, level, &mut diffs);
            }
        }
    }
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// Separate (non contiguous) heap chunks => extDict mode.
fn make_chunks(data: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0;
    let mut k = 0;
    while p < data.len() {
        let n = sizes[k % sizes.len()].min(data.len() - p);
        let mut c = Vec::with_capacity(n + 4096);
        c.extend_from_slice(&data[p..p + n]);
        out.push(c);
        p += n;
        k += 1;
    }
    out
}

fn run_stream(level: i32) {
    let mut diffs = Vec::new();
    let patterns: [&[usize]; 4] = [
        &[50_000, 200_000, 90_000],
        &[1000, 30_000, 5],
        &[300_000],
        &[131_072, 7, 131_072, 100_000],
    ];
    for n in [400_000usize, 700_000] {
        for (name, d) in [
            (format!("text{n}"), text(n, 21)),
            (format!("noisy{n}"), noisy_text(n, 22)),
            (format!("mixed{n}"), mixed(n)),
            (format!("repeat{n}"), repeated(n)),
        ] {
            for (pi, pat) in patterns.iter().enumerate() {
                let chunks = make_chunks(&d, pat);
                let o = oracle_stream(&chunks, level);
                let r = rs_stream(&chunks, level);
                if o != r {
                    let first = o.iter().zip(r.iter()).position(|(a, b)| a != b);
                    diffs.push(format!(
                        "stream {name} pat{pi} level {level}: oracle {} rs {} first diff {:?}",
                        o.len(),
                        r.len(),
                        first
                    ));
                } else {
                    assert_eq!(oracle_decompress(&r, d.len()), d, "stream round trip");
                }
            }
        }
    }
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

#[test]
fn opt_stream_extdict_level16() {
    run_stream(16);
}
#[test]
fn opt_stream_extdict_level19() {
    run_stream(19);
}
#[test]
fn opt_stream_extdict_level18() {
    run_stream(18);
}
#[test]
fn opt_stream_extdict_level20() {
    run_stream(20);
}

#[test]
fn opt_10mb_level22() {
    let d = mixed(10_000_000);
    let mut diffs = Vec::new();
    check("mixed10m", &d, 22, &mut diffs);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}
