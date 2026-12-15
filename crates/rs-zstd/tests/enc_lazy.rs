#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests for the lazy / btlazy2 / row match finders vs libzstd 1.5.5 (oracle).
use rs_zstd::enc::ctx::{self, CCtx};
use rs_zstd::enc::params::{get_cparams_internal, CParamMode};
use rs_zstd::enc::Strategy;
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
    fn ZSTD_freeCCtx(c: *mut c_void) -> usize;
    fn ZSTD_compressBegin(c: *mut c_void, level: c_int) -> usize;
    fn ZSTD_compressContinue(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        size: usize,
    ) -> usize;
    fn ZSTD_compressEnd(
        c: *mut c_void,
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

/// Oracle streaming-style compression: begin / continue* / end over the given chunks.
fn oracle_chunked(chunks: &[&[u8]], level: i32) -> Vec<u8> {
    unsafe {
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        let mut out = vec![0u8; ZSTD_compressBound(total) + chunks.len() * 64];
        let cctx = ZSTD_createCCtx();
        let r = ZSTD_compressBegin(cctx, level);
        assert_eq!(ZSTD_isError(r), 0);
        let mut pos = 0usize;
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let n = if last {
                ZSTD_compressEnd(
                    cctx,
                    out[pos..].as_mut_ptr().cast(),
                    out.len() - pos,
                    c.as_ptr().cast(),
                    c.len(),
                )
            } else {
                ZSTD_compressContinue(
                    cctx,
                    out[pos..].as_mut_ptr().cast(),
                    out.len() - pos,
                    c.as_ptr().cast(),
                    c.len(),
                )
            };
            assert_eq!(ZSTD_isError(n), 0, "oracle chunk {i}");
            pos += n;
        }
        ZSTD_freeCCtx(cctx);
        out.truncate(pos);
        out
    }
}

fn rs_chunked(chunks: &[&[u8]], level: i32) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = vec![0u8; ctx::compress_bound(total) + chunks.len() * 64];
    let mut cctx = CCtx::new();
    cctx.compress_begin(level).expect("begin");
    let mut pos = 0usize;
    for (i, c) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let n = if last {
            cctx.compress_end(&mut out[pos..], c).expect("end")
        } else {
            cctx.compress_continue(&mut out[pos..], c)
                .expect("continue")
        };
        pos += n;
    }
    out.truncate(pos);
    out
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
        v.extend(std::iter::repeat_n(b, l));
    }
    v.truncate(n);
    v
}
fn repeated(n: usize) -> Vec<u8> {
    let pat = random(1000, 7);
    (0..n).map(|i| pat[i % 1000]).collect()
}
/// Low-entropy data with many near matches (stresses chains / trees / rows).
fn nearmatch(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let base = text(4096, seed);
    let mut v = Vec::with_capacity(n + 64);
    while v.len() < n {
        let s = (r.next() % 3000) as usize;
        let l = 8 + (r.next() % 200) as usize;
        v.extend_from_slice(&base[s..s + l]);
        if r.next().is_multiple_of(3) {
            v.push(r.next() as u8);
        }
    }
    v.truncate(n);
    v
}
fn mixed(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut k = 0;
    while v.len() < n {
        let part = 50_000 + (k * 7919) % 200_000;
        match k % 5 {
            0 => v.extend(text(part, k as u64 + 1)),
            1 => v.extend(random(part / 4, k as u64 + 1)),
            2 => v.extend(runs(part, k as u64 + 1)),
            3 => v.extend(nearmatch(part, k as u64 + 1)),
            _ => v.extend(repeated(part)),
        }
        k += 1;
    }
    v.truncate(n);
    v
}

fn corpus(sizes: &[usize]) -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = Vec::new();
    for &n in sizes {
        c.push((format!("text{n}"), text(n, 3)));
        c.push((format!("random{n}"), random(n, 5)));
        c.push((format!("runs{n}"), runs(n, 9)));
        c.push((format!("repeat{n}"), repeated(n)));
        c.push((format!("near{n}"), nearmatch(n, 11)));
        c.push((format!("mixed{n}"), mixed(n)));
    }
    c
}

/// Levels whose parameters for this input size select the opt parser (not this module's business).
fn uses_opt(level: i32, size: usize) -> bool {
    get_cparams_internal(level, size as u64, 0, CParamMode::NoAttachDict).strategy
        >= Strategy::BtOpt
}

fn first_diff(o: &[u8], r: &[u8]) -> Option<usize> {
    o.iter().zip(r.iter()).position(|(a, b)| a != b)
}

fn run_levels(levels: &[i32], corpus: &[(String, Vec<u8>)]) {
    let mut diffs = Vec::new();
    for &l in levels {
        for (name, d) in corpus {
            if uses_opt(l, d.len()) {
                continue;
            }
            let o = oracle_compress(d, l);
            let r = rs_compress(d, l);
            if o != r {
                diffs.push(format!(
                    "{name} level {l}: oracle {} bytes, rs {} bytes, first diff at {:?}",
                    o.len(),
                    r.len(),
                    first_diff(&o, &r)
                ));
            } else {
                assert_eq!(
                    oracle_decompress(&r, d.len()),
                    *d,
                    "{name} level {l}: round trip"
                );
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

const LAZY_LEVELS: [i32; 11] = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

#[test]
fn lazy_levels_tiny() {
    run_levels(
        &LAZY_LEVELS,
        &corpus(&[0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 100, 1000]),
    );
}

#[test]
fn lazy_levels_10k() {
    run_levels(&LAZY_LEVELS, &corpus(&[10_000]));
}

#[test]
fn lazy_levels_100k() {
    run_levels(&LAZY_LEVELS, &corpus(&[100_000]));
}

#[test]
fn lazy_levels_300k() {
    run_levels(&LAZY_LEVELS, &corpus(&[300_000]));
}

#[test]
fn lazy_levels_1m() {
    run_levels(&LAZY_LEVELS, &corpus(&[1_000_000]));
}

#[test]
fn lazy_levels_odd_sizes() {
    run_levels(
        &[5, 7, 9, 12, 13, 15],
        &corpus(&[131_071, 131_072, 131_073, 262_145, 20_000, 5000]),
    );
}

#[test]
fn lazy_large_mixed_slides_window() {
    // > window size: exercises index wrap of tables, lowLimit handling, lazy skipping on random parts
    let d = mixed(12_000_000);
    run_levels(&[5, 7, 13], &[("mixed12m".into(), d)]);
}

fn split_copies(d: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0;
    let mut i = 0;
    while p < d.len() {
        let n = sizes[i % sizes.len()].min(d.len() - p);
        out.push(d[p..p + n].to_vec());
        p += n;
        i += 1;
    }
    out
}

fn run_chunked_noncontig(levels: &[i32], corpus: &[(String, Vec<u8>)], sizes: &[usize]) {
    let mut diffs = Vec::new();
    for &l in levels {
        for (name, d) in corpus {
            if uses_opt(l, usize::MAX >> 1) {
                continue;
            }
            let bufs = split_copies(d, sizes);
            let chunks: Vec<&[u8]> = bufs.iter().map(|b| b.as_slice()).collect();
            let o = oracle_chunked(&chunks, l);
            let r = rs_chunked(&chunks, l);
            if o != r {
                diffs.push(format!("{name} level {l} sizes {sizes:?}: oracle {} bytes, rs {} bytes, first diff at {:?}", o.len(), r.len(), first_diff(&o, &r)));
            } else {
                assert_eq!(
                    oracle_decompress(&r, d.len()),
                    *d,
                    "{name} level {l}: round trip"
                );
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
fn extdict_noncontiguous_chunks() {
    let c = corpus(&[400_000]);
    run_chunked_noncontig(&LAZY_LEVELS, &c, &[50_000, 130_000, 7_000, 90_000]);
}

#[test]
fn extdict_noncontiguous_small_chunks() {
    let c = corpus(&[120_000]);
    run_chunked_noncontig(
        &[5, 6, 7, 9, 12, 13, 15],
        &c,
        &[3000, 17, 1000, 20_000, 255],
    );
}

#[test]
fn extdict_noncontiguous_large() {
    let c = vec![("mixed4m".to_string(), mixed(4_000_000))];
    run_chunked_noncontig(&[5, 7, 13, 15], &c, &[300_000, 1_000_000, 64_000]);
}

#[test]
fn contiguous_chunks_prefix_only() {
    let mut diffs = Vec::new();
    for &l in &LAZY_LEVELS {
        for (name, d) in &corpus(&[400_000]) {
            if uses_opt(l, usize::MAX >> 1) {
                continue;
            }
            let sizes = [50_000usize, 130_000, 7_000, 90_000];
            let mut chunks: Vec<&[u8]> = Vec::new();
            let (mut p, mut i) = (0, 0);
            while p < d.len() {
                let n = sizes[i % sizes.len()].min(d.len() - p);
                chunks.push(&d[p..p + n]);
                p += n;
                i += 1;
            }
            let o = oracle_chunked(&chunks, l);
            let r = rs_chunked(&chunks, l);
            if o != r {
                diffs.push(format!(
                    "{name} level {l}: oracle {} bytes, rs {} bytes, first diff at {:?}",
                    o.len(),
                    r.len(),
                    first_diff(&o, &r)
                ));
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
