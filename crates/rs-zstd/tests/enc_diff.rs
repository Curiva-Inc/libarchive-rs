#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests: rs-zstd encoder vs libzstd 1.5.5 (oracle).
use rs_zstd::enc::ctx;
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
        v.extend(std::iter::repeat(b).take(l));
    }
    v.truncate(n);
    v
}
fn repeated(n: usize) -> Vec<u8> {
    let pat = random(1000, 7);
    (0..n).map(|i| pat[i % 1000]).collect()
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

fn corpus_small() -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![]), ("1byte".into(), vec![42])];
    for &n in &[
        2usize, 7, 8, 100, 1000, 5000, 70_000, 131_072, 131_073, 262_144, 300_000,
    ] {
        c.push((format!("text{n}"), text(n, 3)));
        c.push((format!("random{n}"), random(n, 5)));
        c.push((format!("runs{n}"), runs(n, 9)));
        c.push((format!("repeat{n}"), repeated(n)));
    }
    c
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
    }
    assert_eq!(
        oracle_decompress(&r, src.len()),
        src,
        "{name} level {level}: round trip"
    );
}

fn run_levels(levels: &[i32], corpus: &[(String, Vec<u8>)]) {
    let mut diffs = Vec::new();
    for &l in levels {
        for (name, d) in corpus {
            check(name, d, l, &mut diffs);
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
fn fast_levels_small() {
    run_levels(&[-5, -3, -1, 1], &corpus_small());
}

#[test]
fn level2_dfast_small() {
    run_levels(&[2], &corpus_small());
}
#[test]
fn mixed_10mb_fast() {
    let d = mixed(10_000_000);
    run_levels(&[1], &[("mixed10m".into(), d)]);
}
