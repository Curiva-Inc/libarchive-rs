#![allow(
    dead_code,
    clippy::collapsible_if,
    clippy::too_many_arguments,
    clippy::vec_init_then_push,
    clippy::manual_is_multiple_of
)]
//! Shared helpers for the differential tests: deterministic corpus, and
//! lock-step wrappers that run libbz2 and rs-bzip2 side by side and assert
//! that every single call returns identical results.

use bzip2_oracle::{CCompressor, CDecompressor};
use rs_bzip2::{Compressor, Decompressor, StreamResult, BZ_FINISH, BZ_FLUSH, BZ_RUN};

// ---------------------------------------------------------------------
// PRNG
// ---------------------------------------------------------------------

#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }
    pub fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    pub fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
}

// ---------------------------------------------------------------------
// Corpus
// ---------------------------------------------------------------------

pub fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|_| r.byte()).collect()
}

/// Random bytes with no two adjacent bytes equal: block size == input size exactly.
pub fn random_norepeat(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v: Vec<u8> = Vec::with_capacity(n);
    while v.len() < n {
        let b = r.byte();
        if v.last() != Some(&b) {
            v.push(b);
        }
    }
    v
}

const WORDS: &[&str] = &[
    "the",
    "of",
    "and",
    "to",
    "in",
    "is",
    "that",
    "it",
    "was",
    "for",
    "on",
    "are",
    "as",
    "with",
    "his",
    "they",
    "at",
    "be",
    "this",
    "from",
    "have",
    "or",
    "by",
    "one",
    "had",
    "not",
    "but",
    "what",
    "all",
    "were",
    "when",
    "we",
    "there",
    "can",
    "an",
    "your",
    "which",
    "their",
    "said",
    "if",
    "do",
    "will",
    "each",
    "about",
    "how",
    "up",
    "out",
    "them",
    "then",
    "she",
    "many",
    "some",
    "so",
    "these",
    "would",
    "other",
    "into",
    "has",
    "more",
    "her",
    "two",
    "like",
    "him",
    "see",
    "time",
    "could",
    "no",
    "make",
    "than",
    "first",
    "been",
    "its",
    "who",
    "now",
    "people",
    "my",
    "made",
    "over",
    "did",
    "down",
    "only",
    "way",
    "find",
    "use",
    "may",
    "water",
    "long",
    "little",
    "very",
    "after",
    "words",
    "called",
    "just",
    "where",
    "most",
    "know",
    "compression",
    "block",
    "sorting",
    "transform",
    "entropy",
    "huffman",
    "archive",
    "stream",
    "buffer",
];

pub fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        let w = WORDS[r.below(WORDS.len())];
        v.extend_from_slice(w.as_bytes());
        match r.below(12) {
            0 => v.extend_from_slice(b".\n"),
            1 => v.extend_from_slice(b", "),
            _ => v.push(b' '),
        }
    }
    v.truncate(n);
    v
}

pub fn runs(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v = Vec::with_capacity(n + 600);
    while v.len() < n {
        let b = r.byte();
        let len = match r.below(6) {
            0 => 1 + r.below(3),
            1 => 4 + r.below(4),
            2 => 250 + r.below(12),
            3 => 255 + r.below(300),
            _ => 1 + r.below(40),
        };
        v.extend(std::iter::repeat_n(b, len));
    }
    v.truncate(n);
    v
}

pub fn all_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 256) as u8).collect()
}

pub fn periodic(n: usize, period: usize, seed: u64) -> Vec<u8> {
    let chunk = random_norepeat(period, seed);
    (0..n).map(|i| chunk[i % period]).collect()
}

pub fn mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v: Vec<u8> = Vec::with_capacity(n);
    let mut k = 0u64;
    while v.len() < n {
        let len = (1 + r.below(200_000)).min(n - v.len());
        k += 1;
        let piece = match r.below(7) {
            0 => text(len, seed + k),
            1 => random_bytes(len, seed + k),
            2 => runs(len, seed + k),
            3 => vec![0u8; len],
            4 => periodic(len, 1 + r.below(3000), seed + k),
            5 => all_bytes(len),
            _ => text(len, seed + k + 1000)
                .iter()
                .map(|b| b.to_ascii_uppercase())
                .collect(),
        };
        v.extend_from_slice(&piece);
    }
    v
}

/// The core corpus used for every (block size, work factor) pair.
pub fn core_corpus() -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = Vec::new();
    c.push(("empty".into(), vec![]));
    c.push(("1byte".into(), vec![b'a']));
    c.push(("1byte-ff".into(), vec![0xff]));
    c.push(("2same".into(), vec![7, 7]));
    c.push(("3same".into(), vec![7, 7, 7]));
    c.push(("4same".into(), vec![7; 4]));
    c.push(("5same".into(), vec![7; 5]));
    c.push(("255same".into(), vec![9; 255]));
    c.push(("256same".into(), vec![9; 256]));
    c.push(("259same".into(), vec![9; 259]));
    c.push(("hello".into(), b"hello, hello, hello, world\n".to_vec()));
    c.push(("runs-small".into(), runs(40_000, 1)));
    c.push(("text-5k".into(), text(5_000, 2)));
    c.push(("text-9999".into(), text(9_999, 3)));
    c.push(("text-10000".into(), text(10_000, 3)));
    c.push(("text-10001".into(), text(10_001, 3)));
    c.push(("text-350k".into(), text(350_000, 4)));
    c.push(("random-1k".into(), random_bytes(1_000, 5)));
    c.push(("random-120k".into(), random_bytes(120_000, 6)));
    c.push(("allbytes-1".into(), all_bytes(256)));
    c.push(("allbytes-100k".into(), all_bytes(100_000)));
    c.push(("zeros-700k".into(), vec![0u8; 700_000]));
    c.push(("ab-200k".into(), periodic(200_000, 2, 7)));
    c.push(("period7-100k".into(), periodic(100_000, 7, 8)));
    c.push(("period1000-300k".into(), periodic(300_000, 1000, 9)));
    c.push(("runs-250k".into(), runs(250_000, 10)));
    c
}

/// Block-boundary sizes for block size `k` (x100k): n = 100000*k and the
/// effective `nblockMAX = n - 19` boundary.
pub fn boundary_corpus(k: usize) -> Vec<(String, Vec<u8>)> {
    let n = 100_000 * k;
    let mut c = Vec::new();
    for d in [-1i64, 0, 1] {
        let sz = (n as i64 + d) as usize;
        c.push((
            format!("random-{}k{:+}", k, d),
            random_bytes(sz, 100 + k as u64),
        ));
        c.push((format!("text-{}k{:+}", k, d), text(sz, 200 + k as u64)));
    }
    for d in [-21i64, -20, -19, -18, -17] {
        let sz = (n as i64 + d) as usize;
        c.push((
            format!("norepeat-{}k{:+}", k, d),
            random_norepeat(sz, 300 + k as u64),
        ));
    }
    c
}

// ---------------------------------------------------------------------
// Lock-step compressor
// ---------------------------------------------------------------------

pub struct CPair {
    pub c: CCompressor,
    pub r: Compressor,
    pub out: Vec<u8>,
    pub ctx: String,
    pub calls: usize,
}

impl CPair {
    pub fn new(bs: i32, wf: i32, ctx: &str) -> CPair {
        CPair {
            c: CCompressor::new(bs, 0, wf).unwrap(),
            r: Compressor::new(bs, 0, wf).unwrap(),
            out: Vec::new(),
            ctx: ctx.to_string(),
            calls: 0,
        }
    }

    pub fn call(&mut self, input: &[u8], out_len: usize, action: i32) -> StreamResult {
        let mut ob_c = vec![0xAAu8; out_len];
        let mut ob_r = vec![0xAAu8; out_len];
        let rc = self.c.compress(input, &mut ob_c, action);
        let rr = self.r.compress(input, &mut ob_r, action);
        self.calls += 1;
        assert_eq!(
            rc,
            rr,
            "[{}] call #{} action={} in={} out={}: C {:?} vs Rust {:?}",
            self.ctx,
            self.calls,
            action,
            input.len(),
            out_len,
            rc,
            rr
        );
        assert!(
            ob_c[..rc.produced] == ob_r[..rr.produced],
            "[{}] call #{}: output bytes differ",
            self.ctx,
            self.calls
        );
        assert!(
            ob_r[rr.produced..].iter().all(|&b| b == 0xAA),
            "[{}] Rust wrote past produced",
            self.ctx
        );
        assert_eq!(
            self.c.total_in(),
            self.r.total_in(),
            "[{}] total_in",
            self.ctx
        );
        assert_eq!(
            self.c.total_out(),
            self.r.total_out(),
            "[{}] total_out",
            self.ctx
        );
        self.out.extend_from_slice(&ob_r[..rr.produced]);
        rr
    }
}

/// Drive a lock-step pair through RUN/FLUSH/FINISH according to a plan.
/// `flush_every`: flush after every `n`-th input chunk (0 = never);
/// `finish_in`: bytes of trailing input carried along by the FINISH calls.
pub fn drive(
    data: &[u8],
    bs: i32,
    wf: i32,
    in_chunk: usize,
    out_chunk: usize,
    flush_every: usize,
    flush_with_input: bool,
    finish_in: usize,
    ctx: &str,
) -> Vec<u8> {
    let mut p = CPair::new(bs, wf, ctx);
    let body_end = data.len().saturating_sub(finish_in.min(data.len()));
    let mut pos = 0usize;
    let mut chunk_no = 0usize;
    while pos < body_end {
        let end = (pos + in_chunk).min(body_end);
        let mut window = &data[pos..end];
        chunk_no += 1;
        let do_flush = flush_every > 0 && chunk_no % flush_every == 0;
        if do_flush && flush_with_input {
            // FLUSH carrying the chunk itself
            let mut guard = 0;
            loop {
                let r = p.call(window, out_chunk, BZ_FLUSH);
                window = &window[r.consumed..];
                if r.status == rs_bzip2::BZ_RUN_OK {
                    break;
                }
                assert_eq!(r.status, rs_bzip2::BZ_FLUSH_OK, "[{ctx}]");
                guard += 1;
                assert!(guard < 50_000_000);
            }
            assert!(window.is_empty());
        } else {
            let mut guard = 0;
            while !window.is_empty() {
                let r = p.call(window, out_chunk, BZ_RUN);
                assert_eq!(r.status, rs_bzip2::BZ_RUN_OK, "[{ctx}]");
                window = &window[r.consumed..];
                guard += 1;
                assert!(guard < 50_000_000);
            }
            if do_flush {
                let mut guard = 0;
                loop {
                    let r = p.call(&[], out_chunk, BZ_FLUSH);
                    if r.status == rs_bzip2::BZ_RUN_OK {
                        break;
                    }
                    assert_eq!(r.status, rs_bzip2::BZ_FLUSH_OK, "[{ctx}]");
                    guard += 1;
                    assert!(guard < 50_000_000);
                }
            }
        }
        pos = end;
    }
    let mut window = &data[body_end..];
    let mut guard = 0;
    loop {
        let r = p.call(window, out_chunk, BZ_FINISH);
        window = &window[r.consumed..];
        if r.status == rs_bzip2::BZ_STREAM_END {
            break;
        }
        assert_eq!(r.status, rs_bzip2::BZ_FINISH_OK, "[{ctx}]");
        guard += 1;
        assert!(guard < 50_000_000);
    }
    assert!(window.is_empty());
    // after the end every further call must agree (SEQUENCE_ERROR)
    let r = p.call(&[], 16, BZ_FINISH);
    assert_eq!(r.status, rs_bzip2::BZ_SEQUENCE_ERROR);
    let r = p.call(&[], 16, BZ_RUN);
    assert_eq!(r.status, rs_bzip2::BZ_SEQUENCE_ERROR);
    p.out
}

// ---------------------------------------------------------------------
// Lock-step decompressor
// ---------------------------------------------------------------------

pub struct DPair {
    pub c: CDecompressor,
    pub r: Decompressor,
    pub out: Vec<u8>,
    pub ctx: String,
    pub calls: usize,
}

impl DPair {
    pub fn new(small: bool, ctx: &str) -> DPair {
        DPair {
            c: CDecompressor::new(small).unwrap(),
            r: Decompressor::new(small),
            out: Vec::new(),
            ctx: ctx.to_string(),
            calls: 0,
        }
    }

    pub fn call(&mut self, input: &[u8], out_len: usize) -> StreamResult {
        let mut ob_c = vec![0xAAu8; out_len];
        let mut ob_r = vec![0xAAu8; out_len];
        let rc = self.c.decompress(input, &mut ob_c);
        let rr = self.r.decompress(input, &mut ob_r);
        self.calls += 1;
        assert_eq!(
            rc,
            rr,
            "[{}] call #{} in={} out={}: C {:?} vs Rust {:?}",
            self.ctx,
            self.calls,
            input.len(),
            out_len,
            rc,
            rr
        );
        assert!(
            ob_c[..rc.produced] == ob_r[..rr.produced],
            "[{}] call #{}: output bytes differ",
            self.ctx,
            self.calls
        );
        assert_eq!(
            self.c.total_in(),
            self.r.total_in(),
            "[{}] total_in",
            self.ctx
        );
        assert_eq!(
            self.c.total_out(),
            self.r.total_out(),
            "[{}] total_out",
            self.ctx
        );
        self.out.extend_from_slice(&ob_r[..rr.produced]);
        rr
    }
}

/// Feed `data` in `in_chunk`-sized pieces with `out_chunk`-sized output
/// windows until the stream ends, errors, or runs out of input.  Returns the
/// final status (BZ_OK means "needs more input"), the decoded bytes, and how
/// many input bytes were consumed in total.
pub fn drive_decode(
    data: &[u8],
    small: bool,
    in_chunk: usize,
    out_chunk: usize,
    ctx: &str,
) -> (i32, Vec<u8>, usize) {
    let mut p = DPair::new(small, ctx);
    let mut pos = 0usize;
    let mut guard = 0usize;
    let mut last;
    loop {
        let end = (pos + in_chunk).min(data.len());
        let window = &data[pos..end];
        let r = p.call(window, out_chunk);
        pos += r.consumed;
        last = r.status;
        if r.status != rs_bzip2::BZ_OK {
            break;
        }
        // BZ_OK: either out buffer full (more output pending) or input exhausted
        if r.consumed == 0 && r.produced == 0 {
            if pos >= data.len() {
                break;
            }
            // (can't happen with non-empty window; guard anyway)
        }
        if pos >= data.len() && r.produced == 0 {
            break;
        }
        guard += 1;
        if guard > 200_000_000 {
            panic!("[{ctx}] runaway");
        }
    }
    (last, p.out, pos)
}

pub fn c_compress_all(data: &[u8], bs: i32, wf: i32) -> Vec<u8> {
    let cap = data.len() + data.len() / 50 + 1000;
    let mut dest = vec![0u8; cap];
    let n = bzip2_oracle::c_buff_to_buff_compress(&mut dest, data, bs, 0, wf).expect("c compress");
    dest.truncate(n);
    dest
}
