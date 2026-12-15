#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests for long distance matching (src/enc/ldm.rs) vs libzstd 1.5.5 (oracle).
//! Only strategy fast is exercised (other strategies' block compressors are separate ports).
use rs_zstd::enc::ctx::{compress_bound, CCtx};
use std::os::raw::{c_int, c_void};

#[link(name = "libzstd.so.1", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn ZSTD_createCCtx() -> *mut c_void;
    fn ZSTD_freeCCtx(c: *mut c_void) -> usize;
    fn ZSTD_CCtx_setParameter(c: *mut c_void, p: c_int, v: c_int) -> usize;
    fn ZSTD_CCtx_refPrefix(c: *mut c_void, p: *const c_void, n: usize) -> usize;
    fn ZSTD_compress2(
        c: *mut c_void,
        dst: *mut c_void,
        cap: usize,
        src: *const c_void,
        n: usize,
    ) -> usize;
    fn ZSTD_decompress(dst: *mut c_void, cap: usize, src: *const c_void, size: usize) -> usize;
    fn ZSTD_compressBound(size: usize) -> usize;
    fn ZSTD_isError(code: usize) -> u32;
}

const C_LEVEL: c_int = 100;
const C_WINDOW_LOG: c_int = 101;
const C_STRATEGY: c_int = 107;
const C_ENABLE_LDM: c_int = 160;
const C_LDM_HASH_LOG: c_int = 161;
const C_LDM_MIN_MATCH: c_int = 162;
const C_LDM_BUCKET: c_int = 163;
const C_LDM_RATE: c_int = 164;

#[derive(Clone, Copy, Debug)]
struct Case {
    level: i32,
    window_log: u32,
    hash_log: u32,
    min_match: u32,
    bucket_log: u32,
    rate_log: u32,
}

const DEF: Case = Case {
    level: 1,
    window_log: 0,
    hash_log: 0,
    min_match: 0,
    bucket_log: 0,
    rate_log: 0,
};

fn oracle(src: &[u8], c: &Case, prefix: Option<&[u8]>) -> Vec<u8> {
    unsafe {
        let cc = ZSTD_createCCtx();
        let set = |p: c_int, v: i64| {
            let r = ZSTD_CCtx_setParameter(cc, p, v as c_int);
            assert_eq!(ZSTD_isError(r), 0, "setParameter {p}={v}");
        };
        set(C_LEVEL, c.level as i64);
        set(C_STRATEGY, 1);
        set(C_ENABLE_LDM, 1);
        if c.window_log != 0 {
            set(C_WINDOW_LOG, c.window_log as i64);
        }
        if c.hash_log != 0 {
            set(C_LDM_HASH_LOG, c.hash_log as i64);
        }
        if c.min_match != 0 {
            set(C_LDM_MIN_MATCH, c.min_match as i64);
        }
        if c.bucket_log != 0 {
            set(C_LDM_BUCKET, c.bucket_log as i64);
        }
        if c.rate_log != 0 {
            set(C_LDM_RATE, c.rate_log as i64);
        }
        if let Some(p) = prefix {
            assert_eq!(
                ZSTD_isError(ZSTD_CCtx_refPrefix(cc, p.as_ptr().cast(), p.len())),
                0
            );
        }
        let mut dst = vec![0u8; ZSTD_compressBound(src.len())];
        let n = ZSTD_compress2(
            cc,
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
        );
        assert_eq!(ZSTD_isError(n), 0, "oracle compress2 failed");
        ZSTD_freeCCtx(cc);
        dst.truncate(n);
        dst
    }
}

fn rs(src: &[u8], c: &Case, prefix: Option<&[u8]>) -> Vec<u8> {
    let mut cctx = CCtx::new();
    let mut set = |p: c_int, v: i64| {
        cctx.set_parameter(p, v as i32).expect("set_parameter");
    };
    set(C_LEVEL, c.level as i64);
    set(C_STRATEGY, 1);
    set(C_ENABLE_LDM, 1);
    for (p, v) in [
        (C_WINDOW_LOG, c.window_log),
        (C_LDM_HASH_LOG, c.hash_log),
        (C_LDM_MIN_MATCH, c.min_match),
        (C_LDM_BUCKET, c.bucket_log),
        (C_LDM_RATE, c.rate_log),
    ] {
        if v != 0 {
            set(p, v as i64);
        }
    }
    if let Some(p) = prefix {
        cctx.ref_prefix(p).expect("ref_prefix");
    }
    let mut dst = vec![0u8; compress_bound(src.len())];
    let n = cctx.compress2(&mut dst, src).expect("rs compress");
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
fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| r.next() as u8).collect()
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
/// `a` followed by a mutated copy of `a` (scattered single byte edits).
fn mutated_repeat(a: &[u8], every: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = a.to_vec();
    let mut b = a.to_vec();
    let mut i = (r.next() as usize) % every;
    while i < b.len() {
        b[i] = b[i].wrapping_add(1 + (r.next() % 200) as u8);
        i += 1 + (r.next() as usize) % (2 * every);
    }
    v.extend(b);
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
            3 => {
                let s = v.len().saturating_sub(part * 3).min(v.len());
                let e = (s + part).min(v.len());
                let seg = v[s..e].to_vec();
                v.extend(seg);
            }
            _ => v.extend(std::iter::repeat(0u8).take(part)),
        }
        k += 1;
    }
    v.truncate(n);
    v
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let r4 = random(4 << 20, 11);
    let mut dbl = r4.clone();
    dbl.extend_from_slice(&r4);
    let mut gap = random(3 << 20, 5);
    gap.extend(text(1 << 20, 6));
    let head = gap[..(1 << 20)].to_vec();
    gap.extend(head);
    gap.extend(random(300_000, 8));
    vec![
        ("random4m_twice".into(), dbl),
        ("random_text_gap".into(), gap),
        (
            "mutated_text_2m".into(),
            mutated_repeat(&text(2 << 20, 3), 700, 4),
        ),
        (
            "mutated_random_1m".into(),
            mutated_repeat(&random(1 << 20, 3), 5000, 4),
        ),
        ("mixed6m".into(), mixed(6 << 20)),
        ("text5m".into(), text(5 << 20, 9)),
        ("runs3m".into(), runs(3 << 20, 9)),
        ("zeros3m".into(), vec![0u8; 3 << 20]),
        ("small_text_300k".into(), text(300_000, 2)),
    ]
}

fn corpus_light() -> Vec<(String, Vec<u8>)> {
    let r1 = random(1 << 20, 11);
    let mut dbl = r1.clone();
    dbl.extend_from_slice(&r1);
    vec![
        ("random1m_twice".into(), dbl),
        (
            "mutated_text_1m".into(),
            mutated_repeat(&text(1 << 19, 3), 700, 4),
        ),
        ("mixed2m".into(), mixed(2 << 20)),
        ("runs1m".into(), runs(1 << 20, 9)),
        ("zeros1m".into(), vec![0u8; 1 << 20]),
        ("small_text_100k".into(), text(100_000, 2)),
    ]
}

fn run(cases: &[Case], corpus: &[(String, Vec<u8>)], with_prefix: bool) {
    let mut diffs = Vec::new();
    let mut n_ok = 0;
    for c in cases {
        for (name, d) in corpus {
            let prefix_buf;
            let prefix = if with_prefix {
                // a dictionary made of the tail of the corpus entry itself: guarantees long matches
                prefix_buf = d[d.len() / 3..d.len() / 3 + (d.len() / 4).min(2 << 20)].to_vec();
                Some(&prefix_buf[..])
            } else {
                None
            };
            let o = oracle(d, c, prefix);
            let r = rs(d, c, prefix);
            if o != r {
                let first = o.iter().zip(r.iter()).position(|(a, b)| a != b);
                diffs.push(format!(
                    "{name} {c:?}: oracle {} bytes, rs {} bytes, first diff at {first:?}",
                    o.len(),
                    r.len()
                ));
            } else {
                n_ok += 1;
                if !with_prefix {
                    // decode with oracle
                    unsafe {
                        let mut out = vec![0u8; d.len().max(1)];
                        let k = ZSTD_decompress(
                            out.as_mut_ptr().cast(),
                            out.len(),
                            r.as_ptr().cast(),
                            r.len(),
                        );
                        assert_eq!(ZSTD_isError(k), 0);
                        assert!(out[..k] == d[..]);
                    }
                }
            }
        }
    }
    assert!(
        diffs.is_empty(),
        "{} differing cases ({} ok):\n{}",
        diffs.len(),
        n_ok,
        diffs.join("\n")
    );
}

#[test]
fn ldm_default_params() {
    run(
        &[DEF, Case { level: 2, ..DEF }, Case { level: 5, ..DEF }],
        &corpus(),
        false,
    );
}

#[test]
fn ldm_window_variants() {
    let cases: Vec<Case> = [20u32, 22, 23, 24, 25, 27]
        .iter()
        .map(|&w| Case {
            window_log: w,
            ..DEF
        })
        .collect();
    run(&cases, &corpus(), false);
}

#[test]
fn ldm_param_variants() {
    let mut cases = Vec::new();
    for &hl in &[12u32, 16, 20, 24] {
        for &mm in &[4u32, 16, 32, 100, 1000] {
            cases.push(Case {
                hash_log: hl,
                min_match: mm,
                window_log: 24,
                ..DEF
            });
        }
    }
    for &bl in &[1u32, 2, 4, 8] {
        for &rl in &[1u32, 4, 7, 10] {
            cases.push(Case {
                bucket_log: bl,
                rate_log: rl,
                hash_log: 18,
                window_log: 23,
                ..DEF
            });
        }
    }
    cases.push(Case {
        min_match: 4096,
        ..DEF
    });
    cases.push(Case {
        rate_log: 25,
        hash_log: 8,
        ..DEF
    });
    run(&cases, &corpus_light(), false);
}

#[test]
fn ldm_with_prefix() {
    let cases = [
        DEF,
        Case {
            window_log: 22,
            ..DEF
        },
        Case {
            hash_log: 14,
            min_match: 32,
            bucket_log: 2,
            window_log: 24,
            ..DEF
        },
    ];
    run(&cases, &corpus(), true);
}
