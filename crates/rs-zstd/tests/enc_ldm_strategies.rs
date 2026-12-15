#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! LDM combined with every strategy (level tables + explicit strategy override), one-shot and
//! streamed, versus libzstd 1.5.5.
mod enc_common;
use enc_common::*;
use rs_zstd::enc::ctx::{compress_bound, CCtx};

type Params = Vec<(i32, i32)>;

fn oracle(src: &[u8], params: &Params) -> Vec<u8> {
    unsafe {
        let c = ZSTD_createCCtx();
        for &(p, v) in params {
            assert_eq!(ZSTD_isError(ZSTD_CCtx_setParameter(c, p, v)), 0);
        }
        let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
        let n = ZSTD_compress2(
            c,
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
        );
        assert_eq!(ZSTD_isError(n), 0);
        dst.truncate(n);
        ZSTD_freeCCtx(c);
        dst
    }
}

fn rs(src: &[u8], params: &Params) -> Vec<u8> {
    let mut c = CCtx::new();
    for &(p, v) in params {
        c.set_parameter(p, v).unwrap();
    }
    let mut dst = vec![0u8; compress_bound(src.len()) + 64];
    let n = c.compress2(&mut dst, src).expect("rs compress2");
    dst.truncate(n);
    dst
}

fn check(name: &str, src: &[u8], params: &Params, bad: &mut Vec<String>) {
    let o = oracle(src, params);
    let r = rs(src, params);
    assert_eq!(decode(&r, src.len()), src, "{name}: round trip");
    if o != r {
        bad.push(format!(
            "{name}: oracle {} rs {} first diff {:?}",
            o.len(),
            r.len(),
            first_diff(&o, &r)
        ));
    }
}

fn ldm_corpus() -> Vec<(String, Vec<u8>)> {
    // long-distance repeats: a random block repeated far apart with text between
    let blk = random(300_000, 21);
    let mut v = Vec::new();
    for i in 0..6 {
        v.extend_from_slice(&blk);
        v.extend_from_slice(&text(150_000, 30 + i));
    }
    vec![
        ("ldm_far_repeat".into(), v),
        ("mixed1m".into(), mixed(1_000_000)),
        ("text200k".into(), text(200_000, 3)),
    ]
}

#[test]
fn ldm_every_strategy() {
    let mut bad = Vec::new();
    for (name, src) in ldm_corpus() {
        for strat in 1..=9 {
            for ldm in [1, 2] {
                let params = vec![
                    (P_LEVEL, 3),
                    (P_STRATEGY, strat),
                    (P_ENABLE_LDM, ldm),
                    (P_WINDOW_LOG, 22),
                ];
                check(
                    &format!("{name} strat{strat} ldm{ldm}"),
                    &src,
                    &params,
                    &mut bad,
                );
            }
        }
    }
    assert!(bad.is_empty(), "differences:\n{}", bad.join("\n"));
}

#[test]
fn ldm_levels_default_and_param_variants() {
    let mut bad = Vec::new();
    let (name, src) = ldm_corpus().remove(0);
    for level in [1, 3, 6, 9, 12, 16, 19, 22] {
        check(
            &format!("{name} L{level} ldm"),
            &src,
            &vec![(P_LEVEL, level), (P_ENABLE_LDM, 1)],
            &mut bad,
        );
    }
    for (hl, mm, bk, rl) in [
        (18, 32, 2, 4),
        (20, 64, 3, 6),
        (16, 100, 1, 2),
        (24, 24, 4, 3),
    ] {
        for strat in [2, 4, 6, 8, 9] {
            let params = vec![
                (P_LEVEL, 5),
                (P_STRATEGY, strat),
                (P_ENABLE_LDM, 1),
                (P_LDM_HASH_LOG, hl),
                (P_LDM_MIN_MATCH, mm),
                (P_LDM_BUCKET_SIZE_LOG, bk),
                (P_LDM_HASH_RATE_LOG, rl),
            ];
            check(
                &format!("{name} strat{strat} hl{hl} mm{mm} bk{bk} rl{rl}"),
                &src,
                &params,
                &mut bad,
            );
        }
    }
    assert!(bad.is_empty(), "differences:\n{}", bad.join("\n"));
}

#[test]
fn ldm_with_loaded_dictionary_and_prefix() {
    let dict = {
        let mut d = text(60_000, 77);
        d.extend_from_slice(&random(40_000, 78));
        d
    };
    let mut src = random(100_000, 79);
    src.extend_from_slice(&dict[20_000..90_000]);
    src.extend_from_slice(&text(200_000, 80));
    src.extend_from_slice(&dict[..50_000]);
    let mut bad = Vec::new();
    for level in [1, 3, 5, 9, 16, 19] {
        for prefix in [false, true] {
            let params: Params = vec![(P_LEVEL, level), (P_ENABLE_LDM, 1), (P_WINDOW_LOG, 20)];
            let o = unsafe {
                let c = ZSTD_createCCtx();
                for &(p, v) in &params {
                    assert_eq!(ZSTD_isError(ZSTD_CCtx_setParameter(c, p, v)), 0);
                }
                let r = if prefix {
                    ZSTD_CCtx_refPrefix(c, dict.as_ptr().cast(), dict.len())
                } else {
                    ZSTD_CCtx_loadDictionary(c, dict.as_ptr().cast(), dict.len())
                };
                assert_eq!(ZSTD_isError(r), 0);
                let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
                let n = ZSTD_compress2(
                    c,
                    dst.as_mut_ptr().cast(),
                    dst.len(),
                    src.as_ptr().cast(),
                    src.len(),
                );
                assert_eq!(ZSTD_isError(n), 0);
                dst.truncate(n);
                ZSTD_freeCCtx(c);
                dst
            };
            let mut c = CCtx::new();
            for &(p, v) in &params {
                c.set_parameter(p, v).unwrap();
            }
            if prefix {
                c.ref_prefix(&dict).unwrap();
            } else {
                c.load_dictionary(&dict).unwrap();
            }
            let mut dst = vec![0u8; compress_bound(src.len()) + 64];
            let n = c.compress2(&mut dst, &src).expect("rs");
            dst.truncate(n);
            assert_eq!(
                decode_dict(&dst, src.len(), &dict),
                src,
                "L{level} prefix{prefix} round trip"
            );
            if o != dst {
                bad.push(format!(
                    "L{level} prefix{prefix}: oracle {} rs {} first diff {:?}",
                    o.len(),
                    dst.len(),
                    first_diff(&o, &dst)
                ));
            }
        }
    }
    assert!(bad.is_empty(), "differences:\n{}", bad.join("\n"));
}
