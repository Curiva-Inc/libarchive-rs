#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Level / corpus / parameter matrix vs libzstd 1.5.5: exact bytes, oracle decodes ours.
mod enc_common;
use enc_common::*;
use rs_zstd::enc::ctx::{self, CCtx};

fn oracle_one_shot(src: &[u8], level: i32) -> Vec<u8> {
    unsafe {
        let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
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

fn oracle_compress2(src: &[u8], params: &[(i32, i32)]) -> Option<Vec<u8>> {
    unsafe {
        let c = ZSTD_createCCtx();
        for &(p, v) in params {
            if ZSTD_isError(ZSTD_CCtx_setParameter(c, p, v)) != 0 {
                ZSTD_freeCCtx(c);
                return None;
            }
        }
        let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
        let n = ZSTD_compress2(
            c,
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
        );
        ZSTD_freeCCtx(c);
        if ZSTD_isError(n) != 0 {
            return None;
        }
        dst.truncate(n);
        Some(dst)
    }
}

fn rs_one_shot(src: &[u8], level: i32) -> Vec<u8> {
    let mut dst = vec![0u8; ctx::compress_bound(src.len()) + 64];
    let n = ctx::compress(&mut dst, src, level).expect("rs compress");
    dst.truncate(n);
    dst
}

fn rs_compress2(src: &[u8], params: &[(i32, i32)]) -> Option<Vec<u8>> {
    let mut c = CCtx::new();
    for &(p, v) in params {
        c.set_parameter(p, v).ok()?;
    }
    let mut dst = vec![0u8; ctx::compress_bound(src.len()) + 64];
    let n = c.compress2(&mut dst, src).ok()?;
    dst.truncate(n);
    Some(dst)
}

fn cmp(name: &str, o: &[u8], r: &[u8], src: &[u8], diffs: &mut Vec<String>) {
    if o != r {
        diffs.push(format!(
            "{name}: oracle {} B, rs {} B (delta {:+}), first diff at {:?}",
            o.len(),
            r.len(),
            r.len() as i64 - o.len() as i64,
            first_diff(o, r)
        ));
    }
    assert_eq!(
        decode(r, src.len()),
        src,
        "{name}: oracle failed to round-trip rs output"
    );
}

fn run_levels(levels: &[i32], sizes: &[usize]) {
    let mut diffs = Vec::new();
    let corpus = corpus(sizes);
    for &l in levels {
        for (name, d) in &corpus {
            cmp(
                &format!("{name} L{l} compress"),
                &oracle_one_shot(d, l),
                &rs_one_shot(d, l),
                d,
                &mut diffs,
            );
            for cs in [0, 1] {
                let p = [(P_LEVEL, l), (P_CHECKSUM, cs)];
                let o = oracle_compress2(d, &p).unwrap();
                let r = rs_compress2(d, &p).unwrap();
                cmp(
                    &format!("{name} L{l} compress2 cs{cs}"),
                    &o,
                    &r,
                    d,
                    &mut diffs,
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

const SMALL: &[usize] = &[
    7, 100, 1000, 5000, 17_000, 70_000, 131_072, 131_073, 300_000,
];
const BIG: &[usize] = &[1_000_000];

#[test]
fn levels_negative_and_fast() {
    run_levels(&[-5, -4, -3, -2, -1, 1, 2], SMALL);
    run_levels(&[-5, -1, 1, 2], BIG);
}
#[test]
fn levels_3_4_dfast() {
    run_levels(&[3, 4], SMALL);
    run_levels(&[3, 4], BIG);
}
#[test]
fn levels_5_9() {
    run_levels(&[5, 6, 7, 8, 9], SMALL);
    run_levels(&[5, 7, 9], BIG);
}
#[test]
fn levels_10_15() {
    run_levels(&[10, 11, 12, 13, 14, 15], SMALL);
    run_levels(&[10, 13, 15], BIG);
}
#[test]
fn levels_16_19() {
    run_levels(&[16, 17, 18, 19], SMALL);
    run_levels(&[16, 19], BIG);
}
#[test]
fn levels_20_22() {
    run_levels(&[20, 21, 22], SMALL);
    run_levels(&[22], BIG);
}

#[test]
fn mixed_10mb_selected_levels() {
    let d = mixed(10_000_000);
    let mut diffs = Vec::new();
    for l in [1, 3, 5, 9, 12, 15, 19] {
        cmp(
            &format!("mixed10m L{l}"),
            &oracle_one_shot(&d, l),
            &rs_one_shot(&d, l),
            &d,
            &mut diffs,
        );
    }
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

#[test]
fn mixed_10mb_level_22() {
    let d = mixed(10_000_000);
    let mut diffs = Vec::new();
    cmp(
        "mixed10m L22",
        &oracle_one_shot(&d, 22),
        &rs_one_shot(&d, 22),
        &d,
        &mut diffs,
    );
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// Random valid parameter combinations for every strategy.
#[test]
fn random_parameter_sets() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let datas = [
        text(150_000, 21),
        mixed(600_000),
        skewed(60_000, 5),
        runs(30_000, 5),
    ];
    let mut diffs = Vec::new();
    let mut n = 0;
    for _ in 0..240 {
        let strategy = (rng.next() % 9) as i32 + 1;
        let wlog = 10 + (rng.next() % 14) as i32; // 10..23
        let clog = 6 + (rng.next() % 17) as i32;
        let hlog = 6 + (rng.next() % 17) as i32;
        let slog = 1 + (rng.next() % 8) as i32;
        let mml = 3 + (rng.next() % 5) as i32;
        let tlen = if rng.next() % 3 == 0 {
            (rng.next() % 300) as i32
        } else {
            0
        };
        let row = (rng.next() % 3) as i32; // auto / enable / disable
        let mut p = vec![
            (P_STRATEGY, strategy),
            (P_WINDOW_LOG, wlog),
            (P_CHAIN_LOG, clog),
            (P_HASH_LOG, hlog),
            (P_SEARCH_LOG, slog),
            (P_MIN_MATCH, mml),
            (P_TARGET_LENGTH, tlen),
            (P_USE_ROW, row),
        ];
        if rng.next() % 2 == 0 {
            p.push((P_CHECKSUM, 1));
        }
        let d = &datas[(rng.next() % datas.len() as u64) as usize];
        let (o, r) = (oracle_compress2(d, &p), rs_compress2(d, &p));
        match (o, r) {
            (Some(o), Some(r)) => {
                n += 1;
                cmp(
                    &format!("params {p:?} len {}", d.len()),
                    &o,
                    &r,
                    d,
                    &mut diffs,
                );
            }
            (None, None) => {}
            (o, r) => diffs.push(format!(
                "params {p:?}: oracle ok={} rs ok={}",
                o.is_some(),
                r.is_some()
            )),
        }
    }
    assert!(n > 100, "too few valid parameter sets ({n})");
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}
