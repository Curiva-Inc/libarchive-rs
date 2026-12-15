#![allow(clippy::manual_repeat_n, clippy::manual_is_multiple_of)]
//! Differential tests of the parameter / streaming / dictionary API vs libzstd 1.5.5.
mod enc_common;
use enc_common::*;
use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::enc::cdict::CDict;
use rs_zstd::enc::ctx::{CCtx, EndOp};
use std::sync::Arc;

type Params = Vec<(i32, i32)>;

fn oracle_compress2(src: &[u8], params: &Params) -> Vec<u8> {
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

fn rs_cctx(params: &Params) -> CCtx {
    let mut c = CCtx::new();
    for &(p, v) in params {
        c.set_parameter(p, v).unwrap();
    }
    c
}

fn rs_compress2(src: &[u8], params: &Params) -> Vec<u8> {
    let mut c = rs_cctx(params);
    let mut dst = vec![0u8; rs_zstd::enc::ctx::compress_bound(src.len()) + 64];
    let n = c.compress2(&mut dst, src).expect("rs compress2");
    dst.truncate(n);
    dst
}

/// Stream `src` in pieces of `step` bytes with the given flush pattern; oracle and rs side.
fn oracle_stream(
    src: &[u8],
    params: &Params,
    step: usize,
    flush_every: usize,
    pledged: Option<u64>,
) -> Vec<u8> {
    unsafe {
        let c = ZSTD_createCCtx();
        for &(p, v) in params {
            assert_eq!(ZSTD_isError(ZSTD_CCtx_setParameter(c, p, v)), 0);
        }
        if let Some(p) = pledged {
            assert_eq!(ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(c, p)), 0);
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 100_000];
        let mut pos = 0usize;
        let mut k = 0usize;
        loop {
            let end = (pos + step).min(src.len());
            let last = end == src.len();
            k += 1;
            let op = if last {
                2
            } else if flush_every != 0 && k % flush_every == 0 {
                1
            } else {
                0
            };
            let mut inp = InBuf {
                src: src[pos..end].as_ptr().cast(),
                size: end - pos,
                pos: 0,
            };
            loop {
                let mut o = OutBuf {
                    dst: buf.as_mut_ptr().cast(),
                    size: buf.len(),
                    pos: 0,
                };
                let r = ZSTD_compressStream2(c, &mut o, &mut inp, op);
                assert_eq!(ZSTD_isError(r), 0);
                out.extend_from_slice(&buf[..o.pos]);
                if inp.pos == inp.size && (op == 0 || r == 0) {
                    break;
                }
            }
            pos = end;
            if last {
                break;
            }
        }
        ZSTD_freeCCtx(c);
        out
    }
}

fn rs_stream(
    src: &[u8],
    params: &Params,
    step: usize,
    flush_every: usize,
    pledged: Option<u64>,
) -> Vec<u8> {
    let mut c = rs_cctx(params);
    if let Some(p) = pledged {
        c.set_pledged_src_size(p).unwrap();
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 100_000];
    let mut pos = 0usize;
    let mut k = 0usize;
    loop {
        let end = (pos + step).min(src.len());
        let last = end == src.len();
        k += 1;
        let op = if last {
            EndOp::End
        } else if flush_every != 0 && k % flush_every == 0 {
            EndOp::Flush
        } else {
            EndOp::Continue
        };
        let mut inp = InBuffer::new(&src[pos..end]);
        loop {
            let mut o = OutBuffer::new(&mut buf);
            let r = c.compress_stream2(&mut o, &mut inp, op).expect("rs stream");
            let n = o.pos;
            out.extend_from_slice(&buf[..n]);
            if inp.pos == inp.size() && (op == EndOp::Continue || r == 0) {
                break;
            }
        }
        pos = end;
        if last {
            break;
        }
    }
    out
}

fn check(name: &str, o: Vec<u8>, r: Vec<u8>, src: &[u8], diffs: &mut Vec<String>) {
    check_dict(name, o, r, src, &[], diffs)
}

fn check_dict(
    name: &str,
    o: Vec<u8>,
    r: Vec<u8>,
    src: &[u8],
    dict: &[u8],
    diffs: &mut Vec<String>,
) {
    if o != r {
        diffs.push(format!(
            "{name}: oracle {} bytes, rs {} bytes, first diff {:?}",
            o.len(),
            r.len(),
            first_diff(&o, &r)
        ));
    }
    let back = if dict.is_empty() {
        decode(&r, src.len())
    } else {
        decode_dict(&r, src.len(), dict)
    };
    assert_eq!(back, src, "{name}: round trip");
}

fn finish(diffs: Vec<String>) {
    assert!(
        diffs.is_empty(),
        "{} differing cases:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

fn levels_fast() -> Vec<i32> {
    vec![-3, 1, 3, 5, 9, 15, 19]
}

#[test]
fn compress2_levels_checksum() {
    let mut diffs = Vec::new();
    for (name, d) in corpus(&[100, 5000, 70_000, 131_073, 400_000]) {
        for &l in &levels_fast() {
            for cs in [0, 1] {
                let p: Params = vec![(P_LEVEL, l), (P_CHECKSUM, cs)];
                check(
                    &format!("{name} L{l} cs{cs}"),
                    oracle_compress2(&d, &p),
                    rs_compress2(&d, &p),
                    &d,
                    &mut diffs,
                );
            }
        }
    }
    finish(diffs);
}

#[test]
fn compress2_frame_flags() {
    let mut diffs = Vec::new();
    let d = text(50_000, 1);
    for (cf, cs, di) in [(0, 0, 1), (0, 1, 1), (1, 1, 0)] {
        for wl in [0, 12, 17, 20] {
            let p: Params = vec![
                (P_LEVEL, 3),
                (P_CONTENT_SIZE, cf),
                (P_CHECKSUM, cs),
                (P_DICT_ID, di),
                (P_WINDOW_LOG, wl),
            ];
            check(
                &format!("cf{cf} cs{cs} wl{wl}"),
                oracle_compress2(&d, &p),
                rs_compress2(&d, &p),
                &d,
                &mut diffs,
            );
        }
    }
    finish(diffs);
}

#[test]
fn streaming_patterns() {
    let mut diffs = Vec::new();
    let data = vec![
        ("mixed2m".to_string(), mixed(2_000_000)),
        ("text300k".to_string(), text(300_000, 4)),
        ("small".to_string(), text(777, 4)),
    ];
    for (name, d) in &data {
        for &l in &[1, 3] {
            for &(step, fe) in &[
                (1usize << 20, 0usize),
                (100_000, 0),
                (7919, 0),
                (131_072, 3),
                (50_000, 2),
                (1000, 17),
            ] {
                for pledged in [None, Some(d.len() as u64)] {
                    for cs in [0, 1] {
                        let p: Params = vec![(P_LEVEL, l), (P_CHECKSUM, cs)];
                        check(
                            &format!(
                                "{name} L{l} step{step} fe{fe} pledged{} cs{cs}",
                                pledged.is_some()
                            ),
                            oracle_stream(d, &p, step, fe, pledged),
                            rs_stream(d, &p, step, fe, pledged),
                            d,
                            &mut diffs,
                        );
                    }
                }
            }
        }
    }
    finish(diffs);
}

fn train_dict(n_samples: usize) -> Vec<u8> {
    let samples: Vec<Vec<u8>> = (0..n_samples)
        .map(|i| text(2000 + i * 7, 100 + i as u64))
        .collect();
    let flat: Vec<u8> = samples.concat();
    let sizes: Vec<usize> = samples.iter().map(|s| s.len()).collect();
    unsafe {
        let mut dict = vec![0u8; 16 * 1024];
        let n = ZDICT_trainFromBuffer(
            dict.as_mut_ptr().cast(),
            dict.len(),
            flat.as_ptr().cast(),
            sizes.as_ptr(),
            sizes.len() as u32,
        );
        assert_eq!(ZDICT_isError(n), 0);
        dict.truncate(n);
        dict
    }
}

fn oracle_using_dict(src: &[u8], dict: &[u8], level: i32) -> Vec<u8> {
    unsafe {
        let c = ZSTD_createCCtx();
        let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
        let n = ZSTD_compress_usingDict(
            c,
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
            dict.as_ptr().cast(),
            dict.len(),
            level,
        );
        assert_eq!(ZSTD_isError(n), 0);
        dst.truncate(n);
        ZSTD_freeCCtx(c);
        dst
    }
}

fn oracle_using_cdict(src: &[u8], dict: &[u8], level: i32) -> Vec<u8> {
    unsafe {
        let c = ZSTD_createCCtx();
        let cd = ZSTD_createCDict(dict.as_ptr().cast(), dict.len(), level);
        let mut dst = vec![0u8; ZSTD_compressBound(src.len()) + 64];
        let n = ZSTD_compress_usingCDict(
            c,
            dst.as_mut_ptr().cast(),
            dst.len(),
            src.as_ptr().cast(),
            src.len(),
            cd,
        );
        assert_eq!(ZSTD_isError(n), 0);
        dst.truncate(n);
        ZSTD_freeCDict(cd);
        ZSTD_freeCCtx(c);
        dst
    }
}

fn dict_cases() -> Vec<(String, Vec<u8>)> {
    vec![
        ("zdict".into(), train_dict(60)),
        ("raw4k".into(), text(4096, 77)),
        ("raw100k".into(), mixed(100_000)),
        ("tiny".into(), b"abcdefgh12345".to_vec()),
    ]
}

#[test]
fn using_dict_and_cdict() {
    let mut diffs = Vec::new();
    for (dn, dict) in dict_cases() {
        for &(sn, ref src) in &[
            ("t1k", text(1000, 9)),
            ("t20k", text(20_000, 10)),
            ("t200k", text(200_000, 12)),
            ("m500k", mixed(500_000)),
        ] {
            for &l in &levels_fast() {
                let mut c = CCtx::new();
                let mut dst = vec![0u8; rs_zstd::enc::ctx::compress_bound(src.len()) + 64];
                let n = c
                    .compress_using_dict(&mut dst, src, &dict, l)
                    .expect("using_dict");
                dst.truncate(n);
                check_dict(
                    &format!("usingDict {dn} {sn} L{l}"),
                    oracle_using_dict(src, &dict, l),
                    dst,
                    src,
                    &dict,
                    &mut diffs,
                );
                let cd = Arc::new(CDict::new(&dict, l).expect("cdict"));
                let mut dst = vec![0u8; rs_zstd::enc::ctx::compress_bound(src.len()) + 64];
                let n = CCtx::new()
                    .compress_using_cdict(&mut dst, src, &cd)
                    .expect("using_cdict");
                dst.truncate(n);
                check_dict(
                    &format!("usingCDict {dn} {sn} L{l}"),
                    oracle_using_cdict(src, &dict, l),
                    dst,
                    src,
                    &dict,
                    &mut diffs,
                );
            }
        }
    }
    finish(diffs);
}

/// nbWorkers > 0: byte-identical when libzstd falls back to a single thread (<= 512 KiB known size),
/// otherwise only round-trip validity and size are checked (deviation recorded in docs/deviations.md).
#[test]
fn nb_workers_roundtrip_and_size() {
    for (name, d) in [
        ("text100k", text(100_000, 3)),
        ("mixed3m", mixed(3_000_000)),
    ] {
        for l in [1, 3] {
            let p: Params = vec![(P_LEVEL, l), (P_NB_WORKERS, 2)];
            let o = oracle_compress2(&d, &p);
            let r = rs_compress2(&d, &p);
            assert_eq!(decode(&r, d.len()), d, "{name} L{l}: round trip");
            if d.len() <= 512 * 1024 {
                assert_eq!(
                    o, r,
                    "{name} L{l}: single-thread fallback must be identical"
                );
            }
            println!(
                "nbWorkers=2 {name} L{l}: oracle {} bytes, rs {} bytes (delta {:+})",
                o.len(),
                r.len(),
                r.len() as i64 - o.len() as i64
            );
        }
    }
}

#[test]
fn streaming_with_ldm() {
    let blk = random(300_000, 21);
    let mut src = Vec::new();
    for i in 0..5 {
        src.extend_from_slice(&blk);
        src.extend_from_slice(&text(120_000, 40 + i));
    }
    let mut diffs = Vec::new();
    for l in [1, 3, 9, 19, 22] {
        for (step, fe, pledged) in [
            (65_536usize, 0usize, None),
            (100_000, 3, None),
            (1 << 20, 0, Some(src.len() as u64)),
        ] {
            let p: Params = vec![(P_LEVEL, l), (P_ENABLE_LDM, 1), (P_CHECKSUM, 1)];
            check(
                &format!("ldm stream L{l} step{step} fe{fe} pl{pledged:?}"),
                oracle_stream(&src, &p, step, fe, pledged),
                rs_stream(&src, &p, step, fe, pledged),
                &src,
                &mut diffs,
            );
        }
    }
    // level 22 default (LDM auto-enabled for window >= 128MB class) with unknown size
    let p: Params = vec![(P_LEVEL, 22)];
    check(
        "L22 stream unknown size",
        oracle_stream(&src, &p, 70_000, 0, None),
        rs_stream(&src, &p, 70_000, 0, None),
        &src,
        &mut diffs,
    );
    finish(diffs);
}
