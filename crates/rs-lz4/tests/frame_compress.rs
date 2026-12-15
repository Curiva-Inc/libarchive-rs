//! LZ4F compression differential tests (rs-lz4 vs liblz4.so.1 1.9.4).
mod common;
use common::*;
use lz4_oracle as o;
use rs_lz4::frame as f;
use std::sync::Arc;

fn code(r: f::Result<usize>) -> usize {
    f::result_to_code(r)
}

#[test]
fn misc_functions() {
    let mut codes: Vec<usize> = (0..40usize).map(|c| c.wrapping_neg()).collect();
    codes.extend([
        0,
        1,
        100,
        1 << 40,
        usize::MAX,
        usize::MAX - 22,
        usize::MAX - 23,
        usize::MAX - 21,
    ]);
    for c in codes {
        assert_eq!(f::is_error(c), o::f_is_error(c), "is_error {c:#x}");
        assert_eq!(f::get_error_name(c), o::f_error_name(c), "name {c:#x}");
        assert_eq!(f::get_error_code(c), o::f_error_code(c), "code {c:#x}");
        if let Some(e) = f::Error::from_code(c) {
            assert_eq!(e.code(), c);
            assert_eq!(e.name(), o::f_error_name(c));
        }
    }
    assert_eq!(f::get_version(), o::f_version());
    assert_eq!(f::compression_level_max(), o::f_level_max());
    assert_eq!(rs_lz4::VERSION_NUMBER, o::version_number());
    for id in 0..12u32 {
        assert_eq!(
            code(f::get_block_size(id)),
            o::f_block_size(id),
            "block size id {id}"
        );
    }
    let mut r = Rng::new(5);
    let sizes = [
        0usize,
        1,
        2,
        15,
        16,
        100,
        4095,
        65535,
        65536,
        65537,
        262144,
        1 << 20,
        (4 << 20) + 5,
        1 << 30,
        usize::MAX / 2,
    ];
    for &n in &sizes {
        assert_eq!(
            f::compress_bound(n, None),
            o::f_compress_bound(n, None),
            "bound none {n}"
        );
        assert_eq!(
            f::compress_frame_bound(n, None),
            o::f_compress_frame_bound(n, None),
            "fbound none {n}"
        );
        for _ in 0..40 {
            let mut p = random_prefs(&mut r, n);
            if r.below(5) == 0 {
                p.frame_info.block_size_id = r.below(10) as u32;
            }
            let op = conv_prefs(&p);
            assert_eq!(
                f::compress_bound(n, Some(&p)),
                o::f_compress_bound(n, Some(&op)),
                "bound {n} {p:?}"
            );
            assert_eq!(
                f::compress_frame_bound(n, Some(&p)),
                o::f_compress_frame_bound(n, Some(&op)),
                "fbound {n} {p:?}"
            );
        }
    }
}

fn frame_oneshot(name: &str, data: &[u8], p: &f::Preferences, caps: &[usize]) {
    let op = conv_prefs(p);
    let bound = o::f_compress_frame_bound(data.len(), Some(&op));
    for &cap in caps {
        // (invalid block size ids can make the C bound astronomically large; cap the buffers and
        // compare the resulting DstMaxSizeTooSmall instead)
        let cap = if cap == usize::MAX {
            bound.min(1 << 27)
        } else {
            cap
        };
        if std::env::var("LZ4_DBG").is_ok() {
            eprintln!("oneshot cap {cap}");
        }
        let mut c = vec![0u8; cap];
        let mut r = vec![0u8; cap];
        let rc = o::f_compress_frame(&mut c, data, Some(&op));
        let rr = code(f::compress_frame(&mut r, data, Some(p)));
        assert_eq!(
            rc,
            rr,
            "{name} cap={cap} {p:?}: ret ({} vs {})",
            o::f_error_name(rc),
            o::f_error_name(rr)
        );
        if !f::is_error(rc) {
            assert_eq!(c[..rc], r[..rr], "{name} cap={cap} {p:?}: bytes");
        }
    }
}

#[test]
fn compress_frame_pref_grid() {
    let mut r = Rng::new(11);
    let samples: Vec<Sample> = vec![
        Sample {
            name: "empty".into(),
            data: vec![],
        },
        Sample {
            name: "one".into(),
            data: vec![7],
        },
        Sample {
            name: "text40".into(),
            data: text(40, 1),
        },
        Sample {
            name: "text5000".into(),
            data: text(5000, 2),
        },
        Sample {
            name: "rand5000".into(),
            data: random(5000, 3),
        },
        Sample {
            name: "mixed20000".into(),
            data: mixed(20000, 4),
        },
        Sample {
            name: "runs70000".into(),
            data: runs(70000, 5),
        },
    ];
    for s in &samples {
        for bs in [0u32, 4, 5, 6, 7] {
            for bm in 0..2u32 {
                for cc in 0..2u32 {
                    for bc in 0..2u32 {
                        for csz in 0..2u32 {
                            for &lvl in &[-5i32, -1, 0, 3, 9, 12] {
                                let mut p = f::Preferences::init();
                                p.frame_info.block_size_id = bs;
                                p.frame_info.block_mode = bm;
                                p.frame_info.content_checksum_flag = cc;
                                p.frame_info.block_checksum_flag = bc;
                                p.frame_info.content_size =
                                    if csz == 1 { s.data.len() as u64 } else { 0 };
                                p.compression_level = lvl;
                                p.auto_flush = r.below(2) as u32;
                                p.favor_dec_speed = r.below(2) as u32;
                                if r.below(8) == 0 {
                                    p.frame_info.dict_id = r.next() as u32;
                                }
                                frame_oneshot(&s.name, &s.data, &p, &[usize::MAX]);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn compress_frame_random_prefs_big() {
    let mut r = Rng::new(12);
    let mut samples = vec![
        Sample {
            name: "text200k".into(),
            data: text(200_000, 6),
        },
        Sample {
            name: "mixed1m".into(),
            data: mixed(1 << 20, 7),
        },
        Sample {
            name: "rand300k".into(),
            data: random(300_000, 8),
        },
    ];
    samples.extend(
        boundary_samples()
            .into_iter()
            .filter(|s| s.data.len() > (4 << 20))
            .take(2),
    );
    for s in &samples {
        for _ in 0..24 {
            let p = random_prefs(&mut r, s.data.len());
            frame_oneshot(&s.name, &s.data, &p, &[usize::MAX]);
        }
    }
}

#[test]
fn compress_frame_dst_capacities() {
    let mut r = Rng::new(13);
    let samples = [text(3000, 9), random(3000, 10), vec![], mixed(150_000, 11)];
    for data in &samples {
        for _ in 0..30 {
            let p = random_prefs(&mut r, data.len());
            let op = conv_prefs(&p);
            let b = o::f_compress_frame_bound(data.len(), Some(&op));
            let caps = [
                0,
                1,
                6,
                7,
                18,
                19,
                20,
                100,
                b / 2,
                b.saturating_sub(5),
                b - 1,
                b,
                b + 3,
                usize::MAX,
            ];
            frame_oneshot("caps", data, &p, &caps);
        }
    }
}

#[test]
fn compress_frame_null_prefs() {
    for data in [vec![], text(100, 1), mixed(300_000, 2)] {
        let mut c = vec![0u8; 400_000];
        let mut r = vec![0u8; 400_000];
        let rc = o::f_compress_frame(&mut c, &data, None);
        let rr = code(f::compress_frame(&mut r, &data, None));
        assert_eq!(rc, rr);
        assert_eq!(c[..rc], r[..rr]);
    }
}

// ---------------------------------------------------------------------------------------------
// Streaming
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Op {
    Update(usize),
    Uncompressed(usize),
    Flush,
}

struct Cfg {
    stable: bool,
    /// dst capacity relative to the bound: 0 = exact bound, else bound - k (may fail)
    shrink: usize,
}

/// Runs one frame through both implementations, comparing every call.
fn run_stream(
    name: &str,
    data: &[u8],
    p: &f::Preferences,
    ops: &[Op],
    cfg: &Cfg,
    cdict: Option<(&Arc<f::CDict>, &o::FCDict)>,
) {
    let op = conv_prefs(p);
    let mut c = o::FCctx::new();
    let mut r = f::Cctx::new(f::VERSION);
    let mut cbuf = vec![0u8; 64];
    let mut rbuf = vec![0u8; 64];
    let mut cout: Vec<u8> = Vec::new();
    let mut rout: Vec<u8> = Vec::new();
    let tag = format!(
        "{name} {p:?} cfg(stable={},shrink={}) dict={}",
        cfg.stable,
        cfg.shrink,
        cdict.is_some()
    );
    // begin
    let hc = match cdict {
        Some((_, oc)) => c.begin_using_cdict(&mut cbuf, Some(oc), Some(&op)),
        None => c.begin(&mut cbuf, Some(&op)),
    };
    let hr = match cdict {
        Some((rc, _)) => code(r.compress_begin_using_cdict(&mut rbuf, Some(rc), Some(p))),
        None => code(r.compress_begin(&mut rbuf, Some(p))),
    };
    assert_eq!(
        hc,
        hr,
        "{tag}: begin ret ({} vs {})",
        o::f_error_name(hc),
        o::f_error_name(hr)
    );
    if f::is_error(hc) {
        return;
    }
    assert_eq!(cbuf[..hc], rbuf[..hr], "{tag}: header bytes");
    cout.extend_from_slice(&cbuf[..hc]);
    rout.extend_from_slice(&rbuf[..hr]);

    let copts = o::CompressOptions {
        stable_src: cfg.stable as u32,
        reserved: [0; 3],
    };
    let mut pos = 0usize;
    let mut prev_end: Option<usize> = None;
    let mut step = 0;
    for &o_ in ops.iter() {
        step += 1;
        let (n, is_flush, unc) = match o_ {
            Op::Update(n) => (n.min(data.len() - pos), false, false),
            Op::Uncompressed(n) => (n.min(data.len() - pos), false, true),
            Op::Flush => (0, true, false),
        };
        let bound = o::f_compress_bound(n, Some(&op));
        let cap = bound.saturating_sub(cfg.shrink).min(1 << 27);
        let mut cb = vec![0u8; cap];
        let mut rb = vec![0u8; cap];
        let src = &data[pos..pos + n];
        if std::env::var("LZ4_DBG").is_ok() {
            eprintln!("step {step} {o_:?} cap {cap}");
        }
        let (rc_, rr_);
        if is_flush {
            rc_ = c.flush(&mut cb, Some(&copts));
            let ropts = f::CompressOptions {
                stable_src: cfg.stable as u32,
                src_contiguous: false,
            };
            rr_ = code(r.flush(&mut rb, Some(&ropts)));
        } else {
            let contiguous = cfg.stable && prev_end == Some(pos);
            let ropts = f::CompressOptions {
                stable_src: cfg.stable as u32,
                src_contiguous: contiguous,
            };
            if unc {
                rc_ = c.uncompressed_update(&mut cb, src, Some(&copts));
                rr_ = code(r.uncompressed_update(&mut rb, src, Some(&ropts)));
            } else {
                rc_ = c.update(&mut cb, src, Some(&copts));
                rr_ = code(r.compress_update(&mut rb, src, Some(&ropts)));
            }
            prev_end = Some(pos + n);
        }
        assert_eq!(
            rc_,
            rr_,
            "{tag}: step {step} {o_:?} n={n} ret ({} vs {})",
            o::f_error_name(rc_),
            o::f_error_name(rr_)
        );
        if f::is_error(rc_) {
            // lz4frame.h: after an error the context is in an undefined state (the C
            // compressEnd even crashes), so the sequence stops at the first error.
            return;
        }
        assert_eq!(
            cb[..rc_],
            rb[..rr_],
            "{tag}: step {step} {o_:?} n={n} bytes"
        );
        cout.extend_from_slice(&cb[..rc_]);
        rout.extend_from_slice(&rb[..rr_]);
        pos += n;
    }
    // end
    let mut cb = vec![0u8; 8 + 64];
    let mut rb = vec![0u8; 8 + 64];
    // enough room for the buffered tail
    let tail_cap = (o::f_compress_bound(0, Some(&op)) + (4 << 20) + 64).min(1 << 27);
    cb.resize(tail_cap, 0);
    rb.resize(tail_cap, 0);
    let ec = c.end(&mut cb, Some(&copts));
    let er = code(r.compress_end(
        &mut rb,
        Some(&f::CompressOptions {
            stable_src: cfg.stable as u32,
            src_contiguous: false,
        }),
    ));
    assert_eq!(
        ec,
        er,
        "{tag}: end ret ({} vs {})",
        o::f_error_name(ec),
        o::f_error_name(er)
    );
    if !f::is_error(ec) {
        cout.extend_from_slice(&cb[..ec]);
        rout.extend_from_slice(&rb[..er]);
        assert_eq!(cout, rout, "{tag}: whole frame");
    }
}

fn plan_chunks(len: usize, chunk: usize) -> Vec<Op> {
    let mut v = vec![];
    let mut n = 0;
    while n < len {
        v.push(Op::Update(chunk));
        n += chunk;
    }
    v
}

fn plan_random(len: usize, r: &mut Rng, max_chunk: u64, flush_pct: u64, unc_pct: u64) -> Vec<Op> {
    let mut v = vec![];
    let mut n = 0;
    while n < len {
        let k = r.below(100);
        if k < flush_pct {
            v.push(Op::Flush);
        } else if k < flush_pct + unc_pct {
            let c = r.below(max_chunk) as usize;
            v.push(Op::Uncompressed(c));
            n += c;
        } else {
            let c = r.below(max_chunk) as usize;
            v.push(Op::Update(c));
            n += c;
        }
        // make progress even on zero-size ops
        if r.below(7) == 0 {
            n += 1;
            v.push(Op::Update(1));
        }
    }
    v
}

#[test]
fn streaming_chunk_patterns() {
    let mut r = Rng::new(21);
    let samples = [
        text(2500, 1),
        random(2500, 2),
        mixed(40_000, 3),
        runs(2500, 4),
        vec![9u8; 100],
    ];
    for (si, data) in samples.iter().enumerate() {
        for chunk in [1usize, 7, 4096, 65536, 70000, 1 << 20] {
            if chunk == 1 && data.len() > 3000 {
                continue;
            }
            for _ in 0..8 {
                let p = random_prefs(&mut r, data.len());
                for stable in [false, true] {
                    run_stream(
                        &format!("s{si} chunk{chunk}"),
                        data,
                        &p,
                        &plan_chunks(data.len(), chunk),
                        &Cfg { stable, shrink: 0 },
                        None,
                    );
                }
            }
        }
    }
}

#[test]
fn streaming_big_patterns() {
    let mut r = Rng::new(22);
    let data = mixed(2_500_000, 31);
    for chunk in [4096usize, 100_000, 3_000_000] {
        for _ in 0..4 {
            let p = random_prefs(&mut r, data.len());
            for stable in [false, true] {
                run_stream(
                    "big",
                    &data,
                    &p,
                    &plan_chunks(data.len(), chunk),
                    &Cfg { stable, shrink: 0 },
                    None,
                );
            }
        }
    }
}

#[test]
fn streaming_random_with_flush_and_autoflush() {
    let mut r = Rng::new(23);
    let samples = [
        text(3000, 1),
        mixed(60_000, 2),
        random(9000, 3),
        mixed(300_000, 4),
    ];
    for (si, data) in samples.iter().enumerate() {
        for _ in 0..60 {
            let p = random_prefs(&mut r, data.len());
            let maxc = [10u64, 300, 5000, 90_000][r.below(4) as usize];
            let plan = plan_random(data.len(), &mut r, maxc, 15, 0);
            for stable in [false, true] {
                run_stream(
                    &format!("s{si} randflush"),
                    data,
                    &p,
                    &plan,
                    &Cfg { stable, shrink: 0 },
                    None,
                );
            }
        }
    }
}

#[test]
fn streaming_uncompressed_update() {
    let mut r = Rng::new(24);
    let samples = [text(3000, 1), mixed(80_000, 2), random(9000, 3)];
    for (si, data) in samples.iter().enumerate() {
        for _ in 0..40 {
            let mut p = random_prefs(&mut r, data.len());
            if r.below(4) != 0 {
                p.frame_info.block_mode = f::BLOCK_INDEPENDENT; // uncompressed_update needs independent blocks
            }
            let maxc = [50u64, 2000, 70_000][r.below(3) as usize];
            let plan = plan_random(data.len(), &mut r, maxc, 10, 40);
            for stable in [false, true] {
                run_stream(
                    &format!("s{si} unc"),
                    data,
                    &p,
                    &plan,
                    &Cfg { stable, shrink: 0 },
                    None,
                );
            }
        }
    }
}

#[test]
fn streaming_dst_too_small() {
    let mut r = Rng::new(25);
    let samples = [text(3000, 1), mixed(80_000, 2)];
    for (si, data) in samples.iter().enumerate() {
        for _ in 0..60 {
            let p = random_prefs(&mut r, data.len());
            let plan = plan_random(data.len(), &mut r, 3000, 10, 0);
            let shrink = 1 + r.below(40) as usize;
            run_stream(
                &format!("s{si} small"),
                data,
                &p,
                &plan,
                &Cfg {
                    stable: r.below(2) == 0,
                    shrink,
                },
                None,
            );
        }
    }
}

#[test]
fn streaming_with_cdict() {
    let mut r = Rng::new(26);
    let dicts: Vec<Vec<u8>> = vec![
        vec![],
        vec![1],
        text(100, 5),
        text(65536, 6),
        mixed(100_000, 7),
        random(70_000, 8),
    ];
    let samples = [text(3000, 1), mixed(150_000, 2), vec![]];
    for d in &dicts {
        let rd = f::CDict::new(d);
        let od = o::FCDict::new(d);
        for (si, data) in samples.iter().enumerate() {
            for _ in 0..16 {
                let p = random_prefs(&mut r, data.len());
                let plan = plan_random(data.len(), &mut r, 20_000, 8, 0);
                run_stream(
                    &format!("dict{} s{si}", d.len()),
                    data,
                    &p,
                    &plan,
                    &Cfg {
                        stable: r.below(2) == 0,
                        shrink: 0,
                    },
                    Some((&rd, &od)),
                );
            }
        }
    }
}

#[test]
fn compress_frame_using_cdict() {
    let mut r = Rng::new(27);
    let dicts: Vec<Vec<u8>> = vec![vec![], text(300, 5), text(65536, 6), mixed(100_000, 7)];
    let samples = [text(3000, 1), mixed(150_000, 2), vec![], random(2000, 3)];
    for d in &dicts {
        let rd = f::CDict::new(d);
        let od = o::FCDict::new(d);
        for data in &samples {
            for use_none in [false, true] {
                for _ in 0..16 {
                    let p = random_prefs(&mut r, data.len());
                    let op = conv_prefs(&p);
                    let bound = o::f_compress_frame_bound(data.len(), Some(&op));
                    let mut cb = vec![0u8; bound];
                    let mut rb = vec![0u8; bound];
                    let mut cc = o::FCctx::new();
                    let mut rc = f::Cctx::new(f::VERSION);
                    let a = cc.compress_frame_using_cdict(
                        &mut cb,
                        data,
                        if use_none { None } else { Some(&od) },
                        Some(&op),
                    );
                    let b = code(rc.compress_frame_using_cdict(
                        &mut rb,
                        data,
                        if use_none { None } else { Some(&rd) },
                        Some(&p),
                    ));
                    assert_eq!(a, b, "cdict frame {p:?}");
                    if !f::is_error(a) {
                        assert_eq!(cb[..a], rb[..b], "cdict frame bytes {p:?}");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Error paths and call-order misuse
// ---------------------------------------------------------------------------------------------

#[test]
fn invalid_preferences_and_misuse() {
    let data = text(5000, 3);
    let mut r = Rng::new(28);
    let mut cases: Vec<f::Preferences> = vec![];
    for field in 0..8 {
        for v in [1u32, 2, 3, 8, 9, 100, u32::MAX] {
            let mut p = f::Preferences::init();
            match field {
                0 => p.frame_info.block_size_id = v,
                1 => p.frame_info.block_mode = v,
                2 => p.frame_info.content_checksum_flag = v,
                3 => p.frame_info.block_checksum_flag = v,
                4 => p.frame_info.frame_type = v,
                5 => p.auto_flush = v,
                6 => p.favor_dec_speed = v,
                _ => p.compression_level = v as i32,
            }
            cases.push(p);
        }
    }
    let mut p = f::Preferences::init();
    p.frame_info.content_size = 12345; // mismatching content size
    cases.push(p);
    p.frame_info.content_size = 5000;
    cases.push(p);
    for p in &cases {
        if std::env::var("LZ4_DBG").is_ok() {
            eprintln!("case {p:?}");
        }
        frame_oneshot("invalid", &data, p, &[usize::MAX]);
        for ops in [
            vec![Op::Update(5000)],
            vec![Op::Update(2000), Op::Flush, Op::Update(3000)],
            vec![Op::Update(100)],
        ] {
            // DEVIATION (documented in lib.rs): with an invalid block_mode (> 1) the C code overwrites
            // its own dictionary inside the tmp buffer after a mid-stream flush; that memory
            // aliasing is not modelled, so only single-update plans are compared for such modes.
            if (p.frame_info.block_mode > 1 && ops.len() > 1)
                || p.frame_info.block_checksum_flag > 1
            {
                // (block_checksum_flag > 1: C makeBlock advances dst by flag*4 bytes and runs off the buffer)
                continue;
            }
            run_stream(
                "invalid",
                &data,
                p,
                &ops,
                &Cfg {
                    stable: false,
                    shrink: 0,
                },
                None,
            );
        }
        let _ = r.next();
    }
}

#[test]
fn call_order_misuse() {
    let mut r = Rng::new(29);
    let data = text(1000, 3);
    let p = f::Preferences::init();
    let op = conv_prefs(&p);
    let mut cb = vec![0u8; 100_000];
    let mut rb = vec![0u8; 100_000];
    // calls before compressBegin
    {
        let mut c = o::FCctx::new();
        let mut rr = f::Cctx::new(f::VERSION);
        assert_eq!(
            c.update(&mut cb, &data, None),
            code(rr.compress_update(&mut rb, &data, None))
        );
        assert_eq!(c.flush(&mut cb, None), code(rr.flush(&mut rb, None)));
        assert_eq!(c.end(&mut cb, None), code(rr.compress_end(&mut rb, None)));
    }
    // sequences: begin, update, end, then misuse; begin twice; tiny dst
    for _ in 0..40 {
        let mut c = o::FCctx::new();
        let mut rr = f::Cctx::new(f::VERSION);
        let pp = random_prefs(&mut r, data.len());
        let opp = conv_prefs(&pp);
        for round in 0..3 {
            let cap = [19usize, 100_000, 18, 7][r.below(4) as usize];
            let a = c.begin(&mut cb[..cap], Some(&opp));
            let b = code(rr.compress_begin(&mut rb[..cap], Some(&pp)));
            assert_eq!(a, b, "begin round {round} cap {cap}");
            for step in 0..5 {
                let k = r.below(5);
                let cap2 = [100_000usize, 10, 0, 300][r.below(4) as usize];
                let (x, y) = match k {
                    0 => (
                        c.update(&mut cb[..cap2], &data[..500], None),
                        code(rr.compress_update(&mut rb[..cap2], &data[..500], None)),
                    ),
                    1 => (
                        c.flush(&mut cb[..cap2], None),
                        code(rr.flush(&mut rb[..cap2], None)),
                    ),
                    2 => (
                        c.end(&mut cb[..cap2], None),
                        code(rr.compress_end(&mut rb[..cap2], None)),
                    ),
                    3 => (
                        c.uncompressed_update(&mut cb[..cap2], &data[..100], None),
                        code(rr.uncompressed_update(&mut rb[..cap2], &data[..100], None)),
                    ),
                    _ => (
                        c.update(&mut cb[..cap2], &[], None),
                        code(rr.compress_update(&mut rb[..cap2], &[], None)),
                    ),
                };
                assert_eq!(
                    x,
                    y,
                    "misuse round {round} step {step} kind {k} cap {cap2} ({} vs {})",
                    o::f_error_name(x),
                    o::f_error_name(y)
                );
                if f::is_error(x) {
                    break; // state undefined after an error (see run_stream)
                }
                assert_eq!(cb[..x], rb[..y], "misuse bytes");
            }
        }
    }
    let _ = op;
}
