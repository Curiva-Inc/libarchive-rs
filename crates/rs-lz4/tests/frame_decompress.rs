//! LZ4F decompression differential tests (rs-lz4 vs liblz4.so.1 1.9.4).
mod common;
use common::*;
use lz4_oracle as o;
use rs_lz4::frame as f;

fn code(r: f::Result<usize>) -> usize {
    f::result_to_code(r)
}

#[derive(Clone, Copy, Debug)]
struct Pat {
    in_chunk: usize,
    out_cap: usize,
    skip_checksums: bool,
    /// decode into one contiguous output buffer with `stable_dst = 1`
    contiguous: bool,
}

const MAXC: usize = usize::MAX;

/// Drive both decoders over `input` with the same call pattern and compare every call.
/// Returns the concatenated output when no error occurred (and both agreed).
fn run_dec(label: &str, input: &[u8], pat: Pat, dict: Option<&[u8]>) -> (Option<Vec<u8>>, usize) {
    let mut c = o::FDctx::new();
    let mut r = f::Dctx::new(f::VERSION);
    let dopts_c = o::DecompressOptions {
        stable_dst: pat.contiguous as u32,
        skip_checksums: pat.skip_checksums as u32,
        reserved1: 0,
        reserved0: 0,
    };
    let dopts_r = f::DecompressOptions {
        stable_dst: pat.contiguous as u32,
        skip_checksums: pat.skip_checksums as u32,
    };
    let use_opts = pat.skip_checksums || pat.contiguous;
    let mut pos = 0usize;
    let mut out: Vec<u8> = Vec::new();
    let mut stall = 0;
    let mut calls = 0usize;
    // contiguous mode: a single big output buffer, each call gets the next window
    let big_cap = if pat.contiguous {
        input.len().saturating_mul(260).clamp(1 << 16, 1 << 26) + (16 << 20)
    } else {
        0
    };
    let mut big_c = vec![0u8; if pat.contiguous { big_cap } else { 0 }];
    let mut big_r = vec![0u8; if pat.contiguous { big_cap } else { 0 }];
    let mut first = true;
    loop {
        calls += 1;
        assert!(calls < 3_000_000, "{label}: runaway");
        let end = if pat.in_chunk == MAXC {
            input.len()
        } else {
            (pos + pat.in_chunk).min(input.len())
        };
        let src = &input[pos..end];
        let cap = if pat.out_cap == MAXC {
            1 << 20
        } else {
            pat.out_cap
        };
        let (a, b);
        let mut cb;
        let mut rb;
        if pat.contiguous {
            let w = cap.min(big_cap - out.len());
            let at = out.len();
            cb = Vec::new();
            rb = Vec::new();
            let (rc_, sc_, dc_) = c.decompress(&mut big_c[at..at + w], src, Some(&dopts_c));
            let rr_ = r.decompress(&mut big_r[at..at + w], src, Some(&dopts_r));
            a = (rc_, sc_, dc_);
            b = rr_;
            if !f::is_error(rc_) && f::is_error(code(b.hint)) {
                panic!("{label} {pat:?}: C ok but port error");
            }
            if !f::is_error(rc_) {
                assert_eq!(
                    big_c[at..at + dc_],
                    big_r[at..at + b.dst_written],
                    "{label} {pat:?}: call {calls} output bytes (contiguous)"
                );
                cb = big_c[at..at + dc_].to_vec();
                rb = big_r[at..at + b.dst_written].to_vec();
            }
        } else {
            cb = vec![0u8; cap];
            rb = vec![0u8; cap];
            let opts_c = if use_opts { Some(&dopts_c) } else { None };
            let opts_r = if use_opts { Some(&dopts_r) } else { None };
            let (rc_, sc_, dc_) = match dict {
                Some(d) if first => c.decompress_using_dict(&mut cb, src, d, opts_c),
                _ => c.decompress(&mut cb, src, opts_c),
            };
            let rr_ = match dict {
                Some(d) if first => r.decompress_using_dict(&mut rb, src, d, opts_r),
                _ => r.decompress(&mut rb, src, opts_r),
            };
            a = (rc_, sc_, dc_);
            b = rr_;
        }
        first = false;
        let hint_c = a.0;
        let hint_r = code(b.hint);
        assert_eq!(
            hint_c,
            hint_r,
            "{label} {pat:?}: call {calls} at in-pos {pos}: hint/error ({} vs {})",
            o::f_error_name(hint_c),
            o::f_error_name(hint_r)
        );
        if f::is_error(hint_c) {
            return (None, calls);
        }
        assert_eq!(
            a.1, b.src_consumed,
            "{label} {pat:?}: call {calls}: src consumed"
        );
        assert_eq!(
            a.2, b.dst_written,
            "{label} {pat:?}: call {calls}: dst written"
        );
        if !pat.contiguous {
            assert_eq!(
                cb[..a.2],
                rb[..b.dst_written],
                "{label} {pat:?}: call {calls}: output bytes"
            );
        }
        out.extend_from_slice(&cb[..a.2]);
        pos += a.1;
        if pos >= input.len() && a.2 == 0 {
            return (Some(out), calls);
        }
        if a.1 == 0 && a.2 == 0 {
            stall += 1;
            if stall > 3 {
                return (Some(out), calls);
            }
        } else {
            stall = 0;
        }
        if hint_c == 0 && pos >= input.len() && a.2 < cap {
            return (Some(out), calls);
        }
    }
}

fn pats_small() -> Vec<Pat> {
    let mut v = vec![];
    for (i, o_) in [
        (MAXC, MAXC),
        (MAXC, 1),
        (MAXC, 7),
        (MAXC, 4096),
        (1, MAXC),
        (1, 1),
        (3, 100),
        (4096, 4096),
        (100_000, 65537),
        (17, 3),
    ] {
        v.push(Pat {
            in_chunk: i,
            out_cap: o_,
            skip_checksums: false,
            contiguous: false,
        });
    }
    v.push(Pat {
        in_chunk: MAXC,
        out_cap: MAXC,
        skip_checksums: true,
        contiguous: false,
    });
    v.push(Pat {
        in_chunk: 5,
        out_cap: 11,
        skip_checksums: true,
        contiguous: false,
    });
    v.push(Pat {
        in_chunk: MAXC,
        out_cap: 300,
        skip_checksums: false,
        contiguous: true,
    });
    v.push(Pat {
        in_chunk: 1000,
        out_cap: 70_000,
        skip_checksums: false,
        contiguous: true,
    });
    v
}

fn pats_big() -> Vec<Pat> {
    let mut v = vec![];
    for (i, o_) in [
        (MAXC, MAXC),
        (MAXC, 1000),
        (4096, 4096),
        (100_000, 65537),
        (777, 9999),
    ] {
        v.push(Pat {
            in_chunk: i,
            out_cap: o_,
            skip_checksums: false,
            contiguous: false,
        });
    }
    v.push(Pat {
        in_chunk: MAXC,
        out_cap: MAXC,
        skip_checksums: true,
        contiguous: false,
    });
    v.push(Pat {
        in_chunk: 50_000,
        out_cap: 123_457,
        skip_checksums: false,
        contiguous: true,
    });
    v
}

fn make_frame(data: &[u8], p: &f::Preferences) -> Vec<u8> {
    let op = conv_prefs(p);
    let bound = o::f_compress_frame_bound(data.len(), Some(&op));
    let mut b = vec![0u8; bound];
    let n = o::f_compress_frame(&mut b, data, Some(&op));
    assert!(!f::is_error(n));
    b.truncate(n);
    b
}

fn skippable(n: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![];
    v.extend_from_slice(&(0x184D_2A50u32 + n).to_le_bytes());
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A set of valid streams (data, frame bytes) covering the preference space.
fn valid_streams(seed: u64, count: usize, max_len: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut r = Rng::new(seed);
    let mut v = vec![];
    for i in 0..count {
        let len = match r.below(6) {
            0 => 0,
            1 => 1 + r.below(30) as usize,
            _ => r.below(max_len as u64) as usize,
        };
        let data = match r.below(4) {
            0 => text(len, r.next()),
            1 => random(len, r.next()),
            2 => runs(len, r.next()),
            _ => mixed(len, r.next()),
        };
        let p = random_prefs(&mut r, len);
        let mut frame = make_frame(&data, &p);
        let mut expect = data.clone();
        // optionally concatenate more frames / skippable frames
        if i % 5 == 0 {
            let d2 = text(1 + r.below(500) as usize, r.next());
            let p2 = random_prefs(&mut r, d2.len());
            frame.extend(skippable(
                r.below(16) as u32,
                &random(r.below(40) as usize, r.next()),
            ));
            frame.extend(make_frame(&d2, &p2));
            expect.extend(&d2);
        }
        v.push((expect, frame));
    }
    v
}

#[test]
fn header_size_and_frame_info() {
    let streams = valid_streams(1, 80, 3000);
    for (si, (_d, fr)) in streams.iter().enumerate() {
        for n in 0..fr.len().min(30) {
            let a = o::f_header_size(&fr[..n]);
            let b = code(f::header_size(&fr[..n]));
            assert_eq!(a, b, "header_size stream {si} len {n}");
        }
        // getFrameInfo with various amounts of input
        for n in [0usize, 4, 5, 6, 7, 8, 10, 15, 19, 20, fr.len()] {
            let n = n.min(fr.len());
            let mut c = o::FDctx::new();
            let mut r = f::Dctx::new(f::VERSION);
            let (cr, cn, ci) = c.get_frame_info(&fr[..n]);
            let (rn, rr, ri) = r.get_frame_info(&fr[..n]);
            assert_eq!(cr, code(rr), "get_frame_info stream {si} n {n}: ret");
            if !f::is_error(cr) {
                assert_eq!(cn, rn, "get_frame_info consumed");
                assert_eq!(
                    conv_finfo(&ci),
                    ri.expect("info"),
                    "get_frame_info info stream {si}"
                );
            }
        }
    }
    // mutated headers
    let mut rng = Rng::new(2);
    for (si, (_d, fr)) in streams.iter().enumerate() {
        for _ in 0..50 {
            let mut m = fr.clone();
            if m.len() < 8 {
                continue;
            }
            let k = 1 + rng.below(3);
            for _ in 0..k {
                let i = rng.below(m.len().min(19) as u64) as usize;
                m[i] = rng.next() as u8;
            }
            let mut c = o::FDctx::new();
            let mut r = f::Dctx::new(f::VERSION);
            let (cr, cn, ci) = c.get_frame_info(&m);
            let (rn, rr, ri) = r.get_frame_info(&m);
            assert_eq!(
                cr,
                code(rr),
                "mut get_frame_info stream {si}: {} vs {}",
                o::f_error_name(cr),
                o::f_error_name(code(rr))
            );
            if !f::is_error(cr) {
                assert_eq!(cn, rn);
                assert_eq!(conv_finfo(&ci), ri.expect("info"));
            }
            assert_eq!(o::f_header_size(&m), code(f::header_size(&m)));
        }
    }
}

#[test]
fn valid_streams_all_patterns() {
    for (si, (data, frame)) in valid_streams(3, 90, 40_000).into_iter().enumerate() {
        for pat in pats_small() {
            if pat.in_chunk == 1 && pat.out_cap == 1 && frame.len() > 3000 {
                continue;
            }
            let (out, _) = run_dec(&format!("valid#{si}"), &frame, pat, None);
            let out = out.unwrap_or_else(|| panic!("valid#{si} {pat:?}: unexpected error"));
            // skip_checksums streams still decode to the same bytes
            assert_eq!(out, data, "valid#{si} {pat:?}: decoded data");
        }
    }
}

#[test]
fn valid_big_streams() {
    let mut r = Rng::new(4);
    let datas = [
        mixed(3_000_000, 5),
        text(1_200_000, 6),
        random(300_000, 7),
        runs(5_000_000, 8),
    ];
    for (di, data) in datas.iter().enumerate() {
        for _ in 0..3 {
            let p = random_prefs(&mut r, data.len());
            let frame = make_frame(data, &p);
            for pat in pats_big() {
                let (out, _) = run_dec(&format!("big#{di}"), &frame, pat, None);
                assert_eq!(out.expect("no error"), *data, "big#{di} {pat:?} {p:?}");
            }
        }
    }
}

#[test]
fn dictionary_frames() {
    let mut r = Rng::new(5);
    let dicts: Vec<Vec<u8>> = vec![vec![], text(100, 1), text(65536, 2), mixed(100_000, 3)];
    for d in &dicts {
        let od = o::FCDict::new(d);
        for data in [text(3000, 4), mixed(150_000, 5), vec![]] {
            for _ in 0..6 {
                let p = random_prefs(&mut r, data.len());
                let op = conv_prefs(&p);
                let bound = o::f_compress_frame_bound(data.len(), Some(&op));
                let mut b = vec![0u8; bound];
                let mut cc = o::FCctx::new();
                let n = cc.compress_frame_using_cdict(&mut b, &data, Some(&od), Some(&op));
                assert!(!f::is_error(n));
                let frame = &b[..n];
                for pat in [
                    Pat {
                        in_chunk: MAXC,
                        out_cap: MAXC,
                        skip_checksums: false,
                        contiguous: false,
                    },
                    Pat {
                        in_chunk: 1000,
                        out_cap: 333,
                        skip_checksums: false,
                        contiguous: false,
                    },
                ] {
                    let (out, _) = run_dec("dict", frame, pat, Some(d));
                    assert_eq!(out.expect("no error"), data, "dict decode");
                    // wrong / missing dictionary: whatever happens must be identical
                    let _ = run_dec("dict-missing", frame, pat, None);
                    let _ = run_dec("dict-wrong", frame, pat, Some(&d[d.len() / 2..]));
                }
            }
        }
    }
}

fn mutate_stream(frame: &[u8], r: &mut Rng) -> Vec<u8> {
    let mut m = frame.to_vec();
    match r.below(8) {
        0 => {
            // truncate
            if !m.is_empty() {
                let n = r.below(m.len() as u64) as usize;
                m.truncate(n);
            }
        }
        1 => {
            // header-targeted byte changes
            let k = 1 + r.below(3);
            for _ in 0..k {
                if m.is_empty() {
                    break;
                }
                let i = r.below(m.len().min(20) as u64) as usize;
                m[i] = r.next() as u8;
            }
        }
        2 => {
            // flip bits anywhere
            let k = 1 + r.below(4);
            for _ in 0..k {
                if m.is_empty() {
                    break;
                }
                let i = r.below(m.len() as u64) as usize;
                m[i] ^= 1 << r.below(8);
            }
        }
        3 => {
            // set random bytes anywhere
            let k = 1 + r.below(6);
            for _ in 0..k {
                if m.is_empty() {
                    break;
                }
                let i = r.below(m.len() as u64) as usize;
                m[i] = r.next() as u8;
            }
        }
        4 => {
            // delete a range
            if m.len() > 2 {
                let i = r.below(m.len() as u64 - 1) as usize;
                let l = 1 + r.below(8) as usize;
                let e = (i + l).min(m.len());
                m.drain(i..e);
            }
        }
        5 => {
            // insert random bytes
            let i = r.below(m.len() as u64 + 1) as usize;
            let ins = random(1 + r.below(8) as usize, r.next());
            for (k, b) in ins.into_iter().enumerate() {
                m.insert(i + k, b);
            }
        }
        6 => {
            // corrupt a block size field / make it huge: bytes 7.. are the first block header
            if m.len() > 12 {
                let base = if m[4] & 8 != 0 { 15 } else { 7 } + if m[4] & 1 != 0 { 4 } else { 0 };
                if base + 4 <= m.len() {
                    let v = [0xFFu8, 0x7F, 0x00, 0x80, 0x01, 0xFF][r.below(6) as usize];
                    let j = base + r.below(4) as usize;
                    m[j] = v;
                }
            }
        }
        _ => {
            // append junk / another magic
            let j = random(1 + r.below(30) as usize, r.next());
            m.extend(j);
        }
    }
    m
}

fn random_pat(r: &mut Rng) -> Pat {
    let in_chunk = [MAXC, 1, 2, 5, 13, 64, 1000][r.below(7) as usize];
    let out_cap = [MAXC, 1, 3, 17, 100, 4096, 70_000][r.below(7) as usize];
    Pat {
        in_chunk,
        out_cap,
        skip_checksums: r.below(6) == 0,
        contiguous: r.below(10) == 0,
    }
}

#[test]
fn truncated_streams_every_prefix() {
    for (si, (_d, frame)) in valid_streams(6, 24, 600).into_iter().enumerate() {
        for n in 0..frame.len() {
            for pat in [
                Pat {
                    in_chunk: MAXC,
                    out_cap: MAXC,
                    skip_checksums: false,
                    contiguous: false,
                },
                Pat {
                    in_chunk: MAXC,
                    out_cap: 1,
                    skip_checksums: false,
                    contiguous: false,
                },
                Pat {
                    in_chunk: 3,
                    out_cap: 5,
                    skip_checksums: false,
                    contiguous: false,
                },
            ] {
                let _ = run_dec(&format!("trunc#{si}/{n}"), &frame[..n], pat, None);
            }
        }
    }
}

#[test]
fn mutated_streams_2000_per_sample() {
    let samples = valid_streams(7, 12, 6000);
    let mut total = 0usize;
    let mut errors = 0usize;
    for (si, (_d, frame)) in samples.iter().enumerate() {
        let mut r = Rng::new(1000 + si as u64);
        for k in 0..2000 {
            let m = mutate_stream(frame, &mut r);
            let pat = random_pat(&mut r);
            let (out, _) = run_dec(&format!("mut#{si}/{k}"), &m, pat, None);
            total += 1;
            if out.is_none() {
                errors += 1;
            }
        }
    }
    println!("mutated streams: {total}, of which {errors} ended in an error code");
    assert!(errors > total / 10, "mutation too weak");
}

#[test]
fn garbage_and_tiny_buffers() {
    let mut r = Rng::new(8);
    for k in 0..3000 {
        let n = r.below(120) as usize;
        let mut g = random(n, r.next());
        match r.below(4) {
            0 => {}
            1 => {
                if g.len() >= 4 {
                    g[..4].copy_from_slice(&0x184D_2204u32.to_le_bytes());
                }
            }
            2 => {
                if g.len() >= 8 {
                    g[..4].copy_from_slice(&(0x184D_2A50u32 + r.below(16) as u32).to_le_bytes());
                    g[4..8].copy_from_slice(&(r.below(100) as u32).to_le_bytes());
                }
            }
            _ => {
                // valid-looking header with the right checksum, garbage blocks
                let mut h = vec![
                    0x04,
                    0x22,
                    0x4D,
                    0x18,
                    0x60 | (r.below(16) as u8 & 0x1C),
                    (4 + r.below(4) as u8) << 4,
                ];
                let hc = (rs_lz4::xxh32::xxh32(&h[4..], 0) >> 8) as u8;
                h.push(hc);
                h.extend(g);
                g = h;
            }
        }
        let pat = random_pat(&mut r);
        let _ = run_dec(&format!("garbage#{k}"), &g, pat, None);
    }
    // legacy magic and other non-frame data
    for magic in [0x184C_2102u32, 0x184D_2203, 0x184D_2A4F, 0x184D_2A60, 0] {
        let mut v = magic.to_le_bytes().to_vec();
        v.extend(random(20, magic as u64));
        let _ = run_dec(
            "magic",
            &v,
            Pat {
                in_chunk: MAXC,
                out_cap: MAXC,
                skip_checksums: false,
                contiguous: false,
            },
            None,
        );
    }
    // skippable frames of assorted sizes (incl. huge declared size with little data)
    for sz in [0u32, 1, 7, 100, 70_000, 0xFFFF_FFFF] {
        let mut v = skippable(3, &[]);
        v[4..8].copy_from_slice(&sz.to_le_bytes());
        v.extend(random(sz.min(70_000) as usize, 9));
        for pat in pats_small() {
            let _ = run_dec("skippable", &v, pat, None);
        }
    }
}

#[test]
fn crafted_headers() {
    // Every FLG/BD combination with a correct header checksum, then a small block stream.
    let mut r = Rng::new(9);
    for flg in 0..=255u32 {
        for bd in [0x00u32, 0x40, 0x50, 0x60, 0x70, 0x30, 0x80, 0x71, 0x4F] {
            let mut h = vec![0x04u8, 0x22, 0x4D, 0x18, flg as u8, bd as u8];
            if flg & 8 != 0 {
                h.extend(100u64.to_le_bytes());
            }
            if flg & 1 != 0 {
                h.extend(0xABCDu32.to_le_bytes());
            }
            let hc = (rs_lz4::xxh32::xxh32(&h[4..], 0) >> 8) as u8;
            h.push(if r.below(10) == 0 { hc ^ 1 } else { hc });
            // one uncompressed block "hello" + end mark
            h.extend((5u32 | 0x8000_0000).to_le_bytes());
            h.extend(b"hello");
            if flg & 0x10 != 0 {
                h.extend(rs_lz4::xxh32::xxh32(b"hello", 0).to_le_bytes());
            }
            h.extend(0u32.to_le_bytes());
            if flg & 4 != 0 {
                h.extend(rs_lz4::xxh32::xxh32(b"hello", 0).to_le_bytes());
            }
            for pat in [
                Pat {
                    in_chunk: MAXC,
                    out_cap: MAXC,
                    skip_checksums: false,
                    contiguous: false,
                },
                Pat {
                    in_chunk: 1,
                    out_cap: 2,
                    skip_checksums: false,
                    contiguous: false,
                },
            ] {
                let _ = run_dec(&format!("crafted flg={flg:#x} bd={bd:#x}"), &h, pat, None);
            }
        }
    }
}

#[test]
fn reset_and_reuse() {
    let mut r = Rng::new(10);
    let streams = valid_streams(11, 30, 3000);
    let mut c = o::FDctx::new();
    let mut d = f::Dctx::new(f::VERSION);
    let mut cb = vec![0u8; 1 << 17];
    let mut rb = vec![0u8; 1 << 17];
    for (_data, frame) in &streams {
        // partial decode of a mutated stream, then reset, then full decode of the valid one
        let m = mutate_stream(frame, &mut r);
        let cut = r.below(m.len() as u64 + 1) as usize;
        let a = c.decompress(&mut cb, &m[..cut], None);
        let b = d.decompress(&mut rb, &m[..cut], None);
        assert_eq!(a.0, code(b.hint));
        c.reset();
        d.reset();
        let a = c.decompress(&mut cb, frame, None);
        let b = d.decompress(&mut rb, frame, None);
        assert_eq!(a.0, code(b.hint));
        if !f::is_error(a.0) {
            assert_eq!((a.1, a.2), (b.src_consumed, b.dst_written));
            assert_eq!(cb[..a.2], rb[..b.dst_written]);
        }
    }
    // decode several frames in a row on one context without reset (frame boundary reuse)
    let mut c = o::FDctx::new();
    let mut d = f::Dctx::new(f::VERSION);
    for (_data, frame) in &streams {
        let a = c.decompress(&mut cb, frame, None);
        let b = d.decompress(&mut rb, frame, None);
        assert_eq!(a.0, code(b.hint), "reuse");
        if !f::is_error(a.0) {
            assert_eq!((a.1, a.2), (b.src_consumed, b.dst_written));
            assert_eq!(cb[..a.2], rb[..b.dst_written]);
        } else {
            c.reset();
            d.reset();
        }
    }
}
