//! Differential tests: compressed bytes of rs-bzip2 vs libbz2.so.1 (bzip2 1.0.8).

mod common;
use common::*;
use rs_bzip2 as rs;

const WFS: [i32; 3] = [0, 30, 250];

/// One-shot compare: identical bytes, status, counters; then decode round trip
/// (Rust normal + small mode) back to the input.
fn compare_one_shot(data: &[u8], bs: i32, wf: i32, name: &str) {
    let ctx = format!("{name} bs={bs} wf={wf}");
    let cap = data.len() + data.len() / 50 + 1000;
    let mut dc = vec![0u8; cap];
    let mut dr = vec![0u8; cap];
    let c = bzip2_oracle::c_buff_to_buff_compress(&mut dc, data, bs, 0, wf);
    let r = rs::buff_to_buff_compress(&mut dr, data, bs, 0, wf);
    assert_eq!(c, r, "[{ctx}] status/len");
    let n = r.unwrap();
    assert!(
        dc[..n] == dr[..n],
        "[{ctx}] compressed bytes differ (len {n})"
    );

    // also through the streaming entry point with one FINISH call
    let mut p = CPair::new(bs, wf, &ctx);
    let res = p.call(data, cap, rs::BZ_FINISH);
    assert_eq!(res.status, rs::BZ_STREAM_END);
    assert_eq!(p.out, dr[..n].to_vec());

    // round trip through the Rust decoder, both modes
    for small in [0, 1] {
        let mut out = vec![0u8; data.len() + 1];
        let m = rs::buff_to_buff_decompress(&mut out, &dr[..n], small, 0).expect("rust decode");
        assert!(out[..m] == *data, "[{ctx}] round trip small={small}");
    }
}

#[test]
fn core_corpus_all_block_sizes_and_work_factors() {
    let corpus = core_corpus();
    let jobs: Vec<(i32, i32)> = (1..=9)
        .flat_map(|bs| WFS.iter().map(move |&wf| (bs, wf)))
        .collect();
    std::thread::scope(|s| {
        let corpus = &corpus;
        let chunks: Vec<Vec<(i32, i32)>> = {
            let mut v: Vec<Vec<(i32, i32)>> = vec![Vec::new(); 8];
            for (i, j) in jobs.iter().enumerate() {
                v[i % 8].push(*j);
            }
            v
        };
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|jobs| {
                s.spawn(move || {
                    for (bs, wf) in jobs {
                        for (name, data) in corpus {
                            compare_one_shot(data, bs, wf, name);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}

#[test]
fn mixed_5mb_all_block_sizes_and_work_factors() {
    let data = mixed(5_000_000, 4242);
    assert_eq!(data.len(), 5_000_000);
    let jobs: Vec<(i32, i32)> = (1..=9)
        .flat_map(|bs| WFS.iter().map(move |&wf| (bs, wf)))
        .collect();
    std::thread::scope(|s| {
        let data = &data;
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let jobs = jobs.clone();
                s.spawn(move || {
                    for (i, (bs, wf)) in jobs.into_iter().enumerate() {
                        if i % 8 == t {
                            compare_one_shot(data, bs, wf, "mixed-5mb");
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}

#[test]
fn block_boundary_sizes() {
    // sizes 100000*k +-1 and the nblockMAX = 100000*k-19 boundary, for the
    // matching block size, block size 9 and block size 1.
    let mut jobs: Vec<(i32, i32, String, Vec<u8>)> = Vec::new();
    for k in 1..=9usize {
        for (name, data) in boundary_corpus(k) {
            for bs in [k as i32, 9, 1] {
                if bs == 9 && k == 9 || bs == 1 && k == 1 {
                    if bs != k as i32 {
                        continue;
                    }
                }
                for wf in WFS {
                    jobs.push((bs, wf, name.clone(), data.clone()));
                }
            }
        }
    }
    // dedupe (k,k) vs (9)/(1) repeats
    jobs.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    jobs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
    let jobs = std::sync::Mutex::new(jobs);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let job = jobs.lock().unwrap().pop();
                match job {
                    Some((bs, wf, name, data)) => compare_one_shot(&data, bs, wf, &name),
                    None => break,
                }
            });
        }
    });
}

#[test]
fn extra_work_factors_on_repetitive_data() {
    // work factors that force the fallback sorter on and off
    let sets: Vec<(&str, Vec<u8>)> = vec![
        ("period1000-300k", periodic(300_000, 1000, 9)),
        ("period37-250k", periodic(250_000, 37, 19)),
        ("ab-200k", periodic(200_000, 2, 7)),
        ("text-400k", text(400_000, 77)),
        ("runs-250k", runs(250_000, 10)),
    ];
    for (name, data) in &sets {
        for wf in [1, 2, 3, 4, 5, 10, 30, 60, 100, 101, 249, 250] {
            for bs in [1, 5, 9] {
                compare_one_shot(data, bs, wf, name);
            }
        }
    }
}

#[test]
fn param_validation_matches_c() {
    for bs in [-1, 0, 1, 9, 10] {
        for wf in [-1, 0, 30, 250, 251] {
            for vb in [-1, 0, 4, 5] {
                let c = bzip2_oracle::CCompressor::new(bs, vb, wf).map(|_| ());
                let r = rs::Compressor::new(bs, vb, wf).map(|_| ());
                // C CompressInit does not validate verbosity.
                assert_eq!(c, r, "bs={bs} wf={wf} vb={vb}");
                let mut a = [0u8; 64];
                let mut b = [0u8; 64];
                let c1 = bzip2_oracle::c_buff_to_buff_compress(&mut a, b"x", bs, vb, wf);
                let r1 = rs::buff_to_buff_compress(&mut b, b"x", bs, vb, wf);
                assert_eq!(c1, r1, "oneshot bs={bs} wf={wf} vb={vb}");
                if c1.is_ok() {
                    assert_eq!(a, b);
                }
            }
        }
    }
    assert_eq!(bzip2_oracle::c_version(), rs::version());
}

#[test]
fn one_shot_output_buffer_too_small() {
    let data = text(50_000, 5);
    let full = c_compress_all(&data, 5, 30);
    for len in [
        0usize,
        1,
        4,
        10,
        14,
        15,
        full.len() / 2,
        full.len() - 2,
        full.len() - 1,
        full.len(),
        full.len() + 1,
    ] {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        let c = bzip2_oracle::c_buff_to_buff_compress(&mut a, &data, 5, 0, 30);
        let r = rs::buff_to_buff_compress(&mut b, &data, 5, 0, 30);
        assert_eq!(c, r, "destLen={len}");
        if let Ok(n) = c {
            assert_eq!(a[..n], b[..n]);
        }
    }
}

#[test]
fn streaming_buffer_size_patterns() {
    let datasets: Vec<(&str, Vec<u8>)> = vec![
        ("text-60k", text(60_000, 11)),
        ("random-30k", random_bytes(30_000, 12)),
        ("mixed-250k", mixed(250_000, 13)),
        ("runs-80k", runs(80_000, 14)),
    ];
    let mut jobs = Vec::new();
    for (name, data) in &datasets {
        for bs in [1, 3, 9] {
            for wf in [0, 250] {
                for out_chunk in [1usize, 7, 4096, 1 << 20] {
                    for in_chunk in [1usize, 7, 4096, usize::MAX / 2] {
                        // a 1-byte output window on a big input is very slow in the C too
                        if (out_chunk == 1 || in_chunk == 1) && data.len() > 40_000 && bs != 1 {
                            continue;
                        }
                        jobs.push((name.to_string(), data.clone(), bs, wf, out_chunk, in_chunk));
                    }
                }
            }
        }
    }
    let jobs = std::sync::Mutex::new(jobs);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let job = jobs.lock().unwrap().pop();
                let Some((name, data, bs, wf, out_chunk, in_chunk)) = job else {
                    break;
                };
                let ctx = format!("{name} bs={bs} wf={wf} out={out_chunk} in={in_chunk}");
                let out = drive(&data, bs, wf, in_chunk, out_chunk, 0, false, 0, &ctx);
                // same bytes as the one-shot reference
                let reference = c_compress_all(&data, bs, wf);
                assert_eq!(out, reference, "[{ctx}] differs from one-shot");
            });
        }
    });
}

#[test]
fn streaming_flush_and_finish_patterns() {
    let datasets: Vec<(&str, Vec<u8>)> = vec![
        ("text-70k", text(70_000, 21)),
        ("mixed-230k", mixed(230_000, 22)),
        ("random-20k", random_bytes(20_000, 23)),
        ("small", b"abcabcabcabc".to_vec()),
        ("empty", vec![]),
        ("1byte", vec![5]),
    ];
    let mut jobs = Vec::new();
    for (name, data) in &datasets {
        for bs in [1, 2, 9] {
            for wf in [0, 30, 250] {
                for out_chunk in [1usize, 7, 4096, 1 << 20] {
                    for in_chunk in [1usize, 7, 1000, 4096, 50_000] {
                        for flush_every in [0usize, 1, 2, 5] {
                            for flush_with_input in [false, true] {
                                for finish_in in [0usize, 3, 4096, usize::MAX / 2] {
                                    if data.len() > 30_000 && (out_chunk == 1 || in_chunk == 1) {
                                        continue;
                                    }
                                    if data.len() > 30_000 && (bs == 2) && in_chunk < 1000 {
                                        continue;
                                    }
                                    if data.len() > 30_000 && wf != 30 {
                                        continue;
                                    }
                                    if flush_every == 0 && flush_with_input {
                                        continue;
                                    }
                                    jobs.push((
                                        name.to_string(),
                                        data.clone(),
                                        bs,
                                        wf,
                                        out_chunk,
                                        in_chunk,
                                        flush_every,
                                        flush_with_input,
                                        finish_in,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    eprintln!("flush/finish jobs: {}", jobs.len());
    let jobs = std::sync::Mutex::new(jobs);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let job = jobs.lock().unwrap().pop();
                let Some((name, data, bs, wf, oc, ic, fe, fwi, fin)) = job else { break };
                let ctx = format!("{name} bs={bs} wf={wf} out={oc} in={ic} flush_every={fe} fwi={fwi} finish_in={fin}");
                let out = drive(&data, bs, wf, ic, oc, fe, fwi, fin, &ctx);
                // every flush pattern still decodes to the input
                let mut dec = vec![0u8; data.len() + 1];
                let n = bzip2_oracle::c_buff_to_buff_decompress(&mut dec, &out, 0, 0).expect("C decodes it");
                assert_eq!(&dec[..n], &data[..], "[{ctx}] round trip");
            });
        }
    });
}

#[test]
fn random_action_sequences_including_illegal_ones() {
    // Random (action, input window, output window) streams, including illegal
    // action orders (RUN after FLUSH-pending, bad actions, changed avail_in,
    // use after STREAM_END).  Every call must agree.
    let data = mixed(120_000, 31);
    for seed in 0..400u64 {
        let mut rng = Rng::new(1000 + seed);
        let bs = 1 + rng.below(9) as i32;
        let wf = [0, 1, 30, 250][rng.below(4)];
        let ctx = format!("seed={seed} bs={bs} wf={wf}");
        let mut p = CPair::new(bs, wf, &ctx);
        let mut pos = 0usize;
        let mut ended = 0;
        for _ in 0..400 {
            let action = match rng.below(12) {
                0..=4 => rs::BZ_RUN,
                5..=7 => rs::BZ_FLUSH,
                8 | 9 => rs::BZ_FINISH,
                10 => 3,
                _ => -1,
            };
            let in_len = match rng.below(6) {
                0 => 0,
                1 => 1 + rng.below(8),
                2 => 1 + rng.below(1000),
                3 => 1 + rng.below(20_000),
                _ => rng.below(300),
            }
            .min(data.len() - pos);
            let out_len = match rng.below(5) {
                0 => 0,
                1 => 1 + rng.below(8),
                2 => 1 + rng.below(300),
                3 => 1 + rng.below(5000),
                _ => 1 + rng.below(70_000),
            };
            let r = p.call(&data[pos..pos + in_len], out_len, action);
            pos += r.consumed;
            if r.status == rs::BZ_STREAM_END {
                ended += 1;
                if ended > 3 {
                    break;
                }
            }
            if pos >= data.len() {
                pos = data.len() / 2; // keep feeding something
            }
        }
    }
}
