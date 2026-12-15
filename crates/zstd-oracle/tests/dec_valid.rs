//! Differential tests on valid frames produced by the oracle compressor.
mod common;
use common::*;
use zstd_oracle::safe::{compress, train_dict, CParams};
use zstd_oracle::*;

fn samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", vec![]),
        ("one", vec![42]),
        ("tiny", b"hello hello hello hello".to_vec()),
        ("text200k", gen_text(200_000, 11)),
        ("binary70k", gen_binary(70_000, 12)),
        ("skewed150k", gen_skewed(150_000, 13)),
        ("records120k", gen_records(120_000, 14)),
        ("zeros300k", gen_zeros(300_000)),
        ("mixed400k", gen_mixed(400_000, 15)),
    ]
}

fn check_all(name: &str, c: &[u8], plain: &[u8], dict: Option<&[u8]>, cfg: &Cfg) {
    info_compare(c).unwrap_or_else(|e| panic!("{name}: info: {e}"));
    for cap in [plain.len(), plain.len() + 1, plain.len() + 300_000] {
        if cfg.dict_is_none() {
            oneshot_compare(c, cap, dict).unwrap_or_else(|e| panic!("{name} cap={cap}: {e}"));
        }
    }
    if !plain.is_empty() {
        for cap in [plain.len() - 1, plain.len() / 2, 0] {
            oneshot_compare(c, cap, dict).unwrap_or_else(|e| panic!("{name} short cap={cap}: {e}"));
        }
    }
    let small = plain.len() <= 20_000;
    let sizes: &[(usize, usize)] = if small {
        &[
            (1, 1),
            (7, 7),
            (1, 4096),
            (4096, 1),
            (4096, 4096),
            (131072, 131072),
            (7, 131072),
        ]
    } else {
        &[
            (4096, 4096),
            (131072, 131072),
            (7, 131072),
            (131072, 7),
            (1, 131072),
            (131072, 1),
        ]
    };
    for &(i, o) in sizes {
        // very small chunks on large inputs would take too long; cap total calls
        if (i == 1 || o == 1) && plain.len() > 20_000 && c.len() > 20_000 {
            continue;
        }
        let s = stream_compare(cfg, c, i, o, plain.len())
            .unwrap_or_else(|e| panic!("{name} in={i} out={o}: {e}"));
        assert_eq!(s.produced, plain, "{name} in={i} out={o}: output mismatch");
    }
}

impl Cfg {
    fn dict_is_none(&self) -> bool {
        matches!(self.dict, DictMode::None)
    }
}

#[test]
fn all_levels_all_samples() {
    let mut n = 0;
    for (name, data) in samples() {
        for level in -5..=22 {
            if level >= 20 && data.len() > 250_000 {
                continue;
            }
            let c = compress(
                &data,
                &CParams {
                    level,
                    ..Default::default()
                },
            );
            check_all(&format!("{name}@{level}"), &c, &data, None, &Cfg::default());
            n += 1;
        }
    }
    eprintln!("levels: {n} compressed frames verified");
}

#[test]
fn frame_flag_combinations() {
    for (name, data) in samples() {
        for (content_size, checksum) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            for level in [1, 7, 15] {
                let c = compress(
                    &data,
                    &CParams {
                        level,
                        params: vec![
                            (ZSTD_c_contentSizeFlag, content_size),
                            (ZSTD_c_checksumFlag, checksum),
                        ],
                        ..Default::default()
                    },
                );
                check_all(
                    &format!("{name} cs={content_size} ck={checksum} L{level}"),
                    &c,
                    &data,
                    None,
                    &Cfg::default(),
                );
            }
        }
    }
}

#[test]
fn wrong_checksum_and_ignore() {
    let data = gen_text(60_000, 21);
    let mut c = compress(
        &data,
        &CParams {
            level: 3,
            params: vec![(ZSTD_c_checksumFlag, 1)],
            ..Default::default()
        },
    );
    let n = c.len();
    c[n - 1] ^= 0x5A;
    oneshot_compare(&c, data.len(), None).unwrap();
    let r = oracle_plain(&c, data.len()).0;
    assert_eq!(error_name(r), "Restored data doesn't match checksum");
    for cfg in [
        Cfg::default(),
        Cfg {
            force_ignore_checksum: true,
            ..Default::default()
        },
    ] {
        for (i, o) in [(4096, 4096), (7, 131072), (131072, 131072)] {
            stream_compare(&cfg, &c, i, o, data.len()).unwrap_or_else(|e| panic!("{e}"));
        }
    }
    // ignoring the checksum must succeed in one-shot too
    let mut d = ODecW::new();
    let mut out = vec![0u8; data.len()];
    assert_eq!(d.set_param(ZSTD_d_forceIgnoreChecksum, 1), 0);
    assert_eq!(d.decompress_dctx(&mut out, &c), data.len());
}
use zstd_oracle::safe::Dec as ODecW;

#[test]
fn long_distance_and_window_variants() {
    let data = gen_far_repeats(6_000_000, 31);
    for params in [
        vec![
            (ZSTD_c_enableLongDistanceMatching, 1),
            (ZSTD_c_windowLog, 27),
        ],
        vec![
            (ZSTD_c_enableLongDistanceMatching, 1),
            (ZSTD_c_windowLog, 25),
            (ZSTD_c_ldmHashLog, 20),
        ],
        vec![(ZSTD_c_windowLog, 26)],
        vec![(ZSTD_c_windowLog, 10)],
        vec![(ZSTD_c_windowLog, 17), (ZSTD_c_strategy, 9)],
        vec![
            (ZSTD_c_windowLog, 22),
            (ZSTD_c_checksumFlag, 1),
            (ZSTD_c_enableLongDistanceMatching, 1),
        ],
    ] {
        for level in [3, 12] {
            let c = compress(
                &data,
                &CParams {
                    level,
                    params: params.clone(),
                    ..Default::default()
                },
            );
            let name = format!("far {params:?} L{level}");
            info_compare(&c).unwrap();
            oneshot_compare(&c, data.len(), None).unwrap_or_else(|e| panic!("{name}: {e}"));
            oneshot_compare(&c, data.len() + 300_000, None)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            for (i, o) in [(131072, 131072), (4096, 4096), (7, 131072)] {
                let s = stream_compare(&Cfg::default(), &c, i, o, data.len())
                    .unwrap_or_else(|e| panic!("{name} {i}/{o}: {e}"));
                assert_eq!(s.produced, data, "{name}");
            }
        }
    }
}

#[test]
fn window_limit_enforced() {
    let data = gen_far_repeats(3_000_000, 32);
    let c = compress(
        &data,
        &CParams {
            level: 3,
            params: vec![(ZSTD_c_windowLog, 24), (ZSTD_c_contentSizeFlag, 0)],
            ..Default::default()
        },
    );
    for wl in [10, 17, 23, 24, 25, 27, 31] {
        let cfg = Cfg {
            window_log_max: Some(wl),
            ..Default::default()
        };
        let r = stream_compare(&cfg, &c, 131072, 131072, data.len())
            .unwrap_or_else(|e| panic!("wlmax {wl}: {e}"));
        if wl >= 24 {
            assert_eq!(r.produced, data);
        }
    }
    for sz in [1usize << 10, 1 << 23, 1 << 24, (1 << 24) + 1, 1 << 30] {
        let cfg = Cfg {
            max_window_size: Some(sz),
            ..Default::default()
        };
        stream_compare(&cfg, &c, 4096, 4096, data.len())
            .unwrap_or_else(|e| panic!("maxwin {sz}: {e}"));
    }
    // out-of-range parameter rejection must match
    for w in [9, 32, 100] {
        let _ = Pair::new(&Cfg {
            window_log_max: Some(w),
            ..Default::default()
        });
    }
}

#[test]
fn stable_out_buffer() {
    for (name, data) in samples() {
        if data.is_empty() {
            continue;
        }
        let c = compress(
            &data,
            &CParams {
                level: 5,
                ..Default::default()
            },
        );
        let cfg = Cfg {
            stable_out: true,
            ..Default::default()
        };
        for (i, o) in [(4096, 0), (7, 0), (131072, 0)] {
            let s = stream_compare(&cfg, &c, i, o, data.len())
                .unwrap_or_else(|e| panic!("stable {name} {i}: {e}"));
            assert_eq!(s.produced, data, "stable {name}");
        }
        // a stable buffer that is too small
        let cfg_small = Cfg {
            stable_out: true,
            ..Default::default()
        };
        let _ = stream_compare(&cfg_small, &c, 4096, 0, data.len().saturating_sub(1))
            .unwrap_or_else(|e| panic!("stable-small {name}: {e}"));
    }
}

#[test]
fn magicless_format() {
    for (name, data) in samples() {
        for level in [1, 6] {
            let c = compress(
                &data,
                &CParams {
                    level,
                    params: vec![(ZSTD_c_format, 1), (ZSTD_c_checksumFlag, 1)],
                    ..Default::default()
                },
            );
            let cfg = Cfg {
                format_magicless: true,
                ..Default::default()
            };
            for (i, o) in [(4096, 4096), (7, 131072), (131072, 131072), (1, 1)] {
                if (i == 1) && data.len() > 20_000 {
                    continue;
                }
                let s = stream_compare(&cfg, &c, i, o, data.len())
                    .unwrap_or_else(|e| panic!("magicless {name} {i}/{o}: {e}"));
                assert_eq!(s.produced, data, "magicless {name}");
            }
            // a magicless frame given to the standard decoder is garbage
            stream_compare(&Cfg::default(), &c, 4096, 4096, data.len()).unwrap();
            oneshot_compare(&c, data.len(), None).unwrap();
        }
    }
}

#[test]
fn multi_frame_and_skippable() {
    let a = gen_text(30_000, 41);
    let b = gen_binary(9_000, 42);
    let cc = gen_records(50_000, 43);
    let ca = compress(
        &a,
        &CParams {
            level: 3,
            ..Default::default()
        },
    );
    let cb = compress(
        &b,
        &CParams {
            level: 1,
            params: vec![(ZSTD_c_checksumFlag, 1)],
            ..Default::default()
        },
    );
    let cc_ = compress(
        &cc,
        &CParams {
            level: 9,
            params: vec![(ZSTD_c_contentSizeFlag, 0)],
            ..Default::default()
        },
    );
    let empty = compress(
        &[],
        &CParams {
            level: 3,
            ..Default::default()
        },
    );
    let sk0 = skippable_frame(0, b"");
    let sk5 = skippable_frame(5, b"some user data");
    let sk15 = skippable_frame(15, &gen_binary(70_000, 44));
    #[allow(clippy::type_complexity)]
    let layouts: Vec<(&str, Vec<&[u8]>, Vec<u8>)> = vec![
        (
            "a+b+c",
            vec![&ca, &cb, &cc_],
            [a.clone(), b.clone(), cc.clone()].concat(),
        ),
        ("sk+a", vec![&sk5, &ca], a.clone()),
        (
            "a+sk+b",
            vec![&ca, &sk15, &cb],
            [a.clone(), b.clone()].concat(),
        ),
        (
            "a+b+sk",
            vec![&ca, &cb, &sk0],
            [a.clone(), b.clone()].concat(),
        ),
        ("only sk", vec![&sk5], vec![]),
        ("empty+a+empty", vec![&empty, &ca, &empty], a.clone()),
        ("sk+sk+sk", vec![&sk0, &sk5, &sk15], vec![]),
        (
            "c+sk0+c",
            vec![&cc_, &sk0, &cc_],
            [cc.clone(), cc.clone()].concat(),
        ),
    ];
    for (name, parts, plain) in layouts {
        let src: Vec<u8> = parts.concat();
        info_compare(&src).unwrap_or_else(|e| panic!("{name}: {e}"));
        for cap in [plain.len(), plain.len() + 1, plain.len() + 300_000] {
            oneshot_compare(&src, cap, None).unwrap_or_else(|e| panic!("{name} cap={cap}: {e}"));
        }
        if !plain.is_empty() {
            for cap in [plain.len() - 1, plain.len() / 2] {
                oneshot_compare(&src, cap, None)
                    .unwrap_or_else(|e| panic!("{name} cap={cap}: {e}"));
            }
        }
        for (i, o) in [
            (1, 1),
            (7, 7),
            (4096, 4096),
            (131072, 131072),
            (7, 131072),
            (131072, 7),
            (65537, 3),
        ] {
            if (i == 1 || o == 1) && src.len() > 200_000 {
                continue;
            }
            let s = stream_compare(&Cfg::default(), &src, i, o, plain.len())
                .unwrap_or_else(|e| panic!("{name} {i}/{o}: {e}"));
            assert_eq!(s.produced, plain, "{name} {i}/{o}");
        }
        // trailing garbage / truncation behaviour
        let mut g = src.clone();
        g.extend_from_slice(b"\x01\x02garbage");
        oneshot_compare(&g, plain.len() + 100, None)
            .unwrap_or_else(|e| panic!("{name}+garbage: {e}"));
        stream_compare(&Cfg::default(), &g, 4096, 4096, plain.len())
            .unwrap_or_else(|e| panic!("{name}+garbage stream: {e}"));
        let t = &src[..src.len() - 1];
        oneshot_compare(t, plain.len() + 100, None).unwrap_or_else(|e| panic!("{name}-trunc: {e}"));
        stream_compare(&Cfg::default(), t, 4096, 4096, plain.len())
            .unwrap_or_else(|e| panic!("{name}-trunc stream: {e}"));
    }
}

#[test]
fn prefix_truncation_info_and_streams() {
    // every prefix of a small frame: exact hints, error codes, header-size reporting
    let data = gen_text(3000, 51);
    for params in [
        vec![],
        vec![(ZSTD_c_checksumFlag, 1)],
        vec![(ZSTD_c_contentSizeFlag, 0)],
    ] {
        let c = compress(
            &data,
            &CParams {
                level: 3,
                params,
                ..Default::default()
            },
        );
        for n in 0..=c.len() {
            info_compare(&c[..n]).unwrap_or_else(|e| panic!("prefix {n}: {e}"));
            oneshot_compare(&c[..n], data.len() + 8, None)
                .unwrap_or_else(|e| panic!("prefix {n}: {e}"));
            stream_compare(&Cfg::default(), &c[..n], 4096, 4096, data.len())
                .unwrap_or_else(|e| panic!("prefix {n} stream: {e}"));
        }
    }
}

fn dict_samples(seed: u64) -> Vec<Vec<u8>> {
    (0..200)
        .map(|i| gen_records(700 + (i % 7) * 100, seed + i as u64 * 7))
        .collect()
}

#[test]
fn zstd_format_dictionaries() {
    for (dname, samples, cap) in [
        ("records", dict_samples(60), 8_000usize),
        (
            "text",
            (0..300).map(|i| gen_text(1000, 100 + i)).collect(),
            16_000,
        ),
    ] {
        let dict =
            train_dict(&samples, cap).unwrap_or_else(|| panic!("{dname}: dict training failed"));
        assert_eq!(&dict[..4], &[0x37, 0xA4, 0x30, 0xEC]);
        let targets: Vec<Vec<u8>> = vec![
            samples[3].clone(),
            samples[10].clone(),
            if dname == "records" {
                gen_records(150_000, 777)
            } else {
                gen_text(150_000, 778)
            },
        ];
        for data in targets {
            for level in [-3, 1, 3, 6, 12, 19] {
                for dict_id_flag in [1, 0] {
                    let c = compress(
                        &data,
                        &CParams {
                            level,
                            params: vec![
                                (ZSTD_c_dictIDFlag, dict_id_flag),
                                (ZSTD_c_checksumFlag, 1),
                            ],
                            dict: Some(dict.clone()),
                            ..Default::default()
                        },
                    );
                    let name = format!("{dname} L{level} id={dict_id_flag} len={}", data.len());
                    info_compare(&c).unwrap();
                    for cap in [data.len(), data.len() + 300_000] {
                        oneshot_compare(&c, cap, Some(&dict))
                            .unwrap_or_else(|e| panic!("{name}: {e}"));
                    }
                    for mode in [DictMode::Load(dict.clone()), DictMode::DDict(dict.clone())] {
                        for (i, o) in [(4096, 4096), (7, 131072), (131072, 131072), (131072, 3)] {
                            let cfg = Cfg {
                                dict: mode.clone(),
                                ..Default::default()
                            };
                            let s =
                                stream_compare(&cfg, &c, i, o, data.len()).unwrap_or_else(|e| {
                                    panic!(
                                        "{name} {mode:?} {i}/{o}: {e}",
                                        mode = std::mem::discriminant(&mode)
                                    )
                                });
                            if dict_id_flag == 1 || true {
                                assert_eq!(s.produced, data, "{name}");
                            }
                        }
                    }
                    // wrong / missing dictionary
                    oneshot_compare(&c, data.len(), None)
                        .unwrap_or_else(|e| panic!("{name} nodict: {e}"));
                    let other = train_dict(&samples[..100], cap / 2).unwrap();
                    oneshot_compare(&c, data.len(), Some(&other))
                        .unwrap_or_else(|e| panic!("{name} wrongdict: {e}"));
                    stream_compare(
                        &Cfg {
                            dict: DictMode::Load(other.clone()),
                            ..Default::default()
                        },
                        &c,
                        4096,
                        4096,
                        data.len(),
                    )
                    .unwrap_or_else(|e| panic!("{name} wrongdict stream: {e}"));
                    stream_compare(&Cfg::default(), &c, 4096, 4096, data.len())
                        .unwrap_or_else(|e| panic!("{name} nodict stream: {e}"));
                }
            }
        }
    }
}

#[test]
fn raw_content_dictionaries_and_prefix() {
    let dict = gen_text(30_000, 71);
    let data = [
        gen_text(10_000, 71),
        gen_text(100_000, 72),
        gen_binary(2000, 73),
    ]
    .concat();
    // raw-content dictionary: text that partially matches the data
    let raw_dict = [dict.clone(), data[..5000].to_vec()].concat();
    for level in [1, 5, 11, 18] {
        let c = compress(
            &data,
            &CParams {
                level,
                dict: Some(raw_dict.clone()),
                ..Default::default()
            },
        );
        let name = format!("raw L{level}");
        oneshot_compare(&c, data.len(), Some(&raw_dict)).unwrap_or_else(|e| panic!("{name}: {e}"));
        for mode in [
            DictMode::Load(raw_dict.clone()),
            DictMode::DDict(raw_dict.clone()),
        ] {
            for (i, o) in [(4096, 4096), (131072, 131072), (7, 7)] {
                if i == 7 && c.len() > 50_000 {
                    continue;
                }
                let cfg = Cfg {
                    dict: mode.clone(),
                    ..Default::default()
                };
                let s = stream_compare(&cfg, &c, i, o, data.len())
                    .unwrap_or_else(|e| panic!("{name} {i}/{o}: {e}"));
                assert_eq!(s.produced, data);
            }
        }
        // prefix (single-use raw-content dictionary)
        let cp = compress(
            &data,
            &CParams {
                level,
                prefix: Some(raw_dict.clone()),
                ..Default::default()
            },
        );
        let cfg = Cfg {
            dict: DictMode::Prefix(raw_dict.clone()),
            ..Default::default()
        };
        for (i, o) in [(4096, 4096), (131072, 131072)] {
            let s = stream_compare(&cfg, &cp, i, o, data.len())
                .unwrap_or_else(|e| panic!("prefix {name} {i}/{o}: {e}"));
            assert_eq!(s.produced, data);
        }
        // wrong prefix
        let cfg = Cfg {
            dict: DictMode::Prefix(gen_text(1000, 5)),
            ..Default::default()
        };
        stream_compare(&cfg, &cp, 4096, 4096, data.len()).unwrap();
    }
}

#[test]
fn dictionary_reuse_across_frames_and_sessions() {
    let samples = dict_samples(80);
    let dict = train_dict(&samples, 6_000).unwrap();
    let frames: Vec<(Vec<u8>, Vec<u8>)> = (0..6)
        .map(|i| {
            let d = gen_records(8000 + i * 3000, 900 + i as u64);
            let c = compress(
                &d,
                &CParams {
                    level: 3,
                    dict: Some(dict.clone()),
                    ..Default::default()
                },
            );
            (d, c)
        })
        .collect();
    let concat: Vec<u8> = frames.iter().flat_map(|f| f.1.clone()).collect();
    let plain: Vec<u8> = frames.iter().flat_map(|f| f.0.clone()).collect();
    for mode in [DictMode::Load(dict.clone()), DictMode::DDict(dict.clone())] {
        let cfg = Cfg {
            dict: mode,
            ..Default::default()
        };
        // a single decoder object used for many frames and multiple sessions
        let mut p = Pair::new(&cfg);
        for round in 0..3 {
            for (d, c) in &frames {
                p.reset_session();
                let mut got = Vec::new();
                let mut in_pos = 0;
                loop {
                    let ((r, ip, op, oo), (mr, mip, mop, mo)) = p.stream_both(2048, 0, c, in_pos);
                    assert_eq!((r, ip, op), (mr, mip, mop), "round {round}");
                    assert_eq!(oo[..op], mo[..mop]);
                    got.extend_from_slice(&oo[..op]);
                    in_pos = ip;
                    if r == 0 {
                        break;
                    }
                    assert!(!rs_zstd::common::error::is_error(r));
                }
                assert_eq!(&got, d);
            }
        }
        let s = stream_compare(&cfg, &concat, 4096, 4096, plain.len()).unwrap();
        assert_eq!(s.produced, plain);
        stream_compare(&cfg, &concat, 131072, 131072, plain.len()).unwrap();
    }
}
