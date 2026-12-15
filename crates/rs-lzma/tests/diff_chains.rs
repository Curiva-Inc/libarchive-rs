mod common;
use common::*;
use lzma_oracle as o;

const UNLIMITED: u64 = u64::MAX;

fn chains() -> Vec<(String, Vec<o::Spec>)> {
    let mut v = Vec::new();
    for id in BCJ_IDS {
        v.push((format!("bcj{id:x}"), vec![bcj(id), lz2(3)]));
    }
    for dist in [1u32, 2, 3, 4, 7, 16, 255, 256] {
        v.push((
            format!("delta{dist}"),
            vec![o::Spec::Delta { dist }, lz2(2)],
        ));
    }
    for id in BCJ_IDS {
        v.push((
            format!("delta4+bcj{id:x}"),
            vec![o::Spec::Delta { dist: 4 }, bcj(id), lz2(1)],
        ));
        v.push((
            format!("bcj{id:x}+delta2"),
            vec![bcj(id), o::Spec::Delta { dist: 2 }, lz2(4)],
        ));
    }
    v.push((
        "bcj-delta-bcj".into(),
        vec![bcj(0x04), o::Spec::Delta { dist: 8 }, bcj(0x07), lz2(0)],
    ));
    v
}

#[test]
fn xz_with_every_bcj_and_delta_chain() {
    for (name, chain) in chains() {
        for (pname, data) in payloads(12_000, 11)
            .into_iter()
            .filter(|(n, _)| ["x86", "risc", "table", "text", "empty"].contains(n))
        {
            for check in [CRC32, CRC64, SHA256] {
                let c = o::Chain::new(&chain);
                let xz = o::stream_encode(&c, check, &data);
                for &(ic, oc) in &[(0usize, 0usize), (1, 1), (7, 7), (4096, 4096), (13, 0)] {
                    compare(
                        &format!("chain-{name}-{pname}-c{check}"),
                        o_stream_dec(UNLIMITED, 0),
                        rs_stream_dec(UNLIMITED, 0),
                        &xz,
                        ic,
                        oc,
                        1 << 22,
                    );
                }
            }
        }
    }
}

#[test]
fn raw_with_every_chain() {
    let mut all = chains();
    all.push(("lzma1".into(), vec![lz1(6)]));
    all.push((
        "delta+lzma1".into(),
        vec![o::Spec::Delta { dist: 3 }, lz1(2)],
    ));
    all.push(("x86+lzma1".into(), vec![bcj(4), lz1(0)]));
    all.push(("lzma2-p9".into(), vec![lz2(9)]));
    for (name, chain) in all {
        for (pname, data) in payloads(10_000, 21) {
            let c = o::Chain::new(&chain);
            let raw = o::raw_encode(&c, &data);
            for &(ic, oc) in &SCHEDULES {
                compare(
                    &format!("raw-{name}-{pname}"),
                    o_raw_dec(chain.clone()),
                    rs_raw_dec(chain.clone()),
                    &raw,
                    ic,
                    oc,
                    1 << 22,
                );
            }
        }
    }
}

#[test]
fn bcj_start_offsets() {
    for id in BCJ_IDS {
        for off in [
            0u32,
            1,
            2,
            3,
            4,
            8,
            16,
            32,
            0x1000,
            0x10001,
            0xFFFF_FFF0,
            0xFFFF_FFFF,
        ] {
            let spec = vec![
                o::Spec::Bcj {
                    id,
                    start_offset: off,
                },
                lz2(1),
            ];
            let data = if id == 4 {
                x86_sample(9000, off as u64 + 3)
            } else {
                risc_sample(9000, off as u64 + 5)
            };
            // encoder may reject unaligned offsets: skip those for data generation but still compare init errors
            let c = o::Chain::new(&spec);
            // SAFETY: valid chain
            let enc_ok = unsafe { o::lzma_raw_encoder_memusage(c.ptr()) } != u64::MAX;
            let mut ok_probe = o::Decoder::raw(o::Chain::new(&spec)).is_ok();
            let _ = &mut ok_probe;
            if enc_ok && ok_probe {
                let raw = o::raw_encode(&c, &data);
                for &(ic, oc) in &SCHEDULES[..4] {
                    compare(
                        &format!("bcjoff-{id:x}-{off:x}"),
                        o_raw_dec(spec.clone()),
                        rs_raw_dec(spec.clone()),
                        &raw,
                        ic,
                        oc,
                        1 << 22,
                    );
                }
            } else {
                compare(
                    &format!("bcjoff-init-{id:x}-{off:x}"),
                    o_raw_dec(spec.clone()),
                    rs_raw_dec(spec.clone()),
                    &[0u8; 8],
                    0,
                    0,
                    100,
                );
            }
        }
    }
}

#[test]
fn invalid_chains_report_same_errors() {
    use o::Spec;
    let lzma_bad_lc = Spec::Lzma {
        id: 0x4000000000000001,
        preset: 6,
        dict_size: None,
        lc_lp_pb: Some((4, 1, 2)),
    };
    let cases: Vec<Vec<Spec>> = vec![
        vec![lz2(6), bcj(4)],                         // lzma not last
        vec![bcj(4)],                                 // no lzma
        vec![bcj(4), bcj(5), bcj(6), bcj(7), lz2(1)], // 5 filters
        vec![lz2(1), lz2(1)],                         // two lzma
        vec![lzma_bad_lc.clone()],                    // invalid lc+lp
        vec![Spec::Delta { dist: 0 }, lz2(1)],        // delta dist 0
        vec![Spec::Delta { dist: 257 }, lz2(1)],      // dist too large
        vec![Spec::Lzma {
            id: 0x21,
            preset: 1,
            dict_size: Some(0),
            lc_lp_pb: None,
        }],
        vec![Spec::Lzma {
            id: 0x21,
            preset: 1,
            dict_size: Some(1),
            lc_lp_pb: None,
        }],
        vec![Spec::Lzma {
            id: 0x21,
            preset: 1,
            dict_size: Some(u32::MAX),
            lc_lp_pb: None,
        }],
        vec![Spec::Lzma {
            id: 0x21,
            preset: 1,
            dict_size: None,
            lc_lp_pb: Some((9, 9, 9)),
        }],
        vec![
            Spec::Bcj {
                id: 0x04,
                start_offset: 3,
            },
            lz2(1),
        ],
        vec![
            Spec::Bcj {
                id: 0x07,
                start_offset: 3,
            },
            lz2(1),
        ],
        vec![
            Spec::Bcj {
                id: 0x06,
                start_offset: 8,
            },
            lz2(1),
        ],
    ];
    for (i, chain) in cases.into_iter().enumerate() {
        let a = o::Decoder::raw(o::Chain::new(&chain)).map(|_| ());
        let mut s = rs_lzma::common::stream::Stream::new();
        let r = s.raw_decoder(&rs_chain(&chain));
        let b = if r == rs_lzma::common::types::Ret::Ok {
            Ok(())
        } else {
            Err(r as i32)
        };
        assert_eq!(a, b, "case {i}");
        let c = o::Chain::new(&chain);
        let ma = o::raw_decoder_memusage(&c);
        let mb = rs_lzma::dec::lzma_raw_decoder_memusage(&rs_chain(&chain));
        assert_eq!(ma, mb, "memusage case {i}");
    }
}

#[test]
fn memusage_matches_for_many_options() {
    for dict in [
        0u32,
        1,
        4095,
        4096,
        4097,
        5000,
        65536,
        1 << 20,
        (1 << 20) + 17,
        1 << 26,
        u32::MAX,
    ] {
        for (lc, lp, pb) in [
            (3u32, 0u32, 2u32),
            (0, 0, 0),
            (4, 0, 4),
            (0, 4, 1),
            (2, 2, 3),
        ] {
            for id in [0x21u64, 0x4000000000000001] {
                let spec = vec![o::Spec::Lzma {
                    id,
                    preset: 6,
                    dict_size: Some(dict),
                    lc_lp_pb: Some((lc, lp, pb)),
                }];
                let ma = o::raw_decoder_memusage(&o::Chain::new(&spec));
                let mb = rs_lzma::dec::lzma_raw_decoder_memusage(&rs_chain(&spec));
                assert_eq!(ma, mb, "dict={dict} lc={lc} lp={lp} pb={pb} id={id:x}");
            }
        }
    }
    for preset in 0..=11u32 {
        for p in [preset, preset | 0x8000_0000] {
            // SAFETY: plain query
            let a = unsafe { o::lzma_easy_decoder_memusage(p) };
            assert_eq!(
                a,
                rs_lzma::dec::lzma_easy_decoder_memusage(p),
                "easy memusage preset {p:x}"
            );
        }
    }
}

#[test]
fn small_dictionaries_wrap_around() {
    let data = wrap_payload(250_000, 5);
    for dict in [4096u32, 4097, 4111, 5000, 8192, 65536, 100_000] {
        for (name, specs) in [
            (
                "lzma1",
                vec![o::Spec::Lzma {
                    id: 0x4000000000000001,
                    preset: 6,
                    dict_size: Some(dict),
                    lc_lp_pb: None,
                }],
            ),
            (
                "lzma2",
                vec![o::Spec::Lzma {
                    id: 0x21,
                    preset: 4,
                    dict_size: Some(dict),
                    lc_lp_pb: None,
                }],
            ),
            (
                "lzma1-lc0lp2pb0",
                vec![o::Spec::Lzma {
                    id: 0x4000000000000001,
                    preset: 3,
                    dict_size: Some(dict),
                    lc_lp_pb: Some((0, 2, 0)),
                }],
            ),
            (
                "lzma2-lc4pb4",
                vec![o::Spec::Lzma {
                    id: 0x21,
                    preset: 2,
                    dict_size: Some(dict),
                    lc_lp_pb: Some((4, 0, 4)),
                }],
            ),
        ] {
            let raw = o::raw_encode(&o::Chain::new(&specs), &data);
            for &(ic, oc) in &[(0usize, 0usize), (1, 4096), (4096, 7), (7, 1000), (0, 1)] {
                if oc == 1 && dict > 8192 {
                    continue;
                }
                compare(
                    &format!("wrap-{name}-d{dict}"),
                    o_raw_dec(specs.clone()),
                    rs_raw_dec(specs.clone()),
                    &raw,
                    ic,
                    oc,
                    1 << 22,
                );
            }
            // and through the .xz container (LZMA2 only) and .lzma container (LZMA1 only)
            if specs[0].clone() != lz2(0) {
                if let o::Spec::Lzma { id: 0x21, .. } = &specs[0] {
                    let c = o::Chain::new(&specs);
                    let xz = o::stream_encode(&c, 4, &data[..120_000]);
                    compare(
                        &format!("wrap-xz-{name}-d{dict}"),
                        o_stream_dec(u64::MAX, 0),
                        rs_stream_dec(u64::MAX, 0),
                        &xz,
                        4096,
                        4096,
                        1 << 22,
                    );
                }
            }
        }
        let a = o::alone_encode(4, Some(dict), &data[..150_000]);
        compare(
            &format!("wrap-alone-d{dict}"),
            o_alone_dec(u64::MAX),
            rs_alone_dec(u64::MAX),
            &a,
            0,
            0,
            1 << 22,
        );
        compare(
            &format!("wrap-alone-d{dict}-b"),
            o_alone_dec(u64::MAX),
            rs_alone_dec(u64::MAX),
            &a,
            7,
            4096,
            1 << 22,
        );
    }
}

#[test]
fn preset_dictionaries() {
    let dict = text_sample(10_000, 77);
    let data = {
        let mut d = text_sample(30_000, 78);
        d.extend_from_slice(&dict[3000..7000]);
        d.extend_from_slice(&dict[..2000]);
        d
    };
    for id in [0x4000000000000001u64, 0x21] {
        for dsize in [None, Some(4096u32), Some(6000), Some(1 << 20)] {
            for preset in [0u32, 3, 6] {
                let specs = vec![o::Spec::LzmaDict {
                    id,
                    preset,
                    dict_size: dsize,
                    dict: dict.clone(),
                }];
                let raw = o::raw_encode(&o::Chain::new(&specs), &data);
                for &(ic, oc) in &SCHEDULES[..6] {
                    compare(
                        &format!("presetdict-{id:x}-{dsize:?}-p{preset}"),
                        o_raw_dec(specs.clone()),
                        rs_raw_dec(specs.clone()),
                        &raw,
                        ic,
                        oc,
                        1 << 22,
                    );
                }
                // decoding without the dictionary must also match (typically data error)
                let nodict = vec![o::Spec::Lzma {
                    id,
                    preset,
                    dict_size: dsize,
                    lc_lp_pb: None,
                }];
                compare(
                    &format!("nodict-{id:x}-{dsize:?}-p{preset}"),
                    o_raw_dec(nodict.clone()),
                    rs_raw_dec(nodict),
                    &raw,
                    0,
                    0,
                    1 << 22,
                );
            }
        }
    }
}
