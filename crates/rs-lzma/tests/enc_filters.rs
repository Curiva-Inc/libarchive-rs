//! Filter chains (BCJ, delta, LZMA1/2), memusage and property encoding vs liblzma 5.4.5.
#[path = "enc_corpus.rs"]
mod corpus;
#[path = "enc_oracle.rs"]
mod oracle;

use rs_lzma::common::presets::lzma_lzma_preset;
use rs_lzma::common::*;
use rs_lzma::enc::filter::*;

fn preset(p: u32) -> LzmaOptions {
    let mut o = LzmaOptions::default();
    assert!(!lzma_lzma_preset(&mut o, p));
    o
}

fn rust_raw(chain: &[Filter], input: &[u8]) -> Result<Vec<u8>, Ret> {
    let mut enc = lzma_raw_encoder_init(chain)?;
    let mut out = vec![0u8; input.len() + input.len() / 8 + 4096];
    let mut ip = 0;
    let mut op = 0;
    let r = enc.code(input, &mut ip, &mut out, &mut op, Action::Finish);
    assert_eq!(r, Ret::StreamEnd);
    assert_eq!(ip, input.len());
    out.truncate(op);
    Ok(out)
}

fn bcj(id: u64, off: u32) -> Filter {
    Filter {
        id,
        options: FilterOptions::Bcj(BcjOptions { start_offset: off }),
    }
}
fn bcj_none(id: u64) -> Filter {
    Filter {
        id,
        options: FilterOptions::None,
    }
}
fn delta(dist: u32) -> Filter {
    Filter {
        id: LZMA_FILTER_DELTA,
        options: FilterOptions::Delta(DeltaOptions {
            delta_type: 0,
            dist,
        }),
    }
}
fn lzma2(p: u32) -> Filter {
    Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::Lzma(preset(p)),
    }
}
fn lzma1(p: u32) -> Filter {
    Filter {
        id: LZMA_FILTER_LZMA1,
        options: FilterOptions::Lzma(preset(p)),
    }
}

fn check_chain(name: &str, chain: &[Filter], data: &[u8]) {
    let want = oracle::raw_buffer_encode(chain, data, data.len() * 2 + 8192).unwrap();
    let got = rust_raw(chain, data).unwrap();
    assert!(
        got == want,
        "chain {name}: mismatch ({} vs {} bytes)",
        got.len(),
        want.len()
    );
}

const BCJ_IDS: [(u64, &str, u32); 7] = [
    (LZMA_FILTER_X86, "x86", 1),
    (LZMA_FILTER_POWERPC, "ppc", 4),
    (LZMA_FILTER_IA64, "ia64", 16),
    (LZMA_FILTER_ARM, "arm", 4),
    (LZMA_FILTER_ARMTHUMB, "armthumb", 2),
    (LZMA_FILTER_ARM64, "arm64", 4),
    (LZMA_FILTER_SPARC, "sparc", 4),
];

#[test]
fn bcj_filters() {
    let inputs: Vec<(String, Vec<u8>)> = vec![
        ("exe-300k".into(), corpus::exe_like(300_000, 3)),
        ("exe-70001".into(), corpus::exe_like(70_001, 4)),
        ("empty".into(), vec![]),
        ("3b".into(), vec![0xE8, 1, 2]),
        ("text".into(), corpus::text(50_000, 9)),
        ("mixed".into(), corpus::mixed(500_000, 10)),
        ("exe-17".into(), corpus::exe_like(17, 5)),
    ];
    for (id, nm, align) in BCJ_IDS {
        for (iname, d) in &inputs {
            for p in [0u32, 3, 6] {
                check_chain(
                    &format!("{nm}+lzma2/{p}/{iname}"),
                    &[bcj_none(id), lzma2(p)],
                    d,
                );
                check_chain(
                    &format!("{nm}(0)+lzma2/{p}/{iname}"),
                    &[bcj(id, 0), lzma2(p)],
                    d,
                );
                check_chain(
                    &format!("{nm}+lzma1/{p}/{iname}"),
                    &[bcj_none(id), lzma1(p)],
                    d,
                );
                check_chain(
                    &format!("{nm}(off)+lzma2/{p}/{iname}"),
                    &[bcj(id, align * 1000), lzma2(p)],
                    d,
                );
            }
        }
    }
}

#[test]
fn delta_and_combined_chains() {
    let inputs: Vec<(String, Vec<u8>)> = vec![
        ("exe".into(), corpus::exe_like(200_000, 21)),
        ("text".into(), corpus::text(120_000, 22)),
        ("mixed".into(), corpus::mixed(400_000, 23)),
        ("empty".into(), vec![]),
        ("1".into(), vec![9]),
        ("rand".into(), corpus::random_bytes(80_000, 24)),
    ];
    for (iname, d) in &inputs {
        for dist in [1u32, 2, 3, 4, 16, 255, 256] {
            check_chain(
                &format!("delta{dist}+lzma2/{iname}"),
                &[delta(dist), lzma2(6)],
                d,
            );
            check_chain(
                &format!("delta{dist}+lzma1/{iname}"),
                &[delta(dist), lzma1(1)],
                d,
            );
        }
        check_chain(
            &format!("x86+delta+lzma2/{iname}"),
            &[bcj_none(LZMA_FILTER_X86), delta(4), lzma2(4)],
            d,
        );
        check_chain(
            &format!("delta+arm+lzma2/{iname}"),
            &[delta(2), bcj_none(LZMA_FILTER_ARM), lzma2(2)],
            d,
        );
        check_chain(
            &format!("4filters/{iname}"),
            &[
                bcj_none(LZMA_FILTER_ARM64),
                delta(8),
                bcj(LZMA_FILTER_SPARC, 4),
                lzma2(5),
            ],
            d,
        );
        check_chain(
            &format!("sparc+ppc+ia64+lzma2/{iname}"),
            &[
                bcj_none(LZMA_FILTER_SPARC),
                bcj_none(LZMA_FILTER_POWERPC),
                bcj_none(LZMA_FILTER_IA64),
                lzma2(1),
            ],
            d,
        );
    }
}

#[test]
fn memusage_matches() {
    let mut chains: Vec<Vec<Filter>> = Vec::new();
    for p in 0..=9u32 {
        for ext in [0, LZMA_PRESET_EXTREME] {
            chains.push(vec![lzma2(p | ext)]);
            chains.push(vec![lzma1(p | ext)]);
        }
    }
    chains.push(vec![delta(4), lzma2(6)]);
    chains.push(vec![bcj_none(LZMA_FILTER_X86), lzma2(6)]);
    chains.push(vec![
        bcj_none(LZMA_FILTER_X86),
        delta(1),
        bcj_none(LZMA_FILTER_ARM),
        lzma2(3),
    ]);
    for mf in [
        MatchFinder::Hc3,
        MatchFinder::Hc4,
        MatchFinder::Bt2,
        MatchFinder::Bt3,
        MatchFinder::Bt4,
    ] {
        for dict in [4096u32, 65535, 1 << 20, (1 << 24) + 3] {
            for nice in [2u32, 5, 273] {
                for mode in [Mode::Fast, Mode::Normal] {
                    let mut o = preset(6);
                    o.mf = mf;
                    o.dict_size = dict;
                    o.nice_len = nice;
                    o.mode = mode;
                    chains.push(vec![Filter {
                        id: LZMA_FILTER_LZMA2,
                        options: FilterOptions::Lzma(o.clone()),
                    }]);
                    chains.push(vec![Filter {
                        id: LZMA_FILTER_LZMA1,
                        options: FilterOptions::Lzma(o),
                    }]);
                }
            }
        }
    }
    for c in &chains {
        let oc = oracle::OracleChain::new(c);
        // SAFETY: valid NULL-id terminated filter array.
        let want = unsafe { oracle::lzma_raw_encoder_memusage(oc.filters.as_ptr()) };
        assert_eq!(
            lzma_raw_encoder_memusage(c),
            want,
            "chain {:?}",
            c.iter().map(|f| f.id).collect::<Vec<_>>()
        );
    }
    // invalid chains
    let bad: Vec<Vec<Filter>> = vec![
        vec![],
        vec![bcj_none(LZMA_FILTER_X86)],
        vec![lzma2(1), lzma2(1)],
        vec![delta(0), lzma2(1)],
        vec![delta(257), lzma2(1)],
        vec![Filter {
            id: 0x1234,
            options: FilterOptions::None,
        }],
        vec![bcj_none(LZMA_FILTER_X86); 5],
    ];
    for c in &bad {
        let oc = oracle::OracleChain::new(c);
        let want = unsafe { oracle::lzma_raw_encoder_memusage(oc.filters.as_ptr()) };
        assert_eq!(lzma_raw_encoder_memusage(c), want);
    }
}

#[test]
fn properties_match() {
    let mut fs: Vec<Filter> = vec![delta(1), delta(77), delta(256)];
    for p in 0..=9u32 {
        fs.push(lzma1(p));
        fs.push(lzma2(p));
    }
    for d in [
        4096u32,
        4097,
        5000,
        1 << 20,
        (1 << 20) + 1,
        3 << 19,
        (1 << 30) + 1,
        1 << 31,
        u32::MAX,
        0,
    ] {
        let mut o = preset(6);
        o.dict_size = d;
        fs.push(Filter {
            id: LZMA_FILTER_LZMA2,
            options: FilterOptions::Lzma(o.clone()),
        });
        fs.push(Filter {
            id: LZMA_FILTER_LZMA1,
            options: FilterOptions::Lzma(o),
        });
    }
    for (id, _, _) in BCJ_IDS {
        fs.push(bcj_none(id));
        fs.push(bcj(id, 0));
        fs.push(bcj(id, 16));
    }
    for f in &fs {
        let oc = oracle::OracleChain::new(std::slice::from_ref(f));
        let mut want_size = 0u32;
        let r = unsafe { oracle::lzma_properties_size(&mut want_size, oc.filters.as_ptr()) };
        assert_eq!(r, 0);
        assert_eq!(lzma_properties_size(f), Ok(want_size));
        let mut want = vec![0u8; want_size as usize + 8];
        let r = unsafe { oracle::lzma_properties_encode(oc.filters.as_ptr(), want.as_mut_ptr()) };
        let mut got = vec![0u8; want_size as usize + 8];
        let rr = lzma_properties_encode(f, &mut got);
        assert_eq!(rr as i32, r, "props ret for filter {:#x}", f.id);
        if r == 0 {
            assert_eq!(got[..want_size as usize], want[..want_size as usize]);
        }
    }
}
