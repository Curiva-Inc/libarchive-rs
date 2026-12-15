//! Raw LZMA1 / LZMA2 encoders vs liblzma 5.4.5 (`lzma_raw_buffer_encode`).
#[path = "enc_corpus.rs"]
mod corpus;
#[path = "enc_oracle.rs"]
mod oracle;

use rs_lzma::common::*;
use rs_lzma::enc::lzma::lzma_lzma_encoder_init;
use rs_lzma::enc::lzma2::lzma_lzma2_encoder_init;

fn rust_encode(id: u64, opts: &LzmaOptions, input: &[u8]) -> Vec<u8> {
    let mut enc = if id == LZMA_FILTER_LZMA2 {
        lzma_lzma2_encoder_init(opts, None).unwrap()
    } else {
        lzma_lzma_encoder_init(opts, None).unwrap()
    };
    let mut out = vec![0u8; input.len() + input.len() / 8 + 1024];
    let mut ip = 0;
    let mut op = 0;
    let r = enc.code(input, &mut ip, &mut out, &mut op, Action::Finish);
    assert_eq!(r, Ret::StreamEnd);
    assert_eq!(ip, input.len());
    out.truncate(op);
    out
}

fn preset(p: u32) -> LzmaOptions {
    let mut o = LzmaOptions::default();
    assert!(!rs_lzma::common::presets::lzma_lzma_preset(&mut o, p));
    o
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    let n = a.len().min(b.len());
    for i in 0..n {
        if a[i] != b[i] {
            return Some(i);
        }
    }
    if a.len() != b.len() {
        Some(n)
    } else {
        None
    }
}

fn check(id: u64, opts: &LzmaOptions, name: &str, data: &[u8], label: &str) {
    let chain = [Filter {
        id,
        options: FilterOptions::Lzma(opts.clone()),
    }];
    let want = oracle::raw_buffer_encode(&chain, data, data.len() * 2 + 4096).unwrap();
    let got = rust_encode(id, opts, data);
    if got != want {
        panic!(
            "MISMATCH {label} id={id:#x} input={name} ({} bytes): got {} bytes, want {} bytes, first diff at {:?}",
            data.len(),
            got.len(),
            want.len(),
            first_diff(&got, &want)
        );
    }
}

fn run_preset(p: u32, id: u64, big: bool) {
    let o = preset(p);
    let label = format!("preset {p}");
    for (name, data) in corpus::corpus(big) {
        check(id, &o, &name, &data, &label);
    }
}

macro_rules! preset_tests {
    ($($name:ident: $p:expr),* $(,)?) => {$(
        #[test]
        fn $name() {
            run_preset($p, LZMA_FILTER_LZMA2, false);
            run_preset($p, LZMA_FILTER_LZMA1, false);
        }
    )*};
}

preset_tests! {
    preset0: 0, preset1: 1, preset2: 2, preset3: 3, preset4: 4,
    preset5: 5, preset6: 6, preset7: 7, preset8: 8, preset9: 9,
    preset0e: LZMA_PRESET_EXTREME, preset1e: 1 | LZMA_PRESET_EXTREME,
    preset2e: 2 | LZMA_PRESET_EXTREME, preset3e: 3 | LZMA_PRESET_EXTREME,
    preset4e: 4 | LZMA_PRESET_EXTREME, preset5e: 5 | LZMA_PRESET_EXTREME,
    preset6e: 6 | LZMA_PRESET_EXTREME, preset7e: 7 | LZMA_PRESET_EXTREME,
    preset8e: 8 | LZMA_PRESET_EXTREME, preset9e: 9 | LZMA_PRESET_EXTREME,
}

#[test]
fn big_10mb_all_presets() {
    let data = corpus::mixed(10 * 1024 * 1024, 99);
    for p in 0..=9u32 {
        for ext in [0, LZMA_PRESET_EXTREME] {
            let o = preset(p | ext);
            check(
                LZMA_FILTER_LZMA2,
                &o,
                "mixed-10m",
                &data,
                &format!("preset {p} ext={}", ext != 0),
            );
        }
    }
}

#[test]
fn explicit_options_grid() {
    // lc/lp/pb/dict_size/nice_len/depth/mode/mf combinations
    let mfs = [
        MatchFinder::Hc3,
        MatchFinder::Hc4,
        MatchFinder::Bt2,
        MatchFinder::Bt3,
        MatchFinder::Bt4,
    ];
    let data = corpus::mixed(300_000, 5);
    let small = corpus::text(70_000, 6);
    let mut n = 0;
    for &mf in &mfs {
        for &mode in &[Mode::Fast, Mode::Normal] {
            for &(lc, lp, pb) in &[
                (3, 0, 2),
                (0, 0, 0),
                (4, 0, 4),
                (0, 4, 0),
                (1, 3, 1),
                (2, 2, 3),
                (8 - 4, 0, 1),
            ] {
                for &(dict, nice, depth) in &[
                    (4096u32, 2u32, 0u32),
                    (4096, 273, 1),
                    (65536, 8, 4),
                    (1 << 20, 32, 0),
                    (1 << 22, 273, 100),
                    (100_000, 17, 7),
                ] {
                    let o = LzmaOptions {
                        dict_size: dict,
                        preset_dict: vec![],
                        lc,
                        lp,
                        pb,
                        mode,
                        nice_len: nice,
                        mf,
                        depth,
                    };
                    let d = if dict < 65536 { &small } else { &data };
                    check(LZMA_FILTER_LZMA2, &o, "grid", d, &format!("{mf:?} {mode:?} lc{lc} lp{lp} pb{pb} dict{dict} nice{nice} depth{depth}"));
                    check(LZMA_FILTER_LZMA1, &o, "grid", d, &format!("{mf:?} {mode:?} lc{lc} lp{lp} pb{pb} dict{dict} nice{nice} depth{depth}"));
                    n += 1;
                }
            }
        }
    }
    eprintln!("grid combos: {n}");
}

#[test]
fn preset_dictionary() {
    let dict = corpus::text(30_000, 77);
    let data = corpus::text(120_000, 77);
    for p in [1u32, 4, 6] {
        let mut o = preset(p);
        o.preset_dict = dict.clone();
        check(
            LZMA_FILTER_LZMA2,
            &o,
            "presetdict",
            &data,
            &format!("preset {p}"),
        );
        check(
            LZMA_FILTER_LZMA1,
            &o,
            "presetdict",
            &data,
            &format!("preset {p}"),
        );
    }
}
