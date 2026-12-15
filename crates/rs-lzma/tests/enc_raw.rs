#[path = "enc_oracle.rs"]
mod oracle;

use rs_lzma::common::*;
use rs_lzma::enc::lzma2::lzma_lzma2_encoder_init;

fn rust_lzma2(opts: &LzmaOptions, input: &[u8]) -> Vec<u8> {
    let mut enc = lzma_lzma2_encoder_init(opts, None).unwrap();
    let mut out = vec![0u8; input.len() + input.len() / 8 + 1024];
    let mut ip = 0;
    let mut op = 0;
    let r = enc.code(input, &mut ip, &mut out, &mut op, Action::Finish);
    assert_eq!(r, Ret::StreamEnd);
    out.truncate(op);
    out
}

fn preset(p: u32) -> LzmaOptions {
    let mut o = LzmaOptions::default();
    assert!(!rs_lzma::common::presets::lzma_lzma_preset(&mut o, p));
    o
}

#[test]
fn lzma2_basic() {
    let o = preset(6);
    let data: Vec<u8> = (0..50000u32).map(|i| ((i * 7 + i / 13) % 251) as u8).collect();
    let chain = [Filter { id: LZMA_FILTER_LZMA2, options: FilterOptions::Lzma(o.clone()) }];
    let want = oracle::raw_buffer_encode(&chain, &data, data.len() * 2 + 1000).unwrap();
    let got = rust_lzma2(&o, &data);
    assert_eq!(got, want);
}
