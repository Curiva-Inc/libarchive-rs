//! `.xz` stream / `.lzma` / raw stream encoders, buffer helpers and call patterns vs liblzma 5.4.5.
#[path = "enc_corpus.rs"]
mod corpus;
#[path = "enc_oracle.rs"]
mod oracle;

use oracle::*;
use rs_lzma::common::presets::lzma_lzma_preset;
use rs_lzma::common::stream::Stream;
use rs_lzma::common::*;
use rs_lzma::dec::lzma_stream_buffer_decode;
use rs_lzma::enc::api::{
    lzma_easy_buffer_encode as r_easy_buffer_encode, lzma_easy_encoder_memusage as r_easy_memusage,
    lzma_stream_buffer_bound as r_bound, lzma_stream_buffer_encode as r_stream_encode,
};
use std::os::raw::c_void;

fn preset(p: u32) -> LzmaOptions {
    let mut o = LzmaOptions::default();
    assert!(!lzma_lzma_preset(&mut o, p));
    o
}

fn lzma2(p: u32) -> Vec<Filter> {
    vec![Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::Lzma(preset(p)),
    }]
}

const CHECKS: [Check; 4] = [Check::NONE, Check::CRC32, Check::CRC64, Check::SHA256];

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    let n = a.len().min(b.len());
    (0..n)
        .find(|&i| a[i] != b[i])
        .or(if a.len() != b.len() { Some(n) } else { None })
}

// ---------------------------------------------------------------- oracle wrappers

fn o_stream_buffer_encode(
    chain: &[Filter],
    check: u32,
    input: &[u8],
    cap: usize,
    start: usize,
) -> (i32, usize, Vec<u8>) {
    let mut c = OracleChain::new(chain);
    let mut out = vec![0xAAu8; cap];
    let mut pos = start;
    let r = unsafe {
        lzma_stream_buffer_encode(
            c.filters.as_mut_ptr(),
            check,
            std::ptr::null(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            &mut pos,
            cap,
        )
    };
    (r, pos, out)
}

fn r_stream_buffer_encode(
    chain: &[Filter],
    check: u32,
    input: &[u8],
    cap: usize,
    start: usize,
) -> (i32, usize, Vec<u8>) {
    let mut out = vec![0xAAu8; cap];
    let mut pos = start;
    let r = r_stream_encode(chain, Check(check), input, &mut out, &mut pos);
    (r as i32, pos, out)
}

fn o_easy_buffer_encode(
    preset: u32,
    check: u32,
    input: &[u8],
    cap: usize,
) -> (i32, usize, Vec<u8>) {
    let mut out = vec![0xAAu8; cap];
    let mut pos = 0usize;
    let r = unsafe {
        lzma_easy_buffer_encode(
            preset,
            check,
            std::ptr::null(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            &mut pos,
            cap,
        )
    };
    (r, pos, out)
}

fn decode_xz(data: &[u8], expect_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; expect_len];
    let mut ip = 0;
    let mut op = 0;
    let mut memlimit = u64::MAX;
    let r = lzma_stream_buffer_decode(&mut memlimit, 0, data, &mut ip, &mut out, &mut op);
    assert_eq!(r, Ret::Ok, "round-trip decode failed");
    assert_eq!(ip, data.len());
    assert_eq!(op, expect_len);
    out
}

// ---------------------------------------------------------------- buffer encoders

fn buffer_check(p: u32, big: bool) {
    let chain = lzma2(p);
    for (n, (name, data)) in corpus::corpus(big).into_iter().enumerate() {
        let check = CHECKS[n % 4].0;
        let cap = r_bound(data.len()) + 16;
        assert_eq!(
            cap - 16,
            unsafe { lzma_stream_buffer_bound(data.len()) },
            "bound {name}"
        );
        let (wr, wpos, wout) = o_stream_buffer_encode(&chain, check, &data, cap, 0);
        let (gr, gpos, gout) = r_stream_buffer_encode(&chain, check, &data, cap, 0);
        assert_eq!(
            (gr, gpos),
            (wr, wpos),
            "ret/pos preset {p} {name} check {check}"
        );
        if gout[..gpos] != wout[..wpos] {
            panic!(
                "MISMATCH stream_buffer preset {p} check {check} input={name} ({} bytes): first diff {:?}",
                data.len(),
                first_diff(&gout[..gpos], &wout[..wpos])
            );
        }
        let back = decode_xz(&gout[..gpos], data.len());
        assert!(back == data, "round trip preset {p} {name}");
        // easy_buffer_encode with the same preset
        let (er, epos, eout) = o_easy_buffer_encode(p, check, &data, cap);
        let mut gout2 = vec![0xAAu8; cap];
        let mut gpos2 = 0;
        let gr2 = r_easy_buffer_encode(p, Check(check), &data, &mut gout2, &mut gpos2);
        assert_eq!((gr2 as i32, gpos2), (er, epos));
        assert!(
            gout2[..gpos2] == eout[..epos],
            "easy_buffer_encode preset {p} {name}"
        );
    }
}

macro_rules! preset_tests {
    ($($name:ident: $p:expr),* $(,)?) => {$(
        #[test]
        fn $name() {
            buffer_check($p, false);
        }
    )*};
}

preset_tests! {
    buf_preset0: 0, buf_preset1: 1, buf_preset2: 2, buf_preset3: 3, buf_preset4: 4,
    buf_preset5: 5, buf_preset6: 6, buf_preset7: 7, buf_preset8: 8, buf_preset9: 9,
    buf_preset0e: LZMA_PRESET_EXTREME, buf_preset1e: 1 | LZMA_PRESET_EXTREME,
    buf_preset2e: 2 | LZMA_PRESET_EXTREME, buf_preset3e: 3 | LZMA_PRESET_EXTREME,
    buf_preset4e: 4 | LZMA_PRESET_EXTREME, buf_preset5e: 5 | LZMA_PRESET_EXTREME,
    buf_preset6e: 6 | LZMA_PRESET_EXTREME, buf_preset7e: 7 | LZMA_PRESET_EXTREME,
    buf_preset8e: 8 | LZMA_PRESET_EXTREME, buf_preset9e: 9 | LZMA_PRESET_EXTREME,
}

#[test]
fn buf_all_checks_every_input() {
    for p in [0u32, 6 | LZMA_PRESET_EXTREME] {
        let chain = lzma2(p);
        for (name, data) in corpus::corpus(false) {
            if data.len() > 400_000 {
                continue;
            }
            for check in CHECKS {
                let cap = r_bound(data.len());
                let (wr, wpos, wout) = o_stream_buffer_encode(&chain, check.0, &data, cap, 0);
                let (gr, gpos, gout) = r_stream_buffer_encode(&chain, check.0, &data, cap, 0);
                assert_eq!((gr, gpos), (wr, wpos), "{name} {check:?}");
                assert!(
                    gout[..gpos] == wout[..wpos],
                    "MISMATCH preset {p} {name} {check:?}"
                );
            }
        }
    }
}

#[test]
fn buf_big_10mb() {
    let data = corpus::mixed(10 * 1024 * 1024, 99);
    for (p, check) in [
        (1u32, Check::CRC64),
        (6, Check::CRC32),
        (9 | LZMA_PRESET_EXTREME, Check::SHA256),
        (0, Check::NONE),
    ] {
        let chain = lzma2(p);
        let cap = r_bound(data.len());
        let (wr, wpos, wout) = o_stream_buffer_encode(&chain, check.0, &data, cap, 0);
        let (gr, gpos, gout) = r_stream_buffer_encode(&chain, check.0, &data, cap, 0);
        assert_eq!((gr, gpos), (wr, wpos));
        assert!(gout[..gpos] == wout[..wpos], "MISMATCH 10mb preset {p:#x}");
        assert!(decode_xz(&gout[..gpos], data.len()) == data);
    }
}

#[test]
fn buf_small_output_buffers_and_start_offsets() {
    // Exercises BUF_ERROR paths and the uncompressed-Block fallback when the output is too small for the
    // compressed form.
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("text-9k", corpus::text(9_000, 3)),
        ("random-9k", corpus::random_bytes(9_000, 4)),
        ("random-200k", corpus::random_bytes(200_000, 5)),
        ("1byte", vec![9]),
        ("empty", vec![]),
        ("zeros-70k", vec![0; 70_000]),
    ];
    for (name, data) in &inputs {
        for p in [0u32, 6] {
            for check in [Check::NONE, Check::CRC64, Check::SHA256] {
                let chain = lzma2(p);
                let bound = r_bound(data.len());
                let mut caps: Vec<usize> = (0..70).collect();
                for d in 0..40usize {
                    caps.push(bound.saturating_sub(d));
                }
                let (_, cpos, _) = o_stream_buffer_encode(&chain, check.0, data, bound, 0);
                for d in 0..24usize {
                    caps.push(cpos.saturating_sub(d));
                    caps.push(cpos + d);
                }
                let mut k = 64;
                while k < bound {
                    caps.push(k);
                    k = k * 3 / 2 + 1;
                }
                caps.sort_unstable();
                caps.dedup();
                for &cap in &caps {
                    for start in [0usize, 5] {
                        if start > cap {
                            continue;
                        }
                        let (wr, wpos, wout) =
                            o_stream_buffer_encode(&chain, check.0, data, cap, start);
                        let (gr, gpos, gout) =
                            r_stream_buffer_encode(&chain, check.0, data, cap, start);
                        assert_eq!(
                            (gr, gpos),
                            (wr, wpos),
                            "{name} preset {p} {check:?} cap {cap} start {start}"
                        );
                        if wr == 0 {
                            assert!(
                                gout[start..gpos] == wout[start..wpos],
                                "{name} p{p} {check:?} cap {cap}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn buf_error_codes() {
    let data = corpus::text(1000, 1);
    let chain = lzma2(3);
    // invalid checks
    for check in 0u32..=17 {
        let cap = r_bound(data.len());
        let (wr, wpos, _) = o_stream_buffer_encode(&chain, check, &data, cap, 0);
        let (gr, gpos, _) = r_stream_buffer_encode(&chain, check, &data, cap, 0);
        assert_eq!((gr, gpos), (wr, wpos), "check {check}");
    }
    // invalid / odd chains
    let bad_lzma = Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::Lzma(LzmaOptions { lc: 9, ..preset(3) }),
    };
    let tiny_dict = Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::Lzma(LzmaOptions {
            dict_size: 100,
            ..preset(3)
        }),
    };
    let delta = Filter {
        id: LZMA_FILTER_DELTA,
        options: FilterOptions::Delta(DeltaOptions {
            delta_type: 0,
            dist: 4,
        }),
    };
    let x86 = Filter {
        id: LZMA_FILTER_X86,
        options: FilterOptions::None,
    };
    let lz1 = Filter {
        id: LZMA_FILTER_LZMA1,
        options: FilterOptions::Lzma(preset(3)),
    };
    let l2 = lzma2(3).remove(0);
    let none_opts = Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::None,
    };
    let chains: Vec<(&str, Vec<Filter>)> = vec![
        ("bad-lc", vec![bad_lzma]),
        ("tiny-dict", vec![tiny_dict]),
        ("delta-only", vec![delta.clone()]),
        ("x86+lzma2", vec![x86.clone(), l2.clone()]),
        (
            "delta+x86+lzma2",
            vec![delta.clone(), x86.clone(), l2.clone()],
        ),
        (
            "five",
            vec![
                delta.clone(),
                delta.clone(),
                delta.clone(),
                delta.clone(),
                l2.clone(),
            ],
        ),
        ("lzma1", vec![lz1]),
        ("lzma2-nullopts", vec![none_opts]),
        ("lzma2+lzma2", vec![l2.clone(), l2.clone()]),
        ("x86-first-last", vec![l2.clone(), x86.clone()]),
    ];
    for (name, chain) in &chains {
        for d in [&data[..], &[][..]] {
            let cap = 4096;
            let (wr, wpos, wout) = o_stream_buffer_encode(chain, 4, d, cap, 0);
            let (gr, gpos, gout) = r_stream_buffer_encode(chain, 4, d, cap, 0);
            assert_eq!((gr, gpos), (wr, wpos), "chain {name} len {}", d.len());
            if wr == 0 {
                assert!(gout[..gpos] == wout[..wpos], "chain {name}");
            }
        }
    }
}

#[test]
fn bound_and_memusage() {
    for n in [
        0usize,
        1,
        2,
        3,
        4,
        100,
        65535,
        65536,
        65537,
        1 << 21,
        (1 << 21) + 1,
        123_456_789,
        usize::MAX / 2,
        usize::MAX,
    ] {
        assert_eq!(
            r_bound(n),
            unsafe { oracle::lzma_stream_buffer_bound(n) },
            "bound {n}"
        );
    }
    for p in (0..=9u32).chain([
        10,
        11,
        31,
        32,
        0x8000_0000,
        0x8000_0000 | 9,
        0x8000_0000 | 10,
        0x4000_0000 | 3,
    ]) {
        for ext in [0u32, LZMA_PRESET_EXTREME] {
            let pp = p | ext;
            assert_eq!(
                r_easy_memusage(pp),
                unsafe { lzma_easy_encoder_memusage(pp) },
                "preset {pp:#x}"
            );
        }
    }
}

// ---------------------------------------------------------------- streaming call patterns

type Trace = Vec<(i32, usize, usize)>;

trait Driver {
    fn code(&mut self, action: Action, input: &[u8], out_len: usize) -> (i32, usize, Vec<u8>);
}

struct OracleDriver {
    strm: Box<StreamC>,
}

impl Drop for OracleDriver {
    fn drop(&mut self) {
        unsafe { lzma_end(&mut *self.strm) };
    }
}

impl Driver for OracleDriver {
    fn code(&mut self, action: Action, input: &[u8], out_len: usize) -> (i32, usize, Vec<u8>) {
        let mut out = vec![0u8; out_len];
        self.strm.next_in = if input.is_empty() {
            std::ptr::null()
        } else {
            input.as_ptr()
        };
        self.strm.avail_in = input.len();
        self.strm.next_out = out.as_mut_ptr();
        self.strm.avail_out = out_len;
        let r = unsafe { lzma_code(&mut *self.strm, action as u32) };
        let used_in = input.len() - self.strm.avail_in;
        let used_out = out_len - self.strm.avail_out;
        out.truncate(used_out);
        (r, used_in, out)
    }
}

struct RustDriver {
    strm: Stream,
}

impl Driver for RustDriver {
    fn code(&mut self, action: Action, input: &[u8], out_len: usize) -> (i32, usize, Vec<u8>) {
        let mut out = vec![0u8; out_len];
        let (r, i, o) = self.strm.code(action, input, &mut out);
        out.truncate(o);
        (r as i32, i, out)
    }
}

#[derive(Clone, Copy, Debug)]
struct Pattern {
    in_chunk: usize,
    out_chunk: usize,
    /// Flush every `flush_every` chunks with this action (None = no mid-stream flush).
    flush: Option<(Action, usize)>,
}

/// Runs the standard feed loop and records every call.
fn drive(d: &mut dyn Driver, data: &[u8], pat: Pattern) -> (Trace, Vec<u8>) {
    let mut trace: Trace = Vec::new();
    let mut output = Vec::new();
    let call = |d: &mut dyn Driver,
                action: Action,
                input: &[u8],
                trace: &mut Trace,
                output: &mut Vec<u8>| {
        let (r, used, out) = d.code(action, input, pat.out_chunk);
        trace.push((r, used, out.len()));
        output.extend_from_slice(&out);
        (r, used)
    };
    let mut pos = 0usize;
    let mut chunk_no = 0usize;
    while pos < data.len() {
        let end = (pos + pat.in_chunk).min(data.len());
        let chunk = &data[pos..end];
        let mut cp = 0usize;
        let mut guard = 0u64;
        while cp < chunk.len() {
            let (r, used) = call(d, Action::Run, &chunk[cp..], &mut trace, &mut output);
            cp += used;
            guard += 1;
            assert!(guard < 50_000_000, "stuck");
            assert!(r == 0 || r == 10 || r == 11, "unexpected ret {r}");
            if r != 0 {
                return (trace, output);
            }
        }
        pos = end;
        chunk_no += 1;
        if let Some((act, every)) = pat.flush {
            if chunk_no.is_multiple_of(every) {
                loop {
                    let (r, _) = call(d, act, &[], &mut trace, &mut output);
                    if r != 0 {
                        break;
                    }
                }
            }
        }
    }
    loop {
        let (r, _) = call(d, Action::Finish, &[], &mut trace, &mut output);
        if r != 0 {
            break;
        }
    }
    (trace, output)
}

fn compare_patterns(
    label: &str,
    mk_o: &dyn Fn() -> OracleDriver,
    mk_r: &dyn Fn() -> RustDriver,
    data: &[u8],
    pats: &[Pattern],
) -> Vec<Vec<u8>> {
    let mut outs = Vec::new();
    for &pat in pats {
        let (wt, wo) = drive(&mut mk_o(), data, pat);
        let (gt, go) = drive(&mut mk_r(), data, pat);
        if wt != gt {
            let i = (0..wt.len().min(gt.len())).find(|&i| wt[i] != gt[i]);
            panic!("{label} {pat:?}: call trace differs ({} vs {} calls), first at {:?}: want {:?} got {:?}", wt.len(), gt.len(), i, i.map(|i| wt[i]), i.map(|i| gt[i]));
        }
        if wo != go {
            panic!(
                "{label} {pat:?}: output differs, first diff {:?}",
                first_diff(&go, &wo)
            );
        }
        outs.push(go);
    }
    outs
}

fn patterns(flushes: &[Action]) -> Vec<Pattern> {
    let mut v = Vec::new();
    for &out_chunk in &[1usize, 7, 4096] {
        for &in_chunk in &[1usize, 100, 70_000, usize::MAX / 2] {
            v.push(Pattern {
                in_chunk,
                out_chunk,
                flush: None,
            });
            for &a in flushes {
                for &every in &[1usize, 3] {
                    v.push(Pattern {
                        in_chunk,
                        out_chunk,
                        flush: Some((a, every)),
                    });
                }
            }
        }
    }
    v
}

fn o_driver(f: impl FnOnce(*mut StreamC) -> i32) -> OracleDriver {
    let mut strm = Box::new(StreamC::new());
    let r = f(&mut *strm);
    assert_eq!(r, 0, "oracle init");
    OracleDriver { strm }
}

fn small_inputs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", vec![]),
        ("1byte", vec![0x55]),
        ("text-3k", corpus::text(3_000, 2)),
        ("random-2k", corpus::random_bytes(2_000, 3)),
        ("mixed-20k", corpus::mixed(20_000, 4)),
    ]
}

/// Input sizes per output chunk, to keep the 1-byte output windows affordable.
fn fits(pat: &Pattern, len: usize) -> bool {
    !(pat.out_chunk == 1 && len > 4_000) && !(pat.in_chunk == 1 && len > 4_000)
}

#[test]
fn xz_stream_call_patterns() {
    let flushes = [Action::SyncFlush, Action::FullFlush, Action::FullBarrier];
    for (name, data) in small_inputs() {
        for (p, check) in [
            (0u32, Check::CRC32),
            (6, Check::CRC64),
            (3 | LZMA_PRESET_EXTREME, Check::SHA256),
            (1, Check::NONE),
        ] {
            let chain = lzma2(p);
            let pats: Vec<Pattern> = patterns(&flushes)
                .into_iter()
                .filter(|x| fits(x, data.len()))
                .collect();
            let c = OracleChain::new(&chain);
            let mk_o =
                || o_driver(|s| unsafe { lzma_stream_encoder(s, c.filters.as_ptr(), check.0) });
            let mk_r = || {
                let mut s = Stream::new();
                assert_eq!(s.stream_encoder(&chain, check), Ret::Ok);
                RustDriver { strm: s }
            };
            let outs = compare_patterns(
                &format!("xz {name} p{p} {check:?}"),
                &mk_o,
                &mk_r,
                &data,
                &pats,
            );
            // Round trip of every produced stream.
            for o in outs {
                let back = decode_xz(&o, data.len());
                assert!(back == data, "xz round trip {name}");
            }
        }
    }
}

#[test]
fn easy_encoder_call_patterns() {
    let pats0 = patterns(&[Action::SyncFlush, Action::FullFlush]);
    for (name, data) in small_inputs() {
        let pats: Vec<Pattern> = pats0
            .iter()
            .copied()
            .filter(|x| fits(x, data.len()))
            .collect();
        for p in [2u32, 7] {
            let mk_o = || o_driver(|s| unsafe { lzma_easy_encoder(s, p, 1) });
            let mk_r = || {
                let mut s = Stream::new();
                assert_eq!(s.easy_encoder(p, Check::CRC32), Ret::Ok);
                RustDriver { strm: s }
            };
            compare_patterns(&format!("easy {name} p{p}"), &mk_o, &mk_r, &data, &pats);
        }
    }
}

#[test]
fn xz_stream_filter_chain_call_patterns() {
    let chain = vec![
        Filter {
            id: LZMA_FILTER_X86,
            options: FilterOptions::None,
        },
        Filter {
            id: LZMA_FILTER_DELTA,
            options: FilterOptions::Delta(DeltaOptions {
                delta_type: 0,
                dist: 2,
            }),
        },
        lzma2(4).remove(0),
    ];
    let c = OracleChain::new(&chain);
    let pats0 = patterns(&[Action::FullFlush, Action::SyncFlush]);
    for (name, data) in [
        ("exe", corpus::exe_like(30_000, 8)),
        ("tiny", vec![0xE8, 1, 2, 3, 4, 5]),
    ] {
        let pats: Vec<Pattern> = pats0
            .iter()
            .copied()
            .filter(|x| fits(x, data.len()))
            .collect();
        let mk_o = || o_driver(|s| unsafe { lzma_stream_encoder(s, c.filters.as_ptr(), 4) });
        let mk_r = || {
            let mut s = Stream::new();
            assert_eq!(s.stream_encoder(&chain, Check::CRC64), Ret::Ok);
            RustDriver { strm: s }
        };
        compare_patterns(&format!("xzchain {name}"), &mk_o, &mk_r, &data, &pats);
    }
}

#[test]
fn raw_stream_call_patterns() {
    let chains: Vec<(&str, Vec<Filter>)> = vec![
        ("lzma2", lzma2(5)),
        (
            "lzma1",
            vec![Filter {
                id: LZMA_FILTER_LZMA1,
                options: FilterOptions::Lzma(preset(2)),
            }],
        ),
        (
            "delta+lzma2",
            vec![
                Filter {
                    id: LZMA_FILTER_DELTA,
                    options: FilterOptions::Delta(DeltaOptions {
                        delta_type: 0,
                        dist: 3,
                    }),
                },
                lzma2(1).remove(0),
            ],
        ),
        (
            "arm+lzma2",
            vec![
                Filter {
                    id: LZMA_FILTER_ARM,
                    options: FilterOptions::Bcj(BcjOptions { start_offset: 8 }),
                },
                lzma2(1).remove(0),
            ],
        ),
    ];
    // Raw encoders support only RUN / SYNC_FLUSH / FINISH.
    let pats0 = patterns(&[Action::SyncFlush]);
    for (cname, chain) in &chains {
        let c = OracleChain::new(chain);
        for (name, data) in small_inputs() {
            let pats: Vec<Pattern> = pats0
                .iter()
                .copied()
                .filter(|x| fits(x, data.len()))
                .collect();
            let mk_o = || o_driver(|s| unsafe { lzma_raw_encoder(s, c.filters.as_ptr()) });
            let mk_r = || {
                let mut s = Stream::new();
                assert_eq!(s.raw_encoder(chain), Ret::Ok);
                RustDriver { strm: s }
            };
            compare_patterns(&format!("raw {cname} {name}"), &mk_o, &mk_r, &data, &pats);
        }
    }
}

#[test]
fn alone_call_patterns_and_headers() {
    let pats0 = patterns(&[]);
    let mut optss = Vec::new();
    for p in [0u32, 3, 6, 9 | LZMA_PRESET_EXTREME] {
        optss.push(preset(p));
    }
    // dict sizes that the header rounds up
    for d in [
        4096u32,
        4097,
        5000,
        65537,
        (1 << 20) + 1,
        (3 << 20) - 5,
        (1 << 26) + 3,
        0xFFFF_FFFF,
        0xC000_0000,
    ] {
        optss.push(LzmaOptions {
            dict_size: d.min(1 << 24),
            ..preset(1)
        });
    }
    optss.push(LzmaOptions {
        lc: 0,
        lp: 2,
        pb: 1,
        ..preset(2)
    });
    let data = corpus::text(2_500, 6);
    let big = corpus::mixed(150_000, 7);
    for (i, o) in optss.iter().enumerate() {
        let d: &[u8] = if i < 4 { &big } else { &data };
        let pats: Vec<Pattern> = pats0.iter().copied().filter(|x| fits(x, d.len())).collect();
        let oc = lzma_opts_c(o);
        let mk_o = || o_driver(|s| unsafe { lzma_alone_encoder(s, &oc) });
        let mk_r = || {
            let mut s = Stream::new();
            assert_eq!(s.alone_encoder(o), Ret::Ok);
            RustDriver { strm: s }
        };
        let pats_small: Vec<Pattern> = if d.len() > 4_000 {
            pats.into_iter()
                .filter(|p| p.in_chunk > 1 && p.out_chunk > 1)
                .collect()
        } else {
            pats
        };
        let outs = compare_patterns(&format!("alone opts#{i}"), &mk_o, &mk_r, d, &pats_small);
        // Decode with our own alone decoder.
        let o0 = &outs[0];
        let mut dec = Stream::new();
        assert_eq!(dec.alone_decoder(u64::MAX), Ret::Ok);
        let mut back = vec![0u8; d.len() + 16];
        let (r, ci, co) = dec.code(Action::Finish, o0, &mut back);
        assert_eq!(r, Ret::StreamEnd, "alone decode opts#{i}");
        assert_eq!(ci, o0.len());
        assert!(back[..co] == *d, "alone round trip opts#{i}");
    }
    // invalid options
    for o in [
        LzmaOptions {
            lc: 5,
            lp: 0,
            pb: 0,
            ..preset(1)
        },
        LzmaOptions {
            dict_size: 100,
            ..preset(1)
        },
        LzmaOptions {
            nice_len: 1,
            ..preset(1)
        },
        LzmaOptions {
            nice_len: 274,
            ..preset(1)
        },
        LzmaOptions { pb: 5, ..preset(1) },
        LzmaOptions {
            lc: 3,
            lp: 2,
            ..preset(1)
        },
    ] {
        let oc = lzma_opts_c(&o);
        let mut sc = StreamC::new();
        let wr = unsafe { lzma_alone_encoder(&mut sc, &oc) };
        unsafe { lzma_end(&mut sc) };
        let mut s = Stream::new();
        assert_eq!(s.alone_encoder(&o) as i32, wr, "alone invalid {o:?}");
    }
}

#[test]
fn stream_init_errors_and_bad_actions() {
    // init error codes
    let l2 = lzma2(3);
    for check in 0u32..=17 {
        let c = OracleChain::new(&l2);
        let mut sc = StreamC::new();
        let wr = unsafe { lzma_stream_encoder(&mut sc, c.filters.as_ptr(), check) };
        unsafe { lzma_end(&mut sc) };
        let mut s = Stream::new();
        assert_eq!(
            s.stream_encoder(&l2, Check(check)) as i32,
            wr,
            "stream_encoder check {check}"
        );
    }
    for preset_id in [0u32, 9, 10, 0x8000_0000 | 3, 0x2000_0000] {
        for check in [0u32, 4, 2, 16] {
            let mut sc = StreamC::new();
            let wr = unsafe { lzma_easy_encoder(&mut sc, preset_id, check) };
            unsafe { lzma_end(&mut sc) };
            let mut s = Stream::new();
            assert_eq!(
                s.easy_encoder(preset_id, Check(check)) as i32,
                wr,
                "easy_encoder {preset_id:#x} {check}"
            );
        }
    }
    // unsupported actions return PROG_ERROR (raw encoder has no FULL_FLUSH / FULL_BARRIER; alone has only RUN/FINISH)
    let o = lzma_opts_c(&preset(1));
    for action in [
        Action::Run,
        Action::SyncFlush,
        Action::FullFlush,
        Action::Finish,
        Action::FullBarrier,
    ] {
        let mut sc = StreamC::new();
        assert_eq!(unsafe { lzma_alone_encoder(&mut sc, &o) }, 0);
        let mut out = vec![0u8; 64];
        sc.next_out = out.as_mut_ptr();
        sc.avail_out = 64;
        let wr = unsafe { lzma_code(&mut sc, action as u32) };
        unsafe { lzma_end(&mut sc) };
        let mut s = Stream::new();
        assert_eq!(s.alone_encoder(&preset(1)), Ret::Ok);
        let (r, _, _) = s.code(action, &[], &mut out);
        assert_eq!(r as i32, wr, "alone action {action:?}");

        let c = OracleChain::new(&l2);
        let mut sc = StreamC::new();
        assert_eq!(unsafe { lzma_raw_encoder(&mut sc, c.filters.as_ptr()) }, 0);
        sc.next_out = out.as_mut_ptr();
        sc.avail_out = 64;
        let wr = unsafe { lzma_code(&mut sc, action as u32) };
        unsafe { lzma_end(&mut sc) };
        let mut s = Stream::new();
        assert_eq!(s.raw_encoder(&l2), Ret::Ok);
        let (r, _, _) = s.code(action, &[], &mut out);
        assert_eq!(r as i32, wr, "raw action {action:?}");
    }
    let _ = std::ptr::null::<c_void>();
}

#[test]
fn raw_buffer_encode_matches() {
    let chains: Vec<Vec<Filter>> = vec![
        lzma2(6),
        lzma2(0),
        vec![Filter {
            id: LZMA_FILTER_LZMA1,
            options: FilterOptions::Lzma(preset(4)),
        }],
        vec![
            Filter {
                id: LZMA_FILTER_X86,
                options: FilterOptions::None,
            },
            lzma2(3).remove(0),
        ],
    ];
    for chain in &chains {
        for (name, data) in corpus::corpus(false) {
            if data.len() > 300_000 {
                continue;
            }
            let want = oracle::raw_buffer_encode(chain, &data, data.len() * 2 + 4096).unwrap();
            let mut out = vec![0u8; data.len() * 2 + 4096];
            let mut pos = 0;
            assert_eq!(
                rs_lzma::enc::api::lzma_raw_buffer_encode(chain, &data, &mut out, &mut pos),
                Ret::Ok
            );
            assert!(out[..pos] == want[..], "raw_buffer_encode {name}");
            // output buffer too small by one byte
            if !want.is_empty() {
                let cap = want.len() - 1;
                let mut o2 = vec![0u8; cap];
                let mut p2 = 0;
                let r = rs_lzma::enc::api::lzma_raw_buffer_encode(chain, &data, &mut o2, &mut p2);
                assert_eq!((r, p2), (Ret::BufError, 0), "too small {name}");
                assert!(oracle::raw_buffer_encode(chain, &data, cap).is_err());
            }
        }
    }
}
