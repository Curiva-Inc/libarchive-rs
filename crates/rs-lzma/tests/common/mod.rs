//! Shared differential-test helpers: trait over both implementations, the call-by-call driver, sample payloads,
//! deterministic mutation.
#![allow(dead_code)]
use lzma_oracle as o;
use rs_lzma::common::presets::lzma_lzma_preset;
use rs_lzma::common::stream::Stream;
use rs_lzma::common::types::*;

pub const NONE: i32 = 0;
pub const CRC32: i32 = 1;
pub const CRC64: i32 = 4;
pub const SHA256: i32 = 10;
pub const CHECKS: [i32; 4] = [NONE, CRC32, CRC64, SHA256];

/// One `lzma_code` call as observed by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub ret: i32,
    pub used_in: usize,
    pub used_out: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub calls: Vec<Call>,
    pub output: Vec<u8>,
    pub check: i32,
    pub totals: (u64, u64),
}

pub trait Dec {
    fn code(&mut self, input: &[u8], out: &mut [u8], action: i32) -> (i32, usize, usize);
    fn check(&self) -> i32;
    fn totals(&self) -> (u64, u64);
}

impl Dec for o::Decoder {
    fn code(&mut self, input: &[u8], out: &mut [u8], action: i32) -> (i32, usize, usize) {
        o::Decoder::code(self, input, out, action)
    }
    fn check(&self) -> i32 {
        self.get_check()
    }
    fn totals(&self) -> (u64, u64) {
        o::Decoder::totals(self)
    }
}

impl Dec for Stream {
    fn code(&mut self, input: &[u8], out: &mut [u8], action: i32) -> (i32, usize, usize) {
        let (r, a, b) = Stream::code(self, Action::from_u32(action as u32).unwrap(), input, out);
        (r as i32, a, b)
    }
    fn check(&self) -> i32 {
        self.get_check().0 as i32
    }
    fn totals(&self) -> (u64, u64) {
        (self.total_in, self.total_out)
    }
}

/// Feeds `input` in windows of `in_chunk` bytes (0 = whole) with an output window of `out_chunk` bytes (0 = whole
/// `max_out`), `RUN` until the last window and `FINISH` for it, until a return code other than `OK` /
/// `NO_CHECK` / `UNSUPPORTED_CHECK` / `GET_CHECK`.
pub fn drive<D: Dec>(
    d: &mut D,
    input: &[u8],
    in_chunk: usize,
    out_chunk: usize,
    max_out: usize,
) -> Trace {
    let in_chunk = if in_chunk == 0 {
        input.len().max(1)
    } else {
        in_chunk
    };
    let out_chunk = if out_chunk == 0 {
        max_out.max(1)
    } else {
        out_chunk
    };
    let mut calls = Vec::new();
    let mut output = Vec::new();
    let mut buf = vec![0u8; out_chunk];
    let mut in_off = 0usize;
    let mut win_end = 0usize;
    let mut checks: Vec<i32> = Vec::new();
    let mut n = 0u64;
    loop {
        n += 1;
        assert!(n < 20_000_000, "driver does not terminate");
        if in_off == win_end && win_end < input.len() {
            win_end = (win_end + in_chunk).min(input.len());
        }
        // an empty input still needs one FINISH call
        let last = win_end == input.len();
        let action = if last { 3 } else { 0 };
        let room = max_out.saturating_sub(output.len()).min(buf.len());
        let (ret, ui, uo) = d.code(&input[in_off..win_end], &mut buf[..room], action);
        calls.push(Call {
            ret,
            used_in: ui,
            used_out: uo,
        });
        in_off += ui;
        output.extend_from_slice(&buf[..uo]);
        match ret {
            0 => {}
            2 | 3 | 4 => checks.push(d.check()),
            1 => {
                checks.push(d.check());
                break;
            }
            _ => break,
        }
        if room == 0 {
            break;
        }
    }
    // `lzma_get_check` after an error that happened before the Stream Header was decoded reads uninitialised heap
    // memory in the C (non-deterministic), so the check is only observed where it is defined: at the
    // NO_CHECK/UNSUPPORTED_CHECK/GET_CHECK notifications and at STREAM_END.
    let c = checks
        .iter()
        .fold(0i32, |a, x| a.wrapping_mul(31).wrapping_add(*x + 1));
    let totals = d.totals();
    Trace {
        calls,
        output,
        check: c,
        totals,
    }
}

/// Rust-side filter for a `Spec`.
pub fn rs_filter(s: &o::Spec) -> Filter {
    match s {
        o::Spec::Lzma {
            id,
            preset,
            dict_size,
            lc_lp_pb,
        } => {
            let mut opt = LzmaOptions::default();
            assert!(!lzma_lzma_preset(&mut opt, *preset));
            if let Some(d) = dict_size {
                opt.dict_size = *d;
            }
            if let Some((lc, lp, pb)) = lc_lp_pb {
                opt.lc = *lc;
                opt.lp = *lp;
                opt.pb = *pb;
            }
            Filter {
                id: *id,
                options: FilterOptions::Lzma(opt),
            }
        }
        o::Spec::Bcj { id, start_offset } => Filter {
            id: *id,
            options: if *start_offset == 0 {
                FilterOptions::None
            } else {
                FilterOptions::Bcj(BcjOptions {
                    start_offset: *start_offset,
                })
            },
        },
        o::Spec::Delta { dist } => Filter {
            id: LZMA_FILTER_DELTA,
            options: FilterOptions::Delta(DeltaOptions {
                delta_type: 0,
                dist: *dist,
            }),
        },
    }
}

pub fn rs_chain(specs: &[o::Spec]) -> Vec<Filter> {
    specs.iter().map(rs_filter).collect()
}

pub fn lz2(preset: u32) -> o::Spec {
    o::Spec::Lzma {
        id: 0x21,
        preset,
        dict_size: None,
        lc_lp_pb: None,
    }
}
pub fn lz1(preset: u32) -> o::Spec {
    o::Spec::Lzma {
        id: 0x4000000000000001,
        preset,
        dict_size: None,
        lc_lp_pb: None,
    }
}
pub fn bcj(id: u64) -> o::Spec {
    o::Spec::Bcj {
        id,
        start_offset: 0,
    }
}

pub const BCJ_IDS: [u64; 7] = [0x04, 0x05, 0x06, 0x07, 0x08, 0x0A, 0x09];

/// xorshift64*
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

pub fn text_sample(n: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&str; 24] = [
        "the",
        "quick",
        "brown",
        "fox",
        "jumps",
        "over",
        "lazy",
        "dog",
        "archive",
        "entry",
        "header",
        "block",
        "stream",
        "filter",
        "delta",
        "range",
        "coder",
        "match",
        "literal",
        "distance",
        "length",
        "probability",
        "model",
        "state",
    ];
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        v.extend_from_slice(WORDS[r.below(WORDS.len())].as_bytes());
        v.push(if r.below(12) == 0 { b'\n' } else { b' ' });
        if r.below(40) == 0 {
            v.extend_from_slice(format!("{}", r.next() % 100000).as_bytes());
        }
    }
    v.truncate(n);
    v
}

pub fn random_sample(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| r.next() as u8).collect()
}

/// x86-flavoured: random code with many E8/E9 call/jmp opcodes followed by small relative offsets.
pub fn x86_sample(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        match r.below(6) {
            0 | 1 => {
                v.push(if r.below(2) == 0 { 0xE8 } else { 0xE9 });
                let off = (r.next() % 0x4000) as u32;
                let off = if r.below(4) == 0 {
                    0u32.wrapping_sub(off)
                } else {
                    off
                };
                v.extend_from_slice(&off.to_le_bytes());
            }
            2 => v.extend_from_slice(&[0x55, 0x89, 0xE5, 0x83, 0xEC, (r.next() % 64) as u8]),
            _ => {
                for _ in 0..(1 + r.below(6)) {
                    v.push(r.next() as u8);
                }
            }
        }
    }
    v.truncate(n);
    v
}

/// Words that look like ARM `BL`, PowerPC `bl`, SPARC `call`, ARM64 `bl`/`adrp`, ARMThumb `bl` pairs and IA-64
/// bundles with branch templates, mixed with noise.
pub fn risc_sample(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        match r.below(9) {
            0 => {
                let o = (r.next() & 0xFFFFFF) as u32;
                v.extend_from_slice(&[o as u8, (o >> 8) as u8, (o >> 16) as u8, 0xEB]);
            }
            1 => {
                let o = (r.next() & 0x3FFFFFF) as u32;
                v.extend_from_slice(&(0x9400_0000u32 | o).to_le_bytes());
            }
            2 => {
                let o = r.next() as u32;
                v.extend_from_slice(
                    &((0x9000_0000u32 & 0x9F00_0000) | (o & 0x60FFFFE0)).to_le_bytes(),
                );
            }
            3 => {
                let o = (r.next() & 0x3FFFFFC) as u32 | 1;
                v.extend_from_slice(&(0x4800_0000u32 | o).to_be_bytes());
            }
            4 => {
                let o = (r.next() & 0x3FFFFF) as u32;
                v.extend_from_slice(&(0x4000_0000u32 | o).to_be_bytes());
            }
            5 => {
                let o = r.next() as u32;
                v.extend_from_slice(&[
                    o as u8,
                    0xF0 | ((o >> 8) & 7) as u8,
                    (o >> 16) as u8,
                    0xF8 | ((o >> 24) & 7) as u8,
                ]);
            }
            6 => {
                let mut b = [0u8; 16];
                for x in b.iter_mut() {
                    *x = r.next() as u8;
                }
                b[0] = (b[0] & 0xE0) | [0x10, 0x12, 0x16, 0x18, 0x1C][r.below(5)];
                v.extend_from_slice(&b);
            }
            _ => {
                for _ in 0..4 {
                    v.push(r.next() as u8);
                }
            }
        }
    }
    v.truncate(n);
    v
}

/// Slowly varying numeric data (delta friendly).
pub fn table_sample(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 4);
    let mut x = [0u8; 4];
    while v.len() < n {
        for b in x.iter_mut() {
            *b = b.wrapping_add((r.below(5) as u8).wrapping_sub(2));
        }
        v.extend_from_slice(&x);
    }
    v.truncate(n);
    v
}

pub fn payloads(n: usize, seed: u64) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("text", text_sample(n, seed)),
        ("random", random_sample(n, seed + 1)),
        ("x86", x86_sample(n, seed + 2)),
        ("risc", risc_sample(n, seed + 3)),
        ("table", table_sample(n, seed + 4)),
        ("zeros", vec![0u8; n]),
        ("empty", Vec::new()),
        ("one", vec![0x5a]),
    ]
}

/// Mutations of `data` (fixed seed per call site).
pub fn mutate(data: &[u8], r: &mut Rng, focus: Option<(usize, usize)>) -> Vec<u8> {
    let mut v = data.to_vec();
    if v.is_empty() {
        v.push(r.next() as u8);
        return v;
    }
    let pick = |r: &mut Rng, len: usize| -> usize {
        match focus {
            Some((a, b)) if b > a && b <= len && r.below(3) != 0 => a + r.below(b - a),
            _ => r.below(len),
        }
    };
    let n_ops = 1 + r.below(3);
    for _ in 0..n_ops {
        if v.is_empty() {
            break;
        }
        match r.below(9) {
            0 => {
                let p = pick(r, v.len());
                v[p] ^= 1 << r.below(8);
            }
            1 => {
                let p = pick(r, v.len());
                v[p] = r.next() as u8;
            }
            2 => {
                let p = pick(r, v.len());
                v.truncate(p);
            }
            3 => {
                let p = pick(r, v.len());
                let k = 1 + r.below(8);
                for _ in 0..k {
                    v.insert(p, r.next() as u8);
                }
            }
            4 => {
                let p = pick(r, v.len());
                let k = (1 + r.below(16)).min(v.len() - p);
                v.drain(p..p + k);
            }
            5 => {
                let p = pick(r, v.len());
                let k = (1 + r.below(32)).min(v.len() - p);
                let chunk: Vec<u8> = v[p..p + k].to_vec();
                let q = r.below(v.len());
                for (i, b) in chunk.iter().enumerate() {
                    v.insert(q + i, *b);
                }
            }
            6 => {
                let p = pick(r, v.len());
                let k = (1 + r.below(16)).min(v.len() - p);
                for b in &mut v[p..p + k] {
                    *b = 0;
                }
            }
            7 => {
                let p = pick(r, v.len());
                let k = (1 + r.below(16)).min(v.len() - p);
                for b in &mut v[p..p + k] {
                    *b = 0xFF;
                }
            }
            _ => {
                let p = pick(r, v.len());
                let q = r.below(v.len());
                v.swap(p, q);
            }
        }
    }
    v
}

pub const SCHEDULES: [(usize, usize); 9] = [
    (0, 0),
    (1, 1),
    (7, 7),
    (4096, 4096),
    (1, 0),
    (0, 1),
    (7, 4096),
    (4096, 7),
    (0, 4096),
];

/// Compare a decoder pair on one input with one schedule; panics with a reproducer path on mismatch.
pub fn compare<FO, FR>(
    label: &str,
    mk_o: FO,
    mk_r: FR,
    input: &[u8],
    in_chunk: usize,
    out_chunk: usize,
    max_out: usize,
) where
    FO: Fn() -> Result<o::Decoder, i32>,
    FR: Fn() -> Result<Stream, Ret>,
{
    let od = mk_o();
    let rd = mk_r();
    match (od, rd) {
        (Err(a), Err(b)) => assert_eq!(a, b as i32, "{label}: init error code"),
        (Ok(mut a), Ok(mut b)) => {
            let ta = drive(&mut a, input, in_chunk, out_chunk, max_out);
            let tb = drive(&mut b, input, in_chunk, out_chunk, max_out);
            if ta != tb {
                let dir = std::env::var("LZMA_FAIL_DIR").unwrap_or_else(|_| "/tmp".into());
                let path = format!("{dir}/lzma-fail-{}.bin", label.replace(['/', ' '], "_"));
                let _ = std::fs::write(&path, input);
                let first = ta
                    .calls
                    .iter()
                    .zip(tb.calls.iter())
                    .position(|(x, y)| x != y);
                panic!(
                    "{label}: mismatch in={in_chunk} out={out_chunk} input_len={} saved={path}\n oracle: calls={} first_diff={:?} last={:?} out_len={} check={} totals={:?}\n rust:   calls={} first_diff={:?} last={:?} out_len={} check={} totals={:?}\n out_equal={}",
                    input.len(),
                    ta.calls.len(),
                    first.map(|i| ta.calls[i].clone()),
                    ta.calls.last(),
                    ta.output.len(),
                    ta.check,
                    ta.totals,
                    tb.calls.len(),
                    first.map(|i| tb.calls[i].clone()),
                    tb.calls.last(),
                    tb.output.len(),
                    tb.check,
                    tb.totals,
                    ta.output == tb.output
                );
            }
        }
        (a, b) => panic!(
            "{label}: init mismatch oracle={:?} rust={:?}",
            a.err(),
            b.err()
        ),
    }
}

pub fn rs_stream_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<Stream, Ret> {
    move || {
        let mut s = Stream::new();
        match s.stream_decoder(memlimit, flags) {
            Ret::Ok => Ok(s),
            r => Err(r),
        }
    }
}
pub fn rs_auto_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<Stream, Ret> {
    move || {
        let mut s = Stream::new();
        match s.auto_decoder(memlimit, flags) {
            Ret::Ok => Ok(s),
            r => Err(r),
        }
    }
}
pub fn rs_alone_dec(memlimit: u64) -> impl Fn() -> Result<Stream, Ret> {
    move || {
        let mut s = Stream::new();
        match s.alone_decoder(memlimit) {
            Ret::Ok => Ok(s),
            r => Err(r),
        }
    }
}
pub fn rs_raw_dec(specs: Vec<o::Spec>) -> impl Fn() -> Result<Stream, Ret> {
    move || {
        let mut s = Stream::new();
        match s.raw_decoder(&rs_chain(&specs)) {
            Ret::Ok => Ok(s),
            r => Err(r),
        }
    }
}
pub fn o_stream_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<o::Decoder, i32> {
    move || o::Decoder::stream(memlimit, flags)
}
pub fn o_auto_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<o::Decoder, i32> {
    move || o::Decoder::auto(memlimit, flags)
}
pub fn o_alone_dec(memlimit: u64) -> impl Fn() -> Result<o::Decoder, i32> {
    move || o::Decoder::alone(memlimit)
}
pub fn o_raw_dec(specs: Vec<o::Spec>) -> impl Fn() -> Result<o::Decoder, i32> {
    move || o::Decoder::raw(o::Chain::new(&specs))
}

pub fn rs_lzip_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<Stream, Ret> {
    move || {
        let mut s = Stream::new();
        match s.lzip_decoder(memlimit, flags) {
            Ret::Ok => Ok(s),
            r => Err(r),
        }
    }
}
pub fn o_lzip_dec(memlimit: u64, flags: u32) -> impl Fn() -> Result<o::Decoder, i32> {
    move || o::Decoder::lzip(memlimit, flags)
}

/// Builds a lzip member (version `ver`) from raw LZMA1 output of the oracle encoder (lc=3 lp=0 pb=2).
pub fn lzip_member(data: &[u8], ver: u8, dict_log2: u8) -> Vec<u8> {
    let spec = vec![o::Spec::Lzma {
        id: 0x4000000000000001,
        preset: 6,
        dict_size: Some(1u32 << dict_log2),
        lc_lp_pb: Some((3, 0, 2)),
    }];
    let raw = o::raw_encode(&o::Chain::new(&spec), data);
    let mut v = b"LZIP".to_vec();
    v.push(ver);
    v.push(dict_log2);
    v.extend_from_slice(&raw);
    v.extend_from_slice(&rs_lzma::common::crc32::lzma_crc32(data, 0).to_le_bytes());
    v.extend_from_slice(&(data.len() as u64).to_le_bytes());
    if ver > 0 {
        let member = (v.len() + 8) as u64;
        v.extend_from_slice(&member.to_le_bytes());
    }
    v
}
