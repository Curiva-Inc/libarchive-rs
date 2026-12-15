//! Differential harness for the read filters.
//!
//! Both sides open the same bytes with the same filters and read the filtered
//! stream the way the `raw` format does (`read_ahead(1)` / consume), recording
//! every observable: open status and message, every data block, the first
//! error (code, errno, message), the filter chain and the close status.

use archive::entry::Entry;
use archive::error::Status;
use archive::read::filter;
use archive::read::{DataBlock, FormatReader};
use archive::ArchiveRead;
use archive_oracle::{read_archive, DataMode, ReadOptions};

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Outcome {
    /// `(code, errno, message)` of the failing open, if any.
    pub open_err: Option<(i32, i32, Option<String>)>,
    /// Filtered data blocks, in order.
    pub blocks: Vec<Vec<u8>>,
    /// `(code, errno, message)` of the error that ended the data, if any.
    pub data_err: Option<(i32, i32, Option<String>)>,
    /// `(code, name)` of every filter in the chain, top first.
    pub filters: Vec<(i32, String)>,
    pub close: i32,
}

impl Outcome {
    pub fn data(&self) -> Vec<u8> {
        self.blocks.concat()
    }
}

/// The filter names both sides understand.
pub const ALL_FILTERS: &[&str] = &[
    "gzip", "bzip2", "xz", "lzma", "lzip", "lz4", "zstd", "compress", "uu", "rpm", "lrzip", "lzop",
    "grzip",
];

/// Stand-in for the `raw` format: only its bid (so that `open` fails exactly
/// where the C `raw` format makes it fail); the data is read by the harness.
struct RawBid;
impl FormatReader for RawBid {
    fn bid(&mut self, ar: &mut ArchiveRead, _best: i32) -> i32 {
        if ar.read_ahead(1).data.is_none() {
            -1
        } else {
            1
        }
    }
    fn read_header(&mut self, _ar: &mut ArchiveRead, _e: &mut Entry) -> Status {
        Status::Eof
    }
    fn read_data(&mut self, _ar: &mut ArchiveRead, _b: &mut DataBlock) -> Status {
        Status::Eof
    }
}

/// The harness's `raw` stand-in as a boxed format (for tests that build the
/// pipeline themselves).
pub fn raw_bid() -> Box<dyn FormatReader> {
    Box::new(RawBid)
}

fn rust_support(ar: &mut ArchiveRead, name: &str) -> Status {
    match name {
        "all" => ar.support_filter_all(),
        "none" => filter::none::support(ar),
        "gzip" => filter::gzip::support(ar),
        "bzip2" => filter::bzip2::support(ar),
        "xz" => filter::xz::support(ar),
        "lzma" => filter::xz::support_lzma(ar),
        "lzip" => filter::xz::support_lzip(ar),
        "lz4" => filter::lz4::support(ar),
        "zstd" => filter::zstd::support(ar),
        "compress" => filter::compress::support(ar),
        "uu" => filter::uu::support(ar),
        "rpm" => filter::rpm::support(ar),
        "lrzip" => filter::lrzip::support(ar),
        "lzop" => filter::lzop::support(ar),
        "grzip" => filter::grzip::support(ar),
        other => panic!("unknown filter {other}"),
    }
}

/// Read `bytes` through `filters` (empty = all) with the Rust port.
pub fn rust_read(bytes: &[u8], filters: &[&str], chunk: Option<usize>) -> Outcome {
    rust_read_ex(bytes, filters, chunk, true)
}

/// Like [`rust_read`]; `read_data = false` only opens (filter bidding) and
/// reports the chain, for decompression bombs.
pub fn rust_read_ex(
    bytes: &[u8],
    filters: &[&str],
    chunk: Option<usize>,
    read_data: bool,
) -> Outcome {
    let mut out = Outcome::default();
    let mut ar = ArchiveRead::new();
    ar.register_format("raw", Box::new(RawBid));
    if filters.is_empty() {
        rust_support(&mut ar, "all");
    }
    for f in filters {
        rust_support(&mut ar, f);
    }
    let st = match chunk {
        None => ar.open_memory(bytes.to_vec()),
        Some(c) => ar.open_memory2(bytes.to_vec(), c),
    };
    if st != Status::Ok {
        out.open_err = Some((
            st as i32,
            ar.errno(),
            ar.error_string().map(|s| s.to_string()),
        ));
        return out;
    }
    if read_data {
        loop {
            let a = ar.read_ahead(1);
            if a.avail > 0 {
                let n = a.avail as usize;
                out.blocks.push(a.data.unwrap()[..n].to_vec());
                ar.read_consume(n as i64);
            } else if a.avail == 0 {
                break;
            } else {
                out.data_err = Some((
                    a.avail as i32,
                    ar.errno(),
                    ar.error_string().map(|s| s.to_string()),
                ));
                break;
            }
        }
    }
    for i in 0..ar.filter_count() {
        out.filters.push((
            ar.filter_code(i),
            ar.filter_name(i).unwrap_or("").to_string(),
        ));
    }
    out.close = ar.close() as i32;
    out
}

fn st_tuple(s: &archive_oracle::Status) -> (i32, i32, Option<String>) {
    (
        s.code,
        s.errno,
        s.message
            .as_ref()
            .map(|m| String::from_utf8_lossy(m).into_owned()),
    )
}

/// Same through the C oracle (`raw` format).
pub fn c_read(bytes: &[u8], filters: &[&str], chunk: Option<usize>) -> Outcome {
    c_read_ex(bytes, filters, chunk, true)
}

/// Like [`c_read`]; `read_data = false` only opens.
pub fn c_read_ex(bytes: &[u8], filters: &[&str], chunk: Option<usize>, read_data: bool) -> Outcome {
    let mut o = ReadOptions {
        formats: vec!["raw".to_string()],
        filters: filters.iter().map(|s| s.to_string()).collect(),
        chunk_size: chunk,
        ..Default::default()
    };
    o.data_mode = if read_data {
        DataMode::Blocks
    } else {
        DataMode::None
    };
    let rep = read_archive(bytes, &o);
    let mut out = Outcome::default();
    for (label, st) in &rep.setup_errors {
        if label == "open_memory" {
            out.open_err = Some(st_tuple(st));
            return out;
        }
    }
    if let Some(e) = rep.entries.first() {
        out.blocks = e.blocks.iter().map(|(_, b)| b.clone()).collect();
        out.data_err = e.data_error.as_ref().map(st_tuple);
    }
    out.filters = rep
        .filters
        .iter()
        .map(|(c, n)| {
            (
                *c,
                n.as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default(),
            )
        })
        .collect();
    out.close = rep.close.code;
    out
}

/// Assert both sides agree; print a compact diff otherwise.
#[track_caller]
pub fn assert_same(what: &str, c: &Outcome, r: &Outcome) {
    if c == r {
        return;
    }
    let mut m = String::new();
    if c.open_err != r.open_err {
        m += &format!("open: C {:?} vs Rust {:?}\n", c.open_err, r.open_err);
    }
    let (cd, rd) = (c.data(), r.data());
    if cd != rd {
        let i = cd.iter().zip(rd.iter()).position(|(a, b)| a != b);
        m += &format!(
            "data: C {} bytes vs Rust {} bytes, first diff at {:?}\n",
            cd.len(),
            rd.len(),
            i
        );
    }
    if c.blocks.iter().map(|b| b.len()).collect::<Vec<_>>()
        != r.blocks.iter().map(|b| b.len()).collect::<Vec<_>>()
    {
        m += &format!(
            "block sizes: C {:?} vs Rust {:?}\n",
            c.blocks
                .iter()
                .map(|b| b.len())
                .take(20)
                .collect::<Vec<_>>(),
            r.blocks
                .iter()
                .map(|b| b.len())
                .take(20)
                .collect::<Vec<_>>()
        );
    }
    if c.data_err != r.data_err {
        m += &format!("error: C {:?} vs Rust {:?}\n", c.data_err, r.data_err);
    }
    if c.filters != r.filters {
        m += &format!("filters: C {:?} vs Rust {:?}\n", c.filters, r.filters);
    }
    if c.close != r.close {
        m += &format!("close: C {} vs Rust {}\n", c.close, r.close);
    }
    panic!("{what}: outcomes differ\n{m}");
}

/// Deterministic xorshift generator for fixed-seed fuzzing.
pub struct Rng(pub u64);
impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Apply one of several mutations (flip byte, truncate, insert, delete,
/// duplicate range, zero range, append garbage).
pub fn mutate(rng: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut v = src.to_vec();
    if v.is_empty() {
        return vec![rng.next_u64() as u8];
    }
    let n = 1 + rng.below(3);
    for _ in 0..n {
        if v.is_empty() {
            break;
        }
        match rng.below(8) {
            0 | 1 => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            2 => {
                let i = rng.below(v.len());
                v[i] = rng.next_u64() as u8;
            }
            3 => {
                let i = rng.below(v.len());
                v.truncate(i);
            }
            4 => {
                let i = rng.below(v.len());
                v.remove(i);
            }
            5 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, rng.next_u64() as u8);
            }
            6 => {
                let i = rng.below(v.len());
                let l = rng.below(16.min(v.len() - i) + 1);
                for b in &mut v[i..i + l] {
                    *b = 0;
                }
            }
            _ => {
                let l = rng.below(40);
                for _ in 0..l {
                    v.push(rng.next_u64() as u8);
                }
            }
        }
    }
    v
}

// ---------------------------------------------------------------------------
// Corpus helpers
// ---------------------------------------------------------------------------

use archive_oracle::{write_archive, EntrySpec, WriteOptions};

/// Deterministic test payloads of different compressibility.
pub fn datasets() -> Vec<(&'static str, Vec<u8>)> {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let random: Vec<u8> = (0..70_000).map(|_| rng.next_u64() as u8).collect();
    let zeros = vec![0u8; 100_000];
    let words = [
        "alpha", "beta", "gamma", "delta", "kidney", "trial", "archive", "filter", "stream",
    ];
    let mut text = Vec::new();
    while text.len() < 150_000 {
        text.extend_from_slice(words[rng.below(words.len())].as_bytes());
        text.push(if rng.below(9) == 0 { b'\n' } else { b' ' });
    }
    let mut mixed = Vec::new();
    for i in 0..40 {
        mixed.extend_from_slice(&random[i * 100..i * 100 + 700]);
        mixed.extend_from_slice(&text[i * 300..i * 300 + 1500]);
        mixed.extend(std::iter::repeat_n(i as u8, 900));
    }
    vec![
        ("empty", Vec::new()),
        ("one", vec![0x41]),
        ("ten", b"0123456789".to_vec()),
        ("zeros", zeros),
        ("random", random),
        ("text", text),
        ("mixed", mixed),
    ]
}

/// Compress `data` with the C writer's `filter` (raw format), `options` as
/// `archive_write_set_options` strings.
pub fn c_compress(data: &[u8], filter: &str, options: &[&str]) -> Vec<u8> {
    let mut w = WriteOptions::new("raw").filter(filter);
    w.bytes_in_last_block = Some(1);
    for o in options {
        w = w.option(o);
    }
    let rep = write_archive(&[EntrySpec::file("data", data)], &w);
    assert!(rep.is_ok(), "{filter} {options:?}: {:?}", rep.first_error());
    rep.bytes
}

/// Independent `uudecode` (classic and base64 `begin-base64`), for the
/// reference `.uu` files.
pub fn uudecode(text: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(text);
    let mut out = Vec::new();
    let mut in_body = false;
    let mut b64 = false;
    for line in s.lines() {
        if !in_body {
            if line.starts_with("begin-base64 ") {
                in_body = true;
                b64 = true;
            } else if line.starts_with("begin ") {
                in_body = true;
            }
            continue;
        }
        if b64 {
            if line.starts_with("====") {
                break;
            }
            let mut acc = 0u32;
            let mut nb = 0;
            for c in line.bytes() {
                let v = match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => continue,
                } as u32;
                acc = (acc << 6) | v;
                nb += 6;
                if nb >= 8 {
                    nb -= 8;
                    out.push((acc >> nb) as u8);
                    acc &= (1 << nb) - 1;
                }
            }
            continue;
        }
        if line == "end" {
            break;
        }
        let b = line.as_bytes();
        if b.is_empty() {
            continue;
        }
        let n = ((b[0] as usize).wrapping_sub(0x20)) & 0x3f;
        if n == 0 {
            continue;
        }
        let mut decoded = Vec::new();
        for chunk in b[1..].chunks(4) {
            let mut v = [0u32; 4];
            for (i, c) in chunk.iter().enumerate() {
                v[i] = ((*c as u32).wrapping_sub(0x20)) & 0x3f;
            }
            decoded.push(((v[0] << 2) | (v[1] >> 4)) as u8);
            decoded.push(((v[1] << 4) | (v[2] >> 2)) as u8);
            decoded.push(((v[2] << 6) | v[3]) as u8);
        }
        decoded.truncate(n);
        out.extend_from_slice(&decoded);
    }
    out
}

/// Directory of the upstream reference files.
pub fn oracle_test_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap();
    for c in [
        format!("{home}/curiva/libarchive-rs/oracle/libarchive/libarchive/test"),
        format!("{home}/curiva/libarchive-rs-oracle-src/libarchive/libarchive/test"),
    ] {
        let p = std::path::PathBuf::from(c);
        if p.is_dir() {
            return p;
        }
    }
    panic!("oracle test directory not found");
}
