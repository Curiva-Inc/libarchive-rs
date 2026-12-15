//! Differential tests of the write filters against the C oracle.
//!
//! Both sides get the same filter, options, block settings and raw byte chunks
//! (pushed with `__archive_write_output` / `ArchiveWrite::write_output`, no
//! format involved) and must produce the same client writes, status codes and
//! error strings.

#![allow(clippy::missing_safety_doc, clippy::manual_is_multiple_of)]

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::rc::Rc;

use archive::error::Status;
use archive::write::{ArchiveWrite, WriteSink};
use archive_oracle::ffi as c;

extern "C" {
    fn __archive_write_output(a: *mut c::archive, buff: *const c_void, len: usize) -> c_int;
}

#[derive(Clone, Default)]
struct Case {
    filter: String,
    /// `None` value = the option is negated (`!key`).
    opts: Vec<(String, Option<String>)>,
    bpb: Option<i32>,
    bilb: Option<i32>,
    chunks: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
struct Outcome {
    add: (i32, Option<String>),
    opts: Vec<(i32, Option<String>)>,
    open: (i32, Option<String>),
    writes: Vec<(i32, Option<String>)>,
    close: (i32, Option<String>),
    chunks: Vec<Vec<u8>>,
}

impl Outcome {
    fn bytes(&self) -> Vec<u8> {
        self.chunks.concat()
    }
    fn sizes(&self) -> Vec<usize> {
        self.chunks.iter().map(|c| c.len()).collect()
    }
}

// ---------------------------------------------------------------- C side

struct CSink {
    chunks: Vec<Vec<u8>>,
}

unsafe extern "C" fn c_write(
    _a: *mut c::archive,
    cd: *mut c_void,
    buf: *const c_void,
    len: usize,
) -> isize {
    let s = &mut *(cd as *mut CSink);
    s.chunks
        .push(std::slice::from_raw_parts(buf as *const u8, len).to_vec());
    len as isize
}

unsafe fn c_err(a: *mut c::archive) -> Option<String> {
    let p = c::archive_error_string(a);
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_string_lossy().into_owned())
    }
}

fn run_c(case: &Case) -> Outcome {
    unsafe {
        let a = c::archive_write_new();
        let mut o = Outcome::default();
        if let Some(b) = case.bpb {
            c::archive_write_set_bytes_per_block(a, b);
        }
        if let Some(b) = case.bilb {
            c::archive_write_set_bytes_in_last_block(a, b);
        }
        let name = CString::new(case.filter.clone()).unwrap();
        let r = c::archive_write_add_filter_by_name(a, name.as_ptr());
        o.add = (r, c_err(a));
        if r < -20 {
            c::archive_write_free(a);
            return o;
        }
        for (k, v) in &case.opts {
            let k = CString::new(k.clone()).unwrap();
            let v = v.as_ref().map(|v| CString::new(v.clone()).unwrap());
            let r = c::archive_write_set_filter_option(
                a,
                std::ptr::null(),
                k.as_ptr(),
                v.as_ref()
                    .map_or(std::ptr::null(), |v| v.as_ptr() as *const c_char),
            );
            o.opts.push((r, c_err(a)));
        }
        let mut sink = Box::new(CSink { chunks: Vec::new() });
        let r = c::archive_write_open2(
            a,
            &mut *sink as *mut CSink as *mut c_void,
            None,
            Some(c_write),
            None,
            None,
        );
        o.open = (r, c_err(a));
        if r == 0 {
            for ch in &case.chunks {
                let r = __archive_write_output(a as *mut _, ch.as_ptr() as *const c_void, ch.len());
                o.writes.push((r, c_err(a)));
            }
            let r = c::archive_write_close(a);
            o.close = (r, c_err(a));
        }
        c::archive_write_free(a);
        o.chunks = std::mem::take(&mut sink.chunks);
        o
    }
}

// ------------------------------------------------------------- Rust side

struct RSink(Rc<RefCell<Vec<Vec<u8>>>>);
impl WriteSink for RSink {
    fn write(&mut self, _a: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.0.borrow_mut().push(data.to_vec());
        data.len() as isize
    }
}

fn rerr(ar: &ArchiveWrite) -> Option<String> {
    ar.error_string().map(|s| s.to_string())
}

fn run_rust(case: &Case) -> Outcome {
    let mut ar = ArchiveWrite::new();
    let mut o = Outcome::default();
    if let Some(b) = case.bpb {
        ar.set_bytes_per_block(b);
    }
    if let Some(b) = case.bilb {
        ar.set_bytes_in_last_block(b);
    }
    let r = ar.add_filter_by_name(&case.filter);
    o.add = (r as i32, rerr(&ar));
    if r < Status::Warn {
        return o;
    }
    for (k, v) in &case.opts {
        let r = ar.set_filter_option(None, Some(k), v.as_deref());
        o.opts.push((r as i32, rerr(&ar)));
    }
    let store = Rc::new(RefCell::new(Vec::new()));
    let r = ar.open(Box::new(RSink(store.clone())));
    o.open = (r as i32, rerr(&ar));
    if r == Status::Ok {
        for ch in &case.chunks {
            let r = ar.write_output(ch);
            o.writes.push((r as i32, rerr(&ar)));
        }
        let r = ar.close();
        o.close = (r as i32, rerr(&ar));
    }
    drop(ar);
    o.chunks = store.borrow().clone();
    o
}

// ---------------------------------------------------------------- data

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn random_bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| (r.next() >> 24) as u8).collect()
}

fn text_bytes(seed: u64, n: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "archive",
        "entry",
        "filter",
        "block",
        "stream",
        "write",
        "the",
        "of",
        "data",
        "header",
        "compress",
        "libarchive",
    ];
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        v.extend_from_slice(WORDS[(r.next() % 12) as usize].as_bytes());
        v.push(if r.next() % 9 == 0 { b'\n' } else { b' ' });
    }
    v.truncate(n);
    v
}

fn mixed_bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut k = 0u64;
    while v.len() < n {
        let part = match k % 4 {
            0 => text_bytes(seed + k, 20_000),
            1 => random_bytes(seed + k, 3_000),
            2 => vec![0u8; 50_000],
            _ => (0..8_000u32).map(|i| (i % 251) as u8).collect(),
        };
        v.extend_from_slice(&part);
        k += 1;
    }
    v.truncate(n);
    v
}

fn split(data: &[u8], pat: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut k = 0;
    while i < data.len() {
        let n = pat[k % pat.len()].min(data.len() - i).max(1);
        out.push(data[i..i + n].to_vec());
        i += n;
        k += 1;
    }
    out
}

fn datasets() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("one", vec![b'x']),
        ("tiny-text", b"hello, libarchive\n".to_vec()),
        ("zeros-100k", vec![0u8; 100_000]),
        ("text-200k", text_bytes(7, 200_000)),
        ("random-70k", random_bytes(11, 70_000)),
        ("mixed-1m", mixed_bytes(3, 1_000_000)),
    ]
}

fn chunkings() -> Vec<Vec<usize>> {
    vec![
        vec![usize::MAX],
        vec![1],
        vec![7, 100, 4096],
        vec![65536, 3],
        vec![10240],
        vec![200_000],
        vec![65541],
    ]
}

/// Compare two outcomes; `strict_chunks` also compares the client write sizes.
fn assert_same(what: &str, c: &Outcome, r: &Outcome, strict_chunks: bool) {
    assert_eq!(c.add, r.add, "{what}: add");
    assert_eq!(c.opts, r.opts, "{what}: options");
    assert_eq!(c.open, r.open, "{what}: open");
    assert_eq!(c.writes, r.writes, "{what}: writes");
    assert_eq!(c.close, r.close, "{what}: close");
    if strict_chunks {
        assert_eq!(c.sizes(), r.sizes(), "{what}: client write sizes");
    }
    let (cb, rb) = (c.bytes(), r.bytes());
    if cb != rb {
        let at = cb.iter().zip(rb.iter()).position(|(a, b)| a != b);
        panic!(
            "{what}: output differs (C {} bytes, Rust {} bytes, first diff at {:?})",
            cb.len(),
            rb.len(),
            at
        );
    }
}

fn mk(filter: &str, opts: &[(&str, Option<&str>)], data: &[u8], pat: &[usize]) -> Case {
    Case {
        filter: filter.to_string(),
        opts: opts
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(|v| v.to_string())))
            .collect(),
        bpb: None,
        bilb: None,
        chunks: split(data, pat),
    }
}

fn mask_gzip_mtime(o: &mut Outcome) {
    let mut b = o.bytes();
    if b.len() >= 8 {
        b[4..8].fill(0);
    }
    // Re-split is not needed: the masked bytes live in the first chunk.
    let first = &mut o.chunks[0];
    first[4..8].fill(0);
    let _ = b;
}

/// Run a whole matrix for `filter` with the given option sets.
fn matrix(filter: &str, optsets: &[Vec<(&str, Option<&str>)>], gz: bool) {
    let sets = datasets();
    // C lz4 closes a stream that never got a write by dereferencing a NULL
    // xxh32 state (crash); the empty input is not comparable for it.
    let skip_empty = filter == "lz4";
    for opts in optsets {
        for (dname, data) in &sets {
            if skip_empty && data.is_empty() {
                continue;
            }
            for pat in chunkings() {
                // Large 1-byte chunking is slow for the big inputs; keep it to small data.
                if pat == vec![1] && data.len() > 100_000 {
                    continue;
                }
                let case = mk(filter, opts, data, &pat);
                let mut c = run_c(&case);
                let mut r = run_rust(&case);
                if gz && !c.chunks.is_empty() {
                    mask_gzip_mtime(&mut c);
                    mask_gzip_mtime(&mut r);
                }
                let what = format!("{filter} {opts:?} {dname} {pat:?}");
                assert_same(&what, &c, &r, true);
                if !data.is_empty() && c.close.0 == 0 {
                    assert!(!c.bytes().is_empty(), "{what}: vacuous test (no output)");
                }
            }
        }
    }
}

// ----------------------------------------------------------------- tests

#[test]
fn gzip_matrix() {
    matrix(
        "gzip",
        &[
            vec![("timestamp", None)],
            vec![("timestamp", None), ("compression-level", Some("1"))],
            vec![("timestamp", None), ("compression-level", Some("9"))],
            vec![("timestamp", None), ("compression-level", Some("0"))],
            vec![
                ("timestamp", None),
                ("original-filename", Some("a/b name.tar")),
            ],
        ],
        false,
    );
    // Default: current time in the header (masked).
    matrix("gzip", &[vec![]], true);
}

#[test]
fn gzip_options_and_errors() {
    let long = "x".repeat(70_000);
    for opts in [
        vec![("compression-level", Some("12"))],
        vec![("compression-level", None)],
        vec![
            ("original-filename", Some(long.as_str())),
            ("timestamp", None),
        ],
        vec![("bogus", Some("1"))],
        vec![("compression-level", Some(""))],
    ] {
        let case = mk("gzip", &opts, b"data data data", &[usize::MAX]);
        assert_same(&format!("{opts:?}"), &run_c(&case), &run_rust(&case), true);
    }
    // bytes_per_block variants
    for (bpb, bilb) in [
        (Some(512), None),
        (Some(10240), Some(1)),
        (Some(0), None),
        (Some(100_000), Some(512)),
    ] {
        let mut case = mk(
            "gzip",
            &[("timestamp", None)],
            &text_bytes(1, 300_000),
            &[5000],
        );
        case.bpb = bpb;
        case.bilb = bilb;
        assert_same(
            &format!("bpb {bpb:?} {bilb:?}"),
            &run_c(&case),
            &run_rust(&case),
            true,
        );
    }
}

#[test]
fn bzip2_matrix() {
    matrix(
        "bzip2",
        &[
            vec![],
            vec![("compression-level", Some("1"))],
            vec![("compression-level", Some("0"))],
            vec![("compression-level", Some("5"))],
        ],
        false,
    );
}

#[test]
fn bzip2_options() {
    for opts in [
        vec![("compression-level", Some("x"))],
        vec![("compression-level", Some("10"))],
        vec![("threads", Some("2"))],
    ] {
        let case = mk("bzip2", &opts, b"abcabcabc", &[usize::MAX]);
        assert_same(&format!("{opts:?}"), &run_c(&case), &run_rust(&case), true);
    }
}

#[test]
fn compress_matrix() {
    matrix("compress", &[vec![]], false);
}

#[test]
fn compress_big_table_reset() {
    // Enough varied data to fill the 16-bit code table and trigger clear codes.
    let data = mixed_bytes(99, 6_000_000);
    for pat in [vec![usize::MAX], vec![65536], vec![1000]] {
        let case = mk("compress", &[], &data, &pat);
        assert_same("compress big", &run_c(&case), &run_rust(&case), true);
    }
}

#[test]
fn uuencode_matrix() {
    matrix(
        "uuencode",
        &[
            vec![],
            vec![("mode", Some("755")), ("name", Some("foo.tar"))],
            vec![("mode", Some("7x7")), ("name", Some(""))],
        ],
        false,
    );
}

#[test]
fn b64encode_matrix() {
    matrix(
        "b64encode",
        &[
            vec![],
            vec![("mode", Some("600")), ("name", Some("bar.bin"))],
        ],
        false,
    );
}

#[test]
fn uu_b64_options_errors() {
    for f in ["uuencode", "b64encode"] {
        for opts in [
            vec![("mode", None)],
            vec![("name", None)],
            vec![("mode", Some("0777777"))],
            vec![("other", Some("1"))],
        ] {
            let case = mk(f, &opts, b"0123456789", &[usize::MAX]);
            assert_same(
                &format!("{f} {opts:?}"),
                &run_c(&case),
                &run_rust(&case),
                true,
            );
        }
    }
}

#[test]
fn xz_matrix() {
    matrix(
        "xz",
        &[
            vec![],
            vec![("compression-level", Some("0"))],
            vec![("compression-level", Some("9"))],
            vec![("compression-level", Some("3")), ("threads", Some("1"))],
        ],
        false,
    );
}

#[test]
fn lzma_matrix() {
    matrix(
        "lzma",
        &[
            vec![],
            vec![("compression-level", Some("1"))],
            vec![("compression-level", Some("9"))],
        ],
        false,
    );
}

#[test]
fn lzip_matrix() {
    matrix(
        "lzip",
        &[
            vec![],
            vec![("compression-level", Some("0"))],
            vec![("compression-level", Some("2"))],
            vec![("compression-level", Some("9"))],
        ],
        false,
    );
}

#[test]
fn xz_options_errors() {
    for f in ["xz", "lzma", "lzip"] {
        for opts in [
            vec![("compression-level", Some("a"))],
            vec![("threads", Some("x"))],
            vec![("threads", Some(""))],
            vec![("threads", None)],
            vec![("bogus", None)],
        ] {
            let case = mk(f, &opts, b"abcabcabcabc", &[usize::MAX]);
            let (c, r) = (run_c(&case), run_rust(&case));
            // threads=0/"" picks the CPU count (MT stream): only compare statuses.
            assert_eq!(c.opts, r.opts, "{f} {opts:?} options");
        }
    }
}

#[test]
fn lz4_matrix() {
    matrix(
        "lz4",
        &[
            vec![],
            vec![("compression-level", Some("9"))],
            vec![
                ("compression-level", Some("3")),
                ("block-checksum", Some("1")),
            ],
            vec![("stream-checksum", None), ("block-size", Some("4"))],
            vec![("block-size", Some("5"))],
        ],
        false,
    );
}

#[test]
fn lz4_dependent_matrix() {
    matrix(
        "lz4",
        &[
            vec![("block-dependence", Some("1")), ("block-size", Some("4"))],
            vec![
                ("block-dependence", Some("1")),
                ("block-size", Some("4")),
                ("block-checksum", Some("1")),
            ],
            vec![
                ("block-dependence", Some("1")),
                ("block-size", Some("4")),
                ("compression-level", Some("5")),
            ],
            vec![
                ("block-dependence", Some("1")),
                ("block-size", Some("4")),
                ("compression-level", Some("9")),
            ],
            vec![("block-dependence", Some("1")), ("block-size", Some("5"))],
        ],
        false,
    );
}

#[test]
fn lz4_options_errors() {
    for opts in [
        vec![("compression-level", Some("0"))],
        vec![("compression-level", Some("10"))],
        vec![("compression-level", None)],
        vec![("block-size", Some("3"))],
        vec![("block-size", Some("8"))],
        vec![("block-size", None)],
        vec![("bogus", Some("1"))],
    ] {
        let case = mk("lz4", &opts, b"abcabcabcabc", &[usize::MAX]);
        assert_same(&format!("{opts:?}"), &run_c(&case), &run_rust(&case), true);
    }
}

#[test]
fn zstd_matrix() {
    matrix(
        "zstd",
        &[
            vec![],
            vec![("compression-level", Some("1"))],
            vec![("compression-level", Some("9"))],
            vec![("compression-level", Some("19"))],
            vec![("compression-level", Some("-5"))],
            vec![("long", Some("24"))],
        ],
        false,
    );
}

#[test]
fn zstd_options_errors() {
    for opts in [
        vec![("compression-level", Some("23"))],
        vec![("compression-level", Some("-131073"))],
        vec![("compression-level", Some("x"))],
        vec![("compression-level", Some(""))],
        vec![("compression-level", None)],
        vec![("long", Some("9"))],
        vec![("long", Some("32"))],
        vec![("threads", Some("-1"))],
        vec![("frame-per-file", Some("1"))],
        vec![("min-frame-in", Some("1K"))],
        vec![("min-frame-size", Some("2MB"))],
        vec![("max-frame-in", Some("512"))],
        vec![("max-frame-in", Some("1k"))],
        vec![("max-frame-out", Some("-5"))],
        vec![("max-frame-out", Some("99999999999999999999999"))],
        vec![("bogus", Some("1"))],
    ] {
        let case = mk("zstd", &opts, b"abcabcabcabc", &[usize::MAX]);
        assert_same(&format!("{opts:?}"), &run_c(&case), &run_rust(&case), true);
    }
}

#[test]
fn zstd_max_frame_matrix() {
    for opts in [
        vec![("max-frame-in", Some("4k"))],
        vec![("max-frame-out", Some("2k"))],
        vec![
            ("max-frame-in", Some("1k")),
            ("compression-level", Some("1")),
        ],
    ] {
        let data = mixed_bytes(5, 300_000);
        for pat in [vec![usize::MAX], vec![777]] {
            let case = mk("zstd", &opts, &data, &pat);
            assert_same(
                &format!("{opts:?} {pat:?}"),
                &run_c(&case),
                &run_rust(&case),
                true,
            );
        }
    }
}

// ---------------------------------------------------- program filters

fn c_program(cmd: &str, case: &Case) -> Outcome {
    unsafe {
        let a = c::archive_write_new();
        let mut o = Outcome::default();
        let cmd = CString::new(cmd).unwrap();
        let r = c::archive_write_add_filter_program(a, cmd.as_ptr());
        o.add = (r, c_err(a));
        let mut sink = Box::new(CSink { chunks: Vec::new() });
        let r = c::archive_write_open2(
            a,
            &mut *sink as *mut CSink as *mut c_void,
            None,
            Some(c_write),
            None,
            None,
        );
        o.open = (r, c_err(a));
        if r == 0 {
            for ch in &case.chunks {
                let r = __archive_write_output(a as *mut _, ch.as_ptr() as *const c_void, ch.len());
                o.writes.push((r, c_err(a)));
                if r != 0 {
                    break;
                }
            }
            let r = c::archive_write_close(a);
            o.close = (r, c_err(a));
        }
        c::archive_write_free(a);
        o.chunks = std::mem::take(&mut sink.chunks);
        o
    }
}

fn r_program(cmd: &str, case: &Case) -> Outcome {
    let mut ar = ArchiveWrite::new();
    let mut o = Outcome::default();
    let r = archive::write::filter::program::add(&mut ar, cmd);
    o.add = (r as i32, rerr(&ar));
    let store = Rc::new(RefCell::new(Vec::new()));
    let r = ar.open(Box::new(RSink(store.clone())));
    o.open = (r as i32, rerr(&ar));
    if r == Status::Ok {
        for ch in &case.chunks {
            let r = ar.write_output(ch);
            o.writes.push((r as i32, rerr(&ar)));
            if r != Status::Ok {
                break;
            }
        }
        let r = ar.close();
        o.close = (r as i32, rerr(&ar));
    }
    drop(ar);
    o.chunks = store.borrow().clone();
    o
}

#[test]
fn program_filter() {
    for cmd in [
        "cat",
        "tr a-z A-Z",
        "gzip -n -c",
        "/bin/sh -c \"exit 3\"",
        "false",
        "no-such-program-xyz",
        "\"unterminated",
        "",
    ] {
        for (dname, data) in datasets() {
            let case = mk("", &[], &data, &[4096, 17]);
            let (c, r) = (c_program(cmd, &case), r_program(cmd, &case));
            let what = format!("program {cmd:?} {dname}");
            assert_eq!(c.add, r.add, "{what}: add");
            assert_eq!(c.open, r.open, "{what}: open");
            assert_eq!(c.close, r.close, "{what}: close");
            // `false`/`sh -c exit` close the pipe before reading: write errors are racy in C.
            if !matches!(cmd, "false" | "/bin/sh -c \"exit 3\"") {
                assert_eq!(c.writes, r.writes, "{what}: writes");
                assert_eq!(c.bytes(), r.bytes(), "{what}: bytes");
            }
        }
    }
}

#[test]
fn external_program_filters_missing() {
    // lrzip/grzip/lzop are not installed on this host: both sides take the same path.
    for f in ["lrzip", "grzip", "lzop"] {
        for (dname, data) in datasets() {
            let case = mk(f, &[], &data, &[4096]);
            let (c, r) = (run_c(&case), run_rust(&case));
            assert_eq!(c.add, r.add, "{f} {dname}: add");
            assert_eq!(c.open, r.open, "{f} {dname}: open");
            assert_eq!(c.close, r.close, "{f} {dname}: close");
        }
    }
}

#[test]
fn lrzip_lzop_options() {
    for (f, opts) in [
        ("lrzip", vec![("compression", Some("bzip2"))]),
        ("lrzip", vec![("compression", Some("nope"))]),
        ("lrzip", vec![("compression", None)]),
        ("lrzip", vec![("compression-level", Some("0"))]),
        ("lrzip", vec![("compression-level", Some("9"))]),
        ("lzop", vec![("compression-level", Some("5"))]),
        ("lzop", vec![("compression-level", Some("x"))]),
        ("grzip", vec![("anything", Some("1"))]),
    ] {
        let case = mk(f, &opts, b"abc", &[usize::MAX]);
        let (c, r) = (run_c(&case), run_rust(&case));
        assert_eq!(c.add, r.add, "{f} {opts:?}: add");
        assert_eq!(c.opts, r.opts, "{f} {opts:?}: opts");
    }
}

#[test]
fn blocking_matrix() {
    // bytes_per_block / bytes_in_last_block drive the internal buffer sizes and the
    // client write sizes of every filter.
    let data = mixed_bytes(21, 400_000);
    for f in [
        "gzip",
        "bzip2",
        "compress",
        "xz",
        "lzma",
        "lzip",
        "lz4",
        "zstd",
        "uuencode",
        "b64encode",
    ] {
        for (bpb, bilb) in [
            (Some(1), None),
            (Some(512), Some(1)),
            (Some(10240), None),
            (Some(10240), Some(512)),
            (Some(70000), None),
            (Some(0), None),
            (Some(1 << 20), Some(1)),
        ] {
            let mut case = mk(
                f,
                if f == "gzip" {
                    &[("timestamp", None)]
                } else {
                    &[]
                },
                &data,
                &[9000],
            );
            case.bpb = bpb;
            case.bilb = bilb;
            assert_same(
                &format!("{f} bpb {bpb:?} bilb {bilb:?}"),
                &run_c(&case),
                &run_rust(&case),
                true,
            );
        }
    }
}

/// Probe: xz with threads != 1 (liblzma multi-threaded stream encoder in C).
#[test]
#[ignore = "documents the rs-lzma MT gap: lzma_stream_encoder_mt is not ported"]
fn xz_threads_probe() {
    for (dname, data) in datasets() {
        let case = mk("xz", &[("threads", Some("2"))], &data, &[65536]);
        let (c, r) = (run_c(&case), run_rust(&case));
        eprintln!(
            "{dname}: C {} bytes, Rust {} bytes, equal={}",
            c.bytes().len(),
            r.bytes().len(),
            c.bytes() == r.bytes()
        );
    }
}
