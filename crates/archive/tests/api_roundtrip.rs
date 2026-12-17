//! Self-contained tests of the public API: write an archive with the port, read it back with the port, check
//! the result.
//!
//! These need no C oracle, no downloads and no test corpus, so they run in a bare
//! `cargo test -p curiva-libarchive --test api_roundtrip`. They do not show identity with the C library (that is the job
//! of the differential suites); they show that the documented entry points work together, that formats and
//! filters are detected on read, and that damaged input is reported as an error instead of a panic.

use std::panic::{catch_unwind, AssertUnwindSafe};

use archive::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use archive::error::Status;
use archive::util::*;
use archive::write::MemoryOutput;
use archive::{ArchiveRead, ArchiveWrite};

// ---- test data ----

/// One archive member as the tests see it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    name: String,
    /// File type and permission bits (`AE_IFREG | 0o644`).
    mode: u32,
    mtime: i64,
    data: Vec<u8>,
    symlink: Option<String>,
}

fn file(name: &str, perm: u32, mtime: i64, data: Vec<u8>) -> Item {
    Item {
        name: name.into(),
        mode: AE_IFREG | perm,
        mtime,
        data,
        symlink: None,
    }
}

fn dir(name: &str, perm: u32, mtime: i64) -> Item {
    Item {
        name: name.into(),
        mode: AE_IFDIR | perm,
        mtime,
        data: Vec::new(),
        symlink: None,
    }
}

fn symlink(name: &str, target: &str, mtime: i64) -> Item {
    Item {
        name: name.into(),
        mode: AE_IFLNK | 0o777,
        mtime,
        data: Vec::new(),
        symlink: Some(target.into()),
    }
}

/// Deterministic bytes. `compressible` mixes runs and text so that every codec has matches to find.
fn bytes(len: usize, seed: u64, compressible: bool) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let r = next();
        if compressible {
            let run = 1 + (r >> 8) as usize % 40;
            let byte = b"the quick brown fox \n\0"[(r % 22) as usize];
            for i in 0..run.min(len - out.len()) {
                out.push(if i % 7 == 6 { (r >> 16) as u8 } else { byte });
            }
        } else {
            out.push((r >> 24) as u8);
        }
    }
    out
}

/// Even seconds after 1980, so the value survives every format (DOS time in zip has a 2 s step).
const T0: i64 = 1_700_000_000;

/// A directory, files of several sizes (one empty), and a symlink.
fn sample_items() -> Vec<Item> {
    vec![
        dir("docs/", 0o755, T0),
        file(
            "docs/readme.txt",
            0o644,
            T0 + 2,
            b"hello, archive\n".to_vec(),
        ),
        file("docs/empty", 0o600, T0 + 4, Vec::new()),
        file("docs/data.bin", 0o640, T0 + 6, bytes(70_000, 1, false)),
        file("docs/text.log", 0o444, T0 + 8, bytes(150_000, 2, true)),
        file("run.sh", 0o755, T0 + 10, b"#!/bin/sh\nexit 0\n".to_vec()),
        symlink("docs/link", "readme.txt", T0 + 12),
    ]
}

// ---- writing ----

/// Formats the port can both write and read back, with what each can store.
#[derive(Clone, Copy, Debug)]
struct Format {
    /// Name for `ArchiveWrite::set_format_by_name`.
    name: &'static str,
    /// `ARCHIVE_FORMAT_*` family the reader must report.
    family: i32,
    dirs: bool,
    symlinks: bool,
    /// The longest of the paths made by `long_path` that the format holds.
    max_path: usize,
    /// The reader lists entries in another order than they were written (7zip: files with data first).
    reorders: bool,
}

const FORMATS: &[Format] = &[
    Format {
        name: "pax",
        family: ARCHIVE_FORMAT_TAR,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "paxr",
        family: ARCHIVE_FORMAT_TAR,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "ustar",
        family: ARCHIVE_FORMAT_TAR,
        dirs: true,
        symlinks: true,
        max_path: 230,
        reorders: false,
    },
    Format {
        name: "gnutar",
        family: ARCHIVE_FORMAT_TAR,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "v7tar",
        family: ARCHIVE_FORMAT_TAR,
        dirs: true,
        symlinks: true,
        max_path: 99,
        reorders: false,
    },
    Format {
        name: "cpio",
        family: ARCHIVE_FORMAT_CPIO,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "newc",
        family: ARCHIVE_FORMAT_CPIO,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "bin",
        family: ARCHIVE_FORMAT_CPIO,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "zip",
        family: ARCHIVE_FORMAT_ZIP,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "7zip",
        family: ARCHIVE_FORMAT_7ZIP,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: true,
    },
    Format {
        name: "xar",
        family: ARCHIVE_FORMAT_XAR,
        dirs: true,
        symlinks: true,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "arbsd",
        family: ARCHIVE_FORMAT_AR,
        dirs: false,
        symlinks: false,
        max_path: 4096,
        reorders: false,
    },
    Format {
        name: "argnu",
        family: ARCHIVE_FORMAT_AR,
        dirs: false,
        symlinks: false,
        max_path: 15,
        reorders: false,
    },
];

fn format(name: &str) -> Format {
    *FORMATS
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no format {name}"))
}

/// Filters the port can both write and read back, with the code the reader must report.
const FILTERS: &[(&str, i32)] = &[
    ("gzip", ARCHIVE_FILTER_GZIP),
    ("bzip2", ARCHIVE_FILTER_BZIP2),
    ("xz", ARCHIVE_FILTER_XZ),
    ("lzma", ARCHIVE_FILTER_LZMA),
    ("lzip", ARCHIVE_FILTER_LZIP),
    ("zstd", ARCHIVE_FILTER_ZSTD),
    ("lz4", ARCHIVE_FILTER_LZ4),
    ("compress", ARCHIVE_FILTER_COMPRESS),
    ("uuencode", ARCHIVE_FILTER_UU),
    ("b64encode", ARCHIVE_FILTER_UU),
];

/// What the items look like after a trip through `format`: `ar` has no directories, links or paths.
fn expected(format: Format, items: &[Item]) -> Vec<Item> {
    items
        .iter()
        .filter(|it| format.dirs || it.mode & AE_IFMT != AE_IFDIR)
        .filter(|it| format.symlinks || it.symlink.is_none())
        .map(|it| {
            let mut it = it.clone();
            if format.family == ARCHIVE_FORMAT_AR {
                it.name = it.name.rsplit('/').next().unwrap().to_string();
            }
            it
        })
        .collect()
}

fn entry_for(it: &Item) -> Entry {
    let mut e = Entry::new();
    e.set_pathname(it.name.as_str());
    e.set_mode(it.mode);
    e.set_mtime(it.mtime, 0);
    e.set_uid(1000);
    e.set_gid(100);
    if let Some(target) = &it.symlink {
        e.set_symlink(target.as_str());
        e.set_size(0);
    } else {
        e.set_size(it.data.len() as i64);
    }
    e
}

/// Starts an in-memory archive; `Err` carries the library's message.
fn begin(
    format: &str,
    filters: &[&str],
    options: Option<&str>,
) -> Result<(ArchiveWrite, MemoryOutput), String> {
    let mut a = ArchiveWrite::new();
    let check = |a: &ArchiveWrite, r: Status, what: &str| {
        if r < Status::Warn {
            Err(format!(
                "{what}: {:?}: {}",
                r,
                a.error_string().unwrap_or("(no message)")
            ))
        } else {
            Ok(())
        }
    };
    let r = a.set_format_by_name(format);
    check(&a, r, "set_format_by_name")?;
    for f in filters {
        let r = a.add_filter_by_name(f);
        check(&a, r, "add_filter_by_name")?;
    }
    if options.is_some() {
        let r = a.set_options(options);
        check(&a, r, "set_options")?;
    }
    let out = MemoryOutput::with_capacity(1 << 30);
    let r = a.open_memory(&out);
    check(&a, r, "open_memory")?;
    Ok((a, out))
}

fn add(a: &mut ArchiveWrite, it: &Item) -> Result<(), String> {
    let mut e = entry_for(it);
    let r = a.write_header(&mut e);
    if r < Status::Warn {
        return Err(format!(
            "write_header {}: {:?}: {}",
            it.name,
            r,
            a.error_string().unwrap_or("")
        ));
    }
    // Hand the data over in uneven pieces, as a real caller reading a file would.
    for chunk in it.data.chunks(60_000) {
        let n = a.write_data(chunk);
        if n != chunk.len() as isize {
            return Err(format!(
                "write_data {}: {n}: {}",
                it.name,
                a.error_string().unwrap_or("")
            ));
        }
    }
    let r = a.finish_entry();
    if r < Status::Warn {
        return Err(format!(
            "finish_entry {}: {:?}: {}",
            it.name,
            r,
            a.error_string().unwrap_or("")
        ));
    }
    Ok(())
}

fn try_write(
    format: &str,
    filters: &[&str],
    options: Option<&str>,
    items: &[Item],
) -> Result<Vec<u8>, String> {
    let (mut a, out) = begin(format, filters, options)?;
    for it in items {
        add(&mut a, it)?;
    }
    let r = a.close();
    if r < Status::Warn {
        return Err(format!(
            "close: {:?}: {}",
            r,
            a.error_string().unwrap_or("")
        ));
    }
    assert_eq!(a.free(), Status::Ok);
    Ok(out.to_vec())
}

fn write(format: &str, filters: &[&str], items: &[Item]) -> Vec<u8> {
    try_write(format, filters, None, items).unwrap_or_else(|e| panic!("{format}+{filters:?}: {e}"))
}

// ---- reading ----

/// Everything a read produced. `error` is the first failure; entries before it are complete.
#[derive(Debug, Default)]
struct ReadResult {
    items: Vec<Item>,
    format: i32,
    format_name: String,
    /// Filter names, starting with the one next to the format, without the final "none" (the client).
    filters: Vec<String>,
    filter_codes: Vec<i32>,
    error: Option<String>,
}

/// Upper bounds so that a damaged archive cannot make a test run away.
const MAX_ENTRIES: usize = 100_000;
const MAX_BYTES: usize = 1 << 30;

fn item_of(e: &Entry) -> Item {
    Item {
        name: String::from_utf8_lossy(e.pathname().unwrap_or(b"")).into_owned(),
        mode: e.mode(),
        mtime: e.mtime(),
        data: Vec::new(),
        symlink: e.symlink().map(|s| String::from_utf8_lossy(s).into_owned()),
    }
}

/// Reads with format and filter auto-detection. `setup` runs before the archive is opened.
fn read_with(a: &mut ArchiveRead, open: impl FnOnce(&mut ArchiveRead) -> Status) -> ReadResult {
    let mut res = ReadResult::default();
    let r = open(a);
    if r < Status::Warn {
        res.error = Some(format!(
            "open: {}",
            a.error_string().unwrap_or("(no message)")
        ));
        return res;
    }
    let mut entry = Entry::new();
    let mut total = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let r = a.next_header2(&mut entry);
        if r == Status::Eof {
            break;
        }
        if r < Status::Warn {
            res.error = Some(format!(
                "next_header: {}",
                a.error_string().unwrap_or("(no message)")
            ));
            break;
        }
        let mut it = item_of(&entry);
        // A link has no data. (Do not ask for it either: 7zip stores the target as the entry's contents, and
        // `read_data` then returns that many zero bytes, as the C library does.)
        while entry.filetype() != AE_IFLNK {
            let n = a.read_data(&mut buf);
            if n < 0 {
                res.error = Some(format!(
                    "read_data: {}",
                    a.error_string().unwrap_or("(no message)")
                ));
                break;
            }
            if n == 0 {
                break;
            }
            it.data.extend_from_slice(&buf[..n as usize]);
            total += n as usize;
            if total > MAX_BYTES {
                res.error = Some("test limit: too much data".into());
                break;
            }
        }
        if res.error.is_some() {
            break;
        }
        res.items.push(it);
        if res.items.len() > MAX_ENTRIES {
            res.error = Some("test limit: too many entries".into());
            break;
        }
    }
    res.format = a.format();
    res.format_name = a.format_name().unwrap_or("").to_string();
    // Filter 0 is the one the format reads from; the last one is the client ("none").
    for i in 0..a.filter_count() - 1 {
        res.filters.push(a.filter_name(i).unwrap_or("").to_string());
        res.filter_codes.push(a.filter_code(i));
    }
    let r = a.close();
    if r < Status::Warn && res.error.is_none() {
        res.error = Some(format!(
            "close: {}",
            a.error_string().unwrap_or("(no message)")
        ));
    }
    res
}

fn reader() -> ArchiveRead {
    let mut a = ArchiveRead::new();
    assert_eq!(a.support_filter_all(), Status::Ok);
    assert_eq!(a.support_format_all(), Status::Ok);
    a
}

fn read(archive: &[u8]) -> ReadResult {
    read_with(&mut reader(), |a| a.open_memory(archive))
}

/// Reads an archive that must be intact.
fn read_ok(archive: &[u8]) -> ReadResult {
    let res = read(archive);
    assert!(res.error.is_none(), "unexpected error: {:?}", res.error);
    res
}

/// Directory names come back with or without the trailing slash depending on the format.
fn trim(name: &str) -> &str {
    name.trim_end_matches('/')
}

#[track_caller]
fn assert_items(what: &str, got: &[Item], want: &[Item]) {
    let names = |v: &[Item]| {
        v.iter()
            .map(|i| trim(&i.name).to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(got), names(want), "{what}: entry names");
    for (g, w) in got.iter().zip(want) {
        assert_eq!(g.mode, w.mode, "{what}: mode of {}", w.name);
        assert_eq!(g.mtime, w.mtime, "{what}: mtime of {}", w.name);
        assert_eq!(g.symlink, w.symlink, "{what}: link target of {}", w.name);
        assert_eq!(g.data.len(), w.data.len(), "{what}: size of {}", w.name);
        assert!(g.data == w.data, "{what}: data of {} differs", w.name);
    }
}

/// What was read, put into the order of `want` for the formats that list entries in their own order.
fn in_written_order(format: Format, got: &[Item], want: &[Item]) -> Vec<Item> {
    let mut got = got.to_vec();
    if format.reorders {
        let index = |name: &str| {
            want.iter()
                .position(|w| trim(&w.name) == trim(name))
                .unwrap_or(usize::MAX)
        };
        got.sort_by_key(|g| index(&g.name));
    }
    got
}

/// `assert_items`, allowing for the formats that list entries in their own order.
#[track_caller]
fn check(format: Format, what: &str, got: &[Item], want: &[Item]) {
    assert_items(what, &in_written_order(format, got, want), want);
}

// ---- round trips ----

#[test]
fn every_format_round_trips() {
    let items = sample_items();
    for &f in FORMATS {
        let want = expected(f, &items);
        // `ar` takes plain member names, and GNU ar only short ones without a string table.
        let input: Vec<Item> = if f.family == ARCHIVE_FORMAT_AR {
            want.clone()
        } else {
            items.clone()
        };
        let archive = write(f.name, &[], &input);
        let res = read_ok(&archive);
        assert_eq!(
            res.format & ARCHIVE_FORMAT_BASE_MASK,
            f.family,
            "{}: detected as {}",
            f.name,
            res.format_name
        );
        assert!(
            res.filters.is_empty(),
            "{}: unexpected filters {:?}",
            f.name,
            res.filters
        );
        check(f, f.name, &res.items, &want);
    }
}

#[test]
fn the_reader_reports_the_exact_format() {
    let small = vec![file("a.txt", 0o644, T0, b"abc".to_vec())];
    // A path too long for a ustar header makes the pax writer emit an extended header; without one a pax
    // archive is a ustar archive, and is reported as such.
    let long = vec![file(&long_path(300), 0o644, T0, b"abc".to_vec())];
    for (name, items, code) in [
        ("ustar", &small, ARCHIVE_FORMAT_TAR_USTAR),
        ("pax", &small, ARCHIVE_FORMAT_TAR_USTAR),
        ("pax", &long, ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE),
        ("gnutar", &small, ARCHIVE_FORMAT_TAR_GNUTAR),
        ("cpio", &small, ARCHIVE_FORMAT_CPIO_POSIX),
        ("newc", &small, ARCHIVE_FORMAT_CPIO_SVR4_NOCRC),
        ("bin", &small, ARCHIVE_FORMAT_CPIO_BIN_LE),
        ("zip", &small, ARCHIVE_FORMAT_ZIP),
        ("7zip", &small, ARCHIVE_FORMAT_7ZIP),
        ("xar", &small, ARCHIVE_FORMAT_XAR),
        ("arbsd", &small, ARCHIVE_FORMAT_AR),
    ] {
        let res = read_ok(&write(name, &[], items));
        assert_eq!(
            res.format, code,
            "{name}: reported {:#x} ({})",
            res.format, res.format_name
        );
        assert!(!res.format_name.is_empty());
        assert_items(name, &res.items, items);
    }
}

#[test]
fn every_filter_round_trips_and_is_detected() {
    let items = sample_items();
    for inner in ["pax", "ustar", "gnutar", "newc", "arbsd"] {
        let f = format(inner);
        let want = expected(f, &items);
        let input: Vec<Item> = if f.family == ARCHIVE_FORMAT_AR {
            want.clone()
        } else {
            items.clone()
        };
        let plain = write(inner, &[], &input);
        for &(filter, code) in FILTERS {
            let what = format!("{inner}+{filter}");
            let archive = write(inner, &[filter], &input);
            assert_ne!(archive, plain, "{what}: the filter did nothing");
            let res = read_ok(&archive);
            assert_eq!(
                res.filter_codes,
                [code],
                "{what}: detected filters {:?}",
                res.filters
            );
            assert_eq!(
                res.format & ARCHIVE_FORMAT_BASE_MASK,
                f.family,
                "{what}: {}",
                res.format_name
            );
            assert_items(&what, &res.items, &want);
        }
    }
}

#[test]
fn compressing_filters_shrink_compressible_data() {
    let items = [file("text.log", 0o644, T0, bytes(400_000, 3, true))];
    let plain = write("ustar", &[], &items).len();
    for filter in [
        "gzip", "bzip2", "xz", "lzma", "lzip", "zstd", "lz4", "compress",
    ] {
        let packed = write("ustar", &[filter], &items).len();
        assert!(packed < plain / 2, "{filter}: {packed} bytes from {plain}");
    }
}

#[test]
fn stacked_filters_round_trip() {
    let items = sample_items();
    // The first filter added is the one next to the format: gzip, then bzip2 over it, then uuencode. The
    // reader numbers its filters the same way, starting next to the format.
    let archive = write("pax", &["gzip", "bzip2", "uuencode"], &items);
    assert!(
        archive.starts_with(b"begin 644 "),
        "the outermost layer is uuencode"
    );
    let res = read_ok(&archive);
    assert_eq!(
        res.filter_codes,
        [ARCHIVE_FILTER_GZIP, ARCHIVE_FILTER_BZIP2, ARCHIVE_FILTER_UU],
        "{:?}",
        res.filters
    );
    assert_items("pax+gzip+bzip2+uuencode", &res.items, &items);
}

#[test]
fn zip_and_7zip_compression_methods_round_trip() {
    let items = sample_items();
    let stored = try_write("zip", &[], Some("zip:compression=store"), &items).expect("zip store");
    let deflated =
        try_write("zip", &[], Some("zip:compression=deflate"), &items).expect("zip deflate");
    assert!(
        deflated.len() < stored.len(),
        "deflate {} >= store {}",
        deflated.len(),
        stored.len()
    );
    for (what, archive) in [("zip store", &stored), ("zip deflate", &deflated)] {
        assert_items(what, &read_ok(archive).items, &items);
    }

    let mut sizes = Vec::new();
    for method in ["store", "deflate", "bzip2", "lzma1", "lzma2", "ppmd"] {
        let what = format!("7zip:compression={method}");
        let archive =
            try_write("7zip", &[], Some(&what), &items).unwrap_or_else(|e| panic!("{what}: {e}"));
        check(format("7zip"), &what, &read_ok(&archive).items, &items);
        sizes.push(archive.len());
    }
    assert!(
        sizes[1..].iter().all(|&s| s < sizes[0]),
        "7zip sizes (store first): {sizes:?}"
    );
}

// ---- edge cases ----

#[test]
fn empty_archives() {
    for &f in FORMATS {
        let archive = write(f.name, &[], &[]);
        let res = read_ok(&archive);
        assert!(
            res.items.is_empty(),
            "{}: {} entries in an empty archive",
            f.name,
            res.items.len()
        );
    }
    for &(filter, code) in FILTERS {
        let res = read_ok(&write("pax", &[filter], &[]));
        assert!(res.items.is_empty(), "pax+{filter}");
        assert_eq!(res.filter_codes, [code], "pax+{filter}: {:?}", res.filters);
    }
    // No bytes at all is an empty archive too (the "empty" format).
    let res = read_ok(&[]);
    assert!(res.items.is_empty());
    assert_eq!(res.format, ARCHIVE_FORMAT_EMPTY);
}

#[test]
fn empty_files_only() {
    let items: Vec<Item> = (0..20)
        .map(|i| file(&format!("e{i:02}"), 0o600, T0 + 2 * i, Vec::new()))
        .collect();
    for &f in FORMATS {
        let res = read_ok(&write(f.name, &[], &items));
        check(f, f.name, &res.items, &items);
    }
}

fn long_path(len: usize) -> String {
    let mut p = String::new();
    let mut i = 0;
    while p.len() < len {
        p.push_str(&format!("directory-number-{i:04}/"));
        i += 1;
    }
    p.truncate(len - 1);
    p.push('f');
    p
}

#[test]
fn long_path_names() {
    for &f in FORMATS {
        for len in [99usize, 100, 101, 155, 230, 257, 300, 1000, 4000] {
            let name = if f.family == ARCHIVE_FORMAT_AR {
                "n".repeat(len)
            } else {
                long_path(len)
            };
            assert_eq!(name.len(), len);
            let items = [
                file(&name, 0o644, T0, b"long".to_vec()),
                file("short", 0o644, T0, b"s".to_vec()),
            ];
            let what = format!("{} with a {len}-byte path", f.name);
            match try_write(f.name, &[], None, &items) {
                Ok(archive) => {
                    assert!(
                        len <= f.max_path,
                        "{what}: written, but the format cannot hold it"
                    );
                    assert_items(&what, &read_ok(&archive).items, &items);
                }
                Err(e) => assert!(len > f.max_path, "{what}: {e}"),
            }
        }
    }
}

#[test]
fn many_entries() {
    let items: Vec<Item> = (0..5000u32)
        .map(|i| {
            file(
                &format!("d{:02}/file-{i:05}.txt", i % 37),
                0o644,
                T0 + 2 * i as i64,
                bytes(i as usize % 97, i as u64, true),
            )
        })
        .collect();
    for (name, filters) in [
        ("pax", vec!["gzip"]),
        ("ustar", vec![]),
        ("newc", vec!["zstd"]),
        ("zip", vec![]),
        ("7zip", vec![]),
    ] {
        let res = read_ok(&write(name, &filters, &items));
        assert_eq!(res.items.len(), 5000, "{name}");
        check(format(name), name, &res.items, &items);
    }
    // `ar` keeps only the last path component.
    let flat: Vec<Item> = items
        .iter()
        .map(|i| Item {
            name: i.name.replace('/', "_"),
            ..i.clone()
        })
        .collect();
    assert_items("arbsd", &read_ok(&write("arbsd", &[], &flat)).items, &flat);
}

#[test]
fn large_entry() {
    // Half incompressible, half compressible, larger than every internal buffer and window.
    let mut data = bytes(12 << 20, 7, false);
    data.extend_from_slice(&bytes(12 << 20, 8, true));
    let items = [
        file("small-before", 0o644, T0, b"x".to_vec()),
        file("large.bin", 0o644, T0, data),
        file("small-after", 0o644, T0, b"y".to_vec()),
    ];
    for (name, filters) in [
        ("pax", vec![]),
        ("pax", vec!["gzip"]),
        ("pax", vec!["zstd"]),
        ("pax", vec!["lz4"]),
        ("newc", vec![]),
        ("zip", vec![]),
    ] {
        let what = format!("{name}+{filters:?}");
        let archive = write(name, &filters, &items);
        assert!(
            archive.len() > 12 << 20,
            "{what}: only {} bytes",
            archive.len()
        );
        assert_items(&what, &read_ok(&archive).items, &items);
    }
    // The slower encoders get a smaller, still multi-block, entry.
    let items = [file(
        "medium.bin",
        0o644,
        T0,
        [bytes(1 << 20, 9, false), bytes(3 << 20, 10, true)].concat(),
    )];
    for (name, filters) in [
        ("pax", vec!["xz"]),
        ("pax", vec!["bzip2"]),
        ("7zip", vec![]),
        ("xar", vec![]),
    ] {
        let what = format!("{name}+{filters:?}");
        check(
            format(name),
            &what,
            &read_ok(&write(name, &filters, &items)).items,
            &items,
        );
    }
}

#[test]
fn metadata_round_trips_in_pax() {
    let (mut a, out) = begin("pax", &[], None).unwrap();
    let mut e = Entry::new();
    e.set_pathname("r\u{e9}sum\u{e9}/\u{65e5}\u{672c}\u{8a9e}.txt");
    e.set_mode(AE_IFREG | 0o4750);
    e.set_size(3);
    e.set_mtime(T0 + 1, 123_456_789);
    e.set_uid(3_000_000_000); // too large for a ustar header: needs a pax attribute
    e.set_gid(54321);
    e.set_uname("alice");
    e.set_gname("staff");
    assert_eq!(a.write_header(&mut e), Status::Ok, "{:?}", a.error_string());
    assert_eq!(a.write_data(b"abc"), 3);
    let mut link = Entry::new();
    link.set_pathname("hardlink");
    link.set_mode(AE_IFREG | 0o4750);
    link.set_hardlink("r\u{e9}sum\u{e9}/\u{65e5}\u{672c}\u{8a9e}.txt");
    link.set_size(0);
    assert_eq!(
        a.write_header(&mut link),
        Status::Ok,
        "{:?}",
        a.error_string()
    );
    assert_eq!(a.close(), Status::Ok);

    let mut r = reader();
    assert_eq!(r.open_memory(out.to_vec()), Status::Ok);
    let mut e = Entry::new();
    assert_eq!(r.next_header2(&mut e), Status::Ok, "{:?}", r.error_string());
    assert_eq!(
        e.pathname(),
        Some("r\u{e9}sum\u{e9}/\u{65e5}\u{672c}\u{8a9e}.txt".as_bytes())
    );
    assert_eq!(e.filetype(), AE_IFREG);
    assert_eq!(e.perm(), 0o4750);
    assert_eq!((e.size(), e.size_is_set()), (3, true));
    assert_eq!((e.mtime(), e.mtime_nsec()), (T0 + 1, 123_456_789));
    assert_eq!((e.uid(), e.gid()), (3_000_000_000, 54321));
    assert_eq!(
        (e.uname(), e.gname()),
        (Some(&b"alice"[..]), Some(&b"staff"[..]))
    );
    let mut buf = [0u8; 16];
    assert_eq!(r.read_data(&mut buf), 3);
    assert_eq!(&buf[..3], b"abc");
    assert_eq!(r.read_data(&mut buf), 0);
    assert_eq!(r.next_header2(&mut e), Status::Ok);
    assert_eq!(e.pathname(), Some(&b"hardlink"[..]));
    assert_eq!(
        e.hardlink(),
        Some("r\u{e9}sum\u{e9}/\u{65e5}\u{672c}\u{8a9e}.txt".as_bytes())
    );
    assert_eq!(r.next_header2(&mut e), Status::Eof);
    assert_eq!(r.file_count(), 2);
    assert_eq!(r.close(), Status::Ok);
}

// ---- the other ways to read and write ----

#[test]
fn data_can_be_skipped_or_read_as_blocks() {
    let items = sample_items();
    for (name, filters) in [
        ("pax", vec!["gzip"]),
        ("newc", vec!["bzip2"]),
        ("zip", vec![]),
        ("xar", vec![]),
    ] {
        let archive = write(name, &filters, &items);
        let mut a = reader();
        assert_eq!(a.open_memory(archive), Status::Ok);
        let mut e = Entry::new();
        for (i, want) in items.iter().enumerate() {
            assert_eq!(
                a.next_header2(&mut e),
                Status::Ok,
                "{name}: {:?}",
                a.error_string()
            );
            assert_eq!(trim(&item_of(&e).name), trim(&want.name));
            match i % 3 {
                // Skip explicitly, skip by going straight to the next header, or read block by block.
                0 => assert_eq!(a.data_skip(), Status::Ok),
                1 => {}
                _ => {
                    let mut data = vec![0u8; want.data.len()];
                    loop {
                        let (r, block, offset) = a.read_data_block();
                        if r == Status::Eof {
                            break;
                        }
                        assert_eq!(r, Status::Ok, "{name}");
                        let (block, offset) = (block.to_vec(), offset as usize);
                        data[offset..offset + block.len()].copy_from_slice(&block);
                    }
                    assert!(data == want.data, "{name}: block data of {}", want.name);
                }
            }
        }
        assert_eq!(a.next_header2(&mut e), Status::Eof);
        assert_eq!(a.file_count(), items.len() as i32);
    }
}

#[test]
fn reading_in_tiny_blocks_gives_the_same_result() {
    let items = sample_items();
    for (name, filters) in [
        ("pax", vec!["gzip"]),
        ("newc", vec!["xz"]),
        ("zip", vec![]),
        ("7zip", vec![]),
        ("ustar", vec!["zstd"]),
    ] {
        let archive = write(name, &filters, &items);
        for read_size in [1usize, 7, 513] {
            let res = read_with(&mut reader(), |a| {
                a.open_memory2(archive.clone(), read_size)
            });
            assert!(
                res.error.is_none(),
                "{name} in {read_size}-byte reads: {:?}",
                res.error
            );
            check(
                format(name),
                &format!("{name} in {read_size}-byte reads"),
                &res.items,
                &items,
            );
        }
    }
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "archive-api-roundtrip-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn archives_on_disk_and_format_by_extension() {
    let tmp = TempDir::new("files");
    let items = sample_items();
    for (file_name, family, filters) in [
        ("a.tar", ARCHIVE_FORMAT_TAR, vec![]),
        ("a.tar.gz", ARCHIVE_FORMAT_TAR, vec![ARCHIVE_FILTER_GZIP]),
        ("a.tgz", ARCHIVE_FORMAT_TAR, vec![ARCHIVE_FILTER_GZIP]),
        ("a.tar.bz2", ARCHIVE_FORMAT_TAR, vec![ARCHIVE_FILTER_BZIP2]),
        ("a.tar.xz", ARCHIVE_FORMAT_TAR, vec![ARCHIVE_FILTER_XZ]),
        ("a.cpio", ARCHIVE_FORMAT_CPIO, vec![]),
        ("a.zip", ARCHIVE_FORMAT_ZIP, vec![]),
        ("a.7z", ARCHIVE_FORMAT_7ZIP, vec![]),
    ] {
        let path = tmp.0.join(file_name);
        let path = path.to_str().unwrap();
        let mut a = ArchiveWrite::new();
        assert_eq!(
            a.set_format_filter_by_ext(file_name),
            Status::Ok,
            "{file_name}: {:?}",
            a.error_string()
        );
        assert_eq!(
            a.open_filename(Some(path)),
            Status::Ok,
            "{file_name}: {:?}",
            a.error_string()
        );
        for it in &items {
            add(&mut a, it).unwrap_or_else(|e| panic!("{file_name}: {e}"));
        }
        assert_eq!(a.close(), Status::Ok);
        assert!(
            std::fs::metadata(path).unwrap().len() > 70_000,
            "{file_name}"
        );

        let res = read_with(&mut reader(), |a| a.open_filename(Some(path), 10240));
        assert!(res.error.is_none(), "{file_name}: {:?}", res.error);
        assert_eq!(
            res.format & ARCHIVE_FORMAT_BASE_MASK,
            family,
            "{file_name}: {}",
            res.format_name
        );
        assert_eq!(res.filter_codes, filters, "{file_name}: {:?}", res.filters);
        let f = *FORMATS.iter().rfind(|f| f.family == family).unwrap();
        check(f, file_name, &res.items, &items);
    }

    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_filter_by_ext("a.unknown"), Status::Fatal);
    assert_eq!(a.error_string(), Some("No such format 'a.unknown'"));

    let res = read_with(&mut reader(), |a| {
        a.open_filename(Some(tmp.0.join("missing.tar").to_str().unwrap()), 10240)
    });
    let err = res.error.expect("opening a missing file must fail");
    assert!(err.contains("Failed to open"), "{err}");
}

#[test]
fn zip_encryption_needs_the_passphrase() {
    let items = sample_items();
    for method in ["zipcrypt", "aes128", "aes256"] {
        let mut a = ArchiveWrite::new();
        assert_eq!(a.set_format_by_name("zip"), Status::Ok);
        assert_eq!(
            a.set_options(Some(&format!("zip:encryption={method}"))),
            Status::Ok,
            "{method}: {:?}",
            a.error_string()
        );
        assert_eq!(a.set_passphrase(Some("correct horse")), Status::Ok);
        let out = MemoryOutput::with_capacity(1 << 24);
        assert_eq!(a.open_memory(&out), Status::Ok);
        for it in &items {
            add(&mut a, it).unwrap();
        }
        assert_eq!(a.close(), Status::Ok);
        let archive = out.to_vec();

        let mut r = reader();
        assert_eq!(r.add_passphrase(Some("correct horse")), Status::Ok);
        let res = read_with(&mut r, |a| a.open_memory(archive.clone()));
        assert!(res.error.is_none(), "{method}: {:?}", res.error);
        assert_items(method, &res.items, &items);

        // Without a passphrase, and with a wrong one, the file data must not come back.
        for wrong in [None, Some("battery staple")] {
            let mut r = reader();
            if let Some(p) = wrong {
                assert_eq!(r.add_passphrase(Some(p)), Status::Ok);
            }
            let res = read_with(&mut r, |a| a.open_memory(archive.clone()));
            let err = res.error.unwrap_or_else(|| {
                panic!("{method} with passphrase {wrong:?}: read without error")
            });
            assert!(
                err.contains("assphrase") || err.contains("ncrypt"),
                "{method} with {wrong:?}: {err}"
            );
            assert!(
                res.items.iter().all(|i| i.data.is_empty()),
                "{method} with {wrong:?}: data was returned"
            );
        }
    }
}

// ---- errors on the write side ----

#[test]
fn write_errors_are_reported() {
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name("no-such-format"), Status::Fatal);
    assert_eq!(a.error_string(), Some("No such format 'no-such-format'"));
    let mut a = ArchiveWrite::new();
    assert_eq!(a.add_filter_by_name("no-such-filter"), Status::Fatal);
    assert_eq!(a.error_string(), Some("No such filter 'no-such-filter'"));

    // The output buffer is too small.
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name("ustar"), Status::Ok);
    let out = MemoryOutput::with_capacity(4096);
    assert_eq!(a.open_memory(&out), Status::Ok);
    let big = file("big", 0o644, T0, bytes(100_000, 4, false));
    let failed = add(&mut a, &big).is_err() || a.close() < Status::Warn;
    assert!(failed, "100 kB fitted into a 4 kB buffer");
    assert_eq!(a.error_string(), Some("Buffer exhausted"));
    assert!(out.used() <= 4096);

    // Data beyond the size announced in the header is not written.
    let (mut a, out) = begin("ustar", &[], None).unwrap();
    let mut e = entry_for(&file("five", 0o644, T0, b"12345".to_vec()));
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.write_data(b"1234567890"), 5);
    assert_eq!(a.close(), Status::Ok);
    let res = read_ok(&out.to_vec());
    assert_eq!(res.items[0].data, b"12345");

    // An entry needs a header first, and a format before the archive is opened.
    let (mut a, _out) = begin("ustar", &[], None).unwrap();
    assert!(a.write_data(b"orphan") < 0);
    let mut a = ArchiveWrite::new();
    let out = MemoryOutput::with_capacity(4096);
    assert_eq!(a.open_memory(&out), Status::Ok);
    let mut e = entry_for(&file("f", 0o644, T0, Vec::new()));
    assert_eq!(a.write_header(&mut e), Status::Fatal);
    assert_eq!(
        a.error_string(),
        Some("Format must be set before you can write to an archive.")
    );
}

// ---- damaged input ----

/// Runs a read and turns a panic into a test failure that names the input.
fn read_no_panic(what: &str, archive: &[u8]) -> ReadResult {
    match catch_unwind(AssertUnwindSafe(|| read(archive))) {
        Ok(res) => res,
        Err(_) => panic!("{what}: the reader panicked"),
    }
}

/// Cut points: every length near both ends, and a spread of lengths in between.
fn cut_points(len: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (0..len.min(96)).collect();
    v.extend((1..64).map(|i| len * i / 64));
    v.extend(len.saturating_sub(64)..len);
    v.sort_unstable();
    v.dedup();
    v.retain(|&c| c < len);
    v
}

#[test]
fn garbage_is_not_an_archive() {
    for (what, data) in [
        ("random bytes", bytes(100_000, 11, false)),
        ("text", bytes(100_000, 12, true)),
        ("one byte", vec![0x42]),
        ("0xff", vec![0xff; 4096]),
    ] {
        let res = read_no_panic(what, &data);
        let err = res
            .error
            .unwrap_or_else(|| panic!("{what}: accepted as {}", res.format_name));
        assert!(err.contains("Unrecognized archive format"), "{what}: {err}");
        assert!(res.items.is_empty(), "{what}");
    }
}

#[test]
fn a_reader_only_accepts_the_formats_it_supports() {
    let items = sample_items();
    let zip = write("zip", &[], &items);
    let tgz = write("pax", &["gzip"], &items);

    // Only tar, no filters: a zip file and a gzipped tar are both refused.
    for (what, data) in [("zip", &zip), ("tar.gz", &tgz)] {
        let mut a = ArchiveRead::new();
        assert_eq!(a.support_format_by_code(ARCHIVE_FORMAT_TAR), Status::Ok);
        let res = read_with(&mut a, |a| a.open_memory(data.clone()));
        let err = res
            .error
            .unwrap_or_else(|| panic!("{what}: read by a tar-only reader"));
        assert!(err.contains("Unrecognized archive format"), "{what}: {err}");
    }
    // Tar plus the gzip filter reads the second one.
    let mut a = ArchiveRead::new();
    assert_eq!(a.support_format_by_code(ARCHIVE_FORMAT_TAR), Status::Ok);
    assert_eq!(a.support_filter_by_code(ARCHIVE_FILTER_GZIP), Status::Ok);
    let res = read_with(&mut a, |a| a.open_memory(tgz.clone()));
    assert!(res.error.is_none(), "{:?}", res.error);
    assert_items("tar.gz", &res.items, &items);
}

/// A reader stopped by an error must have returned only genuine entries before it: each one equals the
/// original at the same position.
#[track_caller]
fn assert_prefix(what: &str, got: &[Item], want: &[Item]) {
    assert!(
        got.len() <= want.len(),
        "{what}: {} entries from an archive of {}",
        got.len(),
        want.len()
    );
    for (g, w) in got.iter().zip(want) {
        assert_eq!(trim(&g.name), trim(&w.name), "{what}: entry name");
        // A zip cut before its central directory is read as a stream, which shows a link as a file.
        assert!(
            g.data == w.data || w.symlink.is_some(),
            "{what}: data of {} differs",
            w.name
        );
    }
}

#[test]
fn truncated_archives_give_errors() {
    let items = sample_items();
    let mut combos: Vec<(&str, Vec<&str>)> = FORMATS.iter().map(|f| (f.name, vec![])).collect();
    combos.extend(FILTERS.iter().map(|&(filter, _)| ("pax", vec![filter])));
    combos.push(("newc", vec!["gzip"]));
    combos.push(("zip", vec!["zstd"]));
    for (name, filters) in combos {
        let f = format(name);
        let want = expected(f, &items);
        let input: Vec<Item> = if f.family == ARCHIVE_FORMAT_AR {
            want.clone()
        } else {
            items.clone()
        };
        let archive = write(name, &filters, &input);
        // Where the last member's data ends is not known here, but every format puts all data in the first
        // 90% of this archive or keeps an index at the end; cuts in that range must lose something.
        for cut in cut_points(archive.len()) {
            let what = format!("{name}+{filters:?} cut to {cut} of {} bytes", archive.len());
            let res = read_no_panic(&what, &archive[..cut]);
            if cut == 0 {
                assert!(
                    res.error.is_none() && res.items.is_empty(),
                    "{what}: {:?}",
                    res.error
                );
                continue;
            }
            // xar and 7zip keep the table of contents apart from the data, in a different order.
            if f.family != ARCHIVE_FORMAT_XAR && f.family != ARCHIVE_FORMAT_7ZIP {
                assert_prefix(&what, &res.items, &want);
            }
            if filters == ["compress"] && cut < 16 && res.error.is_none() {
                // A `compress` stream has no end marker: its header and no complete code is an empty stream.
                assert!(res.items.is_empty(), "{what}");
            } else if f.family == ARCHIVE_FORMAT_AR {
                // `ar` has no end marker, and the reader (like the C one) takes a cut inside a member header
                // for the end of the archive. A cut inside member data is an error.
                assert!(res.items.len() < want.len(), "{what}: all entries returned");
            } else if cut <= archive.len() * 9 / 10 {
                assert!(
                    res.error.is_some(),
                    "{what}: read without error ({} entries)",
                    res.items.len()
                );
                assert!(res.items.len() < want.len(), "{what}: all entries returned");
            }
        }
    }
}

#[test]
fn corrupted_archives_give_errors_or_the_right_data() {
    let items = sample_items();
    // Containers that checksum what they hold: a flipped bit is either harmless (a header field nobody
    // reads, padding) or it is noticed. The data must never come back changed without an error.
    let checked: Vec<(&str, Vec<&str>)> = vec![
        ("pax", vec!["bzip2"]),
        ("pax", vec!["xz"]),
        ("pax", vec!["lzip"]),
        ("newc", vec!["xz"]),
        ("zip", vec![]),
        ("7zip", vec![]),
    ];
    // Everything else: no checksum over the data, so only "no panic, and the read ends" is required.
    let mut unchecked: Vec<(&str, Vec<&str>)> = FORMATS.iter().map(|f| (f.name, vec![])).collect();
    unchecked.extend(FILTERS.iter().map(|&(filter, _)| ("pax", vec![filter])));

    for (strict, combos) in [(true, checked), (false, unchecked)] {
        for (name, filters) in combos {
            let f = format(name);
            let want = expected(f, &items);
            let input: Vec<Item> = if f.family == ARCHIVE_FORMAT_AR {
                want.clone()
            } else {
                items.clone()
            };
            let archive = write(name, &filters, &input);
            for (n, pos) in cut_points(archive.len()).into_iter().enumerate() {
                let mut damaged = archive.clone();
                damaged[pos] ^= 1 << (n % 8);
                let what = format!(
                    "{name}+{filters:?} with bit {} of byte {pos} flipped",
                    n % 8
                );
                let res = read_no_panic(&what, &damaged);
                if res.error.is_none() {
                    // The file type lives in an unchecked header field (zip keeps it in the central
                    // directory), so a link may turn into a file; the contents of files may not change.
                    let got = in_written_order(f, &res.items, &want);
                    let same_data = got.len() == want.len()
                        && got
                            .iter()
                            .zip(&want)
                            .all(|(g, w)| g.data == w.data || w.symlink.is_some());
                    assert!(same_data || !strict, "{what}: different data and no error");
                }
            }
            // Overwriting a whole stretch in the middle is noticed by everything that has structure there.
            let mut damaged = archive.clone();
            let mid = archive.len() / 2;
            for b in &mut damaged[mid..mid + 64.min(archive.len() - mid)] {
                *b = !*b;
            }
            let what = format!("{name}+{filters:?} with 64 bytes inverted at {mid}");
            let res = read_no_panic(&what, &damaged);
            if strict {
                assert!(res.error.is_some(), "{what}: read without error");
            }
        }
    }
}

#[test]
fn concatenated_garbage_after_an_archive_does_not_panic() {
    let items = sample_items();
    for (name, filters) in [
        ("pax", vec![]),
        ("pax", vec!["gzip"]),
        ("zip", vec![]),
        ("newc", vec![]),
    ] {
        let mut archive = write(name, &filters, &items);
        archive.extend_from_slice(&bytes(5000, 13, false));
        let what = format!("{name}+{filters:?} followed by garbage");
        let res = read_no_panic(&what, &archive);
        // The members themselves are intact, so they must all be there whatever the reader makes of the tail.
        assert_items(&what, &res.items, &items);
    }
}
