mod sz_write_common;
use archive_oracle::{write_archive, EntrySpec, ReadOptions, Timespec, WriteMode, WriteOptions};
use sz_write_common::*;

const AE_IFDIR: u32 = 0o040000;
const AE_IFLNK: u32 = 0o120000;
const AE_IFIFO: u32 = 0o010000;

fn ts(s: i64, n: i64) -> Option<Timespec> {
    Some(Timespec { sec: s, nsec: n })
}

fn dir(p: &str) -> EntrySpec {
    EntrySpec {
        pathname: Some(p.into()),
        filetype: AE_IFDIR,
        perm: 0o755,
        size: None,
        mtime: ts(1_300_000_000, 0),
        ..Default::default()
    }
}
fn symlink(p: &str, t: &str) -> EntrySpec {
    EntrySpec {
        pathname: Some(p.into()),
        filetype: AE_IFLNK,
        perm: 0o777,
        symlink: Some(t.into()),
        mtime: ts(1_300_000_001, 123_456_700),
        ..Default::default()
    }
}
fn file(p: &str, d: Vec<u8>) -> EntrySpec {
    let mut e = EntrySpec::file(p, &d);
    e.mtime = ts(1_400_000_000, 500);
    e
}

fn sets() -> Vec<(&'static str, Vec<EntrySpec>)> {
    let mut mixed = vec![
        dir("top"),
        file("top/a.txt", data(1, 1000, 1)),
        file("top/empty", vec![]),
        symlink("top/link", "a.txt"),
        dir("top/sub"),
        dir("top"), // duplicate directory
        file("top/sub/b.bin", data(2, 5000, 0)),
        file("top/caf-e.txt", data(3, 300, 1)),
        EntrySpec {
            pathname: Some("top/fifo".into()),
            filetype: AE_IFIFO,
            perm: 0o600,
            ..Default::default()
        },
        file(&format!("top/{}", "long".repeat(80)), data(4, 70, 2)),
    ];
    mixed[1].atime = ts(1_450_000_000, 7);
    mixed[1].ctime = ts(1_460_000_000, 99);
    mixed[3].perm = 0o444;
    mixed[6].perm = 0o400;
    let mut allt = vec![file("x", data(5, 10, 1)), file("y", data(6, 20, 1))];
    for e in allt.iter_mut() {
        e.atime = ts(1_000_000_000, 1);
        e.ctime = ts(1_000_000_002, 3);
    }
    let mut notime = file("nt", data(7, 100, 1));
    notime.mtime = None;
    let mut chunked = file("chunk", data(8, 70_000, 1));
    chunked.write_mode = WriteMode::Chunked(4097);
    vec![
        ("empty-archive", vec![]),
        ("one-file", vec![file("one", data(10, 777, 1))]),
        ("one-empty", vec![file("e", vec![])]),
        (
            "only-empty-files",
            vec![file("e1", vec![]), file("e2", vec![])],
        ),
        ("only-dirs", vec![dir("d1"), dir("d1/d2"), dir("d1")]),
        ("mixed", mixed),
        ("all-times", allt),
        ("no-time", vec![notime, file("t", data(9, 50, 1))]),
        ("chunked", vec![chunked, file("after", data(11, 10, 2))]),
        ("sym-only", vec![symlink("l", "target")]),
        (
            "empty-symlink",
            vec![symlink("l", ""), file("z", data(1, 3, 1))],
        ),
        ("boundary-61439", vec![file("b", data(12, 61439, 1))]),
        ("boundary-61440", vec![file("b", data(13, 61440, 0))]),
        (
            "boundary-61441",
            vec![file("b", data(14, 61441, 2)), file("c", data(15, 1, 0))],
        ),
        ("big-random", vec![file("r", data(16, 200_000, 0))]),
        (
            "big-text",
            vec![
                file("t1", data(17, 300_000, 1)),
                file("t2", data(18, 130_000, 2)),
                file("t3", vec![]),
                file("t4", data(19, 9, 1)),
            ],
        ),
        (
            "many-small",
            (0..40)
                .map(|i| file(&format!("f{i:03}"), data(100 + i as u64, (i * 37) % 400, 1)))
                .collect(),
        ),
    ]
}

fn compare(what: &str, entries: &[EntrySpec], opts: &WriteOptions) {
    let c = write_archive(entries, opts);
    let r = rs_write_archive(entries, opts);
    assert_eq!(c.errors, r.errors, "{what}: errors differ");
    assert_eq!(c.close, r.close, "{what}: close differs");
    assert_eq!(c.format_code, r.format_code);
    assert_eq!(c.format_name, r.format_name);
    if c.bytes != r.bytes {
        let at = c.bytes.iter().zip(r.bytes.iter()).position(|(a, b)| a != b);
        panic!(
            "{what}: bytes differ (C {} bytes, Rust {} bytes, first diff at {:?})",
            c.bytes.len(),
            r.bytes.len(),
            at
        );
    }
    // The C reader reads the Rust output back like the C writer's own.
    let ro = ReadOptions {
        formats: vec!["7zip".into()],
        ..Default::default()
    };
    let cr = archive_oracle::read_archive(&r.bytes, &ro);
    let cc = archive_oracle::read_archive(&c.bytes, &ro);
    assert_eq!(cr, cc, "{what}: oracle readback differs");
}

fn run(opt: &str, filter: impl Fn(&str) -> bool) -> usize {
    let mut n = 0;
    for (name, entries) in sets() {
        if !filter(name) {
            continue;
        }
        let mut o = WriteOptions::new("7zip");
        if !opt.is_empty() {
            o = o.option(opt);
        }
        compare(&format!("{name} [{opt}]"), &entries, &o);
        n += 1;
    }
    n
}

#[test]
fn copy() {
    assert!(run("7zip:compression=copy", |_| true) > 10);
    run("7zip:compression=store", |_| true);
}

#[test]
fn deflate_levels() {
    for l in 0..=9 {
        run(
            &format!("7zip:compression=deflate,7zip:compression-level={l}"),
            |n| n != "big-random" || l % 3 == 0,
        );
    }
}

#[test]
fn bzip2_levels() {
    for l in 1..=9 {
        run(
            &format!("7zip:compression=bzip2,7zip:compression-level={l}"),
            |n| !n.starts_with("big") || l % 4 == 1,
        );
    }
}

#[test]
fn ppmd() {
    run("7zip:compression=ppmd", |_| true);
}

#[test]
fn lzma1_levels() {
    for l in 0..=9 {
        run(
            &format!("7zip:compression=lzma1,7zip:compression-level={l}"),
            |n| !n.starts_with("big") || l % 3 == 0,
        );
    }
}

#[test]
fn lzma2_levels() {
    for l in 0..=9 {
        run(
            &format!("7zip:compression=lzma2,7zip:compression-level={l}"),
            |n| !n.starts_with("big") || l % 3 == 0,
        );
    }
}

#[test]
fn default_compression() {
    run("", |_| true);
}

#[test]
fn option_errors() {
    let e = vec![file("a", data(1, 100, 1))];
    for o in [
        "7zip:compression=bogus",
        "7zip:compression-level=abc",
        "7zip:compression-level=",
        "7zip:compression-level=10",
        "7zip:compression-level=-1",
        "7zip:compression-level=99999999999999999999",
        "7zip:compression-level= 5",
        "7zip:compression-level=5x",
        "7zip:threads=abc",
        "7zip:threads=-1",
        "7zip:threads=2",
        "7zip:unknown=1",
        "7zip:compression",
        "7zip:!compression",
        "7zip:compression-level",
        "7zip:compression=deflate,7zip:compression-level=-1",
        "7zip:compression=deflate,7zip:compression-level=10",
        "7zip:compression=bzip2,7zip:compression-level=0",
        "7zip:compression=lzma1,7zip:compression-level=0",
        "7zip:compression=copy,7zip:compression-level=7",
        "7zip:compression=PPMd,7zip:compression-level=9",
    ] {
        compare(o, &e, &WriteOptions::new("7zip").option(o));
    }
}

// ---- ports of the write halves of test_write_format_7zip{,_empty,_large}.c ----

fn upstream_basic(with_dirs: bool) -> Vec<EntrySpec> {
    let mut v = vec![];
    let mk =
        |p: &str, mt: (i64, i64), mode: u32, ft: u32, size: Option<i64>, data: &[u8]| EntrySpec {
            pathname: Some(p.into()),
            filetype: ft,
            perm: mode,
            size,
            mtime: ts(mt.0, mt.1),
            data: data.to_vec(),
            ..Default::default()
        };
    let reg = 0o100000;
    if with_dirs {
        v.push(mk("empty", (1, 10), 0o755, reg, None, b""));
        v.push(mk("empty2", (1, 10), 0o444, reg, None, b""));
    }
    // 9 bytes offered for an 8 byte entry: write_data returns 8, then 0.
    v.push(mk("file", (1, 100), 0o755, reg, Some(8), b"12345678"));
    v.push(mk("file2", (1, 10), 0o755, reg, Some(4), b"1234"));
    if with_dirs {
        let mut s = mk("symbolic", (1, 10), 0o755, AE_IFLNK, None, b"");
        s.symlink = Some("file1".into());
        v.push(s);
        v.push(mk("dir", (11, 100), 0o755, AE_IFDIR, Some(512), b""));
        v.push(mk("dir/subdir", (11, 200), 0o755, AE_IFDIR, Some(512), b""));
        v.push(mk(
            "dir/subdir/subdir",
            (11, 300),
            0o755,
            AE_IFDIR,
            Some(512),
            b"",
        ));
    }
    v
}

const METHODS: [&str; 7] = ["copy", "deflate", "bzip2", "lzma1", "lzma2", "ppmd", "zstd"];

#[test]
fn upstream_basic_memory1000() {
    for m in METHODS {
        for full in [true, false] {
            let mut o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
            o.memory_cap = Some(1000);
            compare(&format!("basic {m} full={full}"), &upstream_basic(full), &o);
        }
    }
}

#[test]
fn memory_too_small() {
    // The buffer is exhausted while the archive is flushed: same error and truncation as the C.
    for m in METHODS {
        for cap in [0usize, 31, 32, 33, 100, 300] {
            let mut o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
            o.memory_cap = Some(cap);
            let c = write_archive(&upstream_basic(true), &o);
            let r = rs_write_archive(&upstream_basic(true), &o);
            assert_eq!(c.errors, r.errors, "{m} cap={cap}");
            assert_eq!(c.close, r.close, "{m} cap={cap}");
            assert_eq!(c.bytes, r.bytes, "{m} cap={cap}");
        }
    }
}

#[test]
fn upstream_empty_and_unusual() {
    for m in METHODS {
        let o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
        // test_write_format_7zip_empty: no entries / empty file / dir only.
        compare("nothing", &[], &o);
        compare("empty-file", &[file("empty", vec![])], &o);
        compare("dir-only", &[dir("dir")], &o);
        // short writes and more data than declared.
        let mut e = file("f", data(1, 5000, 1));
        e.size = Some(100);
        compare("oversize-data", &[e], &o);
        let mut e = file("g", data(1, 10, 1));
        e.size = Some(5000); // fewer bytes than declared: padded with NULs on finish
        compare("short-data", &[e], &o);
        // an entry whose size was never set
        let mut e = file("h", data(1, 10, 1));
        e.size = None;
        compare("unset-size", &[e], &o);
    }
}

#[test]
fn upstream_large() {
    for m in METHODS {
        let n = 1024 * 1024;
        let d = if m == "ppmd" {
            vec![b'a'; n]
        } else {
            data(77, n, 0)
        };
        let mut o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
        o.memory_cap = Some(n + 1024 * 256);
        if m == "zstd" {
            // libzstd with nbWorkers=1 (libarchive's default `threads`) runs its multi-threaded job
            // framing for inputs above 512 KiB; rs-zstd (docs/deviations.md) emits the single-threaded
            // frame, which has a different size but decodes to the same data.
            let es = [file("file", d)];
            let c = write_archive(&es, &o);
            let r = rs_write_archive(&es, &o);
            assert_eq!(c.errors, r.errors);
            assert_eq!(c.close, r.close);
            let ro = ReadOptions {
                formats: vec!["7zip".into()],
                ..Default::default()
            };
            let (cr, rr) = (
                archive_oracle::read_archive(&c.bytes, &ro),
                archive_oracle::read_archive(&r.bytes, &ro),
            );
            assert_eq!(cr.entries.len(), 1);
            assert_eq!(cr.entries[0].data, rr.entries[0].data);
            assert_eq!(rr.entries[0].data.len(), n);
            assert_eq!(rr.end.code, 1);
            continue;
        }
        compare(&format!("large {m}"), &[file("file", d)], &o);
    }
}

#[test]
fn threads_option() {
    for t in ["1", "2", "0", "4"] {
        let mut o = WriteOptions::new("7zip").option("7zip:compression=zstd");
        o = o.option(&format!("7zip:threads={t}"));
        compare(
            &format!("zstd threads={t}"),
            &[file("a", data(3, 30_000, 1))],
            &o,
        );
    }
}

#[test]
fn zstd_levels() {
    for l in [-5, -1, 0, 1, 3, 5, 9, 15, 19] {
        let o = WriteOptions::new("7zip")
            .option(&format!("7zip:compression=zstd,7zip:compression-level={l}"));
        let es = vec![
            file("a", data(3, 150_000, 1)),
            file("b", data(4, 20_000, 2)),
        ];
        compare(&format!("zstd level {l}"), &es, &o);
    }
}

#[test]
#[ignore = "rs-zstd: long-distance matching (enabled automatically at level 22) is not ported yet"]
fn zstd_level_22() {
    let o = WriteOptions::new("7zip").option("7zip:compression=zstd,7zip:compression-level=22");
    compare("zstd level 22", &[file("a", data(3, 150_000, 1))], &o);
}

mod sz_common;

/// Output of the Rust writer read back by the Rust reader and by the C reader must agree.
#[test]
fn roundtrip_through_rust_reader() {
    let ro = ReadOptions {
        formats: vec!["7zip".into()],
        ..Default::default()
    };
    let mut n = 0;
    for m in METHODS {
        for (name, entries) in sets() {
            if name.starts_with("big") {
                continue;
            }
            let o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
            let r = rs_write_archive(&entries, &o);
            if let Some(d) = sz_common::diff_read(&r.bytes, &ro) {
                panic!(
                    "{name} [{m}]: Rust reader differs from C reader on Rust-written archive: {d}"
                );
            }
            n += 1;
        }
    }
    eprintln!("round-tripped {n} archives");
}
