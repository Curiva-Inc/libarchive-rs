#![allow(clippy::field_reassign_with_default)]
//! READ side: the Rust zip reader against the C oracle.

use archive_oracle::{read_archive, DataMode, EntrySpec, ReadOptions, WriteOptions};
use archive_zip_difftest::*;
use std::path::PathBuf;

fn fixture_dir() -> PathBuf {
    for base in [
        std::env::var("LIBARCHIVE_RS_ORACLE_SRC")
            .ok()
            .map(PathBuf::from),
        Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../oracle/libarchive")),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../libarchive-rs/oracle/libarchive"),
        ),
        dirs_home().map(|h| h.join("curiva/libarchive-rs/oracle/libarchive")),
    ]
    .into_iter()
    .flatten()
    {
        let d = base.join("libarchive/test");
        if d.is_dir() {
            return d;
        }
    }
    panic!("oracle test directory not found");
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n.ends_with(".uu")
                && (n.contains("zip") || n.contains(".jar") || n.contains(".xps"))
                && !n.contains("7zip")
                && !n.contains("7z")
        })
        .collect();
    names.sort();
    for n in names {
        let txt = std::fs::read(fixture_dir().join(&n)).unwrap();
        v.push((n, uudecode(&txt)));
    }
    v
}

fn opts(fmt: &str) -> ReadOptions {
    let mut o = ReadOptions::default();
    o.formats = vec![fmt.to_string()];
    o.filters = vec!["none".to_string()];
    o
}

fn both(bytes: &[u8], o: &ReadOptions) -> (archive_oracle::ReadReport, archive_oracle::ReadReport) {
    let mut c = read_archive(bytes, o);
    normalize(&mut c);
    let mut r = rust_read(bytes, o);
    normalize(&mut r);
    (c, r)
}

#[track_caller]
fn check(what: &str, bytes: &[u8], o: &ReadOptions) {
    let (c, r) = both(bytes, o);
    archive_difftest::assert_reports_equal(what, &c, &r);
}

fn all_option_sets() -> Vec<(&'static str, ReadOptions)> {
    let mut v = Vec::new();
    for fmt in ["zip", "zip_seekable", "zip_streamable"] {
        v.push((fmt, opts(fmt)));
        let mut o = opts(fmt);
        o.passphrases = vec!["password".into(), "Passw0rd".into(), "pass".into()];
        v.push((fmt, o));
        let mut o = opts(fmt);
        o.chunk_size = Some(7);
        v.push((fmt, o));
        let mut o = opts(fmt);
        o.header2 = true;
        o.data_mode = DataMode::Read(100);
        v.push((fmt, o));
    }
    v
}

#[test]
fn reference_fixtures() {
    let fx = fixtures();
    assert!(fx.len() > 40, "only {} fixtures found", fx.len());
    let mut n = 0;
    for (name, bytes) in &fx {
        for (fmt, o) in all_option_sets() {
            check(&format!("{name} [{fmt}] {:?}", o.passphrases), bytes, &o);
            n += 1;
        }
        for charset in ["UTF-8", "CP866", "KOI8-R", "CP932"] {
            let mut o = opts("zip");
            o.options = vec![format!("zip:hdrcharset={charset}")];
            check(&format!("{name} hdrcharset={charset}"), bytes, &o);
            n += 1;
        }
        for opt in ["zip:ignorecrc32", "zip:mac-ext", "zip:compat-2x"] {
            let mut o = opts("zip");
            o.options = vec![opt.into()];
            check(&format!("{name} {opt}"), bytes, &o);
            n += 1;
        }
    }
    eprintln!("reference fixtures: {} files, {} comparisons", fx.len(), n);
}

fn sample_entries() -> Vec<EntrySpec> {
    let mut big = Vec::new();
    for i in 0..70_000u32 {
        big.push((i % 251) as u8 ^ (i >> 8) as u8);
    }
    let text: Vec<u8> = b"hello world, hello zip, hello world. ".repeat(300);
    let mut f1 = EntrySpec::file("dir/a.txt", &text);
    f1.uid = 1000;
    f1.gid = 100;
    f1.mtime = Some(archive_oracle::Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    });
    f1.atime = Some(archive_oracle::Timespec {
        sec: 1_700_000_100,
        nsec: 0,
    });
    f1.ctime = Some(archive_oracle::Timespec {
        sec: 1_700_000_200,
        nsec: 0,
    });
    let mut f2 = EntrySpec::file("big.bin", &big);
    f2.mtime = Some(archive_oracle::Timespec {
        sec: 1_500_000_000,
        nsec: 0,
    });
    let mut f3 = EntrySpec::file("exe", b"#!/bin/sh\necho\n");
    f3.perm = 0o755;
    f3.mtime = Some(archive_oracle::Timespec {
        sec: 1_400_000_000,
        nsec: 0,
    });
    vec![
        EntrySpec::dir("dir/"),
        f1,
        f2,
        f3,
        EntrySpec::file("empty", b""),
        EntrySpec::symlink("link", "dir/a.txt"),
        EntrySpec::file("caf\u{e9}-\u{65e5}.txt", b"unicode name"),
    ]
}

fn oracle_zip(entries: &[EntrySpec], options: &[&str], pass: Option<&str>) -> Vec<u8> {
    let mut w = WriteOptions::new("zip");
    for o in options {
        w = w.option(o);
    }
    w.passphrase = pass.map(|s| s.to_string());
    let rep = archive_oracle::write_archive(entries, &w);
    assert!(
        rep.errors.iter().all(|e| e.2.code == -20),
        "oracle write {options:?}: {:?}",
        rep.errors
    );
    rep.bytes
}

fn variants() -> Vec<(String, Vec<u8>)> {
    let entries = sample_entries();
    let mut v = Vec::new();
    for opt in [
        "zip:compression=store",
        "zip:compression=deflate",
        "zip:compression=bzip2",
        "zip:compression=lzma",
        "zip:compression=xz",
        "zip:compression=zstd",
        "zip:compression=deflate,zip:zip64",
        "zip:compression=store,zip:zip64",
        "zip:compression=deflate,zip:compression-level=1",
        "zip:compression=deflate,zip:compression-level=9",
        "zip:experimental",
        "zip:hdrcharset=UTF-8",
        "zip:compression=deflate,zip:fakecrc32",
    ] {
        let opts: Vec<&str> = opt.split(',').collect();
        v.push((opt.to_string(), oracle_zip(&entries, &opts, None)));
    }
    for enc in ["zipcrypt", "aes128", "aes256"] {
        for comp in ["store", "deflate", "bzip2", "lzma", "xz", "zstd"] {
            let a = format!("zip:encryption={enc}");
            let b = format!("zip:compression={comp}");
            v.push((
                format!("{enc}/{comp}"),
                oracle_zip(&entries, &[&a, &b], Some("password")),
            ));
        }
    }
    v
}

#[test]
fn oracle_written_archives() {
    for (name, bytes) in variants() {
        for (fmt, o) in all_option_sets() {
            check(&format!("{name} [{fmt}] {:?}", o.passphrases), &bytes, &o);
        }
    }
}

#[test]
fn mutations() {
    let mut bases: Vec<(String, Vec<u8>)> = variants();
    for (n, b) in fixtures() {
        if b.len() < 200_000 {
            bases.push((n, b));
        }
    }
    let total: usize = std::env::var("ZIP_MUTATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2400);
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    let mut tally = std::collections::BTreeMap::new();
    let mut data_errs = 0usize;
    let sets = [opts("zip"), opts("zip_seekable"), opts("zip_streamable")];
    let mut pw = opts("zip");
    pw.passphrases = vec!["password".into()];
    for i in 0..total {
        let (name, base) = &bases[i % bases.len()];
        let m = mutate(base, &mut rng);
        let o = if i % 5 == 4 { &pw } else { &sets[i % 3] };
        let (c, r) = both(&m, o);
        archive_difftest::assert_reports_equal(
            &format!("mutation {i} of {name} [{:?}]", o.formats),
            &c,
            &r,
        );
        *tally
            .entry((c.end.code, c.entries.len().min(1)))
            .or_insert(0usize) += 1;
        if c.entries.iter().any(|e| e.data_error.is_some()) {
            data_errs += 1;
        }
    }
    eprintln!("mutation outcomes (end code, has entries) -> count: {tally:?}; with data errors: {data_errs}");
}
