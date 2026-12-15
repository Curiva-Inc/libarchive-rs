#![allow(clippy::field_reassign_with_default)]
//! WRITE side: the Rust zip writer against the C writer (byte-exact), and the C reader on the
//! Rust output.

use archive_oracle::*;
use archive_zip_difftest::*;

fn ts(sec: i64) -> Option<Timespec> {
    Some(Timespec { sec, nsec: 0 })
}

fn pseudo(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed);
    // Semi-compressible: runs of words from a small alphabet.
    let words: [&[u8]; 6] = [
        b"alpha ",
        b"beta ",
        b"gamma\n",
        b"delta ",
        b"\x00\x01\x02",
        b"zz",
    ];
    let mut v = Vec::new();
    while v.len() < n {
        if r.below(7) == 0 {
            v.push(r.next_u64() as u8);
        } else {
            v.extend_from_slice(words[r.below(words.len())]);
        }
    }
    v.truncate(n);
    v
}

fn fixed(mut e: EntrySpec, t: i64) -> EntrySpec {
    e.mtime = ts(t);
    e.uid = 1000;
    e.gid = 100;
    e
}

fn entry_sets() -> Vec<(&'static str, Vec<EntrySpec>)> {
    let small = fixed(
        EntrySpec::file("a.txt", b"hello hello hello hello\n"),
        1_600_000_000,
    );
    let mut sized = fixed(
        EntrySpec::file("dir/b.bin", &pseudo(70_000, 1)),
        1_500_000_000,
    );
    sized.atime = ts(1_500_000_100);
    sized.ctime = ts(1_500_000_200);
    let mut unsized_ = fixed(EntrySpec::file("c.dat", &pseudo(150_000, 2)), 1_450_000_000);
    unsized_.size = None;
    unsized_.write_mode = WriteMode::Chunked(777);
    let mut chunked = fixed(
        EntrySpec::file("chunked", &pseudo(200_000, 3)),
        1_400_000_000,
    );
    chunked.write_mode = WriteMode::Chunked(4096);
    let empty = fixed(EntrySpec::file("empty", b""), 1_300_000_000);
    let mut tiny = fixed(EntrySpec::file("tiny", b"0123456789"), 1_300_000_001);
    tiny.perm = 0o600;
    let dir = fixed(EntrySpec::dir("somedir"), 1_200_000_000);
    let dir2 = fixed(EntrySpec::dir("slashdir/"), 1_200_000_001);
    let link = fixed(EntrySpec::symlink("link", "a.txt"), 1_100_000_000);
    let mut nouid = EntrySpec::file("nouid", b"x");
    nouid.mtime = None;
    let mut fifo = fixed(EntrySpec::file("fifo", b""), 1);
    fifo.filetype = 0o010000;
    let mut huge_time = fixed(EntrySpec::file("future", b"t"), 4_000_000_000);
    huge_time.uid = -1;
    vec![
        ("simple", vec![small.clone()]),
        (
            "mixed",
            vec![
                dir.clone(),
                small.clone(),
                sized.clone(),
                link.clone(),
                empty.clone(),
                dir2.clone(),
            ],
        ),
        ("unsized", vec![unsized_.clone(), tiny.clone()]),
        ("chunked", vec![chunked, tiny.clone()]),
        ("misc", vec![nouid, huge_time, tiny, empty]),
        ("fifo", vec![fifo, small.clone()]),
        ("empty-archive", vec![]),
        ("big-then-small", vec![sized, small, unsized_]),
    ]
}

fn compare(what: &str, entries: &[EntrySpec], opts: &WriteOptions) -> Vec<u8> {
    let c = write_archive(entries, opts);
    let r = rust_write(entries, opts);
    assert_eq!(c.errors, r.errors, "{what}: errors");
    assert_eq!(c.close, r.close, "{what}: close");
    assert_eq!(c.format_code, r.format_code, "{what}: format code");
    assert_eq!(c.format_name, r.format_name, "{what}: format name");
    if c.bytes != r.bytes {
        let n = c.bytes.iter().zip(&r.bytes).position(|(a, b)| a != b);
        panic!(
            "{what}: bytes differ (len C={} Rust={}, first diff at {:?})",
            c.bytes.len(),
            r.bytes.len(),
            n
        );
    }
    c.bytes
}

fn base_opts(options: &[&str]) -> WriteOptions {
    let mut o = WriteOptions::new("zip");
    o.bytes_in_last_block = Some(1);
    for x in options {
        o = o.option(x);
    }
    o
}

fn readback(what: &str, bytes: &[u8], pass: Option<&str>) {
    for fmt in ["zip_streamable", "zip_seekable"] {
        let mut ro = ReadOptions::default();
        ro.formats = vec![fmt.into()];
        ro.filters = vec!["none".into()];
        if let Some(p) = pass {
            ro.passphrases = vec![p.into()];
        }
        let mut c = read_archive(bytes, &ro);
        normalize(&mut c);
        let mut r = rust_read(bytes, &ro);
        normalize(&mut r);
        archive_difftest::assert_reports_equal(&format!("{what} readback {fmt}"), &c, &r);
        // The C streamable reader cannot always read its own output (e.g. bzip2 + data
        // descriptor, lzma); for store and deflate the seekable reader must succeed.
        if fmt == "zip_seekable" && (what.starts_with("store") || what.starts_with("deflate")) {
            assert_eq!(
                c.end.code, 1,
                "{what} {fmt}: oracle failed to read back: {:?}",
                c.end
            );
            assert!(
                c.entries.iter().all(|e| e.data_error.is_none()),
                "{what}: data error"
            );
        }
    }
}

#[test]
fn compression_matrix() {
    let mut n = 0;
    for comp in ["store", "deflate", "bzip2", "lzma", "xz", "zstd"] {
        for level in [
            None,
            Some(1),
            Some(2),
            Some(3),
            Some(5),
            Some(6),
            Some(8),
            Some(9),
        ] {
            for extra in [None, Some("zip:zip64"), Some("zip:experimental")] {
                let mut opts = vec![format!("zip:compression={comp}")];
                if let Some(l) = level {
                    opts.push(format!("zip:compression-level={l}"));
                }
                if let Some(x) = extra {
                    opts.push(x.to_string());
                }
                let o: Vec<&str> = opts.iter().map(|s| s.as_str()).collect();
                let wo = base_opts(&o);
                // Keep the heavy codecs to a subset of level/extra combinations.
                let heavy = matches!(comp, "lzma" | "xz" | "zstd" | "bzip2");
                if heavy && (extra.is_some() && level.is_some()) {
                    continue;
                }
                for (name, entries) in entry_sets() {
                    let what = format!("{comp} level={level:?} {extra:?} / {name}");
                    let bytes = compare(&what, &entries, &wo);
                    if !bytes.is_empty() && name != "fifo" && name != "empty-archive" {
                        readback(&what, &bytes, None);
                    }
                    n += 1;
                }
            }
        }
    }
    eprintln!("compression matrix: {n} archives byte-identical");
}

#[test]
fn options_and_errors() {
    let sets = entry_sets();
    for opts in [
        vec!["zip:compression="],
        vec!["zip:compression=bogus"],
        vec!["zip:compression-level=0"],
        vec!["zip:compression-level=10"],
        vec!["zip:compression-level=abc"],
        vec!["zip:compression-level=5x"],
        vec!["zip:compression-level=65536"],
        vec!["zip:compression-level="],
        vec!["zip:compression-level=0", "zip:compression=deflate"],
        vec!["zip:threads=2"],
        vec!["zip:threads=x"],
        vec!["zip:encryption=bogus"],
        vec!["zip:fakecrc32"],
        vec!["zip:fakecrc32", "zip:compression=store"],
        vec!["zip:zip64="],
        vec!["zip:zip64=1", "zip:compression=store"],
        vec!["zip:hdrcharset=UTF-8"],
        vec!["zip:hdrcharset=CP437"],
        vec!["zip:hdrcharset=BOGUS-CS"],
        vec!["zip:hdrcharset="],
        vec!["zip:nosuchoption=1"],
        vec!["zip:experimental=", "zip:compression=store"],
    ] {
        let wo = base_opts(&opts);
        for (name, entries) in &sets {
            compare(&format!("{opts:?} / {name}"), entries, &wo);
        }
    }
    // Entries with non-ASCII names under several header charsets.
    let uni = vec![
        fixed(EntrySpec::file("caf\u{e9}.txt", b"data"), 1_000_000_000),
        fixed(
            EntrySpec::file("\u{65e5}\u{672c}/x", b"data2"),
            1_000_000_001,
        ),
        fixed(EntrySpec::symlink("l\u{e9}", "t\u{e9}"), 1_000_000_002),
    ];
    for cs in ["UTF-8", "CP437", "ISO-8859-1", "CP932", "KOI8-R"] {
        let wo = base_opts(&[&format!("zip:hdrcharset={cs}")]);
        compare(&format!("hdrcharset={cs}"), &uni, &wo);
        compare(
            &format!("hdrcharset={cs} store"),
            &uni,
            &base_opts(&[&format!("zip:hdrcharset={cs}"), "zip:compression=store"]),
        );
    }
    compare("uni default", &uni, &base_opts(&[]));
}

#[test]
fn many_entries_zip64_eocd() {
    // > 65535 entries forces the Zip64 end-of-central-directory record.
    let entries: Vec<EntrySpec> = (0..65_540)
        .map(|i| {
            let mut e = fixed(EntrySpec::file(&format!("f{i}"), b""), 1_000_000_000);
            e.size = Some(0);
            e
        })
        .collect();
    let wo = base_opts(&["zip:compression=store"]);
    let bytes = compare("many entries", &entries, &wo);
    let mut ro = ReadOptions::default();
    ro.formats = vec!["zip_seekable".into()];
    ro.filters = vec!["none".into()];
    ro.data_mode = DataMode::None;
    let c = read_archive(&bytes, &ro);
    assert_eq!(c.entries.len(), 65_540);
}

#[test]
fn encrypted_roundtrip() {
    // Salts and key headers are random: compare structure by reading back, not bytes.
    for enc in ["zipcrypt", "aes128", "aes256"] {
        for comp in ["store", "deflate", "bzip2", "lzma", "xz", "zstd"] {
            for (name, entries) in entry_sets() {
                let mut wo = base_opts(&[
                    &format!("zip:encryption={enc}"),
                    &format!("zip:compression={comp}"),
                ]);
                wo.passphrase = Some("secret".into());
                let c = write_archive(&entries, &wo);
                let r = rust_write(&entries, &wo);
                assert_eq!(c.errors, r.errors, "{enc}/{comp}/{name}: errors");
                assert_eq!(c.bytes.len(), r.bytes.len(), "{enc}/{comp}/{name}: length");
                assert_eq!(c.close, r.close);
                eprintln!("{enc}/{comp}/{name}");
                if !r.bytes.is_empty() && name != "fifo" && name != "empty-archive" {
                    readback(
                        &format!("{enc}/{comp}/{name} (rust bytes)"),
                        &r.bytes,
                        Some("secret"),
                    );
                }
            }
        }
    }
    // Encryption without a passphrase fails the same way.
    let sets = entry_sets();
    let wo = base_opts(&["zip:encryption=zipcrypt"]);
    let c = write_archive(&sets[0].1, &wo);
    let r = rust_write(&sets[0].1, &wo);
    assert_eq!(c.errors, r.errors);
}
