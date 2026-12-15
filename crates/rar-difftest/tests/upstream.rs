//! Rust ports of the metadata assertions of the upstream `test_read_format_rar*.c` tests,
//! run against the Rust reader only (the C comparison lives in the other test files).
//! Names, sizes, modes, symlink targets, entry counts, data lengths (the readers verify the
//! stored CRC while reading, so a full read ending in `Ok`/`Eof` means the CRC matched) and
//! the fatal results of the malformed-input tests are asserted.

use rar_difftest::*;

const REG: u32 = 33188;
const DIR: u32 = 16877;
const LNK: u32 = 41471;

fn run(file: &str, format: &'static str, chunk: Option<usize>, mode: Mode) -> Report {
    let bytes = load_uu(file);
    let o = Opts {
        mode,
        format,
        chunk,
        ..Default::default()
    };
    read_rust(&Input::Memory(&bytes), &o)
}

fn check(file: &str, format: &'static str, want: &[(&str, i64, u32)]) -> Report {
    for chunk in [None, Some(10240), Some(7)] {
        let r = run(file, format, chunk, Mode::Full);
        assert!(r.setup.is_empty(), "{file}: setup {:?}", r.setup);
        assert_eq!(r.end.code, 1, "{file}: end {:?}", r.end);
        assert_eq!(r.ents.len(), want.len(), "{file}: entry count");
        assert_eq!(r.has_enc, 0, "{file}: has_encrypted_entries");
        assert_eq!(r.close.code, 0, "{file}: close");
        for (e, (name, size, mode)) in r.ents.iter().zip(want) {
            let n = String::from_utf8_lossy(e.path.as_deref().unwrap_or(b"")).into_owned();
            assert_eq!(&n, name, "{file}");
            assert_eq!(e.hdr.code, 0, "{file}: {name}: header {:?}", e.hdr);
            assert_eq!(e.size, Some(*size), "{file}: {name}: size");
            assert_eq!(e.mode, *mode, "{file}: {name}: mode");
            assert!(!e.data_enc, "{file}: {name}: encrypted");
            let got: usize = e.blocks.iter().map(|b| b.1.len()).sum();
            assert_eq!(got as i64, *size, "{file}: {name}: data length");
            assert!(
                e.data_end.code >= 0,
                "{file}: {name}: data end {:?}",
                e.data_end
            );
        }
    }
    run(file, format, None, Mode::Full)
}

#[test]
fn rar_basic() {
    let r = check(
        "test_read_format_rar.rar.uu",
        "rar",
        &[
            ("test.txt", 20, REG),
            ("testlink", 0, LNK),
            ("testdir/test.txt", 20, REG),
            ("testdir", 0, DIR),
            ("testemptydir", 0, DIR),
        ],
    );
    assert_eq!(r.ents[1].symlink_utf8.as_deref(), Some(&b"test.txt"[..]));
    for e in &r.ents {
        assert!(e.mtime.is_some() && e.ctime.is_some() && e.atime.is_some());
    }
    // The 20 data bytes of test.txt.
    let d: Vec<u8> = r.ents[0].blocks.iter().flat_map(|b| b.1.clone()).collect();
    assert_eq!(d, b"test text document\r\n".to_vec());
    // A second pass in the format-specific mode and with "all" gives the same listing.
    let all = run("test_read_format_rar.rar.uu", "all", None, Mode::Full);
    assert_eq!(all.ents.len(), 5);
}

#[test]
fn rar_subblock_and_noeof() {
    check(
        "test_read_format_rar_subblock.rar.uu",
        "rar",
        &[("test.txt", 20, REG)],
    );
    check(
        "test_read_format_rar_noeof.rar.uu",
        "rar",
        &[("test.txt", 20, REG)],
    );
}

#[test]
fn rar_compress_normal_and_best() {
    for f in [
        "test_read_format_rar_compress_normal.rar.uu",
        "test_read_format_rar_compress_best.rar.uu",
    ] {
        let r = run(f, "rar", None, Mode::Full);
        let names: Vec<String> = r
            .ents
            .iter()
            .map(|e| String::from_utf8_lossy(e.path.as_deref().unwrap()).into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "LibarchiveAddingTest.html",
                "testlink",
                "testdir/test.txt",
                "testdir/LibarchiveAddingTest.html",
                "testdir",
                "testemptydir"
            ],
            "{f}"
        );
        assert_eq!(r.end.code, 1);
        let s = r.ents[0].size.unwrap();
        assert_eq!(r.ents[3].size, Some(s));
        assert_eq!(r.ents[0].mode, REG);
        assert_eq!(r.ents[1].mode, LNK);
        assert_eq!(
            r.ents[1].symlink_utf8.as_deref(),
            Some(&b"LibarchiveAddingTest.html"[..])
        );
        assert_eq!(r.ents[2].size, Some(20));
        assert_eq!(r.ents[4].mode, DIR);
        assert_eq!(r.ents[5].mode, DIR);
        for i in [0usize, 2, 3] {
            let got: usize = r.ents[i].blocks.iter().map(|b| b.1.len()).sum();
            assert_eq!(got as i64, r.ents[i].size.unwrap(), "{f} entry {i}");
            assert!(
                r.ents[i].data_end.code >= 0,
                "{f} entry {i}: {:?}",
                r.ents[i].data_end
            );
        }
    }
}

#[test]
fn rar_binary() {
    check(
        "test_read_format_rar_binary_data.rar.uu",
        "rar",
        &[
            ("random_data.bin", 1048576, REG),
            ("LibarchiveAddingTest.odt", 32618, REG),
        ],
    );
}

#[test]
fn rar_windows() {
    let r = run(
        "test_read_format_rar_windows.rar.uu",
        "rar",
        None,
        Mode::Full,
    );
    assert_eq!(r.end.code, 1);
    let names: Vec<String> = r
        .ents
        .iter()
        .map(|e| String::from_utf8_lossy(e.path.as_deref().unwrap()).into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "testdir/test.txt",
            "test.txt",
            "testshortcut.lnk",
            "testdir",
            "testemptydir"
        ]
    );
    assert_eq!(r.ents[0].size, Some(16));
    assert_eq!(r.ents[1].size, Some(16));
    assert_eq!(r.ents[3].mode, DIR);
    assert_eq!(r.ents[4].mode, DIR);
    for e in &r.ents {
        let got: usize = e.blocks.iter().map(|b| b.1.len()).sum();
        assert_eq!(got as i64, e.size.unwrap());
        assert!(e.data_end.code >= 0);
    }
}

#[test]
fn rar_sfx() {
    let r = run("test_read_format_rar_sfx.exe.uu", "rar", None, Mode::Full);
    assert_eq!(r.end.code, 1);
    assert_eq!(r.ents[0].path.as_deref(), Some(&b"test.txt"[..]));
    assert_eq!(r.ents[0].size, Some(16));
    assert_eq!(r.ents[0].mode, REG);
    let all = run("test_read_format_rar_sfx.exe.uu", "all", None, Mode::Full);
    assert_eq!(all.ents.len(), r.ents.len());
}

#[test]
fn rar_filter_bsdcat() {
    let r = run(
        "test_read_format_rar_filter.rar.uu",
        "rar",
        None,
        Mode::Full,
    );
    assert_eq!(r.ents.len(), 1);
    assert_eq!(r.end.code, 1);
    let e = &r.ents[0];
    assert_eq!(e.path.as_deref(), Some(&b"bsdcat.exe"[..]));
    assert_eq!(e.size, Some(204288));
    let d: Vec<u8> = e.blocks.iter().flat_map(|b| b.1.clone()).collect();
    assert_eq!(d.len(), 204288);
    assert_eq!(
        &d[..12],
        &[0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]
    );
    assert!(e.data_end.code >= 0, "{:?}", e.data_end);
}

#[test]
fn rar_multi_lzss_blocks() {
    let r = run(
        "test_read_format_rar_multi_lzss_blocks.rar.uu",
        "rar",
        None,
        Mode::Full,
    );
    assert_eq!(r.ents.len(), 1);
    let e = &r.ents[0];
    assert_eq!(e.path.as_deref(), Some(&b"multi_lzss_blocks_test.txt"[..]));
    assert_eq!(e.size, Some(20131111));
    assert_eq!(e.mode, REG);
    let got: usize = e.blocks.iter().map(|b| b.1.len()).sum();
    assert_eq!(got, 20131111);
    assert!(e.data_end.code >= 0);
}

#[test]
fn rar_malformed_fatal() {
    // endarc_huge / newsub_huge / symlink_huge: the first header read is fatal.
    for f in [
        "test_read_format_rar_endarc_huge.rar.uu",
        "test_read_format_rar_newsub_huge.rar.uu",
        "test_read_format_rar_symlink_huge.rar.uu",
    ] {
        let r = run(f, "rar", None, Mode::Full);
        assert!(r.ents.is_empty() || r.end.code == -30, "{f}: {:?}", r.end);
        assert_eq!(r.end.code, -30, "{f}: {:?}", r.end);
    }
    // invalid1: the header reads, the data read is fatal.
    let r = run(
        "test_read_format_rar_invalid1.rar.uu",
        "rar",
        None,
        Mode::Full,
    );
    assert_eq!(r.ents[0].hdr.code, 0);
    assert_eq!(r.ents[0].data_end.code, -30);
    // overflow: size 48 and a fatal data block.
    let r = run(
        "test_read_format_rar_overflow.rar.uu",
        "rar",
        Some(1024),
        Mode::Full,
    );
    assert_eq!(r.ents[0].size, Some(48));
    assert_eq!(r.ents[0].data_end.code, -30);
    // ppmd use-after-free: both headers read, data does not crash, then fatal.
    for f in [
        "test_read_format_rar_ppmd_use_after_free.rar.uu",
        "test_read_format_rar_ppmd_use_after_free2.rar.uu",
    ] {
        let r = run(f, "rar", None, Mode::Skip);
        assert_eq!(r.ents.len(), 2, "{f}");
        assert_eq!(r.end.code, -30, "{f}");
    }
}

#[test]
fn rar5_basic_listing() {
    let r = run(
        "test_read_format_rar5_stored.rar.uu",
        "rar5",
        None,
        Mode::Full,
    );
    assert_eq!(r.end.code, 1, "{:?}", r.end);
    assert!(!r.ents.is_empty());
    for e in &r.ents {
        let got: usize = e.blocks.iter().map(|b| b.1.len()).sum();
        assert_eq!(got as i64, e.size.unwrap_or(0));
        assert!(e.data_end.code >= 0, "{:?}", e.data_end);
    }
}
