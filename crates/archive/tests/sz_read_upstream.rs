//! Assertions ported from upstream `test_read_format_7zip*.c`, run on the Rust reader only.
mod sz_common;
use archive_oracle::ReadOptions;
use sz_common::*;

fn read(name: &str) -> archive_oracle::ReadReport {
    archive::string::set_locale(archive::string::Locale::C);
    rs_read_archive(&load_uu(name), &ReadOptions::default())
}

fn path(e: &archive_oracle::ReadEntry) -> String {
    String::from_utf8_lossy(&e.entry.pathname.mbs.clone().unwrap().0).to_string()
}

const FILES: [(&str, &[u8]); 4] = [
    ("dir1/file1", b"aaaaaaaaaaaa\n"),
    ("file2", b"aaaaaaaaaaaa\nbbbbbbbbbbbb\n"),
    ("file3", b"aaaaaaaaaaaa\nbbbbbbbbbbbb\ncccccccccccc\n"),
    (
        "file4",
        b"aaaaaaaaaaaa\nbbbbbbbbbbbb\ncccccccccccc\ndddddddddddd\n",
    ),
];

fn check_all_files(r: &archive_oracle::ReadReport, offset: usize) {
    for (i, (n, d)) in FILES.iter().enumerate() {
        let e = &r.entries[offset + i];
        let want = if offset == 4 {
            format!(
                "{}z{}",
                &n[..n.len() - n.rsplit('/').next().unwrap().len()],
                n.rsplit('/').next().unwrap()
            )
        } else {
            n.to_string()
        };
        assert_eq!(path(e), want);
        assert_eq!(e.entry.mode, 0o100644);
        assert_eq!(
            e.entry.mtime.as_ref().unwrap().sec,
            if offset == 4 { 5184001 } else { 86401 }
        );
        assert_eq!(e.entry.size, Some(d.len() as i64));
        assert!(!e.entry.is_data_encrypted);
        assert_eq!(e.data, *d);
    }
}

#[test]
fn extract_all_files() {
    for n in [
        "test_read_format_7zip_copy_2.7z",
        "test_read_format_7zip_lzma1_2.7z",
    ] {
        let r = read(n);
        assert_eq!(r.entries.len(), 5, "{n}");
        check_all_files(&r, 0);
        let d = &r.entries[4];
        assert_eq!(path(d), "dir1/");
        assert_eq!(d.entry.mode, 0o040755);
        assert_eq!(d.entry.mtime.as_ref().unwrap().sec, 2764801);
        assert_eq!(r.file_count, 5);
        assert_eq!(r.end.code, 1, "EOF");
        assert_eq!(r.format_code, 0x0E0000);
    }
}

#[test]
fn extract_all_files2_lzma1_lzma2() {
    let r = read("test_read_format_7zip_lzma1_lzma2.7z");
    assert_eq!(r.entries.len(), 9);
    check_all_files(&r, 0);
    check_all_files(&r, 4);
    assert_eq!(path(&r.entries[8]), "dir1/");
    assert_eq!(r.file_count, 9);
}

#[test]
fn plain_header_codecs() {
    for n in [
        "test_read_format_7zip_bzip2.7z",
        "test_read_format_7zip_deflate.7z",
        "test_read_format_7zip_lzma1.7z",
        "test_read_format_7zip_lzma2.7z",
    ] {
        let r = read(n);
        assert!(!r.entries.is_empty(), "{n}");
        let e = &r.entries[0];
        assert_eq!(e.entry.size, Some(2844), "{n}");
        assert_eq!(e.data.len(), 2844, "{n}");
        assert!(e.data_error.is_none(), "{n}");
        assert_eq!(r.end.code, 1, "{n}");
    }
}

#[test]
fn empty_archive_and_empty_file() {
    let r = read("test_read_format_7zip_empty_archive.7z");
    assert_eq!(r.entries.len(), 0);
    assert_eq!(r.end.code, 1);
    assert_eq!(r.file_count, 0);
    assert_eq!(r.format_code, 0x0E0000);

    let r = read("test_read_format_7zip_empty_file.7z");
    assert_eq!(r.entries.len(), 1);
    assert_eq!(path(&r.entries[0]), "empty");
    assert_eq!(r.entries[0].entry.mode, 0o100644);
    assert_eq!(r.entries[0].entry.mtime.as_ref().unwrap().sec, 86401);
    assert_eq!(r.entries[0].entry.size, Some(0));
}

#[test]
fn bcj_and_delta() {
    let r = read("test_read_format_7zip_bcj_lzma1.7z");
    assert_eq!(r.entries[0].entry.size, Some(27328));
    assert_eq!(r.entries[0].data.len(), 27328);
    let r = read("test_read_format_7zip_delta_lzma1.7z");
    assert_eq!(r.entries[0].entry.size, Some(27627));
    assert_eq!(r.entries[0].data.len(), 27627);
}

#[test]
fn encrypted_reports_error() {
    let r = read("test_read_format_7zip_encryption_header.7z");
    assert!(r.entries.is_empty());
    assert_ne!(r.end.code, 1);
    let r = read("test_read_format_7zip_encryption.7z");
    assert!(!r.entries.is_empty());
}
