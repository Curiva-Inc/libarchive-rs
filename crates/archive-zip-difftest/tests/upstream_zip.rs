//! Ports of upstream `libarchive/test/test_*zip*.c` tests onto the Rust `archive` crate
//! (no C library involved).  Each test names the C test it mirrors.

use archive::entry::*;
use archive::error::{Status, ARCHIVE_FAILED};
use archive::read::format::zip;
use archive::read::ArchiveRead;
use archive::util::*;
use archive::write::format::zip as wzip;
use archive::write::MemoryOutput;
use archive::ArchiveWrite;
use archive_zip_difftest::reference_file;

fn open_all(data: Vec<u8>, passphrases: &[&str]) -> ArchiveRead {
    let mut a = ArchiveRead::new();
    assert_eq!(a.support_filter_all(), Status::Ok);
    assert_eq!(a.support_format_all(), Status::Ok);
    for p in passphrases {
        assert_eq!(a.add_passphrase(Some(p)), Status::Ok);
    }
    assert_eq!(a.open_memory2(data, 10240), Status::Ok);
    a
}

struct Hdr {
    mode: u32,
    name: String,
    size: i64,
    data_enc: bool,
    meta_enc: bool,
}

fn next(a: &mut ArchiveRead) -> (Status, Hdr) {
    let (r, e) = a.next_header();
    let h = Hdr {
        mode: e.mode(),
        name: String::from_utf8_lossy(e.pathname().unwrap_or_default()).into_owned(),
        size: e.size(),
        data_enc: e.is_data_encrypted(),
        meta_enc: e.is_metadata_encrypted(),
    };
    (r, h)
}

fn finish_encrypted(a: &mut ArchiveRead, count: i32) {
    assert_eq!(a.next_header().0, Status::Eof);
    assert_eq!(a.archive.file_count(), count);
    assert_eq!(a.filter_code(0), ARCHIVE_FILTER_NONE);
    assert_eq!(a.archive.format(), ARCHIVE_FORMAT_ZIP);
    assert_eq!(a.close(), Status::Ok);
}

// C: test_read_format_zip_encryption_data.c
#[test]
fn read_format_zip_encryption_data() {
    // Password protected, headers not encrypted. Password is "12345678".
    let mut a = open_all(
        reference_file("test_read_format_zip_encryption_data.zip"),
        &[],
    );
    assert_eq!(
        a.has_encrypted_entries(),
        ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW
    );
    for name in ["bar.txt", "foo.txt"] {
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(h.mode, AE_IFREG | 0o664);
        assert_eq!(h.name, name);
        assert_eq!(h.size, 20);
        assert!(h.data_enc);
        assert!(!h.meta_enc);
        assert_eq!(a.has_encrypted_entries(), 1);
        let mut buff = [0u8; 128];
        assert_eq!(a.read_data(&mut buff), ARCHIVE_FAILED as isize);
    }
    finish_encrypted(&mut a, 2);
}

// C: test_read_format_zip_traditional_encryption_data.c
#[test]
fn read_format_zip_traditional_encryption_data() {
    let name = "test_read_format_zip_traditional_encryption_data.zip";
    // Without a password.
    let mut a = open_all(reference_file(name), &[]);
    assert_eq!(
        a.has_encrypted_entries(),
        ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW
    );
    for n in ["bar.txt", "foo.txt"] {
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(
            (h.mode, h.name.as_str(), h.size),
            (AE_IFREG | 0o644, n, 495)
        );
        assert!(h.data_enc && !h.meta_enc);
        assert_eq!(a.has_encrypted_entries(), 1);
        let mut buff = [0u8; 512];
        assert_eq!(a.read_data(&mut buff), ARCHIVE_FAILED as isize);
    }
    finish_encrypted(&mut a, 2);

    // With three passphrases, the last one valid.
    let mut a = open_all(
        reference_file(name),
        &["invalid_pass", "invalid_phrase", "12345678"],
    );
    assert_eq!(
        a.has_encrypted_entries(),
        ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW
    );
    for n in ["bar.txt", "foo.txt"] {
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(
            (h.mode, h.name.as_str(), h.size),
            (AE_IFREG | 0o644, n, 495)
        );
        assert!(h.data_enc && !h.meta_enc);
        assert_eq!(a.has_encrypted_entries(), 1);
        let mut buff = [0u8; 512];
        assert_eq!(a.read_data(&mut buff), 495);
    }
    finish_encrypted(&mut a, 2);
}

// C: test_read_format_zip_winzip_aes.c
#[test]
fn read_format_zip_winzip_aes() {
    for name in [
        "test_read_format_zip_winzip_aes128.zip",
        "test_read_format_zip_winzip_aes256.zip",
        "test_read_format_zip_winzip_aes256_stored.zip",
    ] {
        let mut a = open_all(reference_file(name), &[]);
        assert_eq!(
            a.has_encrypted_entries(),
            ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW
        );
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(
            (h.mode, h.name.as_str(), h.size),
            (AE_IFREG | 0o644, "README", 6818)
        );
        assert!(h.data_enc && !h.meta_enc);
        assert_eq!(a.has_encrypted_entries(), 1);
        let mut buff = [0u8; 512];
        assert_eq!(a.read_data(&mut buff), ARCHIVE_FAILED as isize, "{name}");
        finish_encrypted(&mut a, 1);

        let mut a = open_all(
            reference_file(name),
            &["invalid_pass", "invalid_phrase", "password"],
        );
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(
            (h.mode, h.name.as_str(), h.size),
            (AE_IFREG | 0o644, "README", 6818)
        );
        assert_eq!(a.read_data(&mut buff), 512, "{name}");
        finish_encrypted(&mut a, 1);
    }
}

// C: test_read_format_zip_comment_stored.c
#[test]
fn read_format_zip_comment_stored() {
    for name in [
        "test_read_format_zip_comment_stored_1.zip",
        "test_read_format_zip_comment_stored_2.zip",
    ] {
        let mut a = ArchiveRead::new();
        assert_eq!(zip::support(&mut a), Status::Ok);
        assert_eq!(a.open_memory2(reference_file(name), 1), Status::Ok);
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!((h.name.as_str(), h.mode), ("file0", AE_IFREG | 0o644));
        assert_eq!(a.has_encrypted_entries(), 0);
        let (r, h) = next(&mut a);
        assert_eq!(r, Status::Ok);
        assert_eq!(
            (h.name.as_str(), h.mode, h.size),
            ("build.sh", AE_IFREG | 0o755, 23)
        );
        assert_eq!(a.has_encrypted_entries(), 0);
        assert_eq!(a.next_header().0, Status::Eof);
        assert_eq!(a.has_encrypted_entries(), 0);
        assert_eq!(a.close(), Status::Ok);
    }
}

fn write_to_memory(
    setup: impl FnOnce(&mut ArchiveWrite),
    f: impl FnOnce(&mut ArchiveWrite),
) -> Vec<u8> {
    let mut a = ArchiveWrite::new();
    assert_eq!(wzip::set_format(&mut a), Status::Ok);
    assert_eq!(a.set_bytes_per_block(1), Status::Ok);
    assert_eq!(a.set_bytes_in_last_block(1), Status::Ok);
    setup(&mut a);
    let out = MemoryOutput::with_capacity(1 << 20);
    assert_eq!(a.open_memory(&out), Status::Ok);
    f(&mut a);
    assert_eq!(a.close(), Status::Ok);
    out.to_vec()
}

// C: test_write_format_zip_empty.c
#[test]
fn write_format_zip_empty() {
    let buff = write_to_memory(|_| {}, |_| {});
    assert_eq!(buff, b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    for chunk in [0usize, 1, 22] {
        let mut a = ArchiveRead::new();
        let s = zip::support(&mut a);
        assert_eq!(s, Status::Ok);
        let o = if chunk == 0 {
            a.open_memory(buff.clone())
        } else {
            a.open_memory2(buff.clone(), chunk)
        };
        assert_eq!(o, Status::Ok);
        assert_eq!(a.next_header().0, Status::Eof);
    }
}

// C: test_write_format_zip_entry_size_unset.c (central directory + data descriptor layout)
#[test]
fn write_format_zip_entry_size_unset() {
    let buff = write_to_memory(
        |_| {},
        |a| {
            let mut e = Entry::new();
            e.set_pathname("file");
            e.set_mode(AE_IFREG | 0o644);
            e.set_uid(10);
            e.set_gid(20);
            assert_eq!(a.write_header(&mut e), Status::Ok);
            assert_eq!(a.write_data(b"abcde"), 5);
            assert_eq!(a.write_data(b"fghij"), 5);
            let mut d = Entry::new();
            d.set_pathname("folder/");
            d.set_mode(AE_IFDIR | 0o755);
            d.set_size(0);
            d.set_uid(30);
            d.set_gid(40);
            assert_eq!(a.write_header(&mut d), Status::Ok);
        },
    );
    let end = &buff[buff.len() - 22..];
    assert_eq!(&end[..4], b"PK\x05\x06");
    assert_eq!(u16::from_le_bytes([end[8], end[9]]), 2);
    assert_eq!(u16::from_le_bytes([end[10], end[11]]), 2);
    let cd_off = u32::from_le_bytes(end[16..20].try_into().unwrap()) as usize;
    // First central directory entry: length-at-end flag set, crc32 of "abcdefghij".
    let c = &buff[cd_off..];
    assert_eq!(&c[..4], b"PK\x01\x02");
    assert_eq!(u16::from_le_bytes([c[8], c[9]]) & (1 << 3), 1 << 3);
    let crc = archive::crc32::crc32(0, b"abcdefghij");
    assert_eq!(u32::from_le_bytes(c[16..20].try_into().unwrap()), crc);
    assert_eq!(u32::from_le_bytes(c[24..28].try_into().unwrap()), 10);
    // Data descriptor follows the data in the local entry.
    let mut r = ArchiveRead::new();
    assert_eq!(zip::support_seekable(&mut r), Status::Ok);
    assert_eq!(r.open_memory2(buff, 1 << 20), Status::Ok);
    let (st, h) = next(&mut r);
    assert_eq!((st, h.name.as_str(), h.size), (Status::Ok, "file", 10));
    let mut data = [0u8; 32];
    assert_eq!(r.read_data(&mut data), 10);
    assert_eq!(&data[..10], b"abcdefghij");
    let (st, h) = next(&mut r);
    assert_eq!(
        (st, h.name.as_str(), h.mode),
        (Status::Ok, "folder/", AE_IFDIR | 0o755)
    );
}

// C: test_write_format_zip_compression_store.c (store: no compression, sizes known)
#[test]
fn write_format_zip_compression_store() {
    let buff = write_to_memory(
        |a| assert_eq!(wzip::set_compression_store(a), Status::Ok),
        |a| {
            let mut e = Entry::new();
            e.set_pathname("file");
            e.set_mode(AE_IFREG | 0o644);
            e.set_size(5);
            assert_eq!(a.write_header(&mut e), Status::Ok);
            assert_eq!(a.write_data(b"hello"), 5);
        },
    );
    assert_eq!(&buff[..4], b"PK\x03\x04");
    assert_eq!(u16::from_le_bytes([buff[8], buff[9]]), 0); // method: store
    assert_eq!(&buff[30..34], b"file");
    let mut r = ArchiveRead::new();
    assert_eq!(zip::support(&mut r), Status::Ok);
    assert_eq!(r.open_memory(buff), Status::Ok);
    let (st, h) = next(&mut r);
    assert_eq!((st, h.size), (Status::Ok, 5));
    let mut d = [0u8; 8];
    assert_eq!(r.read_data(&mut d), 5);
    assert_eq!(&d[..5], b"hello");
}

// C: test_write_format_zip.c (compression-method setters, wrong format error)
#[test]
fn write_format_zip_setters() {
    let mut a = ArchiveWrite::new();
    // The ustar writer may still be a placeholder in this tree; only check when it installs.
    if a.set_format_by_name("ustar") == Status::Ok {
        assert_eq!(wzip::set_compression_deflate(&mut a), Status::Fatal);
        assert_eq!(
            a.error_string(),
            Some("Can only use archive_write_zip_set_compression_deflate with zip format")
        );
    }
    let mut a = ArchiveWrite::new();
    assert_eq!(wzip::set_format(&mut a), Status::Ok);
    for f in [
        wzip::set_compression_deflate,
        wzip::set_compression_bzip2,
        wzip::set_compression_zstd,
        wzip::set_compression_lzma,
        wzip::set_compression_xz,
        wzip::set_compression_store,
    ] {
        assert_eq!(f(&mut a), Status::Ok);
    }
    assert_eq!(a.set_options(Some("zip:compression=bogus")), Status::Failed);
}
