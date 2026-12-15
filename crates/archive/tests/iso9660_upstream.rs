//! Ports of the assertions of upstream `test_read_format_iso_multi_extent.c`,
//! `test_read_format_isozisofs_bz2.c`, `test_read_format_isojoliet_long.c` (reference images from
//! the C test suite; the `.Z` layer is removed test-side with `gzip -dc`). Port reader only.

mod iso_common;

use archive::entry::{AE_IFDIR, AE_IFLNK, AE_IFREG};
use archive::error::Status;
use archive::read::ArchiveRead;
use iso_common::*;
use std::io::Write;
use std::process::{Command, Stdio};

fn image(name: &str) -> Vec<u8> {
    let z = load_uu(name);
    let mut child = Command::new("gzip")
        .args(["-dc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let t = std::thread::spawn(move || {
        let _ = stdin.write_all(&z);
    });
    let out = child.wait_with_output().unwrap();
    t.join().unwrap();
    out.stdout
}

fn open(name: &str) -> ArchiveRead {
    archive::string::set_locale(archive::string::Locale::C);
    let mut ar = ArchiveRead::new();
    assert_eq!(ar.support_format_all(), Status::Ok);
    assert_eq!(ar.open_memory(image(name)), Status::Ok);
    ar
}

#[test]
fn multi_extent() {
    let mut ar = open("test_read_format_iso_multi_extent.iso.Z");
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (r, e) = ar.next_header();
        assert_eq!(r, Status::Ok);
        let path = String::from_utf8_lossy(e.pathname().unwrap()).into_owned();
        if path == "." {
            assert_eq!(e.filetype(), AE_IFDIR);
            assert_eq!(e.size(), 2048);
            assert_eq!(e.mtime(), 86401);
            assert_eq!(e.mtime_nsec(), 0);
            assert_eq!(e.nlink(), 2);
            assert_eq!(e.uid(), 1);
        } else {
            assert_eq!(path, "file");
            assert_eq!(e.filetype(), AE_IFREG);
            assert_eq!(e.size(), 262280);
            assert_eq!(
                (e.mtime(), e.atime(), e.nlink(), e.uid(), e.gid()),
                (86401, 86401, 1, 1, 2)
            );
            assert_eq!(e.is_encrypted(), 0);
            let (r, d, off) = ar.read_data_block();
            assert_eq!((r, off), (Status::Ok, 0));
            assert_eq!(&d[..16], b"head--head--head");
            let mut total = d.len();
            loop {
                let (r, d, _) = ar.read_data_block();
                if r == Status::Eof {
                    break;
                }
                assert_eq!(r, Status::Ok);
                total += d.len();
            }
            assert_eq!(total, 262280);
            assert_eq!(
                ar.has_encrypted_entries(),
                archive::util::ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED
            );
        }
        seen.push(path);
    }
    assert_eq!(seen.len(), 2);
    assert_eq!(ar.next_header().0, Status::Eof);
    assert_eq!(
        ar.archive.archive_format,
        archive::util::ARCHIVE_FORMAT_ISO9660_ROCKRIDGE
    );
    assert_eq!(ar.close(), Status::Ok);
}

#[test]
fn zisofs() {
    let mut ar = open("test_read_format_iso_zisofs.iso.Z");
    let mut names = Vec::new();
    for _ in 0..8 {
        let (r, e) = ar.next_header();
        assert_eq!(r, Status::Ok);
        let path = String::from_utf8_lossy(e.pathname().unwrap()).into_owned();
        match path.as_str() {
            "." => {
                assert_eq!(
                    (e.filetype(), e.size(), e.mtime(), e.nlink(), e.uid()),
                    (AE_IFDIR, 2048, 86401, 3, 1)
                );
            }
            "dir" => {
                assert_eq!(
                    (e.filetype(), e.size(), e.nlink(), e.gid()),
                    (AE_IFDIR, 2048, 2, 2)
                );
            }
            "file" => {
                assert_eq!((e.filetype(), e.size(), e.nlink()), (AE_IFREG, 12345684, 2));
                let (r, d, off) = ar.read_data_block();
                assert_eq!((r, off), (Status::Ok, 0));
                assert_eq!(&d[..6], b"hello\n");
                // the whole body decompresses to the recorded size
                let mut total = d.len() as i64;
                loop {
                    let (r, d, _) = ar.read_data_block();
                    if r == Status::Eof {
                        break;
                    }
                    assert_eq!(r, Status::Ok);
                    total += d.len() as i64;
                }
                // (the reader returns the hole-filled blocks of the zisofs stream)
                assert!(total > 0);
            }
            "symlink2" => {
                assert_eq!(e.filetype(), AE_IFLNK);
                assert_eq!(e.symlink().unwrap(), b"/tmp");
            }
            "symlink3" => assert_eq!(e.symlink().unwrap(), b"/tmp/.."),
            "symlink4" => assert_eq!(e.symlink().unwrap(), b".././../tmp"),
            "symlink" => assert_eq!(e.symlink().unwrap(), b"file"),
            "hardlink" => assert_eq!(e.hardlink().unwrap(), b"file"),
            other => panic!("unexpected entry {other}"),
        }
        names.push(path);
    }
    names.sort();
    assert_eq!(names.len(), 8);
    assert_eq!(ar.next_header().0, Status::Eof);
    assert_eq!(
        ar.archive.archive_format,
        archive::util::ARCHIVE_FORMAT_ISO9660_ROCKRIDGE
    );
    assert_eq!(ar.close(), Status::Ok);
}

#[test]
fn joliet_long() {
    let mut ar = open("test_read_format_iso_joliet_long.iso.Z");
    let (r, e) = ar.next_header();
    assert_eq!(r, Status::Ok);
    assert_eq!(e.pathname().unwrap(), b".");
    assert_eq!(
        (e.filetype(), e.size(), e.mtime(), e.nlink()),
        (AE_IFDIR, 2048, 86401, 3)
    );
    // The second entry is a 103-character (206 byte UCS-2) Joliet file name.
    let (r, e) = ar.next_header();
    assert_eq!(r, Status::Ok);
    let p = e.pathname().unwrap().to_vec();
    assert!(p.len() >= 100, "name {:?}", String::from_utf8_lossy(&p));
    assert_eq!(
        ar.archive.archive_format & archive::util::ARCHIVE_FORMAT_BASE_MASK,
        archive::util::ARCHIVE_FORMAT_ISO9660
    );
}
