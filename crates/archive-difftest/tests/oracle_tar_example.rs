//! Example differential test: build a tiny tar with the oracle writer, read it back with the oracle
//! reader, and check the result field by field.  Later tests copy this and replace the second reader
//! with the Rust port (see `archive_difftest` crate docs).

use archive_difftest::{assert_bytes_equal, assert_reports_equal, assert_write_ok};
use archive_oracle::ffi::*;
use archive_oracle::*;

fn tiny_tar() -> (Vec<EntrySpec>, WriteReport) {
    let mut f = EntrySpec::file("dir/hello.txt", b"hello, oracle\n");
    f.mtime = Some(Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    });
    f.uid = 1000;
    f.gid = 100;
    f.uname = Some("alice".into());
    f.gname = Some("staff".into());
    f.perm = 0o640;
    let mut d = EntrySpec::dir("dir/");
    d.mtime = Some(Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    });
    let l = EntrySpec::symlink("dir/link", "hello.txt");
    let entries = vec![d, f, l];
    let w = write_archive(&entries, &WriteOptions::new("ustar"));
    (entries, w)
}

#[test]
fn oracle_reads_back_what_oracle_wrote() {
    let (_entries, w) = tiny_tar();
    assert_write_ok("ustar write", &w);
    // 3 headers (512 each) + 1 data block + 2 end blocks, padded to the default 10240 record size.
    assert_eq!(w.bytes.len(), 10240);

    let r = read_archive(&w.bytes, &ReadOptions::default());
    assert_eq!(r.end.code, ARCHIVE_EOF, "end: {:?}", r.end);
    assert_eq!(r.close.code, ARCHIVE_OK);
    assert!(r.setup_errors.is_empty(), "{:?}", r.setup_errors);
    assert_eq!(r.entries.len(), 3);

    let names: Vec<_> = r
        .entries
        .iter()
        .map(|e| e.entry.pathname.mbs.clone().unwrap().lossy())
        .collect();
    assert_eq!(names, ["dir/", "dir/hello.txt", "dir/link"]);

    let file = &r.entries[1];
    assert_eq!(file.header.code, ARCHIVE_OK);
    assert_eq!(file.entry.filetype, AE_IFREG as u32);
    assert_eq!(file.entry.perm, 0o640);
    assert_eq!(file.entry.size, Some(14));
    assert_eq!(file.entry.uid, 1000);
    assert_eq!(file.entry.gid, 100);
    assert_eq!(file.entry.uname.mbs.as_deref(), Some(&b"alice"[..]));
    assert_eq!(
        file.entry.mtime,
        Some(Timespec {
            sec: 1_700_000_000,
            nsec: 0
        })
    );
    assert_eq!(file.data, b"hello, oracle\n");
    assert_eq!(
        file.format_name.as_deref(),
        Some(&b"POSIX ustar format"[..])
    );

    let link = &r.entries[2];
    assert_eq!(link.entry.filetype, AE_IFLNK as u32);
    assert_eq!(link.entry.symlink.mbs.as_deref(), Some(&b"hello.txt"[..]));
}

/// The pattern for a differential comparison: the same bytes read two different ways must agree.
/// (When the port exists, replace one side with the port's adapter.)
#[test]
fn whole_buffer_and_tiny_chunks_agree() {
    let (_e, w) = tiny_tar();
    // The C tar reader numbers entries from a process-global counter: mask it before comparing.
    // Block boundaries of `DataMode::Blocks` legitimately follow the input chunking, so compare the
    // reassembled `archive_read_data` stream instead.
    let base = ReadOptions {
        data_mode: DataMode::Read(4096),
        ..Default::default()
    };
    let whole = read_archive(&w.bytes, &base).mask_tar_synthetic_ino();
    let chunked = read_archive(
        &w.bytes,
        &ReadOptions {
            chunk_size: Some(7),
            ..base
        },
    )
    .mask_tar_synthetic_ino();
    assert_reports_equal("whole vs 7-byte chunks", &whole, &chunked);
}

#[test]
fn writer_is_deterministic() {
    let (_e, a) = tiny_tar();
    let (_e, b) = tiny_tar();
    assert_bytes_equal("two oracle writes", &a.bytes, &b.bytes);
}

#[test]
fn errors_carry_code_and_text() {
    let junk = vec![0x5au8; 1000];
    let r = read_archive(&junk, &ReadOptions::default());
    assert_eq!(r.end.code, ARCHIVE_FATAL);
    assert_eq!(
        r.end.message.as_deref(),
        Some(&b"Unrecognized archive format"[..]),
        "end: {:?}",
        r.end
    );
}
