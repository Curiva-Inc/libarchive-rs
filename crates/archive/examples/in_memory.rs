//! Quick start: write an archive into memory, then read it back.
//!
//! ```text
//! cargo run --release -p curiva-libarchive --example in_memory
//! ```
//!
//! Takes no arguments. The archive is a gzip-compressed pax tar; change the two names passed to
//! `set_format_by_name` / `add_filter_by_name` to try `zip`, `7zip`, `cpio`, `xz`, `zstd`, ...

use archive::entry::{Entry, AE_IFREG};
use archive::error::Status;
use archive::write::MemoryOutput;
use archive::{ArchiveRead, ArchiveWrite};

fn main() {
    // ---- write ----
    let mut writer = ArchiveWrite::new();
    assert_eq!(writer.set_format_by_name("pax"), Status::Ok);
    assert_eq!(writer.add_filter_by_name("gzip"), Status::Ok);
    // The output buffer has a fixed capacity; the handle stays valid after the archive is closed.
    let output = MemoryOutput::with_capacity(1 << 20);
    assert_eq!(writer.open_memory(&output), Status::Ok);

    for (name, contents) in [
        ("hello.txt", &b"Hello, world!\n"[..]),
        ("notes/todo.txt", b"1. write docs\n"),
    ] {
        let mut entry = Entry::new();
        entry.set_pathname(name);
        entry.set_mode(AE_IFREG | 0o644);
        entry.set_size(contents.len() as i64); // the size goes into the header, so set it first
        entry.set_mtime(1_700_000_000, 0);
        assert_eq!(
            writer.write_header(&mut entry),
            Status::Ok,
            "{:?}",
            writer.error_string()
        );
        assert_eq!(writer.write_data(contents), contents.len() as isize);
    }
    assert_eq!(writer.close(), Status::Ok, "{:?}", writer.error_string());
    let archive: Vec<u8> = output.to_vec();
    println!("wrote {} bytes", archive.len());

    // ---- read ----
    let mut reader = ArchiveRead::new();
    reader.support_filter_all(); // detect gzip, bzip2, xz, zstd, lz4, ...
    reader.support_format_all(); // detect tar, zip, 7zip, cpio, ...
    assert_eq!(
        reader.open_memory(archive),
        Status::Ok,
        "{:?}",
        reader.error_string()
    );

    let mut entry = Entry::new();
    loop {
        match reader.next_header2(&mut entry) {
            Status::Eof => break,
            Status::Ok | Status::Warn => {}
            _ => panic!("read failed: {:?}", reader.error_string()),
        }
        let mut contents = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = reader.read_data(&mut buf);
            assert!(n >= 0, "read failed: {:?}", reader.error_string());
            if n == 0 {
                break;
            }
            contents.extend_from_slice(&buf[..n as usize]);
        }
        println!(
            "{} ({} bytes): {:?}",
            String::from_utf8_lossy(entry.pathname().unwrap_or(b"?")),
            entry.size(),
            String::from_utf8_lossy(&contents)
        );
    }
    println!(
        "format: {}, filter: {}",
        reader.format_name().unwrap_or("?"),
        reader.filter_name(0).unwrap_or("?")
    );
    assert_eq!(reader.close(), Status::Ok);
}
