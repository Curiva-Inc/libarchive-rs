//! A Rust port of libarchive 3.8.4: read and write tar, pax, cpio, zip, 7-Zip, ar, xar, ISO 9660 and more, through
//! gzip, bzip2, xz, zstd, lz4 and other filters, with no C code and no C libraries.
//!
//! The API is libarchive's: `archive_read_open_memory` is [`ArchiveRead::open_memory`], `archive_write_header`
//! is [`ArchiveWrite::write_header`], `archive_entry_set_size` is [`entry::Entry::set_size`]. Calls return a
//! [`Status`] (`Ok`, `Eof`, `Warn`, `Failed`, `Fatal`); after a failure, `error_string()` on the archive gives
//! the same message the C library gives. Module paths mirror the C files (`archive_read_support_format_tar.c`
//! is `read::format::tar`).
//!
//! # Quick start
//!
//! Write a gzip-compressed tar archive into memory and read it back, letting the reader detect both layers:
//!
//! ```
//! use archive::entry::{Entry, AE_IFREG};
//! use archive::write::MemoryOutput;
//! use archive::{ArchiveRead, ArchiveWrite, Status};
//!
//! // Write.
//! let mut writer = ArchiveWrite::new();
//! writer.set_format_by_name("pax");
//! writer.add_filter_by_name("gzip");
//! let output = MemoryOutput::with_capacity(1 << 20);
//! assert_eq!(writer.open_memory(&output), Status::Ok);
//!
//! let mut entry = Entry::new();
//! entry.set_pathname("hello.txt");
//! entry.set_mode(AE_IFREG | 0o644);
//! entry.set_size(13);
//! entry.set_mtime(1_700_000_000, 0);
//! assert_eq!(writer.write_header(&mut entry), Status::Ok);
//! assert_eq!(writer.write_data(b"Hello, world!"), 13);
//! assert_eq!(writer.close(), Status::Ok);
//! let bytes: Vec<u8> = output.to_vec();
//!
//! // Read.
//! let mut reader = ArchiveRead::new();
//! reader.support_filter_all();
//! reader.support_format_all();
//! assert_eq!(reader.open_memory(bytes), Status::Ok);
//!
//! let mut entry = Entry::new();
//! assert_eq!(reader.next_header2(&mut entry), Status::Ok);
//! assert_eq!(entry.pathname(), Some(&b"hello.txt"[..]));
//! assert_eq!(entry.size(), 13);
//! let mut data = [0u8; 64];
//! let n = reader.read_data(&mut data);
//! assert_eq!(&data[..n as usize], b"Hello, world!");
//! assert_eq!(reader.next_header2(&mut entry), Status::Eof);
//! assert_eq!(reader.filter_name(0), Some("gzip"));
//! ```
//!
//! # Where things are
//!
//! | Task | Entry points |
//! |---|---|
//! | Read an archive, format and filters detected | [`ArchiveRead::new`], [`ArchiveRead::support_filter_all`], [`ArchiveRead::support_format_all`] |
//! | Open the input | [`ArchiveRead::open_memory`], [`ArchiveRead::open_filename`], `open_fd`, or your own [`ReadSource`] with [`ArchiveRead::open`] |
//! | Walk the entries | [`ArchiveRead::next_header2`], then [`ArchiveRead::read_data`], [`ArchiveRead::read_data_block`] or [`ArchiveRead::data_skip`] |
//! | Describe an entry (name, type, size, times, owner, links, xattrs, ACLs) | [`entry::Entry`] |
//! | Write an archive | [`ArchiveWrite::new`], [`ArchiveWrite::set_format_by_name`], [`ArchiveWrite::add_filter_by_name`], or both from a file name with [`ArchiveWrite::set_format_filter_by_ext`] |
//! | Open the output | [`ArchiveWrite::open_memory`] with a [`write::MemoryOutput`], [`ArchiveWrite::open_filename`], `open_fd`, or your own [`WriteSink`] with [`ArchiveWrite::open`] |
//! | Add entries | [`ArchiveWrite::write_header`], [`ArchiveWrite::write_data`], [`ArchiveWrite::finish_entry`], [`ArchiveWrite::close`] |
//! | Format and filter options (`"zip:compression=store"`, `"compression-level=9"`) | [`ArchiveRead::set_options`], [`ArchiveWrite::set_options`] |
//! | Encrypted zip | [`ArchiveWrite::set_passphrase`], [`ArchiveRead::add_passphrase`] |
//! | Errors | [`Status`], [`Archive::error_string`], [`Archive::errno`] |
//! | Constants of `archive.h` (`ARCHIVE_FORMAT_*`, `ARCHIVE_FILTER_*`, `ARCHIVE_EXTRACT_*`) | [`util`] |
//! | Include and exclude patterns, time and owner tests (`archive_match`) | [`match_`] |
//! | Read a directory tree from disk, write entries to disk (Linux) | `disk::read_disk`, `disk::write_disk`, `ArchiveRead::extract` |
//!
//! Both archive types deref to [`Archive`], which holds what they share: `error_string()`, `errno()`,
//! `format()`, `format_name()` and `file_count()`.
//!
//! Formats that can be written: `7zip`, `ar` (BSD and GNU), `cpio` (odc, newc, binary, pwb), `gnutar`,
//! `iso9660`, `mtree`, `pax`, `raw`, `shar`, `ustar`, `v7tar`, `warc`, `xar`, `zip`. The reader also handles
//! cab, lha, rar and rar5. Filters in both directions: gzip, bzip2, xz, lzma, lzip, zstd, lz4, compress,
//! uuencode and base64 (plus rpm on read). `grzip`, `lrzip` and `lzop` run the external program of that name.
//!
//! `crates/archive/tests/api_roundtrip.rs` uses these entry points end to end, and `crates/archive/examples`
//! has runnable programs. `docs/api-design.md` describes the traits for adding a format or a filter.
#![deny(unsafe_code)]

#[macro_use]
pub mod check_magic;
pub mod error;
pub mod match_;
pub mod options;
pub mod read;
pub mod util;
pub mod virtual_;
pub mod write;

// Owned by other workers (core-entry / string / charset); merged from port/entry.
pub mod entry;
pub mod string;

// Owned by the util worker (port/util); one file each, directly under src/.
pub mod cmdline;
pub mod crc32;
pub mod endian;
pub mod getdate;
pub mod pathmatch;
pub mod ppmd7;
pub mod ppmd8;
pub mod ppmd_util;
pub mod random;
pub mod rb;
pub mod time;
pub mod xattr_names;

// L3 (disk): the only module tree allowed to opt in to `unsafe` (PORTING.md rule 4).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod disk;
pub mod plat;

pub use error::{ErrorState, Status};
pub use read::{ArchiveRead, ReadSource};
pub use util::Archive;
pub use virtual_::ArchiveObject;
pub use write::{ArchiveWrite, WriteSink};
