//! `cpio->archive` is either an `archive_write` object (`-o`) or an `archive_write_disk`
//! object (`-p`); the C code calls the generic `archive_*` entry points on it.  This enum is
//! the Rust spelling of that polymorphism.

use crate::fe::ArchiveWriteDisk;
use archive::entry::Entry;
use archive::virtual_::ArchiveObject;
use archive::{ArchiveWrite, Status};

pub enum OutArchive {
    Write(Box<ArchiveWrite>),
    Disk(Box<ArchiveWriteDisk>),
}

impl OutArchive {
    /// `archive_write_header`.
    pub fn write_header(&mut self, entry: &mut Entry) -> Status {
        match self {
            OutArchive::Write(a) => a.write_header(entry),
            OutArchive::Disk(a) => a.write_header(entry),
        }
    }

    /// `archive_write_data`.
    pub fn write_data(&mut self, buf: &[u8]) -> isize {
        match self {
            OutArchive::Write(a) => a.write_data(buf),
            OutArchive::Disk(a) => a.write_data(buf),
        }
    }

    /// `archive_errno`.
    pub fn errno(&self) -> i32 {
        match self {
            OutArchive::Write(a) => a.errno(),
            OutArchive::Disk(a) => a.archive.errno(),
        }
    }

    /// `archive_error_string` (`None` is the C `NULL`).
    pub fn error_string(&self) -> Option<String> {
        match self {
            OutArchive::Write(a) => a.error_string().map(|s| s.to_string()),
            OutArchive::Disk(a) => a.archive.error_string().map(|s| s.to_string()),
        }
    }

    /// `archive_write_close`.
    pub fn close(&mut self) -> Status {
        match self {
            OutArchive::Write(a) => a.close(),
            OutArchive::Disk(a) => a.close(),
        }
    }

    /// `archive_filter_bytes`.
    pub fn filter_bytes(&self, n: i32) -> i64 {
        match self {
            OutArchive::Write(a) => a.filter_bytes(n),
            OutArchive::Disk(a) => ArchiveObject::filter_bytes(&**a, n),
        }
    }
}
