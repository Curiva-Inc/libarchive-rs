//! Dynamic dispatch over every kind of archive object (`struct archive_vtable`
//! and the thin wrappers of archive_virtual.c). `archive-capi` holds a
//! `Box<dyn ArchiveObject>` behind each `struct archive *` and forwards the
//! `archive_*` entry points here.
//!
//! C: libarchive/archive_virtual.c, archive_private.h (`struct archive_vtable`)

use crate::entry::Entry;
use crate::error::*;
use crate::read::ArchiveRead;
use crate::util::*;
use crate::write::ArchiveWrite;

/// The vtable of `struct archive`. Entries a kind does not implement keep the
/// C behaviour of a `NULL` slot only where the C checks for it (write_data_block);
/// otherwise the default fails with a programmer-error `ARCHIVE_FATAL`.
pub trait ArchiveObject {
    /// The common header.
    fn archive(&self) -> &Archive;
    fn archive_mut(&mut self) -> &mut Archive;

    /// `archive_close` (`archive_read_close` / `archive_write_close`).
    fn close(&mut self) -> Status;
    /// `archive_free`, consuming the object.
    fn free(self: Box<Self>) -> Status;

    /// `archive_write_header`
    fn write_header(&mut self, _entry: &mut Entry) -> Status {
        misuse(self.archive_mut(), "archive_write_header")
    }
    /// `archive_write_finish_entry`
    fn write_finish_entry(&mut self) -> Status {
        misuse(self.archive_mut(), "archive_write_finish_entry")
    }
    /// `archive_write_data`
    fn write_data(&mut self, _buff: &[u8]) -> isize {
        misuse(self.archive_mut(), "archive_write_data").code() as isize
    }
    /// `archive_write_data_block`; C: a `NULL` slot is reported and fatal.
    fn write_data_block(&mut self, _buff: &[u8], _offset: i64) -> isize {
        let a = self.archive_mut();
        a.set_error(ARCHIVE_ERRNO_MISC, "archive_write_data_block not supported");
        a.state = ARCHIVE_STATE_FATAL;
        ARCHIVE_FATAL as isize
    }
    /// `archive_read_next_header`: `(status, entry)`.
    fn read_next_header(&mut self) -> (Status, Option<&mut Entry>) {
        (misuse(self.archive_mut(), "archive_read_next_header"), None)
    }
    /// `archive_read_next_header2`
    fn read_next_header2(&mut self, _entry: &mut Entry) -> Status {
        misuse(self.archive_mut(), "archive_read_next_header2")
    }
    /// `archive_read_data_block`: `(status, data, offset)`.
    fn read_data_block(&mut self) -> (Status, &[u8], i64) {
        let s = misuse(self.archive_mut(), "archive_read_data_block");
        (s, &[], 0)
    }

    /// `archive_filter_count`
    fn filter_count(&self) -> i32 {
        0
    }
    /// `archive_filter_bytes`
    fn filter_bytes(&self, _n: i32) -> i64 {
        -1
    }
    /// `archive_filter_code`
    fn filter_code(&self, _n: i32) -> i32 {
        -1
    }
    /// `archive_filter_name`
    fn filter_name(&self, _n: i32) -> Option<&str> {
        None
    }
}

fn misuse(a: &mut Archive, func: &str) -> Status {
    a.set_error(
        ARCHIVE_ERRNO_PROGRAMMER,
        format!("Internal error: {func} is not supported on this kind of archive object"),
    );
    Status::Fatal
}

impl ArchiveObject for ArchiveRead {
    fn archive(&self) -> &Archive {
        &self.archive
    }
    fn archive_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
    fn close(&mut self) -> Status {
        ArchiveRead::close(self)
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveRead::free(*self)
    }
    fn read_next_header(&mut self) -> (Status, Option<&mut Entry>) {
        let (r, e) = ArchiveRead::next_header(self);
        (r, Some(e))
    }
    fn read_next_header2(&mut self, entry: &mut Entry) -> Status {
        ArchiveRead::next_header2(self, entry)
    }
    fn read_data_block(&mut self) -> (Status, &[u8], i64) {
        ArchiveRead::read_data_block(self)
    }
    fn filter_count(&self) -> i32 {
        ArchiveRead::filter_count(self)
    }
    fn filter_bytes(&self, n: i32) -> i64 {
        ArchiveRead::filter_bytes(self, n)
    }
    fn filter_code(&self, n: i32) -> i32 {
        ArchiveRead::filter_code(self, n)
    }
    fn filter_name(&self, n: i32) -> Option<&str> {
        ArchiveRead::filter_name(self, n)
    }
}

impl ArchiveObject for ArchiveWrite {
    fn archive(&self) -> &Archive {
        &self.archive
    }
    fn archive_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
    fn close(&mut self) -> Status {
        ArchiveWrite::close(self)
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveWrite::free(*self)
    }
    fn write_header(&mut self, entry: &mut Entry) -> Status {
        ArchiveWrite::write_header(self, entry)
    }
    fn write_finish_entry(&mut self) -> Status {
        ArchiveWrite::finish_entry(self)
    }
    fn write_data(&mut self, buff: &[u8]) -> isize {
        ArchiveWrite::write_data(self, buff)
    }
    fn filter_count(&self) -> i32 {
        ArchiveWrite::filter_count(self)
    }
    fn filter_bytes(&self, n: i32) -> i64 {
        ArchiveWrite::filter_bytes(self, n)
    }
    fn filter_code(&self, n: i32) -> i32 {
        ArchiveWrite::filter_code(self, n)
    }
    fn filter_name(&self, n: i32) -> Option<&str> {
        ArchiveWrite::filter_name(self, n)
    }
}

/// `archive_compression` (deprecated alias of `archive_filter_code(a, 0)`).
pub fn archive_compression(a: &dyn ArchiveObject) -> i32 {
    a.filter_code(0)
}
/// `archive_compression_name`.
pub fn archive_compression_name(a: &dyn ArchiveObject) -> Option<&str> {
    a.filter_name(0)
}
/// `archive_position_compressed`: bytes of the client stream processed.
pub fn archive_position_compressed(a: &dyn ArchiveObject) -> i64 {
    a.filter_bytes(-1)
}
/// `archive_position_uncompressed`: bytes of decoded/encoded data processed.
pub fn archive_position_uncompressed(a: &dyn ArchiveObject) -> i64 {
    a.filter_bytes(0)
}
