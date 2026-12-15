//! C: libarchive/archive_write_add_filter_xz.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_add_filter_xz`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    crate::write::filter::unavailable(ar, "xz")
}

/// C: `archive_write_add_filter_lzma`
pub fn add_lzma(ar: &mut ArchiveWrite) -> Status {
    crate::write::filter::unavailable(ar, "xz")
}

/// C: `archive_write_add_filter_lzip`
pub fn add_lzip(ar: &mut ArchiveWrite) -> Status {
    crate::write::filter::unavailable(ar, "xz")
}
