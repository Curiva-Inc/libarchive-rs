//! C: libarchive/archive_read_support_filter_xz.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_filter_xz`
pub fn support(ar: &mut ArchiveRead) -> Status {
    crate::read::filter::unavailable(ar, "xz")
}

/// C: `archive_read_support_filter_lzma`
pub fn support_lzma(ar: &mut ArchiveRead) -> Status {
    crate::read::filter::unavailable(ar, "xz")
}

/// C: `archive_read_support_filter_lzip`
pub fn support_lzip(ar: &mut ArchiveRead) -> Status {
    crate::read::filter::unavailable(ar, "xz")
}
