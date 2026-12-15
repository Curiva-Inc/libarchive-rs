//! C: libarchive/archive_read_support_format_zip.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_format_zip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "zip")
}

/// C: `archive_read_support_format_zip_streamable`
pub fn support_streamable(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "zip")
}

/// C: `archive_read_support_format_zip_seekable`
pub fn support_seekable(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "zip")
}
