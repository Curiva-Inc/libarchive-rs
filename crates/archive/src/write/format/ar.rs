//! C: libarchive/archive_write_set_format_ar.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_ar`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "ar")
}

/// C: `archive_write_set_format_ar_bsd`
pub fn set_format_ar_bsd(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "ar")
}

/// C: `archive_write_set_format_ar_svr4`
pub fn set_format_ar_svr4(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "ar")
}
