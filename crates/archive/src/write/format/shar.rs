//! C: libarchive/archive_write_set_format_shar.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_shar`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "shar")
}

/// C: `archive_write_set_format_shar_dump`
pub fn set_format_shar_dump(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "shar")
}
