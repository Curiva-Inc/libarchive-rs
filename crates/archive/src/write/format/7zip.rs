//! C: libarchive/archive_write_set_format_7zip.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_7zip`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "7zip")
}
