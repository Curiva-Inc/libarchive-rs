//! C: libarchive/archive_read_support_format_iso9660.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_format_iso9660`
pub fn support(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "iso9660")
}
