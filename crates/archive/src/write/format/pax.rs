//! C: libarchive/archive_write_set_format_pax.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_pax`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "pax")
}

/// C: `archive_write_set_format_pax_restricted`
pub fn set_format_pax_restricted(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "pax")
}
