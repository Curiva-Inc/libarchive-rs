//! C: libarchive/archive_write_set_format_cpio_newc.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_cpio_newc`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "cpio_newc")
}
