//! C: libarchive/archive_write_set_format_cpio_binary.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_cpio_bin`
pub fn set_format_cpio_bin(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "cpio_binary")
}

/// C: `archive_write_set_format_cpio_pwb`
pub fn set_format_cpio_pwb(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "cpio_binary")
}
