//! C: libarchive/archive_write_add_filter_program.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_add_filter_program`
pub fn add(ar: &mut ArchiveWrite, _cmd: &str) -> Status {
    crate::write::filter::unavailable(ar, "program")
}
