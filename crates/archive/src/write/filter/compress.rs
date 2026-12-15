//! C: libarchive/archive_write_add_filter_compress.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_add_filter_compress`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    crate::write::filter::unavailable(ar, "compress")
}
