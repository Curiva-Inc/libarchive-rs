//! C: libarchive/archive_read_support_filter_compress.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_filter_compress`
pub fn support(ar: &mut ArchiveRead) -> Status {
    crate::read::filter::unavailable(ar, "compress")
}
