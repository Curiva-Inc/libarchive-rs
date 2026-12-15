//! C: libarchive/archive_read_support_format_tar.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_format_tar`
pub fn support(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "tar")
}

/// C: `archive_read_support_format_gnutar`
pub fn support_gnutar(ar: &mut ArchiveRead) -> Status {
    crate::read::format::unavailable(ar, "tar")
}
