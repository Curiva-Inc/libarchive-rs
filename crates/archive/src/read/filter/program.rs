//! C: libarchive/archive_read_support_filter_program.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::read::ArchiveRead;

/// C: `archive_read_support_filter_program`
pub fn support(ar: &mut ArchiveRead, cmd: &str) -> Status {
    support_signature(ar, cmd, None)
}

/// C: `archive_read_support_filter_program_signature`
pub fn support_signature(ar: &mut ArchiveRead, _cmd: &str, _signature: Option<&[u8]>) -> Status {
    crate::read::filter::unavailable(ar, "program")
}
