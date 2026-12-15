//! C: libarchive/archive_write_add_filter_none.c

use crate::error::*;
use crate::write::ArchiveWrite;

/// `archive_write_add_filter_none`: no filter is added (the client filter
/// already does the blocking).
pub fn add(_ar: &mut ArchiveWrite) -> Status {
    Status::Ok
}
