//! C: libarchive/archive_write_set_format_mtree.c
//!
//! STUB: replaced by the wave-2 worker who owns this file.

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_mtree`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "mtree")
}

/// C: `archive_write_set_format_mtree_classic`
pub fn set_format_mtree_classic(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "mtree")
}

/// C: `archive_write_set_format_mtree_default`
pub fn set_format_mtree_default(ar: &mut ArchiveWrite) -> Status {
    crate::write::format::unavailable(ar, "mtree")
}
