//! C: libarchive/archive_write_set_format_cpio.c

use crate::error::Status;
use crate::write::ArchiveWrite;

/// C: `archive_write_set_format_cpio` (= `archive_write_set_format_cpio_odc`)
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    super::cpio_odc::set_format(ar)
}
