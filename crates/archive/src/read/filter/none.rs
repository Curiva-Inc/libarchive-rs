//! C: libarchive/archive_read_support_filter_none.c

use crate::error::*;
use crate::read::ArchiveRead;
use crate::util::*;

/// `archive_read_support_filter_none`: uncompressed streams are handled
/// implicitly by the read core, so this is a no-op (after the state check).
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_filter_none"
    );
    Status::Ok
}
