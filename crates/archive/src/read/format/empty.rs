//! Empty input: reads as an archive with no entries.
//!
//! C: libarchive/archive_read_support_format_empty.c

use std::borrow::Cow;

use crate::entry::Entry;
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::util::*;

struct Empty;

impl FormatReader for Empty {
    /// C: archive_read_format_empty_bid
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        if best_bid < 1 && ar.read_ahead(1).data.is_none() {
            return 1;
        }
        -1
    }

    /// C: archive_read_format_empty_read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, _entry: &mut Entry) -> Status {
        ar.archive.archive_format = ARCHIVE_FORMAT_EMPTY;
        ar.archive.archive_format_name = Some(Cow::Borrowed("Empty file"));
        Status::Eof
    }

    /// C: archive_read_format_empty_read_data
    fn read_data(&mut self, _ar: &mut ArchiveRead, _block: &mut DataBlock) -> Status {
        Status::Eof
    }
}

/// `archive_read_support_format_empty`.
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_empty"
    );
    ar.register_format("empty", Box::new(Empty))
}
