//! Raw: treat the (decompressed) input as a single file called "data".
//!
//! C: libarchive/archive_read_support_format_raw.c

use std::borrow::Cow;

use crate::entry::Entry;
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::util::*;

/// `struct raw_info`.
struct Raw {
    /// Current position in the file.
    offset: i64,
    unconsumed: i64,
    end_of_file: bool,
}

impl FormatReader for Raw {
    /// Bid 1 if this is a non-empty file. Anyone who can really support this
    /// should outbid us, so it should generally be safe to use "raw" in
    /// conjunction with other formats. (Not part of `support_format_all`.)
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        if best_bid < 1 && ar.read_ahead(1).data.is_some() {
            return 1;
        }
        -1
    }

    /// Mock up a fake header.
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        if self.end_of_file {
            return Status::Eof;
        }
        ar.archive.archive_format = ARCHIVE_FORMAT_RAW;
        ar.archive.archive_format_name = Some(Cow::Borrowed("raw"));
        entry.set_pathname("data");
        entry.set_filetype(crate::entry::AE_IFREG);
        entry.set_perm(0o644);
        // I'm deliberately leaving most fields unset here.
        // Let the filter fill out any fields it might have.
        ar.read_filter_header(entry)
    }

    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        // Consume the bytes we read last time.
        if self.unconsumed != 0 {
            ar.read_consume(self.unconsumed);
            self.unconsumed = 0;
        }
        if self.end_of_file {
            return Status::Eof;
        }
        // Get whatever bytes are immediately available.
        let ahead = ar.read_ahead(1);
        let avail = ahead.avail;
        if avail > 0 {
            // Return the bytes we just read.
            block
                .data
                .extend_from_slice(ahead.data.expect("avail > 0 implies data"));
            block.offset = self.offset;
            self.offset += avail as i64;
            self.unconsumed = avail as i64;
            Status::Ok
        } else if avail == 0 {
            // Record and return end-of-file.
            self.end_of_file = true;
            block.offset = self.offset;
            Status::Eof
        } else {
            // Record and return an error.
            block.offset = self.offset;
            Status::from_code(avail as i32)
        }
    }

    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        // Consume the bytes we read last time.
        if self.unconsumed != 0 {
            ar.read_consume(self.unconsumed);
            self.unconsumed = 0;
        }
        self.end_of_file = true;
        Status::Ok
    }
}

/// `archive_read_support_format_raw`.
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_raw"
    );
    ar.register_format(
        "raw",
        Box::new(Raw {
            offset: 0,
            unconsumed: 0,
            end_of_file: false,
        }),
    )
}
