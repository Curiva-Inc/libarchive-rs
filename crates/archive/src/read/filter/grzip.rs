//! C: libarchive/archive_read_support_filter_grzip.c

use crate::read::filter::program::read_program_as;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, Upstream};
use crate::error::*;
use crate::util::*;

const GRZIP_MAGIC: [u8; 12] = [
    0x47, 0x52, 0x5a, 0x69, 0x70, 0x49, 0x49, 0x00, 0x02, 0x04, 0x3a, 0x29,
];

/// C: `archive_read_support_filter_grzip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    // C registers this bidder with a NULL name.
    if ar.register_bidder(None, Box::new(GrzipBidder)) != Status::Ok {
        return Status::Fatal;
    }

    // This filter always uses an external program.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external grzip program for grzip decompression",
    );
    Status::Warn
}

struct GrzipBidder;

impl FilterBidder for GrzipBidder {
    // C: grzip_bidder_bid
    /// Bidder just verifies the header and returns the number of verified bits.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let a = up.ahead(GRZIP_MAGIC.len());
        let p = match a.data {
            Some(p) if a.avail != 0 => p,
            _ => return 0,
        };

        if p[..GRZIP_MAGIC.len()] != GRZIP_MAGIC {
            return 0;
        }

        (GRZIP_MAGIC.len() * 8) as i32
    }

    // C: grzip_bidder_init
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        // Note: the C sets the format even if the program cannot be started.
        read_program_as(up, "grzip -d", ARCHIVE_FILTER_GRZIP, "grzip")
    }
}
