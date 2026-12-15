//! C: libarchive/archive_read_support_filter_lrzip.c

use crate::error::*;
use crate::read::filter::program::read_program_as;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, Upstream};
use crate::util::*;

const LRZIP_HEADER_MAGIC: &[u8; 4] = b"LRZI";
const LRZIP_HEADER_MAGIC_LEN: usize = 4;

/// C: `archive_read_support_filter_lrzip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("lrzip"), Box::new(LrzipBidder)) != Status::Ok {
        return Status::Fatal;
    }

    // This filter always uses an external program.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external lrzip program for lrzip decompression",
    );
    Status::Warn
}

struct LrzipBidder;

impl FilterBidder for LrzipBidder {
    // C: lrzip_bidder_bid
    /// Bidder just verifies the header and returns the number of verified bits.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        // Start by looking at the first six bytes of the header, which is all
        // fixed layout.
        let len = 6usize;
        let a = up.ahead(len);
        let p = match a.data {
            Some(p) if a.avail != 0 => p,
            _ => return 0,
        };

        if &p[..LRZIP_HEADER_MAGIC_LEN] != LRZIP_HEADER_MAGIC {
            return 0;
        }

        // current major version is always 0, verify this
        if p[LRZIP_HEADER_MAGIC_LEN] != 0 {
            return 0;
        }
        // support only v0.6+ lrzip for sanity
        let i = p[LRZIP_HEADER_MAGIC_LEN + 1];
        if !(6..=10).contains(&i) {
            return 0;
        }

        len as i32
    }

    // C: lrzip_bidder_init
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        // Note: the C sets the format even if the program cannot be started.
        read_program_as(up, "lrzip -d -q", ARCHIVE_FILTER_LRZIP, "lrzip")
    }
}
