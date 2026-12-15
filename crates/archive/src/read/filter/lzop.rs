//! C: libarchive/archive_read_support_filter_lzop.c
//!
//! DEVIATION: the C has a built-in decoder when liblzo2 is available; the
//! reference build (and therefore this port) has no LZO, so, as there, the
//! filter always runs the external `lzop -d` program.

use crate::error::*;
use crate::read::filter::program::read_program_as;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, Upstream};
use crate::util::*;

const LZOP_HEADER_MAGIC: &[u8; 9] = b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a";
const LZOP_HEADER_MAGIC_LEN: usize = 9;

/// C: `archive_read_support_filter_lzop`
pub fn support(ar: &mut ArchiveRead) -> Status {
    // C registers this bidder with a NULL name.
    if ar.register_bidder(None, Box::new(LzopBidder)) != Status::Ok {
        return Status::Fatal;
    }

    // Return ARCHIVE_WARN since this always uses an external program.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external lzop program for lzop decompression",
    );
    Status::Warn
}

struct LzopBidder;

impl FilterBidder for LzopBidder {
    // C: lzop_bidder_bid
    /// Bidder just verifies the header and returns the number of verified bits.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let a = up.ahead(LZOP_HEADER_MAGIC_LEN);
        let p = match a.data {
            Some(p) if a.avail != 0 => p,
            _ => return 0,
        };

        if &p[..LZOP_HEADER_MAGIC_LEN] != LZOP_HEADER_MAGIC {
            return 0;
        }

        (LZOP_HEADER_MAGIC_LEN * 8) as i32
    }

    // C: lzop_bidder_init
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        // Note: the C sets the format even if the program cannot be started.
        read_program_as(up, "lzop -d", ARCHIVE_FILTER_LZOP, "lzop")
    }
}
