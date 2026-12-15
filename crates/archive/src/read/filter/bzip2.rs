//! C: libarchive/archive_read_support_filter_bzip2.c

use std::borrow::Cow;

use rs_bzip2::{Decompressor, BZ_OK, BZ_STREAM_END};

use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const OUT_BLOCK_SIZE: usize = 64 * 1024;

/// C: `archive_read_support_filter_bzip2`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("bzip2"), Box::new(Bzip2Bidder)) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

// C: bzip2_reader_bid
/// Test whether we can handle this data.
///
/// Returns zero if any part of the signature fails. It also tries to do the
/// right thing if a very short buffer prevents us from verifying as much as we
/// would like.
fn bzip2_reader_bid(up: &mut Upstream<'_>) -> i32 {
    // Minimal bzip2 archive is 14 bytes.
    let a = up.ahead(14);
    let buffer = match a.data {
        None => return 0,
        Some(b) => b,
    };

    // First three bytes must be "BZh"
    let mut bits_checked = 0;
    if &buffer[..3] != b"BZh" {
        return 0;
    }
    bits_checked += 24;

    // Next follows a compression flag which must be an ASCII digit.
    if buffer[3] < b'1' || buffer[3] > b'9' {
        return 0;
    }
    bits_checked += 5;

    // After BZh[1-9], there must be either a data block which begins with
    // 0x314159265359 or an end-of-data marker of 0x177245385090.
    if buffer[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
        || buffer[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90]
    {
        bits_checked += 48;
    } else {
        return 0;
    }

    bits_checked
}

struct Bzip2Bidder;

impl FilterBidder for Bzip2Bidder {
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        bzip2_reader_bid(up)
    }

    // C: bzip2_reader_init
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(Bzip2Filter {
                stream: None,
                out_block: vec![0u8; OUT_BLOCK_SIZE],
                eof: false,
            }),
            name: Cow::Borrowed("bzip2"),
            code: ARCHIVE_FILTER_BZIP2,
        })
    }
}

struct Bzip2Filter {
    /// `Some` = decompressor is initialized (C: `valid`).
    stream: Option<Decompressor>,
    out_block: Vec<u8>,
    /// True = found end of compressed data.
    eof: bool,
}

impl FilterReader for Bzip2Filter {
    // C: bzip2_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        if self.eof {
            return Ok(&[]);
        }

        // Empty our output buffer.
        let mut out_pos = 0usize;

        // Try to fill the output buffer.
        loop {
            if self.stream.is_none() {
                if bzip2_reader_bid(up) == 0 {
                    self.eof = true;
                    return Ok(&self.out_block[..out_pos]);
                }
                // Initialize compression library. (The low-memory fallback only
                // matters when allocation fails, which cannot be observed here.)
                self.stream = Some(Decompressor::new(false));
            }

            let a = up.ahead(1);
            let data = match a.data {
                None => {
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "truncated bzip2 input");
                    return Err(Status::Fatal);
                }
                Some(d) => d,
            };
            // There is no more data, return whatever we have.
            if a.avail == 0 {
                self.eof = true;
                return Ok(&self.out_block[..out_pos]);
            }

            // Decompress as much as we can in one pass.
            let st = self.stream.as_mut().unwrap();
            let r = st.decompress(data, &mut self.out_block[out_pos..]);
            out_pos += r.produced;
            up.consume(r.consumed as i64);

            match r.status {
                BZ_STREAM_END | BZ_OK => {
                    if r.status == BZ_STREAM_END {
                        // Found end of stream. BZ2_bzDecompressEnd cannot fail.
                        self.stream = None;
                    }
                    // If we filled our buffer, update stats and return.
                    if out_pos == self.out_block.len() {
                        return Ok(&self.out_block[..out_pos]);
                    }
                }
                _ => {
                    // Return an error.
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "bzip decompression failed");
                    return Err(Status::Fatal);
                }
            }
        }
    }

    // C: bzip2_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        self.stream = None;
        Status::Ok
    }
}
