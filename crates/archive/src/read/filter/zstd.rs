//! C: libarchive/archive_read_support_filter_zstd.c

use std::borrow::Cow;

use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::dec::ctx::DCtx;
use rs_zstd::dec::stream::dstream_out_size;

use crate::endian::archive_le32dec;
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

/// C: `archive_read_support_filter_zstd`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("zstd"), Box::new(ZstdBidder)) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

struct ZstdBidder;

impl FilterBidder for ZstdBidder {
    // C: zstd_bidder_bid
    /// Test whether we can handle this data.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        // Zstandard skippable frames contain a 4 byte magic number followed by
        // a 4 byte frame data size, then that number of bytes of data. Regular
        // frames contain a 4 byte magic number followed by a 2-14 byte frame
        // header, some data, and a 3 byte end marker.
        let min_zstd_frame_size: isize = 8;

        let mut offset_in_buffer: isize = 0;
        let max_lookahead: isize = 64 * 1024;

        // Zstd regular frame magic number.
        let zstd_magic: u32 = 0xFD2FB528;

        // Note: Zstd and LZ4 skippable frame magic numbers are identical. To
        // differentiate these two, we need to look for a non-skippable frame.
        let zstd_magic_skippable_start: u32 = 0x184D2A50;
        let zstd_magic_skippable_mask: u32 = 0xFFFFFFF0;

        let a = up.ahead(min_zstd_frame_size as usize);
        let (mut buffer, mut avail) = (a.data, a.avail);
        if buffer.is_none() {
            return 0;
        }

        let mut magic_number = archive_le32dec(buffer.unwrap());

        while (magic_number & zstd_magic_skippable_mask) == zstd_magic_skippable_start {
            offset_in_buffer += 4; // Skip over the magic number

            // Ensure that we can read another 4 bytes.
            if offset_in_buffer + 4 > avail {
                let a = up.ahead((offset_in_buffer + 4) as usize);
                buffer = a.data;
                avail = a.avail;
                if buffer.is_none() {
                    return 0;
                }
            }

            let frame_data_size =
                archive_le32dec(&buffer.unwrap()[offset_in_buffer as usize..]) as i64;

            // Skip over the 4 frame data size bytes, plus the value stored there.
            offset_in_buffer += 4 + frame_data_size as isize;

            // There should be at least one more frame if this is zstd data.
            if offset_in_buffer + min_zstd_frame_size > avail {
                if offset_in_buffer + min_zstd_frame_size > max_lookahead {
                    return 0;
                }

                let a = up.ahead((offset_in_buffer + min_zstd_frame_size) as usize);
                buffer = a.data;
                avail = a.avail;
                if buffer.is_none() {
                    return 0;
                }
            }

            magic_number = archive_le32dec(&buffer.unwrap()[offset_in_buffer as usize..]);
        }

        // We have skipped over any skippable frames. Either a regular zstd frame
        // follows, or this isn't zstd data.
        if magic_number == zstd_magic {
            return (offset_in_buffer + 4) as i32;
        }

        0
    }

    // C: zstd_bidder_init
    /// Initialize the filter object.
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(ZstdFilter {
                dstream: Box::new(DCtx::new()),
                out_block: vec![0u8; dstream_out_size()],
                in_frame: false,
                eof: false,
            }),
            name: Cow::Borrowed("zstd"),
            code: ARCHIVE_FILTER_ZSTD,
        })
    }
}

struct ZstdFilter {
    dstream: Box<DCtx>,
    out_block: Vec<u8>,
    /// True = in the middle of a zstd frame.
    in_frame: bool,
    /// True = found end of compressed data.
    eof: bool,
}

impl FilterReader for ZstdFilter {
    // C: zstd_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        let out_size = self.out_block.len();
        let mut out_pos = 0usize;

        // Try to fill the output buffer.
        while out_pos < out_size && !self.eof {
            if !self.in_frame {
                // ZSTD_initDStream
                if let Err(e) = self.dstream.init_dstream_using_ddict(None) {
                    up.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Error initializing zstd decompressor: {}", e.name()),
                    );
                    return Err(Status::Fatal);
                }
            }
            let a = up.ahead(1);
            if a.avail < 0 {
                return Err(Status::from_code(a.avail as i32));
            }
            let src = match a.data {
                None => {
                    if !self.in_frame {
                        // end of stream
                        self.eof = true;
                        break;
                    } else {
                        up.archive()
                            .set_error(ARCHIVE_ERRNO_MISC, "Truncated zstd input");
                        return Err(Status::Fatal);
                    }
                }
                Some(s) => s,
            };
            let mut inb = InBuffer::new(&src[..a.avail as usize]);
            let mut outb = OutBuffer::new(&mut self.out_block[..]);
            outb.pos = out_pos;

            let r = self.dstream.decompress_stream(&mut outb, &mut inb);
            out_pos = outb.pos;
            let in_pos = inb.pos;
            match r {
                Err(e) => {
                    up.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Zstd decompression failed: {}", e.name()),
                    );
                    return Err(Status::Fatal);
                }
                Ok(ret) => {
                    // Decompressor made some progress
                    up.consume(in_pos as i64);

                    // ret guaranteed to be > 0 if frame isn't done yet
                    self.in_frame = ret != 0;
                }
            }
        }

        Ok(&self.out_block[..out_pos])
    }

    // C: zstd_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }
}
