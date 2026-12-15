//! C: libarchive/archive_read_support_filter_lz4.c

use std::borrow::Cow;

use rs_lz4::decode::{decompress_safe, decompress_safe_using_dict, Dict};
use rs_lz4::xxh32::{xxh32, Xxh32State};

use crate::endian::archive_le32dec;
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const LZ4_MAGICNUMBER: u32 = 0x184d2204;
const LZ4_LEGACY: u32 = 0x184c2102;

// Note: LZ4 and zstd share the same skippable frame format with the same magic numbers.
const LZ4_SKIPPABLE_START: u32 = 0x184D2A50;
const LZ4_SKIPPABLE_MASK: u32 = 0xFFFFFFF0;

const LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;
/// `LZ4_COMPRESSBOUND(LEGACY_BLOCK_SIZE)`
const LEGACY_COMPRESS_BOUND: u32 = (LEGACY_BLOCK_SIZE + LEGACY_BLOCK_SIZE / 255 + 16) as u32;

/// C: `archive_read_support_filter_lz4`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("lz4"), Box::new(Lz4Bidder)) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

struct Lz4Bidder;

impl FilterBidder for Lz4Bidder {
    // C: lz4_reader_bid
    /// Test whether we can handle this data.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let min_lz4_archive_size: isize = 11;

        // LZ4 skippable frames contain a 4 byte magic number followed by a 4
        // byte frame data size, then that number of bytes of data. Regular
        // frames contain a 4 byte magic number followed by a 2-14 byte frame
        // header, some data, and a 3 byte end marker.
        let min_lz4_frame_size: isize = 8;

        let mut offset_in_buffer: isize = 0;
        let max_lookahead: isize = 64 * 1024;

        // Zstd and LZ4 skippable frame magic numbers are identical. To
        // differentiate these two, we need to look for a non-skippable frame.

        // Minimal lz4 archive is 11 bytes.
        let a = up.ahead(min_lz4_archive_size as usize);
        let (mut buffer, mut avail) = (a.data, a.avail);
        let b = match buffer {
            None => return 0,
            Some(b) => b,
        };

        let mut magic_number = archive_le32dec(b);

        while (magic_number & LZ4_SKIPPABLE_MASK) == LZ4_SKIPPABLE_START {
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

            // There should be at least one more frame if this is LZ4 data.
            if offset_in_buffer + min_lz4_frame_size > avail {
                if offset_in_buffer + min_lz4_frame_size > max_lookahead {
                    return 0;
                }

                let a = up.ahead((offset_in_buffer + min_lz4_frame_size) as usize);
                buffer = a.data;
                avail = a.avail;
                if buffer.is_none() {
                    return 0;
                }
            }

            magic_number = archive_le32dec(&buffer.unwrap()[offset_in_buffer as usize..]);
        }

        // We have skipped over any skippable frames. Either a regular LZ4 frame
        // follows, or this isn't LZ4 data.
        let mut bits_checked = offset_in_buffer as i32;
        let buffer = &buffer.unwrap()[offset_in_buffer as usize..];

        if magic_number == LZ4_MAGICNUMBER {
            bits_checked += 32;
            // Next follows a stream descriptor. Descriptor Flags.
            let flag = buffer[4];
            // A version number must be "01".
            if ((flag & 0xc0) >> 6) != 1 {
                return 0;
            }
            // A reserved bit must be "0".
            if flag & 2 != 0 {
                return 0;
            }
            bits_checked += 8;
            let bd = buffer[5];
            // A block maximum size should be more than 3.
            if ((bd & 0x70) >> 4) < 4 {
                return 0;
            }
            // Reserved bits must be "0".
            if bd & !0x70 != 0 {
                return 0;
            }
            bits_checked += 8;

            return bits_checked;
        }

        if magic_number == LZ4_LEGACY {
            bits_checked += 32;
            return bits_checked;
        }

        0
    }

    // C: lz4_reader_init
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(Lz4Filter {
                stage: Stage::SelectStream,
                block_independence: false,
                block_checksum: 0,
                stream_size: false,
                stream_checksum: false,
                preset_dictionary: false,
                block_maximum_size: 0,
                out_block: Vec::new(),
                pass: Vec::new(),
                p: P::Null,
                unconsumed: 0,
                decoded_size: 0,
                xxh32_state: None,
                eof: false,
            }),
            name: Cow::Borrowed("lz4"),
            code: ARCHIVE_FILTER_LZ4,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    SelectStream,
    ReadDefaultStream,
    ReadDefaultBlock,
    ReadLegacyStream,
    ReadLegacyBlock,
}

/// Where C's `*p` points: NULL, into `out_block`, or at the (copied)
/// uncompressed upstream block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum P {
    Null,
    Out(usize),
    Pass,
}

struct Lz4Filter {
    stage: Stage,
    block_independence: bool,
    block_checksum: usize,
    #[allow(dead_code)]
    stream_size: bool,
    stream_checksum: bool,
    preset_dictionary: bool,
    block_maximum_size: usize,
    out_block: Vec<u8>,
    /// DEVIATION: copy of a stored (uncompressed) block that C returns in place
    /// from the upstream buffer.
    pass: Vec<u8>,
    p: P,

    /// Bytes read but not yet consumed via `read_consume()`.
    unconsumed: usize,
    decoded_size: usize,
    xxh32_state: Option<Xxh32State>,

    /// True = found end of compressed data.
    eof: bool,
}

impl Lz4Filter {
    // C: lz4_allocate_out_block
    fn allocate_out_block(&mut self) -> Status {
        let mut out_block_size = self.block_maximum_size;

        if !self.block_independence {
            out_block_size += 64 * 1024;
        }
        if self.out_block.len() < out_block_size {
            self.out_block = vec![0u8; out_block_size];
        }
        if !self.block_independence {
            self.out_block[..64 * 1024].fill(0);
        }
        Status::Ok
    }

    // C: lz4_allocate_out_block_for_legacy
    fn allocate_out_block_for_legacy(&mut self) -> Status {
        if self.out_block.len() < LEGACY_BLOCK_SIZE {
            self.out_block = vec![0u8; LEGACY_BLOCK_SIZE];
        }
        Status::Ok
    }

    fn p_slice(&self, ret: usize) -> &[u8] {
        match self.p {
            P::Null => &[],
            P::Out(start) => &self.out_block[start..start + ret],
            P::Pass => &self.pass[..ret],
        }
    }

    // C: lz4_filter_read_descriptor
    fn read_descriptor(&mut self, up: &mut Upstream<'_>) -> isize {
        // Make sure we have 2 bytes for flags.
        let a = up.ahead(2);
        let mut bytes_remaining = a.avail;
        let mut read_buf = match a.data {
            None => {
                up.archive()
                    .set_error(ARCHIVE_ERRNO_MISC, "truncated lz4 input");
                return ARCHIVE_FATAL as isize;
            }
            Some(b) => b,
        };

        // Parse flags.
        let flag = read_buf[0];
        // Verify version number, and a reserved bit must be zero.
        if (flag & 0xc0) != 1 << 6 || flag & 0x02 != 0 {
            return self.malformed(up);
        }
        self.block_independence = (flag & 0x20) != 0;
        self.block_checksum = if flag & 0x10 != 0 { 4 } else { 0 };
        self.stream_size = (flag & 0x08) != 0;
        self.stream_checksum = (flag & 0x04) != 0;
        self.preset_dictionary = (flag & 0x01) != 0;

        // BD
        let bd = read_buf[1];
        // Reserved bits must be zero.
        if bd & 0x8f != 0 {
            return self.malformed(up);
        }
        // Get a maximum block size.
        self.block_maximum_size = match read_buf[1] >> 4 {
            4 => 64 * 1024,
            5 => 256 * 1024,
            6 => 1024 * 1024,
            7 => 4 * 1024 * 1024,
            _ => return self.malformed(up),
        };

        // Read the whole descriptor in a stream block.
        let mut descriptor_bytes: isize = 3;
        if self.stream_size {
            descriptor_bytes += 8;
        }
        if self.preset_dictionary {
            descriptor_bytes += 4;
        }
        if bytes_remaining < descriptor_bytes {
            let a = up.ahead(descriptor_bytes as usize);
            bytes_remaining = a.avail;
            let _ = bytes_remaining;
            read_buf = match a.data {
                None => {
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "truncated lz4 input");
                    return ARCHIVE_FATAL as isize;
                }
                Some(b) => b,
            };
        }
        // Check if a descriptor is corrupted
        let db = descriptor_bytes as usize;
        let mut chsum = xxh32(&read_buf[..db - 1], 0);
        chsum = (chsum >> 8) & 0xff;
        let chsum_verifier = read_buf[db - 1] as u32;
        if chsum != chsum_verifier {
            return self.malformed(up);
        }

        up.consume(descriptor_bytes as i64);

        // Make sure we have a large enough buffer for uncompressed data.
        if self.allocate_out_block() != Status::Ok {
            return ARCHIVE_FATAL as isize;
        }
        if self.stream_checksum {
            self.xxh32_state = Some(Xxh32State::new(0));
        }

        self.decoded_size = 0;
        // Success
        ARCHIVE_OK as isize
    }

    fn malformed(&mut self, up: &mut Upstream<'_>) -> isize {
        up.archive()
            .set_error(ARCHIVE_ERRNO_MISC, "malformed lz4 data");
        ARCHIVE_FATAL as isize
    }

    fn truncated(&mut self, up: &mut Upstream<'_>) -> isize {
        up.archive()
            .set_error(ARCHIVE_ERRNO_MISC, "truncated lz4 input");
        ARCHIVE_FATAL as isize
    }

    // C: lz4_filter_read_data_block
    fn read_data_block(&mut self, up: &mut Upstream<'_>) -> isize {
        self.p = P::Null;

        // Make sure we have 4 bytes for a block size.
        let a = up.ahead(4);
        let read_buf = match a.data {
            None => return self.truncated(up),
            Some(b) => b,
        };
        let mut compressed_size: i64 = archive_le32dec(read_buf) as i64;
        if ((compressed_size & 0x7fffffff) as usize) > self.block_maximum_size {
            return self.malformed(up);
        }
        // A compressed size == 0 means the end of stream blocks.
        if compressed_size == 0 {
            up.consume(4);
            return 0;
        }

        let checksum_size = self.block_checksum;
        // Check if the block is uncompressed.
        let mut uncompressed_size: i64;
        if compressed_size & 0x80000000 != 0 {
            compressed_size &= 0x7fffffff;
            uncompressed_size = compressed_size;
        } else {
            uncompressed_size = 0; // Unknown yet.
        }

        // Unfortunately, lz4 decompression API requires a whole block for its
        // decompression speed, so we read a whole block and allocate a huge
        // buffer used for decoded data.
        let a = up.ahead((4 + compressed_size as usize) + checksum_size);
        let read_buf = match a.data {
            None => return self.truncated(up),
            Some(b) => b,
        };
        let csize = compressed_size as usize;

        // Optional processing, checking a block sum.
        if checksum_size != 0 {
            let chsum = xxh32(&read_buf[4..4 + csize], 0);
            let chsum_block = archive_le32dec(&read_buf[4 + csize..]);
            if chsum != chsum_block {
                return self.malformed(up);
            }
        }

        // If the block is uncompressed, there is nothing to do.
        if uncompressed_size != 0 {
            let usz = uncompressed_size as usize;
            // Prepare a prefix 64k block for next block.
            if !self.block_independence {
                let prefix64k = 64 * 1024;
                if usz < prefix64k {
                    self.out_block[prefix64k - usz..prefix64k]
                        .copy_from_slice(&read_buf[4..4 + usz]);
                    self.out_block[..prefix64k - usz].fill(0);
                } else {
                    self.out_block[..prefix64k]
                        .copy_from_slice(&read_buf[4 + usz - prefix64k..4 + usz]);
                }
                self.decoded_size = 0;
            }
            self.unconsumed = 4 + usz + checksum_size;
            // DEVIATION: copy of the upstream block (C returns it in place).
            self.pass.clear();
            self.pass.extend_from_slice(&read_buf[4..4 + usz]);
            self.p = P::Pass;
            return usz as isize;
        }

        // Decompress a block data.
        let prefix64k;
        if self.block_independence {
            prefix64k = 0;
            let max = self.block_maximum_size;
            uncompressed_size =
                decompress_safe(&read_buf[4..4 + csize], &mut self.out_block[..max]) as i64;
        } else {
            prefix64k = 64 * 1024;
            if self.decoded_size != 0 {
                if self.decoded_size < prefix64k {
                    self.out_block.copy_within(
                        prefix64k..prefix64k + self.decoded_size,
                        prefix64k - self.decoded_size,
                    );
                    self.out_block[..prefix64k - self.decoded_size].fill(0);
                } else {
                    self.out_block
                        .copy_within(self.decoded_size..self.decoded_size + prefix64k, 0);
                }
            }
            let end = prefix64k + self.block_maximum_size;
            uncompressed_size = decompress_safe_using_dict(
                &read_buf[4..4 + csize],
                &mut self.out_block[..end],
                prefix64k,
                Dict::Prefix(prefix64k),
            ) as i64;
        }

        // Check if an error occurred in the decompression process.
        if uncompressed_size < 0 {
            up.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "lz4 decompression failed");
            return ARCHIVE_FATAL as isize;
        }

        self.unconsumed = 4 + csize + checksum_size;
        self.p = P::Out(prefix64k);
        self.decoded_size = uncompressed_size as usize;
        uncompressed_size as isize
    }

    // C: lz4_filter_read_default_stream
    fn read_default_stream(&mut self, up: &mut Upstream<'_>) -> isize {
        if self.stage == Stage::SelectStream {
            self.stage = Stage::ReadDefaultStream;
            // First, read a descriptor.
            let ret = self.read_descriptor(up);
            if ret != ARCHIVE_OK as isize {
                return ret;
            }
            self.stage = Stage::ReadDefaultBlock;
        }
        // Decompress a block.
        let ret = self.read_data_block(up);

        // If the end of block is detected, change the filter status to read
        // next stream.
        if ret == 0 && self.p == P::Null {
            self.stage = Stage::SelectStream;
        }

        // Optional processing, checking a stream sum.
        if self.stream_checksum {
            if self.stage == Stage::SelectStream {
                let a = up.ahead(4);
                let read_buf = match a.data {
                    None => return self.truncated(up),
                    Some(b) => b,
                };
                let checksum = archive_le32dec(read_buf);
                up.consume(4);
                let checksum_stream = self.xxh32_state.take().map_or(0, |s| s.digest());
                if checksum != checksum_stream {
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "lz4 stream checksum error");
                    return ARCHIVE_FATAL as isize;
                }
            } else if ret > 0 {
                let n = ret as usize;
                let data: Vec<u8> = self.p_slice(n).to_vec();
                if let Some(s) = self.xxh32_state.as_mut() {
                    s.update(&data);
                }
            }
        }
        ret
    }

    // C: lz4_filter_read_legacy_stream
    fn read_legacy_stream(&mut self, up: &mut Upstream<'_>) -> isize {
        self.p = P::Null;
        let r = self.allocate_out_block_for_legacy();
        if r != Status::Ok {
            return r.code() as isize;
        }

        // Make sure we have 4 bytes for a block size.
        let a = up.ahead(4);
        let read_buf = match a.data {
            None => {
                if self.stage == Stage::SelectStream {
                    self.stage = Stage::ReadLegacyStream;
                    return self.truncated(up);
                }
                self.stage = Stage::SelectStream;
                return 0;
            }
            Some(b) => b,
        };
        self.stage = Stage::ReadLegacyBlock;
        let compressed = archive_le32dec(read_buf);
        if compressed > LEGACY_COMPRESS_BOUND {
            self.stage = Stage::SelectStream;
            return 0;
        }

        // Make sure we have a whole block.
        let a = up.ahead(4 + compressed as usize);
        let read_buf = match a.data {
            None => return self.truncated(up),
            Some(b) => b,
        };
        let cap = self.out_block.len();
        let ret = decompress_safe(
            &read_buf[4..4 + compressed as usize],
            &mut self.out_block[..cap],
        );
        if ret < 0 {
            up.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "lz4 decompression failed");
            return ARCHIVE_FATAL as isize;
        }
        self.p = P::Out(0);
        self.unconsumed = 4 + compressed as usize;
        ret as isize
    }

    /// The C body of `lz4_filter_read`; returns the C `ssize_t` (negative =
    /// status) and leaves `*p` in `self.p`.
    fn read_inner(&mut self, up: &mut Upstream<'_>) -> isize {
        self.p = P::Null;
        if self.eof {
            return 0;
        }

        up.consume(self.unconsumed as i64);
        self.unconsumed = 0;

        match self.stage {
            Stage::SelectStream => {}
            Stage::ReadDefaultStream | Stage::ReadLegacyStream => {
                // Reading a lz4 stream already failed.
                up.archive()
                    .set_error(ARCHIVE_ERRNO_MISC, "Invalid sequence.");
                return ARCHIVE_FATAL as isize;
            }
            Stage::ReadDefaultBlock => {
                let ret = self.read_default_stream(up);
                if ret != 0 || self.stage != Stage::SelectStream {
                    return ret;
                }
            }
            Stage::ReadLegacyBlock => {
                let ret = self.read_legacy_stream(up);
                if ret != 0 || self.stage != Stage::SelectStream {
                    return ret;
                }
            }
        }

        while self.stage == Stage::SelectStream {
            // Read a magic number.
            let a = up.ahead(4);
            let read_buf = match a.data {
                None => {
                    self.eof = true;
                    self.p = P::Null;
                    return 0;
                }
                Some(b) => b,
            };
            let number = archive_le32dec(read_buf);
            up.consume(4);
            if number == LZ4_MAGICNUMBER {
                return self.read_default_stream(up);
            } else if number == LZ4_LEGACY {
                return self.read_legacy_stream(up);
            } else if (number & LZ4_SKIPPABLE_MASK) == LZ4_SKIPPABLE_START {
                let a = up.ahead(4);
                let read_buf = match a.data {
                    None => {
                        up.archive()
                            .set_error(ARCHIVE_ERRNO_MISC, "Malformed lz4 data");
                        return ARCHIVE_FATAL as isize;
                    }
                    Some(b) => b,
                };
                let skip_bytes = archive_le32dec(read_buf);
                up.consume(4 + skip_bytes as i64);
            } else {
                // Ignore following unrecognized data.
                self.eof = true;
                self.p = P::Null;
                return 0;
            }
        }
        self.eof = true;
        self.p = P::Null;
        0
    }
}

impl FilterReader for Lz4Filter {
    // C: lz4_filter_read
    /// Return the next block of decompressed data.
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        let ret = self.read_inner(up);
        if ret < 0 {
            return Err(Status::Fatal);
        }
        Ok(self.p_slice(ret as usize))
    }

    // C: lz4_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }
}
