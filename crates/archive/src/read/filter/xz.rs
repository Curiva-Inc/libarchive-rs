//! C: libarchive/archive_read_support_filter_xz.c (xz, lzma-alone and lzip
//! share one reader).

use std::borrow::Cow;

use rs_lzma::common::crc32::lzma_crc32;
use rs_lzma::common::stream::Stream;
use rs_lzma::common::types::{Action, Ret, LZMA_CONCATENATED, LZMA_FILTER_LZMA1};
use rs_lzma::dec::api::lzma_properties_decode;

use crate::endian::{archive_le32dec, archive_le64dec};
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const OUT_BLOCK_SIZE: usize = 64 * 1024;
/// Effectively disable the limiter.
const LZMA_MEMLIMIT: u64 = u64::MAX;

/// C: `archive_read_support_filter_xz`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("xz"), Box::new(XzBidder(Kind::Xz))) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

/// C: `archive_read_support_filter_lzma`
pub fn support_lzma(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("lzma"), Box::new(XzBidder(Kind::Lzma))) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

/// C: `archive_read_support_filter_lzip`
pub fn support_lzip(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("lzip"), Box::new(XzBidder(Kind::Lzip))) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Xz,
    Lzma,
    Lzip,
}

// C: xz_bidder_bid
fn xz_bidder_bid(up: &mut Upstream<'_>) -> i32 {
    let a = up.ahead(6);
    let buffer = match a.data {
        None => return 0,
        Some(b) => b,
    };

    // Verify Header Magic Bytes : FD 37 7A 58 5A 00
    if buffer[..6] != [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return 0;
    }
    48
}

// C: lzma_bidder_bid
fn lzma_bidder_bid(up: &mut Upstream<'_>) -> i32 {
    let a = up.ahead(14);
    let buffer = match a.data {
        None => return 0,
        Some(b) => b,
    };

    // First byte of raw LZMA stream is commonly 0x5d (see the C source for the
    // derivation of the properties byte).
    let mut bits_checked = 0;
    if buffer[0] > (4 * 5 + 4) * 9 + 8 {
        return 0;
    }
    // Most likely value in the first byte of LZMA stream.
    if buffer[0] == 0x5d || buffer[0] == 0x5e {
        bits_checked += 8;
    }

    // Sixth through fourteenth bytes are uncompressed size, stored in
    // little-endian order. `-1' means uncompressed size is unknown.
    let uncompressed_size = archive_le64dec(&buffer[5..13]);
    if uncompressed_size == u64::MAX {
        bits_checked += 64;
    }

    // Second through fifth bytes are dictionary size, stored in little-endian
    // order.
    let dicsize = archive_le32dec(&buffer[1..5]);
    match dicsize {
        0x00001000 | 0x00002000 | 0x00004000 | 0x00008000 | 0x00010000 | 0x00020000
        | 0x00040000 | 0x00080000 | 0x00100000 | 0x00200000 | 0x00400000 | 0x00800000
        | 0x01000000 | 0x02000000 | 0x04000000 | 0x08000000 => {
            bits_checked += 32;
        }
        _ => {
            // If a memory usage for encoding was not enough on the platform
            // where LZMA stream was made, lzma of XZ Utils automatically
            // decreased the dictionary size to enough memory for encoding by
            // 1Mi bytes (1 << 20).
            if dicsize <= 0x03F00000
                && dicsize >= 0x00300000
                && (dicsize & ((1 << 20) - 1)) == 0
                && bits_checked == 8 + 64
            {
                bits_checked += 32;
            } else {
                // Otherwise dictionary size is unlikely.
                return 0;
            }
        }
    }

    bits_checked
}

// C: lzip_has_member
fn lzip_has_member(up: &mut Upstream<'_>) -> i32 {
    let a = up.ahead(6);
    let buffer = match a.data {
        None => return 0,
        Some(b) => b,
    };

    // Verify Header Magic Bytes : 4C 5A 49 50 (`LZIP')
    let mut bits_checked = 0;
    if &buffer[..4] != b"LZIP" {
        return 0;
    }
    bits_checked += 32;

    // A version number must be 0 or 1
    if buffer[4] != 0 && buffer[4] != 1 {
        return 0;
    }
    bits_checked += 8;

    // Dictionary size.
    let log2dic = buffer[5] & 0x1f;
    if !(12..=29).contains(&log2dic) {
        return 0;
    }
    bits_checked += 8;

    bits_checked
}

struct XzBidder(Kind);

impl FilterBidder for XzBidder {
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        match self.0 {
            Kind::Xz => xz_bidder_bid(up),
            Kind::Lzma => lzma_bidder_bid(up),
            Kind::Lzip => lzip_has_member(up),
        }
    }

    // C: xz_bidder_init / lzma_bidder_init / lzip_bidder_init, then
    // xz_lzma_bidder_init
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        let (code, name) = match self.0 {
            Kind::Xz => (ARCHIVE_FILTER_XZ, "xz"),
            Kind::Lzma => (ARCHIVE_FILTER_LZMA, "lzma"),
            Kind::Lzip => (ARCHIVE_FILTER_LZIP, "lzip"),
        };
        let mut state = XzFilter {
            code,
            stream: Stream::new(),
            out_block: vec![0u8; OUT_BLOCK_SIZE],
            total_out: 0,
            eof: false,
            in_stream: false,
            lzip_ver: 0,
            crc32: 0,
            member_in: 0,
            member_out: 0,
        };

        if code == ARCHIVE_FILTER_LZIP {
            // We have to read a lzip header and use it to initialize
            // compression library, thus we cannot initialize the library for
            // lzip here.
            state.in_stream = false;
        } else {
            state.in_stream = true;

            // Initialize compression library.
            let ret = if code == ARCHIVE_FILTER_XZ {
                state.stream.stream_decoder(LZMA_MEMLIMIT, LZMA_CONCATENATED)
            } else {
                state.stream.alone_decoder(LZMA_MEMLIMIT)
            };
            if ret != Ret::Ok {
                // Library setup failed: choose an error message.
                set_error(up, ret);
                return Err(Status::Fatal);
            }
        }
        Ok(FilterInit {
            reader: Box::new(state),
            name: Cow::Borrowed(name),
            code,
        })
    }
}

// C: set_error
/// Set an error code and choose an error message.
fn set_error(up: &mut Upstream<'_>, ret: Ret) {
    let a = up.archive();
    match ret {
        Ret::StreamEnd | Ret::Ok => {}
        Ret::MemError => a.set_error(ENOMEM, "Lzma library error: Cannot allocate memory"),
        Ret::MemlimitError => a.set_error(ENOMEM, "Lzma library error: Out of memory"),
        Ret::FormatError => a.set_error(
            ARCHIVE_ERRNO_MISC,
            "Lzma library error: format not recognized",
        ),
        Ret::OptionsError => a.set_error(ARCHIVE_ERRNO_MISC, "Lzma library error: Invalid options"),
        Ret::DataError => a.set_error(
            ARCHIVE_ERRNO_MISC,
            "Lzma library error: Corrupted input data",
        ),
        Ret::BufError => a.set_error(
            ARCHIVE_ERRNO_MISC,
            "Lzma library error:  No progress is possible",
        ),
        _ => {
            // Return an error.
            a.set_error(
                ARCHIVE_ERRNO_MISC,
                "Lzma decompression failed:  Unknown error",
            )
        }
    }
}

struct XzFilter {
    code: i32,
    stream: Stream,
    out_block: Vec<u8>,
    total_out: i64,
    /// True = found end of compressed data.
    eof: bool,
    in_stream: bool,

    // Following variables are used for lzip only.
    lzip_ver: u8,
    crc32: u32,
    member_in: i64,
    member_out: i64,
}

impl XzFilter {
    // C: lzip_init
    fn lzip_init(&mut self, up: &mut Upstream<'_>) -> Status {
        let a = up.ahead(6);
        let h = match a.data {
            None => return Status::Fatal,
            Some(h) => h,
        };

        // Get a version number.
        self.lzip_ver = h[4];

        // Setup lzma property.
        let mut props = [0u8; 5];
        props[0] = 0x5d;

        // Get dictionary size.
        let log2dic = (h[5] & 0x1f) as i32;
        if !(12..=29).contains(&log2dic) {
            return Status::Fatal;
        }
        let mut dicsize: u32 = 1u32 << log2dic;
        if log2dic > 12 {
            dicsize = dicsize.wrapping_sub((dicsize / 16).wrapping_mul((h[5] >> 5) as u32));
        }
        props[1..5].copy_from_slice(&dicsize.to_le_bytes());

        // Consume lzip header.
        up.consume(6);
        self.member_in = 6;

        let filter = match lzma_properties_decode(LZMA_FILTER_LZMA1, &props) {
            Ok(f) => f,
            Err(ret) => {
                set_error(up, ret);
                return Status::Fatal;
            }
        };
        let ret = self.stream.raw_decoder(&[filter]);
        if ret != Ret::Ok {
            set_error(up, ret);
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: lzip_tail
    fn lzip_tail(&mut self, up: &mut Upstream<'_>) -> Status {
        let tail: usize = if self.lzip_ver == 0 { 12 } else { 20 };
        let a = up.ahead(tail);
        let (f, avail_in) = (a.data, a.avail);
        if f.is_none() && avail_in < 0 {
            return Status::Fatal;
        }
        let f = match f {
            Some(f) if avail_in >= tail as isize => f,
            _ => {
                up.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Lzip: Remaining data is less bytes",
                );
                return Status::Failed;
            }
        };

        // Check the crc32 value of the uncompressed data of the current member
        let crc_ok = self.crc32 == archive_le32dec(f);
        // Check the uncompressed size of the current member
        let size_ok = self.member_out as u64 == archive_le64dec(&f[4..12]);
        // Check the total size of the current member
        let member_ok = !(self.lzip_ver == 1
            && (self.member_in as u64).wrapping_add(tail as u64) != archive_le64dec(&f[12..20]));

        if !crc_ok {
            up.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "Lzip: CRC32 error");
            return Status::Failed;
        }
        if !size_ok {
            up.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "Lzip: Uncompressed size error");
            return Status::Failed;
        }
        if !member_ok {
            up.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "Lzip: Member size error");
            return Status::Failed;
        }
        up.consume(tail as i64);

        // If current lzip data consists of multi member, try decompressing a
        // next member.
        if lzip_has_member(up) != 0 {
            self.in_stream = false;
            self.crc32 = 0;
            self.member_out = 0;
            self.member_in = 0;
            self.eof = false;
        }
        Status::Ok
    }
}

impl FilterReader for XzFilter {
    // C: xz_filter_read
    /// Return the next block of decompressed data.
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        let decompressed;
        loop {
            // redo:
            // Empty our output buffer.
            let mut out_pos = 0usize;
            let member_in = self.member_in;

            // Try to fill the output buffer.
            while out_pos < self.out_block.len() && !self.eof {
                if !self.in_stream {
                    // Initialize liblzma for lzip
                    let ret = self.lzip_init(up);
                    if ret != Status::Ok {
                        return Err(ret);
                    }
                    self.in_stream = true;
                }
                let a = up.ahead(1);
                if a.data.is_none() && a.avail < 0 {
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "truncated input");
                    return Err(Status::Fatal);
                }
                let avail_in = a.avail.max(0) as usize;
                let input: &[u8] = a.data.unwrap_or(&[]);
                let input = &input[..avail_in.min(input.len())];
                let avail_in = input.len();

                // Decompress as much as we can in one pass.
                let action = if avail_in == 0 {
                    Action::Finish
                } else {
                    Action::Run
                };
                let (ret, consumed, produced) =
                    self.stream
                        .code(action, input, &mut self.out_block[out_pos..]);
                out_pos += produced;
                match ret {
                    Ret::StreamEnd | Ret::Ok => {
                        if ret == Ret::StreamEnd {
                            // Found end of stream.
                            self.eof = true;
                        }
                        // Decompressor made some progress.
                        up.consume(consumed as i64);
                        self.member_in += consumed as i64;
                    }
                    _ => {
                        set_error(up, ret);
                        return Err(Status::Fatal);
                    }
                }
            }

            let dec = out_pos;
            self.total_out += dec as i64;
            self.member_out += dec as i64;
            if dec == 0 {
                if member_in != self.member_in && self.code == ARCHIVE_FILTER_LZIP && self.eof {
                    let ret = self.lzip_tail(up);
                    if ret != Status::Ok {
                        return Err(ret);
                    }
                    if !self.eof {
                        continue; // goto redo
                    }
                }
            } else if self.code == ARCHIVE_FILTER_LZIP {
                self.crc32 = lzma_crc32(&self.out_block[..dec], self.crc32);
                if self.eof {
                    let ret = self.lzip_tail(up);
                    if ret != Status::Ok {
                        return Err(ret);
                    }
                }
            }
            decompressed = dec;
            break;
        }
        Ok(&self.out_block[..decompressed])
    }

    // C: xz_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        self.stream.end();
        Status::Ok
    }
}
