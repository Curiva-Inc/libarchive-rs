//! C: libarchive/archive_read_support_filter_compress.c
//!
//! In-tree LZW (`.Z`) decompressor, a port of the BSD `compress` algorithm.

use std::borrow::Cow;

use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const OUT_BLOCK_SIZE: usize = 64 * 1024;
const STACK_SIZE: usize = 65300;

/// C: `archive_read_support_filter_compress`
pub fn support(ar: &mut ArchiveRead) -> Status {
    ar.register_bidder(Some("compress (.Z)"), Box::new(CompressBidder))
}

struct CompressBidder;

impl FilterBidder for CompressBidder {
    // C: compress_bidder_bid
    /// Test whether we can handle this data. This logic returns zero if any
    /// part of the signature fails.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        // Shortest valid compress file is 3 bytes.
        let a = up.ahead(3);
        let buffer = match a.data {
            None => return 0,
            Some(b) => b,
        };

        let mut bits_checked = 0;
        // First two bytes are the magic value
        if buffer[0] != 0x1F || buffer[1] != 0x9D {
            return 0;
        }
        // Third byte holds compression parameters.
        if buffer[2] & 0x20 != 0 {
            // Reserved bit, must be zero.
            return 0;
        }
        if buffer[2] & 0x40 != 0 {
            // Reserved bit, must be zero.
            return 0;
        }
        bits_checked += 18;

        bits_checked
    }

    // C: compress_bidder_init
    /// Setup the callbacks.
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        let mut state = Box::new(CompressFilter {
            in_buf: Vec::new(),
            in_pos: 0,
            avail_in: 0,
            consume_unnotified: 0,
            bit_buffer: 0,
            bits_avail: 0,
            bytes_in_section: 0,
            out_block: vec![0u8; OUT_BLOCK_SIZE],
            use_reset_code: 0,
            end_of_stream: 0,
            maxcode: 0,
            maxcode_bits: 0,
            section_end_code: 0,
            bits: 0,
            oldcode: 0,
            finbyte: 0,
            free_ent: 0,
            suffix: vec![0u8; 65536],
            prefix: vec![0u16; 65536],
            stackp: 0,
            stack: vec![0u8; STACK_SIZE],
        });

        // XXX MOVE THE FOLLOWING OUT OF INIT() XXX

        let _ = state.getbits(up, 8); // Skip first signature byte.
        let _ = state.getbits(up, 8); // Skip second signature byte.

        // Get compression parameters.
        let mut code = state.getbits(up, 8);
        if (code & 0x1f) > 16 {
            up.archive().set_error(-1, "Invalid compressed data");
            return Err(Status::Fatal);
        }
        state.maxcode_bits = code & 0x1f;
        state.maxcode = 1 << state.maxcode_bits;
        state.use_reset_code = code & 0x80;

        // Initialize decompressor.
        state.free_ent = 256;
        state.stackp = 0;
        if state.use_reset_code != 0 {
            state.free_ent += 1;
        }
        state.bits = 9;
        state.section_end_code = (1 << state.bits) - 1;
        state.oldcode = -1;
        code = 255;
        while code >= 0 {
            state.prefix[code as usize] = 0;
            state.suffix[code as usize] = code as u8;
            code -= 1;
        }
        let _ = state.next_code(up);

        Ok(FilterInit {
            reader: state,
            name: Cow::Borrowed("compress (.Z)"),
            code: ARCHIVE_FILTER_COMPRESS,
        })
    }
}

struct CompressFilter {
    // Input variables.
    /// Copy of the chunk C points `next_in` into (DEVIATION: the upstream
    /// buffer cannot be borrowed across calls).
    in_buf: Vec<u8>,
    in_pos: usize,
    avail_in: usize,
    consume_unnotified: usize,
    bit_buffer: i32,
    bits_avail: i32,
    bytes_in_section: usize,

    // Output variables.
    out_block: Vec<u8>,

    // Decompression status variables.
    use_reset_code: i32,
    /// EOF status.
    end_of_stream: i32,
    /// Largest code.
    maxcode: i32,
    /// Length of largest code.
    maxcode_bits: i32,
    /// When to increase bits.
    section_end_code: i32,
    /// Current code length.
    bits: i32,
    /// Previous code.
    oldcode: i32,
    /// Last byte of prev code.
    finbyte: i32,

    // Dictionary.
    /// Next dictionary entry.
    free_ent: i32,
    suffix: Vec<u8>,
    prefix: Vec<u16>,

    /// Scratch area for expanding dictionary entries (index of the stack top).
    stackp: usize,
    stack: Vec<u8>,
}

impl CompressFilter {
    // C: next_code
    /// Process the next code and fill the stack with the expansion of the code.
    /// Returns ARCHIVE_FATAL if there is a fatal I/O or format error, -1 if we
    /// hit end of data, ARCHIVE_OK otherwise.
    fn next_code(&mut self, up: &mut Upstream<'_>) -> i32 {
        let mut code;
        let newcode;

        loop {
            // again:
            code = self.getbits(up, self.bits);
            let nc = code;
            if code < 0 {
                return code;
            }

            // If it's a reset code, reset the dictionary.
            if code == 256 && self.use_reset_code != 0 {
                // The original 'compress' implementation blocked its I/O in a
                // manner that resulted in junk bytes being inserted after
                // every reset. The next section skips this junk. (Yes, the
                // number of *bytes* to skip is a function of the current *bit*
                // length.)
                let mut skip_bytes =
                    self.bits - (self.bytes_in_section % self.bits as usize) as i32;
                skip_bytes %= self.bits;
                self.bits_avail = 0; // Discard rest of this byte.
                while skip_bytes > 0 {
                    skip_bytes -= 1;
                    code = self.getbits(up, 8);
                    if code < 0 {
                        return code;
                    }
                }
                // Now, actually do the reset.
                self.bytes_in_section = 0;
                self.bits = 9;
                self.section_end_code = (1 << self.bits) - 1;
                self.free_ent = 257;
                self.oldcode = -1;
                continue;
            }
            newcode = nc;
            break;
        }

        if code > self.free_ent || (code == self.free_ent && self.oldcode < 0) {
            // An invalid code is a fatal error.
            up.archive().set_error(-1, "Invalid compressed data");
            return ARCHIVE_FATAL;
        }

        // Special case for KwKwK string.
        if code >= self.free_ent {
            self.push(self.finbyte as u8);
            code = self.oldcode;
        }

        // Generate output characters in reverse order.
        while code >= 256 {
            self.push(self.suffix[code as usize]);
            code = self.prefix[code as usize] as i32;
        }
        self.finbyte = code;
        self.push(code as u8);

        // Generate the new entry.
        code = self.free_ent;
        if code < self.maxcode && self.oldcode >= 0 {
            self.prefix[code as usize] = self.oldcode as u16;
            self.suffix[code as usize] = self.finbyte as u8;
            self.free_ent += 1;
        }
        if self.free_ent > self.section_end_code {
            self.bits += 1;
            self.bytes_in_section = 0;
            if self.bits == self.maxcode_bits {
                self.section_end_code = self.maxcode;
            } else {
                self.section_end_code = (1 << self.bits) - 1;
            }
        }

        // Remember previous code.
        self.oldcode = newcode;
        ARCHIVE_OK
    }

    #[inline]
    fn push(&mut self, b: u8) {
        // The stack is large enough for the longest possible expansion; the
        // guard only turns a would-be C buffer overflow into dropped bytes.
        if self.stackp < self.stack.len() {
            self.stack[self.stackp] = b;
            self.stackp += 1;
        }
    }

    // C: getbits
    /// Return next 'n' bits from stream. -1 indicates end of available data.
    fn getbits(&mut self, up: &mut Upstream<'_>, n: i32) -> i32 {
        const MASK: [i32; 17] = [
            0x00, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff,
            0x1fff, 0x3fff, 0x7fff, 0xffff,
        ];

        while self.bits_avail < n {
            if self.avail_in == 0 {
                if self.consume_unnotified != 0 {
                    up.consume(self.consume_unnotified as i64);
                    self.consume_unnotified = 0;
                }
                let a = up.ahead(1);
                if a.avail == 0 {
                    return -1;
                }
                let data = match a.data {
                    Some(d) if a.avail > 0 => d,
                    _ => return ARCHIVE_FATAL,
                };
                self.in_buf.clear();
                self.in_buf.extend_from_slice(&data[..a.avail as usize]);
                self.in_pos = 0;
                self.avail_in = a.avail as usize;
                self.consume_unnotified = self.avail_in;
            }
            let b = self.in_buf[self.in_pos] as i32;
            self.in_pos += 1;
            self.bit_buffer |= b << self.bits_avail;
            self.avail_in -= 1;
            self.bits_avail += 8;
            self.bytes_in_section += 1;
        }

        let code = self.bit_buffer;
        self.bit_buffer >>= n;
        self.bits_avail -= n;

        code & MASK[n as usize]
    }
}

impl FilterReader for CompressFilter {
    // C: compress_filter_read
    /// Return a block of data from the decompression buffer. Decompress more as
    /// necessary.
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        if self.end_of_stream != 0 {
            return Ok(&[]);
        }
        let mut p = 0usize;
        let end = self.out_block.len();

        while p < end && self.end_of_stream == 0 {
            if self.stackp > 0 {
                self.stackp -= 1;
                self.out_block[p] = self.stack[self.stackp];
                p += 1;
            } else {
                let ret = self.next_code(up);
                if ret == -1 {
                    self.end_of_stream = ret;
                } else if ret != ARCHIVE_OK {
                    return Err(Status::from_code(ret));
                }
            }
        }

        Ok(&self.out_block[..p])
    }

    // C: compress_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }
}
