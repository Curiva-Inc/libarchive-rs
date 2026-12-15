//! C: libarchive/archive_write_add_filter_compress.c
//!
//! The in-tree LZW (`compress(1)`) encoder.

use crate::check_magic::*;
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

const HSIZE: usize = 69001; // 95% occupancy
const HSHIFT: i32 = 8; // 8 - trunc(log2(HSIZE / 65536))
const CHECK_GAP: i64 = 10000; // Ratio check interval.

const fn maxcode(bits: i32) -> i32 {
    (1 << bits) - 1
}

// The next two codes must not lie within the contiguous general code space.
const FIRST: i32 = 257; // First free entry.
const CLEAR: i32 = 256; // Table clear output code.

const RMASK: [u8; 9] = [0x00, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff];

struct State {
    in_count: i64,
    out_count: i64,
    checkpoint: i64,

    code_len: i32,    // Number of bits/code.
    cur_maxcode: i32, // Maximum code, given n_bits.
    max_maxcode: i32, // Should NEVER generate this code.
    hashtab: Vec<i32>,
    codetab: Vec<u16>,
    first_free: i32, // First unused entry.
    compress_ratio: i32,

    cur_code: i32,
    cur_fcode: i32,

    bit_offset: i32,
    bit_buf: u8,

    compressed: Vec<u8>,
    compressed_buffer_size: usize,
}

/// The filter: `state` is created at `open`, as in C.
struct Compress {
    state: Option<Box<State>>,
}

/// C: `archive_write_add_filter_compress`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_compress"
    );
    ar.add_filter(
        "compress",
        ARCHIVE_FILTER_COMPRESS,
        Box::new(Compress { state: None }),
    );
    Status::Ok
}

/// C: `output_byte`
fn output_byte(state: &mut State, f: &mut FilterCtx<'_>, c: u8) -> Status {
    state.compressed.push(c);
    state.out_count += 1;

    if state.compressed_buffer_size == state.compressed.len() {
        let ret = f.write_next(&state.compressed);
        if ret != Status::Ok {
            return Status::Fatal;
        }
        state.compressed.clear();
    }
    Status::Ok
}

/// C: `output_code`
fn output_code(state: &mut State, f: &mut FilterCtx<'_>, ocode: i32) -> Status {
    let mut ocode = ocode;
    let clear_flg = ocode == CLEAR;

    // Since ocode is always >= 8 bits, only need to mask the first hunk on
    // the left.
    let bit_offset = state.bit_offset % 8;
    state.bit_buf |= ((ocode << bit_offset) & 0xff) as u8;
    output_byte(state, f, state.bit_buf);

    let mut bits = state.code_len - (8 - bit_offset);
    ocode >>= 8 - bit_offset;
    // Get any 8 bit parts in the middle (<=1 for up to 16 bits).
    if bits >= 8 {
        output_byte(state, f, (ocode & 0xff) as u8);
        ocode >>= 8;
        bits -= 8;
    }
    // Last bits.
    state.bit_offset += state.code_len;
    state.bit_buf = (ocode & RMASK[bits as usize] as i32) as u8;
    if state.bit_offset == state.code_len * 8 {
        state.bit_offset = 0;
    }

    // If the next entry is going to be too big for the ocode size, then
    // increase it, if possible.
    if clear_flg || state.first_free > state.cur_maxcode {
        // Write the whole buffer, because the input side won't discover the
        // size increase until after it has read it.
        if state.bit_offset > 0 {
            while state.bit_offset < state.code_len * 8 {
                let ret = output_byte(state, f, state.bit_buf);
                if ret != Status::Ok {
                    return ret;
                }
                state.bit_offset += 8;
                state.bit_buf = 0;
            }
        }
        state.bit_buf = 0;
        state.bit_offset = 0;

        if clear_flg {
            state.code_len = 9;
            state.cur_maxcode = maxcode(state.code_len);
        } else {
            state.code_len += 1;
            if state.code_len == 16 {
                state.cur_maxcode = state.max_maxcode;
            } else {
                state.cur_maxcode = maxcode(state.code_len);
            }
        }
    }
    Status::Ok
}

/// C: `output_flush`
fn output_flush(state: &mut State, f: &mut FilterCtx<'_>) -> Status {
    // At EOF, write the rest of the buffer.
    if state.bit_offset % 8 != 0 {
        state.code_len = (state.bit_offset % 8 + 7) / 8;
        let ret = output_byte(state, f, state.bit_buf);
        if ret != Status::Ok {
            return ret;
        }
    }
    Status::Ok
}

impl FilterWriter for Compress {
    /// C: `archive_compressor_compress_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        f.set_code(ARCHIVE_FILTER_COMPRESS);
        f.set_name("compress");

        let mut bs: usize = 65536;
        // Buffer size should be a multiple number of the bytes per block for
        // performance.
        let bpb = f.ar().get_bytes_per_block() as isize as usize;
        if bpb > bs {
            bs = bpb;
        } else if bpb != 0 {
            bs -= bs % bpb;
        }

        let mut compressed = Vec::with_capacity(bs);
        // Prime output buffer with a compress header.
        compressed.push(0x1f); // Compress
        compressed.push(0x9d);
        compressed.push(0x90); // Block mode, 16bit max

        let code_len = 9;
        self.state = Some(Box::new(State {
            in_count: 0,
            out_count: 3, // Includes 3-byte header mojo.
            checkpoint: CHECK_GAP,
            code_len,
            cur_maxcode: maxcode(code_len),
            max_maxcode: 0x10000, // Should NEVER generate this code.
            hashtab: vec![-1; HSIZE],
            codetab: vec![0; HSIZE],
            first_free: FIRST,
            compress_ratio: 0,
            cur_code: 0,
            cur_fcode: 0,
            bit_offset: 0,
            bit_buf: 0,
            compressed,
            compressed_buffer_size: bs,
        }));
        Status::Ok
    }

    /// C: `archive_compressor_compress_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        let Some(state) = self.state.as_mut() else {
            return Status::Fatal;
        };
        let state: &mut State = state;
        if buff.is_empty() {
            return Status::Ok;
        }
        let mut bp = buff;

        if state.in_count == 0 {
            state.cur_code = bp[0] as i32;
            bp = &bp[1..];
            state.in_count += 1;
        }

        for &byte in bp {
            let c = byte as i32;
            state.in_count += 1;
            state.cur_fcode = (c << 16) | state.cur_code;
            let mut i: i32 = (c << HSHIFT) ^ state.cur_code; // Xor hashing.

            if state.hashtab[i as usize] == state.cur_fcode {
                state.cur_code = state.codetab[i as usize] as i32;
                continue;
            }
            if state.hashtab[i as usize] >= 0 {
                // Secondary hash (after G. Knott).
                let disp: i32 = if i == 0 { 1 } else { HSIZE as i32 - i };
                let mut matched = false;
                loop {
                    i -= disp;
                    if i < 0 {
                        i += HSIZE as i32;
                    }
                    if state.hashtab[i as usize] == state.cur_fcode {
                        state.cur_code = state.codetab[i as usize] as i32;
                        matched = true;
                        break;
                    }
                    if state.hashtab[i as usize] < 0 {
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
            // nomatch:
            let ret = output_code(state, f, state.cur_code);
            if ret != Status::Ok {
                return ret;
            }
            state.cur_code = c;
            if state.first_free < state.max_maxcode {
                state.codetab[i as usize] = state.first_free as u16; // code -> hashtable
                state.first_free += 1;
                state.hashtab[i as usize] = state.cur_fcode;
                continue;
            }
            if state.in_count < state.checkpoint {
                continue;
            }

            state.checkpoint = state.in_count + CHECK_GAP;

            let mut ratio: i32;
            if state.in_count <= 0x007f_ffff && state.out_count != 0 {
                ratio = (state.in_count * 256 / state.out_count) as i32;
            } else {
                ratio = (state.out_count / 256) as i32;
                if ratio == 0 {
                    ratio = 0x7fff_ffff;
                } else {
                    ratio = (state.in_count / ratio as i64) as i32;
                }
            }

            if ratio > state.compress_ratio {
                state.compress_ratio = ratio;
            } else {
                state.compress_ratio = 0;
                state.hashtab.fill(-1);
                state.first_free = FIRST;
                let ret = output_code(state, f, CLEAR);
                if ret != Status::Ok {
                    return ret;
                }
            }
        }
        Status::Ok
    }

    /// C: `archive_compressor_compress_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let Some(state) = self.state.as_mut() else {
            return Status::Fatal;
        };
        let state: &mut State = state;
        let ret = output_code(state, f, state.cur_code);
        if ret != Status::Ok {
            return ret;
        }
        let ret = output_flush(state, f);
        if ret != Status::Ok {
            return ret;
        }
        // Write the last block.
        f.write_next(&state.compressed)
    }

    /// C: `archive_compressor_compress_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.state = None;
        Status::Ok
    }
}
