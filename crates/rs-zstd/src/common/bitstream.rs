//! Bit streams (C: lib/common/bitstream.h), 64-bit container (LP64).

use super::error::{ErrorCode, ZResult};
use super::mem::{highbit32, read_le64, write_le64};

const REG_BITS: u32 = 64;

#[inline]
fn mask(nb_bits: u32) -> u64 {
    if nb_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << nb_bits) - 1
    }
}

// ---------------------------------------------------------------------------------------
// Encoding (C: BIT_CStream_t)
// ---------------------------------------------------------------------------------------

/// C: `BIT_CStream_t`. Writes into a caller-provided buffer.
#[derive(Debug)]
pub struct BitCStream<'a> {
    pub bit_container: u64,
    pub bit_pos: u32,
    buf: &'a mut [u8],
    ptr: usize,
    end_ptr: usize,
}

impl<'a> BitCStream<'a> {
    /// C: `BIT_initCStream`.
    pub fn new(buf: &'a mut [u8]) -> ZResult<Self> {
        if buf.len() <= 8 {
            return Err(ErrorCode::DstSizeTooSmall);
        }
        let end_ptr = buf.len() - 8;
        Ok(BitCStream {
            bit_container: 0,
            bit_pos: 0,
            buf,
            ptr: 0,
            end_ptr,
        })
    }

    /// C: `BIT_addBits` (masks the value).
    #[inline]
    pub fn add_bits(&mut self, value: u64, nb_bits: u32) {
        self.bit_container |= (value & mask(nb_bits)) << self.bit_pos;
        self.bit_pos += nb_bits;
    }

    /// C: `BIT_addBitsFast` (value must already fit in `nb_bits`).
    #[inline]
    pub fn add_bits_fast(&mut self, value: u64, nb_bits: u32) {
        self.bit_container |= value << self.bit_pos;
        self.bit_pos += nb_bits;
    }

    /// C: `BIT_flushBitsFast`.
    #[inline]
    pub fn flush_bits_fast(&mut self) {
        let nb_bytes = (self.bit_pos >> 3) as usize;
        write_le64(self.buf, self.ptr, self.bit_container);
        self.ptr += nb_bytes;
        self.bit_pos &= 7;
        self.bit_container >>= nb_bytes * 8;
    }

    /// C: `BIT_flushBits` (clamps to the end of the buffer; overflow is revealed by `close`).
    #[inline]
    pub fn flush_bits(&mut self) {
        let nb_bytes = (self.bit_pos >> 3) as usize;
        write_le64(self.buf, self.ptr, self.bit_container);
        self.ptr += nb_bytes;
        if self.ptr > self.end_ptr {
            self.ptr = self.end_ptr;
        }
        self.bit_pos &= 7;
        self.bit_container >>= nb_bytes * 8;
    }

    /// C: `BIT_closeCStream`. Returns 0 when the stream did not fit.
    pub fn close(&mut self) -> usize {
        self.add_bits_fast(1, 1);
        self.flush_bits();
        if self.ptr >= self.end_ptr {
            return 0;
        }
        self.ptr + usize::from(self.bit_pos > 0)
    }
}

// ---------------------------------------------------------------------------------------
// Decoding (C: BIT_DStream_t)
// ---------------------------------------------------------------------------------------

/// C: `BIT_DStream_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BitDStreamStatus {
    Unfinished = 0,
    EndOfBuffer = 1,
    Completed = 2,
    Overflow = 3,
}

/// C: `BIT_DStream_t`. Reads a backward bit stream from a byte slice.
#[derive(Clone, Debug)]
pub struct BitDStream<'a> {
    pub bit_container: u64,
    pub bits_consumed: u32,
    src: &'a [u8],
    /// Index of the 8-byte window in `src`.
    ptr: usize,
    /// `start` is always 0; `limit_ptr` = 8.
    limit_ptr: usize,
}

impl<'a> BitDStream<'a> {
    /// C: `BIT_initDStream`. `src` must be the exact stream.
    pub fn new(src: &'a [u8]) -> ZResult<Self> {
        let src_size = src.len();
        if src_size < 1 {
            return Err(ErrorCode::SrcSizeWrong);
        }
        let mut d = BitDStream {
            bit_container: 0,
            bits_consumed: 0,
            src,
            ptr: 0,
            limit_ptr: 8,
        };
        if src_size >= 8 {
            d.ptr = src_size - 8;
            d.bit_container = read_le64(src, d.ptr);
            let last = src[src_size - 1];
            d.bits_consumed = if last != 0 {
                8 - highbit32(u32::from(last))
            } else {
                0
            };
            if last == 0 {
                return Err(ErrorCode::Generic);
            }
        } else {
            d.ptr = 0;
            let mut c = u64::from(src[0]);
            if src_size >= 7 {
                c += u64::from(src[6]) << (64 - 16);
            }
            if src_size >= 6 {
                c += u64::from(src[5]) << (64 - 24);
            }
            if src_size >= 5 {
                c += u64::from(src[4]) << (64 - 32);
            }
            if src_size >= 4 {
                c += u64::from(src[3]) << 24;
            }
            if src_size >= 3 {
                c += u64::from(src[2]) << 16;
            }
            if src_size >= 2 {
                c += u64::from(src[1]) << 8;
            }
            d.bit_container = c;
            let last = src[src_size - 1];
            d.bits_consumed = if last != 0 {
                8 - highbit32(u32::from(last))
            } else {
                0
            };
            if last == 0 {
                return Err(ErrorCode::CorruptionDetected);
            }
            d.bits_consumed += (8 - src_size as u32) * 8;
        }
        Ok(d)
    }

    /// Build a stream from explicit state (used by the Huffman fast-loop hand-over, where the
    /// window start is the beginning of `src`).
    pub fn from_raw(src: &'a [u8], ptr: usize, bit_container: u64, bits_consumed: u32) -> Self {
        BitDStream {
            bit_container,
            bits_consumed,
            src,
            ptr,
            limit_ptr: 8,
        }
    }

    /// C: `BIT_getUpperBits`.
    #[inline]
    pub fn get_upper_bits(bit_container: u64, start: u32) -> u64 {
        bit_container >> start
    }

    /// C: `BIT_getMiddleBits`.
    #[inline]
    pub fn get_middle_bits(bit_container: u64, start: u32, nb_bits: u32) -> u64 {
        (bit_container >> (start & (REG_BITS - 1))) & mask(nb_bits)
    }

    /// C: `BIT_lookBits`.
    #[inline]
    pub fn look_bits(&self, nb_bits: u32) -> u64 {
        Self::get_middle_bits(
            self.bit_container,
            REG_BITS
                .wrapping_sub(self.bits_consumed)
                .wrapping_sub(nb_bits),
            nb_bits,
        )
    }

    /// C: `BIT_lookBitsFast` (nb_bits >= 1 expected).
    #[inline]
    pub fn look_bits_fast(&self, nb_bits: u32) -> u64 {
        (self.bit_container << (self.bits_consumed & (REG_BITS - 1)))
            >> ((REG_BITS.wrapping_sub(nb_bits)) & (REG_BITS - 1))
    }

    /// C: `BIT_skipBits`.
    #[inline]
    pub fn skip_bits(&mut self, nb_bits: u32) {
        self.bits_consumed = self.bits_consumed.wrapping_add(nb_bits);
    }

    /// C: `BIT_readBits`.
    #[inline]
    pub fn read_bits(&mut self, nb_bits: u32) -> u64 {
        let v = self.look_bits(nb_bits);
        self.skip_bits(nb_bits);
        v
    }

    /// C: `BIT_readBitsFast`.
    #[inline]
    pub fn read_bits_fast(&mut self, nb_bits: u32) -> u64 {
        let v = self.look_bits_fast(nb_bits);
        self.skip_bits(nb_bits);
        v
    }

    /// C: `BIT_reloadDStreamFast`.
    #[inline]
    pub fn reload_fast(&mut self) -> BitDStreamStatus {
        if self.ptr < self.limit_ptr {
            return BitDStreamStatus::Overflow;
        }
        self.ptr -= (self.bits_consumed >> 3) as usize;
        self.bits_consumed &= 7;
        self.bit_container = read_le64(self.src, self.ptr);
        BitDStreamStatus::Unfinished
    }

    /// C: `BIT_reloadDStream`.
    #[inline]
    pub fn reload(&mut self) -> BitDStreamStatus {
        if self.bits_consumed > REG_BITS {
            return BitDStreamStatus::Overflow;
        }
        if self.ptr >= self.limit_ptr {
            return self.reload_fast();
        }
        if self.ptr == 0 {
            if self.bits_consumed < REG_BITS {
                return BitDStreamStatus::EndOfBuffer;
            }
            return BitDStreamStatus::Completed;
        }
        let mut nb_bytes = (self.bits_consumed >> 3) as usize;
        let mut result = BitDStreamStatus::Unfinished;
        if self.ptr < nb_bytes {
            nb_bytes = self.ptr;
            result = BitDStreamStatus::EndOfBuffer;
        }
        self.ptr -= nb_bytes;
        self.bits_consumed -= (nb_bytes * 8) as u32;
        self.bit_container = read_le64(self.src, self.ptr);
        result
    }

    /// C: `BIT_endOfDStream`.
    #[inline]
    pub fn end_of_dstream(&self) -> bool {
        self.ptr == 0 && self.bits_consumed == REG_BITS
    }

    /// Current window index (for decoders that need `ptr` and `start`).
    pub fn ptr(&self) -> usize {
        self.ptr
    }
}
