//! `common/block_decoder.c`, `block_header_decoder.c`, `block_util.c`, `filter_flags_decoder.c`.
use super::filter_decoder::*;
use crate::common::check::*;
use crate::common::crc32::lzma_crc32;
use crate::common::types::*;
use crate::common::vli::*;
use crate::common::NextCoder;

pub const UNPADDED_SIZE_MIN: u64 = 5;
pub const UNPADDED_SIZE_MAX: u64 = VLI_MAX & !3u64;
pub const INDEX_INDICATOR: u8 = 0;
pub const LZMA_FILTER_RESERVED_START: u64 = 1u64 << 62;

/// `lzma_block_header_size_decode`.
pub fn lzma_block_header_size_decode(b: u8) -> u32 {
    (b as u32 + 1) * 4
}

/// `lzma_block_unpadded_size`: 0 on invalid input.
pub fn lzma_block_unpadded_size(block: &Block) -> u64 {
    if block.version > 1
        || block.header_size < LZMA_BLOCK_HEADER_SIZE_MIN
        || block.header_size > LZMA_BLOCK_HEADER_SIZE_MAX
        || (block.header_size & 3) != 0
        || !lzma_vli_is_valid(block.compressed_size)
        || block.compressed_size == 0
        || block.check.0 > CHECK_ID_MAX
    {
        return 0;
    }
    if block.compressed_size == VLI_UNKNOWN {
        return VLI_UNKNOWN;
    }
    let unpadded = block
        .compressed_size
        .wrapping_add(block.header_size as u64)
        .wrapping_add(lzma_check_size(block.check) as u64);
    if unpadded > UNPADDED_SIZE_MAX {
        return 0;
    }
    unpadded
}

/// `lzma_block_total_size`.
pub fn lzma_block_total_size(block: &Block) -> u64 {
    let mut u = lzma_block_unpadded_size(block);
    if u != VLI_UNKNOWN {
        u = (u + 3) & !3u64;
    }
    u
}

impl Block {
    /// A zeroed block (as `memzero` + `version = 1` in the stream decoder).
    pub fn new() -> Block {
        Block {
            version: 0,
            header_size: 0,
            check: Check::NONE,
            compressed_size: VLI_UNKNOWN,
            uncompressed_size: VLI_UNKNOWN,
            filters: Vec::new(),
            raw_check: [0; 64],
            ignore_check: false,
        }
    }
}
impl Default for Block {
    fn default() -> Self {
        Block::new()
    }
}

/// `lzma_filter_flags_decode`.
fn filter_flags_decode(input: &[u8], in_pos: &mut usize, in_size: usize) -> Result<Filter, Ret> {
    let inp = &input[..in_size];
    let mut id = 0u64;
    match lzma_vli_decode_single(&mut id, inp, in_pos) {
        Ret::Ok => {}
        r => return Err(r),
    }
    if id >= LZMA_FILTER_RESERVED_START {
        return Err(Ret::DataError);
    }
    let mut props_size = 0u64;
    match lzma_vli_decode_single(&mut props_size, inp, in_pos) {
        Ret::Ok => {}
        r => return Err(r),
    }
    if ((in_size - *in_pos) as u64) < props_size {
        return Err(Ret::DataError);
    }
    let ps = props_size as usize;
    let r = lzma_properties_decode(id, &input[*in_pos..*in_pos + ps]);
    *in_pos += ps;
    r
}

/// `lzma_block_header_decode`: on success `block.filters` holds the decoded chain.
pub fn lzma_block_header_decode(block: &mut Block, input: &[u8]) -> Ret {
    block.filters.clear();
    if block.version > 1 {
        block.version = 1;
    }
    block.ignore_check = false;
    if lzma_block_header_size_decode(input[0]) != block.header_size || block.check.0 > CHECK_ID_MAX
    {
        return Ret::ProgError;
    }
    let in_size = (block.header_size - 4) as usize;
    if lzma_crc32(&input[..in_size], 0)
        != u32::from_le_bytes([
            input[in_size],
            input[in_size + 1],
            input[in_size + 2],
            input[in_size + 3],
        ])
    {
        return Ret::DataError;
    }
    if input[1] & 0x3C != 0 {
        return Ret::OptionsError;
    }
    let mut in_pos = 2usize;
    let inp = &input[..in_size];
    if input[1] & 0x40 != 0 {
        let mut v = 0u64;
        let r = lzma_vli_decode_single(&mut v, inp, &mut in_pos);
        block.compressed_size = v;
        if r != Ret::Ok {
            return r;
        }
        if lzma_block_unpadded_size(block) == 0 {
            return Ret::DataError;
        }
    } else {
        block.compressed_size = VLI_UNKNOWN;
    }
    if input[1] & 0x80 != 0 {
        let mut v = 0u64;
        let r = lzma_vli_decode_single(&mut v, inp, &mut in_pos);
        block.uncompressed_size = v;
        if r != Ret::Ok {
            return r;
        }
    } else {
        block.uncompressed_size = VLI_UNKNOWN;
    }
    let filter_count = (input[1] & 3) as usize + 1;
    for _ in 0..filter_count {
        match filter_flags_decode(input, &mut in_pos, in_size) {
            Ok(f) => block.filters.push(f),
            Err(r) => {
                block.filters.clear();
                return r;
            }
        }
    }
    while in_pos < in_size {
        let b = input[in_pos];
        in_pos += 1;
        if b != 0 {
            block.filters.clear();
            return Ret::OptionsError;
        }
    }
    Ret::Ok
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Code,
    Padding,
    Check,
}

/// `lzma_block_coder`.
pub struct BlockDecoder {
    sequence: Seq,
    next: Box<dyn NextCoder>,
    pub block: Block,
    compressed_size: u64,
    uncompressed_size: u64,
    compressed_limit: u64,
    uncompressed_limit: u64,
    check_pos: usize,
    check: CheckState,
    ignore_check: bool,
}

fn is_size_valid(size: u64, reference: u64) -> bool {
    reference == VLI_UNKNOWN || reference == size
}

impl BlockDecoder {
    /// `lzma_block_decoder_init`.
    pub fn new(block: &Block) -> Result<BlockDecoder, Ret> {
        if lzma_block_unpadded_size(block) == 0 || !lzma_vli_is_valid(block.uncompressed_size) {
            return Err(Ret::ProgError);
        }
        let compressed_limit = if block.compressed_size == VLI_UNKNOWN {
            (VLI_MAX & !3u64) - block.header_size as u64 - lzma_check_size(block.check) as u64
        } else {
            block.compressed_size
        };
        let uncompressed_limit = if block.uncompressed_size == VLI_UNKNOWN {
            VLI_MAX
        } else {
            block.uncompressed_size
        };
        let ignore_check = if block.version >= 1 {
            block.ignore_check
        } else {
            false
        };
        let next = lzma_raw_decoder_init(&block.filters)?;
        Ok(BlockDecoder {
            sequence: Seq::Code,
            next,
            block: block.clone(),
            compressed_size: 0,
            uncompressed_size: 0,
            compressed_limit,
            uncompressed_limit,
            check_pos: 0,
            check: CheckState::new(block.check),
            ignore_check,
        })
    }
}

impl NextCoder for BlockDecoder {
    /// `block_decode`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let in_size = input.len();
        let out_size = out.len();
        if self.sequence == Seq::Code {
            let in_start = *in_pos;
            let out_start = *out_pos;
            let in_stop = *in_pos
                + ((in_size - *in_pos) as u64).min(self.compressed_limit - self.compressed_size)
                    as usize;
            let out_stop = *out_pos
                + ((out_size - *out_pos) as u64)
                    .min(self.uncompressed_limit - self.uncompressed_size)
                    as usize;
            let ret = self.next.code(
                &input[..in_stop],
                in_pos,
                &mut out[..out_stop],
                out_pos,
                action,
            );
            let in_used = *in_pos - in_start;
            let out_used = *out_pos - out_start;
            self.compressed_size += in_used as u64;
            self.uncompressed_size += out_used as u64;
            if ret == Ret::Ok {
                let comp_done = self.compressed_size == self.block.compressed_size;
                let uncomp_done = self.uncompressed_size == self.block.uncompressed_size;
                if comp_done && uncomp_done {
                    return Ret::DataError;
                }
                if comp_done && *out_pos < out_size {
                    return Ret::DataError;
                }
                if uncomp_done && *in_pos < in_size {
                    return Ret::DataError;
                }
            }
            if !self.ignore_check && out_used > 0 {
                self.check
                    .update(self.block.check, &out[out_start..out_start + out_used]);
            }
            if ret != Ret::StreamEnd {
                return ret;
            }
            if !is_size_valid(self.compressed_size, self.block.compressed_size)
                || !is_size_valid(self.uncompressed_size, self.block.uncompressed_size)
            {
                return Ret::DataError;
            }
            self.block.compressed_size = self.compressed_size;
            self.block.uncompressed_size = self.uncompressed_size;
            self.sequence = Seq::Padding;
        }
        if self.sequence == Seq::Padding {
            while self.compressed_size & 3 != 0 {
                if *in_pos >= in_size {
                    return Ret::Ok;
                }
                self.compressed_size += 1;
                let b = input[*in_pos];
                *in_pos += 1;
                if b != 0x00 {
                    return Ret::DataError;
                }
            }
            if self.block.check == Check::NONE {
                return Ret::StreamEnd;
            }
            if !self.ignore_check {
                self.check.finish(self.block.check);
            }
            self.sequence = Seq::Check;
        }
        // Seq::Check
        let check_size = lzma_check_size(self.block.check) as usize;
        let n = (in_size - *in_pos).min(check_size - self.check_pos);
        self.block.raw_check[self.check_pos..self.check_pos + n]
            .copy_from_slice(&input[*in_pos..*in_pos + n]);
        self.check_pos += n;
        *in_pos += n;
        if self.check_pos < check_size {
            return Ret::Ok;
        }
        if !self.ignore_check
            && lzma_check_is_supported(self.block.check)
            && self.block.raw_check[..check_size] != self.check.buffer[..check_size]
        {
            return Ret::DataError;
        }
        Ret::StreamEnd
    }
}
