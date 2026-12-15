//! Block layer of the `.xz` encoder.
//! C: liblzma/common/{block_header_encoder,filter_flags_encoder,block_encoder,block_buffer_encoder}.c
use super::filter::{lzma_properties_encode, lzma_properties_size, lzma_raw_encoder_init};
use super::lzma2::LZMA2_HEADER_UNCOMPRESSED;
use crate::common::check::*;
use crate::common::crc32::lzma_crc32;
use crate::common::types::*;
use crate::common::vli::*;
use crate::common::NextCoder;
use crate::dec::block_decoder::{lzma_block_unpadded_size, LZMA_FILTER_RESERVED_START};

const LZMA2_CHUNK_MAX: u64 = 1 << 16;
const CHECK_SIZE_MAX: u64 = 64;
/// `COMPRESSED_SIZE_MAX` (block_encoder.h).
pub const COMPRESSED_SIZE_MAX: u64 =
    (VLI_MAX - LZMA_BLOCK_HEADER_SIZE_MAX as u64 - CHECK_SIZE_MAX) & !3u64;

// C: filter_flags_encoder.c:lzma_filter_flags_size
pub fn lzma_filter_flags_size(filter: &Filter) -> Result<u32, Ret> {
    if filter.id >= LZMA_FILTER_RESERVED_START {
        return Err(Ret::ProgError);
    }
    let mut size = lzma_properties_size(filter)?;
    size += lzma_vli_size(filter.id) + lzma_vli_size(size as u64);
    Ok(size)
}

// C: filter_flags_encoder.c:lzma_filter_flags_encode. `out.len()` is `out_size`.
pub fn lzma_filter_flags_encode(filter: &Filter, out: &mut [u8], out_pos: &mut usize) -> Ret {
    if filter.id >= LZMA_FILTER_RESERVED_START {
        return Ret::ProgError;
    }
    let r = lzma_vli_encode_single(filter.id, out, out_pos);
    if r != Ret::Ok {
        return r;
    }
    let props_size = match lzma_properties_size(filter) {
        Ok(s) => s as usize,
        Err(r) => return r,
    };
    let r = lzma_vli_encode_single(props_size as u64, out, out_pos);
    if r != Ret::Ok {
        return r;
    }
    if out.len() - *out_pos < props_size {
        return Ret::ProgError;
    }
    let r = lzma_properties_encode(filter, &mut out[*out_pos..*out_pos + props_size]);
    if r != Ret::Ok {
        return r;
    }
    *out_pos += props_size;
    Ret::Ok
}

// C: block_header_encoder.c:lzma_block_header_size
pub fn lzma_block_header_size(block: &mut Block) -> Ret {
    if block.version > 1 {
        return Ret::OptionsError;
    }
    let mut size: u32 = 1 + 1 + 4;
    if block.compressed_size != VLI_UNKNOWN {
        let add = lzma_vli_size(block.compressed_size);
        if add == 0 || block.compressed_size == 0 {
            return Ret::ProgError;
        }
        size += add;
    }
    if block.uncompressed_size != VLI_UNKNOWN {
        let add = lzma_vli_size(block.uncompressed_size);
        if add == 0 {
            return Ret::ProgError;
        }
        size += add;
    }
    if block.filters.is_empty() || block.filters[0].id == VLI_UNKNOWN {
        return Ret::ProgError;
    }
    for (i, f) in block.filters.iter().enumerate() {
        if f.id == VLI_UNKNOWN {
            break;
        }
        if i == FILTERS_MAX {
            return Ret::ProgError;
        }
        match lzma_filter_flags_size(f) {
            Ok(add) => size += add,
            Err(r) => return r,
        }
    }
    block.header_size = (size + 3) & !3u32;
    Ret::Ok
}

// C: block_header_encoder.c:lzma_block_header_encode. `out` must hold `block.header_size` bytes.
pub fn lzma_block_header_encode(block: &Block, out: &mut [u8]) -> Ret {
    if lzma_block_unpadded_size(block) == 0 || !lzma_vli_is_valid(block.uncompressed_size) {
        return Ret::ProgError;
    }
    let out_size = block.header_size as usize - 4;
    out[0] = (out_size / 4) as u8;
    out[1] = 0x00;
    let mut out_pos = 2usize;
    {
        let o = &mut out[..out_size];
        if block.compressed_size != VLI_UNKNOWN {
            let r = lzma_vli_encode_single(block.compressed_size, o, &mut out_pos);
            if r != Ret::Ok {
                return r;
            }
            o[1] |= 0x40;
        }
        if block.uncompressed_size != VLI_UNKNOWN {
            let r = lzma_vli_encode_single(block.uncompressed_size, o, &mut out_pos);
            if r != Ret::Ok {
                return r;
            }
            o[1] |= 0x80;
        }
        if block.filters.is_empty() || block.filters[0].id == VLI_UNKNOWN {
            return Ret::ProgError;
        }
        let mut filter_count = 0usize;
        loop {
            if filter_count == FILTERS_MAX {
                return Ret::ProgError;
            }
            let r = lzma_filter_flags_encode(&block.filters[filter_count], o, &mut out_pos);
            if r != Ret::Ok {
                return r;
            }
            filter_count += 1;
            if filter_count >= block.filters.len() || block.filters[filter_count].id == VLI_UNKNOWN
            {
                break;
            }
        }
        o[1] |= (filter_count - 1) as u8;
        for b in &mut o[out_pos..out_size] {
            *b = 0;
        }
    }
    let crc = lzma_crc32(&out[..out_size], 0);
    out[out_size..out_size + 4].copy_from_slice(&crc.to_le_bytes());
    Ret::Ok
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Code,
    Padding,
    Check,
}

/// `lzma_block_coder`: owns its copy of the `lzma_block`; `block` carries the results (compressed and
/// uncompressed size, raw check) once the coder returned `StreamEnd`.
pub struct BlockEncoder {
    next: Box<dyn NextCoder>,
    pub block: Block,
    sequence: Seq,
    compressed_size: u64,
    uncompressed_size: u64,
    pos: usize,
    check: CheckState,
}

impl BlockEncoder {
    // C: block_encoder.c:lzma_block_encoder_init
    pub fn new(block: &Block) -> Result<BlockEncoder, Ret> {
        if block.version > 1 {
            return Err(Ret::OptionsError);
        }
        if block.check.0 > CHECK_ID_MAX {
            return Err(Ret::ProgError);
        }
        if !lzma_check_is_supported(block.check) {
            return Err(Ret::UnsupportedCheck);
        }
        let next = lzma_raw_encoder_init(&block.filters)?;
        Ok(BlockEncoder {
            next,
            block: block.clone(),
            sequence: Seq::Code,
            compressed_size: 0,
            uncompressed_size: 0,
            pos: 0,
            check: CheckState::new(block.check),
        })
    }
}

impl NextCoder for BlockEncoder {
    // C: block_encoder.c:block_encode
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        if VLI_MAX - self.uncompressed_size < (input.len() - *in_pos) as u64 {
            return Ret::DataError;
        }
        if self.sequence == Seq::Code {
            let in_start = *in_pos;
            let out_start = *out_pos;
            let ret = self.next.code(input, in_pos, out, out_pos, action);
            let in_used = *in_pos - in_start;
            let out_used = (*out_pos - out_start) as u64;
            if COMPRESSED_SIZE_MAX - self.compressed_size < out_used {
                return Ret::DataError;
            }
            self.compressed_size += out_used;
            self.uncompressed_size += in_used as u64;
            if in_used > 0 {
                self.check
                    .update(self.block.check, &input[in_start..in_start + in_used]);
            }
            if ret != Ret::StreamEnd || action == Action::SyncFlush {
                return ret;
            }
            self.block.compressed_size = self.compressed_size;
            self.block.uncompressed_size = self.uncompressed_size;
            self.sequence = Seq::Padding;
        }
        if self.sequence == Seq::Padding {
            while self.compressed_size & 3 != 0 {
                if *out_pos >= out.len() {
                    return Ret::Ok;
                }
                out[*out_pos] = 0;
                *out_pos += 1;
                self.compressed_size += 1;
            }
            if self.block.check == Check::NONE {
                return Ret::StreamEnd;
            }
            self.check.finish(self.block.check);
            self.sequence = Seq::Check;
        }
        if self.sequence == Seq::Check {
            let check_size = lzma_check_size(self.block.check) as usize;
            let n = (check_size - self.pos).min(out.len() - *out_pos);
            out[*out_pos..*out_pos + n].copy_from_slice(&self.check.buffer[self.pos..self.pos + n]);
            self.pos += n;
            *out_pos += n;
            if self.pos < check_size {
                return Ret::Ok;
            }
            self.block.raw_check[..check_size].copy_from_slice(&self.check.buffer[..check_size]);
            return Ret::StreamEnd;
        }
        Ret::ProgError
    }
}

// C: block_buffer_encoder.c:HEADERS_BOUND
const BLOCK_HEADERS_BOUND: u64 =
    (1 + 1 + 2 * VLI_BYTES_MAX as u64 + 3 + 4 + CHECK_SIZE_MAX + 3) & !3u64;

// C: block_buffer_encoder.c:lzma2_bound
fn lzma2_bound(uncompressed_size: u64) -> u64 {
    if uncompressed_size > COMPRESSED_SIZE_MAX {
        return 0;
    }
    let overhead =
        uncompressed_size.div_ceil(LZMA2_CHUNK_MAX) * LZMA2_HEADER_UNCOMPRESSED as u64 + 1;
    if COMPRESSED_SIZE_MAX - overhead < uncompressed_size {
        return 0;
    }
    uncompressed_size + overhead
}

// C: block_buffer_encoder.c:lzma_block_buffer_bound64
pub fn lzma_block_buffer_bound64(uncompressed_size: u64) -> u64 {
    let lzma2_size = lzma2_bound(uncompressed_size);
    if lzma2_size == 0 {
        return 0;
    }
    let lzma2_size = (lzma2_size + 3) & !3u64;
    BLOCK_HEADERS_BOUND + lzma2_size
}

// C: block_buffer_encoder.c:lzma_block_buffer_bound
pub fn lzma_block_buffer_bound(uncompressed_size: usize) -> usize {
    lzma_block_buffer_bound64(uncompressed_size as u64) as usize
}

// C: block_buffer_encoder.c:block_encode_uncompressed. `out.len()` is `out_size`.
fn block_encode_uncompressed(
    block: &mut Block,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    let lzma2 = LzmaOptions {
        dict_size: LZMA_DICT_SIZE_MIN,
        preset_dict: Vec::new(),
        lc: 0,
        lp: 0,
        pb: 0,
        mode: Mode::Normal,
        nice_len: 0,
        mf: MatchFinder::Bt4,
        depth: 0,
    };
    let filters_orig = std::mem::replace(
        &mut block.filters,
        vec![Filter {
            id: LZMA_FILTER_LZMA2,
            options: FilterOptions::Lzma(lzma2),
        }],
    );
    if lzma_block_header_size(block) != Ret::Ok {
        block.filters = filters_orig;
        return Ret::ProgError;
    }
    if ((out.len() - *out_pos) as u64) < block.header_size as u64 + block.compressed_size {
        block.filters = filters_orig;
        return Ret::BufError;
    }
    let hs = block.header_size as usize;
    if lzma_block_header_encode(block, &mut out[*out_pos..*out_pos + hs]) != Ret::Ok {
        block.filters = filters_orig;
        return Ret::ProgError;
    }
    block.filters = filters_orig;
    *out_pos += hs;

    let mut in_pos = 0usize;
    let mut control = 0x01u8;
    while in_pos < input.len() {
        out[*out_pos] = control;
        *out_pos += 1;
        control = 0x02;
        let copy_size = (input.len() - in_pos).min(LZMA2_CHUNK_MAX as usize);
        out[*out_pos] = ((copy_size - 1) >> 8) as u8;
        out[*out_pos + 1] = ((copy_size - 1) & 0xFF) as u8;
        *out_pos += 2;
        out[*out_pos..*out_pos + copy_size].copy_from_slice(&input[in_pos..in_pos + copy_size]);
        in_pos += copy_size;
        *out_pos += copy_size;
    }
    out[*out_pos] = 0x00;
    *out_pos += 1;
    Ret::Ok
}

// C: block_buffer_encoder.c:block_encode_normal. `out.len()` is `out_size`.
fn block_encode_normal(
    block: &mut Block,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    let r = lzma_block_header_size(block);
    if r != Ret::Ok {
        return r;
    }
    let hs = block.header_size as usize;
    if out.len() - *out_pos <= hs {
        return Ret::BufError;
    }
    let out_start = *out_pos;
    *out_pos += hs;

    let mut out_size = out.len();
    if ((out_size - *out_pos) as u64) > block.compressed_size {
        out_size = *out_pos + block.compressed_size as usize;
    }

    let mut ret;
    match lzma_raw_encoder_init(&block.filters) {
        Ok(mut raw) => {
            let mut in_pos = 0usize;
            ret = raw.code(
                input,
                &mut in_pos,
                &mut out[..out_size],
                out_pos,
                Action::Finish,
            );
        }
        Err(r) => ret = r,
    }

    if ret == Ret::StreamEnd {
        block.compressed_size = (*out_pos - (out_start + hs)) as u64;
        ret = lzma_block_header_encode(block, &mut out[out_start..out_start + hs]);
        if ret != Ret::Ok {
            ret = Ret::ProgError;
        }
    } else if ret == Ret::Ok {
        ret = Ret::BufError;
    }
    if ret != Ret::Ok {
        *out_pos = out_start;
    }
    ret
}

// C: block_buffer_encoder.c:block_buffer_encode. `out.len()` is `out_size`.
fn block_buffer_encode(
    block: &mut Block,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
    try_to_compress: bool,
) -> Ret {
    if *out_pos > out.len() {
        return Ret::ProgError;
    }
    if block.version > 1 {
        return Ret::OptionsError;
    }
    if block.check.0 > CHECK_ID_MAX || (try_to_compress && block.filters.is_empty()) {
        return Ret::ProgError;
    }
    if !lzma_check_is_supported(block.check) {
        return Ret::UnsupportedCheck;
    }

    let mut out_size = out.len();
    out_size -= (out_size - *out_pos) & 3;

    let check_size = lzma_check_size(block.check) as usize;
    if out_size - *out_pos <= check_size {
        return Ret::BufError;
    }
    out_size -= check_size;

    block.uncompressed_size = input.len() as u64;
    block.compressed_size = lzma2_bound(input.len() as u64);
    if block.compressed_size == 0 {
        return Ret::DataError;
    }

    let mut ret = Ret::BufError;
    if try_to_compress {
        ret = block_encode_normal(block, input, &mut out[..out_size], out_pos);
    }
    if ret != Ret::Ok {
        if ret != Ret::BufError {
            return ret;
        }
        let r = block_encode_uncompressed(block, input, &mut out[..out_size], out_pos);
        if r != Ret::Ok {
            return r;
        }
    }

    let mut i = block.compressed_size;
    while i & 3 != 0 {
        out[*out_pos] = 0;
        *out_pos += 1;
        i += 1;
    }

    if check_size > 0 {
        let mut check = CheckState::new(block.check);
        check.update(block.check, input);
        check.finish(block.check);
        block.raw_check[..check_size].copy_from_slice(&check.buffer[..check_size]);
        out[*out_pos..*out_pos + check_size].copy_from_slice(&check.buffer[..check_size]);
        *out_pos += check_size;
    }
    Ret::Ok
}

/// `lzma_block_buffer_encode`.
pub fn lzma_block_buffer_encode(
    block: &mut Block,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    block_buffer_encode(block, input, out, out_pos, true)
}

/// `lzma_block_uncomp_encode`.
pub fn lzma_block_uncomp_encode(
    block: &mut Block,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    block_buffer_encode(block, input, out, out_pos, false)
}
