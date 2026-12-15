//! `.xz` Stream encoder, `.lzma` (alone) encoder and the buffer-to-buffer helpers.
//! C: liblzma/common/{stream_flags_encoder,stream_encoder,stream_buffer_encoder,alone_encoder,
//! filter_buffer_encoder,easy_*}.c
use super::block::*;
use super::index::{Index, IndexEncoder};
use super::lz::bufcpy;
use super::lzma::{lzma_lzma_encoder_init, lzma_lzma_lclppb_encode};
use crate::common::check::lzma_check_is_supported;
use crate::common::crc32::lzma_crc32;
use crate::common::types::*;
use crate::common::NextCoder;
use crate::dec::block_decoder::lzma_block_unpadded_size;

const HEADER_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FOOTER_MAGIC: [u8; 2] = [0x59, 0x5A];
const STREAM_FLAGS_SIZE: usize = 2;

fn is_backward_size_valid(f: &StreamFlags) -> bool {
    f.backward_size >= LZMA_BACKWARD_SIZE_MIN
        && f.backward_size <= LZMA_BACKWARD_SIZE_MAX
        && (f.backward_size & 3) == 0
}

// C: stream_flags_encoder.c:stream_flags_encode. Returns true on error.
fn stream_flags_encode(f: &StreamFlags, out: &mut [u8]) -> bool {
    if f.check.0 > CHECK_ID_MAX {
        return true;
    }
    out[0] = 0x00;
    out[1] = f.check.0 as u8;
    false
}

/// `lzma_stream_header_encode`.
pub fn lzma_stream_header_encode(f: &StreamFlags, out: &mut [u8]) -> Ret {
    if f.version != 0 {
        return Ret::OptionsError;
    }
    out[..6].copy_from_slice(&HEADER_MAGIC);
    if stream_flags_encode(f, &mut out[6..8]) {
        return Ret::ProgError;
    }
    let crc = lzma_crc32(&out[6..6 + STREAM_FLAGS_SIZE], 0);
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    Ret::Ok
}

/// `lzma_stream_footer_encode`.
pub fn lzma_stream_footer_encode(f: &StreamFlags, out: &mut [u8]) -> Ret {
    if f.version != 0 {
        return Ret::OptionsError;
    }
    if !is_backward_size_valid(f) {
        return Ret::ProgError;
    }
    let bs = (f.backward_size / 4 - 1) as u32;
    out[4..8].copy_from_slice(&bs.to_le_bytes());
    if stream_flags_encode(f, &mut out[8..10]) {
        return Ret::ProgError;
    }
    let crc = lzma_crc32(&out[4..4 + 4 + STREAM_FLAGS_SIZE], 0);
    out[0..4].copy_from_slice(&crc.to_le_bytes());
    out[10..12].copy_from_slice(&FOOTER_MAGIC);
    Ret::Ok
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Seq {
    StreamHeader,
    BlockInit,
    BlockHeader,
    BlockEncode,
    IndexEncode,
    StreamFooter,
}

/// `lzma_stream_coder` (`stream_encoder.c`).
pub struct StreamEncoder {
    sequence: Seq,
    block_encoder_is_initialized: bool,
    block_encoder: Option<BlockEncoder>,
    block_options: Block,
    filters: Vec<Filter>,
    index_encoder: Option<IndexEncoder>,
    index: Index,
    index_size: u64,
    buffer_pos: usize,
    buffer_size: usize,
    buffer: [u8; LZMA_BLOCK_HEADER_SIZE_MAX as usize],
}

impl StreamEncoder {
    // C: stream_encoder.c:stream_encoder_init (with stream_encoder_update(filters) at its end)
    pub fn new(filters: &[Filter], check: Check) -> Result<StreamEncoder, Ret> {
        let mut block_options = Block::new();
        block_options.version = 0;
        block_options.check = check;
        let mut enc = StreamEncoder {
            sequence: Seq::StreamHeader,
            block_encoder_is_initialized: false,
            block_encoder: None,
            block_options,
            filters: Vec::new(),
            index_encoder: None,
            index: Index::new(),
            index_size: 0,
            buffer_pos: 0,
            buffer_size: LZMA_STREAM_HEADER_SIZE,
            buffer: [0; LZMA_BLOCK_HEADER_SIZE_MAX as usize],
        };
        let flags = StreamFlags {
            version: 0,
            backward_size: VLI_UNKNOWN,
            check,
        };
        let r = lzma_stream_header_encode(&flags, &mut enc.buffer[..LZMA_STREAM_HEADER_SIZE]);
        if r != Ret::Ok {
            return Err(r);
        }
        // stream_encoder_update with sequence <= SEQ_BLOCK_INIT: build the block encoder now.
        enc.block_options.filters = filters.to_vec();
        enc.block_encoder_is_initialized = false;
        let r = enc.block_encoder_init();
        if r != Ret::Ok {
            return Err(r);
        }
        enc.block_encoder_is_initialized = true;
        enc.filters = filters.to_vec();
        Ok(enc)
    }

    // C: stream_encoder.c:block_encoder_init
    fn block_encoder_init(&mut self) -> Ret {
        self.block_options.compressed_size = VLI_UNKNOWN;
        self.block_options.uncompressed_size = VLI_UNKNOWN;
        let r = lzma_block_header_size(&mut self.block_options);
        if r != Ret::Ok {
            return r;
        }
        match BlockEncoder::new(&self.block_options) {
            Ok(b) => {
                self.block_encoder = Some(b);
                Ret::Ok
            }
            Err(r) => r,
        }
    }
}

impl NextCoder for StreamEncoder {
    // C: stream_encoder.c:stream_encode
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        while *out_pos < out.len() {
            match self.sequence {
                Seq::StreamHeader | Seq::BlockHeader | Seq::StreamFooter => {
                    let mut bp = self.buffer_pos;
                    let n = (self.buffer_size - bp).min(out.len() - *out_pos);
                    out[*out_pos..*out_pos + n].copy_from_slice(&self.buffer[bp..bp + n]);
                    bp += n;
                    *out_pos += n;
                    self.buffer_pos = bp;
                    if self.buffer_pos < self.buffer_size {
                        return Ret::Ok;
                    }
                    if self.sequence == Seq::StreamFooter {
                        return Ret::StreamEnd;
                    }
                    self.buffer_pos = 0;
                    self.sequence = if self.sequence == Seq::StreamHeader {
                        Seq::BlockInit
                    } else {
                        Seq::BlockEncode
                    };
                }
                Seq::BlockInit => {
                    if *in_pos == input.len() {
                        if action != Action::Finish {
                            return if action == Action::Run {
                                Ret::Ok
                            } else {
                                Ret::StreamEnd
                            };
                        }
                        self.index_size = self.index.size();
                        self.index_encoder =
                            Some(IndexEncoder::new(std::mem::take(&mut self.index)));
                        self.sequence = Seq::IndexEncode;
                        continue;
                    }
                    if !self.block_encoder_is_initialized {
                        let r = self.block_encoder_init();
                        if r != Ret::Ok {
                            return r;
                        }
                    }
                    self.block_encoder_is_initialized = false;
                    let hs = self.block_options.header_size as usize;
                    if lzma_block_header_encode(&self.block_options, &mut self.buffer[..hs])
                        != Ret::Ok
                    {
                        return Ret::ProgError;
                    }
                    self.buffer_size = hs;
                    self.sequence = Seq::BlockHeader;
                }
                Seq::BlockEncode => {
                    let conv = match action {
                        Action::Run => Action::Run,
                        Action::SyncFlush => Action::SyncFlush,
                        _ => Action::Finish,
                    };
                    let enc = self.block_encoder.as_mut().expect("block encoder");
                    let ret = enc.code(input, in_pos, out, out_pos, conv);
                    if ret != Ret::StreamEnd || action == Action::SyncFlush {
                        return ret;
                    }
                    self.block_options.compressed_size = enc.block.compressed_size;
                    self.block_options.uncompressed_size = enc.block.uncompressed_size;
                    self.block_options.raw_check = enc.block.raw_check;
                    let unpadded = lzma_block_unpadded_size(&self.block_options);
                    let r = self
                        .index
                        .append(unpadded, self.block_options.uncompressed_size);
                    if r != Ret::Ok {
                        return r;
                    }
                    self.sequence = Seq::BlockInit;
                }
                Seq::IndexEncode => {
                    let ie = self.index_encoder.as_mut().expect("index encoder");
                    let ret = ie.code(out, out_pos);
                    if ret != Ret::StreamEnd {
                        return ret;
                    }
                    let flags = StreamFlags {
                        version: 0,
                        backward_size: self.index_size,
                        check: self.block_options.check,
                    };
                    if lzma_stream_footer_encode(
                        &flags,
                        &mut self.buffer[..LZMA_STREAM_HEADER_SIZE],
                    ) != Ret::Ok
                    {
                        return Ret::ProgError;
                    }
                    self.buffer_size = LZMA_STREAM_HEADER_SIZE;
                    self.sequence = Seq::StreamFooter;
                }
            }
        }
        Ret::Ok
    }
}

const ALONE_HEADER_SIZE: usize = 1 + 4 + 8;

/// `lzma_alone_coder` (`alone_encoder.c`).
pub struct AloneEncoder {
    next: Box<dyn NextCoder>,
    in_code: bool,
    header_pos: usize,
    header: [u8; ALONE_HEADER_SIZE],
}

impl AloneEncoder {
    // C: alone_encoder.c:alone_encoder_init
    pub fn new(options: &LzmaOptions) -> Result<AloneEncoder, Ret> {
        let mut header = [0u8; ALONE_HEADER_SIZE];
        if lzma_lzma_lclppb_encode(options, &mut header[0]) {
            return Err(Ret::OptionsError);
        }
        if options.dict_size < LZMA_DICT_SIZE_MIN {
            return Err(Ret::OptionsError);
        }
        let mut d = options.dict_size - 1;
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        if d != u32::MAX {
            d = d.saturating_add(1);
        }
        header[1..5].copy_from_slice(&d.to_le_bytes());
        for b in &mut header[5..] {
            *b = 0xFF;
        }
        let next: Box<dyn NextCoder> = Box::new(lzma_lzma_encoder_init(options, None)?);
        Ok(AloneEncoder {
            next,
            in_code: false,
            header_pos: 0,
            header,
        })
    }
}

impl NextCoder for AloneEncoder {
    // C: alone_encoder.c:alone_encode
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        while *out_pos < out.len() {
            if !self.in_code {
                bufcpy(&self.header, &mut self.header_pos, out, out_pos);
                if self.header_pos < ALONE_HEADER_SIZE {
                    return Ret::Ok;
                }
                self.in_code = true;
            } else {
                return self.next.code(input, in_pos, out, out_pos, action);
            }
        }
        Ret::Ok
    }
}

// C: stream_buffer_encoder.c:INDEX_BOUND / HEADERS_BOUND
const INDEX_BOUND: u64 = (1 + 1 + 2 * VLI_BYTES_MAX as u64 + 4 + 3) & !3u64;
const STREAM_HEADERS_BOUND: u64 = 2 * LZMA_STREAM_HEADER_SIZE as u64 + INDEX_BOUND;

/// `lzma_stream_buffer_bound`.
pub fn lzma_stream_buffer_bound(uncompressed_size: usize) -> usize {
    let block_bound = lzma_block_buffer_bound(uncompressed_size) as u64;
    if block_bound == 0 {
        return 0;
    }
    if VLI_MAX - block_bound < STREAM_HEADERS_BOUND {
        return 0;
    }
    (block_bound + STREAM_HEADERS_BOUND) as usize
}

/// `lzma_stream_buffer_encode`. `out.len()` is `out_size`; `out_pos` is updated only on success.
pub fn lzma_stream_buffer_encode(
    filters: &[Filter],
    check: Check,
    input: &[u8],
    out: &mut [u8],
    out_pos_ptr: &mut usize,
) -> Ret {
    if check.0 > CHECK_ID_MAX || *out_pos_ptr > out.len() {
        return Ret::ProgError;
    }
    if !lzma_check_is_supported(check) {
        return Ret::UnsupportedCheck;
    }
    let mut out_pos = *out_pos_ptr;
    let mut out_size = out.len();
    if out_size - out_pos <= 2 * LZMA_STREAM_HEADER_SIZE {
        return Ret::BufError;
    }
    out_size -= LZMA_STREAM_HEADER_SIZE;

    let mut flags = StreamFlags {
        version: 0,
        backward_size: VLI_UNKNOWN,
        check,
    };
    if lzma_stream_header_encode(&flags, &mut out[out_pos..out_pos + LZMA_STREAM_HEADER_SIZE])
        != Ret::Ok
    {
        return Ret::ProgError;
    }
    out_pos += LZMA_STREAM_HEADER_SIZE;

    let mut block = Block::new();
    block.version = 0;
    block.check = check;
    block.filters = filters.to_vec();
    if !input.is_empty() {
        let r = lzma_block_buffer_encode(&mut block, input, &mut out[..out_size], &mut out_pos);
        if r != Ret::Ok {
            return r;
        }
    }

    {
        let mut index = Index::new();
        let mut ret = Ret::Ok;
        if !input.is_empty() {
            ret = index.append(lzma_block_unpadded_size(&block), block.uncompressed_size);
        }
        if ret == Ret::Ok {
            let size = index.size();
            // lzma_index_buffer_encode
            if ((out_size - out_pos) as u64) < size {
                ret = Ret::BufError;
            } else {
                let mut ie = IndexEncoder::new(index);
                let out_start = out_pos;
                let r = ie.code(&mut out[..out_size], &mut out_pos);
                if r == Ret::StreamEnd {
                    ret = Ret::Ok;
                } else {
                    out_pos = out_start;
                    ret = Ret::ProgError;
                }
            }
            flags.backward_size = size;
        }
        if ret != Ret::Ok {
            return ret;
        }
    }

    if lzma_stream_footer_encode(&flags, &mut out[out_pos..out_pos + LZMA_STREAM_HEADER_SIZE])
        != Ret::Ok
    {
        return Ret::ProgError;
    }
    out_pos += LZMA_STREAM_HEADER_SIZE;
    *out_pos_ptr = out_pos;
    Ret::Ok
}

/// `lzma_easy_preset`: the filter chain of an easy preset, or `None` for an invalid preset.
pub fn lzma_easy_preset(preset: u32) -> Option<Vec<Filter>> {
    crate::common::presets::easy_preset(preset).map(|o| {
        vec![Filter {
            id: LZMA_FILTER_LZMA2,
            options: FilterOptions::Lzma(o),
        }]
    })
}

/// `lzma_easy_buffer_encode`.
pub fn lzma_easy_buffer_encode(
    preset: u32,
    check: Check,
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    match lzma_easy_preset(preset) {
        None => Ret::OptionsError,
        Some(f) => lzma_stream_buffer_encode(&f, check, input, out, out_pos),
    }
}

/// `lzma_easy_encoder_memusage`: `u32::MAX` for an invalid preset.
pub fn lzma_easy_encoder_memusage(preset: u32) -> u64 {
    match lzma_easy_preset(preset) {
        None => u32::MAX as u64,
        Some(f) => super::filter::lzma_raw_encoder_memusage(&f),
    }
}

/// `lzma_raw_buffer_encode`.
pub fn lzma_raw_buffer_encode(
    filters: &[Filter],
    input: &[u8],
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    if *out_pos > out.len() {
        return Ret::ProgError;
    }
    let mut next = match super::filter::lzma_raw_encoder_init(filters) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let out_start = *out_pos;
    let mut in_pos = 0usize;
    let ret = next.code(input, &mut in_pos, out, out_pos, Action::Finish);
    if ret == Ret::StreamEnd {
        Ret::Ok
    } else {
        *out_pos = out_start;
        if ret == Ret::Ok {
            Ret::BufError
        } else {
            ret
        }
    }
}
