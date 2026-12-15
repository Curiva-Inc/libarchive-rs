//! `common/stream_decoder.c`, `stream_flags_decoder.c`, `stream_flags_common.c`.
use super::block_decoder::*;
use super::filter_decoder::lzma_raw_decoder_memusage;
use super::index_hash::IndexHash;
use crate::common::check::lzma_check_is_supported;
use crate::common::crc32::lzma_crc32;
use crate::common::filter_common::LZMA_MEMUSAGE_BASE;
use crate::common::types::*;
use crate::common::NextCoder;

pub const LZMA_HEADER_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
pub const LZMA_FOOTER_MAGIC: [u8; 2] = [0x59, 0x5A];
/// `LZMA_SUPPORTED_FLAGS`.
pub const LZMA_SUPPORTED_FLAGS: u32 = LZMA_TELL_NO_CHECK
    | LZMA_TELL_UNSUPPORTED_CHECK
    | LZMA_TELL_ANY_CHECK
    | LZMA_IGNORE_CHECK
    | LZMA_CONCATENATED
    | LZMA_FAIL_FAST;

fn stream_flags_decode(input: &[u8]) -> Option<StreamFlags> {
    if input[0] != 0x00 || (input[1] & 0xF0) != 0 {
        return None;
    }
    Some(StreamFlags {
        version: 0,
        backward_size: VLI_UNKNOWN,
        check: Check((input[1] & 0x0F) as u32),
    })
}

/// `lzma_stream_header_decode`.
pub fn lzma_stream_header_decode(input: &[u8]) -> Result<StreamFlags, Ret> {
    if input[..6] != LZMA_HEADER_MAGIC {
        return Err(Ret::FormatError);
    }
    let crc = lzma_crc32(&input[6..8], 0);
    if crc != u32::from_le_bytes([input[8], input[9], input[10], input[11]]) {
        return Err(Ret::DataError);
    }
    stream_flags_decode(&input[6..8]).ok_or(Ret::OptionsError)
}

/// `lzma_stream_footer_decode`.
pub fn lzma_stream_footer_decode(input: &[u8]) -> Result<StreamFlags, Ret> {
    if input[10..12] != LZMA_FOOTER_MAGIC {
        return Err(Ret::FormatError);
    }
    let crc = lzma_crc32(&input[4..10], 0);
    if crc != u32::from_le_bytes([input[0], input[1], input[2], input[3]]) {
        return Err(Ret::DataError);
    }
    let mut f = stream_flags_decode(&input[8..10]).ok_or(Ret::OptionsError)?;
    let bs = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as u64;
    f.backward_size = (bs + 1) * 4;
    Ok(f)
}

/// `lzma_stream_flags_compare`.
pub fn lzma_stream_flags_compare(a: &StreamFlags, b: &StreamFlags) -> Ret {
    if a.version != 0 || b.version != 0 {
        return Ret::OptionsError;
    }
    if a.check.0 > CHECK_ID_MAX || b.check.0 > CHECK_ID_MAX {
        return Ret::ProgError;
    }
    if a.check != b.check {
        return Ret::DataError;
    }
    if a.backward_size != VLI_UNKNOWN && b.backward_size != VLI_UNKNOWN {
        let valid = |f: &StreamFlags| {
            f.backward_size >= LZMA_BACKWARD_SIZE_MIN
                && f.backward_size <= LZMA_BACKWARD_SIZE_MAX
                && (f.backward_size & 3) == 0
        };
        if !valid(a) || !valid(b) {
            return Ret::ProgError;
        }
        if a.backward_size != b.backward_size {
            return Ret::DataError;
        }
    }
    Ret::Ok
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    StreamHeader,
    BlockHeader,
    BlockInit,
    BlockRun,
    Index,
    StreamFooter,
    StreamPadding,
}

/// `lzma_stream_coder`.
pub struct StreamDecoder {
    sequence: Seq,
    block_decoder: Option<BlockDecoder>,
    block_options: Block,
    stream_flags: StreamFlags,
    index_hash: IndexHash,
    memlimit: u64,
    memusage: u64,
    tell_no_check: bool,
    tell_unsupported_check: bool,
    tell_any_check: bool,
    ignore_check: bool,
    concatenated: bool,
    first_stream: bool,
    pos: usize,
    buffer: [u8; LZMA_BLOCK_HEADER_SIZE_MAX as usize],
}

fn bufcpy_to(
    input: &[u8],
    in_pos: &mut usize,
    dst: &mut [u8],
    dst_pos: &mut usize,
    dst_size: usize,
) {
    let n = (input.len() - *in_pos).min(dst_size - *dst_pos);
    dst[*dst_pos..*dst_pos + n].copy_from_slice(&input[*in_pos..*in_pos + n]);
    *in_pos += n;
    *dst_pos += n;
}

impl StreamDecoder {
    /// `lzma_stream_decoder_init`.
    pub fn new(memlimit: u64, flags: u32) -> Result<StreamDecoder, Ret> {
        if flags & !LZMA_SUPPORTED_FLAGS != 0 {
            return Err(Ret::OptionsError);
        }
        Ok(StreamDecoder {
            sequence: Seq::StreamHeader,
            block_decoder: None,
            block_options: Block::new(),
            stream_flags: StreamFlags {
                version: 0,
                backward_size: VLI_UNKNOWN,
                check: Check::NONE,
            },
            index_hash: IndexHash::new(),
            memlimit: memlimit.max(1),
            memusage: LZMA_MEMUSAGE_BASE,
            tell_no_check: flags & LZMA_TELL_NO_CHECK != 0,
            tell_unsupported_check: flags & LZMA_TELL_UNSUPPORTED_CHECK != 0,
            tell_any_check: flags & LZMA_TELL_ANY_CHECK != 0,
            ignore_check: flags & LZMA_IGNORE_CHECK != 0,
            concatenated: flags & LZMA_CONCATENATED != 0,
            first_stream: true,
            pos: 0,
            buffer: [0; LZMA_BLOCK_HEADER_SIZE_MAX as usize],
        })
    }

    fn reset(&mut self) {
        self.index_hash = IndexHash::new();
        self.sequence = Seq::StreamHeader;
        self.pos = 0;
    }
}

impl NextCoder for StreamDecoder {
    /// `stream_decode`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let in_size = input.len();
        loop {
            match self.sequence {
                Seq::StreamHeader => {
                    let mut pos = self.pos;
                    bufcpy_to(
                        input,
                        in_pos,
                        &mut self.buffer,
                        &mut pos,
                        LZMA_STREAM_HEADER_SIZE,
                    );
                    self.pos = pos;
                    if self.pos < LZMA_STREAM_HEADER_SIZE {
                        return Ret::Ok;
                    }
                    self.pos = 0;
                    match lzma_stream_header_decode(&self.buffer[..LZMA_STREAM_HEADER_SIZE]) {
                        Ok(f) => self.stream_flags = f,
                        Err(r) => {
                            return if r == Ret::FormatError && !self.first_stream {
                                Ret::DataError
                            } else {
                                r
                            };
                        }
                    }
                    self.first_stream = false;
                    self.block_options.check = self.stream_flags.check;
                    self.sequence = Seq::BlockHeader;
                    if self.tell_no_check && self.stream_flags.check == Check::NONE {
                        return Ret::NoCheck;
                    }
                    if self.tell_unsupported_check
                        && !lzma_check_is_supported(self.stream_flags.check)
                    {
                        return Ret::UnsupportedCheck;
                    }
                    if self.tell_any_check {
                        return Ret::GetCheck;
                    }
                }
                Seq::BlockHeader => {
                    if *in_pos >= in_size {
                        return Ret::Ok;
                    }
                    if self.pos == 0 {
                        if input[*in_pos] == INDEX_INDICATOR {
                            self.sequence = Seq::Index;
                            continue;
                        }
                        self.block_options.header_size =
                            lzma_block_header_size_decode(input[*in_pos]);
                    }
                    let mut pos = self.pos;
                    let hs = self.block_options.header_size as usize;
                    bufcpy_to(input, in_pos, &mut self.buffer, &mut pos, hs);
                    self.pos = pos;
                    if self.pos < hs {
                        return Ret::Ok;
                    }
                    self.pos = 0;
                    self.sequence = Seq::BlockInit;
                }
                Seq::BlockInit => {
                    self.block_options.version = 1;
                    let hs = self.block_options.header_size as usize;
                    let buf = self.buffer;
                    let r = lzma_block_header_decode(&mut self.block_options, &buf[..hs]);
                    if r != Ret::Ok {
                        return r;
                    }
                    self.block_options.ignore_check = self.ignore_check;
                    let memusage = lzma_raw_decoder_memusage(&self.block_options.filters);
                    let ret;
                    if memusage == u64::MAX {
                        ret = Ret::OptionsError;
                    } else {
                        self.memusage = memusage;
                        if memusage > self.memlimit {
                            ret = Ret::MemlimitError;
                        } else {
                            match BlockDecoder::new(&self.block_options) {
                                Ok(d) => {
                                    self.block_decoder = Some(d);
                                    ret = Ret::Ok;
                                }
                                Err(r) => ret = r,
                            }
                        }
                    }
                    self.block_options.filters.clear();
                    if ret != Ret::Ok {
                        return ret;
                    }
                    self.sequence = Seq::BlockRun;
                }
                Seq::BlockRun => {
                    let bd = self.block_decoder.as_mut().expect("block decoder");
                    let ret = bd.code(input, in_pos, out, out_pos, action);
                    if ret != Ret::StreamEnd {
                        return ret;
                    }
                    // The block decoder updated its own copy of the block (sizes, raw check).
                    self.block_options.compressed_size = bd.block.compressed_size;
                    self.block_options.uncompressed_size = bd.block.uncompressed_size;
                    self.block_options.raw_check = bd.block.raw_check;
                    let r = self.index_hash.append(
                        lzma_block_unpadded_size(&self.block_options),
                        self.block_options.uncompressed_size,
                    );
                    if r != Ret::Ok {
                        return r;
                    }
                    self.sequence = Seq::BlockHeader;
                }
                Seq::Index => {
                    if *in_pos >= in_size {
                        return Ret::Ok;
                    }
                    let ret = self.index_hash.decode(input, in_pos);
                    if ret != Ret::StreamEnd {
                        return ret;
                    }
                    self.sequence = Seq::StreamFooter;
                }
                Seq::StreamFooter => {
                    let mut pos = self.pos;
                    bufcpy_to(
                        input,
                        in_pos,
                        &mut self.buffer,
                        &mut pos,
                        LZMA_STREAM_HEADER_SIZE,
                    );
                    self.pos = pos;
                    if self.pos < LZMA_STREAM_HEADER_SIZE {
                        return Ret::Ok;
                    }
                    self.pos = 0;
                    let footer =
                        match lzma_stream_footer_decode(&self.buffer[..LZMA_STREAM_HEADER_SIZE]) {
                            Ok(f) => f,
                            Err(r) => {
                                return if r == Ret::FormatError {
                                    Ret::DataError
                                } else {
                                    r
                                }
                            }
                        };
                    if self.index_hash.size() != footer.backward_size {
                        return Ret::DataError;
                    }
                    let r = lzma_stream_flags_compare(&self.stream_flags, &footer);
                    if r != Ret::Ok {
                        return r;
                    }
                    if !self.concatenated {
                        return Ret::StreamEnd;
                    }
                    self.sequence = Seq::StreamPadding;
                }
                Seq::StreamPadding => {
                    loop {
                        if *in_pos >= in_size {
                            if action != Action::Finish {
                                return Ret::Ok;
                            }
                            return if self.pos == 0 {
                                Ret::StreamEnd
                            } else {
                                Ret::DataError
                            };
                        }
                        if input[*in_pos] != 0x00 {
                            break;
                        }
                        *in_pos += 1;
                        self.pos = (self.pos + 1) & 3;
                    }
                    if self.pos != 0 {
                        *in_pos += 1;
                        return Ret::DataError;
                    }
                    self.reset();
                }
            }
        }
    }

    fn get_check(&self) -> Check {
        self.stream_flags.check
    }

    fn memconfig(&mut self, memusage: &mut u64, old_memlimit: &mut u64, new_memlimit: u64) -> Ret {
        *memusage = self.memusage;
        *old_memlimit = self.memlimit;
        if new_memlimit != 0 {
            if new_memlimit < self.memusage {
                return Ret::MemlimitError;
            }
            self.memlimit = new_memlimit;
        }
        Ret::Ok
    }
}
