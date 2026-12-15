//! Bufferless and streaming decompression (C: ZSTD_decompressContinue, ZSTD_decompressStream,
//! and the DCtx parameter/dictionary API).

use std::sync::Arc;

use super::ctx::*;
use super::ddict::{DDict, DictContentType};
use super::frame::*;
use crate::common::buffer::{InBuffer, OutBuffer};
use crate::common::consts::*;
use crate::common::error::{ErrorCode, ZResult};
use crate::common::frame::{Format, FrameType};
use crate::common::mem::read_le32;

/// C: `ZSTD_dParameter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DParameter {
    WindowLogMax = 100,
    Format = 1000,
    StableOutBuffer = 1001,
    ForceIgnoreChecksum = 1002,
    RefMultipleDDicts = 1003,
    DisableHuffmanAssembly = 1004,
}

/// C: `ZSTD_ResetDirective`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetDirective {
    SessionOnly = 1,
    Parameters = 2,
    SessionAndParameters = 3,
}

const NO_FORWARD_PROGRESS_MAX: u32 = 16;
const WORKSPACETOOLARGE_FACTOR: usize = 3;
const WORKSPACETOOLARGE_MAXDURATION: usize = 128;

/// C: `ZSTD_decodingBufferSize_min`.
pub fn decoding_buffer_size_min(window_size: u64, frame_content_size: u64) -> ZResult<usize> {
    let block_size = window_size.min(ZSTD_BLOCKSIZE_MAX as u64);
    let needed_rb = window_size
        .wrapping_add(block_size)
        .wrapping_add(ZSTD_BLOCKSIZE_MAX as u64)
        .wrapping_add(2 * 32);
    let needed = frame_content_size.min(needed_rb);
    Ok(needed as usize)
}

/// C: `ZSTD_DStreamInSize`.
pub fn dstream_in_size() -> usize {
    ZSTD_BLOCKSIZE_MAX + ZSTD_BLOCKHEADERSIZE
}

/// C: `ZSTD_DStreamOutSize`.
pub fn dstream_out_size() -> usize {
    ZSTD_BLOCKSIZE_MAX
}

impl DCtx {
    fn dparam_check(&self, param: DParameter, value: i32) -> ZResult<()> {
        let (lo, hi) = match param {
            DParameter::WindowLogMax => {
                (ZSTD_WINDOWLOG_ABSOLUTEMIN as i32, ZSTD_WINDOWLOG_MAX as i32)
            }
            DParameter::Format => (0, 1),
            DParameter::StableOutBuffer => (0, 1),
            DParameter::ForceIgnoreChecksum => (0, 1),
            DParameter::RefMultipleDDicts => (0, 1),
            DParameter::DisableHuffmanAssembly => (0, 1),
        };
        if value < lo || value > hi {
            Err(ErrorCode::ParameterOutOfBound)
        } else {
            Ok(())
        }
    }

    /// C: `ZSTD_DCtx_setParameter`.
    pub fn set_parameter(&mut self, param: DParameter, mut value: i32) -> ZResult<()> {
        if self.stream_stage != DStreamStage::Init {
            return Err(ErrorCode::StageWrong);
        }
        match param {
            DParameter::WindowLogMax => {
                if value == 0 {
                    value = ZSTD_WINDOWLOG_LIMIT_DEFAULT as i32;
                }
                self.dparam_check(param, value)?;
                self.max_window_size = 1usize << value;
            }
            DParameter::Format => {
                self.dparam_check(param, value)?;
                self.format = if value == 0 {
                    Format::Zstd1
                } else {
                    Format::Zstd1Magicless
                };
            }
            DParameter::StableOutBuffer => {
                self.dparam_check(param, value)?;
                self.out_buffer_mode_stable = value != 0;
            }
            DParameter::ForceIgnoreChecksum => {
                self.dparam_check(param, value)?;
                self.force_ignore_checksum = value != 0;
            }
            DParameter::RefMultipleDDicts => {
                self.dparam_check(param, value)?;
                self.ref_multiple_ddicts = value != 0;
            }
            DParameter::DisableHuffmanAssembly => {
                self.dparam_check(param, value)?;
                self.disable_huf_asm = value != 0;
            }
        }
        Ok(())
    }

    /// C: `ZSTD_DCtx_setMaxWindowSize`.
    pub fn set_max_window_size(&mut self, max_window_size: usize) -> ZResult<()> {
        let min = 1usize << ZSTD_WINDOWLOG_ABSOLUTEMIN;
        let max = 1usize << ZSTD_WINDOWLOG_MAX;
        if self.stream_stage != DStreamStage::Init {
            return Err(ErrorCode::StageWrong);
        }
        if max_window_size < min || max_window_size > max {
            return Err(ErrorCode::ParameterOutOfBound);
        }
        self.max_window_size = max_window_size;
        Ok(())
    }

    /// C: `ZSTD_DCtx_setFormat`.
    pub fn set_format(&mut self, format: Format) -> ZResult<()> {
        self.set_parameter(DParameter::Format, format as i32)
    }

    fn load_dictionary_advanced(&mut self, dict: &[u8], ct: DictContentType) -> ZResult<()> {
        if self.stream_stage != DStreamStage::Init {
            return Err(ErrorCode::StageWrong);
        }
        self.clear_dict();
        if !dict.is_empty() {
            let dd = DDict::new(dict, ct).map_err(|_| ErrorCode::MemoryAllocation)?;
            self.ddict = Some(Arc::new(dd));
            self.dict_uses = DictUses::Indefinitely;
        }
        Ok(())
    }

    /// C: `ZSTD_DCtx_loadDictionary`.
    pub fn load_dictionary(&mut self, dict: &[u8]) -> ZResult<()> {
        self.load_dictionary_advanced(dict, DictContentType::Auto)
    }

    /// C: `ZSTD_DCtx_loadDictionary_advanced` (content type variant).
    pub fn load_dictionary_with_type(&mut self, dict: &[u8], ct: DictContentType) -> ZResult<()> {
        self.load_dictionary_advanced(dict, ct)
    }

    /// C: `ZSTD_DCtx_refPrefix_advanced`.
    pub fn ref_prefix_advanced(&mut self, prefix: &[u8], ct: DictContentType) -> ZResult<()> {
        self.load_dictionary_advanced(prefix, ct)?;
        self.dict_uses = DictUses::Once;
        Ok(())
    }

    /// C: `ZSTD_DCtx_refPrefix`.
    pub fn ref_prefix(&mut self, prefix: &[u8]) -> ZResult<()> {
        self.ref_prefix_advanced(prefix, DictContentType::RawContent)
    }

    /// C: `ZSTD_DCtx_refDDict`.
    pub fn ref_ddict(&mut self, ddict: Option<&Arc<DDict>>) -> ZResult<()> {
        if self.stream_stage != DStreamStage::Init {
            return Err(ErrorCode::StageWrong);
        }
        self.clear_dict();
        if let Some(dd) = ddict {
            self.ddict = Some(dd.clone());
            self.dict_uses = DictUses::Indefinitely;
        }
        Ok(())
    }

    /// C: `ZSTD_DCtx_reset`.
    pub fn reset(&mut self, directive: ResetDirective) -> ZResult<()> {
        if matches!(
            directive,
            ResetDirective::SessionOnly | ResetDirective::SessionAndParameters
        ) {
            self.stream_stage = DStreamStage::Init;
            self.no_forward_progress = 0;
        }
        if matches!(
            directive,
            ResetDirective::Parameters | ResetDirective::SessionAndParameters
        ) {
            if self.stream_stage != DStreamStage::Init {
                return Err(ErrorCode::StageWrong);
            }
            self.clear_dict();
            self.format = Format::Zstd1;
            self.max_window_size = ZSTD_MAXWINDOWSIZE_DEFAULT;
            self.out_buffer_mode_stable = false;
            self.force_ignore_checksum = false;
            self.ref_multiple_ddicts = false;
            self.disable_huf_asm = false;
        }
        Ok(())
    }

    /// C: `ZSTD_resetDStream`. Returns the expected first input size.
    pub fn reset_dstream(&mut self) -> usize {
        let _ = self.reset(ResetDirective::SessionOnly);
        starting_input_length(self.format)
    }

    /// C: `ZSTD_initDStream_usingDict`.
    pub fn init_dstream_using_dict(&mut self, dict: &[u8]) -> ZResult<usize> {
        let _ = self.reset(ResetDirective::SessionOnly);
        self.load_dictionary(dict)?;
        Ok(starting_input_length(self.format))
    }

    /// C: `ZSTD_initDStream_usingDDict`.
    pub fn init_dstream_using_ddict(&mut self, ddict: Option<&Arc<DDict>>) -> ZResult<usize> {
        let _ = self.reset(ResetDirective::SessionOnly);
        self.ref_ddict(ddict)?;
        Ok(starting_input_length(self.format))
    }

    // ---------------------------------------------------------------------------------
    // Bufferless API
    // ---------------------------------------------------------------------------------

    /// C: `ZSTD_nextSrcSizeToDecompress`.
    pub fn next_src_size_to_decompress(&self) -> usize {
        self.expected
    }

    fn next_src_size_with_input(&self, input_size: usize) -> usize {
        if !(self.stage == DStage::DecompressBlock || self.stage == DStage::DecompressLastBlock) {
            return self.expected;
        }
        if self.b_type != BlockType::Raw {
            return self.expected;
        }
        input_size.min(self.expected).max(1)
    }

    /// C: `ZSTD_nextInputType`; 0 frameHeader, 1 blockHeader, 2 block, 3 lastBlock, 4 checksum,
    /// 5 skippableFrame.
    pub fn next_input_type(&self) -> u32 {
        match self.stage {
            DStage::GetFrameHeaderSize | DStage::DecodeFrameHeader => 0,
            DStage::DecodeBlockHeader => 1,
            DStage::DecompressBlock => 2,
            DStage::DecompressLastBlock => 3,
            DStage::CheckChecksum => 4,
            DStage::DecodeSkippableHeader | DStage::SkipFrame => 5,
        }
    }

    /// C: `ZSTD_decompressContinue`. Output goes to `arena[dst_pos..dst_pos + dst_cap]`.
    pub fn decompress_continue(
        &mut self,
        arena: &mut [u8],
        dst_pos: usize,
        dst_cap: usize,
        src: &[u8],
    ) -> ZResult<usize> {
        let src_size = src.len();
        if src_size != self.next_src_size_with_input(src_size) {
            return Err(ErrorCode::SrcSizeWrong);
        }
        self.check_continuity(dst_pos, dst_cap);
        self.processed_csize += src_size as u64;

        match self.stage {
            DStage::GetFrameHeaderSize => {
                if self.format == Format::Zstd1
                    && (read_le32(src, 0) & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START
                {
                    self.header_buffer[..src_size].copy_from_slice(src);
                    self.expected = ZSTD_SKIPPABLEHEADERSIZE - src_size;
                    self.stage = DStage::DecodeSkippableHeader;
                    return Ok(0);
                }
                self.header_size = frame_header_size_internal(src, self.format)?;
                self.header_buffer[..src_size].copy_from_slice(src);
                self.expected = self.header_size - src_size;
                self.stage = DStage::DecodeFrameHeader;
                Ok(0)
            }
            DStage::DecodeFrameHeader => {
                let at = self.header_size - src_size;
                self.header_buffer[at..at + src_size].copy_from_slice(src);
                let hb = self.header_buffer;
                self.decode_frame_header(&hb[..self.header_size])?;
                self.expected = ZSTD_BLOCKHEADERSIZE;
                self.stage = DStage::DecodeBlockHeader;
                Ok(0)
            }
            DStage::DecodeBlockHeader => {
                let (c_block_size, bp) =
                    super::block::get_cblock_size(&src[..ZSTD_BLOCKHEADERSIZE.min(src_size)])?;
                if c_block_size > self.f_params.block_size_max as usize {
                    return Err(ErrorCode::CorruptionDetected);
                }
                self.expected = c_block_size;
                self.b_type = bp.block_type;
                self.rle_size = bp.orig_size as usize;
                if c_block_size != 0 {
                    self.stage = if bp.last_block {
                        DStage::DecompressLastBlock
                    } else {
                        DStage::DecompressBlock
                    };
                    return Ok(0);
                }
                if bp.last_block {
                    if self.f_params.checksum_flag {
                        self.expected = 4;
                        self.stage = DStage::CheckChecksum;
                    } else {
                        self.expected = 0;
                        self.stage = DStage::GetFrameHeaderSize;
                    }
                } else {
                    self.expected = ZSTD_BLOCKHEADERSIZE;
                    self.stage = DStage::DecodeBlockHeader;
                }
                Ok(0)
            }
            DStage::DecompressLastBlock | DStage::DecompressBlock => {
                let r_size = match self.b_type {
                    BlockType::Compressed => {
                        let r = self
                            .decompress_block_internal(arena, dst_pos, dst_cap, src, true, true)?;
                        self.expected = 0;
                        r
                    }
                    BlockType::Raw => {
                        let r = copy_raw_block(&mut arena[dst_pos..dst_pos + dst_cap], src)?;
                        self.expected -= r;
                        r
                    }
                    BlockType::Rle => set_rle_block(
                        &mut arena[dst_pos..dst_pos + dst_cap],
                        src[0],
                        self.rle_size,
                    )
                    .inspect(|_| {
                        self.expected = 0;
                    })?,
                    BlockType::Reserved => return Err(ErrorCode::CorruptionDetected),
                };
                if r_size > self.f_params.block_size_max as usize {
                    return Err(ErrorCode::CorruptionDetected);
                }
                self.decoded_size += r_size as u64;
                if self.validate_checksum {
                    self.xxh.update(&arena[dst_pos..dst_pos + r_size]);
                }
                self.prev_end = PrevEnd::Arena(dst_pos + r_size);
                if self.expected > 0 {
                    return Ok(r_size);
                }
                if self.stage == DStage::DecompressLastBlock {
                    if self.f_params.frame_content_size != ZSTD_CONTENTSIZE_UNKNOWN
                        && self.decoded_size != self.f_params.frame_content_size
                    {
                        return Err(ErrorCode::CorruptionDetected);
                    }
                    if self.f_params.checksum_flag {
                        self.expected = 4;
                        self.stage = DStage::CheckChecksum;
                    } else {
                        self.expected = 0;
                        self.stage = DStage::GetFrameHeaderSize;
                    }
                } else {
                    self.stage = DStage::DecodeBlockHeader;
                    self.expected = ZSTD_BLOCKHEADERSIZE;
                }
                Ok(r_size)
            }
            DStage::CheckChecksum => {
                if self.validate_checksum {
                    let h32 = self.xxh.digest() as u32;
                    if read_le32(src, 0) != h32 {
                        return Err(ErrorCode::ChecksumWrong);
                    }
                }
                self.expected = 0;
                self.stage = DStage::GetFrameHeaderSize;
                Ok(0)
            }
            DStage::DecodeSkippableHeader => {
                let at = ZSTD_SKIPPABLEHEADERSIZE - src_size;
                self.header_buffer[at..at + src_size].copy_from_slice(src);
                self.expected = read_le32(&self.header_buffer, ZSTD_FRAMEIDSIZE) as usize;
                self.stage = DStage::SkipFrame;
                Ok(0)
            }
            DStage::SkipFrame => {
                self.expected = 0;
                self.stage = DStage::GetFrameHeaderSize;
                Ok(0)
            }
        }
    }

    /// C: `ZSTD_insertBlock`.
    pub fn insert_block(&mut self, block_pos: usize, block_size: usize) -> usize {
        self.check_continuity(block_pos, block_size);
        self.prev_end = PrevEnd::Arena(block_pos + block_size);
        block_size
    }

    // ---------------------------------------------------------------------------------
    // Streaming
    // ---------------------------------------------------------------------------------

    fn check_out_buffer(&self, output: &OutBuffer<'_>) -> ZResult<()> {
        if !self.out_buffer_mode_stable {
            return Ok(());
        }
        if self.stream_stage == DStreamStage::Init {
            return Ok(());
        }
        if self.expected_out_buffer == out_identity(output) {
            return Ok(());
        }
        Err(ErrorCode::DstBufferWrong)
    }

    fn is_skip_frame(&self) -> bool {
        self.stage == DStage::SkipFrame
    }

    /// C: `ZSTD_decompressContinueStream`. `out_buff` is the buffered-mode arena (taken out of
    /// `self`), `output` the user's buffer (stable mode arena).
    fn decompress_continue_stream(
        &mut self,
        out_buff: &mut [u8],
        output: &mut [u8],
        op: &mut usize,
        src: &[u8],
    ) -> ZResult<()> {
        let skip = self.is_skip_frame();
        if !self.out_buffer_mode_stable {
            let dst_size = if skip {
                0
            } else {
                self.out_buff_size - self.out_start
            };
            let start = self.out_start;
            let decoded = self.decompress_continue(out_buff, start, dst_size, src)?;
            if decoded == 0 && !skip {
                self.stream_stage = DStreamStage::Read;
            } else {
                self.out_end = self.out_start + decoded;
                self.stream_stage = DStreamStage::Flush;
            }
        } else {
            let oend = output.len();
            let dst_size = if skip { 0 } else { oend - *op };
            let decoded = self.decompress_continue(output, *op, dst_size, src)?;
            *op += decoded;
            self.stream_stage = DStreamStage::Read;
        }
        Ok(())
    }

    /// C: `ZSTD_decompressStream`.
    pub fn decompress_stream(
        &mut self,
        output: &mut OutBuffer<'_>,
        input: &mut InBuffer<'_>,
    ) -> ZResult<usize> {
        let mut out_buff = std::mem::take(&mut self.out_buff);
        let mut in_buff = std::mem::take(&mut self.in_buff);
        let r = self.decompress_stream_inner(&mut out_buff, &mut in_buff, output, input);
        self.out_buff = out_buff;
        self.in_buff = in_buff;
        r
    }

    fn decompress_stream_inner(
        &mut self,
        out_buff: &mut Vec<u8>,
        in_buff: &mut Vec<u8>,
        output: &mut OutBuffer<'_>,
        input: &mut InBuffer<'_>,
    ) -> ZResult<usize> {
        let src = input.src;
        let istart = input.pos;
        if input.pos > src.len() {
            return Err(ErrorCode::SrcSizeWrong);
        }
        if output.pos > output.dst.len() {
            return Err(ErrorCode::DstSizeTooSmall);
        }
        self.check_out_buffer(output)?;
        let iend = src.len();
        let mut ip = istart;
        let oend = output.dst.len();
        let ostart = output.pos;
        let mut op = ostart;
        let mut some_more_work = true;

        while some_more_work {
            match self.stream_stage {
                DStreamStage::Init | DStreamStage::LoadHeader => {
                    if self.stream_stage == DStreamStage::Init {
                        self.stream_stage = DStreamStage::LoadHeader;
                        self.lh_size = 0;
                        self.in_pos = 0;
                        self.out_start = 0;
                        self.out_end = 0;
                        self.hostage_byte = false;
                        self.expected_out_buffer = out_identity(output);
                    }
                    let hb = self.header_buffer;
                    let mut fp = self.f_params;
                    let h_res =
                        get_frame_header_advanced(&mut fp, &hb[..self.lh_size], self.format);
                    self.f_params = fp;
                    let h_size = h_res?;
                    if h_size != 0 {
                        let to_load = h_size - self.lh_size;
                        let remaining_input = iend - ip;
                        if to_load > remaining_input {
                            if remaining_input > 0 {
                                self.header_buffer[self.lh_size..self.lh_size + remaining_input]
                                    .copy_from_slice(&src[ip..iend]);
                                self.lh_size += remaining_input;
                            }
                            input.pos = input.src.len();
                            let hb = self.header_buffer;
                            let mut fp = self.f_params;
                            let r = get_frame_header_advanced(
                                &mut fp,
                                &hb[..self.lh_size],
                                self.format,
                            );
                            self.f_params = fp;
                            r?;
                            return Ok(frame_header_size_min(self.format).max(h_size)
                                - self.lh_size
                                + ZSTD_BLOCKHEADERSIZE);
                        }
                        self.header_buffer[self.lh_size..self.lh_size + to_load]
                            .copy_from_slice(&src[ip..ip + to_load]);
                        self.lh_size = h_size;
                        ip += to_load;
                        continue;
                    }

                    // single-pass mode opportunity
                    if self.f_params.frame_content_size != ZSTD_CONTENTSIZE_UNKNOWN
                        && self.f_params.frame_type != FrameType::Skippable
                        && ((oend - op) as u64) >= self.f_params.frame_content_size
                    {
                        let c_size = find_frame_compressed_size(&src[istart..iend]);
                        if let Ok(c_size) = c_size {
                            if c_size <= iend - istart {
                                let dd = self.get_ddict();
                                let n = self.decompress_using_ddict(
                                    &mut output.dst[op..oend],
                                    &src[istart..istart + c_size],
                                    dd.as_ref(),
                                )?;
                                ip = istart + c_size;
                                op += n;
                                self.expected = 0;
                                self.stream_stage = DStreamStage::Init;
                                some_more_work = false;
                                continue;
                            }
                        }
                    }

                    if self.out_buffer_mode_stable
                        && self.f_params.frame_type != FrameType::Skippable
                        && self.f_params.frame_content_size != ZSTD_CONTENTSIZE_UNKNOWN
                        && ((oend - op) as u64) < self.f_params.frame_content_size
                    {
                        return Err(ErrorCode::DstSizeTooSmall);
                    }

                    let dd = self.get_ddict();
                    self.decompress_begin_using_ddict(dd.as_ref())?;
                    if (read_le32(&self.header_buffer, 0) & ZSTD_MAGIC_SKIPPABLE_MASK)
                        == ZSTD_MAGIC_SKIPPABLE_START
                    {
                        self.expected = read_le32(&self.header_buffer, ZSTD_FRAMEIDSIZE) as usize;
                        self.stage = DStage::SkipFrame;
                    } else {
                        let hb = self.header_buffer;
                        self.decode_frame_header(&hb[..self.lh_size])?;
                        self.expected = ZSTD_BLOCKHEADERSIZE;
                        self.stage = DStage::DecodeBlockHeader;
                    }

                    self.f_params.window_size = self
                        .f_params
                        .window_size
                        .max(1u64 << ZSTD_WINDOWLOG_ABSOLUTEMIN);
                    if self.f_params.window_size > self.max_window_size as u64 {
                        return Err(ErrorCode::FrameParameterWindowTooLarge);
                    }

                    let needed_in = (self.f_params.block_size_max as usize).max(4);
                    let needed_out = if !self.out_buffer_mode_stable {
                        decoding_buffer_size_min(
                            self.f_params.window_size,
                            self.f_params.frame_content_size,
                        )?
                    } else {
                        0
                    };
                    // oversize tracking
                    if (self.in_buff_size + self.out_buff_size)
                        >= (needed_in + needed_out) * WORKSPACETOOLARGE_FACTOR
                    {
                        self.oversized_duration += 1;
                    } else {
                        self.oversized_duration = 0;
                    }
                    let too_small =
                        self.in_buff_size < needed_in || self.out_buff_size < needed_out;
                    let too_large = self.oversized_duration >= WORKSPACETOOLARGE_MAXDURATION;
                    if too_small || too_large {
                        in_buff.clear();
                        in_buff.resize(needed_in, 0);
                        out_buff.clear();
                        out_buff.resize(needed_out, 0);
                        self.in_buff_size = needed_in;
                        self.out_buff_size = needed_out;
                    }
                    self.stream_stage = DStreamStage::Read;
                    self.stream_read(
                        in_buff,
                        out_buff,
                        output,
                        src,
                        &mut ip,
                        iend,
                        &mut op,
                        oend,
                        &mut some_more_work,
                    )?;
                }
                DStreamStage::Read => {
                    self.stream_read(
                        in_buff,
                        out_buff,
                        output,
                        src,
                        &mut ip,
                        iend,
                        &mut op,
                        oend,
                        &mut some_more_work,
                    )?;
                }
                DStreamStage::Load => {
                    self.stream_load(
                        in_buff,
                        out_buff,
                        output,
                        src,
                        &mut ip,
                        iend,
                        &mut op,
                        &mut some_more_work,
                    )?;
                }
                DStreamStage::Flush => {
                    let to_flush = self.out_end - self.out_start;
                    let n = to_flush.min(oend - op);
                    output.dst[op..op + n]
                        .copy_from_slice(&out_buff[self.out_start..self.out_start + n]);
                    op += n;
                    self.out_start += n;
                    if n == to_flush {
                        self.stream_stage = DStreamStage::Read;
                        if (self.out_buff_size as u64) < self.f_params.frame_content_size
                            && self.out_start + self.f_params.block_size_max as usize
                                > self.out_buff_size
                        {
                            self.out_start = 0;
                            self.out_end = 0;
                        }
                        continue;
                    }
                    some_more_work = false;
                }
            }
        }

        input.pos = ip;
        output.pos = op;
        self.expected_out_buffer = (output.dst.as_ptr() as usize, output.pos, output.dst.len());

        if ip == istart && op == ostart {
            self.no_forward_progress += 1;
            if self.no_forward_progress >= NO_FORWARD_PROGRESS_MAX {
                if op == oend {
                    return Err(ErrorCode::NoForwardProgressDestFull);
                }
                if ip == iend {
                    return Err(ErrorCode::NoForwardProgressInputEmpty);
                }
            }
        } else {
            self.no_forward_progress = 0;
        }
        let mut hint = self.next_src_size_to_decompress();
        if hint == 0 {
            if self.out_end == self.out_start {
                if self.hostage_byte {
                    if input.pos >= input.src.len() {
                        self.stream_stage = DStreamStage::Read;
                        return Ok(1);
                    }
                    input.pos += 1;
                }
                return Ok(0);
            }
            if !self.hostage_byte {
                input.pos -= 1;
                self.hostage_byte = true;
            }
            return Ok(1);
        }
        if self.next_input_type() == 2 {
            hint += ZSTD_BLOCKHEADERSIZE;
        }
        hint -= self.in_pos;
        Ok(hint)
    }

    /// `case zdss_read` of `ZSTD_decompressStream`. Sets `*some_more_work` and may fall into load.
    #[allow(clippy::too_many_arguments)]
    fn stream_read(
        &mut self,
        in_buff: &mut [u8],
        out_buff: &mut [u8],
        output: &mut OutBuffer<'_>,
        src: &[u8],
        ip: &mut usize,
        iend: usize,
        op: &mut usize,
        _oend: usize,
        some_more_work: &mut bool,
    ) -> ZResult<()> {
        let needed = self.next_src_size_with_input(iend - *ip);
        if needed == 0 {
            self.stream_stage = DStreamStage::Init;
            *some_more_work = false;
            return Ok(());
        }
        if iend - *ip >= needed {
            self.decompress_continue_stream(out_buff, output.dst, op, &src[*ip..*ip + needed])?;
            *ip += needed;
            return Ok(());
        }
        if *ip == iend {
            *some_more_work = false;
            return Ok(());
        }
        self.stream_stage = DStreamStage::Load;
        self.stream_load(in_buff, out_buff, output, src, ip, iend, op, some_more_work)
    }

    /// `case zdss_load`.
    #[allow(clippy::too_many_arguments)]
    fn stream_load(
        &mut self,
        in_buff: &mut [u8],
        out_buff: &mut [u8],
        output: &mut OutBuffer<'_>,
        src: &[u8],
        ip: &mut usize,
        iend: usize,
        op: &mut usize,
        some_more_work: &mut bool,
    ) -> ZResult<()> {
        let needed = self.next_src_size_to_decompress();
        let to_load = needed - self.in_pos;
        let skip = self.is_skip_frame();
        let loaded;
        if skip {
            loaded = to_load.min(iend - *ip);
        } else {
            if to_load > self.in_buff_size - self.in_pos {
                return Err(ErrorCode::CorruptionDetected);
            }
            loaded = to_load.min(iend - *ip);
            in_buff[self.in_pos..self.in_pos + loaded].copy_from_slice(&src[*ip..*ip + loaded]);
        }
        if loaded != 0 {
            *ip += loaded;
            self.in_pos += loaded;
        }
        if loaded < to_load {
            *some_more_work = false;
            return Ok(());
        }
        self.in_pos = 0;
        // Skip frames carry no payload to stage (it can be gigabytes); `SkipFrame` ignores `src`.
        let staged: Vec<u8> = if skip {
            Vec::new()
        } else {
            in_buff[..needed].to_vec()
        };
        self.decompress_continue_stream_skipaware(out_buff, output.dst, op, &staged, needed)
    }

    fn decompress_continue_stream_skipaware(
        &mut self,
        out_buff: &mut [u8],
        output: &mut [u8],
        op: &mut usize,
        src: &[u8],
        needed: usize,
    ) -> ZResult<()> {
        if self.is_skip_frame() {
            // In the skipFrame stage `decompress_continue` ignores the payload bytes.
            self.decompress_continue_skip(out_buff, needed)
        } else {
            self.decompress_continue_stream(out_buff, output, op, src)
        }
    }

    /// Skip-frame variant of `decompress_continue_stream`: stage `SkipFrame` does not read `src`.
    fn decompress_continue_skip(&mut self, _out_buff: &mut [u8], needed: usize) -> ZResult<()> {
        if needed != self.expected {
            return Err(ErrorCode::SrcSizeWrong);
        }
        // `ZSTD_checkContinuity(dst, 0)` never changes state; processedCSize bookkeeping only.
        self.processed_csize += needed as u64;
        self.expected = 0;
        self.stage = DStage::GetFrameHeaderSize;
        // decodedSize == 0 and isSkipFrame => flush stage with an empty range
        if !self.out_buffer_mode_stable {
            self.out_end = self.out_start;
            self.stream_stage = DStreamStage::Flush;
        } else {
            self.stream_stage = DStreamStage::Read;
        }
        Ok(())
    }
}
