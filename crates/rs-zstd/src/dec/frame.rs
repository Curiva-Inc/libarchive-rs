//! Frame-level decoding (C: lib/decompress/zstd_decompress.c, non-streaming part).

use std::sync::Arc;

use super::block::{get_cblock_size, BlockProperties};
use super::ctx::*;
use super::ddict::DDict;
use crate::common::consts::*;
use crate::common::error::{ErrorCode, ZResult};
use crate::common::frame::{Format, FrameHeader, FrameType};
use crate::common::mem::{read_le16, read_le32, read_le64};

/// C: `ZSTD_FRAMEHEADERSIZE_PREFIX(format)` / `ZSTD_startingInputLength`.
pub fn starting_input_length(format: Format) -> usize {
    if format == Format::Zstd1 {
        ZSTD_FRAMEHEADERSIZE_PREFIX_ZSTD1
    } else {
        1
    }
}

/// C: `ZSTD_FRAMEHEADERSIZE_MIN(format)`.
pub fn frame_header_size_min(format: Format) -> usize {
    if format == Format::Zstd1 {
        ZSTD_FRAMEHEADERSIZE_MIN_ZSTD1
    } else {
        2
    }
}

/// C: `ZSTD_isFrame`.
pub fn is_frame(buf: &[u8]) -> bool {
    if buf.len() < ZSTD_FRAMEIDSIZE {
        return false;
    }
    let magic = read_le32(buf, 0);
    magic == ZSTD_MAGICNUMBER || (magic & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START
}

/// C: `ZSTD_isSkippableFrame`.
pub fn is_skippable_frame(buf: &[u8]) -> bool {
    if buf.len() < ZSTD_FRAMEIDSIZE {
        return false;
    }
    (read_le32(buf, 0) & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START
}

/// C: `ZSTD_frameHeaderSize_internal`. `src` must be at least `starting_input_length` long.
pub fn frame_header_size_internal(src: &[u8], format: Format) -> ZResult<usize> {
    let min_input = starting_input_length(format);
    if src.len() < min_input {
        return Err(ErrorCode::SrcSizeWrong);
    }
    let fhd = src[min_input - 1];
    let dict_id = (fhd & 3) as usize;
    let single_segment = ((fhd >> 5) & 1) as usize;
    let fcs_id = (fhd >> 6) as usize;
    Ok(min_input
        + usize::from(single_segment == 0)
        + ZSTD_DID_FIELD_SIZE[dict_id]
        + ZSTD_FCS_FIELD_SIZE[fcs_id]
        + usize::from(single_segment != 0 && fcs_id == 0))
}

/// C: `ZSTD_frameHeaderSize` (standard format).
pub fn frame_header_size(src: &[u8]) -> ZResult<usize> {
    frame_header_size_internal(src, Format::Zstd1)
}

/// C: `ZSTD_getFrameHeader_advanced`. `Ok(0)`: `zfh` filled. `Ok(n)`: need `n` bytes of input.
pub fn get_frame_header_advanced(
    zfh: &mut FrameHeader,
    src: &[u8],
    format: Format,
) -> ZResult<usize> {
    let src_size = src.len();
    let min_input = starting_input_length(format);
    if src_size < min_input {
        if src_size > 0 && format != Format::Zstd1Magicless {
            let to_copy = src_size.min(4);
            let mut hbuf = ZSTD_MAGICNUMBER.to_le_bytes();
            hbuf[..to_copy].copy_from_slice(&src[..to_copy]);
            if u32::from_le_bytes(hbuf) != ZSTD_MAGICNUMBER {
                let mut hbuf = ZSTD_MAGIC_SKIPPABLE_START.to_le_bytes();
                hbuf[..to_copy].copy_from_slice(&src[..to_copy]);
                if (u32::from_le_bytes(hbuf) & ZSTD_MAGIC_SKIPPABLE_MASK)
                    != ZSTD_MAGIC_SKIPPABLE_START
                {
                    return Err(ErrorCode::PrefixUnknown);
                }
            }
        }
        return Ok(min_input);
    }

    *zfh = FrameHeader::default();
    if format != Format::Zstd1Magicless && read_le32(src, 0) != ZSTD_MAGICNUMBER {
        if (read_le32(src, 0) & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START {
            if src_size < ZSTD_SKIPPABLEHEADERSIZE {
                return Ok(ZSTD_SKIPPABLEHEADERSIZE);
            }
            *zfh = FrameHeader::default();
            zfh.frame_content_size = u64::from(read_le32(src, ZSTD_FRAMEIDSIZE));
            zfh.frame_type = FrameType::Skippable;
            return Ok(0);
        }
        return Err(ErrorCode::PrefixUnknown);
    }

    let fhsize = frame_header_size_internal(src, format)?;
    if src_size < fhsize {
        return Ok(fhsize);
    }
    zfh.header_size = fhsize as u32;

    let fhd = src[min_input - 1];
    let mut pos = min_input;
    let dict_id_size_code = fhd & 3;
    let checksum_flag = (fhd >> 2) & 1;
    let single_segment = (fhd >> 5) & 1;
    let fcs_id = fhd >> 6;
    let mut window_size = 0u64;
    let mut dict_id = 0u32;
    let mut frame_content_size = ZSTD_CONTENTSIZE_UNKNOWN;
    if (fhd & 0x08) != 0 {
        return Err(ErrorCode::FrameParameterUnsupported);
    }
    if single_segment == 0 {
        let wl_byte = src[pos];
        pos += 1;
        let window_log = u32::from(wl_byte >> 3) + ZSTD_WINDOWLOG_ABSOLUTEMIN;
        if window_log > ZSTD_WINDOWLOG_MAX {
            return Err(ErrorCode::FrameParameterWindowTooLarge);
        }
        window_size = 1u64 << window_log;
        window_size += (window_size >> 3) * u64::from(wl_byte & 7);
    }
    match dict_id_size_code {
        1 => {
            dict_id = u32::from(src[pos]);
            pos += 1;
        }
        2 => {
            dict_id = u32::from(read_le16(src, pos));
            pos += 2;
        }
        3 => {
            dict_id = read_le32(src, pos);
            pos += 4;
        }
        _ => {}
    }
    match fcs_id {
        0 => {
            if single_segment != 0 {
                frame_content_size = u64::from(src[pos]);
            }
        }
        1 => frame_content_size = u64::from(read_le16(src, pos)) + 256,
        2 => frame_content_size = u64::from(read_le32(src, pos)),
        _ => frame_content_size = read_le64(src, pos),
    }
    if single_segment != 0 {
        window_size = frame_content_size;
    }
    zfh.frame_type = FrameType::Frame;
    zfh.frame_content_size = frame_content_size;
    zfh.window_size = window_size;
    zfh.block_size_max = window_size.min(ZSTD_BLOCKSIZE_MAX as u64) as u32;
    zfh.dict_id = dict_id;
    zfh.checksum_flag = checksum_flag != 0;
    Ok(0)
}

/// C: `ZSTD_getFrameHeader`.
pub fn get_frame_header(zfh: &mut FrameHeader, src: &[u8]) -> ZResult<usize> {
    get_frame_header_advanced(zfh, src, Format::Zstd1)
}

/// C: `ZSTD_getFrameContentSize`. Returns `ZSTD_CONTENTSIZE_ERROR` / `_UNKNOWN` like C.
pub fn get_frame_content_size(src: &[u8]) -> u64 {
    let mut zfh = FrameHeader::default();
    match get_frame_header(&mut zfh, src) {
        Ok(0) => {}
        _ => return ZSTD_CONTENTSIZE_ERROR,
    }
    if zfh.frame_type == FrameType::Skippable {
        0
    } else {
        zfh.frame_content_size
    }
}

/// C: `ZSTD_getDecompressedSize`.
pub fn get_decompressed_size(src: &[u8]) -> u64 {
    let r = get_frame_content_size(src);
    if r >= ZSTD_CONTENTSIZE_ERROR {
        0
    } else {
        r
    }
}

/// C: `readSkippableFrameSize`.
fn read_skippable_frame_size(src: &[u8]) -> ZResult<usize> {
    if src.len() < ZSTD_SKIPPABLEHEADERSIZE {
        return Err(ErrorCode::SrcSizeWrong);
    }
    let size_u32 = read_le32(src, ZSTD_FRAMEIDSIZE);
    if size_u32.wrapping_add(ZSTD_SKIPPABLEHEADERSIZE as u32) < size_u32 {
        return Err(ErrorCode::FrameParameterUnsupported);
    }
    let skippable_size = ZSTD_SKIPPABLEHEADERSIZE + size_u32 as usize;
    if skippable_size > src.len() {
        return Err(ErrorCode::SrcSizeWrong);
    }
    Ok(skippable_size)
}

/// C: `ZSTD_readSkippableFrame`. Returns (content size written, magic variant).
pub fn read_skippable_frame(dst: &mut [u8], src: &[u8]) -> ZResult<(usize, u32)> {
    if src.len() < ZSTD_SKIPPABLEHEADERSIZE {
        return Err(ErrorCode::SrcSizeWrong);
    }
    let magic = read_le32(src, 0);
    let sfs = read_skippable_frame_size(src);
    if !is_skippable_frame(src) {
        return Err(ErrorCode::FrameParameterUnsupported);
    }
    // C keeps an error code in `skippableFrameSize`; it then trips `> srcSize` below.
    let skippable_frame_size = match sfs {
        Ok(v) => v,
        Err(_) => return Err(ErrorCode::SrcSizeWrong),
    };
    let content = skippable_frame_size - ZSTD_SKIPPABLEHEADERSIZE;
    if skippable_frame_size < ZSTD_SKIPPABLEHEADERSIZE || skippable_frame_size > src.len() {
        return Err(ErrorCode::SrcSizeWrong);
    }
    if content > dst.len() {
        return Err(ErrorCode::DstSizeTooSmall);
    }
    dst[..content]
        .copy_from_slice(&src[ZSTD_SKIPPABLEHEADERSIZE..ZSTD_SKIPPABLEHEADERSIZE + content]);
    Ok((content, magic.wrapping_sub(ZSTD_MAGIC_SKIPPABLE_START)))
}

/// C: `ZSTD_frameSizeInfo`.
#[derive(Clone, Copy, Debug)]
pub struct FrameSizeInfo {
    pub compressed_size: ZResult<usize>,
    pub decompressed_bound: u64,
    pub nb_blocks: usize,
}

fn error_frame_size_info(e: ErrorCode) -> FrameSizeInfo {
    FrameSizeInfo {
        compressed_size: Err(e),
        decompressed_bound: ZSTD_CONTENTSIZE_ERROR,
        nb_blocks: 0,
    }
}

/// C: `ZSTD_findFrameSizeInfo`.
pub fn find_frame_size_info(src: &[u8]) -> FrameSizeInfo {
    let src_size = src.len();
    if src_size >= ZSTD_SKIPPABLEHEADERSIZE
        && (read_le32(src, 0) & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START
    {
        return FrameSizeInfo {
            compressed_size: read_skippable_frame_size(src),
            decompressed_bound: 0,
            nb_blocks: 0,
        };
    }
    let mut zfh = FrameHeader::default();
    match get_frame_header(&mut zfh, src) {
        Err(e) => return error_frame_size_info(e),
        Ok(r) if r > 0 => return error_frame_size_info(ErrorCode::SrcSizeWrong),
        Ok(_) => {}
    }
    let mut ip = zfh.header_size as usize;
    let mut remaining = src_size - ip;
    let mut nb_blocks = 0usize;
    loop {
        let (c_block_size, bp) = match get_cblock_size(&src[ip..]) {
            Ok(v) => v,
            Err(e) => return error_frame_size_info(e),
        };
        if ZSTD_BLOCKHEADERSIZE + c_block_size > remaining {
            return error_frame_size_info(ErrorCode::SrcSizeWrong);
        }
        ip += ZSTD_BLOCKHEADERSIZE + c_block_size;
        remaining -= ZSTD_BLOCKHEADERSIZE + c_block_size;
        nb_blocks += 1;
        if bp.last_block {
            break;
        }
    }
    if zfh.checksum_flag {
        if remaining < 4 {
            return error_frame_size_info(ErrorCode::SrcSizeWrong);
        }
        ip += 4;
    }
    FrameSizeInfo {
        compressed_size: Ok(ip),
        decompressed_bound: if zfh.frame_content_size != ZSTD_CONTENTSIZE_UNKNOWN {
            zfh.frame_content_size
        } else {
            (nb_blocks as u64).wrapping_mul(u64::from(zfh.block_size_max))
        },
        nb_blocks,
    }
}

/// C: `ZSTD_findFrameCompressedSize`.
pub fn find_frame_compressed_size(src: &[u8]) -> ZResult<usize> {
    find_frame_size_info(src).compressed_size
}

/// C: `ZSTD_decompressBound`.
pub fn decompress_bound(mut src: &[u8]) -> u64 {
    let mut bound = 0u64;
    while !src.is_empty() {
        let info = find_frame_size_info(src);
        let c = match info.compressed_size {
            Ok(c) => c,
            Err(_) => return ZSTD_CONTENTSIZE_ERROR,
        };
        if info.decompressed_bound == ZSTD_CONTENTSIZE_ERROR {
            return ZSTD_CONTENTSIZE_ERROR;
        }
        src = &src[c..];
        bound = bound.wrapping_add(info.decompressed_bound);
    }
    bound
}

/// C: `ZSTD_findDecompressedSize`.
pub fn find_decompressed_size(mut src: &[u8]) -> u64 {
    let mut total = 0u64;
    while src.len() >= starting_input_length(Format::Zstd1) {
        let magic = read_le32(src, 0);
        if (magic & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START {
            match read_skippable_frame_size(src) {
                Ok(s) => {
                    src = &src[s..];
                    continue;
                }
                Err(_) => return ZSTD_CONTENTSIZE_ERROR,
            }
        }
        let fcs = get_frame_content_size(src);
        if fcs >= ZSTD_CONTENTSIZE_ERROR {
            return fcs;
        }
        if total.wrapping_add(fcs) < total {
            return ZSTD_CONTENTSIZE_ERROR;
        }
        total += fcs;
        match find_frame_compressed_size(src) {
            Ok(s) => src = &src[s..],
            Err(_) => return ZSTD_CONTENTSIZE_ERROR,
        }
    }
    if !src.is_empty() {
        return ZSTD_CONTENTSIZE_ERROR;
    }
    total
}

/// C: `ZSTD_getDictID_fromDict`.
pub fn get_dict_id_from_dict(dict: &[u8]) -> u32 {
    if dict.len() < 8 || read_le32(dict, 0) != ZSTD_MAGIC_DICTIONARY {
        return 0;
    }
    read_le32(dict, ZSTD_FRAMEIDSIZE)
}

/// C: `ZSTD_getDictID_fromFrame`.
pub fn get_dict_id_from_frame(src: &[u8]) -> u32 {
    let mut zfh = FrameHeader::default();
    match get_frame_header(&mut zfh, src) {
        Err(_) => 0,
        Ok(_) => zfh.dict_id,
    }
}

/// C: `ZSTD_copyRawBlock`.
pub(crate) fn copy_raw_block(dst: &mut [u8], src: &[u8]) -> ZResult<usize> {
    if src.len() > dst.len() {
        return Err(ErrorCode::DstSizeTooSmall);
    }
    dst[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

/// C: `ZSTD_setRleBlock`.
pub(crate) fn set_rle_block(dst: &mut [u8], b: u8, regen: usize) -> ZResult<usize> {
    if regen > dst.len() {
        return Err(ErrorCode::DstSizeTooSmall);
    }
    for x in dst[..regen].iter_mut() {
        *x = b;
    }
    Ok(regen)
}

/// Where a dictionary handed to `decompress_begin_using_*` comes from.
pub enum DictRef<'a> {
    None,
    Raw(&'a Arc<Vec<u8>>),
    DDict(&'a Arc<DDict>),
}

impl DCtx {
    /// C: `ZSTD_checkContinuity`.
    pub(crate) fn check_continuity(&mut self, dst_pos: usize, dst_size: usize) {
        if dst_size > 0 && self.prev_end != PrevEnd::Arena(dst_pos) {
            let (ext_src, ext_len, tok) = match self.prev_end {
                PrevEnd::Null => (ExtSrc::None, 0, 0),
                PrevEnd::DictEnd => (
                    ExtSrc::Dict,
                    self.dict_content.len() - self.dict_content_start,
                    self.dict_end_tok,
                ),
                PrevEnd::Arena(e) => (ExtSrc::Arena(self.prefix_start), e - self.prefix_start, 0),
            };
            self.ext_src = ext_src;
            self.ext_len = ext_len;
            // `dctx->dictEnd = previousDstEnd`; only a dictionary end can ever equal a DDict end.
            self.dict_end_tok = if self.prev_end == PrevEnd::DictEnd {
                tok
            } else {
                0
            };
            self.prefix_start = dst_pos;
            self.prev_end = PrevEnd::Arena(dst_pos);
        }
    }

    /// C: `ZSTD_decompressBegin`.
    pub fn decompress_begin(&mut self) {
        self.expected = starting_input_length(self.format);
        self.stage = DStage::GetFrameHeaderSize;
        self.processed_csize = 0;
        self.decoded_size = 0;
        self.prev_end = PrevEnd::Null;
        self.prefix_start = 0;
        self.ext_src = ExtSrc::None;
        self.ext_len = 0;
        self.dict_end_tok = 0;
        self.lit_entropy = false;
        self.fse_entropy = false;
        self.dict_id = 0;
        self.b_type = BlockType::Reserved;
        self.entropy.rep = REP_START_VALUE;
        self.ll_sel = TblSel::Entropy;
        self.ml_sel = TblSel::Entropy;
        self.of_sel = TblSel::Entropy;
        self.huf_in_ddict = false;
        self.tables_ddict = None;
        self.dict_content = Arc::new(Vec::new());
        self.dict_content_start = 0;
    }

    /// C: `ZSTD_refDictContent`.
    fn ref_dict_content(&mut self, content: &Arc<Vec<u8>>, start: usize) {
        self.dict_content = content.clone();
        self.dict_content_start = start;
        self.dict_end_tok = 0;
        self.prev_end = PrevEnd::DictEnd;
    }

    /// C: `ZSTD_decompress_insertDictionary`.
    fn insert_dictionary(&mut self, dict: &Arc<Vec<u8>>) -> ZResult<()> {
        if dict.len() < 8 || read_le32(dict, 0) != ZSTD_MAGIC_DICTIONARY {
            self.ref_dict_content(dict, 0);
            return Ok(());
        }
        self.dict_id = read_le32(dict, ZSTD_FRAMEIDSIZE);
        let e_size =
            load_d_entropy(&mut self.entropy, dict).map_err(|_| ErrorCode::DictionaryCorrupted)?;
        self.lit_entropy = true;
        self.fse_entropy = true;
        self.ref_dict_content(dict, e_size);
        Ok(())
    }

    /// C: `ZSTD_decompressBegin_usingDict`.
    pub fn decompress_begin_using_dict(&mut self, dict: Option<&Arc<Vec<u8>>>) -> ZResult<()> {
        self.decompress_begin();
        if let Some(d) = dict {
            if !d.is_empty() {
                self.insert_dictionary(d)
                    .map_err(|_| ErrorCode::DictionaryCorrupted)?;
            }
        }
        Ok(())
    }

    /// C: `ZSTD_decompressBegin_usingDDict`.
    pub fn decompress_begin_using_ddict(&mut self, ddict: Option<&Arc<DDict>>) -> ZResult<()> {
        if let Some(dd) = ddict {
            self.ddict_is_cold = self.dict_end_tok != ddict_end_token(dd);
        }
        self.decompress_begin();
        if let Some(dd) = ddict {
            self.copy_ddict_parameters(dd);
        }
        Ok(())
    }

    /// C: `ZSTD_copyDDictParameters`.
    fn copy_ddict_parameters(&mut self, dd: &Arc<DDict>) {
        self.dict_id = dd.dict_id;
        self.dict_content = dd.content.clone();
        self.dict_content_start = 0;
        self.dict_end_tok = ddict_end_token(dd);
        self.prev_end = PrevEnd::DictEnd;
        if dd.entropy_present {
            self.lit_entropy = true;
            self.fse_entropy = true;
            self.ll_sel = TblSel::DDict;
            self.ml_sel = TblSel::DDict;
            self.of_sel = TblSel::DDict;
            self.huf_in_ddict = true;
            self.tables_ddict = Some(dd.clone());
            self.entropy.rep = dd.entropy.rep;
        } else {
            self.lit_entropy = false;
            self.fse_entropy = false;
        }
    }

    /// C: `ZSTD_decodeFrameHeader`.
    pub(crate) fn decode_frame_header(&mut self, src: &[u8]) -> ZResult<()> {
        let mut fp = self.f_params;
        let result = get_frame_header_advanced(&mut fp, src, self.format);
        self.f_params = fp;
        let result = result?;
        if result > 0 {
            return Err(ErrorCode::SrcSizeWrong);
        }
        if self.f_params.dict_id != 0 && self.dict_id != self.f_params.dict_id {
            return Err(ErrorCode::DictionaryWrong);
        }
        self.validate_checksum = self.f_params.checksum_flag && !self.force_ignore_checksum;
        if self.validate_checksum {
            self.xxh.reset(0);
        }
        self.processed_csize += src.len() as u64;
        Ok(())
    }

    /// C: `ZSTD_decompressFrame`. Decodes one frame from `src[*src_pos..]` into
    /// `dst[*dst_pos..]`; advances both positions, returns decoded size.
    fn decompress_frame(
        &mut self,
        dst: &mut [u8],
        dst_pos: usize,
        src: &[u8],
        src_pos: &mut usize,
    ) -> ZResult<usize> {
        let mut ip = *src_pos;
        let oend = dst.len();
        let mut op = dst_pos;
        let ostart = dst_pos;
        let mut remaining = src.len() - ip;

        if remaining < frame_header_size_min(self.format) + ZSTD_BLOCKHEADERSIZE {
            return Err(ErrorCode::SrcSizeWrong);
        }
        {
            let prefix = starting_input_length(self.format);
            let fhs = frame_header_size_internal(&src[ip..ip + prefix], self.format)?;
            if remaining < fhs + ZSTD_BLOCKHEADERSIZE {
                return Err(ErrorCode::SrcSizeWrong);
            }
            self.decode_frame_header(&src[ip..ip + fhs])?;
            ip += fhs;
            remaining -= fhs;
        }

        loop {
            let (c_block_size, bp): (usize, BlockProperties) =
                get_cblock_size(&src[ip..ip + remaining])?;
            ip += ZSTD_BLOCKHEADERSIZE;
            remaining -= ZSTD_BLOCKHEADERSIZE;
            if c_block_size > remaining {
                return Err(ErrorCode::SrcSizeWrong);
            }
            let decoded = match bp.block_type {
                BlockType::Compressed => self.decompress_block_internal(
                    dst,
                    op,
                    oend - op,
                    &src[ip..ip + c_block_size],
                    true,
                    false,
                )?,
                BlockType::Raw => copy_raw_block(&mut dst[op..oend], &src[ip..ip + c_block_size])?,
                BlockType::Rle => {
                    set_rle_block(&mut dst[op..oend], src[ip], bp.orig_size as usize)?
                }
                BlockType::Reserved => return Err(ErrorCode::CorruptionDetected),
            };
            if self.validate_checksum {
                self.xxh.update(&dst[op..op + decoded]);
            }
            op += decoded;
            ip += c_block_size;
            remaining -= c_block_size;
            if bp.last_block {
                break;
            }
        }

        if self.f_params.frame_content_size != ZSTD_CONTENTSIZE_UNKNOWN
            && (op - ostart) as u64 != self.f_params.frame_content_size
        {
            return Err(ErrorCode::CorruptionDetected);
        }
        if self.f_params.checksum_flag {
            if remaining < 4 {
                return Err(ErrorCode::ChecksumWrong);
            }
            if !self.force_ignore_checksum {
                let calc = self.xxh.digest() as u32;
                let read = read_le32(src, ip);
                if read != calc {
                    return Err(ErrorCode::ChecksumWrong);
                }
            }
            ip += 4;
        }
        *src_pos = ip;
        Ok(op - ostart)
    }

    /// C: `ZSTD_decompressMultiFrame`.
    pub(crate) fn decompress_multi_frame(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dict: Option<&Arc<Vec<u8>>>,
        ddict: Option<&Arc<DDict>>,
    ) -> ZResult<usize> {
        let mut dst_pos = 0usize;
        let mut src_pos = 0usize;
        let mut more_than_1_frame = false;
        while src.len() - src_pos >= starting_input_length(self.format) {
            let rest = &src[src_pos..];
            if rest.len() >= 4 {
                let magic = read_le32(rest, 0);
                if (magic & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START {
                    let s = read_skippable_frame_size(rest)?;
                    src_pos += s;
                    continue;
                }
            }
            if let Some(dd) = ddict {
                self.decompress_begin_using_ddict(Some(dd))?;
            } else {
                self.decompress_begin_using_dict(dict)?;
            }
            self.check_continuity(dst_pos, dst.len() - dst_pos);
            match self.decompress_frame(dst, dst_pos, src, &mut src_pos) {
                Err(ErrorCode::PrefixUnknown) if more_than_1_frame => {
                    return Err(ErrorCode::SrcSizeWrong);
                }
                Err(e) => return Err(e),
                Ok(res) => dst_pos += res,
            }
            more_than_1_frame = true;
        }
        if src.len() - src_pos != 0 {
            return Err(ErrorCode::SrcSizeWrong);
        }
        Ok(dst_pos)
    }

    /// C: `ZSTD_getDDict`.
    pub(crate) fn get_ddict(&mut self) -> Option<Arc<DDict>> {
        match self.dict_uses {
            DictUses::DontUse => {
                self.clear_dict();
                None
            }
            DictUses::Indefinitely => self.ddict.clone(),
            DictUses::Once => {
                self.dict_uses = DictUses::DontUse;
                self.ddict.clone()
            }
        }
    }

    /// C: `ZSTD_clearDict`.
    pub(crate) fn clear_dict(&mut self) {
        self.ddict = None;
        self.dict_uses = DictUses::DontUse;
    }

    /// C: `ZSTD_decompress_usingDict`.
    pub fn decompress_using_dict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dict: &[u8],
    ) -> ZResult<usize> {
        let d = Arc::new(dict.to_vec());
        self.decompress_multi_frame(dst, src, Some(&d), None)
    }

    /// C: `ZSTD_decompress_usingDDict`.
    pub fn decompress_using_ddict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        ddict: Option<&Arc<DDict>>,
    ) -> ZResult<usize> {
        self.decompress_multi_frame(dst, src, None, ddict)
    }

    /// C: `ZSTD_decompressDCtx`.
    pub fn decompress_dctx(&mut self, dst: &mut [u8], src: &[u8]) -> ZResult<usize> {
        let dd = self.get_ddict();
        self.decompress_using_ddict(dst, src, dd.as_ref())
    }
}

/// Identity token for the end of a DDict's content (C compares `dctx->dictEnd` to the pointer).
pub(crate) fn ddict_end_token(dd: &Arc<DDict>) -> u64 {
    (Arc::as_ptr(&dd.content) as usize as u64).wrapping_add(dd.content.len() as u64) | 1
}

/// C: `ZSTD_decompress`.
pub fn decompress(dst: &mut [u8], src: &[u8]) -> ZResult<usize> {
    let mut d = DCtx::new();
    d.decompress_dctx(dst, src)
}
