//! Streaming and parameter API of the compression context.
//! C: zstd_compress.c (ZSTD_CCtx_setParameter, ZSTD_compressStream2 and friends).

use super::cdict::CDict;
use super::ctx::*;
use super::dict::cparams_to_raw;
use super::params::*;
use super::window::Dtlm;
use super::{Res, ZErr};
use crate::common::buffer::{InBuffer, OutBuffer};
use crate::common::consts::*;
use std::sync::Arc;

/// C: ZSTD_ResetDirective
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetDirective {
    SessionOnly,
    Parameters,
    SessionAndParameters,
}

const BM_STABLE: i32 = 1;

/// C: ZSTD_CStreamInSize
pub fn cstream_in_size() -> usize {
    ZSTD_BLOCKSIZE_MAX
}

/// C: ZSTD_CStreamOutSize
pub fn cstream_out_size() -> usize {
    compress_bound(ZSTD_BLOCKSIZE_MAX) + ZSTD_BLOCKHEADERSIZE + 4
}

impl CCtx {
    // -----------------------------------------------------------------
    // parameters

    /// C: ZSTD_CCtx_setParameter
    pub fn set_parameter(&mut self, param: i32, value: i32) -> Res<usize> {
        if self.stream_stage != StreamStage::Init {
            if is_update_authorized(param)? {
                self.c_params_changed = true;
            } else {
                return Err(ZErr::StageWrong);
            }
        }
        set_parameter(&mut self.requested, param, value)
    }

    /// C: ZSTD_CCtx_setPledgedSrcSize
    pub fn set_pledged_src_size(&mut self, pledged_src_size: u64) -> Res<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(ZErr::StageWrong);
        }
        self.pledged_src_size_plus_one = pledged_src_size.wrapping_add(1);
        Ok(())
    }

    /// C: ZSTD_CCtx_setParametersUsingCCtxParams
    pub fn set_parameters_using_cctx_params(&mut self, params: &CCtxParams) -> Res<()> {
        if self.stream_stage != StreamStage::Init || self.cdict.is_some() {
            return Err(ZErr::StageWrong);
        }
        self.requested = params.clone();
        Ok(())
    }

    /// C: ZSTD_CCtx_reset
    pub fn reset(&mut self, directive: ResetDirective) -> Res<()> {
        if matches!(
            directive,
            ResetDirective::SessionOnly | ResetDirective::SessionAndParameters
        ) {
            self.stream_stage = StreamStage::Init;
            self.pledged_src_size_plus_one = 0;
        }
        if matches!(
            directive,
            ResetDirective::Parameters | ResetDirective::SessionAndParameters
        ) {
            if self.stream_stage != StreamStage::Init {
                return Err(ZErr::StageWrong);
            }
            self.clear_all_dicts();
            self.requested = CCtxParams::new(ZSTD_CLEVEL_DEFAULT);
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // dictionaries

    fn clear_all_dicts(&mut self) {
        self.local_dict = None;
        self.local_cdict = None;
        self.prefix_dict = None;
        self.cdict = None;
    }

    /// C: ZSTD_CCtx_loadDictionary
    pub fn load_dictionary(&mut self, dict: &[u8]) -> Res<()> {
        self.load_dictionary_advanced(dict, DictContentType::Auto)
    }

    /// C: ZSTD_CCtx_loadDictionary_advanced
    pub fn load_dictionary_advanced(
        &mut self,
        dict: &[u8],
        content_type: DictContentType,
    ) -> Res<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(ZErr::StageWrong);
        }
        self.clear_all_dicts();
        if dict.is_empty() {
            return Ok(());
        }
        self.local_dict = Some((dict.to_vec(), content_type));
        Ok(())
    }

    /// C: ZSTD_CCtx_refCDict
    pub fn ref_cdict(&mut self, cdict: Option<Arc<CDict>>) -> Res<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(ZErr::StageWrong);
        }
        self.clear_all_dicts();
        self.cdict = cdict;
        Ok(())
    }

    /// C: ZSTD_CCtx_refPrefix
    pub fn ref_prefix(&mut self, prefix: &[u8]) -> Res<()> {
        self.ref_prefix_advanced(prefix, DictContentType::RawContent)
    }

    /// C: ZSTD_CCtx_refPrefix_advanced
    pub fn ref_prefix_advanced(&mut self, prefix: &[u8], content_type: DictContentType) -> Res<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(ZErr::StageWrong);
        }
        self.clear_all_dicts();
        if !prefix.is_empty() {
            self.prefix_dict = Some((prefix.to_vec(), content_type));
        }
        Ok(())
    }

    /// C: ZSTD_initLocalDict
    fn init_local_dict(&mut self) -> Res<()> {
        if self.local_cdict.is_some() {
            return Ok(());
        }
        if let Some((d, t)) = &self.local_dict {
            let cd = Arc::new(CDict::new_advanced2(d, *t, &self.requested)?);
            self.local_cdict = Some(cd.clone());
            self.cdict = Some(cd);
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // streaming

    /// C: ZSTD_nextInputSizeHint
    fn next_input_size_hint(&self) -> usize {
        if self.applied.in_buffer_mode == BM_STABLE {
            return self.block_size - self.stable_in_not_consumed;
        }
        let hint = self.in_buff_target - self.in_buff_pos;
        if hint == 0 {
            self.block_size
        } else {
            hint
        }
    }

    /// C: ZSTD_CCtx_init_compressStream2
    fn init_compress_stream2(&mut self, end_op: EndOp, in_size: usize) -> Res<()> {
        let mut params = self.requested.clone();
        self.init_local_dict()?;
        let prefix_dict = self.prefix_dict.take();
        if let (Some(cd), None) = (&self.cdict, &self.local_cdict) {
            params.compression_level = cd.compression_level;
        }
        if end_op == EndOp::End {
            self.pledged_src_size_plus_one = in_size as u64 + 1;
        }
        let pledged = self.pledged_src_size_plus_one.wrapping_sub(1);
        let dict_size = match (&prefix_dict, &self.cdict) {
            (Some((d, _)), _) => d.len(),
            (None, Some(cd)) => cd.dict_content_size,
            _ => 0,
        };
        let mode = match &self.cdict {
            Some(cd) => {
                let tmp = resolve_params(&params, *cd.ms.cp(), params.compression_level);
                if super::ctx::should_attach_dict_pub(cd, &tmp, pledged) {
                    CParamMode::AttachDict
                } else {
                    CParamMode::NoAttachDict
                }
            }
            None => CParamMode::NoAttachDict,
        };
        let c = get_cparams_from_cctx_params(&params, pledged, dict_size, mode);
        let applied = resolve_params(&params, c, params.compression_level);
        // DEVIATION: nbWorkers > 0 runs the single-threaded encoder (valid frames, sizes may differ).
        let dict_arg = prefix_dict.as_ref().map(|(d, t)| (d.as_slice(), *t));
        self.compress_begin_internal(
            dict_arg,
            Dtlm::Fast,
            self.cdict.clone(),
            &applied,
            pledged,
            BufferedPolicy::Buffered,
        )?;
        self.in_to_compress = 0;
        self.in_buff_pos = 0;
        if self.applied.in_buffer_mode == 0 {
            self.in_buff_target = self.block_size + (self.block_size as u64 == pledged) as usize;
        } else {
            self.in_buff_target = 0;
        }
        self.out_buff_content_size = 0;
        self.out_buff_flushed_size = 0;
        self.stream_stage = StreamStage::Load;
        self.frame_ended = false;
        Ok(())
    }

    fn check_buffer_stability(&self, out: &OutBuffer<'_>, inp: &InBuffer<'_>) -> Res<()> {
        if self.applied.in_buffer_mode == BM_STABLE
            && (self.expected_in_buffer_addr != inp.src.as_ptr() as usize
                || self.expected_in_buffer_pos != inp.pos)
        {
            return Err(ZErr::StabilityConditionNotRespected);
        }
        if self.applied.out_buffer_mode == BM_STABLE
            && self.expected_out_buffer_size != out.dst.len() - out.pos
        {
            return Err(ZErr::StabilityConditionNotRespected);
        }
        Ok(())
    }

    fn set_buffer_expectations(&mut self, out: &OutBuffer<'_>, inp: &InBuffer<'_>) {
        if self.applied.in_buffer_mode == BM_STABLE {
            self.expected_in_buffer_addr = inp.src.as_ptr() as usize;
            self.expected_in_buffer_pos = inp.pos;
            self.expected_in_buffer_size = inp.src.len();
        }
        if self.applied.out_buffer_mode == BM_STABLE {
            self.expected_out_buffer_size = out.dst.len() - out.pos;
        }
    }

    /// C: ZSTD_compressStream_generic
    fn compress_stream_generic(
        &mut self,
        out: &mut OutBuffer<'_>,
        inp: &mut InBuffer<'_>,
        flush_mode: EndOp,
    ) -> Res<usize> {
        let iend = inp.src.len();
        let mut ip = inp.pos;
        let oend = out.dst.len();
        let mut op = out.pos;
        let in_stable = self.applied.in_buffer_mode == BM_STABLE;
        let out_stable = self.applied.out_buffer_mode == BM_STABLE;
        if in_stable {
            inp.pos -= self.stable_in_not_consumed;
            ip -= self.stable_in_not_consumed;
            self.stable_in_not_consumed = 0;
        }
        let mut some_more_work = true;
        while some_more_work {
            match self.stream_stage {
                StreamStage::Init => return Err(ZErr::InitMissing),
                StreamStage::Load => {
                    if flush_mode == EndOp::End
                        && ((oend - op) >= compress_bound(iend - ip) || out_stable)
                        && self.in_buff_pos == 0
                    {
                        let c_size = self.compress_end(&mut out.dst[op..], &inp.src[ip..])?;
                        ip = iend;
                        op += c_size;
                        self.frame_ended = true;
                        let _ = self.reset(ResetDirective::SessionOnly);
                        some_more_work = false;
                        break;
                    }
                    if !in_stable {
                        let to_load = self.in_buff_target - self.in_buff_pos;
                        let loaded = to_load.min(iend - ip);
                        let pos = self.in_buff_pos;
                        self.in_buff[pos..pos + loaded].copy_from_slice(&inp.src[ip..ip + loaded]);
                        self.in_buff_pos += loaded;
                        ip += loaded;
                        if flush_mode == EndOp::Continue && self.in_buff_pos < self.in_buff_target {
                            break;
                        }
                        if flush_mode == EndOp::Flush && self.in_buff_pos == self.in_to_compress {
                            break;
                        }
                    } else {
                        if flush_mode == EndOp::Continue && (iend - ip) < self.block_size {
                            self.stable_in_not_consumed = iend - ip;
                            ip = iend;
                            break;
                        }
                        if flush_mode == EndOp::Flush && ip == iend {
                            break;
                        }
                    }
                    // compress current block
                    let o_size0 = oend - op;
                    let i_size = if !in_stable {
                        self.in_buff_pos - self.in_to_compress
                    } else {
                        (iend - ip).min(self.block_size)
                    };
                    let direct = o_size0 >= compress_bound(i_size) || out_stable;
                    let mut out_tmp = if direct {
                        Vec::new()
                    } else {
                        std::mem::take(&mut self.out_buff)
                    };
                    let in_tmp = if !in_stable {
                        std::mem::take(&mut self.in_buff)
                    } else {
                        Vec::new()
                    };
                    let last_block;
                    let res: Res<usize>;
                    {
                        let dst: &mut [u8] = if direct {
                            &mut out.dst[op..]
                        } else {
                            &mut out_tmp[..self.out_buff_size]
                        };
                        if !in_stable {
                            last_block = flush_mode == EndOp::End && ip == iend;
                            let src = &in_tmp[self.in_to_compress..self.in_to_compress + i_size];
                            res = if last_block {
                                self.compress_end(dst, src)
                            } else {
                                self.compress_continue(dst, src)
                            };
                        } else {
                            last_block = flush_mode == EndOp::End && ip + i_size == iend;
                            let src = &inp.src[ip..ip + i_size];
                            res = if last_block {
                                self.compress_end(dst, src)
                            } else {
                                self.compress_continue(dst, src)
                            };
                        }
                    }
                    if !in_stable {
                        self.in_buff = in_tmp;
                    } else {
                        ip += i_size;
                    }
                    if !direct {
                        self.out_buff = out_tmp;
                    }
                    let c_size = res?;
                    self.frame_ended = last_block;
                    if !in_stable {
                        self.in_buff_target = self.in_buff_pos + self.block_size;
                        if self.in_buff_target > self.in_buff_size {
                            self.in_buff_pos = 0;
                            self.in_buff_target = self.block_size;
                        }
                        self.in_to_compress = self.in_buff_pos;
                    }
                    if direct {
                        op += c_size;
                        if self.frame_ended {
                            some_more_work = false;
                            let _ = self.reset(ResetDirective::SessionOnly);
                        }
                        break;
                    }
                    self.out_buff_content_size = c_size;
                    self.out_buff_flushed_size = 0;
                    self.stream_stage = StreamStage::Flush;
                }
                StreamStage::Flush => {
                    let to_flush = self.out_buff_content_size - self.out_buff_flushed_size;
                    let flushed = to_flush.min(oend - op);
                    if flushed > 0 {
                        let f0 = self.out_buff_flushed_size;
                        out.dst[op..op + flushed].copy_from_slice(&self.out_buff[f0..f0 + flushed]);
                        op += flushed;
                    }
                    self.out_buff_flushed_size += flushed;
                    if to_flush != flushed {
                        some_more_work = false;
                        break;
                    }
                    self.out_buff_content_size = 0;
                    self.out_buff_flushed_size = 0;
                    if self.frame_ended {
                        some_more_work = false;
                        let _ = self.reset(ResetDirective::SessionOnly);
                        break;
                    }
                    self.stream_stage = StreamStage::Load;
                }
            }
        }
        inp.pos = ip;
        out.pos = op;
        if self.frame_ended {
            return Ok(0);
        }
        Ok(self.next_input_size_hint())
    }

    /// C: ZSTD_compressStream2. Returns the minimum number of bytes left to flush.
    pub fn compress_stream2(
        &mut self,
        out: &mut OutBuffer<'_>,
        inp: &mut InBuffer<'_>,
        end_op: EndOp,
    ) -> Res<usize> {
        if out.pos > out.dst.len() {
            return Err(ZErr::DstSizeTooSmall);
        }
        if inp.pos > inp.src.len() {
            return Err(ZErr::SrcSizeWrong);
        }
        if self.stream_stage == StreamStage::Init {
            let input_size = inp.src.len() - inp.pos;
            let total_input_size = input_size + self.stable_in_not_consumed;
            if self.requested.in_buffer_mode == BM_STABLE
                && end_op == EndOp::Continue
                && total_input_size < ZSTD_BLOCKSIZE_MAX
            {
                if self.stable_in_not_consumed != 0 {
                    if inp.src.as_ptr() as usize != self.expected_in_buffer_addr {
                        return Err(ZErr::StabilityConditionNotRespected);
                    }
                    if inp.pos != self.expected_in_buffer_size {
                        return Err(ZErr::StabilityConditionNotRespected);
                    }
                }
                inp.pos = inp.src.len();
                self.expected_in_buffer_addr = inp.src.as_ptr() as usize;
                self.expected_in_buffer_size = inp.src.len();
                self.expected_in_buffer_pos = inp.pos;
                self.stable_in_not_consumed += input_size;
                return Ok(if self.requested.format == FormatE::Zstd1 {
                    5
                } else {
                    1
                });
            }
            self.init_compress_stream2(end_op, total_input_size)?;
            self.set_buffer_expectations(out, inp);
        }
        self.check_buffer_stability(out, inp)?;
        self.compress_stream_generic(out, inp, end_op)?;
        self.set_buffer_expectations(out, inp);
        Ok(self.out_buff_content_size - self.out_buff_flushed_size)
    }

    /// C: ZSTD_compress2
    pub fn compress2(&mut self, dst: &mut [u8], src: &[u8]) -> Res<usize> {
        let orig_in = self.requested.in_buffer_mode;
        let orig_out = self.requested.out_buffer_mode;
        let _ = self.reset(ResetDirective::SessionOnly);
        self.requested.in_buffer_mode = BM_STABLE;
        self.requested.out_buffer_mode = BM_STABLE;
        let mut out = OutBuffer::new(dst);
        let mut inp = InBuffer::new(src);
        let r = self.compress_stream2(&mut out, &mut inp, EndOp::End);
        self.requested.in_buffer_mode = orig_in;
        self.requested.out_buffer_mode = orig_out;
        let result = r?;
        if result != 0 {
            return Err(ZErr::DstSizeTooSmall);
        }
        Ok(out.pos)
    }

    /// C: ZSTD_compressStream (returns the next input size hint)
    pub fn compress_stream(
        &mut self,
        out: &mut OutBuffer<'_>,
        inp: &mut InBuffer<'_>,
    ) -> Res<usize> {
        self.compress_stream2(out, inp, EndOp::Continue)?;
        Ok(self.next_input_size_hint())
    }

    /// C: ZSTD_flushStream
    pub fn flush_stream(&mut self, out: &mut OutBuffer<'_>) -> Res<usize> {
        let mut inp = InBuffer::new(&[]);
        self.compress_stream2(out, &mut inp, EndOp::Flush)
    }

    /// C: ZSTD_endStream
    pub fn end_stream(&mut self, out: &mut OutBuffer<'_>) -> Res<usize> {
        let mut inp = InBuffer::new(&[]);
        let remaining = self.compress_stream2(out, &mut inp, EndOp::End)?;
        let last_block_size = if self.frame_ended {
            0
        } else {
            ZSTD_BLOCKHEADERSIZE
        };
        let checksum_size = if self.frame_ended {
            0
        } else {
            self.applied.f_params.checksum_flag as usize * 4
        };
        Ok(remaining + last_block_size + checksum_size)
    }

    /// C: ZSTD_initCStream
    pub fn init_cstream(&mut self, level: i32) -> Res<()> {
        self.reset(ResetDirective::SessionOnly)?;
        self.ref_cdict(None)?;
        self.set_parameter(C_COMPRESSION_LEVEL, level)?;
        Ok(())
    }

    /// C: ZSTD_CCtx_setCParams
    pub fn set_cparams(&mut self, c: &CParams) -> Res<()> {
        check_cparams(c)?;
        let raw = cparams_to_raw(c);
        self.set_parameter(C_WINDOW_LOG, raw.window_log as i32)?;
        self.set_parameter(C_CHAIN_LOG, raw.chain_log as i32)?;
        self.set_parameter(C_HASH_LOG, raw.hash_log as i32)?;
        self.set_parameter(C_SEARCH_LOG, raw.search_log as i32)?;
        self.set_parameter(C_MIN_MATCH, raw.min_match as i32)?;
        self.set_parameter(C_TARGET_LENGTH, raw.target_length as i32)?;
        self.set_parameter(C_STRATEGY, raw.strategy as i32)?;
        Ok(())
    }
}
