//! Block decoding (C: lib/decompress/zstd_decompress_block.c).
//!
//! The C code decodes directly into the caller's buffer, possibly parking the literals inside it.
//! Here literals live in `DCtx::lit`; where the C layout is observable (the `oend` limit when the
//! literals sit in `dst`, the split-literal catch-up check) it is emulated with virtual positions.

use super::ctx::*;
use super::huf;
use crate::common::bitstream::{BitDStream, BitDStreamStatus};
use crate::common::consts::*;
use crate::common::error::{ErrorCode, ZResult};
use crate::common::fse::read_ncount;
use crate::common::mem::{read_le16, read_le32};

/// C: `blockProperties_t`.
#[derive(Clone, Copy, Debug)]
pub struct BlockProperties {
    pub block_type: BlockType,
    pub last_block: bool,
    pub orig_size: u32,
}

/// C: `ZSTD_getcBlockSize`.
pub fn get_cblock_size(src: &[u8]) -> ZResult<(usize, BlockProperties)> {
    if src.len() < ZSTD_BLOCKHEADERSIZE {
        return Err(ErrorCode::SrcSizeWrong);
    }
    let hdr = u32::from(src[0]) | (u32::from(src[1]) << 8) | (u32::from(src[2]) << 16);
    let c_size = hdr >> 3;
    let block_type = match (hdr >> 1) & 3 {
        0 => BlockType::Raw,
        1 => BlockType::Rle,
        2 => BlockType::Compressed,
        _ => BlockType::Reserved,
    };
    let bp = BlockProperties {
        block_type,
        last_block: (hdr & 1) != 0,
        orig_size: c_size,
    };
    if block_type == BlockType::Rle {
        return Ok((1, bp));
    }
    if block_type == BlockType::Reserved {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok((c_size as usize, bp))
}

/// Per-sequence values (C: `seq_t`).
#[derive(Clone, Copy, Default, Debug)]
struct Seq {
    lit_length: usize,
    match_length: usize,
    offset: usize,
}

/// History description handed to the sequence executors.
pub(crate) struct Hist<'a> {
    pub prefix_start: usize,
    pub ext_src: ExtSrc,
    pub ext_len: usize,
    pub dict: &'a [u8],
}

/// Split-literal emulation: `lit[0]` lives at arena position `lit_base`.
#[derive(Clone, Copy)]
struct SplitView {
    lit_base: usize,
}

/// C: `ZSTD_execSequence*` (the checked "End" variants; the fast variants have identical effects
/// whenever they are selected).
#[allow(clippy::too_many_arguments)]
fn exec_sequence(
    arena: &mut [u8],
    op: usize,
    oend: usize,
    seq: &Seq,
    lit: &[u8],
    lit_ptr: &mut usize,
    lit_limit: usize,
    h: &Hist<'_>,
    split: Option<SplitView>,
) -> ZResult<usize> {
    let o_lit_end = op + seq.lit_length;
    let sequence_length = seq.lit_length + seq.match_length;
    let i_lit_end = *lit_ptr + seq.lit_length;

    if let Some(sv) = split {
        // Select the checked path exactly when the C code would.
        let lit_virt = (sv.lit_base + *lit_ptr) as isize;
        let o_match_end = (op + sequence_length) as isize;
        let oend_w = lit_virt + seq.lit_length as isize - WILDCOPY_OVERLENGTH as isize;
        if i_lit_end > lit_limit || o_match_end > oend_w {
            if sequence_length > oend - op {
                return Err(ErrorCode::DstSizeTooSmall);
            }
            if seq.lit_length > lit_limit - *lit_ptr {
                return Err(ErrorCode::CorruptionDetected);
            }
            let op_i = op as isize;
            if op_i > lit_virt && op_i < lit_virt + seq.lit_length as isize {
                return Err(ErrorCode::DstSizeTooSmall);
            }
        }
    } else {
        if sequence_length > oend - op {
            return Err(ErrorCode::DstSizeTooSmall);
        }
        if seq.lit_length > lit_limit - *lit_ptr {
            return Err(ErrorCode::CorruptionDetected);
        }
    }

    // copy literals
    arena[op..o_lit_end].copy_from_slice(&lit[*lit_ptr..i_lit_end]);
    *lit_ptr = i_lit_end;
    let mut dst = o_lit_end;
    let mut remaining = seq.match_length;

    let in_prefix = o_lit_end - h.prefix_start;
    let mut src_pos; // arena index of the match source (prefix part)
    if seq.offset > in_prefix {
        if seq.offset > in_prefix + h.ext_len {
            return Err(ErrorCode::CorruptionDetected);
        }
        let d = seq.offset - in_prefix;
        let ext_idx = h.ext_len - d;
        let first = remaining.min(d);
        match h.ext_src {
            ExtSrc::Dict => {
                arena[dst..dst + first].copy_from_slice(&h.dict[ext_idx..ext_idx + first]);
            }
            ExtSrc::Arena(start) => {
                arena.copy_within(start + ext_idx..start + ext_idx + first, dst);
            }
            ExtSrc::None => return Err(ErrorCode::CorruptionDetected),
        }
        if remaining <= d {
            return Ok(sequence_length);
        }
        dst += first;
        remaining -= first;
        src_pos = h.prefix_start;
    } else {
        src_pos = o_lit_end - seq.offset;
    }
    // forward (possibly overlapping) copy
    while remaining > 0 {
        arena[dst] = arena[src_pos];
        dst += 1;
        src_pos += 1;
        remaining -= 1;
    }
    Ok(sequence_length)
}

/// C: `seqState_t`.
struct SeqState<'a> {
    dstream: BitDStream<'a>,
    state_ll: usize,
    state_of: usize,
    state_ml: usize,
    prev_offset: [usize; ZSTD_REP_NUM],
}

struct Tables<'a> {
    ll: &'a SeqTable,
    of: &'a SeqTable,
    ml: &'a SeqTable,
}

/// C: `ZSTD_initFseState` (returns the initial state).
fn init_fse_state(bit: &mut BitDStream<'_>, dt: &SeqTable) -> usize {
    let state = bit.read_bits(dt.table_log) as usize;
    bit.reload();
    state
}

/// C: `ZSTD_decodeSequence` (64-bit path).
fn decode_sequence(st: &mut SeqState<'_>, t: &Tables<'_>) -> Seq {
    let ll_info = t.ll.cells[st.state_ll];
    let ml_info = t.ml.cells[st.state_ml];
    let of_info = t.of.cells[st.state_of];
    let mut seq = Seq {
        match_length: ml_info.base_value as usize,
        lit_length: ll_info.base_value as usize,
        offset: 0,
    };
    let of_base = of_info.base_value as usize;
    let ll_bits = u32::from(ll_info.nb_additional_bits);
    let ml_bits = u32::from(ml_info.nb_additional_bits);
    let of_bits = u32::from(of_info.nb_additional_bits);
    let total_bits = (ll_bits + ml_bits + of_bits) as u8;

    let ll_next = ll_info.next_state;
    let ml_next = ml_info.next_state;
    let of_next = of_info.next_state;
    let ll_nb = u32::from(ll_info.nb_bits);
    let ml_nb = u32::from(ml_info.nb_bits);
    let of_nb = u32::from(of_info.nb_bits);

    let offset: usize;
    if of_bits > 1 {
        offset = of_base + st.dstream.read_bits_fast(of_bits) as usize;
        st.prev_offset[2] = st.prev_offset[1];
        st.prev_offset[1] = st.prev_offset[0];
        st.prev_offset[0] = offset;
    } else {
        let ll0 = usize::from(ll_info.base_value == 0);
        if of_bits == 0 {
            offset = st.prev_offset[ll0];
            st.prev_offset[1] = st.prev_offset[usize::from(ll0 == 0)];
            st.prev_offset[0] = offset;
        } else {
            let off = of_base + ll0 + st.dstream.read_bits_fast(1) as usize;
            let mut temp = if off == 3 {
                st.prev_offset[0].wrapping_sub(1)
            } else {
                st.prev_offset[off]
            };
            if temp == 0 {
                temp = 1;
            }
            if off != 1 {
                st.prev_offset[2] = st.prev_offset[1];
            }
            st.prev_offset[1] = st.prev_offset[0];
            st.prev_offset[0] = temp;
            offset = temp;
        }
    }
    seq.offset = offset;

    if ml_bits > 0 {
        seq.match_length += st.dstream.read_bits_fast(ml_bits) as usize;
    }
    // STREAM_ACCUMULATOR_MIN_64 (57) - (LLFSELog + MLFSELog + OffFSELog) = 31
    if total_bits >= 57 - (9 + 9 + 8) {
        st.dstream.reload();
    }
    if ll_bits > 0 {
        seq.lit_length += st.dstream.read_bits_fast(ll_bits) as usize;
    }
    st.state_ll = ll_next as usize + st.dstream.read_bits(ll_nb) as usize;
    st.state_ml = ml_next as usize + st.dstream.read_bits(ml_nb) as usize;
    st.state_of = of_next as usize + st.dstream.read_bits(of_nb) as usize;
    seq
}

/// Inputs shared by the three sequence decoders.
struct SeqJob<'a> {
    seq_data: &'a [u8],
    nb_seq: i32,
    tables: Tables<'a>,
    lit: &'a [u8],
    lit_size: usize,
    hist: Hist<'a>,
    rep: [u32; ZSTD_REP_NUM],
    lit_location: LitLocation,
    split_base: usize,
}

struct SeqOutcome {
    result: ZResult<usize>,
    rep: Option<[u32; ZSTD_REP_NUM]>,
    fse_entropy: bool,
}

fn init_seq_state<'a>(job: &SeqJob<'a>) -> ZResult<SeqState<'a>> {
    let mut dstream = BitDStream::new(job.seq_data).map_err(|_| ErrorCode::CorruptionDetected)?;
    let state_ll = init_fse_state(&mut dstream, job.tables.ll);
    let state_of = init_fse_state(&mut dstream, job.tables.of);
    let state_ml = init_fse_state(&mut dstream, job.tables.ml);
    Ok(SeqState {
        dstream,
        state_ll,
        state_of,
        state_ml,
        prev_offset: [
            job.rep[0] as usize,
            job.rep[1] as usize,
            job.rep[2] as usize,
        ],
    })
}

fn rep_of(st: &SeqState<'_>) -> [u32; ZSTD_REP_NUM] {
    [
        st.prev_offset[0] as u32,
        st.prev_offset[1] as u32,
        st.prev_offset[2] as u32,
    ]
}

/// Copy the final literals (C: "last literal segment").
fn last_literals(
    arena: &mut [u8],
    op: &mut usize,
    oend: usize,
    lit: &[u8],
    lit_ptr: usize,
    lit_end: usize,
) -> ZResult<()> {
    let last = lit_end - lit_ptr;
    if last > oend - *op {
        return Err(ErrorCode::DstSizeTooSmall);
    }
    arena[*op..*op + last].copy_from_slice(&lit[lit_ptr..lit_end]);
    *op += last;
    Ok(())
}

/// C: `ZSTD_decompressSequences_body`.
fn decompress_sequences_body(
    job: &SeqJob<'_>,
    arena: &mut [u8],
    ostart: usize,
    max_dst_size: usize,
) -> SeqOutcome {
    let oend = if job.lit_location == LitLocation::NotInDst {
        ostart + max_dst_size
    } else {
        ostart + ZSTD_BLOCKSIZE_MAX + WILDCOPY_OVERLENGTH
    };
    let mut op = ostart;
    let mut lit_ptr = 0usize;
    let lit_end = job.lit_size;
    let mut nb_seq = job.nb_seq;
    let mut out = SeqOutcome {
        result: Ok(0),
        rep: None,
        fse_entropy: false,
    };
    let mut run = || -> ZResult<usize> {
        if nb_seq != 0 {
            let mut st = init_seq_state(job)?;
            loop {
                let seq = decode_sequence(&mut st, &job.tables);
                let n = exec_sequence(
                    arena,
                    op,
                    oend,
                    &seq,
                    job.lit,
                    &mut lit_ptr,
                    lit_end,
                    &job.hist,
                    None,
                )?;
                op += n;
                nb_seq -= 1;
                if nb_seq == 0 {
                    break;
                }
                st.dstream.reload();
            }
            if st.dstream.reload() < BitDStreamStatus::Completed {
                return Err(ErrorCode::CorruptionDetected);
            }
            out.rep = Some(rep_of(&st));
        }
        last_literals(arena, &mut op, oend, job.lit, lit_ptr, lit_end)?;
        Ok(op - ostart)
    };
    out.result = run();
    out
}

/// C: `ZSTD_decompressSequences_bodySplitLitBuffer`.
fn decompress_sequences_split(
    job: &SeqJob<'_>,
    arena: &mut [u8],
    ostart: usize,
    max_dst_size: usize,
) -> SeqOutcome {
    let oend = ostart + max_dst_size;
    let mut op = ostart;
    let first_len = job.lit_size - LIT_EXTRA_SIZE;
    let lit_base = ostart + job.split_base;
    let mut lit_ptr = 0usize;
    let mut lit_limit = first_len;
    let mut split_active = true;
    let mut nb_seq = job.nb_seq;
    let mut out = SeqOutcome {
        result: Ok(0),
        rep: None,
        fse_entropy: job.nb_seq != 0,
    };
    let mut run = || -> ZResult<usize> {
        if nb_seq != 0 {
            let mut st = init_seq_state(job)?;
            let mut sequence = decode_sequence(&mut st, &job.tables);
            // initial state: literals still split between dst and the extra buffer
            while lit_ptr + sequence.lit_length <= first_len {
                let n = exec_sequence(
                    arena,
                    op,
                    oend,
                    &sequence,
                    job.lit,
                    &mut lit_ptr,
                    lit_limit,
                    &job.hist,
                    Some(SplitView { lit_base }),
                )?;
                op += n;
                nb_seq -= 1;
                if nb_seq == 0 {
                    break;
                }
                st.dstream.reload();
                sequence = decode_sequence(&mut st, &job.tables);
            }
            if nb_seq > 0 {
                let leftover = first_len - lit_ptr;
                if leftover != 0 {
                    if leftover > oend - op {
                        return Err(ErrorCode::DstSizeTooSmall);
                    }
                    arena[op..op + leftover].copy_from_slice(&job.lit[lit_ptr..lit_ptr + leftover]);
                    sequence.lit_length -= leftover;
                    op += leftover;
                }
                lit_ptr = first_len;
                lit_limit = job.lit_size;
                split_active = false;
                let n = exec_sequence(
                    arena,
                    op,
                    oend,
                    &sequence,
                    job.lit,
                    &mut lit_ptr,
                    lit_limit,
                    &job.hist,
                    None,
                )?;
                op += n;
                nb_seq -= 1;
                if nb_seq != 0 {
                    st.dstream.reload();
                }
            }
            if nb_seq > 0 {
                loop {
                    let seq = decode_sequence(&mut st, &job.tables);
                    let n = exec_sequence(
                        arena,
                        op,
                        oend,
                        &seq,
                        job.lit,
                        &mut lit_ptr,
                        lit_limit,
                        &job.hist,
                        None,
                    )?;
                    op += n;
                    nb_seq -= 1;
                    if nb_seq == 0 {
                        break;
                    }
                    st.dstream.reload();
                }
            }
            if nb_seq != 0 {
                return Err(ErrorCode::CorruptionDetected);
            }
            if st.dstream.reload() < BitDStreamStatus::Completed {
                return Err(ErrorCode::CorruptionDetected);
            }
            out.rep = Some(rep_of(&st));
        }
        if split_active {
            last_literals(arena, &mut op, oend, job.lit, lit_ptr, first_len)?;
            lit_ptr = first_len;
        }
        last_literals(arena, &mut op, oend, job.lit, lit_ptr, job.lit_size)?;
        Ok(op - ostart)
    };
    out.result = run();
    out
}

const STORED_SEQS: usize = 8;
const STORED_SEQS_MASK: usize = STORED_SEQS - 1;

/// C: `ZSTD_decompressSequencesLong_body` (prefetching is a no-op here).
fn decompress_sequences_long(
    job: &SeqJob<'_>,
    arena: &mut [u8],
    ostart: usize,
    max_dst_size: usize,
) -> SeqOutcome {
    let oend = if job.lit_location == LitLocation::InDst {
        ostart + ZSTD_BLOCKSIZE_MAX + WILDCOPY_OVERLENGTH
    } else {
        ostart + max_dst_size
    };
    let mut op = ostart;
    let mut split_active = job.lit_location == LitLocation::Split;
    let first_len = if split_active {
        job.lit_size - LIT_EXTRA_SIZE
    } else {
        0
    };
    let lit_base = ostart + job.split_base;
    let mut lit_ptr = 0usize;
    // litBufferEnd: end of the first part when split, else the whole literal block.
    let mut lit_limit = if split_active {
        first_len
    } else {
        job.lit_size
    };
    let nb_seq = job.nb_seq as usize;
    let mut out = SeqOutcome {
        result: Ok(0),
        rep: None,
        fse_entropy: job.nb_seq != 0,
    };

    let mut run = || -> ZResult<usize> {
        if nb_seq != 0 {
            let mut sequences = [Seq::default(); STORED_SEQS];
            let seq_advance = nb_seq.min(STORED_SEQS);
            let mut st = init_seq_state(job)?;
            let mut seq_nb = 0usize;
            while st.dstream.reload() <= BitDStreamStatus::Completed && seq_nb < seq_advance {
                sequences[seq_nb] = decode_sequence(&mut st, &job.tables);
                seq_nb += 1;
            }
            if seq_nb < seq_advance {
                return Err(ErrorCode::CorruptionDetected);
            }

            macro_rules! exec_queued {
                ($seq:expr) => {{
                    if split_active && lit_ptr + $seq.lit_length > first_len {
                        let leftover = first_len - lit_ptr;
                        if leftover != 0 {
                            if leftover > oend - op {
                                return Err(ErrorCode::DstSizeTooSmall);
                            }
                            arena[op..op + leftover]
                                .copy_from_slice(&job.lit[lit_ptr..lit_ptr + leftover]);
                            $seq.lit_length -= leftover;
                            op += leftover;
                        }
                        lit_ptr = first_len;
                        lit_limit = job.lit_size;
                        split_active = false;
                        exec_sequence(
                            arena,
                            op,
                            oend,
                            &$seq,
                            job.lit,
                            &mut lit_ptr,
                            lit_limit,
                            &job.hist,
                            None,
                        )?
                    } else if split_active {
                        exec_sequence(
                            arena,
                            op,
                            oend,
                            &$seq,
                            job.lit,
                            &mut lit_ptr,
                            lit_limit,
                            &job.hist,
                            Some(SplitView { lit_base }),
                        )?
                    } else {
                        exec_sequence(
                            arena,
                            op,
                            oend,
                            &$seq,
                            job.lit,
                            &mut lit_ptr,
                            lit_limit,
                            &job.hist,
                            None,
                        )?
                    }
                }};
            }

            while st.dstream.reload() <= BitDStreamStatus::Completed && seq_nb < nb_seq {
                let sequence = decode_sequence(&mut st, &job.tables);
                let idx = seq_nb.wrapping_sub(STORED_SEQS) & STORED_SEQS_MASK;
                let mut queued = sequences[idx];
                let n = exec_queued!(queued);
                sequences[seq_nb & STORED_SEQS_MASK] = sequence;
                op += n;
                seq_nb += 1;
            }
            if seq_nb < nb_seq {
                return Err(ErrorCode::CorruptionDetected);
            }

            seq_nb -= seq_advance;
            while seq_nb < nb_seq {
                let mut queued = sequences[seq_nb & STORED_SEQS_MASK];
                let n = exec_queued!(queued);
                op += n;
                seq_nb += 1;
            }
            out.rep = Some(rep_of(&st));
        }
        if split_active {
            last_literals(arena, &mut op, oend, job.lit, lit_ptr, first_len)?;
            lit_ptr = first_len;
            lit_limit = job.lit_size;
        }
        last_literals(arena, &mut op, oend, job.lit, lit_ptr, lit_limit)?;
        Ok(op - ostart)
    };
    out.result = run();
    out
}

fn get_offset_info(of: &SeqTable, nb_seq: i32) -> (u32, u32) {
    let mut long_offset_share = 0u32;
    let mut max_nb_additional_bits = 0u32;
    if nb_seq != 0 {
        let max = 1usize << of.table_log;
        for c in &of.cells[..max] {
            max_nb_additional_bits = max_nb_additional_bits.max(u32::from(c.nb_additional_bits));
            if c.nb_additional_bits > 22 {
                long_offset_share += 1;
            }
        }
        long_offset_share <<= OFF_FSE_LOG - of.table_log;
    }
    (long_offset_share, max_nb_additional_bits)
}

impl DCtx {
    fn table_ref(&self, sel: TblSel, which: u8) -> &SeqTable {
        match (sel, which) {
            (TblSel::Default, 0) => &self.default_ll,
            (TblSel::Default, 1) => &self.default_of,
            (TblSel::Default, _) => &self.default_ml,
            (TblSel::Entropy, 0) => &self.entropy.ll,
            (TblSel::Entropy, 1) => &self.entropy.of,
            (TblSel::Entropy, _) => &self.entropy.ml,
            (TblSel::DDict, w) => {
                let dd = self
                    .tables_ddict
                    .as_ref()
                    .expect("ddict tables selected without ddict");
                match w {
                    0 => &dd.entropy.ll,
                    1 => &dd.entropy.of,
                    _ => &dd.entropy.ml,
                }
            }
        }
    }

    /// C: `ZSTD_allocateLiteralsBuffer`, reduced to the observable layout facts.
    fn allocate_literals(
        &mut self,
        dst_capacity: usize,
        lit_size: usize,
        streaming: bool,
        expected_write_size: usize,
        split_immediately: bool,
    ) {
        if !streaming
            && dst_capacity
                > ZSTD_BLOCKSIZE_MAX + WILDCOPY_OVERLENGTH + lit_size + WILDCOPY_OVERLENGTH
        {
            self.lit_location = LitLocation::InDst;
        } else if lit_size > LIT_EXTRA_SIZE {
            let _ = split_immediately;
            // final (post-shift) position of lit[0] relative to dst
            self.lit_split_base =
                expected_write_size - lit_size + LIT_EXTRA_SIZE - WILDCOPY_OVERLENGTH;
            self.lit_location = LitLocation::Split;
        } else {
            self.lit_location = LitLocation::NotInDst;
        }
    }

    /// C: `ZSTD_decodeLiteralsBlock`.
    fn decode_literals_block(
        &mut self,
        src: &[u8],
        dst_capacity: usize,
        streaming: bool,
    ) -> ZResult<usize> {
        let src_size = src.len();
        if src_size < MIN_CBLOCK_SIZE {
            return Err(ErrorCode::CorruptionDetected);
        }
        let lit_enc_type = src[0] & 3;
        match lit_enc_type {
            0 | 2 | 3 => {} // handled below via explicit mapping
            _ => {}
        }
        // symbolEncodingType: 0=basic 1=rle 2=compressed 3=repeat
        match lit_enc_type {
            3 | 2 => {
                let is_repeat = lit_enc_type == 3;
                if is_repeat && !self.lit_entropy {
                    return Err(ErrorCode::DictionaryCorrupted);
                }
                if src_size < 5 {
                    return Err(ErrorCode::CorruptionDetected);
                }
                let lhl_code = (src[0] >> 2) & 3;
                let lhc = read_le32(src, 0);
                let expected_write_size = ZSTD_BLOCKSIZE_MAX.min(dst_capacity);
                let (lh_size, lit_size, lit_csize, single_stream);
                match lhl_code {
                    0 | 1 => {
                        single_stream = lhl_code == 0;
                        lh_size = 3usize;
                        lit_size = ((lhc >> 4) & 0x3FF) as usize;
                        lit_csize = ((lhc >> 14) & 0x3FF) as usize;
                    }
                    2 => {
                        single_stream = false;
                        lh_size = 4;
                        lit_size = ((lhc >> 4) & 0x3FFF) as usize;
                        lit_csize = (lhc >> 18) as usize;
                    }
                    _ => {
                        single_stream = false;
                        lh_size = 5;
                        lit_size = ((lhc >> 4) & 0x3FFFF) as usize;
                        lit_csize = (lhc >> 22) as usize + ((src[4] as usize) << 10);
                    }
                }
                if lit_size > ZSTD_BLOCKSIZE_MAX {
                    return Err(ErrorCode::CorruptionDetected);
                }
                if !single_stream && lit_size < MIN_LITERALS_FOR_4_STREAMS {
                    return Err(ErrorCode::LiteralsHeaderWrong);
                }
                if lit_csize + lh_size > src_size {
                    return Err(ErrorCode::CorruptionDetected);
                }
                if expected_write_size < lit_size {
                    return Err(ErrorCode::DstSizeTooSmall);
                }
                self.allocate_literals(
                    dst_capacity,
                    lit_size,
                    streaming,
                    expected_write_size,
                    false,
                );

                let mut lit = std::mem::take(&mut self.lit);
                lit.clear();
                lit.resize(lit_size, 0);
                let csrc = &src[lh_size..lh_size + lit_csize];
                let huf_result: ZResult<usize> = if is_repeat {
                    if self.huf_in_ddict {
                        let dd = self.tables_ddict.clone().expect("ddict huf");
                        if single_stream {
                            huf::decompress_1x_using_dtable(&mut lit, csrc, &dd.entropy.huf)
                        } else {
                            huf::decompress_4x_using_dtable(&mut lit, csrc, &dd.entropy.huf)
                        }
                    } else if single_stream {
                        huf::decompress_1x_using_dtable(&mut lit, csrc, &self.entropy.huf)
                    } else {
                        huf::decompress_4x_using_dtable(&mut lit, csrc, &self.entropy.huf)
                    }
                } else if single_stream {
                    huf::decompress_1x1_dctx(&mut self.entropy.huf, &mut lit, csrc)
                } else {
                    huf::decompress_4x_huf_only(&mut self.entropy.huf, &mut lit, csrc)
                };
                self.lit = lit;
                if huf_result.is_err() {
                    return Err(ErrorCode::CorruptionDetected);
                }
                self.lit_size = lit_size;
                self.lit_entropy = true;
                if !is_repeat {
                    self.huf_in_ddict = false;
                }
                Ok(lit_csize + lh_size)
            }
            0 => {
                let lhl_code = (src[0] >> 2) & 3;
                let expected_write_size = ZSTD_BLOCKSIZE_MAX.min(dst_capacity);
                let (lh_size, lit_size);
                match lhl_code {
                    0 | 2 => {
                        lh_size = 1usize;
                        lit_size = (src[0] >> 3) as usize;
                    }
                    1 => {
                        lh_size = 2;
                        lit_size = (read_le16(src, 0) >> 4) as usize;
                    }
                    _ => {
                        lh_size = 3;
                        if src_size < 3 {
                            return Err(ErrorCode::CorruptionDetected);
                        }
                        lit_size = ((u32::from(src[0])
                            | (u32::from(src[1]) << 8)
                            | (u32::from(src[2]) << 16))
                            >> 4) as usize;
                    }
                }
                if expected_write_size < lit_size {
                    return Err(ErrorCode::DstSizeTooSmall);
                }
                self.allocate_literals(
                    dst_capacity,
                    lit_size,
                    streaming,
                    expected_write_size,
                    true,
                );
                if lh_size + lit_size + WILDCOPY_OVERLENGTH > src_size {
                    if lit_size + lh_size > src_size {
                        return Err(ErrorCode::CorruptionDetected);
                    }
                    self.lit.clear();
                    self.lit
                        .extend_from_slice(&src[lh_size..lh_size + lit_size]);
                    self.lit_size = lit_size;
                    return Ok(lh_size + lit_size);
                }
                // direct reference into the compressed stream
                self.lit.clear();
                self.lit
                    .extend_from_slice(&src[lh_size..lh_size + lit_size]);
                self.lit_size = lit_size;
                self.lit_location = LitLocation::NotInDst;
                Ok(lh_size + lit_size)
            }
            _ => {
                // rle
                let lhl_code = (src[0] >> 2) & 3;
                let expected_write_size = ZSTD_BLOCKSIZE_MAX.min(dst_capacity);
                let (lh_size, lit_size);
                match lhl_code {
                    0 | 2 => {
                        lh_size = 1usize;
                        lit_size = (src[0] >> 3) as usize;
                    }
                    1 => {
                        lh_size = 2;
                        if src_size < 3 {
                            return Err(ErrorCode::CorruptionDetected);
                        }
                        lit_size = (read_le16(src, 0) >> 4) as usize;
                    }
                    _ => {
                        lh_size = 3;
                        if src_size < 4 {
                            return Err(ErrorCode::CorruptionDetected);
                        }
                        lit_size = ((u32::from(src[0])
                            | (u32::from(src[1]) << 8)
                            | (u32::from(src[2]) << 16))
                            >> 4) as usize;
                    }
                }
                if lit_size > ZSTD_BLOCKSIZE_MAX {
                    return Err(ErrorCode::CorruptionDetected);
                }
                if expected_write_size < lit_size {
                    return Err(ErrorCode::DstSizeTooSmall);
                }
                self.allocate_literals(
                    dst_capacity,
                    lit_size,
                    streaming,
                    expected_write_size,
                    true,
                );
                self.lit.clear();
                self.lit.resize(lit_size, src[lh_size]);
                self.lit_size = lit_size;
                Ok(lh_size + 1)
            }
        }
    }

    /// C: `ZSTD_buildSeqTable`. Returns the bytes consumed.
    #[allow(clippy::too_many_arguments)]
    fn build_seq_table(
        &mut self,
        which: u8,
        enc_type: u8,
        max: u32,
        max_log: u32,
        src: &[u8],
        base_value: &[u32],
        nb_additional_bits: &[u8],
    ) -> ZResult<usize> {
        match enc_type {
            1 => {
                // set_rle
                if src.is_empty() {
                    return Err(ErrorCode::SrcSizeWrong);
                }
                if u32::from(src[0]) > max {
                    return Err(ErrorCode::CorruptionDetected);
                }
                let symbol = src[0] as usize;
                let tbl = match which {
                    0 => &mut self.entropy.ll,
                    1 => &mut self.entropy.of,
                    _ => &mut self.entropy.ml,
                };
                tbl.build_rle(base_value[symbol], nb_additional_bits[symbol]);
                self.set_sel(which, TblSel::Entropy);
                Ok(1)
            }
            0 => {
                self.set_sel(which, TblSel::Default);
                Ok(0)
            }
            3 => {
                if !self.fse_entropy {
                    return Err(ErrorCode::CorruptionDetected);
                }
                Ok(0)
            }
            _ => {
                // set_compressed
                let mut norm = [0i16; MAX_SEQ + 1];
                let mut m = max;
                let mut table_log = 0u32;
                let header_size = read_ncount(&mut norm, &mut m, &mut table_log, src)
                    .map_err(|_| ErrorCode::CorruptionDetected)?;
                if table_log > max_log {
                    return Err(ErrorCode::CorruptionDetected);
                }
                let tbl = match which {
                    0 => &mut self.entropy.ll,
                    1 => &mut self.entropy.of,
                    _ => &mut self.entropy.ml,
                };
                tbl.build_fse(&norm, m, base_value, nb_additional_bits, table_log);
                self.set_sel(which, TblSel::Entropy);
                Ok(header_size)
            }
        }
    }

    fn set_sel(&mut self, which: u8, sel: TblSel) {
        match which {
            0 => self.ll_sel = sel,
            1 => self.of_sel = sel,
            _ => self.ml_sel = sel,
        }
    }

    /// C: `ZSTD_decodeSeqHeaders`. Returns (bytes consumed, nbSeq).
    pub(crate) fn decode_seq_headers(&mut self, src: &[u8]) -> ZResult<(usize, i32)> {
        let src_size = src.len();
        if src_size < MIN_SEQUENCES_SIZE {
            return Err(ErrorCode::SrcSizeWrong);
        }
        let mut ip = 0usize;
        let mut nb_seq = i32::from(src[ip]);
        ip += 1;
        if nb_seq == 0 {
            if src_size != 1 {
                return Err(ErrorCode::SrcSizeWrong);
            }
            return Ok((1, 0));
        }
        if nb_seq > 0x7F {
            if nb_seq == 0xFF {
                if ip + 2 > src_size {
                    return Err(ErrorCode::SrcSizeWrong);
                }
                nb_seq = i32::from(read_le16(src, ip)) + LONGNBSEQ as i32;
                ip += 2;
            } else {
                if ip >= src_size {
                    return Err(ErrorCode::SrcSizeWrong);
                }
                nb_seq = ((nb_seq - 0x80) << 8) + i32::from(src[ip]);
                ip += 1;
            }
        }
        if ip + 1 > src_size {
            return Err(ErrorCode::SrcSizeWrong);
        }
        let ll_type = src[ip] >> 6;
        let of_type = (src[ip] >> 4) & 3;
        let ml_type = (src[ip] >> 2) & 3;
        ip += 1;

        let h = self
            .build_seq_table(
                0,
                ll_type,
                MAX_LL as u32,
                LL_FSE_LOG,
                &src[ip..],
                &LL_BASE,
                &LL_BITS,
            )
            .map_err(|_| ErrorCode::CorruptionDetected)?;
        ip += h;
        let h = self
            .build_seq_table(
                1,
                of_type,
                MAX_OFF as u32,
                OFF_FSE_LOG,
                &src[ip..],
                &OF_BASE,
                &OF_BITS,
            )
            .map_err(|_| ErrorCode::CorruptionDetected)?;
        ip += h;
        let h = self
            .build_seq_table(
                2,
                ml_type,
                MAX_ML as u32,
                ML_FSE_LOG,
                &src[ip..],
                &ML_BASE,
                &ML_BITS,
            )
            .map_err(|_| ErrorCode::CorruptionDetected)?;
        ip += h;
        Ok((ip, nb_seq))
    }

    /// C: `ZSTD_decompressBlock_internal`. The block output goes to `arena[dst_pos..dst_pos+cap]`.
    pub(crate) fn decompress_block_internal(
        &mut self,
        arena: &mut [u8],
        dst_pos: usize,
        dst_capacity: usize,
        src: &[u8],
        frame: bool,
        streaming: bool,
    ) -> ZResult<usize> {
        if src.len() > ZSTD_BLOCKSIZE_MAX {
            return Err(ErrorCode::SrcSizeWrong);
        }
        let lit_csize = self.decode_literals_block(src, dst_capacity, streaming)?;
        let mut ip = lit_csize;

        let block_size_max = dst_capacity.min(if frame {
            self.f_params.block_size_max as usize
        } else {
            ZSTD_BLOCKSIZE_MAX
        });
        // totalHistorySize = (dst + blockSizeMax) - virtualStart
        let total_history_size =
            dst_pos.saturating_sub(self.prefix_start) + self.ext_len + block_size_max;
        let mut use_prefetch_decoder = self.ddict_is_cold;

        let (seq_hsize, nb_seq) = self.decode_seq_headers(&src[ip..])?;
        ip += seq_hsize;

        if dst_capacity == 0 && nb_seq > 0 {
            return Err(ErrorCode::DstSizeTooSmall);
        }

        let mut is_long_offset = false;
        if is_long_offset
            || (!use_prefetch_decoder && total_history_size > (1usize << 24) && nb_seq > 8)
        {
            let of = self.table_ref(self.of_sel, 1);
            let (share, max_bits) = get_offset_info(of, nb_seq);
            if is_long_offset && max_bits <= 57 {
                is_long_offset = false;
            }
            if !use_prefetch_decoder {
                use_prefetch_decoder = share >= 7;
            }
        }
        let _ = is_long_offset;
        self.ddict_is_cold = false;

        // Borrow the pieces the decoders need.
        let dict_arc = self.dict_content.clone();
        let dict_start = self.dict_content_start;
        let dict: &[u8] = &dict_arc[dict_start..];
        let lit = std::mem::take(&mut self.lit);
        let tables_ddict = self.tables_ddict.clone();
        let outcome;
        {
            let _keep = &tables_ddict;
            let tables = Tables {
                ll: self.table_ref(self.ll_sel, 0),
                of: self.table_ref(self.of_sel, 1),
                ml: self.table_ref(self.ml_sel, 2),
            };
            let job = SeqJob {
                seq_data: &src[ip..],
                nb_seq,
                tables,
                lit: &lit,
                lit_size: self.lit_size,
                hist: Hist {
                    prefix_start: self.prefix_start,
                    ext_src: self.ext_src,
                    ext_len: self.ext_len,
                    dict,
                },
                rep: self.entropy.rep,
                lit_location: self.lit_location,
                split_base: self.lit_split_base,
            };
            let region = &mut arena[..dst_pos + dst_capacity];
            outcome = if use_prefetch_decoder {
                decompress_sequences_long(&job, region, dst_pos, dst_capacity)
            } else if self.lit_location == LitLocation::Split {
                decompress_sequences_split(&job, region, dst_pos, dst_capacity)
            } else {
                decompress_sequences_body(&job, region, dst_pos, dst_capacity)
            };
        }
        self.lit = lit;
        if nb_seq != 0 {
            self.fse_entropy = true;
        }
        if let Some(rep) = outcome.rep {
            self.entropy.rep = rep;
        }
        let _ = outcome.fse_entropy;
        outcome.result
    }
}
