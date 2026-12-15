//! Huffman decoding (C: lib/decompress/huf_decompress.c, portable build: single-symbol X1 and
//! double-symbol X2 decoders, 4-stream "fast" C loop, selector heuristic).

use crate::common::bitstream::{BitDStream, BitDStreamStatus};
use crate::common::consts::{HUF_SYMBOLVALUE_MAX, HUF_TABLELOG_MAX};
use crate::common::error::{ErrorCode, ZResult};
use crate::common::huf::read_stats;
use crate::common::mem::{highbit32, read_le16, read_le64};

/// C: `HUF_DECODER_FAST_TABLELOG`.
const HUF_DECODER_FAST_TABLELOG: u32 = 11;
/// C: `ZSTD_HUFFDTABLE_CAPACITY_LOG`.
pub const HUFFDTABLE_CAPACITY_LOG: u8 = 12;
const TABLE_ENTRIES: usize = 1 << 12;

/// C: `HUF_DEltX1`.
#[derive(Clone, Copy, Default, Debug)]
pub struct DEltX1 {
    pub nb_bits: u8,
    pub byte: u8,
}

/// C: `HUF_DEltX2`.
#[derive(Clone, Copy, Default, Debug)]
pub struct DEltX2 {
    pub sequence: u16,
    pub nb_bits: u8,
    pub length: u8,
}

/// C: `HUF_DTable` (header `DTableDesc` + both element layouts; only one is live).
#[derive(Clone, Debug)]
pub struct HufDTable {
    pub max_table_log: u8,
    /// 0 = single-symbol (X1), 1 = double-symbol (X2).
    pub table_type: u8,
    pub table_log: u8,
    pub x1: Vec<DEltX1>,
    pub x2: Vec<DEltX2>,
}

impl Default for HufDTable {
    fn default() -> Self {
        HufDTable {
            max_table_log: HUFFDTABLE_CAPACITY_LOG,
            table_type: 0,
            table_log: 0,
            x1: vec![DEltX1::default(); TABLE_ENTRIES],
            x2: vec![DEltX2::default(); TABLE_ENTRIES],
        }
    }
}

// ---------------------------------------------------------------------------------------
// X1: single-symbol
// ---------------------------------------------------------------------------------------

/// C: `HUF_rescaleStats`.
fn rescale_stats(
    huff_weight: &mut [u8],
    rank_val: &mut [u32],
    nb_symbols: u32,
    table_log: u32,
    target_table_log: u32,
) -> u32 {
    if table_log > target_table_log {
        return table_log;
    }
    if table_log < target_table_log {
        let scale = target_table_log - table_log;
        for w in huff_weight.iter_mut().take(nb_symbols as usize) {
            if *w != 0 {
                *w += scale as u8;
            }
        }
        let mut s = target_table_log;
        while s > scale {
            rank_val[s as usize] = rank_val[(s - scale) as usize];
            s -= 1;
        }
        let mut s = scale;
        while s > 0 {
            rank_val[s as usize] = 0;
            s -= 1;
        }
    }
    target_table_log
}

/// C: `HUF_readDTableX1_wksp`. Returns the header size consumed from `src`.
pub fn read_dtable_x1(dt: &mut HufDTable, src: &[u8]) -> ZResult<usize> {
    let mut huff_weight = [0u8; HUF_SYMBOLVALUE_MAX + 1];
    let mut rank_val = [0u32; HUF_TABLELOG_MAX as usize + 1];
    let mut rank_start = [0u32; HUF_TABLELOG_MAX as usize + 1];
    let mut symbols = [0u8; HUF_SYMBOLVALUE_MAX + 1];

    let st = read_stats(&mut huff_weight, &mut rank_val, src)?;
    let nb_symbols = st.nb_symbols;
    let mut table_log = st.table_log;

    {
        let max_table_log = u32::from(dt.max_table_log) + 1;
        let target = max_table_log.min(HUF_DECODER_FAST_TABLELOG);
        table_log = rescale_stats(
            &mut huff_weight,
            &mut rank_val,
            nb_symbols,
            table_log,
            target,
        );
        if table_log > u32::from(dt.max_table_log) + 1 {
            return Err(ErrorCode::TableLogTooLarge);
        }
        dt.table_type = 0;
        dt.table_log = table_log as u8;
    }

    {
        let mut next_rank_start = 0u32;
        for n in 0..(table_log as usize + 1) {
            let curr = next_rank_start;
            next_rank_start += rank_val[n];
            rank_start[n] = curr;
        }
        for n in 0..nb_symbols as usize {
            let w = huff_weight[n] as usize;
            symbols[rank_start[w] as usize] = n as u8;
            rank_start[w] += 1;
        }
    }

    {
        let mut symbol = rank_val[0] as usize;
        let mut rank_start_i = 0usize;
        for w in 1..(table_log + 1) {
            let symbol_count = rank_val[w as usize] as usize;
            let length = (1usize << w) >> 1;
            let nb_bits = (table_log + 1 - w) as u8;
            let mut u_start = rank_start_i;
            for s in 0..symbol_count {
                let d = DEltX1 {
                    nb_bits,
                    byte: symbols[symbol + s],
                };
                for e in dt.x1[u_start..u_start + length].iter_mut() {
                    *e = d;
                }
                u_start += length;
            }
            symbol += symbol_count;
            rank_start_i += symbol_count * length;
        }
    }
    Ok(st.consumed)
}

#[inline]
fn decode_symbol_x1(bit: &mut BitDStream<'_>, dt: &[DEltX1], dt_log: u32) -> u8 {
    let val = bit.look_bits_fast(dt_log) as usize;
    let e = dt[val];
    bit.skip_bits(u32::from(e.nb_bits));
    e.byte
}

/// C: `HUF_decodeStreamX1`.
fn decode_stream_x1(
    dst: &mut [u8],
    mut p: usize,
    bit: &mut BitDStream<'_>,
    p_end: usize,
    dt: &[DEltX1],
    dt_log: u32,
) -> usize {
    let p_start = p;
    if p_end > p && p_end - p > 3 {
        while bit.reload() == BitDStreamStatus::Unfinished && p < p_end - 3 {
            for k in 0..4 {
                dst[p + k] = decode_symbol_x1(bit, dt, dt_log);
            }
            p += 4;
        }
    } else {
        bit.reload();
    }
    while p < p_end {
        dst[p] = decode_symbol_x1(bit, dt, dt_log);
        p += 1;
    }
    p_end.wrapping_sub(p_start)
}

/// C: `HUF_decompress1X1_usingDTable_internal_body`.
fn decompress_1x1_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let dst_size = dst.len();
    let mut bit = BitDStream::new(csrc)?;
    decode_stream_x1(dst, 0, &mut bit, dst_size, &dt.x1, u32::from(dt.table_log));
    if !bit.end_of_dstream() {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok(dst_size)
}

// ---------------------------------------------------------------------------------------
// Shared 4-stream plumbing
// ---------------------------------------------------------------------------------------

struct FastArgs {
    ip: [usize; 4],
    op: [usize; 4],
    bits: [u64; 4],
    ilimit: usize,
    oend: usize,
    iend: [usize; 4],
}

fn init_fast_dstream(src: &[u8], ip: usize) -> u64 {
    let last = src[ip + 7];
    let bits_consumed = if last != 0 {
        8 - highbit32(u32::from(last))
    } else {
        0
    };
    let value = read_le64(src, ip) | 1;
    value << bits_consumed
}

/// C: `HUF_DecompressFastArgs_init`. `Ok(None)` means "use the fallback decoder".
fn fast_args_init(dst_size: usize, src: &[u8], dt: &HufDTable) -> ZResult<Option<FastArgs>> {
    let src_size = src.len();
    let dt_log = u32::from(dt.table_log);
    let ilimit = 6 + 8;
    let oend = dst_size;

    if src_size < 10 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if dt_log != HUF_DECODER_FAST_TABLELOG {
        return Ok(None);
    }
    let length1 = read_le16(src, 0) as usize;
    let length2 = read_le16(src, 2) as usize;
    let length3 = read_le16(src, 4) as usize;
    let length4 = src_size.wrapping_sub(length1 + length2 + length3 + 6);
    let mut iend = [0usize; 4];
    iend[0] = 6;
    iend[1] = iend[0] + length1;
    iend[2] = iend[1] + length2;
    iend[3] = iend[2] + length3;
    if length1 < 16 || length2 < 8 || length3 < 8 || length4 < 8 {
        return Ok(None);
    }
    if length4 > src_size {
        return Err(ErrorCode::CorruptionDetected);
    }
    let ip = [iend[1] - 8, iend[2] - 8, iend[3] - 8, src_size - 8];
    let seg = dst_size.div_ceil(4);
    let op = [0, seg, 2 * seg, 3 * seg];
    if op[3] >= oend {
        return Ok(None);
    }
    let bits = [
        init_fast_dstream(src, ip[0]),
        init_fast_dstream(src, ip[1]),
        init_fast_dstream(src, ip[2]),
        init_fast_dstream(src, ip[3]),
    ];
    Ok(Some(FastArgs {
        ip,
        op,
        bits,
        ilimit,
        oend,
        iend,
    }))
}

/// C: `HUF_initRemainingDStream`. The returned stream indexes `src[6..]`.
fn init_remaining_dstream<'a>(
    src: &'a [u8],
    args: &FastArgs,
    stream: usize,
    segment_end: usize,
) -> ZResult<BitDStream<'a>> {
    if args.op[stream] > segment_end {
        return Err(ErrorCode::CorruptionDetected);
    }
    if (args.ip[stream] as isize) < args.iend[stream] as isize - 8 {
        return Err(ErrorCode::CorruptionDetected);
    }
    let container = read_le64(src, args.ip[stream]);
    let consumed = args.bits[stream].trailing_zeros();
    Ok(BitDStream::from_raw(
        &src[6..],
        args.ip[stream] - 6,
        container,
        consumed,
    ))
}

// ---------------------------------------------------------------------------------------
// X1 4-stream
// ---------------------------------------------------------------------------------------

/// C: `HUF_decompress4X1_usingDTable_internal_fast_c_loop`.
fn fast_c_loop_x1(args: &mut FastArgs, src: &[u8], dst: &mut [u8], dt: &[DEltX1]) {
    let mut bits = args.bits;
    let mut ip = args.ip;
    let mut op = args.op;
    let oend = args.oend;
    let ilimit = args.ilimit;

    'outer: loop {
        let olimit;
        {
            let oiters = (oend - op[3]) / 5;
            let iiters = (ip[0] - ilimit) / 7;
            let iters = oiters.min(iiters);
            let symbols = iters * 5;
            olimit = op[3] + symbols;
            if op[3] + 20 > olimit {
                break;
            }
            for stream in 1..4 {
                if ip[stream] < ip[stream - 1] {
                    break 'outer;
                }
            }
        }
        loop {
            for symbol in 0..5 {
                for stream in 0..4 {
                    let index = (bits[stream] >> 53) as usize;
                    let e = dt[index];
                    bits[stream] <<= u32::from(e.nb_bits) & 63;
                    dst[op[stream] + symbol] = e.byte;
                }
            }
            for stream in 0..4 {
                let ctz = bits[stream].trailing_zeros();
                let nb_bits = ctz & 7;
                let nb_bytes = (ctz >> 3) as usize;
                op[stream] += 5;
                ip[stream] -= nb_bytes;
                bits[stream] = read_le64(src, ip[stream]) | 1;
                bits[stream] <<= nb_bits;
            }
            if op[3] >= olimit {
                break;
            }
        }
    }
    args.bits = bits;
    args.ip = ip;
    args.op = op;
}

/// C: `HUF_decompress4X1_usingDTable_internal_fast`. `Ok(0)` = use fallback.
fn decompress_4x1_fast(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let dst_size = dst.len();
    let mut args = match fast_args_init(dst_size, csrc, dt)? {
        Some(a) => a,
        None => return Ok(0),
    };
    fast_c_loop_x1(&mut args, csrc, dst, &dt.x1);

    let oend = dst_size;
    let segment_size = dst_size.div_ceil(4);
    let mut segment_end = 0usize;
    for i in 0..4 {
        if segment_size <= oend - segment_end {
            segment_end += segment_size;
        } else {
            segment_end = oend;
        }
        let mut bit = init_remaining_dstream(csrc, &args, i, segment_end)?;
        let n = decode_stream_x1(
            dst,
            args.op[i],
            &mut bit,
            segment_end,
            &dt.x1,
            HUF_DECODER_FAST_TABLELOG,
        );
        args.op[i] += n;
        if args.op[i] != segment_end {
            return Err(ErrorCode::CorruptionDetected);
        }
    }
    Ok(dst_size)
}

/// C: `HUF_decompress4X1_usingDTable_internal_body`.
fn decompress_4x1_body(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let c_src_size = csrc.len();
    let dst_size = dst.len();
    if c_src_size < 10 {
        return Err(ErrorCode::CorruptionDetected);
    }
    let oend = dst_size;
    let length1 = read_le16(csrc, 0) as usize;
    let length2 = read_le16(csrc, 2) as usize;
    let length3 = read_le16(csrc, 4) as usize;
    let length4 = c_src_size.wrapping_sub(length1 + length2 + length3 + 6);
    let istart1 = 6usize;
    let istart2 = istart1 + length1;
    let istart3 = istart2 + length2;
    let istart4 = istart3 + length3;
    let segment_size = dst_size.div_ceil(4);
    let op_start2 = segment_size;
    let op_start3 = op_start2 + segment_size;
    let op_start4 = op_start3 + segment_size;
    let (mut op1, mut op2, mut op3, mut op4) = (0usize, op_start2, op_start3, op_start4);
    let dt_log = u32::from(dt.table_log);
    let table = &dt.x1;

    if length4 > c_src_size {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op_start4 > oend {
        return Err(ErrorCode::CorruptionDetected);
    }
    if dst_size < 6 {
        return Err(ErrorCode::CorruptionDetected);
    }
    let mut b1 = BitDStream::new(&csrc[istart1..istart1 + length1])?;
    let mut b2 = BitDStream::new(&csrc[istart2..istart2 + length2])?;
    let mut b3 = BitDStream::new(&csrc[istart3..istart3 + length3])?;
    let mut b4 = BitDStream::new(&csrc[istart4..istart4 + length4])?;

    let olimit = oend as isize - 3;
    let mut end_signal = true;
    if oend - op4 >= 8 {
        while end_signal && (op4 as isize) < olimit {
            for _round in 0..4 {
                dst[op1] = decode_symbol_x1(&mut b1, table, dt_log);
                op1 += 1;
                dst[op2] = decode_symbol_x1(&mut b2, table, dt_log);
                op2 += 1;
                dst[op3] = decode_symbol_x1(&mut b3, table, dt_log);
                op3 += 1;
                dst[op4] = decode_symbol_x1(&mut b4, table, dt_log);
                op4 += 1;
            }
            end_signal &= b1.reload_fast() == BitDStreamStatus::Unfinished;
            end_signal &= b2.reload_fast() == BitDStreamStatus::Unfinished;
            end_signal &= b3.reload_fast() == BitDStreamStatus::Unfinished;
            end_signal &= b4.reload_fast() == BitDStreamStatus::Unfinished;
        }
    }

    if op1 > op_start2 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op2 > op_start3 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op3 > op_start4 {
        return Err(ErrorCode::CorruptionDetected);
    }

    decode_stream_x1(dst, op1, &mut b1, op_start2, table, dt_log);
    decode_stream_x1(dst, op2, &mut b2, op_start3, table, dt_log);
    decode_stream_x1(dst, op3, &mut b3, op_start4, table, dt_log);
    decode_stream_x1(dst, op4, &mut b4, oend, table, dt_log);

    if !(b1.end_of_dstream() && b2.end_of_dstream() && b3.end_of_dstream() && b4.end_of_dstream()) {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok(dst_size)
}

/// C: `HUF_decompress4X1_usingDTable_internal`.
fn decompress_4x1_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let r = decompress_4x1_fast(dst, csrc, dt)?;
    if r != 0 {
        return Ok(r);
    }
    decompress_4x1_body(dst, csrc, dt)
}

// ---------------------------------------------------------------------------------------
// X2: double-symbol
// ---------------------------------------------------------------------------------------

#[inline]
fn build_delt_x2(symbol: u32, nb_bits: u32, base_seq: u32, level: u32) -> DEltX2 {
    let seq = if level == 1 {
        symbol
    } else {
        base_seq + (symbol << 8)
    };
    DEltX2 {
        sequence: seq as u16,
        nb_bits: nb_bits as u8,
        length: level as u8,
    }
}

/// C: `HUF_fillDTableX2ForWeight`.
fn fill_dtable_x2_for_weight(
    dt: &mut [DEltX2],
    rank_off: usize,
    sorted: &[u8],
    nb_bits: u32,
    table_log: u32,
    base_seq: u32,
    level: u32,
) {
    let length = 1usize << ((table_log - nb_bits) & 0x1F);
    let mut at = rank_off;
    for &sym in sorted {
        let d = build_delt_x2(u32::from(sym), nb_bits, base_seq, level);
        for e in dt[at..at + length].iter_mut() {
            *e = d;
        }
        at += length;
    }
}

/// C: `HUF_fillDTableX2Level2`.
#[allow(clippy::too_many_arguments)]
fn fill_dtable_x2_level2(
    dt: &mut [DEltX2],
    base: usize,
    target_log: u32,
    consumed_bits: u32,
    rank_val: &[u32],
    min_weight: i32,
    max_weight1: i32,
    sorted: &[u8],
    rank_start0: &[u32],
    nb_bits_baseline: u32,
    base_seq: u16,
) {
    if min_weight > 1 {
        let d = build_delt_x2(u32::from(base_seq), consumed_bits, 0, 1);
        let skip_size = rank_val[min_weight as usize] as usize;
        for e in dt[base..base + skip_size].iter_mut() {
            *e = d;
        }
    }
    let mut w = min_weight;
    while w < max_weight1 {
        let begin = rank_start0[w as usize] as usize;
        let end = rank_start0[w as usize + 1] as usize;
        let nb_bits = nb_bits_baseline - w as u32;
        let total_bits = nb_bits + consumed_bits;
        fill_dtable_x2_for_weight(
            dt,
            base + rank_val[w as usize] as usize,
            &sorted[begin..end],
            total_bits,
            target_log,
            u32::from(base_seq),
            2,
        );
        w += 1;
    }
}

/// C: `HUF_fillDTableX2`. `rank_start0` is `rankStart0` (unshifted) as in the C call.
fn fill_dtable_x2(
    dt: &mut [DEltX2],
    target_log: u32,
    sorted: &[u8],
    rank_start0: &[u32],
    rank_val_origin: &[[u32; HUF_TABLELOG_MAX as usize + 1]],
    max_weight: u32,
    nb_bits_baseline: u32,
) {
    let rank_val = &rank_val_origin[0];
    let scale_log = nb_bits_baseline as i32 - target_log as i32;
    let min_bits = nb_bits_baseline - max_weight;
    let w_end = max_weight as i32 + 1;
    let mut w = 1i32;
    while w < w_end {
        let begin = rank_start0[w as usize] as usize;
        let end = rank_start0[w as usize + 1] as usize;
        let nb_bits = nb_bits_baseline - w as u32;
        if target_log - nb_bits >= min_bits {
            let mut start = rank_val[w as usize] as usize;
            let length = 1usize << ((target_log - nb_bits) & 0x1F);
            let mut min_weight = nb_bits as i32 + scale_log;
            if min_weight < 1 {
                min_weight = 1;
            }
            for s in begin..end {
                fill_dtable_x2_level2(
                    dt,
                    start,
                    target_log,
                    nb_bits,
                    &rank_val_origin[nb_bits as usize],
                    min_weight,
                    w_end,
                    sorted,
                    rank_start0,
                    nb_bits_baseline,
                    u16::from(sorted[s]),
                );
                start += length;
            }
        } else {
            fill_dtable_x2_for_weight(
                dt,
                rank_val[w as usize] as usize,
                &sorted[begin..end],
                nb_bits,
                target_log,
                0,
                1,
            );
        }
        w += 1;
    }
}

/// C: `HUF_readDTableX2_wksp`. Returns the header size consumed from `src`.
pub fn read_dtable_x2(dt: &mut HufDTable, src: &[u8]) -> ZResult<usize> {
    const TL: usize = HUF_TABLELOG_MAX as usize;
    let mut rank_val = [[0u32; TL + 1]; TL + 1];
    let mut rank_stats = [0u32; TL + 1];
    let mut rank_start0 = [0u32; TL + 3];
    let mut sorted = [0u8; HUF_SYMBOLVALUE_MAX + 1];
    let mut weight_list = [0u8; HUF_SYMBOLVALUE_MAX + 1];

    let mut max_table_log = u32::from(dt.max_table_log);
    if max_table_log > HUF_TABLELOG_MAX {
        return Err(ErrorCode::TableLogTooLarge);
    }
    let st = read_stats(&mut weight_list, &mut rank_stats, src)?;
    let table_log = st.table_log;
    let nb_symbols = st.nb_symbols;

    if table_log > max_table_log {
        return Err(ErrorCode::TableLogTooLarge);
    }
    if table_log <= HUF_DECODER_FAST_TABLELOG && max_table_log > HUF_DECODER_FAST_TABLELOG {
        max_table_log = HUF_DECODER_FAST_TABLELOG;
    }

    let mut max_w = table_log;
    while rank_stats[max_w as usize] == 0 {
        max_w -= 1;
    }

    // rankStart = rank_start0 + 1
    {
        let mut next_rank_start = 0u32;
        for w in 1..(max_w + 1) {
            let curr = next_rank_start;
            next_rank_start += rank_stats[w as usize];
            rank_start0[w as usize + 1] = curr;
        }
        rank_start0[1] = next_rank_start;
        rank_start0[max_w as usize + 2] = next_rank_start;
    }
    {
        for s in 0..nb_symbols as usize {
            let w = weight_list[s] as usize;
            let r = rank_start0[w + 1] as usize;
            rank_start0[w + 1] += 1;
            sorted[r] = s as u8;
        }
        rank_start0[1] = 0;
    }

    {
        let rescale = (max_table_log - table_log) as i32 - 1;
        let mut next_rank_val = 0u32;
        for w in 1..(max_w + 1) {
            let curr = next_rank_val;
            next_rank_val = next_rank_val
                .wrapping_add(rank_stats[w as usize].wrapping_shl((w as i32 + rescale) as u32));
            rank_val[0][w as usize] = curr;
        }
        let min_bits = table_log + 1 - max_w;
        let mut consumed = min_bits;
        while consumed < max_table_log - min_bits + 1 {
            for w in 1..(max_w + 1) {
                rank_val[consumed as usize][w as usize] = rank_val[0][w as usize] >> consumed;
            }
            consumed += 1;
        }
    }

    fill_dtable_x2(
        &mut dt.x2,
        max_table_log,
        &sorted,
        &rank_start0,
        &rank_val,
        max_w,
        table_log + 1,
    );

    dt.table_log = max_table_log as u8;
    dt.table_type = 1;
    Ok(st.consumed)
}

#[inline]
fn decode_symbol_x2(
    bit: &mut BitDStream<'_>,
    dst: &mut [u8],
    op: usize,
    dt: &[DEltX2],
    dt_log: u32,
) -> usize {
    let val = bit.look_bits_fast(dt_log) as usize;
    let e = dt[val];
    dst[op] = (e.sequence & 0xFF) as u8;
    if e.length >= 2 {
        dst[op + 1] = (e.sequence >> 8) as u8;
    }
    bit.skip_bits(u32::from(e.nb_bits));
    e.length as usize
}

/// C: `HUF_decodeLastSymbolX2`.
#[inline]
fn decode_last_symbol_x2(
    bit: &mut BitDStream<'_>,
    dst: &mut [u8],
    op: usize,
    dt: &[DEltX2],
    dt_log: u32,
) -> usize {
    let val = bit.look_bits_fast(dt_log) as usize;
    let e = dt[val];
    dst[op] = (e.sequence & 0xFF) as u8;
    if e.length == 1 {
        bit.skip_bits(u32::from(e.nb_bits));
    } else if bit.bits_consumed < 64 {
        bit.skip_bits(u32::from(e.nb_bits));
        if bit.bits_consumed > 64 {
            bit.bits_consumed = 64;
        }
    }
    1
}

/// C: `HUF_decodeStreamX2`.
fn decode_stream_x2(
    dst: &mut [u8],
    mut p: usize,
    bit: &mut BitDStream<'_>,
    p_end: usize,
    dt: &[DEltX2],
    dt_log: u32,
) -> usize {
    let p_start = p;
    if p_end >= p && p_end - p >= 8 {
        if dt_log <= 11 {
            while bit.reload() == BitDStreamStatus::Unfinished && p + 9 < p_end {
                for _ in 0..5 {
                    p += decode_symbol_x2(bit, dst, p, dt, dt_log);
                }
            }
        } else {
            while bit.reload() == BitDStreamStatus::Unfinished && p + 7 < p_end {
                for _ in 0..4 {
                    p += decode_symbol_x2(bit, dst, p, dt, dt_log);
                }
            }
        }
    } else {
        bit.reload();
    }

    if p_end >= p && p_end - p >= 2 {
        while bit.reload() == BitDStreamStatus::Unfinished && p + 2 <= p_end {
            p += decode_symbol_x2(bit, dst, p, dt, dt_log);
        }
        while p + 2 <= p_end {
            p += decode_symbol_x2(bit, dst, p, dt, dt_log);
        }
    }
    if p < p_end {
        p += decode_last_symbol_x2(bit, dst, p, dt, dt_log);
    }
    p - p_start
}

/// C: `HUF_decompress1X2_usingDTable_internal_body`.
fn decompress_1x2_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let dst_size = dst.len();
    let mut bit = BitDStream::new(csrc)?;
    decode_stream_x2(dst, 0, &mut bit, dst_size, &dt.x2, u32::from(dt.table_log));
    if !bit.end_of_dstream() {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok(dst_size)
}

/// C: `HUF_decompress4X2_usingDTable_internal_fast_c_loop`.
fn fast_c_loop_x2(args: &mut FastArgs, src: &[u8], dst: &mut [u8], dt: &[DEltX2]) {
    let mut bits = args.bits;
    let mut ip = args.ip;
    let mut op = args.op;
    let ilimit = args.ilimit;
    let oend = [args.op[1], args.op[2], args.op[3], args.oend];

    'outer: loop {
        let olimit;
        {
            let mut iters = (ip[0] - ilimit) / 7;
            for stream in 0..4 {
                let oiters = (oend[stream] - op[stream]) / 10;
                iters = iters.min(oiters);
            }
            olimit = op[3] + iters * 5;
            if op[3] + 10 > olimit {
                break;
            }
            for stream in 1..4 {
                if ip[stream] < ip[stream - 1] {
                    break 'outer;
                }
            }
        }
        loop {
            macro_rules! step {
                ($s:expr) => {{
                    let index = (bits[$s] >> 53) as usize;
                    let e = dt[index];
                    dst[op[$s]] = (e.sequence & 0xFF) as u8;
                    dst[op[$s] + 1] = (e.sequence >> 8) as u8;
                    bits[$s] <<= u32::from(e.nb_bits);
                    op[$s] += e.length as usize;
                }};
            }
            for _symbol in 0..5 {
                for stream in 0..3 {
                    step!(stream);
                }
            }
            step!(3);
            for stream in 0..4 {
                step!(3);
                let ctz = bits[stream].trailing_zeros();
                let nb_bits = ctz & 7;
                let nb_bytes = (ctz >> 3) as usize;
                ip[stream] -= nb_bytes;
                bits[stream] = read_le64(src, ip[stream]) | 1;
                bits[stream] <<= nb_bits;
            }
            if op[3] >= olimit {
                break;
            }
        }
    }
    args.bits = bits;
    args.ip = ip;
    args.op = op;
}

/// C: `HUF_decompress4X2_usingDTable_internal_fast`. `Ok(0)` = use fallback.
fn decompress_4x2_fast(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let dst_size = dst.len();
    let mut args = match fast_args_init(dst_size, csrc, dt)? {
        Some(a) => a,
        None => return Ok(0),
    };
    fast_c_loop_x2(&mut args, csrc, dst, &dt.x2);

    let oend = dst_size;
    let segment_size = dst_size.div_ceil(4);
    let mut segment_end = 0usize;
    for i in 0..4 {
        if segment_size <= oend - segment_end {
            segment_end += segment_size;
        } else {
            segment_end = oend;
        }
        let mut bit = init_remaining_dstream(csrc, &args, i, segment_end)?;
        let n = decode_stream_x2(
            dst,
            args.op[i],
            &mut bit,
            segment_end,
            &dt.x2,
            HUF_DECODER_FAST_TABLELOG,
        );
        args.op[i] += n;
        if args.op[i] != segment_end {
            return Err(ErrorCode::CorruptionDetected);
        }
    }
    Ok(dst_size)
}

/// C: `HUF_decompress4X2_usingDTable_internal_body`.
fn decompress_4x2_body(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let c_src_size = csrc.len();
    let dst_size = dst.len();
    if c_src_size < 10 {
        return Err(ErrorCode::CorruptionDetected);
    }
    let oend = dst_size;
    let length1 = read_le16(csrc, 0) as usize;
    let length2 = read_le16(csrc, 2) as usize;
    let length3 = read_le16(csrc, 4) as usize;
    let length4 = c_src_size.wrapping_sub(length1 + length2 + length3 + 6);
    let istart1 = 6usize;
    let istart2 = istart1 + length1;
    let istart3 = istart2 + length2;
    let istart4 = istart3 + length3;
    let segment_size = dst_size.div_ceil(4);
    let op_start2 = segment_size;
    let op_start3 = op_start2 + segment_size;
    let op_start4 = op_start3 + segment_size;
    let (mut op1, mut op2, mut op3, mut op4) = (0usize, op_start2, op_start3, op_start4);
    let dt_log = u32::from(dt.table_log);
    let table = &dt.x2;

    if length4 > c_src_size {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op_start4 > oend {
        return Err(ErrorCode::CorruptionDetected);
    }
    if dst_size < 6 {
        return Err(ErrorCode::CorruptionDetected);
    }
    let mut b1 = BitDStream::new(&csrc[istart1..istart1 + length1])?;
    let mut b2 = BitDStream::new(&csrc[istart2..istart2 + length2])?;
    let mut b3 = BitDStream::new(&csrc[istart3..istart3 + length3])?;
    let mut b4 = BitDStream::new(&csrc[istart4..istart4 + length4])?;

    let olimit = oend as isize - 7;
    let mut end_signal = true;
    if oend - op4 >= 8 {
        while end_signal && (op4 as isize) < olimit {
            for _round in 0..4 {
                op1 += decode_symbol_x2(&mut b1, dst, op1, table, dt_log);
                op2 += decode_symbol_x2(&mut b2, dst, op2, table, dt_log);
                op3 += decode_symbol_x2(&mut b3, dst, op3, table, dt_log);
                op4 += decode_symbol_x2(&mut b4, dst, op4, table, dt_log);
            }
            end_signal = (b1.reload_fast() == BitDStreamStatus::Unfinished)
                & (b2.reload_fast() == BitDStreamStatus::Unfinished)
                & (b3.reload_fast() == BitDStreamStatus::Unfinished)
                & (b4.reload_fast() == BitDStreamStatus::Unfinished);
        }
    }

    if op1 > op_start2 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op2 > op_start3 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if op3 > op_start4 {
        return Err(ErrorCode::CorruptionDetected);
    }

    decode_stream_x2(dst, op1, &mut b1, op_start2, table, dt_log);
    decode_stream_x2(dst, op2, &mut b2, op_start3, table, dt_log);
    decode_stream_x2(dst, op3, &mut b3, op_start4, table, dt_log);
    decode_stream_x2(dst, op4, &mut b4, oend, table, dt_log);

    if !(b1.end_of_dstream() && b2.end_of_dstream() && b3.end_of_dstream() && b4.end_of_dstream()) {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok(dst_size)
}

/// C: `HUF_decompress4X2_usingDTable_internal`.
fn decompress_4x2_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    let r = decompress_4x2_fast(dst, csrc, dt)?;
    if r != 0 {
        return Ok(r);
    }
    decompress_4x2_body(dst, csrc, dt)
}

// ---------------------------------------------------------------------------------------
// Selectors / public entry points (C: HUF_decompress*_wksp / _usingDTable)
// ---------------------------------------------------------------------------------------

/// C: `algoTime` table.
const ALGO_TIME: [[(u32, u32); 2]; 16] = [
    [(0, 0), (1, 1)],
    [(0, 0), (1, 1)],
    [(150, 216), (381, 119)],
    [(170, 205), (514, 112)],
    [(177, 199), (539, 110)],
    [(197, 194), (644, 107)],
    [(221, 192), (735, 107)],
    [(256, 189), (881, 106)],
    [(359, 188), (1167, 109)],
    [(582, 187), (1570, 114)],
    [(688, 187), (1712, 122)],
    [(825, 186), (1965, 136)],
    [(976, 185), (2131, 150)],
    [(1180, 186), (2070, 175)],
    [(1377, 185), (1731, 202)],
    [(1412, 185), (1695, 202)],
];

/// C: `HUF_selectDecoder`. 0 = X1, 1 = X2.
pub fn select_decoder(dst_size: usize, c_src_size: usize) -> u32 {
    let q = if c_src_size >= dst_size {
        15
    } else {
        (c_src_size * 16 / dst_size) as u32
    };
    let d256 = (dst_size >> 8) as u32;
    let a0 = ALGO_TIME[q as usize][0];
    let a1 = ALGO_TIME[q as usize][1];
    let dtime0 = a0.0.wrapping_add(a0.1.wrapping_mul(d256));
    let mut dtime1 = a1.0.wrapping_add(a1.1.wrapping_mul(d256));
    dtime1 = dtime1.wrapping_add(dtime1 >> 5);
    u32::from(dtime1 < dtime0)
}

/// C: `HUF_decompress1X_usingDTable`.
pub fn decompress_1x_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    if dt.table_type != 0 {
        decompress_1x2_using_dtable(dst, csrc, dt)
    } else {
        decompress_1x1_using_dtable(dst, csrc, dt)
    }
}

/// C: `HUF_decompress4X_usingDTable`.
pub fn decompress_4x_using_dtable(dst: &mut [u8], csrc: &[u8], dt: &HufDTable) -> ZResult<usize> {
    if dt.table_type != 0 {
        decompress_4x2_using_dtable(dst, csrc, dt)
    } else {
        decompress_4x1_using_dtable(dst, csrc, dt)
    }
}

/// C: `HUF_decompress1X1_DCtx_wksp` (builds the X1 table into `dt`).
pub fn decompress_1x1_dctx(dt: &mut HufDTable, dst: &mut [u8], csrc: &[u8]) -> ZResult<usize> {
    let h = read_dtable_x1(dt, csrc)?;
    if h >= csrc.len() {
        return Err(ErrorCode::SrcSizeWrong);
    }
    decompress_1x1_using_dtable(dst, &csrc[h..], dt)
}

/// C: `HUF_decompress4X_hufOnly_wksp`.
pub fn decompress_4x_huf_only(dt: &mut HufDTable, dst: &mut [u8], csrc: &[u8]) -> ZResult<usize> {
    let dst_size = dst.len();
    if dst_size == 0 {
        return Err(ErrorCode::DstSizeTooSmall);
    }
    if csrc.is_empty() {
        return Err(ErrorCode::CorruptionDetected);
    }
    if select_decoder(dst_size, csrc.len()) != 0 {
        let h = read_dtable_x2(dt, csrc)?;
        if h >= csrc.len() {
            return Err(ErrorCode::SrcSizeWrong);
        }
        decompress_4x2_using_dtable(dst, &csrc[h..], dt)
    } else {
        let h = read_dtable_x1(dt, csrc)?;
        if h >= csrc.len() {
            return Err(ErrorCode::SrcSizeWrong);
        }
        decompress_4x1_using_dtable(dst, &csrc[h..], dt)
    }
}
