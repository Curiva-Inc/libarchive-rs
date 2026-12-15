//! Sequences encoding. C: lib/compress/zstd_compress_sequences.c
use super::fse::{self, BitC, CState, FseCTable};
use super::{Res, Strategy, ZErr};
use crate::common::consts::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FseRepeat {
    None,
    Check,
    Valid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DefaultPolicy {
    Disallowed,
    Allowed,
}

pub type SeqSet = SymbolEncodingType;
pub const SET_BASIC: SymbolEncodingType = SymbolEncodingType::Basic;
pub const SET_RLE: SymbolEncodingType = SymbolEncodingType::Rle;
pub const SET_COMPRESSED: SymbolEncodingType = SymbolEncodingType::Compressed;
pub const SET_REPEAT: SymbolEncodingType = SymbolEncodingType::Repeat;

static K_INVERSE_PROBABILITY_LOG256: [u32; 256] = [
    0, 2048, 1792, 1642, 1536, 1453, 1386, 1329, 1280, 1236, 1197, 1162, 1130, 1100, 1073, 1047,
    1024, 1001, 980, 960, 941, 923, 906, 889, 874, 859, 844, 830, 817, 804, 791, 779, 768, 756,
    745, 734, 724, 714, 704, 694, 685, 676, 667, 658, 650, 642, 633, 626, 618, 610, 603, 595, 588,
    581, 574, 567, 561, 554, 548, 542, 535, 529, 523, 517, 512, 506, 500, 495, 489, 484, 478, 473,
    468, 463, 458, 453, 448, 443, 438, 434, 429, 424, 420, 415, 411, 407, 402, 398, 394, 390, 386,
    382, 377, 373, 370, 366, 362, 358, 354, 350, 347, 343, 339, 336, 332, 329, 325, 322, 318, 315,
    311, 308, 305, 302, 298, 295, 292, 289, 286, 282, 279, 276, 273, 270, 267, 264, 261, 258, 256,
    253, 250, 247, 244, 241, 239, 236, 233, 230, 228, 225, 222, 220, 217, 215, 212, 209, 207, 204,
    202, 199, 197, 194, 192, 190, 187, 185, 182, 180, 178, 175, 173, 171, 168, 166, 164, 162, 159,
    157, 155, 153, 151, 149, 146, 144, 142, 140, 138, 136, 134, 132, 130, 128, 126, 123, 121, 119,
    117, 115, 114, 112, 110, 108, 106, 104, 102, 100, 98, 96, 94, 93, 91, 89, 87, 85, 83, 82, 80,
    78, 76, 74, 73, 71, 69, 67, 66, 64, 62, 61, 59, 57, 55, 54, 52, 50, 49, 47, 46, 44, 42, 41, 39,
    37, 36, 34, 33, 31, 30, 28, 26, 25, 23, 22, 20, 19, 17, 16, 14, 13, 11, 10, 8, 7, 5, 4, 2, 1,
];

/// C: ZSTD_useLowProbCount
fn use_low_prob_count(nb_seq: usize) -> bool {
    nb_seq >= 2048
}

/// C: ZSTD_NCountCost
fn ncount_cost(count: &[u32], max: u32, nb_seq: usize, fse_log: u32) -> Res<usize> {
    let mut wksp = [0u8; fse::FSE_NCOUNTBOUND];
    let mut norm = [0i16; MAX_SEQ + 1];
    let table_log = fse::optimal_table_log(fse_log, nb_seq, max);
    fse::normalize_count(
        &mut norm,
        table_log,
        count,
        nb_seq,
        max,
        use_low_prob_count(nb_seq),
    )?;
    fse::write_ncount(&mut wksp, &norm, max, table_log)
}

/// C: ZSTD_entropyCost
fn entropy_cost(count: &[u32], max: u32, total: usize) -> usize {
    let mut cost: u32 = 0;
    for s in 0..=max as usize {
        let mut norm = ((256 * count[s] as u64) / total as u64) as u32;
        if count[s] != 0 && norm == 0 {
            norm = 1;
        }
        cost =
            cost.wrapping_add(count[s].wrapping_mul(K_INVERSE_PROBABILITY_LOG256[norm as usize]));
    }
    (cost >> 8) as usize
}

/// C: ZSTD_fseBitCost
pub fn fse_bit_cost(ctable: &FseCTable, count: &[u32], max: u32) -> Res<usize> {
    const K_ACCURACY_LOG: u32 = 8;
    let mut cost: usize = 0;
    if ctable.max_symbol < max {
        return Err(ZErr::Generic);
    }
    for s in 0..=max {
        let table_log = ctable.table_log;
        let bad_cost = (table_log + 1) << K_ACCURACY_LOG;
        let bit_cost = fse::bit_cost(ctable, table_log, s, K_ACCURACY_LOG);
        if count[s as usize] == 0 {
            continue;
        }
        if bit_cost >= bad_cost {
            return Err(ZErr::Generic);
        }
        cost += count[s as usize] as usize * bit_cost as usize;
    }
    Ok(cost >> K_ACCURACY_LOG)
}

/// C: ZSTD_crossEntropyCost
pub fn cross_entropy_cost(norm: &[i16], accuracy_log: u32, count: &[u32], max: u32) -> usize {
    let shift = 8 - accuracy_log;
    let mut cost: usize = 0;
    for s in 0..=max as usize {
        let norm_acc: u32 = if norm[s] != -1 { norm[s] as u32 } else { 1 };
        let norm256 = norm_acc << shift;
        cost = cost.wrapping_add(
            count[s].wrapping_mul(K_INVERSE_PROBABILITY_LOG256[norm256 as usize]) as usize,
        );
    }
    cost >> 8
}

/// C: ZSTD_selectEncodingType
#[allow(clippy::too_many_arguments)]
pub fn select_encoding_type(
    repeat_mode: &mut FseRepeat,
    count: &[u32],
    max: u32,
    most_frequent: usize,
    nb_seq: usize,
    fse_log: u32,
    prev_ctable: &FseCTable,
    default_norm: &[i16],
    default_norm_log: u32,
    is_default_allowed: DefaultPolicy,
    strategy: Strategy,
) -> Res<SymbolEncodingType> {
    let allowed = is_default_allowed == DefaultPolicy::Allowed;
    if most_frequent == nb_seq {
        *repeat_mode = FseRepeat::None;
        if allowed && nb_seq <= 2 {
            return Ok(SET_BASIC);
        }
        return Ok(SET_RLE);
    }
    if (strategy as u32) < Strategy::Lazy as u32 {
        if allowed {
            let static_fse_nb_seq_max = 1000usize;
            let mult = 10 - strategy as usize;
            let base_log = 3;
            let dynamic_fse_nb_seq_min = ((1usize << default_norm_log) * mult) >> base_log;
            if *repeat_mode == FseRepeat::Valid && nb_seq < static_fse_nb_seq_max {
                return Ok(SET_REPEAT);
            }
            if nb_seq < dynamic_fse_nb_seq_min || most_frequent < (nb_seq >> (default_norm_log - 1))
            {
                *repeat_mode = FseRepeat::None;
                return Ok(SET_BASIC);
            }
        }
    } else {
        // error values are compared as huge numbers (ERROR(GENERIC) = (size_t)-1)
        let basic_cost = if allowed {
            cross_entropy_cost(default_norm, default_norm_log, count, max)
        } else {
            generic_error()
        };
        let repeat_cost = if *repeat_mode != FseRepeat::None {
            fse_bit_cost(prev_ctable, count, max).unwrap_or_else(|_| generic_error())
        } else {
            generic_error()
        };
        let ncount_cost = ncount_cost(count, max, nb_seq, fse_log)?;
        let compressed_cost = (ncount_cost << 3) + entropy_cost(count, max, nb_seq);
        if basic_cost <= repeat_cost && basic_cost <= compressed_cost {
            *repeat_mode = FseRepeat::None;
            return Ok(SET_BASIC);
        }
        if repeat_cost <= compressed_cost {
            return Ok(SET_REPEAT);
        }
    }
    *repeat_mode = FseRepeat::Check;
    Ok(SET_COMPRESSED)
}

/// C: ERROR(GENERIC) as a size_t value
#[inline]
fn generic_error() -> usize {
    usize::MAX
}

/// C: ZSTD_buildCTable. Returns the number of bytes written into `dst`.
#[allow(clippy::too_many_arguments)]
pub fn build_ctable(
    dst: &mut [u8],
    next_ctable: &mut FseCTable,
    fse_log: u32,
    ty: SymbolEncodingType,
    count: &mut [u32],
    max: u32,
    code_table: &[u8],
    nb_seq: usize,
    default_norm: &[i16],
    default_norm_log: u32,
    default_max: u32,
    prev_ctable: &FseCTable,
) -> Res<usize> {
    match ty {
        SymbolEncodingType::Rle => {
            fse::build_ctable_rle(next_ctable, max as u8);
            if dst.is_empty() {
                return Err(ZErr::DstSizeTooSmall);
            }
            dst[0] = code_table[0];
            Ok(1)
        }
        SymbolEncodingType::Repeat => {
            *next_ctable = prev_ctable.clone();
            Ok(0)
        }
        SymbolEncodingType::Basic => {
            fse::build_ctable(next_ctable, default_norm, default_max, default_norm_log)?;
            Ok(0)
        }
        SymbolEncodingType::Compressed => {
            let mut norm = [0i16; MAX_SEQ + 1];
            let mut nb_seq_1 = nb_seq;
            let table_log = fse::optimal_table_log(fse_log, nb_seq, max);
            if count[code_table[nb_seq - 1] as usize] > 1 {
                count[code_table[nb_seq - 1] as usize] -= 1;
                nb_seq_1 -= 1;
            }
            fse::normalize_count(
                &mut norm,
                table_log,
                count,
                nb_seq_1,
                max,
                use_low_prob_count(nb_seq_1),
            )?;
            let ncount_size = fse::write_ncount(dst, &norm, max, table_log)?;
            fse::build_ctable(next_ctable, &norm, max, table_log)?;
            Ok(ncount_size)
        }
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct SeqDef {
    pub off_base: u32,
    pub lit_length: u16,
    pub ml_base: u16,
}

/// C: ZSTD_encodeSequences
#[allow(clippy::too_many_arguments)]
pub fn encode_sequences(
    dst: &mut [u8],
    ct_match_length: &FseCTable,
    ml_code_table: &[u8],
    ct_offset_bits: &FseCTable,
    of_code_table: &[u8],
    ct_lit_length: &FseCTable,
    ll_code_table: &[u8],
    sequences: &[SeqDef],
    nb_seq: usize,
    long_offsets: bool,
) -> Res<usize> {
    let mut block_stream = BitC::new(dst).map_err(|_| ZErr::DstSizeTooSmall)?;
    let mut state_match_length = CState::init2(ct_match_length, ml_code_table[nb_seq - 1] as u32);
    let mut state_offset_bits = CState::init2(ct_offset_bits, of_code_table[nb_seq - 1] as u32);
    let mut state_lit_length = CState::init2(ct_lit_length, ll_code_table[nb_seq - 1] as u32);
    const STREAM_ACCUMULATOR_MIN: u32 = 57;
    {
        let last = &sequences[nb_seq - 1];
        block_stream.add_bits(
            last.lit_length as u64,
            LL_BITS[ll_code_table[nb_seq - 1] as usize] as u32,
        );
        block_stream.add_bits(
            last.ml_base as u64,
            ML_BITS[ml_code_table[nb_seq - 1] as usize] as u32,
        );
        if long_offsets {
            let of_bits = of_code_table[nb_seq - 1] as u32;
            let extra_bits = of_bits - of_bits.min(STREAM_ACCUMULATOR_MIN - 1);
            if extra_bits != 0 {
                block_stream.add_bits(last.off_base as u64, extra_bits);
                block_stream.flush_bits();
            }
            block_stream.add_bits((last.off_base >> extra_bits) as u64, of_bits - extra_bits);
        } else {
            block_stream.add_bits(last.off_base as u64, of_code_table[nb_seq - 1] as u32);
        }
        block_stream.flush_bits();
    }
    if nb_seq >= 2 {
        let mut n = nb_seq - 2;
        loop {
            let ll_code = ll_code_table[n];
            let of_code = of_code_table[n];
            let ml_code = ml_code_table[n];
            let ll_bits = LL_BITS[ll_code as usize] as u32;
            let of_bits = of_code as u32;
            let ml_bits = ML_BITS[ml_code as usize] as u32;
            state_offset_bits.encode(&mut block_stream, ct_offset_bits, of_code as u32);
            state_match_length.encode(&mut block_stream, ct_match_length, ml_code as u32);
            state_lit_length.encode(&mut block_stream, ct_lit_length, ll_code as u32);
            if of_bits + ml_bits + ll_bits >= 64 - 7 - (LL_FSE_LOG + ML_FSE_LOG + OFF_FSE_LOG) {
                block_stream.flush_bits();
            }
            block_stream.add_bits(sequences[n].lit_length as u64, ll_bits);
            block_stream.add_bits(sequences[n].ml_base as u64, ml_bits);
            if of_bits + ml_bits + ll_bits > 56 {
                block_stream.flush_bits();
            }
            if long_offsets {
                let extra_bits = of_bits - of_bits.min(STREAM_ACCUMULATOR_MIN - 1);
                if extra_bits != 0 {
                    block_stream.add_bits(sequences[n].off_base as u64, extra_bits);
                    block_stream.flush_bits();
                }
                block_stream.add_bits(
                    (sequences[n].off_base >> extra_bits) as u64,
                    of_bits - extra_bits,
                );
            } else {
                block_stream.add_bits(sequences[n].off_base as u64, of_bits);
            }
            block_stream.flush_bits();
            if n == 0 {
                break;
            }
            n -= 1;
        }
    }
    state_match_length.flush(&mut block_stream);
    state_offset_bits.flush(&mut block_stream);
    state_lit_length.flush(&mut block_stream);
    let stream_size = block_stream.close();
    if stream_size == 0 {
        return Err(ZErr::DstSizeTooSmall);
    }
    Ok(stream_size)
}
