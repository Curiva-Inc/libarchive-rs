//! Huffman shared pieces (C: lib/common/entropy_common.c `HUF_readStats`, huf.h constants).

use super::consts::HUF_TABLELOG_MAX;
use super::error::{ErrorCode, ZResult};
use super::fse;
use super::mem::highbit32;

/// Result of `read_stats` (the sizes are returned separately).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HufStats {
    /// Bytes consumed from the source (`iSize + 1`).
    pub consumed: usize,
    /// Number of symbols (`oSize + 1`).
    pub nb_symbols: u32,
    pub table_log: u32,
}

/// C: `HUF_readStats`. `huff_weight` is the weights output (`hwSize == huff_weight.len()`),
/// `rank_stats` must hold at least `HUF_TABLELOG_MAX + 1` entries.
pub fn read_stats(huff_weight: &mut [u8], rank_stats: &mut [u32], src: &[u8]) -> ZResult<HufStats> {
    let hw_size = huff_weight.len();
    let src_size = src.len();
    if src_size == 0 {
        return Err(ErrorCode::SrcSizeWrong);
    }
    let mut i_size = src[0] as usize;
    let o_size: usize;
    if i_size >= 128 {
        o_size = i_size - 127;
        i_size = o_size.div_ceil(2);
        if i_size + 1 > src_size {
            return Err(ErrorCode::SrcSizeWrong);
        }
        if o_size >= hw_size {
            return Err(ErrorCode::CorruptionDetected);
        }
        let ip = &src[1..];
        let mut n = 0;
        while n < o_size {
            huff_weight[n] = ip[n / 2] >> 4;
            huff_weight[n + 1] = ip[n / 2] & 15;
            n += 2;
        }
    } else {
        if i_size + 1 > src_size {
            return Err(ErrorCode::SrcSizeWrong);
        }
        // hwSize - 1 values decoded, as the last one is implied.
        o_size = fse::decompress(&mut huff_weight[..hw_size - 1], &src[1..1 + i_size], 6)?;
    }

    for r in rank_stats[..=HUF_TABLELOG_MAX as usize].iter_mut() {
        *r = 0;
    }
    let mut weight_total: u32 = 0;
    for &w in huff_weight.iter().take(o_size) {
        if u32::from(w) > HUF_TABLELOG_MAX {
            return Err(ErrorCode::CorruptionDetected);
        }
        rank_stats[w as usize] += 1;
        weight_total += (1u32 << w) >> 1;
    }
    if weight_total == 0 {
        return Err(ErrorCode::CorruptionDetected);
    }

    let table_log = highbit32(weight_total) + 1;
    if table_log > HUF_TABLELOG_MAX {
        return Err(ErrorCode::CorruptionDetected);
    }
    let total = 1u32 << table_log;
    let rest = total - weight_total;
    let verif = 1u32 << highbit32(rest);
    let last_weight = highbit32(rest) + 1;
    if verif != rest {
        return Err(ErrorCode::CorruptionDetected);
    }
    huff_weight[o_size] = last_weight as u8;
    rank_stats[last_weight as usize] += 1;

    if rank_stats[1] < 2 || (rank_stats[1] & 1) != 0 {
        return Err(ErrorCode::CorruptionDetected);
    }
    Ok(HufStats {
        consumed: i_size + 1,
        nb_symbols: (o_size + 1) as u32,
        table_log,
    })
}
