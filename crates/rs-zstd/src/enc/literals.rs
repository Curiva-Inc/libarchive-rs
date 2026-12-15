//! Literals section encoder. C: lib/compress/zstd_compress_literals.c
use super::huf::{self, HufCTable, HufRepeat};
use super::util::{wr16, wr24, wr32};
use super::{Res, Strategy, ZErr};

pub const SET_BASIC: u32 = 0;
pub const SET_RLE: u32 = 1;
pub const SET_COMPRESSED: u32 = 2;
pub const SET_REPEAT: u32 = 3;

pub const LIT_HUF_LOG: u32 = 11;
pub const MIN_LITERALS_FOR_4_STREAMS: usize = 6;

#[derive(Clone, Default)]
pub struct HufCTables {
    pub ctable: HufCTable,
    pub repeat_mode: HufRepeatMode,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HufRepeatMode(pub HufRepeat);
impl Default for HufRepeatMode {
    fn default() -> Self {
        HufRepeatMode(HufRepeat::None)
    }
}

/// C: ZSTD_minGain
pub fn min_gain(src_size: usize, strat: Strategy) -> usize {
    let minlog = if strat as u32 >= Strategy::BtUltra as u32 {
        strat as u32 - 1
    } else {
        6
    };
    (src_size >> minlog) + 2
}

/// C: ZSTD_noCompressLiterals
pub fn no_compress_literals(dst: &mut [u8], src: &[u8]) -> Res<usize> {
    let src_size = src.len();
    let fl_size = 1 + (src_size > 31) as usize + (src_size > 4095) as usize;
    if src_size + fl_size > dst.len() {
        return Err(ZErr::DstSizeTooSmall);
    }
    match fl_size {
        1 => dst[0] = (SET_BASIC + ((src_size as u32) << 3)) as u8,
        2 => wr16(
            dst,
            0,
            (SET_BASIC + (1 << 2) + ((src_size as u32) << 4)) as u16,
        ),
        _ => wr32(dst, 0, SET_BASIC + (3 << 2) + ((src_size as u32) << 4)),
    }
    dst[fl_size..fl_size + src_size].copy_from_slice(src);
    Ok(src_size + fl_size)
}

fn all_bytes_identical(src: &[u8]) -> bool {
    let b = src[0];
    src[1..].iter().all(|&x| x == b)
}

/// C: ZSTD_compressRleLiteralsBlock
pub fn compress_rle_literals_block(dst: &mut [u8], src: &[u8]) -> usize {
    let src_size = src.len();
    let fl_size = 1 + (src_size > 31) as usize + (src_size > 4095) as usize;
    match fl_size {
        1 => dst[0] = (SET_RLE + ((src_size as u32) << 3)) as u8,
        2 => wr16(
            dst,
            0,
            (SET_RLE + (1 << 2) + ((src_size as u32) << 4)) as u16,
        ),
        _ => wr32(dst, 0, SET_RLE + (3 << 2) + ((src_size as u32) << 4)),
    }
    dst[fl_size] = src[0];
    fl_size + 1
}

fn min_literals_to_compress(strategy: Strategy, huf_repeat: HufRepeat) -> usize {
    let shift = (9 - strategy as i32).min(3);
    if huf_repeat == HufRepeat::Valid {
        6
    } else {
        8usize << shift
    }
}

/// C: ZSTD_compressLiterals
pub fn compress_literals(
    dst: &mut [u8],
    src: &[u8],
    prev_huf: &HufCTables,
    next_huf: &mut HufCTables,
    strategy: Strategy,
    disable_literal_compression: bool,
    suspect_uncompressible: bool,
) -> Res<usize> {
    let src_size = src.len();
    let dst_capacity = dst.len();
    let lh_size = 3 + (src_size >= 1024) as usize + (src_size >= 16 * 1024) as usize;
    let mut single_stream = src_size < 256;
    let mut h_type = SET_COMPRESSED;

    *next_huf = prev_huf.clone();

    if disable_literal_compression {
        return no_compress_literals(dst, src);
    }
    if src_size < min_literals_to_compress(strategy, prev_huf.repeat_mode.0) {
        return no_compress_literals(dst, src);
    }
    if dst_capacity < lh_size + 1 {
        return Err(ZErr::DstSizeTooSmall);
    }
    let c_lit_size: Res<usize>;
    {
        let mut repeat = prev_huf.repeat_mode.0;
        let flags = (if (strategy as u32) < Strategy::Lazy as u32 && src_size <= 1024 {
            huf::FLAG_PREFER_REPEAT
        } else {
            0
        }) | (if strategy as u32 >= Strategy::BtUltra as u32 {
            huf::FLAG_OPTIMAL_DEPTH
        } else {
            0
        }) | (if suspect_uncompressible {
            huf::FLAG_SUSPECT_UNCOMPRESSIBLE
        } else {
            0
        });
        if repeat == HufRepeat::Valid && lh_size == 3 {
            single_stream = true;
        }
        c_lit_size = huf::compress_repeat(
            &mut dst[lh_size..],
            src,
            huf::HUF_SYMBOLVALUE_MAX,
            LIT_HUF_LOG,
            !single_stream,
            &mut next_huf.ctable,
            &mut repeat,
            flags,
        );
        if repeat != HufRepeat::None {
            h_type = SET_REPEAT;
        }
        next_huf.repeat_mode = HufRepeatMode(prev_huf.repeat_mode.0);
        // C passes &repeat (a local copy) only; nextHuf->repeatMode keeps the value copied from prevHuf
    }
    let c_lit_size = match c_lit_size {
        Ok(v) => v,
        Err(_) => {
            *next_huf = prev_huf.clone();
            return no_compress_literals(dst, src);
        }
    };
    {
        let min_gain = min_gain(src_size, strategy);
        if c_lit_size == 0 || c_lit_size >= src_size.wrapping_sub(min_gain) {
            *next_huf = prev_huf.clone();
            return no_compress_literals(dst, src);
        }
    }
    if c_lit_size == 1 && (src_size >= 8 || all_bytes_identical(src)) {
        *next_huf = prev_huf.clone();
        return Ok(compress_rle_literals_block(dst, src));
    }
    if h_type == SET_COMPRESSED {
        next_huf.repeat_mode = HufRepeatMode(HufRepeat::Check);
    }
    match lh_size {
        3 => {
            let lhc = h_type
                + ((!single_stream) as u32) * 4
                + ((src_size as u32) << 4)
                + ((c_lit_size as u32) << 14);
            wr24(dst, 0, lhc);
        }
        4 => {
            let lhc = h_type + (2 << 2) + ((src_size as u32) << 4) + ((c_lit_size as u32) << 18);
            wr32(dst, 0, lhc);
        }
        _ => {
            let lhc = h_type + (3 << 2) + ((src_size as u32) << 4) + ((c_lit_size as u32) << 22);
            wr32(dst, 0, lhc);
            dst[4] = (c_lit_size >> 10) as u8;
        }
    }
    Ok(lh_size + c_lit_size)
}
