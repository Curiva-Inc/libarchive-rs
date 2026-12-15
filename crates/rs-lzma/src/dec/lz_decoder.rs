//! `lz/lz_decoder.[ch]`: the sliding dictionary and the `lz_decode` glue shared by the LZMA1 and LZMA2 decoders.
//!
//! DEVIATION: the C `next` coder slot of `lz_decode` is unreachable for decoders (LZMA is always the last filter
//! of a chain and therefore has no `next`), so it is not ported. The dictionary buffer is grown lazily (zero
//! filled) instead of being allocated up front; the logical `size` is identical, so every observable behaviour
//! (including the memory-usage figures reported by the decoders) is unchanged.
use crate::common::types::*;
use crate::common::NextCoder;

/// `lzma_dict`.
pub struct Dict {
    pub buf: Vec<u8>,
    pub pos: usize,
    pub full: usize,
    pub limit: usize,
    pub size: usize,
    pub need_reset: bool,
}

impl Dict {
    #[inline]
    pub fn get(&self, distance: u32) -> u8 {
        dict_get(&self.buf, self.size, self.pos, self.full, distance)
    }
    #[inline]
    pub fn is_distance_valid(&self, distance: usize) -> bool {
        self.full > distance
    }
}

/// `dict_get`. Reading before the first byte of an empty dictionary yields 0 (the C zeroes `buf[size - 1]`).
#[inline]
pub fn dict_get(buf: &[u8], size: usize, pos: usize, full: usize, distance: u32) -> u8 {
    let d = distance as usize;
    if d < pos {
        buf[pos - d - 1]
    } else if full == size {
        buf[pos + size - d - 1]
    } else {
        0
    }
}

/// `dict_repeat` operating on local copies of `pos`/`full`/`limit`; returns `true` when `*len != 0` afterwards.
pub fn dict_repeat(
    buf: &mut [u8],
    size: usize,
    pos: &mut usize,
    full: &mut usize,
    limit: usize,
    distance: u32,
    len: &mut u32,
) -> bool {
    let dict_avail = limit - *pos;
    let mut left = (dict_avail.min(*len as usize)) as u32;
    *len -= left;
    let d = distance as usize;
    if d < left as usize {
        // Overlapping copy: repeat byte by byte.
        loop {
            let b = dict_get(buf, size, *pos, *full, distance);
            buf[*pos] = b;
            *pos += 1;
            left -= 1;
            if left == 0 {
                break;
            }
        }
    } else if d < *pos {
        let src = *pos - d - 1;
        buf.copy_within(src..src + left as usize, *pos);
        *pos += left as usize;
    } else {
        debug_assert!(*full == size);
        let copy_pos = *pos + size - d - 1;
        let mut copy_size = size - copy_pos;
        if copy_size < left as usize {
            buf.copy_within(copy_pos..copy_pos + copy_size, *pos);
            *pos += copy_size;
            copy_size = left as usize - copy_size;
            buf.copy_within(0..copy_size, *pos);
            *pos += copy_size;
        } else {
            buf.copy_within(copy_pos..copy_pos + left as usize, *pos);
            *pos += left as usize;
        }
    }
    if *full < *pos {
        *full = *pos;
    }
    *len != 0
}

/// The decoder half the `lz_decode` wrapper drives (`lzma_lz_decoder`).
pub trait LzCode {
    /// `lz.code`
    fn lz_code(&mut self, dict: &mut Dict, input: &[u8], in_pos: &mut usize) -> Ret;
    /// Initial `dict_size`, preset dictionary (`lzma_lz_options`).
    fn lz_options(&self) -> (usize, Vec<u8>);
}

/// `lzma_coder` of lz_decoder.c with `next.code == NULL`.
pub struct LzDecoder<C: LzCode> {
    pub dict: Dict,
    pub lz: C,
}

fn lz_decoder_reset(dict: &mut Dict) {
    dict.pos = 0;
    dict.full = 0;
    dict.need_reset = false;
}

impl<C: LzCode> LzDecoder<C> {
    /// `lzma_lz_decoder_init` (after `lz_init` produced `lz`).
    pub fn new(lz: C) -> Self {
        let (mut dict_size, preset) = lz.lz_options();
        if dict_size < 4096 {
            dict_size = 4096;
        }
        dict_size = (dict_size + 15) & !15usize;
        let mut dict = Dict {
            buf: Vec::new(),
            pos: 0,
            full: 0,
            limit: 0,
            size: dict_size,
            need_reset: false,
        };
        lz_decoder_reset(&mut dict);
        if !preset.is_empty() {
            let copy_size = preset.len().min(dict_size);
            let offset = preset.len() - copy_size;
            dict.buf = preset[offset..offset + copy_size].to_vec();
            dict.pos = copy_size;
            dict.full = copy_size;
        }
        LzDecoder { dict, lz }
    }

    fn decode_buffer(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
    ) -> Ret {
        loop {
            if self.dict.pos == self.dict.size {
                self.dict.pos = 0;
            }
            let dict_start = self.dict.pos;
            self.dict.limit =
                self.dict.pos + (out.len() - *out_pos).min(self.dict.size - self.dict.pos);
            if self.dict.buf.len() < self.dict.limit {
                let n = self
                    .dict
                    .limit
                    .max(self.dict.buf.len().saturating_mul(2))
                    .min(self.dict.size);
                self.dict.buf.resize(n, 0);
            }
            let ret = self.lz.lz_code(&mut self.dict, input, in_pos);
            let copy_size = self.dict.pos - dict_start;
            if copy_size > 0 {
                out[*out_pos..*out_pos + copy_size]
                    .copy_from_slice(&self.dict.buf[dict_start..dict_start + copy_size]);
            }
            *out_pos += copy_size;
            if self.dict.need_reset {
                lz_decoder_reset(&mut self.dict);
                if ret != Ret::Ok || *out_pos == out.len() {
                    return ret;
                }
            } else if ret != Ret::Ok || *out_pos == out.len() || self.dict.pos < self.dict.size {
                return ret;
            }
        }
    }
}

impl<C: LzCode> NextCoder for LzDecoder<C> {
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        _a: Action,
    ) -> Ret {
        self.decode_buffer(input, in_pos, out, out_pos)
    }
}
