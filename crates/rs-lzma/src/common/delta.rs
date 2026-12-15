//! `delta/delta_common.c` + the decoder half of `delta_decoder.c`.
use super::coder::NextCoder;
use super::types::*;

pub const LZMA_DELTA_DIST_MIN: u32 = 1;
pub const LZMA_DELTA_DIST_MAX: u32 = 256;
pub const LZMA_DELTA_TYPE_BYTE: u32 = 0;
/// `sizeof(lzma_delta_coder)` on LP64 (measured against `lzma_raw_decoder_memusage`).
pub const DELTA_CODER_SIZE: u64 = 352;

/// `lzma_delta_coder_memusage`: `u64::MAX` for invalid options.
pub fn lzma_delta_coder_memusage(o: Option<&DeltaOptions>) -> u64 {
    match o {
        Some(o)
            if o.delta_type == LZMA_DELTA_TYPE_BYTE
                && o.dist >= LZMA_DELTA_DIST_MIN
                && o.dist <= LZMA_DELTA_DIST_MAX =>
        {
            DELTA_CODER_SIZE
        }
        _ => u64::MAX,
    }
}

/// `lzma_delta_props_decode`.
pub fn lzma_delta_props_decode(props: &[u8]) -> Result<DeltaOptions, Ret> {
    if props.len() != 1 {
        return Err(Ret::OptionsError);
    }
    Ok(DeltaOptions {
        delta_type: LZMA_DELTA_TYPE_BYTE,
        dist: props[0] as u32 + 1,
    })
}

/// `lzma_delta_coder` (decoder direction).
pub struct DeltaDecoder {
    next: Box<dyn NextCoder>,
    distance: usize,
    pos: u8,
    history: [u8; 256],
}

impl DeltaDecoder {
    /// `lzma_delta_coder_init`.
    pub fn new(o: Option<&DeltaOptions>, next: Box<dyn NextCoder>) -> Result<DeltaDecoder, Ret> {
        if lzma_delta_coder_memusage(o) == u64::MAX {
            return Err(Ret::OptionsError);
        }
        Ok(DeltaDecoder {
            next,
            distance: o.map_or(0, |o| o.dist as usize),
            pos: 0,
            history: [0; 256],
        })
    }
}

impl NextCoder for DeltaDecoder {
    /// `delta_decode`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let out_start = *out_pos;
        let ret = self.next.code(input, in_pos, out, out_pos, action);
        for b in &mut out[out_start..*out_pos] {
            *b = b.wrapping_add(self.history[(self.distance + self.pos as usize) & 0xFF]);
            self.history[self.pos as usize & 0xFF] = *b;
            self.pos = self.pos.wrapping_sub(1);
        }
        ret
    }
}
