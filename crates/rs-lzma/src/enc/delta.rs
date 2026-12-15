//! Delta filter encoder: C: liblzma/delta/delta_{common,encoder}.c
use crate::common::delta::{
    lzma_delta_coder_memusage as common_memusage, LZMA_DELTA_DIST_MAX, LZMA_DELTA_DIST_MIN,
};
use crate::common::types::*;
use crate::common::NextCoder;

pub struct DeltaCoder {
    next: Option<Box<dyn NextCoder>>,
    distance: usize,
    pos: u8,
    history: [u8; LZMA_DELTA_DIST_MAX as usize],
}

fn delta_opts(options: &FilterOptions) -> Option<&DeltaOptions> {
    match options {
        FilterOptions::Delta(o) => Some(o),
        _ => None,
    }
}

// C: delta_common.c:lzma_delta_coder_memusage
pub fn lzma_delta_coder_memusage(options: &FilterOptions) -> u64 {
    common_memusage(delta_opts(options))
}

// C: delta_encoder.c:lzma_delta_props_encode
pub fn lzma_delta_props_encode(options: &FilterOptions, out: &mut [u8]) -> Ret {
    if lzma_delta_coder_memusage(options) == u64::MAX {
        return Ret::ProgError;
    }
    if let FilterOptions::Delta(o) = options {
        out[0] = (o.dist - LZMA_DELTA_DIST_MIN) as u8;
    }
    Ret::Ok
}

impl DeltaCoder {
    // C: delta_common.c:lzma_delta_coder_init
    pub fn new(options: &FilterOptions) -> Result<DeltaCoder, Ret> {
        if lzma_delta_coder_memusage(options) == u64::MAX {
            return Err(Ret::OptionsError);
        }
        let dist = match options {
            FilterOptions::Delta(o) => o.dist,
            _ => unreachable!(),
        };
        Ok(DeltaCoder {
            next: None,
            distance: dist as usize,
            pos: 0,
            history: [0; 256],
        })
    }

    pub fn set_next(&mut self, next: Box<dyn NextCoder>) {
        self.next = Some(next);
    }

    // C: delta_encoder.c:copy_and_encode
    fn copy_and_encode(&mut self, input: &[u8], out: &mut [u8]) {
        let distance = self.distance;
        for i in 0..input.len() {
            let tmp = self.history[(distance + self.pos as usize) & 0xFF];
            self.history[self.pos as usize & 0xFF] = input[i];
            self.pos = self.pos.wrapping_sub(1);
            out[i] = input[i].wrapping_sub(tmp);
        }
    }

    // C: delta_encoder.c:encode_in_place
    fn encode_in_place(&mut self, buffer: &mut [u8]) {
        let distance = self.distance;
        for b in buffer.iter_mut() {
            let tmp = self.history[(distance + self.pos as usize) & 0xFF];
            self.history[self.pos as usize & 0xFF] = *b;
            self.pos = self.pos.wrapping_sub(1);
            *b = b.wrapping_sub(tmp);
        }
    }
}

impl NextCoder for DeltaCoder {
    // C: delta_encoder.c:delta_encode
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let ret;
        if self.next.is_none() {
            let in_avail = input.len() - *in_pos;
            let out_avail = out.len() - *out_pos;
            let size = in_avail.min(out_avail);
            if size > 0 {
                let (i, o) = (&input[*in_pos..*in_pos + size], *out_pos);
                // `copy_and_encode` borrows self mutably and `out` separately.
                self.copy_and_encode(i, &mut out[o..o + size]);
            }
            *in_pos += size;
            *out_pos += size;
            ret = if action != Action::Run && *in_pos == input.len() {
                Ret::StreamEnd
            } else {
                Ret::Ok
            };
        } else {
            let out_start = *out_pos;
            ret = self
                .next
                .as_mut()
                .unwrap()
                .code(input, in_pos, out, out_pos, action);
            let size = *out_pos - out_start;
            if size > 0 {
                self.encode_in_place(&mut out[out_start..out_start + size]);
            }
        }
        ret
    }
}
