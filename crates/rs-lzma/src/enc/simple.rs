//! BCJ ("simple") filter encoder wrapper: C: liblzma/simple/simple_coder.c (encoder side, where the
//! coder may be the first in the chain and so has no `next`). The filter kernels (x86, arm, armthumb,
//! arm64, powerpc, ia64, sparc) are shared with the decoder in `common::simple`.
//! (liblzma 5.4.5 has no RISC-V filter.)
use super::lz::bufcpy;
use crate::common::simple::*;
use crate::common::types::*;
use crate::common::NextCoder;

/// `lzma_simple_coder`.
pub struct SimpleCoder {
    next: Option<Box<dyn NextCoder>>,
    end_was_reached: bool,
    is_encoder: bool,
    kind: SimpleKind,
    x86: X86State,
    now_pos: u32,
    allocated: usize,
    pos: usize,
    filtered: usize,
    size: usize,
    buffer: Vec<u8>,
}

impl SimpleCoder {
    // C: simple_coder.c:lzma_simple_coder_init (+ the per-filter *_coder_init)
    pub fn new(id: u64, options: &FilterOptions, is_encoder: bool) -> Result<SimpleCoder, Ret> {
        let kind = SimpleKind::from_id(id).ok_or(Ret::OptionsError)?;
        let (unfiltered_max, alignment) = kind.params();
        let now_pos = match options {
            FilterOptions::Bcj(o) => {
                if o.start_offset & (alignment - 1) != 0 {
                    return Err(Ret::OptionsError);
                }
                o.start_offset
            }
            _ => 0,
        };
        Ok(SimpleCoder {
            next: None,
            end_was_reached: false,
            is_encoder,
            kind,
            x86: X86State {
                prev_mask: 0,
                prev_pos: 0u32.wrapping_sub(5),
            },
            now_pos,
            allocated: 2 * unfiltered_max,
            pos: 0,
            filtered: 0,
            size: 0,
            buffer: vec![0u8; 2 * unfiltered_max],
        })
    }

    pub fn set_next(&mut self, next: Box<dyn NextCoder>) {
        self.next = Some(next);
    }
}

// C: simple_coder.c:copy_or_code
#[allow(clippy::too_many_arguments)]
fn copy_or_code(
    next: &mut Option<Box<dyn NextCoder>>,
    end_was_reached: &mut bool,
    is_encoder: bool,
    input: &[u8],
    in_pos: &mut usize,
    out: &mut [u8],
    out_pos: &mut usize,
    action: Action,
) -> Ret {
    debug_assert!(!*end_was_reached);
    match next {
        None => {
            bufcpy(input, in_pos, out, out_pos);
            if is_encoder && action == Action::Finish && *in_pos == input.len() {
                *end_was_reached = true;
            }
        }
        Some(n) => {
            let ret = n.code(input, in_pos, out, out_pos, action);
            if ret == Ret::StreamEnd {
                *end_was_reached = true;
            } else if ret != Ret::Ok {
                return ret;
            }
        }
    }
    Ret::Ok
}

impl SimpleCoder {
    // C: simple_coder.c:call_filter
    fn call_filter(&mut self, buf: &mut [u8], size: usize) -> usize {
        let now = self.now_pos;
        let enc = self.is_encoder;
        let filtered = match self.kind {
            SimpleKind::X86 => x86_code(&mut self.x86, now, enc, buf, size),
            SimpleKind::PowerPc => powerpc_code(now, enc, buf, size),
            SimpleKind::Ia64 => ia64_code(now, enc, buf, size),
            SimpleKind::Arm => arm_code(now, enc, buf, size),
            SimpleKind::ArmThumb => armthumb_code(now, enc, buf, size),
            SimpleKind::Arm64 => arm64_code(now, enc, buf, size),
            SimpleKind::Sparc => sparc_code(now, enc, buf, size),
        };
        self.now_pos = now.wrapping_add(filtered as u32);
        filtered
    }
}

impl NextCoder for SimpleCoder {
    // C: simple_coder.c:simple_code
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let out_size = out.len();
        if action == Action::SyncFlush {
            return Ret::OptionsError;
        }
        if self.pos < self.filtered {
            let mut p = self.pos;
            let n = (self.filtered - p).min(out_size - *out_pos);
            out[*out_pos..*out_pos + n].copy_from_slice(&self.buffer[p..p + n]);
            p += n;
            *out_pos += n;
            self.pos = p;
            if self.pos < self.filtered {
                return Ret::Ok;
            }
            if self.end_was_reached {
                debug_assert!(self.filtered == self.size);
                return Ret::StreamEnd;
            }
        }
        self.filtered = 0;
        debug_assert!(!self.end_was_reached);

        let out_avail = out_size - *out_pos;
        let buf_avail = self.size - self.pos;
        if out_avail > buf_avail || buf_avail == 0 {
            let out_start = *out_pos;
            if buf_avail > 0 {
                out[*out_pos..*out_pos + buf_avail]
                    .copy_from_slice(&self.buffer[self.pos..self.pos + buf_avail]);
            }
            *out_pos += buf_avail;

            let ret = copy_or_code(
                &mut self.next,
                &mut self.end_was_reached,
                self.is_encoder,
                input,
                in_pos,
                out,
                out_pos,
                action,
            );
            if ret != Ret::Ok {
                return ret;
            }

            let size = *out_pos - out_start;
            let filtered = if size == 0 {
                0
            } else {
                self.call_filter(&mut out[out_start..], size)
            };
            let unfiltered = size - filtered;
            debug_assert!(unfiltered <= self.allocated / 2);
            self.pos = 0;
            self.size = unfiltered;
            if self.end_was_reached {
                self.size = 0;
            } else if unfiltered > 0 {
                *out_pos -= unfiltered;
                self.buffer[..unfiltered].copy_from_slice(&out[*out_pos..*out_pos + unfiltered]);
            }
        } else if self.pos > 0 {
            self.buffer.copy_within(self.pos..self.pos + buf_avail, 0);
            self.size -= self.pos;
            self.pos = 0;
        }
        debug_assert!(self.pos == 0);

        if self.size > 0 {
            let allocated = self.allocated;
            let ret = copy_or_code(
                &mut self.next,
                &mut self.end_was_reached,
                self.is_encoder,
                input,
                in_pos,
                &mut self.buffer[..allocated],
                &mut self.size,
                action,
            );
            if ret != Ret::Ok {
                return ret;
            }
            let size = self.size;
            let mut tmp = std::mem::take(&mut self.buffer);
            self.filtered = self.call_filter(&mut tmp, size);
            self.buffer = tmp;
            if self.end_was_reached {
                self.filtered = self.size;
            }
            let mut p = self.pos;
            let n = (self.filtered - p).min(out_size - *out_pos);
            out[*out_pos..*out_pos + n].copy_from_slice(&self.buffer[p..p + n]);
            p += n;
            *out_pos += n;
            self.pos = p;
        }

        if self.end_was_reached && self.pos == self.size {
            return Ret::StreamEnd;
        }
        Ret::Ok
    }
}
