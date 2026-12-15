//! BCJ ("simple") filter encoders: C: liblzma/simple/{simple_coder,x86,arm,armthumb,arm64,
//! powerpc,ia64,sparc}.c. (liblzma 5.4.5 has no RISC-V filter.)
use super::lz::bufcpy;
use crate::common::types::*;
use crate::common::NextCoder;

/// Filter-specific state (`lzma_simple_x86` for x86, nothing for the others).
#[derive(Clone, Copy)]
pub enum SimpleKind {
    X86 { prev_mask: u32, prev_pos: u32 },
    PowerPc,
    Ia64,
    Arm,
    ArmThumb,
    Arm64,
    Sparc,
}

// C: x86.c:x86_code
fn x86_code(prev_mask_io: &mut u32, prev_pos_io: &mut u32, now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    const MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_mask = *prev_mask_io;
    let mut prev_pos = *prev_pos_io;
    if size < 5 {
        return 0;
    }
    if now_pos.wrapping_sub(prev_pos) > 5 {
        prev_pos = now_pos.wrapping_sub(5);
    }
    let limit = size - 5;
    let mut buffer_pos = 0usize;
    let test86 = |b: u8| b == 0 || b == 0xFF;
    while buffer_pos <= limit {
        let mut b = buffer[buffer_pos];
        if b != 0xE8 && b != 0xE9 {
            buffer_pos += 1;
            continue;
        }
        let offset = now_pos.wrapping_add(buffer_pos as u32).wrapping_sub(prev_pos);
        prev_pos = now_pos.wrapping_add(buffer_pos as u32);
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        b = buffer[buffer_pos + 4];
        if test86(b) && MASK_TO_ALLOWED_STATUS[((prev_mask >> 1) & 0x7) as usize] && (prev_mask >> 1) < 0x10 {
            let mut src = ((b as u32) << 24)
                | ((buffer[buffer_pos + 3] as u32) << 16)
                | ((buffer[buffer_pos + 2] as u32) << 8)
                | (buffer[buffer_pos + 1] as u32);
            let mut dest;
            loop {
                if is_encoder {
                    dest = src.wrapping_add(now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5));
                } else {
                    dest = src.wrapping_sub(now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5));
                }
                if prev_mask == 0 {
                    break;
                }
                let i = MASK_TO_BIT_NUMBER[(prev_mask >> 1) as usize];
                b = (dest >> (24 - i * 8)) as u8;
                if !test86(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - i * 8)) - 1);
            }
            buffer[buffer_pos + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
            buffer[buffer_pos + 3] = (dest >> 16) as u8;
            buffer[buffer_pos + 2] = (dest >> 8) as u8;
            buffer[buffer_pos + 1] = dest as u8;
            buffer_pos += 5;
            prev_mask = 0;
        } else {
            buffer_pos += 1;
            prev_mask |= 1;
            if test86(b) {
                prev_mask |= 0x10;
            }
        }
    }
    *prev_mask_io = prev_mask;
    *prev_pos_io = prev_pos;
    buffer_pos
}

// C: arm.c:arm_code
fn arm_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if buffer[i + 3] == 0xEB {
            let mut src = ((buffer[i + 2] as u32) << 16) | ((buffer[i + 1] as u32) << 8) | buffer[i] as u32;
            src <<= 2;
            let mut dest = if is_encoder {
                now_pos.wrapping_add(i as u32).wrapping_add(8).wrapping_add(src)
            } else {
                src.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(8))
            };
            dest >>= 2;
            buffer[i + 2] = (dest >> 16) as u8;
            buffer[i + 1] = (dest >> 8) as u8;
            buffer[i] = dest as u8;
        }
        i += 4;
    }
    i
}

// C: armthumb.c:armthumb_code
fn armthumb_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if (buffer[i + 1] & 0xF8) == 0xF0 && (buffer[i + 3] & 0xF8) == 0xF8 {
            let mut src = (((buffer[i + 1] as u32) & 7) << 19)
                | ((buffer[i] as u32) << 11)
                | (((buffer[i + 3] as u32) & 7) << 8)
                | buffer[i + 2] as u32;
            src <<= 1;
            let mut dest = if is_encoder {
                now_pos.wrapping_add(i as u32).wrapping_add(4).wrapping_add(src)
            } else {
                src.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(4))
            };
            dest >>= 1;
            buffer[i + 1] = 0xF0 | ((dest >> 19) & 0x7) as u8;
            buffer[i] = (dest >> 11) as u8;
            buffer[i + 3] = 0xF8 | ((dest >> 8) & 0x7) as u8;
            buffer[i + 2] = dest as u8;
            i += 2;
        }
        i += 2;
    }
    i
}

// C: arm64.c:arm64_code
fn arm64_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        let mut pc = now_pos.wrapping_add(i as u32);
        let mut instr = u32::from_le_bytes([buffer[i], buffer[i + 1], buffer[i + 2], buffer[i + 3]]);
        if (instr >> 26) == 0x25 {
            let src = instr;
            instr = 0x9400_0000;
            pc >>= 2;
            if !is_encoder {
                pc = 0u32.wrapping_sub(pc);
            }
            instr |= src.wrapping_add(pc) & 0x03FF_FFFF;
            buffer[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if (instr & 0x9F00_0000) == 0x9000_0000 {
            let src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
            if (src.wrapping_add(0x0002_0000) & 0x001C_0000) != 0 {
                i += 4;
                continue;
            }
            instr &= 0x9000_001F;
            pc >>= 12;
            if !is_encoder {
                pc = 0u32.wrapping_sub(pc);
            }
            let dest = src.wrapping_add(pc);
            instr |= (dest & 3) << 29;
            instr |= (dest & 0x0003_FFFC) << 3;
            instr |= (0u32.wrapping_sub(dest & 0x0002_0000)) & 0x00E0_0000;
            buffer[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        }
        i += 4;
    }
    i
}

// C: powerpc.c:powerpc_code
fn powerpc_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if (buffer[i] >> 2) == 0x12 && (buffer[i + 3] & 3) == 1 {
            let src = (((buffer[i] as u32) & 3) << 24)
                | ((buffer[i + 1] as u32) << 16)
                | ((buffer[i + 2] as u32) << 8)
                | ((buffer[i + 3] as u32) & !3u32);
            let dest = if is_encoder {
                now_pos.wrapping_add(i as u32).wrapping_add(src)
            } else {
                src.wrapping_sub(now_pos.wrapping_add(i as u32))
            };
            buffer[i] = 0x48 | ((dest >> 24) & 0x03) as u8;
            buffer[i + 1] = (dest >> 16) as u8;
            buffer[i + 2] = (dest >> 8) as u8;
            buffer[i + 3] &= 0x03;
            buffer[i + 3] |= dest as u8;
        }
        i += 4;
    }
    i
}

// C: ia64.c:ia64_code
fn ia64_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    const BRANCH_TABLE: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0,
    ];
    let mut i = 0usize;
    while i + 16 <= size {
        let instr_template = (buffer[i] & 0x1F) as usize;
        let mask = BRANCH_TABLE[instr_template];
        let mut bit_pos: u32 = 5;
        for slot in 0..3 {
            if ((mask >> slot) & 1) != 0 {
                let byte_pos = (bit_pos >> 3) as usize;
                let bit_res = bit_pos & 0x7;
                let mut instruction: u64 = 0;
                for j in 0..6 {
                    instruction += (buffer[i + j + byte_pos] as u64) << (8 * j);
                }
                let mut inst_norm = instruction >> bit_res;
                if ((inst_norm >> 37) & 0xF) == 0x5 && ((inst_norm >> 9) & 0x7) == 0 {
                    let mut src = ((inst_norm >> 13) & 0xFFFFF) as u32;
                    src |= (((inst_norm >> 36) & 1) as u32) << 20;
                    src <<= 4;
                    let mut dest = if is_encoder {
                        now_pos.wrapping_add(i as u32).wrapping_add(src)
                    } else {
                        src.wrapping_sub(now_pos.wrapping_add(i as u32))
                    };
                    dest >>= 4;
                    inst_norm &= !((0x8FFFFFu64) << 13);
                    inst_norm |= ((dest & 0xFFFFF) as u64) << 13;
                    inst_norm |= ((dest & 0x100000) as u64) << (36 - 20);
                    instruction &= (1u64 << bit_res) - 1;
                    instruction |= inst_norm << bit_res;
                    for j in 0..6 {
                        buffer[i + j + byte_pos] = (instruction >> (8 * j)) as u8;
                    }
                }
            }
            bit_pos += 41;
        }
        i += 16;
    }
    i
}

// C: sparc.c:sparc_code
fn sparc_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if (buffer[i] == 0x40 && (buffer[i + 1] & 0xC0) == 0x00) || (buffer[i] == 0x7F && (buffer[i + 1] & 0xC0) == 0xC0) {
            let mut src = ((buffer[i] as u32) << 24)
                | ((buffer[i + 1] as u32) << 16)
                | ((buffer[i + 2] as u32) << 8)
                | buffer[i + 3] as u32;
            src <<= 2;
            let mut dest = if is_encoder {
                now_pos.wrapping_add(i as u32).wrapping_add(src)
            } else {
                src.wrapping_sub(now_pos.wrapping_add(i as u32))
            };
            dest >>= 2;
            dest = (((0u32.wrapping_sub((dest >> 22) & 1)) << 22) & 0x3FFF_FFFF) | (dest & 0x3F_FFFF) | 0x4000_0000;
            buffer[i] = (dest >> 24) as u8;
            buffer[i + 1] = (dest >> 16) as u8;
            buffer[i + 2] = (dest >> 8) as u8;
            buffer[i + 3] = dest as u8;
        }
        i += 4;
    }
    i
}

/// `lzma_simple_coder`.
pub struct SimpleCoder {
    next: Option<Box<dyn NextCoder>>,
    end_was_reached: bool,
    is_encoder: bool,
    kind: SimpleKind,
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
        let (kind, unfiltered_max, alignment): (SimpleKind, usize, u32) = match id {
            LZMA_FILTER_X86 => (SimpleKind::X86 { prev_mask: 0, prev_pos: 0u32.wrapping_sub(5) }, 5, 1),
            LZMA_FILTER_POWERPC => (SimpleKind::PowerPc, 4, 4),
            LZMA_FILTER_IA64 => (SimpleKind::Ia64, 16, 16),
            LZMA_FILTER_ARM => (SimpleKind::Arm, 4, 4),
            LZMA_FILTER_ARMTHUMB => (SimpleKind::ArmThumb, 4, 2),
            LZMA_FILTER_ARM64 => (SimpleKind::Arm64, 4, 4),
            LZMA_FILTER_SPARC => (SimpleKind::Sparc, 4, 4),
            _ => return Err(Ret::OptionsError),
        };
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
    fn call_filter(kind: &mut SimpleKind, now_pos: &mut u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
        let np = *now_pos;
        let filtered = match kind {
            SimpleKind::X86 { prev_mask, prev_pos } => x86_code(prev_mask, prev_pos, np, is_encoder, buffer, size),
            SimpleKind::PowerPc => powerpc_code(np, is_encoder, buffer, size),
            SimpleKind::Ia64 => ia64_code(np, is_encoder, buffer, size),
            SimpleKind::Arm => arm_code(np, is_encoder, buffer, size),
            SimpleKind::ArmThumb => armthumb_code(np, is_encoder, buffer, size),
            SimpleKind::Arm64 => arm64_code(np, is_encoder, buffer, size),
            SimpleKind::Sparc => sparc_code(np, is_encoder, buffer, size),
        };
        *now_pos = np.wrapping_add(filtered as u32);
        filtered
    }
}

impl NextCoder for SimpleCoder {
    // C: simple_coder.c:simple_code
    fn code(&mut self, input: &[u8], in_pos: &mut usize, out: &mut [u8], out_pos: &mut usize, action: Action) -> Ret {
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
                out[*out_pos..*out_pos + buf_avail].copy_from_slice(&self.buffer[self.pos..self.pos + buf_avail]);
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
                Self::call_filter(&mut self.kind, &mut self.now_pos, self.is_encoder, &mut out[out_start..], size)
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
            self.filtered = Self::call_filter(&mut self.kind, &mut self.now_pos, self.is_encoder, &mut self.buffer, size);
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
