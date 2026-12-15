//! `simple/*.c`: the branch-call-jump (BCJ) filters and the generic `simple_coder` wrapper. Shared by the decoder
//! and the encoder (`is_encoder` selects the direction, exactly like the C).
use super::coder::NextCoder;
use super::types::*;

/// Which BCJ filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimpleKind {
    X86,
    PowerPc,
    Ia64,
    Arm,
    ArmThumb,
    Arm64,
    Sparc,
}

impl SimpleKind {
    pub fn from_id(id: u64) -> Option<SimpleKind> {
        Some(match id {
            LZMA_FILTER_X86 => SimpleKind::X86,
            LZMA_FILTER_POWERPC => SimpleKind::PowerPc,
            LZMA_FILTER_IA64 => SimpleKind::Ia64,
            LZMA_FILTER_ARM => SimpleKind::Arm,
            LZMA_FILTER_ARMTHUMB => SimpleKind::ArmThumb,
            LZMA_FILTER_ARM64 => SimpleKind::Arm64,
            LZMA_FILTER_SPARC => SimpleKind::Sparc,
            _ => return None,
        })
    }
    /// `(unfiltered_max, alignment)` as passed to `lzma_simple_coder_init`.
    pub fn params(self) -> (usize, u32) {
        match self {
            SimpleKind::X86 => (5, 1),
            SimpleKind::PowerPc => (4, 4),
            SimpleKind::Ia64 => (16, 16),
            SimpleKind::Arm => (4, 4),
            SimpleKind::ArmThumb => (4, 2),
            SimpleKind::Arm64 => (4, 4),
            SimpleKind::Sparc => (4, 4),
        }
    }
}

/// `lzma_simple_x86` state.
#[derive(Clone, Copy)]
pub struct X86State {
    pub prev_mask: u32,
    pub prev_pos: u32,
}

fn test86_ms_byte(b: u8) -> bool {
    b == 0 || b == 0xFF
}

/// `x86_code`.
pub fn x86_code(
    st: &mut X86State,
    now_pos: u32,
    is_encoder: bool,
    buffer: &mut [u8],
    size: usize,
) -> usize {
    const MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_mask = st.prev_mask;
    let mut prev_pos = st.prev_pos;
    if size < 5 {
        return 0;
    }
    if now_pos.wrapping_sub(prev_pos) > 5 {
        prev_pos = now_pos.wrapping_sub(5);
    }
    let limit = size - 5;
    let mut buffer_pos = 0usize;
    while buffer_pos <= limit {
        let mut b = buffer[buffer_pos];
        if b != 0xE8 && b != 0xE9 {
            buffer_pos += 1;
            continue;
        }
        let offset = now_pos
            .wrapping_add(buffer_pos as u32)
            .wrapping_sub(prev_pos);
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
        if test86_ms_byte(b)
            && MASK_TO_ALLOWED_STATUS[((prev_mask >> 1) & 0x7) as usize]
            && (prev_mask >> 1) < 0x10
        {
            let mut src = ((b as u32) << 24)
                | ((buffer[buffer_pos + 3] as u32) << 16)
                | ((buffer[buffer_pos + 2] as u32) << 8)
                | (buffer[buffer_pos + 1] as u32);
            let mut dest;
            loop {
                if is_encoder {
                    dest =
                        src.wrapping_add(now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5));
                } else {
                    dest =
                        src.wrapping_sub(now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5));
                }
                if prev_mask == 0 {
                    break;
                }
                let i = MASK_TO_BIT_NUMBER[(prev_mask >> 1) as usize];
                b = (dest >> (24 - i * 8)) as u8;
                if !test86_ms_byte(b) {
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
            if test86_ms_byte(b) {
                prev_mask |= 0x10;
            }
        }
    }
    st.prev_mask = prev_mask;
    st.prev_pos = prev_pos;
    buffer_pos
}

/// `powerpc_code`.
pub fn powerpc_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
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

/// `ia64_code`.
pub fn ia64_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    const BRANCH_TABLE: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    let mut i = 0usize;
    while i + 16 <= size {
        let instr_template = (buffer[i] & 0x1F) as usize;
        let mask = BRANCH_TABLE[instr_template];
        let mut bit_pos = 5u32;
        for slot in 0..3u32 {
            if (mask >> slot) & 1 != 0 {
                let byte_pos = (bit_pos >> 3) as usize;
                let bit_res = bit_pos & 0x7;
                let mut instruction = 0u64;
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
                    inst_norm &= !(0x8FFFFFu64 << 13);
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

/// `arm_code`.
pub fn arm_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if buffer[i + 3] == 0xEB {
            let mut src =
                ((buffer[i + 2] as u32) << 16) | ((buffer[i + 1] as u32) << 8) | (buffer[i] as u32);
            src <<= 2;
            let mut dest = if is_encoder {
                now_pos
                    .wrapping_add(i as u32)
                    .wrapping_add(8)
                    .wrapping_add(src)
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

/// `armthumb_code`.
pub fn armthumb_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if (buffer[i + 1] & 0xF8) == 0xF0 && (buffer[i + 3] & 0xF8) == 0xF8 {
            let mut src = (((buffer[i + 1] as u32) & 7) << 19)
                | ((buffer[i] as u32) << 11)
                | (((buffer[i + 3] as u32) & 7) << 8)
                | (buffer[i + 2] as u32);
            src <<= 1;
            let mut dest = if is_encoder {
                now_pos
                    .wrapping_add(i as u32)
                    .wrapping_add(4)
                    .wrapping_add(src)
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

/// `arm64_code`.
pub fn arm64_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        let mut pc = now_pos.wrapping_add(i as u32);
        let mut instr =
            u32::from_le_bytes([buffer[i], buffer[i + 1], buffer[i + 2], buffer[i + 3]]);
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

/// `sparc_code`.
pub fn sparc_code(now_pos: u32, is_encoder: bool, buffer: &mut [u8], size: usize) -> usize {
    let mut i = 0usize;
    while i + 4 <= size {
        if (buffer[i] == 0x40 && (buffer[i + 1] & 0xC0) == 0x00)
            || (buffer[i] == 0x7F && (buffer[i + 1] & 0xC0) == 0xC0)
        {
            let mut src = ((buffer[i] as u32) << 24)
                | ((buffer[i + 1] as u32) << 16)
                | ((buffer[i + 2] as u32) << 8)
                | (buffer[i + 3] as u32);
            src <<= 2;
            let mut dest = if is_encoder {
                now_pos.wrapping_add(i as u32).wrapping_add(src)
            } else {
                src.wrapping_sub(now_pos.wrapping_add(i as u32))
            };
            dest >>= 2;
            dest = ((0u32.wrapping_sub((dest >> 22) & 1)) << 22 & 0x3FFF_FFFF)
                | (dest & 0x3F_FFFF)
                | 0x4000_0000;
            buffer[i] = (dest >> 24) as u8;
            buffer[i + 1] = (dest >> 16) as u8;
            buffer[i + 2] = (dest >> 8) as u8;
            buffer[i + 3] = dest as u8;
        }
        i += 4;
    }
    i
}

/// `lzma_simple_coder` (`simple_coder.c`).
pub struct SimpleCoder {
    next: Box<dyn NextCoder>,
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
    /// `lzma_simple_coder_init` + the per-filter init. `options` is the filter's `lzma_options_bcj` (or None).
    pub fn new(
        kind: SimpleKind,
        options: Option<&BcjOptions>,
        is_encoder: bool,
        next: Box<dyn NextCoder>,
    ) -> Result<SimpleCoder, Ret> {
        let (unfiltered_max, alignment) = kind.params();
        let now_pos = match options {
            Some(o) => {
                if o.start_offset & (alignment - 1) != 0 {
                    return Err(Ret::OptionsError);
                }
                o.start_offset
            }
            None => 0,
        };
        Ok(SimpleCoder {
            next,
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

    fn filter(&mut self, buf: &mut [u8], size: usize) -> usize {
        let now = self.now_pos;
        let enc = self.is_encoder;
        match self.kind {
            SimpleKind::X86 => x86_code(&mut self.x86, now, enc, buf, size),
            SimpleKind::PowerPc => powerpc_code(now, enc, buf, size),
            SimpleKind::Ia64 => ia64_code(now, enc, buf, size),
            SimpleKind::Arm => arm_code(now, enc, buf, size),
            SimpleKind::ArmThumb => armthumb_code(now, enc, buf, size),
            SimpleKind::Arm64 => arm64_code(now, enc, buf, size),
            SimpleKind::Sparc => sparc_code(now, enc, buf, size),
        }
    }

    fn call_filter(&mut self, buf: &mut [u8], size: usize) -> usize {
        let filtered = self.filter(buf, size);
        self.now_pos = self.now_pos.wrapping_add(filtered as u32);
        filtered
    }

    fn copy_or_code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let ret = self.next.code(input, in_pos, out, out_pos, action);
        if ret == Ret::StreamEnd {
            self.end_was_reached = true;
        } else if ret != Ret::Ok {
            return ret;
        }
        Ret::Ok
    }
}

impl NextCoder for SimpleCoder {
    /// `simple_code`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        if action == Action::SyncFlush {
            return Ret::OptionsError;
        }
        if self.pos < self.filtered {
            let (p, f) = (self.pos, self.filtered);
            let n = (f - p).min(out.len() - *out_pos);
            out[*out_pos..*out_pos + n].copy_from_slice(&self.buffer[p..p + n]);
            self.pos += n;
            *out_pos += n;
            if self.pos < self.filtered {
                return Ret::Ok;
            }
            if self.end_was_reached {
                return Ret::StreamEnd;
            }
        }
        self.filtered = 0;
        let out_avail = out.len() - *out_pos;
        let buf_avail = self.size - self.pos;
        if out_avail > buf_avail || buf_avail == 0 {
            let out_start = *out_pos;
            if buf_avail > 0 {
                out[*out_pos..*out_pos + buf_avail]
                    .copy_from_slice(&self.buffer[self.pos..self.pos + buf_avail]);
            }
            *out_pos += buf_avail;
            let ret = self.copy_or_code(input, in_pos, out, out_pos, action);
            if ret != Ret::Ok {
                return ret;
            }
            let size = *out_pos - out_start;
            let filtered = if size == 0 {
                0
            } else {
                // Filter the freshly produced bytes in place inside `out`.
                self.call_filter(&mut out[out_start..out_start + size], size)
            };
            let unfiltered = size - filtered;
            self.pos = 0;
            self.size = unfiltered;
            if self.end_was_reached {
                self.size = 0;
            } else if unfiltered > 0 {
                *out_pos -= unfiltered;
                let src = *out_pos;
                self.buffer[..unfiltered].copy_from_slice(&out[src..src + unfiltered]);
            }
        } else if self.pos > 0 {
            self.buffer.copy_within(self.pos..self.pos + buf_avail, 0);
            self.size -= self.pos;
            self.pos = 0;
        }
        debug_assert!(self.pos == 0);
        if self.size > 0 {
            let alloc = self.allocated;
            let mut size = self.size;
            let mut tmp = std::mem::take(&mut self.buffer);
            let ret = {
                let r = self
                    .next
                    .code(input, in_pos, &mut tmp[..alloc], &mut size, action);
                if r == Ret::StreamEnd {
                    self.end_was_reached = true;
                    Ret::Ok
                } else {
                    r
                }
            };
            self.size = size;
            if ret != Ret::Ok {
                self.buffer = tmp;
                return ret;
            }
            let sz = self.size;
            self.filtered = self.call_filter(&mut tmp, sz);
            if self.end_was_reached {
                self.filtered = self.size;
            }
            let mut pos = self.pos;
            let filtered = self.filtered;
            bufcpy_range(&tmp, &mut pos, filtered, out, out_pos);
            self.pos = pos;
            self.buffer = tmp;
        }
        if self.end_was_reached && self.pos == self.size {
            return Ret::StreamEnd;
        }
        Ret::Ok
    }
}

fn bufcpy_range(buf: &[u8], pos: &mut usize, end: usize, out: &mut [u8], out_pos: &mut usize) {
    let n = (end - *pos).min(out.len() - *out_pos);
    out[*out_pos..*out_pos + n].copy_from_slice(&buf[*pos..*pos + n]);
    *pos += n;
    *out_pos += n;
}
