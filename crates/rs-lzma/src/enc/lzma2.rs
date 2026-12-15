//! LZMA2 encoder: C: liblzma/lzma/lzma2_encoder.c
use super::fastpos::get_dist_slot;
use super::lz::{LzCode, LzEncoder, LzOptions, Mf};
use super::lzma::*;
use crate::common::types::*;
use crate::common::NextCoder;

pub const LZMA2_UNCOMPRESSED_MAX: u32 = 1 << 21;
pub const LZMA2_HEADER_MAX: usize = 6;
pub const LZMA2_HEADER_UNCOMPRESSED: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Init,
    LzmaEncode,
    LzmaCopy,
    UncompressedHeader,
    UncompressedCopy,
}

pub struct Lzma2Coder {
    sequence: Seq,
    lzma: Box<Lzma1Encoder>,
    opt_cur: LzmaOptions,
    need_properties: bool,
    need_state_reset: bool,
    need_dictionary_reset: bool,
    uncompressed_size: usize,
    compressed_size: usize,
    buf_pos: usize,
    buf: Vec<u8>, // LZMA2_HEADER_MAX + LZMA2_CHUNK_MAX
}

impl Lzma2Coder {
    // C: lzma2_encoder.c:lzma2_header_lzma
    fn header_lzma(&mut self) {
        debug_assert!(
            self.uncompressed_size > 0 && self.uncompressed_size <= LZMA2_UNCOMPRESSED_MAX as usize
        );
        debug_assert!(self.compressed_size > 0 && self.compressed_size <= LZMA2_CHUNK_MAX as usize);
        let mut pos;
        if self.need_properties {
            pos = 0;
            if self.need_dictionary_reset {
                self.buf[pos] = 0x80 + (3 << 5);
            } else {
                self.buf[pos] = 0x80 + (2 << 5);
            }
        } else {
            pos = 1;
            if self.need_state_reset {
                self.buf[pos] = 0x80 + (1 << 5);
            } else {
                self.buf[pos] = 0x80;
            }
        }
        self.buf_pos = pos;
        let size = self.uncompressed_size - 1;
        self.buf[pos] = self.buf[pos].wrapping_add((size >> 16) as u8);
        pos += 1;
        self.buf[pos] = ((size >> 8) & 0xFF) as u8;
        pos += 1;
        self.buf[pos] = (size & 0xFF) as u8;
        pos += 1;
        let size = self.compressed_size - 1;
        self.buf[pos] = (size >> 8) as u8;
        pos += 1;
        self.buf[pos] = (size & 0xFF) as u8;
        pos += 1;
        if self.need_properties {
            let mut b = 0u8;
            lzma_lzma_lclppb_encode(&self.opt_cur, &mut b);
            self.buf[pos] = b;
        }
        self.need_properties = false;
        self.need_state_reset = false;
        self.need_dictionary_reset = false;
        self.compressed_size += LZMA2_HEADER_MAX;
    }

    // C: lzma2_encoder.c:lzma2_header_uncompressed
    fn header_uncompressed(&mut self) {
        debug_assert!(
            self.uncompressed_size > 0 && self.uncompressed_size <= LZMA2_CHUNK_MAX as usize
        );
        self.buf[0] = if self.need_dictionary_reset { 1 } else { 2 };
        self.need_dictionary_reset = false;
        self.buf[1] = ((self.uncompressed_size - 1) >> 8) as u8;
        self.buf[2] = ((self.uncompressed_size - 1) & 0xFF) as u8;
        self.buf_pos = 0;
    }
}

impl LzCode for Lzma2Coder {
    // C: lzma2_encoder.c:lzma2_encode
    fn code(&mut self, mf: &mut Mf, out: &mut [u8], out_pos: &mut usize, out_size: usize) -> Ret {
        while *out_pos < out_size {
            match self.sequence {
                Seq::Init => {
                    if mf.unencoded() == 0 {
                        if mf.action == Action::Finish {
                            out[*out_pos] = 0;
                            *out_pos += 1;
                        }
                        return if mf.action == Action::Run {
                            Ret::Ok
                        } else {
                            Ret::StreamEnd
                        };
                    }
                    if self.need_state_reset {
                        let r = self.lzma.reset(&self.opt_cur);
                        if r != Ret::Ok {
                            return r;
                        }
                    }
                    self.uncompressed_size = 0;
                    self.compressed_size = 0;
                    self.sequence = Seq::LzmaEncode;
                }
                Seq::LzmaEncode => {
                    let left = LZMA2_UNCOMPRESSED_MAX - self.uncompressed_size as u32;
                    let limit = if left < mf.match_len_max {
                        0
                    } else {
                        (mf.read_pos - mf.read_ahead) + left - mf.match_len_max
                    };
                    let read_start = mf.read_pos - mf.read_ahead;
                    let ret = self.lzma.encode(
                        mf,
                        &mut self.buf[LZMA2_HEADER_MAX..],
                        &mut self.compressed_size,
                        LZMA2_CHUNK_MAX as usize,
                        limit,
                    );
                    self.uncompressed_size += (mf.read_pos - mf.read_ahead - read_start) as usize;
                    debug_assert!(self.compressed_size <= LZMA2_CHUNK_MAX as usize);
                    debug_assert!(self.uncompressed_size <= LZMA2_UNCOMPRESSED_MAX as usize);
                    if ret != Ret::StreamEnd {
                        return Ret::Ok;
                    }
                    if self.compressed_size >= self.uncompressed_size {
                        self.uncompressed_size += mf.read_ahead as usize;
                        debug_assert!(self.uncompressed_size <= LZMA2_UNCOMPRESSED_MAX as usize);
                        mf.read_ahead = 0;
                        self.header_uncompressed();
                        self.need_state_reset = true;
                        self.sequence = Seq::UncompressedHeader;
                        continue;
                    }
                    self.header_lzma();
                    self.sequence = Seq::LzmaCopy;
                }
                Seq::LzmaCopy => {
                    let n = (self.compressed_size - self.buf_pos).min(out_size - *out_pos);
                    out[*out_pos..*out_pos + n]
                        .copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
                    self.buf_pos += n;
                    *out_pos += n;
                    if self.buf_pos != self.compressed_size {
                        return Ret::Ok;
                    }
                    self.sequence = Seq::Init;
                }
                Seq::UncompressedHeader => {
                    let n = (LZMA2_HEADER_UNCOMPRESSED - self.buf_pos).min(out_size - *out_pos);
                    out[*out_pos..*out_pos + n]
                        .copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
                    self.buf_pos += n;
                    *out_pos += n;
                    if self.buf_pos != LZMA2_HEADER_UNCOMPRESSED {
                        return Ret::Ok;
                    }
                    self.sequence = Seq::UncompressedCopy;
                }
                Seq::UncompressedCopy => {
                    let mut left = self.uncompressed_size;
                    mf.read(&mut out[..out_size], out_pos, &mut left);
                    self.uncompressed_size = left;
                    if self.uncompressed_size != 0 {
                        return Ret::Ok;
                    }
                    self.sequence = Seq::Init;
                }
            }
        }
        Ret::Ok
    }

    // C: lzma2_encoder.c:lzma2_encoder_options_update
    fn options_update(&mut self, filter: &Filter) -> Ret {
        let opt = match &filter.options {
            FilterOptions::Lzma(o) if self.sequence == Seq::Init => o,
            _ => return Ret::ProgError,
        };
        if self.opt_cur.lc != opt.lc || self.opt_cur.lp != opt.lp || self.opt_cur.pb != opt.pb {
            if opt.lc > LZMA_LCLP_MAX
                || opt.lp > LZMA_LCLP_MAX
                || opt.lc + opt.lp > LZMA_LCLP_MAX
                || opt.pb > LZMA_PB_MAX
            {
                return Ret::OptionsError;
            }
            self.opt_cur.lc = opt.lc;
            self.opt_cur.lp = opt.lp;
            self.opt_cur.pb = opt.pb;
            self.need_properties = true;
            self.need_state_reset = true;
        }
        Ret::Ok
    }
}

// C: lzma2_encoder.c:lzma2_encoder_init + lzma_lzma2_encoder_init
pub fn lzma_lzma2_encoder_init(
    options: &LzmaOptions,
    next: Option<Box<dyn NextCoder>>,
) -> Result<LzEncoder, Ret> {
    let opt_cur = options.clone();
    let (lzma, mut lz_options): (Box<Lzma1Encoder>, LzOptions) =
        Lzma1Encoder::create(LZMA_FILTER_LZMA2, &opt_cur)?;
    if lz_options.before_size + lz_options.dict_size < LZMA2_CHUNK_MAX as usize {
        lz_options.before_size = LZMA2_CHUNK_MAX as usize - lz_options.dict_size;
    }
    let coder = Lzma2Coder {
        sequence: Seq::Init,
        lzma,
        need_properties: true,
        need_state_reset: false,
        need_dictionary_reset: opt_cur.preset_dict.is_empty(),
        opt_cur,
        uncompressed_size: 0,
        compressed_size: 0,
        buf_pos: 0,
        buf: vec![0u8; LZMA2_HEADER_MAX + LZMA2_CHUNK_MAX as usize],
    };
    LzEncoder::new(Box::new(coder), &lz_options, next)
}

// C: lzma2_encoder.c:lzma_lzma2_encoder_memusage
pub fn lzma_lzma2_encoder_memusage(options: &LzmaOptions) -> u64 {
    let lzma_mem = lzma_lzma_encoder_memusage(options);
    if lzma_mem == u64::MAX {
        return u64::MAX;
    }
    super::sizes::LZMA2_CODER_SIZE + lzma_mem
}

// C: lzma2_encoder.c:lzma_lzma2_props_encode
pub fn lzma_lzma2_props_encode(options: &LzmaOptions, out: &mut [u8]) -> Ret {
    let mut d = options.dict_size.max(LZMA_DICT_SIZE_MIN);
    d -= 1;
    d |= d >> 2;
    d |= d >> 3;
    d |= d >> 4;
    d |= d >> 8;
    d |= d >> 16;
    if d == u32::MAX {
        out[0] = 40;
    } else {
        out[0] = (get_dist_slot(d + 1) - 24) as u8;
    }
    Ret::Ok
}

// C: lzma2_encoder.c:lzma_lzma2_block_size
pub fn lzma_lzma2_block_size(options: &LzmaOptions) -> u64 {
    (options.dict_size as u64 * 3).max(1u64 << 20)
}
