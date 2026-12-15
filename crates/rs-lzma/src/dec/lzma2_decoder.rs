//! `lzma/lzma2_decoder.c`.
use super::lz_decoder::{Dict, LzCode};
use super::lzma_decoder::*;
use crate::common::types::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Control,
    Uncompressed1,
    Uncompressed2,
    Compressed0,
    Compressed1,
    Properties,
    Lzma,
    Copy,
}

/// Extra memory of `lzma_lzma2_coder` over the LZMA1 decoder (measured: `lzma_raw_decoder_memusage`).
pub const LZMA2_CODER_EXTRA_SIZE: u64 = 184;

/// `lzma_lzma2_coder`.
pub struct Lzma2Decoder {
    sequence: Seq,
    next_sequence: Seq,
    lzma: LzmaDecoder,
    uncompressed_size: usize,
    compressed_size: usize,
    need_properties: bool,
    need_dictionary_reset: bool,
    options: LzmaOptions,
}

/// `lzma_lzma2_decoder_memusage`.
pub fn lzma_lzma2_decoder_memusage(o: &LzmaOptions) -> u64 {
    LZMA2_CODER_EXTRA_SIZE + lzma_lzma_decoder_memusage_nocheck(o)
}

/// `lzma_lzma2_props_decode`.
pub fn lzma_lzma2_props_decode(props: &[u8]) -> Result<LzmaOptions, Ret> {
    if props.len() != 1 {
        return Err(Ret::OptionsError);
    }
    if props[0] & 0xC0 != 0 {
        return Err(Ret::OptionsError);
    }
    if props[0] > 40 {
        return Err(Ret::OptionsError);
    }
    let mut opt = LzmaOptions::default();
    if props[0] == 40 {
        opt.dict_size = u32::MAX;
    } else {
        let mut d = 2 | (props[0] as u32 & 1);
        d <<= props[0] as u32 / 2 + 11;
        opt.dict_size = d;
    }
    opt.preset_dict = Vec::new();
    Ok(opt)
}

impl Lzma2Decoder {
    /// `lzma2_decoder_init`.
    pub fn new(options: &LzmaOptions) -> Lzma2Decoder {
        // The inner LZMA decoder stays uninitialised until the first chunk with properties resets it; the C leaves
        // it as freshly allocated memory, so any initial state is fine.
        Lzma2Decoder {
            sequence: Seq::Control,
            next_sequence: Seq::Control,
            lzma: LzmaDecoder::new(&LzmaOptions::default(), VLI_UNKNOWN, true),
            uncompressed_size: 0,
            compressed_size: 0,
            need_properties: true,
            need_dictionary_reset: options.preset_dict.is_empty(),
            options: options.clone(),
        }
    }
}

impl LzCode for Lzma2Decoder {
    fn lz_options(&self) -> (usize, Vec<u8>) {
        (
            self.options.dict_size as usize,
            self.options.preset_dict.clone(),
        )
    }

    /// `lzma2_decode`.
    fn lz_code(&mut self, dict: &mut Dict, input: &[u8], in_pos: &mut usize) -> Ret {
        let in_size = input.len();
        while *in_pos < in_size || self.sequence == Seq::Lzma {
            match self.sequence {
                Seq::Control => {
                    let control = input[*in_pos] as u32;
                    *in_pos += 1;
                    if control == 0x00 {
                        return Ret::StreamEnd;
                    }
                    if control >= 0xE0 || control == 1 {
                        self.need_properties = true;
                        self.need_dictionary_reset = true;
                    } else if self.need_dictionary_reset {
                        return Ret::DataError;
                    }
                    if control >= 0x80 {
                        self.uncompressed_size = ((control & 0x1F) << 16) as usize;
                        self.sequence = Seq::Uncompressed1;
                        if control >= 0xC0 {
                            self.need_properties = false;
                            self.next_sequence = Seq::Properties;
                        } else if self.need_properties {
                            return Ret::DataError;
                        } else {
                            self.next_sequence = Seq::Lzma;
                            if control >= 0xA0 {
                                self.lzma.reset(&self.options);
                            }
                        }
                    } else {
                        if control > 2 {
                            return Ret::DataError;
                        }
                        self.sequence = Seq::Compressed0;
                        self.next_sequence = Seq::Copy;
                    }
                    if self.need_dictionary_reset {
                        self.need_dictionary_reset = false;
                        dict.need_reset = true;
                        return Ret::Ok;
                    }
                }
                Seq::Uncompressed1 => {
                    self.uncompressed_size += (input[*in_pos] as usize) << 8;
                    *in_pos += 1;
                    self.sequence = Seq::Uncompressed2;
                }
                Seq::Uncompressed2 => {
                    self.uncompressed_size += input[*in_pos] as usize + 1;
                    *in_pos += 1;
                    self.sequence = Seq::Compressed0;
                    self.lzma
                        .set_uncompressed(self.uncompressed_size as u64, false);
                }
                Seq::Compressed0 => {
                    self.compressed_size = (input[*in_pos] as usize) << 8;
                    *in_pos += 1;
                    self.sequence = Seq::Compressed1;
                }
                Seq::Compressed1 => {
                    self.compressed_size += input[*in_pos] as usize + 1;
                    *in_pos += 1;
                    self.sequence = self.next_sequence;
                }
                Seq::Properties => {
                    let b = input[*in_pos];
                    *in_pos += 1;
                    if lzma_lzma_lclppb_decode(&mut self.options, b) {
                        return Ret::DataError;
                    }
                    self.lzma.reset(&self.options);
                    self.sequence = Seq::Lzma;
                }
                Seq::Lzma => {
                    let in_start = *in_pos;
                    let ret = self.lzma.decode(dict, input, in_pos);
                    let in_used = *in_pos - in_start;
                    if in_used > self.compressed_size {
                        return Ret::DataError;
                    }
                    self.compressed_size -= in_used;
                    if ret != Ret::StreamEnd {
                        return ret;
                    }
                    if self.compressed_size != 0 {
                        return Ret::DataError;
                    }
                    self.sequence = Seq::Control;
                }
                Seq::Copy => {
                    // dict_write
                    let mut in_end = in_size;
                    if in_end - *in_pos > self.compressed_size {
                        in_end = *in_pos + self.compressed_size;
                    }
                    let n = (in_end - *in_pos).min(dict.limit - dict.pos);
                    dict.buf[dict.pos..dict.pos + n].copy_from_slice(&input[*in_pos..*in_pos + n]);
                    *in_pos += n;
                    dict.pos += n;
                    self.compressed_size -= n;
                    if dict.pos > dict.full {
                        dict.full = dict.pos;
                    }
                    if self.compressed_size != 0 {
                        return Ret::Ok;
                    }
                    self.sequence = Seq::Control;
                }
            }
        }
        Ret::Ok
    }
}
