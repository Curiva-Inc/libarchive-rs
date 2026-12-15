//! `common/alone_decoder.c`: the legacy `.lzma` ("LZMA_Alone") container.
use super::lz_decoder::LzDecoder;
use super::lzma_decoder::*;
use crate::common::filter_common::LZMA_MEMUSAGE_BASE;
use crate::common::types::*;
use crate::common::NextCoder;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Properties,
    DictionarySize,
    UncompressedSize,
    CoderInit,
    Code,
}

/// `lzma_alone_coder`.
pub struct AloneDecoder {
    next: Option<Box<dyn NextCoder>>,
    sequence: Seq,
    picky: bool,
    pos: usize,
    uncompressed_size: u64,
    memlimit: u64,
    memusage: u64,
    options: LzmaOptions,
}

impl AloneDecoder {
    /// `lzma_alone_decoder_init`.
    pub fn new(memlimit: u64, picky: bool) -> AloneDecoder {
        let options = LzmaOptions {
            dict_size: 0,
            ..LzmaOptions::default()
        };
        AloneDecoder {
            next: None,
            sequence: Seq::Properties,
            picky,
            pos: 0,
            uncompressed_size: 0,
            memlimit: memlimit.max(1),
            memusage: LZMA_MEMUSAGE_BASE,
            options,
        }
    }
}

impl NextCoder for AloneDecoder {
    /// `alone_decode`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let in_size = input.len();
        while *out_pos < out.len() && (self.sequence == Seq::Code || *in_pos < in_size) {
            match self.sequence {
                Seq::Properties => {
                    if lzma_lzma_lclppb_decode(&mut self.options, input[*in_pos]) {
                        return Ret::FormatError;
                    }
                    self.sequence = Seq::DictionarySize;
                    *in_pos += 1;
                }
                Seq::DictionarySize => {
                    self.options.dict_size |= (input[*in_pos] as u32) << (self.pos * 8);
                    self.pos += 1;
                    if self.pos == 4 {
                        if self.picky && self.options.dict_size != u32::MAX {
                            let mut d = self.options.dict_size.wrapping_sub(1);
                            d |= d >> 2;
                            d |= d >> 3;
                            d |= d >> 4;
                            d |= d >> 8;
                            d |= d >> 16;
                            d = d.wrapping_add(1);
                            if d != self.options.dict_size {
                                return Ret::FormatError;
                            }
                        }
                        self.pos = 0;
                        self.sequence = Seq::UncompressedSize;
                    }
                    *in_pos += 1;
                }
                Seq::UncompressedSize => {
                    self.uncompressed_size |= (input[*in_pos] as u64) << (self.pos * 8);
                    *in_pos += 1;
                    self.pos += 1;
                    if self.pos < 8 {
                        continue;
                    }
                    if self.picky
                        && self.uncompressed_size != VLI_UNKNOWN
                        && self.uncompressed_size >= (1u64 << 38)
                    {
                        return Ret::FormatError;
                    }
                    self.memusage =
                        lzma_lzma_decoder_memusage(&self.options).wrapping_add(LZMA_MEMUSAGE_BASE);
                    self.pos = 0;
                    self.sequence = Seq::CoderInit;
                    // falls through to CoderInit on the next iteration only if the loop condition still holds,
                    // which is exactly the C behaviour (the `switch` is re-entered via the `while`).
                    // NOTE: the C `case SEQ_UNCOMPRESSED_SIZE` falls through directly into `SEQ_CODER_INIT`.
                    match self.coder_init() {
                        Ok(()) => {}
                        Err(r) => return r,
                    }
                }
                Seq::CoderInit => match self.coder_init() {
                    Ok(()) => {}
                    Err(r) => return r,
                },
                Seq::Code => {
                    return self
                        .next
                        .as_mut()
                        .expect("coder")
                        .code(input, in_pos, out, out_pos, action);
                }
            }
        }
        Ret::Ok
    }

    fn memconfig(&mut self, memusage: &mut u64, old_memlimit: &mut u64, new_memlimit: u64) -> Ret {
        *memusage = self.memusage;
        *old_memlimit = self.memlimit;
        if new_memlimit != 0 {
            if new_memlimit < self.memusage {
                return Ret::MemlimitError;
            }
            self.memlimit = new_memlimit;
        }
        Ret::Ok
    }
}

impl AloneDecoder {
    /// `case SEQ_CODER_INIT`.
    fn coder_init(&mut self) -> Result<(), Ret> {
        if self.memusage > self.memlimit {
            return Err(Ret::MemlimitError);
        }
        if !crate::common::lzma_common::is_lclppb_valid(&self.options) {
            return Err(Ret::ProgError);
        }
        // LZMA_FILTER_LZMA1EXT with ext_size = uncompressed_size and LZMA_LZMA1EXT_ALLOW_EOPM.
        let dec = LzmaDecoder::new(&self.options, self.uncompressed_size, true);
        self.next = Some(Box::new(LzDecoder::new(dec)));
        self.sequence = Seq::Code;
        Ok(())
    }
}
