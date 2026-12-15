//! `common/lzip_decoder.c`: `.lz` (lzip) members, reachable through `lzma_auto_decoder` and `lzma_lzip_decoder`.
use super::lz_decoder::LzDecoder;
use super::lzma_decoder::*;
use super::stream_decoder::LZMA_SUPPORTED_FLAGS;
use crate::common::crc32::lzma_crc32;
use crate::common::filter_common::LZMA_MEMUSAGE_BASE;
use crate::common::types::*;
use crate::common::NextCoder;

const LZIP_V0_FOOTER_SIZE: usize = 12;
const LZIP_V1_FOOTER_SIZE: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    IdString,
    Version,
    DictSize,
    CoderInit,
    LzmaStream,
    MemberFooter,
}

/// `lzma_lzip_coder`.
pub struct LzipDecoder {
    sequence: Seq,
    version: u32,
    crc32: u32,
    uncompressed_size: u64,
    member_size: u64,
    memlimit: u64,
    memusage: u64,
    tell_any_check: bool,
    ignore_check: bool,
    concatenated: bool,
    first_member: bool,
    pos: usize,
    buffer: [u8; LZIP_V1_FOOTER_SIZE],
    options: LzmaOptions,
    lzma_decoder: Option<Box<dyn NextCoder>>,
}

impl LzipDecoder {
    /// `lzma_lzip_decoder_init`.
    pub fn new(memlimit: u64, flags: u32) -> Result<LzipDecoder, Ret> {
        if flags & !LZMA_SUPPORTED_FLAGS != 0 {
            return Err(Ret::OptionsError);
        }
        Ok(LzipDecoder {
            sequence: Seq::IdString,
            version: 0,
            crc32: 0,
            uncompressed_size: 0,
            member_size: 0,
            memlimit: memlimit.max(1),
            memusage: LZMA_MEMUSAGE_BASE,
            tell_any_check: flags & LZMA_TELL_ANY_CHECK != 0,
            ignore_check: flags & LZMA_IGNORE_CHECK != 0,
            concatenated: flags & LZMA_CONCATENATED != 0,
            first_member: true,
            pos: 0,
            buffer: [0; LZIP_V1_FOOTER_SIZE],
            options: LzmaOptions::default(),
            lzma_decoder: None,
        })
    }
}

impl NextCoder for LzipDecoder {
    /// `lzip_decode`.
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let in_size = input.len();
        const ID: [u8; 4] = [0x4C, 0x5A, 0x49, 0x50];
        loop {
            match self.sequence {
                Seq::IdString => {
                    while self.pos < ID.len() {
                        if *in_pos >= in_size {
                            return if !self.first_member && action == Action::Finish {
                                Ret::StreamEnd
                            } else {
                                Ret::Ok
                            };
                        }
                        if input[*in_pos] != ID[self.pos] {
                            return if !self.first_member {
                                Ret::StreamEnd
                            } else {
                                Ret::FormatError
                            };
                        }
                        *in_pos += 1;
                        self.pos += 1;
                    }
                    self.pos = 0;
                    self.crc32 = 0;
                    self.uncompressed_size = 0;
                    self.member_size = ID.len() as u64;
                    self.sequence = Seq::Version;
                }
                Seq::Version => {
                    if *in_pos >= in_size {
                        return Ret::Ok;
                    }
                    self.version = input[*in_pos] as u32;
                    *in_pos += 1;
                    if self.version > 1 {
                        return Ret::OptionsError;
                    }
                    self.member_size += 1;
                    self.sequence = Seq::DictSize;
                    if self.tell_any_check {
                        return Ret::GetCheck;
                    }
                }
                Seq::DictSize => {
                    if *in_pos >= in_size {
                        return Ret::Ok;
                    }
                    let ds = input[*in_pos] as u32;
                    *in_pos += 1;
                    self.member_size += 1;
                    let b2log = ds & 0x1F;
                    let fracnum = ds >> 5;
                    if !(12..=29).contains(&b2log) || (b2log == 12 && fracnum > 0) {
                        return Ret::DataError;
                    }
                    self.options.dict_size = (1u32 << b2log) - (fracnum << (b2log - 4));
                    self.options.preset_dict = Vec::new();
                    self.options.lc = 3;
                    self.options.lp = 0;
                    self.options.pb = 2;
                    self.memusage = lzma_lzma_decoder_memusage(&self.options) + LZMA_MEMUSAGE_BASE;
                    self.sequence = Seq::CoderInit;
                }
                Seq::CoderInit => {
                    if self.memusage > self.memlimit {
                        return Ret::MemlimitError;
                    }
                    self.lzma_decoder = Some(Box::new(LzDecoder::new(LzmaDecoder::new(
                        &self.options,
                        VLI_UNKNOWN,
                        true,
                    ))));
                    self.crc32 = 0;
                    self.sequence = Seq::LzmaStream;
                }
                Seq::LzmaStream => {
                    let in_start = *in_pos;
                    let out_start = *out_pos;
                    let ret = self
                        .lzma_decoder
                        .as_mut()
                        .expect("lzma decoder")
                        .code(input, in_pos, out, out_pos, action);
                    let out_used = *out_pos - out_start;
                    self.member_size += (*in_pos - in_start) as u64;
                    self.uncompressed_size += out_used as u64;
                    if !self.ignore_check && out_used > 0 {
                        self.crc32 = lzma_crc32(&out[out_start..out_start + out_used], self.crc32);
                    }
                    if ret != Ret::StreamEnd {
                        return ret;
                    }
                    self.sequence = Seq::MemberFooter;
                }
                Seq::MemberFooter => {
                    let footer_size = if self.version == 0 {
                        LZIP_V0_FOOTER_SIZE
                    } else {
                        LZIP_V1_FOOTER_SIZE
                    };
                    let n = (in_size - *in_pos).min(footer_size - self.pos);
                    self.buffer[self.pos..self.pos + n]
                        .copy_from_slice(&input[*in_pos..*in_pos + n]);
                    self.pos += n;
                    *in_pos += n;
                    if self.pos < footer_size {
                        return Ret::Ok;
                    }
                    self.pos = 0;
                    self.member_size += footer_size as u64;
                    let b = &self.buffer;
                    if !self.ignore_check
                        && self.crc32 != u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                    {
                        return Ret::DataError;
                    }
                    if self.uncompressed_size
                        != u64::from_le_bytes([b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11]])
                    {
                        return Ret::DataError;
                    }
                    if self.version > 0
                        && self.member_size
                            != u64::from_le_bytes([
                                b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19],
                            ])
                    {
                        return Ret::DataError;
                    }
                    if !self.concatenated {
                        return Ret::StreamEnd;
                    }
                    self.first_member = false;
                    self.sequence = Seq::IdString;
                }
            }
        }
    }

    fn get_check(&self) -> Check {
        Check::CRC32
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
