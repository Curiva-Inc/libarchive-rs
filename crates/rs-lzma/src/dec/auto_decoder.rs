//! `common/auto_decoder.c`.
use super::alone_decoder::AloneDecoder;
use super::lzip_decoder::LzipDecoder;
use super::stream_decoder::*;
use crate::common::filter_common::LZMA_MEMUSAGE_BASE;
use crate::common::types::*;
use crate::common::NextCoder;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Init,
    Code,
    Finish,
}

/// `lzma_auto_coder`.
pub struct AutoDecoder {
    next: Option<Box<dyn NextCoder>>,
    memlimit: u64,
    flags: u32,
    sequence: Seq,
}

impl AutoDecoder {
    /// `auto_decoder_init`.
    pub fn new(memlimit: u64, flags: u32) -> Result<AutoDecoder, Ret> {
        if flags & !LZMA_SUPPORTED_FLAGS != 0 {
            return Err(Ret::OptionsError);
        }
        Ok(AutoDecoder {
            next: None,
            memlimit: memlimit.max(1),
            flags,
            sequence: Seq::Init,
        })
    }
}

impl NextCoder for AutoDecoder {
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        loop {
            match self.sequence {
                Seq::Init => {
                    if *in_pos >= input.len() {
                        return Ret::Ok;
                    }
                    self.sequence = Seq::Code;
                    if input[*in_pos] == 0xFD {
                        match StreamDecoder::new(self.memlimit, self.flags) {
                            Ok(d) => self.next = Some(Box::new(d)),
                            Err(r) => return r,
                        }
                    } else if input[*in_pos] == 0x4C {
                        match LzipDecoder::new(self.memlimit, self.flags) {
                            Ok(d) => self.next = Some(Box::new(d)),
                            Err(r) => return r,
                        }
                    } else {
                        self.next = Some(Box::new(AloneDecoder::new(self.memlimit, true)));
                        if self.flags & LZMA_TELL_NO_CHECK != 0 {
                            return Ret::NoCheck;
                        }
                        if self.flags & LZMA_TELL_ANY_CHECK != 0 {
                            return Ret::GetCheck;
                        }
                    }
                }
                Seq::Code => {
                    let ret = self
                        .next
                        .as_mut()
                        .expect("coder")
                        .code(input, in_pos, out, out_pos, action);
                    if ret != Ret::StreamEnd || self.flags & LZMA_CONCATENATED == 0 {
                        return ret;
                    }
                    self.sequence = Seq::Finish;
                }
                Seq::Finish => {
                    if *in_pos < input.len() {
                        return Ret::DataError;
                    }
                    return if action == Action::Finish {
                        Ret::StreamEnd
                    } else {
                        Ret::Ok
                    };
                }
            }
        }
    }

    fn get_check(&self) -> Check {
        match &self.next {
            Some(n) => n.get_check(),
            None => Check::NONE,
        }
    }

    fn memconfig(&mut self, memusage: &mut u64, old_memlimit: &mut u64, new_memlimit: u64) -> Ret {
        let mut ret;
        match self.next.as_mut() {
            Some(n) => {
                // the alone/stream decoders implement memconfig; propagate their answer.
                ret = n.memconfig(memusage, old_memlimit, new_memlimit);
            }
            None => {
                *memusage = LZMA_MEMUSAGE_BASE;
                *old_memlimit = self.memlimit;
                ret = Ret::Ok;
                if new_memlimit != 0 && new_memlimit < *memusage {
                    ret = Ret::MemlimitError;
                }
            }
        }
        if ret == Ret::Ok && new_memlimit != 0 {
            self.memlimit = new_memlimit;
        }
        ret
    }
}
