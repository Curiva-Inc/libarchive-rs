//! Public decoder entry points (`lzma_stream_decoder`, `lzma_alone_decoder`, ..., `lzma_stream_buffer_decode`).
use super::alone_decoder::AloneDecoder;
use super::auto_decoder::AutoDecoder;
use super::block_decoder::BlockDecoder;
use super::filter_decoder::lzma_raw_decoder_init;
use super::lzip_decoder::LzipDecoder;
use super::stream_decoder::StreamDecoder;
use crate::common::stream::Stream;
use crate::common::types::*;
use crate::common::NextCoder;

pub use super::filter_decoder::{
    lzma_easy_decoder_memusage, lzma_filter_decoder_is_supported, lzma_properties_decode,
    lzma_raw_decoder_memusage,
};
pub use super::lzma_decoder::lzma_lzma_decoder_memusage;
pub use super::stream_decoder::{
    lzma_stream_flags_compare, lzma_stream_footer_decode, lzma_stream_header_decode,
};

const RUN_FINISH: [Action; 2] = [Action::Run, Action::Finish];

impl Stream {
    /// `lzma_stream_decoder`.
    pub fn stream_decoder(&mut self, memlimit: u64, flags: u32) -> Ret {
        self.end();
        match StreamDecoder::new(memlimit, flags) {
            Ok(d) => {
                self.install(Box::new(d), &RUN_FINISH);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_auto_decoder`.
    pub fn auto_decoder(&mut self, memlimit: u64, flags: u32) -> Ret {
        self.end();
        match AutoDecoder::new(memlimit, flags) {
            Ok(d) => {
                self.install(Box::new(d), &RUN_FINISH);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_lzip_decoder`.
    pub fn lzip_decoder(&mut self, memlimit: u64, flags: u32) -> Ret {
        self.end();
        match LzipDecoder::new(memlimit, flags) {
            Ok(d) => {
                self.install(Box::new(d), &RUN_FINISH);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_alone_decoder`.
    pub fn alone_decoder(&mut self, memlimit: u64) -> Ret {
        self.end();
        self.install(Box::new(AloneDecoder::new(memlimit, false)), &RUN_FINISH);
        Ret::Ok
    }

    /// `lzma_raw_decoder`.
    pub fn raw_decoder(&mut self, filters: &[Filter]) -> Ret {
        self.end();
        match lzma_raw_decoder_init(filters) {
            Ok(d) => {
                self.install(d, &RUN_FINISH);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_block_decoder`.
    pub fn block_decoder(&mut self, block: &Block) -> Ret {
        self.end();
        match BlockDecoder::new(block) {
            Ok(d) => {
                self.install(Box::new(d), &RUN_FINISH);
                Ret::Ok
            }
            Err(r) => r,
        }
    }
}

/// `lzma_stream_buffer_decode`. `memlimit` is updated with the required limit on `MemlimitError`.
pub fn lzma_stream_buffer_decode(
    memlimit: &mut u64,
    flags: u32,
    input: &[u8],
    in_pos: &mut usize,
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    if *in_pos > input.len() || *out_pos > out.len() {
        return Ret::ProgError;
    }
    if flags & LZMA_TELL_ANY_CHECK != 0 {
        return Ret::ProgError;
    }
    let mut dec = match StreamDecoder::new(*memlimit, flags) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let in_start = *in_pos;
    let out_start = *out_pos;
    let mut ret = dec.code(input, in_pos, out, out_pos, Action::Finish);
    if ret == Ret::StreamEnd {
        ret = Ret::Ok;
    } else {
        *in_pos = in_start;
        *out_pos = out_start;
        if ret == Ret::Ok {
            ret = if *in_pos == input.len() {
                Ret::DataError
            } else {
                Ret::BufError
            };
        } else if ret == Ret::MemlimitError {
            let mut memusage = 0u64;
            let _ = dec.memconfig(memlimit, &mut memusage, 0);
        }
    }
    ret
}

/// `lzma_raw_buffer_decode`.
pub fn lzma_raw_buffer_decode(
    filters: &[Filter],
    input: &[u8],
    in_pos: &mut usize,
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    if *in_pos > input.len() || *out_pos > out.len() {
        return Ret::ProgError;
    }
    let mut next = match lzma_raw_decoder_init(filters) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let in_start = *in_pos;
    let out_start = *out_pos;
    let mut ret = next.code(input, in_pos, out, out_pos, Action::Finish);
    if ret == Ret::StreamEnd {
        ret = Ret::Ok;
    } else {
        if ret == Ret::Ok {
            if *in_pos != input.len() {
                ret = Ret::BufError;
            } else if *out_pos != out.len() {
                ret = Ret::DataError;
            } else {
                let mut tmp = [0u8; 1];
                let mut tmp_pos = 0usize;
                let _ = next.code(input, in_pos, &mut tmp, &mut tmp_pos, Action::Finish);
                ret = if tmp_pos == 1 {
                    Ret::BufError
                } else {
                    Ret::DataError
                };
            }
        }
        *in_pos = in_start;
        *out_pos = out_start;
    }
    ret
}

/// `lzma_block_buffer_decode`.
pub fn lzma_block_buffer_decode(
    block: &mut Block,
    input: &[u8],
    in_pos: &mut usize,
    out: &mut [u8],
    out_pos: &mut usize,
) -> Ret {
    if *in_pos > input.len() || *out_pos > out.len() {
        return Ret::ProgError;
    }
    let mut dec = match BlockDecoder::new(block) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let in_start = *in_pos;
    let out_start = *out_pos;
    let mut ret = dec.code(input, in_pos, out, out_pos, Action::Finish);
    if ret == Ret::StreamEnd {
        ret = Ret::Ok;
        block.compressed_size = dec.block.compressed_size;
        block.uncompressed_size = dec.block.uncompressed_size;
        block.raw_check = dec.block.raw_check;
    } else {
        if ret == Ret::Ok {
            ret = if *in_pos == input.len() {
                Ret::DataError
            } else {
                Ret::BufError
            };
        }
        *in_pos = in_start;
        *out_pos = out_start;
    }
    ret
}

/// `lzma_get_check` for a stream.
pub fn lzma_get_check(strm: &Stream) -> Check {
    strm.get_check()
}
