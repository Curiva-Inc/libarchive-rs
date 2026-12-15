//! Public streaming API (C: bzip2-1.0.8/bzlib.c).

use crate::compress::{EState, BZ_M_FINISHING, BZ_M_FLUSHING, BZ_M_IDLE, BZ_M_RUNNING};
use crate::decompress::{DIo, DState};
use crate::{
    BZ_FINISH, BZ_FINISH_OK, BZ_FLUSH, BZ_FLUSH_OK, BZ_MEM_ERROR, BZ_OK, BZ_OUTBUFF_FULL,
    BZ_PARAM_ERROR, BZ_RUN, BZ_RUN_OK, BZ_SEQUENCE_ERROR, BZ_STREAM_END, BZ_UNEXPECTED_EOF,
};

/// Result of one `compress` / `decompress` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamResult {
    /// The `BZ_*` return value of the C call.
    pub status: i32,
    /// Bytes taken from the input slice (`next_in` advance).
    pub consumed: usize,
    /// Bytes written to the output slice (`next_out` advance).
    pub produced: usize,
}

#[inline]
fn clamp_u32(n: usize) -> usize {
    n.min(u32::MAX as usize)
}

/// C: bzlib.c:`BZ2_bzlibVersion`.
pub fn version() -> &'static str {
    "1.0.8, 13-Jul-2019"
}

/// Streaming compressor (a `bz_stream` after `BZ2_bzCompressInit`).
pub struct Compressor {
    s: Box<EState>,
    total_in: u64,
    total_out: u64,
}

impl Compressor {
    /// C: bzlib.c:139 `BZ2_bzCompressInit`.  `Err` carries the `BZ_*` code.
    pub fn new(block_size_100k: i32, verbosity: i32, work_factor: i32) -> Result<Compressor, i32> {
        if !(1..=9).contains(&block_size_100k) || !(0..=250).contains(&work_factor) {
            return Err(BZ_PARAM_ERROR);
        }
        let work_factor = if work_factor == 0 { 30 } else { work_factor };
        let s = EState::new(block_size_100k, verbosity, work_factor).ok_or(BZ_MEM_ERROR)?;
        Ok(Compressor {
            s,
            total_in: 0,
            total_out: 0,
        })
    }

    /// C: bzlib.c:`BZ2_bzCompress`.  `input` is `next_in/avail_in`, `output` is
    /// `next_out/avail_out`; `action` is `BZ_RUN`, `BZ_FLUSH` or `BZ_FINISH`.
    pub fn compress(&mut self, input: &[u8], output: &mut [u8], action: i32) -> StreamResult {
        let input = &input[..clamp_u32(input.len())];
        let out_len = clamp_u32(output.len());
        let output = &mut output[..out_len];
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        let status = self.compress_inner(input, &mut in_pos, output, &mut out_pos, action);
        StreamResult {
            status,
            consumed: in_pos,
            produced: out_pos,
        }
    }

    fn compress_inner(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        action: i32,
    ) -> i32 {
        let s = &mut *self.s;
        loop {
            // `preswitch:` in the C
            match s.mode {
                BZ_M_IDLE => return BZ_SEQUENCE_ERROR,
                BZ_M_RUNNING => {
                    if action == BZ_RUN {
                        let progress = s.handle_compress(
                            input,
                            in_pos,
                            output,
                            out_pos,
                            &mut self.total_in,
                            &mut self.total_out,
                        );
                        return if progress { BZ_RUN_OK } else { BZ_PARAM_ERROR };
                    } else if action == BZ_FLUSH {
                        s.avail_in_expect = (input.len() - *in_pos) as u32;
                        s.mode = BZ_M_FLUSHING;
                        continue;
                    } else if action == BZ_FINISH {
                        s.avail_in_expect = (input.len() - *in_pos) as u32;
                        s.mode = BZ_M_FINISHING;
                        continue;
                    } else {
                        return BZ_PARAM_ERROR;
                    }
                }
                BZ_M_FLUSHING => {
                    if action != BZ_FLUSH {
                        return BZ_SEQUENCE_ERROR;
                    }
                    if s.avail_in_expect != (input.len() - *in_pos) as u32 {
                        return BZ_SEQUENCE_ERROR;
                    }
                    let _progress = s.handle_compress(
                        input,
                        in_pos,
                        output,
                        out_pos,
                        &mut self.total_in,
                        &mut self.total_out,
                    );
                    if s.avail_in_expect > 0 || !s.isempty_rl() || s.state_out_pos < s.num_z() {
                        return BZ_FLUSH_OK;
                    }
                    s.mode = BZ_M_RUNNING;
                    return BZ_RUN_OK;
                }
                BZ_M_FINISHING => {
                    if action != BZ_FINISH {
                        return BZ_SEQUENCE_ERROR;
                    }
                    if s.avail_in_expect != (input.len() - *in_pos) as u32 {
                        return BZ_SEQUENCE_ERROR;
                    }
                    let progress = s.handle_compress(
                        input,
                        in_pos,
                        output,
                        out_pos,
                        &mut self.total_in,
                        &mut self.total_out,
                    );
                    if !progress {
                        return BZ_SEQUENCE_ERROR;
                    }
                    if s.avail_in_expect > 0 || !s.isempty_rl() || s.state_out_pos < s.num_z() {
                        return BZ_FINISH_OK;
                    }
                    s.mode = BZ_M_IDLE;
                    return BZ_STREAM_END;
                }
                _ => return BZ_OK,
            }
        }
    }

    /// `total_in_lo32` of the C stream.
    pub fn total_in_lo32(&self) -> u32 {
        self.total_in as u32
    }
    /// `total_in_hi32` of the C stream.
    pub fn total_in_hi32(&self) -> u32 {
        (self.total_in >> 32) as u32
    }
    /// `total_out_lo32` of the C stream.
    pub fn total_out_lo32(&self) -> u32 {
        self.total_out as u32
    }
    /// `total_out_hi32` of the C stream.
    pub fn total_out_hi32(&self) -> u32 {
        (self.total_out >> 32) as u32
    }
    /// Total input bytes consumed (`hi32 << 32 | lo32`).
    pub fn total_in(&self) -> u64 {
        self.total_in
    }
    /// Total output bytes produced (`hi32 << 32 | lo32`).
    pub fn total_out(&self) -> u64 {
        self.total_out
    }
}

/// Streaming decompressor (a `bz_stream` after `BZ2_bzDecompressInit`).
pub struct Decompressor {
    s: Box<DState>,
}

impl Decompressor {
    /// `BZ2_bzDecompressInit(strm, 0, small)`.
    pub fn new(small: bool) -> Decompressor {
        Decompressor {
            s: DState::new(0, small),
        }
    }

    /// C: bzlib.c `BZ2_bzDecompressInit`, with the C parameter validation.
    pub fn with_params(verbosity: i32, small: i32) -> Result<Decompressor, i32> {
        if small != 0 && small != 1 {
            return Err(BZ_PARAM_ERROR);
        }
        if !(0..=4).contains(&verbosity) {
            return Err(BZ_PARAM_ERROR);
        }
        Ok(Decompressor {
            s: DState::new(verbosity, small == 1),
        })
    }

    /// C: bzlib.c `BZ2_bzDecompress`.
    pub fn decompress(&mut self, input: &[u8], output: &mut [u8]) -> StreamResult {
        let input = &input[..clamp_u32(input.len())];
        let out_len = clamp_u32(output.len());
        let output = &mut output[..out_len];
        let mut io = DIo {
            inp: input,
            in_pos: 0,
            out: output,
            out_pos: 0,
        };
        let status = self.s.bz_decompress(&mut io);
        StreamResult {
            status,
            consumed: io.in_pos,
            produced: io.out_pos,
        }
    }

    /// `total_in_lo32` of the C stream.
    pub fn total_in_lo32(&self) -> u32 {
        self.s.total_in as u32
    }
    /// `total_in_hi32` of the C stream.
    pub fn total_in_hi32(&self) -> u32 {
        (self.s.total_in >> 32) as u32
    }
    /// `total_out_lo32` of the C stream.
    pub fn total_out_lo32(&self) -> u32 {
        self.s.total_out as u32
    }
    /// `total_out_hi32` of the C stream.
    pub fn total_out_hi32(&self) -> u32 {
        (self.s.total_out >> 32) as u32
    }
    /// Total input bytes consumed.
    pub fn total_in(&self) -> u64 {
        self.s.total_in
    }
    /// Total output bytes produced.
    pub fn total_out(&self) -> u64 {
        self.s.total_out
    }
}

/// C: bzlib.c:`BZ2_bzBuffToBuffCompress`.  On success returns the number of
/// bytes written to `dest`; `Err` carries the `BZ_*` status.
pub fn buff_to_buff_compress(
    dest: &mut [u8],
    source: &[u8],
    block_size_100k: i32,
    verbosity: i32,
    work_factor: i32,
) -> Result<usize, i32> {
    if !(1..=9).contains(&block_size_100k)
        || !(0..=4).contains(&verbosity)
        || !(0..=250).contains(&work_factor)
    {
        return Err(BZ_PARAM_ERROR);
    }
    let work_factor = if work_factor == 0 { 30 } else { work_factor };

    let mut c = Compressor::new(block_size_100k, verbosity, work_factor)?;
    let r = c.compress(source, dest, BZ_FINISH);
    if r.status == BZ_FINISH_OK {
        return Err(BZ_OUTBUFF_FULL);
    }
    if r.status != BZ_STREAM_END {
        return Err(r.status);
    }
    Ok(r.produced)
}

/// C: bzlib.c:`BZ2_bzBuffToBuffDecompress`.  On success returns the number
/// of bytes written to `dest`; `Err` carries the `BZ_*` status.
pub fn buff_to_buff_decompress(
    dest: &mut [u8],
    source: &[u8],
    small: i32,
    verbosity: i32,
) -> Result<usize, i32> {
    if (small != 0 && small != 1) || !(0..=4).contains(&verbosity) {
        return Err(BZ_PARAM_ERROR);
    }
    let mut d = Decompressor::with_params(verbosity, small)?;
    let r = d.decompress(source, dest);
    if r.status == BZ_OK {
        // output_overflow_or_eof
        if r.produced < clamp_u32(dest.len()) {
            return Err(BZ_UNEXPECTED_EOF);
        }
        return Err(BZ_OUTBUFF_FULL);
    }
    if r.status != BZ_STREAM_END {
        return Err(r.status);
    }
    Ok(r.produced)
}
