//! C: libarchive/archive_write_add_filter_lz4.c
//!
//! The LZ4 frame writer (liblzba path of the C: block compression through the
//! block API of lz4 1.9.4, framing done here).
#![allow(clippy::needless_late_init)]

use rs_lz4::block::{compress_default, Stream};
use rs_lz4::hc::{compress_hc, StreamHc};
use rs_lz4::xxh32::{xxh32, Xxh32State};

use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

const LZ4_MAGICNUMBER: u32 = 0x184d2204;
const DICT_SIZE: usize = 64 * 1024;

struct PrivateData {
    compression_level: i32,
    header_written: bool,
    version_number: u8,
    block_independence: u8,
    block_checksum: u8,
    stream_size: u8,
    stream_checksum: u8,
    preset_dictionary: u8,
    block_maximum_size: u8,

    total_in: i64,
    /// `out_buffer`, `out` is the write offset into it.
    out_buffer: Vec<u8>,
    out: usize,
    out_buffer_size: usize,
    out_block_size: usize,
    /// `in_buffer_allocated`; `in_buffer` and `in_` are offsets into it.
    in_buffer_allocated: Vec<u8>,
    in_buffer: usize,
    in_: usize,
    in_buffer_size: usize,
    block_size: usize,

    xxh32_state: Option<Xxh32State>,
    lz4_stream: Option<Stream>,
    lz4_stream_hc: Option<StreamHc>,
}

/// Where a block to compress lives.
#[derive(Clone, Copy)]
enum Src<'a> {
    /// `in_buffer_allocated[off..off+len]`
    Alloc(usize),
    /// The caller's buffer.
    Ext(&'a [u8]),
}

/// C: `archive_write_add_filter_lz4`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_lz4"
    );
    // Setup default settings.
    let data = PrivateData {
        compression_level: 1,
        header_written: false,
        version_number: 0x01,
        block_independence: 1,
        block_checksum: 0,
        stream_size: 0,
        stream_checksum: 1,
        preset_dictionary: 0,
        block_maximum_size: 7,
        total_in: 0,
        out_buffer: Vec::new(),
        out: 0,
        out_buffer_size: 0,
        out_block_size: 0,
        in_buffer_allocated: Vec::new(),
        in_buffer: 0,
        in_: 0,
        in_buffer_size: 0,
        block_size: 0,
        xxh32_state: None,
        lz4_stream: None,
        lz4_stream_hc: None,
    };
    ar.add_filter("lz4", ARCHIVE_FILTER_LZ4, Box::new(data));
    Status::Ok
}

impl PrivateData {
    /// C: `lz4_write_stream_descriptor`
    fn write_stream_descriptor(&mut self) -> Status {
        let o = self.out;
        let sd = &mut self.out_buffer[o..o + 7];
        // Write Magic Number.
        sd[0..4].copy_from_slice(&LZ4_MAGICNUMBER.to_le_bytes());
        // FLG
        sd[4] = (self.version_number << 6)
            | (self.block_independence << 5)
            | (self.block_checksum << 4)
            | (self.stream_size << 3)
            | (self.stream_checksum << 2)
            | self.preset_dictionary;
        // BD
        sd[5] = self.block_maximum_size << 4;
        sd[6] = ((xxh32(&sd[4..6], 0) >> 8) & 0xff) as u8;
        self.out += 7;
        self.xxh32_state = if self.stream_checksum != 0 {
            Some(Xxh32State::new(0))
        } else {
            None
        };
        Status::Ok
    }

    /// Write the block header (compressed size, or the stored flag), the data
    /// and the optional block checksum; the common tail of both drivers.
    ///
    /// `outsize` is the result of the compressor (0 = did not fit); the
    /// compressed bytes are already at `out_buffer[out + 4 ..]`.
    fn finish_block(&mut self, outsize: u32, stored: &[u8]) {
        let mut outsize = outsize;
        if outsize != 0 {
            // The buffer is compressed.
            let o = self.out;
            self.out_buffer[o..o + 4].copy_from_slice(&outsize.to_le_bytes());
            self.out += 4;
        } else {
            // The buffer is not compressed. The compressed size was bigger
            // than its uncompressed size.
            let o = self.out;
            let length = stored.len();
            self.out_buffer[o..o + 4]
                .copy_from_slice(&((length as u32) | 0x8000_0000).to_le_bytes());
            self.out += 4;
            let o = self.out;
            self.out_buffer[o..o + length].copy_from_slice(stored);
            outsize = length as u32;
        }
        self.out += outsize as usize;
        if self.block_checksum != 0 {
            let checksum = xxh32(&self.out_buffer[self.out - outsize as usize..self.out], 0);
            let o = self.out;
            self.out_buffer[o..o + 4].copy_from_slice(&checksum.to_le_bytes());
            self.out += 4;
        }
    }

    /// C: `drive_compressor`
    fn drive_compressor(&mut self, src: Src<'_>, length: usize) -> Status {
        // The in-buffer is borrowed for the source slice and mutated by the
        // dictionary save, so it is moved out of `self` for the duration.
        let mut alloc = std::mem::take(&mut self.in_buffer_allocated);
        let r = self.drive_compressor_inner(&mut alloc, src, length);
        self.in_buffer_allocated = alloc;
        r
    }

    fn drive_compressor_inner(&mut self, alloc: &mut [u8], src: Src<'_>, length: usize) -> Status {
        if self.stream_checksum != 0 {
            let p = slice_of(alloc, src, length);
            if let Some(st) = self.xxh32_state.as_mut() {
                st.update(p);
            }
        }
        if self.block_independence != 0 {
            self.drive_compressor_independence(alloc, src, length)
        } else {
            self.drive_compressor_dependence(alloc, src, length)
        }
    }

    /// C: `drive_compressor_independence`
    fn drive_compressor_independence(
        &mut self,
        alloc: &[u8],
        src: Src<'_>,
        length: usize,
    ) -> Status {
        let p = slice_of(alloc, src, length);
        let o = self.out + 4;
        let dst = &mut self.out_buffer[o..o + self.block_size];
        let outsize = if self.compression_level >= 3 {
            compress_hc(p, dst, self.compression_level)
        } else {
            compress_default(p, dst)
        };
        self.finish_block(outsize as u32, p);
        Status::Ok
    }

    /// C: `drive_compressor_dependence`
    fn drive_compressor_dependence(
        &mut self,
        alloc: &mut [u8],
        src: Src<'_>,
        length: usize,
    ) -> Status {
        let o = self.out + 4;
        let block_size = self.block_size;
        {
            let p = slice_of(alloc, src, length);
            let outsize: i32;
            if self.compression_level >= 3 {
                match self.lz4_stream_hc.as_mut() {
                    None => {
                        let mut s = StreamHc::new();
                        s.reset(self.compression_level);
                        self.lz4_stream_hc = Some(s);
                    }
                    Some(s) => {
                        s.load_dict(&alloc[..DICT_SIZE]);
                    }
                }
                let s = self.lz4_stream_hc.as_mut().expect("stream");
                let dst = &mut self.out_buffer[o..o + block_size];
                // The HC path always compresses from the in-buffer, which
                // directly follows the loaded dictionary.
                outsize = s.compress_continue(p, dst, true);
            } else {
                match self.lz4_stream.as_mut() {
                    None => self.lz4_stream = Some(Stream::new()),
                    Some(s) => {
                        s.load_dict(&alloc[..DICT_SIZE]);
                    }
                }
                let s = self.lz4_stream.as_mut().expect("stream");
                let dst = &mut self.out_buffer[o..o + block_size];
                // Contiguous with the dictionary iff the source is the
                // in-buffer (allocated + 64 KiB), not the caller's buffer.
                let contiguous = matches!(src, Src::Alloc(off) if off == DICT_SIZE);
                outsize = s.compress_fast_continue(p, dst, 1, contiguous);
            }
            self.finish_block(outsize as u32, p);
        }

        if length == self.block_size {
            if self.compression_level >= 3 {
                if let Some(s) = self.lz4_stream_hc.as_mut() {
                    s.save_dict(alloc, DICT_SIZE as i32);
                }
                self.in_buffer = DICT_SIZE;
            } else if let Some(s) = self.lz4_stream.as_mut() {
                s.save_dict(alloc, DICT_SIZE as i32);
            }
        }
        Status::Ok
    }

    /// C: `lz4_write_one_block`
    fn write_one_block(&mut self, p: Option<&[u8]>, length: usize) -> isize {
        let r: isize;
        match p {
            None => {
                // Compress remaining uncompressed data.
                if self.in_buffer == self.in_ {
                    return 0;
                }
                let l = self.in_ - self.in_buffer;
                let rr = self.drive_compressor(Src::Alloc(self.in_buffer), l);
                r = if rr == Status::Ok {
                    l as isize
                } else {
                    rr as isize
                };
            }
            Some(p)
                if (self.block_independence != 0 || self.compression_level < 3)
                    && self.in_buffer == self.in_
                    && length >= self.block_size =>
            {
                let rr = self.drive_compressor(Src::Ext(p), self.block_size);
                r = if rr == Status::Ok {
                    self.block_size as isize
                } else {
                    rr as isize
                };
            }
            Some(p) => {
                let remaining_size = self.in_buffer_size - (self.in_ - self.in_buffer);
                let l = if remaining_size > length {
                    length
                } else {
                    remaining_size
                };
                let at = self.in_;
                self.in_buffer_allocated[at..at + l].copy_from_slice(&p[..l]);
                self.in_ += l;
                if l == remaining_size {
                    let rr = self.drive_compressor(Src::Alloc(self.in_buffer), self.block_size);
                    r = if rr == Status::Ok {
                        l as isize
                    } else {
                        rr as isize
                    };
                    self.in_ = self.in_buffer;
                } else {
                    r = l as isize;
                }
            }
        }
        r
    }
}

/// The `length` bytes of the block.
fn slice_of<'a>(alloc: &'a [u8], src: Src<'a>, length: usize) -> &'a [u8] {
    match src {
        Src::Alloc(off) => &alloc[off..off + length],
        Src::Ext(p) => &p[..length],
    }
}

impl FilterWriter for PrivateData {
    /// C: `archive_filter_lz4_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        if key == "compression-level" {
            let v = value.map(|v| v.as_bytes());
            let ok = match v {
                Some(v) => {
                    let val = v.first().copied().unwrap_or(0) as i32 - b'0' as i32;
                    (1..=9).contains(&val) && v.len() == 1
                }
                None => false,
            };
            if !ok {
                return Some(Status::Warn);
            }
            self.compression_level = (v.unwrap()[0] - b'0') as i32;
            return Some(Status::Ok);
        }
        if key == "stream-checksum" {
            self.stream_checksum = value.is_some() as u8;
            return Some(Status::Ok);
        }
        if key == "block-checksum" {
            self.block_checksum = value.is_some() as u8;
            return Some(Status::Ok);
        }
        if key == "block-size" {
            let v = value.map(|v| v.as_bytes()).unwrap_or(b"");
            if value.is_none()
                || !v.first().is_some_and(|c| (b'4'..=b'7').contains(c))
                || v.len() != 1
            {
                return Some(Status::Warn);
            }
            self.block_maximum_size = v[0] - b'0';
            return Some(Status::Ok);
        }
        if key == "block-dependence" {
            self.block_independence = value.is_none() as u8;
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_filter_lz4_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        const BKMAP: [usize; 4] = [64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024];

        self.block_size = if self.block_maximum_size < 4 {
            BKMAP[0]
        } else {
            BKMAP[self.block_maximum_size as usize - 4]
        };

        let required_size = 4 + 15 + 4 + self.block_size + 4 + 4;
        if self.out_buffer_size < required_size {
            let mut bs = required_size;
            // Buffer size should be a multiple number of the of bytes per
            // block for performance.
            let bpb = f.ar().get_bytes_per_block() as isize as usize;
            if bpb > bs {
                bs = bpb;
            } else if bpb != 0 {
                bs += bpb;
                bs -= bs % bpb;
            }
            self.out_block_size = bs;
            bs += required_size;
            self.out_buffer = vec![0u8; bs];
            self.out = 0;
            self.out_buffer_size = bs;
        }

        let pre_block_size = if self.block_independence != 0 {
            0
        } else {
            64 * 1024
        };
        if self.in_buffer_size < self.block_size + pre_block_size {
            self.in_buffer_size = self.block_size;
            self.in_buffer_allocated = vec![0u8; self.in_buffer_size + pre_block_size];
            self.in_buffer = pre_block_size;
            if self.block_independence == 0 && self.compression_level >= 3 {
                self.in_buffer = 0;
            }
            self.in_ = self.in_buffer;
            self.in_buffer_size = self.block_size;
        }
        Status::Ok
    }

    /// C: `archive_filter_lz4_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        let mut ret = Status::Ok;

        // If we haven't written a stream descriptor, we have to do it first.
        if !self.header_written {
            ret = self.write_stream_descriptor();
            if ret != Status::Ok {
                return ret;
            }
            self.header_written = true;
        }

        // Update statistics.
        self.total_in = self.total_in.wrapping_add(buff.len() as i64);

        let mut p = buff;
        while !p.is_empty() {
            // Compress input data to output buffer.
            let size = self.write_one_block(Some(p), p.len());
            if size < 0 {
                return Status::Fatal;
            }
            let mut l = self.out;
            if l >= self.out_block_size {
                ret = f.write_next(&self.out_buffer[..self.out_block_size]);
                l -= self.out_block_size;
                self.out_buffer
                    .copy_within(self.out_block_size..self.out_block_size + l, 0);
                self.out = l;
                if ret < Status::Warn {
                    break;
                }
            }
            p = &p[size as usize..];
        }
        ret
    }

    /// C: `archive_filter_lz4_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        // Finish compression cycle.
        let r = self.write_one_block(None, 0);
        if r < 0 {
            return Status::Fatal;
        }
        // Write the last block and the end of the stream data.

        // Write End Of Stream.
        let o = self.out;
        self.out_buffer[o..o + 4].fill(0);
        self.out += 4;
        // Write Stream checksum if needed.
        if self.stream_checksum != 0 {
            // C dereferences a NULL state here if nothing was ever written.
            let checksum = self.xxh32_state.take().unwrap_or_default().digest();
            let o = self.out;
            self.out_buffer[o..o + 4].copy_from_slice(&checksum.to_le_bytes());
            self.out += 4;
        }
        f.write_next(&self.out_buffer[..self.out])
    }

    /// C: `archive_filter_lz4_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.lz4_stream = None;
        self.lz4_stream_hc = None;
        self.out_buffer = Vec::new();
        self.in_buffer_allocated = Vec::new();
        self.xxh32_state = None;
        Status::Ok
    }
}
