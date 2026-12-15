//! C: libarchive/archive_write_add_filter_bzip2.c

use rs_bzip2::{
    Compressor, BZ_CONFIG_ERROR, BZ_FINISH, BZ_FINISH_OK, BZ_MEM_ERROR, BZ_PARAM_ERROR, BZ_RUN,
    BZ_RUN_OK, BZ_STREAM_END,
};

use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

struct PrivateData {
    compression_level: i32,
    stream: Option<Compressor>,
    total_in: i64,
    compressed: Vec<u8>,
    compressed_buffer_size: usize,
    /// `compressed_buffer_size - stream.avail_out`.
    out_pos: usize,
}

/// C: `archive_write_add_filter_bzip2`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_bzip2"
    );
    let data = PrivateData {
        compression_level: 9, // default
        stream: None,
        total_in: 0,
        compressed: Vec::new(),
        compressed_buffer_size: 0,
        out_pos: 0,
    };
    ar.add_filter("bzip2", ARCHIVE_FILTER_BZIP2, Box::new(data));
    Status::Ok
}

impl PrivateData {
    /// C: `drive_compressor`
    ///
    /// Push `input` through the compressor, writing full output blocks as
    /// necessary. Handles both the regular write case and the end-of-archive
    /// case (`finishing`).
    fn drive_compressor(&mut self, f: &mut FilterCtx<'_>, input: &[u8], finishing: bool) -> Status {
        let mut ipos = 0usize;
        loop {
            if self.out_pos == self.compressed_buffer_size {
                let ret = f.write_next(&self.compressed[..self.compressed_buffer_size]);
                if ret != Status::Ok {
                    // TODO (C): Handle this write failure
                    return Status::Fatal;
                }
                self.out_pos = 0;
            }

            // If there's nothing to do, we're done.
            if !finishing && ipos == input.len() {
                return Status::Ok;
            }

            let Some(stream) = self.stream.as_mut() else {
                return Status::Fatal;
            };
            let r = stream.compress(
                &input[ipos..],
                &mut self.compressed[self.out_pos..],
                if finishing { BZ_FINISH } else { BZ_RUN },
            );
            ipos += r.consumed;
            self.out_pos += r.produced;

            match r.status {
                BZ_RUN_OK => {
                    // In non-finishing case, did compressor consume everything?
                    if !finishing && ipos == input.len() {
                        return Status::Ok;
                    }
                }
                // Finishing: There's more work to do.
                BZ_FINISH_OK => {}
                // Finishing: all done. Only occurs in finishing case.
                BZ_STREAM_END => return Status::Ok,
                // Any other return value indicates an error.
                ret => {
                    f.archive().set_error(
                        ARCHIVE_ERRNO_PROGRAMMER,
                        format!("Bzip2 compression failed; BZ2_bzCompress() returned {ret}"),
                    );
                    return Status::Fatal;
                }
            }
        }
    }
}

impl FilterWriter for PrivateData {
    /// C: `archive_compressor_bzip2_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        if key == "compression-level" {
            let v = value.map(|v| v.as_bytes()).unwrap_or(b"");
            if value.is_none() || !v.first().is_some_and(|c| c.is_ascii_digit()) || v.len() != 1 {
                return Some(Status::Warn);
            }
            self.compression_level = (v[0] - b'0') as i32;
            // Make '0' be a synonym for '1'. This way, bzip2 compressor
            // supports the same 0..9 range of levels as gzip.
            if self.compression_level < 1 {
                self.compression_level = 1;
            }
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_compressor_bzip2_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        if self.compressed.is_empty() {
            let mut bs: usize = 65536;
            // Buffer size should be a multiple number of the bytes per block
            // for performance.
            let bpb = f.ar().get_bytes_per_block() as isize as usize;
            if bpb > bs {
                bs = bpb;
            } else if bpb != 0 {
                bs -= bs % bpb;
            }
            self.compressed_buffer_size = bs;
            self.compressed = vec![0u8; bs];
        }
        self.out_pos = 0;

        // Initialize compression library.
        match Compressor::new(self.compression_level, 0, 30) {
            Ok(c) => {
                self.stream = Some(c);
                Status::Ok
            }
            Err(ret) => {
                // Library setup failed: clean up.
                f.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library",
                );
                // Override the error message if we know what really went wrong.
                match ret {
                    BZ_PARAM_ERROR => f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: invalid setup parameter",
                    ),
                    BZ_MEM_ERROR => f.archive().set_error(
                        ENOMEM,
                        "Internal error initializing compression library: out of memory",
                    ),
                    BZ_CONFIG_ERROR => f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: mis-compiled library",
                    ),
                    _ => {}
                }
                Status::Fatal
            }
        }
    }

    /// C: `archive_compressor_bzip2_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        // Update statistics.
        self.total_in = self.total_in.wrapping_add(buff.len() as i64);

        // Compress input data to output buffer.
        if self.drive_compressor(f, buff, false) != Status::Ok {
            return Status::Fatal;
        }
        Status::Ok
    }

    /// C: `archive_compressor_bzip2_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        // Finish compression cycle.
        let mut ret = self.drive_compressor(f, &[], true);
        if ret == Status::Ok {
            // Write the last block.
            ret = f.write_next(&self.compressed[..self.out_pos]);
        }
        // BZ2_bzCompressEnd: releases the state; BZ_OK for an initialised stream.
        if self.stream.take().is_none() {
            f.archive()
                .set_error(ARCHIVE_ERRNO_PROGRAMMER, "Failed to clean up compressor");
            ret = Status::Fatal;
        }
        ret
    }

    /// C: `archive_compressor_bzip2_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.stream = None;
        self.compressed = Vec::new();
        Status::Ok
    }
}
