//! C: libarchive/archive_write_add_filter_gzip.c

use std::time::{SystemTime, UNIX_EPOCH};

use rs_zlib::{
    crc32, Deflater, Z_DEFAULT_COMPRESSION, Z_DEFAULT_STRATEGY, Z_DEFLATED, Z_FINISH, Z_MEM_ERROR,
    Z_NO_FLUSH, Z_OK, Z_STREAM_END, Z_STREAM_ERROR, Z_VERSION_ERROR,
};

use crate::check_magic::*;
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

struct PrivateData {
    compression_level: i32,
    timestamp: i32,
    original_filename: Option<String>,
    stream: Option<Deflater>,
    total_in: i64,
    compressed: Vec<u8>,
    compressed_buffer_size: usize,
    /// Bytes of `compressed` filled so far (`compressed_buffer_size - avail_out`).
    out_pos: usize,
    crc: u32,
}

/// C: `archive_write_add_filter_gzip`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_gzip"
    );
    let data = PrivateData {
        compression_level: Z_DEFAULT_COMPRESSION,
        timestamp: 0,
        original_filename: None,
        stream: None,
        total_in: 0,
        compressed: Vec::new(),
        compressed_buffer_size: 0,
        out_pos: 0,
        crc: 0,
    };
    ar.add_filter("gzip", ARCHIVE_FILTER_GZIP, Box::new(data));
    Status::Ok
}

impl PrivateData {
    /// C: `drive_compressor`
    ///
    /// Push `input` through the compressor, writing full output blocks as
    /// necessary. Handles both the regular write case (`finishing == false`)
    /// and the end-of-archive case.
    fn drive_compressor(&mut self, f: &mut FilterCtx<'_>, input: &[u8], finishing: bool) -> Status {
        let mut ipos = 0usize;
        loop {
            if self.out_pos == self.compressed_buffer_size {
                let ret = f.write_next(&self.compressed[..self.compressed_buffer_size]);
                if ret != Status::Ok {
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
            let (ret, used, produced) = stream.deflate(
                &input[ipos..],
                &mut self.compressed[self.out_pos..],
                if finishing { Z_FINISH } else { Z_NO_FLUSH },
            );
            ipos += used;
            self.out_pos += produced;

            match ret {
                Z_OK => {
                    // In non-finishing case, check if compressor consumed
                    // everything.
                    if !finishing && ipos == input.len() {
                        return Status::Ok;
                    }
                    // In finishing case, this return always means there's
                    // more work.
                }
                // This return can only occur in finishing case.
                Z_STREAM_END => return Status::Ok,
                // Any other return value indicates an error.
                _ => {
                    f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("GZip compression failed: deflate() call returned status {ret}"),
                    );
                    return Status::Fatal;
                }
            }
        }
    }
}

impl FilterWriter for PrivateData {
    /// C: `archive_compressor_gzip_options`
    fn options(&mut self, _f: &mut FilterCtx<'_>, key: &str, value: Option<&str>) -> Option<Status> {
        if key == "compression-level" {
            let v = value.map(|v| v.as_bytes()).unwrap_or(b"");
            if value.is_none() || !v.first().is_some_and(|c| c.is_ascii_digit()) || v.len() != 1 {
                return Some(Status::Warn);
            }
            self.compression_level = (v[0] - b'0') as i32;
            return Some(Status::Ok);
        }
        if key == "timestamp" {
            self.timestamp = if value.is_none() { -1 } else { 1 };
            return Some(Status::Ok);
        }
        if key == "original-filename" {
            self.original_filename = value.map(|v| v.to_string());
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_compressor_gzip_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut ret = Status::Ok;

        if self.compressed.is_empty() {
            let mut bs: usize = 65536;
            // Buffer size should be a multiple number of the of bytes per
            // block for performance.
            let bpb = f.ar().get_bytes_per_block() as isize as usize;
            if bpb > bs {
                bs = bpb;
            } else if bpb != 0 {
                bs -= bs % bpb;
            }
            self.compressed_buffer_size = bs;
            self.compressed = vec![0u8; bs];
        }

        self.crc = crc32(0, &[]);
        self.out_pos = 0;

        // Prime output buffer with a gzip header.
        let c = &mut self.compressed;
        c[0] = 0x1f; // GZip signature bytes
        c[1] = 0x8b;
        c[2] = 0x08; // "Deflate" compression
        c[3] = 0x00; // Flags
        if self.timestamp >= 0 {
            let t: i64 = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            c[4] = (t & 0xff) as u8; // Timestamp
            c[5] = ((t >> 8) & 0xff) as u8;
            c[6] = ((t >> 16) & 0xff) as u8;
            c[7] = ((t >> 24) & 0xff) as u8;
        } else {
            c[4..8].fill(0);
        }
        c[8] = if self.compression_level == 9 {
            2
        } else if self.compression_level == 1 {
            4
        } else {
            0
        };
        c[9] = 3; // OS=Unix
        self.out_pos = 10;

        if let Some(name) = self.original_filename.as_deref() {
            // C string semantics: the name ends at the first NUL.
            let name = name.split('\0').next().unwrap_or("").as_bytes();
            // Limit "original filename" to 32k or the remaining space in the
            // buffer, whichever is smaller.
            let ofn_length = name.len();
            let mut ofn_max_length: i64 = 32768;
            let ofn_space_available =
                self.compressed_buffer_size as i64 - self.out_pos as i64 - 1;
            if ofn_max_length > ofn_space_available {
                ofn_max_length = ofn_space_available;
            }
            if (ofn_length as i64) < ofn_max_length {
                self.compressed[3] |= 0x8;
                let p = self.out_pos;
                self.compressed[p..p + ofn_length].copy_from_slice(name);
                self.compressed[p + ofn_length] = 0;
                self.out_pos += ofn_length + 1;
            } else {
                f.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Gzip 'Original Filename' ignored because it is too long",
                );
                ret = Status::Warn;
            }
        }

        // Initialize compression library.
        match Deflater::new(
            self.compression_level,
            Z_DEFLATED,
            -15, /* < 0 to suppress zlib header */
            8,
            Z_DEFAULT_STRATEGY,
        ) {
            Ok(d) => {
                self.stream = Some(d);
                ret
            }
            Err(init_success) => {
                // Library setup failed: clean up.
                f.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library",
                );
                // Override the error message if we know what really went wrong.
                match init_success {
                    Z_STREAM_ERROR => f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: invalid setup parameter",
                    ),
                    Z_MEM_ERROR => f.archive().set_error(
                        ENOMEM,
                        "Internal error initializing compression library",
                    ),
                    Z_VERSION_ERROR => f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: invalid library version",
                    ),
                    _ => {}
                }
                Status::Fatal
            }
        }
    }

    /// C: `archive_compressor_gzip_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        // Update statistics.
        self.crc = crc32(self.crc, buff);
        self.total_in = self.total_in.wrapping_add(buff.len() as i64);

        // Compress input data to output buffer.
        self.drive_compressor(f, buff, false)
    }

    /// C: `archive_compressor_gzip_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        // Finish compression cycle.
        let mut ret = self.drive_compressor(f, &[], true);
        if ret == Status::Ok {
            // Write the last compressed data.
            ret = f.write_next(&self.compressed[..self.out_pos]);
        }
        if ret == Status::Ok {
            // Build and write out 8-byte trailer.
            let trailer = [
                (self.crc & 0xff) as u8,
                ((self.crc >> 8) & 0xff) as u8,
                ((self.crc >> 16) & 0xff) as u8,
                ((self.crc >> 24) & 0xff) as u8,
                (self.total_in & 0xff) as u8,
                ((self.total_in >> 8) & 0xff) as u8,
                ((self.total_in >> 16) & 0xff) as u8,
                ((self.total_in >> 24) & 0xff) as u8,
            ];
            ret = f.write_next(&trailer);
        }

        let end = match self.stream.take() {
            Some(d) => d.end(),
            None => Z_STREAM_ERROR,
        };
        if end != Z_OK {
            f.archive()
                .set_error(ARCHIVE_ERRNO_MISC, "Failed to clean up compressor");
            ret = Status::Fatal;
        }
        ret
    }

    /// C: `archive_compressor_gzip_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.compressed = Vec::new();
        self.original_filename = None;
        Status::Ok
    }
}
