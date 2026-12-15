//! C: libarchive/archive_write_add_filter_xz.c
//!
//! xz, raw `.lzma` ("lzma alone") and lzip writers over the `rs-lzma` encoder.
#![allow(
    clippy::needless_late_init,
    clippy::manual_range_contains,
    clippy::manual_div_ceil
)]

use rs_lzma::common::stream::Stream;
use rs_lzma::common::types::{
    Action, Check, Filter, FilterOptions, LzmaOptions, MatchFinder, Mode, Ret, LZMA_FILTER_LZMA1,
    LZMA_FILTER_LZMA2, LZMA_LC_DEFAULT, LZMA_LP_DEFAULT, LZMA_PB_DEFAULT,
};

use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

struct PrivateData {
    compression_level: i32,
    threads: u32,
    stream: Stream,
    lzmafilters: Vec<Filter>,
    lzma_opt: LzmaOptions,
    total_in: i64,
    compressed: Vec<u8>,
    compressed_buffer_size: usize,
    /// `compressed_buffer_size - stream.avail_out`.
    out_pos: usize,
    total_out: i64,
    /// The CRC32 value of uncompressed data for lzip.
    crc32: u32,
    /// `f->code`.
    code: i32,
}

struct OptionValue {
    dict_size: u32,
    nice_len: u32,
    mf: MatchFinder,
}

const OPTION_VALUES: [OptionValue; 10] = [
    OptionValue {
        dict_size: 1 << 16,
        nice_len: 32,
        mf: MatchFinder::Hc3,
    },
    OptionValue {
        dict_size: 1 << 20,
        nice_len: 32,
        mf: MatchFinder::Hc3,
    },
    OptionValue {
        dict_size: 3 << 19,
        nice_len: 32,
        mf: MatchFinder::Hc4,
    },
    OptionValue {
        dict_size: 1 << 21,
        nice_len: 32,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 3 << 20,
        nice_len: 32,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 1 << 22,
        nice_len: 32,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 1 << 23,
        nice_len: 64,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 1 << 24,
        nice_len: 64,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 3 << 23,
        nice_len: 64,
        mf: MatchFinder::Bt4,
    },
    OptionValue {
        dict_size: 1 << 25,
        nice_len: 64,
        mf: MatchFinder::Bt4,
    },
];

/// C: `common_setup`
fn common_setup(ar: &mut ArchiveWrite, name: &'static str, code: i32) {
    let data = PrivateData {
        compression_level: 6, // LZMA_PRESET_DEFAULT
        threads: 1,
        stream: Stream::new(),
        lzmafilters: Vec::new(),
        lzma_opt: LzmaOptions::default(),
        total_in: 0,
        compressed: Vec::new(),
        compressed_buffer_size: 0,
        out_pos: 0,
        total_out: 0,
        crc32: 0,
        code,
    };
    ar.add_filter(name, code, Box::new(data));
}

/// C: `archive_write_add_filter_xz`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_xz"
    );
    common_setup(ar, "xz", ARCHIVE_FILTER_XZ);
    Status::Ok
}

/// C: `archive_write_add_filter_lzma`
///
/// LZMA is handled identically, we just need a different compression code set.
pub fn add_lzma(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_lzma"
    );
    common_setup(ar, "lzma", ARCHIVE_FILTER_LZMA);
    Status::Ok
}

/// C: `archive_write_add_filter_lzip`
pub fn add_lzip(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_lzip"
    );
    common_setup(ar, "lzip", ARCHIVE_FILTER_LZIP);
    Status::Ok
}

/// C `strtoul(value, &endptr, 10)` with `errno` and `*endptr == '\0'` folded
/// into the result: `Some(v)` when `errno == 0 && *endptr == '\0'`.
fn strtoul_base10_full(s: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u64 = 0;
    let mut overflow = false;
    while i < s.len() && s[i].is_ascii_digit() {
        match v
            .checked_mul(10)
            .and_then(|x| x.checked_add((s[i] - b'0') as u64))
        {
            Some(n) => v = n,
            None => overflow = true,
        }
        i += 1;
    }
    let consumed_any = i > start;
    // endptr: on no conversion it is `nptr` itself.
    let end_at = if consumed_any { i } else { 0 };
    if overflow {
        return None; // errno == ERANGE
    }
    if end_at != s.len() {
        return None; // *endptr != '\0'
    }
    Some(if neg { v.wrapping_neg() } else { v })
}

impl PrivateData {
    /// C: `archive_compressor_xz_init_stream`
    fn init_stream(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.stream = Stream::new();
        self.out_pos = 0;
        let ret: Ret;
        if self.code == ARCHIVE_FILTER_XZ {
            // DEVIATION: liblzma's multi-threaded stream encoder
            // (`lzma_stream_encoder_mt`, used when threads != 1) is not
            // available in rs-lzma; see docs/deviations.md.
            ret = self.stream.stream_encoder(&self.lzmafilters, Check::CRC64);
        } else if self.code == ARCHIVE_FILTER_LZMA {
            ret = self.stream.alone_encoder(&self.lzma_opt);
        } else {
            // ARCHIVE_FILTER_LZIP
            let dict_size = self.lzma_opt.dict_size as i32;

            // Calculate a coded dictionary size.
            if dict_size < (1 << 12) || dict_size > (1 << 29) {
                f.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Unacceptable dictionary size for lzip: {dict_size}"),
                );
                return Status::Fatal;
            }
            let mut log2dic = 29;
            while log2dic >= 12 {
                if dict_size & (1 << log2dic) != 0 {
                    break;
                }
                log2dic -= 1;
            }
            let wedges;
            if dict_size > (1 << log2dic) {
                log2dic += 1;
                wedges = ((1 << log2dic) - dict_size) / (1 << (log2dic - 4));
            } else {
                wedges = 0;
            }
            let ds = ((wedges << 5) & 0xe0) | (log2dic & 0x1f);

            self.crc32 = 0;
            // Make a header.
            self.compressed[0] = 0x4C;
            self.compressed[1] = 0x5A;
            self.compressed[2] = 0x49;
            self.compressed[3] = 0x50;
            self.compressed[4] = 1; // Version
            self.compressed[5] = ds as u8;
            self.out_pos = 6;

            ret = self.stream.raw_encoder(&self.lzmafilters);
        }
        if ret == Ret::Ok {
            return Status::Ok;
        }

        match ret {
            Ret::MemError => f.archive().set_error(
                ENOMEM,
                "Internal error initializing compression library: Cannot allocate memory",
            ),
            _ => f.archive().set_error(
                ARCHIVE_ERRNO_MISC,
                "Internal error initializing compression library: It's a bug in liblzma",
            ),
        }
        Status::Fatal
    }

    /// C: `drive_compressor`
    fn drive_compressor(&mut self, f: &mut FilterCtx<'_>, input: &[u8], finishing: bool) -> Status {
        let mut ipos = 0usize;
        loop {
            if self.out_pos == self.compressed_buffer_size {
                self.total_out = self
                    .total_out
                    .wrapping_add(self.compressed_buffer_size as i64);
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

            let (ret, used, produced) = self.stream.code(
                if finishing {
                    Action::Finish
                } else {
                    Action::Run
                },
                &input[ipos..],
                &mut self.compressed[self.out_pos..],
            );
            ipos += used;
            self.out_pos += produced;

            match ret {
                Ret::Ok => {
                    // In non-finishing case, check if compressor consumed
                    // everything. In finishing case, this return always means
                    // there's more work.
                    if !finishing && ipos == input.len() {
                        return Status::Ok;
                    }
                }
                Ret::StreamEnd => {
                    // This return can only occur in finishing case.
                    if finishing {
                        return Status::Ok;
                    }
                    f.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "lzma compression data error");
                    return Status::Fatal;
                }
                Ret::MemlimitError => {
                    let mib = (self.stream.memusage() + 1024 * 1024 - 1) / (1024 * 1024);
                    f.archive().set_error(
                        ENOMEM,
                        format!("lzma compression error: {mib} MiB would have been needed"),
                    );
                    return Status::Fatal;
                }
                other => {
                    // Any other return value indicates an error.
                    f.archive().set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "lzma compression failed: lzma_code() call returned status {}",
                            other as i32
                        ),
                    );
                    return Status::Fatal;
                }
            }
        }
    }
}

impl FilterWriter for PrivateData {
    /// C: `archive_compressor_xz_options`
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
            if self.compression_level > 9 {
                self.compression_level = 9;
            }
            return Some(Status::Ok);
        } else if key == "threads" {
            let Some(value) = value else {
                return Some(Status::Warn);
            };
            match strtoul_base10_full(value.as_bytes()) {
                None => {
                    self.threads = 1;
                    return Some(Status::Warn);
                }
                Some(n) => self.threads = (n as i32) as u32,
            }
            if self.threads == 0 {
                // HAVE_LZMA_STREAM_ENCODER_MT: lzma_cputhreads()
                self.threads = std::thread::available_parallelism()
                    .map(|n| n.get() as u32)
                    .unwrap_or(1);
            }
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_compressor_xz_open`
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

        // Initialize compression library.
        if self.code == ARCHIVE_FILTER_LZIP {
            let val = &OPTION_VALUES[self.compression_level as usize];

            self.lzma_opt.dict_size = val.dict_size;
            self.lzma_opt.preset_dict = Vec::new();
            self.lzma_opt.lc = LZMA_LC_DEFAULT;
            self.lzma_opt.lp = LZMA_LP_DEFAULT;
            self.lzma_opt.pb = LZMA_PB_DEFAULT;
            self.lzma_opt.mode = if self.compression_level <= 2 {
                Mode::Fast
            } else {
                Mode::Normal
            };
            self.lzma_opt.nice_len = val.nice_len;
            self.lzma_opt.mf = val.mf;
            self.lzma_opt.depth = 0;
            self.lzmafilters = vec![Filter {
                id: LZMA_FILTER_LZMA1,
                options: FilterOptions::Lzma(self.lzma_opt.clone()),
            }];
        } else {
            if rs_lzma::common::presets::lzma_lzma_preset(
                &mut self.lzma_opt,
                self.compression_level as u32,
            ) {
                f.archive().set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library",
                );
            }
            self.lzmafilters = vec![Filter {
                id: LZMA_FILTER_LZMA2,
                options: FilterOptions::Lzma(self.lzma_opt.clone()),
            }];
        }
        self.init_stream(f)
    }

    /// C: `archive_compressor_xz_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        // Update statistics.
        self.total_in = self.total_in.wrapping_add(buff.len() as i64);
        if self.code == ARCHIVE_FILTER_LZIP {
            self.crc32 = rs_zlib::crc32(self.crc32, buff);
        }

        // Compress input data to output buffer.
        self.drive_compressor(f, buff, false)
    }

    /// C: `archive_compressor_xz_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut ret = self.drive_compressor(f, &[], true);
        if ret == Status::Ok {
            self.total_out = self.total_out.wrapping_add(self.out_pos as i64);
            ret = f.write_next(&self.compressed[..self.out_pos]);
            if self.code == ARCHIVE_FILTER_LZIP && ret == Status::Ok {
                self.compressed[0..4].copy_from_slice(&self.crc32.to_le_bytes());
                self.compressed[4..12].copy_from_slice(&(self.total_in as u64).to_le_bytes());
                self.compressed[12..20]
                    .copy_from_slice(&((self.total_out.wrapping_add(20)) as u64).to_le_bytes());
                ret = f.write_next(&self.compressed[..20]);
            }
        }
        self.stream.end();
        ret
    }

    /// C: `archive_compressor_xz_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.compressed = Vec::new();
        Status::Ok
    }
}
