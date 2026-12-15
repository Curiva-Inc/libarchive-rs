//! C: libarchive/archive_write_add_filter_zstd.c

use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::enc::ctx::CCtx;
use rs_zstd::enc::params::{
    cparam_bounds, zstd_min_clevel, C_CHECKSUM_FLAG, C_NB_WORKERS, C_WINDOW_LOG, ZSTD_MAX_CLEVEL,
};
use rs_zstd::enc::stream::{cstream_out_size, ResetDirective};

use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

const CLEVEL_DEFAULT: i32 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Running,
    Finishing,
    Resetting,
}

struct PrivateData {
    compression_level: i32,
    threads: i32,
    long_distance: i32,
    state: State,
    frame_per_file: bool,
    min_frame_in: usize,
    max_frame_in: usize,
    min_frame_out: usize,
    max_frame_out: usize,
    cur_frame: usize,
    cur_frame_in: usize,
    cur_frame_out: usize,
    total_in: usize,
    cstream: CCtx,
    /// `out.dst` / `out.pos`; `out.size == out_dst.len()`.
    out_dst: Vec<u8>,
    out_pos: usize,
}

/// C: `archive_write_add_filter_zstd`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_zstd"
    );
    let data = PrivateData {
        compression_level: CLEVEL_DEFAULT,
        threads: 0,
        long_distance: 0,
        state: State::Running,
        frame_per_file: false,
        min_frame_in: 0,
        max_frame_in: usize::MAX,
        min_frame_out: 0,
        max_frame_out: usize::MAX,
        cur_frame: 0,
        cur_frame_in: 0,
        cur_frame_out: 0,
        total_in: 0,
        cstream: CCtx::new(),
        out_dst: Vec::new(),
        out_pos: 0,
    };
    ar.add_filter("zstd", ARCHIVE_FILTER_ZSTD, Box::new(data));
    Status::Ok
}

fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The shared front of `strtoimax`/`strtoumax` (base 10): returns
/// `(negative, magnitude saturated at u64::MAX, overflowed, end_index)`,
/// `end_index == 0` meaning no conversion was performed (`end == string`).
fn strto_prefix(s: &[u8]) -> (bool, u64, bool, usize) {
    let mut i = 0;
    while i < s.len() && is_c_space(s[i]) {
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
            None => {
                overflow = true;
                v = u64::MAX;
            }
        }
        i += 1;
    }
    if i == start {
        return (false, 0, false, 0);
    }
    (neg, v, overflow, i)
}

/// C: `string_to_number` (`strtoimax`)
fn string_to_number(string: Option<&str>) -> Option<i64> {
    let s = string?.as_bytes();
    if s.is_empty() {
        return None;
    }
    let (neg, mag, overflow, end) = strto_prefix(s);
    if end == 0 || end != s.len() {
        return None;
    }
    let n = if neg {
        if overflow || mag > (1u64 << 63) {
            i64::MIN
        } else {
            (mag as i64).wrapping_neg()
        }
    } else if overflow || mag > i64::MAX as u64 {
        i64::MAX
    } else {
        mag as i64
    };
    Some(n)
}

/// C: `string_to_size` (`strtoumax` + K/M/G/B suffixes)
fn string_to_size(string: Option<&str>) -> Option<usize> {
    let s = string?.as_bytes();
    if s.is_empty() || s[0] == b'-' {
        return None;
    }
    let (neg, mag, _overflow, mut end) = strto_prefix(s);
    let number = if neg { mag.wrapping_neg() } else { mag };
    let mut shift: u32 = 0;
    if end > 0 {
        match s.get(end) {
            Some(b'K') | Some(b'k') => {
                shift = 10;
                end += 1;
            }
            Some(b'M') | Some(b'm') => {
                shift = 20;
                end += 1;
            }
            Some(b'G') | Some(b'g') => {
                shift = 30;
                end += 1;
            }
            _ => {}
        }
        if matches!(s.get(end), Some(b'B') | Some(b'b')) {
            end += 1;
        }
    }
    if end == 0 || end != s.len() {
        return None;
    }
    if number > (usize::MAX as u64) >> shift {
        return None;
    }
    Some((number << shift) as usize)
}

impl PrivateData {
    /// C: `drive_compressor`
    fn drive_compressor(&mut self, f: &mut FilterCtx<'_>, flush: bool, src: &[u8]) -> Status {
        let mut inp = InBuffer::new(src);
        loop {
            let ipos = inp.pos;
            let opos = self.out_pos;
            match self.state {
                State::Running => {
                    if inp.pos == inp.src.len() {
                        return Status::Ok;
                    }
                    let mut out = OutBuffer {
                        dst: &mut self.out_dst[..],
                        pos: self.out_pos,
                    };
                    let r = self.cstream.compress_stream(&mut out, &mut inp);
                    self.out_pos = out.pos;
                    if let Err(e) = r {
                        return zstd_fatal(f, e.name());
                    }
                }
                State::Finishing => {
                    let mut out = OutBuffer {
                        dst: &mut self.out_dst[..],
                        pos: self.out_pos,
                    };
                    let r = self.cstream.end_stream(&mut out);
                    self.out_pos = out.pos;
                    match r {
                        Err(e) => return zstd_fatal(f, e.name()),
                        Ok(0) => self.state = State::Resetting,
                        Ok(_) => {}
                    }
                }
                State::Resetting => {
                    let _ = self.cstream.reset(ResetDirective::SessionOnly);
                    self.cur_frame += 1;
                    self.cur_frame_in = 0;
                    self.cur_frame_out = 0;
                    self.state = State::Running;
                }
            }
            self.total_in += inp.pos - ipos;
            self.cur_frame_in += inp.pos - ipos;
            self.cur_frame_out += self.out_pos - opos;
            if self.state == State::Running
                && (self.cur_frame_in >= self.max_frame_in
                    || self.cur_frame_out >= self.max_frame_out)
            {
                self.state = State::Finishing;
            }
            if self.out_pos == self.out_dst.len() || (flush && self.out_pos > 0) {
                let ret = f.write_next(&self.out_dst[..self.out_pos]);
                if ret != Status::Ok {
                    return Status::Fatal;
                }
                self.out_pos = 0;
            }
        }
    }
}

fn zstd_fatal(f: &mut FilterCtx<'_>, name: &str) -> Status {
    f.archive().set_error(
        ARCHIVE_ERRNO_MISC,
        format!("Zstd compression failed: {name}"),
    );
    Status::Fatal
}

impl FilterWriter for PrivateData {
    /// C: `archive_compressor_zstd_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        if key == "compression-level" {
            let Some(level) = string_to_number(value) else {
                return Some(Status::Warn);
            };
            let minimum = zstd_min_clevel() as i64;
            let maximum = ZSTD_MAX_CLEVEL as i64;
            if level < minimum || level > maximum {
                return Some(Status::Warn);
            }
            self.compression_level = level as i32;
            return Some(Status::Ok);
        } else if key == "threads" {
            let Some(mut threads) = string_to_number(value) else {
                return Some(Status::Warn);
            };
            if threads == 0 {
                // sysconf(_SC_NPROCESSORS_ONLN)
                threads = std::thread::available_parallelism()
                    .map(|n| n.get() as i64)
                    .unwrap_or(1);
            }
            if threads < 0 || threads > i32::MAX as i64 {
                return Some(Status::Warn);
            }
            self.threads = threads as i32;
            return Some(Status::Ok);
        } else if key == "frame-per-file" {
            self.frame_per_file = true;
            return Some(Status::Ok);
        } else if key == "min-frame-in" {
            return Some(match string_to_size(value) {
                Some(n) => {
                    self.min_frame_in = n;
                    Status::Ok
                }
                None => Status::Warn,
            });
        } else if key == "min-frame-out" || key == "min-frame-size" {
            return Some(match string_to_size(value) {
                Some(n) => {
                    self.min_frame_out = n;
                    Status::Ok
                }
                None => Status::Warn,
            });
        } else if key == "max-frame-in" || key == "max-frame-size" {
            // C: the field is assigned on a successful parse even when the
            // range check then fails.
            match string_to_size(value) {
                Some(n) => self.max_frame_in = n,
                None => return Some(Status::Warn),
            }
            if self.max_frame_in < 1024 {
                return Some(Status::Warn);
            }
            return Some(Status::Ok);
        } else if key == "max-frame-out" {
            match string_to_size(value) {
                Some(n) => self.max_frame_out = n,
                None => return Some(Status::Warn),
            }
            if self.max_frame_out < 1024 {
                return Some(Status::Warn);
            }
            return Some(Status::Ok);
        } else if key == "long" {
            let Some(long_distance) = string_to_number(value) else {
                return Some(Status::Warn);
            };
            let (lower, upper) = cparam_bounds(C_WINDOW_LOG).unwrap_or((10, 31));
            let d = long_distance as i32;
            if d < lower || d > upper {
                return Some(Status::Warn);
            }
            self.long_distance = d;
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_compressor_zstd_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        if self.out_dst.is_empty() {
            let mut bs = cstream_out_size();
            // Buffer size should be a multiple number of the of bytes per
            // block for performance.
            let bpb = f.ar().get_bytes_per_block() as isize as usize;
            if bpb > bs {
                bs = bpb;
            } else if bpb != 0 {
                bs -= bs % bpb;
            }
            self.out_dst = vec![0u8; bs];
            self.out_pos = 0;
        }

        if self.cstream.init_cstream(self.compression_level).is_err() {
            f.archive().set_error(
                ARCHIVE_ERRNO_MISC,
                "Internal error initializing zstd compressor object",
            );
            return Status::Fatal;
        }

        let _ = self.cstream.set_parameter(C_NB_WORKERS, self.threads);
        let _ = self.cstream.set_parameter(C_CHECKSUM_FLAG, 1);
        let _ = self.cstream.set_parameter(C_WINDOW_LOG, self.long_distance);
        Status::Ok
    }

    /// C: `archive_compressor_zstd_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        self.drive_compressor(f, false, buff)
    }

    /// C: `archive_compressor_zstd_flush`
    fn flush(&mut self, f: &mut FilterCtx<'_>) -> Status {
        if self.frame_per_file
            && self.state == State::Running
            && self.cur_frame_in > self.min_frame_in
            && self.cur_frame_out > self.min_frame_out
        {
            self.state = State::Finishing;
        }
        self.drive_compressor(f, true, &[])
    }

    /// C: `archive_compressor_zstd_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        if self.state == State::Running {
            self.state = State::Finishing;
        }
        self.drive_compressor(f, true, &[])
    }

    /// C: `archive_compressor_zstd_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.out_dst = Vec::new();
        Status::Ok
    }
}
