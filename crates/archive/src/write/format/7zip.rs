//! C: libarchive/archive_write_set_format_7zip.c
//!
//! 7-Zip writer.  File contents are compressed into one solid stream that is
//! spooled to a temporary file; the header is built and (optionally) encoded
//! at close time and everything is copied out to the client.
//!
//! DEVIATION: none observable.  The temporary file is created with
//! `util::archive_mktemp` (an unlinked file), as `__archive_mktemp(NULL)` does.

use std::collections::BTreeMap;
use std::fs::File as TempFile;
use std::io::{Read, Seek, SeekFrom, Write};

use rs_bzip2::Compressor as Bz2Compressor;
use rs_lzma::common::presets::lzma_lzma_preset;
use rs_lzma::common::stream::Stream as LzmaStream;
use rs_lzma::common::types::{
    Action as LzmaAction, Filter as LzmaFilter, FilterOptions, LzmaOptions, Ret as LzmaRet,
    LZMA_FILTER_LZMA1, LZMA_FILTER_LZMA2,
};
use rs_zlib::Deflater;
use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::enc::ctx::{CCtx as ZstdCCtx, EndOp as ZstdEndOp};
use rs_zstd::enc::params::{zstd_min_clevel, C_NB_WORKERS, ZSTD_MAX_CLEVEL as RS_ZSTD_MAX_CLEVEL};

use crate::archive_set_error;
use crate::crc32::crc32;
use crate::endian::{archive_be64enc, archive_le32enc, archive_le64enc};
use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::ppmd7::{Ppmd7, Ppmd7zRangeEnc};
use crate::ppmd_util::ByteOut;
use crate::string::sconv::StringConv;
use crate::time::unix_to_ntfs;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

// Codec ID
const Z_COPY: u32 = 0;
const Z_LZMA1: u32 = 0x030101;
const Z_LZMA2: u32 = 0x21;
const Z_DEFLATE: u32 = 0x040108;
const Z_BZIP2: u32 = 0x040202;
const Z_PPMD: u32 = 0x030401;
const Z_ZSTD: u32 = 0x4F71101;

// 7-Zip header property IDs.
const K_END: u64 = 0x00;
const K_HEADER: u64 = 0x01;
const K_SUBSTREAMS_INFO: u64 = 0x08;
const K_SIZE: u64 = 0x09;
const K_CRC: u64 = 0x0A;
const K_FOLDER: u64 = 0x0B;
const K_CODERS_UNPACK_SIZE: u64 = 0x0C;
const K_NUM_UNPACK_STREAM: u64 = 0x0D;
const K_EMPTY_STREAM: u64 = 0x0E;
const K_EMPTY_FILE: u64 = 0x0F;
const K_NAME: u64 = 0x11;
const K_CTIME: u64 = 0x12;
const K_ATIME: u64 = 0x13;
const K_MTIME: u64 = 0x14;
const K_ATTRIBUTES: u64 = 0x15;
const K_ENCODED_HEADER: u64 = 0x17;
const K_MAIN_STREAMS_INFO: u64 = 0x04;
const K_FILES_INFO: u64 = 0x05;
const K_PACK_INFO: u64 = 0x06;
const K_UNPACK_INFO: u64 = 0x07;

const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;

const WBUFF_SIZE: usize = 512 * 20 * 6;

const PPMD7_DEFAULT_ORDER: u8 = 6;
const PPMD7_DEFAULT_MEM_SIZE: u32 = 1 << 24;

// ZSTD_minCLevel() / ZSTD_maxCLevel() / ZSTD_CLEVEL_DEFAULT of libzstd 1.5.5.
const ZSTD_VERSION_MAJOR: u8 = 1;
const ZSTD_VERSION_MINOR: u8 = 5;
const ZSTD_CLEVEL_DEFAULT: i32 = 3;

const PRECODE_CRC32: i32 = 1;
const ENCODED_CRC32: i32 = 2;

const MTIME_IS_SET: u32 = 1 << 0;
const ATIME_IS_SET: u32 = 1 << 1;
const CTIME_IS_SET: u32 = 1 << 2;
#[allow(dead_code)]
const CRC32_IS_SET: u32 = 1 << 3;
#[allow(dead_code)]
const HAS_STREAM: u32 = 1 << 4;

const MTIME: usize = 0;
const ATIME: usize = 1;
const CTIME: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZAction {
    Finish,
    Run,
}

/// `struct ppmd_stream` + the `IByteOut` callback state (`ppmd_write`).
struct PpmdSink {
    /// Remaining room in the caller's output buffer (`lastrm->avail_out`).
    avail_out: usize,
    /// Bytes written straight to the caller's output during this call.
    direct: Vec<u8>,
    /// `strm->buff` (32 bytes) and `buff_ptr`, `buff_bytes`.
    buff: [u8; 32],
    buff_ptr: usize,
    buff_bytes: usize,
}

impl ByteOut for PpmdSink {
    // C: ppmd_write
    fn write_byte(&mut self, b: u8) {
        if self.avail_out != 0 {
            self.direct.push(b);
            self.avail_out -= 1;
            return;
        }
        if self.buff_ptr < 32 {
            self.buff[self.buff_ptr] = b;
            self.buff_ptr += 1;
            self.buff_bytes += 1;
        }
    }
}

struct PpmdStream {
    stat: i32,
    ppmd7: Ppmd7,
    range_enc: Ppmd7zRangeEnc<PpmdSink>,
}

/// The `real_stream` / `code` / `end` triple of `struct la_zstream`.
enum Backend {
    None,
    Copy,
    Deflate(Box<Deflater>),
    Bzip2(Box<Bz2Compressor>),
    Lzma(Box<LzmaStream>),
    Ppmd(Box<PpmdStream>),
    Zstd(Box<ZstdCCtx>),
}

/// `struct la_zstream`; `next_out` is `wbuff + (WBUFF_SIZE - avail_out)`.
struct LaZStream {
    total_in: u64,
    avail_out: usize,
    total_out: u64,
    props: Vec<u8>,
    valid: bool,
    backend: Backend,
}

struct Coder {
    codec: u32,
    props: Vec<u8>,
}

struct File {
    name_len: u32,
    /// UTF-16LE name plus the two terminating zero bytes.
    utf16name: Vec<u8>,
    size: u64,
    flg: u32,
    times: [(i64, i64); 3],
    mode: u32,
    crc32: u32,
    dir: bool,
}

impl File {
    fn name_key(&self) -> (u32, Vec<u8>) {
        (
            self.name_len,
            self.utf16name[..self.name_len as usize].to_vec(),
        )
    }
}

struct SevenZip {
    temp: Option<TempFile>,
    temp_offset: u64,

    /// `cur_file`: index into `file_list` of the file receiving data.
    cur_file: Option<usize>,
    total_number_entry: usize,
    total_number_nonempty_entry: usize,
    total_number_empty_entry: usize,
    total_number_dir_entry: usize,
    total_bytes_entry_name: usize,
    total_number_time_defined: [usize; 3],
    total_bytes_compressed: u64,
    total_bytes_uncompressed: u64,
    entry_bytes_remaining: u64,
    entry_crc32: u32,
    precode_crc32: u32,
    encoded_crc32: u32,
    crc32flg: i32,

    opt_compression: u32,
    opt_compression_level: i32,
    opt_zstd_compression_level: i32,
    opt_threads: i32,

    stream: LaZStream,
    coder: Coder,

    sconv: Option<StringConv>,

    wbuff: Vec<u8>,
    wbuff_remaining: usize,

    /// Files with contents, in registration order (`file_list`); at close the
    /// empty files and the directories are appended.
    file_list: Vec<File>,
    empty_list: Vec<File>,
    /// Empty directories keyed like `file_cmp_node` (length, then bytes).
    rbtree: BTreeMap<(u32, Vec<u8>), File>,
}

// C: libarchive/archive_write_set_format_7zip.c (string_to_number)
fn string_to_number(string: Option<&str>) -> Result<i64, ()> {
    match string {
        None => Err(()),
        Some("") => Err(()),
        Some(s) => {
            let (v, end_ok) = strtol(s);
            if !end_ok {
                return Err(());
            }
            Ok(v)
        }
    }
}

/// `strtol(s, &end, 10)`; returns the value and whether `*end == '\0'` with
/// at least one digit consumed (`end != s`).
fn strtol(s: &str) -> (i64, bool) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut v: i128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = (v * 10 + i128::from(b[i] - b'0')).min(i128::from(i64::MAX) + 2);
        i += 1;
    }
    if i == ds {
        // No conversion: end = s.
        return (0, false);
    }
    let v = if neg { -v } else { v };
    let v = v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    (v, i == b.len())
}

/// C: `archive_write_set_format_7zip`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    crate::check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_7zip"
    );

    let zip = SevenZip {
        temp: None,
        temp_offset: 0,
        cur_file: None,
        total_number_entry: 0,
        total_number_nonempty_entry: 0,
        total_number_empty_entry: 0,
        total_number_dir_entry: 0,
        total_bytes_entry_name: 0,
        total_number_time_defined: [0; 3],
        total_bytes_compressed: 0,
        total_bytes_uncompressed: 0,
        entry_bytes_remaining: 0,
        entry_crc32: 0,
        precode_crc32: 0,
        encoded_crc32: 0,
        crc32flg: 0,
        // HAVE_LZMA_H
        opt_compression: Z_LZMA1,
        opt_compression_level: 6,
        opt_zstd_compression_level: ZSTD_CLEVEL_DEFAULT,
        opt_threads: 1,
        stream: LaZStream {
            total_in: 0,
            avail_out: 0,
            total_out: 0,
            props: Vec::new(),
            valid: false,
            backend: Backend::None,
        },
        coder: Coder {
            codec: 0,
            props: Vec::new(),
        },
        sconv: None,
        wbuff: vec![0u8; WBUFF_SIZE],
        wbuff_remaining: 0,
        file_list: Vec::new(),
        empty_list: Vec::new(),
        rbtree: BTreeMap::new(),
    };
    ar.install_format(
        FormatInfo {
            name: "7zip",
            format: ARCHIVE_FORMAT_7ZIP,
            format_name: "7zip",
        },
        Box::new(zip),
    );
    Status::Ok
}

impl FormatWriter for SevenZip {
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        Some(self._7z_options(ar, key, value))
    }

    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self._7z_write_header(ar, entry)
    }

    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        self._7z_write_data(ar, data)
    }

    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        self._7z_finish_entry(ar)
    }

    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        self._7z_close(ar)
    }

    fn free(&mut self, ar: &mut ArchiveWrite) -> Status {
        self._7z_free(ar)
    }
}

impl SevenZip {
    // C: libarchive/archive_write_set_format_7zip.c:_7z_options
    fn _7z_options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Status {
        if key == "compression" {
            match value {
                None | Some("copy") | Some("COPY") | Some("store") | Some("STORE") => {
                    self.opt_compression = Z_COPY
                }
                Some("deflate") | Some("DEFLATE") => self.opt_compression = Z_DEFLATE,
                Some("bzip2") | Some("BZIP2") => self.opt_compression = Z_BZIP2,
                Some("lzma1") | Some("LZMA1") => self.opt_compression = Z_LZMA1,
                Some("lzma2") | Some("LZMA2") => self.opt_compression = Z_LZMA2,
                Some("zstd") | Some("ZSTD") => self.opt_compression = Z_ZSTD,
                Some("ppmd") | Some("PPMD") | Some("PPMd") => self.opt_compression = Z_PPMD,
                Some(v) => {
                    archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Unknown compression name: `{}'", v);
                    return Status::Failed;
                }
            }
            return Status::Ok;
        }
        if key == "compression-level" {
            let v = match value {
                None | Some("") => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "Invalid compression-level option value `{}'",
                        value.unwrap_or("(null)")
                    );
                    return Status::Failed;
                }
                Some(v) => v,
            };
            let (lvl, ok) = strtol(v);
            if !ok {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "parsing compression-level option value failed `{}'",
                    v
                );
                return Status::Failed;
            }
            // HAVE_ZSTD_H && HAVE_ZSTD_compressStream && HAVE_ZSTD_minCLevel
            let min_level = std::cmp::min(0, i64::from(zstd_min_clevel()));
            let max_level = i64::from(RS_ZSTD_MAX_CLEVEL);
            if lvl < min_level || lvl > max_level {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "compression-level option value `{}' out of range",
                    lvl
                );
                return Status::Failed;
            }
            self.opt_compression_level = lvl as i32;
            self.opt_zstd_compression_level = lvl as i32;
            return Status::Ok;
        }
        if key == "threads" {
            let mut threads = match string_to_number(value) {
                Ok(t) => t,
                Err(()) => return Status::Warn,
            };
            if threads < 0 {
                return Status::Warn;
            }
            if threads == 0 {
                // sysconf(_SC_NPROCESSORS_ONLN)
                threads = std::thread::available_parallelism().map_or(1, |n| n.get() as i64);
            }
            self.opt_threads = threads as i32;
            return Status::Ok;
        }
        // Not ours: the options supervisor will complain if nobody used it.
        Status::Warn
    }

    // C: libarchive/archive_write_set_format_7zip.c:_7z_write_header
    fn _7z_write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.cur_file = None;
        self.entry_bytes_remaining = 0;

        if self.sconv.is_none() {
            match StringConv::to_charset("UTF-16LE", true) {
                Ok(sc) => self.sconv = Some(sc),
                Err(e) => {
                    ar.set_error(e.errno, e.message);
                    return Status::Fatal;
                }
            }
        }

        let (r, file) = self.file_new(ar, entry);
        if r < Status::Warn {
            return r;
        }
        let file = file.expect("file_new returned a file");
        if file.size == 0 && file.dir {
            let key = file.name_key();
            if self.rbtree.contains_key(&key) {
                // We have already had the same file.
                return Status::Ok;
            }
            // Counted below like every other file; the node is inserted now
            // (the C inserts before updating the counters too).
            let (mtime_set, ctime_set, atime_set) = (
                file.flg & MTIME_IS_SET != 0,
                file.flg & CTIME_IS_SET != 0,
                file.flg & ATIME_IS_SET != 0,
            );
            let name_len = file.name_len;
            self.rbtree.insert(key, file);
            if mtime_set {
                self.total_number_time_defined[MTIME] += 1;
            }
            if ctime_set {
                self.total_number_time_defined[CTIME] += 1;
            }
            if atime_set {
                self.total_number_time_defined[ATIME] += 1;
            }
            self.total_number_entry += 1;
            self.total_bytes_entry_name += name_len as usize + 2;
            // file->size == 0
            self.total_number_empty_entry += 1;
            self.total_number_dir_entry += 1;
            return r;
        }

        if file.flg & MTIME_IS_SET != 0 {
            self.total_number_time_defined[MTIME] += 1;
        }
        if file.flg & CTIME_IS_SET != 0 {
            self.total_number_time_defined[CTIME] += 1;
        }
        if file.flg & ATIME_IS_SET != 0 {
            self.total_number_time_defined[ATIME] += 1;
        }

        self.total_number_entry += 1;
        self.total_bytes_entry_name += file.name_len as usize + 2;
        if file.size == 0 {
            // Count up the number of empty files.
            self.total_number_empty_entry += 1;
            if file.dir {
                self.total_number_dir_entry += 1;
                // Only reachable for a directory that was not inserted above.
            } else {
                self.empty_list.push(file);
            }
            return r;
        }

        // Init compression.
        if (self.total_number_entry - self.total_number_empty_entry) == 1 {
            let mut level = self.opt_compression_level;
            // HAVE_ZSTD_H
            if self.opt_compression == Z_ZSTD {
                level = self.opt_zstd_compression_level;
            } else if !(0..=9).contains(&level) {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "compression-level option value `{}' out of range 0-9",
                    level
                );
                return Status::Fatal;
            }

            let r = self.compression_init_encoder_for(ar, self.opt_compression, level);
            if (r as i32) < 0 {
                return Status::Fatal;
            }
        }

        // Register a non-empty file.
        let size = file.size;
        let is_symlink = entry.filetype() == AE_IFLNK;
        self.file_list.push(file);

        // Set the current file to cur_file to read its contents.
        self.cur_file = Some(self.file_list.len() - 1);

        self.entry_bytes_remaining = size;
        self.entry_crc32 = 0;

        // Store a symbolic link name as file contents.
        if is_symlink {
            let p: Vec<u8> = entry.symlink_utf8().map(|s| s.to_vec()).unwrap_or_default();
            // file->size == strlen(linkpath), so `p` is exactly the contents.
            match self.compress_out(ar, &p[..(size as usize).min(p.len())], ZAction::Run) {
                Err(st) => return st,
                Ok(bytes) => {
                    self.entry_crc32 = crc32(self.entry_crc32, &p[..bytes]);
                    self.entry_bytes_remaining -= bytes as u64;
                }
            }
        }
        r
    }

    // C: libarchive/archive_write_set_format_7zip.c:_7z_write_data
    fn _7z_write_data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let mut s = buff.len() as u64;
        if s > self.entry_bytes_remaining {
            s = self.entry_bytes_remaining;
        }
        if s == 0 || self.cur_file.is_none() {
            return 0;
        }
        let buff = &buff[..s as usize];
        match self.compress_out(ar, buff, ZAction::Run) {
            Err(st) => st as isize,
            Ok(bytes) => {
                self.entry_crc32 = crc32(self.entry_crc32, &buff[..bytes]);
                self.entry_bytes_remaining -= bytes as u64;
                bytes as isize
            }
        }
    }

    // C: libarchive/archive_write_set_format_7zip.c:_7z_finish_entry
    fn _7z_finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let Some(cur) = self.cur_file else {
            return Status::Ok;
        };
        let nulls = [0u8; 1024]; // a->nulls, a->null_length
        while self.entry_bytes_remaining > 0 {
            let mut s = self.entry_bytes_remaining as usize;
            if s > nulls.len() {
                s = nulls.len();
            }
            let r = self._7z_write_data(ar, &nulls[..s]);
            if r < 0 {
                return status_from_isize(r);
            }
        }
        self.total_bytes_compressed = self
            .total_bytes_compressed
            .wrapping_add(self.stream.total_in);
        self.total_bytes_uncompressed = self
            .total_bytes_uncompressed
            .wrapping_add(self.stream.total_out);
        self.file_list[cur].crc32 = self.entry_crc32;
        self.cur_file = None;

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_7zip.c:write_to_temp
    fn write_to_temp(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> Result<(), Status> {
        // Open a temporary file.
        if self.temp.is_none() {
            self.temp_offset = 0;
            match archive_mktemp(None) {
                Ok(f) => self.temp = Some(f),
                Err(e) => {
                    ar.set_error(
                        e.raw_os_error().unwrap_or(0),
                        "Couldn't create temporary file",
                    );
                    return Err(Status::Fatal);
                }
            }
        }
        let f = self.temp.as_mut().unwrap();
        let mut p = buff;
        while !p.is_empty() {
            match f.write(p) {
                Ok(ws) => {
                    p = &p[ws..];
                    self.temp_offset += ws as u64;
                }
                Err(e) => {
                    ar.set_error(e.raw_os_error().unwrap_or(0), "write function failed");
                    return Err(Status::Fatal);
                }
            }
        }
        Ok(())
    }

    /// Writes the first `n` bytes of `wbuff` to the temporary file.
    fn write_wbuff_to_temp(&mut self, ar: &mut ArchiveWrite, n: usize) -> Result<(), Status> {
        let wb = std::mem::take(&mut self.wbuff);
        let r = self.write_to_temp(ar, &wb[..n]);
        self.wbuff = wb;
        r
    }

    // C: libarchive/archive_write_set_format_7zip.c:compress_out
    fn compress_out(
        &mut self,
        ar: &mut ArchiveWrite,
        buff: &[u8],
        run: ZAction,
    ) -> Result<usize, Status> {
        let s = buff.len();
        if run == ZAction::Finish && self.stream.total_in == 0 && s == 0 {
            return Ok(0);
        }

        if (self.crc32flg & PRECODE_CRC32) != 0 && s != 0 {
            self.precode_crc32 = crc32(self.precode_crc32, buff);
        }
        let mut off = 0usize;
        loop {
            // Compress file data.
            let (r, used) = self.compression_code(ar, &buff[off..], run);
            off += used;
            if r != Status::Ok && r != Status::Eof {
                return Err(Status::Fatal);
            }
            if self.stream.avail_out == 0 {
                self.write_wbuff_to_temp(ar, WBUFF_SIZE)?;
                self.stream.avail_out = WBUFF_SIZE;
                if (self.crc32flg & ENCODED_CRC32) != 0 {
                    self.encoded_crc32 = crc32(self.encoded_crc32, &self.wbuff[..WBUFF_SIZE]);
                }
                if run == ZAction::Finish && r != Status::Eof {
                    continue;
                }
            }
            if off == s {
                break;
            }
        }
        if run == ZAction::Finish {
            let bytes = WBUFF_SIZE - self.stream.avail_out;
            self.write_wbuff_to_temp(ar, bytes)?;
            if (self.crc32flg & ENCODED_CRC32) != 0 && bytes != 0 {
                self.encoded_crc32 = crc32(self.encoded_crc32, &self.wbuff[..bytes]);
            }
        }

        Ok(s)
    }

    // C: libarchive/archive_write_set_format_7zip.c:flush_wbuff
    fn flush_wbuff(&mut self, ar: &mut ArchiveWrite) -> Status {
        let s = WBUFF_SIZE - self.wbuff_remaining;
        let r = ar.write_output(&self.wbuff[..s]);
        if r != Status::Ok {
            return r;
        }
        self.wbuff_remaining = WBUFF_SIZE;
        r
    }

    // C: libarchive/archive_write_set_format_7zip.c:copy_out
    fn copy_out(&mut self, ar: &mut ArchiveWrite, offset: u64, mut length: u64) -> Status {
        if self.temp_offset > 0 {
            if let Some(f) = self.temp.as_mut() {
                if let Err(e) = f.seek(SeekFrom::Start(offset)) {
                    ar.set_error(e.raw_os_error().unwrap_or(0), "lseek failed");
                    return Status::Fatal;
                }
            }
        }
        while length != 0 {
            let rsize = if length > self.wbuff_remaining as u64 {
                self.wbuff_remaining
            } else {
                length as usize
            };
            let start = WBUFF_SIZE - self.wbuff_remaining;
            let rs = match self.temp.as_mut() {
                Some(f) => f.read(&mut self.wbuff[start..start + rsize]),
                None => Ok(0),
            };
            let rs = match rs {
                Ok(n) => n,
                Err(e) => {
                    ar.set_error(
                        e.raw_os_error().unwrap_or(0),
                        format!("Can't read temporary file({})", -1),
                    );
                    return Status::Fatal;
                }
            };
            if rs == 0 {
                ar.set_error(0, "Truncated 7-Zip archive");
                return Status::Fatal;
            }
            self.wbuff_remaining -= rs;
            length -= rs as u64;
            if self.wbuff_remaining == 0 {
                let r = self.flush_wbuff(ar);
                if r != Status::Ok {
                    return r;
                }
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_7zip.c:_7z_close
    fn _7z_close(&mut self, ar: &mut ArchiveWrite) -> Status {
        let header_offset: u64;
        let header_size: u64;
        let header_crc32: u32;

        if self.total_number_entry > 0 {
            if let Err(st) = self.compress_out(ar, &[], ZAction::Finish) {
                return st;
            }
            let data_offset = 0u64;
            let data_size = self.stream.total_out;
            let data_unpacksize = self.stream.total_in;
            self.coder.codec = self.opt_compression;
            self.coder.props = std::mem::take(&mut self.stream.props);
            self.total_number_nonempty_entry =
                self.total_number_entry - self.total_number_empty_entry;

            // Connect an empty file list.
            let empty = std::mem::take(&mut self.empty_list);
            self.file_list.extend(empty);
            // Connect a directory file list.  The C tree's compare function is
            // `cmp(existing, new)` and a greater existing node goes right, so
            // in-order traversal (MIN..) yields descending (length, bytes) order.
            let dirs = std::mem::take(&mut self.rbtree);
            self.file_list.extend(dirs.into_values().rev());

            // NOTE: 7z command supports just LZMA1, LZMA2 and COPY for the
            // compression type for encoding the header.
            let mut header_compression = Z_LZMA1;
            if self.opt_compression == Z_LZMA2 || self.opt_compression == Z_COPY {
                header_compression = self.opt_compression;
            }

            // If the stored file is only one, do not encode the header.
            // This is the same way 7z command does.
            if self.total_number_entry == 1 {
                header_compression = Z_COPY;
            }

            let mut level = self.opt_compression_level;
            level = level.clamp(0, 9);

            let r = self.compression_init_encoder_for(ar, header_compression, level);
            if (r as i32) < 0 {
                return r;
            }
            self.crc32flg = PRECODE_CRC32;
            self.precode_crc32 = 0;
            let coder = std::mem::replace(
                &mut self.coder,
                Coder {
                    codec: 0,
                    props: Vec::new(),
                },
            );
            let mut coders = [coder];
            if let Err(st) = self.make_header(ar, data_offset, data_size, data_unpacksize, &coders)
            {
                return st;
            }
            if let Err(st) = self.compress_out(ar, &[], ZAction::Finish) {
                return st;
            }
            let mut hoff = data_offset + data_size;
            let mut hsize = self.stream.total_out;
            let mut hcrc = self.precode_crc32;
            let header_unpacksize = self.stream.total_in;

            if header_compression != Z_COPY {
                // Encode the header in order to reduce the size of the archive.
                coders[0].codec = header_compression;
                coders[0].props = std::mem::take(&mut self.stream.props);

                let r = self.compression_init_encoder_for(ar, Z_COPY, 0);
                if (r as i32) < 0 {
                    return r;
                }
                self.crc32flg = ENCODED_CRC32;
                self.encoded_crc32 = 0;

                // Make EncodedHeader.
                if let Err(st) = self.enc_uint64(ar, K_ENCODED_HEADER) {
                    return st;
                }
                if let Err(st) =
                    self.make_streams_info(ar, hoff, hsize, header_unpacksize, &coders, false, hcrc)
                {
                    return st;
                }
                if let Err(st) = self.compress_out(ar, &[], ZAction::Finish) {
                    return st;
                }
                hoff += hsize;
                hsize = self.stream.total_out;
                hcrc = self.encoded_crc32;
            }
            self.coder = {
                let [c] = coders;
                c
            };
            self.crc32flg = 0;
            header_offset = hoff;
            header_size = hsize;
            header_crc32 = hcrc;
        } else {
            header_offset = 0;
            header_size = 0;
            header_crc32 = 0;
        }

        let length = self.temp_offset;

        // Make the zip header on wbuff (write buffer).
        {
            let wb = &mut self.wbuff;
            wb[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
            wb[6] = 0; // Major version.
            wb[7] = 3; // Minor version.
            archive_le64enc(&mut wb[12..], header_offset); // Next Header Offset
            archive_le64enc(&mut wb[20..], header_size); // Next Header Size
            archive_le32enc(&mut wb[28..], header_crc32); // Next Header CRC
            let c = crc32(0, &wb[12..32]);
            archive_le32enc(&mut wb[8..], c); // Start Header CRC
        }
        self.wbuff_remaining = WBUFF_SIZE - 32;

        // Read all file contents and an encoded header from the temporary
        // file and write out it.
        let r = self.copy_out(ar, 0, length);
        if r != Status::Ok {
            return r;
        }
        self.flush_wbuff(ar)
    }

    /// Encode 64 bits value into 7-Zip's encoded UINT64 value.
    // C: libarchive/archive_write_set_format_7zip.c:enc_uint64
    fn enc_uint64(&mut self, ar: &mut ArchiveWrite, mut val: u64) -> Result<(), Status> {
        let mut mask: u32 = 0x80;
        let mut numdata = [0u8; 9];
        numdata[0] = 0;
        let mut i = 1usize;
        while i < numdata.len() {
            if val < u64::from(mask) {
                numdata[0] |= val as u8;
                break;
            }
            numdata[i] = val as u8;
            val >>= 8;
            numdata[0] |= mask as u8;
            mask >>= 1;
            i += 1;
        }
        self.compress_out(ar, &numdata[..i], ZAction::Run)
            .map(|_| ())
    }

    // C: libarchive/archive_write_set_format_7zip.c:make_substreamsInfo
    fn make_substreams_info(
        &mut self,
        ar: &mut ArchiveWrite,
        coders: &[Coder],
    ) -> Result<(), Status> {
        // Make SubStreamsInfo.
        self.enc_uint64(ar, K_SUBSTREAMS_INFO)?;

        if self.total_number_nonempty_entry > 1 && coders[0].codec != Z_COPY {
            // Make NumUnPackStream.
            self.enc_uint64(ar, K_NUM_UNPACK_STREAM)?;

            // Write numUnpackStreams
            self.enc_uint64(ar, self.total_number_nonempty_entry as u64)?;

            // Make kSize.
            self.enc_uint64(ar, K_SIZE)?;
            let mut i = 0usize;
            while i < self.file_list.len() {
                if i + 1 >= self.file_list.len() || self.file_list[i + 1].size == 0 {
                    break;
                }
                let sz = self.file_list[i].size;
                self.enc_uint64(ar, sz)?;
                i += 1;
            }
        }

        // Make CRC.
        self.enc_uint64(ar, K_CRC)?;

        // All are defined
        self.enc_uint64(ar, 1)?;
        let mut i = 0usize;
        while i < self.file_list.len() {
            if self.file_list[i].size == 0 {
                break;
            }
            let mut crc = [0u8; 4];
            archive_le32enc(&mut crc, self.file_list[i].crc32);
            self.compress_out(ar, &crc, ZAction::Run)?;
            i += 1;
        }

        // Write End.
        self.enc_uint64(ar, K_END)?;
        Ok(())
    }

    // C: libarchive/archive_write_set_format_7zip.c:make_streamsInfo
    #[allow(clippy::too_many_arguments)]
    fn make_streams_info(
        &mut self,
        ar: &mut ArchiveWrite,
        offset: u64,
        pack_size: u64,
        unpack_size: u64,
        coders: &[Coder],
        substrm: bool,
        header_crc: u32,
    ) -> Result<(), Status> {
        let num_coder = coders.len() as u64;
        let num_folders: u64 = if coders[0].codec == Z_COPY {
            self.total_number_nonempty_entry as u64
        } else {
            1
        };

        // Make PackInfo.
        self.enc_uint64(ar, K_PACK_INFO)?;

        // Write PackPos.
        self.enc_uint64(ar, offset)?;

        // Write NumPackStreams.
        self.enc_uint64(ar, num_folders)?;

        // Make Size.
        self.enc_uint64(ar, K_SIZE)?;

        if num_folders > 1 {
            let mut i = 0usize;
            while i < self.file_list.len() {
                if self.file_list[i].size == 0 {
                    break;
                }
                let sz = self.file_list[i].size;
                self.enc_uint64(ar, sz)?;
                i += 1;
            }
        } else {
            // Write size.
            self.enc_uint64(ar, pack_size)?;
        }

        self.enc_uint64(ar, K_END)?;

        // Make UnPackInfo.
        self.enc_uint64(ar, K_UNPACK_INFO)?;

        // Make Folder.
        self.enc_uint64(ar, K_FOLDER)?;

        // Write NumFolders.
        self.enc_uint64(ar, num_folders)?;

        // Write External.
        self.enc_uint64(ar, 0)?;

        for _fi in 0..num_folders {
            // Write NumCoders.
            self.enc_uint64(ar, num_coder)?;

            for c in coders {
                let codec_id = c.codec;

                // Write Codec flag.
                let mut codec_buff = [0u8; 8];
                archive_be64enc(&mut codec_buff, u64::from(codec_id));
                let mut codec_size = 8usize;
                while codec_size > 0 {
                    if codec_buff[8 - codec_size] != 0 {
                        break;
                    }
                    codec_size -= 1;
                }
                if codec_size == 0 {
                    codec_size = 1;
                }
                if !c.props.is_empty() {
                    self.enc_uint64(ar, (codec_size | 0x20) as u64)?;
                } else {
                    self.enc_uint64(ar, codec_size as u64)?;
                }

                // Write Codec ID.
                codec_size &= 0x0f;
                self.compress_out(ar, &codec_buff[8 - codec_size..], ZAction::Run)?;

                if !c.props.is_empty() {
                    // Write Codec property size.
                    self.enc_uint64(ar, c.props.len() as u64)?;

                    // Write Codec properties.
                    self.compress_out(ar, &c.props, ZAction::Run)?;
                }
            }
        }

        // Make CodersUnPackSize.
        self.enc_uint64(ar, K_CODERS_UNPACK_SIZE)?;

        if num_folders > 1 {
            let mut i = 0usize;
            while i < self.file_list.len() {
                if self.file_list[i].size == 0 {
                    break;
                }
                let sz = self.file_list[i].size;
                self.enc_uint64(ar, sz)?;
                i += 1;
            }
        } else {
            // Write UnPackSize.
            self.enc_uint64(ar, unpack_size)?;
        }

        if !substrm {
            let mut crc = [0u8; 4];
            // Make CRC.
            self.enc_uint64(ar, K_CRC)?;

            // All are defined
            self.enc_uint64(ar, 1)?;
            archive_le32enc(&mut crc, header_crc);
            self.compress_out(ar, &crc, ZAction::Run)?;
        }

        // Write End.
        self.enc_uint64(ar, K_END)?;

        if substrm {
            // Make SubStreamsInfo.
            self.make_substreams_info(ar, coders)?;
        }

        // Write End.
        self.enc_uint64(ar, K_END)?;

        Ok(())
    }

    // C: libarchive/archive_write_set_format_7zip.c:make_time
    fn make_time(
        &mut self,
        ar: &mut ArchiveWrite,
        ty: u64,
        flg: u32,
        ti: usize,
    ) -> Result<(), Status> {
        let defined = self.total_number_time_defined[ti];
        let total = self.total_number_entry;

        // Make Time Bools.
        if defined == total {
            // Write Time Type.
            self.enc_uint64(ar, ty)?;
            // Write EmptyStream Size.
            self.enc_uint64(ar, 2 + total as u64 * 8)?;
            // All are defined.
            self.enc_uint64(ar, 1)?;
        } else {
            if defined == 0 {
                return Ok(());
            }

            // Write Time Type.
            self.enc_uint64(ar, ty)?;
            // Write EmptyStream Size.
            self.enc_uint64(ar, 2 + ((total as u64 + 7) >> 3) + defined as u64 * 8)?;

            // All are not defined.
            self.enc_uint64(ar, 0)?;

            let mut b = 0u8;
            let mut mask = 0x80u8;
            for i in 0..self.file_list.len() {
                if self.file_list[i].flg & flg != 0 {
                    b |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    self.compress_out(ar, &[b], ZAction::Run)?;
                    mask = 0x80;
                    b = 0;
                }
            }
            if mask != 0x80 {
                self.compress_out(ar, &[b], ZAction::Run)?;
            }
        }

        // External.
        self.enc_uint64(ar, 0)?;

        // Make Times.
        for i in 0..self.file_list.len() {
            if self.file_list[i].flg & flg == 0 {
                continue;
            }
            let (secs, nsec) = self.file_list[i].times[ti];
            let mut filetime = [0u8; 8];
            archive_le64enc(&mut filetime, unix_to_ntfs(secs, nsec as u32));
            self.compress_out(ar, &filetime, ZAction::Run)?;
        }

        Ok(())
    }

    // C: libarchive/archive_write_set_format_7zip.c:make_header
    fn make_header(
        &mut self,
        ar: &mut ArchiveWrite,
        offset: u64,
        pack_size: u64,
        unpack_size: u64,
        coders: &[Coder],
    ) -> Result<(), Status> {
        // Make FilesInfo.
        self.enc_uint64(ar, K_HEADER)?;

        // If there are empty files only, do not write MainStreamInfo.
        if self.total_number_nonempty_entry != 0 {
            // Make MainStreamInfo.
            self.enc_uint64(ar, K_MAIN_STREAMS_INFO)?;
            self.make_streams_info(ar, offset, pack_size, unpack_size, coders, true, 0)?;
        }

        // Make FilesInfo.
        self.enc_uint64(ar, K_FILES_INFO)?;

        // Write numFiles.
        self.enc_uint64(ar, self.total_number_entry as u64)?;

        if self.total_number_empty_entry > 0 {
            // Make EmptyStream.
            self.enc_uint64(ar, K_EMPTY_STREAM)?;

            // Write EmptyStream Size.
            self.enc_uint64(ar, (self.total_number_entry as u64 + 7) >> 3)?;

            let mut b = 0u8;
            let mut mask = 0x80u8;
            for i in 0..self.file_list.len() {
                if self.file_list[i].size == 0 {
                    b |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    self.compress_out(ar, &[b], ZAction::Run)?;
                    mask = 0x80;
                    b = 0;
                }
            }
            if mask != 0x80 {
                self.compress_out(ar, &[b], ZAction::Run)?;
            }
        }

        if self.total_number_empty_entry > self.total_number_dir_entry {
            // Make EmptyFile.
            self.enc_uint64(ar, K_EMPTY_FILE)?;

            // Write EmptyFile Size.
            self.enc_uint64(ar, (self.total_number_empty_entry as u64 + 7) >> 3)?;

            let mut b = 0u8;
            let mut mask = 0x80u8;
            for i in 0..self.file_list.len() {
                if self.file_list[i].size != 0 {
                    continue;
                }
                if !self.file_list[i].dir {
                    b |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    self.compress_out(ar, &[b], ZAction::Run)?;
                    mask = 0x80;
                    b = 0;
                }
            }
            if mask != 0x80 {
                self.compress_out(ar, &[b], ZAction::Run)?;
            }
        }

        // Make Name.
        self.enc_uint64(ar, K_NAME)?;

        // Write Name size.
        self.enc_uint64(ar, self.total_bytes_entry_name as u64 + 1)?;

        // Write dmy byte.
        self.enc_uint64(ar, 0)?;

        for i in 0..self.file_list.len() {
            let name = std::mem::take(&mut self.file_list[i].utf16name);
            let r = self.compress_out(
                ar,
                &name[..self.file_list[i].name_len as usize + 2],
                ZAction::Run,
            );
            self.file_list[i].utf16name = name;
            r?;
        }

        // Make MTime.
        self.make_time(ar, K_MTIME, MTIME_IS_SET, MTIME)?;

        // Make CTime.
        self.make_time(ar, K_CTIME, CTIME_IS_SET, CTIME)?;

        // Make ATime.
        self.make_time(ar, K_ATIME, ATIME_IS_SET, ATIME)?;

        // Make Attributes.
        self.enc_uint64(ar, K_ATTRIBUTES)?;

        // Write Attributes size.
        self.enc_uint64(ar, 2 + self.total_number_entry as u64 * 4)?;

        // Write "All Are Defined".
        self.enc_uint64(ar, 1)?;

        // Write dmy byte.
        self.enc_uint64(ar, 0)?;

        for i in 0..self.file_list.len() {
            // High 16bits is unix mode.
            // Low 16bits is Windows attributes.
            let file = &self.file_list[i];
            let mut attr: u32 = 0;

            if file.dir {
                attr |= FILE_ATTRIBUTE_DIRECTORY;
            } else {
                attr |= FILE_ATTRIBUTE_ARCHIVE;
            }

            if (file.mode & 0o222) == 0 {
                attr |= FILE_ATTRIBUTE_READONLY;
            }

            attr |= FILE_ATTRIBUTE_UNIX_EXTENSION;
            attr |= file.mode << 16;

            let mut encattr = [0u8; 4];
            archive_le32enc(&mut encattr, attr);
            self.compress_out(ar, &encattr, ZAction::Run)?;
        }

        // Write End.
        self.enc_uint64(ar, K_END)?;

        // Write End.
        self.enc_uint64(ar, K_END)?;

        Ok(())
    }

    // C: libarchive/archive_write_set_format_7zip.c:_7z_free
    fn _7z_free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        // Close the temporary file.
        self.temp = None;
        self.file_list.clear();
        self.compression_end(_ar);
        self.coder.props = Vec::new();
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_7zip.c:file_new
    fn file_new(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> (Status, Option<File>) {
        let mut ret = Status::Ok;

        let (r, u16) = entry.pathname_l(self.sconv.as_ref());
        let u16: Vec<u8> = u16.map(|c| c.into_owned()).unwrap_or_default();
        if r < 0 {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "A filename cannot be converted to UTF-16LE;You should disable making Joliet extension",
            );
            ret = Status::Warn;
        }
        let u16len = u16.len();
        let mut utf16name = u16;
        utf16name.push(0);
        utf16name.push(0);
        let mut file = File {
            name_len: u16len as u32,
            utf16name,
            size: 0,
            flg: 0,
            times: [(0, 0); 3],
            mode: entry.mode(),
            crc32: 0,
            dir: false,
        };
        if entry.filetype() == AE_IFREG {
            file.size = entry.size() as u64;
        } else {
            entry.set_size(0);
        }
        if entry.filetype() == AE_IFDIR {
            file.dir = true;
        } else if entry.filetype() == AE_IFLNK {
            match entry.symlink_utf8() {
                None => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "symlink path could not be converted to UTF-8",
                    );
                    return (Status::Failed, None);
                }
                Some(linkpath) => {
                    // strlen: stops at the first NUL.
                    file.size = linkpath
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(linkpath.len()) as u64;
                }
            }
        }
        if entry.mtime_is_set() {
            file.flg |= MTIME_IS_SET;
            file.times[MTIME] = (entry.mtime(), entry.mtime_nsec());
        }
        if entry.atime_is_set() {
            file.flg |= ATIME_IS_SET;
            file.times[ATIME] = (entry.atime(), entry.atime_nsec());
        }
        if entry.ctime_is_set() {
            file.flg |= CTIME_IS_SET;
            file.times[CTIME] = (entry.ctime(), entry.ctime_nsec());
        }

        (ret, Some(file))
    }

    // ---------------------------------------------------------------------
    // Compressors (`struct la_zstream`)
    // ---------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_7zip.c:compression_end
    fn compression_end(&mut self, _ar: &mut ArchiveWrite) -> Status {
        if self.stream.valid {
            self.stream.props = Vec::new();
            // lastrm->end(): dropping the backend releases it.
            self.stream.valid = false;
            self.stream.backend = Backend::None;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_7zip.c:compression_code
    /// Returns the status and the number of input bytes consumed.
    fn compression_code(
        &mut self,
        ar: &mut ArchiveWrite,
        input: &[u8],
        action: ZAction,
    ) -> (Status, usize) {
        if !self.stream.valid {
            return (Status::Ok, 0);
        }
        let pos = WBUFF_SIZE - self.stream.avail_out;
        let out = &mut self.wbuff[pos..];
        let strm = &mut self.stream;
        let (st, used, produced) = match &mut strm.backend {
            Backend::None => (Status::Ok, 0, 0),
            Backend::Copy => code_copy(input, out, action),
            Backend::Deflate(d) => code_deflate(ar, d, input, out, action),
            Backend::Bzip2(b) => code_bzip2(ar, b, input, out, action),
            Backend::Lzma(l) => code_lzma(ar, l, input, out, action),
            Backend::Ppmd(p) => code_ppmd(p, input, out, action),
            Backend::Zstd(z) => code_zstd(ar, z, input, out, action),
        };
        strm.total_in += used as u64;
        strm.avail_out -= produced;
        strm.total_out += produced as u64;
        (st, used)
    }

    /// `_7z_compression_init_encoder`
    fn compression_init_encoder_for(
        &mut self,
        ar: &mut ArchiveWrite,
        compression: u32,
        level: i32,
    ) -> Status {
        // `compression_end` of the previous codec is part of every init.
        let r = match compression {
            Z_DEFLATE => self.init_deflate(ar, level, false),
            Z_BZIP2 => self.init_bzip2(ar, level),
            Z_LZMA1 => self.init_lzma(ar, level, LZMA_FILTER_LZMA1),
            Z_LZMA2 => self.init_lzma(ar, level, LZMA_FILTER_LZMA2),
            Z_PPMD => self.init_ppmd(ar, PPMD7_DEFAULT_ORDER, PPMD7_DEFAULT_MEM_SIZE),
            Z_ZSTD => self.init_zstd(ar, level, self.opt_threads),
            _ => self.init_copy(ar),
        };
        if r == Status::Ok {
            self.stream.total_in = 0;
            self.stream.avail_out = WBUFF_SIZE;
            self.stream.total_out = 0;
        }
        r
    }

    fn init_copy(&mut self, ar: &mut ArchiveWrite) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        self.stream.valid = true;
        self.stream.backend = Backend::Copy;
        Status::Ok
    }

    fn init_deflate(&mut self, ar: &mut ArchiveWrite, level: i32, withheader: bool) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        match Deflater::new(level, 8, if withheader { 15 } else { -15 }, 8, 0) {
            Ok(d) => {
                self.stream.valid = true;
                self.stream.backend = Backend::Deflate(Box::new(d));
                Status::Ok
            }
            Err(_) => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library",
                );
                Status::Fatal
            }
        }
    }

    fn init_bzip2(&mut self, ar: &mut ArchiveWrite, level: i32) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        match Bz2Compressor::new(level, 0, 30) {
            Ok(c) => {
                self.stream.valid = true;
                self.stream.backend = Backend::Bzip2(Box::new(c));
                Status::Ok
            }
            Err(_) => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library",
                );
                Status::Fatal
            }
        }
    }

    fn init_lzma(&mut self, ar: &mut ArchiveWrite, level: i32, filter_id: u64) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        let mut level = level;
        if level > 9 {
            level = 9;
        }
        let mut opt = LzmaOptions::default();
        if lzma_lzma_preset(&mut opt, level as u32) {
            ar.set_error(ENOMEM, "Internal error initializing compression library");
            return Status::Fatal;
        }
        let filter = LzmaFilter {
            id: filter_id,
            options: FilterOptions::Lzma(opt),
        };
        let prop_size = match rs_lzma::enc::api::lzma_properties_size(&filter) {
            Ok(n) => n,
            Err(_) => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "lzma_properties_size failed");
                return Status::Fatal;
            }
        };
        let mut props = Vec::new();
        if prop_size != 0 {
            props = vec![0u8; prop_size as usize];
            if rs_lzma::enc::api::lzma_properties_encode(&filter, &mut props) != LzmaRet::Ok {
                ar.set_error(ARCHIVE_ERRNO_MISC, "lzma_properties_encode failed");
                return Status::Fatal;
            }
        }
        // The C stores prop_size/props in the stream before the encoder init.
        self.stream.props = props;
        let mut strm = LzmaStream::new();
        match strm.raw_encoder(&[filter]) {
            LzmaRet::Ok => {
                self.stream.valid = true;
                self.stream.backend = Backend::Lzma(Box::new(strm));
                Status::Ok
            }
            LzmaRet::MemError => {
                ar.set_error(
                    ENOMEM,
                    "Internal error initializing compression library: Cannot allocate memory",
                );
                Status::Fatal
            }
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library: It's a bug in liblzma",
                );
                Status::Fatal
            }
        }
    }

    fn init_ppmd(&mut self, ar: &mut ArchiveWrite, max_order: u8, msize: u32) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        let mut props = vec![0u8; 5];
        props[0] = max_order;
        archive_le32enc(&mut props[1..], msize);
        let mut ppmd7 = Ppmd7::new();
        if !ppmd7.alloc(msize) {
            ar.set_error(ENOMEM, "Coludn't allocate memory for PPMd");
            return Status::Fatal;
        }
        ppmd7.init(u32::from(max_order));
        let sink = PpmdSink {
            avail_out: 0,
            direct: Vec::new(),
            buff: [0; 32],
            buff_ptr: 0,
            buff_bytes: 0,
        };
        let range_enc = Ppmd7zRangeEnc::new(sink);
        self.stream.backend = Backend::Ppmd(Box::new(PpmdStream {
            stat: 0,
            ppmd7,
            range_enc,
        }));
        self.stream.valid = true;
        self.stream.props = props;
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_7zip.c:compression_init_encoder_zstd
    fn init_zstd(&mut self, ar: &mut ArchiveWrite, level: i32, threads: i32) -> Status {
        if self.stream.valid {
            self.compression_end(ar);
        }
        let mut strm = Box::new(ZstdCCtx::new());
        if strm.init_cstream(level).is_err() {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Internal error initializing zstd compressor object",
            );
            return Status::Fatal;
        }
        let _ = strm.set_parameter(C_NB_WORKERS, threads);

        // p7zip-zstd fails to unpack archives that don't have prop_size 5.
        // 7-Zip-zstd fails to unpack archives that don't have prop_size 3 or 5.
        // So let's use 5...
        let mut props = vec![0u8; 5];
        props[0] = ZSTD_VERSION_MAJOR;
        props[1] = ZSTD_VERSION_MINOR;
        props[2] = level as u8;
        // props[3] and props[4] are reserved.
        self.stream.props = props;
        self.stream.backend = Backend::Zstd(strm);
        self.stream.valid = true;
        Status::Ok
    }
}

fn status_from_isize(r: isize) -> Status {
    match r {
        x if x == ARCHIVE_FATAL as isize => Status::Fatal,
        x if x == ARCHIVE_FAILED as isize => Status::Failed,
        x if x == ARCHIVE_RETRY as isize => Status::Retry,
        x if x == ARCHIVE_WARN as isize => Status::Warn,
        _ => Status::Fatal,
    }
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_copy
fn code_copy(input: &[u8], out: &mut [u8], action: ZAction) -> (Status, usize, usize) {
    let bytes = out.len().min(input.len());
    if bytes != 0 {
        out[..bytes].copy_from_slice(&input[..bytes]);
    }
    if action == ZAction::Finish && input.len() - bytes == 0 {
        return (Status::Eof, bytes, bytes);
    }
    (Status::Ok, bytes, bytes)
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_deflate
fn code_deflate(
    ar: &mut ArchiveWrite,
    d: &mut Deflater,
    input: &[u8],
    out: &mut [u8],
    action: ZAction,
) -> (Status, usize, usize) {
    let flush = if action == ZAction::Finish {
        rs_zlib::Z_FINISH
    } else {
        rs_zlib::Z_NO_FLUSH
    };
    let (r, used, produced) = d.deflate(input, out, flush);
    match r {
        x if x == rs_zlib::Z_OK => (Status::Ok, used, produced),
        x if x == rs_zlib::Z_STREAM_END => (Status::Eof, used, produced),
        r => {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "GZip compression failed: deflate() call returned status {}",
                r
            );
            (Status::Fatal, used, produced)
        }
    }
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_bzip2
fn code_bzip2(
    ar: &mut ArchiveWrite,
    c: &mut Bz2Compressor,
    input: &[u8],
    out: &mut [u8],
    action: ZAction,
) -> (Status, usize, usize) {
    let act = if action == ZAction::Finish {
        rs_bzip2::BZ_FINISH
    } else {
        rs_bzip2::BZ_RUN
    };
    let res = c.compress(input, out, act);
    match res.status {
        rs_bzip2::BZ_RUN_OK | rs_bzip2::BZ_FINISH_OK => (Status::Ok, res.consumed, res.produced),
        rs_bzip2::BZ_STREAM_END => (Status::Eof, res.consumed, res.produced),
        r => {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Bzip2 compression failed: BZ2_bzCompress() call returned status {}",
                r
            );
            (Status::Fatal, res.consumed, res.produced)
        }
    }
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_lzma
fn code_lzma(
    ar: &mut ArchiveWrite,
    l: &mut LzmaStream,
    input: &[u8],
    out: &mut [u8],
    action: ZAction,
) -> (Status, usize, usize) {
    let act = if action == ZAction::Finish {
        LzmaAction::Finish
    } else {
        LzmaAction::Run
    };
    let (r, used, produced) = l.code(act, input, out);
    match r {
        LzmaRet::Ok => (Status::Ok, used, produced),
        LzmaRet::StreamEnd => (Status::Eof, used, produced),
        LzmaRet::MemlimitError => {
            archive_set_error!(
                ar,
                ENOMEM,
                "lzma compression error: {} MiB would have been needed",
                l.memusage().div_ceil(1024 * 1024)
            );
            (Status::Fatal, used, produced)
        }
        r => {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "lzma compression failed: lzma_code() call returned status {}",
                r as i32
            );
            (Status::Fatal, used, produced)
        }
    }
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_ppmd
fn code_ppmd(
    strm: &mut PpmdStream,
    input: &[u8],
    out: &mut [u8],
    action: ZAction,
) -> (Status, usize, usize) {
    let mut produced = 0usize;
    let mut used = 0usize;

    // Copy encoded data if there are remaining bytes from previous call.
    if strm.range_enc.stream.buff_bytes != 0 {
        let sink = &mut strm.range_enc.stream;
        let mut p = sink.buff_ptr - sink.buff_bytes;
        while produced < out.len() && sink.buff_bytes != 0 {
            out[produced] = sink.buff[p];
            p += 1;
            produced += 1;
            sink.buff_bytes -= 1;
        }
        if sink.buff_bytes != 0 {
            return (Status::Ok, used, produced);
        }
        if strm.stat == 1 {
            return (Status::Eof, used, produced);
        }
        sink.buff_ptr = 0;
    }
    strm.range_enc.stream.avail_out = out.len() - produced;
    strm.range_enc.stream.direct.clear();
    while used < input.len() && strm.range_enc.stream.avail_out != 0 {
        strm.ppmd7
            .encode_symbol(&mut strm.range_enc, i32::from(input[used]));
        used += 1;
    }
    let mut result = Status::Ok;
    if used == input.len() && action == ZAction::Finish {
        strm.range_enc.flush_data();
        strm.stat = 1;
        // Return EOF if there are no remaining bytes.
        if strm.range_enc.stream.buff_bytes == 0 {
            result = Status::Eof;
        }
    }
    let direct = std::mem::take(&mut strm.range_enc.stream.direct);
    out[produced..produced + direct.len()].copy_from_slice(&direct);
    produced += direct.len();
    (result, used, produced)
}

// C: libarchive/archive_write_set_format_7zip.c:compression_code_zstd
fn code_zstd(
    ar: &mut ArchiveWrite,
    z: &mut ZstdCCtx,
    input: &[u8],
    out: &mut [u8],
    action: ZAction,
) -> (Status, usize, usize) {
    let mode = if action == ZAction::Run {
        ZstdEndOp::Continue
    } else {
        ZstdEndOp::End
    };
    let mut ob = OutBuffer::new(out);
    let mut ib = InBuffer::new(input);
    let zret = z.compress_stream2(&mut ob, &mut ib, mode);
    match zret {
        Err(e) => {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "zstd compression failed, ZSTD_compressStream2 returned: {}",
                e.name()
            );
            (Status::Fatal, 0, 0)
        }
        Ok(zret) => {
            let (used, produced) = (ib.pos, ob.pos);
            if action == ZAction::Finish && zret == 0 {
                return (Status::Eof, used, produced); // All done.
            }
            (Status::Ok, used, produced) // More work to do.
        }
    }
}
