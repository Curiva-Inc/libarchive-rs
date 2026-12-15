//! RAR (v1.5-4.x) reader.
//!
//! C: libarchive/archive_read_support_format_rar.c

use std::borrow::Cow;
use std::collections::VecDeque;
use std::mem;
use std::sync::Arc;

use crate::archive_set_error;
use crate::crc32::crc32;
use crate::endian::{archive_le16dec, archive_le32dec, archive_le64dec};
use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use crate::error::*;
use crate::ppmd7::{Ppmd7, Ppmd7RangeDec};
use crate::ppmd_util::ByteIn;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::{SconvCache, StringConv};
use crate::time::{self, Tm};
use crate::util::*;

/// RAR signature, also known as the mark header.
const RAR_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

// Header types.
const MARK_HEAD: u8 = 0x72;
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const COMM_HEAD: u8 = 0x75;
const AV_HEAD: u8 = 0x76;
const SUB_HEAD: u8 = 0x77;
const PROTECT_HEAD: u8 = 0x78;
const SIGN_HEAD: u8 = 0x79;
const NEWSUB_HEAD: u8 = 0x7a;
const ENDARC_HEAD: u8 = 0x7b;

// Main header flags.
const MHD_VOLUME: u32 = 0x0001;
const MHD_PASSWORD: u32 = 0x0080;
const MHD_ENCRYPTVER: u32 = 0x0200;

// Flags common to all headers.
const HD_ADD_SIZE_PRESENT: u32 = 0x8000;

// File header flags.
const FHD_SPLIT_BEFORE: u32 = 0x0001;
const FHD_SPLIT_AFTER: u32 = 0x0002;
const FHD_PASSWORD: u32 = 0x0004;
const FHD_SOLID: u32 = 0x0010;
const FHD_LARGE: u32 = 0x0100;
const FHD_UNICODE: u32 = 0x0200;
const FHD_SALT: u32 = 0x0400;
const FHD_EXTTIME: u32 = 0x1000;

// OS flags.
const OS_MSDOS: u8 = 0;
const OS_OS2: u8 = 1;
const OS_WIN32: u8 = 2;
const OS_UNIX: u8 = 3;
const OS_MAC_OS: u8 = 4;
const OS_BEOS: u8 = 5;

// Compression methods.
const COMPRESS_METHOD_STORE: u8 = 0x30;
const COMPRESS_METHOD_FASTEST: u8 = 0x31;
const COMPRESS_METHOD_FAST: u8 = 0x32;
const COMPRESS_METHOD_NORMAL: u8 = 0x33;
const COMPRESS_METHOD_GOOD: u8 = 0x34;
const COMPRESS_METHOD_BEST: u8 = 0x35;

const NS_UNIT: u32 = 10_000_000;
const DICTIONARY_MAX_SIZE: u64 = 0x40_0000;

const MAINCODE_SIZE: usize = 299;
const OFFSETCODE_SIZE: usize = 60;
const LOWOFFSETCODE_SIZE: usize = 17;
const LENGTHCODE_SIZE: usize = 28;
const HUFFMAN_TABLE_SIZE: usize =
    MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE + LENGTHCODE_SIZE;

const MAX_SYMBOL_LENGTH: i32 = 0xF;
const MAX_SYMBOLS: usize = 20;

// Virtual machine properties.
const VM_MEMORY_SIZE: usize = 0x40000;
const PROGRAM_WORK_SIZE: u32 = 0x3C000;
const PROGRAM_GLOBAL_SIZE: u32 = 0x2000;
const PROGRAM_SYSTEM_GLOBAL_ADDRESS: u32 = PROGRAM_WORK_SIZE;
const PROGRAM_SYSTEM_GLOBAL_SIZE: u32 = 0x40;
const PROGRAM_USER_GLOBAL_SIZE: u32 = PROGRAM_GLOBAL_SIZE - PROGRAM_SYSTEM_GLOBAL_SIZE;

/// Size of the output buffer (uncompressed buffer): 128K.
const UNP_BUFFER_SIZE: u32 = 128 * 1024;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Stack overflow check.
const MAX_COMPRESS_DEPTH: usize = 1024;

const S_IRUSR: u32 = 0o400;
const S_IWUSR: u32 = 0o200;
const S_IXUSR: u32 = 0o100;
const S_IRGRP: u32 = 0o040;
const S_IXGRP: u32 = 0o010;
const S_IROTH: u32 = 0o004;
const S_IXOTH: u32 = 0o001;

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

/// DEVIATION: the bit reader copies the clamped read-ahead window out of the
/// stream (the C keeps a pointer into the filter buffer). Copying at most this
/// many bytes at a time is not observable: the consumed-byte accounting is
/// identical and the refill happens exactly when the C would refill.
const BR_CHUNK: usize = 1 << 20;

const CACHE_MASKS: [u32; 36] = [
    0x00000000, 0x00000001, 0x00000003, 0x00000007, 0x0000000F, 0x0000001F, 0x0000003F, 0x0000007F,
    0x000000FF, 0x000001FF, 0x000003FF, 0x000007FF, 0x00000FFF, 0x00001FFF, 0x00003FFF, 0x00007FFF,
    0x0000FFFF, 0x0001FFFF, 0x0003FFFF, 0x0007FFFF, 0x000FFFFF, 0x001FFFFF, 0x003FFFFF, 0x007FFFFF,
    0x00FFFFFF, 0x01FFFFFF, 0x03FFFFFF, 0x07FFFFFF, 0x0FFFFFFF, 0x1FFFFFFF, 0x3FFFFFFF, 0x7FFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
];

const LENGTHBASES: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTHBITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const OFFSETBASES: [u32; 60] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];
const OFFSETBITS: [u8; 60] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];
const SHORTBASES: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORTBITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

const MAINCODE: usize = 0;
const OFFSETCODE: usize = 1;
const LOWOFFSETCODE: usize = 2;
const LENGTHCODE: usize = 3;

/// `struct huffman_code`: the tree is `numentries` long; the table is
/// `None` until built (C: NULL).
#[derive(Default)]
struct HuffmanCode {
    tree: Vec<[i32; 2]>,
    minlength: i32,
    maxlength: i32,
    tablesize: i32,
    table: Option<Vec<(u32, i32)>>,
}

#[derive(Clone, Copy, Default)]
struct DataBlockOffsets {
    header_size: i64,
    start_offset: i64,
    end_offset: i64,
}

struct ProgramCode {
    fingerprint: u64,
    usagecount: u32,
    oldfilterlength: u32,
}

struct Filter {
    /// Identity (the C compares pointers).
    id: u64,
    prog: usize,
    initialregisters: [u32; 8],
    blockstartpos: usize,
    blocklength: u32,
    filteredblockaddress: u32,
    filteredblocklength: u32,
}

struct Filters {
    vm: Option<Vec<u8>>,
    progs: Vec<ProgramCode>,
    stack: VecDeque<Filter>,
    filterstart: i64,
    lastfilternum: u32,
    lastend: i64,
    /// Offset of `bytes` inside the VM memory.
    bytes_off: usize,
    bytes_ready: usize,
    next_id: u64,
}

struct MemoryBitReader<'a> {
    bytes: &'a [u8],
    length: usize,
    offset: usize,
    bits: u64,
    available: i32,
    at_eof: bool,
}

#[derive(Default)]
struct Lzss {
    window: Vec<u8>,
    mask: i32,
    position: i64,
}

struct AudioState {
    weight: [i8; 5],
    delta: [i16; 4],
    lastdelta: i8,
    error: [i32; 11],
    count: i32,
    lastbyte: u8,
}

#[allow(dead_code)]
pub struct Rar {
    // Entries from main RAR header.
    main_flags: u32,
    file_crc: u32,
    reserved1: [u8; 2],
    reserved2: [u8; 4],
    encryptver: u8,

    // File header entries.
    compression_method: u8,
    file_flags: u32,
    packed_size: i64,
    unp_size: i64,
    mtime: i64,
    mnsec: i64,
    mode: u32,
    filename_save: Option<Vec<u8>>,
    filename_save_size: usize,

    // File header optional entries.
    salt: [u8; 8],
    atime: i64,
    ansec: i64,
    ctime: i64,
    cnsec: i64,
    arctime: i64,
    arcnsec: i64,

    // Fields to help with tracking decompression of files.
    bytes_unconsumed: i64,
    bytes_remaining: i64,
    bytes_uncopied: i64,
    offset: i64,
    offset_outgoing: i64,
    offset_seek: i64,
    valid: bool,
    unp_offset: u32,
    unp_buffer_size: u32,
    unp_buffer: Vec<u8>,
    dictionary_size: u32,
    #[allow(dead_code)]
    start_new_block: bool,
    entry_eof: bool,
    crc_calculated: u32,
    found_first_header: bool,
    has_endarc_header: bool,
    dbo: Vec<DataBlockOffsets>,
    cursor: usize,
    filename_must_match: bool,

    // LZSS members.
    codes: [HuffmanCode; 4],
    lengthtable: [u8; HUFFMAN_TABLE_SIZE],
    lzss: Lzss,
    lastlength: u32,
    lastoffset: u32,
    oldoffset: [u32; 4],
    lastlowoffset: u32,
    numlowoffsetrepeats: u32,
    start_new_table: bool,

    // Filters.
    filters: Filters,

    // PPMd variant H members.
    ppmd_valid: bool,
    ppmd_eod: bool,
    is_ppmd_block: bool,
    ppmd_escape: i32,
    ppmd7: Option<Box<Ppmd7>>,
    rd_range: u32,
    rd_code: u32,
    rd_low: u32,
    rd_bottom: u32,

    // String conversion objects.
    opt_sconv: Option<Arc<StringConv>>,
    sconv_utf8: Option<Arc<StringConv>>,
    sconv_utf16be: Option<Arc<StringConv>>,
    sconvs: SconvCache,

    // Bit stream reader.
    cache_buffer: u64,
    cache_avail: i32,
    avail_in: isize,
    br_buf: Vec<u8>,
    br_pos: usize,
    /// C: `br.next_in != NULL`.
    br_valid: bool,

    // Custom field to denote that this archive contains encrypted entries.
    has_encrypted_entries: i32,
}

/// `IByteIn` over the bit reader (C: `ppmd_read`).
struct PpmdIn<'a> {
    rar: &'a mut Rar,
    ar: &'a mut ArchiveRead,
}

impl ByteIn for PpmdIn<'_> {
    // C: rar.c ppmd_read
    fn read_byte(&mut self) -> u8 {
        if !self.rar.br_read_ahead(self.ar, 8) {
            archive_set_error!(
                self.ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data"
            );
            self.rar.valid = false;
            return 0;
        }
        let b = self.rar.br_bits(8) as u8;
        self.rar.br_consume(8);
        b
    }
}

#[inline]
fn hb(h: &[u8], i: usize) -> u8 {
    h.get(i).copied().unwrap_or(0)
}

/// Find last bit set.
fn rar_fls(mut word: u32) -> u32 {
    word |= word >> 1;
    word |= word >> 2;
    word |= word >> 4;
    word |= word >> 8;
    word |= word >> 16;
    word - (word >> 1)
}

fn get_time(ttime: i32) -> i64 {
    let mut tm = Tm {
        tm_sec: 2 * (ttime & 0x1f),
        tm_min: (ttime >> 5) & 0x3f,
        tm_hour: (ttime >> 11) & 0x1f,
        tm_mday: (ttime >> 16) & 0x1f,
        tm_mon: ((ttime >> 21) & 0x0f) - 1,
        tm_year: ((ttime >> 25) & 0x7f) + 80,
        tm_isdst: -1,
        ..Tm::default()
    };
    time::mktime(&mut tm).unwrap_or(-1)
}

impl Rar {
    fn new() -> Rar {
        Rar {
            main_flags: 0,
            file_crc: 0,
            reserved1: [0; 2],
            reserved2: [0; 4],
            encryptver: 0,
            compression_method: 0,
            file_flags: 0,
            packed_size: 0,
            unp_size: 0,
            mtime: 0,
            mnsec: 0,
            mode: 0,
            filename_save: None,
            filename_save_size: 0,
            salt: [0; 8],
            atime: 0,
            ansec: 0,
            ctime: 0,
            cnsec: 0,
            arctime: 0,
            arcnsec: 0,
            bytes_unconsumed: 0,
            bytes_remaining: 0,
            bytes_uncopied: 0,
            offset: 0,
            offset_outgoing: 0,
            offset_seek: 0,
            valid: false,
            unp_offset: 0,
            unp_buffer_size: 0,
            unp_buffer: Vec::new(),
            dictionary_size: 0,
            start_new_block: false,
            entry_eof: false,
            crc_calculated: 0,
            found_first_header: false,
            has_endarc_header: false,
            dbo: Vec::new(),
            cursor: 0,
            filename_must_match: false,
            codes: Default::default(),
            lengthtable: [0; HUFFMAN_TABLE_SIZE],
            lzss: Lzss::default(),
            lastlength: 0,
            lastoffset: 0,
            oldoffset: [0; 4],
            lastlowoffset: 0,
            numlowoffsetrepeats: 0,
            start_new_table: false,
            filters: Filters {
                vm: None,
                progs: Vec::new(),
                stack: VecDeque::new(),
                filterstart: 0,
                lastfilternum: 0,
                lastend: 0,
                bytes_off: 0,
                bytes_ready: 0,
                next_id: 0,
            },
            ppmd_valid: false,
            ppmd_eod: false,
            is_ppmd_block: false,
            ppmd_escape: 0,
            ppmd7: None,
            rd_range: 0,
            rd_code: 0,
            rd_low: 0,
            rd_bottom: 0,
            opt_sconv: None,
            sconv_utf8: None,
            sconv_utf16be: None,
            sconvs: SconvCache::new(),
            cache_buffer: 0,
            cache_avail: 0,
            avail_in: 0,
            br_buf: Vec::new(),
            br_pos: 0,
            br_valid: false,
            // Until enough data has been read, we cannot tell about any
            // encrypted entries yet.
            has_encrypted_entries: ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
        }
    }

    // ------------------------------------------------------------------
    // Bit stream reader.
    // ------------------------------------------------------------------

    #[inline]
    fn br_has(&self, n: i32) -> bool {
        self.cache_avail >= n
    }

    #[inline]
    fn br_bits(&self, n: i32) -> u32 {
        let sh = (self.cache_avail - n) as u32;
        (self.cache_buffer.checked_shr(sh).unwrap_or(0) as u32) & CACHE_MASKS[n as usize]
    }

    #[inline]
    fn br_consume(&mut self, n: i32) {
        self.cache_avail -= n;
    }

    #[inline]
    fn br_consume_unaligned_bits(&mut self) {
        self.cache_avail &= !7;
    }

    /// `rar_br_read_ahead`
    fn br_read_ahead(&mut self, ar: &mut ArchiveRead, n: i32) -> bool {
        self.br_has(n) || self.br_fillup(ar) || self.br_has(n)
    }

    /// Shift away used bits in the cache data and fill it up with following
    /// bits. Returns true if the cache buffer is full, false if the input
    /// buffer is empty.
    // C: rar.c rar_br_fillup. The 8/7/6 byte bulk loads of the C only
    // shortcut the byte-wise loop below (same cache contents, same counters).
    fn br_fillup(&mut self, ar: &mut ArchiveRead) -> bool {
        let mut n = 64 - self.cache_avail;
        loop {
            if (n >> 3) == 0 {
                return true;
            }
            if self.avail_in <= 0 {
                if self.bytes_unconsumed > 0 {
                    // Consume as much as the decompressor actually used.
                    ar.read_consume(self.bytes_unconsumed);
                    self.bytes_unconsumed = 0;
                }
                let (ok, _avail, data) = self.rar_read_ahead(ar, 1, true, BR_CHUNK);
                self.br_valid = ok;
                self.avail_in = if ok { data.len() as isize } else { 0 };
                self.br_buf = data;
                self.br_pos = 0;
                if !ok {
                    return false;
                }
                if self.avail_in == 0 {
                    return false;
                }
            }
            let b = self.br_buf[self.br_pos];
            self.br_pos += 1;
            self.cache_buffer = (self.cache_buffer << 8) | u64::from(b);
            self.avail_in -= 1;
            self.cache_avail += 8;
            n -= 8;
            self.bytes_unconsumed += 1;
            self.bytes_remaining -= 1;
        }
    }

    // C: rar.c rar_br_preparation
    fn br_preparation(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.bytes_remaining > 0 {
            let (ok, _avail, data) = self.rar_read_ahead(ar, 1, true, BR_CHUNK);
            self.br_valid = ok;
            self.avail_in = if ok { data.len() as isize } else { 0 };
            self.br_buf = data;
            self.br_pos = 0;
            if !ok {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
                return Status::Fatal;
            }
            if self.cache_avail == 0 {
                let _ = self.br_fillup(ar);
            }
        }
        Status::Ok
    }

    /// C: `rar_read_ahead(a, min, avail)`. Returns `(h != NULL, avail, bytes)`
    /// where `bytes` is a copy of (at most `cap` of) the `avail` bytes. With
    /// `with_avail == false` (the C passes a NULL `avail`) no clamping or
    /// multi-volume continuation happens and the first `min` bytes are copied.
    fn rar_read_ahead(
        &mut self,
        ar: &mut ArchiveRead,
        min: usize,
        with_avail: bool,
        cap: usize,
    ) -> (bool, isize, Vec<u8>) {
        loop {
            let posix = ar.archive.read_data_is_posix_read;
            let requested = ar.archive.read_data_requested as isize;
            let a = ar.read_ahead(min);
            let have = a.data.is_some();
            if !with_avail {
                let v = a
                    .data
                    .map(|d| d[..min.min(d.len())].to_vec())
                    .unwrap_or_default();
                return (have, a.avail, v);
            }
            let mut avail = a.avail;
            if posix && avail > requested {
                avail = requested;
            }
            if i64::try_from(avail).unwrap_or(i64::MAX) > self.bytes_remaining {
                avail = self.bytes_remaining as isize;
            }
            if avail < 0 {
                return (false, avail, Vec::new());
            } else if avail == 0
                && self.main_flags & MHD_VOLUME != 0
                && self.file_flags & FHD_SPLIT_AFTER != 0
            {
                self.filename_must_match = true;
                let mut scratch = Entry::new();
                let mut ret = self.rar_read_header(ar, &mut scratch);
                if ret == Status::Eof {
                    self.has_endarc_header = true;
                    ret = self.rar_read_header(ar, &mut scratch);
                }
                self.filename_must_match = false;
                if ret != Status::Ok {
                    return (false, avail, Vec::new());
                }
                continue;
            }
            let v = match a.data {
                Some(d) => d[..(avail as usize).min(cap).min(d.len())].to_vec(),
                None => Vec::new(),
            };
            return (have, avail, v);
        }
    }

    // ------------------------------------------------------------------
    // LZSS.
    // ------------------------------------------------------------------

    #[inline]
    fn lzss_size(&self) -> i32 {
        self.lzss.mask.wrapping_add(1)
    }

    fn lzss_emit_literal(&mut self, literal: u8) {
        let off = (self.lzss.position & i64::from(self.lzss.mask)) as usize;
        if let Some(b) = self.lzss.window.get_mut(off) {
            *b = literal;
        }
        self.lzss.position += 1;
    }

    fn lzss_emit_match(&mut self, offset: i32, length: i32) {
        let mask = self.lzss.mask;
        let size = self.lzss_size();
        let mut dstoffs = (self.lzss.position & i64::from(mask)) as i32;
        let mut srcoffs = dstoffs.wrapping_sub(offset) & mask;
        let mut remaining = length;
        while remaining > 0 {
            let mut l = remaining;
            if dstoffs > srcoffs {
                if l > size - dstoffs {
                    l = size - dstoffs;
                }
            } else if l > size - srcoffs {
                l = size - srcoffs;
            }
            if l <= 0
                || (dstoffs as usize + l as usize) > self.lzss.window.len()
                || (srcoffs as usize + l as usize) > self.lzss.window.len()
            {
                // DEVIATION: the C would touch memory outside the window here
                // (window not allocated); stop instead of faulting.
                break;
            }
            let (d, s, l) = (dstoffs as usize, srcoffs as usize, l as usize);
            if d + l < s || s + l < d {
                self.lzss.window.copy_within(s..s + l, d);
            } else {
                for li in 0..l {
                    self.lzss.window[d + li] = self.lzss.window[s + li];
                }
            }
            remaining -= l as i32;
            dstoffs = (dstoffs + l as i32) & mask;
            srcoffs = (srcoffs + l as i32) & mask;
        }
        self.lzss.position += i64::from(length);
    }

    // C: rar.c copy_from_lzss_window
    fn copy_from_lzss_window(
        &mut self,
        ar: &mut ArchiveRead,
        startpos: i64,
        length: usize,
    ) -> Option<Vec<u8>> {
        let size = self.lzss_size();
        let windowoffs = (startpos & i64::from(self.lzss.mask)) as i32;
        let firstpart = size - windowoffs;
        if firstpart < 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
            return None;
        }
        let w = &self.lzss.window;
        let windowoffs = windowoffs as usize;
        let firstpart = firstpart as usize;
        let mut out = Vec::with_capacity(length);
        if firstpart < length {
            // DEVIATION: the C reads past the window when the block is longer
            // than the window; fail instead.
            let (Some(a), Some(b)) = (
                w.get(windowoffs..windowoffs + firstpart),
                w.get(..length - firstpart),
            ) else {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
                return None;
            };
            out.extend_from_slice(a);
            out.extend_from_slice(b);
        } else {
            let Some(a) = w.get(windowoffs..windowoffs + length) else {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
                return None;
            };
            out.extend_from_slice(a);
        }
        Some(out)
    }

    /// C: rar.c copy_from_lzss_window_to_unp. `Ok(true)` when `*buffer` would
    /// be set (the unpack buffer is full).
    fn copy_from_lzss_window_to_unp(
        &mut self,
        ar: &mut ArchiveRead,
        startpos: i64,
        length: usize,
    ) -> Result<bool, Status> {
        let fatal = |ar: &mut ArchiveRead| {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
            Err(Status::Fatal)
        };
        if length > self.unp_buffer_size as usize {
            return fatal(ar);
        }
        if self.unp_buffer.is_empty() {
            self.unp_buffer = vec![0u8; self.unp_buffer_size as usize];
        }
        let size = self.lzss_size() as i64;
        let windowoffs = startpos & i64::from(self.lzss.mask);
        let uo = self.unp_offset as usize;
        if uo + length > self.unp_buffer.len() {
            return fatal(ar);
        }
        let ok = if windowoffs + length as i64 <= size {
            match self
                .lzss
                .window
                .get(windowoffs as usize..windowoffs as usize + length)
            {
                Some(src) => {
                    self.unp_buffer[uo..uo + length].copy_from_slice(src);
                    true
                }
                None => false,
            }
        } else if length as i64 <= size {
            let firstpart = size - windowoffs;
            if firstpart < 0 {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
                return Err(Status::Fatal);
            }
            let firstpart = firstpart as usize;
            let w = &self.lzss.window;
            if firstpart < length {
                match (
                    w.get(windowoffs as usize..windowoffs as usize + firstpart),
                    w.get(..length - firstpart),
                ) {
                    (Some(a), Some(b)) => {
                        self.unp_buffer[uo..uo + firstpart].copy_from_slice(a);
                        self.unp_buffer[uo + firstpart..uo + length].copy_from_slice(b);
                        true
                    }
                    _ => false,
                }
            } else {
                match w.get(windowoffs as usize..windowoffs as usize + length) {
                    Some(a) => {
                        self.unp_buffer[uo..uo + length].copy_from_slice(a);
                        true
                    }
                    None => false,
                }
            }
        } else {
            false
        };
        if !ok {
            return fatal(ar);
        }
        self.unp_offset += length as u32;
        Ok(self.unp_offset >= self.unp_buffer_size)
    }

    // ------------------------------------------------------------------
    // Huffman.
    // ------------------------------------------------------------------

    // C: rar.c create_code (+ add_value, new_node)
    fn create_code(
        ar: &mut ArchiveRead,
        code: &mut HuffmanCode,
        lengths: &[u8],
        numsymbols: usize,
        maxlength: i32,
    ) -> Status {
        code.tree.clear();
        code.tree.push([-1, -2]);
        code.minlength = i32::MAX;
        code.maxlength = i32::MIN;
        let mut codebits: i32 = 0;
        let mut symbolsleft = numsymbols as i32;
        for i in 1..=maxlength {
            for (j, &len) in lengths.iter().enumerate().take(numsymbols) {
                if i32::from(len) != i {
                    continue;
                }
                if Self::add_value(ar, code, j as i32, codebits, i) != Status::Ok {
                    return Status::Fatal;
                }
                codebits += 1;
                symbolsleft -= 1;
                if symbolsleft <= 0 {
                    break;
                }
            }
            if symbolsleft <= 0 {
                break;
            }
            codebits <<= 1;
        }
        Status::Ok
    }

    fn add_value(
        ar: &mut ArchiveRead,
        code: &mut HuffmanCode,
        value: i32,
        codebits: i32,
        length: i32,
    ) -> Status {
        code.table = None;
        if length > code.maxlength {
            code.maxlength = length;
        }
        if length < code.minlength {
            code.minlength = length;
        }
        let mut lastnode: usize = 0;
        let mut bitpos = length - 1;
        while bitpos >= 0 {
            let bit = ((codebits >> bitpos) & 1) as usize;
            // Leaf node check.
            if code.tree[lastnode][0] == code.tree[lastnode][1] {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Prefix found");
                return Status::Fatal;
            }
            // Open branch check.
            if code.tree[lastnode][bit] < 0 {
                code.tree.push([-1, -2]);
                code.tree[lastnode][bit] = (code.tree.len() - 1) as i32;
            }
            // Set to branch.
            lastnode = code.tree[lastnode][bit] as usize;
            bitpos -= 1;
        }
        if !(code.tree[lastnode][0] == -1 && code.tree[lastnode][1] == -2) {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Prefix found");
            return Status::Fatal;
        }
        // Set leaf value.
        code.tree[lastnode] = [value, value];
        Status::Ok
    }

    // C: rar.c make_table
    fn make_table(ar: &mut ArchiveRead, code: &mut HuffmanCode) -> Status {
        if code.maxlength < code.minlength || code.maxlength > 10 {
            code.tablesize = 10;
        } else {
            code.tablesize = code.maxlength;
        }
        let mut table = vec![(0u32, 0i32); 1usize << code.tablesize];
        let r = Self::make_table_recurse(ar, &code.tree, &mut table, 0, 0, 0, code.tablesize);
        code.table = Some(table);
        r
    }

    // C: rar.c make_table_recurse
    fn make_table_recurse(
        ar: &mut ArchiveRead,
        tree: &[[i32; 2]],
        table: &mut [(u32, i32)],
        base: usize,
        node: i32,
        depth: i32,
        maxdepth: i32,
    ) -> Status {
        if tree.is_empty() {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Huffman tree was not created."
            );
            return Status::Fatal;
        }
        if node < 0 || node as usize >= tree.len() {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid location to Huffman tree specified."
            );
            return Status::Fatal;
        }
        let currtablesize = 1usize << (maxdepth - depth);
        let n = tree[node as usize];
        let mut ret = 0i32;
        if n[0] == n[1] {
            for e in &mut table[base..base + currtablesize] {
                *e = (depth as u32, n[0]);
            }
        } else if depth == maxdepth {
            table[base] = ((maxdepth + 1) as u32, node);
        } else {
            ret |=
                Self::make_table_recurse(ar, tree, table, base, n[0], depth + 1, maxdepth) as i32;
            ret |= Self::make_table_recurse(
                ar,
                tree,
                table,
                base + currtablesize / 2,
                n[1],
                depth + 1,
                maxdepth,
            ) as i32;
        }
        if ret == 0 {
            Status::Ok
        } else {
            Status::Fatal
        }
    }

    fn read_next_symbol(&mut self, ar: &mut ArchiveRead, idx: usize) -> i32 {
        let mut code = mem::take(&mut self.codes[idx]);
        let r = self.read_next_symbol_code(ar, &mut code);
        self.codes[idx] = code;
        r
    }

    // C: rar.c read_next_symbol
    fn read_next_symbol_code(&mut self, ar: &mut ArchiveRead, code: &mut HuffmanCode) -> i32 {
        if code.table.is_none() && Self::make_table(ar, code) != Status::Ok {
            return -1;
        }

        // Look ahead (peek) at bits.
        if !self.br_read_ahead(ar, code.tablesize) {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
            self.valid = false;
            return -1;
        }
        let bits = self.br_bits(code.tablesize) as usize;

        let (length, value) = code.table.as_ref().map_or((0, 0), |t| t[bits]);
        let length = length as i32;

        if length < 0 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid prefix code in bitstream"
            );
            return -1;
        }

        if length <= code.tablesize {
            // Skip length bits.
            self.br_consume(length);
            return value;
        }

        // Skip tablesize bits.
        self.br_consume(code.tablesize);

        let mut node = value as usize;
        loop {
            let n = match code.tree.get(node) {
                Some(n) => *n,
                None => return -1,
            };
            if n[0] == n[1] {
                return n[0];
            }
            if !self.br_read_ahead(ar, 1) {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
                self.valid = false;
                return -1;
            }
            let bit = self.br_bits(1) as usize;
            self.br_consume(1);
            if n[bit] < 0 {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid prefix code in bitstream"
                );
                return -1;
            }
            node = n[bit] as usize;
        }
    }

    // ------------------------------------------------------------------
    // Block header.
    // ------------------------------------------------------------------

    // C: rar.c parse_codes
    fn parse_codes(&mut self, ar: &mut ArchiveRead) -> Status {
        // free_codes
        self.codes = Default::default();

        // Skip to the next byte.
        self.br_consume_unaligned_bits();

        macro_rules! truncated {
            () => {{
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
                self.valid = false;
                return Status::Fatal;
            }};
        }

        // PPMd block flag.
        if !self.br_read_ahead(ar, 1) {
            truncated!();
        }
        self.is_ppmd_block = self.br_bits(1) != 0;
        if self.is_ppmd_block {
            self.br_consume(1);
            if !self.br_read_ahead(ar, 7) {
                truncated!();
            }
            let ppmd_flags = self.br_bits(7) as u8;
            self.br_consume(7);

            // Memory is allocated in MB.
            if ppmd_flags & 0x20 != 0 {
                if !self.br_read_ahead(ar, 8) {
                    truncated!();
                }
                self.dictionary_size = (self.br_bits(8) + 1) << 20;
                self.br_consume(8);
            }

            if ppmd_flags & 0x40 != 0 {
                if !self.br_read_ahead(ar, 8) {
                    truncated!();
                }
                let esc = self.br_bits(8);
                self.ppmd_escape = esc as i32;
                self.ppmd7
                    .get_or_insert_with(|| Box::new(Ppmd7::new()))
                    .set_init_esc(esc);
                self.br_consume(8);
            } else {
                self.ppmd_escape = 2;
            }

            if ppmd_flags & 0x20 != 0 {
                let mut maxorder = u32::from(ppmd_flags & 0x1F) + 1;
                if maxorder > 16 {
                    maxorder = 16 + (maxorder - 16) * 3;
                }

                if maxorder == 1 {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
                    return Status::Fatal;
                }

                // Make sure ppmd7_context is freed before Ppmd7_Construct
                // because reading a broken file causes this abnormal sequence.
                let mut ppmd = self.ppmd7.take().unwrap_or_else(|| Box::new(Ppmd7::new()));
                ppmd.free();

                if self.dictionary_size == 0 {
                    self.ppmd7 = Some(ppmd);
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid zero dictionary size"
                    );
                    return Status::Fatal;
                }

                if !ppmd.alloc(self.dictionary_size) {
                    self.ppmd7 = Some(ppmd);
                    archive_set_error!(ar, ENOMEM, "Out of memory");
                    return Status::Fatal;
                }
                self.ppmd7 = Some(ppmd);
                if !self.ppmd_range_init(ar) {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unable to initialize PPMd range decoder"
                    );
                    return Status::Fatal;
                }
                if let Some(p) = self.ppmd7.as_mut() {
                    p.init(maxorder);
                }
                self.ppmd_valid = true;
            } else {
                if !self.ppmd_valid {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid PPMd sequence");
                    return Status::Fatal;
                }
                if !self.ppmd_range_init(ar) {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unable to initialize PPMd range decoder"
                    );
                    return Status::Fatal;
                }
            }
        } else {
            self.br_consume(1);

            // Keep existing table flag.
            if !self.br_read_ahead(ar, 1) {
                truncated!();
            }
            if self.br_bits(1) == 0 {
                self.lengthtable = [0; HUFFMAN_TABLE_SIZE];
            }
            self.br_consume(1);

            let mut bitlengths = [0u8; MAX_SYMBOLS];
            let mut i = 0usize;
            while i < MAX_SYMBOLS {
                if !self.br_read_ahead(ar, 4) {
                    truncated!();
                }
                bitlengths[i] = self.br_bits(4) as u8;
                i += 1;
                self.br_consume(4);
                if bitlengths[i - 1] == 0xF {
                    if !self.br_read_ahead(ar, 4) {
                        truncated!();
                    }
                    let zerocount = self.br_bits(4) as usize;
                    self.br_consume(4);
                    if zerocount != 0 {
                        i -= 1;
                        let mut j = 0;
                        while j < zerocount + 2 && i < MAX_SYMBOLS {
                            bitlengths[i] = 0;
                            i += 1;
                            j += 1;
                        }
                    }
                }
            }

            let mut precode = HuffmanCode::default();
            let r = Self::create_code(
                ar,
                &mut precode,
                &bitlengths,
                MAX_SYMBOLS,
                MAX_SYMBOL_LENGTH,
            );
            if r != Status::Ok {
                return r;
            }

            let mut i = 0usize;
            while i < HUFFMAN_TABLE_SIZE {
                let val = self.read_next_symbol_code(ar, &mut precode);
                if val < 0 {
                    return Status::Fatal;
                }
                if val < 16 {
                    self.lengthtable[i] = (self.lengthtable[i].wrapping_add(val as u8)) & 0xF;
                    i += 1;
                } else if val < 18 {
                    if i == 0 {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Internal error extracting RAR file."
                        );
                        return Status::Fatal;
                    }
                    let n;
                    if val == 16 {
                        if !self.br_read_ahead(ar, 3) {
                            truncated!();
                        }
                        n = self.br_bits(3) as usize + 3;
                        self.br_consume(3);
                    } else {
                        if !self.br_read_ahead(ar, 7) {
                            truncated!();
                        }
                        n = self.br_bits(7) as usize + 11;
                        self.br_consume(7);
                    }
                    let mut j = 0;
                    while j < n && i < HUFFMAN_TABLE_SIZE {
                        self.lengthtable[i] = self.lengthtable[i - 1];
                        i += 1;
                        j += 1;
                    }
                } else {
                    let n;
                    if val == 18 {
                        if !self.br_read_ahead(ar, 3) {
                            truncated!();
                        }
                        n = self.br_bits(3) as usize + 3;
                        self.br_consume(3);
                    } else {
                        if !self.br_read_ahead(ar, 7) {
                            truncated!();
                        }
                        n = self.br_bits(7) as usize + 11;
                        self.br_consume(7);
                    }
                    let mut j = 0;
                    while j < n && i < HUFFMAN_TABLE_SIZE {
                        self.lengthtable[i] = 0;
                        i += 1;
                        j += 1;
                    }
                }
            }

            let lt = self.lengthtable;
            let r = Self::create_code(
                ar,
                &mut self.codes[MAINCODE],
                &lt[0..],
                MAINCODE_SIZE,
                MAX_SYMBOL_LENGTH,
            );
            if r != Status::Ok {
                return r;
            }
            let r = Self::create_code(
                ar,
                &mut self.codes[OFFSETCODE],
                &lt[MAINCODE_SIZE..],
                OFFSETCODE_SIZE,
                MAX_SYMBOL_LENGTH,
            );
            if r != Status::Ok {
                return r;
            }
            let r = Self::create_code(
                ar,
                &mut self.codes[LOWOFFSETCODE],
                &lt[MAINCODE_SIZE + OFFSETCODE_SIZE..],
                LOWOFFSETCODE_SIZE,
                MAX_SYMBOL_LENGTH,
            );
            if r != Status::Ok {
                return r;
            }
            let r = Self::create_code(
                ar,
                &mut self.codes[LENGTHCODE],
                &lt[MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE..],
                LENGTHCODE_SIZE,
                MAX_SYMBOL_LENGTH,
            );
            if r != Status::Ok {
                return r;
            }
        }

        if self.dictionary_size == 0 || self.lzss.window.is_empty() {
            // Seems as though dictionary sizes are not used. Even so,
            // minimize memory usage as much as possible.
            let new_size: u32 = if self.unp_size as u64 >= DICTIONARY_MAX_SIZE {
                DICTIONARY_MAX_SIZE as u32
            } else {
                rar_fls(self.unp_size as u32) << 1
            };
            if new_size == 0 {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Zero window size is invalid."
                );
                return Status::Fatal;
            }
            self.lzss.window = vec![0u8; new_size as usize];
            self.dictionary_size = new_size;
            self.lzss.mask = (new_size - 1) as i32;
        }

        self.start_new_table = false;
        Status::Ok
    }

    /// `PpmdRAR_RangeDec_Init` on the persistent range decoder state.
    fn ppmd_range_init(&mut self, ar: &mut ArchiveRead) -> bool {
        let (ok, range, code, low, bottom) = {
            let mut rd = Ppmd7RangeDec::new_rar(PpmdIn { rar: self, ar });
            let ok = rd.init();
            (ok, rd.range, rd.code, rd.low, rd.bottom)
        };
        self.rd_range = range;
        self.rd_code = code;
        self.rd_low = low;
        self.rd_bottom = bottom;
        ok
    }

    /// `Ppmd7_DecodeSymbol(&ppmd7_context, &range_dec.p)`.
    fn ppmd_decode(&mut self, ar: &mut ArchiveRead) -> i32 {
        let mut ppmd = match self.ppmd7.take() {
            Some(p) => p,
            None => return -2,
        };
        if !ppmd.was_allocated() {
            // DEVIATION: the C decodes from freed memory here.
            self.ppmd7 = Some(ppmd);
            return -2;
        }
        let (r, c, l, b) = (self.rd_range, self.rd_code, self.rd_low, self.rd_bottom);
        let (sym, range, code, low, bottom) = {
            let mut rd = Ppmd7RangeDec::new_rar(PpmdIn { rar: self, ar });
            rd.range = r;
            rd.code = c;
            rd.low = l;
            rd.bottom = b;
            let sym = ppmd.decode_symbol(&mut rd);
            (sym, rd.range, rd.code, rd.low, rd.bottom)
        };
        self.rd_range = range;
        self.rd_code = code;
        self.rd_low = low;
        self.rd_bottom = bottom;
        self.ppmd7 = Some(ppmd);
        sym
    }

    // ------------------------------------------------------------------
    // expand
    // ------------------------------------------------------------------

    // C: rar.c expand
    fn expand(&mut self, ar: &mut ArchiveRead, end: &mut i64) -> Status {
        if self.filters.filterstart < *end {
            *end = self.filters.filterstart;
        }

        macro_rules! truncated_data {
            () => {{
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
                self.valid = false;
                return Status::Fatal;
            }};
        }
        macro_rules! bad_data {
            () => {{
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
                return Status::Fatal;
            }};
        }

        loop {
            if self.lzss.position >= *end {
                return Status::Ok;
            }

            if self.is_ppmd_block {
                *end = self.lzss.position;
                return Status::Ok;
            }

            let symbol = self.read_next_symbol(ar, MAINCODE);
            if symbol < 0 {
                bad_data!();
            }

            let mut offs: i32;
            let mut len: i32;
            if symbol < 256 {
                self.lzss_emit_literal(symbol as u8);
                continue;
            } else if symbol == 256 {
                if !self.br_read_ahead(ar, 1) {
                    truncated_data!();
                }
                let newfile = self.br_bits(1) == 0;
                self.br_consume(1);

                if newfile {
                    self.start_new_block = true;
                    if !self.br_read_ahead(ar, 1) {
                        truncated_data!();
                    }
                    self.start_new_table = self.br_bits(1) != 0;
                    self.br_consume(1);
                    *end = self.lzss.position;
                    return Status::Ok;
                } else {
                    if self.parse_codes(ar) != Status::Ok {
                        bad_data!();
                    }
                    continue;
                }
            } else if symbol == 257 {
                if !self.read_filter(ar, end) {
                    bad_data!();
                }
                continue;
            } else if symbol == 258 {
                if self.lastlength == 0 {
                    continue;
                }
                offs = self.lastoffset as i32;
                len = self.lastlength as i32;
            } else if symbol <= 262 {
                let offsindex = (symbol - 259) as usize;
                offs = self.oldoffset[offsindex] as i32;

                let lensymbol = self.read_next_symbol(ar, LENGTHCODE);
                if lensymbol < 0 {
                    bad_data!();
                }
                if lensymbol as usize >= LENGTHBASES.len() {
                    bad_data!();
                }
                len = i32::from(LENGTHBASES[lensymbol as usize]) + 2;
                let lb = i32::from(LENGTHBITS[lensymbol as usize]);
                if lb > 0 {
                    if !self.br_read_ahead(ar, lb) {
                        truncated_data!();
                    }
                    len += self.br_bits(lb) as i32;
                    self.br_consume(lb);
                }

                for i in (1..=offsindex).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs as u32;
            } else if symbol <= 270 {
                let si = (symbol - 263) as usize;
                offs = i32::from(SHORTBASES[si]) + 1;
                let sb = i32::from(SHORTBITS[si]);
                if sb > 0 {
                    if !self.br_read_ahead(ar, sb) {
                        truncated_data!();
                    }
                    offs += self.br_bits(sb) as i32;
                    self.br_consume(sb);
                }

                len = 2;

                for i in (1..=3).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs as u32;
            } else {
                let li = (symbol - 271) as usize;
                if li >= LENGTHBASES.len() {
                    bad_data!();
                }
                len = i32::from(LENGTHBASES[li]) + 3;
                let lb = i32::from(LENGTHBITS[li]);
                if lb > 0 {
                    if !self.br_read_ahead(ar, lb) {
                        truncated_data!();
                    }
                    len += self.br_bits(lb) as i32;
                    self.br_consume(lb);
                }

                let offssymbol = self.read_next_symbol(ar, OFFSETCODE);
                if offssymbol < 0 {
                    bad_data!();
                }
                if offssymbol as usize >= OFFSETBASES.len() {
                    bad_data!();
                }
                let os = offssymbol as usize;
                offs = OFFSETBASES[os] as i32 + 1;
                let ob = i32::from(OFFSETBITS[os]);
                if ob > 0 {
                    if os > 9 {
                        if ob > 4 {
                            if !self.br_read_ahead(ar, ob - 4) {
                                truncated_data!();
                            }
                            offs = offs.wrapping_add((self.br_bits(ob - 4) << 4) as i32);
                            self.br_consume(ob - 4);
                        }

                        if self.numlowoffsetrepeats > 0 {
                            self.numlowoffsetrepeats -= 1;
                            offs = offs.wrapping_add(self.lastlowoffset as i32);
                        } else {
                            let lowoffsetsymbol = self.read_next_symbol(ar, LOWOFFSETCODE);
                            if lowoffsetsymbol < 0 {
                                bad_data!();
                            }
                            if lowoffsetsymbol == 16 {
                                self.numlowoffsetrepeats = 15;
                                offs = offs.wrapping_add(self.lastlowoffset as i32);
                            } else {
                                offs = offs.wrapping_add(lowoffsetsymbol);
                                self.lastlowoffset = lowoffsetsymbol as u32;
                            }
                        }
                    } else {
                        if !self.br_read_ahead(ar, ob) {
                            truncated_data!();
                        }
                        offs = offs.wrapping_add(self.br_bits(ob) as i32);
                        self.br_consume(ob);
                    }
                }

                if offs >= 0x40000 {
                    len += 1;
                }
                if offs >= 0x2000 {
                    len += 1;
                }

                for i in (1..=3).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs as u32;
            }

            self.lastoffset = offs as u32;
            self.lastlength = len as u32;

            self.lzss_emit_match(self.lastoffset as i32, self.lastlength as i32);
        }
    }

    // ------------------------------------------------------------------
    // Filters.
    // ------------------------------------------------------------------

    // C: rar.c rar_decode_byte
    fn rar_decode_byte(&mut self, ar: &mut ArchiveRead) -> Option<u8> {
        if !self.br_read_ahead(ar, 8) {
            return None;
        }
        let b = self.br_bits(8) as u8;
        self.br_consume(8);
        Some(b)
    }

    // C: rar.c read_filter
    fn read_filter(&mut self, ar: &mut ArchiveRead, end: &mut i64) -> bool {
        let Some(flags) = self.rar_decode_byte(ar) else {
            return false;
        };
        let mut length: u16 = u16::from(flags & 0x07) + 1;
        if length == 7 {
            let Some(val) = self.rar_decode_byte(ar) else {
                return false;
            };
            length = u16::from(val) + 7;
        } else if length == 8 {
            let Some(val) = self.rar_decode_byte(ar) else {
                return false;
            };
            length = u16::from(val) << 8;
            let Some(val) = self.rar_decode_byte(ar) else {
                return false;
            };
            length |= u16::from(val);
        }

        let mut code = Vec::with_capacity(usize::from(length));
        for _ in 0..length {
            match self.rar_decode_byte(ar) {
                Some(b) => code.push(b),
                None => return false,
            }
        }
        if !self.parse_filter(&code, length, flags) {
            return false;
        }

        if self.filters.filterstart < *end {
            *end = self.filters.filterstart;
        }

        true
    }

    // C: rar.c parse_filter
    fn parse_filter(&mut self, bytes: &[u8], length: u16, flags: u8) -> bool {
        let mut br = MemoryBitReader {
            bytes,
            length: usize::from(length),
            offset: 0,
            bits: 0,
            available: 0,
            at_eof: false,
        };
        let mut registers = [0u32; 8];

        let numprogs = self.filters.progs.len() as u32;

        let mut num: u32;
        if flags & 0x80 != 0 {
            num = membr_next_rarvm_number(&mut br);
            if num == 0 {
                self.filters.stack.clear();
                self.filters.progs.clear();
            } else {
                num -= 1;
            }
            if num > numprogs {
                return false;
            }
            self.filters.lastfilternum = num;
        } else {
            num = self.filters.lastfilternum;
        }

        let mut prog: Option<usize> = if (num as usize) < self.filters.progs.len() {
            Some(num as usize)
        } else {
            None
        };
        if let Some(p) = prog {
            self.filters.progs[p].usagecount = self.filters.progs[p].usagecount.wrapping_add(1);
        }

        let mut blockstartpos = (membr_next_rarvm_number(&mut br) as u64)
            .wrapping_add(self.lzss.position as u64) as usize;
        if flags & 0x40 != 0 {
            blockstartpos = blockstartpos.wrapping_add(258);
        }
        let blocklength: u32 = if flags & 0x20 != 0 {
            membr_next_rarvm_number(&mut br)
        } else {
            prog.map_or(0, |p| self.filters.progs[p].oldfilterlength)
        };

        if blocklength > self.dictionary_size {
            return false;
        }

        registers[3] = PROGRAM_SYSTEM_GLOBAL_ADDRESS;
        registers[4] = blocklength;
        registers[5] = prog.map_or(0, |p| self.filters.progs[p].usagecount);
        registers[7] = VM_MEMORY_SIZE as u32;

        if flags & 0x10 != 0 {
            let mask = membr_bits(&mut br, 7) as u8;
            for (i, r) in registers.iter_mut().enumerate().take(7) {
                if mask & (1 << i) != 0 {
                    *r = membr_next_rarvm_number(&mut br);
                }
            }
        }

        if prog.is_none() {
            let len = membr_next_rarvm_number(&mut br);
            if len == 0 || len > 0x10000 {
                return false;
            }
            let mut bytecode = Vec::with_capacity(len as usize);
            for _ in 0..len {
                bytecode.push(membr_bits(&mut br, 8) as u8);
            }
            let Some(p) = compile_program(&bytecode) else {
                return false;
            };
            self.filters.progs.push(p);
            prog = Some(self.filters.progs.len() - 1);
        }
        let Some(prog) = prog else { return false };
        self.filters.progs[prog].oldfilterlength = blocklength;

        if flags & 0x08 != 0 {
            let globaldatalen = membr_next_rarvm_number(&mut br);
            if globaldatalen > PROGRAM_USER_GLOBAL_SIZE {
                return false;
            }
            for _ in 0..globaldatalen {
                let _ = membr_bits(&mut br, 8);
            }
        }

        if br.at_eof {
            return false;
        }

        let id = self.filters.next_id;
        self.filters.next_id += 1;
        // The global data of the filter is never read by the supported
        // (fingerprinted) programs, so it is not materialised.
        self.filters.stack.push_back(Filter {
            id,
            prog,
            initialregisters: registers,
            blockstartpos,
            blocklength,
            filteredblockaddress: 0,
            filteredblocklength: 0,
        });

        if self.filters.stack.len() == 1 {
            self.filters.filterstart = blockstartpos as i64;
        }

        true
    }

    // C: rar.c run_filters
    fn run_filters(&mut self, ar: &mut ArchiveRead) -> bool {
        let (fid, fstart, fblocklength) = match self.filters.stack.front() {
            Some(f) => (f.id, f.blockstartpos, f.blocklength),
            None => return false,
        };
        let _ = fstart;

        let start = self.filters.filterstart as usize;
        let mut end = start.wrapping_add(fblocklength as usize);

        self.filters.filterstart = i64::MAX;
        let mut tend = end as i64;
        if self.expand(ar, &mut tend) != Status::Ok {
            return false;
        }

        // Check if filter stack was modified in expand().
        if !self.filters.stack.iter().any(|f| f.id == fid) {
            return false;
        }

        if tend < 0 {
            return false;
        }
        end = tend as usize;
        if end != start.wrapping_add(fblocklength as usize) {
            return false;
        }

        if self.filters.vm.is_none() {
            self.filters.vm = Some(vec![0u8; VM_MEMORY_SIZE + 4]);
        }

        if fblocklength as usize > VM_MEMORY_SIZE {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file data");
            return false;
        }

        let Some(win) = self.copy_from_lzss_window(ar, start as i64, fblocklength as usize) else {
            return false;
        };
        let mut vm = self.filters.vm.take().unwrap_or_default();
        vm[..win.len()].copy_from_slice(&win);

        let offset = self.offset as usize;
        let mut lastfilteraddress;
        let mut lastfilterlength;

        // The first filter (the one expand() left at the head of the stack).
        {
            let Some(mut filter) = self.filters.stack.pop_front() else {
                self.filters.vm = Some(vm);
                return false;
            };
            if !self.execute_filter(ar, &mut filter, &mut vm, offset) {
                self.filters.stack.push_front(filter);
                self.filters.vm = Some(vm);
                return false;
            }
            lastfilteraddress = filter.filteredblockaddress;
            lastfilterlength = filter.filteredblocklength;
        }

        while let Some(f) = self.filters.stack.front() {
            if !(f.blockstartpos as i64 == self.filters.filterstart
                && f.blocklength == lastfilterlength)
            {
                break;
            }
            let src = lastfilteraddress as usize;
            let n = lastfilterlength as usize;
            if src + n <= vm.len() {
                vm.copy_within(src..src + n, 0);
            }
            let Some(mut filter) = self.filters.stack.pop_front() else {
                break;
            };
            if !self.execute_filter(ar, &mut filter, &mut vm, offset) {
                self.filters.stack.push_front(filter);
                self.filters.vm = Some(vm);
                return false;
            }
            lastfilteraddress = filter.filteredblockaddress;
            lastfilterlength = filter.filteredblocklength;
        }

        self.filters.vm = Some(vm);

        if let Some(f) = self.filters.stack.front() {
            if f.blockstartpos < end {
                return false;
            }
            self.filters.filterstart = f.blockstartpos as i64;
        }

        self.filters.lastend = end as i64;
        self.filters.bytes_off = lastfilteraddress as usize;
        self.filters.bytes_ready = lastfilterlength as usize;

        true
    }

    // C: rar.c execute_filter
    fn execute_filter(
        &mut self,
        ar: &mut ArchiveRead,
        filter: &mut Filter,
        vm: &mut [u8],
        pos: usize,
    ) -> bool {
        let fp = self
            .filters
            .progs
            .get(filter.prog)
            .map_or(0, |p| p.fingerprint);
        if fp == 0x1D0E06077D {
            return execute_filter_delta(filter, vm);
        }
        if fp == 0x35AD576887 {
            return execute_filter_e8(filter, vm, pos, false);
        }
        if fp == 0x393CD7E57E {
            return execute_filter_e8(filter, vm, pos, true);
        }
        if fp == 0x951C2C5DC8 {
            return execute_filter_rgb(filter, vm);
        }
        if fp == 0xD8BC85E701 {
            return execute_filter_audio(filter, vm);
        }

        archive_set_error!(
            ar,
            ARCHIVE_ERRNO_FILE_FORMAT,
            "No support for RAR VM program filter"
        );
        false
    }

    // ------------------------------------------------------------------
    // Data reading.
    // ------------------------------------------------------------------

    // C: rar.c read_data_stored
    fn read_data_stored(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.bytes_remaining == 0
            && !(self.main_flags & MHD_VOLUME != 0 && self.file_flags & FHD_SPLIT_AFTER != 0)
        {
            block.data.clear();
            block.offset = self.offset;
            if self.file_crc != self.crc_calculated {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "File CRC error");
                return Status::Fatal;
            }
            self.entry_eof = true;
            return Status::Eof;
        }

        let (_ok, bytes_avail, data) = self.rar_read_ahead(ar, 1, true, usize::MAX);
        if bytes_avail <= 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data");
            return Status::Fatal;
        }

        block.offset = self.offset;
        self.offset += bytes_avail as i64;
        self.offset_seek += bytes_avail as i64;
        self.bytes_remaining -= bytes_avail as i64;
        self.bytes_unconsumed = bytes_avail as i64;
        // Calculate File CRC.
        self.crc_calculated = crc32(self.crc_calculated, &data);
        block.data = data;
        Status::Ok
    }

    // C: rar.c read_data_compressed
    fn read_data_compressed(
        &mut self,
        ar: &mut ArchiveRead,
        block: &mut DataBlock,
        looper: usize,
    ) -> Status {
        if looper > MAX_COMPRESS_DEPTH {
            return Status::Fatal;
        }
        let looper = looper + 1;

        loop {
            if !self.valid {
                return Status::Fatal;
            }

            if self.filters.bytes_ready > 0 {
                // Flush unp_buffer first.
                if self.unp_offset > 0 {
                    block.data = self.unp_buffer[..self.unp_offset as usize].to_vec();
                    let size = i64::from(self.unp_offset);
                    self.unp_offset = 0;
                    block.offset = self.offset_outgoing;
                    self.offset_outgoing += size;
                } else {
                    let size = self.filters.bytes_ready;
                    let off = self.filters.bytes_off;
                    block.data = self
                        .filters
                        .vm
                        .as_ref()
                        .and_then(|vm| vm.get(off..off + size))
                        .map(|s| s.to_vec())
                        .unwrap_or_default();
                    self.offset += size as i64;
                    block.offset = self.offset_outgoing;
                    self.offset_outgoing += size as i64;
                    self.filters.bytes_ready -= size;
                    self.filters.bytes_off += size;
                }
                // ending_block: calculate File CRC.
                self.crc_calculated = crc32(self.crc_calculated, &block.data);
                return Status::Ok;
            }

            if self.ppmd_eod || (self.dictionary_size != 0 && self.offset >= self.unp_size) {
                if self.unp_offset > 0 {
                    // We have unprocessed extracted data. write it out.
                    block.data = self.unp_buffer[..self.unp_offset as usize].to_vec();
                    block.offset = self.offset_outgoing;
                    self.offset_outgoing += i64::from(self.unp_offset);
                    // Calculate File CRC.
                    self.crc_calculated = crc32(self.crc_calculated, &block.data);
                    self.unp_offset = 0;
                    return Status::Ok;
                }
                block.data.clear();
                block.offset = self.offset;
                if self.file_crc != self.crc_calculated {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "File CRC error");
                    return Status::Fatal;
                }
                self.entry_eof = true;
                return Status::Eof;
            }

            if !self.is_ppmd_block && self.dictionary_size != 0 && self.bytes_uncopied > 0 {
                let room = i64::from(self.unp_buffer_size - self.unp_offset);
                let bs: usize = if self.bytes_uncopied > room {
                    room as usize
                } else {
                    self.bytes_uncopied as usize
                };
                let full = match self.copy_from_lzss_window_to_unp(ar, self.offset, bs) {
                    Ok(f) => f,
                    Err(s) => return s,
                };
                self.offset += bs as i64;
                self.bytes_uncopied -= bs as i64;
                if full {
                    self.unp_offset = 0;
                    block.data = self.unp_buffer[..self.unp_buffer_size as usize].to_vec();
                    block.offset = self.offset_outgoing;
                    self.offset_outgoing += i64::from(self.unp_buffer_size);
                    // Calculate File CRC.
                    self.crc_calculated = crc32(self.crc_calculated, &block.data);
                    return Status::Ok;
                }
                continue;
            }

            if self.filters.lastend == self.filters.filterstart {
                if !self.run_filters(ar) {
                    return Status::Fatal;
                }
                continue;
            }

            if !self.br_valid {
                let r = self.br_preparation(ar);
                if r < Status::Warn {
                    return r;
                }
            }
            if self.start_new_table {
                let r = self.parse_codes(ar);
                if r < Status::Warn {
                    return r;
                }
            }

            if self.is_ppmd_block {
                let sym = self.ppmd_decode(ar);
                if sym < 0 {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid symbol");
                    return Status::Fatal;
                }
                if sym != self.ppmd_escape {
                    self.lzss_emit_literal(sym as u8);
                    self.bytes_uncopied += 1;
                } else {
                    let code = self.ppmd_decode(ar);
                    if code < 0 {
                        archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid symbol");
                        return Status::Fatal;
                    }

                    match code {
                        0 => {
                            self.start_new_table = true;
                            return self.read_data_compressed(ar, block, looper);
                        }
                        2 => {
                            self.ppmd_eod = true; // End Of ppmd Data.
                            continue;
                        }
                        3 => {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Parsing filters is unsupported."
                            );
                            return Status::Failed;
                        }
                        4 => {
                            let mut lzss_offset: i32 = 0;
                            for i in (0..=2).rev() {
                                let code = self.ppmd_decode(ar);
                                if code < 0 {
                                    archive_set_error!(
                                        ar,
                                        ARCHIVE_ERRNO_FILE_FORMAT,
                                        "Invalid symbol"
                                    );
                                    return Status::Fatal;
                                }
                                lzss_offset |= code << (i * 8);
                            }
                            let length = self.ppmd_decode(ar);
                            if length < 0 {
                                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid symbol");
                                return Status::Fatal;
                            }
                            self.lzss_emit_match(lzss_offset + 2, length + 32);
                            self.bytes_uncopied += i64::from(length) + 32;
                        }
                        5 => {
                            let length = self.ppmd_decode(ar);
                            if length < 0 {
                                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid symbol");
                                return Status::Fatal;
                            }
                            self.lzss_emit_match(1, length + 4);
                            self.bytes_uncopied += i64::from(length) + 4;
                        }
                        _ => {
                            self.lzss_emit_literal(sym as u8);
                            self.bytes_uncopied += 1;
                        }
                    }
                }
            } else {
                let start = self.offset;
                let mut end = start + i64::from(self.dictionary_size);

                // We don't want to overflow the window and overwrite data that
                // we write at 'start'. Therefore, reduce the end length by the
                // maximum match size, which is 260 bytes.
                if self.dictionary_size > 260 {
                    end -= 260;
                }

                if self.filters.filterstart < end {
                    end = self.filters.filterstart;
                }

                let ret = self.expand(ar, &mut end);
                if ret != Status::Ok {
                    return ret;
                }

                self.bytes_uncopied = end - start;
                self.filters.lastend = end;
                if self.filters.lastend != self.filters.filterstart && self.bytes_uncopied == 0 {
                    // Broken RAR files cause this case.
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Internal error extracting RAR file"
                    );
                    return Status::Fatal;
                }
            }
            let room = i64::from(self.unp_buffer_size.wrapping_sub(self.unp_offset));
            let bs: usize = if self.bytes_uncopied > room {
                room as usize
            } else {
                self.bytes_uncopied as usize
            };
            let full = match self.copy_from_lzss_window_to_unp(ar, self.offset, bs) {
                Ok(f) => f,
                Err(s) => return s,
            };
            self.offset += bs as i64;
            self.bytes_uncopied -= bs as i64;
            // If the buffer is not full, we have to continue extracting.
            if full {
                break;
            }
        }

        self.unp_offset = 0;
        block.data = self.unp_buffer[..self.unp_buffer_size as usize].to_vec();
        block.offset = self.offset_outgoing;
        self.offset_outgoing += i64::from(self.unp_buffer_size);
        // Calculate File CRC.
        self.crc_calculated = crc32(self.crc_calculated, &block.data);
        Status::Ok
    }

    // ------------------------------------------------------------------
    // Headers.
    // ------------------------------------------------------------------

    // C: rar.c skip_sfx
    fn skip_sfx(ar: &mut ArchiveRead) -> Status {
        let mut total: usize = 0;
        let mut window: usize = 4096;
        while total + window <= 1024 * 128 {
            let (found, skip, bytes) = {
                let a = ar.read_ahead(window);
                let Some(h) = a.data else {
                    // Remaining bytes are less than window.
                    window >>= 1;
                    if window < 0x40 {
                        break;
                    }
                    continue;
                };
                let bytes = a.avail;
                if bytes < 0x40 {
                    break;
                }
                let bytes = bytes as usize;
                let mut p = 0usize;
                let mut found = false;
                // Scan ahead until we find something that looks like the RAR
                // header.
                while p + 7 < bytes {
                    if h[p..p + 7] == RAR_SIGNATURE {
                        found = true;
                        break;
                    }
                    p += 0x10;
                }
                (found, p, bytes)
            };
            let _ = bytes;
            ar.read_consume(skip as i64);
            if found {
                return Status::Ok;
            }
            total += skip;
        }
        archive_set_error!(
            ar,
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Couldn't find out RAR header"
        );
        Status::Fatal
    }

    // C: rar.c archive_read_format_rar_read_header
    fn rar_read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        ar.archive.archive_format = ARCHIVE_FORMAT_RAR;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("RAR"));
        }

        // It should be sufficient to call archive_read_next_header() for a
        // reader to determine if an entry is encrypted or not.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        // RAR files can be generated without EOF headers, so return
        // ARCHIVE_EOF if this fails.
        let p: [u8; 7] = {
            let a = ar.read_ahead(7);
            match a.data {
                Some(d) => d[..7].try_into().unwrap_or_default(),
                None => return Status::Eof,
            }
        };
        if !self.found_first_header
            && ((p[0] == b'M' && p[1] == b'Z') || p[..4] == [0x7F, 0x45, 0x4C, 0x46])
        {
            // This is an executable ? Must be self-extracting...
            let ret = Self::skip_sfx(ar);
            if ret < Status::Warn {
                return ret;
            }
        }
        self.found_first_header = true;

        loop {
            let p: [u8; 7] = {
                let a = ar.read_ahead(7);
                match a.data {
                    Some(d) => d[..7].try_into().unwrap_or_default(),
                    None => {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Failed to read next header."
                        );
                        return Status::Fatal;
                    }
                }
            };

            let head_type = p[2];
            match head_type {
                MARK_HEAD => {
                    if p != RAR_SIGNATURE {
                        archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid marker header");
                        return Status::Fatal;
                    }
                    ar.read_consume(7);
                }

                MAIN_HEAD => {
                    self.main_flags = u32::from(archive_le16dec(&p[3..]));
                    let skip = i64::from(archive_le16dec(&p[5..]));
                    if (skip as usize) < 7 + self.reserved1.len() + self.reserved2.len() {
                        archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header size");
                        return Status::Fatal;
                    }
                    let h: Vec<u8> = {
                        let a = ar.read_ahead(skip as usize);
                        match a.data {
                            Some(d) => d[..skip as usize].to_vec(),
                            None => return Status::Fatal,
                        }
                    };
                    self.reserved1.copy_from_slice(&h[7..7 + 2]);
                    self.reserved2.copy_from_slice(&h[9..9 + 4]);
                    if self.main_flags & MHD_ENCRYPTVER != 0 {
                        if (skip as usize) < 7 + self.reserved1.len() + self.reserved2.len() + 1 {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Invalid header size"
                            );
                            return Status::Fatal;
                        }
                        self.encryptver = h[13];
                    }

                    // Main header is password encrypted, so we cannot read any
                    // file names or any other info about files from the
                    // header.
                    if self.main_flags & MHD_PASSWORD != 0 {
                        entry.set_is_metadata_encrypted(true);
                        entry.set_is_data_encrypted(true);
                        self.has_encrypted_entries = 1;
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "RAR encryption support unavailable."
                        );
                        return Status::Fatal;
                    }

                    let crc32_val = crc32(0, &h[2..skip as usize]);
                    if (crc32_val & 0xffff) != u32::from(archive_le16dec(&h)) {
                        archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Header CRC error");
                        return Status::Fatal;
                    }
                    ar.read_consume(skip);
                }

                FILE_HEAD => return self.read_header(ar, entry, head_type),

                COMM_HEAD | AV_HEAD | SUB_HEAD | PROTECT_HEAD | SIGN_HEAD | ENDARC_HEAD => {
                    let flags = u32::from(archive_le16dec(&p[3..]));
                    let mut skip = i64::from(archive_le16dec(&p[5..]));
                    if skip < 7 {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Invalid header size too small"
                        );
                        return Status::Fatal;
                    }
                    if flags & HD_ADD_SIZE_PRESENT != 0 {
                        if skip < 7 + 4 {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Invalid header size too small"
                            );
                            return Status::Fatal;
                        }
                        let add = {
                            let a = ar.read_ahead(skip as usize);
                            match a.data {
                                Some(d) => archive_le32dec(&d[7..]),
                                None => return Status::Fatal,
                            }
                        };
                        skip += i64::from(add);
                    }

                    // Skip over the 2-byte CRC at the beginning of the header.
                    let crc32_expected = u32::from(archive_le16dec(&p));
                    ar.read_consume(2);
                    skip -= 2;

                    // Skim the entire header and compute the CRC.
                    let mut crc32_val: u32 = 0;
                    while skip > 0 {
                        let to_read: usize = if skip > 32 * 1024 {
                            32 * 1024
                        } else {
                            skip as usize
                        };
                        {
                            let a = ar.read_ahead(to_read);
                            match a.data {
                                Some(d) => crc32_val = crc32(crc32_val, &d[..to_read]),
                                None => {
                                    archive_set_error!(
                                        ar,
                                        ARCHIVE_ERRNO_FILE_FORMAT,
                                        "Bad RAR file"
                                    );
                                    return Status::Fatal;
                                }
                            }
                        }
                        ar.read_consume(to_read as i64);
                        skip -= to_read as i64;
                    }
                    if (crc32_val & 0xffff) != crc32_expected {
                        archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Header CRC error");
                        return Status::Fatal;
                    }
                    if head_type == ENDARC_HEAD {
                        return Status::Eof;
                    }
                }

                NEWSUB_HEAD => {
                    let ret = self.read_header(ar, entry, head_type);
                    if ret < Status::Warn {
                        return ret;
                    }
                }

                _ => {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Bad RAR file");
                    return Status::Fatal;
                }
            }
        }
    }

    // C: rar.c read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry, head_type: u8) -> Status {
        let mut ret = Status::Ok;

        // Setup a string conversion object for non-rar-unicode filenames.
        // (`archive_string_default_conversion_for_read` is NULL off Windows.)
        let sconv: Option<Arc<StringConv>> = self.opt_sconv.clone();

        let rh: [u8; 7] = {
            let a = ar.read_ahead(7);
            match a.data {
                Some(d) => d[..7].try_into().unwrap_or_default(),
                None => return Status::Fatal,
            }
        };
        self.file_flags = u32::from(archive_le16dec(&rh[3..]));
        let mut header_size = i64::from(archive_le16dec(&rh[5..]));
        if header_size < 25 + 7 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header size");
            return Status::Fatal;
        }
        let mut crc32_computed = crc32(0, &rh[2..7]);
        ar.read_consume(7);

        if self.file_flags & FHD_SOLID == 0 {
            self.compression_method = 0;
            self.packed_size = 0;
            self.unp_size = 0;
            self.mtime = 0;
            self.ctime = 0;
            self.atime = 0;
            self.arctime = 0;
            self.mode = 0;
            self.salt = [0; 8];
            self.atime = 0;
            self.ansec = 0;
            self.ctime = 0;
            self.cnsec = 0;
            self.mtime = 0;
            self.mnsec = 0;
            self.arctime = 0;
            self.arcnsec = 0;
        } else {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR solid archive support unavailable."
            );
            return Status::Fatal;
        }

        let mut hdr: Vec<u8> = {
            let a = ar.read_ahead((header_size - 7) as usize);
            match a.data {
                Some(d) => d[..(header_size - 7) as usize].to_vec(),
                None => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to read full header content."
                    );
                    return Status::Fatal;
                }
            }
        };

        // File Header CRC check.
        crc32_computed = crc32(crc32_computed, &hdr);
        let crc32_read = u32::from(archive_le16dec(&rh[0..2]));
        if (crc32_computed & 0xffff) != crc32_read {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Header CRC error");
            return Status::Fatal;
        }
        // If no CRC error, go on parsing File Header.
        let mut endp: usize = (header_size - 7) as usize;
        let pack_size = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let unp_size_lo = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let host_os = hdr[8];
        let file_crc = archive_le32dec(&hdr[9..]);
        let file_time = archive_le32dec(&hdr[13..]);
        let method = hdr[18];
        let name_size = archive_le16dec(&hdr[19..]);
        let file_attr = archive_le32dec(&hdr[21..]);
        let mut p: usize = 25;

        self.compression_method = method;

        let ttime = file_time as i32;
        self.mtime = get_time(ttime);

        self.file_crc = file_crc;

        if self.file_flags & FHD_PASSWORD != 0 {
            entry.set_is_data_encrypted(true);
            self.has_encrypted_entries = 1;
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR encryption support unavailable."
            );
            // Since it is only the data part itself that is encrypted we can
            // at least extract information about the currently processed
            // entry and don't need to return ARCHIVE_FATAL here.
        }

        if self.file_flags & FHD_LARGE != 0 {
            if p + 8 > endp {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header size");
                return Status::Fatal;
            }
            let mut packed = [0u8; 8];
            packed[..4].copy_from_slice(&pack_size);
            packed[4..].copy_from_slice(&hdr[p..p + 4]); // High pack size
            p += 4;
            let mut unp = [0u8; 8];
            unp[..4].copy_from_slice(&unp_size_lo);
            unp[4..].copy_from_slice(&hdr[p..p + 4]); // High unpack size
            p += 4;
            self.packed_size = archive_le64dec(&packed) as i64;
            self.unp_size = archive_le64dec(&unp) as i64;
        } else {
            self.packed_size = i64::from(archive_le32dec(&pack_size));
            self.unp_size = i64::from(archive_le32dec(&unp_size_lo));
        }

        if self.packed_size < 0 || self.unp_size < 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid sizes specified.");
            return Status::Fatal;
        }

        self.bytes_remaining = self.packed_size;

        // TODO (C): RARv3 subblocks contain comments. For now the complete
        // block is consumed at the end.
        if head_type == NEWSUB_HEAD {
            let distance = p;
            if self.packed_size > i64::MAX - header_size {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Extended header size too large."
                );
                return Status::Fatal;
            }
            header_size += self.packed_size;
            // Make sure we have the extended data.
            let a = ar.read_ahead((header_size - 7) as usize);
            match a.data {
                Some(d) => {
                    // Only the first bytes (name, salt, times) are ever read.
                    let keep = d.len().min(distance + 0x10000 + 0x100);
                    hdr = d[..keep].to_vec();
                }
                None => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to read extended header data."
                    );
                    return Status::Fatal;
                }
            }
            endp = (header_size - 7) as usize;
            p = distance;
        }

        let mut filename_size = usize::from(name_size);
        if p + filename_size > endp {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid filename size");
            return Status::Fatal;
        }
        let name_p = p;
        let mut filename = vec![0u8; filename_size * 2 + 2];
        for (i, b) in filename.iter_mut().enumerate().take(filename_size) {
            *b = hb(&hdr, name_p + i);
        }
        filename[filename_size] = 0;
        let strlen0 = filename
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(filename.len());
        let fn_sconv: Option<Arc<StringConv>>;
        if self.file_flags & FHD_UNICODE != 0 {
            if filename_size != strlen0 {
                let end = filename_size;
                let fn_end = filename_size * 2;
                filename_size = 0;
                let mut offset = strlen0 + 1;
                let highbyte: u8 = if offset >= end {
                    0
                } else {
                    let b = hb(&hdr, name_p + offset);
                    offset += 1;
                    b
                };
                let mut flagbits: u8 = 0;
                let mut flagbyte: u8 = 0;
                while offset < end && filename_size < fn_end {
                    if flagbits == 0 {
                        flagbyte = hb(&hdr, name_p + offset);
                        offset += 1;
                        flagbits = 8;
                    }

                    flagbits -= 2;
                    match (flagbyte >> flagbits) & 3 {
                        0 => {
                            if offset >= end {
                                continue;
                            }
                            filename[filename_size] = 0;
                            filename_size += 1;
                            filename[filename_size] = hb(&hdr, name_p + offset);
                            filename_size += 1;
                            offset += 1;
                        }
                        1 => {
                            if offset >= end {
                                continue;
                            }
                            filename[filename_size] = highbyte;
                            filename_size += 1;
                            filename[filename_size] = hb(&hdr, name_p + offset);
                            filename_size += 1;
                            offset += 1;
                        }
                        2 => {
                            if offset >= end.wrapping_sub(1) {
                                offset = end;
                                continue;
                            }
                            filename[filename_size] = hb(&hdr, name_p + offset + 1);
                            filename_size += 1;
                            filename[filename_size] = hb(&hdr, name_p + offset);
                            filename_size += 1;
                            offset += 2;
                        }
                        _ => {
                            if offset >= end {
                                continue;
                            }

                            let mut length = hb(&hdr, name_p + offset);
                            offset += 1;
                            let (extra, high): (u8, u8);
                            if length & 0x80 != 0 {
                                if offset >= end {
                                    continue;
                                }
                                extra = hb(&hdr, name_p + offset);
                                offset += 1;
                                high = highbyte;
                            } else {
                                extra = 0;
                                high = 0;
                            }
                            length = (length & 0x7f) + 2;
                            while length != 0 && filename_size < fn_end {
                                let cp = filename_size >> 1;
                                filename[filename_size] = high;
                                filename_size += 1;
                                filename[filename_size] = hb(&hdr, name_p + cp).wrapping_add(extra);
                                filename_size += 1;
                                length -= 1;
                            }
                        }
                    }
                }
                if filename_size > fn_end {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid filename");
                    return Status::Fatal;
                }
                filename[filename_size] = 0;
                filename_size += 1;
                // Do not increment filename_size here as the computations
                // below add the space for the terminating NUL explicitly.
                filename[filename_size] = 0;

                // Decoded unicode form is UTF-16BE, so we have to update a
                // string conversion object for it.
                if self.sconv_utf16be.is_none() {
                    match self.sconvs.from_charset("UTF-16BE", true) {
                        Ok(sc) => self.sconv_utf16be = Some(sc),
                        Err(e) => {
                            ar.set_error(e.errno, e.message);
                            return Status::Fatal;
                        }
                    }
                }
                fn_sconv = self.sconv_utf16be.clone();

                let mut strp = 0usize;
                while !(filename[strp] == 0 && filename[strp + 1] == 0) {
                    if filename[strp] == 0 && filename[strp + 1] == b'\\' {
                        filename[strp + 1] = b'/';
                    }
                    strp += 2;
                }
                p = name_p + offset;
            } else {
                // If FHD_UNICODE is set but no unicode data, this file name
                // form is UTF-8, so we have to update a string conversion
                // object for it accordingly.
                if self.sconv_utf8.is_none() {
                    match self.sconvs.from_charset("UTF-8", true) {
                        Ok(sc) => self.sconv_utf8 = Some(sc),
                        Err(e) => {
                            ar.set_error(e.errno, e.message);
                            return Status::Fatal;
                        }
                    }
                }
                fn_sconv = self.sconv_utf8.clone();
                for b in filename.iter_mut() {
                    if *b == 0 {
                        break;
                    }
                    if *b == b'\\' {
                        *b = b'/';
                    }
                }
                p = name_p + filename_size;
            }
        } else {
            fn_sconv = sconv.clone();
            for b in filename.iter_mut() {
                if *b == 0 {
                    break;
                }
                if *b == b'\\' {
                    *b = b'/';
                }
            }
            p = name_p + filename_size;
        }

        // Split file in multivolume RAR. No more need to process header.
        let is_split = match &self.filename_save {
            Some(save) => {
                filename_size == self.filename_save_size
                    && save[..filename_size + 1] == filename[..filename_size + 1]
            }
            None => false,
        };
        if is_split {
            ar.read_consume(header_size - 7);
            self.avail_in = 0;
            self.br_buf = Vec::new();
            self.br_pos = 0;
            self.br_valid = false;
            self.cursor += 1;
            if self.cursor >= self.dbo.len() {
                self.dbo.push(DataBlockOffsets {
                    header_size,
                    start_offset: -1,
                    end_offset: -1,
                });
            }
            if self.dbo[self.cursor].start_offset < 0 {
                if self.packed_size > i64::MAX - ar.position() {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets.");
                    return Status::Fatal;
                }
                self.dbo[self.cursor].start_offset = ar.position();
                self.dbo[self.cursor].end_offset =
                    self.dbo[self.cursor].start_offset + self.packed_size;
            }
            return ret;
        } else if self.filename_must_match {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Mismatch of file parts split across multi-volume archive"
            );
            return Status::Fatal;
        }

        self.filename_save = Some(filename[..filename_size + 1].to_vec());
        self.filename_save_size = filename_size;

        // Set info for seeking.
        self.dbo = vec![DataBlockOffsets {
            header_size,
            start_offset: -1,
            end_offset: -1,
        }];
        self.cursor = 0;

        if self.file_flags & FHD_SALT != 0 {
            if p + 8 > endp {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header size");
                return Status::Fatal;
            }
            for (i, b) in self.salt.iter_mut().enumerate() {
                *b = hb(&hdr, p + i);
            }
            p += 8;
        }

        if self.file_flags & FHD_EXTTIME != 0 && self.read_exttime(&hdr, p, endp) < 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header size");
            return Status::Fatal;
        }

        ar.read_consume(header_size - 7);
        if self.packed_size > i64::MAX - ar.position() {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets.");
            return Status::Fatal;
        }
        self.dbo[0].start_offset = ar.position();
        self.dbo[0].end_offset = self.dbo[0].start_offset + self.packed_size;

        match host_os {
            OS_MSDOS | OS_OS2 | OS_WIN32 => {
                self.mode = file_attr;
                if self.mode & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    self.mode = AE_IFDIR | S_IXUSR | S_IXGRP | S_IXOTH;
                } else {
                    self.mode = AE_IFREG;
                }
                self.mode |= S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
            }

            OS_UNIX | OS_MAC_OS | OS_BEOS => {
                self.mode = file_attr;
            }

            _ => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Unknown file attributes from RAR file's host OS"
                );
                return Status::Fatal;
            }
        }

        self.bytes_uncopied = 0;
        self.bytes_unconsumed = 0;
        self.lzss.position = 0;
        self.offset = 0;
        self.offset_seek = 0;
        self.dictionary_size = 0;
        self.offset_outgoing = 0;
        self.cache_avail = 0;
        self.avail_in = 0;
        self.br_buf = Vec::new();
        self.br_pos = 0;
        self.br_valid = false;
        self.crc_calculated = 0;
        self.entry_eof = false;
        self.valid = true;
        self.is_ppmd_block = false;
        self.start_new_table = true;
        self.unp_buffer = Vec::new();
        self.unp_offset = 0;
        self.unp_buffer_size = UNP_BUFFER_SIZE;
        self.lengthtable = [0; HUFFMAN_TABLE_SIZE];
        if let Some(p) = self.ppmd7.as_mut() {
            p.free();
        }
        self.ppmd_valid = false;
        self.ppmd_eod = false;
        self.filters.filterstart = i64::MAX;

        // Don't set any archive entries for non-file header types.
        if head_type == NEWSUB_HEAD {
            return ret;
        }

        entry.set_mtime(self.mtime, self.mnsec);
        entry.set_ctime(self.ctime, self.cnsec);
        entry.set_atime(self.atime, self.ansec);
        entry.set_size(self.unp_size);
        entry.set_mode(self.mode);

        if entry.copy_pathname_l(Some(&filename[..filename_size]), fn_sconv.as_deref()) != 0 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Pathname cannot be converted from {} to current locale.",
                fn_sconv
                    .as_deref()
                    .map_or("current locale", |s| s.charset_name())
            );
            ret = Status::Warn;
        }

        if (self.mode & AE_IFMT) == AE_IFLNK {
            // Make sure a symbolic-link file does not have its body.
            self.bytes_remaining = 0;
            entry.set_size(0);

            // Read a symbolic-link name.
            let ret2 = self.read_symlink_stored(ar, entry, sconv.as_deref());
            if ret2 < Status::Warn {
                return ret2;
            }
            if ret > ret2 {
                ret = ret2;
            }
        }

        if self.bytes_remaining == 0 {
            self.entry_eof = true;
        }

        ret
    }

    // C: rar.c read_exttime
    fn read_exttime(&mut self, h: &[u8], mut p: usize, endp: usize) -> i32 {
        if p + 2 > endp {
            return -1;
        }
        let flags = u32::from(archive_le16dec(&[hb(h, p), hb(h, p + 1)]));
        p += 2;

        for i in (0..=3).rev() {
            let mut t: i64 = 0;
            if i == 3 {
                t = self.mtime;
            }
            let rmode = flags >> (i * 4);
            if rmode & 8 != 0 {
                if t == 0 {
                    if p + 4 > endp {
                        return -1;
                    }
                    let ttime =
                        archive_le32dec(&[hb(h, p), hb(h, p + 1), hb(h, p + 2), hb(h, p + 3)])
                            as i32;
                    t = get_time(ttime);
                    p += 4;
                }
                let mut rem: u32 = 0;
                let count = (rmode & 3) as usize;
                if p + count > endp {
                    return -1;
                }
                for _ in 0..count {
                    rem = (u32::from(hb(h, p)) << 16) | (rem >> 8);
                    p += 1;
                }
                // DEVIATION: the C dereferences a NULL `struct tm *` when
                // localtime_r fails; report an invalid header instead.
                let Some(mut tm) = time::localtime(t) else {
                    return -1;
                };
                let nsec = i64::from(tm.tm_sec) + i64::from(rem / NS_UNIT);
                if rmode & 4 != 0 {
                    tm.tm_sec += 1;
                    t = time::mktime(&mut tm).unwrap_or(-1);
                }
                if i == 3 {
                    self.mtime = t;
                    self.mnsec = nsec;
                } else if i == 2 {
                    self.ctime = t;
                    self.cnsec = nsec;
                } else if i == 1 {
                    self.atime = t;
                    self.ansec = nsec;
                } else {
                    self.arctime = t;
                    self.arcnsec = nsec;
                }
            }
        }
        0
    }

    // C: rar.c read_symlink_stored
    fn read_symlink_stored(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        sconv: Option<&StringConv>,
    ) -> Status {
        let mut ret = Status::Ok;
        let n = self.packed_size as usize;
        let (ok, _avail, data) = self.rar_read_ahead(ar, n, false, usize::MAX);
        if !ok {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Failed to read link.");
            return Status::Fatal;
        }

        if entry.copy_symlink_l(Some(&data), sconv) != 0 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "link cannot be converted from {} to current locale.",
                sconv.map_or("current locale", |s| s.charset_name())
            );
            ret = Status::Warn;
        }
        ar.read_consume(self.packed_size);
        ret
    }

    // C: rar.c archive_read_format_rar_read_data
    fn rar_read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        if self.bytes_unconsumed > 0 {
            // Consume as much as the decompressor actually used.
            ar.read_consume(self.bytes_unconsumed);
            self.bytes_unconsumed = 0;
        }

        block.data.clear();
        if self.entry_eof || self.offset_seek >= self.unp_size {
            block.offset = self.offset;
            return Status::Eof;
        }

        match self.compression_method {
            COMPRESS_METHOD_STORE => self.read_data_stored(ar, block),

            COMPRESS_METHOD_FASTEST
            | COMPRESS_METHOD_FAST
            | COMPRESS_METHOD_NORMAL
            | COMPRESS_METHOD_GOOD
            | COMPRESS_METHOD_BEST => {
                let ret = self.read_data_compressed(ar, block, 0);
                if ret != Status::Ok && ret != Status::Warn {
                    if let Some(p) = self.ppmd7.as_mut() {
                        p.free();
                    }
                    self.start_new_table = true;
                    self.ppmd_valid = false;
                }
                ret
            }

            _ => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Unsupported compression method for RAR file."
                );
                Status::Fatal
            }
        }
    }

    // C: rar.c archive_read_format_rar_read_data_skip
    fn rar_read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.bytes_unconsumed > 0 {
            // Consume as much as the decompressor actually used.
            ar.read_consume(self.bytes_unconsumed);
            self.bytes_unconsumed = 0;
        }

        if self.bytes_remaining > 0 {
            let bytes_skipped = ar.read_consume(self.bytes_remaining);
            if bytes_skipped < 0 {
                return Status::Fatal;
            }
        }

        // Compressed data to skip must be read from each header in a
        // multivolume archive.
        if self.main_flags & MHD_VOLUME != 0 && self.file_flags & FHD_SPLIT_AFTER != 0 {
            let mut scratch = Entry::new();
            let mut ret = self.rar_read_header(ar, &mut scratch);
            if ret == Status::Eof {
                ret = self.rar_read_header(ar, &mut scratch);
            }
            if ret != Status::Ok {
                return ret;
            }
            return self.rar_read_data_skip(ar);
        }

        Status::Ok
    }

    // C: rar.c archive_read_format_rar_seek_data
    fn rar_seek_data(&mut self, ar: &mut ArchiveRead, offset: i64, whence: i32) -> i64 {
        let failed = Status::Failed as i64;
        if self.compression_method == COMPRESS_METHOD_STORE && !self.dbo.is_empty() {
            // Modify the offset for use with SEEK_SET.
            let mut client_offset: i64 = match whence {
                SEEK_CUR => self.offset_seek,
                SEEK_END => self.unp_size,
                _ => 0, // SEEK_SET and default
            };
            client_offset += offset;
            if client_offset < 0 {
                // Can't seek past beginning of data block.
                return -1;
            } else if client_offset > self.unp_size {
                // Set the returned offset but only seek to the end of the
                // data block.
                self.offset_seek = client_offset;
                client_offset = self.unp_size;
            }

            client_offset += self.dbo[0].start_offset;
            let mut i = 0usize;
            while i < self.cursor {
                i += 1;
                client_offset += self.dbo[i].start_offset - self.dbo[i - 1].end_offset;
            }
            if self.main_flags & MHD_VOLUME != 0 {
                // Find the appropriate offset among the multivolume archive.
                loop {
                    if client_offset < self.dbo[self.cursor].start_offset
                        && self.file_flags & FHD_SPLIT_BEFORE != 0
                    {
                        // Search backwards for the correct data block.
                        if self.cursor == 0 {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Attempt to seek past beginning of RAR data block"
                            );
                            return failed;
                        }
                        self.cursor -= 1;
                        client_offset -= self.dbo[self.cursor + 1].start_offset
                            - self.dbo[self.cursor].end_offset;
                        if client_offset < self.dbo[self.cursor].start_offset {
                            continue;
                        }
                        let ret = ar.read_seek(
                            self.dbo[self.cursor].start_offset - self.dbo[self.cursor].header_size,
                            SEEK_SET,
                        );
                        if ret < 0 {
                            return ret;
                        }
                        let mut scratch = Entry::new();
                        let ret = self.rar_read_header(ar, &mut scratch);
                        if ret != Status::Ok {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Error during seek of RAR file"
                            );
                            return failed;
                        }
                        self.cursor -= 1;
                        break;
                    } else if client_offset > self.dbo[self.cursor].end_offset
                        && self.file_flags & FHD_SPLIT_AFTER != 0
                    {
                        // Search forward for the correct data block.
                        self.cursor += 1;
                        if self.cursor < self.dbo.len()
                            && client_offset > self.dbo[self.cursor].end_offset
                        {
                            client_offset += self.dbo[self.cursor].start_offset
                                - self.dbo[self.cursor - 1].end_offset;
                            continue;
                        }
                        self.cursor -= 1;
                        let ret = ar.read_seek(self.dbo[self.cursor].end_offset, SEEK_SET);
                        if ret < 0 {
                            return ret;
                        }
                        let mut scratch = Entry::new();
                        let mut ret = self.rar_read_header(ar, &mut scratch);
                        if ret == Status::Eof {
                            self.has_endarc_header = true;
                            ret = self.rar_read_header(ar, &mut scratch);
                        }
                        if ret != Status::Ok {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Error during seek of RAR file"
                            );
                            return failed;
                        }
                        if self.cursor == 0 || self.cursor >= self.dbo.len() {
                            // DEVIATION: the C reads `dbo[cursor - 1]` / `dbo[cursor]`
                            // out of bounds here (inconsistent volume headers); what
                            // it then does is a failing seek, observed as a fatal one.
                            return Status::Fatal as i64;
                        }
                        client_offset += self.dbo[self.cursor].start_offset
                            - self.dbo[self.cursor - 1].end_offset;
                        continue;
                    }
                    break;
                }
            }

            let mut ret = ar.read_seek(client_offset, SEEK_SET);
            if ret < 0 {
                return ret;
            }
            self.bytes_remaining = self.dbo[self.cursor].end_offset - ret;
            let mut i = self.cursor;
            while i > 0 {
                i -= 1;
                ret -= self.dbo[i + 1].start_offset - self.dbo[i].end_offset;
            }
            ret -= self.dbo[0].start_offset;

            // Always restart reading the file after a seek.
            ar.archive.reset_read_data();

            self.bytes_unconsumed = 0;
            self.offset = 0;

            // If a seek past the end of file was requested, return the
            // requested offset.
            if ret == self.unp_size && self.offset_seek > self.unp_size {
                return self.offset_seek;
            }

            // Return the new offset.
            self.offset_seek = ret;
            self.offset_seek
        } else {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Seeking of compressed RAR files is unsupported"
            );
            failed
        }
    }
}

// ----------------------------------------------------------------------
// RARVM helpers.
// ----------------------------------------------------------------------

// C: rar.c membr_bits
fn membr_bits(br: &mut MemoryBitReader<'_>, bits: i32) -> u32 {
    if bits > br.available && (br.at_eof || !membr_fill(br, bits)) {
        return 0;
    }
    br.available -= bits;
    ((br.bits >> br.available) & ((1u64 << bits) - 1)) as u32
}

// C: rar.c membr_fill
fn membr_fill(br: &mut MemoryBitReader<'_>, bits: i32) -> bool {
    while br.available < bits && br.offset < br.length {
        br.bits = (br.bits << 8) | u64::from(hb(br.bytes, br.offset));
        br.offset += 1;
        br.available += 8;
    }
    if bits > br.available {
        br.at_eof = true;
        return false;
    }
    true
}

// C: rar.c membr_next_rarvm_number
fn membr_next_rarvm_number(br: &mut MemoryBitReader<'_>) -> u32 {
    match membr_bits(br, 2) {
        0 => membr_bits(br, 4),
        1 => {
            let val = membr_bits(br, 8);
            if val >= 16 {
                return val;
            }
            0xFFFF_FF00 | (val << 4) | membr_bits(br, 4)
        }
        2 => membr_bits(br, 16),
        _ => membr_bits(br, 32),
    }
}

// C: rar.c compile_program
fn compile_program(bytes: &[u8]) -> Option<ProgramCode> {
    let length = bytes.len();
    let mut xor: u8 = 0;
    for &b in bytes.iter().skip(1) {
        xor ^= b;
    }
    if length == 0 || xor != bytes[0] {
        return None;
    }

    let prog = ProgramCode {
        fingerprint: u64::from(crc32(0, bytes)) | ((length as u64) << 32),
        usagecount: 0,
        oldfilterlength: 0,
    };

    // The static data (a number-prefixed byte string) is parsed by the C but
    // never used; the number can be up to 2^32, so it is not materialised.
    Some(prog)
}

#[inline]
fn vm_write_32(mem: &mut [u8], offset: usize, u32v: u32) {
    mem[offset..offset + 4].copy_from_slice(&u32v.to_le_bytes());
}

#[inline]
fn vm_read_32(mem: &[u8], offset: usize) -> u32 {
    archive_le32dec(&mem[offset..])
}

// C: rar.c execute_filter_delta
fn execute_filter_delta(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let length = filter.initialregisters[4];
    let numchannels = filter.initialregisters[0];

    if length > PROGRAM_WORK_SIZE / 2 {
        return false;
    }

    let mut src = 0usize;
    let dst = length as usize;
    for i in 0..numchannels {
        let mut lastbyte: u8 = 0;
        let mut idx = i;
        while idx < length {
            // The src block should not overlap with the dst block. If so it
            // would be better to consider this archive is broken.
            if src >= dst {
                return false;
            }
            lastbyte = lastbyte.wrapping_sub(vm[src]);
            src += 1;
            vm[dst + idx as usize] = lastbyte;
            idx = idx.wrapping_add(numchannels);
        }
    }

    filter.filteredblockaddress = length;
    filter.filteredblocklength = length;

    true
}

// C: rar.c execute_filter_e8
fn execute_filter_e8(filter: &mut Filter, vm: &mut [u8], pos: usize, e9also: bool) -> bool {
    let length = filter.initialregisters[4];
    let filesize: u32 = 0x100_0000;

    if length > PROGRAM_WORK_SIZE || length <= 4 {
        return false;
    }

    let mut i: u32 = 0;
    while i <= length - 5 {
        if vm[i as usize] == 0xE8 || (e9also && vm[i as usize] == 0xE9) {
            let currpos = (pos as u32).wrapping_add(i).wrapping_add(1);
            let address = vm_read_32(vm, i as usize + 1) as i32;
            if address < 0 && currpos >= (!(address as u32)).wrapping_add(1) {
                vm_write_32(vm, i as usize + 1, (address as u32).wrapping_add(filesize));
            } else if address >= 0 && (address as u32) < filesize {
                vm_write_32(vm, i as usize + 1, (address as u32).wrapping_sub(currpos));
            }
            i += 4;
        }
        i += 1;
    }

    filter.filteredblockaddress = 0;
    filter.filteredblocklength = length;

    true
}

// C: rar.c execute_filter_rgb
fn execute_filter_rgb(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let stride = filter.initialregisters[0];
    let byteoffset = filter.initialregisters[1];
    let blocklength = filter.initialregisters[4];

    if blocklength > PROGRAM_WORK_SIZE / 2
        || stride > blocklength
        || blocklength < 3
        || byteoffset > 2
    {
        return false;
    }

    let mut src = 0usize;
    let dst = blocklength as usize;
    for i in 0..3u32 {
        let mut byte: u8 = 0;
        // Index of `prev` relative to the start of the VM memory; it starts at
        // dst + i - stride (>= 0 since stride <= blocklength).
        let mut prev: usize = dst + i as usize - stride as usize;
        let mut j = i;
        while j < blocklength {
            // The src block should not overlap with the dst block. If so it
            // would be better to consider this archive is broken.
            if src >= dst {
                return false;
            }

            if prev >= dst {
                let p0 = i32::from(vm[prev]);
                let p3 = i32::from(vm[prev + 3]);
                let delta1 = (p3 - p0).unsigned_abs();
                let delta2 = (i32::from(byte) - p0).unsigned_abs();
                let delta3 = (p3 - p0 + i32::from(byte) - p0).unsigned_abs();
                if delta1 > delta2 || delta1 > delta3 {
                    byte = if delta2 <= delta3 {
                        vm[prev + 3]
                    } else {
                        vm[prev]
                    };
                }
            }
            byte = byte.wrapping_sub(vm[src]);
            src += 1;
            vm[dst + j as usize] = byte;
            prev += 3;
            j += 3;
        }
    }
    let mut i = byteoffset;
    while i < blocklength - 2 {
        let d1 = vm[dst + i as usize + 1];
        vm[dst + i as usize] = vm[dst + i as usize].wrapping_add(d1);
        vm[dst + i as usize + 2] = vm[dst + i as usize + 2].wrapping_add(d1);
        i += 3;
    }

    filter.filteredblockaddress = blocklength;
    filter.filteredblocklength = blocklength;

    true
}

// C: rar.c execute_filter_audio
fn execute_filter_audio(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let length = filter.initialregisters[4];
    let numchannels = filter.initialregisters[0];

    if length > PROGRAM_WORK_SIZE / 2 {
        return false;
    }

    let mut src = 0usize;
    let dst = length as usize;
    for i in 0..numchannels {
        let mut state = AudioState {
            weight: [0; 5],
            delta: [0; 4],
            lastdelta: 0,
            error: [0; 11],
            count: 0,
            lastbyte: 0,
        };
        let mut j = i;
        while j < length {
            // The src block should not overlap with the dst block. If so it
            // would be better to consider this archive is broken.
            if src >= dst {
                return false;
            }

            let delta = vm[src] as i8;
            src += 1;
            state.delta[2] = state.delta[1];
            state.delta[1] = (i32::from(state.lastdelta) - i32::from(state.delta[0])) as i16;
            state.delta[0] = i16::from(state.lastdelta);
            let predbyte = ((8 * i32::from(state.lastbyte)
                + i32::from(state.weight[0]) * i32::from(state.delta[0])
                + i32::from(state.weight[1]) * i32::from(state.delta[1])
                + i32::from(state.weight[2]) * i32::from(state.delta[2]))
                >> 3)
                & 0xFF;
            let byte = ((predbyte - i32::from(delta)) & 0xFF) as u8;
            let prederror = i32::from(delta) * 8;
            state.error[0] += prederror.abs();
            state.error[1] += (prederror - i32::from(state.delta[0])).abs();
            state.error[2] += (prederror + i32::from(state.delta[0])).abs();
            state.error[3] += (prederror - i32::from(state.delta[1])).abs();
            state.error[4] += (prederror + i32::from(state.delta[1])).abs();
            state.error[5] += (prederror - i32::from(state.delta[2])).abs();
            state.error[6] += (prederror + i32::from(state.delta[2])).abs();
            state.lastdelta = (i32::from(byte) - i32::from(state.lastbyte)) as i8;
            state.lastbyte = byte;
            vm[dst + j as usize] = byte;
            let c = state.count;
            state.count = state.count.wrapping_add(1);
            if c & 0x1F == 0 {
                let mut idx = 0usize;
                for k in 1..7usize {
                    if state.error[k] < state.error[idx] {
                        idx = k;
                    }
                }
                state.error = [0; 11];
                match idx {
                    1 if state.weight[0] >= -16 => state.weight[0] -= 1,
                    2 if state.weight[0] < 16 => state.weight[0] += 1,
                    3 if state.weight[1] >= -16 => state.weight[1] -= 1,
                    4 if state.weight[1] < 16 => state.weight[1] += 1,
                    5 if state.weight[2] >= -16 => state.weight[2] -= 1,
                    6 if state.weight[2] < 16 => state.weight[2] += 1,
                    _ => {}
                }
            }
            j = j.wrapping_add(numchannels);
        }
    }

    filter.filteredblockaddress = length;
    filter.filteredblocklength = length;

    true
}

// ----------------------------------------------------------------------
// Bidding.
// ----------------------------------------------------------------------

// C: rar.c archive_read_format_rar_bid
fn bid_impl(ar: &mut ArchiveRead, best_bid: i32) -> i32 {
    // If there's already a bid > 30, we'll never win.
    if best_bid > 30 {
        return -1;
    }

    let p: [u8; 7] = {
        let a = ar.read_ahead(7);
        match a.data {
            Some(d) => d[..7].try_into().unwrap_or_default(),
            None => return -1,
        }
    };

    if p == RAR_SIGNATURE {
        return 30;
    }

    if (p[0] == b'M' && p[1] == b'Z') || p[..4] == [0x7F, 0x45, 0x4C, 0x46] {
        // This is a PE file.
        let mut offset: usize = 0x10000;
        let mut window: usize = 4096;
        while offset + window <= 1024 * 128 {
            let a = ar.read_ahead(offset + window);
            let Some(buff) = a.data else {
                // Remaining bytes are less than window.
                window >>= 1;
                if window < 0x40 {
                    return 0;
                }
                continue;
            };
            let bytes_avail = a.avail as usize;
            let mut p = offset;
            while p + 7 < bytes_avail {
                if buff[p..p + 7] == RAR_SIGNATURE {
                    return 30;
                }
                p += 0x10;
            }
            offset = p;
        }
    }
    0
}

impl FormatReader for Rar {
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        bid_impl(ar, best_bid)
    }

    // C: rar.c archive_read_format_rar_options
    fn options(&mut self, ar: &mut ArchiveRead, key: &str, value: Option<&str>) -> Option<Status> {
        let mut ret = Status::Failed;

        if key == "hdrcharset" {
            match value {
                None | Some("") => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "rar: hdrcharset option needs a character-set name"
                    );
                }
                Some(val) => match self.sconvs.from_charset(val, false) {
                    Ok(sc) => {
                        self.opt_sconv = Some(sc);
                        ret = Status::Ok;
                    }
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        ret = Status::Fatal;
                    }
                },
            }
            return Some(ret);
        }

        // Note: The "warn" return is just to inform the options supervisor
        // that we didn't handle it. It will generate a suitable error if no
        // one used this option.
        Some(Status::Warn)
    }

    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        self.rar_read_header(ar, entry)
    }

    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        self.rar_read_data(ar, block)
    }

    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        self.rar_read_data_skip(ar)
    }

    fn seek_data(&mut self, ar: &mut ArchiveRead, offset: i64, whence: i32) -> i64 {
        self.rar_seek_data(ar, offset, whence)
    }

    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        Status::Ok
    }

    // C: rar.c archive_read_support_format_rar_capabilities
    fn format_capabilities(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA | ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA
    }

    // C: rar.c archive_read_format_rar_has_encrypted_entries
    fn has_encrypted_entries(&mut self, _ar: &mut ArchiveRead) -> i32 {
        self.has_encrypted_entries
    }
}

/// C: `archive_read_support_format_rar`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_rar"
    );
    ar.register_format("rar", Box::new(Rar::new()))
}
