//! C: libarchive/archive_read_support_format_7zip.c
//!
//! 7-Zip reader: signature/SFX bidding, header parsing (plain and encoded), every coder the C
//! supports (copy, deflate, bzip2, lzma, lzma2, ppmd7, zstd, delta, x86/arm/arm64/powerpc/sparc
//! BCJ and BCJ2), empty streams, attributes, CRCs.
//!
//! DEVIATIONS:
//! * `a->entry` (the archive's own entry, modified by the C when a crypto coder is met) is
//!   reached through `ArchiveRead::entry` while reading data, and through a pending flag that
//!   `read_header` applies to the entry it was given (taken out of the archive during that call).
//!   The C-ABI layer keeps its own `a->entry`, so a crypto coder met while reading *data* only
//!   flags the Rust-owned entry there (header-phase detection, which the C tests observe, is exact).
//! * Where the C indexes arrays out of range on malformed input (undefined behaviour) the port
//!   fails with the nearest ordinary error instead.

#![allow(
    clippy::needless_range_loop,
    clippy::manual_range_contains,
    clippy::collapsible_if,
    clippy::implicit_saturating_sub,
    clippy::field_reassign_with_default,
    clippy::unnecessary_map_or,
    clippy::manual_unwrap_or_default,
    clippy::needless_late_init,
    clippy::int_plus_one,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::borrow::Cow;
use std::sync::Arc;

use crate::crc32::crc32;
use crate::endian::*;
use crate::entry::*;
use crate::error::*;
use crate::ppmd7::*;
use crate::ppmd_util::ByteIn;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::{SconvCache, StringConv};
use crate::time::ntfs_to_unix;
use crate::util::*;

use rs_lzma::common::stream::Stream as LzStream;
use rs_lzma::common::types::*;

const SIGNATURE: [u8; 6] = *b"7z\xBC\xAF\x27\x1C";
const SFX_MIN_ADDR: isize = 0x27000;
const SFX_MAX_ADDR: isize = 0x60000;
const SFX_MAX_OFFSET: isize = SFX_MAX_ADDR - SFX_MIN_ADDR;

// PE format
const PE_DOS_HDR_LEN: usize = 0x40;
const PE_DOS_HDR_ELFANEW_OFFSET: usize = 0x3c;
const PE_COFF_HDR_LEN: isize = 0x18;
const PE_COFF_HDR_SEC_CNT_OFFSET: isize = 0x6;
const PE_COFF_HDR_OPT_SZ_OFFSET: isize = 0x14;
const PE_SEC_HDR_LEN: isize = 0x28;
const PE_SEC_HDR_RAW_ADDR_OFFSET: isize = 0x14;
const PE_SEC_HDR_RAW_SZ_OFFSET: isize = 0x10;

// ELF format
const ELF_HDR_MIN_LEN: usize = 0x3f;
const ELF_HDR_EI_CLASS_OFFSET: usize = 0x04;
const ELF_HDR_EI_DATA_OFFSET: usize = 0x05;

// Codec IDs
const Z_COPY: u64 = 0;
const Z_LZMA: u64 = 0x030101;
const Z_LZMA2: u64 = 0x21;
const Z_DEFLATE: u64 = 0x040108;
const Z_BZ2: u64 = 0x040202;
const Z_PPMD: u64 = 0x030401;
const Z_DELTA: u64 = 0x03;
const Z_CRYPTO_MAIN_ZIP: u64 = 0x06F10101;
const Z_CRYPTO_RAR_29: u64 = 0x06F10303;
const Z_CRYPTO_AES_256_SHA_256: u64 = 0x06F10701;
const Z_X86: u64 = 0x03030103;
const Z_X86_BCJ2: u64 = 0x0303011B;
const Z_POWERPC: u64 = 0x03030205;
const Z_IA64: u64 = 0x03030401;
const Z_ARM: u64 = 0x03030501;
const Z_ARMTHUMB: u64 = 0x03030701;
const Z_ARM64: u64 = 0xa;
const Z_RISCV: u64 = 0xb;
const Z_SPARC: u64 = 0x03030805;
const Z_ZSTD: u64 = 0x4F71101;

// Property IDs
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUBSTREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_CTIME: u8 = 0x12;
const K_ATIME: u8 = 0x13;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;
const K_DUMMY: u8 = 0x19;

const FILE_ATTRIBUTE_READONLY: u32 = 0x00000001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x00000002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x00000004;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x00000010;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;

const UMAX_ENTRY: u64 = 100_000_000;
const UBUFF_SIZE: usize = 64 * 1024;

const MTIME_IS_SET: u32 = 1 << 0;
const ATIME_IS_SET: u32 = 1 << 1;
const CTIME_IS_SET: u32 = 1 << 2;
const CRC32_IS_SET: u32 = 1 << 3;
const HAS_STREAM: u32 = 1 << 4;

macro_rules! archive_set_error {
    ($a:expr, $errno:expr, $($arg:tt)+) => {
        $a.set_error($errno, ::std::format!($($arg)+))
    };
}

/// `-1` of the C (`return (-1)` in the header parsers).
type R<T> = Result<T, ()>;

/// `calloc(n, size_of::<T>())`; `None` where the C allocation would fail.
fn zvec<T: Clone + Default>(n: u64) -> Option<Vec<T>> {
    let n = usize::try_from(n).ok()?;
    if n.saturating_mul(std::mem::size_of::<T>().max(1)) > (1usize << 34) {
        return None;
    }
    Some(vec![T::default(); n])
}

#[derive(Default, Clone)]
struct Digests {
    defineds: Vec<u8>,
    digests: Vec<u32>,
}

#[derive(Default, Clone)]
struct Coder {
    codec: u64,
    num_in_streams: u64,
    num_out_streams: u64,
    properties_size: u64,
    properties: Vec<u8>,
}

#[derive(Default, Clone)]
struct Folder {
    num_coders: u64,
    coders: Vec<Coder>,
    num_bind_pairs: u64,
    bind_pairs: Vec<(u64, u64)>, // (inIndex, outIndex)
    num_packed_streams: u64,
    packed_streams: Vec<u64>,
    num_in_streams: u64,
    num_out_streams: u64,
    unpack_size: Vec<u64>,
    digest_defined: bool,
    digest: u32,
    num_unpack_streams: u64,
    pack_index: u32,
    skipped_bytes: u64,
}

#[derive(Default)]
struct CodersInfo {
    num_folders: u64,
    folders: Vec<Folder>,
    data_stream_index: u64,
}

#[derive(Default)]
struct PackInfo {
    pos: u64,
    num_pack_streams: u64,
    sizes: Vec<u64>,
    digest: Digests,
    positions: Vec<u64>,
}

#[derive(Default)]
struct SubStreamInfo {
    unpack_streams: usize,
    unpack_sizes: Vec<u64>,
    digests_defined: Vec<u8>,
    digests: Vec<u32>,
}

#[derive(Default)]
struct StreamInfo {
    pi: PackInfo,
    ci: CodersInfo,
    ss: SubStreamInfo,
}

#[derive(Default)]
struct HeaderInfo {
    data_index: u64,
    empty_stream_bools: Option<Vec<u8>>,
    empty_file_bools: Option<Vec<u8>>,
    anti_bools: Option<Vec<u8>>,
    attr_bools: Option<Vec<u8>>,
}

#[derive(Default, Clone)]
struct SzEntry {
    /// Offset of the UTF-16LE name in `entry_names` (`None` = C `NULL`).
    name_off: Option<usize>,
    name_len: usize,
    folder_index: u32,
    ss_index: u32,
    flg: u32,
    mtime: i64,
    atime: i64,
    ctime: i64,
    mtime_ns: u32,
    atime_ns: u32,
    ctime_ns: u32,
    mode: u32,
    attr: u32,
}

/// `ppmd_read` byte source (see `ppmd_read` in the C).
struct PpmdIn<'a> {
    ar: &'a mut ArchiveRead,
    avail_in: i64,
    total_in: i64,
    stream_in: i64,
    overconsumed: bool,
}

impl ByteIn for PpmdIn<'_> {
    // C: ppmd_read
    fn read_byte(&mut self) -> u8 {
        let b: u8;
        let want = (self.stream_in as usize).wrapping_add(1);
        if self.avail_in <= 0 {
            // Ppmd7_DecodeSymbol might require reading multiple bytes and we are on a boundary;
            // last resort to read using __archive_read_ahead.
            let a = self.ar.read_ahead(want);
            let ok = match a.data {
                Some(d) => (a.avail as i64) >= self.stream_in + 1 && d.len() >= want,
                None => false,
            };
            if !ok {
                archive_set_error!(self.ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7z file data");
                self.overconsumed = true;
                return 0;
            }
            b = a.data.unwrap()[self.stream_in as usize];
        } else {
            // next_in always equals the start of the window plus `stream_in`.
            let a = self.ar.read_ahead(want);
            b = match a.data {
                Some(d) if d.len() >= want => d[self.stream_in as usize],
                _ => 0,
            };
        }
        self.avail_in -= 1;
        self.total_in += 1;
        self.stream_in += 1;
        b
    }
}

/// Result of one codec call inside [`SevenZip::decompress`].
enum Codec {
    Done {
        t_avail_in: usize,
        t_avail_out: usize,
        eof: bool,
    },
    Fail(i32, String),
}

pub struct SevenZip {
    si: StreamInfo,

    header_is_being_read: bool,
    header_is_encoded: bool,
    header_bytes_remaining: u64,
    header_crc32: u32,
    header_offset: u64,
    seek_base: u64,

    entries_remaining: usize,
    num_files: u64,
    entries: Option<Vec<SzEntry>>,
    entry: usize,
    entry_names: Vec<u8>,

    entry_offset: i64,
    entry_bytes_remaining: u64,
    entry_crc32: u32,
    end_of_entry: bool,

    uncompressed_buffer: Vec<u8>,
    uncompressed_buffer_alloc: bool,
    uncompressed_buffer_pointer: Option<usize>,
    uncompressed_buffer_size: usize,
    uncompressed_buffer_bytes_remaining: usize,

    stream_offset: i64,

    folder_index: u32,
    folder_outbytes_remaining: u64,
    pack_stream_index: u32,
    pack_stream_remaining: u32,
    pack_stream_inbytes_remaining: u64,
    pack_stream_bytes_unconsumed: usize,

    codec: u64,
    codec2: u64,

    lzstream: LzStream,
    lzstream_valid: bool,
    bzstream: Option<rs_bzip2::Decompressor>,
    stream: Option<rs_zlib::Inflater>,
    zstd: Option<Box<rs_zstd::dec::ctx::DCtx>>,
    ppmd7_stat: i32,
    ppmd7: Option<Ppmd7>,
    rd_range: u32,
    rd_code: u32,
    rd_low: u32,
    rd_bottom: u32,
    pp_total_out: i64,
    pp_total_in_state: i64,

    bcj_state: u32,
    odd_bcj_size: usize,
    odd_bcj: [u8; 4],
    bcj_prev_pos_t: usize,
    bcj_prev_mask: u32,
    bcj_ip: u32,

    main_stream_bytes_remaining: usize,
    sub_stream_buff: [Vec<u8>; 3],
    sub_stream_size: [usize; 3],
    sub_stream_bytes_remaining: [usize; 3],
    tmp_stream_buff: Vec<u8>,
    tmp_stream_buff_size: usize,
    tmp_stream_bytes_avail: usize,
    tmp_stream_bytes_remaining: usize,
    bcj2_p: [u16; 256 + 2],
    bcj2_prev_byte: u8,
    bcj2_range: u32,
    bcj2_code: u32,
    bcj2_out_pos: u64,

    sconvs: SconvCache,
    sconv: Option<Arc<StringConv>>,

    has_encrypted_entries: i32,
    /// C `a->entry` flags set while the entry passed to `read_header` is not reachable
    /// (it is taken out of the archive for the duration of the call): applied on return.
    pending_entry_encrypted: bool,
    in_read_header: bool,
    enomem: bool,
}

/// C: `archive_read_support_format_7zip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_7zip"
    );
    let zip = SevenZip::new();
    let _ = ar.register_format("7zip", Box::new(zip));
    Status::Ok
}

fn status_of(c: i64) -> Status {
    Status::from_code(c as i32)
}

impl SevenZip {
    fn new() -> SevenZip {
        SevenZip {
            si: StreamInfo::default(),
            header_is_being_read: false,
            header_is_encoded: false,
            header_bytes_remaining: 0,
            header_crc32: 0,
            header_offset: 0,
            seek_base: 0,
            entries_remaining: 0,
            num_files: 0,
            entries: None,
            entry: 0,
            entry_names: Vec::new(),
            entry_offset: 0,
            entry_bytes_remaining: 0,
            entry_crc32: 0,
            end_of_entry: false,
            uncompressed_buffer: Vec::new(),
            uncompressed_buffer_alloc: false,
            uncompressed_buffer_pointer: None,
            uncompressed_buffer_size: 0,
            uncompressed_buffer_bytes_remaining: 0,
            stream_offset: 0,
            folder_index: 0,
            folder_outbytes_remaining: 0,
            pack_stream_index: 0,
            pack_stream_remaining: 0,
            pack_stream_inbytes_remaining: 0,
            pack_stream_bytes_unconsumed: 0,
            codec: 0,
            codec2: 0,
            lzstream: LzStream::new(),
            lzstream_valid: false,
            bzstream: None,
            stream: None,
            zstd: None,
            ppmd7_stat: 0,
            ppmd7: None,
            rd_range: 0,
            rd_code: 0,
            rd_low: 0,
            rd_bottom: 0,
            pp_total_out: 0,
            pp_total_in_state: 0,
            bcj_state: 0,
            odd_bcj_size: 0,
            odd_bcj: [0; 4],
            bcj_prev_pos_t: 0,
            bcj_prev_mask: 0,
            bcj_ip: 0,
            main_stream_bytes_remaining: 0,
            sub_stream_buff: [Vec::new(), Vec::new(), Vec::new()],
            sub_stream_size: [0; 3],
            sub_stream_bytes_remaining: [0; 3],
            tmp_stream_buff: Vec::new(),
            tmp_stream_buff_size: 0,
            tmp_stream_bytes_avail: 0,
            tmp_stream_bytes_remaining: 0,
            bcj2_p: [0; 256 + 2],
            bcj2_prev_byte: 0,
            bcj2_range: 0,
            bcj2_code: 0,
            bcj2_out_pos: 0,
            sconvs: SconvCache::new(),
            sconv: None,
            // Until enough data has been read, we cannot tell about any encrypted entries yet.
            has_encrypted_entries: ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
            pending_entry_encrypted: false,
            in_read_header: false,
            enomem: false,
        }
    }

    fn conv_from_charset(
        &mut self,
        ar: &mut ArchiveRead,
        charset: &str,
        best_effort: bool,
    ) -> Option<Arc<StringConv>> {
        match self.sconvs.from_charset(charset, best_effort) {
            Ok(sc) => Some(sc),
            Err(e) => {
                ar.set_error(e.errno, e.message);
                None
            }
        }
    }
}

// ----------------------------------------------------------------------------------------------
// SFX scanning
// ----------------------------------------------------------------------------------------------

/// C: check_7zip_header_in_sfx
fn check_7zip_header_in_sfx(p: &[u8]) -> usize {
    match p[5] {
        0x1C => {
            if p[..6] != SIGNATURE {
                return 6;
            }
            // Test the CRC because its extraction code has 7-Zip Magic Code, so we should do this
            // in order not to make a mis-detection.
            if crc32(0, &p[12..32]) != archive_le32dec(&p[8..]) {
                return 6;
            }
            // Hit the header!
            0
        }
        0x37 => 5,
        0x7A => 4,
        0xBC => 3,
        0xAF => 2,
        0x27 => 1,
        _ => 6,
    }
}

/// `__archive_read_ahead` as an owned copy of the first `n` bytes plus the available count.
fn ahead_copy(ar: &mut ArchiveRead, n: usize) -> Option<(Vec<u8>, isize)> {
    let a = ar.read_ahead(n);
    a.data.map(|d| (d[..n].to_vec(), a.avail))
}

/// C: find_pe_overlay
#[allow(clippy::never_loop, clippy::while_let_loop)]
fn find_pe_overlay(ar: &mut ArchiveRead) -> isize {
    loop {
        // Read Dos header to find e_lfanew
        let (h, mut bytes) = match ahead_copy(ar, PE_DOS_HDR_LEN) {
            Some(x) => x,
            None => break,
        };
        if h[0] != b'M' || h[1] != b'Z' {
            break;
        }
        let mut offset = archive_le32dec(&h[PE_DOS_HDR_ELFANEW_OFFSET..]) as isize;

        // Read COFF header to find opt header size and sec cnt
        if bytes < offset + PE_COFF_HDR_LEN {
            let need = (offset + PE_COFF_HDR_LEN) as usize;
            let a = ar.read_ahead(need);
            bytes = a.avail;
            match a.data {
                Some(d) if d[offset as usize] == b'P' && d[offset as usize + 1] == b'E' => {}
                _ => break,
            }
        }
        let coff = {
            let need = (offset + PE_COFF_HDR_LEN) as usize;
            let a = ar.read_ahead(need);
            match a.data {
                Some(d) => d[offset as usize..need].to_vec(),
                None => break,
            }
        };
        let mut sec_cnt = archive_le16dec(&coff[PE_COFF_HDR_SEC_CNT_OFFSET as usize..]) as isize;
        let opt_hdr_sz = archive_le16dec(&coff[PE_COFF_HDR_OPT_SZ_OFFSET as usize..]) as isize;

        // Skip optional header
        if opt_hdr_sz != 0 {
            offset += PE_COFF_HDR_LEN + opt_hdr_sz;
        } else {
            break;
        }

        // Traverse sec table to find max raw offset (i.e., overlay)
        let need = (offset + sec_cnt * PE_SEC_HDR_LEN) as usize;
        if bytes < offset + sec_cnt * PE_SEC_HDR_LEN {
            if ar.read_ahead(need).data.is_none() {
                break;
            }
        }
        let tbl = {
            let a = ar.read_ahead(need);
            match a.data {
                Some(d) => d[offset as usize..need].to_vec(),
                None => break,
            }
        };
        let mut max_offset = offset;
        let mut p = 0usize;
        while sec_cnt > 0 {
            let sec_end = archive_le32dec(&tbl[p + PE_SEC_HDR_RAW_SZ_OFFSET as usize..]) as isize
                + archive_le32dec(&tbl[p + PE_SEC_HDR_RAW_ADDR_OFFSET as usize..]) as isize;
            if sec_end > max_offset {
                max_offset = sec_end;
            }
            p += PE_SEC_HDR_LEN as usize;
            sec_cnt -= 1;
        }
        return max_offset;
    }
    // If encounter any weirdness, revert to old brute-force style search
    SFX_MIN_ADDR
}

/// C: find_elf_data_sec
#[allow(clippy::never_loop, clippy::while_let_loop)]
fn find_elf_data_sec(ar: &mut ArchiveRead) -> isize {
    let mut min_addr: isize = SFX_MIN_ADDR;
    loop {
        // Read Elf header to find bitness & endianness
        // The C reads up to offset 0x3F inclusive (e_shstrndx), one byte past the 0x3f it asked
        // for; take whatever the window holds (zero padded).
        let h = {
            let a = ar.read_ahead(ELF_HDR_MIN_LEN);
            match a.data {
                Some(d) => {
                    let mut v = d[..d.len().min(0x80)].to_vec();
                    v.resize(0x80, 0);
                    v
                }
                None => break,
            }
        };
        if h[..4] != *b"\x7F\x45LF" {
            break;
        }
        let format_64 = h[ELF_HDR_EI_CLASS_OFFSET] == 0x2;
        let big_endian = h[ELF_HDR_EI_DATA_OFFSET] == 0x2;
        let dec16 = |p: &[u8]| -> u16 {
            if big_endian {
                archive_be16dec(p)
            } else {
                archive_le16dec(p)
            }
        };
        let dec32 = |p: &[u8]| -> u32 {
            if big_endian {
                archive_be32dec(p)
            } else {
                archive_le32dec(p)
            }
        };
        let dec64 = |p: &[u8]| -> u64 {
            if big_endian {
                archive_be64dec(p)
            } else {
                archive_le64dec(p)
            }
        };

        // Read section header table info
        let e_shoff: u64;
        let e_shentsize: u16;
        let mut e_shnum: u16;
        let e_shstrndx: u16;
        if format_64 {
            e_shoff = dec64(&h[0x28..]);
            e_shentsize = dec16(&h[0x3A..]);
            e_shnum = dec16(&h[0x3C..]);
            e_shstrndx = dec16(&h[0x3E..]);
            if e_shnum < e_shstrndx || e_shentsize < 0x28 {
                break;
            }
        } else {
            e_shoff = dec32(&h[0x20..]) as u64;
            e_shentsize = dec16(&h[0x2E..]);
            e_shnum = dec16(&h[0x30..]);
            e_shstrndx = dec16(&h[0x32..]);
            if e_shnum < e_shstrndx || e_shentsize < 0x18 {
                break;
            }
        }

        // Reading the section table to find strtab section
        if ar.read_seek(e_shoff as i64, 0) < 0 {
            break;
        }
        let request: usize = if format_64 {
            (e_shnum as usize) * (e_shentsize as usize) + 0x28
        } else {
            (e_shnum as usize) * (e_shentsize as usize) + 0x18
        };
        let (strtab_offset, strtab_size): (u64, u64) = {
            let a = ar.read_ahead(request);
            let h = match a.data {
                Some(d) => d,
                None => break,
            };
            let base = (e_shstrndx as usize) * (e_shentsize as usize);
            if format_64 {
                (dec64(&h[base + 0x18..]), dec64(&h[base + 0x20..]))
            } else {
                (
                    dec32(&h[base + 0x10..]) as u64,
                    dec32(&h[base + 0x14..]) as u64,
                )
            }
        };
        if strtab_size < 6 || strtab_size > usize::MAX as u64 {
            break;
        }

        // Read the STRTAB section to find the .data offset
        if ar.read_seek(strtab_offset as i64, 0) < 0 {
            break;
        }
        let mut data_sym_offset: isize = -1;
        {
            let a = ar.read_ahead(strtab_size as usize);
            let h = match a.data {
                Some(d) => d,
                None => break,
            };
            let mut offset = 0usize;
            while offset < (strtab_size as usize) - 6 {
                if h[offset..offset + 6] == *b".data\0" {
                    data_sym_offset = offset as isize;
                    break;
                }
                offset += 1;
            }
        }
        if data_sym_offset == -1 {
            break;
        }

        // Find the section with the .data name
        if ar.read_seek(e_shoff as i64, 0) < 0 {
            break;
        }
        let a = ar.read_ahead((e_shnum as usize) * (e_shentsize as usize));
        let h = match a.data {
            Some(d) => d,
            None => break,
        };
        let mut sec_tbl_offset = 0usize;
        while e_shnum > 0 {
            let name_offset = dec32(&h[sec_tbl_offset..]) as isize;
            if name_offset == data_sym_offset {
                min_addr = if format_64 {
                    dec64(&h[sec_tbl_offset + 0x18..]) as isize
                } else {
                    dec32(&h[sec_tbl_offset + 0x10..]) as isize
                };
                break;
            }
            sec_tbl_offset += e_shentsize as usize;
            e_shnum -= 1;
        }
        break;
    }
    ar.read_seek(0, 0);
    min_addr
}

impl SevenZip {
    /// C: skip_sfx
    fn skip_sfx(&mut self, ar: &mut ArchiveRead, min_addr: isize) -> Status {
        if ar.read_seek(min_addr as i64, 0) < 0 {
            return Status::Fatal;
        }
        let mut offset: usize = 0;
        let mut window: isize = 1;
        while (offset as isize) + window <= SFX_MAX_ADDR - SFX_MIN_ADDR {
            let skip: usize;
            let mut found = false;
            {
                let a = ar.read_ahead(window as usize);
                let h = match a.data {
                    Some(h) => h,
                    None => {
                        // Remaining bytes are less than window.
                        window >>= 1;
                        if window < 0x40 {
                            return Self::skip_sfx_fatal(ar);
                        }
                        continue;
                    }
                };
                let bytes = a.avail;
                if bytes < 6 {
                    // This case might happen when window == 1.
                    window = 4096;
                    continue;
                }
                let q = bytes as usize;
                let mut p = 0usize;
                // Scan ahead until we find something that looks like the 7-Zip header.
                while p + 32 < q {
                    let step = check_7zip_header_in_sfx(&h[p..]);
                    if step == 0 {
                        found = true;
                        break;
                    }
                    p += step;
                }
                skip = p;
            }
            if found {
                ar.read_consume(skip as i64);
                self.seek_base = (min_addr as u64)
                    .wrapping_add(offset as u64)
                    .wrapping_add(skip as u64);
                return Status::Ok;
            }
            ar.read_consume(skip as i64);
            offset += skip;
            if window == 1 {
                window = 4096;
            }
        }
        Self::skip_sfx_fatal(ar)
    }

    fn skip_sfx_fatal(ar: &mut ArchiveRead) -> Status {
        archive_set_error!(
            ar,
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Couldn't find out 7-Zip header"
        );
        Status::Fatal
    }
}

// ----------------------------------------------------------------------------------------------
// Format callbacks
// ----------------------------------------------------------------------------------------------

impl FormatReader for SevenZip {
    // C: archive_read_format_7zip_bid
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        // If someone has already bid more than 32, then avoid trashing the look-ahead buffers
        // with a seek.
        if best_bid > 32 {
            return -1;
        }
        let p = match ahead_copy(ar, 6) {
            Some((p, _)) => p,
            None => return 0,
        };
        // If first six bytes are the 7-Zip signature, return the bid right now.
        if p[..] == SIGNATURE {
            return 48;
        }
        // It may a 7-Zip SFX archive file. If first two bytes are 'M' and 'Z' available on Windows
        // or first four bytes are "\x7F\x45LF" available on posix like system, seek the 7-Zip
        // signature.
        if (p[0] == b'M' && p[1] == b'Z') || p[..4] == *b"\x7F\x45LF" {
            let min_addr: isize = if p[0] == b'M' {
                find_pe_overlay(ar)
            } else {
                find_elf_data_sec(ar)
            };
            let mut offset = min_addr;
            let mut window: isize = 4096;
            while offset + window <= (min_addr + SFX_MAX_OFFSET) {
                let (step_found, new_offset, retry_smaller): (bool, isize, bool);
                {
                    let a = ar.read_ahead((offset + window) as usize);
                    match a.data {
                        None => {
                            // Remaining bytes are less than window.
                            step_found = false;
                            new_offset = offset;
                            retry_smaller = true;
                        }
                        Some(buff) => {
                            let bytes_avail = a.avail;
                            let mut p = offset;
                            let mut found = false;
                            while p + 32 < bytes_avail {
                                let step = check_7zip_header_in_sfx(&buff[p as usize..]);
                                if step == 0 {
                                    found = true;
                                    break;
                                }
                                p += step as isize;
                            }
                            step_found = found;
                            new_offset = p;
                            retry_smaller = false;
                        }
                    }
                }
                if retry_smaller {
                    window >>= 1;
                    if window < 0x40 {
                        return 0;
                    }
                    continue;
                }
                if step_found {
                    return 48;
                }
                offset = new_offset;
            }
        }
        0
    }

    // C: archive_read_format_7zip_read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        self.pending_entry_encrypted = false;
        self.in_read_header = true;
        let r = self.read_header_inner(ar, entry);
        self.in_read_header = false;
        if self.pending_entry_encrypted {
            self.pending_entry_encrypted = false;
            entry.set_is_metadata_encrypted(true);
            entry.set_is_data_encrypted(true);
        }
        r
    }

    // C: archive_read_format_7zip_read_data
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        let mut ret = Status::Ok;

        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        if self.pack_stream_bytes_unconsumed != 0 {
            self.read_consume(ar);
        }

        block.offset = self.entry_offset;
        block.data.clear();
        // If we hit end-of-entry last time, clean up and return ARCHIVE_EOF this time.
        if self.end_of_entry {
            return Status::Eof;
        }

        let mut bytes_to_read: usize = 16 * 1024 * 1024; // Don't try to read more than 16 MB at a time
        if (bytes_to_read as u64) > self.entry_bytes_remaining {
            bytes_to_read = self.entry_bytes_remaining as usize;
        }
        let mut buf: Vec<u8> = Vec::new();
        let bytes = self.read_stream(ar, bytes_to_read, 0, &mut buf);
        if bytes < 0 {
            return status_of(bytes as i64);
        }
        if bytes == 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
            return Status::Fatal;
        }
        let bytes = bytes as usize;
        buf.truncate(bytes);
        self.entry_bytes_remaining = self.entry_bytes_remaining.wrapping_sub(bytes as u64);
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }

        // Update checksum
        let cur = self
            .entries
            .as_ref()
            .and_then(|e| e.get(self.entry))
            .cloned()
            .unwrap_or_default();
        if (cur.flg & CRC32_IS_SET) != 0 && bytes != 0 {
            self.entry_crc32 = crc32(self.entry_crc32, &buf);
        }

        // If we hit the end, swallow any end-of-data marker.
        if self.end_of_entry {
            // Check computed CRC against file contents.
            let want = self
                .si
                .ss
                .digests
                .get(cur.ss_index as usize)
                .copied()
                .unwrap_or(0);
            if (cur.flg & CRC32_IS_SET) != 0 && want != self.entry_crc32 {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "7-Zip bad CRC: 0x{:x} should be 0x{:x}",
                    self.entry_crc32,
                    want
                );
                ret = Status::Warn;
            }
        }

        block.offset = self.entry_offset;
        self.entry_offset += bytes as i64;
        block.data = buf;
        ret
    }

    // C: archive_read_format_7zip_read_data_skip
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.pack_stream_bytes_unconsumed != 0 {
            self.read_consume(ar);
        }

        // If we've already read to end of data, we're done.
        if self.end_of_entry {
            return Status::Ok;
        }

        // If the length is at the beginning, we can skip the compressed data much more quickly.
        let bytes_skipped = self.skip_stream(ar, self.entry_bytes_remaining as usize);
        if bytes_skipped < 0 {
            return Status::Fatal;
        }
        self.entry_bytes_remaining = 0;

        // This entry is finished and done.
        self.end_of_entry = true;
        Status::Ok
    }

    // C: archive_read_format_7zip_cleanup
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.si = StreamInfo::default();
        self.entries = None;
        self.entry_names = Vec::new();
        self.free_decompression();
        self.uncompressed_buffer = Vec::new();
        self.sub_stream_buff = [Vec::new(), Vec::new(), Vec::new()];
        self.tmp_stream_buff = Vec::new();
        Status::Ok
    }

    // C: archive_read_support_format_7zip_capabilities
    fn format_capabilities(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA | ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA
    }

    // C: archive_read_format_7zip_has_encrypted_entries
    fn has_encrypted_entries(&mut self, _ar: &mut ArchiveRead) -> i32 {
        self.has_encrypted_entries
    }
}

impl SevenZip {
    /// C: `archive_entry_set_is_{metadata,data}_encrypted(a->entry, 1)`. During `read_header`
    /// the archive's own entry is the one passed in, so the flags are parked and applied there.
    fn mark_archive_entry_encrypted(&mut self, ar: &mut ArchiveRead) {
        if self.in_read_header {
            self.pending_entry_encrypted = true;
            return;
        }
        if let Some(e) = ar.entry.as_mut() {
            e.set_is_metadata_encrypted(true);
            e.set_is_data_encrypted(true);
        }
    }

    fn read_header_inner(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut ret = Status::Ok;

        // It should be sufficient to call archive_read_next_header() for a reader to determine if
        // an entry is encrypted or not.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        ar.archive.archive_format = ARCHIVE_FORMAT_7ZIP;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("7-Zip"));
        }

        if self.entries.is_none() {
            let mut header = HeaderInfo::default();
            let r = self.slurp_central_directory(ar, entry, &mut header);
            if r != Status::Ok {
                return r;
            }
            self.entries_remaining = self.num_files as usize;
            self.entry = 0;
        } else {
            self.entry = self.entry.wrapping_add(1);
        }
        let entries_len = self.entries.as_ref().map_or(0, |e| e.len());
        if self.entries_remaining == 0 || self.entries.is_none() || self.entry >= entries_len {
            return Status::Eof;
        }
        self.entries_remaining -= 1;

        self.entry_offset = 0;
        self.end_of_entry = false;
        self.entry_crc32 = crc32(0, &[]);

        // Setup a string conversion for a filename.
        if self.sconv.is_none() {
            self.sconv = self.conv_from_charset(ar, "UTF-16LE", true);
            if self.sconv.is_none() {
                return Status::Fatal;
            }
        }

        // Figure out if the entry is encrypted by looking at the folder that is associated to the
        // current 7zip entry.
        let zip_entry = self.entries.as_ref().unwrap()[self.entry].clone();
        if (zip_entry.folder_index as u64) < self.si.ci.num_folders {
            if let Some(folder) = self.si.ci.folders.get(zip_entry.folder_index as usize) {
                for c in folder.coders.iter().take(folder.num_coders as usize) {
                    match c.codec {
                        Z_CRYPTO_MAIN_ZIP | Z_CRYPTO_RAR_29 | Z_CRYPTO_AES_256_SHA_256 => {
                            entry.set_is_data_encrypted(true);
                            self.has_encrypted_entries = 1;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Now that we've checked for encryption, if there were still no encrypted entries found
        // we can say for sure that there are none.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        let sconv = self.sconv.clone().unwrap();
        {
            let name: Option<&[u8]> = zip_entry
                .name_off
                .map(|o| &self.entry_names[o..o + zip_entry.name_len]);
            if entry.copy_pathname_l(name, Some(&sconv)) != 0 {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Pathname cannot be converted from {} to current locale.",
                    sconv.charset_name()
                );
                ret = Status::Warn;
            }
        }

        // Populate some additional entry fields:
        entry.set_mode(zip_entry.mode);
        if zip_entry.flg & MTIME_IS_SET != 0 {
            entry.set_mtime(zip_entry.mtime, zip_entry.mtime_ns as i64);
        }
        if zip_entry.flg & CTIME_IS_SET != 0 {
            entry.set_ctime(zip_entry.ctime, zip_entry.ctime_ns as i64);
        }
        if zip_entry.flg & ATIME_IS_SET != 0 {
            entry.set_atime(zip_entry.atime, zip_entry.atime_ns as i64);
        }
        if zip_entry.ss_index != u32::MAX {
            self.entry_bytes_remaining = self
                .si
                .ss
                .unpack_sizes
                .get(zip_entry.ss_index as usize)
                .copied()
                .unwrap_or(0);
            entry.set_size(self.entry_bytes_remaining as i64);
        } else {
            self.entry_bytes_remaining = 0;
            entry.set_size(0);
        }

        // These attributes are supported by the windows implementation of archive_write_disk.
        let supported_attrs =
            FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        if zip_entry.attr & supported_attrs != 0 {
            let mut text = String::new();
            if zip_entry.attr & FILE_ATTRIBUTE_READONLY != 0 {
                text.push_str(",rdonly");
            }
            if zip_entry.attr & FILE_ATTRIBUTE_HIDDEN != 0 {
                text.push_str(",hidden");
            }
            if zip_entry.attr & FILE_ATTRIBUTE_SYSTEM != 0 {
                text.push_str(",system");
            }
            if !text.is_empty() {
                entry.copy_fflags_text(&text.as_bytes()[1..]);
            }
        }

        // If there's no body, force read_data() to return EOF immediately.
        if self.entry_bytes_remaining < 1 {
            self.end_of_entry = true;
        }

        if zip_entry.mode & AE_IFMT == AE_IFLNK {
            let mut symname: Vec<u8> = Vec::new();

            // Symbolic-name is recorded as its contents. We have to read the contents at this time.
            while self.entry_bytes_remaining > 0 {
                let mut block = DataBlock::default();
                let r = self.read_data(ar, &mut block);
                if r < Status::Warn {
                    return r;
                }
                symname.extend_from_slice(&block.data);
            }
            if symname.is_empty() {
                // If there is no symname, handle it as a regular file.
                let e = &mut self.entries.as_mut().unwrap()[self.entry];
                e.mode &= !AE_IFMT;
                e.mode |= AE_IFREG;
                entry.set_mode(e.mode);
            } else {
                // Symbolic links are embedded as UTF-8 strings
                let utf8_conv = match self.conv_from_charset(ar, "UTF-8", true) {
                    Some(c) => c,
                    None => return Status::Fatal,
                };
                entry.copy_symlink_l(Some(&symname), Some(&utf8_conv));
            }
            entry.set_size(0);
        }

        // Set up a more descriptive format name.
        ar.archive.archive_format_name = Some(Cow::Borrowed("7-Zip"));

        ret
    }

    // C: read_consume
    fn read_consume(&mut self, ar: &mut ArchiveRead) {
        if self.pack_stream_bytes_unconsumed != 0 {
            ar.read_consume(self.pack_stream_bytes_unconsumed as i64);
            self.stream_offset += self.pack_stream_bytes_unconsumed as i64;
            self.pack_stream_bytes_unconsumed = 0;
        }
    }

    // C: free_decompression
    fn free_decompression(&mut self) {
        if self.lzstream_valid {
            self.lzstream.end();
            self.lzstream_valid = false;
        }
        self.bzstream = None;
        self.stream = None;
        self.zstd = None;
        self.ppmd7 = None;
    }
}

// ----------------------------------------------------------------------------------------------
// LZMA error text
// ----------------------------------------------------------------------------------------------

/// C: set_error (liblzma)
fn lzma_set_error(ar: &mut ArchiveRead, ret: Ret) {
    match ret {
        Ret::StreamEnd | Ret::Ok => {}
        Ret::MemError => {
            archive_set_error!(ar, ENOMEM, "Lzma library error: Cannot allocate memory")
        }
        Ret::MemlimitError => archive_set_error!(ar, ENOMEM, "Lzma library error: Out of memory"),
        Ret::FormatError => archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Lzma library error: format not recognized"
        ),
        Ret::OptionsError => archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Lzma library error: Invalid options"
        ),
        Ret::DataError => archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Lzma library error: Corrupted input data"
        ),
        Ret::BufError => archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Lzma library error:  No progress is possible"
        ),
        _ => archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Lzma decompression failed:  Unknown error"
        ),
    }
}

/// C: decode_codec_id
fn decode_codec_id(codec_id: &[u8]) -> u64 {
    let mut id: u64 = 0;
    for &b in codec_id {
        id <<= 8;
        id = id.wrapping_add(b as u64);
    }
    id
}

// ----------------------------------------------------------------------------------------------
// Decompression setup
// ----------------------------------------------------------------------------------------------

impl SevenZip {
    // C: init_decompression
    fn init_decompression(
        &mut self,
        ar: &mut ArchiveRead,
        coder1: &Coder,
        coder2: Option<&Coder>,
    ) -> Status {
        self.codec = coder1.codec;
        self.codec2 = u64::MAX;

        match self.codec {
            Z_COPY | Z_BZ2 | Z_DEFLATE | Z_ZSTD | Z_PPMD => {
                if let Some(c2) = coder2 {
                    if c2.codec != Z_X86
                        && c2.codec != Z_X86_BCJ2
                        && c2.codec != Z_ARM
                        && c2.codec != Z_ARM64
                        && c2.codec != Z_POWERPC
                        && c2.codec != Z_SPARC
                    {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_MISC,
                            "Unsupported filter {:x} for {:x}",
                            c2.codec,
                            coder1.codec
                        );
                        return Status::Failed;
                    }
                    self.codec2 = c2.codec;
                    self.bcj_state = 0;
                    if c2.codec == Z_X86 {
                        self.x86_init();
                    } else if c2.codec == Z_ARM {
                        self.arm_init();
                    }
                }
            }
            _ => {}
        }

        match self.codec {
            Z_COPY => {}
            Z_LZMA | Z_LZMA2 => {
                let mut filters: Vec<Filter> = Vec::new();
                if self.lzstream_valid {
                    self.lzstream.end();
                    self.lzstream_valid = false;
                }
                // NOTE: liblzma incompletely handles BCJ+LZMA made by 7-Zip (no EOPM), so we use
                // our own converting program for BCJ+LZMA.
                if let Some(c2) = coder2 {
                    self.codec2 = c2.codec;
                    let none = FilterOptions::None;
                    match self.codec2 {
                        Z_X86 => {
                            if self.codec == Z_LZMA2 {
                                filters.push(Filter {
                                    id: LZMA_FILTER_X86,
                                    options: none,
                                });
                            } else {
                                // Use our filter.
                                self.x86_init();
                            }
                        }
                        Z_X86_BCJ2 => {
                            // Use our filter.
                            self.bcj_state = 0;
                        }
                        Z_DELTA => {
                            if c2.properties_size != 1 {
                                archive_set_error!(
                                    ar,
                                    ARCHIVE_ERRNO_MISC,
                                    "Invalid Delta parameter"
                                );
                                return Status::Failed;
                            }
                            filters.push(Filter {
                                id: LZMA_FILTER_DELTA,
                                options: FilterOptions::Delta(DeltaOptions {
                                    delta_type: 0,
                                    dist: c2.properties[0] as u32 + 1,
                                }),
                            });
                        }
                        // Following filters have not been tested yet.
                        Z_POWERPC => filters.push(Filter {
                            id: LZMA_FILTER_POWERPC,
                            options: none,
                        }),
                        Z_IA64 => filters.push(Filter {
                            id: LZMA_FILTER_IA64,
                            options: none,
                        }),
                        Z_ARM => filters.push(Filter {
                            id: LZMA_FILTER_ARM,
                            options: none,
                        }),
                        Z_ARMTHUMB => filters.push(Filter {
                            id: LZMA_FILTER_ARMTHUMB,
                            options: none,
                        }),
                        Z_ARM64 => filters.push(Filter {
                            id: LZMA_FILTER_ARM64,
                            options: none,
                        }),
                        // DEVIATION: LZMA_FILTER_RISCV does not exist in liblzma 5.4.5 (the oracle
                        // build), so Z_RISCV falls to "Unexpected codec ID" like a C built without
                        // LZMA_FILTER_RISCV.
                        Z_SPARC => filters.push(Filter {
                            id: LZMA_FILTER_SPARC,
                            options: none,
                        }),
                        _ => {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Unexpected codec ID: {:x}",
                                self.codec2
                            );
                            return Status::Failed;
                        }
                    }
                }

                let id = if self.codec == Z_LZMA2 {
                    LZMA_FILTER_LZMA2
                } else {
                    LZMA_FILTER_LZMA1
                };
                let props_len = (coder1.properties_size as usize).min(coder1.properties.len());
                let f = match rs_lzma::dec::api::lzma_properties_decode(
                    id,
                    &coder1.properties[..props_len],
                ) {
                    Ok(f) => f,
                    Err(r) => {
                        lzma_set_error(ar, r);
                        return Status::Failed;
                    }
                };
                filters.push(f);

                let r = self.lzstream.raw_decoder(&filters);
                if r != Ret::Ok {
                    lzma_set_error(ar, r);
                    return Status::Failed;
                }
                self.lzstream_valid = true;
                self.lzstream.total_in = 0;
                self.lzstream.total_out = 0;
            }
            Z_BZ2 => {
                self.bzstream = None;
                self.bzstream = Some(rs_bzip2::Decompressor::new(false));
            }
            Z_ZSTD => {
                self.zstd = Some(Box::new(rs_zstd::dec::ctx::DCtx::new()));
            }
            Z_DEFLATE => {
                let ok = match self.stream.as_mut() {
                    Some(s) => s.reset() == rs_zlib::Z_OK,
                    None => match rs_zlib::Inflater::new(-15) {
                        Ok(s) => {
                            self.stream = Some(s);
                            true
                        }
                        Err(_) => false,
                    },
                };
                if !ok {
                    archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Couldn't initialize zlib stream.");
                    return Status::Failed;
                }
            }
            Z_PPMD => {
                self.ppmd7 = None;
                if coder1.properties_size < 5 || coder1.properties.len() < 5 {
                    archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Malformed PPMd parameter");
                    return Status::Failed;
                }
                let order = coder1.properties[0] as u32;
                let msize = archive_le32dec(&coder1.properties[1..]);
                if order < PPMD7_MIN_ORDER
                    || order > PPMD7_MAX_ORDER
                    || msize < PPMD7_MIN_MEM_SIZE
                    || msize > PPMD7_MAX_MEM_SIZE
                {
                    archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Malformed PPMd parameter");
                    return Status::Failed;
                }
                let mut m = Ppmd7::new();
                if !m.alloc(msize) {
                    archive_set_error!(ar, ENOMEM, "Coludn't allocate memory for PPMd");
                    return Status::Fatal;
                }
                m.init(order);
                self.ppmd7 = Some(m);
                self.ppmd7_stat = 0;
                self.rd_range = 0;
                self.rd_code = 0;
                self.rd_low = 0;
                self.rd_bottom = 0;
                self.pp_total_in_state = 0;
                self.pp_total_out = 0;
            }
            Z_X86 | Z_X86_BCJ2 | Z_POWERPC | Z_IA64 | Z_ARM | Z_ARMTHUMB | Z_ARM64 | Z_RISCV
            | Z_SPARC | Z_DELTA => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "Unexpected codec ID: {:x}",
                    self.codec
                );
                return Status::Failed;
            }
            Z_CRYPTO_MAIN_ZIP | Z_CRYPTO_RAR_29 | Z_CRYPTO_AES_256_SHA_256 => {
                self.mark_archive_entry_encrypted(ar);
                self.has_encrypted_entries = 1;
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "Crypto codec not supported yet (ID: 0x{:x})",
                    self.codec
                );
                return Status::Failed;
            }
            _ => {
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Unknown codec ID: {:x}", self.codec);
                return Status::Failed;
            }
        }
        Status::Ok
    }
}

// ----------------------------------------------------------------------------------------------
// decompress
// ----------------------------------------------------------------------------------------------

impl SevenZip {
    /// C: decompress. `buff` is the output area (`*outbytes` bytes of it are usable) and the input
    /// is the first `*used` bytes of the read-ahead window.
    fn decompress(
        &mut self,
        ar: &mut ArchiveRead,
        buff: &mut [u8],
        outbytes: &mut usize,
        used: &mut usize,
    ) -> Status {
        let o_avail_in = *used;
        let o_avail_out = *outbytes;
        let mut t_avail_in = o_avail_in;
        let mut t_avail_out = o_avail_out;
        let mut t_out_off: usize = 0;
        let mut ret = Status::Ok;

        if self.codec != Z_LZMA2 && self.codec2 == Z_X86 {
            // Do not copy out the BCJ remaining bytes when the output buffer size is less than
            // five bytes.
            if o_avail_in != 0 && t_avail_out < 5 && self.odd_bcj_size != 0 {
                *used = 0;
                *outbytes = 0;
                return ret;
            }
            let mut i = 0;
            while self.odd_bcj_size > 0 && t_avail_out != 0 {
                buff[t_out_off] = self.odd_bcj[i];
                t_out_off += 1;
                t_avail_out -= 1;
                self.odd_bcj_size -= 1;
                i += 1;
            }
            if o_avail_in == 0 || t_avail_out == 0 {
                *used = o_avail_in - t_avail_in;
                *outbytes = o_avail_out - t_avail_out;
                if o_avail_in == 0 {
                    ret = Status::Eof;
                }
                return ret;
            }
        }

        let mut bcj2_out_off = t_out_off;
        let mut bcj2_avail_out = t_avail_out;
        let mut tmp_buf: Vec<u8> = Vec::new();
        if self.codec2 == Z_X86_BCJ2 {
            // Decode a remaining decompressed main stream for BCJ2.
            if self.tmp_stream_bytes_remaining != 0 {
                let remaining = self.tmp_stream_bytes_remaining;
                let tmp = std::mem::take(&mut self.tmp_stream_buff);
                let bytes = self.bcj2_decode(&tmp, &mut buff[t_out_off..t_out_off + t_avail_out]);
                self.tmp_stream_buff = tmp;
                if bytes < 0 {
                    archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "BCJ2 conversion Failed");
                    return Status::Failed;
                }
                let bytes = bytes as usize;
                self.main_stream_bytes_remaining = self
                    .main_stream_bytes_remaining
                    .wrapping_sub(remaining - self.tmp_stream_bytes_remaining);
                t_avail_out -= bytes;
                if o_avail_in == 0 || t_avail_out == 0 {
                    *used = 0;
                    *outbytes = o_avail_out - t_avail_out;
                    if o_avail_in == 0 && self.tmp_stream_bytes_remaining != 0 {
                        ret = Status::Eof;
                    }
                    return ret;
                }
                t_out_off += bytes;
                bcj2_out_off = t_out_off;
                bcj2_avail_out = t_avail_out;
            }
            tmp_buf = std::mem::take(&mut self.tmp_stream_buff);
            t_avail_out = self.tmp_stream_buff_size;
        }

        // Run the codec. `target` is where the codec writes (the BCJ2 temporary buffer or `buff`).
        let codec = self.codec;
        let ppmd_flush = self.folder_outbytes_remaining;
        let res: Codec = {
            let target: &mut [u8] = if self.codec2 == Z_X86_BCJ2 {
                let n = t_avail_out.min(tmp_buf.len());
                &mut tmp_buf[..n]
            } else {
                &mut buff[t_out_off..t_out_off + t_avail_out]
            };
            self.run_codec(ar, codec, target, t_avail_in, t_avail_out, ppmd_flush)
        };
        let eof;
        match res {
            Codec::Fail(errno, msg) => {
                if self.codec2 == Z_X86_BCJ2 {
                    self.tmp_stream_buff = tmp_buf;
                }
                if !msg.is_empty() {
                    ar.set_error(errno, msg);
                }
                return Status::Failed;
            }
            Codec::Done {
                t_avail_in: i,
                t_avail_out: o,
                eof: e,
            } => {
                t_avail_in = i;
                t_avail_out = o;
                eof = e;
            }
        }
        if eof {
            ret = Status::Eof;
        }
        if ret != Status::Ok && ret != Status::Eof {
            if self.codec2 == Z_X86_BCJ2 {
                self.tmp_stream_buff = tmp_buf;
            }
            return ret;
        }

        *used = o_avail_in.wrapping_sub(t_avail_in);
        *outbytes = o_avail_out.wrapping_sub(t_avail_out);

        // Decode BCJ.
        if self.codec != Z_LZMA2 {
            let ob = *outbytes;
            if self.codec2 == Z_X86 {
                let l = self.x86_convert(&mut buff[..ob]);
                self.odd_bcj_size = ob - l;
                if self.odd_bcj_size > 0
                    && self.odd_bcj_size <= 4
                    && o_avail_in != 0
                    && ret != Status::Eof
                {
                    let n = self.odd_bcj_size;
                    self.odd_bcj[..n].copy_from_slice(&buff[l..l + n]);
                    *outbytes = l;
                } else {
                    self.odd_bcj_size = 0;
                }
            } else if self.codec2 == Z_ARM {
                *outbytes = self.arm_convert(&mut buff[..ob]);
            } else if self.codec2 == Z_ARM64 {
                *outbytes = self.arm64_convert(&mut buff[..ob]);
            } else if self.codec2 == Z_SPARC {
                *outbytes = self.sparc_convert(&mut buff[..ob]);
            } else if self.codec2 == Z_POWERPC {
                *outbytes = self.powerpc_convert(&mut buff[..ob]);
            }
        }

        // Decode BCJ2 with a decompressed main stream.
        if self.codec2 == Z_X86_BCJ2 {
            self.tmp_stream_bytes_avail = self.tmp_stream_buff_size - t_avail_out;
            if self.tmp_stream_bytes_avail > self.main_stream_bytes_remaining {
                self.tmp_stream_bytes_avail = self.main_stream_bytes_remaining;
            }
            self.tmp_stream_bytes_remaining = self.tmp_stream_bytes_avail;
            let bytes = self.bcj2_decode(
                &tmp_buf,
                &mut buff[bcj2_out_off..bcj2_out_off + bcj2_avail_out],
            );
            self.tmp_stream_buff = tmp_buf;
            if bytes < 0 {
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "BCJ2 conversion Failed");
                return Status::Failed;
            }
            self.main_stream_bytes_remaining = self
                .main_stream_bytes_remaining
                .wrapping_sub(self.tmp_stream_bytes_avail - self.tmp_stream_bytes_remaining);
            bcj2_avail_out -= bytes as usize;
            *outbytes = o_avail_out - bcj2_avail_out;
        }

        ret
    }

    /// The codec switch of `decompress`. Returns the remaining input/output counts.
    fn run_codec(
        &mut self,
        ar: &mut ArchiveRead,
        codec: u64,
        target: &mut [u8],
        t_avail_in: usize,
        t_avail_out: usize,
        ppmd_flush: u64,
    ) -> Codec {
        if codec == Z_PPMD {
            return self.run_ppmd(ar, target, t_avail_in, t_avail_out, ppmd_flush);
        }
        let a = ar.read_ahead(1);
        let input: &[u8] = match a.data {
            Some(d) if d.len() >= t_avail_in => &d[..t_avail_in],
            Some(d) => d,
            None => &[],
        };
        match codec {
            Z_COPY => {
                let bytes = if t_avail_in > t_avail_out {
                    t_avail_out
                } else {
                    t_avail_in
                };
                target[..bytes].copy_from_slice(&input[..bytes]);
                Codec::Done {
                    t_avail_in: t_avail_in - bytes,
                    t_avail_out: t_avail_out - bytes,
                    eof: t_avail_in == 0,
                }
            }
            Z_LZMA | Z_LZMA2 => {
                let (r, consumed, produced) =
                    self.lzstream
                        .code(Action::Run, input, &mut target[..t_avail_out]);
                let mut eof = false;
                match r {
                    Ret::StreamEnd => {
                        self.lzstream.end();
                        self.lzstream_valid = false;
                        eof = true;
                    }
                    Ret::Ok => {}
                    other => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            format!("Decompression failed({})", other as i32),
                        )
                    }
                }
                Codec::Done {
                    t_avail_in: t_avail_in - consumed,
                    t_avail_out: t_avail_out - produced,
                    eof,
                }
            }
            Z_BZ2 => {
                let bz = match self.bzstream.as_mut() {
                    Some(b) => b,
                    None => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            "bzip decompression failed".to_string(),
                        );
                    }
                };
                let res = bz.decompress(input, &mut target[..t_avail_out]);
                let mut eof = false;
                match res.status {
                    4 => {
                        // BZ_STREAM_END: BZ2_bzDecompressEnd cannot fail here.
                        self.bzstream = None;
                        eof = true;
                    }
                    0 => {}
                    _ => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            "bzip decompression failed".to_string(),
                        )
                    }
                }
                Codec::Done {
                    t_avail_in: t_avail_in - res.consumed,
                    t_avail_out: t_avail_out - res.produced,
                    eof,
                }
            }
            Z_DEFLATE => {
                let st = match self.stream.as_mut() {
                    Some(s) => s,
                    None => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            "File decompression failed (-2)".to_string(),
                        )
                    }
                };
                let (r, consumed, produced) = st.inflate(input, &mut target[..t_avail_out], 0);
                let mut eof = false;
                match r {
                    rs_zlib::Z_STREAM_END => eof = true,
                    rs_zlib::Z_OK => {}
                    other => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            format!("File decompression failed ({})", other),
                        )
                    }
                }
                Codec::Done {
                    t_avail_in: t_avail_in - consumed,
                    t_avail_out: t_avail_out - produced,
                    eof,
                }
            }
            Z_ZSTD => {
                let z = match self.zstd.as_mut() {
                    Some(z) => z,
                    None => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            "Zstd decompression failed".to_string(),
                        )
                    }
                };
                let mut inb = rs_zstd::common::buffer::InBuffer::new(input);
                let mut outb = rs_zstd::common::buffer::OutBuffer::new(&mut target[..t_avail_out]);
                match z.decompress_stream(&mut outb, &mut inb) {
                    Ok(_) => {}
                    Err(e) => {
                        return Codec::Fail(
                            ARCHIVE_ERRNO_MISC,
                            format!("Zstd decompression failed: {}", e.name()),
                        );
                    }
                }
                let (ip, op) = (inb.pos, outb.pos);
                Codec::Done {
                    t_avail_in: t_avail_in - ip,
                    t_avail_out: t_avail_out - op,
                    eof: false,
                }
            }
            _ => Codec::Fail(
                ARCHIVE_ERRNO_MISC,
                "Decompression internal error".to_string(),
            ),
        }
    }

    /// PPMd case of `decompress`.
    fn run_ppmd(
        &mut self,
        ar: &mut ArchiveRead,
        target: &mut [u8],
        t_avail_in: usize,
        t_avail_out: usize,
        flush_in: u64,
    ) -> Codec {
        if self.ppmd7.is_none() || self.ppmd7_stat < 0 || t_avail_out == 0 {
            return Codec::Fail(
                ARCHIVE_ERRNO_MISC,
                "Decompression internal error".to_string(),
            );
        }
        let mut model = self.ppmd7.take().unwrap();
        let mut rd = Ppmd7RangeDec::new_7z(PpmdIn {
            ar,
            avail_in: t_avail_in as i64,
            total_in: self.pp_total_in_state,
            stream_in: 0,
            overconsumed: false,
        });
        rd.range = self.rd_range;
        rd.code = self.rd_code;
        rd.low = self.rd_low;
        rd.bottom = self.rd_bottom;
        // `overconsumed` is only reset at init_decompression (a persistent flag in the C).
        let mut result: Option<Codec> = None;
        let mut avail_out: i64 = t_avail_out as i64;
        let mut out_pos = 0usize;
        if self.ppmd7_stat == 0 {
            if !rd.init() {
                self.ppmd7_stat = -1;
                result = Some(Codec::Fail(
                    ARCHIVE_ERRNO_MISC,
                    "Failed to initialize PPMd range decoder".to_string(),
                ));
            } else if rd.stream.overconsumed {
                self.ppmd7_stat = -1;
                result = Some(Codec::Fail(ARCHIVE_ERRNO_MISC, String::new()));
            } else {
                self.ppmd7_stat = 1;
            }
        }
        if result.is_none() {
            let mut flush_bytes: u64 = if t_avail_in == 0 { flush_in } else { 0 };
            loop {
                let sym = model.decode_symbol(&mut rd);
                if sym < 0 {
                    self.ppmd7_stat = -1;
                    result = Some(Codec::Fail(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to decode PPMd".to_string(),
                    ));
                    break;
                }
                if rd.stream.overconsumed {
                    self.ppmd7_stat = -1;
                    result = Some(Codec::Fail(ARCHIVE_ERRNO_MISC, String::new()));
                    break;
                }
                target[out_pos] = sym as u8;
                out_pos += 1;
                avail_out -= 1;
                self.pp_total_out += 1;
                if flush_bytes != 0 {
                    flush_bytes -= 1;
                }
                if !(avail_out != 0 && (rd.stream.avail_in != 0 || flush_bytes != 0)) {
                    break;
                }
            }
        }
        let avail_in_end = rd.stream.avail_in;
        self.pp_total_in_state = rd.stream.total_in;
        self.rd_range = rd.range;
        self.rd_code = rd.code;
        self.rd_low = rd.low;
        self.rd_bottom = rd.bottom;
        self.ppmd7 = Some(model);
        if let Some(r) = result {
            return r;
        }
        Codec::Done {
            t_avail_in: avail_in_end as usize,
            t_avail_out: avail_out as usize,
            eof: false,
        }
    }
}

// ----------------------------------------------------------------------------------------------
// Header primitives
// ----------------------------------------------------------------------------------------------

impl SevenZip {
    /// C: header_bytes. `want_copy == false` only advances (the bytes still feed the CRC).
    fn header_bytes(
        &mut self,
        ar: &mut ArchiveRead,
        rbytes: usize,
        want_copy: bool,
    ) -> Option<Vec<u8>> {
        if self.header_bytes_remaining < rbytes as u64 {
            return None;
        }
        if self.pack_stream_bytes_unconsumed != 0 {
            self.read_consume(ar);
        }

        if !self.header_is_encoded {
            let a = ar.read_ahead(rbytes);
            let d = a.data?;
            let d = &d[..rbytes];
            self.header_crc32 = crc32(self.header_crc32, d);
            let v = if want_copy { d.to_vec() } else { Vec::new() };
            self.header_bytes_remaining -= rbytes as u64;
            self.pack_stream_bytes_unconsumed = rbytes;
            Some(v)
        } else {
            let mut out: Vec<u8> = Vec::new();
            let bytes = self.read_stream(ar, rbytes, rbytes, &mut out);
            if bytes <= 0 {
                return None;
            }
            self.header_bytes_remaining -= bytes as u64;
            let n = rbytes.min(out.len());
            self.header_crc32 = crc32(self.header_crc32, &out[..n]);
            out.truncate(rbytes);
            Some(if want_copy { out } else { Vec::new() })
        }
    }

    fn hb(&mut self, ar: &mut ArchiveRead, n: usize) -> R<Vec<u8>> {
        self.header_bytes(ar, n, true).ok_or(())
    }

    fn hb_skip(&mut self, ar: &mut ArchiveRead, n: usize) -> R<()> {
        self.header_bytes(ar, n, false).map(|_| ()).ok_or(())
    }

    fn hb1(&mut self, ar: &mut ArchiveRead) -> R<u8> {
        Ok(self.hb(ar, 1)?[0])
    }

    // C: parse_7zip_uint64
    fn parse_uint64(&mut self, ar: &mut ArchiveRead) -> R<u64> {
        let avail = self.hb1(ar)?;
        let mut mask: u8 = 0x80;
        let mut val: u64 = 0;
        for i in 0..8 {
            if avail & mask != 0 {
                let b = self.hb1(ar)?;
                val |= (b as u64) << (8 * i);
                mask >>= 1;
                continue;
            }
            val = val.wrapping_add(((avail & (mask.wrapping_sub(1))) as u64) << (8 * i));
            break;
        }
        Ok(val)
    }

    // C: read_Bools
    fn read_bools(&mut self, ar: &mut ArchiveRead, data: &mut [u8]) -> R<()> {
        let mut mask: u32 = 0;
        let mut avail: u32 = 0;
        for d in data.iter_mut() {
            if mask == 0 {
                avail = self.hb1(ar)? as u32;
                mask = 0x80;
            }
            *d = if avail & mask != 0 { 1 } else { 0 };
            mask >>= 1;
        }
        Ok(())
    }

    // C: read_Digests
    fn read_digests(&mut self, ar: &mut ArchiveRead, num: usize) -> R<Digests> {
        if num == 0 {
            return Err(());
        }
        let mut d = Digests::default();
        d.defineds = zvec::<u8>(num as u64).ok_or(())?;
        // Read Bools.
        let p = self.hb1(ar)?;
        if p == 0 {
            let mut v = std::mem::take(&mut d.defineds);
            self.read_bools(ar, &mut v)?;
            d.defineds = v;
        } else {
            // All are defined
            d.defineds.iter_mut().for_each(|x| *x = 1);
        }
        d.digests = zvec::<u32>(num as u64).ok_or(())?;
        for i in 0..num {
            if d.defineds[i] != 0 {
                let p = self.hb(ar, 4)?;
                d.digests[i] = archive_le32dec(&p);
            }
        }
        Ok(d)
    }

    // C: read_PackInfo
    fn read_pack_info(&mut self, ar: &mut ArchiveRead, pi: &mut PackInfo) -> R<()> {
        *pi = PackInfo::default();

        // Read PackPos.
        pi.pos = self.parse_uint64(ar)?;
        // Read NumPackStreams.
        pi.num_pack_streams = self.parse_uint64(ar)?;
        if pi.num_pack_streams == 0 {
            return Err(());
        }
        if UMAX_ENTRY < pi.num_pack_streams {
            return Err(());
        }

        // Read PackSizes[num]
        let p = self.hb1(ar)?;
        if p == K_END {
            // PackSizes[num] are not present.
            return Ok(());
        }
        if p != K_SIZE {
            return Err(());
        }
        pi.sizes = zvec::<u64>(pi.num_pack_streams).ok_or_else(|| self.enomem = true)?;
        pi.positions = zvec::<u64>(pi.num_pack_streams).ok_or_else(|| self.enomem = true)?;

        for i in 0..pi.num_pack_streams as usize {
            pi.sizes[i] = self.parse_uint64(ar)?;
        }

        // Read PackStreamDigests[num]
        let p = self.hb1(ar)?;
        if p == K_END {
            // PackStreamDigests[num] are not present.
            pi.digest.defineds = zvec::<u8>(pi.num_pack_streams).ok_or(())?;
            pi.digest.digests = zvec::<u32>(pi.num_pack_streams).ok_or(())?;
            return Ok(());
        }

        if p != K_CRC {
            return Err(());
        }

        pi.digest = self.read_digests(ar, pi.num_pack_streams as usize)?;

        // Must be marked by kEnd.
        let p = self.hb1(ar)?;
        if p != K_END {
            return Err(());
        }
        Ok(())
    }

    // C: read_Folder
    fn read_folder(&mut self, ar: &mut ArchiveRead) -> R<Folder> {
        let mut f = Folder::default();
        let mut num_in_streams_total: u64 = 0;
        let mut num_out_streams_total: u64 = 0;

        // Read NumCoders.
        f.num_coders = self.parse_uint64(ar)?;
        if f.num_coders > 4 {
            // Too many coders.
            return Err(());
        }

        f.coders = vec![Coder::default(); f.num_coders as usize];
        for i in 0..f.num_coders as usize {
            let p = self.hb1(ar)?;
            // 0:3 CodecIdSize; 4: 0 - IsSimple, 1 - Is not Simple; 5: 0 - No Attributes,
            // 1 - There are Attributes; 7: Must be zero.
            let codec_size = (p & 0xf) as usize;
            let simple = p & 0x10 == 0;
            let attr = p & 0x20 != 0;
            if p & 0x80 != 0 {
                return Err(()); // Not supported.
            }

            // Read Decompression Method IDs.
            let id = self.hb(ar, codec_size)?;
            f.coders[i].codec = decode_codec_id(&id);

            if simple {
                f.coders[i].num_in_streams = 1;
                f.coders[i].num_out_streams = 1;
            } else {
                f.coders[i].num_in_streams = self.parse_uint64(ar)?;
                if UMAX_ENTRY < f.coders[i].num_in_streams {
                    return Err(());
                }
                f.coders[i].num_out_streams = self.parse_uint64(ar)?;
                if UMAX_ENTRY < f.coders[i].num_out_streams {
                    return Err(());
                }
            }

            if attr {
                f.coders[i].properties_size = self.parse_uint64(ar)?;
                if UMAX_ENTRY < f.coders[i].properties_size {
                    return Err(());
                }
                let props = self.hb(ar, f.coders[i].properties_size as usize)?;
                f.coders[i].properties = props;
            }

            num_in_streams_total = num_in_streams_total.wrapping_add(f.coders[i].num_in_streams);
            num_out_streams_total = num_out_streams_total.wrapping_add(f.coders[i].num_out_streams);
        }

        if num_out_streams_total == 0 || num_in_streams_total < num_out_streams_total - 1 {
            return Err(());
        }

        f.num_bind_pairs = num_out_streams_total - 1;
        if self.header_bytes_remaining < f.num_bind_pairs {
            return Err(());
        }
        f.bind_pairs = zvec::<(u64, u64)>(f.num_bind_pairs).ok_or(())?;
        for i in 0..f.num_bind_pairs as usize {
            f.bind_pairs[i].0 = self.parse_uint64(ar)?;
            if UMAX_ENTRY < f.bind_pairs[i].0 {
                return Err(());
            }
            f.bind_pairs[i].1 = self.parse_uint64(ar)?;
            if UMAX_ENTRY < f.bind_pairs[i].1 {
                return Err(());
            }
        }

        f.num_packed_streams = num_in_streams_total - f.num_bind_pairs;
        f.packed_streams = zvec::<u64>(f.num_packed_streams).ok_or(())?;
        if f.num_packed_streams == 1 {
            let mut i: u64 = 0;
            while i < num_in_streams_total {
                let mut j = 0usize;
                while j < f.num_bind_pairs as usize {
                    if f.bind_pairs[j].0 == i {
                        break;
                    }
                    j += 1;
                }
                if j == f.num_bind_pairs as usize {
                    break;
                }
                i += 1;
            }
            if i == num_in_streams_total {
                return Err(());
            }
            f.packed_streams[0] = i;
        } else {
            for i in 0..f.num_packed_streams as usize {
                f.packed_streams[i] = self.parse_uint64(ar)?;
                if UMAX_ENTRY < f.packed_streams[i] {
                    return Err(());
                }
            }
        }
        f.num_in_streams = num_in_streams_total;
        f.num_out_streams = num_out_streams_total;
        Ok(f)
    }

    // C: read_CodersInfo
    fn read_coders_info(&mut self, ar: &mut ArchiveRead, ci: &mut CodersInfo) -> R<()> {
        *ci = CodersInfo::default();

        let p = self.hb1(ar)?;
        if p != K_FOLDER {
            return Err(());
        }

        // Read NumFolders.
        ci.num_folders = self.parse_uint64(ar)?;
        if UMAX_ENTRY < ci.num_folders {
            return Err(());
        }

        // Read External.
        let p = self.hb1(ar)?;
        match p {
            0 => {
                ci.folders = Vec::new();
                if ci.num_folders > 0 {
                    ci.folders
                        .try_reserve_exact(ci.num_folders as usize)
                        .map_err(|_| ())?;
                }
                for _ in 0..ci.num_folders {
                    let f = self.read_folder(ar)?;
                    ci.folders.push(f);
                }
            }
            1 => {
                ci.data_stream_index = self.parse_uint64(ar)?;
                if UMAX_ENTRY < ci.data_stream_index {
                    return Err(());
                }
                if ci.num_folders > 0 {
                    archive_set_error!(ar, -1, "Malformed 7-Zip archive");
                    return Err(());
                }
            }
            _ => {
                archive_set_error!(ar, -1, "Malformed 7-Zip archive");
                return Err(());
            }
        }

        let p = self.hb1(ar)?;
        if p != K_CODERS_UNPACK_SIZE {
            return Err(());
        }

        for i in 0..ci.num_folders as usize {
            let n = ci.folders.get(i).map_or(0, |f| f.num_out_streams);
            let mut v = zvec::<u64>(n).ok_or(())?;
            for j in 0..n as usize {
                v[j] = self.parse_uint64(ar)?;
            }
            if let Some(f) = ci.folders.get_mut(i) {
                f.unpack_size = v;
            }
        }

        // Read CRCs.
        let p = self.hb1(ar)?;
        if p == K_END {
            return Ok(());
        }
        if p != K_CRC {
            return Err(());
        }
        let digest = self.read_digests(ar, ci.num_folders as usize)?;
        for i in 0..ci.num_folders as usize {
            ci.folders[i].digest_defined = digest.defineds[i] != 0;
            ci.folders[i].digest = digest.digests[i];
        }

        // Must be kEnd.
        let p = self.hb1(ar)?;
        if p != K_END {
            return Err(());
        }
        Ok(())
    }

    // C: read_SubStreamsInfo
    fn read_substreams_info(
        &mut self,
        ar: &mut ArchiveRead,
        ss: &mut SubStreamInfo,
        f: &mut [Folder],
    ) -> R<()> {
        *ss = SubStreamInfo::default();
        let num_folders = f.len();

        for fo in f.iter_mut() {
            fo.num_unpack_streams = 1;
        }

        let mut ty = self.hb1(ar)?;

        let unpack_streams: usize;
        if ty == K_NUM_UNPACK_STREAM {
            let mut us: usize = 0;
            for fo in f.iter_mut() {
                fo.num_unpack_streams = self.parse_uint64(ar)?;
                if UMAX_ENTRY < fo.num_unpack_streams {
                    return Err(());
                }
                if us > usize::MAX - UMAX_ENTRY as usize {
                    return Err(());
                }
                us += fo.num_unpack_streams as usize;
            }
            ty = self.hb1(ar)?;
            unpack_streams = us;
        } else {
            unpack_streams = num_folders;
        }

        ss.unpack_streams = unpack_streams;
        if unpack_streams != 0 {
            ss.unpack_sizes = zvec::<u64>(unpack_streams as u64).ok_or(())?;
            ss.digests_defined = zvec::<u8>(unpack_streams as u64).ok_or(())?;
            ss.digests = zvec::<u32>(unpack_streams as u64).ok_or(())?;
        }

        let mut ui: usize = 0;
        for fo in f.iter() {
            if fo.num_unpack_streams == 0 {
                continue;
            }

            let mut sum: u64 = 0;
            if ty == K_SIZE {
                let mut pack: u64 = 1;
                while pack < fo.num_unpack_streams {
                    let v = self.parse_uint64(ar)?;
                    if ui >= ss.unpack_sizes.len() {
                        return Err(());
                    }
                    ss.unpack_sizes[ui] = v;
                    if v > u64::MAX - sum {
                        return Err(());
                    }
                    sum += v;
                    ui += 1;
                    pack += 1;
                }
            }
            let size = folder_uncompressed_size(fo);
            if size < sum {
                return Err(());
            }
            if ui >= ss.unpack_sizes.len() {
                return Err(());
            }
            ss.unpack_sizes[ui] = size - sum;
            ui += 1;
        }

        if ty == K_SIZE {
            ty = self.hb1(ar)?;
        }

        let mut num_digests: u32 = 0;
        for fo in f.iter() {
            if fo.num_unpack_streams != 1 || !fo.digest_defined {
                num_digests = num_digests.wrapping_add(fo.num_unpack_streams as u32);
            }
        }

        if ty == K_CRC {
            let tmp = self.read_digests(ar, num_digests as usize)?;
            let mut oi = 0usize;
            let mut di = 0usize;
            for fo in f.iter() {
                if fo.num_unpack_streams == 1 && fo.digest_defined {
                    if oi >= ss.digests.len() {
                        return Err(());
                    }
                    ss.digests_defined[oi] = 1;
                    ss.digests[oi] = fo.digest;
                    oi += 1;
                } else {
                    for _ in 0..fo.num_unpack_streams {
                        if oi >= ss.digests.len() || di >= tmp.digests.len() {
                            return Err(());
                        }
                        ss.digests_defined[oi] = tmp.defineds[di];
                        ss.digests[oi] = tmp.digests[di];
                        oi += 1;
                        di += 1;
                    }
                }
            }
            ty = self.hb1(ar)?;
        }

        // Must be kEnd.
        if ty != K_END {
            return Err(());
        }
        Ok(())
    }

    // C: read_StreamsInfo
    fn read_streams_info(&mut self, ar: &mut ArchiveRead, si: &mut StreamInfo) -> R<()> {
        *si = StreamInfo::default();

        let mut p = self.hb1(ar)?;
        if p == K_PACK_INFO {
            let mut pi = PackInfo::default();
            let r = self.read_pack_info(ar, &mut pi);
            si.pi = pi;
            r?;

            if si.pi.positions.is_empty() || si.pi.sizes.is_empty() {
                return Err(());
            }
            // Calculate packed stream positions.
            let mut pack_pos = si.pi.pos;
            for i in 0..si.pi.num_pack_streams as usize {
                si.pi.positions[i] = pack_pos;
                if pack_pos > u64::MAX - si.pi.sizes[i] {
                    return Err(());
                }
                pack_pos += si.pi.sizes[i];
                if pack_pos > self.header_offset {
                    return Err(());
                }
            }
            p = self.hb1(ar)?;
        }
        if p == K_UNPACK_INFO {
            let mut ci = CodersInfo::default();
            let r = self.read_coders_info(ar, &mut ci);
            si.ci = ci;
            r?;

            // Calculate packed stream indexes.
            let mut pack_index: u32 = 0;
            for i in 0..si.ci.num_folders as usize {
                let f = match si.ci.folders.get_mut(i) {
                    Some(f) => f,
                    None => return Err(()),
                };
                f.pack_index = pack_index;
                if f.num_packed_streams > u32::MAX as u64 {
                    return Err(());
                }
                if pack_index > u32::MAX - f.num_packed_streams as u32 {
                    return Err(());
                }
                pack_index += f.num_packed_streams as u32;
                if pack_index as u64 > si.pi.num_pack_streams {
                    return Err(());
                }
            }
            p = self.hb1(ar)?;
        }

        if p == K_SUBSTREAMS_INFO {
            let mut ss = SubStreamInfo::default();
            let r = self.read_substreams_info(ar, &mut ss, &mut si.ci.folders);
            si.ss = ss;
            r?;
            p = self.hb1(ar)?;
        }

        // Must be kEnd.
        if p != K_END {
            return Err(());
        }
        Ok(())
    }

    /// `read_StreamsInfo(a, &zip->si)`.
    fn read_main_streams_info(&mut self, ar: &mut ArchiveRead) -> R<()> {
        let mut si = std::mem::take(&mut self.si);
        let r = self.read_streams_info(ar, &mut si);
        self.si = si;
        r
    }

    // C: read_Times
    fn read_times(
        &mut self,
        ar: &mut ArchiveRead,
        h: &mut HeaderInfo,
        ty: u8,
        entries: &mut [SzEntry],
    ) -> R<()> {
        let num_files = self.num_files as usize;
        let mut time_bools = zvec::<u8>(self.num_files).ok_or(())?;

        // Read allAreDefined.
        let all_are_defined = self.hb1(ar)?;
        if all_are_defined != 0 {
            time_bools.iter_mut().for_each(|x| *x = 1);
        } else {
            self.read_bools(ar, &mut time_bools)?;
        }

        // Read external.
        let p = self.hb1(ar)?;
        if p != 0 {
            h.data_index = self.parse_uint64(ar)?;
            if UMAX_ENTRY < h.data_index {
                return Err(());
            }
        }

        for i in 0..num_files {
            if time_bools[i] == 0 {
                continue;
            }
            let p = self.hb(ar, 8)?;
            let (sec, ns) = ntfs_to_unix(archive_le64dec(&p));
            match ty {
                K_CTIME => {
                    entries[i].ctime = sec;
                    entries[i].ctime_ns = ns;
                    entries[i].flg |= CTIME_IS_SET;
                }
                K_ATIME => {
                    entries[i].atime = sec;
                    entries[i].atime_ns = ns;
                    entries[i].flg |= ATIME_IS_SET;
                }
                K_MTIME => {
                    entries[i].mtime = sec;
                    entries[i].mtime_ns = ns;
                    entries[i].flg |= MTIME_IS_SET;
                }
                _ => {}
            }
        }
        Ok(())
    }

    // C: read_Header
    fn read_header_block(
        &mut self,
        ar: &mut ArchiveRead,
        h: &mut HeaderInfo,
        check_header_id: bool,
    ) -> R<()> {
        if check_header_id {
            // Read Header.
            let p = self.hb1(ar)?;
            if p != K_HEADER {
                return Err(());
            }
        }

        // Read ArchiveProperties.
        let mut p = self.hb1(ar)?;
        if p == K_ARCHIVE_PROPERTIES {
            loop {
                let q = self.hb1(ar)?;
                if q == 0 {
                    break;
                }
                let _size = self.parse_uint64(ar)?;
            }
            p = self.hb1(ar)?;
        }

        // Read MainStreamsInfo.
        if p == K_MAIN_STREAMS_INFO {
            self.read_main_streams_info(ar)?;
            p = self.hb1(ar)?;
        }
        if p == K_END {
            return Ok(());
        }

        // Read FilesInfo.
        if p != K_FILES_INFO {
            return Err(());
        }

        self.num_files = self.parse_uint64(ar)?;
        if UMAX_ENTRY < self.num_files {
            return Err(());
        }
        let num_files = self.num_files as usize;

        let mut entries: Vec<SzEntry> = Vec::new();
        entries.try_reserve_exact(num_files).map_err(|_| ())?;
        entries.resize(num_files, SzEntry::default());
        let mut names: Option<Vec<u8>> = None;

        let mut empty_streams: i32 = 0;
        loop {
            let ty = self.hb1(ar)?;
            if ty == K_END {
                break;
            }

            let size = self.parse_uint64(ar)?;
            if self.header_bytes_remaining < size {
                return Err(());
            }
            let mut ll = size as usize;

            match ty {
                K_EMPTY_STREAM => {
                    if h.empty_stream_bools.is_some() {
                        return Err(());
                    }
                    let mut v = zvec::<u8>(self.num_files).ok_or(())?;
                    self.read_bools(ar, &mut v)?;
                    empty_streams = 0;
                    for i in 0..num_files {
                        if v[i] != 0 {
                            empty_streams += 1;
                        }
                    }
                    h.empty_stream_bools = Some(v);
                }
                K_EMPTY_FILE => {
                    if empty_streams <= 0 {
                        // Unexpected sequence. Skip this.
                        self.hb_skip(ar, ll)?;
                        continue;
                    }
                    if h.empty_file_bools.is_some() {
                        return Err(());
                    }
                    let mut v = zvec::<u8>(empty_streams as u64).ok_or(())?;
                    self.read_bools(ar, &mut v)?;
                    h.empty_file_bools = Some(v);
                }
                K_ANTI => {
                    if empty_streams <= 0 {
                        // Unexpected sequence. Skip this.
                        self.hb_skip(ar, ll)?;
                        continue;
                    }
                    if h.anti_bools.is_some() {
                        return Err(());
                    }
                    let mut v = zvec::<u8>(empty_streams as u64).ok_or(())?;
                    self.read_bools(ar, &mut v)?;
                    h.anti_bools = Some(v);
                }
                K_CTIME | K_ATIME | K_MTIME => {
                    self.read_times(ar, h, ty, &mut entries)?;
                }
                K_NAME => {
                    // Skip one byte.
                    self.hb1(ar)?;
                    ll = ll.wrapping_sub(1);

                    if (ll & 1) != 0 || (ll as u64) < self.num_files.wrapping_mul(4) {
                        return Err(());
                    }

                    if names.is_some() {
                        return Err(());
                    }
                    let mut buf: Vec<u8> = Vec::new();
                    buf.try_reserve_exact(ll).map_err(|_| ())?;
                    let mut nb = ll;
                    // Copy whole file names. NOTE: This loop prevents from expanding the
                    // uncompressed buffer in order not to use extra memory resource.
                    while nb != 0 {
                        let b = if nb > UBUFF_SIZE { UBUFF_SIZE } else { nb };
                        let p = self.hb(ar, b)?;
                        buf.extend_from_slice(&p);
                        nb -= b;
                    }
                    let mut np = 0usize;
                    let mut nl = ll;

                    for e in entries.iter_mut() {
                        e.name_off = Some(np);

                        // Find a terminator.
                        while nl >= 2 && (buf[np] != 0 || buf[np + 1] != 0) {
                            np += 2;
                            nl -= 2;
                        }
                        if nl < 2 {
                            return Err(()); // Terminator not found
                        }
                        e.name_len = np - e.name_off.unwrap();
                        np += 2;
                        nl -= 2;
                    }
                    names = Some(buf);
                }
                K_ATTRIBUTES => {
                    let p = self.hb(ar, 2)?;
                    let all_are_defined = p[0];
                    if h.attr_bools.is_some() {
                        return Err(());
                    }
                    let mut v = zvec::<u8>(self.num_files).ok_or(())?;
                    if all_are_defined != 0 {
                        v.iter_mut().for_each(|x| *x = 1);
                    } else {
                        self.read_bools(ar, &mut v)?;
                    }
                    for i in 0..num_files {
                        if v[i] != 0 {
                            let p = self.hb(ar, 4)?;
                            entries[i].attr = archive_le32dec(&p);
                        }
                    }
                    h.attr_bools = Some(v);
                }
                _ => {
                    if ty == K_DUMMY && ll == 0 {
                        continue;
                    }
                    self.hb_skip(ar, ll)?;
                }
            }
        }

        // Set up entry's attributes.
        let mut names_buf = names.unwrap_or_default();
        let have_names = !names_buf.is_empty() || entries.iter().any(|e| e.name_off.is_some());
        let _ = have_names;
        let mut eindex: usize = 0;
        let mut sindex: usize = 0;
        let mut folder_index: u32 = 0;
        let mut index_in_folder: u32 = 0;
        for i in 0..num_files {
            let e = &mut entries[i];
            if h.empty_stream_bools.as_ref().map_or(true, |b| b[i] == 0) {
                e.flg |= HAS_STREAM;
            }
            // The high 16 bits of attributes is a posix file mode.
            e.mode = e.attr >> 16;

            if e.attr & FILE_ATTRIBUTE_UNIX_EXTENSION == 0 {
                // Only windows permissions specified for this entry. Translate to reasonable
                // corresponding unix permissions.
                if e.attr & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    if e.attr & FILE_ATTRIBUTE_READONLY != 0 {
                        // Read-only directory.
                        e.mode = AE_IFDIR | 0o555;
                    } else {
                        // Read-write directory.
                        e.mode = AE_IFDIR | 0o755;
                    }
                } else if e.attr & FILE_ATTRIBUTE_READONLY != 0 {
                    // Readonly file.
                    e.mode = AE_IFREG | 0o444;
                } else {
                    // Assume read-write file.
                    e.mode = AE_IFREG | 0o644;
                }
            }

            if e.flg & HAS_STREAM != 0 {
                if sindex >= self.si.ss.unpack_streams {
                    return Err(());
                }
                if e.mode == 0 {
                    e.mode = AE_IFREG | 0o666;
                }
                if self.si.ss.digests_defined.get(sindex).copied().unwrap_or(0) != 0 {
                    e.flg |= CRC32_IS_SET;
                }
                e.ss_index = sindex as u32;
                sindex += 1;
            } else {
                let dir: bool;
                match &h.empty_file_bools {
                    None => dir = true,
                    Some(b) => {
                        dir = b.get(eindex).copied().unwrap_or(0) == 0;
                        eindex += 1;
                    }
                }
                if e.mode == 0 {
                    if dir {
                        e.mode = AE_IFDIR | 0o777;
                    } else {
                        e.mode = AE_IFREG | 0o666;
                    }
                } else if dir && (e.mode & AE_IFMT) != AE_IFDIR {
                    e.mode &= !AE_IFMT;
                    e.mode |= AE_IFDIR;
                }
                if (e.mode & AE_IFMT) == AE_IFDIR && e.name_len >= 2 {
                    let off = e.name_off.unwrap_or(0);
                    if names_buf[off + e.name_len - 2] != b'/'
                        || names_buf[off + e.name_len - 1] != 0
                    {
                        names_buf[off + e.name_len] = b'/';
                        names_buf[off + e.name_len + 1] = 0;
                        e.name_len += 2;
                    }
                }
                e.ss_index = u32::MAX;
            }
            if e.attr & FILE_ATTRIBUTE_READONLY != 0 {
                e.mode &= !0o222; // Read only.
            }

            if (e.flg & HAS_STREAM) == 0 && index_in_folder == 0 {
                // The entry is an empty file or a directory file, those both have no contents.
                e.folder_index = u32::MAX;
                continue;
            }
            if index_in_folder == 0 {
                loop {
                    if folder_index as u64 >= self.si.ci.num_folders {
                        return Err(());
                    }
                    match self.si.ci.folders.get(folder_index as usize) {
                        Some(f) if f.num_unpack_streams != 0 => break,
                        Some(_) => {}
                        None => return Err(()),
                    }
                    folder_index += 1;
                }
            }
            e.folder_index = folder_index;
            if e.flg & HAS_STREAM == 0 {
                continue;
            }
            index_in_folder += 1;
            if index_in_folder as u64
                >= self.si.ci.folders[folder_index as usize].num_unpack_streams
            {
                folder_index += 1;
                index_in_folder = 0;
            }
        }

        self.entries = Some(entries);
        self.entry_names = names_buf;
        Ok(())
    }

    // C: decode_encoded_header_info
    fn decode_encoded_header_info(&mut self, ar: &mut ArchiveRead) -> Status {
        self.enomem = false;
        if self.read_main_streams_info(ar).is_err() {
            if self.enomem {
                archive_set_error!(ar, -1, "Couldn't allocate memory");
            } else {
                archive_set_error!(ar, -1, "Malformed 7-Zip archive");
            }
            return Status::Fatal;
        }

        if self.si.pi.num_pack_streams == 0 || self.si.ci.num_folders == 0 {
            archive_set_error!(ar, -1, "Malformed 7-Zip archive");
            return Status::Fatal;
        }

        let size0 = self.si.pi.sizes.first().copied().unwrap_or(0);
        let pos = self.si.pi.pos;
        if self.header_offset < pos.wrapping_add(size0)
            || (pos.wrapping_add(size0) as i64) < 0
            || size0 == 0
            || (pos as i64) < 0
        {
            archive_set_error!(ar, -1, "Malformed Header offset");
            return Status::Fatal;
        }

        Status::Ok
    }
}

/// C: folder_uncompressed_size
fn folder_uncompressed_size(f: &Folder) -> u64 {
    let mut n = f.num_out_streams as i32;
    let pairs = f.num_bind_pairs as u32 as usize;

    loop {
        n -= 1;
        if n < 0 {
            break;
        }
        let mut i = 0usize;
        while i < pairs {
            if f.bind_pairs.get(i).map_or(false, |b| b.1 == n as u64) {
                break;
            }
            i += 1;
        }
        if i >= pairs {
            return f.unpack_size.get(n as usize).copied().unwrap_or(0);
        }
    }
    0
}

// ----------------------------------------------------------------------------------------------
// slurp_central_directory
// ----------------------------------------------------------------------------------------------

impl SevenZip {
    // C: slurp_central_directory
    fn slurp_central_directory(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        header: &mut HeaderInfo,
    ) -> Status {
        let _ = entry;
        let (mut p, mut bytes_avail) = match ahead_copy(ar, 32) {
            Some(x) => x,
            None => return Status::Fatal,
        };

        if (p[0] == b'M' && p[1] == b'Z') || p[..4] == *b"\x7F\x45LF" {
            // This is an executable ? Must be self-extracting...
            let min_addr: isize = if p[0] == b'M' {
                find_pe_overlay(ar)
            } else {
                find_elf_data_sec(ar)
            };
            let r = self.skip_sfx(ar, min_addr);
            if r < Status::Warn {
                return r;
            }
            match ahead_copy(ar, 32) {
                Some(x) => {
                    p = x.0;
                    bytes_avail = x.1;
                }
                None => return Status::Fatal,
            }
        }
        self.seek_base = self.seek_base.wrapping_add(32);

        if p[..6] != SIGNATURE {
            archive_set_error!(ar, -1, "Not 7-Zip archive file");
            return Status::Fatal;
        }

        // CRC check.
        if crc32(0, &p[12..32]) != archive_le32dec(&p[8..]) {
            archive_set_error!(ar, -1, "Header CRC error");
            return Status::Fatal;
        }

        let next_header_offset = archive_le64dec(&p[12..]);
        let next_header_size = archive_le64dec(&p[20..]);
        let mut next_header_crc = archive_le32dec(&p[28..]);

        if next_header_size == 0 {
            // There is no entry in an archive file.
            return Status::Eof;
        }

        if (next_header_offset as i64) < 0 {
            archive_set_error!(ar, -1, "Malformed 7-Zip archive");
            return Status::Fatal;
        }
        ar.read_consume(32);
        if next_header_offset != 0 {
            if bytes_avail >= next_header_offset as isize {
                ar.read_consume(next_header_offset as i64);
            } else if ar.read_seek(next_header_offset.wrapping_add(self.seek_base) as i64, 0) < 0 {
                return Status::Fatal;
            }
        }
        self.stream_offset = next_header_offset as i64;
        self.header_offset = next_header_offset;
        self.header_bytes_remaining = next_header_size;
        self.header_crc32 = 0;
        self.header_is_encoded = false;
        self.header_is_being_read = true;
        self.has_encrypted_entries = 0;
        let mut check_header_crc = true;

        let p0 = match self.header_bytes(ar, 1, true) {
            Some(v) => v[0],
            None => {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
                return Status::Fatal;
            }
        };
        // Parse ArchiveProperties.
        let fall;
        match p0 {
            K_ENCODED_HEADER => {
                // The archive has an encoded header and we have to decode it in order to parse the
                // header correctly.
                let mut r = self.decode_encoded_header_info(ar);

                // Check the EncodedHeader CRC.
                if r == Status::Ok && self.header_crc32 != next_header_crc {
                    archive_set_error!(ar, -1, "Damaged 7-Zip archive");
                    r = Status::Fatal;
                }
                if r == Status::Ok {
                    let f0 = self.si.ci.folders.first().cloned().unwrap_or_default();
                    if f0.digest_defined {
                        next_header_crc = f0.digest;
                    } else {
                        check_header_crc = false;
                    }
                    if self.pack_stream_bytes_unconsumed != 0 {
                        self.read_consume(ar);
                    }
                    r = self.setup_decode_folder(ar, &f0, true);
                    if r == Status::Ok {
                        self.header_bytes_remaining = self.folder_outbytes_remaining;
                        r = self.seek_pack(ar);
                    }
                }
                // Clean up StreamsInfo.
                self.si = StreamInfo::default();
                if r < Status::Ok {
                    return Status::Fatal;
                }
                self.header_is_encoded = true;
                self.header_crc32 = 0;
                fall = true;
            }
            K_HEADER => fall = true,
            _ => {
                archive_set_error!(ar, -1, "Unexpected Property ID = {:x}", p0);
                return Status::Fatal;
            }
        }
        if fall {
            // Parse the header.
            self.enomem = false;
            let r = self.read_header_block(ar, header, self.header_is_encoded);
            if r.is_err() {
                if self.enomem {
                    archive_set_error!(ar, -1, "Couldn't allocate memory");
                } else {
                    archive_set_error!(ar, -1, "Damaged 7-Zip archive");
                }
                return Status::Fatal;
            }

            // Must be kEnd.
            match self.header_bytes(ar, 1, true) {
                Some(v) if v[0] == K_END => {}
                _ => {
                    archive_set_error!(ar, -1, "Malformed 7-Zip archive");
                    return Status::Fatal;
                }
            }

            // Check the Header CRC.
            if check_header_crc && self.header_crc32 != next_header_crc {
                archive_set_error!(ar, -1, "Malformed 7-Zip archive");
                return Status::Fatal;
            }
        }

        // Clean up variables be used for decoding the archive header
        self.pack_stream_remaining = 0;
        self.pack_stream_index = 0;
        self.folder_outbytes_remaining = 0;
        self.uncompressed_buffer_bytes_remaining = 0;
        self.pack_stream_bytes_unconsumed = 0;
        self.header_is_being_read = false;

        Status::Ok
    }
}

// ----------------------------------------------------------------------------------------------
// Pack stream / folder handling
// ----------------------------------------------------------------------------------------------

impl SevenZip {
    /// `zip->entry->folderIndex` (0 when out of range; the C would read garbage).
    fn cur_entry_folder_index(&self) -> u32 {
        self.entries
            .as_ref()
            .and_then(|e| e.get(self.entry))
            .map_or(0, |e| e.folder_index)
    }

    // C: get_uncompressed_data. On success `out` holds at least the returned count of bytes.
    fn get_uncompressed_data(
        &mut self,
        ar: &mut ArchiveRead,
        size: usize,
        minimum: usize,
        out: &mut Vec<u8>,
    ) -> isize {
        out.clear();
        let mut bytes_avail: isize;
        if self.codec == Z_COPY && self.codec2 == u64::MAX {
            // Copy mode.
            let n_copy;
            {
                let a = ar.read_ahead(minimum);
                let d = match a.data {
                    Some(d) => d,
                    None => {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated 7-Zip file data"
                        );
                        return Status::Fatal as isize;
                    }
                };
                bytes_avail = a.avail;
                if (bytes_avail as usize) > self.uncompressed_buffer_bytes_remaining {
                    bytes_avail = self.uncompressed_buffer_bytes_remaining as isize;
                }
                if (bytes_avail as usize) > size {
                    bytes_avail = size as isize;
                }
                n_copy = (bytes_avail as usize).max(minimum).min(d.len());
                out.extend_from_slice(&d[..n_copy]);
            }
            self.pack_stream_bytes_unconsumed = bytes_avail as usize;
        } else if self.uncompressed_buffer_pointer.is_none() {
            // Decompression has failed.
            archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive");
            return Status::Fatal as isize;
        } else {
            // Packed mode.
            if minimum > self.uncompressed_buffer_bytes_remaining {
                // If remaining uncompressed data size is less than the minimum size, fill the
                // buffer up to the minimum size.
                if self.extract_pack_stream(ar, minimum) < 0 {
                    return Status::Fatal as isize;
                }
            }
            if size > self.uncompressed_buffer_bytes_remaining {
                bytes_avail = self.uncompressed_buffer_bytes_remaining as isize;
            } else {
                bytes_avail = size as isize;
            }
            let ptr = self.uncompressed_buffer_pointer.unwrap_or(0);
            let end = (ptr + bytes_avail as usize).min(self.uncompressed_buffer.len());
            out.extend_from_slice(&self.uncompressed_buffer[ptr.min(end)..end]);
            self.uncompressed_buffer_pointer = Some(ptr + bytes_avail as usize);
        }
        self.uncompressed_buffer_bytes_remaining = self
            .uncompressed_buffer_bytes_remaining
            .wrapping_sub(bytes_avail as usize);
        bytes_avail
    }

    // C: extract_pack_stream
    fn extract_pack_stream(&mut self, ar: &mut ArchiveRead, mut minimum: usize) -> isize {
        if self.codec == Z_COPY && self.codec2 == u64::MAX {
            if minimum == 0 {
                minimum = 1;
            }
            let a = ar.read_ahead(minimum);
            let ok = a.data.is_some() && a.avail > 0;
            let mut bytes_avail = a.avail;
            if !ok {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
                return Status::Fatal as isize;
            }
            if (bytes_avail as u64) > self.pack_stream_inbytes_remaining {
                bytes_avail = self.pack_stream_inbytes_remaining as isize;
            }
            self.pack_stream_inbytes_remaining -= bytes_avail as u64;
            if (bytes_avail as u64) > self.folder_outbytes_remaining {
                bytes_avail = self.folder_outbytes_remaining as isize;
            }
            self.folder_outbytes_remaining -= bytes_avail as u64;
            self.uncompressed_buffer_bytes_remaining = bytes_avail as usize;
            return Status::Ok as isize;
        }

        // If the buffer hasn't been allocated, allocate it now.
        if !self.uncompressed_buffer_alloc {
            self.uncompressed_buffer_size = UBUFF_SIZE;
            if self.uncompressed_buffer_size < minimum {
                self.uncompressed_buffer_size = minimum + 1023;
                self.uncompressed_buffer_size &= !0x3ff;
            }
            match zvec::<u8>(self.uncompressed_buffer_size as u64) {
                Some(v) => self.uncompressed_buffer = v,
                None => {
                    archive_set_error!(ar, ENOMEM, "No memory for 7-Zip decompression");
                    return Status::Fatal as isize;
                }
            }
            self.uncompressed_buffer_alloc = true;
            self.uncompressed_buffer_bytes_remaining = 0;
        } else if self.uncompressed_buffer_size < minimum
            || self.uncompressed_buffer_bytes_remaining < minimum
        {
            // Make sure the uncompressed buffer can have bytes at least `minimum' bytes.
            // NOTE: This case happen when reading the header.
            let used: usize = self.uncompressed_buffer_pointer.unwrap_or(0);
            if self.uncompressed_buffer_size < minimum {
                // Expand the uncompressed buffer up to the minimum size.
                let mut new_size = minimum + 1023;
                new_size &= !0x3ff;
                if self
                    .uncompressed_buffer
                    .try_reserve_exact(new_size.saturating_sub(self.uncompressed_buffer.len()))
                    .is_err()
                {
                    archive_set_error!(ar, ENOMEM, "No memory for 7-Zip decompression");
                    return Status::Fatal as isize;
                }
                self.uncompressed_buffer.resize(new_size, 0);
                self.uncompressed_buffer_size = new_size;
            }
            // Move unconsumed bytes to the head.
            if used != 0 {
                let n = self.uncompressed_buffer_bytes_remaining;
                let end = (used + n).min(self.uncompressed_buffer.len());
                let start = used.min(end);
                self.uncompressed_buffer.copy_within(start..end, 0);
            }
        } else {
            self.uncompressed_buffer_bytes_remaining = 0;
        }
        self.uncompressed_buffer_pointer = None;
        loop {
            // Note: '1' here is a performance optimization. Recall that the decompression layer
            // returns a count of available bytes; asking for more than that forces the
            // decompressor to combine reads by copying data.
            let bytes_avail = ar.read_ahead(1).avail;
            if bytes_avail <= 0 {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
                return Status::Fatal as isize;
            }

            let start = self.uncompressed_buffer_bytes_remaining;
            let mut bytes_out = self.uncompressed_buffer_size.wrapping_sub(start);
            let mut bytes_in = bytes_avail as usize;
            if (bytes_in as u64) > self.pack_stream_inbytes_remaining {
                bytes_in = self.pack_stream_inbytes_remaining as usize;
            }
            // Drive decompression.
            let mut ubuf = std::mem::take(&mut self.uncompressed_buffer);
            let size = self.uncompressed_buffer_size.min(ubuf.len());
            let r = self.decompress(
                ar,
                &mut ubuf[start.min(size)..size],
                &mut bytes_out,
                &mut bytes_in,
            );
            self.uncompressed_buffer = ubuf;
            let end_of_data = match r {
                Status::Ok => false,
                Status::Eof => true,
                _ => return Status::Fatal as isize,
            };
            self.pack_stream_inbytes_remaining = self
                .pack_stream_inbytes_remaining
                .wrapping_sub(bytes_in as u64);
            if (bytes_out as u64) > self.folder_outbytes_remaining {
                bytes_out = self.folder_outbytes_remaining as usize;
            }
            self.folder_outbytes_remaining -= bytes_out as u64;
            self.uncompressed_buffer_bytes_remaining = self
                .uncompressed_buffer_bytes_remaining
                .wrapping_add(bytes_out);
            self.pack_stream_bytes_unconsumed = bytes_in;

            // Continue decompression until uncompressed_buffer is full.
            if self.uncompressed_buffer_bytes_remaining == self.uncompressed_buffer_size {
                break;
            }
            if self.codec2 == Z_X86
                && self.odd_bcj_size != 0
                && self.uncompressed_buffer_bytes_remaining + 5 > self.uncompressed_buffer_size
            {
                break;
            }
            if self.pack_stream_inbytes_remaining == 0 && self.folder_outbytes_remaining == 0 {
                break;
            }
            if end_of_data || (bytes_in == 0 && bytes_out == 0) {
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive");
                return Status::Fatal as isize;
            }
            self.read_consume(ar);
        }
        if self.uncompressed_buffer_bytes_remaining < minimum {
            archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive");
            return Status::Fatal as isize;
        }
        self.uncompressed_buffer_pointer = Some(0);
        Status::Ok as isize
    }

    // C: seek_pack
    fn seek_pack(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.pack_stream_remaining == 0 {
            archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive");
            return Status::Fatal;
        }
        let idx = self.pack_stream_index as usize;
        let (size, pos) = match (self.si.pi.sizes.get(idx), self.si.pi.positions.get(idx)) {
            (Some(s), Some(p)) => (*s, *p),
            _ => {
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive");
                return Status::Fatal;
            }
        };
        self.pack_stream_inbytes_remaining = size;
        let pack_offset = pos as i64;
        if self.stream_offset != pack_offset {
            if 0 > ar.read_seek(pack_offset.wrapping_add(self.seek_base as i64), 0) {
                return Status::Fatal;
            }
            self.stream_offset = pack_offset;
        }
        self.pack_stream_index += 1;
        self.pack_stream_remaining -= 1;
        Status::Ok
    }

    // C: read_stream
    fn read_stream(
        &mut self,
        ar: &mut ArchiveRead,
        size: usize,
        minimum: usize,
        out: &mut Vec<u8>,
    ) -> isize {
        let mut skip_bytes: u64 = 0;

        if self.uncompressed_buffer_bytes_remaining == 0 {
            if self.pack_stream_inbytes_remaining > 0 {
                let r = self.extract_pack_stream(ar, 0);
                if r < 0 {
                    return r;
                }
                return self.get_uncompressed_data(ar, size, minimum, out);
            } else if self.folder_outbytes_remaining > 0 {
                // Extract a remaining pack stream.
                let r = self.extract_pack_stream(ar, 0);
                if r < 0 {
                    return r;
                }
                return self.get_uncompressed_data(ar, size, minimum, out);
            }
        } else {
            return self.get_uncompressed_data(ar, size, minimum, out);
        }

        // Current pack stream has been consumed.
        if self.pack_stream_remaining == 0 {
            if self.header_is_being_read {
                // Invalid sequence. This might happen when reading a malformed archive.
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive");
                return Status::Fatal as isize;
            }

            // All current folder's pack streams have been consumed. Switch to next folder.
            let efi = self.cur_entry_folder_index();
            if self.folder_index == 0 {
                let sk = self
                    .si
                    .ci
                    .folders
                    .get(efi as usize)
                    .map_or(0, |f| f.skipped_bytes);
                if sk != 0 || self.folder_index != efi {
                    self.folder_index = efi;
                    skip_bytes = self
                        .si
                        .ci
                        .folders
                        .get(self.folder_index as usize)
                        .map_or(0, |f| f.skipped_bytes);
                }
            }

            if self.folder_index as u64 >= self.si.ci.num_folders {
                // We have consumed all folders and its pack streams.
                out.clear();
                return 0;
            }
            let folder = match self.si.ci.folders.get(self.folder_index as usize) {
                Some(f) => f.clone(),
                None => {
                    out.clear();
                    return 0;
                }
            };
            let r = self.setup_decode_folder(ar, &folder, false);
            if r != Status::Ok {
                return Status::Fatal as isize;
            }

            self.folder_index += 1;
        }

        // Switch to next pack stream.
        let r = self.seek_pack(ar);
        if r < Status::Ok {
            return r as isize;
        }

        // Extract a new pack stream.
        let r = self.extract_pack_stream(ar, 0);
        if r < 0 {
            return r;
        }

        // Skip the bytes we already has skipped in skip_stream().
        loop {
            if self.uncompressed_buffer_bytes_remaining == 0 {
                if self.pack_stream_inbytes_remaining > 0 {
                    let r = self.extract_pack_stream(ar, 0);
                    if r < 0 {
                        return r;
                    }
                } else if self.folder_outbytes_remaining > 0 {
                    // Extract a remaining pack stream.
                    let r = self.extract_pack_stream(ar, 0);
                    if r < 0 {
                        return r;
                    }
                } else {
                    archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
                    return Status::Fatal as isize;
                }
            }

            if skip_bytes == 0 {
                break;
            }

            let skipped = self.get_uncompressed_data(ar, skip_bytes as usize, 0, out);
            if skipped < 0 {
                return skipped;
            }
            skip_bytes = skip_bytes.wrapping_sub(skipped as u64);
            if self.pack_stream_bytes_unconsumed != 0 {
                self.read_consume(ar);
            }
        }

        self.get_uncompressed_data(ar, size, minimum, out)
    }

    // C: setup_decode_folder
    fn setup_decode_folder(
        &mut self,
        ar: &mut ArchiveRead,
        folder: &Folder,
        header: bool,
    ) -> Status {
        let cname = if header {
            "archive header"
        } else {
            "file content"
        };
        let mut found_bcj2 = 0;

        // Release the memory which the previous folder used for BCJ2.
        for i in 0..3 {
            self.sub_stream_buff[i] = Vec::new();
        }

        // Initialize a stream reader.
        self.pack_stream_remaining = folder.num_packed_streams as u32;
        self.pack_stream_index = folder.pack_index;
        self.folder_outbytes_remaining = folder_uncompressed_size(folder);
        self.uncompressed_buffer_bytes_remaining = 0;

        // Check coder types.
        for i in 0..folder.num_coders as usize {
            match folder.coders[i].codec {
                Z_CRYPTO_MAIN_ZIP | Z_CRYPTO_RAR_29 | Z_CRYPTO_AES_256_SHA_256 => {
                    // For entry that is associated with this folder, mark it as encrypted
                    // (data+metadata).
                    self.mark_archive_entry_encrypted(ar);
                    self.has_encrypted_entries = 1;
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "The {} is encrypted, but currently not supported",
                        cname
                    );
                    return Status::Fatal;
                }
                Z_X86_BCJ2 => found_bcj2 += 1,
                _ => {}
            }
        }
        // Now that we've checked for encryption, if there were still no encrypted entries found
        // we can say for sure that there are none.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        if (folder.num_coders > 2 && found_bcj2 == 0) || found_bcj2 > 1 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "The {} is encoded with many filters, but currently not supported",
                cname
            );
            return Status::Fatal;
        }
        if folder.coders.is_empty() {
            archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Unknown codec ID: 0");
            return Status::Fatal;
        }
        let mut coder1: Coder = folder.coders[0].clone();
        let mut coder2: Option<Coder> = if folder.num_coders == 2 {
            Some(folder.coders[1].clone())
        } else {
            None
        };

        if found_bcj2 != 0 {
            // Preparation to decode BCJ2. Decoding BCJ2 requires four sources. Those are at
            // least, as far as I know, two types of the storage form.
            let fc = &folder.coders;
            let coder_copy = Coder {
                codec: 0,
                num_in_streams: 1,
                num_out_streams: 1,
                properties_size: 0,
                properties: Vec::new(),
            };
            let mut scoder: [Coder; 3] =
                [coder_copy.clone(), coder_copy.clone(), coder_copy.clone()];
            let mut b: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
            let mut sunpack: [u64; 3] = [u64::MAX; 3];
            let mut s: [usize; 3] = [0; 3];
            let mut idx: [usize; 3] = [0, 1, 2];

            if folder.num_coders == 4
                && fc[3].codec == Z_X86_BCJ2
                && folder.num_in_streams == 7
                && folder.num_out_streams == 4
                && self.pack_stream_remaining == 4
            {
                // Source type 1 made by 7zr or 7z with -m options.
                if folder.bind_pairs.first().map_or(0, |bp| bp.0) == 5 {
                    // The form made by 7zr
                    idx = [1, 2, 0];
                    scoder[1] = fc[1].clone();
                    scoder[2] = fc[0].clone();
                    sunpack[1] = folder.unpack_size.get(1).copied().unwrap_or(0);
                    sunpack[2] = folder.unpack_size.first().copied().unwrap_or(0);
                    coder1 = fc[2].clone();
                } else {
                    // NOTE: Some patterns do not work.
                    if fc[0].codec == Z_COPY && fc[1].codec == Z_COPY {
                        coder1 = fc[2].clone();
                    } else if fc[0].codec == Z_COPY && fc[2].codec == Z_COPY {
                        coder1 = fc[1].clone();
                    } else if fc[1].codec == Z_COPY && fc[2].codec == Z_COPY {
                        coder1 = fc[0].clone();
                    } else {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_MISC,
                            "Unsupported form of BCJ2 streams"
                        );
                        return Status::Fatal;
                    }
                }
                coder2 = Some(fc[3].clone());
                self.main_stream_bytes_remaining =
                    folder.unpack_size.get(2).copied().unwrap_or(0) as usize;
            } else if coder2.as_ref().map_or(false, |c| c.codec == Z_X86_BCJ2)
                && self.pack_stream_remaining == 4
                && folder.num_in_streams == 5
                && folder.num_out_streams == 2
            {
                // Source type 0 made by 7z
                self.main_stream_bytes_remaining =
                    folder.unpack_size.first().copied().unwrap_or(0) as usize;
            } else {
                // We got an unexpected form.
                archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "Unsupported form of BCJ2 streams");
                return Status::Fatal;
            }

            // Skip the main stream at this time.
            let r = self.seek_pack(ar);
            if r < Status::Ok {
                return r;
            }
            self.pack_stream_bytes_unconsumed = self.pack_stream_inbytes_remaining as usize;
            self.read_consume(ar);

            // Read following three sub streams.
            for i in 0..3 {
                let coder = scoder[i].clone();

                let r = self.seek_pack(ar);
                if r < Status::Ok {
                    return r;
                }

                if sunpack[i] == u64::MAX {
                    self.folder_outbytes_remaining = self.pack_stream_inbytes_remaining;
                } else {
                    self.folder_outbytes_remaining = sunpack[i];
                }

                let r = self.init_decompression(ar, &coder, None);
                if r != Status::Ok {
                    return Status::Fatal;
                }

                // Allocate memory for the decoded data of a sub stream.
                b[i] = match zvec::<u8>(self.folder_outbytes_remaining) {
                    Some(v) => v,
                    None => {
                        archive_set_error!(ar, ENOMEM, "No memory for 7-Zip decompression");
                        return Status::Fatal;
                    }
                };

                // Extract a sub stream.
                while self.pack_stream_inbytes_remaining > 0 {
                    let r = self.extract_pack_stream(ar, 0);
                    if r < 0 {
                        return status_of(r as i64);
                    }
                    let mut buf: Vec<u8> = Vec::new();
                    let want = self.uncompressed_buffer_bytes_remaining;
                    let bytes = self.get_uncompressed_data(ar, want, 0, &mut buf);
                    if bytes < 0 {
                        return status_of(bytes as i64);
                    }
                    let bytes = bytes as usize;
                    let room = b[i].len().saturating_sub(s[i]);
                    let n = bytes.min(room).min(buf.len());
                    b[i][s[i]..s[i] + n].copy_from_slice(&buf[..n]);
                    s[i] += bytes;
                    if self.pack_stream_bytes_unconsumed != 0 {
                        self.read_consume(ar);
                    }
                }
            }

            // Set the sub streams to the right place.
            let mut nb: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
            for i in 0..3 {
                nb[i] = std::mem::take(&mut b[idx[i]]);
                self.sub_stream_size[i] = s[idx[i]];
                self.sub_stream_bytes_remaining[i] = s[idx[i]];
            }
            // (idx is a permutation, so every b[] was taken exactly once)
            self.sub_stream_buff = nb;

            // Allocate memory used for decoded main stream bytes.
            if self.tmp_stream_buff.is_empty() {
                self.tmp_stream_buff_size = 32 * 1024;
                self.tmp_stream_buff = vec![0u8; self.tmp_stream_buff_size];
            }
            self.tmp_stream_bytes_avail = 0;
            self.tmp_stream_bytes_remaining = 0;
            self.odd_bcj_size = 0;
            self.bcj2_out_pos = 0;

            // Reset a stream reader in order to read the main stream of BCJ2.
            self.pack_stream_remaining = 1;
            self.pack_stream_index = folder.pack_index;
            self.folder_outbytes_remaining = folder_uncompressed_size(folder);
            self.uncompressed_buffer_bytes_remaining = 0;
        }

        // Initialize the decompressor for the new folder's pack streams.
        let r = self.init_decompression(ar, &coder1, coder2.as_ref());
        if r != Status::Ok {
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: skip_stream
    fn skip_stream(&mut self, ar: &mut ArchiveRead, skip_bytes: usize) -> i64 {
        let mut bytes = skip_bytes;

        if self.folder_index == 0 {
            // Optimization for a list mode. Avoid unnecessary decoding operations.
            let efi = self.cur_entry_folder_index() as usize;
            if let Some(f) = self.si.ci.folders.get_mut(efi) {
                f.skipped_bytes = f.skipped_bytes.wrapping_add(skip_bytes as u64);
            }
            return skip_bytes as i64;
        }

        while bytes != 0 {
            let mut out: Vec<u8> = Vec::new();
            let skipped_bytes = self.read_stream(ar, bytes, 0, &mut out) as i64;
            if skipped_bytes < 0 {
                return skipped_bytes;
            }
            if skipped_bytes == 0 {
                archive_set_error!(ar, ARCHIVE_ERRNO_FILE_FORMAT, "Truncated 7-Zip file body");
                return Status::Fatal as i64;
            }
            bytes = bytes.wrapping_sub(skipped_bytes as usize);
            if self.pack_stream_bytes_unconsumed != 0 {
                self.read_consume(ar);
            }
        }
        skip_bytes as i64
    }
}

// ----------------------------------------------------------------------------------------------
// BCJ filters (brought from the LZMA SDK / xz)
// ----------------------------------------------------------------------------------------------

#[inline]
fn test86_ms_byte(b: u8) -> bool {
    b == 0 || b == 0xFF
}

impl SevenZip {
    // C: x86_Init
    fn x86_init(&mut self) {
        self.bcj_state = 0;
        self.bcj_prev_pos_t = 0usize.wrapping_sub(1);
        self.bcj_prev_mask = 0;
        self.bcj_ip = 5;
    }

    // C: x86_Convert
    fn x86_convert(&mut self, data: &mut [u8]) -> usize {
        const K_MASK_TO_ALLOWED_STATUS: [u8; 8] = [1, 1, 1, 0, 1, 0, 0, 0];
        const K_MASK_TO_BIT_NUMBER: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
        let size = data.len();

        if size < 5 {
            return 0;
        }

        let mut buffer_pos: usize = 0;
        let mut prev_pos_t = self.bcj_prev_pos_t;
        let mut prev_mask = self.bcj_prev_mask;
        let ip = self.bcj_ip;

        loop {
            let mut p = buffer_pos;
            let limit = size - 4;

            while p < limit {
                if data[p] & 0xFE == 0xE8 {
                    break;
                }
                p += 1;
            }
            buffer_pos = p;
            if p >= limit {
                break;
            }
            prev_pos_t = buffer_pos.wrapping_sub(prev_pos_t);
            if prev_pos_t > 3 {
                prev_mask = 0;
            } else {
                prev_mask = (prev_mask << ((prev_pos_t as i32).wrapping_sub(1) as u32 & 31)) & 0x7;
                if prev_mask != 0 {
                    let b = data[p + 4 - K_MASK_TO_BIT_NUMBER[prev_mask as usize] as usize];
                    if K_MASK_TO_ALLOWED_STATUS[prev_mask as usize] == 0 || test86_ms_byte(b) {
                        prev_pos_t = buffer_pos;
                        prev_mask = ((prev_mask << 1) & 0x7) | 1;
                        buffer_pos += 1;
                        continue;
                    }
                }
            }
            prev_pos_t = buffer_pos;

            if test86_ms_byte(data[p + 4]) {
                let mut src: u32 = ((data[p + 4] as u32) << 24)
                    | ((data[p + 3] as u32) << 16)
                    | ((data[p + 2] as u32) << 8)
                    | (data[p + 1] as u32);
                let mut dest: u32;
                loop {
                    dest = src.wrapping_sub(ip.wrapping_add(buffer_pos as u32));
                    if prev_mask == 0 {
                        break;
                    }
                    let b_index = (K_MASK_TO_BIT_NUMBER[prev_mask as usize] as u32) * 8;
                    let b = (dest >> (24 - b_index)) as u8;
                    if !test86_ms_byte(b) {
                        break;
                    }
                    src = dest ^ ((1u32 << (32 - b_index)).wrapping_sub(1));
                }
                data[p + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
                data[p + 3] = (dest >> 16) as u8;
                data[p + 2] = (dest >> 8) as u8;
                data[p + 1] = dest as u8;
                buffer_pos += 5;
            } else {
                prev_mask = ((prev_mask << 1) & 0x7) | 1;
                buffer_pos += 1;
            }
        }
        self.bcj_prev_pos_t = prev_pos_t;
        self.bcj_prev_mask = prev_mask;
        self.bcj_ip = self.bcj_ip.wrapping_add(buffer_pos as u32);
        buffer_pos
    }

    // C: arm_Init
    fn arm_init(&mut self) {
        self.bcj_ip = 8;
    }

    // C: arm_Convert
    fn arm_convert(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len();
        let mut i: usize = 0;
        while i + 4 <= size {
            if buf[i + 3] == 0xEB {
                // Calculate the transformed addr.
                let mut addr: u32 =
                    (buf[i] as u32) | ((buf[i + 1] as u32) << 8) | ((buf[i + 2] as u32) << 16);
                addr <<= 2;
                addr = addr.wrapping_sub(self.bcj_ip.wrapping_add(i as u32));
                addr >>= 2;

                // Store the transformed addr in buf.
                buf[i] = addr as u8;
                buf[i + 1] = (addr >> 8) as u8;
                buf[i + 2] = (addr >> 16) as u8;
            }
            i += 4;
        }

        self.bcj_ip = self.bcj_ip.wrapping_add(i as u32);
        i
    }

    // C: arm64_Convert
    fn arm64_convert(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len();
        let mut i: usize = 0;
        while i + 4 <= size {
            let mut instr: u32 = (buf[i] as u32)
                | ((buf[i + 1] as u32) << 8)
                | ((buf[i + 2] as u32) << 16)
                | ((buf[i + 3] as u32) << 24);

            if (instr >> 26) == 0x25 {
                // BL instruction
                let addr = instr.wrapping_sub(self.bcj_ip.wrapping_add(i as u32) >> 2);
                instr = 0x94000000 | (addr & 0x03FFFFFF);

                buf[i] = instr as u8;
                buf[i + 1] = (instr >> 8) as u8;
                buf[i + 2] = (instr >> 16) as u8;
                buf[i + 3] = (instr >> 24) as u8;
            } else if (instr & 0x9F000000) == 0x90000000 {
                // ADRP instruction
                let mut addr: u32 = ((instr >> 29) & 3) | ((instr >> 3) & 0x1FFFFC);

                // Only convert values in the range +/-512 MiB.
                if (addr.wrapping_add(0x020000)) & 0x1C0000 != 0 {
                    i += 4;
                    continue;
                }

                addr = addr.wrapping_sub(self.bcj_ip.wrapping_add(i as u32) >> 12);

                instr &= 0x9000001F;
                instr |= (addr & 3) << 29;
                instr |= (addr & 0x03FFFC) << 3;
                instr |= (0u32.wrapping_sub(addr & 0x020000)) & 0xE00000;

                buf[i] = instr as u8;
                buf[i + 1] = (instr >> 8) as u8;
                buf[i + 2] = (instr >> 16) as u8;
                buf[i + 3] = (instr >> 24) as u8;
            }
            i += 4;
        }

        self.bcj_ip = self.bcj_ip.wrapping_add(i as u32);
        i
    }

    // C: sparc_Convert
    fn sparc_convert(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len() & !3usize;
        let mut i: usize = 0;
        while i < size {
            let mut instr: u32 = ((buf[i] as u32) << 24)
                | ((buf[i + 1] as u32) << 16)
                | ((buf[i + 2] as u32) << 8)
                | (buf[i + 3] as u32);

            if (instr >> 22) == 0x100 || (instr >> 22) == 0x1FF {
                instr <<= 2;
                instr = instr.wrapping_sub(self.bcj_ip.wrapping_add(i as u32));
                instr >>= 2;
                instr = (0x40000000u32.wrapping_sub(instr & 0x400000))
                    | 0x40000000
                    | (instr & 0x3FFFFF);

                buf[i] = (instr >> 24) as u8;
                buf[i + 1] = (instr >> 16) as u8;
                buf[i + 2] = (instr >> 8) as u8;
                buf[i + 3] = instr as u8;
            }
            i += 4;
        }

        self.bcj_ip = self.bcj_ip.wrapping_add(i as u32);
        i
    }

    // C: powerpc_Convert
    fn powerpc_convert(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len() & !3usize;
        let mut i: usize = 0;
        while i < size {
            // PowerPC branch 6(48) 24(Offset) 1(Abs) 1(Link)
            if (buf[i] >> 2) == 0x12 && (buf[i + 3] & 3) == 1 {
                let src: u32 = (((buf[i] as u32) & 3) << 24)
                    | ((buf[i + 1] as u32) << 16)
                    | ((buf[i + 2] as u32) << 8)
                    | ((buf[i + 3] as u32) & !3u32);

                let dest: u32 = src.wrapping_sub(self.bcj_ip.wrapping_add(i as u32));

                buf[i] = 0x48 | (((dest >> 24) & 0x03) as u8);
                buf[i + 1] = (dest >> 16) as u8;
                buf[i + 2] = (dest >> 8) as u8;
                buf[i + 3] &= 0x03;
                buf[i + 3] |= dest as u8;
            }
            i += 4;
        }

        self.bcj_ip = self.bcj_ip.wrapping_add(i as u32);
        i
    }

    // C: Bcj2_Decode. `tmp` is the decoded main stream buffer (`zip->tmp_stream_buff`).
    fn bcj2_decode(&mut self, tmp: &[u8], out_buf: &mut [u8]) -> isize {
        const SZ_ERROR_DATA: isize = -25; // ARCHIVE_FAILED
        const K_TOP_VALUE: u32 = 1 << 24;
        const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
        const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
        const K_NUM_MOVE_BITS: u32 = 5;

        let out_size = out_buf.len();
        let mut in_pos: usize = 0;
        let mut out_pos: usize = 0;

        let size0 = self.tmp_stream_bytes_remaining;
        let buf0 = self.tmp_stream_bytes_avail.wrapping_sub(size0);
        let mut size1 = self.sub_stream_bytes_remaining[0];
        let mut buf1 = self.sub_stream_size[0].wrapping_sub(size1);
        let mut size2 = self.sub_stream_bytes_remaining[1];
        let mut buf2 = self.sub_stream_size[1].wrapping_sub(size2);
        let size3 = self.sub_stream_bytes_remaining[2];
        let buf3 = self.sub_stream_size[2].wrapping_sub(size3);

        let mut buffer = buf3;
        let buffer_lim = buf3 + size3;
        let sub0 = &self.sub_stream_buff[0];
        let sub1 = &self.sub_stream_buff[1];
        let sub2 = &self.sub_stream_buff[2];

        macro_rules! byte3 {
            ($i:expr) => {
                sub2.get($i).copied().unwrap_or(0)
            };
        }

        if self.bcj_state == 0 {
            // Initialize.
            self.bcj2_prev_byte = 0;
            for p in self.bcj2_p.iter_mut() {
                *p = (K_BIT_MODEL_TOTAL >> 1) as u16;
            }
            // RC_INIT2
            self.bcj2_code = 0;
            self.bcj2_range = 0xFFFFFFFF;
            for _ in 0..5 {
                if buffer == buffer_lim {
                    return SZ_ERROR_DATA;
                }
                self.bcj2_code = (self.bcj2_code << 8) | byte3!(buffer) as u32;
                buffer += 1;
            }
            self.bcj_state = 1;
        }

        // Gather the odd bytes of a previous call.
        let mut i = 0usize;
        while self.odd_bcj_size > 0 && out_pos < out_size {
            out_buf[out_pos] = self.odd_bcj[i];
            out_pos += 1;
            self.odd_bcj_size -= 1;
            i += 1;
        }

        if out_size == 0 {
            self.bcj2_out_pos = self.bcj2_out_pos.wrapping_add(out_pos as u64);
            return out_pos as isize;
        }

        loop {
            let mut limit = size0.wrapping_sub(in_pos);
            if out_size - out_pos < limit {
                limit = out_size - out_pos;
            }

            if self.bcj_state == 1 {
                while limit != 0 {
                    let bb = tmp.get(buf0 + in_pos).copied().unwrap_or(0);
                    out_buf[out_pos] = bb;
                    out_pos += 1;
                    // IsJ(prevByte, bb)
                    if (bb & 0xFE) == 0xE8 || (self.bcj2_prev_byte == 0x0F && (bb & 0xF0) == 0x80) {
                        self.bcj_state = 2;
                        break;
                    }
                    in_pos += 1;
                    self.bcj2_prev_byte = bb;
                    limit -= 1;
                }
            }

            if limit == 0 || out_pos == out_size {
                break;
            }
            self.bcj_state = 1;

            let b = tmp.get(buf0 + in_pos).copied().unwrap_or(0);
            in_pos += 1;

            let prob_idx: usize = if b == 0xE8 {
                self.bcj2_prev_byte as usize
            } else if b == 0xE9 {
                256
            } else {
                257
            };

            let ttt: u32 = self.bcj2_p[prob_idx] as u32;
            let bound: u32 = (self.bcj2_range >> K_NUM_BIT_MODEL_TOTAL_BITS).wrapping_mul(ttt);
            if self.bcj2_code < bound {
                // UPDATE_0
                self.bcj2_range = bound;
                self.bcj2_p[prob_idx] =
                    (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
                if self.bcj2_range < K_TOP_VALUE {
                    if buffer == buffer_lim {
                        return SZ_ERROR_DATA;
                    }
                    self.bcj2_range <<= 8;
                    self.bcj2_code = (self.bcj2_code << 8) | byte3!(buffer) as u32;
                    buffer += 1;
                }
                self.bcj2_prev_byte = b;
            } else {
                // UPDATE_1
                self.bcj2_range = self.bcj2_range.wrapping_sub(bound);
                self.bcj2_code = self.bcj2_code.wrapping_sub(bound);
                self.bcj2_p[prob_idx] = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
                if self.bcj2_range < K_TOP_VALUE {
                    if buffer == buffer_lim {
                        return SZ_ERROR_DATA;
                    }
                    self.bcj2_range <<= 8;
                    self.bcj2_code = (self.bcj2_code << 8) | byte3!(buffer) as u32;
                    buffer += 1;
                }

                let v: [u8; 4];
                if b == 0xE8 {
                    if size1 < 4 {
                        return SZ_ERROR_DATA;
                    }
                    v = [
                        sub0.get(buf1).copied().unwrap_or(0),
                        sub0.get(buf1 + 1).copied().unwrap_or(0),
                        sub0.get(buf1 + 2).copied().unwrap_or(0),
                        sub0.get(buf1 + 3).copied().unwrap_or(0),
                    ];
                    buf1 += 4;
                    size1 -= 4;
                } else {
                    if size2 < 4 {
                        return SZ_ERROR_DATA;
                    }
                    v = [
                        sub1.get(buf2).copied().unwrap_or(0),
                        sub1.get(buf2 + 1).copied().unwrap_or(0),
                        sub1.get(buf2 + 2).copied().unwrap_or(0),
                        sub1.get(buf2 + 3).copied().unwrap_or(0),
                    ];
                    buf2 += 4;
                    size2 -= 4;
                }
                let dest: u32 = (((v[0] as u32) << 24)
                    | ((v[1] as u32) << 16)
                    | ((v[2] as u32) << 8)
                    | (v[3] as u32))
                    .wrapping_sub(
                        (self.bcj2_out_pos as u32)
                            .wrapping_add(out_pos as u32)
                            .wrapping_add(4),
                    );
                let out: [u8; 4] = [
                    dest as u8,
                    (dest >> 8) as u8,
                    (dest >> 16) as u8,
                    (dest >> 24) as u8,
                ];
                self.bcj2_prev_byte = out[3];

                let mut k = 0usize;
                while k < 4 && out_pos < out_size {
                    out_buf[out_pos] = out[k];
                    out_pos += 1;
                    k += 1;
                }
                if k < 4 {
                    // Save odd bytes which we could not add into the output buffer because of out
                    // of space.
                    self.odd_bcj_size = 4 - k;
                    while k < 4 {
                        let j = k + self.odd_bcj_size - 4;
                        self.odd_bcj[j] = out[k];
                        k += 1;
                    }
                    break;
                }
            }
        }
        self.tmp_stream_bytes_remaining = self.tmp_stream_bytes_remaining.wrapping_sub(in_pos);
        self.sub_stream_bytes_remaining[0] = size1;
        self.sub_stream_bytes_remaining[1] = size2;
        self.sub_stream_bytes_remaining[2] = buffer_lim - buffer;
        self.bcj2_out_pos = self.bcj2_out_pos.wrapping_add(out_pos as u64);

        out_pos as isize
    }
}
