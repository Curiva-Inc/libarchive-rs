//! RAR5 reader.
//!
//! C: libarchive/archive_read_support_format_rar5.c

use std::borrow::Cow;
use std::collections::VecDeque;

use rs_digest::blake2::Blake2sp;

use crate::archive_set_error;
use crate::crc32::crc32;
use crate::endian::{archive_le16dec, archive_le32dec, archive_le64dec};
use crate::entry::{
    Entry, AE_IFDIR, AE_IFLNK, AE_IFREG, AE_SYMLINK_TYPE_DIRECTORY, AE_SYMLINK_TYPE_FILE,
};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::time::ntfs_to_unix;
use crate::util::*;

/// C: `rar5_signature_xor` after the 0xA1 xor: `Rar!\x1a\x07\x01\x00`.
const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00];
const G_UNPACK_WINDOW_SIZE: u64 = 0x20000;

const MAX_NAME_IN_CHARS: usize = 2048;
const OWNER_MAXNAMELEN: usize = 256;

// enum EXTRA
const EX_CRYPT: u64 = 0x01;
const EX_HASH: u64 = 0x02;
const EX_HTIME: u64 = 0x03;
const EX_VERSION: u64 = 0x04;
const EX_REDIR: u64 = 0x05;
const EX_UOWNER: u64 = 0x06;
const EX_SUBDATA: u64 = 0x07;

const REDIR_SYMLINK_IS_DIR: u64 = 1;

// enum REDIR_TYPE
const REDIR_TYPE_NONE: u64 = 0;
const REDIR_TYPE_UNIXSYMLINK: u64 = 1;
const REDIR_TYPE_WINSYMLINK: u64 = 2;
#[allow(dead_code)]
const REDIR_TYPE_JUNCTION: u64 = 3;
const REDIR_TYPE_HARDLINK: u64 = 4;
#[allow(dead_code)]
const REDIR_TYPE_FILECOPY: u64 = 5;

const OWNER_USER_NAME: u64 = 0x01;
const OWNER_GROUP_NAME: u64 = 0x02;
const OWNER_USER_UID: u64 = 0x04;
const OWNER_GROUP_GID: u64 = 0x08;

// enum FILTER_TYPE
const FILTER_DELTA: i32 = 0;
const FILTER_E8: i32 = 1;
const FILTER_E8E9: i32 = 2;
const FILTER_ARM: i32 = 3;

// enum HEADER_FLAGS
const HFL_EXTRA_DATA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SKIP_IF_UNKNOWN: u64 = 0x0004;
const HFL_SPLIT_BEFORE: u64 = 0x0008;
const HFL_SPLIT_AFTER: u64 = 0x0010;

const HUFF_BC: usize = 20;
const HUFF_NC: usize = 306;
const HUFF_DC: usize = 64;
const HUFF_LDC: usize = 16;
const HUFF_RC: usize = 44;
const HUFF_TABLE_SIZE: usize = HUFF_NC + HUFF_DC + HUFF_RC + HUFF_LDC;

/// Capacity of the filter deque (`cdeque_init(.., 8192)`).
const FILTER_DEQUE_CAP: usize = 8192;

// Indices into `CompState::tables`.
const T_BD: usize = 0;
const T_LD: usize = 1;
const T_DD: usize = 2;
const T_LDD: usize = 3;
const T_RD: usize = 4;

/// `struct file_header`.
struct FileHeader {
    bytes_remaining: i64,
    unpacked_size: i64,
    last_offset: i64,
    last_size: i64,
    solid: bool,
    service: bool,
    eof: bool,
    dir: bool,
    e_mtime: i64,
    e_ctime: i64,
    e_atime: i64,
    e_mtime_ns: u32,
    e_ctime_ns: u32,
    e_atime_ns: u32,
    stored_crc32: u32,
    calculated_crc32: u32,
    blake2sp: [u8; 32],
    b2state: Blake2sp,
    has_blake2: bool,
    redir_type: u64,
    redir_flags: u64,
    solid_window_size: i64,
}

fn new_b2state() -> Blake2sp {
    // blake2sp_init(.., 32) cannot fail for outlen 32.
    Blake2sp::new(32).expect("blake2sp outlen 32")
}

impl FileHeader {
    fn zeroed() -> FileHeader {
        FileHeader {
            bytes_remaining: 0,
            unpacked_size: 0,
            last_offset: 0,
            last_size: 0,
            solid: false,
            service: false,
            eof: false,
            dir: false,
            e_mtime: 0,
            e_ctime: 0,
            e_atime: 0,
            e_mtime_ns: 0,
            e_ctime_ns: 0,
            e_atime_ns: 0,
            stored_crc32: 0,
            calculated_crc32: 0,
            blake2sp: [0; 32],
            b2state: new_b2state(),
            has_blake2: false,
            redir_type: REDIR_TYPE_NONE,
            redir_flags: 0,
            solid_window_size: 0,
        }
    }
}

/// `struct filter_info`.
#[derive(Clone, Copy, Default)]
struct FilterInfo {
    type_: i32,
    channels: i32,
    block_start: i64,
    block_length: i64,
}

#[derive(Clone, Copy, PartialEq)]
enum Src {
    Window,
    Filtered,
}

/// `struct data_ready`.
#[derive(Clone, Copy)]
struct DataReady {
    used: bool,
    src: Src,
    start: usize,
    size: usize,
    offset: i64,
}

const DREADY_EMPTY: DataReady = DataReady {
    used: false,
    src: Src::Window,
    start: 0,
    size: 0,
    offset: 0,
};

/// `struct decode_table`.
struct DecodeTable {
    size: u32,
    decode_len: [i32; 16],
    decode_pos: [u32; 16],
    quick_bits: u32,
    quick_len: [u8; 1 << 10],
    quick_num: [u16; 1 << 10],
    decode_num: [u16; 306],
}

impl DecodeTable {
    fn zeroed() -> DecodeTable {
        DecodeTable {
            size: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: [0; 1 << 10],
            quick_num: [0; 1 << 10],
            decode_num: [0; 306],
        }
    }
}

/// `struct comp_state`.
struct CompState {
    initialized: bool,
    all_filters_applied: bool,
    switch_multivolume: bool,
    block_parsing_finished: bool,
    data_encrypted: bool,
    method: i32,
    #[allow(dead_code)]
    version: i32,
    window_size: i64,
    /// Empty = NULL.
    window_buf: Vec<u8>,
    filtered_buf: Vec<u8>,
    /// Copy of the block being decoded plus a few bytes of look-ahead.
    block_buf: Vec<u8>,
    window_mask: i64,
    write_ptr: i64,
    last_write_ptr: i64,
    last_unstore_ptr: i64,
    solid_offset: i64,
    cur_block_size: i64,
    last_len: i32,
    tables: [DecodeTable; 5],
    filters: VecDeque<FilterInfo>,
    last_block_start: i64,
    last_block_length: i64,
    dist_cache: [i32; 4],
    dready: [DataReady; 2],
}

/// `struct bit_reader`.
struct BitReader {
    bit_addr: i32,
    in_addr: i32,
}

/// `struct compressed_block_header`.
#[derive(Clone, Copy, Default)]
struct CompressedBlockHeader {
    block_flags_u8: u8,
    block_cksum: u8,
}

impl CompressedBlockHeader {
    fn bit_size(&self) -> u8 {
        self.block_flags_u8 & 7
    }
    fn byte_count(&self) -> u8 {
        (self.block_flags_u8 >> 3) & 7
    }
    fn is_table_present(&self) -> bool {
        (self.block_flags_u8 >> 7) & 1 != 0
    }
    fn is_last_block(&self) -> bool {
        (self.block_flags_u8 >> 6) & 1 != 0
    }
}

struct MainHeader {
    solid: bool,
    volume: bool,
    endarc: bool,
    vol_no: u32,
}

struct GenericHeader {
    split_after: bool,
    split_before: bool,
    #[allow(dead_code)]
    size: i32,
    last_header_id: i32,
}

/// `struct rar5`.
struct Rar5 {
    header_initialized: i32,
    skipped_magic: i32,
    skip_mode: i32,
    merge_mode: i32,
    #[allow(dead_code)]
    qlist_offset: u64,
    #[allow(dead_code)]
    rr_offset: u64,
    generic: GenericHeader,
    main: MainHeader,
    cstate: CompState,
    file: FileHeader,
    bits: BitReader,
    expected_vol_no: u32,
    last_block_hdr: CompressedBlockHeader,
    has_encrypted_entries: i32,
    headers_are_encrypted: i32,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// C: `consume`.
fn consume(ar: &mut ArchiveRead, how_many: i64) -> Status {
    if how_many == ar.read_consume(how_many) {
        Status::Ok
    } else {
        Status::Fatal
    }
}

/// C: `read_var` with `pvalue_len`: returns the value and the byte count
/// (nothing is consumed).
fn read_var_peek(ar: &mut ArchiveRead) -> Option<(u64, u64)> {
    let p = ar.read_ahead(8).data?;
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &b) in p.iter().take(8).enumerate() {
        result = result.wrapping_add(((b & 0x7F) as u64) << shift);
        if b & 0x80 == 0 {
            return Some((result, 1 + i as u64));
        }
        shift += 7;
    }
    Some((result, 9))
}

/// C: `read_var` without `pvalue_len` (consumes).
fn read_var(ar: &mut ArchiveRead) -> Option<u64> {
    let (v, len) = read_var_peek(ar)?;
    if consume(ar, len as i64) != Status::Ok {
        return None;
    }
    Some(v)
}

fn read_u32(ar: &mut ArchiveRead) -> Option<u32> {
    let v = archive_le32dec(ar.read_ahead(4).data?);
    if consume(ar, 4) == Status::Ok {
        Some(v)
    } else {
        None
    }
}

fn read_u64(ar: &mut ArchiveRead) -> Option<u64> {
    let v = archive_le64dec(ar.read_ahead(8).data?);
    if consume(ar, 8) == Status::Ok {
        Some(v)
    } else {
        None
    }
}

/// The C string semantics of `memcpy(buf, p, n); buf[n] = 0; use(buf)`.
fn c_str(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

#[inline]
fn byte_at(p: &[u8], i: usize) -> u8 {
    p.get(i).copied().unwrap_or(0)
}

fn skip_bits(bits: &mut BitReader, n: i32) {
    let new_bits = bits.bit_addr.wrapping_add(n);
    bits.in_addr = bits.in_addr.wrapping_add(new_bits >> 3);
    bits.bit_addr = new_bits & 7;
}

fn dist_cache_push(q: &mut [i32; 4], value: i32) {
    q[3] = q[2];
    q[2] = q[1];
    q[1] = q[0];
    q[0] = value;
}

fn dist_cache_touch(q: &mut [i32; 4], idx: usize) -> i32 {
    let dist = q[idx];
    let mut i = idx;
    while i > 0 {
        q[i] = q[i - 1];
        i -= 1;
    }
    q[0] = dist;
    dist
}

/// C: `create_decode_tables`.
fn create_decode_tables(bit_length: &[u8], table: &mut DecodeTable, size: usize) {
    let mut lc = [0i32; 16];
    table.decode_num = [0; 306];
    table.size = size as u32;
    table.quick_bits = if size == HUFF_NC { 10 } else { 7 };

    for &b in &bit_length[..size] {
        lc[(b & 15) as usize] += 1;
    }

    lc[0] = 0;
    table.decode_pos[0] = 0;
    table.decode_len[0] = 0;

    let mut upper_limit: i32 = 0;
    for i in 1..16 {
        upper_limit = upper_limit.wrapping_add(lc[i]);
        table.decode_len[i] = upper_limit.wrapping_mul(1i32 << (16 - i));
        table.decode_pos[i] = table.decode_pos[i - 1].wrapping_add(lc[i - 1] as u32);
        upper_limit = upper_limit.wrapping_shl(1);
    }

    let mut decode_pos_clone = table.decode_pos;

    for (i, &b) in bit_length[..size].iter().enumerate() {
        let clen = (b & 15) as usize;
        if clen > 0 {
            let last_pos = decode_pos_clone[clen] as i32;
            if last_pos >= 0 && (last_pos as usize) < table.decode_num.len() {
                table.decode_num[last_pos as usize] = i as u16;
            }
            decode_pos_clone[clen] = decode_pos_clone[clen].wrapping_add(1);
        }
    }

    let quick_data_size: i64 = 1i64 << table.quick_bits;
    let mut cur_len: i64 = 1;
    for code in 0..quick_data_size {
        let bit_field: i32 = (code as i32) << (16 - table.quick_bits);

        while cur_len < 16 && bit_field >= table.decode_len[cur_len as usize] {
            cur_len += 1;
        }

        table.quick_len[code as usize] = cur_len as u8;

        let mut dist = bit_field.wrapping_sub(table.decode_len[(cur_len - 1) as usize]);
        dist >>= 16 - cur_len;

        let pos = table.decode_pos[(cur_len & 15) as usize].wrapping_add(dist as u32) as i32;
        if cur_len < 16 && pos < size as i32 && pos >= 0 {
            table.quick_num[code as usize] = table.decode_num[pos as usize];
        } else {
            table.quick_num[code as usize] = 0;
        }
    }
}

/// C: `circular_memcpy`, into a fresh buffer of `end - start` bytes.
fn circular_copy(window: &[u8], mask: i64, start: i64, end: i64, dst: &mut [u8]) {
    let s = start & mask;
    let e = end & mask;
    let get = |idx: i64| -> u8 { window.get(idx as usize).copied().unwrap_or(0) };
    if s > e {
        let len1 = mask + 1 - s;
        let len2 = e;
        for k in 0..len1 {
            if let Some(d) = dst.get_mut(k as usize) {
                *d = get(s + k);
            }
        }
        for k in 0..len2 {
            if let Some(d) = dst.get_mut((len1 + k) as usize) {
                *d = get(k);
            }
        }
    } else {
        let n = end.wrapping_sub(start);
        let mut k = 0i64;
        while k < n {
            if let Some(d) = dst.get_mut(k as usize) {
                *d = get(s + k);
            }
            k += 1;
        }
    }
}

impl Rar5 {
    fn new() -> Rar5 {
        Rar5 {
            header_initialized: 0,
            skipped_magic: 0,
            skip_mode: 0,
            merge_mode: 0,
            qlist_offset: 0,
            rr_offset: 0,
            generic: GenericHeader {
                split_after: false,
                split_before: false,
                size: 0,
                last_header_id: 0,
            },
            main: MainHeader {
                solid: false,
                volume: false,
                endarc: false,
                vol_no: 0,
            },
            cstate: CompState {
                initialized: false,
                all_filters_applied: false,
                switch_multivolume: false,
                block_parsing_finished: false,
                data_encrypted: false,
                method: 0,
                version: 0,
                window_size: 0,
                window_buf: Vec::new(),
                filtered_buf: Vec::new(),
                block_buf: Vec::new(),
                window_mask: 0,
                write_ptr: 0,
                last_write_ptr: 0,
                last_unstore_ptr: 0,
                solid_offset: 0,
                cur_block_size: 0,
                last_len: 0,
                tables: [
                    DecodeTable::zeroed(),
                    DecodeTable::zeroed(),
                    DecodeTable::zeroed(),
                    DecodeTable::zeroed(),
                    DecodeTable::zeroed(),
                ],
                filters: VecDeque::new(),
                last_block_start: 0,
                last_block_length: 0,
                dist_cache: [0; 4],
                dready: [DREADY_EMPTY; 2],
            },
            file: FileHeader::zeroed(),
            bits: BitReader {
                bit_addr: 0,
                in_addr: 0,
            },
            expected_vol_no: 0,
            last_block_hdr: CompressedBlockHeader::default(),
            // Until enough data has been read, we cannot tell about any
            // encrypted entries yet.
            has_encrypted_entries: ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
            headers_are_encrypted: 0,
        }
    }

    // -----------------------------------------------------------------------
    // Filters
    // -----------------------------------------------------------------------

    // C: rar5.c:536 read_filter_data
    fn read_filter_data(&self, offset: u32) -> u32 {
        let mut linear = [0u8; 4];
        circular_copy(
            &self.cstate.window_buf,
            self.cstate.window_mask,
            offset as i64,
            offset as i64 + 4,
            &mut linear,
        );
        archive_le32dec(&linear)
    }

    fn write_filter_data(&mut self, offset: u32, value: u32) {
        let o = offset as usize;
        if let Some(d) = self.cstate.filtered_buf.get_mut(o..o + 4) {
            d.copy_from_slice(&value.to_le_bytes());
        }
    }

    // C: rar5.c:561 run_delta_filter
    fn run_delta_filter(&mut self, flt: &FilterInfo) -> Status {
        let mut src_pos: i64 = 0;
        let mask = self.cstate.window_mask;
        for i in 0..flt.channels {
            let mut prev_byte: u8 = 0;
            let mut dest_pos = i as i64;
            while dest_pos < flt.block_length {
                let idx = (self.cstate.solid_offset + flt.block_start + src_pos) & mask;
                let byte = self
                    .cstate
                    .window_buf
                    .get(idx as usize)
                    .copied()
                    .unwrap_or(0);
                prev_byte = prev_byte.wrapping_sub(byte);
                if let Some(d) = self.cstate.filtered_buf.get_mut(dest_pos as usize) {
                    *d = prev_byte;
                }
                src_pos += 1;
                dest_pos += flt.channels as i64;
            }
        }
        Status::Ok
    }

    // C: rar5.c:586 run_e8e9_filter
    fn run_e8e9_filter(&mut self, flt: &FilterInfo, extended: bool) -> Status {
        const FILE_SIZE: u32 = 0x1000000;
        let mask = self.cstate.window_mask;
        let base = self.cstate.solid_offset + flt.block_start;

        {
            let c = &mut self.cstate;
            circular_copy(
                &c.window_buf,
                mask,
                base,
                base + flt.block_length,
                &mut c.filtered_buf,
            );
        }

        let mut i: i64 = 0;
        while i < flt.block_length - 4 {
            let idx = (base + i) & mask;
            i += 1;
            let b = self
                .cstate
                .window_buf
                .get(idx as usize)
                .copied()
                .unwrap_or(0);

            // 0xE8 = x86 call, 0xE9 = x86 jmp.
            if b == 0xE8 || (extended && b == 0xE9) {
                let offset = ((i + flt.block_start) % FILE_SIZE as i64) as u32;

                let rd = (((base + i) as u32) as i64 & mask) as u32;
                let addr = self.read_filter_data(rd);

                if addr & 0x80000000 != 0 {
                    if (addr.wrapping_add(offset)) & 0x80000000 == 0 {
                        self.write_filter_data(i as u32, addr.wrapping_add(FILE_SIZE));
                    }
                } else if (addr.wrapping_sub(FILE_SIZE)) & 0x80000000 != 0 {
                    let naddr = addr.wrapping_sub(offset);
                    self.write_filter_data(i as u32, naddr);
                }

                i += 4;
            }
        }
        Status::Ok
    }

    // C: rar5.c:635 run_arm_filter
    fn run_arm_filter(&mut self, flt: &FilterInfo) -> Status {
        let mask = self.cstate.window_mask;
        let base = self.cstate.solid_offset + flt.block_start;

        {
            let c = &mut self.cstate;
            circular_copy(
                &c.window_buf,
                mask,
                base,
                base + flt.block_length,
                &mut c.filtered_buf,
            );
        }

        let mut i: i64 = 0;
        while i < flt.block_length - 3 {
            let idx = (base + i + 3) & mask;
            let b = self
                .cstate
                .window_buf
                .get(idx as usize)
                .copied()
                .unwrap_or(0);

            if b == 0xEB {
                // 0xEB = ARM's BL (branch + link) instruction.
                let rd = ((base + i) & (mask as u32 as i64)) as u32;
                let mut offset = self.read_filter_data(rd) & 0x00ffffff;
                offset = offset.wrapping_sub(((i + flt.block_start) / 4) as u32);
                offset = (offset & 0x00ffffff) | 0xeb000000;
                self.write_filter_data(i as u32, offset);
            }
            i += 4;
        }
        Status::Ok
    }

    // C: rar5.c:664 run_filter
    fn run_filter(&mut self, ar: &mut ArchiveRead, flt: &FilterInfo) -> Status {
        self.clear_data_ready_stack();
        self.cstate.filtered_buf = Vec::new();

        let len = flt.block_length.max(0) as usize;
        self.cstate.filtered_buf = vec![0u8; len];

        let ret = match flt.type_ {
            FILTER_DELTA => self.run_delta_filter(flt),
            FILTER_E8 | FILTER_E8E9 => self.run_e8e9_filter(flt, flt.type_ == FILTER_E8E9),
            FILTER_ARM => self.run_arm_filter(flt),
            _ => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Unsupported filter type: 0x{:x}",
                    flt.type_ as u32
                );
                return Status::Fatal;
            }
        };

        if ret != Status::Ok {
            return ret;
        }

        let lwp = self.cstate.last_write_ptr;
        if self.push_data_ready(ar, Src::Filtered, 0, len, lwp) != Status::Ok {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Stack overflow when submitting unpacked data",
            );
            return Status::Fatal;
        }

        self.cstate.last_write_ptr += flt.block_length;
        Status::Ok
    }

    // C: rar5.c:724 push_data
    fn push_data(&mut self, ar: &mut ArchiveRead, idx_begin: i64, idx_end: i64) {
        let wmask = self.cstate.window_mask;
        let solid_write_ptr = (self.cstate.solid_offset + self.cstate.last_write_ptr) & wmask;

        let idx_begin = idx_begin + self.cstate.solid_offset;
        let idx_end = idx_end + self.cstate.solid_offset;

        if (idx_begin & wmask) > (idx_end & wmask) {
            // The data is wrapped inside the window circular buffer.
            let frag1_size = self.cstate.window_size - (idx_begin & wmask);
            let frag2_size = idx_end & wmask;

            let lwp = self.cstate.last_write_ptr;
            self.push_data_ready(
                ar,
                Src::Window,
                solid_write_ptr as usize,
                frag1_size as usize,
                lwp,
            );
            self.push_data_ready(ar, Src::Window, 0, frag2_size as usize, lwp + frag1_size);

            self.cstate.last_write_ptr += frag1_size + frag2_size;
        } else {
            let lwp = self.cstate.last_write_ptr;
            self.push_data_ready(
                ar,
                Src::Window,
                solid_write_ptr as usize,
                ((idx_end - idx_begin) & wmask) as usize,
                lwp,
            );
            self.cstate.last_write_ptr += idx_end - idx_begin;
        }
    }

    fn push_window_data(&mut self, ar: &mut ArchiveRead, idx_begin: i64, idx_end: i64) {
        self.push_data(ar, idx_begin, idx_end);
    }

    // C: rar5.c:774 apply_filters
    fn apply_filters(&mut self, ar: &mut ArchiveRead) -> Status {
        self.cstate.all_filters_applied = false;

        if let Some(flt) = self.cstate.filters.front().copied() {
            if self.cstate.write_ptr > flt.block_start
                && self.cstate.write_ptr >= flt.block_start + flt.block_length
            {
                if self.cstate.last_write_ptr == flt.block_start {
                    let ret = self.run_filter(ar, &flt);
                    if ret != Status::Ok {
                        return ret;
                    }
                    self.cstate.filters.pop_front();
                } else {
                    // We can't run filters yet, dump the memory right before
                    // the filter.
                    let lwp = self.cstate.last_write_ptr;
                    self.push_window_data(ar, lwp, flt.block_start);
                }
                return Status::Retry;
            }
        }

        self.cstate.all_filters_applied = true;
        Status::Ok
    }

    // C: rar5.c:846 free_filters
    fn free_filters(&mut self) {
        self.cstate.filters.clear();
        self.cstate.last_block_start = 0;
        self.cstate.last_block_length = 0;
    }

    // C: rar5.c:871 reset_file_context
    fn reset_file_context(&mut self) {
        self.file = FileHeader::zeroed();

        if self.main.solid {
            self.cstate.solid_offset += self.cstate.write_ptr;
        } else {
            self.cstate.solid_offset = 0;
        }

        self.cstate.write_ptr = 0;
        self.cstate.last_write_ptr = 0;
        self.cstate.last_unstore_ptr = 0;

        self.file.redir_type = REDIR_TYPE_NONE;
        self.file.redir_flags = 0;

        self.free_filters();
    }

    fn init_window_mask(&mut self) {
        if self.cstate.window_size != 0 {
            self.cstate.window_mask = self.cstate.window_size - 1;
        } else {
            self.cstate.window_mask = 0;
        }
    }

    // -----------------------------------------------------------------------
    // Bit reader
    // -----------------------------------------------------------------------

    // C: rar5.c:1035 read_bits_32
    fn read_bits_32(&self, ar: &mut ArchiveRead, p: &[u8]) -> Result<u32, Status> {
        if (self.bits.in_addr as i64) >= self.cstate.cur_block_size {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of stream during extraction of data (#1)",
            );
            return Err(Status::Fatal);
        }
        let ia = self.bits.in_addr as usize;
        let ba = self.bits.bit_addr as u32;
        let mut bits: u32 = (byte_at(p, ia) as u32) << 24;
        bits |= (byte_at(p, ia + 1) as u32) << 16;
        bits |= (byte_at(p, ia + 2) as u32) << 8;
        bits |= byte_at(p, ia + 3) as u32;
        bits <<= ba;
        bits |= (byte_at(p, ia + 4) as u32) >> (8 - ba);
        Ok(bits)
    }

    // C: rar5.c:1055 read_bits_16
    fn read_bits_16(&self, ar: &mut ArchiveRead, p: &[u8]) -> Result<u16, Status> {
        if (self.bits.in_addr as i64) >= self.cstate.cur_block_size {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of stream during extraction of data (#2)",
            );
            return Err(Status::Fatal);
        }
        let ia = self.bits.in_addr as usize;
        let mut bits: i32 = (byte_at(p, ia) as i32) << 16;
        bits |= (byte_at(p, ia + 1) as i32) << 8;
        bits |= byte_at(p, ia + 2) as i32;
        bits >>= 8 - self.bits.bit_addr;
        Ok((bits & 0xffff) as u16)
    }

    // C: rar5.c:1080 read_consume_bits (n = up to 16)
    fn read_consume_bits(&mut self, ar: &mut ArchiveRead, p: &[u8], n: i32) -> Result<i32, Status> {
        if n == 0 || n > 16 {
            // This is a programmer error and should never happen in runtime.
            return Err(Status::Fatal);
        }
        let v = self.read_bits_16(ar, p)?;
        let mut num = v as i32;
        num >>= 16 - n;
        skip_bits(&mut self.bits, n);
        Ok(num)
    }

    // C: rar5.c:2684 decode_number
    fn decode_number(
        &mut self,
        ar: &mut ArchiveRead,
        which: usize,
        p: &[u8],
    ) -> Result<u16, Status> {
        let mut bitfield = self.read_bits_16(ar, p)?;
        bitfield &= 0xfffe;

        let table = &self.cstate.tables[which];
        if (bitfield as i32) < table.decode_len[table.quick_bits as usize] {
            let code = (bitfield >> (16 - table.quick_bits)) as usize;
            skip_bits(&mut self.bits, table.quick_len[code] as i32);
            return Ok(table.quick_num[code]);
        }

        let mut bits: i32 = 15;
        let mut i = table.quick_bits as i32 + 1;
        while i < 15 {
            if (bitfield as i32) < table.decode_len[i as usize] {
                bits = i;
                break;
            }
            i += 1;
        }

        skip_bits(&mut self.bits, bits);

        let mut dist = (bitfield as i32).wrapping_sub(table.decode_len[(bits - 1) as usize]);
        dist >>= 16 - bits;
        let mut pos = table.decode_pos[bits as usize].wrapping_add(dist as u32);

        if pos >= table.size {
            pos = 0;
        }

        Ok(table.decode_num.get(pos as usize).copied().unwrap_or(0))
    }

    // -----------------------------------------------------------------------
    // Header parsing
    // -----------------------------------------------------------------------

    // C: rar5.c:1263 parse_file_extra_hash
    fn parse_file_extra_hash(&mut self, ar: &mut ArchiveRead, extra_data_size: &mut i64) -> Status {
        let (hash_type, value_len) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        *extra_data_size = extra_data_size.wrapping_sub(value_len as i64);
        if consume(ar, value_len as i64) != Status::Ok {
            return Status::Eof;
        }

        // The file uses BLAKE2sp checksum algorithm instead of plain old CRC32.
        if hash_type == 0 {
            let hash_size = self.file.blake2sp.len();
            let p = match ar.read_ahead(hash_size).data {
                Some(p) => p,
                None => return Status::Eof,
            };
            self.file.has_blake2 = true;
            self.file.blake2sp.copy_from_slice(&p[..hash_size]);

            if consume(ar, hash_size as i64) != Status::Ok {
                return Status::Eof;
            }

            *extra_data_size = extra_data_size.wrapping_sub(hash_size as i64);
        } else {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unsupported hash type (0x{:x})",
                hash_type
            );
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: rar5.c:1307 parse_htime_item
    fn parse_htime_item(
        ar: &mut ArchiveRead,
        unix_time: bool,
        sec: &mut i64,
        nsec: &mut u32,
        extra_data_size: &mut i64,
    ) -> Status {
        if unix_time {
            let time_val = match read_u32(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            *extra_data_size = extra_data_size.wrapping_sub(4);
            *sec = time_val as i64;
        } else {
            let windows_time = match read_u64(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            let (s, ns) = ntfs_to_unix(windows_time);
            *sec = s;
            *nsec = ns;
            *extra_data_size = extra_data_size.wrapping_sub(8);
        }
        Status::Ok
    }

    // C: rar5.c:1329 parse_file_extra_version
    fn parse_file_extra_version(
        ar: &mut ArchiveRead,
        e: &mut Entry,
        extra_data_size: &mut i64,
    ) -> Status {
        // Flags are ignored.
        let (_flags, value_len) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        *extra_data_size = extra_data_size.wrapping_sub(value_len as i64);
        if consume(ar, value_len as i64) != Status::Ok {
            return Status::Eof;
        }

        let (version, value_len) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        *extra_data_size = extra_data_size.wrapping_sub(value_len as i64);
        if consume(ar, value_len as i64) != Status::Ok {
            return Status::Eof;
        }

        // extra_data_size should be zero here.

        let mut name = match e.pathname_utf8() {
            Some(n) => n.to_vec(),
            None => {
                ar.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Version entry without file name");
                return Status::Fatal;
            }
        };

        // Prepare a ;123 suffix for the filename.
        name.extend_from_slice(format!(";{}", version).as_bytes());
        e.update_pathname_utf8(&name[..]);
        Status::Ok
    }

    // C: rar5.c:1383 parse_file_extra_htime
    fn parse_file_extra_htime(
        &mut self,
        ar: &mut ArchiveRead,
        e: &mut Entry,
        extra_data_size: &mut i64,
    ) -> Status {
        const IS_UNIX: u64 = 0x01;
        const HAS_MTIME: u64 = 0x02;
        const HAS_CTIME: u64 = 0x04;
        const HAS_ATIME: u64 = 0x08;
        const HAS_UNIX_NS: u64 = 0x10;

        let (flags, value_len) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        *extra_data_size = extra_data_size.wrapping_sub(value_len as i64);
        if consume(ar, value_len as i64) != Status::Ok {
            return Status::Eof;
        }

        // C: `char unix_time = flags & IS_UNIX` etc. (truncated to char).
        let unix_time = (flags & IS_UNIX) as u8 != 0;
        let has_unix_ns = unix_time && (flags & HAS_UNIX_NS) as u8 != 0;
        let has_mtime = (flags & HAS_MTIME) as u8 != 0;
        let has_atime = (flags & HAS_ATIME) as u8 != 0;
        let has_ctime = (flags & HAS_CTIME) as u8 != 0;
        self.file.e_atime_ns = 0;
        self.file.e_ctime_ns = 0;
        self.file.e_mtime_ns = 0;

        if has_mtime {
            let f = &mut self.file;
            let _ = Self::parse_htime_item(
                ar,
                unix_time,
                &mut f.e_mtime,
                &mut f.e_mtime_ns,
                extra_data_size,
            );
        }
        if has_ctime {
            let f = &mut self.file;
            let _ = Self::parse_htime_item(
                ar,
                unix_time,
                &mut f.e_ctime,
                &mut f.e_ctime_ns,
                extra_data_size,
            );
        }
        if has_atime {
            let f = &mut self.file;
            let _ = Self::parse_htime_item(
                ar,
                unix_time,
                &mut f.e_atime,
                &mut f.e_atime_ns,
                extra_data_size,
            );
        }

        if has_mtime && has_unix_ns {
            match read_u32(ar) {
                Some(v) => self.file.e_mtime_ns = v,
                None => return Status::Eof,
            }
            *extra_data_size = extra_data_size.wrapping_sub(4);
        }
        if has_ctime && has_unix_ns {
            match read_u32(ar) {
                Some(v) => self.file.e_ctime_ns = v,
                None => return Status::Eof,
            }
            *extra_data_size = extra_data_size.wrapping_sub(4);
        }
        if has_atime && has_unix_ns {
            match read_u32(ar) {
                Some(v) => self.file.e_atime_ns = v,
                None => return Status::Eof,
            }
            *extra_data_size = extra_data_size.wrapping_sub(4);
        }

        // The seconds and nanoseconds are either together, or separated in
        // two fields so we parse them, then set the archive_entry's times.
        if has_mtime {
            e.set_mtime(self.file.e_mtime, self.file.e_mtime_ns as i64);
        }
        if has_ctime {
            e.set_ctime(self.file.e_ctime, self.file.e_ctime_ns as i64);
        }
        if has_atime {
            e.set_atime(self.file.e_atime, self.file.e_atime_ns as i64);
        }
        Status::Ok
    }

    // C: rar5.c:1466 parse_file_extra_redir
    fn parse_file_extra_redir(
        &mut self,
        ar: &mut ArchiveRead,
        e: &mut Entry,
        extra_data_size: &mut i64,
    ) -> Status {
        let (v, value_size) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        self.file.redir_type = v;
        if consume(ar, value_size as i64) != Status::Ok {
            return Status::Eof;
        }
        *extra_data_size = extra_data_size.wrapping_sub(value_size as i64);

        let (v, value_size) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        self.file.redir_flags = v;
        if consume(ar, value_size as i64) != Status::Ok {
            return Status::Eof;
        }
        *extra_data_size = extra_data_size.wrapping_sub(value_size as i64);

        let target_size = match read_var(ar) {
            Some(v) => v as usize,
            None => return Status::Eof,
        };
        *extra_data_size = extra_data_size.wrapping_sub(target_size.wrapping_add(1) as i64);

        if target_size > MAX_NAME_IN_CHARS - 1 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Link target is too long");
            return Status::Fatal;
        }

        if target_size == 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "No link target specified");
            return Status::Fatal;
        }

        let target: Vec<u8> = match ar.read_ahead(target_size).data {
            Some(p) => c_str(&p[..target_size]).to_vec(),
            None => return Status::Eof,
        };

        if consume(ar, target_size as i64) != Status::Ok {
            return Status::Eof;
        }

        match self.file.redir_type {
            REDIR_TYPE_UNIXSYMLINK | REDIR_TYPE_WINSYMLINK => {
                e.set_filetype(AE_IFLNK);
                e.update_symlink_utf8(&target[..]);
                if self.file.redir_flags & REDIR_SYMLINK_IS_DIR != 0 {
                    e.set_symlink_type(AE_SYMLINK_TYPE_DIRECTORY);
                } else {
                    e.set_symlink_type(AE_SYMLINK_TYPE_FILE);
                }
            }
            REDIR_TYPE_HARDLINK => {
                e.set_filetype(AE_IFREG);
                e.update_hardlink_utf8(&target[..]);
            }
            _ => {
                // Unknown redir type, skip it.
            }
        }
        Status::Ok
    }

    // C: rar5.c:1537 parse_file_extra_owner
    fn parse_file_extra_owner(
        ar: &mut ArchiveRead,
        e: &mut Entry,
        extra_data_size: &mut i64,
    ) -> Status {
        let (flags, value_size) = match read_var_peek(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };
        if consume(ar, value_size as i64) != Status::Ok {
            return Status::Eof;
        }
        *extra_data_size = extra_data_size.wrapping_sub(value_size as i64);

        for (flag, is_user) in [(OWNER_USER_NAME, true), (OWNER_GROUP_NAME, false)] {
            if flags & flag == 0 {
                continue;
            }
            let name_size = match read_var(ar) {
                Some(v) => v as usize,
                None => return Status::Eof,
            };
            *extra_data_size = extra_data_size.wrapping_sub(name_size.wrapping_add(1) as i64);

            let name_len = if name_size >= OWNER_MAXNAMELEN {
                OWNER_MAXNAMELEN - 1
            } else {
                name_size
            };
            let name: Vec<u8> = match ar.read_ahead(name_size).data {
                Some(p) => c_str(&p[..name_len]).to_vec(),
                None => return Status::Eof,
            };
            if consume(ar, name_size as i64) != Status::Ok {
                return Status::Eof;
            }
            if is_user {
                e.set_uname(&name[..]);
            } else {
                e.set_gname(&name[..]);
            }
        }
        for (flag, is_user) in [(OWNER_USER_UID, true), (OWNER_GROUP_GID, false)] {
            if flags & flag == 0 {
                continue;
            }
            let (id, value_size) = match read_var_peek(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            if consume(ar, value_size as i64) != Status::Ok {
                return Status::Eof;
            }
            *extra_data_size = extra_data_size.wrapping_sub(value_size as i64);
            if is_user {
                e.set_uid(id as i64);
            } else {
                e.set_gid(id as i64);
            }
        }
        Status::Ok
    }

    // C: rar5.c:1617 process_head_file_extra
    fn process_head_file_extra(
        &mut self,
        ar: &mut ArchiveRead,
        e: &mut Entry,
        mut extra_data_size: i64,
    ) -> Status {
        while extra_data_size > 0 {
            // Make sure we won't fail if the file declares only unsupported
            // attributes.
            let ret;

            let (mut extra_field_size, var_size) = match read_var_peek(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            extra_data_size = extra_data_size.wrapping_sub(var_size as i64);
            if consume(ar, var_size as i64) != Status::Ok {
                return Status::Eof;
            }

            let (extra_field_id, var_size) = match read_var_peek(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            extra_field_size = extra_field_size.wrapping_sub(var_size);
            extra_data_size = extra_data_size.wrapping_sub(var_size as i64);
            if consume(ar, var_size as i64) != Status::Ok {
                return Status::Eof;
            }

            match extra_field_id {
                EX_HASH => ret = self.parse_file_extra_hash(ar, &mut extra_data_size),
                EX_HTIME => ret = self.parse_file_extra_htime(ar, e, &mut extra_data_size),
                EX_REDIR => ret = self.parse_file_extra_redir(ar, e, &mut extra_data_size),
                EX_UOWNER => ret = Self::parse_file_extra_owner(ar, e, &mut extra_data_size),
                EX_VERSION => ret = Self::parse_file_extra_version(ar, e, &mut extra_data_size),
                _ => {
                    if extra_field_id == EX_CRYPT {
                        // Mark the entry as encrypted.
                        e.set_is_data_encrypted(true);
                        self.has_encrypted_entries = 1;
                        self.cstate.data_encrypted = true;
                    }
                    // EX_SUBDATA and unknown: skip unsupported entry.
                    let _ = EX_SUBDATA;
                    extra_data_size = extra_data_size.wrapping_sub(extra_field_size as i64);
                    if consume(ar, extra_field_size as i64) != Status::Ok {
                        return Status::Eof;
                    }
                    // Don't fail on unsupported attribute -- we've handled it
                    // by skipping over it.
                    ret = Status::Ok;
                }
            }

            if ret != Status::Ok {
                // Forward any errors signalled by the attribute parsing
                // functions.
                return ret;
            }
        }

        if extra_data_size != 0 {
            // We didn't skip everything, or we skipped too much; either way,
            // there's an error in this parsing function.
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "unsupported structure of file header extra data",
            );
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: rar5.c:1706 file_entry_sanity_checks
    fn file_entry_sanity_checks(
        ar: &mut ArchiveRead,
        block_flags: u64,
        is_dir: bool,
        unpacked_size: u64,
        packed_size: u64,
    ) -> Status {
        if is_dir {
            let declares_data_size = unpacked_size != 0 || packed_size != 0;
            // FILE entries for directories still declare HFL_DATA in block
            // flags, even though attaching data to such blocks doesn't make
            // much sense.
            if declares_data_size {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "directory entries cannot have any data",
                );
                return Status::Fatal;
            }
        } else {
            let declares_hfl_data = (block_flags & HFL_DATA) != 0;
            if !declares_hfl_data {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "no data found in file/service block",
                );
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    // C: rar5.c:1733 process_head_file
    fn process_head_file(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        block_flags: u64,
    ) -> Status {
        const DIRECTORY: u64 = 0x0001;
        const UTIME: u64 = 0x0002;
        const CRC32: u64 = 0x0004;
        const UNKNOWN_UNPACKED_SIZE: u64 = 0x0008;
        const ATTR_READONLY: u64 = 0x1;
        const ATTR_HIDDEN: u64 = 0x2;
        const ATTR_SYSTEM: u64 = 0x4;
        const ATTR_DIRECTORY: u64 = 0x10;
        const SOLID: u64 = 0x0040;
        const HOST_WINDOWS: u64 = 0;
        const HOST_UNIX: u64 = 1;

        let mut extra_data_size: i64 = 0;
        let mut data_size: u64 = 0;
        let mut mtime: u32 = 0;
        let mut crc: u32 = 0;

        entry.clear();

        // Do not reset file context if we're switching archives.
        if !self.cstate.switch_multivolume {
            self.reset_file_context();
        }

        if block_flags & HFL_EXTRA_DATA != 0 {
            let edata_size = match read_var(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            // Intentional type cast from unsigned to signed.
            extra_data_size = edata_size as i64;
        }

        if block_flags & HFL_DATA != 0 {
            data_size = match read_var(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
            self.file.bytes_remaining = data_size as i64;
        } else {
            self.file.bytes_remaining = 0;
        }

        let file_flags = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        let unpacked_size = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        if file_flags & UNKNOWN_UNPACKED_SIZE != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Files with unknown unpacked size are not supported",
            );
            return Status::Fatal;
        }

        self.file.dir = (file_flags & DIRECTORY) > 0;

        let sanity_ret = Self::file_entry_sanity_checks(
            ar,
            block_flags,
            self.file.dir,
            unpacked_size,
            data_size,
        );
        if sanity_ret != Status::Ok {
            return sanity_ret;
        }

        let file_attr = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        if file_flags & UTIME != 0 {
            mtime = match read_u32(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
        }

        if file_flags & CRC32 != 0 {
            crc = match read_u32(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };
        }

        let compression_info = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        let c_method = ((compression_info >> 7) & 0x7) as i32;
        let c_version = (compression_info & 0x3f) as i32;

        // RAR5 seems to limit the dictionary size to 64MB.
        let window_size: u64 = if self.file.dir {
            0
        } else {
            G_UNPACK_WINDOW_SIZE << ((compression_info >> 10) & 15)
        };
        self.cstate.method = c_method;
        self.cstate.version = c_version + 50;
        self.file.solid = (compression_info & SOLID) > 0;

        // Archives which declare solid files without initializing the window
        // buffer first are invalid, unless previous data was encrypted, in
        // which case we may never have had the chance.
        if self.file.solid && !self.cstate.data_encrypted && self.cstate.window_buf.is_empty() {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Declared solid file, but no window buffer initialized yet.",
            );
            return Status::Fatal;
        }

        // Check if window_size is a sane value. Also, if the file is not
        // declared as a directory, disallow window_size == 0.
        if window_size > 64 * 1024 * 1024 || (!self.file.dir && window_size == 0) {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Declared dictionary size is not supported.",
            );
            return Status::Fatal;
        }

        if self.file.solid {
            // Re-check if current window size is the same as previous window
            // size (for solid files only).
            if self.file.solid_window_size > 0 && self.file.solid_window_size != window_size as i64
            {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Window size for this solid file doesn't match the window size used in previous solid file. ",
                );
                return Status::Fatal;
            }
        } else {
            self.cstate.data_encrypted = false; // Reset for new buffer
        }

        if self.cstate.window_size < window_size as i64 && !self.cstate.window_buf.is_empty() {
            // The `data_ready` stack contains references into the window
            // buffer: dispose of all entries before reallocating.
            self.clear_data_ready_stack();
            self.cstate.window_buf.resize(window_size as usize, 0);
        }

        self.cstate.window_size = window_size as i64;

        if self.file.solid && self.file.solid_window_size == 0 {
            // Solid files have to have the same window_size across whole
            // archive. Remember the window_size parameter for first solid
            // file found.
            self.file.solid_window_size = self.cstate.window_size;
        }

        self.init_window_mask();

        self.file.service = false;

        let host_os = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        if host_os == HOST_WINDOWS {
            // Host OS is Windows.
            let mode: u32 = if file_attr & ATTR_DIRECTORY != 0 {
                if file_attr & ATTR_READONLY != 0 {
                    0o555 | AE_IFDIR
                } else {
                    0o755 | AE_IFDIR
                }
            } else if file_attr & ATTR_READONLY != 0 {
                0o444 | AE_IFREG
            } else {
                0o644 | AE_IFREG
            };

            entry.set_mode(mode);

            if file_attr & (ATTR_READONLY | ATTR_HIDDEN | ATTR_SYSTEM) != 0 {
                let mut flags: Vec<&str> = Vec::new();
                if file_attr & ATTR_READONLY != 0 {
                    flags.push("rdonly");
                }
                if file_attr & ATTR_HIDDEN != 0 {
                    flags.push("hidden");
                }
                if file_attr & ATTR_SYSTEM != 0 {
                    flags.push("system");
                }
                entry.copy_fflags_text(flags.join(",").as_bytes());
            }
        } else if host_os == HOST_UNIX {
            // Host OS is Unix.
            entry.set_mode(file_attr as u32);
        } else {
            // Unknown host OS.
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unsupported Host OS: 0x{:x}",
                host_os
            );
            return Status::Fatal;
        }

        let name_size = match read_var(ar) {
            Some(v) => v as usize,
            None => return Status::Eof,
        };

        if name_size > MAX_NAME_IN_CHARS - 1 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Filename is too long");
            return Status::Fatal;
        }

        if name_size == 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "No filename specified");
            return Status::Fatal;
        }

        let name: Vec<u8> = match ar.read_ahead(name_size).data {
            Some(p) => c_str(&p[..name_size]).to_vec(),
            None => return Status::Eof,
        };
        if consume(ar, name_size as i64) != Status::Ok {
            return Status::Eof;
        }

        entry.update_pathname_utf8(&name[..]);

        if extra_data_size > 0 {
            let ret = self.process_head_file_extra(ar, entry, extra_data_size);
            if ret != Status::Ok {
                return ret;
            }
        }

        if file_flags & UNKNOWN_UNPACKED_SIZE == 0 {
            self.file.unpacked_size = unpacked_size as i64;
            if self.file.redir_type == REDIR_TYPE_NONE {
                entry.set_size(unpacked_size as i64);
            }
        }

        if file_flags & UTIME != 0 {
            entry.set_mtime(mtime as i64, 0);
        }

        if file_flags & CRC32 != 0 {
            self.file.stored_crc32 = crc;
        }

        if !self.cstate.switch_multivolume {
            // Do not reinitialize unpacking state if we're switching archives.
            self.cstate.block_parsing_finished = true;
            self.cstate.all_filters_applied = true;
            self.cstate.initialized = false;
        }

        if self.generic.split_before {
            // If now we're standing on a header that has a 'split before'
            // mark, it means we're standing on a 'continuation' file header.
            // Signal the caller that if it wants to move to another file, it
            // must call rar5_read_header() function again.
            Status::Retry
        } else {
            Status::Ok
        }
    }

    // C: rar5.c:2063 process_head_service
    fn process_head_service(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        block_flags: u64,
    ) -> Status {
        // Process this SERVICE block the same way as FILE blocks.
        let ret = self.process_head_file(ar, entry, block_flags);
        if ret != Status::Ok {
            return ret;
        }

        self.file.service = true;

        // But skip the data part automatically. It's no use for the user
        // anyway.
        let ret = self.rar5_read_data_skip(ar);
        if ret != Status::Ok {
            return ret;
        }

        // After skipping, try parsing another block automatically.
        Status::Retry
    }

    // C: rar5.c:1231 process_main_locator_extra_block
    fn process_main_locator_extra_block(&mut self, ar: &mut ArchiveRead) -> Status {
        const QLIST: u64 = 0x01;
        const RECOVERY: u64 = 0x02;

        let locator_flags = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        if locator_flags & QLIST != 0 {
            match read_var(ar) {
                Some(v) => self.qlist_offset = v,
                None => return Status::Eof,
            }
        }

        if locator_flags & RECOVERY != 0 {
            match read_var(ar) {
                Some(v) => self.rr_offset = v,
                None => return Status::Eof,
            }
        }
        Status::Ok
    }

    // C: rar5.c:2084 process_head_main
    fn process_head_main(&mut self, ar: &mut ArchiveRead, block_flags: u64) -> Status {
        const VOLUME: u64 = 0x0001;
        const VOLUME_NUMBER: u64 = 0x0002;
        const SOLID: u64 = 0x0004;
        const LOCATOR: u64 = 0x01;

        let extra_data_size: u64 = if block_flags & HFL_EXTRA_DATA != 0 {
            match read_var(ar) {
                Some(v) => v,
                None => return Status::Eof,
            }
        } else {
            0
        };

        let archive_flags = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        self.main.volume = (archive_flags & VOLUME) > 0;
        self.main.solid = (archive_flags & SOLID) > 0;

        if archive_flags & VOLUME_NUMBER != 0 {
            let v = match read_var(ar) {
                Some(v) => v,
                None => return Status::Eof,
            };

            if v > u32::MAX as u64 {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid volume number");
                return Status::Fatal;
            }

            self.main.vol_no = v as u32;
        } else {
            self.main.vol_no = 0;
        }

        if self.expected_vol_no > 0 && self.main.vol_no != self.expected_vol_no {
            // Returning EOF instead of FATAL because of strange libarchive
            // behavior. When opening multiple files via
            // archive_read_open_filenames(), after reading up the whole last
            // file, the __archive_read_ahead function wraps up to the first
            // archive instead of returning EOF.
            return Status::Eof;
        }

        if extra_data_size == 0 {
            // Early return.
            return Status::Ok;
        }

        let extra_field_size = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        let extra_field_id = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        if extra_field_size == 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid extra field size");
            return Status::Fatal;
        }

        match extra_field_id {
            LOCATOR => {
                let ret = self.process_main_locator_extra_block(ar);
                if ret != Status::Ok {
                    // Error while parsing main locator extra block.
                    return ret;
                }
            }
            _ => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Unsupported extra type (0x{:x})",
                    extra_field_id
                );
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    // C: rar5.c:2192 skip_unprocessed_bytes
    fn skip_unprocessed_bytes(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.file.bytes_remaining != 0 {
            // Use different skipping method in block merging mode than in
            // normal mode.
            if self.merge_mode != 0 {
                let ret = consume(ar, self.file.bytes_remaining);
                if ret != Status::Ok {
                    return ret;
                }
                self.file.bytes_remaining = 0;
            } else {
                let ret = self.rar5_read_data_skip(ar);
                if ret != Status::Ok {
                    return ret;
                }
            }
        }
        Status::Ok
    }

    // C: rar5.c:2273 process_base_block
    fn process_base_block(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        const SMALLEST_RAR5_BLOCK_SIZE: usize = 3;
        const HEAD_MARK: u64 = 0x00;
        const HEAD_MAIN: u64 = 0x01;
        const HEAD_FILE: u64 = 0x02;
        const HEAD_SERVICE: u64 = 0x03;
        const HEAD_CRYPT: u64 = 0x04;
        const HEAD_ENDARC: u64 = 0x05;

        // Skip any unprocessed data for this file.
        let ret = self.skip_unprocessed_bytes(ar);
        if ret != Status::Ok {
            return ret;
        }

        // Read the expected CRC32 checksum.
        let hdr_crc = match read_u32(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        // Read header size.
        let (raw_hdr_size, hdr_size_len) = match read_var_peek(ar) {
            Some((v, l)) => (v as usize, l as usize),
            None => return Status::Eof,
        };

        let hdr_size = raw_hdr_size.wrapping_add(hdr_size_len);

        // Sanity check, maximum header size for RAR5 is 2MB.
        if hdr_size > 2 * 1024 * 1024 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Base block header is too large");
            return Status::Fatal;
        }

        // Additional sanity checks to weed out invalid files.
        if raw_hdr_size == 0 || hdr_size_len == 0 || hdr_size < SMALLEST_RAR5_BLOCK_SIZE {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too small block encountered ({} bytes)",
                raw_hdr_size
            );
            return Status::Fatal;
        }

        // Read the whole header data into memory, maximum memory use here is
        // 2MB.
        let computed_crc = match ar.read_ahead(hdr_size).data {
            Some(p) => crc32(0, &p[..hdr_size]),
            None => return Status::Eof,
        };

        // Verify the CRC32 of the header data.
        if computed_crc != hdr_crc {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Header CRC error");
            return Status::Fatal;
        }

        // If the checksum is OK, we proceed with parsing.
        if consume(ar, hdr_size_len as i64) != Status::Ok {
            return Status::Eof;
        }

        let header_id = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        let header_flags = match read_var(ar) {
            Some(v) => v,
            None => return Status::Eof,
        };

        self.generic.split_after = (header_flags & HFL_SPLIT_AFTER) > 0;
        self.generic.split_before = (header_flags & HFL_SPLIT_BEFORE) > 0;
        self.generic.size = hdr_size as i32;
        self.generic.last_header_id = header_id as i32;
        self.main.endarc = false;

        // Those are possible header ids in RARv5.
        match header_id {
            HEAD_MAIN => {
                let ret = self.process_head_main(ar, header_flags);

                // Main header doesn't have any files in it, so it's pointless
                // to return to the caller. Retry to next header, which should
                // be HEAD_FILE/HEAD_SERVICE.
                if ret == Status::Ok {
                    return Status::Retry;
                }
                ret
            }
            HEAD_SERVICE => self.process_head_service(ar, entry, header_flags),
            HEAD_FILE => self.process_head_file(ar, entry, header_flags),
            HEAD_CRYPT => {
                entry.set_is_metadata_encrypted(true);
                entry.set_is_data_encrypted(true);
                self.has_encrypted_entries = 1;
                self.headers_are_encrypted = 1;
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Encryption is not supported");
                Status::Fatal
            }
            HEAD_ENDARC => {
                self.main.endarc = true;

                // After encountering an end of file marker, we need to take
                // into consideration if this archive is continued in another
                // file (i.e. is it part01.rar: is there a part02.rar?)
                if self.main.volume {
                    // In case there is part02.rar, position the read pointer
                    // in a proper place, so we can resume parsing.
                    let ret = self.scan_for_signature(ar);
                    if ret == Status::Fatal {
                        Status::Eof
                    } else {
                        if self.expected_vol_no == u32::MAX {
                            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Header error");
                            return Status::Fatal;
                        }

                        self.expected_vol_no = self.main.vol_no.wrapping_add(1);
                        Status::Ok
                    }
                } else {
                    Status::Eof
                }
            }
            HEAD_MARK => Status::Eof,
            _ => {
                if header_flags & HFL_SKIP_IF_UNKNOWN == 0 {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Header type error");
                    Status::Fatal
                } else {
                    // If the block is marked as 'skip if unknown', do as the
                    // flag says: skip the block instead on failing on it.
                    Status::Retry
                }
            }
        }
    }

    // C: rar5.c:2443 skip_base_block
    fn skip_base_block(&mut self, ar: &mut ArchiveRead) -> Status {
        // Create a new local archive_entry structure that will be operated on
        // by header reader; operations on this archive_entry will be
        // discarded.
        let mut entry = Entry::new();
        let ret = self.process_base_block(ar, &mut entry);

        if ret == Status::Fatal {
            return ret;
        }

        if self.generic.last_header_id == 2 && self.generic.split_before {
            return Status::Ok;
        }

        if ret == Status::Ok {
            Status::Retry
        } else {
            ret
        }
    }

    // C: rar5.c:2467 try_skip_sfx
    fn try_skip_sfx(ar: &mut ArchiveRead) -> Status {
        {
            let p = match ar.read_ahead(7).data {
                Some(p) => p,
                None => return Status::Eof,
            };
            if !((p[0] == b'M' && p[1] == b'Z') || p[..4] == *b"\x7FELF") {
                return Status::Ok;
            }
        }

        let mut total: usize = 0;
        let mut window: isize = 4096;

        while total + window as usize <= 1024 * 512 {
            // Scan the window for the signature; yields (found, skip).
            let (found, skip) = {
                let a = ar.read_ahead(window as usize);
                let h = match a.data {
                    Some(h) => h,
                    None => {
                        // Remaining bytes are less than window.
                        window >>= 1;
                        if window < 0x40 {
                            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Couldn't find out RAR header");
                            return Status::Fatal;
                        }
                        continue;
                    }
                };
                let bytes = a.avail;
                if bytes < 0x40 {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Couldn't find out RAR header");
                    return Status::Fatal;
                }
                // Scan ahead until we find something that looks like the RAR
                // header.
                let q = bytes as usize;
                let mut p = 0usize;
                let mut found = false;
                while p + 8 < q {
                    if h[p..p + 8] == RAR5_SIGNATURE {
                        found = true;
                        break;
                    }
                    p += 0x10;
                }
                (found, p)
            };
            ar.read_consume(skip as i64);
            if found {
                return Status::Ok;
            }
            total += skip;
        }

        Status::Ok
    }

    // C: rar5.c:1209 init_header
    fn init_header(ar: &mut ArchiveRead) {
        ar.archive.archive_format = ARCHIVE_FORMAT_RAR_V5;
        ar.archive.archive_format_name = Some(Cow::Borrowed("RAR5"));
    }

    // C: rar5.c:2523 rar5_read_header
    fn rar5_read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        // It should be sufficient to call archive_read_next_header() for a
        // reader to determine if an entry is encrypted or not.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        if self.header_initialized == 0 {
            Self::init_header(ar);
            let ret = Self::try_skip_sfx(ar);
            if ret < Status::Warn {
                return ret;
            }
            self.header_initialized = 1;
        }

        if self.skipped_magic == 0 {
            if consume(ar, RAR5_SIGNATURE.len() as i64) != Status::Ok {
                return Status::Eof;
            }
            self.skipped_magic = 1;
        }

        loop {
            let ret = self.process_base_block(ar, entry);
            if !(ret == Status::Retry || (self.main.endarc && ret == Status::Ok)) {
                return ret;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Unpacking
    // -----------------------------------------------------------------------

    // C: rar5.c:2560 init_unpack
    fn init_unpack(&mut self) {
        self.file.calculated_crc32 = 0;
        self.init_window_mask();

        self.cstate.window_buf = Vec::new();
        self.cstate.filtered_buf = Vec::new();

        if self.cstate.window_size > 0 {
            self.cstate.window_buf = vec![0u8; self.cstate.window_size as usize];
            self.cstate.filtered_buf = vec![0u8; self.cstate.window_size as usize];
        }

        self.clear_data_ready_stack();

        self.cstate.write_ptr = 0;
        self.cstate.last_write_ptr = 0;

        for t in self.cstate.tables.iter_mut() {
            *t = DecodeTable::zeroed();
        }
    }

    // C: rar5.c:2587 update_crc
    fn update_crc(file: &mut FileHeader, skip_mode: i32, p: &[u8]) {
        let verify_crc = skip_mode == 0;

        if verify_crc {
            // Don't update CRC32 if the file doesn't have the `stored_crc32`
            // info filled in.
            if file.stored_crc32 > 0 {
                file.calculated_crc32 = crc32(file.calculated_crc32, p);
            }

            // Check if the file uses an optional BLAKE2sp checksum algorithm.
            if file.has_blake2 {
                file.b2state.update(p);
            }
        }
    }

    // C: rar5.c:2728 parse_tables
    fn parse_tables(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> Status {
        const ESCAPE: i32 = 15;
        let mut bit_length = [0u8; HUFF_BC];
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut nibble_mask: u8 = 0xF0;
        let mut nibble_shift: u8 = 4;

        // The data for table generation is compressed using a simple
        // RLE-like algorithm when storing zeroes, so we need to unpack it
        // first.
        let mut w = 0usize;
        let mut i: i64 = 0;
        while w < HUFF_BC {
            if i >= self.cstate.cur_block_size {
                // Truncated data, can't continue.
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated data in huffman tables",
                );
                return Status::Fatal;
            }

            let mut value = ((byte_at(p, i as usize) & nibble_mask) >> nibble_shift) as i32;

            if nibble_mask == 0x0F {
                i += 1;
            }

            nibble_mask ^= 0xFF;
            nibble_shift ^= 4;

            // Values smaller than 15 is data, so we write it directly. Value
            // 15 is a flag telling us that we need to unpack more bytes.
            if value == ESCAPE {
                value = ((byte_at(p, i as usize) & nibble_mask) >> nibble_shift) as i32;
                if nibble_mask == 0x0F {
                    i += 1;
                }
                nibble_mask ^= 0xFF;
                nibble_shift ^= 4;

                if value == 0 {
                    // We sometimes need to write the actual value of 15, so
                    // this case handles that.
                    bit_length[w] = ESCAPE as u8;
                    w += 1;
                } else {
                    // Fill zeroes.
                    let mut k = 0;
                    while k < value + 2 && w < HUFF_BC {
                        bit_length[w] = 0;
                        w += 1;
                        k += 1;
                    }
                }
            } else {
                bit_length[w] = value as u8;
                w += 1;
            }
        }

        self.bits.in_addr = i as i32;
        self.bits.bit_addr = (nibble_shift ^ 4) as i32;

        create_decode_tables(&bit_length, &mut self.cstate.tables[T_BD], HUFF_BC);

        let mut i = 0usize;
        while i < HUFF_TABLE_SIZE {
            let num = match self.decode_number(ar, T_BD, p) {
                Ok(n) => n,
                Err(_) => {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Decoding huffman tables failed");
                    return Status::Fatal;
                }
            };

            if num < 16 {
                // 0..15: store directly.
                table[i] = num as u8;
                i += 1;
            } else if num < 18 {
                // 16..17: repeat previous code.
                let mut n = match self.read_bits_16(ar, p) {
                    Ok(n) => n,
                    Err(r) => return r,
                };

                if num == 16 {
                    n >>= 13;
                    n += 3;
                    skip_bits(&mut self.bits, 3);
                } else {
                    n >>= 9;
                    n += 11;
                    skip_bits(&mut self.bits, 7);
                }

                if i > 0 {
                    while n > 0 && i < HUFF_TABLE_SIZE {
                        n -= 1;
                        table[i] = table[i - 1];
                        i += 1;
                    }
                } else {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unexpected error when decoding huffman tables",
                    );
                    return Status::Fatal;
                }
            } else {
                // Other codes: fill with zeroes `n` times.
                let mut n = match self.read_bits_16(ar, p) {
                    Ok(n) => n,
                    Err(r) => return r,
                };

                if num == 18 {
                    n >>= 13;
                    n += 3;
                    skip_bits(&mut self.bits, 3);
                } else {
                    n >>= 9;
                    n += 11;
                    skip_bits(&mut self.bits, 7);
                }

                while n > 0 && i < HUFF_TABLE_SIZE {
                    n -= 1;
                    table[i] = 0;
                    i += 1;
                }
            }
        }

        let mut idx = 0usize;
        create_decode_tables(&table[idx..], &mut self.cstate.tables[T_LD], HUFF_NC);
        idx += HUFF_NC;
        create_decode_tables(&table[idx..], &mut self.cstate.tables[T_DD], HUFF_DC);
        idx += HUFF_DC;
        create_decode_tables(&table[idx..], &mut self.cstate.tables[T_LDD], HUFF_LDC);
        idx += HUFF_LDC;
        create_decode_tables(&table[idx..], &mut self.cstate.tables[T_RD], HUFF_RC);

        Status::Ok
    }

    // C: rar5.c:2901 parse_block_header
    fn parse_block_header(
        ar: &mut ArchiveRead,
        p: &[u8],
        block_size: &mut i64,
        hdr: &mut CompressedBlockHeader,
    ) -> Status {
        hdr.block_flags_u8 = p[0];
        hdr.block_cksum = p[1];

        if hdr.byte_count() > 2 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unsupported block header size (was {}, max is 2)",
                hdr.byte_count()
            );
            return Status::Fatal;
        }

        *block_size = 0;
        match hdr.byte_count() {
            // 1-byte block size
            0 => *block_size = p[2] as i64,
            // 2-byte block size
            1 => *block_size = archive_le16dec(&p[2..]) as i64,
            // 3-byte block size
            2 => {
                *block_size = archive_le32dec(&p[2..]) as i64;
                *block_size &= 0x00FFFFFF;
            }
            _ => return Status::Fatal,
        }

        // Verify the block header checksum. 0x5A is a magic value and is
        // always constant.
        let calculated_cksum: u8 = 0x5A
            ^ hdr.block_flags_u8
            ^ (*block_size as u8)
            ^ ((*block_size >> 8) as u8)
            ^ ((*block_size >> 16) as u8);

        if calculated_cksum != hdr.block_cksum {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Block checksum error: got 0x{:x}, expected 0x{:x}",
                hdr.block_cksum,
                calculated_cksum
            );
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: rar5.c:2963 parse_filter_data
    fn parse_filter_data(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> Result<u32, Status> {
        let mut bytes = self.read_consume_bits(ar, p, 2)?;
        bytes += 1;

        let mut data: u32 = 0;
        for i in 0..bytes {
            let byte = self.read_bits_16(ar, p)?;
            // Cast to uint32_t will ensure the shift operation will not
            // produce undefined result.
            data = data.wrapping_add(((byte as u32) >> 8) << (i * 8));
            skip_bits(&mut self.bits, 8);
        }
        Ok(data)
    }

    // C: rar5.c:2992 is_valid_filter_block_start
    fn is_valid_filter_block_start(&self, start: u32) -> bool {
        let block_start = start as i64 + self.cstate.write_ptr;
        let last_bs = self.cstate.last_block_start;
        let last_bl = self.cstate.last_block_length;

        if last_bs == 0 || last_bl == 0 {
            // We didn't have any filters yet, so accept this offset.
            return true;
        }

        if block_start >= last_bs + last_bl {
            // Current offset is bigger than last block's end offset, so
            // accept current offset.
            return true;
        }

        // Any other case is not a normal situation and we should fail.
        false
    }

    // C: rar5.c:3016 parse_filter
    fn parse_filter(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> Status {
        // Read the parameters from the input stream.
        let block_start = match self.parse_filter_data(ar, p) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let block_length = match self.parse_filter_data(ar, p) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let mut filter_type = match self.read_bits_16(ar, p) {
            Ok(v) => v,
            Err(r) => return r,
        };

        filter_type >>= 13;
        skip_bits(&mut self.bits, 3);

        // Perform some sanity checks on this filter parameters. Note that we
        // allow only DELTA, E8/E9 and ARM filters here, because rest of
        // filters are not used in RARv5.
        if block_length < 4
            || block_length > 0x400000
            || filter_type as i32 > FILTER_ARM
            || !self.is_valid_filter_block_start(block_start)
        {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid filter encountered");
            return Status::Fatal;
        }

        // Allocate a new filter.
        let mut filt = FilterInfo {
            type_: filter_type as i32,
            channels: 0,
            block_start: self.cstate.write_ptr + block_start as i64,
            block_length: block_length as i64,
        };
        let pushed = self.cstate.filters.len() < FILTER_DEQUE_CAP;
        if pushed {
            self.cstate.filters.push_back(filt);
        }

        self.cstate.last_block_start = filt.block_start;
        self.cstate.last_block_length = filt.block_length;

        // Read some more data in case this is a DELTA filter. Other filter
        // types don't require any additional data over what was already read.
        if filter_type as i32 == FILTER_DELTA {
            let channels = match self.read_consume_bits(ar, p, 5) {
                Ok(v) => v,
                Err(r) => return r,
            };
            filt.channels = channels + 1;
            if pushed {
                if let Some(b) = self.cstate.filters.back_mut() {
                    b.channels = filt.channels;
                }
            }
        }
        Status::Ok
    }

    // C: rar5.c:3080 decode_code_length
    fn decode_code_length(&mut self, ar: &mut ArchiveRead, p: &[u8], code: u16) -> i32 {
        let mut length: i32 = 2;
        let lbits: i32;

        if code < 8 {
            lbits = 0;
            length += code as i32;
        } else {
            lbits = code as i32 / 4 - 1;
            length += (4 | (code as i32 & 3)) << lbits;
        }

        if lbits > 0 {
            match self.read_consume_bits(ar, p, lbits) {
                Ok(add) => length += add,
                Err(_) => return -1,
            }
        }
        length
    }

    // C: rar5.c:3105 copy_string
    fn copy_string(&mut self, len: i32, dist: i32) -> Status {
        let cmask = self.cstate.window_mask as u64;
        let write_ptr = (self.cstate.write_ptr.wrapping_add(self.cstate.solid_offset)) as u64;

        if self.cstate.window_buf.is_empty() {
            return Status::Fatal;
        }

        // The unpacker spends most of the time in this function. This loop
        // treats buffers that overlap differently than buffers that do not
        // overlap.
        let w = &mut self.cstate.window_buf;
        let mut i: i32 = 0;
        while i < len {
            let write_idx = (write_ptr.wrapping_add(i as i64 as u64) & cmask) as usize;
            let read_idx = (write_ptr
                .wrapping_add(i as i64 as u64)
                .wrapping_sub(dist as i64 as u64)
                & cmask) as usize;
            let v = w.get(read_idx).copied().unwrap_or(0);
            if let Some(d) = w.get_mut(write_idx) {
                *d = v;
            }
            i += 1;
        }

        self.cstate.write_ptr += len as i64;
        Status::Ok
    }

    // C: rar5.c:3133 do_uncompress_block
    fn do_uncompress_block(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> Status {
        let cmask = self.cstate.window_mask as u64;
        let bit_size: i32 = 1 + self.last_block_hdr.bit_size() as i32;

        loop {
            if self.cstate.write_ptr - self.cstate.last_write_ptr > (self.cstate.window_size >> 1) {
                // Don't allow growing data by more than half of the window
                // size at a time. In such case, break the loop; next call to
                // this function will continue processing from this moment.
                break;
            }

            if (self.bits.in_addr as i64) > self.cstate.cur_block_size - 1
                || ((self.bits.in_addr as i64) == self.cstate.cur_block_size - 1
                    && self.bits.bit_addr >= bit_size)
            {
                // If the program counter is here, it means the function has
                // finished processing the block.
                self.cstate.block_parsing_finished = true;
                break;
            }

            // Decode the next literal.
            let num = match self.decode_number(ar, T_LD, p) {
                Ok(n) => n,
                Err(_) => return Status::Eof,
            };

            // Num holds a decompression literal, or 'command code'.
            if num < 256 {
                // Directly store the byte.
                let write_idx = self.cstate.solid_offset.wrapping_add(self.cstate.write_ptr);
                self.cstate.write_ptr += 1;

                let idx = ((write_idx as u64) & cmask) as usize;
                if let Some(d) = self.cstate.window_buf.get_mut(idx) {
                    *d = num as u8;
                }
                continue;
            } else if num >= 262 {
                let mut len = self.decode_code_length(ar, p, num - 262);
                let mut dist: i32 = 1;

                if len == -1 {
                    ar.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Failed to decode the code length");
                    return Status::Fatal;
                }

                let dist_slot = match self.decode_number(ar, T_DD, p) {
                    Ok(n) => n,
                    Err(_) => {
                        ar.set_error(
                            ARCHIVE_ERRNO_PROGRAMMER,
                            "Failed to decode the distance slot",
                        );
                        return Status::Fatal;
                    }
                };

                let dbits: i32;
                if dist_slot < 4 {
                    dbits = 0;
                    dist = dist.wrapping_add(dist_slot as i32);
                } else {
                    dbits = dist_slot as i32 / 2 - 1;
                    // Cast to uint32_t will make sure the shift left
                    // operation won't produce undefined result.
                    dist =
                        (dist as u32).wrapping_add(((2 | (dist_slot & 1)) as u32) << dbits) as i32;
                }

                if dbits > 0 {
                    if dbits >= 4 {
                        let mut add: u32;

                        if dbits > 4 {
                            add = match self.read_bits_32(ar, p) {
                                Ok(v) => v,
                                // Return EOF if we can't read more data.
                                Err(r) => return r,
                            };

                            skip_bits(&mut self.bits, dbits - 4);
                            add = (add >> (36 - dbits)) << 4;
                            dist = (dist as u32).wrapping_add(add) as i32;
                        }

                        let low_dist = match self.decode_number(ar, T_LDD, p) {
                            Ok(n) => n,
                            Err(_) => {
                                ar.set_error(
                                    ARCHIVE_ERRNO_PROGRAMMER,
                                    "Failed to decode the distance slot",
                                );
                                return Status::Fatal;
                            }
                        };

                        if dist >= i32::MAX - low_dist as i32 - 1 {
                            // This only happens in invalid archives.
                            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Distance pointer overflow");
                            return Status::Fatal;
                        }

                        dist = dist.wrapping_add(low_dist as i32);
                    } else {
                        // dbits is one of [0,1,2,3]
                        let add = match self.read_consume_bits(ar, p, dbits) {
                            Ok(v) => v,
                            // Return EOF if we can't read more data.
                            Err(r) => return r,
                        };

                        dist = dist.wrapping_add(add);
                    }
                }

                if dist > 0x100 {
                    len += 1;

                    if dist > 0x2000 {
                        len += 1;

                        if dist > 0x40000 {
                            len += 1;
                        }
                    }
                }

                dist_cache_push(&mut self.cstate.dist_cache, dist);
                self.cstate.last_len = len;

                if self.copy_string(len, dist) != Status::Ok {
                    return Status::Fatal;
                }
                continue;
            } else if num == 256 {
                // Create a filter.
                let ret = self.parse_filter(ar, p);
                if ret != Status::Ok {
                    return ret;
                }
                continue;
            } else if num == 257 {
                if self.cstate.last_len != 0 {
                    let (l, d) = (self.cstate.last_len, self.cstate.dist_cache[0]);
                    if self.copy_string(l, d) != Status::Ok {
                        return Status::Fatal;
                    }
                }
                continue;
            } else {
                // num < 262
                let idx = (num - 258) as usize;
                let dist = dist_cache_touch(&mut self.cstate.dist_cache, idx);

                let len_slot = match self.decode_number(ar, T_RD, p) {
                    Ok(n) => n,
                    Err(_) => return Status::Fatal,
                };

                let len = self.decode_code_length(ar, p, len_slot);
                if len == -1 {
                    return Status::Fatal;
                }

                self.cstate.last_len = len;

                if self.copy_string(len, dist) != Status::Ok {
                    return Status::Fatal;
                }
                continue;
            }
        }

        Status::Ok
    }

    // C: rar5.c:3352 scan_for_signature
    fn scan_for_signature(&mut self, ar: &mut ArchiveRead) -> Status {
        const CHUNK_SIZE: usize = 512;

        // If we're here, it means we're on an 'unknown territory' data.
        // We want to find a valid RARv5 magic header inside this unknown
        // data.
        loop {
            let found = {
                let p = match ar.read_ahead(CHUNK_SIZE).data {
                    Some(p) => p,
                    None => return Status::Eof,
                };
                let mut found = None;
                for i in 0..(CHUNK_SIZE - RAR5_SIGNATURE.len()) {
                    if p[i..i + RAR5_SIGNATURE.len()] == RAR5_SIGNATURE {
                        found = Some(i);
                        break;
                    }
                }
                found
            };
            if let Some(i) = found {
                // Consume the number of bytes we've used to search for the
                // signature, as well as the number of bytes used by the
                // signature itself. After this we should be standing on a
                // valid base block header.
                let _ = consume(ar, (i + RAR5_SIGNATURE.len()) as i64);
                return Status::Ok;
            }

            let _ = consume(ar, CHUNK_SIZE as i64);
        }
    }

    // C: rar5.c:3399 advance_multivolume
    fn advance_multivolume(&mut self, ar: &mut ArchiveRead) -> Status {
        // A small state machine that will skip unnecessary data, needed to
        // switch from one multivolume to another.
        loop {
            if self.main.endarc {
                self.main.endarc = false;

                loop {
                    let lret = self.skip_base_block(ar);
                    match lret {
                        Status::Retry => {
                            // Continue looping.
                        }
                        Status::Ok => {
                            // Break loop.
                            break;
                        }
                        _ => {
                            // Forward any errors to the caller.
                            return lret;
                        }
                    }
                }

                break;
            } else {
                // Skip current base block. In order to properly skip it, we
                // really need to simply parse it and discard the results.
                let lret = self.skip_base_block(ar);
                if lret == Status::Fatal || lret == Status::Failed {
                    return lret;
                }

                // The `skip_base_block` function tells us if we should
                // continue with skipping, or we should stop skipping. We're
                // trying to skip everything up to a base FILE block.
                if lret != Status::Retry {
                    // If there was an error during skipping, or we have just
                    // skipped a FILE base block...
                    if !self.main.endarc {
                        return lret;
                    } else {
                        continue;
                    }
                }
            }
        }

        Status::Ok
    }

    // C: rar5.c:3474 merge_block
    fn merge_block(&mut self, ar: &mut ArchiveRead, block_size: i64) -> Status {
        if self.merge_mode != 0 {
            ar.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Recursive merge is not allowed");
            return Status::Fatal;
        }

        // Set a flag that we're in the switching mode.
        self.cstate.switch_multivolume = true;

        // Increasing the allocation block by 8 is due to bit reading
        // functions, which are using additional 2 or 4 bytes.
        let mut push_buf: Vec<u8> = vec![0u8; (block_size as usize).wrapping_add(8)];
        let mut partial_offset: i64 = 0;

        // A single block can span across multiple multivolume archive files,
        // so we use a loop here. This loop will consume enough multivolume
        // archive files until the whole block is read.
        loop {
            // Get the size of current block chunk in this multivolume archive
            // file and read it.
            let cur_block_size = self.file.bytes_remaining.min(block_size - partial_offset);

            if cur_block_size == 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encountered block size == 0 during block merge",
                );
                return Status::Fatal;
            }

            let lp = match ar.read_ahead(cur_block_size as usize).data {
                Some(lp) => lp,
                None => return Status::Eof,
            };

            // Sanity check; there should never be a situation where this
            // function reads more data than the block's size.
            if partial_offset + cur_block_size > block_size {
                ar.set_error(
                    ARCHIVE_ERRNO_PROGRAMMER,
                    "Consumed too much data when merging blocks.",
                );
                return Status::Fatal;
            }

            // Merge previous block chunk with current block chunk, or create
            // first block chunk if this is our first iteration.
            let po = partial_offset as usize;
            push_buf[po..po + cur_block_size as usize]
                .copy_from_slice(&lp[..cur_block_size as usize]);

            // Advance the stream read pointer by this block chunk size.
            if consume(ar, cur_block_size) != Status::Ok {
                return Status::Eof;
            }

            // Update the pointers. `partial_offset` contains information
            // about the sum of merged block chunks.
            partial_offset += cur_block_size;
            self.file.bytes_remaining -= cur_block_size;

            // If `partial_offset` is the same as `block_size`, this means
            // we've merged all block chunks and we have a valid full block.
            if partial_offset == block_size {
                break;
            }

            // If we don't have any bytes to read, this means we should switch
            // to another multivolume archive file.
            if self.file.bytes_remaining == 0 {
                self.merge_mode += 1;
                let ret = self.advance_multivolume(ar);
                self.merge_mode -= 1;
                if ret != Status::Ok {
                    return ret;
                }
            }
        }

        // If we're here, we can resume unpacking by processing the block.
        self.cstate.block_buf = push_buf;
        Status::Ok
    }

    // C: rar5.c:3581 process_block
    fn process_block(&mut self, ar: &mut ArchiveRead) -> Status {
        // If we don't have any data to be processed, this most probably means
        // we need to switch to the next volume.
        if self.main.volume && self.file.bytes_remaining == 0 {
            let ret = self.advance_multivolume(ar);
            if ret != Status::Ok {
                return ret;
            }
        }

        if self.cstate.block_parsing_finished {
            // The header size won't be bigger than 6 bytes.
            let mut hdr6 = [0u8; 6];
            match ar.read_ahead(6).data {
                Some(p) => hdr6.copy_from_slice(&p[..6]),
                None => {
                    // Failed to prefetch data block header.
                    return Status::Eof;
                }
            }

            // Read block_size by parsing block header. Validate the header by
            // calculating CRC byte stored inside the header.
            let mut block_size: i64 = 0;
            let mut hdr = self.last_block_hdr;
            let ret = Self::parse_block_header(ar, &hdr6, &mut block_size, &mut hdr);
            self.last_block_hdr = hdr;
            if ret != Status::Ok {
                return ret;
            }

            // Skip block header. Next data is huffman tables, if present.
            let to_skip: i64 = 2 + self.last_block_hdr.byte_count() as i64 + 1;

            if consume(ar, to_skip) != Status::Ok {
                return Status::Eof;
            }

            self.file.bytes_remaining -= to_skip;

            // The block size gives information about the whole block size,
            // but the block could be stored in split form when using
            // multi-volume archives.
            let mut cur_block_size = self.file.bytes_remaining.min(block_size);

            if block_size > self.file.bytes_remaining {
                // If current blocks' size is bigger than our data size, this
                // means we have a multivolume archive.
                let ret = self.merge_block(ar, block_size);
                if ret != Status::Ok {
                    return ret;
                }

                cur_block_size = block_size;
            } else {
                self.cstate.switch_multivolume = false;

                // Read the whole block size into memory.
                let want = (4i64.wrapping_add(cur_block_size)) as usize;
                match ar.read_ahead(want).data {
                    Some(p) => {
                        let bs = self.cstate.block_buf_take();
                        let mut v = bs;
                        v.clear();
                        v.extend_from_slice(&p[..want]);
                        v.extend_from_slice(&[0u8; 4]);
                        self.cstate.block_buf = v;
                    }
                    None => {
                        // Failed to prefetch block data.
                        return Status::Eof;
                    }
                }
            }

            self.cstate.cur_block_size = cur_block_size;
            self.cstate.block_parsing_finished = false;

            self.bits.in_addr = 0;
            self.bits.bit_addr = 0;

            if self.last_block_hdr.is_table_present() {
                // Load Huffman tables.
                let blk = self.cstate.block_buf_take();
                let ret = self.parse_tables(ar, &blk);
                self.cstate.block_buf = blk;
                if ret != Status::Ok {
                    // Error during decompression of Huffman tables.
                    return ret;
                }
            }
        }

        // Uncompress the block, or a part of it, depending on how many bytes
        // will be generated by uncompressing the block.
        let blk = self.cstate.block_buf_take();
        let ret = self.do_uncompress_block(ar, &blk);
        self.cstate.block_buf = blk;
        if ret != Status::Ok {
            return ret;
        }

        if self.cstate.block_parsing_finished
            && !self.cstate.switch_multivolume
            && self.cstate.cur_block_size > 0
        {
            // If we're processing a normal block, consume the whole block. We
            // can do this because we've already read the whole block to
            // memory.
            if consume(ar, self.cstate.cur_block_size) != Status::Ok {
                return Status::Fatal;
            }

            self.file.bytes_remaining -= self.cstate.cur_block_size;
        } else if self.cstate.switch_multivolume {
            // Don't consume the block if we're doing multivolume processing.
            // The volume switching function will consume the proper count of
            // bytes instead.
            self.cstate.switch_multivolume = false;
        }

        Status::Ok
    }

    /// C: `use_data`; returns the next ready entry.
    fn use_data(&mut self) -> Option<DataReady> {
        for d in self.cstate.dready.iter_mut() {
            if d.used {
                d.used = false;
                return Some(*d);
            }
        }
        None
    }

    fn clear_data_ready_stack(&mut self) {
        self.cstate.dready = [DREADY_EMPTY; 2];
    }

    // C: rar5.c:3758 push_data_ready
    fn push_data_ready(
        &mut self,
        ar: &mut ArchiveRead,
        src: Src,
        start: usize,
        size: usize,
        offset: i64,
    ) -> Status {
        // Don't push if we're in skip mode. This is needed because solid
        // streams need full processing even if we're skipping data.
        if self.skip_mode != 0 {
            return Status::Ok;
        }

        // Sanity check.
        if offset != self.file.last_offset.wrapping_add(self.file.last_size) {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Sanity check error: output stream is not continuous",
            );
            return Status::Fatal;
        }

        for i in 0..self.cstate.dready.len() {
            if !self.cstate.dready[i].used {
                self.cstate.dready[i] = DataReady {
                    used: true,
                    src,
                    start,
                    size,
                    offset,
                };

                // These fields are used only in sanity checking.
                self.file.last_offset = offset;
                self.file.last_size = size as i64;

                // Calculate the checksum of this new block before submitting
                // data to libarchive's engine.
                let buf = match src {
                    Src::Window => &self.cstate.window_buf,
                    Src::Filtered => &self.cstate.filtered_buf,
                };
                let end = start.saturating_add(size).min(buf.len());
                let s = start.min(end);
                Self::update_crc(&mut self.file, self.skip_mode, &buf[s..end]);

                return Status::Ok;
            }
        }

        // Program counter will reach this code if the `data_ready` stack will
        // be filled up so that no new entries will be allowed.
        ar.set_error(
            ARCHIVE_ERRNO_PROGRAMMER,
            "Error: premature end of data_ready stack",
        );
        Status::Fatal
    }

    // C: rar5.c:3851 do_uncompress_file
    fn do_uncompress_file(&mut self, ar: &mut ArchiveRead) -> Status {
        if !self.cstate.initialized {
            // Don't perform full context reinitialization if we're processing
            // a solid archive.
            if !self.main.solid || self.cstate.window_buf.is_empty() {
                self.init_unpack();
            }
            self.cstate.initialized = true;
        }

        // Don't allow extraction if window_size is invalid.
        if self.cstate.window_size == 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid window size declaration in this file",
            );
            // This should never happen in valid files.
            return Status::Fatal;
        }

        if self.cstate.all_filters_applied {
            // We use while(1) here, but standard case allows for just 1
            // iteration. The loop will iterate if process_block() didn't
            // generate any data at all.
            loop {
                let ret = self.process_block(ar);
                if ret == Status::Eof || ret == Status::Fatal {
                    return ret;
                }

                if self.cstate.last_write_ptr == self.cstate.write_ptr {
                    // The block didn't generate any new data, so just process
                    // a new block if this one wasn't the last block in the
                    // file.
                    if self.last_block_hdr.is_last_block() {
                        return Status::Eof;
                    }
                    continue;
                }

                // The block has generated some new data, so break the loop.
                break;
            }
        }

        // Try to run filters. If filters won't be applied, it means that
        // insufficient data was generated.
        let ret = self.apply_filters(ar);
        if ret == Status::Retry {
            return Status::Ok;
        } else if ret == Status::Fatal {
            return Status::Fatal;
        }

        // If apply_filters() will return ARCHIVE_OK, we can continue here.
        let max_end_pos = if let Some(flt) = self.cstate.filters.front() {
            // Get the block_start offset from the first filter.
            flt.block_start.min(self.cstate.write_ptr)
        } else {
            // There are no filters defined, or all filters were applied. This
            // means we can just store the data without any postprocessing.
            self.cstate.write_ptr
        };

        if max_end_pos == self.cstate.last_write_ptr {
            // We can't write anything yet. The block uncompression function
            // did not generate enough data, and no filter can be applied.
            // Signal the caller that we need more data to be able to do
            // anything.
            Status::Retry
        } else {
            // We can write the data before hitting the first filter. So let's
            // do it.
            let lwp = self.cstate.last_write_ptr;
            self.push_window_data(ar, lwp, max_end_pos);
            self.cstate.last_write_ptr = max_end_pos;
            Status::Ok
        }
    }

    // C: rar5.c:3965 uncompress_file
    fn uncompress_file(&mut self, ar: &mut ArchiveRead) -> Status {
        loop {
            // Sometimes the uncompression function will return a 'retry'
            // signal. If this will happen, we have to retry the function.
            let ret = self.do_uncompress_file(ar);
            if ret != Status::Retry {
                return ret;
            }
        }
    }

    // C: rar5.c:3979 do_unstore_file
    fn do_unstore_file(&mut self, ar: &mut ArchiveRead, block: Option<&mut DataBlock>) -> Status {
        if self.file.bytes_remaining == 0 && self.main.volume && self.generic.split_after {
            self.cstate.switch_multivolume = true;
            let ret = self.advance_multivolume(ar);
            self.cstate.switch_multivolume = false;

            if ret != Status::Ok {
                // Failed to advance to next multivolume archive file.
                return ret;
            }
        }

        let to_read: i64 = self.file.bytes_remaining.min(64 * 1024);
        if to_read == 0 {
            return Status::Eof;
        }

        let chunk: Vec<u8> = match ar.read_ahead(to_read as usize).data {
            Some(p) => p[..to_read as usize].to_vec(),
            None => {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "I/O error when unstoring file");
                return Status::Fatal;
            }
        };

        if consume(ar, to_read) != Status::Ok {
            return Status::Eof;
        }

        self.file.bytes_remaining -= to_read;
        let offset = self.cstate.last_unstore_ptr;
        self.cstate.last_unstore_ptr += to_read;

        Self::update_crc(&mut self.file, self.skip_mode, &chunk);
        if let Some(b) = block {
            b.data = chunk;
            b.offset = offset;
        }
        Status::Ok
    }

    // C: rar5.c:4027 do_unpack
    fn do_unpack(&mut self, ar: &mut ArchiveRead, mut block: Option<&mut DataBlock>) -> Status {
        const STORE: i32 = 0;
        const FASTEST: i32 = 1;
        const FAST: i32 = 2;
        const NORMAL: i32 = 3;
        const GOOD: i32 = 4;
        const BEST: i32 = 5;

        if self.file.service {
            self.do_unstore_file(ar, block)
        } else {
            match self.cstate.method {
                STORE => self.do_unstore_file(ar, block),
                FASTEST | FAST | NORMAL | GOOD | BEST => {
                    // No data is returned here. But because a sparse-file
                    // aware caller may treat zero-size as a sparse file
                    // block, we need to update the offset accordingly. At
                    // this point the decoder doesn't have any pending
                    // uncompressed data blocks, so the current position in
                    // the output file should be last_write_ptr.
                    if let Some(b) = block.as_deref_mut() {
                        b.offset = self.cstate.last_write_ptr;
                    }
                    self.uncompress_file(ar)
                }
                _ => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Compression method not supported: 0x{:x}",
                        self.cstate.method as u32
                    );
                    Status::Fatal
                }
            }
        }
    }

    // C: rar5.c:4075 verify_checksums
    fn verify_checksums(&mut self, ar: &mut ArchiveRead) -> Status {
        // Check checksums only when actually unpacking the data. There's no
        // need to calculate checksum when we're skipping data in solid
        // archives.
        let verify_crc = self.skip_mode == 0;

        if verify_crc {
            // During unpacking, on each unpacked block we're calling the
            // update_crc() function. Since we are here, the unpacking process
            // is already over and we can check if calculated checksum (CRC32
            // or BLAKE2sp) is the same as what is stored in the archive.
            if self.file.stored_crc32 > 0 {
                // Check CRC32 only when the file contains a CRC32 value for
                // this file.
                if self.file.calculated_crc32 != self.file.stored_crc32 {
                    // Checksums do not match; the unpacked file is corrupted.
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Checksum error: CRC32");
                    return Status::Fatal;
                }
            }

            if self.file.has_blake2 {
                // BLAKE2sp is an optional checksum algorithm that is added to
                // RARv5 archives when using the `-htb` switch during creation
                // of archive.
                let mut b2_buf = [0u8; 32];
                let _ = self.file.b2state.finalize(&mut b2_buf);

                if self.file.blake2sp != b2_buf {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Checksum error: BLAKE2");
                    return Status::Fatal;
                }
            }
        }

        // Finalization for this file has been successfully completed.
        Status::Ok
    }

    // C: rar5.c:4189 rar5_read_data
    fn rar5_read_data(
        &mut self,
        ar: &mut ArchiveRead,
        mut block: Option<&mut DataBlock>,
    ) -> Status {
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        if self.headers_are_encrypted != 0 || self.cstate.data_encrypted {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Reading encrypted data is not currently supported",
            );
            return Status::Fatal;
        }

        if self.file.dir {
            // Don't process any data if this file entry was declared as a
            // directory. This is needed, because entries marked as directory
            // doesn't have any dictionary buffer allocated, so it's
            // impossible to perform any decompression.
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Can't decompress an entry marked as a directory",
            );
            return Status::Fatal;
        }

        if self.skip_mode == 0 && self.cstate.last_write_ptr > self.file.unpacked_size {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Unpacker has written too many bytes",
            );
            return Status::Fatal;
        }

        if let Some(d) = self.use_data() {
            if let Some(b) = block.as_deref_mut() {
                let buf = match d.src {
                    Src::Window => &self.cstate.window_buf,
                    Src::Filtered => &self.cstate.filtered_buf,
                };
                let end = d.start.saturating_add(d.size).min(buf.len());
                let s = d.start.min(end);
                b.data.extend_from_slice(&buf[s..end]);
                b.offset = d.offset;
            }
            return Status::Ok;
        }

        if self.file.eof {
            return Status::Eof;
        }

        let ret = self.do_unpack(ar, block);
        if ret != Status::Ok {
            return ret;
        }

        if self.file.bytes_remaining == 0 && self.cstate.last_write_ptr == self.file.unpacked_size {
            // If all bytes of current file were processed, run finalization.
            //
            // Finalization will check checksum against proper values. If some
            // of the checksums will not match, we'll return an error value in
            // the last `archive_read_data` call to signal an error to the
            // user.
            self.file.eof = true;
            return self.verify_checksums(ar);
        }

        Status::Ok
    }

    // C: rar5.c:4255 rar5_read_data_skip
    fn rar5_read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.main.solid && !self.cstate.data_encrypted {
            // In solid archives, instead of skipping the data, we need to
            // extract it, and dispose the result. The side effect of this
            // operation will be setting up the initial window buffer state
            // needed to be able to extract the selected file.

            // Make sure to process all blocks in the compressed stream.
            while self.file.bytes_remaining > 0 {
                // Setting the "skip mode" will allow us to skip checksum
                // checks during data skipping. This is incremented instead of
                // setting to 1 because this data skipping function can be
                // called recursively.
                self.skip_mode += 1;

                // We're disposing 1 block of data, so we pass no block.
                let ret = self.rar5_read_data(ar, None);

                // Turn off "skip mode".
                self.skip_mode -= 1;

                if ret < Status::Ok || ret == Status::Eof {
                    // Propagate any potential error conditions to the caller.
                    return ret;
                }
            }
        } else {
            // In standard archives, we can just jump over the compressed
            // stream. Each file in non-solid archives starts from an empty
            // window buffer.
            if consume(ar, self.file.bytes_remaining) != Status::Ok {
                return Status::Fatal;
            }

            self.file.bytes_remaining = 0;
        }

        Status::Ok
    }
}

impl CompState {
    fn block_buf_take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.block_buf)
    }
}

// C: rar5.c:1125 bid_standard
fn bid_standard(ar: &mut ArchiveRead) -> i32 {
    match ar.read_ahead(RAR5_SIGNATURE.len()).data {
        None => -1,
        Some(p) => {
            if p[..RAR5_SIGNATURE.len()] == RAR5_SIGNATURE {
                30
            } else {
                -1
            }
        }
    }
}

// C: rar5.c:1140 bid_sfx
fn bid_sfx(ar: &mut ArchiveRead) -> i32 {
    {
        let p = match ar.read_ahead(7).data {
            Some(p) => p,
            None => return -1,
        };
        if !((p[0] == b'M' && p[1] == b'Z') || p[..4] == *b"\x7FELF") {
            return 0;
        }
    }

    // This is a PE file.
    let mut offset: usize = 0x10000;
    let mut window: usize = 4096;

    while offset + window <= 1024 * 512 {
        let (found, new_offset) = {
            let a = ar.read_ahead(offset + window);
            let buff = match a.data {
                Some(b) => b,
                None => {
                    // Remaining bytes are less than window.
                    window >>= 1;
                    if window < 0x40 {
                        return 0;
                    }
                    continue;
                }
            };
            let bytes_avail = a.avail as usize;
            let mut p = offset;
            let mut found = false;
            while p + 8 < bytes_avail {
                if buff[p..p + 8] == RAR5_SIGNATURE {
                    found = true;
                    break;
                }
                p += 0x10;
            }
            (found, p)
        };
        if found {
            return 30;
        }
        offset = new_offset;
    }

    0
}

impl FormatReader for Rar5 {
    // C: rar5.c:1178 rar5_bid
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        if best_bid > 30 {
            return -1;
        }

        let my_bid = bid_standard(ar);
        if my_bid > -1 {
            return my_bid;
        }
        let my_bid = bid_sfx(ar);
        if my_bid > -1 {
            return my_bid;
        }

        -1
    }

    // C: rar5.c:1196 rar5_options
    fn options(
        &mut self,
        _ar: &mut ArchiveRead,
        _key: &str,
        _value: Option<&str>,
    ) -> Option<Status> {
        // No options supported in this version. Return the ARCHIVE_WARN code
        // to signal the options supervisor that the unpacker didn't handle
        // setting this option.
        Some(Status::Warn)
    }

    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        self.rar5_read_header(ar, entry)
    }

    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        self.rar5_read_data(ar, Some(block))
    }

    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        self.rar5_read_data_skip(ar)
    }

    // C: rar5.c:4309 rar5_seek_data
    fn seek_data(&mut self, _ar: &mut ArchiveRead, _offset: i64, _whence: i32) -> i64 {
        // We're a streaming unpacker, and we don't support seeking.
        ARCHIVE_FATAL as i64
    }

    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        Status::Ok
    }

    // C: rar5.c:4339 rar5_capabilities
    fn format_capabilities(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA | ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA
    }

    // C: rar5.c:4345 rar5_has_encrypted_entries
    fn has_encrypted_entries(&mut self, _ar: &mut ArchiveRead) -> i32 {
        self.has_encrypted_entries
    }
}

/// C: `archive_read_support_format_rar5`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_rar5"
    );
    ar.register_format("rar5", Box::new(Rar5::new()))
}
