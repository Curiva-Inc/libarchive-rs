//! C: libarchive/archive_read_support_format_iso9660.c
//!
//! ISO 9660 reader: PVD / Joliet SVD, Rock Ridge (SUSP incl. CE continuation, SP/ST, NM, PX, PN, TF,
//! SL, CL, RE, ZF), zisofs (paged zlib), multi-extent files.
//!
//! The C keeps `struct file_info` objects in intrusive linked lists addressed by pointers; here every
//! `file_info` lives in an arena (`Iso9660::files`) and the "pointers" are arena indices, so the list
//! manipulations (cache / re / rede lists, the pending-files heap) map one to one.
//!
//! DEVIATION: error messages are `String`s, so non-UTF-8 pathname bytes interpolated into a message
//! (`%s`) are replaced lossily.

use crate::endian::{archive_be32dec, archive_le16dec, archive_le32dec};
use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::StringConv;
use crate::util::*;
use rs_zlib::{Inflater, Z_NO_FLUSH, Z_OK};

const LOGICAL_BLOCK_SIZE: usize = 2048;
const SYSTEM_AREA_BLOCK: i32 = 16;

// Structure of the on-disk primary volume descriptor.
const PVD_TYPE_OFFSET: usize = 0;
const PVD_VERSION_OFFSET: usize = 6;
const PVD_RESERVED1_OFFSET: usize = 7;
const PVD_RESERVED2_OFFSET: usize = 72;
const PVD_RESERVED2_SIZE: usize = 8;
const PVD_VOLUME_SPACE_SIZE_OFFSET: usize = 80;
const PVD_RESERVED3_OFFSET: usize = 88;
const PVD_RESERVED3_SIZE: usize = 32;
const PVD_VOLUME_SET_SIZE_OFFSET: usize = 120;
const PVD_VOLUME_SEQUENCE_NUMBER_OFFSET: usize = 124;
const PVD_LOGICAL_BLOCK_SIZE_OFFSET: usize = 128;
const PVD_PATH_TABLE_SIZE_OFFSET: usize = 132;
const PVD_TYPE_1_PATH_TABLE_OFFSET: usize = 140;
const PVD_TYPE_M_PATH_TABLE_OFFSET: usize = 148;
const PVD_ROOT_DIRECTORY_RECORD_OFFSET: usize = 156;
const PVD_FILE_STRUCTURE_VERSION_OFFSET: usize = 881;
const PVD_RESERVED4_OFFSET: usize = 882;
const PVD_RESERVED4_SIZE: usize = 1;
const PVD_RESERVED5_OFFSET: usize = 1395;
const PVD_RESERVED5_SIZE: usize = 2048 - PVD_RESERVED5_OFFSET;

// Structure of the optional on-disk supplementary volume descriptor.
const SVD_TYPE_OFFSET: usize = 0;
const SVD_RESERVED1_OFFSET: usize = 72;
const SVD_RESERVED1_SIZE: usize = 8;
const SVD_VOLUME_SPACE_SIZE_OFFSET: usize = 80;
const SVD_ESCAPE_SEQUENCES_OFFSET: usize = 88;
const SVD_LOGICAL_BLOCK_SIZE_OFFSET: usize = 128;
const SVD_TYPE_L_PATH_TABLE_OFFSET: usize = 140;
const SVD_TYPE_M_PATH_TABLE_OFFSET: usize = 148;
const SVD_ROOT_DIRECTORY_RECORD_OFFSET: usize = 156;
const SVD_FILE_STRUCTURE_VERSION_OFFSET: usize = 881;
const SVD_RESERVED2_OFFSET: usize = 882;
const SVD_RESERVED2_SIZE: usize = 1;
const SVD_RESERVED3_OFFSET: usize = 1395;
const SVD_RESERVED3_SIZE: usize = 653;

// Structure of an on-disk directory record.
const DR_LENGTH_OFFSET: usize = 0;
const DR_EXTENT_OFFSET: usize = 2;
const DR_SIZE_OFFSET: usize = 10;
const DR_SIZE_SIZE: usize = 4;
const DR_DATE_OFFSET: usize = 18;
const DR_FLAGS_OFFSET: usize = 25;
const DR_VOLUME_SEQUENCE_NUMBER_OFFSET: usize = 28;
const DR_NAME_LEN_OFFSET: usize = 32;
const DR_NAME_OFFSET: usize = 33;

const ZISOFS_MAGIC: [u8; 8] = [0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07];

const BIRTHTIME_IS_SET: i32 = 1;
const MTIME_IS_SET: i32 = 2;
const ATIME_IS_SET: i32 = 4;
const CTIME_IS_SET: i32 = 8;

const UTF16_NAME_MAX: usize = 1024;

/// `struct archive_string` as the C uses it here: a NULL-able buffer plus a length that
/// `archive_string_empty` resets without clearing the bytes (the stale bytes stay visible through `.s`).
#[derive(Default, Clone)]
struct AStr {
    s: Option<Vec<u8>>,
    length: usize,
}

impl AStr {
    fn ensure(&mut self, need: usize) {
        let v = self.s.get_or_insert_with(Vec::new);
        if v.len() < need {
            v.resize(need, 0);
        }
    }
    /// `archive_string_empty`.
    fn empty(&mut self) {
        self.length = 0;
    }
    /// `archive_string_append`.
    fn append(&mut self, p: &[u8]) {
        self.ensure(self.length + p.len() + 1);
        let l = self.length;
        let v = self.s.as_mut().unwrap();
        v[l..l + p.len()].copy_from_slice(p);
        self.length += p.len();
        v[self.length] = 0;
    }
    /// `archive_strncat`: at most `n` bytes, stopping at a NUL.
    fn strncat(&mut self, p: &[u8], n: usize) {
        let lim = n.min(p.len());
        let s = p[..lim].iter().position(|&c| c == 0).unwrap_or(lim);
        self.append(&p[..s]);
    }
    /// `archive_strcat` with a literal.
    fn strcat(&mut self, p: &str) {
        self.append(p.as_bytes());
    }
    /// `archive_strncpy`.
    fn strncpy(&mut self, p: &[u8], n: usize) {
        self.length = 0;
        self.strncat(p, n);
    }
    /// `archive_strlen`.
    fn strlen(&self) -> usize {
        self.length
    }
    /// The C string `as->s` (NUL terminated view), `None` for NULL.
    fn c_str(&self) -> Option<&[u8]> {
        self.s.as_ref().map(|v| {
            let e = v.iter().position(|&c| c == 0).unwrap_or(v.len());
            &v[..e]
        })
    }
    /// `%s` of `as->s`.
    fn display(&self) -> String {
        match self.c_str() {
            Some(b) => String::from_utf8_lossy(b).into_owned(),
            None => "(null)".to_string(),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Lst {
    first: Option<usize>,
    /// The node whose link field receives the next append; `None` = `&first`.
    last: Option<usize>,
}

#[derive(Clone, Copy)]
enum Fld {
    Next,
    ReNext,
}

fn link_of(files: &mut [FileInfo], i: usize, f: Fld) -> &mut Option<usize> {
    match f {
        Fld::Next => &mut files[i].next,
        Fld::ReNext => &mut files[i].re_next,
    }
}

fn lst_push(files: &mut [FileInfo], l: &mut Lst, file: usize, f: Fld) {
    *link_of(files, file, f) = None;
    match l.last {
        None => l.first = Some(file),
        Some(t) => *link_of(files, t, f) = Some(file),
    }
    l.last = Some(file);
}

fn lst_pop(files: &mut [FileInfo], l: &mut Lst, f: Fld) -> Option<usize> {
    let file = l.first?;
    l.first = *link_of(files, file, f);
    if l.first.is_none() {
        l.last = None;
    }
    Some(file)
}

#[derive(Clone, Copy)]
struct Content {
    offset: u64,
    size: u64,
}

/// In-memory storage for a directory record (`struct file_info`).
#[derive(Default)]
struct FileInfo {
    parent: Option<usize>,
    next: Option<usize>,
    re_next: Option<usize>,
    subdirs: i32,
    key: u64,
    offset: u64,
    size: u64,
    ce_offset: u32,
    ce_size: u32,
    rr_moved: bool,
    rr_moved_has_re_only: bool,
    re: bool,
    re_descendant: bool,
    cl_offset: u64,
    time_is_set: i32,
    birthtime: i64,
    mtime: i64,
    atime: i64,
    ctime: i64,
    rdev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    number: i64,
    nlinks: i32,
    name: AStr,
    utf16be_name: Vec<u8>,
    utf16be_bytes: usize,
    name_continues: bool,
    symlink: AStr,
    symlink_continues: bool,
    pz: i32,
    pz_log2_bs: i32,
    pz_uncompressed_size: u64,
    multi_extent: bool,
    contents: Vec<Content>,
    rede_files: Lst,
}

#[derive(Clone, Copy, Default)]
struct Vd {
    location: i32,
    size: u32,
}

#[derive(Clone, Copy)]
struct ReadCeReq {
    offset: u64,
    file: usize,
}

#[derive(Default)]
struct Zisofs {
    pz: i32,
    pz_log2_bs: i32,
    pz_uncompressed_size: u64,
    initialized: bool,
    uncompressed_buffer: Vec<u8>,
    uncompressed_buffer_size: usize,
    pz_offset: u32,
    header: [u8; 16],
    header_avail: usize,
    header_passed: bool,
    block_pointers: Vec<u8>,
    block_pointers_size: usize,
    block_pointers_avail: usize,
    block_off: usize,
    block_avail: u32,
    stream: Option<Inflater>,
}

/// `struct iso9660`.
pub struct Iso9660 {
    opt_support_joliet: bool,
    opt_support_rockridge: bool,

    pathname: AStr,
    seen_rockridge: bool,
    seen_susp: bool,
    seen_joliet: u8,

    susp_offset: u8,
    rr_moved: Option<usize>,
    read_ce_req: Vec<ReadCeReq>,

    previous_number: i64,
    previous_pathname: AStr,

    files: Vec<FileInfo>,
    pending_files: Vec<usize>,
    cache_files: Lst,
    re_files: Lst,

    current_position: u64,
    logical_block_size: i64,
    volume_size: u64,
    volume_block: i32,

    primary: Vd,
    joliet: Vd,

    entry_sparse_offset: i64,
    entry_bytes_remaining: i64,
    entry_bytes_unconsumed: usize,
    entry_zisofs: Zisofs,
    /// `(file, content index)` of `entry_content`.
    entry_content: Option<(usize, usize)>,
    sconv_utf16be: Option<StringConv>,
    utf16be_path: Vec<u8>,
    utf16be_previous_path: Vec<u8>,
}

impl Iso9660 {
    fn new() -> Iso9660 {
        Iso9660 {
            opt_support_joliet: true,
            opt_support_rockridge: true,
            pathname: AStr::default(),
            seen_rockridge: false,
            seen_susp: false,
            seen_joliet: 0,
            susp_offset: 0,
            rr_moved: None,
            read_ce_req: Vec::new(),
            previous_number: 0,
            previous_pathname: AStr::default(),
            files: Vec::new(),
            pending_files: Vec::new(),
            cache_files: Lst::default(),
            re_files: Lst::default(),
            current_position: 0,
            logical_block_size: 0,
            volume_size: 0,
            volume_block: 0,
            primary: Vd::default(),
            joliet: Vd::default(),
            entry_sparse_offset: 0,
            entry_bytes_remaining: 0,
            entry_bytes_unconsumed: 0,
            entry_zisofs: Zisofs::default(),
            entry_content: None,
            sconv_utf16be: None,
            utf16be_path: Vec::new(),
            utf16be_previous_path: Vec::new(),
        }
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// C: `archive_read_support_format_iso9660`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_iso9660"
    );
    ar.register_format("iso9660", Box::new(Iso9660::new()))
}

impl FormatReader for Iso9660 {
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        self.bid_impl(ar, best_bid)
    }

    fn options(&mut self, _ar: &mut ArchiveRead, key: &str, val: Option<&str>) -> Option<Status> {
        Some(self.options_impl(key, val))
    }

    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        self.read_header_impl(ar, entry)
    }

    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        self.read_data_impl(ar, block)
    }

    fn read_data_skip(&mut self, _ar: &mut ArchiveRead) -> Status {
        // Because read_next_header always does an explicit skip to the next entry, we don't need
        // to do anything here.
        Status::Ok
    }

    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        // C: release_files + free of the buffers; inflateEnd cannot fail here.
        self.files.clear();
        self.read_ce_req.clear();
        self.pending_files.clear();
        self.entry_zisofs.stream = None;
        Status::Ok
    }
}

fn is_valid_723_integer(p: &[u8]) -> bool {
    p[0] == p[3] && p[1] == p[2]
}

fn is_valid_733_integer(p: &[u8]) -> bool {
    p[0] == p[7] && p[1] == p[6] && p[2] == p[5] && p[3] == p[4]
}

/// `toi`: little-endian unsigned of `n` bytes (`n <= 4`).
fn toi(p: &[u8], n: usize) -> u32 {
    let mut v: u32 = 0;
    for i in (0..n).rev() {
        v = v.wrapping_mul(256).wrapping_add(p[i] as u32);
    }
    v
}

fn is_null(h: &[u8], offset: usize, bytes: usize) -> bool {
    // C: isNull compares against a 2048-byte zero buffer; every caller asks for fewer bytes.
    h[offset..offset + bytes].iter().all(|&b| b == 0)
}

fn is_boot_record(h: &[u8]) -> bool {
    // Type of the Volume Descriptor Boot Record must be 0.
    if h[0] != 0 {
        return false;
    }
    // Volume Descriptor Version must be 1.
    h[6] == 1
}

fn is_vd_set_terminator(h: &[u8]) -> bool {
    if h[0] != 255 {
        return false;
    }
    if h[6] != 1 {
        return false;
    }
    // Reserved field must be 0.
    is_null(h, 7, 2048 - 7)
}

fn is_root_directory_record(p: &[u8]) -> bool {
    // ECMA119/ISO9660 requires that the root directory record be exactly 34 bytes; images with
    // records up to 68 bytes exist.
    if p[DR_LENGTH_OFFSET] < 34 || p[DR_LENGTH_OFFSET] > 68 {
        return false;
    }
    if !is_valid_733_integer(&p[DR_EXTENT_OFFSET..]) {
        return false;
    }
    if !is_valid_733_integer(&p[DR_SIZE_OFFSET..]) {
        return false;
    }
    let flags = p[DR_FLAGS_OFFSET];
    if (flags & 0x8E) != 0x02 {
        return false;
    }
    if !is_valid_723_integer(&p[DR_VOLUME_SEQUENCE_NUMBER_OFFSET..]) {
        return false;
    }
    // Root directory name is a single zero byte...
    if p[DR_NAME_LEN_OFFSET] != 1 || p[DR_NAME_OFFSET] != 0 {
        return false;
    }
    true
}

fn is_svd(h: &[u8]) -> i32 {
    // Type 2 means it's a SVD.
    if h[SVD_TYPE_OFFSET] != 2 {
        return 0;
    }
    // Reserved field must be 0.
    if !is_null(h, SVD_RESERVED1_OFFSET, SVD_RESERVED1_SIZE) {
        return 0;
    }
    if !is_null(h, SVD_RESERVED2_OFFSET, SVD_RESERVED2_SIZE) {
        return 0;
    }
    if !is_null(h, SVD_RESERVED3_OFFSET, SVD_RESERVED3_SIZE) {
        return 0;
    }
    // File structure version must be 1 for ISO9660/ECMA119.
    if h[SVD_FILE_STRUCTURE_VERSION_OFFSET] != 1 {
        return 0;
    }
    let logical_block_size = archive_le16dec(&h[SVD_LOGICAL_BLOCK_SIZE_OFFSET..]) as i64;
    if logical_block_size <= 0 {
        return 0;
    }
    let volume_block = archive_le32dec(&h[SVD_VOLUME_SPACE_SIZE_OFFSET..]) as i32;
    if volume_block <= SYSTEM_AREA_BLOCK + 4 {
        return 0;
    }
    // Location of Occurrence of Type L Path Table must be available.
    let location = archive_le32dec(&h[SVD_TYPE_L_PATH_TABLE_OFFSET..]) as i32;
    if location < SYSTEM_AREA_BLOCK + 2 || location >= volume_block {
        return 0;
    }
    // The Type M Path Table must be at a valid location (WinISO and probably other programs omit
    // this, so we allow zero).
    let location = archive_be32dec(&h[SVD_TYPE_M_PATH_TABLE_OFFSET..]) as i32;
    if (location > 0 && location < SYSTEM_AREA_BLOCK + 2) || location >= volume_block {
        return 0;
    }
    // Read Root Directory Record in Volume Descriptor.
    if !is_root_directory_record(&h[SVD_ROOT_DIRECTORY_RECORD_OFFSET..]) {
        return 0;
    }
    48
}

fn is_evd(h: &[u8]) -> i32 {
    // Type of the Enhanced Volume Descriptor must be 2.
    if h[PVD_TYPE_OFFSET] != 2 {
        return 0;
    }
    // EVD version must be 2.
    if h[PVD_VERSION_OFFSET] != 2 {
        return 0;
    }
    if h[PVD_RESERVED1_OFFSET] != 0 {
        return 0;
    }
    if !is_null(h, PVD_RESERVED2_OFFSET, PVD_RESERVED2_SIZE) {
        return 0;
    }
    if !is_null(h, PVD_RESERVED3_OFFSET, PVD_RESERVED3_SIZE) {
        return 0;
    }
    let logical_block_size = archive_le16dec(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..]) as i64;
    if logical_block_size <= 0 {
        return 0;
    }
    let volume_block = archive_le32dec(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) as i32;
    if volume_block <= SYSTEM_AREA_BLOCK + 4 {
        return 0;
    }
    // File structure version must be 2 for ISO9660:1999.
    if h[PVD_FILE_STRUCTURE_VERSION_OFFSET] != 2 {
        return 0;
    }
    let location = archive_le32dec(&h[PVD_TYPE_1_PATH_TABLE_OFFSET..]) as i32;
    if location < SYSTEM_AREA_BLOCK + 2 || location >= volume_block {
        return 0;
    }
    let location = archive_be32dec(&h[PVD_TYPE_M_PATH_TABLE_OFFSET..]) as i32;
    if (location > 0 && location < SYSTEM_AREA_BLOCK + 2) || location >= volume_block {
        return 0;
    }
    if !is_null(h, PVD_RESERVED4_OFFSET, PVD_RESERVED4_SIZE) {
        return 0;
    }
    if !is_null(h, PVD_RESERVED5_OFFSET, PVD_RESERVED5_SIZE) {
        return 0;
    }
    if !is_root_directory_record(&h[PVD_ROOT_DIRECTORY_RECORD_OFFSET..]) {
        return 0;
    }
    48
}

impl Iso9660 {
    // C: archive_read_format_iso9660_bid
    fn bid_impl(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        // If there's already a better bid than we can ever make, don't bother testing.
        if best_bid > 48 {
            return -1;
        }

        // Skip the first 32k (reserved area) and get the first 8 sectors of the volume
        // descriptor table. Of course, if the I/O layer gives us more, we'll take it.
        const RESERVED_AREA: usize = SYSTEM_AREA_BLOCK as usize * LOGICAL_BLOCK_SIZE;
        let a = ar.read_ahead(RESERVED_AREA + 8 * LOGICAL_BLOCK_SIZE);
        let (data, bytes_read) = match a.data {
            Some(d) => (d, a.avail),
            None => return -1,
        };

        // Skip the reserved area.
        let mut bytes_read = bytes_read - RESERVED_AREA as isize;
        let mut off = RESERVED_AREA;

        // Check each volume descriptor.
        let mut seen_terminator = false;
        while bytes_read > LOGICAL_BLOCK_SIZE as isize {
            let p = &data[off..off + LOGICAL_BLOCK_SIZE];
            // Do not handle undefined Volume Descriptor Type.
            if p[0] >= 4 && p[0] <= 254 {
                return 0;
            }
            // Standard Identifier must be "CD001".
            if &p[1..6] != b"CD001" {
                return 0;
            }
            if self.is_pvd(p) != 0 {
                bytes_read -= LOGICAL_BLOCK_SIZE as isize;
                off += LOGICAL_BLOCK_SIZE;
                continue;
            }
            if self.joliet.location == 0 && self.is_joliet_svd(p) != 0 {
                bytes_read -= LOGICAL_BLOCK_SIZE as isize;
                off += LOGICAL_BLOCK_SIZE;
                continue;
            }
            if is_boot_record(p) || is_evd(p) != 0 || is_svd(p) != 0 || self.is_volume_partition(p)
            {
                bytes_read -= LOGICAL_BLOCK_SIZE as isize;
                off += LOGICAL_BLOCK_SIZE;
                continue;
            }
            if is_vd_set_terminator(p) {
                seen_terminator = true;
                break;
            }
            return 0;
        }
        // ISO 9660 format must have Primary Volume Descriptor and Volume Descriptor Set
        // Terminator.
        if seen_terminator && self.primary.location > 16 {
            return 48;
        }

        // We didn't find a valid PVD; return a bid of zero.
        0
    }

    // C: archive_read_format_iso9660_options
    fn options_impl(&mut self, key: &str, val: Option<&str>) -> Status {
        if key == "joliet" {
            self.opt_support_joliet = !(val.is_none()
                || val == Some("off")
                || val == Some("ignore")
                || val == Some("disable")
                || val == Some("0"));
            return Status::Ok;
        }
        if key == "rockridge" || key == "Rockridge" {
            self.opt_support_rockridge = val.is_some();
            return Status::Ok;
        }

        // Note: The "warn" return is just to inform the options supervisor that we didn't handle
        // it. It will generate a suitable error if no one used this option.
        Status::Warn
    }

    // C: isVolumePartition
    fn is_volume_partition(&self, h: &[u8]) -> bool {
        // Type of the Volume Partition Descriptor must be 3.
        if h[0] != 3 {
            return false;
        }
        // Volume Descriptor Version must be 1.
        if h[6] != 1 {
            return false;
        }
        // Unused Field
        if h[7] != 0 {
            return false;
        }
        let location = archive_le32dec(&h[72..]) as i32;
        if location <= SYSTEM_AREA_BLOCK || location >= self.volume_block {
            return false;
        }
        if location as u32 != archive_be32dec(&h[76..]) {
            return false;
        }
        true
    }

    // C: isJolietSVD
    fn is_joliet_svd(&mut self, h: &[u8]) -> i32 {
        // Check if current sector is a kind of Supplementary Volume Descriptor.
        if is_svd(h) == 0 {
            return 0;
        }

        // Check if this SVD contains joliet extension!
        let p = &h[SVD_ESCAPE_SEQUENCES_OFFSET..];
        // N.B. Joliet spec says p[1] == '\\', but....
        if p[0] == b'%' && p[1] == b'/' {
            let level = match p[2] {
                b'@' => 1,
                b'C' => 2,
                b'E' => 3,
                _ => return 0, // not joliet
            };
            self.seen_joliet = level;
        } else {
            // not joliet
            return 0;
        }

        let logical_block_size = archive_le16dec(&h[SVD_LOGICAL_BLOCK_SIZE_OFFSET..]) as i64;
        let volume_block = archive_le32dec(&h[SVD_VOLUME_SPACE_SIZE_OFFSET..]) as i32;

        self.logical_block_size = logical_block_size;
        self.volume_block = volume_block;
        self.volume_size = (logical_block_size as u64).wrapping_mul(volume_block as i64 as u64);
        // Read Root Directory Record in Volume Descriptor.
        let p = &h[SVD_ROOT_DIRECTORY_RECORD_OFFSET..];
        self.joliet.location = archive_le32dec(&p[DR_EXTENT_OFFSET..]) as i32;
        self.joliet.size = archive_le32dec(&p[DR_SIZE_OFFSET..]);

        48
    }

    // C: isPVD
    fn is_pvd(&mut self, h: &[u8]) -> i32 {
        // Type of the Primary Volume Descriptor must be 1.
        if h[PVD_TYPE_OFFSET] != 1 {
            return 0;
        }
        // PVD version must be 1.
        if h[PVD_VERSION_OFFSET] != 1 {
            return 0;
        }
        // Reserved field must be 0.
        if h[PVD_RESERVED1_OFFSET] != 0 {
            return 0;
        }
        if !is_null(h, PVD_RESERVED2_OFFSET, PVD_RESERVED2_SIZE) {
            return 0;
        }
        // Volume space size must be encoded according to 7.3.3
        if !is_valid_733_integer(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) {
            return 0;
        }
        let volume_block = archive_le32dec(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) as i32;
        if volume_block <= SYSTEM_AREA_BLOCK + 4 {
            return 0;
        }
        if !is_null(h, PVD_RESERVED3_OFFSET, PVD_RESERVED3_SIZE) {
            return 0;
        }
        // Volume set size must be encoded according to 7.2.3
        if !is_valid_723_integer(&h[PVD_VOLUME_SET_SIZE_OFFSET..]) {
            return 0;
        }
        // Volume sequence number must be encoded according to 7.2.3
        if !is_valid_723_integer(&h[PVD_VOLUME_SEQUENCE_NUMBER_OFFSET..]) {
            return 0;
        }
        // Logical block size must be > 0.
        if !is_valid_723_integer(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..]) {
            return 0;
        }
        let logical_block_size = archive_le16dec(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..]) as i64;
        if logical_block_size <= 0 {
            return 0;
        }
        // Path Table size must be encoded according to 7.3.3
        if !is_valid_733_integer(&h[PVD_PATH_TABLE_SIZE_OFFSET..]) {
            return 0;
        }
        // File structure version must be 1 for ISO9660/ECMA119.
        if h[PVD_FILE_STRUCTURE_VERSION_OFFSET] != 1 {
            return 0;
        }
        // Location of Occurrence of Type L Path Table must be available.
        let location = archive_le32dec(&h[PVD_TYPE_1_PATH_TABLE_OFFSET..]) as i32;
        if location < SYSTEM_AREA_BLOCK + 2 || location >= volume_block {
            return 0;
        }
        // The Type M Path Table must also be at a valid location (zero permitted).
        let location = archive_be32dec(&h[PVD_TYPE_M_PATH_TABLE_OFFSET..]) as i32;
        if (location > 0 && location < SYSTEM_AREA_BLOCK + 2) || location >= volume_block {
            return 0;
        }
        // Reserved field must be 0. But accept NetBSD/FreeBSD "makefs" images with 0x20 here.
        for i in 0..PVD_RESERVED4_SIZE {
            if h[PVD_RESERVED4_OFFSET + i] != 0 && h[PVD_RESERVED4_OFFSET + i] != 0x20 {
                return 0;
            }
        }
        if !is_null(h, PVD_RESERVED5_OFFSET, PVD_RESERVED5_SIZE) {
            return 0;
        }

        // Read Root Directory Record in Volume Descriptor.
        let p = &h[PVD_ROOT_DIRECTORY_RECORD_OFFSET..];
        if !is_root_directory_record(p) {
            return 0;
        }

        if self.primary.location == 0 {
            self.logical_block_size = logical_block_size;
            self.volume_block = volume_block;
            self.volume_size = (logical_block_size as u64).wrapping_mul(volume_block as i64 as u64);
            self.primary.location = archive_le32dec(&p[DR_EXTENT_OFFSET..]) as i32;
            self.primary.size = archive_le32dec(&p[DR_SIZE_OFFSET..]);
        }

        48
    }

    // C: read_children
    fn read_children(&mut self, ar: &mut ArchiveRead, parent: usize) -> Status {
        // Flush any remaining bytes from the last round to ensure we're positioned.
        if self.entry_bytes_unconsumed != 0 {
            ar.read_consume(self.entry_bytes_unconsumed as i64);
            self.entry_bytes_unconsumed = 0;
        }
        let (poffset, psize) = (self.files[parent].offset, self.files[parent].size);
        if self.current_position > poffset {
            let m = format!(
                "Ignoring out-of-order directory ({}) {} > {}",
                self.files[parent].name.display(),
                self.current_position as i64,
                poffset as i64
            );
            ar.set_error(ARCHIVE_ERRNO_MISC, m);
            return Status::Warn;
        }
        if poffset.wrapping_add(psize) > self.volume_size {
            let m = format!(
                "Directory is beyond end-of-media: {}",
                self.files[parent].name.display()
            );
            ar.set_error(ARCHIVE_ERRNO_MISC, m);
            return Status::Warn;
        }
        if self.current_position < poffset {
            let skipsize = (poffset - self.current_position) as i64;
            let skipsize = ar.read_consume(skipsize);
            if skipsize < 0 {
                return Status::from_code(skipsize as i32);
            }
            self.current_position = poffset;
        }

        let lbs = self.logical_block_size as u64;
        let mut step = ((psize.wrapping_add(lbs).wrapping_sub(1)) / lbs).wrapping_mul(lbs) as usize;
        let buf: Vec<u8> = match ar.read_ahead(step).data {
            Some(d) => d[..step].to_vec(),
            None => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Failed to read full block when scanning ISO9660 directory list",
                );
                return Status::Fatal;
            }
        };
        self.current_position = self.current_position.wrapping_add(step as u64);
        let mut multi: Option<usize> = None;
        let skip_size = step;
        let lbs = self.logical_block_size as usize;
        let mut b = 0usize;
        while step != 0 {
            let mut p = b;
            b += lbs;
            step = step.wrapping_sub(lbs);
            // for (; *p != 0 && p + DR_name_offset < b && p + *p <= b; p += *p)
            while p < b && buf[p] != 0 && p + DR_NAME_OFFSET < b && p + buf[p] as usize <= b {
                // N.B.: these special directory identifiers are 8 bit "values" even on a Joliet
                // CD with UCS-2 (16bit) encoding.
                let reclen_p = buf[p] as usize;
                // Skip '.' entry.
                if buf[p + DR_NAME_LEN_OFFSET] == 1 && buf[p + DR_NAME_OFFSET] == 0 {
                    p += reclen_p;
                    continue;
                }
                // Skip '..' entry.
                if buf[p + DR_NAME_LEN_OFFSET] == 1 && buf[p + DR_NAME_OFFSET] == 1 {
                    p += reclen_p;
                    continue;
                }
                let child = match self.parse_file_info(ar, Some(parent), &buf[p..b]) {
                    Some(c) => c,
                    None => {
                        ar.read_consume(skip_size as i64);
                        return Status::Fatal;
                    }
                };
                if self.files[child].cl_offset == 0
                    && (self.files[child].multi_extent || multi.is_some())
                {
                    if multi.is_none() {
                        multi = Some(child);
                        self.files[child].contents.clear();
                    }
                    let m = multi.unwrap();
                    let con = Content {
                        offset: self.files[child].offset,
                        size: self.files[child].size,
                    };
                    self.files[m].contents.push(con);
                    if m == child {
                        self.add_entry(child);
                    } else {
                        self.files[m].size =
                            self.files[m].size.wrapping_add(self.files[child].size);
                        if !self.files[child].multi_extent {
                            multi = None;
                        }
                    }
                } else {
                    self.add_entry(child);
                }
                p += reclen_p;
            }
        }

        ar.read_consume(skip_size as i64);

        // Read data which recorded by RRIP "CE" extension.
        if self.read_ce(ar) != Status::Ok {
            return Status::Fatal;
        }

        Status::Ok
    }

    // C: choose_volume
    fn choose_volume(&mut self, ar: &mut ArchiveRead) -> Status {
        let mut vd_is_primary = true;
        let mut vd = self.primary;
        if !self.opt_support_joliet {
            self.seen_joliet = 0;
        }
        if self.seen_joliet != 0 && vd.location > self.joliet.location {
            // This condition is unlikely; by way of caution.
            vd = self.joliet;
            vd_is_primary = false;
        }

        let skipsize = LOGICAL_BLOCK_SIZE as i64 * vd.location as i64;
        let skipsize = ar.read_consume(skipsize);
        if skipsize < 0 {
            return Status::from_code(skipsize as i32);
        }
        self.current_position = skipsize as u64;

        let block: Vec<u8> = match ar.read_ahead(vd.size as usize).data {
            Some(d) => d[..vd.size as usize].to_vec(),
            None => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Failed to read full block when scanning ISO9660 directory list",
                );
                return Status::Fatal;
            }
        };

        // While reading Root Directory, flag seenJoliet must be zero to avoid converting special
        // name 0x00(Current Directory) and next byte to UCS2.
        let seen_joliet = self.seen_joliet; // Save flag.
        self.seen_joliet = 0;
        let mut file = match self.parse_file_info(ar, None, &block) {
            Some(f) => f,
            None => return Status::Fatal,
        };
        self.seen_joliet = seen_joliet;

        // If the iso image has both RockRidge and Joliet, we preferentially use RockRidge
        // Extensions rather than Joliet ones.
        if vd_is_primary && self.seen_rockridge && self.seen_joliet != 0 {
            self.seen_joliet = 0;
        }

        if vd_is_primary && !self.seen_rockridge && self.seen_joliet != 0 {
            // Switch reading data from primary to joliet.
            vd = self.joliet;
            let skipsize =
                LOGICAL_BLOCK_SIZE as i64 * vd.location as i64 - self.current_position as i64;
            let skipsize = ar.read_consume(skipsize);
            if skipsize < 0 {
                return Status::from_code(skipsize as i32);
            }
            self.current_position = self.current_position.wrapping_add(skipsize as u64);

            let block: Vec<u8> = match ar.read_ahead(vd.size as usize).data {
                Some(d) => d[..vd.size as usize].to_vec(),
                None => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Failed to read full block when scanning ISO9660 directory list",
                    );
                    return Status::Fatal;
                }
            };
            self.seen_joliet = 0;
            file = match self.parse_file_info(ar, None, &block) {
                Some(f) => f,
                None => return Status::Fatal,
            };
            self.seen_joliet = seen_joliet;
        }

        // Store the root directory in the pending list.
        self.add_entry(file);
        if self.seen_rockridge {
            ar.archive.archive_format = ARCHIVE_FORMAT_ISO9660_ROCKRIDGE;
            ar.archive.archive_format_name = Some(std::borrow::Cow::Borrowed(
                "ISO9660 with Rockridge extensions",
            ));
        }

        Status::Ok
    }

    // C: archive_read_format_iso9660_read_header
    fn read_header_impl(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut rd_r = Status::Ok;

        if ar.archive.archive_format == 0 {
            ar.archive.archive_format = ARCHIVE_FORMAT_ISO9660;
            ar.archive.archive_format_name = Some(std::borrow::Cow::Borrowed("ISO9660"));
        }

        if self.current_position == 0 {
            let r = self.choose_volume(ar);
            if r != Status::Ok {
                return r;
            }
        }

        // Get the next entry that appears after the current offset.
        let file = match self.next_entry_seek(ar) {
            Ok(f) => f,
            Err(r) => return r,
        };

        if self.seen_joliet != 0 {
            // Convert UTF-16BE of a filename to local locale MBS and store the result into a
            // filename field.
            if self.sconv_utf16be.is_none() {
                match StringConv::from_charset("UTF-16BE", true) {
                    Ok(sc) => self.sconv_utf16be = Some(sc),
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        return Status::Fatal;
                    }
                }
            }

            self.utf16be_path.clear();
            if self.build_pathname_utf16be(file).is_err() {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Pathname is too long");
                return Status::Fatal;
            }

            let r = entry.copy_pathname_l(Some(&self.utf16be_path), self.sconv_utf16be.as_ref());
            if r != 0 {
                let m = format!(
                    "Pathname cannot be converted from {} to current locale.",
                    self.sconv_utf16be.as_ref().unwrap().charset_name()
                );
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, m);
                rd_r = Status::Warn;
            }
        } else {
            match self.build_pathname(file, 0) {
                false => {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Pathname is too long");
                    return Status::Fatal;
                }
                true => {
                    let path = self.pathname.c_str().map(|b| b.to_vec());
                    self.pathname.empty();
                    entry.set_pathname(path.as_deref());
                }
            }
        }

        self.entry_bytes_remaining = self.files[file].size as i64;
        // Offset for sparse-file-aware clients.
        self.entry_sparse_offset = 0;

        if self.files[file].offset.wrapping_add(self.files[file].size) > self.volume_size {
            let m = format!(
                "File is beyond end-of-media: {}",
                entry
                    .pathname()
                    .map(lossy)
                    .unwrap_or_else(|| "(null)".to_string())
            );
            ar.set_error(ARCHIVE_ERRNO_MISC, m);
            self.entry_bytes_remaining = 0;
            return Status::Warn;
        }

        // Set up the entry structure with information about this entry.
        {
            let f = &self.files[file];
            entry.set_mode(f.mode);
            entry.set_uid(f.uid as i64);
            entry.set_gid(f.gid as i64);
            entry.set_nlink(f.nlinks as u32);
            if f.time_is_set & BIRTHTIME_IS_SET != 0 {
                entry.set_birthtime(f.birthtime, 0);
            } else {
                entry.unset_birthtime();
            }
            if f.time_is_set & MTIME_IS_SET != 0 {
                entry.set_mtime(f.mtime, 0);
            } else {
                entry.unset_mtime();
            }
            if f.time_is_set & CTIME_IS_SET != 0 {
                entry.set_ctime(f.ctime, 0);
            } else {
                entry.unset_ctime();
            }
            if f.time_is_set & ATIME_IS_SET != 0 {
                entry.set_atime(f.atime, 0);
            } else {
                entry.unset_atime();
            }
            // N.B.: Rock Ridge supports 64-bit device numbers.
            entry.set_rdev(f.rdev);
            entry.set_size(self.entry_bytes_remaining);
            if let Some(s) = f.symlink.c_str() {
                entry.copy_symlink(s);
            }
        }

        // Note: If the input isn't seekable, we can't rewind to return the same body again, so if
        // the next entry refers to the same data, we have to return it as a hardlink to the
        // original entry.
        let number = self.files[file].number;
        if number != -1 && number == self.previous_number {
            if self.seen_joliet != 0 {
                let r = entry.copy_hardlink_l(
                    Some(&self.utf16be_previous_path),
                    self.sconv_utf16be.as_ref(),
                );
                if r != 0 {
                    let m = format!(
                        "Linkname cannot be converted from {} to current locale.",
                        self.sconv_utf16be.as_ref().unwrap().charset_name()
                    );
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, m);
                    rd_r = Status::Warn;
                }
            } else {
                entry.set_hardlink(self.previous_pathname.c_str());
            }
            entry.unset_size();
            self.entry_bytes_remaining = 0;
            return rd_r;
        }

        if (self.files[file].mode & AE_IFMT) != AE_IFDIR
            && self.files[file].offset < self.current_position
        {
            let foff = self.files[file].offset;
            let r64 = ar.read_seek(foff as i64, 0 /* SEEK_SET */);
            if r64 != foff as i64 {
                // We can't seek backwards to extract it, so issue a warning. Note that this can
                // only happen if this entry was added to the heap after we passed this offset,
                // that is, only if the directory mentioning this entry is later than the body of
                // the entry. Such layouts are very unusual; most ISO9660 writers lay out and
                // record all directory information first, then store all file bodies.
                let m = format!(
                    "Ignoring out-of-order file @{:x} ({}) {} < {}",
                    number as u64,
                    self.pathname.display(),
                    foff as i64,
                    self.current_position as i64
                );
                ar.set_error(ARCHIVE_ERRNO_MISC, m);
                self.entry_bytes_remaining = 0;
                return Status::Warn;
            }
            self.current_position = r64 as u64;
        }

        // Initialize zisofs variables.
        self.entry_zisofs.pz = self.files[file].pz;
        if self.files[file].pz != 0 {
            let f = &self.files[file];
            let z = &mut self.entry_zisofs;
            z.initialized = false;
            z.pz_log2_bs = f.pz_log2_bs;
            z.pz_uncompressed_size = f.pz_uncompressed_size;
            z.pz_offset = 0;
            z.header_avail = 0;
            z.header_passed = false;
            z.block_pointers_avail = 0;
            entry.set_size(f.pz_uncompressed_size as i64);
        }

        self.previous_number = number;
        if self.seen_joliet != 0 {
            self.utf16be_previous_path.clear();
            self.utf16be_previous_path
                .extend_from_slice(&self.utf16be_path);
        } else {
            let p = self
                .pathname
                .c_str()
                .map(|b| b.to_vec())
                .unwrap_or_default();
            self.previous_pathname.strncpy(&p, p.len());
        }

        // Reset entry_bytes_remaining if the file is multi extent.
        self.entry_content = if self.files[file].contents.is_empty() {
            None
        } else {
            Some((file, 0))
        };
        if let Some((f, i)) = self.entry_content {
            self.entry_bytes_remaining = self.files[f].contents[i].size as i64;
        }

        if entry.filetype() == AE_IFDIR {
            // Overwrite nlinks by proper link number which is calculated from number of sub
            // directories.
            entry.set_nlink((2 + self.files[file].subdirs) as u32);
            // Directory data has been read completely.
            self.entry_bytes_remaining = 0;
        }

        if rd_r != Status::Ok {
            return rd_r;
        }
        Status::Ok
    }

    // C: zisofs_read_data (the part that touches the read-ahead window; errors are returned so the
    // caller can report them once the borrow of `ar` has ended).
    #[allow(clippy::type_complexity)]
    fn zisofs_process(&mut self, p: &[u8]) -> Result<(usize, usize), (i32, String)> {
        let bytes_read = p.len();
        let mut avail = bytes_read;
        let mut pos = 0usize;
        let mut uncompressed_size = 0usize;
        let zisofs = &mut self.entry_zisofs;

        let mut run = true;
        if !zisofs.initialized {
            // Allocate block pointers buffer. DEVIATION: the table is filled incrementally (a
            // `Vec` grown as bytes arrive) instead of being malloc'ed up front, so a hostile
            // `pz_uncompressed_size` cannot make us reserve gigabytes.
            let ceil = (zisofs
                .pz_uncompressed_size
                .wrapping_add(1u64.wrapping_shl(zisofs.pz_log2_bs as u32))
                .wrapping_sub(1)
                >> (zisofs.pz_log2_bs as u32 & 63)) as usize;
            let xsize = ceil.wrapping_add(1).wrapping_mul(4);
            if zisofs.block_pointers_avail == 0 {
                zisofs.block_pointers.clear();
            }
            zisofs.block_pointers_size = xsize;

            // Allocate uncompressed data buffer. DEVIATION: block sizes above 2^28 report the
            // C's out-of-memory error instead of attempting the allocation.
            let xsize = 1usize.wrapping_shl(zisofs.pz_log2_bs as u32);
            if zisofs.pz_log2_bs > 28 || xsize == 0 {
                return Err((ENOMEM, "No memory for zisofs decompression".into()));
            }
            if zisofs.uncompressed_buffer_size < xsize {
                zisofs.uncompressed_buffer = vec![0u8; xsize];
            }
            zisofs.uncompressed_buffer_size = xsize;

            // Read the file header, and check the magic code of zisofs.
            if zisofs.header_avail < zisofs.header.len() {
                let mut xsize = zisofs.header.len() - zisofs.header_avail;
                if avail < xsize {
                    xsize = avail;
                }
                let ha = zisofs.header_avail;
                zisofs.header[ha..ha + xsize].copy_from_slice(&p[pos..pos + xsize]);
                zisofs.header_avail += xsize;
                avail -= xsize;
                pos += xsize;
            }
            if !zisofs.header_passed && zisofs.header_avail == zisofs.header.len() {
                let mut err = false;
                if zisofs.header[..8] != ZISOFS_MAGIC {
                    err = true;
                }
                if archive_le32dec(&zisofs.header[8..]) as u64 != zisofs.pz_uncompressed_size {
                    err = true;
                }
                if zisofs.header[12] != 4 {
                    err = true;
                }
                if zisofs.header[13] as i32 != zisofs.pz_log2_bs {
                    err = true;
                }
                if err {
                    return Err((ARCHIVE_ERRNO_FILE_FORMAT, "Illegal zisofs file body".into()));
                }
                zisofs.header_passed = true;
            }
            // Read block pointers.
            if zisofs.header_passed && zisofs.block_pointers_avail < zisofs.block_pointers_size {
                let mut xsize = zisofs.block_pointers_size - zisofs.block_pointers_avail;
                if avail < xsize {
                    xsize = avail;
                }
                zisofs
                    .block_pointers
                    .extend_from_slice(&p[pos..pos + xsize]);
                zisofs.block_pointers_avail += xsize;
                avail -= xsize;
                pos += xsize;
                if zisofs.block_pointers_avail == zisofs.block_pointers_size {
                    // We've got all block pointers and initialize related variables.
                    zisofs.block_off = 0;
                    zisofs.block_avail = 0;
                    // Complete a initialization
                    zisofs.initialized = true;
                }
            }

            if !zisofs.initialized {
                run = false; // We need more data.
            }
        }

        if run {
            // Get block offsets from block pointers.
            if zisofs.block_avail == 0 {
                if zisofs.block_off + 4 >= zisofs.block_pointers_size {
                    // There isn't a pair of offsets.
                    return Err((
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers".into(),
                    ));
                }
                let bst = archive_le32dec(&zisofs.block_pointers[zisofs.block_off..]);
                if bst as u64 != (zisofs.pz_offset as u64).wrapping_add((bytes_read - avail) as u64)
                // C: `bst != pz_offset + (bytes_read - avail)` is evaluated in size_t
                {
                    // TODO: Should we seek offset of current file by bst ?
                    return Err((
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers(cannot seek)".into(),
                    ));
                }
                let bed = archive_le32dec(&zisofs.block_pointers[zisofs.block_off + 4..]);
                if bed < bst {
                    return Err((
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers".into(),
                    ));
                }
                zisofs.block_avail = bed - bst;
                zisofs.block_off += 4;

                // Initialize compression library for new block.
                let ok = match zisofs.stream.as_mut() {
                    Some(s) => s.reset() == Z_OK,
                    None => match Inflater::new(15) {
                        Ok(s) => {
                            zisofs.stream = Some(s);
                            true
                        }
                        Err(_) => false,
                    },
                };
                if !ok {
                    return Err((
                        ARCHIVE_ERRNO_MISC,
                        "Can't initialize zisofs decompression.".into(),
                    ));
                }
            }

            // Make uncompressed data.
            if zisofs.block_avail == 0 {
                for b in zisofs.uncompressed_buffer[..zisofs.uncompressed_buffer_size].iter_mut() {
                    *b = 0;
                }
                uncompressed_size = zisofs.uncompressed_buffer_size;
            } else {
                let avail_in = if (avail as u64) > zisofs.block_avail as u64 {
                    zisofs.block_avail as usize
                } else {
                    avail
                };
                let n = zisofs.uncompressed_buffer_size;
                let (r, consumed, produced) = zisofs.stream.as_mut().unwrap().inflate(
                    &p[pos..pos + avail_in],
                    &mut zisofs.uncompressed_buffer[..n],
                    Z_NO_FLUSH,
                );
                match r {
                    0 | 1 => {} // Z_OK: made some progress; Z_STREAM_END: found end of stream.
                    _ => {
                        return Err((
                            ARCHIVE_ERRNO_MISC,
                            format!("zisofs decompression failed ({})", r),
                        ));
                    }
                }
                uncompressed_size = produced;
                avail -= consumed;
                zisofs.block_avail = zisofs.block_avail.wrapping_sub(consumed as u32);
            }
        }
        Ok((uncompressed_size, avail))
    }

    // C: zisofs_read_data
    fn zisofs_read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        let res = {
            let a = ar.read_ahead(1);
            let bytes_read = a.avail;
            match a.data {
                Some(d) if bytes_read > 0 => {
                    let mut bytes_read = bytes_read as i64;
                    if bytes_read > self.entry_bytes_remaining {
                        bytes_read = self.entry_bytes_remaining;
                    }
                    let p = &d[..bytes_read.max(0) as usize];
                    Some(self.zisofs_process(p).map(|(n, av)| (bytes_read, n, av)))
                }
                _ => None,
            }
        };
        let (bytes_read, uncompressed_size, avail) = match res {
            None => {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated zisofs file body");
                return Status::Fatal;
            }
            Some(Err((errno, msg))) => {
                ar.set_error(errno, msg);
                return Status::Fatal;
            }
            Some(Ok(t)) => t,
        };
        let bytes_read = bytes_read - avail as i64;
        block.data.clear();
        block
            .data
            .extend_from_slice(&self.entry_zisofs.uncompressed_buffer[..uncompressed_size]);
        block.offset = self.entry_sparse_offset;
        self.entry_sparse_offset += uncompressed_size as i64;
        self.entry_bytes_remaining -= bytes_read;
        self.current_position = self.current_position.wrapping_add(bytes_read as u64);
        self.entry_zisofs.pz_offset = self.entry_zisofs.pz_offset.wrapping_add(bytes_read as u32);
        self.entry_bytes_unconsumed += bytes_read as usize;

        Status::Ok
    }

    // C: archive_read_format_iso9660_read_data
    fn read_data_impl(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_bytes_unconsumed != 0 {
            ar.read_consume(self.entry_bytes_unconsumed as i64);
            self.entry_bytes_unconsumed = 0;
        }

        if self.entry_bytes_remaining <= 0 {
            if let Some((f, i)) = self.entry_content {
                self.entry_content = if i + 1 < self.files[f].contents.len() {
                    Some((f, i + 1))
                } else {
                    None
                };
            }
            let (f, i) = match self.entry_content {
                None => {
                    block.data.clear();
                    block.offset = self.entry_sparse_offset;
                    return Status::Eof;
                }
                Some(x) => x,
            };
            let con = self.files[f].contents[i];
            // Seek forward to the start of the entry.
            if self.current_position < con.offset {
                let step = (con.offset - self.current_position) as i64;
                let step = ar.read_consume(step);
                if step < 0 {
                    return Status::from_code(step as i32);
                }
                self.current_position = con.offset;
            }
            if con.offset < self.current_position {
                let m = format!(
                    "Ignoring out-of-order file ({}) {} < {}",
                    self.pathname.display(),
                    con.offset as i64,
                    self.current_position as i64
                );
                ar.set_error(ARCHIVE_ERRNO_MISC, m);
                block.data.clear();
                block.offset = self.entry_sparse_offset;
                return Status::Warn;
            }
            self.entry_bytes_remaining = con.size as i64;
        }
        if self.entry_zisofs.pz != 0 {
            return self.zisofs_read_data(ar, block);
        }

        let remaining = self.entry_bytes_remaining;
        block.data.clear();
        let a = ar.read_ahead(1);
        let mut bytes_read = a.avail as i64;
        let have = match a.data {
            Some(data) => {
                if bytes_read > remaining {
                    bytes_read = remaining;
                }
                block.data.extend_from_slice(&data[..bytes_read as usize]);
                true
            }
            None => false,
        };
        if !have {
            if bytes_read == 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Truncated input file");
            }
            return Status::Fatal;
        }
        block.offset = self.entry_sparse_offset;
        self.entry_sparse_offset += bytes_read;
        self.entry_bytes_remaining -= bytes_read;
        self.entry_bytes_unconsumed = bytes_read as usize;
        self.current_position = self.current_position.wrapping_add(bytes_read as u64);
        Status::Ok
    }

    // C: parse_file_info
    fn parse_file_info(
        &mut self,
        ar: &mut ArchiveRead,
        parent: Option<usize>,
        isodirrec: &[u8],
    ) -> Option<usize> {
        let reclen = isodirrec.len();
        let mut dr_len = 0usize;

        if reclen != 0 {
            dr_len = isodirrec[DR_LENGTH_OFFSET] as usize;
        }
        // Sanity check that reclen is not zero and dr_len is greater than reclen but at least 34.
        if reclen == 0 || reclen < dr_len || dr_len < 34 {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid length of directory record");
            return None;
        }
        let mut name_len = isodirrec[DR_NAME_LEN_OFFSET] as usize;
        let location = archive_le32dec(&isodirrec[DR_EXTENT_OFFSET..]) as i32;
        let fsize = toi(&isodirrec[DR_SIZE_OFFSET..], DR_SIZE_SIZE) as u64;
        // Sanity check that name_len doesn't exceed dr_len.
        if dr_len - 33 < name_len || name_len == 0 {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid length of file identifier");
            return None;
        }
        // Sanity check that location doesn't exceed volume block. Don't check lower limit of
        // location; it's possibility the location has negative value when file type is symbolic
        // link or file size is zero. As far as I know latest mkisofs do that.
        let lbs = self.logical_block_size as u64;
        if location > 0
            && (location as u64).wrapping_add(fsize.wrapping_add(lbs).wrapping_sub(1) / lbs)
                > (self.volume_block as u32) as u64
        {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid location of extent of file");
            return None;
        }
        // Sanity check that location doesn't have a negative value when the file is not empty.
        if fsize != 0 && location < 0 {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid location of extent of file");
            return None;
        }

        // Sanity check that this entry does not create a cycle.
        let offset = lbs.wrapping_mul(location as i64 as u64);
        let mut filep = parent;
        while let Some(fi) = filep {
            if self.files[fi].offset == offset {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Directory structure contains loop",
                );
                return None;
            }
            filep = self.files[fi].parent;
        }

        // Create a new file entry and copy data from the ISO dir record.
        let mut file = FileInfo {
            parent,
            offset,
            size: fsize,
            ..FileInfo::default()
        };
        if isodate7_valid(&isodirrec[DR_DATE_OFFSET..]) {
            file.time_is_set |= MTIME_IS_SET | ATIME_IS_SET | CTIME_IS_SET;
            file.mtime = isodate7(&isodirrec[DR_DATE_OFFSET..]);
            file.ctime = file.mtime;
            file.atime = file.mtime;
        }

        let p = DR_NAME_OFFSET;
        // Rockridge extensions (if any) follow name. Compute this before fidgeting the name_len
        // below.
        let mut rr_start = p + name_len + if name_len & 1 != 0 { 0 } else { 1 };
        let rr_end = dr_len;

        if self.seen_joliet != 0 {
            // Joliet names are max 64 chars (128 bytes) according to spec, but genisoimage/mkisofs
            // allows recording longer Joliet names which are 103 UCS2 characters(206 bytes) by
            // their option '-joliet-long'.
            if name_len > 206 {
                name_len = 206;
            }
            name_len &= !1usize;

            // Trim trailing first version and dot from filename.
            // Chop off trailing ';1' from files.
            if name_len > 4
                && isodirrec[p + name_len - 4] == 0
                && isodirrec[p + name_len - 3] == b';'
                && isodirrec[p + name_len - 2] == 0
                && isodirrec[p + name_len - 1] == b'1'
            {
                name_len -= 4;
            }
            file.utf16be_name = isodirrec[p..p + name_len].to_vec();
            file.utf16be_bytes = name_len;
        } else {
            // Chop off trailing ';1' from files.
            if name_len > 2
                && isodirrec[p + name_len - 2] == b';'
                && isodirrec[p + name_len - 1] == b'1'
            {
                name_len -= 2;
            }
            // Chop off trailing '.' from filenames.
            if name_len > 1 && isodirrec[p + name_len - 1] == b'.' {
                name_len -= 1;
            }
            file.name.strncpy(&isodirrec[p..], name_len);
        }

        let flags = isodirrec[DR_FLAGS_OFFSET];
        if flags & 0x02 != 0 {
            file.mode = AE_IFDIR | 0o700;
        } else {
            file.mode = AE_IFREG | 0o400;
        }
        file.multi_extent = flags & 0x80 != 0;
        // Use a location for the file number, which is treated as an inode number to find out
        // hardlink target. If Rockridge extensions is being used, the file number will be
        // overwritten by FILE SERIAL NUMBER of RRIP "PX" extension.
        // Note: Old mkisofs did not record that FILE SERIAL NUMBER in ISO images.
        // Note2: xorriso set 0 to the location of a symlink file.
        if file.size == 0 && location >= 0 {
            // If file->size is zero, its location points wrong place, and so we should not use
            // it for the file number. When the location has negative value, it can be used for
            // the file number.
            file.number = -1;
            // Do not appear before any directory entries.
            file.offset = u64::MAX;
        } else {
            file.number = location as u32 as i64;
        }

        // Rockridge extensions overwrite information from above.
        // parse_rockridge works on an arena index, so the file is pushed before it runs.
        let idx = self.files.len();
        self.files.push(file);
        // C: `goto fail` frees the half-built file; here it just stays unreachable in the arena
        // (a registered CE request may still name it).
        macro_rules! fail {
            () => {{
                return None;
            }};
        }
        if self.opt_support_rockridge {
            if parent.is_none()
                && (rr_end as isize - rr_start as isize) >= 7
                && isodirrec[rr_start..rr_start + 6] == *b"SP\x07\x01\xbe\xef"
            {
                // SP extension stores the suspOffset (Number of bytes to skip between filename
                // and SUSP records.) It is mandatory by the SUSP standard (IEEE 1281).
                //
                // It allows SUSP to coexist with non-SUSP uses of the System Use Area by placing
                // non-SUSP data before SUSP data.
                //
                // SP extension must be in the root directory entry, disable all SUSP processing
                // if not found.
                self.susp_offset = isodirrec[rr_start + 6];
                self.seen_susp = true;
                rr_start += 7;
            }
            if self.seen_susp {
                self.files[idx].name_continues = false;
                self.files[idx].symlink_continues = false;
                rr_start += self.susp_offset as usize;
                let r = self.parse_rockridge(ar, idx, isodirrec, rr_start, rr_end);
                if r != Status::Ok {
                    fail!();
                }
                // A file size of symbolic link files in ISO images made by makefs is not zero and
                // its location is the same as those of next regular file. That is the same as
                // hard like file and it causes unexpected error.
                let f = &mut self.files[idx];
                if f.size > 0 && (f.mode & AE_IFMT) == AE_IFLNK {
                    f.size = 0;
                    f.number = -1;
                    f.offset = u64::MAX;
                }
            } else {
                // If there isn't SUSP, disable parsing rock ridge extensions.
                self.opt_support_rockridge = false;
            }
        }

        self.files[idx].nlinks = 1; // Reset nlink. we'll calculate it later.
                                    // Tell file's parent how many children that parent has.
        if let Some(pa) = parent {
            if flags & 0x02 != 0 {
                self.files[pa].subdirs += 1;
            }
        }

        if self.seen_rockridge {
            let name_is_rr_moved = matches!(
                self.files[idx].name.c_str(),
                Some(n) if n == b"rr_moved" || n == b".rr_moved"
            );
            let parent_parent_none = parent.map(|pa| self.files[pa].parent.is_none());
            if parent_parent_none == Some(true)
                && (flags & 0x02) != 0
                && self.rr_moved.is_none()
                && name_is_rr_moved
            {
                self.rr_moved = Some(idx);
                let f = &mut self.files[idx];
                f.rr_moved = true;
                f.rr_moved_has_re_only = true;
                f.re = false;
                self.files[parent.unwrap()].subdirs -= 1;
            } else if self.files[idx].re {
                // Sanity check: file's parent is rr_moved.
                if parent.is_none() || !self.files[parent.unwrap()].rr_moved {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge RE");
                    fail!();
                }
                // Sanity check: file does not have "CL" extension.
                if self.files[idx].cl_offset != 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge RE and CL");
                    fail!();
                }
                // Sanity check: The file type must be a directory.
                if (flags & 0x02) == 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge RE");
                    fail!();
                }
            } else if parent.is_some() && self.files[parent.unwrap()].rr_moved {
                self.files[idx].rr_moved_has_re_only = false;
            } else if parent.is_some()
                && (flags & 0x02) != 0
                && (self.files[parent.unwrap()].re || self.files[parent.unwrap()].re_descendant)
            {
                self.files[idx].re_descendant = true;
            }
            if self.files[idx].cl_offset != 0 {
                if parent.is_none() || self.files[parent.unwrap()].parent.is_none() {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL");
                    fail!();
                }
                // Sanity check: The file type must be a regular file.
                if (flags & 0x02) != 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL");
                    fail!();
                }
                let pa = parent.unwrap();
                self.files[pa].subdirs += 1;
                // Overwrite an offset and a number of this "CL" entry to appear before other
                // dirs. "+1" to those is to make sure to appear after "RE" entry which this "CL"
                // entry should be connected with.
                let cl = self.files[idx].cl_offset;
                self.files[idx].offset = cl.wrapping_add(1);
                self.files[idx].number = cl.wrapping_add(1) as i64;

                // Sanity check: cl_offset does not point at its the parents or itself.
                let mut r = parent;
                while let Some(ri) = r {
                    if self.files[ri].offset == cl {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL");
                        fail!();
                    }
                    r = self.files[ri].parent;
                }
                if cl == self.files[idx].offset || self.files[pa].rr_moved {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL");
                    fail!();
                }
            }
        }

        Some(idx)
    }

    // C: parse_rockridge. `buf[p..end]` is the system-use area.
    fn parse_rockridge(
        &mut self,
        ar: &mut ArchiveRead,
        file: usize,
        buf: &[u8],
        mut p: usize,
        end: usize,
    ) -> Status {
        let mut entry_seen = false;

        while p + 4 <= end // Enough space for another entry.
            && buf[p].is_ascii_uppercase() // Sanity-check 1st char of name.
            && buf[p + 1].is_ascii_uppercase() // Sanity-check 2nd char of name.
            && buf[p + 2] >= 4 // Sanity-check length.
            && p + buf[p + 2] as usize <= end
        // Sanity-check length.
        {
            let data = p + 4;
            let data_length = buf[p + 2] as i32 - 4;
            let version = buf[p + 3];
            let d = &buf[data..data + data_length as usize];

            match buf[p] {
                b'C' => {
                    if buf[p + 1] == b'E' {
                        if version == 1 && data_length == 24 {
                            // CE extension comprises:
                            //   8 byte sector containing extension
                            //   8 byte offset w/in above sector
                            //   8 byte length of continuation
                            let location = archive_le32dec(d) as i32;
                            self.files[file].ce_offset = archive_le32dec(&d[8..]);
                            self.files[file].ce_size = archive_le32dec(&d[16..]);
                            if self.register_ce(ar, location, file) != Status::Ok {
                                return Status::Fatal;
                            }
                        }
                    } else if buf[p + 1] == b'L' && version == 1 && data_length == 8 {
                        self.files[file].cl_offset = (self.logical_block_size as u64)
                            .wrapping_mul(archive_le32dec(d) as u64);
                        self.seen_rockridge = true;
                    }
                }
                b'N' => {
                    if buf[p + 1] == b'M' && version == 1 {
                        parse_rockridge_nm1(&mut self.files[file], d);
                        self.seen_rockridge = true;
                    }
                }
                b'P' => {
                    // PD extension is padding; contents are always ignored.
                    // PL extension won't appear; contents are always ignored.
                    if buf[p + 1] == b'N' {
                        if version == 1 && data_length == 16 {
                            let f = &mut self.files[file];
                            f.rdev = toi(d, 4) as u64;
                            f.rdev <<= 32;
                            f.rdev |= toi(&d[8..], 4) as u64;
                            self.seen_rockridge = true;
                        }
                    } else if buf[p + 1] == b'X' {
                        // PX extension comprises: 8 bytes for mode, 8 bytes for nlinks, 8 bytes
                        // for uid, 8 bytes for gid, 8 bytes for inode.
                        if version == 1 {
                            let f = &mut self.files[file];
                            if data_length >= 8 {
                                f.mode = toi(d, 4);
                            }
                            if data_length >= 16 {
                                f.nlinks = toi(&d[8..], 4) as i32;
                            }
                            if data_length >= 24 {
                                f.uid = toi(&d[16..], 4);
                            }
                            if data_length >= 32 {
                                f.gid = toi(&d[24..], 4);
                            }
                            if data_length >= 40 {
                                f.number = toi(&d[32..], 4) as i64;
                            }
                            self.seen_rockridge = true;
                        }
                    }
                }
                b'R' => {
                    if buf[p + 1] == b'E' && version == 1 {
                        self.files[file].re = true;
                        self.seen_rockridge = true;
                    } else if buf[p + 1] == b'R' && version == 1 {
                        // RR extension comprises: one byte flag value. This extension is
                        // obsolete, so contents are always ignored.
                    }
                }
                b'S' => {
                    if buf[p + 1] == b'L' {
                        if version == 1 {
                            parse_rockridge_sl1(&mut self.files[file], d);
                            self.seen_rockridge = true;
                        }
                    } else if buf[p + 1] == b'T' && data_length == 0 && version == 1 {
                        // ST extension marks end of this block of SUSP entries.
                        //
                        // It allows SUSP to coexist with non-SUSP uses of the System Use Area by
                        // placing non-SUSP data after SUSP data.
                        self.seen_susp = false;
                        self.seen_rockridge = false;
                        return Status::Ok;
                    }
                }
                b'T' => {
                    if buf[p + 1] == b'F' && version == 1 {
                        parse_rockridge_tf1(&mut self.files[file], d);
                        self.seen_rockridge = true;
                    }
                }
                b'Z' if buf[p + 1] == b'F' && version == 1 => {
                    parse_rockridge_zf1(&mut self.files[file], d);
                }
                _ => {}
            }

            p += buf[p + 2] as usize;
            entry_seen = true;
        }

        if entry_seen {
            Status::Ok
        } else {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Tried to parse Rockridge extensions, but none found",
            );
            Status::Warn
        }
    }

    // C: register_CE
    fn register_ce(&mut self, ar: &mut ArchiveRead, location: i32, file: usize) -> Status {
        let offset = (location as i64 as u64).wrapping_mul(self.logical_block_size as u64);
        let f = &self.files[file];
        if ((f.mode & AE_IFMT) == AE_IFREG && offset >= f.offset)
            || offset < self.current_position
            || (f.ce_offset as u64 + f.ce_size as u64) > self.logical_block_size as u64
            || offset
                .wrapping_add(f.ce_offset as u64)
                .wrapping_add(f.ce_size as u64)
                > self.volume_size
        {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Invalid parameter in SUSP \"CE\" extension",
            );
            return Status::Fatal;
        }

        // Start with hole at end, walk it up tree to find insertion point.
        let heap = &mut self.read_ce_req;
        heap.push(ReadCeReq { offset, file });
        let mut hole = heap.len() - 1;
        while hole > 0 {
            let parent = (hole - 1) / 2;
            let parent_offset = heap[parent].offset;
            if offset >= parent_offset {
                heap[hole] = ReadCeReq { offset, file };
                return Status::Ok;
            }
            // Move parent into hole <==> move hole up tree.
            heap[hole] = heap[parent];
            hole = parent;
        }
        heap[0] = ReadCeReq { offset, file };
        Status::Ok
    }

    // C: next_CE
    fn next_ce(&mut self) {
        let heap = &mut self.read_ce_req;
        if heap.is_empty() {
            return;
        }

        // Move the last item in the heap to the root of the tree.
        let last = heap.pop().unwrap();
        if heap.is_empty() {
            return;
        }
        heap[0] = last;

        // Rebalance the heap.
        let mut a = 0usize; // Starting element and its offset
        let a_offset = heap[a].offset;
        loop {
            let mut b = a + a + 1; // First child
            if b >= heap.len() {
                return;
            }
            let mut b_offset = heap[b].offset;
            let c = b + 1; // Use second child if it is smaller.
            if c < heap.len() {
                let c_offset = heap[c].offset;
                if c_offset < b_offset {
                    b = c;
                    b_offset = c_offset;
                }
            }
            if a_offset <= b_offset {
                return;
            }
            heap.swap(a, b);
            a = b;
        }
    }

    // C: read_CE
    fn read_ce(&mut self, ar: &mut ArchiveRead) -> Status {
        // Read data which RRIP "CE" extension points.
        let step = self.logical_block_size as usize;
        while !self.read_ce_req.is_empty() && self.read_ce_req[0].offset == self.current_position {
            let b: Vec<u8> = match ar.read_ahead(step).data {
                Some(d) => d[..step].to_vec(),
                None => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Failed to read full block when scanning ISO9660 directory list",
                    );
                    return Status::Fatal;
                }
            };
            loop {
                let file = self.read_ce_req[0].file;
                let (ce_offset, ce_size) = (self.files[file].ce_offset, self.files[file].ce_size);
                if ce_offset as u64 + ce_size as u64 > step as u64 {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Malformed CE information");
                    return Status::Fatal;
                }
                let p = ce_offset as usize;
                let end = p + ce_size as usize;
                self.next_ce();
                let r = self.parse_rockridge(ar, file, &b, p, end);
                if r != Status::Ok {
                    return Status::Fatal;
                }
                if !(!self.read_ce_req.is_empty()
                    && self.read_ce_req[0].offset == self.current_position)
                {
                    break;
                }
            }
            // NOTE: Do not move this consume's code to front of do-while loop. Registration of
            // nested CE extension might cause error because of current position.
            ar.read_consume(step as i64);
            self.current_position = self.current_position.wrapping_add(step as u64);
        }
        Status::Ok
    }

    // C: next_entry_seek
    fn next_entry_seek(&mut self, ar: &mut ArchiveRead) -> Result<usize, Status> {
        let file = self.next_cache_entry(ar)?;

        // Don't waste time seeking for zero-length bodies.
        if self.files[file].size == 0 {
            self.files[file].offset = self.current_position;
        }

        // Flush any remaining bytes from the last round to ensure we're positioned.
        if self.entry_bytes_unconsumed != 0 {
            ar.read_consume(self.entry_bytes_unconsumed as i64);
            self.entry_bytes_unconsumed = 0;
        }

        // Seek forward to the start of the entry.
        if self.current_position < self.files[file].offset {
            let step = (self.files[file].offset - self.current_position) as i64;
            let step = ar.read_consume(step);
            if step < 0 {
                return Err(Status::from_code(step as i32));
            }
            self.current_position = self.files[file].offset;
        }

        // We found body of file; handle it now.
        Ok(file)
    }

    // C: next_cache_entry. `Err(Status::Eof)` is ARCHIVE_EOF.
    fn next_cache_entry(&mut self, ar: &mut ArchiveRead) -> Result<usize, Status> {
        if let Some(f) = self.cache_get_entry() {
            return Ok(f);
        }

        let mut file: usize;
        loop {
            match self.next_entry() {
                None => {
                    // If directory entries all which are descendant of rr_moved are still
                    // remaining, expose their.
                    if self.re_files.first.is_some() {
                        if let Some(rm) = self.rr_moved {
                            if self.files[rm].rr_moved_has_re_only {
                                // Expose "rr_moved" entry.
                                self.cache_add_entry(rm);
                            }
                        }
                    }
                    while let Some(re) = self.re_get_entry() {
                        // Expose its descendant dirs.
                        while let Some(d) = self.rede_get_entry(re) {
                            self.cache_add_entry(d);
                        }
                    }
                    if self.cache_files.first.is_some() {
                        return self.next_cache_entry(ar);
                    }
                    return Err(Status::Eof);
                }
                Some(f) => file = f,
            }

            if self.files[file].cl_offset != 0 {
                let mut first_re: Option<usize> = None;
                let mut nexted_re = false;

                // Find "RE" dir for the current file, which has "CL" flag.
                loop {
                    let re = self.re_get_entry();
                    if re == first_re {
                        break;
                    }
                    let re = re.unwrap();
                    if first_re.is_none() {
                        first_re = Some(re);
                    }
                    if self.files[re].offset == self.files[file].cl_offset {
                        let rp = self.files[re].parent.unwrap();
                        self.files[rp].subdirs -= 1;
                        self.files[re].parent = self.files[file].parent;
                        self.files[re].re = false;
                        let np = self.files[re].parent.unwrap();
                        if self.files[np].re_descendant {
                            nexted_re = true;
                            self.files[re].re_descendant = true;
                            if self.rede_add_entry(re) < 0 {
                                return self.fatal_rr(ar, file);
                            }
                            // Move a list of descendants to a new ancestor.
                            while let Some(d) = self.rede_get_entry(re) {
                                if self.rede_add_entry(d) < 0 {
                                    return self.fatal_rr(ar, file);
                                }
                            }
                            break;
                        }
                        // Replace the current file with "RE" dir
                        file = re;
                        // Expose its descendant
                        while let Some(d) = self.rede_get_entry(file) {
                            self.cache_add_entry(d);
                        }
                        break;
                    } else {
                        self.re_add_entry(re);
                    }
                }
                if nexted_re {
                    // Do not expose this at this time because we have not gotten its full-path
                    // name yet.
                    continue;
                }
            } else if (self.files[file].mode & AE_IFMT) == AE_IFDIR {
                // Read file entries in this dir.
                let r = self.read_children(ar, file);
                if r != Status::Ok {
                    return Err(r);
                }

                // Handle a special dir of Rockridge extensions, "rr_moved".
                if self.files[file].rr_moved {
                    // If this has only the subdirectories which have "RE" flags, do not expose
                    // at this time.
                    if self.files[file].rr_moved_has_re_only {
                        continue;
                    }
                    // Otherwise expose "rr_moved" entry.
                } else if self.files[file].re {
                    // Do not expose this at this time because we have not gotten its full-path
                    // name yet.
                    self.re_add_entry(file);
                    continue;
                } else if self.files[file].re_descendant {
                    // If the top level "RE" entry of this entry is not exposed, we, accordingly,
                    // should not expose this entry at this time because we cannot make its proper
                    // full-path name.
                    if self.rede_add_entry(file) == 0 {
                        continue;
                    }
                    // Otherwise we can expose this entry because it seems its top level "RE" has
                    // already been exposed.
                }
            }
            break;
        }

        if (self.files[file].mode & AE_IFMT) != AE_IFREG || self.files[file].number == -1 {
            return Ok(file);
        }

        let mut count = 0;
        let number = self.files[file].number;
        self.cache_files = Lst::default();
        let mut empty_files = Lst::default();
        // Collect files which has the same file serial number. Peek pending_files so that file
        // which number is different is not put back.
        let mut cur: Option<usize> = Some(file);
        while !self.pending_files.is_empty()
            && (self.files[self.pending_files[0]].number == -1
                || self.files[self.pending_files[0]].number == number)
        {
            let f = cur.unwrap();
            if self.files[f].number == -1 {
                // This file has the same offset but it's wrong offset which empty files and
                // symlink files have.
                // NOTE: This wrong offset was recorded by old mkisofs utility. If ISO images is
                // created by latest mkisofs, this does not happen.
                self.files[f].next = None;
                lst_push(&mut self.files, &mut empty_files, f, Fld::Next);
            } else {
                count += 1;
                self.cache_add_entry(f);
            }
            cur = self.next_entry();
        }

        if count == 0 {
            return match cur {
                None => Err(Status::Eof),
                Some(f) => Ok(f),
            };
        }
        let f = cur.unwrap();
        if self.files[f].number == -1 {
            self.files[f].next = None;
            lst_push(&mut self.files, &mut empty_files, f, Fld::Next);
        } else {
            count += 1;
            self.cache_add_entry(f);
        }

        if count > 1 {
            // The count is the same as number of hardlink, so much so that each nlinks of files
            // in cache_file is overwritten by value of the count.
            let mut it = self.cache_files.first;
            while let Some(i) = it {
                self.files[i].nlinks = count;
                it = self.files[i].next;
            }
        }
        // If there are empty files, that files are added to the tail of the cache_files.
        if let Some(ef) = empty_files.first {
            match self.cache_files.last {
                None => self.cache_files.first = Some(ef),
                Some(t) => self.files[t].next = Some(ef),
            }
            self.cache_files.last = empty_files.last;
        }
        match self.cache_get_entry() {
            None => Err(Status::Eof),
            Some(f) => Ok(f),
        }
    }

    fn fatal_rr(&mut self, ar: &mut ArchiveRead, file: usize) -> Result<usize, Status> {
        let m = format!(
            "Failed to connect 'CL' pointer to 'RE' rr_moved pointer of Rockridge extensions: \
             current position = {}, CL offset = {}",
            self.current_position as i64, self.files[file].cl_offset as i64
        );
        ar.set_error(ARCHIVE_ERRNO_MISC, m);
        Err(Status::Fatal)
    }

    fn re_add_entry(&mut self, file: usize) {
        lst_push(&mut self.files, &mut self.re_files, file, Fld::ReNext);
    }

    fn re_get_entry(&mut self) -> Option<usize> {
        lst_pop(&mut self.files, &mut self.re_files, Fld::ReNext)
    }

    fn rede_add_entry(&mut self, file: usize) -> i32 {
        // Find "RE" entry.
        let mut re = self.files[file].parent;
        while let Some(r) = re {
            if self.files[r].re {
                break;
            }
            re = self.files[r].parent;
        }
        let re = match re {
            None => return -1,
            Some(r) => r,
        };
        let mut l = self.files[re].rede_files;
        lst_push(&mut self.files, &mut l, file, Fld::ReNext);
        self.files[re].rede_files = l;
        0
    }

    fn rede_get_entry(&mut self, re: usize) -> Option<usize> {
        let mut l = self.files[re].rede_files;
        let r = lst_pop(&mut self.files, &mut l, Fld::ReNext);
        self.files[re].rede_files = l;
        r
    }

    fn cache_add_entry(&mut self, file: usize) {
        lst_push(&mut self.files, &mut self.cache_files, file, Fld::Next);
    }

    fn cache_get_entry(&mut self) -> Option<usize> {
        lst_pop(&mut self.files, &mut self.cache_files, Fld::Next)
    }

    // C: add_entry -> heap_add_entry(file->offset)
    fn add_entry(&mut self, file: usize) {
        let mut key = self.files[file].offset;
        // Reserve 16 bits for possible key collisions (needed for linked items). For ISO files
        // with more than 65535 entries, reordering will still occur.
        key <<= 16;
        key = key.wrapping_add((self.pending_files.len() & 0xFFFF) as u64);

        self.files[file].key = key;
        let file_key = key;

        // Start with hole at end, walk it up tree to find insertion point.
        self.pending_files.push(file);
        let mut hole = self.pending_files.len() - 1;
        while hole > 0 {
            let parent = (hole - 1) / 2;
            let parent_key = self.files[self.pending_files[parent]].key;
            if file_key >= parent_key {
                self.pending_files[hole] = file;
                return;
            }
            // Move parent into hole <==> move hole up tree.
            self.pending_files[hole] = self.pending_files[parent];
            hole = parent;
        }
        self.pending_files[0] = file;
    }

    // C: next_entry -> heap_get_entry
    fn next_entry(&mut self) -> Option<usize> {
        if self.pending_files.is_empty() {
            return None;
        }

        // The first file in the list is the earliest; we'll return this.
        let r = self.pending_files[0];

        // Move the last item in the heap to the root of the tree.
        let last = self.pending_files.pop().unwrap();
        if self.pending_files.is_empty() {
            return Some(r);
        }
        self.pending_files[0] = last;

        // Rebalance the heap.
        let mut a = 0usize; // Starting element and its heap key
        let a_key = self.files[self.pending_files[a]].key;
        loop {
            let mut b = a + a + 1; // First child
            if b >= self.pending_files.len() {
                return Some(r);
            }
            let mut b_key = self.files[self.pending_files[b]].key;
            let c = b + 1; // Use second child if it is smaller.
            if c < self.pending_files.len() {
                let c_key = self.files[self.pending_files[c]].key;
                if c_key < b_key {
                    b = c;
                    b_key = c_key;
                }
            }
            if a_key <= b_key {
                return Some(r);
            }
            self.pending_files.swap(a, b);
            a = b;
        }
    }

    // C: build_pathname. Appends to `self.pathname`; false = path too deep.
    fn build_pathname(&mut self, file: usize, depth: i32) -> bool {
        // Plain ISO9660 only allows 8 dir levels; if we get to 1000, then something is very, very
        // wrong.
        if depth > 1000 {
            return false;
        }
        if let Some(pa) = self.files[file].parent {
            if self.files[pa].name.strlen() > 0 {
                if !self.build_pathname(pa, depth + 1) {
                    return false;
                }
                self.pathname.strcat("/");
            }
        }
        if self.files[file].name.strlen() == 0 {
            self.pathname.strcat(".");
        } else {
            let n =
                self.files[file].name.s.as_ref().unwrap()[..self.files[file].name.length].to_vec();
            self.pathname.append(&n);
        }
        true
    }

    // C: build_pathname_utf16be. `Err` = path too long.
    fn build_pathname_utf16be(&mut self, file: usize) -> Result<(), ()> {
        let max = UTF16_NAME_MAX;
        if let Some(pa) = self.files[file].parent {
            if self.files[pa].utf16be_bytes > 0 {
                self.build_pathname_utf16be(pa)?;
                // C writes the separator before bounds-checking; every overflowing case then
                // fails the following check, so only the failure matters.
                self.utf16be_path.push(0);
                self.utf16be_path.push(b'/');
            }
        }
        let len = self.utf16be_path.len();
        if self.files[file].utf16be_bytes == 0 {
            if len + 2 > max {
                return Err(()); // Path is too long!
            }
            self.utf16be_path.push(0);
            self.utf16be_path.push(b'.');
        } else {
            if len + self.files[file].utf16be_bytes > max {
                return Err(()); // Path is too long!
            }
            let n = self.files[file].utf16be_name.clone();
            self.utf16be_path.extend_from_slice(&n);
        }
        Ok(())
    }
}

// C: parse_rockridge_NM1
fn parse_rockridge_nm1(file: &mut FileInfo, data: &[u8]) {
    let data_length = data.len();
    if !file.name_continues {
        file.name.empty();
    }
    file.name_continues = false;
    if data_length < 1 {
        return;
    }
    // NM version 1 extension comprises:
    //   1 byte flag, value is one of:
    //     = 0: remainder is name
    //     = 1: remainder is name, next NM entry continues name
    //     = 2: "."
    //     = 4: ".."
    //     = 32: Implementation specific
    //     All other values are reserved.
    match data[0] {
        0 => {
            if data_length < 2 {
                return;
            }
            file.name.strncat(&data[1..], data_length - 1);
        }
        1 => {
            if data_length < 2 {
                return;
            }
            file.name.strncat(&data[1..], data_length - 1);
            file.name_continues = true;
        }
        2 => file.name.strcat("."),
        4 => file.name.strcat(".."),
        _ => {}
    }
}

// C: parse_rockridge_TF1
type TimeValid = fn(&[u8]) -> bool;
type TimeConv = fn(&[u8]) -> i64;

fn parse_rockridge_tf1(file: &mut FileInfo, data: &[u8]) {
    // TF extension comprises: one byte flag, create time (optional), modify time (optional),
    // access time (optional), attribute time (optional). Time format and presence of fields is
    // controlled by flag bits.
    if data.is_empty() {
        return;
    }
    let flag = data[0] as i8;
    let mut data = &data[1..];
    let (w, valid, conv): (usize, TimeValid, TimeConv) = if flag & (0x80u8 as i8) != 0 {
        // Use 17-byte time format.
        (17, isodate17_valid, isodate17)
    } else {
        // Use 7-byte time format.
        (7, isodate7_valid, isodate7)
    };
    // Create time, modify time, access time, attribute change time.
    for (bit, set) in [
        (1, BIRTHTIME_IS_SET),
        (2, MTIME_IS_SET),
        (4, ATIME_IS_SET),
        (8, CTIME_IS_SET),
    ] {
        if (flag & bit) != 0 && data.len() >= w {
            if valid(data) {
                file.time_is_set |= set;
                let t = conv(data);
                match set {
                    BIRTHTIME_IS_SET => file.birthtime = t,
                    MTIME_IS_SET => file.mtime = t,
                    ATIME_IS_SET => file.atime = t,
                    _ => file.ctime = t,
                }
            }
            data = &data[w..];
        }
    }
}

// C: parse_rockridge_SL1
fn parse_rockridge_sl1(file: &mut FileInfo, data: &[u8]) {
    let mut separator = "";
    let mut data = data;

    if !file.symlink_continues || file.symlink.length < 1 {
        file.symlink.empty();
    }
    file.symlink_continues = false;

    // Defined flag values:
    //  0: This is the last SL record for this symbolic link
    //  1: this symbolic link field continues in next SL entry
    //  All other values are reserved.
    if data.is_empty() {
        return;
    }
    match data[0] {
        0 => {}
        1 => file.symlink_continues = true,
        _ => return,
    }
    data = &data[1..]; // Skip flag byte.

    // SL extension body stores "components". Basically, this is a complicated way of storing a
    // POSIX path. It also interferes with using symlinks for storing non-path data. <sigh>
    //
    // Each component is 2 bytes (flag and length) possibly followed by name data.
    while data.len() >= 2 {
        let flag = data[0];
        let nlen = data[1] as usize;
        data = &data[2..];

        file.symlink.strcat(separator);
        separator = "/";

        match flag {
            0 => {
                // Usual case, this is text.
                if data.len() < nlen {
                    return;
                }
                file.symlink.strncat(data, nlen);
            }
            0x01 => {
                // Text continues in next component.
                if data.len() < nlen {
                    return;
                }
                file.symlink.strncat(data, nlen);
                separator = "";
            }
            0x02 => file.symlink.strcat("."),  // Current dir.
            0x04 => file.symlink.strcat(".."), // Parent dir.
            0x08 => {
                // Root of filesystem.
                file.symlink.strcat("/");
                separator = "";
            }
            0x10 => {
                // Undefined (historically "volume root")
                file.symlink.empty();
                file.symlink.strcat("ROOT");
            }
            0x20 => file.symlink.strcat("hostname"), // Undefined (historically "hostname")
            _ => return,                             // TODO: issue a warning ?
        }
        // C: `data += nlen; data_length -= nlen;` (nlen > remaining only for the flag values
        // that do not read the name: the loop then ends).
        if nlen > data.len() {
            return;
        }
        data = &data[nlen..];
    }
}

// C: parse_rockridge_ZF1
fn parse_rockridge_zf1(file: &mut FileInfo, data: &[u8]) {
    if data.len() == 12 && data[0] == 0x70 && data[1] == 0x7a {
        // paged zlib
        file.pz = 1;
        file.pz_log2_bs = data[3] as i32;
        file.pz_uncompressed_size = archive_le32dec(&data[4..]) as u64;
    }
}

// C: time_from_tm (timegm). Fields are normalised linearly, so the broken-down time is turned
// into seconds directly.
fn time_from_tm(year: i64, mon: i64, mday: i64, hour: i64, min: i64, sec: i64) -> i64 {
    // days_from_civil (Howard Hinnant), month 1..=12.
    let y = year + 1900;
    let m = mon + 1;
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    (days + mday - 1) * 86400 + hour * 3600 + min * 60 + sec
}

// C: isodate7_valid
fn isodate7_valid(v: &[u8]) -> bool {
    let year = v[0] as i32;
    let month = v[1] as i32;
    let day = v[2] as i32;
    let hour = v[3] as i32;
    let minute = v[4] as i32;
    let second = v[5] as i32;
    let gmt_off = v[6] as i8 as i32;

    // ECMA-119 9.1.5 "If all seven values are zero, it shall mean that the date is unspecified"
    if year == 0
        && month == 0
        && day == 0
        && hour == 0
        && minute == 0
        && second == 0
        && gmt_off == 0
    {
        return false;
    }
    // Sanity-test each individual field. Year can have any value.
    if !(1..=12).contains(&month) {
        return false;
    }
    if !(1..=31).contains(&day) {
        return false;
    }
    if hour > 23 {
        return false;
    }
    if minute > 59 {
        return false;
    }
    // second must be 0-59 according to ECMA-119 9.1.5 BUT: we should probably allow for the time
    // being in UTC, which allows up to 61 seconds in a minute in certain cases.
    if second > 61 {
        return false;
    }
    // Offset from GMT must be -48 to +52
    if !(-48..=52).contains(&gmt_off) {
        return false;
    }
    true
}

// C: isodate7
fn isodate7(v: &[u8]) -> i64 {
    let mut hour = v[3] as i64;
    let mut min = v[4] as i64;
    // v[6] is the signed timezone offset, in 1/4-hour increments.
    let offset = v[6] as i8 as i32;
    if offset > -48 && offset < 52 {
        hour -= (offset / 4) as i64;
        min -= ((offset % 4) * 15) as i64;
    }
    let t = time_from_tm(
        v[0] as i64,
        v[1] as i64 - 1,
        v[2] as i64,
        hour,
        min,
        v[5] as i64,
    );
    if t == -1 {
        return 0;
    }
    t
}

// C: isodate17_valid
fn isodate17_valid(v: &[u8]) -> bool {
    // First 16 bytes are all ASCII digits
    for &c in &v[..16] {
        if !c.is_ascii_digit() {
            return false;
        }
    }
    let d = |i: usize| (v[i] - b'0') as i32;
    let year = d(0) * 1000 + d(1) * 100 + d(2) * 10 + d(3);
    let month = d(4) * 10 + d(5);
    let day = d(6) * 10 + d(7);
    let hour = d(8) * 10 + d(9);
    let minute = d(10) * 10 + d(11);
    let second = d(12) * 10 + d(13);
    let hundredths = d(14) * 10 + d(15);
    let gmt_off = v[16] as i8 as i32;

    if year == 0
        && month == 0
        && day == 0
        && hour == 0
        && minute == 0
        && second == 0
        && hundredths == 0
        && gmt_off == 0
    {
        return false;
    }
    // Sanity-test each individual field. Year must be 1900-2300 (not specified in ECMA-119, but
    // these seem like reasonable limits).
    if !(1900..=2300).contains(&year) {
        return false;
    }
    if !(1..=12).contains(&month) {
        return false;
    }
    if !(1..=31).contains(&day) {
        return false;
    }
    if hour > 23 {
        return false;
    }
    if minute > 59 {
        return false;
    }
    if second > 61 {
        return false;
    }
    if hundredths > 99 {
        return false;
    }
    if !(-48..=52).contains(&gmt_off) {
        return false;
    }
    true
}

// C: isodate17
fn isodate17(v: &[u8]) -> i64 {
    let d = |i: usize| (v[i] - b'0') as i64;
    let year = d(0) * 1000 + d(1) * 100 + d(2) * 10 + d(3) - 1900;
    let mon = d(4) * 10 + d(5) - 1;
    let mday = d(6) * 10 + d(7);
    let mut hour = d(8) * 10 + d(9);
    let mut min = d(10) * 10 + d(11);
    let sec = d(12) * 10 + d(13);
    // v[16] is the signed timezone offset, in 1/4-hour increments.
    let offset = v[16] as i8 as i32;
    if offset > -48 && offset < 52 {
        hour -= (offset / 4) as i64;
        min -= ((offset % 4) * 15) as i64;
    }
    let t = time_from_tm(year, mon, mday, hour, min, sec);
    if t == -1 {
        return 0;
    }
    t
}
