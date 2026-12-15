//! C: libarchive/archive_read_support_format_tar.c
//!
//! Reader for the tar family: v7/old tar, ustar, GNU tar (long names, old and
//! 0.0/0.1/1.0 sparse files), pax interchange (SCHILY/LIBARCHIVE/GNU/SUN
//! extensions) and the Solaris ACL header.
//!
//! DEVIATIONS (all unobservable on well-formed input):
//! * The 512-byte header block is copied before use; in C it is a pointer into the
//!   filter buffer that `header_gnutar` keeps using after consuming the block and reading the
//!   extended sparse blocks. If the client delivers data in pieces that make the filter buffer
//!   be compacted/refilled in between, the C reads the overwritten bytes through the stale
//!   pointer (garbage); the port always uses the intact header.
//! * `errno` side channels (`ENOMEM` after a failed conversion) do not exist.

#![allow(
    clippy::collapsible_if,
    clippy::needless_late_init,
    clippy::needless_range_loop,
    clippy::if_same_then_else,
    clippy::manual_range_contains,
    clippy::manual_div_ceil,
    clippy::manual_is_multiple_of
)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::entry::acl::{
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};
use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_SYMLINK_TYPE_DIRECTORY,
    AE_SYMLINK_TYPE_FILE,
};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::{SconvCache, StringConv, SCONV_SET_OPT_UTF8_LIBARCHIVE2X};
use crate::util::*;

// ---------------------------------------------------------------------------
// Header layout (struct archive_entry_header_ustar / _gnutar)
// ---------------------------------------------------------------------------

const H_NAME: (usize, usize) = (0, 100);
const H_MODE: (usize, usize) = (100, 108);
const H_UID: (usize, usize) = (108, 116);
const H_GID: (usize, usize) = (116, 124);
const H_SIZE: (usize, usize) = (124, 136);
const H_MTIME: (usize, usize) = (136, 148);
const H_CHECKSUM: (usize, usize) = (148, 156);
const H_TYPEFLAG: usize = 156;
const H_LINKNAME: (usize, usize) = (157, 257);
const H_MAGIC: (usize, usize) = (257, 263);
const H_VERSION: (usize, usize) = (263, 265);
const H_UNAME: (usize, usize) = (265, 297);
const H_GNAME: (usize, usize) = (297, 329);
const H_RDEVMAJOR: (usize, usize) = (329, 337);
const H_RDEVMINOR: (usize, usize) = (337, 345);
const H_PREFIX: (usize, usize) = (345, 500);
// GNU-only fields
const H_GNU_MAGIC: (usize, usize) = (257, 265);
const H_GNU_ATIME: (usize, usize) = (345, 357);
const H_GNU_CTIME: (usize, usize) = (357, 369);
const H_GNU_SPARSE: usize = 386; // 4 * (12 + 12)
const H_GNU_ISEXTENDED: usize = 482;
const H_GNU_REALSIZE: (usize, usize) = (483, 495);

type Header = [u8; 512];

#[inline]
fn fld(h: &Header, f: (usize, usize)) -> &[u8] {
    &h[f.0..f.1]
}

/// Bytes up to the first NUL (C string view of a NUL-terminated field or buffer).
#[inline]
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

// Sanity limits.
const GUNAME_LIMIT: usize = 65536;
const PATHNAME_LIMIT: usize = 1048576;
const SPARSE_MAP_LIMIT: usize = 8 * 1048576;
const XATTR_LIMIT: usize = 16 * 1048576;
const FFLAGS_LIMIT: usize = 512;
const ACL_LIMIT: usize = 131072;
const ENTRY_LIMIT: i64 = 0xfff_ffff_ffff_ffff;

// Which size fields were present in the headers.
const TAR_SIZE_PAX_SIZE: u8 = 1;
const TAR_SIZE_GNU_SPARSE_REALSIZE: u8 = 2;
const TAR_SIZE_GNU_SPARSE_SIZE: u8 = 4;
const TAR_SIZE_SCHILY_SPARSE_REALSIZE: u8 = 8;

/// `static int default_inode, default_dev` of `archive_read_format_tar_read_header`.
static DEFAULT_INO_DEV: Mutex<(i32, i32)> = Mutex::new((0, 0));

#[derive(Clone, Copy, Debug, Default)]
struct SparseBlock {
    offset: i64,
    remaining: i64,
    hole: bool,
}

/// `struct tar`.
#[derive(Default)]
pub struct Tar {
    entry_pathname: Vec<u8>,
    /// For "GNU.sparse.name" and other similar path extensions.
    entry_pathname_override: Vec<u8>,
    entry_uname: Vec<u8>,
    entry_gname: Vec<u8>,
    entry_linkpath: Vec<u8>,
    pax_hdrcharset_utf8: bool,
    entry_bytes_remaining: i64,
    entry_offset: i64,
    entry_padding: i64,
    entry_bytes_unconsumed: i64,
    disk_size: i64,
    gnu_sparse_realsize: i64,
    gnu_sparse_size: i64,
    schily_sparse_realsize: i64,
    pax_size: i64,
    sparse_list: VecDeque<SparseBlock>,
    sparse_offset: i64,
    sparse_numbytes: i64,
    sparse_gnu_major: i32,
    sparse_gnu_minor: i32,
    sparse_gnu_attributes_seen: bool,
    filetype: u8,
    size_fields: u8,

    opt_sconv: Option<Arc<StringConv>>,
    sconv: Option<Arc<StringConv>>,
    sconv_acl: Option<Arc<StringConv>>,
    sconv_default: Option<Arc<StringConv>>,
    init_default_conversion: bool,
    compat_2x: bool,
    process_mac_extensions: bool,
    read_concatenated_archives: bool,
    cache: SconvCache,
}

impl Tar {
    fn new() -> Tar {
        Tar::default()
    }
}

/// C: `archive_read_support_format_gnutar`
pub fn support_gnutar(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_gnutar"
    );
    support(ar)
}

/// C: `archive_read_support_format_tar`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_tar"
    );
    // The C ignores the registration status (a second registration is a no-op).
    let _ = ar.register_format("tar", Box::new(Tar::new()));
    Status::Ok
}

// ---------------------------------------------------------------------------
// Small helpers around the peek/consume layer
// ---------------------------------------------------------------------------

/// `__archive_read_ahead(a, n, NULL)` copied out (first `n` bytes), `None` if short/error.
fn peek(ar: &mut ArchiveRead, n: usize) -> Option<Vec<u8>> {
    let a = ar.read_ahead(n);
    a.data.map(|d| d[..n].to_vec())
}

/// `__archive_read_ahead(a, 512, &bytes)`: the header block (copied) and `bytes`.
fn peek_header(ar: &mut ArchiveRead) -> (Option<Header>, isize) {
    let a = ar.read_ahead(512);
    match a.data {
        Some(d) => {
            let mut h = [0u8; 512];
            h.copy_from_slice(&d[..512]);
            (Some(h), a.avail)
        }
        None => (None, a.avail),
    }
}

fn err_combine(a: Status, b: Status) -> Status {
    a.min(b)
}

fn block_is_null(h: &Header) -> bool {
    h.iter().all(|&c| c == 0)
}

/// `(0x1ff & -size)`: padding up to the next 512-byte boundary.
fn pad512(size: i64) -> i64 {
    0x1ff & size.wrapping_neg()
}

// ---------------------------------------------------------------------------
// Number parsing
// ---------------------------------------------------------------------------

/// C: `tar_atol`
fn tar_atol(p: &[u8]) -> i64 {
    // Technically, GNU tar considers a field to be in base-256 only if the first byte is
    // 0xff or 0x80.
    if p[0] & 0x80 != 0 {
        return tar_atol256(p);
    }
    tar_atol_base_n(p, 8)
}

/// C: `tar_atol_base_n`
fn tar_atol_base_n(p: &[u8], base: i64) -> i64 {
    let mut maxval = i64::MAX;
    let mut limit = i64::MAX / base;
    let mut last_digit_limit = i64::MAX % base;
    let at = |i: usize| -> u8 { p.get(i).copied().unwrap_or(0) };
    let mut i = 0usize;
    let mut char_cnt = p.len();

    while char_cnt != 0 && (at(i) == b' ' || at(i) == b'\t') {
        i += 1;
        char_cnt -= 1;
    }
    let mut sign = 1;
    if char_cnt != 0 && at(i) == b'-' {
        sign = -1;
        i += 1;
        char_cnt -= 1;
        maxval = i64::MIN;
        limit = -(i64::MIN / base);
        last_digit_limit = -(i64::MIN % base);
    }
    let mut l: i64 = 0;
    if char_cnt != 0 {
        let mut digit = at(i) as i64 - b'0' as i64;
        while digit >= 0 && digit < base && char_cnt != 0 {
            if l > limit || (l == limit && digit >= last_digit_limit) {
                return maxval; // Truncate on overflow.
            }
            l = l * base + digit;
            i += 1;
            digit = at(i) as i64 - b'0' as i64;
            char_cnt -= 1;
        }
    }
    if sign < 0 {
        -l
    } else {
        l
    }
}

fn tar_atol8(p: &[u8]) -> i64 {
    tar_atol_base_n(p, 8)
}

fn tar_atol10(p: &[u8]) -> i64 {
    tar_atol_base_n(p, 10)
}

/// C: `tar_atol256`: variable-length big-endian two's complement, high bit ignored.
fn tar_atol256(p: &[u8]) -> i64 {
    let mut char_cnt = p.len();
    let mut idx = 0usize;
    let mut c: u8 = p[0];
    let neg: u8;
    let mut l: u64;
    if c & 0x40 != 0 {
        neg = 0xff;
        c |= 0x80;
        l = !0u64;
    } else {
        neg = 0;
        c &= 0x7f;
        l = 0;
    }
    // If more than 8 bytes, check that we can ignore high-order bits without overflow.
    while char_cnt > 8 {
        char_cnt -= 1;
        if c != neg {
            return if neg != 0 { i64::MIN } else { i64::MAX };
        }
        idx += 1;
        c = p[idx];
    }
    // c is first byte that fits; if sign mismatch, return overflow.
    if (c ^ neg) & 0x80 != 0 {
        return if neg != 0 { i64::MIN } else { i64::MAX };
    }
    // Accumulate remaining bytes.
    loop {
        char_cnt -= 1;
        if char_cnt == 0 {
            break;
        }
        l = (l << 8) | c as u64;
        idx += 1;
        c = p[idx];
    }
    l = (l << 8) | c as u64;
    l as i64
}

/// C: `validate_number_field`
fn validate_number_field(p: &[u8]) -> bool {
    let marker = p[0];
    if marker == 128 || marker == 255 || marker == 0 {
        // Base-256 marker, there's nothing we can check.
        true
    } else {
        let mut i = 0;
        while i < p.len() && p[i] == b' ' {
            i += 1;
        }
        while i < p.len() && (b'0'..=b'7').contains(&p[i]) {
            i += 1;
        }
        // Any remaining characters must be space or NUL padding.
        while i < p.len() {
            if p[i] != b' ' && p[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// C: `checksum`
fn checksum(h: &Header) -> bool {
    // Checksum field must hold an octal number.
    for &c in fld(h, H_CHECKSUM) {
        if c != b' ' && c != 0 && !(b'0'..=b'7').contains(&c) {
            return false;
        }
    }
    // Test the checksum. Note that POSIX specifies _unsigned_ bytes for this calculation.
    let sum = tar_atol(fld(h, H_CHECKSUM)) as i32;
    let mut check: i32 = 0;
    for &b in &h[..148] {
        check = check.wrapping_add(b as i32);
    }
    check += 8 * 32;
    for &b in &h[156..] {
        check = check.wrapping_add(b as i32);
    }
    if sum == check {
        return true;
    }
    // Repeat test with _signed_ bytes, just in case this archive was created by an old BSD,
    // Solaris, or HP-UX tar with a broken checksum calculation.
    check = 0;
    for &b in &h[..148] {
        check = check.wrapping_add(b as i8 as i32);
    }
    check += 8 * 32;
    for &b in &h[156..] {
        check = check.wrapping_add(b as i8 as i32);
    }
    sum == check
}

/// C: `archive_read_format_tar_bid`
fn tar_bid(ar: &mut ArchiveRead) -> i32 {
    let mut bid = 0;

    // Now let's look at the actual header and see if it matches.
    let (h, _) = peek_header(ar);
    let h = match h {
        Some(h) => h,
        None => return -1,
    };

    // If it's an end-of-archive mark, we can handle it.
    if h[0] == 0 && block_is_null(&h) {
        return 10;
    }

    // If it's not an end-of-archive mark, it must have a valid checksum.
    if !checksum(&h) {
        return 0;
    }
    bid += 48; // Checksum is usually 6 octal digits.

    // Recognize POSIX formats.
    if fld(&h, H_MAGIC) == b"ustar\0" && fld(&h, H_VERSION) == b"00" {
        bid += 56;
    }
    // Recognize GNU tar format.
    if fld(&h, H_MAGIC) == b"ustar " && fld(&h, H_VERSION) == b" \0" {
        bid += 56;
    }

    // Type flag must be null, digit or A-Z, a-z.
    let t = h[H_TYPEFLAG];
    if t != 0 && !t.is_ascii_digit() && !t.is_ascii_uppercase() && !t.is_ascii_lowercase() {
        return 0;
    }
    bid += 2; // 6 bits of variation in an 8-bit field leaves 2 bits.

    // Check format of mode/uid/gid/mtime/size/rdevmajor/rdevminor fields.
    if !validate_number_field(fld(&h, H_MODE))
        || !validate_number_field(fld(&h, H_UID))
        || !validate_number_field(fld(&h, H_GID))
        || !validate_number_field(fld(&h, H_MTIME))
        || !validate_number_field(fld(&h, H_SIZE))
        || !validate_number_field(fld(&h, H_RDEVMAJOR))
        || !validate_number_field(fld(&h, H_RDEVMINOR))
    {
        bid = 0;
    }
    bid
}

/// C: `tar_min`-style helper for `set_conversion_failed_error`.
fn set_conversion_failed_error(
    ar: &mut ArchiveRead,
    sconv: Option<&StringConv>,
    name: &str,
) -> Status {
    let cs = sconv.map_or("", |s| s.charset_name());
    ar.set_error(
        ARCHIVE_ERRNO_FILE_FORMAT,
        format!("{name} can't be converted from {cs} to current locale."),
    );
    Status::Warn
}

/// `archive_entry_pathname(e) is NULL/empty` and `archive_entry_pathname_w(e) is NULL/empty`.
fn empty_mbs_wcs(mbs: Option<&[u8]>, wcs: Option<&[u32]>) -> bool {
    mbs.is_none_or(|m| m.first().is_none_or(|&c| c == 0))
        && wcs.is_none_or(|w| w.first().is_none_or(|&c| c == 0))
}

impl Tar {
    /// `archive_string_conversion_from_charset(&a->archive, charset, best_effort)`.
    fn sconv_from_charset(
        &mut self,
        ar: &mut ArchiveRead,
        charset: &str,
        best_effort: bool,
    ) -> Option<Arc<StringConv>> {
        match self.cache.from_charset(charset, best_effort) {
            Ok(sc) => Some(sc),
            Err(e) => {
                ar.set_error(e.errno, e.message);
                None
            }
        }
    }

    /// C: `tar_flush_unconsumed`
    fn flush_unconsumed(ar: &mut ArchiveRead, unconsumed: &mut i64) -> Status {
        if *unconsumed != 0 {
            let consumed = ar.read_consume(*unconsumed);
            if consumed != *unconsumed {
                return Status::Fatal;
            }
            *unconsumed = 0;
        }
        Status::Ok
    }

    /// C: `gnu_clear_sparse_list`
    fn gnu_clear_sparse_list(&mut self) {
        self.sparse_list.clear();
    }

    /// C: `gnu_add_sparse_entry`
    fn gnu_add_sparse_entry(
        &mut self,
        ar: &mut ArchiveRead,
        offset: i64,
        remaining: i64,
    ) -> Status {
        // The C links the new node before validating it.
        self.sparse_list.push_back(SparseBlock::default());
        if remaining < 0 || offset < 0 || offset > i64::MAX - remaining {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
            return Status::Fatal;
        }
        let p = self.sparse_list.back_mut().unwrap();
        p.offset = offset;
        p.remaining = remaining;
        Status::Ok
    }

    /// C: `tar_reset_header_state`
    fn reset_header_state(&mut self) {
        self.pax_hdrcharset_utf8 = true;
        self.sparse_gnu_attributes_seen = false;
        self.entry_gname.clear();
        self.entry_pathname.clear();
        self.entry_pathname_override.clear();
        self.entry_uname.clear();
        self.entry_linkpath.clear();
    }

    /// C: `read_bytes_to_string`: read the next `size` bytes into `which`.
    fn read_bytes_to_vec(
        ar: &mut ArchiveRead,
        size: usize,
        unconsumed: &mut i64,
    ) -> Result<Vec<u8>, Status> {
        if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
            return Err(Status::Fatal);
        }
        match peek(ar, size) {
            Some(v) => {
                *unconsumed += size as i64;
                Ok(v)
            }
            None => {
                ar.set_error(EINVAL, "Truncated archive detected while reading metadata");
                *unconsumed = 0;
                Err(Status::Fatal)
            }
        }
    }

    /// C: `read_body_to_string`
    fn read_body_to_string(
        ar: &mut ArchiveRead,
        h: &Header,
        unconsumed: &mut i64,
    ) -> (Status, Vec<u8>) {
        let size = tar_atol(fld(h, H_SIZE));
        if !(0..=ENTRY_LIMIT).contains(&size) {
            ar.set_error(EINVAL, format!("Special header has invalid size: {size}"));
            return (Status::Fatal, Vec::new());
        }
        if size > PATHNAME_LIMIT as i64 {
            let to_consume = (size + 511) & !511;
            if to_consume != ar.read_consume(to_consume) {
                return (Status::Fatal, Vec::new());
            }
            ar.set_error(EINVAL, format!("Special header too large: {size} > 1MiB"));
            return (Status::Warn, Vec::new());
        }
        let r = Tar::read_bytes_to_vec(ar, size as usize, unconsumed);
        *unconsumed += 0x1ff & size.wrapping_neg();
        match r {
            Ok(v) => (Status::Ok, v),
            Err(s) => (s, Vec::new()),
        }
    }

    /// C: `archive_read_format_tar_options`
    fn options_impl(&mut self, ar: &mut ArchiveRead, key: &str, val: Option<&str>) -> Status {
        let mut ret = Status::Failed;
        if key == "compat-2x" {
            // Handle UTF-8 filenames as libarchive 2.x
            self.compat_2x = val.is_some_and(|v| !v.is_empty());
            self.init_default_conversion = self.compat_2x;
            return Status::Ok;
        } else if key == "hdrcharset" {
            match val {
                None | Some("") => ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "tar: hdrcharset option needs a character-set name",
                ),
                Some(v) => {
                    self.opt_sconv = self.sconv_from_charset(ar, v, false);
                    ret = if self.opt_sconv.is_some() {
                        Status::Ok
                    } else {
                        Status::Fatal
                    };
                }
            }
            return ret;
        } else if key == "mac-ext" {
            self.process_mac_extensions = val.is_some_and(|v| !v.is_empty());
            return Status::Ok;
        } else if key == "read_concatenated_archives" {
            self.read_concatenated_archives = val.is_some_and(|v| !v.is_empty());
            return Status::Ok;
        }
        // The "warn" return just informs the options supervisor that we didn't handle it.
        Status::Warn
    }
}

impl FormatReader for Tar {
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        tar_bid(ar)
    }

    fn options(&mut self, ar: &mut ArchiveRead, key: &str, value: Option<&str>) -> Option<Status> {
        Some(self.options_impl(ar, key, value))
    }

    /// C: `archive_read_format_tar_read_header`
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        // Assign default device/inode values (process-global, as the C statics).
        {
            let mut g = DEFAULT_INO_DEV.lock().unwrap_or_else(|e| e.into_inner());
            entry.set_dev((1 + g.1) as u64); // Don't use zero.
            g.0 += 1;
            entry.set_ino(g.0 as i64); // Don't use zero.
                                       // Limit generated st_ino number to 16 bits.
            if g.0 >= 0xffff {
                g.1 += 1;
                g.0 = 0;
            }
        }

        let mut unconsumed: i64 = 0;
        self.entry_offset = 0;
        self.gnu_clear_sparse_list();
        self.size_fields = 0; // We don't have any size info yet

        // Setup default string conversion.
        self.sconv = self.opt_sconv.clone();
        if self.sconv.is_none() {
            if !self.init_default_conversion {
                self.sconv_default = self.cache.default_conversion();
                self.init_default_conversion = true;
            }
            self.sconv = self.sconv_default.clone();
        }

        let r = self.tar_read_header(ar, entry, &mut unconsumed);

        let _ = Tar::flush_unconsumed(ar, &mut unconsumed);

        // "non-sparse" files are really just sparse files with a single block.
        if self.sparse_list.is_empty() {
            let rem = self.entry_bytes_remaining;
            if self.gnu_add_sparse_entry(ar, 0, rem) != Status::Ok {
                return Status::Fatal;
            }
        } else {
            for sb in self.sparse_list.iter() {
                if !sb.hole {
                    entry.sparse_add_entry(sb.offset, sb.remaining);
                }
            }
        }

        if r == Status::Ok && entry.filetype() == AE_IFREG {
            // "Regular" entry with trailing '/' is really directory: needed for certain old
            // tar variants and even for some broken newer ones.
            let slash = if let Some(wp) = entry.pathname_w() {
                let l = wp.iter().position(|&c| c == 0).unwrap_or(wp.len());
                Some(l > 0 && wp[l - 1] == b'/' as u32)
            } else if let Some(p) = entry.pathname() {
                let l = p.iter().position(|&c| c == 0).unwrap_or(p.len());
                Some(l > 0 && p[l - 1] == b'/')
            } else {
                None
            };
            if slash == Some(true) {
                entry.set_filetype(AE_IFDIR);
                self.entry_bytes_remaining = 0;
                self.entry_padding = 0;
            }
        }
        r
    }

    /// C: `archive_read_format_tar_read_data`
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        loop {
            // Remove exhausted entries from sparse list.
            while self.sparse_list.front().is_some_and(|p| p.remaining == 0) {
                self.sparse_list.pop_front();
            }

            if self.entry_bytes_unconsumed != 0 {
                ar.read_consume(self.entry_bytes_unconsumed);
                self.entry_bytes_unconsumed = 0;
            }

            // If we're at end of file, return EOF.
            if self.sparse_list.is_empty() || self.entry_bytes_remaining == 0 {
                let request = self.entry_bytes_remaining + self.entry_padding;
                if ar.read_consume(request) != request {
                    return Status::Fatal;
                }
                self.entry_padding = 0;
                block.data.clear();
                block.offset = self.disk_size;
                return Status::Eof;
            }

            let a = ar.read_ahead(1);
            let mut bytes_read = match a.data {
                Some(d) => d.len() as i64,
                None => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Truncated tar archive detected while reading data",
                    );
                    return Status::Fatal;
                }
            };
            if bytes_read > self.entry_bytes_remaining {
                bytes_read = self.entry_bytes_remaining;
            }
            // Don't read more than is available in the current sparse block.
            let front = self.sparse_list.front_mut().unwrap();
            if front.remaining < bytes_read {
                bytes_read = front.remaining;
            }
            let hole = front.hole;
            block.offset = front.offset;
            front.remaining -= bytes_read;
            front.offset += bytes_read;
            self.entry_bytes_remaining -= bytes_read;
            self.entry_bytes_unconsumed = bytes_read;

            if !hole {
                // Re-borrow the data (the first borrow ended above).
                let a = ar.read_ahead(1);
                let d = a.data.unwrap_or(&[]);
                block.data.clear();
                block.data.extend_from_slice(&d[..bytes_read as usize]);
                return Status::Ok;
            }
            // Current is hole data and skip this.
        }
    }

    /// C: `archive_read_format_tar_skip`
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        let request = self.entry_bytes_remaining + self.entry_padding + self.entry_bytes_unconsumed;

        if ar.read_consume(request) != request {
            return Status::Fatal;
        }

        self.entry_bytes_remaining = 0;
        self.entry_bytes_unconsumed = 0;
        self.entry_padding = 0;

        // Free the sparse list.
        self.gnu_clear_sparse_list();

        Status::Ok
    }

    /// C: `archive_read_format_tar_cleanup`
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.gnu_clear_sparse_list();
        self.entry_pathname = Vec::new();
        self.entry_pathname_override = Vec::new();
        self.entry_uname = Vec::new();
        self.entry_gname = Vec::new();
        self.entry_linkpath = Vec::new();
        Status::Ok
    }
}

// ---------------------------------------------------------------------------
// Header sequence
// ---------------------------------------------------------------------------

impl Tar {
    /// C: `tar_read_header`: read and interpret all of the headers of one entry.
    fn tar_read_header(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        unconsumed: &mut i64,
    ) -> Status {
        let mut err = Status::Ok;
        let mut eof_fatal = false; // EOF is okay at some points...

        // Bitmask of what header types we've seen.
        let mut seen_headers: i32 = 0;
        const SEEN_A_HEADER: i32 = 1;
        const SEEN_G_HEADER: i32 = 2;
        const SEEN_K_HEADER: i32 = 4;
        const SEEN_L_HEADER: i32 = 8;
        const SEEN_V_HEADER: i32 = 16;
        const SEEN_X_HEADER: i32 = 32; // Also X
        const SEEN_MAC_METADATA: i32 = 512;

        self.reset_header_state();

        // Ensure format is set.
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format = ARCHIVE_FORMAT_TAR;
            ar.archive.archive_format_name = Some(Cow::Borrowed("tar"));
        }

        // Loop over all the headers needed for the next entry.
        loop {
            // Find the next valid header record.
            let h: Header;
            loop {
                if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                    return Status::Fatal;
                }

                // Read 512-byte header record.
                let (hh, bytes) = peek_header(ar);
                if bytes == 0 {
                    // EOF at a block boundary.
                    if eof_fatal {
                        // We've read a special header already; if there's no regular header,
                        // then this is a premature EOF.
                        ar.set_error(
                            EINVAL,
                            "Damaged tar archive (end-of-archive within a sequence of headers)",
                        );
                        return Status::Fatal;
                    } else {
                        return Status::Eof;
                    }
                }
                let hh = match hh {
                    Some(hh) => hh,
                    None => {
                        // Short block at EOF; this is bad.
                        ar.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated tar archive detected while reading next header",
                        );
                        return Status::Fatal;
                    }
                };
                *unconsumed += 512;

                if hh[0] == 0 && block_is_null(&hh) {
                    // We found a NULL block which indicates end-of-archive.
                    if self.read_concatenated_archives {
                        // We're ignoring NULL blocks, so keep going.
                        continue;
                    }

                    // Try to consume a second all-null record, as well. If we can't, that's
                    // okay.
                    let _ = Tar::flush_unconsumed(ar, unconsumed);
                    let (h2, _) = peek_header(ar);
                    if let Some(h2) = h2 {
                        if h2[0] == 0 && block_is_null(&h2) {
                            ar.read_consume(512);
                        }
                    }

                    ar.archive.clear_error();
                    return Status::Eof;
                }

                // This is NOT a null block, so it must be a valid header.
                if !checksum(&hh) {
                    if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                        return Status::Fatal;
                    }
                    ar.set_error(EINVAL, "Damaged tar archive (bad header checksum)");
                    // If we've read some critical information (pax headers, etc) and _then_ see
                    // a bad header, we can't really recover.
                    return if eof_fatal {
                        Status::Fatal
                    } else {
                        Status::Retry
                    };
                }
                h = hh;
                break;
            }

            // Determine the format variant.
            let err2: Status;
            match h[H_TYPEFLAG] {
                b'A' => {
                    // Solaris tar ACL
                    if seen_headers & SEEN_A_HEADER != 0 {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'A' header");
                        return Status::Fatal;
                    }
                    seen_headers |= SEEN_A_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE;
                    ar.archive.archive_format_name = Some(Cow::Borrowed("Solaris tar"));
                    err2 = self.header_solaris_acl(ar, entry, &h, unconsumed);
                }
                b'g' => {
                    // POSIX-standard 'g' header.
                    if seen_headers & SEEN_G_HEADER != 0 {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'g' header");
                        return Status::Fatal;
                    }
                    seen_headers |= SEEN_G_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE;
                    ar.archive.archive_format_name =
                        Some(Cow::Borrowed("POSIX pax interchange format"));
                    err2 = header_pax_global(ar, &h, unconsumed);
                }
                b'K' => {
                    // Long link name (GNU tar, others)
                    if seen_headers & SEEN_K_HEADER != 0 {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged archive: Redundant 'K' headers may cause linknames to be incorrect",
                        );
                        err = err_combine(err, Status::Warn);
                    }
                    seen_headers |= SEEN_K_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_GNUTAR;
                    ar.archive.archive_format_name = Some(Cow::Borrowed("GNU tar format"));
                    err2 = header_gnu_longlink(ar, entry, &h, unconsumed);
                }
                b'L' => {
                    // Long filename (GNU tar, others)
                    if seen_headers & SEEN_L_HEADER != 0 {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged archive: Redundant 'L' headers may cause filenames to be incorrect",
                        );
                        err = err_combine(err, Status::Warn);
                    }
                    seen_headers |= SEEN_L_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_GNUTAR;
                    ar.archive.archive_format_name = Some(Cow::Borrowed("GNU tar format"));
                    err2 = self.header_gnu_longname(ar, entry, &h, unconsumed);
                }
                b'V' => {
                    // GNU volume header
                    if seen_headers & SEEN_V_HEADER != 0 {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'V' header");
                        err = err_combine(err, Status::Warn);
                    }
                    seen_headers |= SEEN_V_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_GNUTAR;
                    ar.archive.archive_format_name = Some(Cow::Borrowed("GNU tar format"));
                    err2 = header_volume(&h, unconsumed);
                }
                b'X' => {
                    // Used by SUN tar; same as 'x'.
                    if seen_headers & SEEN_X_HEADER != 0 {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'X'/'x' header");
                        return Status::Fatal;
                    }
                    seen_headers |= SEEN_X_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE;
                    ar.archive.archive_format_name =
                        Some(Cow::Borrowed("POSIX pax interchange format (Sun variant)"));
                    err2 = self.header_pax_extension(ar, entry, &h, unconsumed);
                }
                b'x' => {
                    // POSIX-standard 'x' header.
                    if seen_headers & SEEN_X_HEADER != 0 {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'x' header");
                        return Status::Fatal;
                    }
                    seen_headers |= SEEN_X_HEADER;
                    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE;
                    ar.archive.archive_format_name =
                        Some(Cow::Borrowed("POSIX pax interchange format"));
                    err2 = self.header_pax_extension(ar, entry, &h, unconsumed);
                }
                _ => {
                    // Regular header: Legacy tar, GNU tar, or ustar
                    let e2;
                    if fld(&h, H_GNU_MAGIC) == b"ustar  \0" {
                        ar.archive.archive_format = ARCHIVE_FORMAT_TAR_GNUTAR;
                        ar.archive.archive_format_name = Some(Cow::Borrowed("GNU tar format"));
                        e2 = self.header_gnutar(ar, entry, &h, unconsumed);
                    } else if &h[H_MAGIC.0..H_MAGIC.0 + 5] == b"ustar" {
                        if ar.archive.archive_format != ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE {
                            ar.archive.archive_format = ARCHIVE_FORMAT_TAR_USTAR;
                            ar.archive.archive_format_name =
                                Some(Cow::Borrowed("POSIX ustar format"));
                        }
                        e2 = self.header_ustar(ar, entry, &h);
                    } else {
                        ar.archive.archive_format = ARCHIVE_FORMAT_TAR;
                        ar.archive.archive_format_name = Some(Cow::Borrowed("tar (non-POSIX)"));
                        e2 = self.header_old_tar(ar, entry, &h);
                    }
                    err = err_combine(err, e2);
                    // We return warnings or success as-is. Anything else is fatal.
                    if err < Status::Warn {
                        return Status::Fatal;
                    }
                    // Filename of the form `._filename` is an AppleDouble extension entry. The
                    // body is the macOS metadata blob; this is followed by another entry with
                    // the actual regular file data.
                    if self.process_mac_extensions
                        && (seen_headers & SEEN_MAC_METADATA) == 0
                        && is_mac_metadata_entry(entry) != 0
                    {
                        let e3 = read_mac_metadata_blob(ar, entry, unconsumed);
                        if e3 < Status::Warn {
                            return Status::Fatal;
                        }
                        err = err_combine(err, e3);
                        // Note: Other headers can appear again.
                        seen_headers = SEEN_MAC_METADATA;
                        self.reset_header_state();
                        // `break` out of the switch: falls to the between-headers code with
                        // the C `err2` of the regular header.
                        err2 = e2;
                        err = err_combine(err, err2);
                        if err == Status::Fatal {
                            return err;
                        }
                        if (seen_headers & !SEEN_V_HEADER & !SEEN_G_HEADER) != 0 {
                            eof_fatal = true;
                        }
                        continue;
                    }

                    // Reconcile GNU sparse attributes.
                    if self.sparse_gnu_attributes_seen {
                        // Only 'S' (GNU sparse) and ustar '0' regular files can be sparse.
                        if self.filetype != b'S' && self.filetype != b'0' {
                            ar.set_error(ARCHIVE_ERRNO_MISC, "Non-regular file cannot be sparse");
                            return Status::Warn;
                        } else if self.sparse_gnu_major == 0 && self.sparse_gnu_minor == 0 {
                            // Sparse map already parsed from 'x' header
                        } else if self.sparse_gnu_major == 0 && self.sparse_gnu_minor == 1 {
                            // Sparse map already parsed from 'x' header
                        } else if self.sparse_gnu_major == 1 && self.sparse_gnu_minor == 0 {
                            // Sparse map is prepended to file contents
                            let bytes_read = self.gnu_sparse_10_read(ar, unconsumed);
                            if bytes_read < 0 {
                                return Status::from_code(bytes_read as i32);
                            }
                            self.entry_bytes_remaining -= bytes_read;
                        } else {
                            ar.set_error(ARCHIVE_ERRNO_MISC, "Unrecognized GNU sparse file format");
                            return Status::Warn;
                        }
                    }
                    return err;
                }
            }

            // We're between headers ...
            err = err_combine(err, err2);
            if err == Status::Fatal {
                return err;
            }

            // The GNU volume header and the pax `g` global header are both allowed to be the
            // only header in an archive. If we've seen any other header, a following EOF is
            // fatal.
            if (seen_headers & !SEEN_V_HEADER & !SEEN_G_HEADER) != 0 {
                eof_fatal = true;
            }
        }
    }

    /// C: `header_Solaris_ACL`
    fn header_solaris_acl(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        h: &Header,
        unconsumed: &mut i64,
    ) -> Status {
        let mut size = tar_atol(fld(h, H_SIZE)) as usize;
        let (err, acl_text) = Tar::read_body_to_string(ar, h, unconsumed);
        if err != Status::Ok {
            return err;
        }
        // The C string buffer is NUL-terminated after `size` bytes.
        let at = |i: usize| -> u8 { acl_text.get(i).copied().unwrap_or(0) };

        // Leading octal number indicates ACL type and number of entries.
        let mut p = 0usize;
        let mut type_: u64 = 0;
        while at(p) != 0 && p < size {
            let c = at(p);
            if !(b'0'..=b'7').contains(&c) {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed Solaris ACL attribute (invalid digit)",
                );
                return Status::Warn;
            }
            type_ <<= 3;
            type_ += (c - b'0') as u64;
            if type_ > 0o77777777 {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed Solaris ACL attribute (count too large)",
                );
                return Status::Warn;
            }
            p += 1;
        }
        let acl_type = match type_ & !0o777777 {
            0o1000000 => ARCHIVE_ENTRY_ACL_TYPE_ACCESS, // POSIX.1e ACL
            0o3000000 => ARCHIVE_ENTRY_ACL_TYPE_NFS4,   // NFSv4 ACL
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Malformed Solaris ACL attribute (unsupported type {type_})"),
                );
                return Status::Warn;
            }
        };
        p += 1;

        if p >= size {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Malformed Solaris ACL attribute (body overflow)",
            );
            return Status::Warn;
        }

        // ACL text is null-terminated; find the end.
        size -= p;
        let acl = p;
        while at(p) != 0 && p < acl + size {
            p += 1;
        }

        if self.sconv_acl.is_none() {
            self.sconv_acl = self.sconv_from_charset(ar, "UTF-8", true);
            if self.sconv_acl.is_none() {
                return Status::Fatal;
            }
        }
        let text = &acl_text[acl.min(acl_text.len())..p.min(acl_text.len())];
        let sc = self.sconv_acl.clone();
        let err = Status::from_code(entry.acl_from_text_l(text, acl_type, sc.as_deref()));
        // Workaround: Force perm_is_set() to be correct. If this bit were stored in the ACL,
        // this wouldn't be needed.
        entry.set_perm(entry.perm());
        if err != Status::Ok {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Malformed Solaris ACL attribute (unparsable)",
            );
        }
        err
    }

    /// C: `header_gnu_longname`
    fn header_gnu_longname(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        h: &Header,
        unconsumed: &mut i64,
    ) -> Status {
        let (mut err, longname) = Tar::read_body_to_string(ar, h, unconsumed);
        if err == Status::Ok {
            let sc = self.sconv.clone();
            if entry.copy_pathname_l(Some(&longname), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Pathname");
            }
        }
        err
    }

    /// C: `header_common`
    fn header_common(&mut self, ar: &mut ArchiveRead, entry: &mut Entry, h: &Header) -> Status {
        let mut err = Status::Ok;

        // Parse out the numeric fields (all are octal).

        // Split mode handling: set filetype always, perm only if not already set.
        entry.set_filetype(tar_atol(fld(h, H_MODE)) as u32);
        if !entry.perm_is_set() {
            entry.set_perm(tar_atol(fld(h, H_MODE)) as u32);
        }

        // Set uid, gid, mtime if not already set.
        if !entry.uid_is_set() {
            entry.set_uid(tar_atol(fld(h, H_UID)));
        }
        if !entry.gid_is_set() {
            entry.set_gid(tar_atol(fld(h, H_GID)));
        }
        if !entry.mtime_is_set() {
            entry.set_mtime(tar_atol(fld(h, H_MTIME)), 0);
        }

        // Reconcile the size info. First, how big is the file on disk?
        if self.size_fields & TAR_SIZE_GNU_SPARSE_REALSIZE != 0 {
            // GNU sparse format 1.0 uses `GNU.sparse.realsize` to hold the size of the file on
            // disk.
            self.disk_size = self.gnu_sparse_realsize;
        } else if self.size_fields & TAR_SIZE_GNU_SPARSE_SIZE != 0 && self.sparse_gnu_major == 0 {
            // GNU sparse format 0.0 and 0.1 use `GNU.sparse.size` to hold the size of the file
            // on disk.
            self.disk_size = self.gnu_sparse_size;
        } else if self.size_fields & TAR_SIZE_SCHILY_SPARSE_REALSIZE != 0 {
            self.disk_size = self.schily_sparse_realsize;
        } else if self.size_fields & TAR_SIZE_PAX_SIZE != 0 {
            self.disk_size = self.pax_size;
        } else {
            // There wasn't a suitable pax header, so use the ustar info.
            self.disk_size = tar_atol(fld(h, H_SIZE));
        }

        if self.disk_size < 0 {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Tar entry has negative file size");
            return Status::Fatal;
        } else if self.disk_size > ENTRY_LIMIT {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Tar entry size overflow");
            return Status::Fatal;
        } else {
            entry.set_size(self.disk_size);
        }

        // Second, how big is the data in the archive?
        if self.size_fields & TAR_SIZE_GNU_SPARSE_SIZE != 0 && self.sparse_gnu_major == 1 {
            // GNU sparse format 1.0 uses `GNU.sparse.size` to hold the size of the data in the
            // archive.
            self.entry_bytes_remaining = self.gnu_sparse_size;
        } else if self.size_fields & TAR_SIZE_PAX_SIZE != 0 {
            self.entry_bytes_remaining = self.pax_size;
        } else {
            self.entry_bytes_remaining = tar_atol(fld(h, H_SIZE));
        }
        if self.entry_bytes_remaining < 0 {
            self.entry_bytes_remaining = 0;
            ar.set_error(ARCHIVE_ERRNO_MISC, "Tar entry has negative size");
            return Status::Fatal;
        } else if self.entry_bytes_remaining > ENTRY_LIMIT {
            self.entry_bytes_remaining = 0;
            ar.set_error(ARCHIVE_ERRNO_MISC, "Tar entry size overflow");
            return Status::Fatal;
        }

        // Handle the tar type flag appropriately.
        self.filetype = h[H_TYPEFLAG];

        // TODO (C): If the linkpath came from Pax extension header, then we should obey the
        // hdrcharset_utf8 flag when converting these.
        match self.filetype {
            b'1' => {
                // Hard link
                entry.set_link_to_hardlink();
                let empty = empty_mbs_wcs(entry.hardlink(), entry.hardlink_w());
                if empty {
                    let linkpath = cstr(fld(h, H_LINKNAME)).to_vec();
                    let sc = self.sconv.clone();
                    if entry.copy_hardlink_l(Some(&linkpath), sc.as_deref()) != 0 {
                        err = set_conversion_failed_error(ar, sc.as_deref(), "Linkname");
                        if err == Status::Fatal {
                            return err;
                        }
                    }
                }
                // Technically, tar does not store the file type for a "hard link" entry, only
                // the fact that it is a hard link. So, I leave the type zero normally. But, pax
                // interchange format allows hard links to have data, which implies that the
                // underlying entry is a regular file.
                if entry.size() > 0 {
                    entry.set_filetype(AE_IFREG);
                }

                // A tricky point: Traditionally, tar readers have ignored the size field when
                // reading hardlink entries, and some writers put non-zero sizes even though
                // the body is empty. POSIX blessed this convention in the 1988 standard, but
                // broke with this tradition in 2001 by permitting hardlink entries to store
                // valid bodies in pax interchange format, but not in ustar format. Since there
                // is no hard and fast way to distinguish pax interchange from earlier archives
                // (the 'x' and 'g' entries are optional, after all), we need a heuristic.
                if entry.size() == 0 {
                    // If the size is already zero, we're done.
                } else if ar.archive.archive_format == ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE {
                    // Definitely pax extended; must obey hardlink size.
                } else if ar.archive.archive_format == ARCHIVE_FORMAT_TAR
                    || ar.archive.archive_format == ARCHIVE_FORMAT_TAR_GNUTAR
                {
                    // Old-style or GNU tar: we must ignore the size.
                    entry.set_size(0);
                    self.entry_bytes_remaining = 0;
                } else if tar_bid(ar) > 50 {
                    // We don't know if it's pax: If the bid function sees a valid ustar header
                    // immediately following, then let's ignore the hardlink size.
                    entry.set_size(0);
                    self.entry_bytes_remaining = 0;
                }
            }
            b'2' => {
                // Symlink
                entry.set_link_to_symlink();
                let empty = empty_mbs_wcs(entry.symlink(), entry.symlink_w());
                if empty {
                    let linkpath = cstr(fld(h, H_LINKNAME)).to_vec();
                    let sc = self.sconv.clone();
                    if entry.copy_symlink_l(Some(&linkpath), sc.as_deref()) != 0 {
                        err = set_conversion_failed_error(ar, sc.as_deref(), "Linkname");
                        if err == Status::Fatal {
                            return err;
                        }
                    }
                }
                entry.set_filetype(AE_IFLNK);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
            }
            b'3' => {
                // Character device
                entry.set_filetype(AE_IFCHR);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
            }
            b'4' => {
                // Block device
                entry.set_filetype(AE_IFBLK);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
            }
            b'5' => {
                // Dir
                entry.set_filetype(AE_IFDIR);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
            }
            b'6' => {
                // FIFO device
                entry.set_filetype(AE_IFIFO);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
            }
            b'D' => {
                // GNU incremental directory type: no special handling is actually required.
                entry.set_filetype(AE_IFDIR);
            }
            b'M' => {
                // GNU "Multi-volume" (remainder of file from last archive): just like a
                // regular file entry.
            }
            b'N' => {
                // Old GNU "long filename" entry; its body is a script that is never supported.
                entry.set_filetype(AE_IFREG);
            }
            // 'S' (GNU sparse), '0' (ustar regular file) and non-standard types: per POSIX,
            // non-recognized types should always be treated as regular files.
            _ => {
                entry.set_filetype(AE_IFREG);
            }
        }
        err
    }

    /// C: `header_old_tar`: header elements for "old-style" tar archives.
    fn header_old_tar(&mut self, ar: &mut ArchiveRead, entry: &mut Entry, h: &Header) -> Status {
        let mut err = Status::Ok;

        // Copy filename over (to ensure null termination). Skip if pathname was already set
        // e.g. by header_gnu_longname().
        let empty = empty_mbs_wcs(entry.pathname(), entry.pathname_w());
        if empty {
            let sc = self.sconv.clone();
            if entry.copy_pathname_l(Some(fld(h, H_NAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Pathname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        // Grab rest of common fields.
        let err2 = self.header_common(ar, entry, h);
        if err > err2 {
            err = err2;
        }

        self.entry_padding = pad512(self.entry_bytes_remaining);
        err
    }

    /// C: `header_ustar`: a POSIX "ustar" entry (also handles "pax" or "extended ustar").
    fn header_ustar(&mut self, ar: &mut ArchiveRead, entry: &mut Entry, h: &Header) -> Status {
        let mut err = Status::Ok;
        let sc = self.sconv.clone();

        // Copy name into an internal buffer to ensure null-termination.
        let empty = empty_mbs_wcs(entry.pathname(), entry.pathname_w());
        if empty {
            let mut as_: Vec<u8> = Vec::new();
            if h[H_PREFIX.0] != 0 {
                as_.extend_from_slice(cstr(fld(h, H_PREFIX)));
                if as_[as_.len() - 1] != b'/' {
                    as_.push(b'/');
                }
                as_.extend_from_slice(cstr(fld(h, H_NAME)));
            } else {
                as_.extend_from_slice(cstr(fld(h, H_NAME)));
            }
            if entry.copy_pathname_l(Some(&as_), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Pathname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        // Handle rest of common fields.
        let r = self.header_common(ar, entry, h);
        if r == Status::Fatal {
            return r;
        }
        if r < err {
            err = r;
        }

        // Handle POSIX ustar fields.
        if entry
            .uname()
            .is_none_or(|u| u.first().is_none_or(|&c| c == 0))
        {
            if entry.copy_uname_l(Some(fld(h, H_UNAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Uname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        if entry
            .gname()
            .is_none_or(|u| u.first().is_none_or(|&c| c == 0))
        {
            if entry.copy_gname_l(Some(fld(h, H_GNAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Gname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        // Parse out device numbers only for char and block specials.
        if h[H_TYPEFLAG] == b'3' || h[H_TYPEFLAG] == b'4' {
            if !entry.rdev_is_set() {
                entry.set_rdevmajor(tar_atol(fld(h, H_RDEVMAJOR)) as u64);
                entry.set_rdevminor(tar_atol(fld(h, H_RDEVMINOR)) as u64);
            }
        } else {
            entry.set_rdev(0);
        }

        self.entry_padding = pad512(self.entry_bytes_remaining);
        err
    }

    /// C: `header_gnutar`
    fn header_gnutar(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        h: &Header,
        unconsumed: &mut i64,
    ) -> Status {
        let mut err: Status;
        let sc = self.sconv.clone();

        // GNU header is like POSIX ustar, except 'prefix' is replaced with some other fields.
        // This also means the filename is stored as in old-style archives.
        let empty = empty_mbs_wcs(entry.pathname(), entry.pathname_w());
        if empty {
            if entry.copy_pathname_l(Some(fld(h, H_NAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Pathname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        // Fields common to ustar and GNU.
        if entry
            .uname()
            .is_none_or(|u| u.first().is_none_or(|&c| c == 0))
        {
            if entry.copy_uname_l(Some(fld(h, H_UNAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Uname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        if entry
            .gname()
            .is_none_or(|u| u.first().is_none_or(|&c| c == 0))
        {
            if entry.copy_gname_l(Some(fld(h, H_GNAME)), sc.as_deref()) != 0 {
                err = set_conversion_failed_error(ar, sc.as_deref(), "Gname");
                if err == Status::Fatal {
                    return err;
                }
            }
        }

        // Parse out device numbers only for char and block specials.
        if h[H_TYPEFLAG] == b'3' || h[H_TYPEFLAG] == b'4' {
            if !entry.rdev_is_set() {
                entry.set_rdevmajor(tar_atol(fld(h, H_RDEVMAJOR)) as u64);
                entry.set_rdevminor(tar_atol(fld(h, H_RDEVMINOR)) as u64);
            }
        } else {
            entry.set_rdev(0);
        }

        // Grab GNU-specific fields.
        if !entry.atime_is_set() {
            let t = tar_atol(fld(h, H_GNU_ATIME));
            if t > 0 {
                entry.set_atime(t, 0);
            }
        }
        if !entry.ctime_is_set() {
            let t = tar_atol(fld(h, H_GNU_CTIME));
            if t > 0 {
                entry.set_ctime(t, 0);
            }
        }

        if h[H_GNU_REALSIZE.0] != 0 {
            // Treat as a synonym for the pax GNU.sparse.realsize attr.
            self.gnu_sparse_realsize = tar_atol(fld(h, H_GNU_REALSIZE));
            self.size_fields |= TAR_SIZE_GNU_SPARSE_REALSIZE;
        }

        if h[H_GNU_SPARSE] != 0 {
            if self.gnu_sparse_old_read(ar, h, unconsumed) != Status::Ok {
                return Status::Fatal;
            }
        } else if h[H_GNU_ISEXTENDED] != 0 {
            // XXX WTF? XXX
        }

        // Grab fields common to all tar variants.
        err = self.header_common(ar, entry, h);
        if err == Status::Fatal {
            return err;
        }

        self.entry_padding = pad512(self.entry_bytes_remaining);
        err
    }
}

/// C: `header_pax_global`
fn header_pax_global(ar: &mut ArchiveRead, h: &Header, unconsumed: &mut i64) -> Status {
    let size = tar_atol(fld(h, H_SIZE));
    if !(0..=ENTRY_LIMIT).contains(&size) {
        ar.set_error(EINVAL, format!("Special header has invalid size: {size}"));
        return Status::Fatal;
    }
    let to_consume = (size + 511) & !511;
    *unconsumed += to_consume;
    Status::Ok
}

/// C: `header_gnu_longlink`
fn header_gnu_longlink(
    ar: &mut ArchiveRead,
    entry: &mut Entry,
    h: &Header,
    unconsumed: &mut i64,
) -> Status {
    let (err, linkpath) = Tar::read_body_to_string(ar, h, unconsumed);
    if err == Status::Ok {
        entry.set_link(cstr(&linkpath));
    }
    err
}

/// C: `header_volume`
fn header_volume(h: &Header, unconsumed: &mut i64) -> Status {
    let size = tar_atol(fld(h, H_SIZE));
    if size < 0 || size > PATHNAME_LIMIT as i64 {
        return Status::Fatal;
    }
    let to_consume = (size + 511) & !511;
    *unconsumed += to_consume;
    Status::Ok
}

/// C: `is_mac_metadata_entry`: is this likely an AppleDouble extension?
fn is_mac_metadata_entry(entry: &Entry) -> i32 {
    if let Some(wp) = entry.pathname_w() {
        let len = wp.iter().position(|&c| c == 0).unwrap_or(wp.len());
        let at = |i: usize| -> u32 {
            if i < len {
                wp[i]
            } else {
                0
            }
        };
        // Find the last path element.
        let mut wname = 0usize;
        let mut i = 0usize;
        while i < len {
            if wp[i] == b'/' as u32 && at(i + 1) != 0 {
                wname = i + 1;
            }
            i += 1;
        }
        // If last path element starts with "._", then this is a Mac extension.
        if at(wname) == b'.' as u32 && at(wname + 1) == b'_' as u32 && at(wname + 2) != 0 {
            return 1;
        }
    } else {
        let p = match entry.pathname() {
            Some(p) => cstr(p),
            None => return ARCHIVE_FAILED,
        };
        let at = |i: usize| -> u8 { p.get(i).copied().unwrap_or(0) };
        let mut name = 0usize;
        for i in 0..p.len() {
            if p[i] == b'/' && at(i + 1) != 0 {
                name = i + 1;
            }
        }
        if at(name) == b'.' && at(name + 1) == b'_' && at(name + 2) != 0 {
            return 1;
        }
    }
    // Not a mac extension
    0
}

/// C: `read_mac_metadata_blob`: read a Mac AppleDouble-encoded blob of file metadata.
fn read_mac_metadata_blob(ar: &mut ArchiveRead, entry: &mut Entry, unconsumed: &mut i64) -> Status {
    // Read the body as a Mac OS metadata blob.
    let size = entry.size();
    let msize = size as usize;
    if size < 0 || msize as i64 != size {
        *unconsumed = 0;
        return Status::Fatal;
    }

    if size > XATTR_LIMIT as i64 {
        ar.set_error(
            ARCHIVE_ERRNO_MISC,
            format!(
                "Oversized AppleDouble extension has size {} > {}",
                size as u64, XATTR_LIMIT as u64
            ),
        );
        return Status::Fatal;
    }

    if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
        return Status::Fatal;
    }
    let data = match peek(ar, msize) {
        Some(d) => d,
        None => {
            ar.set_error(
                EINVAL,
                "Truncated archive detected while reading macOS metadata",
            );
            *unconsumed = 0;
            return Status::Fatal;
        }
    };
    entry.clear();
    entry.copy_mac_metadata(Some(&data));
    *unconsumed = (msize as i64 + 511) & !511;
    Status::Ok
}

// ---------------------------------------------------------------------------
// pax
// ---------------------------------------------------------------------------

/// Outcome of parsing the "size name=" prolog of one pax record.
enum Prolog {
    Truncated,
    Malformed(String),
    Ok {
        line_length: usize,
        name: Vec<u8>,
        prefix_len: usize,
    },
}

impl Tar {
    /// C: `header_pax_extension`
    fn header_pax_extension(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        h: &Header,
        unconsumed: &mut i64,
    ) -> Status {
        // Maximum sane size for extension body: 1 GiB.
        const EXT_SIZE_LIMIT: i64 = 1024 * 1024 * 1024;
        // Maximum size for a single line/attr: 100 million characters.
        const MAX_PARSED_LINE_LENGTH: usize = 99999999;
        // Largest attribute prolog: size + name.
        const MAX_SIZE_NAME: i64 = 512;

        let mut err = Status::Ok;

        let mut ext_size = tar_atol(fld(h, H_SIZE));
        if ext_size > ENTRY_LIMIT {
            return Status::Fatal;
        }
        if ext_size < 0 {
            ar.set_error(
                EINVAL,
                format!("pax extension header has invalid size: {ext_size}"),
            );
            return Status::Fatal;
        }

        let ext_padding = pad512(ext_size);
        if ext_size > EXT_SIZE_LIMIT {
            // Consume the pax extension body and return an error.
            if ext_size + ext_padding != ar.read_consume(ext_size + ext_padding) {
                return Status::Fatal;
            }
            ar.set_error(
                EINVAL,
                format!("Ignoring oversized pax extensions: {ext_size} > {EXT_SIZE_LIMIT}"),
            );
            return Status::Warn;
        }
        if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
            return Status::Fatal;
        }

        // Parse the size/name of each pax attribute in the body.
        while ext_size > 0 {
            // Read enough bytes to parse the size/name of the next attribute.
            let mut to_read = MAX_SIZE_NAME;
            if to_read > ext_size {
                to_read = ext_size;
            }
            let prolog = {
                let a = ar.read_ahead(to_read as usize);
                let avail = a.avail;
                match a.data {
                    None => Prolog::Truncated,
                    Some(d) => {
                        let mut did_read = avail as i64;
                        if did_read > ext_size {
                            did_read = ext_size;
                        }
                        parse_pax_prolog(d, did_read as usize, ext_size, MAX_PARSED_LINE_LENGTH)
                    }
                }
            };
            let (line_length, attr_name, prefix_len) = match prolog {
                Prolog::Truncated => {
                    ar.set_error(
                        EINVAL,
                        "Truncated tar archive detected while reading pax attribute name",
                    );
                    return Status::Fatal;
                }
                Prolog::Malformed(msg) => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, msg);
                    *unconsumed += ext_size + ext_padding;
                    return Status::Warn;
                }
                Prolog::Ok {
                    line_length,
                    name,
                    prefix_len,
                } => (line_length, name, prefix_len),
            };

            // Save the name before we consume it (archive_strncpy stops at NUL).
            let attr_name = cstr(&attr_name).to_vec();

            ext_size -= prefix_len as i64;
            let value_length = line_length - prefix_len;

            // Consume size, name, and `=`.
            *unconsumed += prefix_len as i64;
            if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                return Status::Fatal;
            }

            if value_length == 0 {
                ar.set_error(EINVAL, "Malformed pax attributes");
                *unconsumed += ext_size + ext_padding;
                return Status::Warn;
            }

            // pax_attribute will consume value_length - 1.
            let r = self.pax_attribute(ar, entry, &attr_name, value_length - 1, unconsumed);
            ext_size -= (value_length - 1) as i64;

            if r < Status::Warn {
                *unconsumed += ext_size + ext_padding;
                return r;
            }
            err = err_combine(err, r);

            // Consume the `\n` that follows the pax attribute value.
            if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                return Status::Fatal;
            }
            let nl = match peek(ar, 1) {
                Some(p) => p[0],
                None => {
                    ar.set_error(
                        EINVAL,
                        "Truncated tar archive detected while completing pax attribute",
                    );
                    return Status::Fatal;
                }
            };
            if nl != b'\n' {
                ar.set_error(EINVAL, "Malformed pax attributes");
                *unconsumed += ext_size + ext_padding;
                return Status::Warn;
            }
            ext_size -= 1;
            *unconsumed += 1;
            if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                return Status::Fatal;
            }
        }
        *unconsumed += ext_size + ext_padding;

        // Some PAX values -- pathname, linkpath, uname, gname -- can't be copied into the entry
        // until we know the character set to use.
        let sconv: Option<Arc<StringConv>>;
        if !self.pax_hdrcharset_utf8 {
            // PAX specified "BINARY", so use the default charset.
            sconv = self.opt_sconv.clone();
        } else {
            // PAX default UTF-8.
            let mut sc = match self.sconv_from_charset(ar, "UTF-8", true) {
                Some(sc) => sc,
                None => return Status::Fatal,
            };
            if self.compat_2x {
                Arc::make_mut(&mut sc).set_opt(SCONV_SET_OPT_UTF8_LIBARCHIVE2X);
            }
            sconv = Some(sc);
        }
        let sc = sconv.as_deref();

        // Pathname.
        let pas: Option<Vec<u8>> = if !self.entry_pathname_override.is_empty() {
            // Prefer GNU.sparse.name attribute if present: GNU sparse files store a fake name
            // under the standard "pathname" key.
            Some(self.entry_pathname_override.clone())
        } else if !self.entry_pathname.is_empty() {
            // Use standard "pathname" PAX extension.
            Some(self.entry_pathname.clone())
        } else {
            None
        };
        if let Some(pas) = pas {
            if entry.copy_pathname_l(Some(&pas), sc) != 0 {
                err = set_conversion_failed_error(ar, sc, "Pathname");
                if err == Status::Fatal {
                    return err;
                }
                // Use raw name without conversion.
                entry.copy_pathname(cstr(&pas));
            }
        }
        // Uname.
        if !self.entry_uname.is_empty() {
            if entry.copy_uname_l(Some(&self.entry_uname), sc) != 0 {
                err = set_conversion_failed_error(ar, sc, "Uname");
                if err == Status::Fatal {
                    return err;
                }
                entry.copy_uname(cstr(&self.entry_uname));
            }
        }
        // Gname.
        if !self.entry_gname.is_empty() {
            if entry.copy_gname_l(Some(&self.entry_gname), sc) != 0 {
                err = set_conversion_failed_error(ar, sc, "Gname");
                if err == Status::Fatal {
                    return err;
                }
                entry.copy_gname(cstr(&self.entry_gname));
            }
        }
        // Linkpath.
        if !self.entry_linkpath.is_empty() {
            if entry.copy_link_l(Some(&self.entry_linkpath), sc) != 0 {
                err = set_conversion_failed_error(ar, sc, "Linkpath");
                if err == Status::Fatal {
                    return err;
                }
                entry.copy_link(cstr(&self.entry_linkpath));
            }
        }

        // Extension may have given us a corrected `entry_bytes_remaining` for the main entry;
        // update the padding appropriately.
        self.entry_padding = pad512(self.entry_bytes_remaining);
        err
    }

    /// C: `pax_attribute_SCHILY_acl`
    fn pax_attribute_schily_acl(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        value_length: usize,
        type_: i32,
    ) -> Status {
        let errstr = match type_ {
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS => "SCHILY.acl.access",
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => "SCHILY.acl.default",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4 => "SCHILY.acl.ace",
            _ => {
                ar.set_error(ARCHIVE_ERRNO_MISC, format!("Unknown ACL type: {type_}"));
                return Status::Fatal;
            }
        };

        if self.sconv_acl.is_none() {
            self.sconv_acl = self.sconv_from_charset(ar, "UTF-8", true);
            if self.sconv_acl.is_none() {
                return Status::Fatal;
            }
        }

        if value_length > ACL_LIMIT {
            ar.read_consume(value_length as i64);
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Unreasonably large ACL: {} > {}",
                    value_length as u64, ACL_LIMIT as u64
                ),
            );
            return Status::Warn;
        }

        let p = match peek(ar, value_length) {
            Some(p) => p,
            None => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated tar archive detected while reading ACL data",
                );
                return Status::Fatal;
            }
        };

        let sc = self.sconv_acl.clone();
        let r = Status::from_code(entry.acl_mut().from_text_nl(
            &p,
            value_length,
            type_,
            sc.as_deref(),
        ));
        ar.read_consume(value_length as i64);
        // Workaround: Force perm_is_set() to be correct. If this bit were stored in the ACL,
        // this wouldn't be needed.
        entry.set_perm(entry.perm());
        if r != Status::Ok {
            if r == Status::Fatal {
                ar.set_error(ENOMEM, format!("Can't allocate memory for  {errstr}"));
                return r;
            }
            ar.set_error(ARCHIVE_ERRNO_MISC, format!("Parse error:  {errstr}"));
        }
        r
    }

    /// C: `pax_attribute_read_time`
    fn pax_attribute_read_time(
        ar: &mut ArchiveRead,
        value_length: usize,
        unconsumed: &mut i64,
    ) -> (Status, i64, i64) {
        if value_length > 128 {
            ar.read_consume(value_length as i64);
            return (Status::Fatal, 0, 0);
        }
        let as_ = match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
            Ok(v) => v,
            Err(r) => return (r, 0, 0),
        };
        let (s, n) = pax_time(&as_);
        if s == i64::MIN {
            return (Status::Warn, 0, 0);
        }
        (Status::Ok, s, n)
    }

    /// C: `pax_attribute_read_number`
    fn pax_attribute_read_number(ar: &mut ArchiveRead, value_length: usize) -> (Status, i64) {
        let mut unconsumed: i64 = 0;
        if value_length > 64 {
            ar.read_consume(value_length as i64);
            return (Status::Fatal, 0);
        }
        let r = Tar::read_bytes_to_vec(ar, value_length, &mut unconsumed);
        if Tar::flush_unconsumed(ar, &mut unconsumed) != Status::Ok {
            return (Status::Fatal, 0);
        }
        let as_ = match r {
            Ok(v) => v,
            Err(r) => return (r, 0),
        };
        let result = tar_atol10(&as_);
        if result < 0 || result == i64::MAX {
            return (Status::Warn, i64::MAX);
        }
        (Status::Ok, result)
    }

    /// C: `pax_attribute`: parse a single key=value attribute.
    fn pax_attribute(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        key: &[u8],
        value_length: usize,
        unconsumed: &mut i64,
    ) -> Status {
        let mut err = Status::Ok;
        let mut key = key;

        macro_rules! starts {
            ($k:expr, $p:expr) => {
                $k.len() > $p.len() && &$k[..$p.len()] == $p
            };
        }
        macro_rules! read_num {
            ($t:ident) => {
                Tar::pax_attribute_read_number(ar, value_length)
            };
        }

        match key.first().copied().unwrap_or(0) {
            b'G' => {
                // GNU.* extensions
                if starts!(key, b"GNU.") {
                    key = &key[4..];

                    // GNU.sparse marks the existence of GNU sparse information.
                    if key == b"sparse" {
                        self.sparse_gnu_attributes_seen = true;
                    }
                    // GNU.sparse.* extensions
                    else if starts!(key, b"sparse.") {
                        self.sparse_gnu_attributes_seen = true;
                        key = &key[7..];

                        // GNU "0.0" sparse pax format.
                        if key == b"numblocks" {
                            // GNU.sparse.numblocks
                            self.sparse_offset = -1;
                            self.sparse_numbytes = -1;
                            self.sparse_gnu_major = 0;
                            self.sparse_gnu_minor = 0;
                        } else if key == b"offset" {
                            // GNU.sparse.offset
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok {
                                self.sparse_offset = t;
                                if self.sparse_numbytes != -1 {
                                    if self.gnu_add_sparse_entry(
                                        ar,
                                        self.sparse_offset,
                                        self.sparse_numbytes,
                                    ) != Status::Ok
                                    {
                                        return Status::Fatal;
                                    }
                                    self.sparse_offset = -1;
                                    self.sparse_numbytes = -1;
                                }
                            }
                            return err;
                        } else if key == b"numbytes" {
                            // GNU.sparse.numbytes
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok {
                                self.sparse_numbytes = t;
                                if self.sparse_offset != -1 {
                                    if self.gnu_add_sparse_entry(
                                        ar,
                                        self.sparse_offset,
                                        self.sparse_numbytes,
                                    ) != Status::Ok
                                    {
                                        return Status::Fatal;
                                    }
                                    self.sparse_offset = -1;
                                    self.sparse_numbytes = -1;
                                }
                            }
                            return err;
                        } else if key == b"size" {
                            // GNU.sparse.size: either the size of stored entry OR the size of
                            // data on disk, depending on the GNU sparse format version. Since
                            // pax attributes can be in any order, we may not know yet.
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok {
                                self.gnu_sparse_size = t;
                                self.size_fields |= TAR_SIZE_GNU_SPARSE_SIZE;
                            }
                            return err;
                        }
                        // GNU "0.1" sparse pax format.
                        else if key == b"map" {
                            // GNU.sparse.map
                            self.sparse_gnu_major = 0;
                            self.sparse_gnu_minor = 1;
                            if value_length > SPARSE_MAP_LIMIT {
                                ar.set_error(
                                    ARCHIVE_ERRNO_MISC,
                                    format!(
                                        "Unreasonably large sparse map: {} > {}",
                                        value_length as u64, SPARSE_MAP_LIMIT as u64
                                    ),
                                );
                                err = Status::Failed;
                            } else {
                                let p = match peek(ar, value_length) {
                                    Some(p) => p,
                                    None => {
                                        ar.set_error(
                                            EINVAL,
                                            "Truncated archive detected while reading GNU sparse data",
                                        );
                                        return Status::Fatal;
                                    }
                                };
                                if self.gnu_sparse_01_parse(ar, &p) != Status::Ok {
                                    err = Status::Warn;
                                }
                            }
                            ar.read_consume(value_length as i64);
                            return err;
                        }
                        // GNU "1.0" sparse pax format.
                        else if key == b"major" {
                            // GNU.sparse.major
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok && (0..=10).contains(&t) {
                                self.sparse_gnu_major = t as i32;
                            }
                            return err;
                        } else if key == b"minor" {
                            // GNU.sparse.minor
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok && (0..=10).contains(&t) {
                                self.sparse_gnu_minor = t as i32;
                            }
                            return err;
                        } else if key == b"name" {
                            // GNU.sparse.name: the real filename; when storing sparse files,
                            // GNU tar puts a synthesized name into the regular 'path'
                            // attribute in an attempt to limit confusion. ;-)
                            if value_length > PATHNAME_LIMIT {
                                *unconsumed += value_length as i64;
                                err = Status::Warn;
                            } else {
                                match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
                                    Ok(v) => {
                                        self.entry_pathname_override = v;
                                        err = Status::Ok;
                                    }
                                    Err(e) => err = e,
                                }
                            }
                            return err;
                        } else if key == b"realsize" {
                            // GNU.sparse.realsize = size of file on disk
                            let (e, t) = read_num!(t);
                            err = e;
                            if err == Status::Ok {
                                self.gnu_sparse_realsize = t;
                                self.size_fields |= TAR_SIZE_GNU_SPARSE_REALSIZE;
                            }
                            return err;
                        }
                    }
                }
            }
            b'L' => {
                // LIBARCHIVE extensions
                if starts!(key, b"LIBARCHIVE.") {
                    key = &key[11..];

                    if key == b"creationtime" {
                        // LIBARCHIVE.creationtime
                        let (e, t, n) = Tar::pax_attribute_read_time(ar, value_length, unconsumed);
                        err = e;
                        if err == Status::Ok {
                            entry.set_birthtime(t, n);
                        }
                        return err;
                    } else if key == b"symlinktype" {
                        // LIBARCHIVE.symlinktype
                        if value_length < 16 {
                            let p = match peek(ar, value_length) {
                                Some(p) => p,
                                None => {
                                    ar.set_error(
                                        ARCHIVE_ERRNO_FILE_FORMAT,
                                        "Truncated tar archive detected while reading `symlinktype` attribute",
                                    );
                                    return Status::Fatal;
                                }
                            };
                            if value_length == 4 && &p[..4] == b"file" {
                                entry.set_symlink_type(AE_SYMLINK_TYPE_FILE);
                            } else if value_length == 3 && &p[..3] == b"dir" {
                                entry.set_symlink_type(AE_SYMLINK_TYPE_DIRECTORY);
                            } else {
                                ar.set_error(ARCHIVE_ERRNO_MISC, "Unrecognized symlink type");
                                err = Status::Warn;
                            }
                        } else {
                            ar.set_error(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "symlink type is very long(longest recognized value is 4 bytes, this is {})",
                                    value_length as u64
                                ),
                            );
                            err = Status::Warn;
                        }
                        ar.read_consume(value_length as i64);
                        return err;
                    } else if starts!(key, b"xattr.") {
                        key = &key[6..];
                        if value_length > XATTR_LIMIT {
                            err = Status::Warn;
                        } else {
                            let p = match peek(ar, value_length) {
                                Some(p) => p,
                                None => {
                                    ar.set_error(
                                        EINVAL,
                                        "Truncated archive detected while reading xattr information",
                                    );
                                    return Status::Fatal;
                                }
                            };
                            if pax_attribute_libarchive_xattr(entry, key, &p) != 0 {
                                // TODO (C): Unable to parse xattr
                                err = Status::Warn;
                            }
                        }
                        ar.read_consume(value_length as i64);
                        return err;
                    }
                }
            }
            b'R' => {
                // GNU tar uses RHT.security header to store SELinux xattrs
                // SCHILY.xattr.security.selinux == RHT.security.selinux
                if key == b"RHT.security.selinux" {
                    if value_length > XATTR_LIMIT {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "Ignoring unreasonably large security.selinux attribute: {} > {}",
                                value_length as u64, XATTR_LIMIT as u64
                            ),
                        );
                        err = Status::Warn;
                    } else {
                        let p = match peek(ar, value_length) {
                            Some(p) => p,
                            None => {
                                ar.set_error(
                                    EINVAL,
                                    "Truncated archive detected while reading selinux data",
                                );
                                return Status::Fatal;
                            }
                        };
                        entry.xattr_add_entry(b"security.selinux", &p);
                    }
                    ar.read_consume(value_length as i64);
                    return err;
                }
            }
            b'S' => {
                // SCHILY.* extensions used by "star" archiver
                if starts!(key, b"SCHILY.") {
                    key = &key[7..];

                    if key == b"acl.access" {
                        return self.pax_attribute_schily_acl(
                            ar,
                            entry,
                            value_length,
                            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                        );
                    } else if key == b"acl.default" {
                        return self.pax_attribute_schily_acl(
                            ar,
                            entry,
                            value_length,
                            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                        );
                    } else if key == b"acl.ace" {
                        return self.pax_attribute_schily_acl(
                            ar,
                            entry,
                            value_length,
                            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
                        );
                    } else if key == b"devmajor" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            entry.set_rdevmajor(t as u64);
                        }
                        return e;
                    } else if key == b"devminor" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            entry.set_rdevminor(t as u64);
                        }
                        return e;
                    } else if key == b"fflags" {
                        if value_length < FFLAGS_LIMIT {
                            let p = match peek(ar, value_length) {
                                Some(p) => p,
                                None => {
                                    ar.set_error(
                                        EINVAL,
                                        "Truncated archive detected while reading SCHILY.fflags",
                                    );
                                    return Status::Fatal;
                                }
                            };
                            entry.copy_fflags_text_len(&p, value_length);
                            err = Status::Ok;
                        } else {
                            // Overlong fflags field
                            err = Status::Warn;
                        }
                        ar.read_consume(value_length as i64);
                        return err;
                    } else if key == b"dev" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            entry.set_dev(t as u64);
                        }
                        return e;
                    } else if key == b"ino" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            entry.set_ino(t);
                        }
                        return e;
                    } else if key == b"nlink" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            entry.set_nlink(t as u32);
                        }
                        return e;
                    } else if key == b"realsize" {
                        let (e, t) = read_num!(t);
                        if e == Status::Ok {
                            self.schily_sparse_realsize = t;
                            self.size_fields |= TAR_SIZE_SCHILY_SPARSE_REALSIZE;
                        }
                        return e;
                    } else if starts!(key, b"xattr.") {
                        key = &key[6..];
                        if value_length < XATTR_LIMIT {
                            let p = match peek(ar, value_length) {
                                Some(p) => p,
                                None => {
                                    ar.set_error(
                                        EINVAL,
                                        "Truncated archive detected while reading SCHILY.xattr",
                                    );
                                    return Status::Fatal;
                                }
                            };
                            if pax_attribute_schily_xattr(entry, key, &p) != 0 {
                                // TODO (C): Unable to parse xattr
                                err = Status::Warn;
                            }
                        } else {
                            ar.set_error(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "Unreasonably large xattr: {} > {}",
                                    value_length as u64, XATTR_LIMIT as u64
                                ),
                            );
                            err = Status::Warn;
                        }
                        ar.read_consume(value_length as i64);
                        return err;
                    }
                }
                // SUN.* extensions from Solaris tar. (Note: `key` may have been advanced past
                // "SCHILY." above, exactly as in the C.)
                if starts!(key, b"SUN.") {
                    key = &key[4..];

                    if key == b"holesdata" {
                        // SUN.holesdata
                        if value_length < SPARSE_MAP_LIMIT {
                            let p = match peek(ar, value_length) {
                                Some(p) => p,
                                None => {
                                    ar.set_error(
                                        EINVAL,
                                        "Truncated archive detected while reading SUN.holesdata",
                                    );
                                    return Status::Fatal;
                                }
                            };
                            // The C reads one byte past the value (the record's '\n').
                            let after = {
                                let a = ar.read_ahead(value_length + 1);
                                a.data.map_or(0, |d| d[value_length])
                            };
                            err = self.pax_attribute_sun_holesdata(ar, &p, after);
                            if err < Status::Ok {
                                ar.set_error(ARCHIVE_ERRNO_MISC, "Parse error: SUN.holesdata");
                            }
                        } else {
                            ar.set_error(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "Unreasonably large sparse map: {} > {}",
                                    value_length as u64, SPARSE_MAP_LIMIT as u64
                                ),
                            );
                            err = Status::Failed;
                        }
                        ar.read_consume(value_length as i64);
                        return err;
                    }
                }
            }
            b'a' => {
                if key == b"atime" {
                    let (e, t, n) = Tar::pax_attribute_read_time(ar, value_length, unconsumed);
                    if e == Status::Ok {
                        entry.set_atime(t, n);
                    }
                    return e;
                }
            }
            b'c' => {
                if key == b"ctime" {
                    let (e, t, n) = Tar::pax_attribute_read_time(ar, value_length, unconsumed);
                    if e == Status::Ok {
                        entry.set_ctime(t, n);
                    }
                    return e;
                } else if key == b"charset" {
                    // TODO (C): Publish charset information in entry.
                } else if key == b"comment" {
                    // TODO (C): Publish comment in entry.
                }
            }
            b'g' => {
                if key == b"gid" {
                    let (e, t) = read_num!(t);
                    if e == Status::Ok {
                        entry.set_gid(t);
                    }
                    return e;
                } else if key == b"gname" {
                    if value_length > GUNAME_LIMIT {
                        *unconsumed += value_length as i64;
                        err = Status::Warn;
                    } else {
                        match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
                            Ok(v) => {
                                self.entry_gname = v;
                                err = Status::Ok;
                            }
                            Err(e) => err = e,
                        }
                    }
                    return err;
                }
            }
            b'h' => {
                if key == b"hdrcharset" {
                    if value_length < 64 {
                        let p = match peek(ar, value_length) {
                            Some(p) => p,
                            None => {
                                ar.set_error(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Truncated tar archive detected while reading hdrcharset attribute",
                                );
                                return Status::Fatal;
                            }
                        };
                        if value_length == 6 && &p[..6] == b"BINARY" {
                            // Binary mode.
                            self.pax_hdrcharset_utf8 = false;
                            err = Status::Ok;
                        } else if value_length == 23 && &p[..23] == b"ISO-IR 10646 2000 UTF-8" {
                            self.pax_hdrcharset_utf8 = true;
                            err = Status::Ok;
                        } else {
                            // TODO (C): Unrecognized character set
                            err = Status::Warn;
                        }
                    } else {
                        ar.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "hdrcharset attribute is unreasonably large ({} bytes)",
                                value_length as u64
                            ),
                        );
                        err = Status::Warn;
                    }
                    ar.read_consume(value_length as i64);
                    return err;
                }
            }
            b'l' => {
                // pax interchange doesn't distinguish hardlink vs. symlink.
                if key == b"linkpath" {
                    if value_length > PATHNAME_LIMIT {
                        *unconsumed += value_length as i64;
                        err = Status::Warn;
                    } else {
                        match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
                            Ok(v) => {
                                self.entry_linkpath = v;
                                err = Status::Ok;
                            }
                            Err(e) => err = e,
                        }
                    }
                    return err;
                }
            }
            b'm' => {
                if key == b"mtime" {
                    let (e, t, n) = Tar::pax_attribute_read_time(ar, value_length, unconsumed);
                    if e == Status::Ok {
                        entry.set_mtime(t, n);
                    }
                    return e;
                }
            }
            b'p' => {
                if key == b"path" {
                    if value_length > PATHNAME_LIMIT {
                        *unconsumed += value_length as i64;
                        err = Status::Warn;
                    } else {
                        match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
                            Ok(v) => {
                                self.entry_pathname = v;
                                err = Status::Ok;
                            }
                            Err(e) => err = e,
                        }
                    }
                    return err;
                }
            }
            b'r' => {
                // POSIX has reserved 'realtime.*'
            }
            b's' => {
                // POSIX has reserved 'security.*'
                if key == b"size" {
                    // "size" is the size of the data in the entry.
                    let (e, t) = read_num!(t);
                    err = e;
                    if err == Status::Ok {
                        self.pax_size = t;
                        self.size_fields |= TAR_SIZE_PAX_SIZE;
                    } else if t == i64::MAX {
                        // Note: pax_attr_read_number returns INT64_MAX on overflow or < 0.
                        self.entry_bytes_remaining = 0;
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Tar size attribute overflow");
                        return Status::Fatal;
                    }
                    return err;
                }
            }
            b'u' => {
                if key == b"uid" {
                    let (e, t) = read_num!(t);
                    if e == Status::Ok {
                        entry.set_uid(t);
                    }
                    return e;
                } else if key == b"uname" {
                    if value_length > GUNAME_LIMIT {
                        *unconsumed += value_length as i64;
                        err = Status::Warn;
                    } else {
                        match Tar::read_bytes_to_vec(ar, value_length, unconsumed) {
                            Ok(v) => {
                                self.entry_uname = v;
                                err = Status::Ok;
                            }
                            Err(e) => err = e,
                        }
                    }
                    return err;
                }
            }
            _ => {}
        }

        // Unrecognized key, just skip the entire value.
        ar.read_consume(value_length as i64);
        err
    }

    /// C: `pax_attribute_SUN_holesdata`. `after` is the byte following the value in the
    /// stream (the C reads it through the end pointer).
    fn pax_attribute_sun_holesdata(&mut self, ar: &mut ArchiveRead, p: &[u8], after: u8) -> Status {
        let mut length = p.len();
        let mut pi = 0usize;
        let mut hole = true;
        let at = |i: usize| -> u8 {
            if i < p.len() {
                p[i]
            } else if i == p.len() {
                after
            } else {
                0
            }
        };

        let mut end: i64 = 0;
        if length == 0 {
            return Status::Warn;
        }
        if at(pi) == b' ' {
            pi += 1;
            length -= 1;
        } else {
            return Status::Warn;
        }
        loop {
            let mut e = pi;
            while length > 0 && at(e) != b' ' {
                if !at(e).is_ascii_digit() {
                    return Status::Warn;
                }
                e += 1;
                length -= 1;
            }
            let start = end;
            end = tar_atol10(&p[pi..e]);
            if end < 0 {
                return Status::Warn;
            }
            if start < end {
                if self.gnu_add_sparse_entry(ar, start, end - start) != Status::Ok {
                    return Status::Fatal;
                }
                self.sparse_list.back_mut().unwrap().hole = hole;
            }
            if length == 0 || at(e) == b'\n' {
                if length == 0 && at(e) == b'\n' {
                    return Status::Ok;
                } else {
                    return Status::Warn;
                }
            }
            pi = e + 1;
            length -= 1;
            hole = !hole;
        }
    }

    /// C: `gnu_sparse_old_read`
    fn gnu_sparse_old_read(
        &mut self,
        ar: &mut ArchiveRead,
        h: &Header,
        unconsumed: &mut i64,
    ) -> Status {
        if self.gnu_sparse_old_parse(ar, &h[H_GNU_SPARSE..H_GNU_SPARSE + 96], 4) != Status::Ok {
            return Status::Fatal;
        }
        if h[H_GNU_ISEXTENDED] == 0 {
            return Status::Ok;
        }

        loop {
            if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
                return Status::Fatal;
            }
            let data = match peek(ar, 512) {
                Some(d) => d,
                None => {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated tar archive detected while reading sparse file data",
                    );
                    return Status::Fatal;
                }
            };
            *unconsumed = 512;
            // struct extended { gnu_sparse sparse[21]; char isextended[1]; char padding[7]; }
            if self.gnu_sparse_old_parse(ar, &data[..21 * 24], 21) != Status::Ok {
                return Status::Fatal;
            }
            if data[21 * 24] == 0 {
                break;
            }
        }
        if let Some(f) = self.sparse_list.front() {
            self.entry_offset = f.offset;
        }
        Status::Ok
    }

    /// C: `gnu_sparse_old_parse`
    fn gnu_sparse_old_parse(
        &mut self,
        ar: &mut ArchiveRead,
        sparse: &[u8],
        length: usize,
    ) -> Status {
        let mut i = 0;
        while i < length && sparse[i * 24] != 0 {
            let off = tar_atol(&sparse[i * 24..i * 24 + 12]);
            let num = tar_atol(&sparse[i * 24 + 12..i * 24 + 24]);
            if self.gnu_add_sparse_entry(ar, off, num) != Status::Ok {
                return Status::Fatal;
            }
            i += 1;
        }
        Status::Ok
    }

    /// C: `gnu_sparse_01_parse`
    fn gnu_sparse_01_parse(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> Status {
        let mut length = p.len();
        let mut pi = 0usize;
        let mut offset: i64 = -1;
        loop {
            let mut e = pi;
            while length > 0 && p[e] != b',' {
                if !p[e].is_ascii_digit() {
                    return Status::Warn;
                }
                e += 1;
                length -= 1;
            }
            if offset < 0 {
                offset = tar_atol10(&p[pi..e]);
                if offset < 0 {
                    return Status::Warn;
                }
            } else {
                let size = tar_atol10(&p[pi..e]);
                if size < 0 {
                    return Status::Warn;
                }
                if self.gnu_add_sparse_entry(ar, offset, size) != Status::Ok {
                    return Status::Fatal;
                }
                offset = -1;
            }
            if length == 0 {
                return Status::Ok;
            }
            pi = e + 1;
            length -= 1;
        }
    }

    /// C: `gnu_sparse_10_atol`: read the next line and parse it as a decimal integer followed
    /// by '\n'. Returns the value or a negative `ARCHIVE_*` code.
    fn gnu_sparse_10_atol(
        &mut self,
        ar: &mut ArchiveRead,
        remaining: &mut i64,
        unconsumed: &mut i64,
    ) -> i64 {
        let base: i64 = 10;
        let limit = i64::MAX / base;
        let last_digit_limit = i64::MAX % base;

        // Skip any lines starting with '#'; GNU tar specs don't require this, but they should.
        let mut line;
        loop {
            let (bytes_read, l) = self.readline(ar, (*remaining).min(100) as isize, unconsumed);
            line = l;
            if bytes_read <= 0 {
                return ARCHIVE_FATAL as i64;
            }
            *remaining -= bytes_read as i64;
            if line[0] != b'#' {
                break;
            }
        }

        let mut l: i64 = 0;
        for &c in line.iter() {
            if c == b'\n' {
                return l;
            }
            if c < b'0' || c as i64 >= b'0' as i64 + base {
                return ARCHIVE_WARN as i64;
            }
            let digit = (c - b'0') as i64;
            if l > limit || (l == limit && digit > last_digit_limit) {
                l = i64::MAX; // Truncate on overflow.
            } else {
                l = l * base + digit;
            }
        }
        // TODO (C): Error message.
        ARCHIVE_WARN as i64
    }

    /// C: `gnu_sparse_10_read`: returns the length (in bytes) of the sparse data description
    /// that was read, or a negative status.
    fn gnu_sparse_10_read(&mut self, ar: &mut ArchiveRead, unconsumed: &mut i64) -> i64 {
        // Clear out the existing sparse list.
        self.gnu_clear_sparse_list();

        let mut remaining = self.entry_bytes_remaining;

        // Parse entries.
        let mut entries = self.gnu_sparse_10_atol(ar, &mut remaining, unconsumed);
        if entries < 0 {
            return ARCHIVE_FATAL as i64;
        }
        // Parse the individual entries.
        while entries > 0 {
            entries -= 1;
            // Parse offset/size.
            let offset = self.gnu_sparse_10_atol(ar, &mut remaining, unconsumed);
            if offset < 0 {
                return ARCHIVE_FATAL as i64;
            }
            let size = self.gnu_sparse_10_atol(ar, &mut remaining, unconsumed);
            if size < 0 {
                return ARCHIVE_FATAL as i64;
            }
            // Add a new sparse entry.
            if self.gnu_add_sparse_entry(ar, offset, size) != Status::Ok {
                return ARCHIVE_FATAL as i64;
            }
        }
        // Skip rest of block...
        if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
            return ARCHIVE_FATAL as i64;
        }
        let bytes_read = self.entry_bytes_remaining - remaining;
        let to_skip = 0x1ff & bytes_read.wrapping_neg();
        // Fail if tar->entry_bytes_remaing would get negative.
        if to_skip > remaining {
            return ARCHIVE_FATAL as i64;
        }
        if to_skip != ar.read_consume(to_skip) {
            return ARCHIVE_FATAL as i64;
        }
        bytes_read + to_skip
    }

    /// C: `readline`: returns the length of the line (including the trailing newline) or a
    /// negative status, and a copy of the line (the C returns a pointer into the buffer).
    fn readline(
        &mut self,
        ar: &mut ArchiveRead,
        limit: isize,
        unconsumed: &mut i64,
    ) -> (isize, Vec<u8>) {
        let fatal = ARCHIVE_FATAL as isize;
        let mut total_size: isize = 0;
        let mut line: Vec<u8> = Vec::new();

        if Tar::flush_unconsumed(ar, unconsumed) != Status::Ok {
            return (fatal, line);
        }

        // Fetch: (bytes_read, newline index within the buffer, copy of the leading bytes).
        let fetch = |ar: &mut ArchiveRead| -> Option<(isize, Option<usize>, Vec<u8>)> {
            let a = ar.read_ahead(1);
            let d = match a.data {
                Some(d) if a.avail > 0 => d,
                _ => return None,
            };
            let pos = d.iter().position(|&c| c == b'\n');
            // The caller needs at most `limit + 1` bytes (anything longer is an error).
            let upto = pos.map_or(d.len(), |p| p + 1);
            let keep = upto.min(limit.max(0) as usize + 1);
            Some((d.len() as isize, pos, d[..keep].to_vec()))
        };

        let (mut bytes_read, mut pos, mut chunk) = match fetch(ar) {
            Some(x) => x,
            None => return (fatal, line),
        };
        // If we found '\n' in the read buffer, return pointer to that.
        if let Some(p) = pos {
            bytes_read = 1 + p as isize;
            if bytes_read > limit {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Line too long");
                return (fatal, line);
            }
            *unconsumed = bytes_read as i64;
            chunk.truncate(bytes_read as usize);
            return (bytes_read, chunk);
        }
        *unconsumed = bytes_read as i64;
        // Otherwise, we need to accumulate in a line buffer.
        let mut found = false;
        loop {
            if total_size + bytes_read > limit {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Line too long");
                return (fatal, line);
            }
            line.extend_from_slice(&chunk[..bytes_read as usize]);
            let _ = Tar::flush_unconsumed(ar, unconsumed);
            total_size += bytes_read;
            // If we found '\n', clean up and return.
            if found {
                return (total_size, line);
            }
            // Read some more.
            let (br, p, c) = match fetch(ar) {
                Some(x) => x,
                None => return (fatal, line),
            };
            bytes_read = br;
            pos = p;
            chunk = c;
            // If we found '\n', trim the read.
            if let Some(p) = pos {
                bytes_read = 1 + p as isize;
                found = true;
            }
            *unconsumed = bytes_read as i64;
        }
    }
}

/// Parse "size name=" at the start of `d` (`did_read` valid bytes). C: the first part of the
/// attribute loop of `header_pax_extension`.
fn parse_pax_prolog(d: &[u8], did_read: usize, ext_size: i64, max_line: usize) -> Prolog {
    let mut i = 0usize;
    let mut line_length: usize = 0;

    // Parse size of attribute.
    loop {
        if i >= did_read {
            return Prolog::Malformed(
                "Ignoring malformed pax attributes: overlarge attribute size field".into(),
            );
        }
        let c = d[i];
        if c == b' ' {
            i += 1;
            break;
        }
        if !c.is_ascii_digit() {
            return Prolog::Malformed(
                "Ignoring malformed pax attributes: malformed attribute size field".into(),
            );
        }
        line_length = line_length
            .wrapping_mul(10)
            .wrapping_add((c - b'0') as usize);
        if line_length > max_line {
            return Prolog::Malformed(format!(
                "Ignoring malformed pax attribute: size > {}",
                max_line as i64
            ));
        }
        i += 1;
    }

    if line_length as i64 > ext_size {
        return Prolog::Malformed(format!(
            "Ignoring malformed pax attribute:  {} > {}",
            line_length as i64, ext_size
        ));
    }

    // Parse name of attribute.
    if i >= did_read || i >= line_length || d[i] == b'=' {
        return Prolog::Malformed("Ignoring malformed pax attributes: empty name found".into());
    }
    let name_start = i;
    loop {
        if i >= did_read || i >= line_length {
            return Prolog::Malformed(
                "Ignoring malformed pax attributes: overlarge attribute name".into(),
            );
        }
        if d[i] == b'=' {
            break;
        }
        i += 1;
    }
    let name = d[name_start..i].to_vec();
    i += 1; // Skip '='
    Prolog::Ok {
        line_length,
        name,
        prefix_len: i,
    }
}

/// C: `pax_time`: parse a decimal time value, which may include a fractional portion. Returns
/// `(i64::MIN, 0)` on error.
fn pax_time(p: &[u8]) -> (i64, i64) {
    let limit = i64::MAX / 10;
    let last_digit_limit = i64::MAX % 10;
    let mut length = p.len();
    let mut pi = 0usize;
    let at = |i: usize| -> u8 { p.get(i).copied().unwrap_or(0) };

    if length == 0 {
        return (0, 0);
    }
    let mut s: i64 = 0;
    let mut sign: i64 = 1;
    if at(pi) == b'-' {
        sign = -1;
        pi += 1;
        length -= 1;
    }
    while length > 0 && at(pi).is_ascii_digit() {
        let digit = (at(pi) - b'0') as i64;
        if s > limit || (s == limit && digit > last_digit_limit) {
            return (i64::MIN, 0);
        }
        s = s * 10 + digit;
        pi += 1;
        length -= 1;
    }

    let sec = s.wrapping_mul(sign);

    // Calculate nanoseconds.
    let mut nanos: i64 = 0;
    if length == 0 || at(pi) != b'.' {
        return (sec, nanos);
    }

    let mut l: i64 = 100_000_000;
    loop {
        pi += 1;
        length -= 1;
        if length > 0 && at(pi).is_ascii_digit() {
            nanos += (at(pi) - b'0') as i64 * l;
        } else {
            break;
        }
        l /= 10;
        if l == 0 {
            break;
        }
    }
    (sec, nanos)
}

// ---------------------------------------------------------------------------
// xattr helpers
// ---------------------------------------------------------------------------

/// C: `pax_attribute_LIBARCHIVE_xattr`: returns 0 on success.
fn pax_attribute_libarchive_xattr(entry: &mut Entry, name: &[u8], value: &[u8]) -> i32 {
    if name.is_empty() {
        return 3;
    }
    // URL-decode name.
    let name_decoded = url_decode(name);
    // Base-64 decode value.
    let value_decoded = base64_decode(value);
    entry.xattr_add_entry(cstr(&name_decoded), &value_decoded);
    0
}

/// C: `pax_attribute_SCHILY_xattr`: returns 0 on success.
fn pax_attribute_schily_xattr(entry: &mut Entry, name: &[u8], value: &[u8]) -> i32 {
    if name.is_empty() || name.len() > 128 {
        return 1;
    }
    entry.xattr_add_entry(name, value);
    0
}

/// C: `base64_decode`: accepts most variations of base-64 (with or without line breaks and
/// final padding).
fn base64_decode(s: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut decode_table = [0xffu8; 128];
    for (i, &d) in DIGITS.iter().enumerate() {
        decode_table[d as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() - s.len() / 4 + 1);
    let mut len = s.len();
    let mut src = 0usize;

    while len > 0 {
        // Collect the next group of (up to) four characters.
        let mut v: i32 = 0;
        let mut group_size = 0;
        while group_size < 4 && len > 0 {
            let c = s[src];
            // '=' or '_' padding indicates final group.
            if c == b'=' || c == b'_' {
                len = 0;
                break;
            }
            // Skip illegal characters (including line breaks).
            if c > 127 || c < 32 || decode_table[c as usize] == 0xff {
                len -= 1;
                src += 1;
                continue;
            }
            v <<= 6;
            v |= decode_table[c as usize] as i32;
            src += 1;
            len -= 1;
            group_size += 1;
        }
        // Align a short group properly.
        v <<= 6 * (4 - group_size);
        // Unpack the group we just collected.
        match group_size {
            4 => {
                out.push(((v >> 16) & 0xff) as u8);
                out.push(((v >> 8) & 0xff) as u8);
                out.push((v & 0xff) as u8);
            }
            3 => {
                out.push(((v >> 16) & 0xff) as u8);
                out.push(((v >> 8) & 0xff) as u8);
            }
            2 => {
                out.push(((v >> 16) & 0xff) as u8);
            }
            _ => {} // 1: this is invalid!
        }
    }
    out
}

/// C: `url_decode`
fn url_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut length = input.len();
    let mut s = 0usize;
    while length > 0 && input[s] != 0 {
        if input[s] == b'%' && length > 2 {
            // Try to convert % escape.
            let digit1 = tohex(input[s + 1]);
            let digit2 = tohex(input[s + 2]);
            if digit1 >= 0 && digit2 >= 0 {
                // Looks good, consume three chars.
                s += 3;
                length -= 3;
                out.push(((digit1 << 4) | digit2) as u8);
                continue;
            }
            // Else fall through and treat '%' as normal char.
        }
        out.push(input[s]);
        s += 1;
        length -= 1;
    }
    out
}

/// C: `tohex`
fn tohex(c: u8) -> i32 {
    match c {
        b'0'..=b'9' => (c - b'0') as i32,
        b'A'..=b'F' => (c - b'A') as i32 + 10,
        b'a'..=b'f' => (c - b'a') as i32 + 10,
        _ => -1,
    }
}

#[allow(dead_code)]
fn _unused() {
    let _ = tar_atol8(b"");
}
