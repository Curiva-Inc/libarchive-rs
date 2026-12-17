//! xar reader.
//!
//! C: libarchive/archive_read_support_format_xar.c (the expat TOC path, which is what the
//! reference build uses; the XML parsing is `rs-xml` in `Mode::Expat`).

use std::borrow::Cow;
use std::sync::Arc;

use rs_digest::{Digest, Md5, Sha1};
use rs_lzma::common::stream::Stream as LzmaStream;
use rs_lzma::common::types::{Action as LzmaAction, Ret as LzmaRet, LZMA_CONCATENATED};
use rs_xml::{Event, Mode, Parser};

use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;

const HEADER_MAGIC: u32 = 0x7861_7221;
const HEADER_SIZE: usize = 28;
const HEADER_VERSION: u16 = 1;
const CKSUM_NONE: i32 = 0;
const CKSUM_SHA1: i32 = 1;
const CKSUM_MD5: i32 = 2;

const MD5_SIZE: usize = 16;
const SHA1_SIZE: usize = 20;
const MAX_SUM_SIZE: usize = 20;

const OUTBUFF_SIZE: usize = 1024 * 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EncType {
    None,
    Gzip,
    Bzip2,
    Lzma,
    Xz,
}

#[derive(Clone, Copy)]
struct ChkSumVal {
    alg: i32,
    /// `size_t`: `atohex` returns `(size_t)-1` for a malformed digest.
    len: usize,
    val: [u8; MAX_SUM_SIZE],
}

impl Default for ChkSumVal {
    fn default() -> Self {
        ChkSumVal {
            alg: 0,
            len: 0,
            val: [0; MAX_SUM_SIZE],
        }
    }
}

#[derive(Default)]
struct ChkSumWork {
    alg: i32,
    md5: Option<Md5>,
    sha1: Option<Sha1>,
}

#[derive(Default)]
struct XAttr {
    name: Option<Vec<u8>>,
    id: u64,
    length: u64,
    offset: u64,
    size: u64,
    encoding: Option<EncType>,
    a_sum: ChkSumVal,
    e_sum: ChkSumVal,
    #[allow(dead_code)]
    fstype: Vec<u8>,
}

const HAS_DATA: u32 = 0x00001;
const HAS_PATHNAME: u32 = 0x00002;
const HAS_SYMLINK: u32 = 0x00004;
const HAS_TIME: u32 = 0x00008;
const HAS_UID: u32 = 0x00010;
const HAS_GID: u32 = 0x00020;
const HAS_MODE: u32 = 0x00040;
const HAS_TYPE: u32 = 0x00080;
const HAS_DEV: u32 = 0x00100;
const HAS_DEVMAJOR: u32 = 0x00200;
const HAS_DEVMINOR: u32 = 0x00400;
const HAS_INO: u32 = 0x00800;
const HAS_FFLAGS: u32 = 0x01000;
const HAS_XATTR: u32 = 0x02000;
const HAS_ACL: u32 = 0x04000;
const HAS_CTIME: u32 = 0x08000;
const HAS_MTIME: u32 = 0x10000;
const HAS_ATIME: u32 = 0x20000;

struct XarFile {
    hdnext: Option<usize>,
    parent: Option<usize>,
    subdirs: i32,
    has: u32,
    id: u64,
    length: u64,
    offset: u64,
    size: u64,
    encoding: EncType,
    a_sum: ChkSumVal,
    e_sum: ChkSumVal,
    /// `None` is the C `NULL` string (never assigned).
    pathname: Option<Vec<u8>>,
    symlink: Vec<u8>,
    ctime: i64,
    mtime: i64,
    atime: i64,
    uname: Vec<u8>,
    uid: i64,
    gname: Vec<u8>,
    gid: i64,
    mode: u32,
    dev: u64,
    devmajor: u64,
    devminor: u64,
    ino64: i64,
    fflags_text: Vec<u8>,
    link: u32,
    nlink: u32,
    hardlink: Vec<u8>,
    xattr_list: Vec<XAttr>,
}

struct HdLink {
    id: u32,
    cnt: i32,
    files: Option<usize>,
}

/// `enum xmlstatus`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum S {
    Init,
    Xar,
    Toc,
    TocCreationTime,
    TocChecksum,
    TocChecksumOffset,
    TocChecksumSize,
    TocFile,
    FileData,
    FileDataLength,
    FileDataOffset,
    FileDataSize,
    FileDataEncoding,
    FileDataAChecksum,
    FileDataEChecksum,
    FileDataContent,
    FileEa,
    FileEaLength,
    FileEaOffset,
    FileEaSize,
    FileEaEncoding,
    FileEaAChecksum,
    FileEaEChecksum,
    FileEaName,
    FileEaFstype,
    FileCtime,
    FileMtime,
    FileAtime,
    FileGroup,
    FileGid,
    FileUser,
    FileUid,
    FileMode,
    FileDevice,
    FileDeviceMajor,
    FileDeviceMinor,
    FileDeviceNo,
    FileInode,
    FileLink,
    FileType,
    FileName,
    FileAcl,
    FileAclDefault,
    FileAclAccess,
    FileAclAppleExtended,
    FileFlags,
    FileFlagsUserNoDump,
    FileFlagsUserImmutable,
    FileFlagsUserAppend,
    FileFlagsUserOpaque,
    FileFlagsUserNoUnlink,
    FileFlagsSysArchived,
    FileFlagsSysImmutable,
    FileFlagsSysAppend,
    FileFlagsSysNoUnlink,
    FileFlagsSysSnapshot,
    FileExt2,
    FileExt2SecureDeletion,
    FileExt2Undelete,
    FileExt2Compress,
    FileExt2Synchronous,
    FileExt2Immutable,
    FileExt2AppendOnly,
    FileExt2NoDump,
    FileExt2NoAtime,
    FileExt2CompDirty,
    FileExt2CompBlock,
    FileExt2NoCompBlock,
    FileExt2CompError,
    FileExt2BTree,
    FileExt2HashIndexed,
    FileExt2IMagic,
    FileExt2Journaled,
    FileExt2NoTail,
    FileExt2DirSync,
    FileExt2TopDir,
    FileExt2Reserved,
    Unknown,
}

/// The element transitions: `(parent state, tag, child state)`.  `xml_start` follows a row down,
/// `xml_end` follows the row of the current state back up (C: the two big `switch` statements).
const TRANS: &[(S, &str, S)] = &[
    (S::Init, "xar", S::Xar),
    (S::Xar, "toc", S::Toc),
    (S::Toc, "creation-time", S::TocCreationTime),
    (S::Toc, "checksum", S::TocChecksum),
    (S::TocChecksum, "offset", S::TocChecksumOffset),
    (S::TocChecksum, "size", S::TocChecksumSize),
    (S::TocFile, "data", S::FileData),
    (S::TocFile, "ea", S::FileEa),
    (S::TocFile, "ctime", S::FileCtime),
    (S::TocFile, "mtime", S::FileMtime),
    (S::TocFile, "atime", S::FileAtime),
    (S::TocFile, "group", S::FileGroup),
    (S::TocFile, "gid", S::FileGid),
    (S::TocFile, "user", S::FileUser),
    (S::TocFile, "uid", S::FileUid),
    (S::TocFile, "mode", S::FileMode),
    (S::TocFile, "device", S::FileDevice),
    (S::TocFile, "deviceno", S::FileDeviceNo),
    (S::TocFile, "inode", S::FileInode),
    (S::TocFile, "link", S::FileLink),
    (S::TocFile, "type", S::FileType),
    (S::TocFile, "name", S::FileName),
    (S::TocFile, "acl", S::FileAcl),
    (S::TocFile, "flags", S::FileFlags),
    (S::TocFile, "ext2", S::FileExt2),
    (S::FileData, "length", S::FileDataLength),
    (S::FileData, "offset", S::FileDataOffset),
    (S::FileData, "size", S::FileDataSize),
    (S::FileData, "encoding", S::FileDataEncoding),
    (S::FileData, "archived-checksum", S::FileDataAChecksum),
    (S::FileData, "extracted-checksum", S::FileDataEChecksum),
    (S::FileData, "content", S::FileDataContent),
    (S::FileDevice, "major", S::FileDeviceMajor),
    (S::FileDevice, "minor", S::FileDeviceMinor),
    (S::FileEa, "length", S::FileEaLength),
    (S::FileEa, "offset", S::FileEaOffset),
    (S::FileEa, "size", S::FileEaSize),
    (S::FileEa, "encoding", S::FileEaEncoding),
    (S::FileEa, "archived-checksum", S::FileEaAChecksum),
    (S::FileEa, "extracted-checksum", S::FileEaEChecksum),
    (S::FileEa, "name", S::FileEaName),
    (S::FileEa, "fstype", S::FileEaFstype),
    (S::FileAcl, "appleextended", S::FileAclAppleExtended),
    (S::FileAcl, "default", S::FileAclDefault),
    (S::FileAcl, "access", S::FileAclAccess),
    // xml_parse_file_flags: (state, tag, ufflags text)
    (S::FileFlags, "UserNoDump", S::FileFlagsUserNoDump),
    (S::FileFlags, "UserImmutable", S::FileFlagsUserImmutable),
    (S::FileFlags, "UserAppend", S::FileFlagsUserAppend),
    (S::FileFlags, "UserOpaque", S::FileFlagsUserOpaque),
    (S::FileFlags, "UserNoUnlink", S::FileFlagsUserNoUnlink),
    (S::FileFlags, "SystemArchived", S::FileFlagsSysArchived),
    (S::FileFlags, "SystemImmutable", S::FileFlagsSysImmutable),
    (S::FileFlags, "SystemAppend", S::FileFlagsSysAppend),
    (S::FileFlags, "SystemNoUnlink", S::FileFlagsSysNoUnlink),
    (S::FileFlags, "SystemSnapshot", S::FileFlagsSysSnapshot),
    // xml_parse_file_ext2
    (S::FileExt2, "SecureDeletion", S::FileExt2SecureDeletion),
    (S::FileExt2, "Undelete", S::FileExt2Undelete),
    (S::FileExt2, "Compress", S::FileExt2Compress),
    (S::FileExt2, "Synchronous", S::FileExt2Synchronous),
    (S::FileExt2, "Immutable", S::FileExt2Immutable),
    (S::FileExt2, "AppendOnly", S::FileExt2AppendOnly),
    (S::FileExt2, "NoDump", S::FileExt2NoDump),
    (S::FileExt2, "NoAtime", S::FileExt2NoAtime),
    (S::FileExt2, "CompDirty", S::FileExt2CompDirty),
    (S::FileExt2, "CompBlock", S::FileExt2CompBlock),
    (S::FileExt2, "NoCompBlock", S::FileExt2NoCompBlock),
    (S::FileExt2, "CompError", S::FileExt2CompError),
    (S::FileExt2, "BTree", S::FileExt2BTree),
    (S::FileExt2, "HashIndexed", S::FileExt2HashIndexed),
    (S::FileExt2, "iMagic", S::FileExt2IMagic),
    (S::FileExt2, "Journaled", S::FileExt2Journaled),
    (S::FileExt2, "NoTail", S::FileExt2NoTail),
    (S::FileExt2, "DirSync", S::FileExt2DirSync),
    (S::FileExt2, "TopDir", S::FileExt2TopDir),
    (S::FileExt2, "Reserved", S::FileExt2Reserved),
];

/// The file flag text each flag element adds (BSD flags, then Linux ext2 flags).
fn flag_text(st: S) -> Option<&'static str> {
    Some(match st {
        S::FileFlagsUserNoDump => "nodump",
        S::FileFlagsUserImmutable => "uimmutable",
        S::FileFlagsUserAppend => "uappend",
        S::FileFlagsUserOpaque => "opaque",
        S::FileFlagsUserNoUnlink => "nouunlink",
        S::FileFlagsSysArchived => "archived",
        S::FileFlagsSysImmutable => "simmutable",
        S::FileFlagsSysAppend => "sappend",
        S::FileFlagsSysNoUnlink => "nosunlink",
        S::FileFlagsSysSnapshot => "snapshot",
        S::FileExt2SecureDeletion => "securedeletion",
        S::FileExt2Undelete => "nouunlink",
        S::FileExt2Compress => "compress",
        S::FileExt2Synchronous => "sync",
        S::FileExt2Immutable => "simmutable",
        S::FileExt2AppendOnly => "sappend",
        S::FileExt2NoDump => "nodump",
        S::FileExt2NoAtime => "noatime",
        S::FileExt2CompDirty => "compdirty",
        S::FileExt2CompBlock => "comprblk",
        S::FileExt2NoCompBlock => "nocomprblk",
        S::FileExt2CompError => "comperr",
        S::FileExt2BTree => "btree",
        S::FileExt2HashIndexed => "hashidx",
        S::FileExt2IMagic => "imagic",
        S::FileExt2Journaled => "journal",
        S::FileExt2NoTail => "notail",
        S::FileExt2DirSync => "dirsync",
        S::FileExt2TopDir => "topdir",
        S::FileExt2Reserved => "reserved",
        _ => return None,
    })
}

struct Xar {
    offset: u64,
    #[allow(dead_code)]
    total: i64,
    h_base: u64,
    end_of_file: bool,
    outbuff: Vec<u8>,

    xmlsts: S,
    xmlsts_unknown: S,
    unknowntags: Vec<Vec<u8>>,
    base64text: bool,

    // TOC
    toc_remaining: u64,
    toc_total: u64,
    toc_chksum_offset: u64,
    toc_chksum_size: u64,

    // For decoding data.
    rd_encoding: EncType,
    gz: Option<rs_zlib::Inflater>,
    bz: Option<rs_bzip2::Decompressor>,
    lz: Option<Box<LzmaStream>>,

    // For checksum data.
    a_sumwrk: ChkSumWork,
    e_sumwrk: ChkSumWork,

    files: Vec<XarFile>,
    /// `xar->file`: the file being read.
    file: Option<usize>,
    /// `xar->xattr`: (file index, position in its xattr list).
    xattr: Option<(usize, usize)>,
    file_queue: Vec<usize>,
    hdlink_orgs: Option<usize>,
    hdlink_list: Vec<HdLink>,

    entry_init: bool,
    entry_total: u64,
    entry_remaining: u64,
    entry_unconsumed: usize,
    entry_size: u64,
    entry_encoding: EncType,
    entry_a_sum: ChkSumVal,
    entry_e_sum: ChkSumVal,

    sconvs: SconvCache,
    sconv: Option<Arc<StringConv>>,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// C: atol10.  Note that this implementation does not (and should not!) obey locale settings.
fn atol10(p: &[u8]) -> u64 {
    if p.is_empty() {
        return 0;
    }
    let mut l: u64 = 0;
    for &c in p {
        if !c.is_ascii_digit() {
            break;
        }
        l = l.wrapping_mul(10).wrapping_add((c - b'0') as u64);
    }
    l
}

/// C: atol8
fn atol8(p: &[u8]) -> i64 {
    let mut l: i64 = 0;
    for &c in p {
        if (b'0'..=b'7').contains(&c) {
            l = l.wrapping_shl(3);
            l |= (c - b'0') as i64;
        } else {
            break;
        }
    }
    l
}

/// C: atohex.  Returns `usize::MAX` (the C `(size_t)-1`) on a malformed digit.
fn atohex(b: &mut [u8], p: &[u8]) -> usize {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'a'..=b'f' => Some(c - b'a' + 0x0a),
            b'A'..=b'F' => Some(c - b'A' + 0x0a),
            b'0'..=b'9' => Some(c - b'0'),
            _ => None,
        }
    }
    let fbsize = b.len();
    let mut bsize = b.len();
    let mut pi = 0usize;
    let mut psize = p.len();
    let mut bi = 0usize;
    while bsize != 0 && psize > 1 {
        let hi = match nib(p[pi]) {
            Some(v) => v << 4,
            None => return usize::MAX,
        };
        let lo = match nib(p[pi + 1]) {
            Some(v) => v,
            None => return usize::MAX,
        };
        b[bi] = hi | lo;
        bi += 1;
        bsize -= 1;
        pi += 2;
        psize -= 2;
    }
    fbsize - bsize
}

/// `timegm` for the fields `parse_time` fills in.
fn time_from_tm(year: i64, mon: i64, mday: i64, hour: i64, min: i64, sec: i64) -> i64 {
    // days from civil (Howard Hinnant), day-of-month overflow folded in arithmetically.
    let y = year + 1900 - if mon < 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = mon + 1;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468 + (mday - 1);
    days * 86400 + hour * 3600 + min * 60 + sec
}

/// C: parse_time
fn parse_time(p: &[u8]) -> i64 {
    let t = 0i64;
    if p.len() != 20 {
        return t;
    }
    let mut data = atol10(&p[0..4]) as i64;
    if data < 1900 {
        return t;
    }
    let year = data - 1900;
    if p[4] != b'-' {
        return t;
    }
    data = atol10(&p[5..7]) as i64;
    if !(1..=12).contains(&data) {
        return t;
    }
    let mon = data - 1;
    if p[7] != b'-' {
        return t;
    }
    data = atol10(&p[8..10]) as i64;
    if !(1..=31).contains(&data) {
        return t;
    }
    let mday = data;
    if p[10] != b'T' {
        return t;
    }
    data = atol10(&p[11..13]) as i64;
    if !(0..=23).contains(&data) {
        return t;
    }
    let hour = data;
    if p[13] != b':' {
        return t;
    }
    data = atol10(&p[14..16]) as i64;
    if !(0..=59).contains(&data) {
        return t;
    }
    let min = data;
    if p[16] != b':' {
        return t;
    }
    data = atol10(&p[17..19]) as i64;
    if !(0..=60).contains(&data) {
        return t;
    }
    let sec = data;
    time_from_tm(year, mon, mday, hour, min, sec)
}

/// `archive_strncat`: appends up to `s.len()` bytes, stopping at the first NUL.
fn strncat(dst: &mut Vec<u8>, s: &[u8]) {
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    dst.extend_from_slice(&s[..n]);
}

fn b64(c: u8) -> i32 {
    match c {
        b'+' => 62,
        b'/' => 63,
        b'0'..=b'9' => (c - b'0') as i32 + 52,
        b'A'..=b'Z' => (c - b'A') as i32,
        b'a'..=b'z' => (c - b'a') as i32 + 26,
        _ => -1,
    }
}

/// C: strappend_base64.  The C reads one byte past the text when it ends on an odd position; that
/// byte is the markup following the text, which is not a base64 digit.
fn strappend_base64(as_: &mut Vec<u8>, s: &[u8]) -> bool {
    // Returns whether anything was appended (the C `archive_strncat` calls, which allocate).
    let mut touched = false;
    let at = |i: usize| -> i32 { s.get(i).map_or(-1, |&c| b64(c)) };
    let mut buff: Vec<u8> = Vec::new();
    let mut l = s.len();
    let mut b = 0usize;
    while l > 0 {
        if at(b) < 0 || at(b + 1) < 0 {
            break;
        }
        let mut n = at(b) << 18;
        b += 1;
        n |= at(b) << 12;
        b += 1;
        buff.push((n >> 16) as u8);
        l -= 2;

        if l > 0 {
            if at(b) < 0 {
                break;
            }
            n |= at(b) << 6;
            b += 1;
            buff.push(((n >> 8) & 0xFF) as u8);
            l -= 1;
        }
        if l > 0 {
            if at(b) < 0 {
                break;
            }
            n |= at(b);
            b += 1;
            buff.push((n & 0xFF) as u8);
            l -= 1;
        }
        if buff.len() + 3 >= 256 {
            strncat(as_, &buff);
            touched = true;
            buff.clear();
        }
    }
    if !buff.is_empty() {
        strncat(as_, &buff);
        touched = true;
    }
    touched
}

fn is_string(known: &str, data: &[u8]) -> bool {
    known.as_bytes() == data
}

fn getencoding(attrs: &[(String, String)]) -> EncType {
    let mut encoding = EncType::None;
    for (n, v) in attrs {
        if n == "style" {
            match v.as_str() {
                "application/octet-stream" => encoding = EncType::None,
                "application/x-gzip" => encoding = EncType::Gzip,
                "application/x-bzip2" => encoding = EncType::Bzip2,
                "application/x-lzma" => encoding = EncType::Lzma,
                "application/x-xz" => encoding = EncType::Xz,
                _ => {}
            }
        }
    }
    encoding
}

fn getsumalgorithm(attrs: &[(String, String)]) -> i32 {
    let mut alg = CKSUM_NONE;
    for (n, v) in attrs {
        if n == "style" {
            let v = v.as_bytes();
            let g = |i: usize| v.get(i).copied().unwrap_or(0);
            if (g(0) == b'S' || g(0) == b's')
                && (g(1) == b'H' || g(1) == b'h')
                && (g(2) == b'A' || g(2) == b'a')
                && g(3) == b'1'
                && g(4) == 0
            {
                alg = CKSUM_SHA1;
            }
            if (g(0) == b'M' || g(0) == b'm')
                && (g(1) == b'D' || g(1) == b'd')
                && g(2) == b'5'
                && g(3) == 0
            {
                alg = CKSUM_MD5;
            }
        }
    }
    alg
}

impl XarFile {
    fn new(id: u64, parent: Option<usize>) -> XarFile {
        XarFile {
            hdnext: None,
            parent,
            subdirs: 0,
            has: 0,
            id,
            length: 0,
            offset: 0,
            size: 0,
            encoding: EncType::None,
            a_sum: ChkSumVal::default(),
            e_sum: ChkSumVal::default(),
            pathname: None,
            symlink: Vec::new(),
            ctime: 0,
            mtime: 0,
            atime: 0,
            uname: Vec::new(),
            uid: 0,
            gname: Vec::new(),
            gid: 0,
            mode: 0o777 | AE_IFREG,
            dev: 0,
            devmajor: 0,
            devminor: 0,
            ino64: 0,
            fflags_text: Vec::new(),
            link: 0,
            nlink: 1,
            hardlink: Vec::new(),
            xattr_list: Vec::new(),
        }
    }
}

impl Xar {
    fn new() -> Xar {
        Xar {
            offset: 0,
            total: 0,
            h_base: 0,
            end_of_file: false,
            outbuff: Vec::new(),
            xmlsts: S::Init,
            xmlsts_unknown: S::Init,
            unknowntags: Vec::new(),
            base64text: false,
            toc_remaining: 0,
            toc_total: 0,
            toc_chksum_offset: 0,
            toc_chksum_size: 0,
            rd_encoding: EncType::None,
            gz: None,
            bz: None,
            lz: None,
            a_sumwrk: ChkSumWork::default(),
            e_sumwrk: ChkSumWork::default(),
            files: Vec::new(),
            file: None,
            xattr: None,
            file_queue: Vec::new(),
            hdlink_orgs: None,
            hdlink_list: Vec::new(),
            entry_init: false,
            entry_total: 0,
            entry_remaining: 0,
            entry_unconsumed: 0,
            entry_size: 0,
            entry_encoding: EncType::None,
            entry_a_sum: ChkSumVal::default(),
            entry_e_sum: ChkSumVal::default(),
            sconvs: SconvCache::new(),
            sconv: None,
        }
    }

    // ---------------------------------------------------------------------------------------
    // heap
    // ---------------------------------------------------------------------------------------

    /// C: heap_add_entry
    fn heap_add_entry(&mut self, file: usize) {
        let file_id = self.files[file].id;
        // Start with hole at end, walk it up tree to find insertion point.
        let mut hole = self.file_queue.len();
        self.file_queue.push(file);
        while hole > 0 {
            let parent = (hole - 1) / 2;
            let parent_id = self.files[self.file_queue[parent]].id;
            if file_id >= parent_id {
                self.file_queue[hole] = file;
                return;
            }
            // Move parent into hole <==> move hole up tree.
            self.file_queue[hole] = self.file_queue[parent];
            hole = parent;
        }
        self.file_queue[0] = file;
    }

    /// C: heap_get_entry
    fn heap_get_entry(&mut self) -> Option<usize> {
        if self.file_queue.is_empty() {
            return None;
        }
        // The first file in the list is the earliest; we'll return this.
        let r = self.file_queue[0];
        // Move the last item in the heap to the root of the tree
        let last = self.file_queue.pop().unwrap_or(r);
        if self.file_queue.is_empty() {
            return Some(r);
        }
        self.file_queue[0] = last;
        // Rebalance the heap.
        let used = self.file_queue.len();
        let mut a = 0usize;
        let a_id = self.files[self.file_queue[a]].id;
        loop {
            let mut b = a + a + 1; // First child
            if b >= used {
                return Some(r);
            }
            let mut b_id = self.files[self.file_queue[b]].id;
            let c = b + 1; // Use second child if it is smaller.
            if c < used {
                let c_id = self.files[self.file_queue[c]].id;
                if c_id < b_id {
                    b = c;
                    b_id = c_id;
                }
            }
            if a_id <= b_id {
                return Some(r);
            }
            self.file_queue.swap(a, b);
            a = b;
        }
    }

    /// C: add_link
    fn add_link(&mut self, file: usize) {
        let link = self.files[file].link;
        for h in self.hdlink_list.iter_mut() {
            if h.id == link {
                self.files[file].hdnext = h.files;
                h.cnt += 1;
                h.files = Some(file);
                return;
            }
        }
        self.files[file].hdnext = None;
        self.hdlink_list.insert(
            0,
            HdLink {
                id: link,
                cnt: 1,
                files: Some(file),
            },
        );
    }

    // ---------------------------------------------------------------------------------------
    // checksums
    // ---------------------------------------------------------------------------------------

    fn checksum_init_one(w: &mut ChkSumWork, alg: i32) {
        w.alg = alg;
        match alg {
            CKSUM_SHA1 => w.sha1 = Some(Sha1::new()),
            CKSUM_MD5 => w.md5 = Some(Md5::new()),
            _ => {}
        }
    }

    fn checksum_update_one(w: &mut ChkSumWork, buff: &[u8]) {
        match w.alg {
            CKSUM_SHA1 => {
                if let Some(c) = w.sha1.as_mut() {
                    c.update(buff);
                }
            }
            CKSUM_MD5 => {
                if let Some(c) = w.md5.as_mut() {
                    c.update(buff);
                }
            }
            _ => {}
        }
    }

    fn checksum_final_one(w: &mut ChkSumWork, val: &[u8], len: usize) -> Status {
        let mut r = Status::Ok;
        match w.alg {
            CKSUM_SHA1 => {
                let sum = w.sha1.as_mut().map(|c| c.finalize());
                match sum {
                    Some(sum) => {
                        if len != SHA1_SIZE || val.len() < SHA1_SIZE || val[..SHA1_SIZE] != sum[..]
                        {
                            r = Status::Failed;
                        }
                    }
                    None => r = Status::Failed,
                }
            }
            CKSUM_MD5 => {
                let sum = w.md5.as_mut().map(|c| c.finalize());
                match sum {
                    Some(sum) => {
                        if len != MD5_SIZE || val.len() < MD5_SIZE || val[..MD5_SIZE] != sum[..] {
                            r = Status::Failed;
                        }
                    }
                    None => r = Status::Failed,
                }
            }
            _ => {}
        }
        r
    }

    /// C: checksum_init
    fn checksum_init(&mut self, a_sum_alg: i32, e_sum_alg: i32) {
        Self::checksum_init_one(&mut self.a_sumwrk, a_sum_alg);
        Self::checksum_init_one(&mut self.e_sumwrk, e_sum_alg);
    }

    /// C: checksum_update
    fn checksum_update(&mut self, abuff: &[u8], ebuff: &[u8]) {
        Self::checksum_update_one(&mut self.a_sumwrk, abuff);
        Self::checksum_update_one(&mut self.e_sumwrk, ebuff);
    }

    /// C: checksum_final
    fn checksum_final(
        &mut self,
        ar: &mut ArchiveRead,
        a_sum_val: &[u8],
        a_sum_len: usize,
        e_sum_val: &[u8],
        e_sum_len: usize,
    ) -> Status {
        let mut r = Self::checksum_final_one(&mut self.a_sumwrk, a_sum_val, a_sum_len);
        if r == Status::Ok {
            r = Self::checksum_final_one(&mut self.e_sumwrk, e_sum_val, e_sum_len);
        }
        if r != Status::Ok {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Sumcheck error");
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // decompression
    // ---------------------------------------------------------------------------------------

    /// C: decompression_init
    fn decompression_init(&mut self, ar: &mut ArchiveRead, encoding: EncType) -> Status {
        self.rd_encoding = encoding;
        match encoding {
            EncType::None => {}
            EncType::Gzip => {
                let ok = match self.gz.as_mut() {
                    Some(g) => g.reset() == rs_zlib::Z_OK,
                    None => match rs_zlib::Inflater::new(15) {
                        Ok(g) => {
                            self.gz = Some(g);
                            true
                        }
                        Err(_) => false,
                    },
                };
                if !ok {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Couldn't initialize zlib stream.");
                    return Status::Fatal;
                }
            }
            EncType::Bzip2 => {
                self.bz = Some(rs_bzip2::Decompressor::new(false));
            }
            EncType::Xz | EncType::Lzma => {
                let mut st = Box::new(LzmaStream::new());
                // C: `if (xar->entry_encoding == XZ)` (sic: not `encoding`).
                let r = if self.entry_encoding == EncType::Xz {
                    st.stream_decoder(u64::MAX, LZMA_CONCATENATED)
                } else {
                    st.alone_decoder(u64::MAX)
                };
                if r != LzmaRet::Ok {
                    match r {
                        LzmaRet::MemError => ar.set_error(
                            ENOMEM,
                            "Internal error initializing compression library: Cannot allocate memory",
                        ),
                        LzmaRet::OptionsError => ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "Internal error initializing compression library: Invalid or unsupported options",
                        ),
                        _ => ar.set_error(ARCHIVE_ERRNO_MISC, "Internal error initializing lzma library"),
                    }
                    return Status::Fatal;
                }
                self.lz = Some(st);
            }
        }
        Status::Ok
    }

    /// C: decompress.  `b` is the input; returns `(output, used)`.
    fn decompress(&mut self, ar: &mut ArchiveRead, b: &[u8]) -> Result<(Vec<u8>, usize), Status> {
        let avail_in = b.len();
        if self.outbuff.is_empty() {
            self.outbuff = vec![0u8; OUTBUFF_SIZE];
        }
        let avail_out = OUTBUFF_SIZE;
        match self.rd_encoding {
            EncType::Gzip => {
                let (r, used, produced) = match self.gz.as_mut() {
                    Some(g) => g.inflate(b, &mut self.outbuff[..avail_out], 0),
                    None => (rs_zlib::Z_STREAM_ERROR, 0, 0),
                };
                match r {
                    rs_zlib::Z_OK | rs_zlib::Z_STREAM_END => {}
                    _ => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!("File decompression failed ({r})"),
                        );
                        return Err(Status::Fatal);
                    }
                }
                Ok((self.outbuff[..produced].to_vec(), used))
            }
            EncType::Bzip2 => {
                let (r, used, produced) = match self.bz.as_mut() {
                    Some(d) => {
                        let sr = d.decompress(b, &mut self.outbuff[..avail_out]);
                        (sr.status, sr.consumed, sr.produced)
                    }
                    None => (rs_bzip2::BZ_PARAM_ERROR, 0, 0),
                };
                match r {
                    rs_bzip2::BZ_STREAM_END => {
                        // BZ2_bzDecompressEnd
                        self.bz = None;
                    }
                    rs_bzip2::BZ_OK => {}
                    _ => {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "bzip decompression failed");
                        return Err(Status::Fatal);
                    }
                }
                Ok((self.outbuff[..produced].to_vec(), used))
            }
            EncType::Lzma | EncType::Xz => {
                let (r, used, produced) = match self.lz.as_mut() {
                    Some(s) => s.code(LzmaAction::Run, b, &mut self.outbuff[..avail_out]),
                    // lzma_code() on a stream that lzma_end() released: LZMA_PROG_ERROR
                    None => (LzmaRet::ProgError, 0, 0),
                };
                match r {
                    LzmaRet::StreamEnd => {
                        // lzma_end
                        self.lz = None;
                    }
                    LzmaRet::Ok => {}
                    _ => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "{} decompression failed({})",
                                if self.entry_encoding == EncType::Xz {
                                    "xz"
                                } else {
                                    "lzma"
                                },
                                r as i32
                            ),
                        );
                        return Err(Status::Fatal);
                    }
                }
                Ok((self.outbuff[..produced].to_vec(), used))
            }
            EncType::None => Ok((b.to_vec(), avail_in)),
        }
    }

    /// C: rd_contents_init
    fn rd_contents_init(
        &mut self,
        ar: &mut ArchiveRead,
        encoding: EncType,
        a_sum_alg: i32,
        e_sum_alg: i32,
    ) -> Status {
        // Init decompress library.
        let r = self.decompression_init(ar, encoding);
        if r != Status::Ok {
            return r;
        }
        // Init checksum library.
        self.checksum_init(a_sum_alg, e_sum_alg);
        Status::Ok
    }

    /// C: rd_contents.  Returns the decoded bytes and the number of input bytes used.
    fn rd_contents(
        &mut self,
        ar: &mut ArchiveRead,
        remaining: u64,
    ) -> Result<(Vec<u8>, usize), Status> {
        // Get whatever bytes are immediately available.
        let mut input: Vec<u8> = {
            let ah = ar.read_ahead(1);
            let bytes = ah.avail;
            if bytes < 0 {
                return Err(Status::from_code(bytes as i32));
            }
            if bytes == 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Truncated archive file");
                return Err(Status::Fatal);
            }
            let mut n = bytes as u64;
            if n > remaining {
                n = remaining;
            }
            match ah.data {
                Some(d) => d[..(n as usize).min(d.len())].to_vec(),
                None => Vec::new(),
            }
        };
        // Decompress contents of file.
        let (out, used) = match self.decompress(ar, &input) {
            Ok(v) => v,
            Err(_) => return Err(Status::Fatal),
        };
        input.truncate(used);
        // Update checksum of a compressed data and a extracted data.
        self.checksum_update(&input, &out);
        Ok((out, used))
    }

    /// C: move_reading_point
    fn move_reading_point(&mut self, ar: &mut ArchiveRead, offset: u64) -> Status {
        if self.offset.wrapping_sub(self.h_base) != offset {
            // Seek forward to the start of file contents.
            let step = offset.wrapping_sub(self.offset.wrapping_sub(self.h_base)) as i64;
            if step > 0 {
                let step = ar.read_consume(step);
                if step < 0 {
                    return Status::from_code(step as i32);
                }
                self.offset = self.offset.wrapping_add(step as u64);
            } else {
                let pos = ar.read_seek(self.h_base.wrapping_add(offset) as i64, SEEK_SET);
                if pos == ARCHIVE_FAILED as i64 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Cannot seek.");
                    return Status::Failed;
                }
                self.offset = pos as u64;
            }
        }
        Status::Ok
    }

    // ---------------------------------------------------------------------------------------
    // XML
    // ---------------------------------------------------------------------------------------

    /// C: unknowntag_start
    fn unknowntag_start(&mut self, name: &str) {
        if self.unknowntags.is_empty() {
            self.xmlsts_unknown = self.xmlsts;
            self.xmlsts = S::Unknown;
        }
        self.unknowntags.push(name.as_bytes().to_vec());
    }

    /// C: unknowntag_end
    fn unknowntag_end(&mut self, name: &str) {
        let top = match self.unknowntags.last() {
            Some(t) => t,
            None => return,
        };
        if top.as_slice() == name.as_bytes() {
            self.unknowntags.pop();
            if self.unknowntags.is_empty() {
                self.xmlsts = self.xmlsts_unknown;
            }
        }
    }

    /// C: file_new
    fn file_new(&mut self, attrs: &[(String, String)]) {
        let mut id = 0u64;
        for (n, v) in attrs {
            if n == "id" {
                id = atol10(v.as_bytes());
            }
        }
        let file = XarFile::new(id, self.file);
        let idx = self.files.len();
        self.files.push(file);
        self.file = Some(idx);
        self.xattr = None;
        self.heap_add_entry(idx);
    }

    /// C: xattr_new
    fn xattr_new(&mut self, attrs: &[(String, String)]) {
        let mut xattr = XAttr::default();
        for (n, v) in attrs {
            if n == "id" {
                xattr.id = atol10(v.as_bytes());
            }
        }
        let fi = match self.file {
            Some(f) => f,
            None => return,
        };
        // Chain to xattr list.
        let list = &mut self.files[fi].xattr_list;
        let mut pos = list.len();
        for (i, x) in list.iter().enumerate() {
            if xattr.id < x.id {
                pos = i;
                break;
            }
        }
        list.insert(pos, xattr);
        self.xattr = Some((fi, pos));
    }

    fn cur_xattr(&mut self) -> Option<&mut XAttr> {
        let (f, i) = self.xattr?;
        self.files[f].xattr_list.get_mut(i)
    }

    /// C: xml_start
    fn xml_start(
        &mut self,
        ar: &mut ArchiveRead,
        name: &str,
        attrs: &[(String, String)],
    ) -> Status {
        let _ = ar;
        self.base64text = false;
        let st = self.xmlsts;
        if st == S::Toc && name == "file" {
            self.file_new(attrs);
            self.xmlsts = S::TocFile;
            return Status::Ok;
        }
        if st == S::TocFile && name == "file" {
            self.file_new(attrs);
            return Status::Ok;
        }
        let child = TRANS
            .iter()
            .find(|(p, t, _)| *p == st && *t == name)
            .map(|(_, _, c)| *c);
        let child = match child {
            Some(c) => c,
            None => {
                self.unknowntag_start(name);
                return Status::Ok;
            }
        };
        self.xmlsts = child;
        let fi = self.file;
        match child {
            S::FileEa => {
                self.xattr_new(attrs);
            }
            S::FileType => {
                for (an, av) in attrs {
                    if an != "link" {
                        continue;
                    }
                    let f = match fi {
                        Some(f) => f,
                        None => break,
                    };
                    if self.files[f].hdnext.is_some()
                        || self.files[f].link != 0
                        || Some(f) == self.hdlink_orgs
                    {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "File with multiple link attributes");
                        return Status::Fatal;
                    }
                    if av == "original" {
                        self.files[f].hdnext = self.hdlink_orgs;
                        self.hdlink_orgs = Some(f);
                    } else {
                        self.files[f].link = atol10(av.as_bytes()) as u32;
                        if self.files[f].link > 0 {
                            self.add_link(f);
                        }
                    }
                }
            }
            S::FileName => {
                for (an, av) in attrs {
                    if an == "enctype" && av == "base64" {
                        self.base64text = true;
                    }
                }
            }
            S::FileDataEncoding => {
                if let Some(f) = fi {
                    self.files[f].encoding = getencoding(attrs);
                }
            }
            S::FileDataAChecksum => {
                if let Some(f) = fi {
                    self.files[f].a_sum.alg = getsumalgorithm(attrs);
                }
            }
            S::FileDataEChecksum => {
                if let Some(f) = fi {
                    self.files[f].e_sum.alg = getsumalgorithm(attrs);
                }
            }
            S::FileEaEncoding => {
                if let Some(x) = self.cur_xattr() {
                    x.encoding = Some(getencoding(attrs));
                }
            }
            _ => {
                if let (Some(flag), Some(f)) = (flag_text(child), fi) {
                    let file = &mut self.files[f];
                    let bsd = matches!(
                        child,
                        S::FileFlagsUserNoDump
                            | S::FileFlagsUserImmutable
                            | S::FileFlagsUserAppend
                            | S::FileFlagsUserOpaque
                            | S::FileFlagsUserNoUnlink
                            | S::FileFlagsSysArchived
                            | S::FileFlagsSysImmutable
                            | S::FileFlagsSysAppend
                            | S::FileFlagsSysNoUnlink
                            | S::FileFlagsSysSnapshot
                    );
                    if bsd {
                        file.has |= HAS_FFLAGS;
                    }
                    if !file.fflags_text.is_empty() {
                        file.fflags_text.push(b',');
                    }
                    file.fflags_text.extend_from_slice(flag.as_bytes());
                }
            }
        }
        Status::Ok
    }

    /// C: xml_end
    fn xml_end(&mut self, name: &str) {
        let st = self.xmlsts;
        match st {
            S::Unknown => self.unknowntag_end(name),
            S::TocFile => {
                if name == "file" {
                    if let Some(f) = self.file {
                        let parent = self.files[f].parent;
                        if let Some(p) = parent {
                            if (self.files[f].mode & AE_IFMT) == AE_IFDIR {
                                self.files[p].subdirs += 1;
                            }
                        }
                        self.file = parent;
                        if self.file.is_none() {
                            self.xmlsts = S::Toc;
                        }
                    }
                }
            }
            _ => {
                if let Some((p, t, _)) = TRANS.iter().find(|(_, _, c)| *c == st) {
                    if name == *t {
                        self.xmlsts = *p;
                        if st == S::FileEa {
                            self.xattr = None;
                        }
                    }
                }
            }
        }
    }

    /// C: xml_data
    fn xml_data(&mut self, s: &[u8]) {
        match self.xmlsts {
            S::TocChecksumOffset => self.toc_chksum_offset = atol10(s),
            S::TocChecksumSize => self.toc_chksum_size = atol10(s),
            _ => {}
        }
        let fi = match self.file {
            Some(f) => f,
            None => return,
        };
        let base64text = self.base64text;
        match self.xmlsts {
            S::FileName => {
                if self.files[fi].has & HAS_PATHNAME != 0 {
                    return;
                }
                let mut pathname: Vec<u8> = Vec::new();
                let parent_set = self.files[fi].parent.is_some();
                if let Some(p) = self.files[fi].parent {
                    if let Some(pp) = &self.files[p].pathname {
                        pathname.extend_from_slice(pp);
                    }
                    pathname.push(b'/');
                }
                self.files[fi].has |= HAS_PATHNAME;
                // C: an `archive_string` only gets a buffer (non-NULL `s`) once something was
                // appended to it; an all-invalid base64 name leaves it NULL.
                let mut touched = parent_set;
                if base64text {
                    touched |= strappend_base64(&mut pathname, s);
                } else {
                    strncat(&mut pathname, s);
                    touched = true;
                }
                if touched {
                    self.files[fi].pathname = Some(pathname);
                }
            }
            S::FileLink => {
                let f = &mut self.files[fi];
                f.has |= HAS_SYMLINK;
                f.symlink.clear();
                strncat(&mut f.symlink, s);
            }
            S::FileType => {
                let f = &mut self.files[fi];
                let set = |f: &mut XarFile, t: u32| f.mode = (f.mode & !AE_IFMT) | t;
                if is_string("file", s) || is_string("hardlink", s) {
                    set(f, AE_IFREG);
                }
                if is_string("directory", s) {
                    set(f, AE_IFDIR);
                }
                if is_string("symlink", s) {
                    set(f, AE_IFLNK);
                }
                if is_string("character special", s) {
                    set(f, AE_IFCHR);
                }
                if is_string("block special", s) {
                    set(f, AE_IFBLK);
                }
                if is_string("socket", s) {
                    set(f, AE_IFSOCK);
                }
                if is_string("fifo", s) {
                    set(f, AE_IFIFO);
                }
                f.has |= HAS_TYPE;
            }
            S::FileInode => {
                let f = &mut self.files[fi];
                f.has |= HAS_INO;
                f.ino64 = atol10(s) as i64;
            }
            S::FileDeviceMajor => {
                let f = &mut self.files[fi];
                f.has |= HAS_DEVMAJOR;
                f.devmajor = atol10(s);
            }
            S::FileDeviceMinor => {
                let f = &mut self.files[fi];
                f.has |= HAS_DEVMINOR;
                f.devminor = atol10(s);
            }
            S::FileDeviceNo => {
                let f = &mut self.files[fi];
                f.has |= HAS_DEV;
                f.dev = atol10(s);
            }
            S::FileMode => {
                let f = &mut self.files[fi];
                f.has |= HAS_MODE;
                f.mode = (f.mode & AE_IFMT) | ((atol8(s) as u32) & !AE_IFMT);
            }
            S::FileGroup => {
                let f = &mut self.files[fi];
                f.has |= HAS_GID;
                f.gname.clear();
                strncat(&mut f.gname, s);
            }
            S::FileGid => {
                let f = &mut self.files[fi];
                f.has |= HAS_GID;
                f.gid = atol10(s) as i64;
            }
            S::FileUser => {
                let f = &mut self.files[fi];
                f.has |= HAS_UID;
                f.uname.clear();
                strncat(&mut f.uname, s);
            }
            S::FileUid => {
                let f = &mut self.files[fi];
                f.has |= HAS_UID;
                f.uid = atol10(s) as i64;
            }
            S::FileCtime => {
                let f = &mut self.files[fi];
                f.has |= HAS_TIME | HAS_CTIME;
                f.ctime = parse_time(s);
            }
            S::FileMtime => {
                let f = &mut self.files[fi];
                f.has |= HAS_TIME | HAS_MTIME;
                f.mtime = parse_time(s);
            }
            S::FileAtime => {
                let f = &mut self.files[fi];
                f.has |= HAS_TIME | HAS_ATIME;
                f.atime = parse_time(s);
            }
            S::FileDataLength => {
                let f = &mut self.files[fi];
                f.has |= HAS_DATA;
                f.length = atol10(s);
            }
            S::FileDataOffset => {
                let f = &mut self.files[fi];
                f.has |= HAS_DATA;
                f.offset = atol10(s);
            }
            S::FileDataSize => {
                let f = &mut self.files[fi];
                f.has |= HAS_DATA;
                f.size = atol10(s);
            }
            S::FileDataAChecksum => {
                let f = &mut self.files[fi];
                f.a_sum.len = atohex(&mut f.a_sum.val, s);
            }
            S::FileDataEChecksum => {
                let f = &mut self.files[fi];
                f.e_sum.len = atohex(&mut f.e_sum.val, s);
            }
            S::FileEaLength => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.length = atol10(s);
                }
            }
            S::FileEaOffset => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.offset = atol10(s);
                }
            }
            S::FileEaSize => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.size = atol10(s);
                }
            }
            S::FileEaAChecksum => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.a_sum.len = atohex(&mut x.a_sum.val, s);
                }
            }
            S::FileEaEChecksum => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.e_sum.len = atohex(&mut x.e_sum.val, s);
                }
            }
            S::FileEaName => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    let mut n = Vec::new();
                    strncat(&mut n, s);
                    x.name = Some(n);
                }
            }
            S::FileEaFstype => {
                self.files[fi].has |= HAS_XATTR;
                if let Some(x) = self.cur_xattr() {
                    x.fstype.clear();
                    strncat(&mut x.fstype, s);
                }
            }
            S::FileAclDefault | S::FileAclAccess | S::FileAclAppleExtended => {
                self.files[fi].has |= HAS_ACL;
                // TODO (as in the C)
            }
            _ => {}
        }
    }

    /// C: expat_read_toc
    fn expat_read_toc(&mut self, ar: &mut ArchiveRead) -> Status {
        let mut state = Status::Ok;
        let mut parser = Parser::new(Mode::Expat);
        self.xmlsts = S::Init;

        while self.toc_remaining != 0 && state == Status::Ok {
            let (d, used) = match self.rd_contents(ar, self.toc_remaining) {
                Ok(v) => v,
                Err(r) => return r,
            };
            if used == 0 && d.is_empty() {
                // DEVIATION: the C spins forever here. The compressed TOC ended before the length given in
                // the header (corrupt header), so the decoder neither takes input nor gives output and
                // `toc_remaining` never reaches zero.
                ar.set_error(ARCHIVE_ERRNO_MISC, "Truncated xar TOC");
                return Status::Fatal;
            }
            self.toc_remaining -= used as u64;
            self.offset += used as u64;
            self.toc_total += d.len() as u64;

            let xr = parser.feed(&d, self.toc_remaining == 0);
            ar.read_consume(used as i64);
            // The callbacks ran while the chunk was parsed, also when it ended in an error.
            while let Some(ev) = parser.next_event() {
                match ev {
                    Event::Start { name, attrs, .. } => {
                        // expat_start_cb
                        if state != Status::Ok {
                            continue;
                        }
                        state = self.xml_start(ar, &name, &attrs);
                    }
                    Event::End { name } => self.xml_end(&name),
                    Event::Text(t) => self.xml_data(t.as_bytes()),
                    _ => {}
                }
            }
            if xr.is_err() {
                ar.set_error(ARCHIVE_ERRNO_MISC, "XML Parsing failed");
                return Status::Fatal;
            }
        }
        state
    }

    /// C: read_toc
    fn read_toc(&mut self, ar: &mut ArchiveRead) -> Status {
        // Read xar header.
        let hdr: [u8; HEADER_SIZE] = {
            let ah = ar.read_ahead(HEADER_SIZE);
            let bytes = ah.avail;
            if bytes < 0 {
                return Status::from_code(bytes as i32);
            }
            if (bytes as usize) < HEADER_SIZE {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated archive header");
                return Status::Fatal;
            }
            let mut h = [0u8; HEADER_SIZE];
            match ah.data {
                Some(d) if d.len() >= HEADER_SIZE => h.copy_from_slice(&d[..HEADER_SIZE]),
                _ => {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated archive header");
                    return Status::Fatal;
                }
            }
            h
        };
        if be32(&hdr) != HEADER_MAGIC {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid header magic");
            return Status::Fatal;
        }
        if be16(&hdr[6..]) != HEADER_VERSION {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported header version({})", be16(&hdr[6..])),
            );
            return Status::Fatal;
        }
        let toc_compressed_size = be64(&hdr[8..]);
        self.toc_remaining = toc_compressed_size;
        let toc_uncompressed_size = be64(&hdr[16..]);
        let toc_chksum_alg = be32(&hdr[24..]) as i32;
        ar.read_consume(HEADER_SIZE as i64);
        self.offset += HEADER_SIZE as u64;
        self.toc_total = 0;

        // Read TOC(Table of Contents).
        // Initialize reading contents.
        let r = self.move_reading_point(ar, HEADER_SIZE as u64);
        if r != Status::Ok {
            return r;
        }
        let r = self.rd_contents_init(ar, EncType::Gzip, toc_chksum_alg, CKSUM_NONE);
        if r != Status::Ok {
            return r;
        }

        let r = self.expat_read_toc(ar);
        if r != Status::Ok {
            return r;
        }

        // Set 'The HEAP' base.
        self.h_base = self.offset;
        if self.toc_total != toc_uncompressed_size {
            ar.set_error(ARCHIVE_ERRNO_MISC, "TOC uncompressed size error");
            return Status::Fatal;
        }

        // Checksum TOC
        if toc_chksum_alg != CKSUM_NONE {
            let r = self.move_reading_point(ar, self.toc_chksum_offset);
            if r != Status::Ok {
                return r;
            }
            let size = self.toc_chksum_size as usize;
            let b: Vec<u8> = {
                let ah = ar.read_ahead(size);
                let bytes = ah.avail;
                if bytes < 0 {
                    return Status::from_code(bytes as i32);
                }
                if (bytes as u64) < self.toc_chksum_size {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated archive file");
                    return Status::Fatal;
                }
                match ah.data {
                    Some(d) => d[..size.min(d.len())].to_vec(),
                    None => Vec::new(),
                }
            };
            let r = self.checksum_final(ar, &b, size, &[], 0);
            ar.read_consume(self.toc_chksum_size as i64);
            self.offset += self.toc_chksum_size;
            if r != Status::Ok {
                return Status::Fatal;
            }
        }

        // Connect hardlinked files.
        let mut file = self.hdlink_orgs;
        while let Some(f) = file {
            let fid = self.files[f].id;
            if let Some(pos) = self.hdlink_list.iter().position(|h| h.id as u64 == fid) {
                let hl = self.hdlink_list.remove(pos);
                let nlink = (hl.cnt + 1) as u32;
                self.files[f].nlink = nlink;
                let target = self.files[f].pathname.clone();
                let mut f2 = hl.files;
                while let Some(x) = f2 {
                    self.files[x].nlink = nlink;
                    self.files[x].hardlink = target.clone().unwrap_or_default();
                    f2 = self.files[x].hdnext;
                }
            }
            file = self.files[f].hdnext;
        }
        ar.archive.archive_format = ARCHIVE_FORMAT_XAR;
        ar.archive.archive_format_name = Some(Cow::Borrowed("xar"));

        Status::Ok
    }
}

impl FormatReader for Xar {
    /// C: xar_bid
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        let hdr: [u8; HEADER_SIZE] = match ar.read_ahead(HEADER_SIZE).data {
            Some(d) if d.len() >= HEADER_SIZE => {
                let mut h = [0u8; HEADER_SIZE];
                h.copy_from_slice(&d[..HEADER_SIZE]);
                h
            }
            _ => return -1,
        };
        let mut bid = 0;
        // Verify magic code
        if be32(&hdr) != HEADER_MAGIC {
            return 0;
        }
        bid += 32;
        // Verify header size
        if be16(&hdr[4..]) as usize != HEADER_SIZE {
            return 0;
        }
        bid += 16;
        // Verify header version
        if be16(&hdr[6..]) != HEADER_VERSION {
            return 0;
        }
        bid += 16;
        // Verify type of checksum
        match be32(&hdr[24..]) as i32 {
            CKSUM_NONE | CKSUM_SHA1 | CKSUM_MD5 => bid += 32,
            _ => return 0,
        }
        bid
    }

    /// C: xar_read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut r = Status::Ok;

        if self.offset == 0 {
            // Create a character conversion object.
            if self.sconv.is_none() {
                match self.sconvs.from_charset("UTF-8", true) {
                    Ok(sc) => self.sconv = Some(sc),
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        return Status::Fatal;
                    }
                }
            }

            // Read TOC.
            let r = self.read_toc(ar);
            if r != Status::Ok {
                return r;
            }
        }

        let fi = loop {
            let f = self.heap_get_entry();
            self.file = f;
            let f = match f {
                Some(f) => f,
                None => {
                    self.end_of_file = true;
                    return Status::Eof;
                }
            };
            if (self.files[f].mode & AE_IFMT) != AE_IFDIR {
                break f;
            }
            if self.files[f].has != (HAS_PATHNAME | HAS_TYPE) {
                break f;
            }
            // If a file type is a directory and it does not have any metadata, do not export.
        };
        let sconv = self.sconv.clone();
        let sc = sconv.as_deref();
        let cname = sc.map(|c| c.charset_name().to_string()).unwrap_or_default();
        {
            let file = &self.files[fi];
            if file.has & HAS_ATIME != 0 {
                entry.set_atime(file.atime, 0);
            }
            if file.has & HAS_CTIME != 0 {
                entry.set_ctime(file.ctime, 0);
            }
            if file.has & HAS_MTIME != 0 {
                entry.set_mtime(file.mtime, 0);
            }
            entry.set_gid(file.gid);
            if !file.gname.is_empty() && entry.copy_gname_l(Some(&file.gname), sc) != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Gname cannot be converted from {cname} to current locale."),
                );
                r = Status::Warn;
            }
            entry.set_uid(file.uid);
            if !file.uname.is_empty() && entry.copy_uname_l(Some(&file.uname), sc) != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Uname cannot be converted from {cname} to current locale."),
                );
                r = Status::Warn;
            }
            entry.set_mode(file.mode);
            if entry.copy_pathname_l(file.pathname.as_deref(), sc) != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Pathname cannot be converted from {cname} to current locale."),
                );
                r = Status::Warn;
            }

            if !file.symlink.is_empty() && entry.copy_symlink_l(Some(&file.symlink), sc) != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Linkname cannot be converted from {cname} to current locale."),
                );
                r = Status::Warn;
            }
            // Set proper nlink.
            if (file.mode & AE_IFMT) == AE_IFDIR {
                entry.set_nlink((file.subdirs + 2) as u32);
            } else {
                entry.set_nlink(file.nlink);
            }
            entry.set_size(file.size as i64);
            if !file.hardlink.is_empty() {
                entry.set_hardlink(file.hardlink.as_slice());
            }
            entry.set_ino64(file.ino64);
            if file.has & HAS_DEV != 0 {
                entry.set_dev(file.dev);
            }
            if file.has & HAS_DEVMAJOR != 0 {
                entry.set_devmajor(file.devmajor);
            }
            if file.has & HAS_DEVMINOR != 0 {
                entry.set_devminor(file.devminor);
            }
            if !file.fflags_text.is_empty() {
                entry.copy_fflags_text(&file.fflags_text);
            }

            self.entry_init = true;
            self.entry_total = 0;
            self.entry_remaining = file.length;
            self.entry_size = file.size;
            self.entry_encoding = file.encoding;
            self.entry_a_sum = file.a_sum;
            self.entry_e_sum = file.e_sum;
        }
        // Read extended attributes.
        let nxattr = self.files[fi].xattr_list.len();
        let mut xi = 0usize;
        while xi < nxattr {
            let (xoffset, xencoding, xa_alg, xe_alg, xlength, xsize, xa_sum, xe_sum, xname) = {
                let x = &self.files[fi].xattr_list[xi];
                (
                    x.offset,
                    // enum zero-initialised: NONE
                    x.encoding.unwrap_or(EncType::None),
                    x.a_sum.alg,
                    x.e_sum.alg,
                    x.length,
                    x.size,
                    x.a_sum,
                    x.e_sum,
                    x.name.clone(),
                )
            };
            r = self.move_reading_point(ar, xoffset);
            if r != Status::Ok {
                break;
            }
            r = self.rd_contents_init(ar, xencoding, xa_alg, xe_alg);
            if r != Status::Ok {
                break;
            }
            let (d, _used) = match self.rd_contents(ar, xlength) {
                Ok(v) => v,
                Err(e) => {
                    r = e;
                    break;
                }
            };
            if d.len() as u64 != xsize {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Decompressed size error");
                r = Status::Fatal;
                break;
            }
            r = self.checksum_final(ar, &xa_sum.val, xa_sum.len, &xe_sum.val, xe_sum.len);
            if r != Status::Ok {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Xattr checksum error");
                r = Status::Warn;
                break;
            }
            let name = match xname {
                Some(n) => n,
                None => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Xattr name error");
                    r = Status::Warn;
                    break;
                }
            };
            entry.xattr_add_entry(&name, &d);
            xi += 1;
        }
        if r != Status::Ok {
            return r;
        }

        if self.entry_remaining > 0 {
            // Move reading point to the beginning of current file contents.
            let off = self.files[fi].offset;
            r = self.move_reading_point(ar, off);
        } else {
            r = Status::Ok;
        }
        r
    }

    /// C: xar_read_data
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_unconsumed != 0 {
            ar.read_consume(self.entry_unconsumed as i64);
            self.entry_unconsumed = 0;
        }

        let r: Status;
        'abort: {
            if self.end_of_file || self.entry_remaining == 0 {
                r = Status::Eof;
                break 'abort;
            }

            if self.entry_init {
                let enc = self.entry_encoding;
                let (aa, ea) = (self.entry_a_sum.alg, self.entry_e_sum.alg);
                let r0 = self.rd_contents_init(ar, enc, aa, ea);
                if r0 != Status::Ok {
                    self.entry_remaining = 0;
                    return r0;
                }
                self.entry_init = false;
            }

            let (d, used) = match self.rd_contents(ar, self.entry_remaining) {
                Ok(v) => v,
                Err(e) => {
                    r = e;
                    break 'abort;
                }
            };
            block.offset = self.entry_total as i64;
            self.entry_total += d.len() as u64;
            self.total += d.len() as i64;
            self.offset += used as u64;
            self.entry_remaining -= used as u64;
            self.entry_unconsumed = used;
            block.data = d;

            if self.entry_remaining == 0 {
                if self.entry_total != self.entry_size {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Decompressed size error");
                    r = Status::Fatal;
                    break 'abort;
                }
                let (a, e) = (self.entry_a_sum, self.entry_e_sum);
                let r1 = self.checksum_final(ar, &a.val, a.len, &e.val, e.len);
                if r1 != Status::Ok {
                    r = r1;
                    break 'abort;
                }
            }
            return Status::Ok;
        }
        block.data.clear();
        block.offset = self.entry_total as i64;
        r
    }

    /// C: xar_read_data_skip
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.end_of_file {
            return Status::Eof;
        }
        let bytes_skipped =
            ar.read_consume((self.entry_remaining + self.entry_unconsumed as u64) as i64);
        if bytes_skipped < 0 {
            return Status::Fatal;
        }
        self.offset += bytes_skipped as u64;
        self.entry_unconsumed = 0;
        Status::Ok
    }

    /// C: xar_cleanup
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        Status::Ok
    }
}

/// C: `archive_read_support_format_xar`
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_xar"
    );
    ar.register_format("xar", Box::new(Xar::new()))
}
