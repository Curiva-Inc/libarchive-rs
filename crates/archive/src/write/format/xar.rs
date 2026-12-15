//! xar writer.
//!
//! C: libarchive/archive_write_set_format_xar.c
//!
//! The XML table of contents is produced with `rs-xml`'s `Writer`, which models libxml2's
//! `xmlTextWriter` (the library the C file uses when it is built with `HAVE_LIBXML_XMLWRITER_H`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use rs_digest::{Digest, Md5, Sha1};
use rs_xml::{Writer, WriterError};

use crate::endian::{archive_be16enc, archive_be32enc, archive_be64enc};
use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_IFSOCK};
use crate::error::*;
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

const HEADER_MAGIC: u32 = 0x7861_7221;
const HEADER_SIZE: usize = 28;
const HEADER_VERSION: u16 = 1;

const ENOMEM: i32 = 12;
const PATH_MAX: usize = 4096;
/// `sizeof(xar->wbuff)`
const WBUFF_SIZE: usize = 1024 * 64;
/// `a->null_length`
const NULL_LENGTH: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SumAlg {
    None = 0,
    Sha1 = 1,
    Md5 = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EncType {
    None,
    Gzip,
    Bzip2,
    Lzma,
    Xz,
}

/// C: `struct chksumwork`
enum ChkWork {
    None,
    Sha1(Sha1),
    Md5(Md5),
}

/// C: `struct chksumval`
#[derive(Clone, Copy)]
struct ChkVal {
    alg: SumAlg,
    len: usize,
    val: [u8; 20],
}

impl ChkVal {
    const EMPTY: ChkVal = ChkVal {
        alg: SumAlg::None,
        len: 0,
        val: [0; 20],
    };
}

/// C: `checksum_init`
fn checksum_init(alg: SumAlg) -> (SumAlg, ChkWork) {
    let w = match alg {
        SumAlg::None => ChkWork::None,
        SumAlg::Sha1 => ChkWork::Sha1(Sha1::new()),
        SumAlg::Md5 => ChkWork::Md5(Md5::new()),
    };
    (alg, w)
}

/// A checksum context together with the algorithm it was initialised with.
struct SumWork {
    alg: SumAlg,
    w: ChkWork,
}

impl SumWork {
    fn new() -> SumWork {
        SumWork {
            alg: SumAlg::None,
            w: ChkWork::None,
        }
    }

    fn init(&mut self, alg: SumAlg) {
        let (a, w) = checksum_init(alg);
        self.alg = a;
        self.w = w;
    }

    /// C: `checksum_update`
    fn update(&mut self, data: &[u8]) {
        match &mut self.w {
            ChkWork::None => {}
            ChkWork::Sha1(c) => c.update(data),
            ChkWork::Md5(c) => c.update(data),
        }
    }

    /// C: `checksum_final`
    fn finish(&mut self) -> ChkVal {
        let mut v = ChkVal::EMPTY;
        // DEVIATION: the C finalizes a context that may already have been finalized (for a
        // hard-link entry, whose sums are never written); here that yields an empty value.
        match std::mem::replace(&mut self.w, ChkWork::None) {
            ChkWork::None => v.len = 0,
            ChkWork::Sha1(mut c) => {
                let d = c.finalize();
                v.val[..20].copy_from_slice(d.as_ref());
                v.len = 20;
            }
            ChkWork::Md5(mut c) => {
                let d = c.finalize();
                v.val[..16].copy_from_slice(d.as_ref());
                v.len = 16;
            }
        }
        v.alg = self.alg;
        v
    }
}

fn getalgsize(a: SumAlg) -> usize {
    match a {
        SumAlg::None => 0,
        SumAlg::Sha1 => 20,
        SumAlg::Md5 => 16,
    }
}

fn getalgname(a: SumAlg) -> Option<&'static str> {
    match a {
        SumAlg::None => None,
        SumAlg::Sha1 => Some("sha1"),
        SumAlg::Md5 => Some("md5"),
    }
}

/// C: `struct heap_data`
#[derive(Clone)]
struct Heap {
    id: i32,
    temp_offset: u64,
    length: u64,
    size: u64,
    compression: EncType,
    a_sum: ChkVal,
    e_sum: ChkVal,
}

impl Heap {
    fn new() -> Heap {
        Heap {
            id: 0,
            temp_offset: 0,
            length: 0,
            size: 0,
            compression: EncType::None,
            a_sum: ChkVal::EMPTY,
            e_sum: ChkVal::EMPTY,
        }
    }
}

/// C: `struct file`
struct XFile {
    id: i32,
    entry: Entry,
    /// Children by basename (the C red-black tree).
    rbtree: BTreeMap<Vec<u8>, usize>,
    chnext: Option<usize>,
    hardlink_target: Option<usize>,
    parent: Option<usize>,
    first_child: Option<usize>,
    last_child: Option<usize>,
    parentdir: Vec<u8>,
    basename: Vec<u8>,
    symlink: Vec<u8>,
    ea_idx: i32,
    xattr: Vec<Heap>,
    data: Heap,
    script: Vec<u8>,
    virt: bool,
    dir: bool,
}

/// C: `struct hardlink`
struct HardLink {
    nlink: i32,
    /// The first entry is the hard-link target.
    files: Vec<usize>,
}

/// The universal zstream (C: `struct la_zstream`'s `real_stream`).
enum Enc {
    Gzip(Box<rs_zlib::Deflater>),
    Bzip2(rs_bzip2::Compressor),
    Lzma(Box<rs_lzma::common::stream::Stream>),
}

#[derive(PartialEq, Eq)]
enum ZRet {
    Ok,
    Eof,
    Fatal,
}

/// C: `struct la_zstream`
struct Zs {
    enc: Option<Enc>,
    total_out: u64,
}

impl Zs {
    fn new() -> Zs {
        Zs {
            enc: None,
            total_out: 0,
        }
    }

    fn valid(&self) -> bool {
        self.enc.is_some()
    }

    /// C: `compression_end`
    fn end(&mut self, ar: &mut ArchiveWrite) -> Status {
        match self.enc.take() {
            None => Status::Ok,
            Some(Enc::Gzip(d)) => {
                let r = d.end();
                if r != rs_zlib::Z_OK {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Failed to clean up compressor");
                    return Status::Fatal;
                }
                Status::Ok
            }
            Some(Enc::Bzip2(_)) => Status::Ok,
            Some(Enc::Lzma(mut s)) => {
                s.end();
                Status::Ok
            }
        }
    }

    /// C: `compression_init_encoder_gzip`
    fn init_gzip(&mut self, ar: &mut ArchiveWrite, level: i32, withheader: bool) -> Status {
        if self.valid() {
            self.end(ar);
        }
        match rs_zlib::Deflater::new(
            level,
            rs_zlib::Z_DEFLATED,
            if withheader { 15 } else { -15 },
            8,
            rs_zlib::Z_DEFAULT_STRATEGY,
        ) {
            Ok(d) => {
                self.enc = Some(Enc::Gzip(Box::new(d)));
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

    /// C: `compression_init_encoder_bzip2`
    fn init_bzip2(&mut self, ar: &mut ArchiveWrite, level: i32) -> Status {
        if self.valid() {
            self.end(ar);
        }
        match rs_bzip2::Compressor::new(level, 0, 30) {
            Ok(c) => {
                self.enc = Some(Enc::Bzip2(c));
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

    fn lzma_init_result(
        &mut self,
        ar: &mut ArchiveWrite,
        r: rs_lzma::common::types::Ret,
        s: rs_lzma::common::stream::Stream,
    ) -> Status {
        use rs_lzma::common::types::Ret;
        match r {
            Ret::Ok => {
                self.enc = Some(Enc::Lzma(Box::new(s)));
                Status::Ok
            }
            Ret::MemError => {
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

    /// C: `compression_init_encoder_lzma`
    fn init_lzma(&mut self, ar: &mut ArchiveWrite, level: i32) -> Status {
        use rs_lzma::common::stream::Stream;
        use rs_lzma::common::types::LzmaOptions;
        if self.valid() {
            self.end(ar);
        }
        let mut opt = LzmaOptions::default();
        if rs_lzma::common::presets::lzma_lzma_preset(&mut opt, level as u32) {
            ar.set_error(ENOMEM, "Internal error initializing compression library");
            return Status::Fatal;
        }
        let mut s = Stream::new();
        let r = s.alone_encoder(&opt);
        self.lzma_init_result(ar, r, s)
    }

    /// C: `compression_init_encoder_xz`
    fn init_xz(&mut self, ar: &mut ArchiveWrite, level: i32) -> Status {
        use rs_lzma::common::stream::Stream;
        use rs_lzma::common::types::{
            Check, Filter, FilterOptions, LzmaOptions, LZMA_FILTER_LZMA2,
        };
        if self.valid() {
            self.end(ar);
        }
        let level = level.min(9);
        let mut opt = LzmaOptions::default();
        if rs_lzma::common::presets::lzma_lzma_preset(&mut opt, level as u32) {
            ar.set_error(ENOMEM, "Internal error initializing compression library");
            return Status::Fatal;
        }
        let filters = [Filter {
            id: LZMA_FILTER_LZMA2,
            options: FilterOptions::Lzma(opt),
        }];
        let mut s = Stream::new();
        // DEVIATION: the multi-threaded encoder (`threads` > 1) is not used; the single-threaded
        // `lzma_stream_encoder` is, which is also what the C does for `threads == 1`.
        let r = s.stream_encoder(&filters, Check::CRC64);
        self.lzma_init_result(ar, r, s)
    }

    /// C: `compression_code`: returns the status and the bytes of `input` consumed and of
    /// `output` produced.  Without a valid stream nothing is consumed and nothing is produced.
    fn code(
        &mut self,
        ar: &mut ArchiveWrite,
        input: &[u8],
        output: &mut [u8],
        finish: bool,
    ) -> (ZRet, usize, usize) {
        let (r, used, prod) = match self.enc.as_mut() {
            None => return (ZRet::Ok, 0, 0),
            Some(Enc::Gzip(d)) => {
                let (r, used, prod) = d.deflate(
                    input,
                    output,
                    if finish {
                        rs_zlib::Z_FINISH
                    } else {
                        rs_zlib::Z_NO_FLUSH
                    },
                );
                self.total_out += prod as u64;
                let z = match r {
                    rs_zlib::Z_OK => ZRet::Ok,
                    rs_zlib::Z_STREAM_END => ZRet::Eof,
                    _ => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "GZip compression failed: deflate() call returned status {}",
                                r
                            ),
                        );
                        ZRet::Fatal
                    }
                };
                (z, used, prod)
            }
            Some(Enc::Bzip2(c)) => {
                let res = c.compress(
                    input,
                    output,
                    if finish {
                        rs_bzip2::BZ_FINISH
                    } else {
                        rs_bzip2::BZ_RUN
                    },
                );
                self.total_out += res.produced as u64;
                let z = match res.status {
                    rs_bzip2::BZ_RUN_OK | rs_bzip2::BZ_FINISH_OK => ZRet::Ok,
                    rs_bzip2::BZ_STREAM_END => ZRet::Eof,
                    s => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "Bzip2 compression failed: BZ2_bzCompress() call returned status {}",
                                s
                            ),
                        );
                        ZRet::Fatal
                    }
                };
                (z, res.consumed, res.produced)
            }
            Some(Enc::Lzma(s)) => {
                use rs_lzma::common::types::{Action, Ret};
                let (r, used, prod) = s.code(
                    if finish { Action::Finish } else { Action::Run },
                    input,
                    output,
                );
                self.total_out += prod as u64;
                let z = match r {
                    Ret::Ok => ZRet::Ok,
                    Ret::StreamEnd => ZRet::Eof,
                    Ret::MemlimitError => {
                        ar.set_error(
                            ENOMEM,
                            "lzma compression error: 0 MiB would have been needed",
                        );
                        ZRet::Fatal
                    }
                    r => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "lzma compression failed: lzma_code() call returned status {}",
                                r as i32
                            ),
                        );
                        ZRet::Fatal
                    }
                };
                (z, used, prod)
            }
        };
        (r, used, prod)
    }
}

fn lossy(b: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(b)
}

/// Map a `Writer` failure to the C's `"<fn>() failed: %d"` fatal error (libxml2 returns -1).
fn xw<T>(ar: &mut ArchiveWrite, r: Result<T, WriterError>, what: &str) -> Result<T, Status> {
    match r {
        Ok(v) => Ok(v),
        Err(_) => {
            ar.set_error(ARCHIVE_ERRNO_MISC, format!("{}() failed: -1", what));
            Err(Status::Fatal)
        }
    }
}

fn x_start(ar: &mut ArchiveWrite, w: &mut Writer, name: &str) -> Result<(), Status> {
    let r = w.start_element(name);
    xw(ar, r, "xml_writer_start_element")
}

fn x_end(ar: &mut ArchiveWrite, w: &mut Writer) -> Result<(), Status> {
    let r = w.end_element();
    xw(ar, r, "xml_writer_end_element")
}

fn x_attr(ar: &mut ArchiveWrite, w: &mut Writer, k: &str, v: &str) -> Result<(), Status> {
    let r = w.write_attribute(k, v);
    xw(ar, r, "xml_writer_write_attribute")
}

fn x_attrf(ar: &mut ArchiveWrite, w: &mut Writer, k: &str, v: &str) -> Result<(), Status> {
    let r = w.write_attribute(k, v);
    xw(ar, r, "xml_writer_write_attributef")
}

/// C: `xmlwrite_string_attr`
fn xmlwrite_string_attr(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    key: &str,
    value: Option<&str>,
    attr: Option<(&str, &str)>,
) -> Result<(), Status> {
    x_start(ar, w, key)?;
    if let Some((k, v)) = attr {
        x_attr(ar, w, k, v)?;
    }
    if let Some(v) = value {
        let r = w.write_string(v);
        xw(ar, r, "xml_writer_write_string")?;
    }
    x_end(ar, w)
}

/// C: `xmlwrite_string`
fn xmlwrite_string(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    key: &str,
    value: Option<&str>,
) -> Result<(), Status> {
    let value = match value {
        None => return Ok(()),
        Some(v) => v,
    };
    x_start(ar, w, key)?;
    let r = w.write_string(value);
    xw(ar, r, "xml_writer_write_string")?;
    x_end(ar, w)
}

/// C: `xmlwrite_time`
fn xmlwrite_time(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    key: &str,
    t: i64,
    z: bool,
) -> Result<(), Status> {
    // DEVIATION: a time whose year does not fit an `int` (where the C's gmtime_r fails and
    // strftime formats an uninitialised struct) is written as the epoch.
    let tm = crate::time::gmtime(t)
        .or_else(|| crate::time::gmtime(0))
        .unwrap_or_default();
    let mut s = format!(
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year as i64 + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    );
    if z {
        s.push('Z');
    }
    xmlwrite_string(ar, w, key, Some(&s))
}

/// C: `xmlwrite_mode`
fn xmlwrite_mode(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    key: &str,
    mode: u32,
) -> Result<(), Status> {
    let ms = format!(
        "0{}{}{}",
        (b'0' + ((mode >> 6) & 7) as u8) as char,
        (b'0' + ((mode >> 3) & 7) as u8) as char,
        (b'0' + (mode & 7) as u8) as char
    );
    xmlwrite_string(ar, w, key, Some(&ms))
}

/// C: `xmlwrite_sum`
fn xmlwrite_sum(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    key: &str,
    sum: &ChkVal,
) -> Result<(), Status> {
    if sum.len > 0 {
        if let Some(algname) = getalgname(sum.alg) {
            let algsize = getalgsize(sum.alg);
            let hex = b"0123456789abcdef";
            let mut buff = String::new();
            for &b in &sum.val[..algsize] {
                buff.push(hex[(b >> 4) as usize] as char);
                buff.push(hex[(b & 0x0f) as usize] as char);
            }
            xmlwrite_string_attr(ar, w, key, Some(&buff), Some(("style", algname)))?;
        }
    }
    Ok(())
}

/// C: `xmlwrite_heap`
fn xmlwrite_heap(ar: &mut ArchiveWrite, w: &mut Writer, heap: &Heap) -> Result<(), Status> {
    xmlwrite_string(ar, w, "length", Some(&heap.length.to_string()))?;
    xmlwrite_string(ar, w, "offset", Some(&heap.temp_offset.to_string()))?;
    xmlwrite_string(ar, w, "size", Some(&heap.size.to_string()))?;
    let encname = match heap.compression {
        EncType::Gzip => "application/x-gzip",
        EncType::Bzip2 => "application/x-bzip2",
        EncType::Lzma => "application/x-lzma",
        EncType::Xz => "application/x-xz",
        EncType::None => "application/octet-stream",
    };
    xmlwrite_string_attr(ar, w, "encoding", None, Some(("style", encname)))?;
    xmlwrite_sum(ar, w, "archived-checksum", &heap.a_sum)?;
    xmlwrite_sum(ar, w, "extracted-checksum", &heap.e_sum)
}

const FLAGBSD: &[(&str, &str)] = &[
    ("sappnd", "SystemAppend"),
    ("sappend", "SystemAppend"),
    ("arch", "SystemArchived"),
    ("archived", "SystemArchived"),
    ("schg", "SystemImmutable"),
    ("schange", "SystemImmutable"),
    ("simmutable", "SystemImmutable"),
    ("nosunlnk", "SystemNoUnlink"),
    ("nosunlink", "SystemNoUnlink"),
    ("snapshot", "SystemSnapshot"),
    ("uappnd", "UserAppend"),
    ("uappend", "UserAppend"),
    ("uchg", "UserImmutable"),
    ("uchange", "UserImmutable"),
    ("uimmutable", "UserImmutable"),
    ("nodump", "UserNoDump"),
    ("noopaque", "UserOpaque"),
    ("nouunlnk", "UserNoUnlink"),
    ("nouunlink", "UserNoUnlink"),
];

const FLAGEXT2: &[(&str, &str)] = &[
    ("sappnd", "AppendOnly"),
    ("sappend", "AppendOnly"),
    ("schg", "Immutable"),
    ("schange", "Immutable"),
    ("simmutable", "Immutable"),
    ("nodump", "NoDump"),
    ("nouunlnk", "Undelete"),
    ("nouunlink", "Undelete"),
    ("btree", "BTree"),
    ("comperr", "CompError"),
    ("compress", "Compress"),
    ("noatime", "NoAtime"),
    ("compdirty", "CompDirty"),
    ("comprblk", "CompBlock"),
    ("dirsync", "DirSync"),
    ("hashidx", "HashIndexed"),
    ("imagic", "iMagic"),
    ("journal", "Journaled"),
    ("securedeletion", "SecureDeletion"),
    ("sync", "Synchronous"),
    ("notail", "NoTail"),
    ("topdir", "TopDir"),
    ("reserved", "Reserved"),
];

/// C: `make_fflags_entry`
fn make_fflags_entry(
    ar: &mut ArchiveWrite,
    w: &mut Writer,
    element: &str,
    fflags_text: &[u8],
) -> Result<(), Status> {
    let table = if element == "ext2" { FLAGEXT2 } else { FLAGBSD };
    let mut avail: Vec<&str> = Vec::new();
    for tok in fflags_text.split(|&c| c == b',') {
        // C: the name must have exactly the token's length and match it.
        if let Some(fe) = table.iter().find(|fe| fe.0.as_bytes() == tok) {
            avail.push(fe.1);
        }
    }
    if !avail.is_empty() {
        x_start(ar, w, element)?;
        for xarname in avail {
            // C: `xmlwrite_string(a, writer, avail[i]->xarname, NULL)`, which writes nothing
            // for a NULL value (so the element stays empty).
            xmlwrite_string(ar, w, xarname, None)?;
        }
        x_end(ar, w)?;
    }
    Ok(())
}

/// C: `is_u8_zstring_latin1`
fn is_u8_zstring_latin1(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() && s[i] != 0 {
        let c = s[i] as u32;
        i += 1;
        if c < 0x80 {
            continue;
        }
        if (c & 0xFC) != 0xC0 {
            return false;
        }
        let c = s.get(i).copied().unwrap_or(0) as u32;
        i += 1;
        if (c & 0xC0) != 0x80 {
            return false;
        }
    }
    true
}

/// C: `get_path_component`: the component's length (0 = none, -1 = too long).
fn get_path_component(name: &mut Vec<u8>, n: usize, fnb: &[u8]) -> i32 {
    let l = match fnb.iter().position(|&c| c == b'/') {
        None => {
            if fnb.is_empty() {
                return 0;
            }
            fnb.len()
        }
        Some(p) => p,
    };
    if l + 1 > n {
        return -1;
    }
    name.clear();
    name.extend_from_slice(&fnb[..l]);
    l as i32
}

/// `strtoul(value, &endptr, 10)` followed by the C's `errno != 0 || *endptr != '\0'` test:
/// the parsed value, or `None` when the string is not a plain unsigned decimal.
fn parse_threads(v: &str) -> Option<u64> {
    let b = v.as_bytes();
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
    let mut val: u64 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        match val
            .checked_mul(10)
            .and_then(|x| x.checked_add((b[i] - b'0') as u64))
        {
            Some(x) => val = x,
            None => overflow = true,
        }
        i += 1;
    }
    if i == ds {
        // No conversion: endptr is the start of the string.
        return if b.is_empty() { Some(0) } else { None };
    }
    if overflow || i != b.len() {
        return None;
    }
    Some(if neg { val.wrapping_neg() } else { val })
}

struct XarWriter {
    temp: Option<File>,
    temp_offset: u64,

    file_idx: i32,
    root: usize,
    cur_dirent: usize,
    cur_dirstr: Vec<u8>,
    cur_file: Option<usize>,
    bytes_remaining: u64,

    opt_toc_sumalg: SumAlg,
    opt_sumalg: SumAlg,
    opt_compression: EncType,
    opt_compression_level: i32,
    #[allow(dead_code)]
    opt_threads: u32,

    a_sumwrk: SumWork,
    e_sumwrk: SumWork,
    stream: Zs,
    /// Bytes of `wbuff` the compressor has produced (`sizeof(wbuff) - stream.avail_out`).
    out_used: usize,
    sconvs: SconvCache,
    sconv: Option<Arc<StringConv>>,
    wbuff: Vec<u8>,
    wbuff_remaining: usize,

    toc: Heap,
    /// Every `struct file`; the registered ones (`file_list`) are listed in `file_list`.
    files: Vec<XFile>,
    file_list: Vec<usize>,
    hardlinks: BTreeMap<Vec<u8>, HardLink>,
}

impl XarWriter {
    fn new() -> XarWriter {
        let mut x = XarWriter {
            temp: None,
            temp_offset: 0,
            file_idx: 0,
            root: 0,
            cur_dirent: 0,
            cur_dirstr: Vec::new(),
            cur_file: None,
            bytes_remaining: 0,
            opt_toc_sumalg: SumAlg::Sha1,
            opt_sumalg: SumAlg::Sha1,
            opt_compression: EncType::Gzip,
            opt_compression_level: 6,
            opt_threads: 1,
            a_sumwrk: SumWork::new(),
            e_sumwrk: SumWork::new(),
            stream: Zs::new(),
            out_used: 0,
            sconvs: SconvCache::new(),
            sconv: None,
            wbuff: vec![0u8; WBUFF_SIZE],
            wbuff_remaining: 0,
            toc: Heap::new(),
            files: Vec::new(),
            file_list: Vec::new(),
            hardlinks: BTreeMap::new(),
        };
        // Create the root directory.
        let root = x.file_create_virtual_dir(b"");
        x.files[root].parent = Some(root);
        x.file_register(root);
        x.root = root;
        x.cur_dirent = root;
        x
    }

    /// C: `file_new`
    fn file_new(&mut self, entry: Option<&Entry>) -> usize {
        let e = match entry {
            Some(e) => e.clone(),
            None => Entry::new(),
        };
        let dir = entry.is_some_and(|e| e.filetype() == AE_IFDIR);
        self.files.push(XFile {
            id: 0,
            entry: e,
            rbtree: BTreeMap::new(),
            chnext: None,
            hardlink_target: None,
            parent: None,
            first_child: None,
            last_child: None,
            parentdir: Vec::new(),
            basename: Vec::new(),
            symlink: Vec::new(),
            ea_idx: 0,
            xattr: Vec::new(),
            data: Heap::new(),
            script: Vec::new(),
            virt: false,
            dir,
        });
        self.files.len() - 1
    }

    /// C: `file_create_virtual_dir`
    fn file_create_virtual_dir(&mut self, pathname: &[u8]) -> usize {
        let f = self.file_new(None);
        self.files[f].entry.set_pathname(pathname);
        self.files[f].entry.set_mode(0o555 | AE_IFDIR);
        self.files[f].dir = true;
        self.files[f].virt = true;
        f
    }

    /// C: `file_register`
    fn file_register(&mut self, f: usize) {
        self.files[f].id = self.file_idx;
        self.file_idx += 1;
        self.files[f].chnext = None;
        self.file_list.push(f);
    }

    /// C: `file_add_child_tail`
    fn file_add_child_tail(&mut self, parent: usize, child: usize) -> bool {
        let key = self.files[child].basename.clone();
        if self.files[parent].rbtree.contains_key(&key) {
            return false;
        }
        self.files[parent].rbtree.insert(key, child);
        self.files[child].chnext = None;
        match self.files[parent].last_child {
            Some(l) => self.files[l].chnext = Some(child),
            None => self.files[parent].first_child = Some(child),
        }
        self.files[parent].last_child = Some(child);
        self.files[child].parent = Some(parent);
        true
    }

    /// C: `file_find_child`
    fn file_find_child(&self, parent: usize, name: &[u8]) -> Option<usize> {
        self.files[parent].rbtree.get(name).copied()
    }

    fn sconv_ref(&self) -> Option<&StringConv> {
        self.sconv.as_deref()
    }

    /// C: `file_gen_utility_names`
    fn file_gen_utility_names(&mut self, ar: &mut ArchiveWrite, f: usize) -> Status {
        let mut r = Status::Ok;
        self.files[f].parentdir.clear();
        self.files[f].basename.clear();
        self.files[f].symlink.clear();

        if self.files[f].parent == Some(f) {
            // virtual root
            return Status::Ok;
        }

        let (cr, pp) = self.files[f].entry.pathname_l(self.sconv_ref());
        let mut d: Vec<u8> = pp.map(|c| c.into_owned()).unwrap_or_default();
        if cr != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to UTF-8",
                    lossy(self.files[f].entry.pathname().unwrap_or(b""))
                ),
            );
            r = Status::Warn;
        }
        // The C operates on a NUL-terminated string.
        if let Some(z) = d.iter().position(|&c| c == 0) {
            d.truncate(z);
        }
        let ch = |d: &Vec<u8>, i: usize| d.get(i).copied().unwrap_or(0);
        let mut len = d.len();
        let mut p = 0usize;
        // Remove leading '/', '../' and './' elements
        while ch(&d, p) != 0 {
            if d[p] == b'/' {
                p += 1;
                len -= 1;
            } else if d[p] != b'.' {
                break;
            } else if ch(&d, p + 1) == b'.' && ch(&d, p + 2) == b'/' {
                p += 3;
                len -= 3;
            } else if ch(&d, p + 1) == b'/' || (ch(&d, p + 1) == b'.' && ch(&d, p + 2) == 0) {
                p += 2;
                len -= 2;
            } else if ch(&d, p + 1) == 0 {
                p += 1;
                len -= 1;
            } else {
                break;
            }
        }
        if p != 0 {
            d.drain(..p);
        }
        // Remove "/","/." and "/.." elements from tail.
        while len > 0 {
            let ll = len;
            if d[len - 1] == b'/' {
                d.truncate(len - 1);
                len -= 1;
            }
            if len > 1 && d[len - 2] == b'/' && d[len - 1] == b'.' {
                d.truncate(len - 2);
                len -= 2;
            }
            if len > 2 && d[len - 3] == b'/' && d[len - 2] == b'.' && d[len - 1] == b'.' {
                d.truncate(len - 3);
                len -= 3;
            }
            if ll == len {
                break;
            }
        }
        let mut p = 0usize;
        while ch(&d, p) != 0 {
            if d[p] == b'/' {
                if ch(&d, p + 1) == b'/' {
                    // Convert '//' --> '/'
                    d.remove(p);
                } else if ch(&d, p + 1) == b'.' && ch(&d, p + 2) == b'/' {
                    // Convert '/./' --> '/'
                    d.drain(p..p + 2);
                } else if ch(&d, p + 1) == b'.' && ch(&d, p + 2) == b'.' && ch(&d, p + 3) == b'/' {
                    // Convert 'dir/dir1/../dir2/' --> 'dir/dir2/'
                    let mut rp = p as isize - 1;
                    while rp >= 0 {
                        if d[rp as usize] == b'/' {
                            break;
                        }
                        rp -= 1;
                    }
                    if rp > 0 {
                        let rp = rp as usize;
                        let tail: Vec<u8> = d[p + 3..].to_vec();
                        d.truncate(rp);
                        d.extend_from_slice(&tail);
                        p = rp;
                    } else {
                        let tail: Vec<u8> = d[(p + 4).min(d.len())..].to_vec();
                        d = tail;
                        p = 0;
                    }
                } else {
                    p += 1;
                }
            } else {
                p += 1;
            }
        }
        let len = d.len();
        let _ = len;

        if self.files[f].entry.filetype() == AE_IFLNK {
            // Convert symlink name too.
            let (sr, sp) = self.files[f].entry.symlink_l(self.sconv_ref());
            let mut s: Vec<u8> = sp.map(|c| c.into_owned()).unwrap_or_default();
            if sr != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate symlink '{}' to UTF-8",
                        lossy(self.files[f].entry.symlink().unwrap_or(b""))
                    ),
                );
                r = Status::Warn;
            }
            if let Some(z) = s.iter().position(|&c| c == 0) {
                s.truncate(z);
            }
            self.files[f].symlink = s;
        }
        // Find out the position which points the last position of path separator('/').
        match d.iter().rposition(|&c| c == b'/') {
            None => {
                // The pathname doesn't have a parent directory.
                self.files[f].basename = d;
                self.files[f].parentdir = Vec::new();
            }
            Some(slash) => {
                self.files[f].basename = d[slash + 1..].to_vec();
                d.truncate(slash);
                self.files[f].parentdir = d;
            }
        }
        r
    }

    /// C: `file_tree`. Returns the status and the file to use afterwards (`*filepp`).
    fn file_tree(&mut self, ar: &mut ArchiveWrite, file: usize) -> (Status, Option<usize>) {
        const NAME_MAX_PLUS_1: usize = 256;
        let mut name: Vec<u8> = Vec::new();
        let mut dent = self.root;
        let parentdir = self.files[file].parentdir.clone();
        let fnb: &[u8] = &parentdir;
        let mut fnpos = 0usize;

        // If the path of the parent directory of `file' entry is the same as the path of
        // `cur_dirent', add isoent to `cur_dirent'.
        if self.cur_dirstr.len() == parentdir.len() && self.cur_dirstr == parentdir {
            let cd = self.cur_dirent;
            if !self.file_add_child_tail(cd, file) {
                let bn = self.files[file].basename.clone();
                let n = self.file_find_child(cd, &bn);
                return self.same_entry(ar, file, n);
            }
            return (Status::Ok, Some(file));
        }

        let mut l: i32;
        let mut found: Option<usize>;
        loop {
            l = get_path_component(&mut name, NAME_MAX_PLUS_1, &fnb[fnpos..]);
            if l == 0 {
                found = None;
                break;
            }
            if l < 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                return (Status::Fatal, None);
            }
            found = self.file_find_child(dent, &name);
            if found.is_none() || fnpos >= fnb.len() {
                break;
            }
            let n = found.unwrap();
            // Find next subdirectory.
            if !self.files[n].dir {
                // NOT Directory!
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "`{}' is not directory, we cannot insert `{}' ",
                        lossy(self.files[n].entry.pathname().unwrap_or(b"")),
                        lossy(self.files[file].entry.pathname().unwrap_or(b""))
                    ),
                );
                return (Status::Failed, None);
            }
            fnpos += l as usize;
            if fnb.get(fnpos) == Some(&b'/') {
                fnpos += 1;
            }
            dent = n;
        }
        let np = found;
        if np.is_none() {
            // Create virtual parent directories.
            while fnpos < fnb.len() {
                let mut asv: Vec<u8> = fnb[..fnpos + l as usize].to_vec();
                if asv.last() == Some(&b'/') {
                    asv.pop();
                }
                let vp = self.file_create_virtual_dir(&asv);
                if self.file_gen_utility_names(ar, vp) <= Status::Failed {
                    return (Status::Fatal, None);
                }
                self.file_add_child_tail(dent, vp);
                self.file_register(vp);

                fnpos += l as usize;
                if fnb.get(fnpos) == Some(&b'/') {
                    fnpos += 1;
                }
                l = get_path_component(&mut name, NAME_MAX_PLUS_1, &fnb[fnpos.min(fnb.len())..]);
                if l < 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                    return (Status::Fatal, None);
                }
                dent = vp;
            }

            // Found out the parent directory where isoent can be inserted.
            self.cur_dirent = dent;
            let dp = self.files[dent].parentdir.clone();
            let bn = self.files[dent].basename.clone();
            let mut cd: Vec<u8> = Vec::new();
            if dp.len() + bn.len() != 0 {
                if !dp.is_empty() {
                    cd.extend_from_slice(&dp);
                    cd.push(b'/');
                }
                cd.extend_from_slice(&bn);
            }
            self.cur_dirstr = cd;

            if !self.file_add_child_tail(dent, file) {
                let bn = self.files[file].basename.clone();
                let n = self.file_find_child(dent, &bn);
                return self.same_entry(ar, file, n);
            }
            return (Status::Ok, Some(file));
        }
        self.same_entry(ar, file, np)
    }

    /// C: `file_tree`, label `same_entry`.
    fn same_entry(
        &mut self,
        ar: &mut ArchiveWrite,
        file: usize,
        np: Option<usize>,
    ) -> (Status, Option<usize>) {
        let np = match np {
            Some(n) => n,
            None => return (Status::Fatal, None),
        };
        // We have already has the entry the filename of which is the same.
        if self.files[np].entry.filetype() != self.files[file].entry.filetype() {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Found duplicate entries `{}' and its file type is different",
                    lossy(self.files[np].entry.pathname().unwrap_or(b""))
                ),
            );
            return (Status::Failed, None);
        }
        // Swap files.
        let newent = std::mem::replace(&mut self.files[file].entry, Entry::new());
        self.files[np].entry = newent;
        self.files[np].virt = false;
        (Status::Ok, Some(np))
    }

    /// C: `file_register_hardlink`
    fn file_register_hardlink(&mut self, f: usize) -> Status {
        self.files[f].entry.set_nlink(1);
        let hl_name: Option<Vec<u8>> = self.files[f].entry.hardlink().map(|b| b.to_vec());
        match hl_name {
            None => {
                // This `file` is a hardlink target.
                let key = self.files[f].entry.pathname().unwrap_or(b"").to_vec();
                // A second target with the same name is not inserted (the C leaks it).
                self.hardlinks.entry(key).or_insert(HardLink {
                    nlink: 1,
                    files: vec![f],
                });
            }
            Some(name) => {
                if let Some(hl) = self.hardlinks.get_mut(&name) {
                    // Insert `file` entry into the tail.
                    hl.files.push(f);
                    hl.nlink += 1;
                }
                self.files[f].entry.unset_size();
            }
        }
        Status::Ok
    }

    /// C: `file_connect_hardlink_files`
    fn file_connect_hardlink_files(&mut self) {
        let keys: Vec<Vec<u8>> = self.hardlinks.keys().cloned().collect();
        for k in keys {
            let (nlink, files) = {
                let hl = &self.hardlinks[&k];
                (hl.nlink, hl.files.clone())
            };
            // The first entry must be a hardlink target.
            let target = files[0];
            self.files[target].entry.set_nlink(nlink as u32);
            if nlink > 1 {
                // It means this file is a hardlink target itself.
                self.files[target].hardlink_target = Some(target);
            }
            for &nf in &files[1..] {
                self.files[nf].hardlink_target = Some(target);
                self.files[nf].entry.set_nlink(nlink as u32);
            }
        }
    }

    /// C: `write_to_temp`
    fn write_to_temp(&mut self, ar: &mut ArchiveWrite, off: usize, s: usize) -> Status {
        write_temp(
            ar,
            &mut self.temp,
            &mut self.temp_offset,
            &self.wbuff[off..off + s],
        )
    }

    /// C: `xar_compression_init_encoder`
    fn xar_compression_init_encoder(&mut self, ar: &mut ArchiveWrite) -> Status {
        let level = self.opt_compression_level;
        let r = match self.opt_compression {
            EncType::Gzip => self.stream.init_gzip(ar, level, true),
            EncType::Bzip2 => self.stream.init_bzip2(ar, level),
            EncType::Lzma => self.stream.init_lzma(ar, level),
            EncType::Xz => self.stream.init_xz(ar, level),
            EncType::None => Status::Ok,
        };
        if r == Status::Ok {
            self.out_used = 0;
            self.stream.total_out = 0;
        }
        r
    }

    /// C: `save_xattrs`
    fn save_xattrs(&mut self, ar: &mut ArchiveWrite, f: usize) -> Status {
        // C iterates `file->entry` itself; `Entry::clone` reverses the xattr list, so do not clone.
        let ent = &mut self.files[f].entry;
        let count = ent.xattr_reset();
        if count == 0 {
            return Status::Ok;
        }
        let mut attrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for _ in 0..count {
            match ent.xattr_next() {
                Some((n, v)) => attrs.push((n.to_vec(), v.to_vec())),
                None => attrs.push((Vec::new(), Vec::new())),
            }
        }
        for (_name, value) in attrs {
            let sumalg = self.opt_sumalg;
            self.a_sumwrk.init(sumalg);
            self.e_sumwrk.init(sumalg);

            let mut heap = Heap::new();
            heap.id = self.files[f].ea_idx;
            self.files[f].ea_idx += 1;
            heap.temp_offset = self.temp_offset;
            heap.size = value.len() as u64; // save a extracted size
            heap.compression = self.opt_compression;
            // Get a extracted sumcheck value.
            self.e_sumwrk.update(&value);
            heap.e_sum = self.e_sumwrk.finish();

            // Not compression to xattr is simple way.
            if heap.compression == EncType::None {
                self.a_sumwrk.update(&value);
                heap.a_sum = self.a_sumwrk.finish();
                if write_temp(ar, &mut self.temp, &mut self.temp_offset, &value) != Status::Ok {
                    return Status::Fatal;
                }
                heap.length = value.len() as u64;
                self.files[f].xattr.push(heap);
                continue;
            }

            // Init compression library.
            if self.xar_compression_init_encoder(ar) != Status::Ok {
                return Status::Fatal;
            }

            let mut in_pos = 0usize;
            loop {
                let (r, used, prod) =
                    self.stream
                        .code(ar, &value[in_pos..], &mut self.wbuff[self.out_used..], true);
                in_pos += used;
                self.out_used += prod;
                if r == ZRet::Fatal {
                    return Status::Fatal;
                }
                let size = self.out_used;
                self.a_sumwrk.update(&self.wbuff[..size]);
                if self.write_to_temp(ar, 0, size) != Status::Ok {
                    return Status::Fatal;
                }
                if r == ZRet::Ok {
                    self.out_used = 0;
                } else {
                    heap.a_sum = self.a_sumwrk.finish();
                    heap.length = self.stream.total_out;
                    self.files[f].xattr.push(heap);
                    break;
                }
            }
            // Clean up compression library.
            if self.stream.end(ar) != Status::Ok {
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    /// C: `xar_write_data`'s core (returns the bytes accepted, or a negative status).
    fn do_write_data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let mut s = buff.len();
        if s as u64 > self.bytes_remaining {
            s = self.bytes_remaining as usize;
        }
        let cur = match self.cur_file {
            Some(c) if s != 0 => c,
            _ => return 0,
        };
        let buff = &buff[..s];
        let size: usize;
        let rsize: usize;
        if self.files[cur].data.compression == EncType::None {
            self.e_sumwrk.update(buff);
            self.a_sumwrk.update(buff);
            size = s;
            rsize = s;
        } else {
            let finish = self.bytes_remaining <= s as u64;
            let mut in_pos = 0usize;
            // Compress file data.
            loop {
                let (r, used, prod) = self.stream.code(
                    ar,
                    &buff[in_pos..],
                    &mut self.wbuff[self.out_used..],
                    finish,
                );
                in_pos += used;
                self.out_used += prod;
                if r == ZRet::Fatal {
                    return Status::Fatal.code() as isize;
                }
                if self.out_used == WBUFF_SIZE || finish {
                    let sz = self.out_used;
                    self.a_sumwrk.update(&self.wbuff[..sz]);
                    self.files[cur].data.length += sz as u64;
                    if self.write_to_temp(ar, 0, sz) != Status::Ok {
                        return Status::Fatal.code() as isize;
                    }
                    if r == ZRet::Ok {
                        // Output buffer was full
                        self.out_used = 0;
                    } else {
                        // ARCHIVE_EOF - We are done
                        break;
                    }
                } else {
                    // Compressor wants more input
                    break;
                }
            }
            rsize = in_pos;
            size = 0;
            self.e_sumwrk.update(&buff[..rsize]);
        }
        if self.bytes_remaining == self.files[cur].entry.size() as u64 {
            // Get the path of a shell script if so.
            self.files[cur].script.clear();
            if rsize > 2 && buff[0] == b'#' && buff[1] == b'!' {
                let mut off = 2;
                if buff[off] == b' ' {
                    off += 1;
                }
                let end = if rsize - off > PATH_MAX {
                    off + PATH_MAX
                } else {
                    rsize
                };
                let mut i = off;
                while i < end && !matches!(buff[i], 0 | b'\n' | b'\r' | b' ' | b'\t') {
                    i += 1;
                }
                self.files[cur].script = buff[off..i].to_vec();
            }
        }

        if self.files[cur].data.compression == EncType::None {
            if write_temp(ar, &mut self.temp, &mut self.temp_offset, &buff[..size]) != Status::Ok {
                return Status::Fatal.code() as isize;
            }
            self.files[cur].data.length += size as u64;
        }
        self.bytes_remaining -= rsize as u64;

        rsize as isize
    }

    /// C: `make_file_entry`; `Ok(r2)` or a fatal status.
    fn make_file_entry(
        &mut self,
        ar: &mut ArchiveWrite,
        w: &mut Writer,
        f: usize,
    ) -> Result<Status, Status> {
        let mut r2 = Status::Ok;
        let mut ent = self.files[f].entry.clone();
        let basename = self.files[f].basename.clone();

        // Make a file name entry, "<name>".
        if !is_u8_zstring_latin1(&basename) {
            x_start(ar, w, "name")?;
            x_attr(ar, w, "enctype", "base64")?;
            let r = w.write_base64(&basename, 0, basename.len());
            xw(ar, r, "xml_writer_write_base64")?;
            x_end(ar, w)?;
        } else {
            xmlwrite_string(ar, w, "name", Some(&lossy(&basename)))?;
        }

        // Make a file type entry, "<type>".
        let mut filelink: Option<&str> = None;
        let mut linkto = String::new();
        let filetype = match ent.filetype() {
            AE_IFDIR => "directory",
            AE_IFLNK => "symlink",
            AE_IFCHR => "character special",
            AE_IFBLK => "block special",
            AE_IFSOCK => "socket",
            AE_IFIFO => "fifo",
            _ => match self.files[f].hardlink_target {
                Some(t) => {
                    filelink = Some("link");
                    if t == f {
                        linkto.push_str("original");
                    } else {
                        linkto = self.files[t].id.to_string();
                    }
                    "hardlink"
                }
                None => "file",
            },
        };
        xmlwrite_string_attr(
            ar,
            w,
            "type",
            Some(filetype),
            filelink.map(|k| (k, linkto.as_str())),
        )?;

        // On a virtual directory, we record "name" and "type" only.
        if self.files[f].virt {
            return Ok(Status::Ok);
        }

        match ent.filetype() {
            AE_IFLNK => {
                // We always record that a attribute "type" is "broken".
                let sl = self.files[f].symlink.clone();
                xmlwrite_string_attr(ar, w, "link", Some(&lossy(&sl)), Some(("type", "broken")))?;
            }
            AE_IFCHR | AE_IFBLK => {
                x_start(ar, w, "device")?;
                xmlwrite_string(ar, w, "major", Some(&(ent.rdevmajor() as i32).to_string()))?;
                xmlwrite_string(ar, w, "minor", Some(&(ent.rdevminor() as i32).to_string()))?;
                x_end(ar, w)?;
            }
            _ => {}
        }

        // Make a inode entry, "<inode>".
        xmlwrite_string(ar, w, "inode", Some(&ent.ino64().to_string()))?;
        if ent.dev() != 0 {
            xmlwrite_string(ar, w, "deviceno", Some(&(ent.dev() as i32).to_string()))?;
        }

        // Make a file mode entry, "<mode>".
        xmlwrite_mode(ar, w, "mode", ent.mode())?;

        // Make a user entry, "<uid>" and "<user>.
        xmlwrite_string(ar, w, "uid", Some(&ent.uid().to_string()))?;
        let (r, p) = ent.uname_l(self.sconv_ref());
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate uname '{}' to UTF-8",
                    lossy(ent.uname().unwrap_or(b""))
                ),
            );
            r2 = Status::Warn;
        }
        if let Some(p) = p {
            if !p.is_empty() {
                xmlwrite_string(ar, w, "user", Some(&lossy(&p)))?;
            }
        }

        // Make a group entry, "<gid>" and "<group>.
        xmlwrite_string(ar, w, "gid", Some(&ent.gid().to_string()))?;
        let (r, p) = ent.gname_l(self.sconv_ref());
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate gname '{}' to UTF-8",
                    lossy(ent.gname().unwrap_or(b""))
                ),
            );
            r2 = Status::Warn;
        }
        if let Some(p) = p {
            if !p.is_empty() {
                xmlwrite_string(ar, w, "group", Some(&lossy(&p)))?;
            }
        }

        // Make a ctime entry, "<ctime>".
        if ent.ctime_is_set() {
            xmlwrite_time(ar, w, "ctime", ent.ctime(), true)?;
        }
        // Make a mtime entry, "<mtime>".
        if ent.mtime_is_set() {
            xmlwrite_time(ar, w, "mtime", ent.mtime(), true)?;
        }
        // Make a atime entry, "<atime>".
        if ent.atime_is_set() {
            xmlwrite_time(ar, w, "atime", ent.atime(), true)?;
        }

        // Make fflags entries, "<flags>" and "<ext2>".
        if let Some(fflags) = ent.fflags_text().map(|b| b.to_vec()) {
            make_fflags_entry(ar, w, "flags", &fflags)?;
            make_fflags_entry(ar, w, "ext2", &fflags)?;
        }

        // Make extended attribute entries, "<ea>".
        // The names come from `file->entry` itself (the clone `ent` has the reversed xattr order).
        self.files[f].entry.xattr_reset();
        let mut names: Vec<Option<Vec<u8>>> = Vec::new();
        for _ in 0..self.files[f].xattr.len() {
            let fe = &mut self.files[f].entry;
            names.push(fe.xattr_next().map(|(n, _)| n.to_vec()));
        }
        let heaps = self.files[f].xattr.clone();
        for (heap, name) in heaps.iter().zip(names) {
            x_start(ar, w, "ea")?;
            x_attrf(ar, w, "id", &heap.id.to_string())?;
            xmlwrite_heap(ar, w, heap)?;
            xmlwrite_string(ar, w, "name", name.as_deref().map(lossy).as_deref())?;
            x_end(ar, w)?;
        }

        // Make a file data entry, "<data>".
        if self.files[f].data.length > 0 {
            x_start(ar, w, "data")?;
            xmlwrite_heap(ar, w, &self.files[f].data)?;
            x_end(ar, w)?;
        }

        if !self.files[f].script.is_empty() {
            x_start(ar, w, "content")?;
            let sc = self.files[f].script.clone();
            xmlwrite_string(ar, w, "interpreter", Some(&lossy(&sc)))?;
            xmlwrite_string(ar, w, "type", Some("script"))?;
            x_end(ar, w)?;
        }

        Ok(r2)
    }

    /// C: `make_toc`
    fn make_toc(&mut self, ar: &mut ArchiveWrite) -> Status {
        match self.make_toc_inner(ar) {
            Ok(()) => Status::Ok,
            Err(s) => s,
        }
    }

    fn start_file_element(
        &mut self,
        ar: &mut ArchiveWrite,
        w: &mut Writer,
        np: usize,
    ) -> Result<(), Status> {
        x_start(ar, w, "file")?;
        x_attrf(ar, w, "id", &self.files[np].id.to_string())
    }

    fn make_toc_inner(&mut self, ar: &mut ArchiveWrite) -> Result<(), Status> {
        // C: every failure path `goto exit_toc` with `ret = ARCHIVE_FATAL`.
        let mut w = Writer::new();
        let r = w.start_document(Some("1.0"), Some("UTF-8"), None);
        xw(ar, r, "xml_writer_start_document")?;
        let r = w.set_indent(4);
        xw(ar, r, "xml_writer_start_document")?;

        // Start recording TOC
        x_start(ar, &mut w, "xar")?;
        x_start(ar, &mut w, "toc")?;

        // Record the creation time of the archive file.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        xmlwrite_time(ar, &mut w, "creation-time", now, false)?;

        // Record the checksum value of TOC
        let algsize = getalgsize(self.opt_toc_sumalg);
        if algsize != 0 {
            x_start(ar, &mut w, "checksum")?;
            x_attr(
                ar,
                &mut w,
                "style",
                getalgname(self.opt_toc_sumalg).unwrap_or(""),
            )?;
            // Record the offset of the value of checksum of TOC
            xmlwrite_string(ar, &mut w, "offset", Some("0"))?;
            // Record the size of the value of checksum of TOC
            xmlwrite_string(ar, &mut w, "size", Some(&algsize.to_string()))?;
            x_end(ar, &mut w)?;
        }

        let mut np = self.root;
        loop {
            if Some(np) != self.files[np].parent {
                let r = self.make_file_entry(ar, &mut w, np)?;
                if r != Status::Ok {
                    return Err(Status::Fatal);
                }
            }

            if self.files[np].dir && self.files[np].first_child.is_some() {
                // Enter to sub directories.
                np = self.files[np].first_child.unwrap();
                self.start_file_element(ar, &mut w, np)?;
                continue;
            }
            while Some(np) != self.files[np].parent {
                x_end(ar, &mut w)?;
                match self.files[np].chnext {
                    None => {
                        // Return to the parent directory.
                        np = self.files[np].parent.unwrap_or(np);
                    }
                    Some(n) => {
                        np = n;
                        self.start_file_element(ar, &mut w, np)?;
                        break;
                    }
                }
            }
            if Some(np) == self.files[np].parent {
                break;
            }
        }

        let r = w.end_document();
        xw(ar, r, "xml_writer_end_document")?;
        let content: Vec<u8> = w.as_bytes().to_vec();
        let used = content.len();

        // Compress the TOC and calculate the sum of the TOC.
        self.toc.temp_offset = self.temp_offset;
        self.toc.size = used as u64;
        let alg = self.opt_toc_sumalg;
        self.a_sumwrk.init(alg);

        if self.stream.init_gzip(ar, 6, true) != Status::Ok {
            return Err(Status::Fatal);
        }
        self.out_used = 0;
        self.stream.total_out = 0;
        let mut in_pos = 0usize;
        loop {
            let (r, usedn, prod) = self.stream.code(
                ar,
                &content[in_pos..],
                &mut self.wbuff[self.out_used..],
                true,
            );
            in_pos += usedn;
            self.out_used += prod;
            if r == ZRet::Fatal {
                return Err(Status::Fatal);
            }
            let size = self.out_used;
            self.a_sumwrk.update(&self.wbuff[..size]);
            if self.write_to_temp(ar, 0, size) != Status::Ok {
                return Err(Status::Fatal);
            }
            if r == ZRet::Eof {
                break;
            }
            self.out_used = 0;
        }
        if self.stream.end(ar) != Status::Ok {
            return Err(Status::Fatal);
        }
        self.toc.length = self.stream.total_out;
        self.toc.compression = EncType::Gzip;
        self.toc.a_sum = self.a_sumwrk.finish();
        Ok(())
    }

    /// C: `flush_wbuff`
    fn flush_wbuff(&mut self, ar: &mut ArchiveWrite) -> Status {
        let s = WBUFF_SIZE - self.wbuff_remaining;
        let r = ar.write_output(&self.wbuff[..s]);
        if r != Status::Ok {
            return r;
        }
        self.wbuff_remaining = WBUFF_SIZE;
        r
    }

    /// C: `copy_out`
    fn copy_out(&mut self, ar: &mut ArchiveWrite, offset: u64, mut length: u64) -> Status {
        let seek_ok = match self.temp.as_mut() {
            Some(f) => f
                .seek(SeekFrom::Start(offset))
                .map_err(|e| e.raw_os_error().unwrap_or(0)),
            None => Err(0),
        };
        if let Err(errno) = seek_ok {
            ar.set_error(errno, "lseek failed");
            return Status::Fatal;
        }
        while length != 0 {
            let rsize = if length > self.wbuff_remaining as u64 {
                self.wbuff_remaining
            } else {
                length as usize
            };
            let pos = WBUFF_SIZE - self.wbuff_remaining;
            let rs = match self.temp.as_mut() {
                Some(f) => f.read(&mut self.wbuff[pos..pos + rsize]),
                None => Ok(0),
            };
            let rs = match rs {
                Err(e) => {
                    ar.set_error(
                        e.raw_os_error().unwrap_or(0),
                        "Can't read temporary file(-1)",
                    );
                    return Status::Fatal;
                }
                Ok(n) => n,
            };
            if rs == 0 {
                ar.set_error(0, "Truncated xar archive");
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
}

/// C: `write_to_temp`
fn write_temp(ar: &mut ArchiveWrite, temp: &mut Option<File>, off: &mut u64, buf: &[u8]) -> Status {
    let mut p = buf;
    while !p.is_empty() {
        let ws = match temp.as_mut() {
            Some(f) => f.write(p),
            None => Err(std::io::Error::from_raw_os_error(9)),
        };
        match ws {
            Err(e) => {
                ar.set_error(e.raw_os_error().unwrap_or(0), "write function failed");
                return Status::Fatal;
            }
            Ok(n) => {
                p = &p[n..];
                *off += n as u64;
            }
        }
    }
    Status::Ok
}

impl FormatWriter for XarWriter {
    /// C: xar_options
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        if key == "checksum" {
            match value {
                None | Some("none") => self.opt_sumalg = SumAlg::None,
                Some("sha1") => self.opt_sumalg = SumAlg::Sha1,
                Some("md5") => self.opt_sumalg = SumAlg::Md5,
                Some(v) => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Unknown checksum name: `{}'", v),
                    );
                    return Some(Status::Failed);
                }
            }
            return Some(Status::Ok);
        }
        if key == "compression" {
            match value {
                None | Some("none") => self.opt_compression = EncType::None,
                Some("gzip") => self.opt_compression = EncType::Gzip,
                Some("bzip2") => self.opt_compression = EncType::Bzip2,
                Some("lzma") => self.opt_compression = EncType::Lzma,
                Some("xz") => self.opt_compression = EncType::Xz,
                Some(v) => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Unknown compression name: `{}'", v),
                    );
                    return Some(Status::Failed);
                }
            }
            return Some(Status::Ok);
        }
        if key == "compression-level" {
            match value.map(|v| v.as_bytes()) {
                Some(b) if b.len() == 1 && b[0].is_ascii_digit() => {
                    self.opt_compression_level = (b[0] - b'0') as i32;
                    return Some(Status::Ok);
                }
                _ => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Illegal value `{}'", value.unwrap_or("(null)")),
                    );
                    return Some(Status::Failed);
                }
            }
        }
        if key == "toc-checksum" {
            match value {
                None | Some("none") => self.opt_toc_sumalg = SumAlg::None,
                Some("sha1") => self.opt_toc_sumalg = SumAlg::Sha1,
                Some("md5") => self.opt_toc_sumalg = SumAlg::Md5,
                Some(v) => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Unknown checksum name: `{}'", v),
                    );
                    return Some(Status::Failed);
                }
            }
            return Some(Status::Ok);
        }
        if key == "threads" {
            let v = match value {
                None => return Some(Status::Failed),
                Some(v) => v,
            };
            match parse_threads(v) {
                None => {
                    self.opt_threads = 1;
                    ar.set_error(ARCHIVE_ERRNO_MISC, format!("Illegal value `{}'", v));
                    return Some(Status::Failed);
                }
                Some(n) => {
                    self.opt_threads = n as i32 as u32;
                    if self.opt_threads == 0 {
                        // DEVIATION: no multi-threaded lzma here (`lzma_cputhreads`).
                        self.opt_threads = 1;
                    }
                }
            }
        }

        // Note: The "warn" return is just to inform the options supervisor that we didn't
        // handle it. It will generate a suitable error if no one used this option.
        Some(Status::Warn)
    }

    /// C: xar_write_header
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.cur_file = None;
        self.bytes_remaining = 0;

        if self.sconv.is_none() {
            match self.sconvs.to_charset("UTF-8", true) {
                Ok(sc) => self.sconv = Some(sc),
                Err(e) => {
                    ar.set_error(e.errno, e.message);
                    return Status::Fatal;
                }
            }
        }

        let file = self.file_new(Some(entry));
        let r2 = self.file_gen_utility_names(ar, file);
        if r2 < Status::Warn {
            return r2;
        }

        // Ignore a path which looks like the top of directory name since we have already made
        // the root directory of an Xar archive.
        if self.files[file].parentdir.is_empty() && self.files[file].basename.is_empty() {
            return r2;
        }

        // Add entry into tree
        let (r, nf) = self.file_tree(ar, file);
        if r != Status::Ok {
            return r;
        }
        let file = match nf {
            Some(f) => f,
            None => return Status::Fatal,
        };
        // C: "if (file->entry != file_entry) return (r2)": the tree always installs the new
        // entry, so that never happens.
        if self.files[file].id == 0 {
            self.file_register(file);
        }

        // A virtual file, which is a directory, does not have any contents and we won't store
        // it into a archive file other than its name.
        if self.files[file].virt {
            return r2;
        }

        // Prepare to save the contents of the file.
        if self.temp.is_none() {
            self.temp_offset = 0;
            match crate::util::archive_mktemp(None) {
                Ok(f) => self.temp = Some(f),
                Err(e) => {
                    ar.set_error(
                        e.raw_os_error().unwrap_or(0),
                        "Couldn't create temporary file",
                    );
                    return Status::Fatal;
                }
            }
            let algsize = getalgsize(self.opt_toc_sumalg);
            if algsize > 0 {
                let sk = self
                    .temp
                    .as_mut()
                    .unwrap()
                    .seek(SeekFrom::Start(algsize as u64));
                if let Err(e) = sk {
                    ar.set_error(e.raw_os_error().unwrap_or(0), "lseek failed");
                    return Status::Fatal;
                }
                self.temp_offset = algsize as u64;
            }
        }

        if self.files[file].entry.hardlink().is_none() && self.save_xattrs(ar, file) != Status::Ok {
            return Status::Fatal;
        }

        // Non regular files contents are unneeded to be saved to a temporary file.
        if self.files[file].entry.filetype() != AE_IFREG {
            return r2;
        }

        // Set the current file to cur_file to read its contents.
        self.cur_file = Some(file);

        if self.files[file].entry.nlink() > 1 {
            let r = self.file_register_hardlink(file);
            if r != Status::Ok {
                return r;
            }
            if self.files[file].entry.hardlink().is_some() {
                self.files[file].entry.unset_size();
                return r2;
            }
        }

        // Save a offset of current file in temporary file.
        let size = self.files[file].entry.size();
        self.files[file].data.temp_offset = self.temp_offset;
        self.files[file].data.size = size as u64;
        self.files[file].data.compression = self.opt_compression;
        self.bytes_remaining = size as u64;
        let alg = self.opt_sumalg;
        self.a_sumwrk.init(alg);
        self.e_sumwrk.init(alg);
        let r = self.xar_compression_init_encoder(ar);
        if r != Status::Ok {
            r
        } else {
            r2
        }
    }

    /// C: xar_write_data
    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.do_write_data(ar, data)
    }

    /// C: xar_finish_entry
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let file = match self.cur_file {
            None => return Status::Ok,
            Some(f) => f,
        };
        let nulls = [0u8; NULL_LENGTH];
        while self.bytes_remaining > 0 {
            let mut s = self.bytes_remaining as usize;
            if s > NULL_LENGTH {
                s = NULL_LENGTH;
            }
            let w = self.do_write_data(ar, &nulls[..s]);
            // DEVIATION: the C also does `bytes_remaining -= w` here, on top of the decrement
            // `xar_write_data` already made; that underflows the unsigned counter (and then
            // loops for ~2^64 bytes) unless the remainder is a multiple of 2 * 1024.  The
            // counter is only decremented once.
            if w <= 0 {
                return Status::from_code(w as i32);
            }
        }
        self.files[file].data.e_sum = self.e_sumwrk.finish();
        self.files[file].data.a_sum = self.a_sumwrk.finish();
        self.cur_file = None;

        Status::Ok
    }

    /// C: xar_close
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        // Empty!
        if self.files[self.root].first_child.is_none() {
            return Status::Ok;
        }

        // Save the length of all file extended attributes and contents.
        let length = self.temp_offset;

        // Connect hardlinked files
        self.file_connect_hardlink_files();

        // Make the TOC
        let r = self.make_toc(ar);
        if r != Status::Ok {
            return r;
        }
        // Make the xar header on wbuff(write buffer).
        self.wbuff_remaining = WBUFF_SIZE;
        archive_be32enc(&mut self.wbuff[0..], HEADER_MAGIC);
        archive_be16enc(&mut self.wbuff[4..], HEADER_SIZE as u16);
        archive_be16enc(&mut self.wbuff[6..], HEADER_VERSION);
        archive_be64enc(&mut self.wbuff[8..], self.toc.length);
        archive_be64enc(&mut self.wbuff[16..], self.toc.size);
        archive_be32enc(&mut self.wbuff[24..], self.toc.a_sum.alg as u32);
        self.wbuff_remaining -= HEADER_SIZE;

        // Write the TOC
        let r = self.copy_out(ar, self.toc.temp_offset, self.toc.length);
        if r != Status::Ok {
            return r;
        }

        // Write the checksum value of the TOC.
        if self.toc.a_sum.len != 0 {
            if self.wbuff_remaining < self.toc.a_sum.len {
                let r = self.flush_wbuff(ar);
                if r != Status::Ok {
                    return r;
                }
            }
            let pos = WBUFF_SIZE - self.wbuff_remaining;
            let n = self.toc.a_sum.len;
            let val = self.toc.a_sum.val;
            self.wbuff[pos..pos + n].copy_from_slice(&val[..n]);
            self.wbuff_remaining -= n;
        }

        // Write all file extended attributes and contents.
        let r = self.copy_out(ar, self.toc.a_sum.len as u64, length);
        if r != Status::Ok {
            return r;
        }
        self.flush_wbuff(ar)
    }

    /// C: xar_free
    fn free(&mut self, ar: &mut ArchiveWrite) -> Status {
        // Close the temporary file.
        self.temp = None;
        self.stream.end(ar);
        Status::Ok
    }
}

/// C: `archive_write_set_format_xar`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_xar"
    );

    ar.install_format(
        FormatInfo {
            name: "xar",
            format: ARCHIVE_FORMAT_XAR,
            format_name: "xar",
        },
        Box::new(XarWriter::new()),
    );
    Status::Ok
}
