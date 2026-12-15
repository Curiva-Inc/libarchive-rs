//! mtree specification reader.
//!
//! C: libarchive/archive_read_support_format_mtree.c (+ archive_pack_dev.c for `device=` specs)

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

use crate::entry::link_resolver::LinkResolver;
use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
    ARCHIVE_ENTRY_DIGEST_MD5, ARCHIVE_ENTRY_DIGEST_RMD160, ARCHIVE_ENTRY_DIGEST_SHA1,
    ARCHIVE_ENTRY_DIGEST_SHA256, ARCHIVE_ENTRY_DIGEST_SHA384, ARCHIVE_ENTRY_DIGEST_SHA512,
};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::util::*;

const MTREE_HAS_DEVICE: i32 = 0x0001;
const MTREE_HAS_FFLAGS: i32 = 0x0002;
const MTREE_HAS_GID: i32 = 0x0004;
const MTREE_HAS_GNAME: i32 = 0x0008;
const MTREE_HAS_MTIME: i32 = 0x0010;
const MTREE_HAS_NLINK: i32 = 0x0020;
const MTREE_HAS_PERM: i32 = 0x0040;
const MTREE_HAS_SIZE: i32 = 0x0080;
const MTREE_HAS_TYPE: i32 = 0x0100;
const MTREE_HAS_UID: i32 = 0x0200;
const MTREE_HAS_UNAME: i32 = 0x0400;

const MTREE_HAS_OPTIONAL: i32 = 0x0800;
const MTREE_HAS_NOCHANGE: i32 = 0x1000; // FreeBSD specific

const MAX_LINE_LEN: isize = 1024 * 1024;

// -------------------------------------------------------------------------------------------------
// archive_pack_dev.c
// -------------------------------------------------------------------------------------------------

mod pack_dev {
    // C: libarchive/archive_pack_dev.c

    const I_MAJOR_ERROR: &str = "invalid major number";
    const I_MINOR_ERROR: &str = "invalid minor number";
    const TOO_MANY_FIELDS: &str = "too many fields for format";

    pub type Pack = fn(&[u64], &mut Option<&'static str>) -> u64;

    // glibc's gnu_dev_major / gnu_dev_minor / gnu_dev_makedev (<sys/sysmacros.h>).
    fn major(dev: u64) -> u32 {
        (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
    }
    fn minor(dev: u64) -> u32 {
        ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
    }
    fn makedev(maj: u64, min: u64) -> u64 {
        ((maj & 0xfff) << 8) | ((maj & !0xfff) << 32) | (min & 0xff) | ((min & !0xff) << 12)
    }

    /// `(unsigned long)(int32_t)x`
    fn sx(x: u64) -> u64 {
        (x as u32 as i32) as i64 as u64
    }

    /// C: pack_native
    pub fn pack_native(numbers: &[u64], error: &mut Option<&'static str>) -> u64 {
        let mut dev = 0;
        if numbers.len() == 2 {
            dev = makedev(numbers[0], numbers[1]);
            if major(dev) as u64 != numbers[0] {
                *error = Some(I_MAJOR_ERROR);
            } else if minor(dev) as u64 != numbers[1] {
                *error = Some(I_MINOR_ERROR);
            }
        } else {
            *error = Some(TOO_MANY_FIELDS);
        }
        dev
    }

    // major_netbsd & co.
    fn major_netbsd(x: u64) -> u64 {
        sx((x & 0x000f_ff00) >> 8)
    }
    fn minor_netbsd(x: u64) -> u64 {
        sx(((x & 0xfff0_0000) >> 12) | (x & 0x0000_00ff))
    }
    fn makedev_netbsd(x: u64, y: u64) -> u64 {
        ((x << 8) & 0x000f_ff00) | ((y << 12) & 0xfff0_0000) | (y & 0x0000_00ff)
    }

    /// C: pack_netbsd
    fn pack_netbsd(numbers: &[u64], error: &mut Option<&'static str>) -> u64 {
        let mut dev = 0;
        if numbers.len() == 2 {
            dev = makedev_netbsd(numbers[0], numbers[1]);
            if major_netbsd(dev) != numbers[0] {
                *error = Some(I_MAJOR_ERROR);
            } else if minor_netbsd(dev) != numbers[1] {
                *error = Some(I_MINOR_ERROR);
            }
        } else {
            *error = Some(TOO_MANY_FIELDS);
        }
        dev
    }

    /// Shared body of pack_freebsd / pack_8_8 / pack_12_20 / pack_14_18 / pack_8_24: a
    /// major/minor pair with masks and shifts; unlike netbsd the minor check is not an `else if`.
    #[allow(clippy::too_many_arguments)]
    fn pack2(
        numbers: &[u64],
        error: &mut Option<&'static str>,
        major_mask: u64,
        major_shift: u32,
        minor_mask: u64,
        make_major_mask: u64,
        make_minor_mask: u64,
    ) -> u64 {
        let mut dev = 0;
        if numbers.len() == 2 {
            dev = ((numbers[0] << major_shift) & make_major_mask) | (numbers[1] & make_minor_mask);
            if sx((dev & major_mask) >> major_shift) != numbers[0] {
                *error = Some(I_MAJOR_ERROR);
            }
            if sx(dev & minor_mask) != numbers[1] {
                *error = Some(I_MINOR_ERROR);
            }
        } else {
            *error = Some(TOO_MANY_FIELDS);
        }
        dev
    }

    fn pack_freebsd(n: &[u64], e: &mut Option<&'static str>) -> u64 {
        pack2(n, e, 0x0000_ff00, 8, 0xffff_00ff, 0x0000_ff00, 0xffff_00ff)
    }
    fn pack_8_8(n: &[u64], e: &mut Option<&'static str>) -> u64 {
        pack2(n, e, 0x0000_ff00, 8, 0x0000_00ff, 0x0000_ff00, 0x0000_00ff)
    }
    fn pack_12_20(n: &[u64], e: &mut Option<&'static str>) -> u64 {
        pack2(n, e, 0xfff0_0000, 20, 0x000f_ffff, 0xfff0_0000, 0x000f_ffff)
    }
    fn pack_14_18(n: &[u64], e: &mut Option<&'static str>) -> u64 {
        pack2(n, e, 0xfffc_0000, 18, 0x0003_ffff, 0xfffc_0000, 0x0003_ffff)
    }
    fn pack_8_24(n: &[u64], e: &mut Option<&'static str>) -> u64 {
        pack2(n, e, 0xff00_0000, 24, 0x00ff_ffff, 0xff00_0000, 0x00ff_ffff)
    }

    /// C: pack_bsdos
    fn pack_bsdos(numbers: &[u64], error: &mut Option<&'static str>) -> u64 {
        let mut dev = 0;
        if numbers.len() == 2 {
            dev = pack_12_20(numbers, error);
        } else if numbers.len() == 3 {
            dev = ((numbers[0] << 20) & 0xfff0_0000)
                | ((numbers[1] << 8) & 0x000f_ff00)
                | (numbers[2] & 0x0000_00ff);
            if sx((dev & 0xfff0_0000) >> 20) != numbers[0] {
                *error = Some(I_MAJOR_ERROR);
            }
            if sx((dev & 0x000f_ff00) >> 8) != numbers[1] {
                *error = Some("invalid unit number");
            }
            if sx(dev & 0x0000_00ff) != numbers[2] {
                *error = Some("invalid subunit number");
            }
        } else {
            *error = Some(TOO_MANY_FIELDS);
        }
        dev
    }

    /// C: pack_find (the table is sorted lexically; bsearch on the name)
    pub fn pack_find(name: &[u8]) -> Option<Pack> {
        const FORMATS: [(&[u8], Pack); 16] = [
            (b"386bsd", pack_8_8),
            (b"4bsd", pack_8_8),
            (b"bsdos", pack_bsdos),
            (b"freebsd", pack_freebsd),
            (b"hpux", pack_8_24),
            (b"isc", pack_8_8),
            (b"linux", pack_8_8),
            (b"native", pack_native),
            (b"netbsd", pack_netbsd),
            (b"osf1", pack_12_20),
            (b"sco", pack_8_8),
            (b"solaris", pack_14_18),
            (b"sunos", pack_8_8),
            (b"svr3", pack_8_8),
            (b"svr4", pack_14_18),
            (b"ultrix", pack_8_8),
        ];
        FORMATS.iter().find(|(n, _)| *n == name).map(|(_, p)| *p)
    }
}

// -------------------------------------------------------------------------------------------------
// state
// -------------------------------------------------------------------------------------------------

/// `struct mtree_entry`. Options are kept oldest-first; the C list is newest-first (every add
/// prepends), so iteration in C order is `iter().rev()`.
struct MtreeEntry {
    next_dup: Option<usize>,
    options: Vec<Vec<u8>>,
    name: Vec<u8>,
    full: bool,
    used: bool,
}

/// `struct mtree`
struct Mtree {
    line: Vec<u8>,
    buff: Vec<u8>,
    offset: i64,
    fd: Option<File>,
    archive_format: i32,
    archive_format_name: &'static str,
    entries: Vec<MtreeEntry>,
    this_entry: Option<usize>,
    current_dir: Vec<u8>,
    contents_name: Vec<u8>,
    resolver: Option<LinkResolver>,
    rbtree: HashMap<Vec<u8>, usize>,
    cur_size: i64,
    checkfs: bool,
}

impl Mtree {
    fn new() -> Mtree {
        Mtree {
            line: Vec::new(),
            buff: Vec::new(),
            offset: 0,
            fd: None,
            archive_format: 0,
            archive_format_name: "",
            entries: Vec::new(),
            this_entry: None,
            current_dir: Vec::new(),
            contents_name: Vec::new(),
            resolver: None,
            rbtree: HashMap::new(),
            cur_size: 0,
            checkfs: false,
        }
    }
}

fn lossy(b: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(b)
}

/// Byte at `i`, or 0 past the end (a C string's terminator / unread buffer).
#[inline]
fn g(p: &[u8], i: usize) -> u8 {
    p.get(i).copied().unwrap_or(0)
}

fn strspn(s: &[u8], set: &[u8]) -> usize {
    s.iter().take_while(|c| set.contains(c)).count()
}

fn strcspn(s: &[u8], set: &[u8]) -> usize {
    s.iter().take_while(|c| !set.contains(c)).count()
}

/// The C string held in `b` (up to the first NUL).
fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

// -------------------------------------------------------------------------------------------------
// bidding
// -------------------------------------------------------------------------------------------------

/// C: get_line_size. Returns `(len, nlsize)`.
fn get_line_size(b: &[u8], avail: isize) -> (isize, isize) {
    let mut len: isize = 0;
    while len < avail {
        match g(b, len as usize) {
            0 => return (-1, 0),
            b'\r' => {
                if avail - len > 1 && g(b, len as usize + 1) == b'\n' {
                    return (len + 2, 2);
                }
                return (len + 1, 1);
            }
            b'\n' => return (len + 1, 1),
            _ => len += 1,
        }
    }
    (avail, 0)
}

/// The currently buffered read-ahead window (everything the last `__archive_read_ahead` returned).
fn window(ar: &mut ArchiveRead, ravail: isize) -> &[u8] {
    let req = if ravail < 1 { 1 } else { ravail as usize };
    ar.read_ahead(req).data.unwrap_or(&[])
}

/// C: next_line. `off` is the offset of `*b` from the start of the window. Returns `(len, nl)`.
fn next_line(
    ar: &mut ArchiveRead,
    off: &mut usize,
    avail: &mut isize,
    ravail: &mut isize,
) -> (isize, isize) {
    let mut quit = false;
    let mut len: isize;
    let mut nl: isize;
    if *avail == 0 {
        nl = 0;
        len = 0;
    } else {
        let w = window(ar, *ravail);
        let r = get_line_size(w.get(*off..).unwrap_or(&[]), *avail);
        len = r.0;
        nl = r.1;
    }
    // Read bytes more while it does not reach the end of line.
    while nl == 0 && len == *avail && !quit {
        let diff = *ravail - *avail;
        let mut nbytes_req = (((*ravail + 1023) as u64) & 0xFFFF_FC00) as usize;

        // Place an arbitrary limit on the line length.
        if len >= MAX_LINE_LEN {
            return (-1, nl);
        }
        if nbytes_req < *ravail as usize + 160 {
            nbytes_req <<= 1;
        }
        let (got, new_avail) = {
            let a = ar.read_ahead(nbytes_req);
            (a.data.is_some(), a.avail)
        };
        *avail = new_avail;
        if !got {
            if *ravail >= *avail {
                return (0, nl);
            }
            // Reading bytes reaches the end of file.
            let a = ar.read_ahead(*avail as usize);
            *avail = a.avail;
            quit = true;
        }
        *ravail = *avail;
        *off = diff as usize;
        *avail -= diff;
        let tested = len;
        let w = window(ar, *ravail);
        let r = get_line_size(
            w.get(*off + len as usize..).unwrap_or(&[]),
            *avail - len,
        );
        len = r.0;
        nl = r.1;
        if len >= 0 {
            len += tested;
        }
    }
    (len, nl)
}

/// Compare characters with an mtree keyword. Returns the length of the keyword if matched, else 0.
/// C: bid_keycmp
fn bid_keycmp(p: &[u8], key: &[u8], len: isize) -> i32 {
    let mut len = len;
    let mut pi = 0usize;
    let mut ki = 0usize;
    let mut match_len = 0;
    while len > 0 && g(p, pi) != 0 && ki < key.len() {
        if g(p, pi) == key[ki] {
            len -= 1;
            pi += 1;
            ki += 1;
            match_len += 1;
            continue;
        }
        return 0;
    }
    if ki < key.len() {
        return 0;
    }
    let c = g(p, pi);
    if c == b'='
        || c == b' '
        || c == b'\t'
        || c == b'\n'
        || c == b'\r'
        || (c == b'\\' && (g(p, pi + 1) == b'\n' || g(p, pi + 1) == b'\r'))
    {
        return match_len;
    }
    0
}

/// C: bid_keyword
fn bid_keyword(p: &[u8], len: isize) -> i32 {
    const KEYS_C: &[&str] = &["content", "contents", "cksum"];
    const KEYS_DF: &[&str] = &["device", "flags"];
    const KEYS_G: &[&str] = &["gid", "gname"];
    const KEYS_IL: &[&str] = &["ignore", "inode", "link"];
    const KEYS_M: &[&str] = &["md5", "md5digest", "mode"];
    const KEYS_NO: &[&str] = &["nlink", "nochange", "optional"];
    const KEYS_R: &[&str] = &["resdevice", "rmd160", "rmd160digest"];
    const KEYS_S: &[&str] = &[
        "sha1",
        "sha1digest",
        "sha256",
        "sha256digest",
        "sha384",
        "sha384digest",
        "sha512",
        "sha512digest",
        "size",
    ];
    const KEYS_T: &[&str] = &["tags", "time", "type"];
    const KEYS_U: &[&str] = &["uid", "uname"];
    let keys = match g(p, 0) {
        b'c' => KEYS_C,
        b'd' | b'f' => KEYS_DF,
        b'g' => KEYS_G,
        b'i' | b'l' => KEYS_IL,
        b'm' => KEYS_M,
        b'n' | b'o' => KEYS_NO,
        b'r' => KEYS_R,
        b's' => KEYS_S,
        b't' => KEYS_T,
        b'u' => KEYS_U,
        _ => return 0,
    };
    for k in keys {
        let l = bid_keycmp(p, k.as_bytes(), len);
        if l > 0 {
            return l;
        }
    }
    0
}

/// C: bid_keyword_list. Returns the number of keywords, or -1 for an incorrect sequence.
fn bid_keyword_list(p: &[u8], len: isize, unset: bool, last_is_path: bool) -> i32 {
    let mut len = len;
    let mut pi = 0usize;
    let mut keycnt = 0;

    while len > 0 && g(p, pi) != 0 {
        let mut blank = false;

        // Test whether there are blank characters in the line.
        while len > 0 && (g(p, pi) == b' ' || g(p, pi) == b'\t') {
            pi += 1;
            len -= 1;
            blank = true;
        }
        if g(p, pi) == b'\n' || g(p, pi) == b'\r' {
            break;
        }
        if g(p, pi) == b'\\' && (g(p, pi + 1) == b'\n' || g(p, pi + 1) == b'\r') {
            break;
        }
        if !blank && !last_is_path {
            return -1; // No blank character.
        }
        if last_is_path && len == 0 {
            return keycnt;
        }

        if unset {
            let l = bid_keycmp(&p[pi.min(p.len())..], b"all", len);
            if l > 0 {
                return 1;
            }
        }
        // Test whether there is a correct key in the line.
        let l = bid_keyword(&p[pi.min(p.len())..], len);
        if l == 0 {
            return -1; // Unknown keyword was found.
        }
        pi += l as usize;
        len -= l as isize;
        keycnt += 1;

        // Skip value
        if g(p, pi) == b'=' {
            let mut value = false;
            pi += 1;
            len -= 1;
            while len > 0 && g(p, pi) != b' ' && g(p, pi) != b'\t' {
                pi += 1;
                len -= 1;
                value = true;
            }
            // A keyword should have a its value unless "/unset" operation.
            if !unset && !value {
                return -1;
            }
        }
    }
    keycnt
}

fn safe_char(c: u8) -> bool {
    // !"$%&'()*+,-./ 0-9 :;<>? @A-Z[\]^_ `a-z{|}~  (not space, '#', '=', DEL, controls, >= 0x80)
    matches!(c, 0x21 | 0x22 | 0x24..=0x3c | 0x3e..=0x7e)
}

/// C: bid_entry. Returns the keyword count (or -1) and sets `last_is_path`.
fn bid_entry(p: &[u8], len: isize, nl: isize, last_is_path: &mut bool) -> i32 {
    let mut f = false;
    *last_is_path = false;
    // Skip the path-name which is quoted.
    let mut pp = 0isize;
    while pp < len {
        let c = g(p, pp as usize);
        if !safe_char(c) {
            if c != b' ' && c != b'\t' && c != b'\r' && c != b'\n' {
                f = false;
            }
            break;
        }
        f = true;
        pp += 1;
    }
    let mut ll = len - pp;

    // If a path-name was not found at the first, try to check a mtree format (a.k.a form D)
    // ``NetBSD's mtree -D'' creates, which places the path-name at the last.
    if !f {
        let mut pb = len - nl;
        let mut name_len = 0isize;
        let at = |i: isize| -> u8 {
            if i < 0 {
                0
            } else {
                g(p, i as usize)
            }
        };

        // The form D accepts only a single line for an entry.
        if pb - 2 >= 0 && at(pb - 1) == b'\\' && (at(pb - 2) == b' ' || at(pb - 2) == b'\t') {
            return -1;
        }
        if pb - 1 >= 0 && at(pb - 1) == b'\\' {
            return -1;
        }

        let mut slash = false;
        loop {
            pb -= 1;
            if !(pb >= 0 && at(pb) != b' ' && at(pb) != b'\t') {
                break;
            }
            if !safe_char(at(pb)) {
                return -1;
            }
            name_len += 1;
            // The pathname should have a slash in this format.
            if at(pb) == b'/' {
                slash = true;
            }
        }
        if name_len == 0 || !slash {
            return -1;
        }
        // If '/' is placed at the first in this field, this is not a valid filename.
        if at(pb + 1) == b'/' {
            return -1;
        }
        ll = len - nl - name_len;
        pp = 0;
        *last_is_path = true;
    }

    bid_keyword_list(&p[(pp as usize).min(p.len())..], ll, false, *last_is_path)
}

const MAX_BID_ENTRY: i32 = 3;

/// C: mtree_bid
fn mtree_bid(ar: &mut ArchiveRead) -> i32 {
    let signature = b"#mtree";
    // Now let's look at the actual header and see if it matches.
    match ar.read_ahead(signature.len()).data {
        None => return -1,
        Some(p) => {
            if &p[..signature.len()] == signature {
                return 8 * signature.len() as i32;
            }
        }
    }
    // There is not a mtree signature. Let's try to detect mtree format.
    detect_form(ar, None)
}

/// C: detect_form
fn detect_form(ar: &mut ArchiveRead, mut is_form_d: Option<&mut bool>) -> i32 {
    let mut entry_cnt = 0;
    let mut multiline = 0;
    let mut form_d = 0; // 1: generated by `NetBSD mtree -D', -1: not.

    if let Some(f) = is_form_d.as_deref_mut() {
        *f = false;
    }
    let avail0 = {
        let a = ar.read_ahead(1);
        if a.data.is_none() {
            return -1;
        }
        a.avail
    };
    let mut avail = avail0;
    let mut ravail = avail0;
    let mut off: usize = 0;
    let mut len: isize;
    loop {
        let (l, nl) = next_line(ar, &mut off, &mut avail, &mut ravail);
        len = l;
        // The terminal character of the line should be a new line character, '\r\n' or '\n'.
        if len <= 0 || nl == 0 {
            break;
        }
        let w = window(ar, ravail);
        let mut p = w.get(off..).unwrap_or(&[]);
        if multiline == 0 {
            // Leading whitespace is never significant, ignore it.
            let mut skipped = 0usize;
            while len > 0 && (g(p, 0) == b' ' || g(p, 0) == b'\t') {
                p = &p[1..];
                skipped += 1;
                avail -= 1;
                len -= 1;
            }
            off += skipped;
            // Skip comment or empty line.
            if g(p, 0) == b'#' || g(p, 0) == b'\n' || g(p, 0) == b'\r' {
                off += len as usize;
                avail -= len;
                continue;
            }
        } else {
            // A continuance line; the terminal character of previous line was '\' character.
            if bid_keyword_list(p, len, false, false) <= 0 {
                break;
            }
            if g(p, (len - nl - 1) as usize) != b'\\' {
                if multiline == 1 {
                    entry_cnt += 1;
                    if entry_cnt >= MAX_BID_ENTRY {
                        break;
                    }
                }
                multiline = 0;
            }
            off += len as usize;
            avail -= len;
            continue;
        }
        if g(p, 0) != b'/' {
            let mut last_is_path = false;
            let keywords = bid_entry(p, len, nl, &mut last_is_path);
            if keywords >= 0 {
                if form_d == 0 {
                    if last_is_path {
                        form_d = 1;
                    } else if keywords > 0 {
                        // This line is not `form D'.
                        form_d = -1;
                    }
                } else if form_d == 1 && !last_is_path && keywords > 0 {
                    // This this is not `form D' and We cannot accept mixed format.
                    break;
                }
                if !last_is_path && g(p, (len - nl - 1) as usize) == b'\\' {
                    // This line continues.
                    multiline = 1;
                } else {
                    // We've got plenty of correct lines to assume that this file is an mtree format.
                    entry_cnt += 1;
                    if entry_cnt >= MAX_BID_ENTRY {
                        break;
                    }
                }
            } else {
                break;
            }
        } else if len > 4 && p.starts_with(b"/set") {
            if bid_keyword_list(&p[4..], len - 4, false, false) <= 0 {
                break;
            }
            // This line continues.
            if g(p, (len - nl - 1) as usize) == b'\\' {
                multiline = 2;
            }
        } else if len > 6 && p.starts_with(b"/unset") {
            if bid_keyword_list(&p[6..], len - 6, true, false) <= 0 {
                break;
            }
            // This line continues.
            if g(p, (len - nl - 1) as usize) == b'\\' {
                multiline = 2;
            }
        } else {
            break;
        }

        // Test next line.
        off += len as usize;
        avail -= len;
    }
    if entry_cnt >= MAX_BID_ENTRY || (entry_cnt > 0 && len == 0) {
        if let Some(f) = is_form_d {
            if form_d == 1 {
                *f = true;
            }
        }
        return 32;
    }
    0
}

// -------------------------------------------------------------------------------------------------
// options
// -------------------------------------------------------------------------------------------------

/// Is `opt` the option named by the first `len` bytes of `value`? (C: remove_option's test)
fn option_matches(opt: &[u8], value: &[u8], len: usize) -> bool {
    if opt.len() < len || opt[..len] != value[..len] {
        return false;
    }
    let c = g(opt, len);
    c == 0 || c == b'='
}

/// C: remove_option (`global` is oldest-first; the C list head is the last element).
fn remove_option(global: &mut Vec<Vec<u8>>, value: &[u8], len: usize) {
    if let Some(i) = global.iter().rposition(|o| option_matches(o, value, len)) {
        global.remove(i);
    }
}

/// C: process_global_set
fn process_global_set(global: &mut Vec<Vec<u8>>, line: &[u8]) -> Status {
    let mut line = &line[4..];
    loop {
        let sp = strspn(line, b" \t\r\n");
        if sp >= line.len() {
            return Status::Ok;
        }
        line = &line[sp..];
        let next = strcspn(line, b" \t\r\n");
        let eq = line.iter().position(|&c| c == b'=');
        // C: `eq > next` is false for NULL and eq - line is garbage then (never matches an option).
        match eq {
            Some(e) => {
                let len = if e > next { next } else { e };
                remove_option(global, line, len);
            }
            None => {}
        }
        global.push(line[..next].to_vec());
        line = &line[next..];
    }
}

/// C: process_global_unset
fn process_global_unset(ar: &mut ArchiveRead, global: &mut Vec<Vec<u8>>, line: &[u8]) -> Status {
    let mut line = &line[6..];
    if line.contains(&b'=') {
        ar.set_error(ARCHIVE_ERRNO_MISC, "/unset shall not contain `='");
        return Status::Fatal;
    }
    loop {
        let sp = strspn(line, b" \t\r\n");
        if sp >= line.len() {
            return Status::Ok;
        }
        line = &line[sp..];
        let len = strcspn(line, b" \t\r\n");
        if len == 3 && &line[..3] == b"all" {
            global.clear();
        } else {
            remove_option(global, line, len);
        }
        line = &line[len..];
    }
}

/// Since parsing backslash sequences always makes strings shorter, the C does this in place.
/// Returns the unescaped C string (cut at the first NUL it produced) and whether it needs
/// the `full` flag. C: parse_escapes
fn parse_escapes(src: &[u8], track_full: bool) -> (Vec<u8>, bool) {
    let mut full = false;
    if track_full && src == b"." {
        full = true;
    }
    let mut dest: Vec<u8> = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let mut c = src[i];
        i += 1;
        if c == b'/' && track_full {
            full = true;
        }
        if c == b'\\' {
            let s0 = g(src, i);
            let s1 = g(src, i + 1);
            let s2 = g(src, i + 2);
            let mut octal = s0 == b'1' || s0 == b'2' || s0 == b'3';
            if s0 == b'0' {
                if !(b'0'..=b'7').contains(&s1) {
                    c = 0;
                    i += 1;
                } else {
                    octal = true;
                }
            }
            if octal {
                if (b'0'..=b'7').contains(&s1) && (b'0'..=b'7').contains(&s2) {
                    c = (((s0 - b'0') as u32) << 6 | ((s1 - b'0') as u32) << 3 | (s2 - b'0') as u32)
                        as u8;
                    i += 3;
                }
            } else {
                match s0 {
                    b'a' => {
                        c = 0x07;
                        i += 1;
                    }
                    b'b' => {
                        c = 0x08;
                        i += 1;
                    }
                    b'f' => {
                        c = 0x0c;
                        i += 1;
                    }
                    b'n' => {
                        c = b'\n';
                        i += 1;
                    }
                    b'r' => {
                        c = b'\r';
                        i += 1;
                    }
                    b's' => {
                        c = b' ';
                        i += 1;
                    }
                    b't' => {
                        c = b'\t';
                        i += 1;
                    }
                    b'v' => {
                        c = 0x0b;
                        i += 1;
                    }
                    b'\\' => {
                        c = b'\\';
                        i += 1;
                    }
                    _ => {}
                }
            }
        }
        dest.push(c);
    }
    if let Some(z) = dest.iter().position(|&c| c == 0) {
        dest.truncate(z);
    }
    (dest, full)
}

/// Parse a hex digit (sic: the C maps 'a'..'f' to 0..5). C: parsedigit
fn parsedigit(c: u8) -> i32 {
    if c.is_ascii_digit() {
        (c - b'0') as i32
    } else if (b'a'..=b'f').contains(&c) {
        (c - b'a') as i32
    } else if (b'A'..=b'F').contains(&c) {
        (c - b'A') as i32
    } else {
        -1
    }
}

/// Note that this implementation does not (and should not!) obey locale settings.
/// C: mtree_atol; `*pos` is the cursor into `s`.
fn mtree_atol(s: &[u8], pos: &mut usize, base: i64) -> i64 {
    let mut base = base;
    if base == 0 {
        if g(s, *pos) != b'0' {
            base = 10;
        } else if g(s, *pos + 1) == b'x' || g(s, *pos + 1) == b'X' {
            *pos += 2;
            base = 16;
        } else {
            base = 8;
        }
    }

    if g(s, *pos) == b'-' {
        let limit = i64::MIN / base;
        let last_digit_limit = -(i64::MIN % base);
        *pos += 1;

        let mut l: i64 = 0;
        let mut digit = parsedigit(g(s, *pos)) as i64;
        while digit >= 0 && digit < base {
            if l < limit || (l == limit && digit >= last_digit_limit) {
                return i64::MIN;
            }
            l = l * base - digit;
            *pos += 1;
            digit = parsedigit(g(s, *pos)) as i64;
        }
        l
    } else {
        let limit = i64::MAX / base;
        let last_digit_limit = i64::MAX % base;

        let mut l: i64 = 0;
        let mut digit = parsedigit(g(s, *pos)) as i64;
        while digit >= 0 && digit < base {
            if l > limit || (l == limit && digit > last_digit_limit) {
                return i64::MAX;
            }
            l = l * base + digit;
            *pos += 1;
            digit = parsedigit(g(s, *pos)) as i64;
        }
        l
    }
}

// -------------------------------------------------------------------------------------------------
// the format
// -------------------------------------------------------------------------------------------------

/// C: la_strsep over a byte string: returns the next token and advances `rest`, or `None`
/// once `rest` is empty.
fn la_strsep<'a>(rest: &mut &'a [u8], sep: u8) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let s = *rest;
    let n = s.iter().position(|&c| c == sep);
    match n {
        Some(i) => {
            *rest = &s[i + 1..];
            Some(&s[..i])
        }
        None => {
            *rest = &s[s.len()..];
            Some(s)
        }
    }
}

/// C: parse_device. On success returns the device number.
fn parse_device(ar: &mut ArchiveRead, val: &[u8]) -> Result<u64, Status> {
    const MAX_PACK_ARGS: usize = 3;
    let mut numbers = [0u64; MAX_PACK_ARGS];
    if let Some(comma) = val.iter().position(|&c| c == b',') {
        // Device's major/minor are given in a specified format. Decode and pack it accordingly.
        let fmt = &val[..comma];
        let mut dev = &val[comma + 1..];
        let pack = match pack_dev::pack_find(fmt) {
            Some(p) => p,
            None => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unknown format `{}'", lossy(fmt)),
                );
                return Err(Status::Warn);
            }
        };
        let mut argc = 0usize;
        while let Some(p) = la_strsep(&mut dev, b',') {
            if p.is_empty() {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Missing number");
                return Err(Status::Warn);
            }
            if argc >= MAX_PACK_ARGS {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Too many arguments");
                return Err(Status::Warn);
            }
            let mut pos = 0;
            numbers[argc] = mtree_atol(p, &mut pos, 0) as u64;
            argc += 1;
        }
        if argc < 2 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Not enough arguments");
            return Err(Status::Warn);
        }
        let mut error: Option<&'static str> = None;
        let result = pack(&numbers[..argc], &mut error);
        if let Some(e) = error {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, e);
            return Err(Status::Warn);
        }
        Ok(result)
    } else {
        // file system raw value.
        let mut pos = 0;
        Ok(mtree_atol(val, &mut pos, 0) as u64)
    }
}

fn parse_hex_nibble(c: u8) -> i32 {
    if c.is_ascii_digit() {
        return (c - b'0') as i32;
    }
    if (b'a'..=b'f').contains(&c) {
        return 10 + (c - b'a') as i32;
    }
    -1
}

/// C: parse_digest
fn parse_digest(ar: &mut ArchiveRead, entry: &mut Entry, digest: &[u8], type_: i32) -> Status {
    let len = match type_ {
        ARCHIVE_ENTRY_DIGEST_MD5 => 16,
        ARCHIVE_ENTRY_DIGEST_RMD160 => 20,
        ARCHIVE_ENTRY_DIGEST_SHA1 => 20,
        ARCHIVE_ENTRY_DIGEST_SHA256 => 32,
        ARCHIVE_ENTRY_DIGEST_SHA384 => 48,
        ARCHIVE_ENTRY_DIGEST_SHA512 => 64,
        _ => {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Internal error: Unknown digest type",
            );
            return Status::Fatal;
        }
    };
    let mut digest_buf = [0u8; 64];
    let len = len * 2;

    if digest.len() != len {
        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "incorrect digest length, ignoring");
        return Status::Warn;
    }

    let mut j = 0;
    let mut i = 0;
    while i < len {
        let high = parse_hex_nibble(digest[i]);
        let low = parse_hex_nibble(digest[i + 1]);
        if high == -1 || low == -1 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "invalid digest data, ignoring");
            return Status::Warn;
        }
        digest_buf[j] = (high << 4 | low) as u8;
        i += 2;
        j += 1;
    }

    Status::from_code(entry.set_digest(type_, &digest_buf[..len / 2]))
}

/// C: parse_keyword
fn parse_keyword(
    ar: &mut ArchiveRead,
    mtree: &mut Mtree,
    entry: &mut Entry,
    opt: &[u8],
    parsed_kws: &mut i32,
) -> Status {
    let key_all = opt;
    if key_all.is_empty() {
        return Status::Ok;
    }
    if key_all == b"nochange" {
        *parsed_kws |= MTREE_HAS_NOCHANGE;
        return Status::Ok;
    }
    if key_all == b"optional" {
        *parsed_kws |= MTREE_HAS_OPTIONAL;
        return Status::Ok;
    }
    if key_all == b"ignore" {
        // The mtree processing is not recursive, so recursion will only happen for explicitly
        // listed entries.
        return Status::Ok;
    }

    let eq = match key_all.iter().position(|&c| c == b'=') {
        Some(i) => i,
        None => {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Malformed attribute \"{}\" ({})",
                    lossy(key_all),
                    (key_all[0] as i8) as i32
                ),
            );
            return Status::Warn;
        }
    };
    let key = &key_all[..eq];
    let val = &key_all[eq + 1..];

    match g(key, 0) {
        b'c' => {
            if key == b"content" || key == b"contents" {
                mtree.contents_name = parse_escapes(val, false).0;
                return Status::Ok;
            }
            if key == b"cksum" {
                return Status::Ok;
            }
        }
        b'd' => {
            if key == b"device" {
                // stat(2) st_rdev field, e.g. the major/minor IDs of a char/block special file
                *parsed_kws |= MTREE_HAS_DEVICE;
                return match parse_device(ar, val) {
                    Ok(dev) => {
                        entry.set_rdev(dev);
                        Status::Ok
                    }
                    Err(r) => r,
                };
            }
        }
        b'f' => {
            if key == b"flags" {
                *parsed_kws |= MTREE_HAS_FFLAGS;
                entry.copy_fflags_text(val);
                return Status::Ok;
            }
        }
        b'g' => {
            if key == b"gid" {
                *parsed_kws |= MTREE_HAS_GID;
                let mut pos = 0;
                entry.set_gid(mtree_atol(val, &mut pos, 10));
                return Status::Ok;
            }
            if key == b"gname" {
                *parsed_kws |= MTREE_HAS_GNAME;
                entry.copy_gname(val);
                return Status::Ok;
            }
        }
        b'i' => {
            if key == b"inode" {
                let mut pos = 0;
                entry.set_ino(mtree_atol(val, &mut pos, 10));
                return Status::Ok;
            }
        }
        b'l' => {
            if key == b"link" {
                let v = parse_escapes(val, false).0;
                entry.copy_symlink(&v[..]);
                return Status::Ok;
            }
        }
        b'm' => {
            if key == b"md5" || key == b"md5digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_MD5);
            }
            if key == b"mode" {
                let v0 = g(val, 0);
                if !(b'0'..=b'7').contains(&v0) {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("Symbolic or non-octal mode \"{}\" unsupported", lossy(val)),
                    );
                    return Status::Warn;
                }
                *parsed_kws |= MTREE_HAS_PERM;
                let mut pos = 0;
                entry.set_perm(mtree_atol(val, &mut pos, 8) as u32);
                return Status::Ok;
            }
        }
        b'n' => {
            if key == b"nlink" {
                *parsed_kws |= MTREE_HAS_NLINK;
                let mut pos = 0;
                entry.set_nlink(mtree_atol(val, &mut pos, 10) as u32);
                return Status::Ok;
            }
        }
        b'r' => {
            if key == b"resdevice" {
                // stat(2) st_dev field, e.g. the device ID where the inode resides
                return match parse_device(ar, val) {
                    Ok(dev) => {
                        entry.set_dev(dev);
                        Status::Ok
                    }
                    Err(r) => r,
                };
            }
            if key == b"rmd160" || key == b"rmd160digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_RMD160);
            }
        }
        b's' => {
            if key == b"sha1" || key == b"sha1digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_SHA1);
            }
            if key == b"sha256" || key == b"sha256digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_SHA256);
            }
            if key == b"sha384" || key == b"sha384digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_SHA384);
            }
            if key == b"sha512" || key == b"sha512digest" {
                return parse_digest(ar, entry, val, ARCHIVE_ENTRY_DIGEST_SHA512);
            }
            if key == b"size" {
                let mut pos = 0;
                entry.set_size(mtree_atol(val, &mut pos, 10));
                return Status::Ok;
            }
        }
        b't' => {
            if key == b"tags" {
                // Comma delimited list of tags. Ignore the tags for now.
                return Status::Ok;
            }
            if key == b"time" {
                let mut ns: i64 = 0;
                *parsed_kws |= MTREE_HAS_MTIME;
                let mut pos = 0;
                let m = mtree_atol(val, &mut pos, 10);
                // Replicate an old mtree bug: 123456789.1 represents 123456789 seconds and
                // 1 nanosecond.
                if g(val, pos) == b'.' {
                    pos += 1;
                    ns = mtree_atol(val, &mut pos, 10);
                    if ns < 0 {
                        ns = 0;
                    } else if ns > 999_999_999 {
                        ns = 999_999_999;
                    }
                }
                // time_t is int64_t here: the clamp to its range is a no-op.
                entry.set_mtime(m, ns);
                return Status::Ok;
            }
            if key == b"type" {
                let ft = match val {
                    b"block" => Some(AE_IFBLK),
                    b"char" => Some(AE_IFCHR),
                    b"dir" => Some(AE_IFDIR),
                    b"fifo" => Some(AE_IFIFO),
                    b"file" => Some(AE_IFREG),
                    b"link" => Some(AE_IFLNK),
                    _ => None,
                };
                if let Some(ft) = ft {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(ft);
                    return Status::Ok;
                }
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Unrecognized file type \"{}\"; assuming \"file\"",
                        lossy(val)
                    ),
                );
                entry.set_filetype(AE_IFREG);
                return Status::Warn;
            }
        }
        b'u' => {
            if key == b"uid" {
                *parsed_kws |= MTREE_HAS_UID;
                let mut pos = 0;
                entry.set_uid(mtree_atol(val, &mut pos, 10));
                return Status::Ok;
            }
            if key == b"uname" {
                *parsed_kws |= MTREE_HAS_UNAME;
                entry.copy_uname(val);
                return Status::Ok;
            }
        }
        _ => {}
    }
    ar.set_error(
        ARCHIVE_ERRNO_FILE_FORMAT,
        format!("Unrecognized key {}={}", lossy(key), lossy(val)),
    );
    Status::Warn
}

impl Mtree {
    /// C: process_add_entry
    fn process_add_entry(
        &mut self,
        global: &[Vec<u8>],
        line: &[u8],
        last_entry: &mut Option<usize>,
        is_form_d: bool,
    ) -> Status {
        let idx = self.entries.len();
        self.entries.push(MtreeEntry {
            next_dup: None,
            options: Vec::new(),
            name: Vec::new(),
            full: false,
            used: false,
        });
        *last_entry = Some(idx);

        let mut line = line;
        let name: &[u8];
        let end: usize;
        if is_form_d {
            // Filename is last item on line. Trim trailing whitespace.
            let mut line_len = line.len();
            while line_len > 0 {
                let c = line[line_len - 1];
                if c == b'\r' || c == b'\n' || c == b'\t' || c == b' ' {
                    line_len -= 1;
                } else {
                    break;
                }
            }
            // Name starts after the last whitespace separator
            let mut start = 0;
            for i in 0..line_len {
                let c = line[i];
                if c == b'\r' || c == b'\n' || c == b'\t' || c == b' ' {
                    start = i + 1;
                }
            }
            name = &line[start..line_len];
            end = start;
        } else {
            // Filename is first item on line
            let name_len = strcspn(line, b" \t\r\n");
            name = &line[..name_len];
            line = &line[name_len..];
            end = usize::MAX;
        }
        // name is the name within the line. line..end brackets the entire line except the name.

        let (uname, full) = parse_escapes(name, true);
        self.entries[idx].name = uname;
        self.entries[idx].full = full;

        if full {
            let key = self.entries[idx].name.clone();
            match self.rbtree.get(&key) {
                None => {
                    self.rbtree.insert(key, idx);
                }
                Some(&first) => {
                    let mut alt = first;
                    while let Some(n) = self.entries[alt].next_dup {
                        alt = n;
                    }
                    self.entries[alt].next_dup = Some(idx);
                }
            }
        }

        // Each add_option prepends: copying the globals (newest-first) reverses them, which in
        // this oldest-first vector means the oldest global ends up last.
        self.entries[idx].options = global.iter().rev().cloned().collect();

        let base_len = line.len();
        let mut cur = 0usize;
        loop {
            let sp = strspn(&line[cur..], b" \t\r\n");
            let next = cur + sp;
            if next >= base_len {
                return Status::Ok;
            }
            if end != usize::MAX && next >= end {
                return Status::Ok;
            }
            cur = next;
            let tok = strcspn(&line[cur..], b" \t\r\n");
            let eq = line[cur..].iter().position(|&c| c == b'=');
            let len = match eq {
                Some(e) if e <= tok => e,
                _ => tok,
            };
            let opts = &mut self.entries[idx].options;
            remove_option(opts, &line[cur..], len);
            opts.push(line[cur..cur + tok].to_vec());
            cur += tok;
        }
    }

    /// C: read_mtree
    fn read_mtree(&mut self, ar: &mut ArchiveRead) -> Status {
        self.archive_format = ARCHIVE_FORMAT_MTREE;
        self.archive_format_name = "mtree";

        let mut global: Vec<Vec<u8>> = Vec::new();
        let mut last_entry: Option<usize> = None;

        let mut is_form_d = false;
        let _ = detect_form(ar, Some(&mut is_form_d));

        let mut counter: u64 = 1;
        loop {
            let len = self.readline(ar, 65536);
            if len == 0 {
                self.this_entry = if self.entries.is_empty() { None } else { Some(0) };
                return Status::Ok;
            }
            if len < 0 {
                return Status::from_code(len as i32);
            }
            let line = std::mem::take(&mut self.line);
            let r = (|| {
                let mut p = &line[..];
                // Leading whitespace is never significant, ignore it.
                while g(p, 0) == b' ' || g(p, 0) == b'\t' {
                    p = &p[1..];
                }
                // Skip content lines and blank lines.
                if g(p, 0) == b'#' {
                    return Some(Status::Ok);
                }
                if g(p, 0) == b'\r' || g(p, 0) == b'\n' || g(p, 0) == 0 {
                    return Some(Status::Ok);
                }
                // Non-printable characters are not allowed
                if p.len() > 1 {
                    for &c in &p[..p.len() - 1] {
                        if !(0x20..=0x7e).contains(&c) && c != b'\t' {
                            // C sets "Non-printable character" here but the break falls through
                            // to the "Can't parse line" error below, which replaces it.
                            return None;
                        }
                    }
                }
                if g(p, 0) != b'/' {
                    Some(self.process_add_entry(&global, p, &mut last_entry, is_form_d))
                } else if p.len() > 4 && p.starts_with(b"/set") {
                    if g(p, 4) != b' ' && g(p, 4) != b'\t' {
                        return None;
                    }
                    Some(process_global_set(&mut global, p))
                } else if p.len() > 6 && p.starts_with(b"/unset") {
                    if g(p, 6) != b' ' && g(p, 6) != b'\t' {
                        return None;
                    }
                    Some(process_global_unset(ar, &mut global, p))
                } else {
                    None
                }
            })();
            self.line = line;
            match r {
                Some(Status::Ok) => {}
                Some(r) => return r,
                None => break,
            }
            counter += 1;
        }

        ar.set_error(
            ARCHIVE_ERRNO_FILE_FORMAT,
            format!("Can't parse line {}", counter),
        );
        Status::Fatal
    }

    /// Returns length of line (including trailing newline) or negative on error; the line is
    /// left in `self.line`. C: readline
    fn readline(&mut self, ar: &mut ArchiveRead, limit: isize) -> isize {
        let mut total_size: isize = 0;
        let mut find_off: usize = 0;

        // Accumulate line in a line buffer.
        loop {
            // Read some more.
            let (nl_found, bytes_read) = {
                let a = ar.read_ahead(1);
                let t = match a.data {
                    None => return 0,
                    Some(t) => t,
                };
                let nlpos = t.iter().position(|&c| c == b'\n');
                // If we found '\n', trim the read to end exactly there.
                let br = match nlpos {
                    Some(i) => i + 1,
                    None => t.len(),
                };
                if total_size + br as isize + 1 > limit {
                    (None, br)
                } else {
                    self.line.truncate(total_size as usize);
                    self.line.extend_from_slice(&t[..br]);
                    (Some(nlpos.is_some()), br)
                }
            };
            let nl_found = match nl_found {
                None => {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Line too long");
                    return ARCHIVE_FATAL as isize;
                }
                Some(b) => b,
            };
            ar.read_consume(bytes_read as i64);
            total_size += bytes_read as isize;

            let line = &mut self.line;
            let mut u = find_off;
            while g(line, u) != 0 {
                let c = line[u];
                if c == b'\n' {
                    // Ends with unescaped newline. Check if preceded by '\r' for CRLF handling
                    if u > 0 && line[u - 1] == b'\r' {
                        // CRLF ending - remove the '\r'
                        line[u - 1] = b'\n';
                        line.truncate(u);
                        total_size -= 1;
                    }
                    return total_size;
                } else if c == b'#' {
                    // Ends with comment sequence #...\n
                    if !nl_found {
                        // But we've not found the \n yet
                        break;
                    }
                } else if c == b'\\' {
                    if g(line, u + 1) == b'\n' {
                        // Trim escaped newline.
                        total_size -= 2;
                        line.truncate(total_size as usize);
                        break;
                    } else if g(line, u + 1) == b'\r' && g(line, u + 2) == b'\n' {
                        // Trim escaped CRLF.
                        total_size -= 3;
                        line.truncate(total_size as usize);
                        break;
                    } else if g(line, u + 1) != 0 {
                        // Skip the two-char escape sequence
                        u += 1;
                    }
                }
                u += 1;
            }
            find_off = u;
        }
    }

    /// C: parse_line
    fn parse_line(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        mp: usize,
        parsed_kws: &mut i32,
    ) -> Status {
        let mut r = Status::Ok;
        // The C list is newest-first.
        let opts: Vec<Vec<u8>> = self.entries[mp].options.iter().rev().cloned().collect();
        for iter in &opts {
            let r1 = parse_keyword(ar, self, entry, iter, parsed_kws);
            if r1 < r {
                r = r1;
            }
        }
        if r == Status::Ok && (*parsed_kws & MTREE_HAS_TYPE) == 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Missing type keyword in mtree specification",
            );
            return Status::Warn;
        }
        r
    }

    /// C: parse_file
    fn parse_file(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        mentry: usize,
        use_next: &mut bool,
    ) -> Status {
        self.entries[mentry].used = true;

        // Initialize reasonable defaults.
        entry.set_filetype(AE_IFREG);
        entry.set_size(0);
        self.contents_name.clear();

        // Parse options from this line.
        let mut parsed_kws = 0;
        let mut r = self.parse_line(ar, entry, mentry, &mut parsed_kws);

        if self.entries[mentry].full {
            let name = self.entries[mentry].name.clone();
            entry.copy_pathname(&name[..]);
            // "Full" entries are allowed to have multiple lines and those lines aren't required
            // to be adjacent.
            let mut mp = self.rbtree.get(&name).copied();
            while let Some(m) = mp {
                if self.entries[m].full && !self.entries[m].used {
                    // Later lines override earlier ones.
                    self.entries[m].used = true;
                    let r1 = self.parse_line(ar, entry, m, &mut parsed_kws);
                    if r1 < r {
                        r = r1;
                    }
                }
                mp = self.entries[m].next_dup;
            }
        } else {
            // Relative entries require us to construct the full path and possibly update the
            // current directory.
            let n = self.current_dir.len();
            if n > 0 {
                self.current_dir.push(b'/');
            }
            let name = self.entries[mentry].name.clone();
            self.current_dir.extend_from_slice(&name);
            entry.copy_pathname(&self.current_dir[..]);
            if entry.filetype() != AE_IFDIR {
                self.current_dir.truncate(n);
            }
        }

        if self.checkfs {
            // Try to open and stat the file to get the real size and other file info.
            self.fd = None;
            let path: Vec<u8> = if !self.contents_name.is_empty() {
                self.contents_name.clone()
            } else {
                entry.pathname().unwrap_or(b"").to_vec()
            };
            let ospath = std::ffi::OsStr::from_bytes(&path);

            if entry.filetype() == AE_IFREG || entry.filetype() == AE_IFDIR {
                match File::open(ospath) {
                    Ok(f) => self.fd = Some(f),
                    Err(e) => {
                        let errno = e.raw_os_error().unwrap_or(0);
                        if errno != ENOENT || !self.contents_name.is_empty() {
                            ar.set_error(errno, format!("Can't open {}", lossy(&path)));
                            r = Status::Warn;
                        }
                    }
                }
            }

            let mut st: Option<std::fs::Metadata> = None;
            if self.fd.is_some() {
                match self.fd.as_ref().unwrap().metadata() {
                    Ok(m) => st = Some(m),
                    Err(e) => {
                        ar.set_error(
                            e.raw_os_error().unwrap_or(0),
                            format!("Could not fstat {}", lossy(&path)),
                        );
                        r = Status::Warn;
                        // If we can't stat it, don't keep it open.
                        self.fd = None;
                    }
                }
            } else if let Ok(m) = std::fs::symlink_metadata(ospath) {
                st = Some(m);
            }

            // Check for a mismatch between the type in the specification and the type of the
            // contents object on disk.
            if let Some(st) = &st {
                let mode = st.mode();
                let ft = entry.filetype();
                let fmt = mode & AE_IFMT;
                if (fmt == AE_IFREG && ft == AE_IFREG)
                    || (fmt == AE_IFLNK && ft == AE_IFLNK)
                    || ((mode & AE_IFSOCK) == AE_IFSOCK && ft == AE_IFSOCK)
                    || (fmt == AE_IFCHR && ft == AE_IFCHR)
                    || (fmt == AE_IFBLK && ft == AE_IFBLK)
                    || (fmt == AE_IFDIR && ft == AE_IFDIR)
                    || (fmt == AE_IFIFO && ft == AE_IFIFO)
                {
                    // Types match.
                } else {
                    // Types don't match; bail out gracefully.
                    self.fd = None;
                    if parsed_kws & MTREE_HAS_OPTIONAL != 0 {
                        // It's not an error for an optional entry to not match disk.
                        *use_next = true;
                    } else if r == Status::Ok {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "mtree specification has different type for {}",
                                lossy(entry.pathname().unwrap_or(b""))
                            ),
                        );
                        r = Status::Warn;
                    }
                    return r;
                }
            }

            // If there is a contents file on disk, pick some of the metadata from that file.
            // For most of these, we only set it from the contents if it wasn't already parsed
            // from the specification.
            if let Some(st) = &st {
                let nochange = parsed_kws & MTREE_HAS_NOCHANGE != 0;
                if ((parsed_kws & MTREE_HAS_DEVICE) == 0 || nochange)
                    && (entry.filetype() == AE_IFCHR || entry.filetype() == AE_IFBLK)
                {
                    entry.set_rdev(st.rdev());
                }
                if (parsed_kws & (MTREE_HAS_GID | MTREE_HAS_GNAME)) == 0 || nochange {
                    entry.set_gid(st.gid() as i64);
                }
                if (parsed_kws & (MTREE_HAS_UID | MTREE_HAS_UNAME)) == 0 || nochange {
                    entry.set_uid(st.uid() as i64);
                }
                if (parsed_kws & MTREE_HAS_MTIME) == 0 || nochange {
                    entry.set_mtime(st.mtime(), st.mtime_nsec());
                }
                if (parsed_kws & MTREE_HAS_NLINK) == 0 || nochange {
                    entry.set_nlink(st.nlink() as u32);
                }
                if (parsed_kws & MTREE_HAS_PERM) == 0 || nochange {
                    entry.set_perm(st.mode());
                }
                if (parsed_kws & MTREE_HAS_SIZE) == 0 || nochange {
                    entry.set_size(st.size() as i64);
                }
                entry.set_ino(st.ino() as i64);
                entry.set_dev(st.dev());

                // archive_entry_linkify(mtree->resolver, &entry, &sparse_entry)
                if let Some(resolver) = self.resolver.as_mut() {
                    let mut e = Some(std::mem::replace(entry, Entry::new()));
                    let mut f: Option<Entry> = None;
                    resolver.linkify(&mut e, &mut f);
                    if let Some(e) = e {
                        *entry = e;
                    }
                }
            } else if parsed_kws & MTREE_HAS_OPTIONAL != 0 {
                // Couldn't open the entry, stat it or the on-disk type didn't match. If this
                // entry is optional, just ignore it and read the next header entry.
                *use_next = true;
                return Status::Ok;
            }
        }

        self.cur_size = entry.size();
        self.offset = 0;

        r
    }
}

impl FormatReader for Mtree {
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        mtree_bid(ar)
    }

    /// C: archive_read_format_mtree_options
    fn options(&mut self, _ar: &mut ArchiveRead, key: &str, value: Option<&str>) -> Option<Status> {
        if key == "checkfs" {
            // Allows to read information missing from the mtree from the file system
            self.checkfs = !matches!(value, None | Some(""));
            return Some(Status::Ok);
        }
        // Note: The "warn" return is just to inform the options supervisor that we didn't
        // handle it. It will generate a suitable error if no one used this option.
        Some(Status::Warn)
    }

    /// Read in the entire mtree file into memory on the first request. Then use the next unused
    /// file to satisfy each header request. C: read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        self.fd = None;

        if self.entries.is_empty() {
            let mut resolver = LinkResolver::new();
            resolver.set_strategy(ARCHIVE_FORMAT_MTREE);
            self.resolver = Some(resolver);
            let r = self.read_mtree(ar);
            if r != Status::Ok {
                return r;
            }
        }

        ar.archive.archive_format = self.archive_format;
        ar.archive.archive_format_name = Some(Cow::Borrowed(self.archive_format_name));

        loop {
            let te = match self.this_entry {
                None => return Status::Eof,
                Some(i) => i,
            };
            if self.entries[te].name == b".." {
                self.entries[te].used = true;
                if !self.current_dir.is_empty() {
                    // Roll back current path.
                    let mut p = self.current_dir.len() as isize - 1;
                    while p >= 0 && self.current_dir[p as usize] != b'/' {
                        p -= 1;
                    }
                    if p >= 0 {
                        p -= 1;
                    }
                    self.current_dir.truncate((p + 1) as usize);
                }
            }
            if !self.entries[te].used {
                let mut use_next = false;
                let r = self.parse_file(ar, entry, te, &mut use_next);
                if !use_next {
                    return r;
                }
            }
            self.this_entry = if te + 1 < self.entries.len() { Some(te + 1) } else { None };
        }
    }

    /// C: read_data
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        let fd = match self.fd.as_mut() {
            None => {
                block.offset = 0;
                return Status::Eof;
            }
            Some(f) => f,
        };
        if self.buff.is_empty() {
            self.buff = vec![0u8; 64 * 1024];
        }
        block.offset = self.offset;
        let buffsize = self.buff.len();
        let rem = self.cur_size - self.offset;
        // DEVIATION: the C would read `(size_t)rem` bytes into a 64 KiB buffer when the remaining
        // size is negative; never read more than the buffer holds.
        let bytes_to_read = if rem >= 0 && (buffsize as i64) > rem {
            rem as usize
        } else {
            buffsize
        };
        match fd.read(&mut self.buff[..bytes_to_read]) {
            Err(e) => {
                ar.set_error(e.raw_os_error().unwrap_or(0), "Can't read");
                Status::Warn
            }
            Ok(0) => Status::Eof,
            Ok(n) => {
                self.offset += n as i64;
                block.data.extend_from_slice(&self.buff[..n]);
                Status::Ok
            }
        }
    }

    /// Skip does nothing except possibly close the contents file. C: skip
    fn read_data_skip(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.fd = None;
        Status::Ok
    }

    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.fd = None;
        self.entries.clear();
        self.resolver = None;
        Status::Ok
    }
}

/// C: archive_read_support_format_mtree
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_mtree"
    );
    let _ = ar.register_format("mtree", Box::new(Mtree::new()));
    Status::Ok
}
