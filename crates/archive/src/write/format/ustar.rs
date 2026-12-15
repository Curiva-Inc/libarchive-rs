//! C: libarchive/archive_write_set_format_ustar.c
//!
//! Writer for the POSIX 'ustar' format.  `format_header_ustar` is shared with the pax writer
//! (C: `__archive_write_format_header_ustar`).

use std::sync::Arc;

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;
use crate::write::format::entry_filetype_unsupported;
use crate::write::ArchiveWrite;
use crate::write::{FormatInfo, FormatWriter};

/// `ENAMETOOLONG` (Linux value).
pub(crate) const ENAMETOOLONG: i32 = 36;

struct Ustar {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    opt_sconv: Option<Arc<StringConv>>,
    sconv_default: Option<Arc<StringConv>>,
    init_default_conversion: bool,
    cache: SconvCache,
}

const USTAR_NAME_OFFSET: usize = 0;
const USTAR_NAME_SIZE: usize = 100;
const USTAR_MODE_OFFSET: usize = 100;
const USTAR_MODE_SIZE: usize = 6;
const USTAR_MODE_MAX_SIZE: usize = 8;
const USTAR_UID_OFFSET: usize = 108;
const USTAR_UID_SIZE: usize = 6;
const USTAR_UID_MAX_SIZE: usize = 8;
const USTAR_GID_OFFSET: usize = 116;
const USTAR_GID_SIZE: usize = 6;
const USTAR_GID_MAX_SIZE: usize = 8;
const USTAR_SIZE_OFFSET: usize = 124;
const USTAR_SIZE_SIZE: usize = 11;
const USTAR_SIZE_MAX_SIZE: usize = 12;
const USTAR_MTIME_OFFSET: usize = 136;
const USTAR_MTIME_SIZE: usize = 11;
const USTAR_MTIME_MAX_SIZE: usize = 11;
const USTAR_CHECKSUM_OFFSET: usize = 148;
const USTAR_TYPEFLAG_OFFSET: usize = 156;
const USTAR_LINKNAME_OFFSET: usize = 157;
const USTAR_LINKNAME_SIZE: usize = 100;
const USTAR_UNAME_OFFSET: usize = 265;
const USTAR_UNAME_SIZE: usize = 32;
const USTAR_GNAME_OFFSET: usize = 297;
const USTAR_GNAME_SIZE: usize = 32;
const USTAR_RDEVMAJOR_OFFSET: usize = 329;
const USTAR_RDEVMAJOR_SIZE: usize = 6;
const USTAR_RDEVMAJOR_MAX_SIZE: usize = 8;
const USTAR_RDEVMINOR_OFFSET: usize = 337;
const USTAR_RDEVMINOR_SIZE: usize = 6;
const USTAR_RDEVMINOR_MAX_SIZE: usize = 8;
const USTAR_PREFIX_OFFSET: usize = 345;
const USTAR_PREFIX_SIZE: usize = 155;

/// C: `template_header` (a filled-in copy of the header for initialization).
fn template_header() -> [u8; 512] {
    let mut h = [0u8; 512];
    h[100..108].copy_from_slice(b"000000 \0");
    h[108..116].copy_from_slice(b"000000 \0");
    h[116..124].copy_from_slice(b"000000 \0");
    h[124..136].copy_from_slice(b"00000000000 ");
    h[136..148].copy_from_slice(b"00000000000 ");
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[329..337].copy_from_slice(b"000000 \0");
    h[337..345].copy_from_slice(b"000000 \0");
    h
}

/// C: `archive_write_set_format_ustar`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_ustar"
    );
    ar.install_format(
        FormatInfo {
            name: "ustar",
            format: ARCHIVE_FORMAT_TAR_USTAR,
            format_name: "POSIX ustar",
        },
        Box::new(Ustar {
            entry_bytes_remaining: 0,
            entry_padding: 0,
            opt_sconv: None,
            sconv_default: None,
            init_default_conversion: false,
            cache: SconvCache::new(),
        }),
    );
    Status::Ok
}

/// `strlen` of a possibly NUL-terminated byte string.
pub(crate) fn cstrlen(p: &[u8]) -> usize {
    p.iter().position(|&c| c == 0).unwrap_or(p.len())
}

/// `%s` rendering of an optional C string.
pub(crate) fn cs(p: Option<&[u8]>) -> String {
    match p {
        None => "(null)".to_string(),
        Some(p) => String::from_utf8_lossy(&p[..cstrlen(p)]).into_owned(),
    }
}

/// C: `archive_write_ustar_options` shared body for `hdrcharset`; `None` = not our key.
pub(crate) fn options_hdrcharset(
    ar: &mut ArchiveWrite,
    cache: &mut SconvCache,
    opt_sconv: &mut Option<Arc<StringConv>>,
    format_name: &str,
    key: &str,
    val: Option<&str>,
) -> Option<Status> {
    let mut ret = Status::Failed;
    if key == "hdrcharset" {
        match val {
            None | Some("") => ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("{format_name}: hdrcharset option needs a character-set name"),
            ),
            Some(v) => match cache.to_charset(v, false) {
                Ok(sc) => {
                    *opt_sconv = Some(sc);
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
    // Note: The "warn" return is just to inform the options supervisor that we didn't handle
    // it.  It will generate a suitable error if no one used this option.
    Some(Status::Warn)
}

/// Common prologue of the ustar/v7tar/gnutar header writers: the "Only regular files have
/// data" rule and the trailing '/' on directories.
pub(crate) fn prepare_entry(entry: &mut Entry) {
    // Only regular files (not hardlinks) have data.
    if entry.hardlink().is_some() || entry.symlink().is_some() || entry.filetype() != AE_IFREG {
        entry.set_size(0);
    }

    if entry.filetype() == AE_IFDIR {
        // Ensure a trailing '/'.  Modify the entry so the client sees the change.
        let p = entry.pathname().map(|p| p.to_vec());
        if let Some(p) = p {
            let p = &p[..cstrlen(&p)];
            if !p.is_empty() && p[p.len() - 1] != b'/' {
                let mut s = p.to_vec();
                s.push(b'/');
                entry.copy_pathname(&s[..]);
            }
        }
    }
}

impl Ustar {
    fn sconv(&mut self) -> Option<Arc<StringConv>> {
        // Setup default string conversion.
        match &self.opt_sconv {
            None => {
                if !self.init_default_conversion {
                    self.sconv_default = self.cache.default_conversion();
                    self.init_default_conversion = true;
                }
                self.sconv_default.clone()
            }
            Some(s) => Some(s.clone()),
        }
    }
}

impl FormatWriter for Ustar {
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        options_hdrcharset(
            ar,
            &mut self.cache,
            &mut self.opt_sconv,
            "ustar",
            key,
            value,
        )
    }

    // C: archive_write_ustar_header
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let sconv = self.sconv();

        // Sanity check.
        if entry.pathname().is_none() {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in tar file without pathname",
            );
            return Status::Failed;
        }

        prepare_entry(entry);

        let mut buff = [0u8; 512];
        let mut ret = format_header_ustar(ar, &mut buff, entry, -1, true, sconv.as_deref());
        if ret < Status::Warn {
            return ret;
        }
        let ret2 = ar.write_output(&buff);
        if ret2 < Status::Warn {
            return ret2;
        }
        if ret2 < ret {
            ret = ret2;
        }

        self.entry_bytes_remaining = entry.size() as u64;
        self.entry_padding = 0x1ff & (entry.size() as u64).wrapping_neg();
        ret
    }

    // C: archive_write_ustar_data
    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        let mut s = data.len();
        if s as u64 > self.entry_bytes_remaining {
            s = self.entry_bytes_remaining as usize;
        }
        let ret = ar.write_output(&data[..s]);
        self.entry_bytes_remaining -= s as u64;
        if ret != Status::Ok {
            return ret as isize;
        }
        s as isize
    }

    // C: archive_write_ustar_finish_entry
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let ret = ar.write_nulls((self.entry_bytes_remaining + self.entry_padding) as usize);
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        ret
    }

    // C: archive_write_ustar_close
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        ar.write_nulls(512 * 2)
    }
}

/// Copy `src` into `h` at `off` (C `memcpy`).
fn put(h: &mut [u8; 512], off: usize, src: &[u8]) {
    h[off..off + src.len()].copy_from_slice(src);
}

/// Report a failed string conversion (`Can't translate <what> '%s' to %s`).
fn translate_error(
    ar: &mut ArchiveWrite,
    what: &str,
    p: Option<&[u8]>,
    sconv: Option<&StringConv>,
) {
    ar.set_error(
        ARCHIVE_ERRNO_FILE_FORMAT,
        format!(
            "Can't translate {what} '{}' to {}",
            cs(p),
            sconv.map_or("", |s| s.charset_name())
        ),
    );
}

/// C: `__archive_write_format_header_ustar`
///
/// Format a basic 512-byte "ustar" header.  Returns a failure status if a field overflowed.
/// Note that this always formats as much of the header as possible.  If `strict` is false it
/// will extend numeric fields as necessary (overwriting terminators or using base-256
/// extensions).  Exported so that other 'tar' formats can use it.
pub(crate) fn format_header_ustar(
    ar: &mut ArchiveWrite,
    h: &mut [u8; 512],
    entry: &Entry,
    tartype: i32,
    strict: bool,
    sconv: Option<&StringConv>,
) -> Status {
    let mut ret = Status::Ok;
    let mut mytartype: i32 = -1;

    // The "template header" already includes the "ustar" signature, various end-of-field
    // markers and other required elements.
    *h = template_header();

    // Because the block is already null-filled, and strings are allowed to exactly fill their
    // destination (without null), I use memcpy(dest, src, strlen()) here a lot to copy strings.
    let (r, pp) = entry.pathname_l(sconv);
    let pp: Option<Vec<u8>> = pp.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "pathname", pp.as_deref(), sconv);
        ret = Status::Warn;
    }
    let ppb: &[u8] = pp.as_deref().unwrap_or(&[]);
    let mut copy_length = ppb.len();
    if copy_length <= USTAR_NAME_SIZE {
        put(h, USTAR_NAME_OFFSET, ppb);
    } else {
        // Store in two pieces, splitting at a '/'.
        let start = copy_length - USTAR_NAME_SIZE - 1;
        let find = |from: usize| -> Option<usize> {
            ppb[from..]
                .iter()
                .position(|&c| c == b'/' || c == 0)
                .and_then(|i| {
                    if ppb[from + i] == b'/' {
                        Some(from + i)
                    } else {
                        None
                    }
                })
        };
        let mut p = find(start);
        // Look for the next '/' if we chose the first character as the separator.  (ustar
        // format doesn't permit an empty prefix.)
        if p == Some(0) {
            p = find(1);
        }
        // Fail if the name won't fit.
        match p {
            None => {
                // No separator.
                ar.set_error(ENAMETOOLONG, "Pathname too long");
                ret = Status::Failed;
            }
            Some(p) if p + 1 >= ppb.len() || ppb[p + 1] == 0 => {
                // The only feasible separator is a final '/'; this would result in a non-empty
                // prefix and an empty name, which POSIX doesn't explicitly forbid, but it just
                // feels wrong.
                ar.set_error(ENAMETOOLONG, "Pathname too long");
                ret = Status::Failed;
            }
            Some(p) if p > USTAR_PREFIX_SIZE => {
                // Prefix is too long.
                ar.set_error(ENAMETOOLONG, "Pathname too long");
                ret = Status::Failed;
            }
            Some(p) => {
                // Copy prefix and remainder to appropriate places.
                put(h, USTAR_PREFIX_OFFSET, &ppb[..p]);
                put(h, USTAR_NAME_OFFSET, &ppb[p + 1..copy_length]);
            }
        }
    }

    let (r, p) = entry.hardlink_l(sconv);
    let mut p: Option<Vec<u8>> = p.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "linkname", p.as_deref(), sconv);
        ret = Status::Warn;
    }
    copy_length = p.as_ref().map_or(0, |v| v.len());
    if copy_length > 0 {
        mytartype = b'1' as i32;
    } else {
        let (r, sp) = entry.symlink_l(sconv);
        p = sp.map(|c| c.into_owned());
        if r != 0 {
            translate_error(ar, "linkname", p.as_deref(), sconv);
            ret = Status::Warn;
        }
        copy_length = p.as_ref().map_or(0, |v| v.len());
    }
    if copy_length > 0 {
        if copy_length > USTAR_LINKNAME_SIZE {
            ar.set_error(ENAMETOOLONG, "Link contents too long");
            ret = Status::Failed;
            copy_length = USTAR_LINKNAME_SIZE;
        }
        put(
            h,
            USTAR_LINKNAME_OFFSET,
            &p.as_ref().unwrap()[..copy_length],
        );
    }

    let (r, p) = entry.uname_l(sconv);
    let p: Option<Vec<u8>> = p.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "uname", p.as_deref(), sconv);
        ret = Status::Warn;
    }
    copy_length = p.as_ref().map_or(0, |v| v.len());
    if copy_length > 0 {
        if copy_length > USTAR_UNAME_SIZE {
            if tartype != b'x' as i32 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Username too long");
                ret = Status::Failed;
            }
            copy_length = USTAR_UNAME_SIZE;
        }
        put(h, USTAR_UNAME_OFFSET, &p.as_ref().unwrap()[..copy_length]);
    }

    let (r, p) = entry.gname_l(sconv);
    let p: Option<Vec<u8>> = p.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "gname", p.as_deref(), sconv);
        ret = Status::Warn;
    }
    copy_length = p.as_ref().map_or(0, |v| v.len());
    if copy_length > 0 {
        let pv = p.as_ref().unwrap();
        if cstrlen(pv) > USTAR_GNAME_SIZE {
            if tartype != b'x' as i32 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Group name too long");
                ret = Status::Failed;
            }
            copy_length = USTAR_GNAME_SIZE;
        }
        put(h, USTAR_GNAME_OFFSET, &pv[..copy_length]);
    }

    if format_number(
        (entry.mode() & 0o7777) as i64,
        &mut h[USTAR_MODE_OFFSET..],
        USTAR_MODE_SIZE,
        USTAR_MODE_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric mode too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.uid(),
        &mut h[USTAR_UID_OFFSET..],
        USTAR_UID_SIZE,
        USTAR_UID_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric user ID too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.gid(),
        &mut h[USTAR_GID_OFFSET..],
        USTAR_GID_SIZE,
        USTAR_GID_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric group ID too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.size(),
        &mut h[USTAR_SIZE_OFFSET..],
        USTAR_SIZE_SIZE,
        USTAR_SIZE_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "File size out of range");
        ret = Status::Failed;
    }

    if format_number(
        entry.mtime(),
        &mut h[USTAR_MTIME_OFFSET..],
        USTAR_MTIME_SIZE,
        USTAR_MTIME_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "File modification time too large");
        ret = Status::Failed;
    }

    if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
        if format_number(
            entry.rdevmajor() as i64,
            &mut h[USTAR_RDEVMAJOR_OFFSET..],
            USTAR_RDEVMAJOR_SIZE,
            USTAR_RDEVMAJOR_MAX_SIZE,
            strict,
        ) {
            ar.set_error(ERANGE, "Major device number too large");
            ret = Status::Failed;
        }

        if format_number(
            entry.rdevminor() as i64,
            &mut h[USTAR_RDEVMINOR_OFFSET..],
            USTAR_RDEVMINOR_SIZE,
            USTAR_RDEVMINOR_MAX_SIZE,
            strict,
        ) {
            ar.set_error(ERANGE, "Minor device number too large");
            ret = Status::Failed;
        }
    }

    if tartype >= 0 {
        h[USTAR_TYPEFLAG_OFFSET] = tartype as u8;
    } else if mytartype >= 0 {
        h[USTAR_TYPEFLAG_OFFSET] = mytartype as u8;
    } else {
        match entry.filetype() {
            AE_IFREG => h[USTAR_TYPEFLAG_OFFSET] = b'0',
            AE_IFLNK => h[USTAR_TYPEFLAG_OFFSET] = b'2',
            AE_IFCHR => h[USTAR_TYPEFLAG_OFFSET] = b'3',
            AE_IFBLK => h[USTAR_TYPEFLAG_OFFSET] = b'4',
            AE_IFDIR => h[USTAR_TYPEFLAG_OFFSET] = b'5',
            AE_IFIFO => h[USTAR_TYPEFLAG_OFFSET] = b'6',
            _ => {
                // AE_IFSOCK and unknown
                entry_filetype_unsupported(ar, entry, "ustar");
                ret = Status::Failed;
            }
        }
    }

    let mut checksum: u32 = 0;
    for &b in h.iter() {
        checksum = checksum.wrapping_add(b as u32);
    }
    h[USTAR_CHECKSUM_OFFSET + 6] = 0; // Can't be pre-set in the template.
                                      // h[USTAR_CHECKSUM_OFFSET + 7] = ' ' is pre-set in the template.
    format_octal(checksum as i64, &mut h[USTAR_CHECKSUM_OFFSET..], 6);
    ret
}

/// C: `format_number`: format a number into a field, with some intelligence.  Returns true on
/// overflow (C: nonzero).
pub(crate) fn format_number(
    v: i64,
    p: &mut [u8],
    mut s: usize,
    maxsize: usize,
    strict: bool,
) -> bool {
    let mut limit: i64 = 1i64 << (s * 3);

    // "Strict" only permits octal values with proper termination.
    if strict {
        return format_octal(v, p, s);
    }

    // In non-strict mode, we allow the number to overwrite one or more bytes of the field
    // termination.  Even old tar implementations should be able to handle this with no problem.
    if v >= 0 {
        while s <= maxsize {
            if v < limit {
                return format_octal(v, p, s);
            }
            s += 1;
            limit = limit.wrapping_shl(3);
        }
    }

    // Base-256 can handle any number, positive or negative.
    format_256(v, p, maxsize)
}

/// C: `format_256`: format a number into the specified field using base-256.
pub(crate) fn format_256(mut v: i64, p: &mut [u8], s: usize) -> bool {
    let mut i = s;
    while i > 0 {
        i -= 1;
        p[i] = (v & 0xff) as u8;
        v >>= 8;
    }
    p[0] |= 0x80; // Set the base-256 marker bit.
    false
}

/// C: `format_octal`: format a number into the specified field.  Returns true on overflow.
pub(crate) fn format_octal(mut v: i64, p: &mut [u8], s: usize) -> bool {
    let len = s;

    // Octal values can't be negative, so use 0.
    if v < 0 {
        for b in p.iter_mut().take(len) {
            *b = b'0';
        }
        return true;
    }

    let mut i = s; // Start at the end and work backwards.
    while i > 0 {
        i -= 1;
        p[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }

    if v == 0 {
        return false;
    }

    // If it overflowed, fill field with max value.
    for b in p.iter_mut().take(len) {
        *b = b'7';
    }
    true
}
