//! C: libarchive/archive_write_set_format_gnutar.c
//!
//! Writer for GNU tar format (long names/links via 'L'/'K' pseudo-entries, base-256 numbers).

#![allow(
    clippy::collapsible_if,
    clippy::needless_late_init,
    clippy::needless_range_loop,
    clippy::if_same_then_else,
    clippy::manual_range_contains,
    clippy::manual_div_ceil,
    clippy::manual_is_multiple_of
)]

use std::sync::Arc;

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;
use crate::write::format::entry_filetype_unsupported;
use crate::write::format::ustar::{cs, format_256, options_hdrcharset, prepare_entry};
use crate::write::ArchiveWrite;
use crate::write::{FormatInfo, FormatWriter};

struct Gnutar {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    linkname: Vec<u8>,
    pathname: Vec<u8>,
    uname: Vec<u8>,
    gname: Vec<u8>,
    opt_sconv: Option<Arc<StringConv>>,
    sconv_default: Option<Arc<StringConv>>,
    init_default_conversion: bool,
    cache: SconvCache,
}

const GNUTAR_NAME_OFFSET: usize = 0;
const GNUTAR_NAME_SIZE: usize = 100;
const GNUTAR_MODE_OFFSET: usize = 100;
const GNUTAR_MODE_SIZE: usize = 7;
const GNUTAR_UID_OFFSET: usize = 108;
const GNUTAR_UID_SIZE: usize = 7;
const GNUTAR_UID_MAX_SIZE: usize = 8;
const GNUTAR_GID_OFFSET: usize = 116;
const GNUTAR_GID_SIZE: usize = 7;
const GNUTAR_GID_MAX_SIZE: usize = 8;
const GNUTAR_SIZE_OFFSET: usize = 124;
const GNUTAR_SIZE_SIZE: usize = 11;
const GNUTAR_SIZE_MAX_SIZE: usize = 12;
const GNUTAR_MTIME_OFFSET: usize = 136;
const GNUTAR_MTIME_SIZE: usize = 11;
const GNUTAR_CHECKSUM_OFFSET: usize = 148;
const GNUTAR_TYPEFLAG_OFFSET: usize = 156;
const GNUTAR_LINKNAME_OFFSET: usize = 157;
const GNUTAR_LINKNAME_SIZE: usize = 100;
const GNUTAR_UNAME_OFFSET: usize = 265;
const GNUTAR_UNAME_SIZE: usize = 32;
const GNUTAR_GNAME_OFFSET: usize = 297;
const GNUTAR_GNAME_SIZE: usize = 32;
const GNUTAR_RDEVMAJOR_OFFSET: usize = 329;
const GNUTAR_RDEVMAJOR_SIZE: usize = 6;
const GNUTAR_RDEVMINOR_OFFSET: usize = 337;
const GNUTAR_RDEVMINOR_SIZE: usize = 6;

/// C: `template_header`
fn template_header() -> [u8; 512] {
    let mut h = [0u8; 512];
    h[100..108].copy_from_slice(b"0000000\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(b"00000000000\0");
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar  \0");
    h
}

/// C: `archive_write_set_format_gnutar` (note: the C performs no magic check and does not
/// free a previously installed format).
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    ar.install_format(
        FormatInfo {
            name: "gnutar",
            format: ARCHIVE_FORMAT_TAR_GNUTAR,
            format_name: "GNU tar",
        },
        Box::new(Gnutar {
            entry_bytes_remaining: 0,
            entry_padding: 0,
            linkname: Vec::new(),
            pathname: Vec::new(),
            uname: Vec::new(),
            gname: Vec::new(),
            opt_sconv: None,
            sconv_default: None,
            init_default_conversion: false,
            cache: SconvCache::new(),
        }),
    );
    Status::Ok
}

fn owned(p: Option<std::borrow::Cow<'_, [u8]>>) -> Vec<u8> {
    p.map(|c| c.into_owned()).unwrap_or_default()
}

impl Gnutar {
    /// C: `archive_write_gnutar_header` body after the sconv setup; returns `ret`.
    fn header_inner(
        &mut self,
        ar: &mut ArchiveWrite,
        entry: &mut Entry,
        sconv: Option<&StringConv>,
    ) -> Status {
        let mut ret2 = Status::Ok;
        let cname = sconv.map_or("", |s| s.charset_name()).to_string();

        let (r, p) = entry.pathname_l(sconv);
        self.pathname = owned(p);
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    cs(entry.pathname()),
                    cname
                ),
            );
            ret2 = Status::Warn;
        }
        let (r, p) = entry.uname_l(sconv);
        self.uname = owned(p);
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Can't translate uname '{}' to {}", cs(entry.uname()), cname),
            );
            ret2 = Status::Warn;
        }
        let (r, p) = entry.gname_l(sconv);
        self.gname = owned(p);
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Can't translate gname '{}' to {}", cs(entry.gname()), cname),
            );
            ret2 = Status::Warn;
        }

        // If linkname is longer than 100 chars we need to add a 'K' header.
        let (r, p) = entry.hardlink_l(sconv);
        self.linkname = owned(p);
        if r != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate linkname '{}' to {}",
                    cs(entry.hardlink()),
                    cname
                ),
            );
            ret2 = Status::Warn;
        }
        if self.linkname.is_empty() {
            let (r, p) = entry.symlink_l(sconv);
            self.linkname = owned(p);
            if r != 0 {
                // (sic) the C reports the hardlink here
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate linkname '{}' to {}",
                        cs(entry.hardlink()),
                        cname
                    ),
                );
                ret2 = Status::Warn;
            }
        }
        let mut buff = [0u8; 512];
        let mut ret: Status;
        if self.linkname.len() > GNUTAR_LINKNAME_SIZE {
            let length = self.linkname.len() + 1;
            let mut temp = Entry::new();

            // Uname/gname here don't really matter since no one reads them; these are the
            // values that GNU tar happens to use on FreeBSD.
            temp.set_uname("root");
            temp.set_gname("wheel");

            temp.set_pathname("././@LongLink");
            temp.set_size(length as i64);
            ret = self.format_header(ar, &mut buff, &temp, b'K');
            if ret < Status::Warn {
                return ret;
            }
            ret = ar.write_output(&buff);
            if ret < Status::Warn {
                return ret;
            }
            // Write name and trailing null byte.
            let mut v = self.linkname.clone();
            v.push(0);
            ret = ar.write_output(&v);
            if ret < Status::Warn {
                return ret;
            }
            // Pad to 512 bytes.
            ret = ar.write_nulls(0x1ff & length.wrapping_neg());
            if ret < Status::Warn {
                return ret;
            }
        }

        // If pathname is longer than 100 chars we need to add an 'L' header.
        if self.pathname.len() > GNUTAR_NAME_SIZE {
            let length = self.pathname.len() + 1;
            let mut temp = Entry::new();

            temp.set_uname("root");
            temp.set_gname("wheel");

            temp.set_pathname("././@LongName");
            temp.set_size(length as i64);
            ret = self.format_header(ar, &mut buff, &temp, b'L');
            if ret < Status::Warn {
                return ret;
            }
            ret = ar.write_output(&buff);
            if ret < Status::Warn {
                return ret;
            }
            // Write pathname + trailing null byte.
            let mut v = self.pathname.clone();
            v.push(0);
            ret = ar.write_output(&v);
            if ret < Status::Warn {
                return ret;
            }
            // Pad to multiple of 512 bytes.
            ret = ar.write_nulls(0x1ff & length.wrapping_neg());
            if ret < Status::Warn {
                return ret;
            }
        }

        let tartype = if entry.hardlink_is_set() {
            b'1'
        } else {
            match entry.filetype() {
                AE_IFREG => b'0',
                AE_IFLNK => b'2',
                AE_IFCHR => b'3',
                AE_IFBLK => b'4',
                AE_IFDIR => b'5',
                AE_IFIFO => b'6',
                _ => {
                    // AE_IFSOCK and unknown
                    entry_filetype_unsupported(ar, entry, "gnutar");
                    return Status::Failed;
                }
            }
        };

        ret = self.format_header(ar, &mut buff, entry, tartype);
        if ret < Status::Warn {
            return ret;
        }
        if ret2 < ret {
            ret = ret2;
        }
        ret2 = ar.write_output(&buff);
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

    /// C: `archive_format_gnutar_header`
    fn format_header(
        &self,
        ar: &mut ArchiveWrite,
        h: &mut [u8; 512],
        entry: &Entry,
        tartype: u8,
    ) -> Status {
        let mut ret = Status::Ok;

        // The "template header" already includes the signature, various end-of-field markers,
        // and other required elements.
        *h = template_header();

        let special = tartype == b'K' || tartype == b'L';
        let temp_p: Vec<u8>;
        let p: &[u8];
        if special {
            temp_p = entry.pathname().unwrap_or(&[]).to_vec();
            let n = temp_p.iter().position(|&c| c == 0).unwrap_or(temp_p.len());
            p = &temp_p[..n];
        } else {
            p = &self.pathname;
        }
        let copy_length = p.len().min(GNUTAR_NAME_SIZE);
        h[GNUTAR_NAME_OFFSET..GNUTAR_NAME_OFFSET + copy_length].copy_from_slice(&p[..copy_length]);

        let mut copy_length = self.linkname.len();
        if copy_length > 0 {
            if copy_length > GNUTAR_LINKNAME_SIZE {
                copy_length = GNUTAR_LINKNAME_SIZE;
            }
            h[GNUTAR_LINKNAME_OFFSET..GNUTAR_LINKNAME_OFFSET + copy_length]
                .copy_from_slice(&self.linkname[..copy_length]);
        }

        // TODO (C): How does GNU tar handle unames longer than GNUTAR_uname_size?
        let tu: Vec<u8>;
        let p: &[u8] = if special {
            tu = cstr(entry.uname().unwrap_or(&[])).to_vec();
            &tu
        } else {
            &self.uname
        };
        let mut copy_length = p.len();
        if copy_length > 0 {
            if copy_length > GNUTAR_UNAME_SIZE {
                copy_length = GNUTAR_UNAME_SIZE;
            }
            h[GNUTAR_UNAME_OFFSET..GNUTAR_UNAME_OFFSET + copy_length]
                .copy_from_slice(&p[..copy_length]);
        }

        let tg: Vec<u8>;
        let p: &[u8] = if special {
            tg = cstr(entry.gname().unwrap_or(&[])).to_vec();
            &tg
        } else {
            &self.gname
        };
        let mut copy_length = p.len();
        if copy_length > 0 {
            if cstr(p).len() > GNUTAR_GNAME_SIZE {
                copy_length = GNUTAR_GNAME_SIZE;
            }
            h[GNUTAR_GNAME_OFFSET..GNUTAR_GNAME_OFFSET + copy_length]
                .copy_from_slice(&p[..copy_length]);
        }

        // By truncating the mode here, we ensure it always fits.
        format_octal(
            (entry.mode() & 0o7777) as i64,
            &mut h[GNUTAR_MODE_OFFSET..],
            GNUTAR_MODE_SIZE,
        );

        // GNU tar supports base-256 here, so should never overflow.
        if format_number(
            entry.uid(),
            &mut h[GNUTAR_UID_OFFSET..],
            GNUTAR_UID_SIZE,
            GNUTAR_UID_MAX_SIZE,
        ) {
            ar.set_error(
                ERANGE,
                format!(
                    "Numeric user ID {} too large for gnutar format",
                    entry.uid()
                ),
            );
            ret = Status::Failed;
        }

        if format_number(
            entry.gid(),
            &mut h[GNUTAR_GID_OFFSET..],
            GNUTAR_GID_SIZE,
            GNUTAR_GID_MAX_SIZE,
        ) {
            ar.set_error(
                ERANGE,
                format!(
                    "Numeric group ID {} too large for gnutar format",
                    entry.gid()
                ),
            );
            ret = Status::Failed;
        }

        if format_number(
            entry.size(),
            &mut h[GNUTAR_SIZE_OFFSET..],
            GNUTAR_SIZE_SIZE,
            GNUTAR_SIZE_MAX_SIZE,
        ) {
            ar.set_error(ERANGE, "File size out of range");
            ret = Status::Failed;
        }

        // Shouldn't overflow before 2106, since mtime field is 33 bits.
        format_octal(
            entry.mtime(),
            &mut h[GNUTAR_MTIME_OFFSET..],
            GNUTAR_MTIME_SIZE,
        );

        if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
            if format_octal(
                entry.rdevmajor() as i64,
                &mut h[GNUTAR_RDEVMAJOR_OFFSET..],
                GNUTAR_RDEVMAJOR_SIZE,
            ) {
                ar.set_error(ERANGE, "Major device number too large for gnutar format");
                ret = Status::Failed;
            }

            if format_octal(
                entry.rdevminor() as i64,
                &mut h[GNUTAR_RDEVMINOR_OFFSET..],
                GNUTAR_RDEVMINOR_SIZE,
            ) {
                ar.set_error(ERANGE, "Minor device number too large for gnutar format");
                ret = Status::Failed;
            }
        }

        h[GNUTAR_TYPEFLAG_OFFSET] = tartype;

        let mut checksum: u32 = 0;
        for &b in h.iter() {
            checksum = checksum.wrapping_add(b as u32);
        }
        h[GNUTAR_CHECKSUM_OFFSET + 6] = 0; // Can't be pre-set in the template.
        format_octal(checksum as i64, &mut h[GNUTAR_CHECKSUM_OFFSET..], 6);
        ret
    }
}

fn cstr(p: &[u8]) -> &[u8] {
    let n = p.iter().position(|&c| c == 0).unwrap_or(p.len());
    &p[..n]
}

impl FormatWriter for Gnutar {
    // C: archive_write_gnutar_options
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        options_hdrcharset(
            ar,
            &mut self.cache,
            &mut self.opt_sconv,
            "gnutar",
            key,
            value,
        )
    }

    // C: archive_write_gnutar_header
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        // Setup default string conversion.
        let sconv = match &self.opt_sconv {
            None => {
                if !self.init_default_conversion {
                    self.sconv_default = self.cache.default_conversion();
                    self.init_default_conversion = true;
                }
                self.sconv_default.clone()
            }
            Some(s) => Some(s.clone()),
        };

        prepare_entry(entry);
        self.header_inner(ar, entry, sconv.as_deref())
    }

    // C: archive_write_gnutar_data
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

    // C: archive_write_gnutar_finish_entry
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let ret = ar.write_nulls((self.entry_bytes_remaining + self.entry_padding) as usize);
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        ret
    }

    // C: archive_write_gnutar_close
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        ar.write_nulls(512 * 2)
    }
}

/// C: `format_number`: a number into a field, falling back to base-256 if necessary.
fn format_number(v: i64, p: &mut [u8], s: usize, maxsize: usize) -> bool {
    let limit: i64 = 1i64 << (s * 3);
    if v < limit {
        return format_octal(v, p, s);
    }
    format_256(v, p, maxsize)
}

/// C: `format_octal` (gnutar variant: negative values become 0, no error).
fn format_octal(mut v: i64, p: &mut [u8], s: usize) -> bool {
    let len = s;

    // Octal values can't be negative, so use 0.
    if v < 0 {
        v = 0;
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
