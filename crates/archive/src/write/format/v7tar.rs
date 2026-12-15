//! C: libarchive/archive_write_set_format_v7tar.c
//!
//! Writer for the old V7 'tar' format.

use std::sync::Arc;

use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;
use crate::write::format::entry_filetype_unsupported;
use crate::write::format::ustar::{
    cs, format_number, format_octal, options_hdrcharset, prepare_entry, ENAMETOOLONG,
};
use crate::write::{FormatInfo, FormatWriter};
use crate::write::ArchiveWrite;

struct V7tar {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    opt_sconv: Option<Arc<StringConv>>,
    sconv_default: Option<Arc<StringConv>>,
    init_default_conversion: bool,
    cache: SconvCache,
}

const V7TAR_NAME_OFFSET: usize = 0;
const V7TAR_NAME_SIZE: usize = 100;
const V7TAR_MODE_OFFSET: usize = 100;
const V7TAR_MODE_SIZE: usize = 6;
const V7TAR_MODE_MAX_SIZE: usize = 8;
const V7TAR_UID_OFFSET: usize = 108;
const V7TAR_UID_SIZE: usize = 6;
const V7TAR_UID_MAX_SIZE: usize = 8;
const V7TAR_GID_OFFSET: usize = 116;
const V7TAR_GID_SIZE: usize = 6;
const V7TAR_GID_MAX_SIZE: usize = 8;
const V7TAR_SIZE_OFFSET: usize = 124;
const V7TAR_SIZE_SIZE: usize = 11;
const V7TAR_SIZE_MAX_SIZE: usize = 12;
const V7TAR_MTIME_OFFSET: usize = 136;
const V7TAR_MTIME_SIZE: usize = 11;
const V7TAR_MTIME_MAX_SIZE: usize = 12;
const V7TAR_CHECKSUM_OFFSET: usize = 148;
const V7TAR_TYPEFLAG_OFFSET: usize = 156;
const V7TAR_LINKNAME_OFFSET: usize = 157;
const V7TAR_LINKNAME_SIZE: usize = 100;

/// C: `template_header`
fn template_header() -> [u8; 512] {
    let mut h = [0u8; 512];
    h[100..108].copy_from_slice(b"000000 \0");
    h[108..116].copy_from_slice(b"000000 \0");
    h[116..124].copy_from_slice(b"000000 \0");
    h[124..136].copy_from_slice(b"00000000000 ");
    h[136..148].copy_from_slice(b"00000000000 ");
    h[148..156].copy_from_slice(b"        ");
    h
}

/// C: `archive_write_set_format_v7tar`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_v7tar"
    );
    ar.install_format(
        FormatInfo {
            name: "tar (non-POSIX)",
            format: ARCHIVE_FORMAT_TAR,
            format_name: "tar (non-POSIX)",
        },
        Box::new(V7tar {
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

impl FormatWriter for V7tar {
    // C: archive_write_v7tar_options (error messages use a->format_name)
    fn options(
        &mut self,
        ar: &mut ArchiveWrite,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        options_hdrcharset(
            ar,
            &mut self.cache,
            &mut self.opt_sconv,
            "tar (non-POSIX)",
            key,
            value,
        )
    }

    // C: archive_write_v7tar_header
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
        let mut ret = format_header_v7tar(ar, &mut buff, entry, true, sconv.as_deref());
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

    // C: archive_write_v7tar_data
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

    // C: archive_write_v7tar_finish_entry
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let ret = ar.write_nulls((self.entry_bytes_remaining + self.entry_padding) as usize);
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        ret
    }

    // C: archive_write_v7tar_close
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        ar.write_nulls(512 * 2)
    }
}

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

/// C: `format_header_v7tar`: format a basic 512-byte "v7tar" header.
fn format_header_v7tar(
    ar: &mut ArchiveWrite,
    h: &mut [u8; 512],
    entry: &Entry,
    strict: bool,
    sconv: Option<&StringConv>,
) -> Status {
    let mut ret = Status::Ok;
    let mut mytartype: i32 = -1;

    *h = template_header();

    let (r, pp) = entry.pathname_l(sconv);
    let pp: Option<Vec<u8>> = pp.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "pathname", pp.as_deref(), sconv);
        ret = Status::Warn;
    }
    let ppb: &[u8] = pp.as_deref().unwrap_or(&[]);
    let copy_length = ppb.len();
    if (strict && copy_length < V7TAR_NAME_SIZE) || (!strict && copy_length <= V7TAR_NAME_SIZE) {
        h[V7TAR_NAME_OFFSET..V7TAR_NAME_OFFSET + copy_length].copy_from_slice(ppb);
    } else {
        // Prefix is too long.
        ar.set_error(ENAMETOOLONG, "Pathname too long");
        ret = Status::Failed;
    }

    let (r, p) = entry.hardlink_l(sconv);
    let mut p: Option<Vec<u8>> = p.map(|c| c.into_owned());
    if r != 0 {
        translate_error(ar, "linkname", p.as_deref(), sconv);
        ret = Status::Warn;
    }
    let mut copy_length = p.as_ref().map_or(0, |v| v.len());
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
        if copy_length >= V7TAR_LINKNAME_SIZE {
            ar.set_error(ENAMETOOLONG, "Link contents too long");
            ret = Status::Failed;
            copy_length = V7TAR_LINKNAME_SIZE;
        }
        h[V7TAR_LINKNAME_OFFSET..V7TAR_LINKNAME_OFFSET + copy_length]
            .copy_from_slice(&p.as_ref().unwrap()[..copy_length]);
    }

    if format_number(
        (entry.mode() & 0o7777) as i64,
        &mut h[V7TAR_MODE_OFFSET..],
        V7TAR_MODE_SIZE,
        V7TAR_MODE_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric mode too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.uid(),
        &mut h[V7TAR_UID_OFFSET..],
        V7TAR_UID_SIZE,
        V7TAR_UID_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric user ID too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.gid(),
        &mut h[V7TAR_GID_OFFSET..],
        V7TAR_GID_SIZE,
        V7TAR_GID_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "Numeric group ID too large");
        ret = Status::Failed;
    }

    if format_number(
        entry.size(),
        &mut h[V7TAR_SIZE_OFFSET..],
        V7TAR_SIZE_SIZE,
        V7TAR_SIZE_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "File size out of range");
        ret = Status::Failed;
    }

    if format_number(
        entry.mtime(),
        &mut h[V7TAR_MTIME_OFFSET..],
        V7TAR_MTIME_SIZE,
        V7TAR_MTIME_MAX_SIZE,
        strict,
    ) {
        ar.set_error(ERANGE, "File modification time too large");
        ret = Status::Failed;
    }

    if mytartype >= 0 {
        h[V7TAR_TYPEFLAG_OFFSET] = mytartype as u8;
    } else {
        match entry.filetype() {
            AE_IFREG | AE_IFDIR => {}
            AE_IFLNK => h[V7TAR_TYPEFLAG_OFFSET] = b'2',
            _ => {
                // AE_IFBLK, AE_IFCHR, AE_IFIFO, AE_IFSOCK and unknown
                entry_filetype_unsupported(ar, entry, "v7tar");
                ret = Status::Failed;
            }
        }
    }

    let mut checksum: u32 = 0;
    for &b in h.iter() {
        checksum = checksum.wrapping_add(b as u32);
    }
    format_octal(checksum as i64, &mut h[V7TAR_CHECKSUM_OFFSET..], 6);
    // Can't be pre-set in the template.
    h[V7TAR_CHECKSUM_OFFSET + 6] = 0;
    ret
}
