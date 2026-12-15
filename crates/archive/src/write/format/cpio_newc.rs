//! C: libarchive/archive_write_set_format_cpio_newc.c

use std::sync::Arc;

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFREG};
use crate::error::*;
use crate::string::sconv::StringConv;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

const C_HEADER_SIZE: usize = 110;

/// Logic trick: difference between 'n' and next multiple of 4.
#[inline]
fn pad4(n: u64) -> u64 {
    3 & (1u64.wrapping_add(!n))
}

/// `struct cpio`.
struct Cpio {
    entry_bytes_remaining: u64,
    padding: i32,

    opt_sconv: Option<Arc<StringConv>>,
}

/// C: `archive_write_set_format_cpio_newc` (libarchive/archive_write_set_format_cpio_newc.c:84)
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_cpio_newc"
    );

    // If someone else was already registered, unregister them; then register.
    a.install_format(
        FormatInfo {
            name: "cpio",
            format: ARCHIVE_FORMAT_CPIO_SVR4_NOCRC,
            format_name: "SVR4 cpio nocrc",
        },
        Box::new(Cpio {
            entry_bytes_remaining: 0,
            padding: 0,
            opt_sconv: None,
        }),
    );
    Status::Ok
}

/// `%s` of a possibly NULL C string.
fn cs(s: Option<&[u8]>) -> String {
    match s {
        Some(b) => String::from_utf8_lossy(b).into_owned(),
        None => "(null)".to_string(),
    }
}

/// The bytes of `s` up to (not including) the first NUL: the C string view.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

impl FormatWriter for Cpio {
    // C: archive_write_newc_options (libarchive/archive_write_set_format_cpio_newc.c:118)
    fn options(&mut self, a: &mut ArchiveWrite, key: &str, val: Option<&str>) -> Option<Status> {
        let mut ret = Status::Failed;

        if key == "hdrcharset" {
            match val {
                None | Some("") => a.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "cpio: hdrcharset option needs a character-set name",
                ),
                Some(v) => match StringConv::to_charset(v, false) {
                    Ok(sc) => {
                        self.opt_sconv = Some(Arc::new(sc));
                        ret = Status::Ok;
                    }
                    Err(e) => {
                        a.set_error(e.errno, e.message);
                        ret = Status::Fatal;
                    }
                },
            }
            return Some(ret);
        }

        // Note: The "warn" return is just to inform the options supervisor that we
        // didn't handle it.  It will generate a suitable error if no one used this
        // option.
        Some(Status::Warn)
    }

    // C: archive_write_newc_header (libarchive/archive_write_set_format_cpio_newc.c:175)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        if entry.filetype() == 0 && entry.hardlink().is_none() {
            a.set_error(-1, "Filetype required");
            return Status::Failed;
        }

        // archive_entry_pathname_l(...) != 0 && errno == ENOMEM cannot happen here.
        let sconv = self.get_sconv();
        let (_, path) = entry.pathname_l(sconv.as_deref());
        match path {
            Some(p) if !p.is_empty() && p[0] != 0 => {}
            _ => {
                a.set_error(-1, "Pathname required");
                return Status::Failed;
            }
        }

        if entry.hardlink().is_none() && (!entry.size_is_set() || entry.size() < 0) {
            a.set_error(-1, "Size required");
            return Status::Failed;
        }
        self.write_header_impl(a, entry)
    }

    // C: archive_write_newc_data (libarchive/archive_write_set_format_cpio_newc.c:371)
    fn write_data(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let mut s = buff.len();
        if s as u64 > self.entry_bytes_remaining {
            s = self.entry_bytes_remaining as usize;
        }

        let ret = a.write_output(&buff[..s]);
        self.entry_bytes_remaining = self.entry_bytes_remaining.wrapping_sub(s as u64);
        if ret >= Status::Ok {
            s as isize
        } else {
            ret as i32 as isize
        }
    }

    // C: archive_write_newc_finish_entry (libarchive/archive_write_set_format_cpio_newc.c:449)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        a.write_nulls((self.entry_bytes_remaining as usize).wrapping_add(self.padding as usize))
    }

    // C: archive_write_newc_close (libarchive/archive_write_set_format_cpio_newc.c:417)
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        let mut trailer = Entry::new();
        trailer.set_nlink(1);
        trailer.set_size(0);
        trailer.set_pathname("TRAILER!!!");
        // Bypass the required data checks.
        self.write_header_impl(a, &mut trailer)
    }

    // C: archive_write_newc_free (libarchive/archive_write_set_format_cpio_newc.c:435)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
}

impl Cpio {
    // C: get_sconv (libarchive/archive_write_set_format_cpio_newc.c:150)
    fn get_sconv(&self) -> Option<Arc<StringConv>> {
        // opt_sconv, else archive_string_default_conversion_for_write (NULL off Windows)
        self.opt_sconv.clone()
    }

    // C: write_header (libarchive/archive_write_set_format_cpio_newc.c:210)
    fn write_header_impl(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let mut ret_final = Status::Ok;
        let sconv = self.get_sconv();

        let (ret, path) = entry.pathname_l(sconv.as_deref());
        let path: Vec<u8> = path.map(|p| p.into_owned()).unwrap_or_default();
        if ret != 0 {
            a.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    cs(entry.pathname()),
                    sconv.as_deref().map_or("", |s| s.charset_name())
                ),
            );
            ret_final = Status::Warn;
        }
        let pathlength = path.len() as i32 + 1; // Include trailing null.

        let mut h = [0u8; C_HEADER_SIZE];
        format_hex(0x070701, &mut h[0..6]);
        format_hex(entry.devmajor() as i64, &mut h[62..70]);
        format_hex(entry.devminor() as i64, &mut h[70..78]);

        let ino = entry.ino64();
        if ino > 0xffff_ffff {
            a.set_error(ERANGE, "large inode number truncated");
            ret_final = Status::Warn;
        }

        // TODO: Set ret_final to ARCHIVE_WARN if any of these overflow.
        format_hex(ino & 0xffff_ffff, &mut h[6..14]);
        format_hex(entry.mode() as i64, &mut h[14..22]);
        format_hex(entry.uid(), &mut h[22..30]);
        format_hex(entry.gid(), &mut h[30..38]);
        format_hex(entry.nlink() as i64, &mut h[38..46]);
        if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
            format_hex(entry.rdevmajor() as i64, &mut h[78..86]);
            format_hex(entry.rdevminor() as i64, &mut h[86..94]);
        } else {
            format_hex(0, &mut h[78..86]);
            format_hex(0, &mut h[86..94]);
        }
        format_hex(entry.mtime(), &mut h[46..54]);
        format_hex(pathlength as i64, &mut h[94..102]);
        format_hex(0, &mut h[102..110]);

        // Non-regular files don't store bodies.
        if entry.filetype() != AE_IFREG {
            entry.set_size(0);
        }

        // Symlinks get the link written as the body of the entry.
        let (ret, p) = entry.symlink_l(sconv.as_deref());
        let p: Vec<u8> = p.map(|p| p.into_owned()).unwrap_or_default();
        if ret != 0 {
            a.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate linkname '{}' to {}",
                    cs(entry.symlink()),
                    sconv.as_deref().map_or("", |s| s.charset_name())
                ),
            );
            ret_final = Status::Warn;
        }
        let link = cstr(&p);
        let ret = if !link.is_empty() {
            format_hex(link.len() as i64, &mut h[54..62])
        } else {
            format_hex(entry.size(), &mut h[54..62])
        };
        if ret != 0 {
            a.set_error(ERANGE, "File is too large for this format.");
            return Status::Failed;
        }

        if a.write_output(&h) != Status::Ok {
            return Status::Fatal;
        }

        // Pad pathname to even length.
        let mut pbuf = path;
        pbuf.push(0);
        if a.write_output(&pbuf) != Status::Ok {
            return Status::Fatal;
        }
        let pad = pad4((pathlength + C_HEADER_SIZE as i32) as u64) as usize;
        if pad != 0 && a.write_output(&b"\0\0\0"[..pad]) != Status::Ok {
            return Status::Fatal;
        }

        self.entry_bytes_remaining = entry.size() as u64;
        self.padding = pad4(self.entry_bytes_remaining) as i32;

        // Write the symlink now.
        if !link.is_empty() {
            if a.write_output(link) != Status::Ok {
                return Status::Fatal;
            }
            let pad = pad4(link.len() as u64) as usize;
            if a.write_output(&b"\0\0\0"[..pad]) != Status::Ok {
                return Status::Fatal;
            }
        }
        ret_final
    }
}

/// C: `format_hex` (libarchive/archive_write_set_format_cpio_newc.c:342): format a number
/// into the specified field; returns -1 (and the maximum value) if it does not fit.
fn format_hex(v: i64, p: &mut [u8]) -> i32 {
    let digits = p.len() as u32;
    let max = (1i64 << (digits * 4)) - 1;
    let (mut v, ret) = if v >= 0 && v <= max {
        (v, 0)
    } else {
        (max, -1)
    };
    for c in p.iter_mut().rev() {
        *c = b"0123456789abcdef"[(v & 0xf) as usize];
        v >>= 4;
    }
    ret
}
