//! C: libarchive/archive_write_set_format_cpio_odc.c

use std::sync::Arc;

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFREG};
use crate::error::*;
use crate::string::sconv::StringConv;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

/// `struct cpio`.
struct Cpio {
    entry_bytes_remaining: u64,

    ino_next: i64,

    /// `ino_list`: (old, new) pairs.
    ino_list: Vec<(i64, i32)>,

    opt_sconv: Option<Arc<StringConv>>,
}

/// C: `archive_write_set_format_cpio_odc` (libarchive/archive_write_set_format_cpio_odc.c:91)
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_cpio_odc"
    );

    // If someone else was already registered, unregister them; then register.
    a.install_format(
        FormatInfo {
            name: "cpio",
            format: ARCHIVE_FORMAT_CPIO_POSIX,
            format_name: "POSIX cpio",
        },
        Box::new(Cpio {
            entry_bytes_remaining: 0,
            ino_next: 0,
            ino_list: Vec::new(),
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
    // C: archive_write_odc_options (libarchive/archive_write_set_format_cpio_odc.c:118)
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

    // C: archive_write_odc_header (libarchive/archive_write_set_format_cpio_odc.c:228)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        if entry.filetype() == 0 && entry.hardlink().is_none() {
            a.set_error(-1, "Filetype required");
            return Status::Failed;
        }

        // archive_entry_pathname_l(entry, &path, &len, get_sconv(a)) != 0 && errno == ENOMEM
        // cannot happen here.
        let sconv = self.get_sconv();
        let (_, path) = entry.pathname_l(sconv.as_deref());
        match path {
            Some(p) if !p.is_empty() && p[0] != 0 => {}
            _ => {
                a.set_error(-1, "Pathname required");
                return Status::Failed;
            }
        }

        if !entry.size_is_set() || entry.size() < 0 {
            a.set_error(-1, "Size required");
            return Status::Failed;
        }
        self.write_header_impl(a, entry)
    }

    // C: archive_write_odc_data (libarchive/archive_write_set_format_cpio_odc.c:399)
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

    // C: archive_write_odc_finish_entry (libarchive/archive_write_set_format_cpio_odc.c:493)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        a.write_nulls(self.entry_bytes_remaining as usize)
    }

    // C: archive_write_odc_close (libarchive/archive_write_set_format_cpio_odc.c:455)
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        let mut trailer = Entry::new();
        // nlink = 1 here for GNU cpio compat.
        trailer.set_nlink(1);
        trailer.set_size(0);
        trailer.set_pathname("TRAILER!!!");
        self.write_header_impl(a, &mut trailer)
    }

    // C: archive_write_odc_free (libarchive/archive_write_set_format_cpio_odc.c:478)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.ino_list = Vec::new();
        Status::Ok
    }
}

impl Cpio {
    // C: get_sconv (libarchive/archive_write_set_format_cpio_odc.c:203)
    fn get_sconv(&self) -> Option<Arc<StringConv>> {
        // opt_sconv, else archive_string_default_conversion_for_write (NULL off Windows)
        self.opt_sconv.clone()
    }

    // C: synthesize_ino_value (libarchive/archive_write_set_format_cpio_odc.c:152)
    fn synthesize_ino_value(&mut self, entry: &Entry) -> i32 {
        let ino = entry.ino64();

        // If no index number was given, don't assign one.  In particular, this handles
        // the end-of-archive marker correctly by giving it a zero index value.  (This
        // is also why we start our synthetic index numbers with one below.)
        if ino == 0 {
            return 0;
        }

        // Don't store a mapping if we don't need to.
        if entry.nlink() < 2 {
            self.ino_next = self.ino_next.wrapping_add(1);
            return self.ino_next as i32;
        }

        // Look up old ino; if we have it, this is a hardlink and we reuse the same
        // value.
        for &(old, new) in &self.ino_list {
            if old == ino {
                return new;
            }
        }

        // Assign a new index number.
        self.ino_next = self.ino_next.wrapping_add(1);
        let ino_new = self.ino_next as i32;

        // Record and return the new value.
        self.ino_list.push((ino, ino_new));
        ino_new
    }

    // C: write_header (libarchive/archive_write_set_format_cpio_odc.c:262)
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
        // Include trailing null.
        let pathlength = path.len() as i32 + 1;

        let mut h = [0u8; 76];
        format_octal(0o70707, &mut h[0..6]);
        format_octal(entry.dev() as i64, &mut h[6..12]);

        let ino = self.synthesize_ino_value(entry) as i64;
        if ino < 0 {
            a.set_error(ENOMEM, "No memory for ino translation table");
            return Status::Fatal;
        } else if ino > 0o777777 {
            a.set_error(ERANGE, "Too many files for this cpio format");
            return Status::Fatal;
        }
        format_octal(ino & 0o777777, &mut h[12..18]);

        // TODO: Set ret_final to ARCHIVE_WARN if any of these overflow.
        format_octal(entry.mode() as i64, &mut h[18..24]);
        format_octal(entry.uid(), &mut h[24..30]);
        format_octal(entry.gid(), &mut h[30..36]);
        format_octal(entry.nlink() as i64, &mut h[36..42]);
        if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
            format_octal(entry.rdev() as i64, &mut h[42..48]);
        } else {
            format_octal(0, &mut h[42..48]);
        }
        format_octal(entry.mtime(), &mut h[48..59]);
        format_octal(pathlength as i64, &mut h[59..65]);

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
            format_octal(link.len() as i64, &mut h[65..76])
        } else {
            format_octal(entry.size(), &mut h[65..76])
        };
        if ret != 0 {
            a.set_error(ERANGE, "File is too large for cpio format.");
            return Status::Failed;
        }

        if a.write_output(&h) != Status::Ok {
            return Status::Fatal;
        }

        let mut pbuf = path;
        pbuf.push(0);
        if a.write_output(&pbuf) != Status::Ok {
            return Status::Fatal;
        }

        self.entry_bytes_remaining = entry.size() as u64;

        // Write the symlink now.
        if !link.is_empty() && a.write_output(link) != Status::Ok {
            return Status::Fatal;
        }
        ret_final
    }
}

/// C: `format_octal` (libarchive/archive_write_set_format_cpio_odc.c:411): format a number
/// into the specified field; returns -1 (and the maximum value) if it does not fit.
fn format_octal(v: i64, p: &mut [u8]) -> i32 {
    let digits = p.len() as u32;
    let max = (1i64 << (digits * 3)) - 1;
    let (mut v, ret) = if v >= 0 && v <= max {
        (v, 0)
    } else {
        (max, -1)
    };
    for c in p.iter_mut().rev() {
        *c = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    ret
}
