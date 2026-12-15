//! C: libarchive/archive_write_set_format_cpio_binary.c

use std::sync::Arc;

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK};
use crate::error::*;
use crate::string::sconv::StringConv;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

const HSIZE: usize = 26;

/// `struct cpio`.
struct Cpio {
    entry_bytes_remaining: u64,

    ino_next: i64,

    /// `ino_list`: (old, new) pairs.
    ino_list: Vec<(i64, i32)>,

    opt_sconv: Option<Arc<StringConv>>,
}

/// `la_swap16` on the little-endian VAX/PDP-11 layout the header uses: 16-bit
/// values are stored little-endian.
fn put16(h: &mut [u8; HSIZE], off: usize, v: u16) {
    h[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

/// `la_swap32`: 32-bit values are stored as two little-endian 16-bit halves, high half
/// first (PDP-endian).
fn put32(h: &mut [u8; HSIZE], off: usize, v: u32) {
    h[off..off + 4].copy_from_slice(&v.rotate_left(16).to_le_bytes());
}

// C: archive_write_set_format_cpio_binary (libarchive/archive_write_set_format_cpio_binary.c:177)
fn set_format_cpio_binary(a: &mut ArchiveWrite, format: i32) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_cpio_binary"
    );

    let format_name = match format {
        ARCHIVE_FORMAT_CPIO_PWB => "PWB cpio",
        ARCHIVE_FORMAT_CPIO_BIN_LE => "7th Edition cpio",
        _ => {
            // DEVIATION: C installs the format before rejecting an unknown code; it is
            // unreachable (only the two callers below exist).
            a.set_error(EINVAL, "binary format must be 'pwb' or 'bin'");
            return Status::Fatal;
        }
    };

    // If someone else was already registered, unregister them; then register.
    a.install_format(
        FormatInfo {
            name: "cpio",
            format,
            format_name,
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

/// C: `archive_write_set_format_cpio_pwb` (libarchive/archive_write_set_format_cpio_binary.c:223)
pub fn set_format_cpio_pwb(a: &mut ArchiveWrite) -> Status {
    set_format_cpio_binary(a, ARCHIVE_FORMAT_CPIO_PWB)
}

/// C: `archive_write_set_format_cpio_bin` (libarchive/archive_write_set_format_cpio_binary.c:232)
pub fn set_format_cpio_bin(a: &mut ArchiveWrite) -> Status {
    set_format_cpio_binary(a, ARCHIVE_FORMAT_CPIO_BIN_LE)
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
    // C: archive_write_binary_options (libarchive/archive_write_set_format_cpio_binary.c:238)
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

    // C: archive_write_binary_header (libarchive/archive_write_set_format_cpio_binary.c:343)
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

        if !entry.size_is_set() || entry.size() < 0 {
            a.set_error(-1, "Size required");
            return Status::Failed;
        }
        self.write_header_impl(a, entry)
    }

    // C: archive_write_binary_data (libarchive/archive_write_set_format_cpio_binary.c:556)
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

    // C: archive_write_binary_finish_entry (libarchive/archive_write_set_format_cpio_binary.c:603)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        a.write_nulls(self.entry_bytes_remaining as usize)
    }

    // C: archive_write_binary_close (libarchive/archive_write_set_format_cpio_binary.c:573)
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        let mut trailer = Entry::new();
        // nlink = 1 here for GNU cpio compat.
        trailer.set_nlink(1);
        trailer.set_size(0);
        trailer.set_pathname("TRAILER!!!");
        self.write_header_impl(a, &mut trailer)
    }

    // C: archive_write_binary_free (libarchive/archive_write_set_format_cpio_binary.c:592)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.ino_list = Vec::new();
        Status::Ok
    }
}

impl Cpio {
    // C: get_sconv (libarchive/archive_write_set_format_cpio_binary.c:318)
    fn get_sconv(&self) -> Option<Arc<StringConv>> {
        // opt_sconv, else archive_string_default_conversion_for_write (NULL off Windows)
        self.opt_sconv.clone()
    }

    // C: synthesize_ino_value (libarchive/archive_write_set_format_cpio_binary.c:267)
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

    // C: write_header (libarchive/archive_write_set_format_cpio_binary.c:378)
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
        // Include trailing null
        let pathlength = path.len() as i32 + 1;

        let mut h = [0u8; HSIZE];
        put16(&mut h, 0, 0o70707); // h_magic
        put16(&mut h, 2, entry.dev() as u16); // h_dev

        let ino = self.synthesize_ino_value(entry) as i64;
        if ino < 0 {
            a.set_error(ENOMEM, "No memory for ino translation table");
            return Status::Fatal;
        } else if ino > 0o77777 {
            a.set_error(ERANGE, "Too many files for this cpio format");
            return Status::Fatal;
        }
        put16(&mut h, 4, ino as u16); // h_ino

        let h_mode = entry.mode() as u16;
        if ((h_mode as u32 & AE_IFMT) == AE_IFSOCK) || ((h_mode as u32 & AE_IFMT) == AE_IFIFO) {
            a.set_error(
                EINVAL,
                "sockets and fifos cannot be represented in the binary cpio formats",
            );
            return Status::Fatal;
        }
        // (PWB: we could turn off AE_IFREG here, but it does no harm, and allows v7 cpio
        // to read the entry without confusion)
        if a.archive.archive_format == ARCHIVE_FORMAT_CPIO_PWB
            && (h_mode as u32 & AE_IFMT) == AE_IFLNK
        {
            a.set_error(
                EINVAL,
                "symbolic links cannot be represented in the PWB cpio format",
            );
            return Status::Fatal;
        }
        put16(&mut h, 6, h_mode); // h_mode

        put16(&mut h, 8, entry.uid() as u16); // h_uid
        put16(&mut h, 10, entry.gid() as u16); // h_gid
        put16(&mut h, 12, entry.nlink() as u16); // h_nlink

        if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
            put16(&mut h, 14, entry.rdev() as u16); // h_majmin
        } else {
            put16(&mut h, 14, 0);
        }

        put32(&mut h, 16, entry.mtime() as u32); // h_mtime
        put16(&mut h, 20, pathlength as u16); // h_namesize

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
        if !link.is_empty() {
            if a.archive.archive_format == ARCHIVE_FORMAT_CPIO_PWB {
                a.set_error(
                    EINVAL,
                    "symlinks are not supported by UNIX V6 or by PWB cpio",
                );
                return Status::Fatal;
            }
            put32(&mut h, 22, link.len() as u32); // symlink
        } else {
            if a.archive.archive_format == ARCHIVE_FORMAT_CPIO_PWB
                && entry.size() > 256 * 256 * 256 - 1
            {
                a.set_error(ERANGE, "File is too large for PWB binary cpio format.");
                return Status::Failed;
            } else if entry.size() > i32::MAX as i64 {
                a.set_error(ERANGE, "File is too large for binary cpio format.");
                return Status::Failed;
            }
            put32(&mut h, 22, entry.size() as u32); // file
        }

        if a.write_output(&h) != Status::Ok {
            return Status::Fatal;
        }

        let mut pbuf = path;
        pbuf.push(0);
        let mut ret = a.write_output(&pbuf);
        if ret == Status::Ok && (pathlength % 2) != 0 {
            ret = a.write_nulls(1);
        }
        if ret != Status::Ok {
            return Status::Fatal;
        }

        self.entry_bytes_remaining = entry.size() as u64;
        if !self.entry_bytes_remaining.is_multiple_of(2) {
            self.entry_bytes_remaining += 1;
        }

        // Write the symlink now.
        if !link.is_empty() {
            let mut ret = a.write_output(link);
            if ret == Status::Ok && !link.len().is_multiple_of(2) {
                ret = a.write_nulls(1);
            }
            if ret != Status::Ok {
                return Status::Fatal;
            }
        }

        ret_final
    }
}
