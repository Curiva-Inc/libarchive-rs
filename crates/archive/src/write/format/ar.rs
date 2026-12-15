//! C: libarchive/archive_write_set_format_ar.c

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

// Define structure of the "ar" header.
const AR_NAME_OFFSET: usize = 0;
const AR_NAME_SIZE: usize = 16;
const AR_DATE_OFFSET: usize = 16;
const AR_DATE_SIZE: usize = 12;
const AR_UID_OFFSET: usize = 28;
const AR_UID_SIZE: usize = 6;
const AR_GID_OFFSET: usize = 34;
const AR_GID_SIZE: usize = 6;
const AR_MODE_OFFSET: usize = 40;
const AR_MODE_SIZE: usize = 8;
const AR_SIZE_OFFSET: usize = 48;
const AR_SIZE_SIZE: usize = 10;
const AR_FMAG_OFFSET: usize = 58;

/// `struct ar_w`.
struct ArW {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    is_strtab: bool,
    has_strtab: bool,
    wrote_global_header: bool,
    strtab: Vec<u8>,
}

/// C: `archive_write_set_format_ar` (libarchive/archive_write_set_format_ar.c:115): generic
/// initialization. The C function is `static` and leaves `archive_format` to its two
/// callers, so the current format code and name are kept here.
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    let format = a.archive.archive_format;
    let format_name = match a.archive.archive_format_name.as_deref() {
        Some("ar (BSD)") => "ar (BSD)",
        Some("ar (GNU/SVR4)") => "ar (GNU/SVR4)",
        _ => "",
    };
    install(a, format, format_name)
}

fn install(a: &mut ArchiveWrite, format: i32, format_name: &'static str) -> Status {
    // If someone else was already registered, unregister them; then register.
    a.install_format(
        FormatInfo {
            name: "ar",
            format,
            format_name,
        },
        Box::new(ArW {
            entry_bytes_remaining: 0,
            entry_padding: 0,
            is_strtab: false,
            has_strtab: false,
            wrote_global_header: false,
            strtab: Vec::new(),
        }),
    );
    Status::Ok
}

/// C: `archive_write_set_format_ar_bsd` (libarchive/archive_write_set_format_ar.c:79)
pub fn set_format_ar_bsd(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_ar_bsd"
    );
    install(a, ARCHIVE_FORMAT_AR_BSD, "ar (BSD)")
}

/// C: `archive_write_set_format_ar_svr4` (libarchive/archive_write_set_format_ar.c:96)
pub fn set_format_ar_svr4(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_ar_svr4"
    );
    install(a, ARCHIVE_FORMAT_AR_GNU, "ar (GNU/SVR4)")
}

/// The bytes of `s` up to (not including) the first NUL: the C string view.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

impl FormatWriter for ArW {
    // C: archive_write_ar_header (libarchive/archive_write_set_format_ar.c:140)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let mut append_fn = false;
        self.is_strtab = false;
        let mut filename: Option<Vec<u8>> = None;
        let mut size: i64 = entry.size();

        // Reject files with empty name.
        let pathname: Vec<u8> = match entry.pathname() {
            Some(p) if !p.is_empty() && p[0] != 0 => cstr(p).to_vec(),
            _ => {
                a.set_error(EINVAL, "Invalid filename");
                return Status::Warn;
            }
        };

        // If we are now at the beginning of the archive, we need first write the ar
        // global header.
        if !self.wrote_global_header {
            a.write_output(b"!<arch>\n");
            self.wrote_global_header = true;
        }

        let mut buff = [b' '; 60];
        buff[AR_FMAG_OFFSET..AR_FMAG_OFFSET + 2].copy_from_slice(b"`\n");

        // 0 = continue with the name handling, 1 = `goto stat`, 2 = `goto size`
        let mut jump = 0;
        if pathname == b"/" {
            // Entry is archive symbol table in GNU format
            buff[AR_NAME_OFFSET] = b'/';
            jump = 1;
        } else if pathname == b"/SYM64/" {
            // Entry is archive symbol table in GNU 64-bit format
            buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 7].copy_from_slice(b"/SYM64/");
            jump = 1;
        } else if pathname == b"__.SYMDEF" {
            // Entry is archive symbol table in BSD format
            buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 9].copy_from_slice(b"__.SYMDEF");
            jump = 1;
        } else if pathname == b"//" {
            // Entry is archive filename table, inform that we should collect strtab in
            // next _data call.
            self.is_strtab = true;
            buff[AR_NAME_OFFSET] = b'/';
            buff[AR_NAME_OFFSET + 1] = b'/';
            // For archive string table, only ar_size field should be set.
            jump = 2;
        }

        if jump == 0 {
            // Otherwise, entry is a normal archive member.
            // Strip leading paths from filenames, if any.
            let fname = match ar_basename(&pathname) {
                Some(f) => f.to_vec(),
                None => {
                    // Reject filenames with trailing "/"
                    a.set_error(EINVAL, "Invalid filename");
                    return Status::Warn;
                }
            };

            if a.archive.archive_format == ARCHIVE_FORMAT_AR_GNU {
                // SVR4/GNU variant use a "/" to mark then end of the filename, make it
                // possible to have embedded spaces in the filename. So, the longest
                // filename here (without extension) is actually 15 bytes.
                if fname.len() <= 15 {
                    buff[AR_NAME_OFFSET..AR_NAME_OFFSET + fname.len()].copy_from_slice(&fname);
                    buff[AR_NAME_OFFSET + fname.len()] = b'/';
                } else {
                    // For filename longer than 15 bytes, GNU variant makes use of a
                    // string table and instead stores the offset of the real filename
                    // to in the ar_name field. The string table should have been
                    // written before.
                    if !self.has_strtab {
                        a.set_error(EINVAL, "Can't find string table");
                        return Status::Warn;
                    }

                    let mut se = fname.clone();
                    se.extend_from_slice(b"/\n");

                    // strstr(ar->strtab, se): the table is a C string.
                    let ss = find(cstr(&self.strtab), &se);

                    let ss = match ss {
                        Some(i) => i,
                        None => {
                            a.set_error(EINVAL, "Invalid string table");
                            return Status::Warn;
                        }
                    };

                    // GNU variant puts "/" followed by digits into ar_name field. These
                    // digits indicates the real filename string's offset to the string
                    // table.
                    buff[AR_NAME_OFFSET] = b'/';
                    if format_decimal(
                        ss as i64,
                        &mut buff[AR_NAME_OFFSET + 1..AR_NAME_OFFSET + AR_NAME_SIZE],
                    ) != 0
                    {
                        a.set_error(ERANGE, "string table offset too large");
                        return Status::Warn;
                    }
                }
            } else if a.archive.archive_format == ARCHIVE_FORMAT_AR_BSD {
                // BSD variant: for any file name which is more than 16 chars or contains
                // one or more embedded space(s), the string "#1/" followed by the ASCII
                // length of the name is put into the ar_name field. The file size
                // (stored in the ar_size field) is incremented by the length of the
                // name. The name is then written immediately following the archive
                // header.
                if fname.len() <= 16 && !fname.contains(&b' ') {
                    buff[AR_NAME_OFFSET..AR_NAME_OFFSET + fname.len()].copy_from_slice(&fname);
                    buff[AR_NAME_OFFSET + fname.len()] = b' ';
                } else {
                    buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 3].copy_from_slice(b"#1/");
                    if format_decimal(
                        fname.len() as i64,
                        &mut buff[AR_NAME_OFFSET + 3..AR_NAME_OFFSET + AR_NAME_SIZE],
                    ) != 0
                    {
                        a.set_error(ERANGE, "File name too long");
                        return Status::Warn;
                    }
                    append_fn = true;
                    size = size.wrapping_add(fname.len() as i64);
                }
            }
            filename = Some(fname);
        }

        if jump != 2 {
            // stat:
            if format_decimal(
                entry.mtime(),
                &mut buff[AR_DATE_OFFSET..AR_DATE_OFFSET + AR_DATE_SIZE],
            ) != 0
            {
                a.set_error(ERANGE, "File modification time too large");
                return Status::Warn;
            }
            if format_decimal(
                entry.uid(),
                &mut buff[AR_UID_OFFSET..AR_UID_OFFSET + AR_UID_SIZE],
            ) != 0
            {
                a.set_error(ERANGE, "Numeric user ID too large");
                return Status::Warn;
            }
            if format_decimal(
                entry.gid(),
                &mut buff[AR_GID_OFFSET..AR_GID_OFFSET + AR_GID_SIZE],
            ) != 0
            {
                a.set_error(ERANGE, "Numeric group ID too large");
                return Status::Warn;
            }
            if format_octal(
                entry.mode() as i64,
                &mut buff[AR_MODE_OFFSET..AR_MODE_OFFSET + AR_MODE_SIZE],
            ) != 0
            {
                a.set_error(ERANGE, "Numeric mode too large");
                return Status::Warn;
            }
            // Sanity Check: A non-pseudo archive member should always be a regular
            // file.
            if filename.is_some() && entry.filetype() != AE_IFREG {
                a.set_error(EINVAL, "Regular file required for non-pseudo member");
                return Status::Warn;
            }
        }

        // size:
        if format_decimal(
            size,
            &mut buff[AR_SIZE_OFFSET..AR_SIZE_OFFSET + AR_SIZE_SIZE],
        ) != 0
        {
            a.set_error(ERANGE, "File size out of range");
            return Status::Warn;
        }

        let ret = a.write_output(&buff);
        if ret != Status::Ok {
            return ret;
        }

        self.entry_bytes_remaining = size as u64;
        self.entry_padding = self.entry_bytes_remaining % 2;

        if append_fn {
            let fname = filename.as_deref().unwrap_or(&[]);
            let ret = a.write_output(fname);
            if ret != Status::Ok {
                return ret;
            }
            self.entry_bytes_remaining =
                self.entry_bytes_remaining.wrapping_sub(fname.len() as u64);
        }

        Status::Ok
    }

    // C: archive_write_ar_data (libarchive/archive_write_set_format_ar.c:365)
    fn write_data(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let mut s = buff.len();
        if s as u64 > self.entry_bytes_remaining {
            s = self.entry_bytes_remaining as usize;
        }

        if self.is_strtab {
            if self.has_strtab {
                a.set_error(EINVAL, "More than one string tables exist");
                return ARCHIVE_WARN as isize;
            }

            let mut st = buff[..s].to_vec();
            st.push(0);
            self.strtab = st;
            self.has_strtab = true;
        }

        let ret = a.write_output(&buff[..s]);
        if ret != Status::Ok {
            return ret as i32 as isize;
        }

        self.entry_bytes_remaining -= s as u64;
        s as isize
    }

    // C: archive_write_ar_finish_entry (libarchive/archive_write_set_format_ar.c:446)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        if self.entry_bytes_remaining != 0 {
            a.set_error(ARCHIVE_ERRNO_MISC, "Entry remaining bytes larger than 0");
            return Status::Warn;
        }

        if self.entry_padding == 0 {
            return Status::Ok;
        }

        if self.entry_padding != 1 {
            a.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Padding wrong size: {} should be 1 or 0",
                    self.entry_padding
                ),
            );
            return Status::Warn;
        }

        a.write_output(b"\n")
    }

    // C: archive_write_ar_close (libarchive/archive_write_set_format_ar.c:422)
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        // If we haven't written anything yet, we need to write the ar global header
        // now to make it a valid ar archive.
        if !self.wrote_global_header {
            self.wrote_global_header = true;
            return a.write_output(b"!<arch>\n");
        }

        Status::Ok
    }

    // C: archive_write_ar_free (libarchive/archive_write_set_format_ar.c:401)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.strtab = Vec::new();
        Status::Ok
    }
}

/// `strstr` on byte slices: the offset of the first occurrence of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// C: `format_octal` (libarchive/archive_write_set_format_ar.c:476): format a number into
/// the specified field using base-8.
fn format_octal(mut v: i64, p: &mut [u8]) -> i32 {
    let len = p.len() as i32;
    let mut s = len;

    // Octal values can't be negative, so use 0.
    if v < 0 {
        p.fill(b'0');
        return -1;
    }

    let mut i = len as usize; // Start at the end and work backwards.
    loop {
        i -= 1;
        p[i] = b'0' + (v & 7) as u8;
        v >>= 3;
        s -= 1;
        if !(s > 0 && v > 0) {
            break;
        }
    }

    if v == 0 {
        let n = (len - s) as usize;
        p.copy_within(i..i + n, 0);
        p[n..].fill(b' ');
        return 0;
    }
    // If it overflowed, fill field with max value.
    p.fill(b'7');

    -1
}

/// C: `format_decimal` (libarchive/archive_write_set_format_ar.c:513): format a number into
/// the specified field using base-10.
fn format_decimal(mut v: i64, p: &mut [u8]) -> i32 {
    let len = p.len() as i32;
    let mut s = len;

    // Negative values in ar header are meaningless, so use 0.
    if v < 0 {
        p.fill(b'0');
        return -1;
    }

    let mut i = len as usize;
    loop {
        i -= 1;
        p[i] = b'0' + (v % 10) as u8;
        v /= 10;
        s -= 1;
        if !(s > 0 && v > 0) {
            break;
        }
    }

    if v == 0 {
        let n = (len - s) as usize;
        p.copy_within(i..i + n, 0);
        p[n..].fill(b' ');
        return 0;
    }
    // If it overflowed, fill field with max value.
    p.fill(b'9');

    -1
}

/// C: `ar_basename` (libarchive/archive_write_set_format_ar.c:550): the part of `path` after
/// its last '/', or `None` for a path with a trailing slash.
fn ar_basename(path: &[u8]) -> Option<&[u8]> {
    let endp = path.len() - 1;
    // For filename with trailing slash(es), we return NULL indicating an error.
    if path[endp] == b'/' {
        return None;
    }

    // Find the start of the base
    let mut startp = endp;
    while startp > 0 && path[startp - 1] != b'/' {
        startp -= 1;
    }

    Some(&path[startp..])
}
