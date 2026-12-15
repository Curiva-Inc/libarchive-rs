//! C: libarchive/archive_read_support_format_ar.c

use std::borrow::Cow;

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::util::*;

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

/// `struct ar`.
struct Ar {
    entry_bytes_remaining: i64,
    /// Data we've gotten from readahead but haven't yet marked as consumed.
    entry_bytes_unconsumed: usize,
    entry_offset: i64,
    entry_padding: i64,
    strtab: Option<Vec<u8>>,
    strtab_size: usize,
    read_global_header: bool,
}

/// C: `archive_read_support_format_ar` (libarchive/archive_read_support_format_ar.c:84)
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_ar"
    );
    let a = Ar {
        entry_bytes_remaining: 0,
        entry_bytes_unconsumed: 0,
        entry_offset: 0,
        entry_padding: 0,
        strtab: None,
        strtab_size: 0,
        read_global_header: false,
    };
    ar.register_format("ar", Box::new(a))
}

/// The bytes of `s` up to (not including) the first NUL: the C string view.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

impl FormatReader for Ar {
    // C: archive_read_format_ar_bid (libarchive/archive_read_support_format_ar.c:134)
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        // Verify the 8-byte file signature.
        match ar.read_ahead(8).data {
            None => -1,
            Some(h) => {
                if &h[..8] == b"!<arch>\n" {
                    64
                } else {
                    -1
                }
            }
        }
    }

    // C: archive_read_format_ar_read_header (libarchive/archive_read_support_format_ar.c:384)
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        if !self.read_global_header {
            // We are now at the beginning of the archive, so we need first consume the
            // ar global header.
            ar.read_consume(8);
            self.read_global_header = true;
            // Set a default format code for now.
            ar.archive.archive_format = ARCHIVE_FORMAT_AR;
        }

        // Read the header for the next file entry.
        let header_data: [u8; 60] = match ar.read_ahead(60).data {
            // Broken header.
            None => return Status::Eof,
            Some(h) => h[..60].try_into().unwrap(),
        };

        let mut unconsumed: usize = 60;

        let ret = self.ar_read_header(ar, entry, &header_data, &mut unconsumed);

        if unconsumed != 0 {
            ar.read_consume(unconsumed as i64);
        }

        ret
    }

    // C: archive_read_format_ar_read_data (libarchive/archive_read_support_format_ar.c:451)
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_bytes_unconsumed != 0 {
            ar.read_consume(self.entry_bytes_unconsumed as i64);
            self.entry_bytes_unconsumed = 0;
        }

        if self.entry_bytes_remaining > 0 {
            let ah = ar.read_ahead(1);
            let mut bytes_read = ah.avail;
            if bytes_read == 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Truncated ar archive");
                return Status::Fatal;
            }
            if bytes_read < 0 {
                return Status::Fatal;
            }
            let d = match ah.data {
                Some(d) => d,
                None => return Status::Fatal,
            };
            if bytes_read as i64 > self.entry_bytes_remaining {
                bytes_read = self.entry_bytes_remaining as isize;
            }
            block.data.clear();
            block.data.extend_from_slice(&d[..bytes_read as usize]);
            self.entry_bytes_unconsumed = bytes_read as usize;
            block.offset = self.entry_offset;
            self.entry_offset += bytes_read as i64;
            self.entry_bytes_remaining -= bytes_read as i64;
            Status::Ok
        } else {
            let skipped = ar.read_consume(self.entry_padding);
            if skipped >= 0 {
                self.entry_padding -= skipped;
            }
            if self.entry_padding != 0 {
                if skipped >= 0 {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Truncated ar archive - failed consuming padding",
                    );
                }
                return Status::Fatal;
            }
            block.data.clear();
            block.offset = self.entry_offset;
            Status::Eof
        }
    }

    // C: archive_read_format_ar_skip (libarchive/archive_read_support_format_ar.c:500)
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        let bytes_skipped = ar.read_consume(
            self.entry_bytes_remaining
                .wrapping_add(self.entry_padding)
                .wrapping_add(self.entry_bytes_unconsumed as i64),
        );
        if bytes_skipped < 0 {
            return Status::Fatal;
        }

        self.entry_bytes_remaining = 0;
        self.entry_bytes_unconsumed = 0;
        self.entry_padding = 0;

        Status::Ok
    }

    // C: archive_read_format_ar_cleanup (libarchive/archive_read_support_format_ar.c:117)
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.strtab = None;
        Status::Ok
    }
}

impl Ar {
    // C: _ar_read_header (libarchive/archive_read_support_format_ar.c:149)
    fn ar_read_header(
        &mut self,
        a: &mut ArchiveRead,
        entry: &mut Entry,
        h: &[u8; 60],
        unconsumed: &mut usize,
    ) -> Status {
        // Verify the magic signature on the file header.
        if &h[AR_FMAG_OFFSET..AR_FMAG_OFFSET + 2] != b"`\n" {
            a.set_error(EINVAL, "Incorrect file header signature");
            return Status::Fatal;
        }

        // Copy filename into work buffer (strncpy: stops at NUL, pads with NULs).
        let mut filename = [0u8; AR_NAME_SIZE + 1];
        for i in 0..AR_NAME_SIZE {
            let c = h[AR_NAME_OFFSET + i];
            if c == 0 {
                break;
            }
            filename[i] = c;
        }

        // Guess the format variant based on the filename.
        if a.archive.archive_format == ARCHIVE_FORMAT_AR {
            // We don't already know the variant, so let's guess.
            if &filename[..3] == b"#1/" {
                a.archive.archive_format = ARCHIVE_FORMAT_AR_BSD;
            } else if cstr(&filename).contains(&b'/') {
                a.archive.archive_format = ARCHIVE_FORMAT_AR_GNU;
            } else if &filename[..9] == b"__.SYMDEF" {
                a.archive.archive_format = ARCHIVE_FORMAT_AR_BSD;
            }
        }

        // Update format name from the code.
        a.archive.archive_format_name = Some(Cow::Borrowed(
            if a.archive.archive_format == ARCHIVE_FORMAT_AR_GNU {
                "ar (GNU/SVR4)"
            } else if a.archive.archive_format == ARCHIVE_FORMAT_AR_BSD {
                "ar (BSD)"
            } else {
                "ar"
            },
        ));

        // Remove trailing spaces from the filename.
        let mut p: isize = AR_NAME_SIZE as isize - 1;
        while p >= 0 && filename[p as usize] == b' ' {
            filename[p as usize] = 0;
            p -= 1;
        }

        // Remove trailing slash unless first character is '/'.
        if filename[0] != b'/' && p > 0 && filename[p as usize] == b'/' {
            filename[p as usize] = 0;
        }

        if p < 0 {
            a.set_error(ARCHIVE_ERRNO_MISC, "Found entry with empty filename");
            return Status::Fatal;
        }

        // '//' is the GNU filename table.
        if cstr(&filename) == b"//" {
            // This must come before any call to _read_ahead.
            self.parse_common_header(entry, h);
            entry.copy_pathname(cstr(&filename));
            entry.set_filetype(AE_IFREG);
            // Get the size of the filename table.
            let number = ar_atol10(&h[AR_SIZE_OFFSET..], AR_SIZE_SIZE);
            if number > usize::MAX as u64 || number > 1024 * 1024 * 1024 {
                a.set_error(ARCHIVE_ERRNO_MISC, "Filename table too large");
                return Status::Fatal;
            }
            let entry_size = number as usize;
            if entry_size == 0 {
                a.set_error(EINVAL, "Invalid string table");
                return Status::Fatal;
            }
            if self.strtab.is_some() {
                a.set_error(EINVAL, "More than one string table exists");
                return Status::Fatal;
            }

            // Read the filename table into memory.
            self.strtab = Some(vec![0u8; entry_size]);
            self.strtab_size = entry_size;

            if *unconsumed != 0 {
                a.read_consume(*unconsumed as i64);
                *unconsumed = 0;
            }

            match a.read_ahead(entry_size).data {
                None => return Status::Fatal,
                Some(b) => {
                    if let Some(st) = self.strtab.as_mut() {
                        st.copy_from_slice(&b[..entry_size]);
                    }
                }
            }
            a.read_consume(entry_size as i64);
            // All contents are consumed.
            self.entry_bytes_remaining = 0;
            entry.set_size(self.entry_bytes_remaining);

            // Parse the filename table.
            return self.parse_gnu_filename_table(a);
        }

        // GNU variant handles long filenames by storing /<number> to indicate a name
        // stored in the filename table.
        if filename[0] == b'/' && filename[1].is_ascii_digit() {
            let number = ar_atol10(&h[AR_NAME_OFFSET + 1..], AR_NAME_SIZE - 1);
            // If we can't look up the real name, warn and return the entry with the
            // wrong name.
            let strtab = match &self.strtab {
                Some(st) if number < self.strtab_size as u64 => st,
                _ => {
                    a.set_error(
                        EINVAL,
                        "Can't find long filename for GNU/SVR4 archive entry",
                    );
                    entry.copy_pathname(cstr(&filename));
                    // Parse the time, owner, mode, size fields.
                    self.parse_common_header(entry, h);
                    return Status::Fatal;
                }
            };

            entry.copy_pathname(cstr(&strtab[number as usize..]));
            // Parse the time, owner, mode, size fields.
            return self.parse_common_header(entry, h);
        }

        // BSD handles long filenames by storing "#1/" followed by the length of
        // filename as a decimal number, then prepends the the filename to the file
        // contents.
        if &filename[..3] == b"#1/" {
            // Parse the time, owner, mode, size fields.
            // This must occur before _read_ahead is called again.
            self.parse_common_header(entry, h);

            // Parse the size of the name, adjust the file size.
            let number = ar_atol10(&h[AR_NAME_OFFSET + 3..], AR_NAME_SIZE - 3);
            // Sanity check the filename length:
            //   = Must be <= SIZE_MAX - 1
            //   = Must be <= 1MB
            //   = Cannot be bigger than the entire entry
            if number > (usize::MAX - 1) as u64
                || number > 1024 * 1024
                || number as i64 > self.entry_bytes_remaining
            {
                a.set_error(ARCHIVE_ERRNO_MISC, "Bad input file size");
                return Status::Fatal;
            }
            let bsd_name_length = number as usize;
            self.entry_bytes_remaining -= bsd_name_length as i64;
            // Adjust file size reported to client.
            entry.set_size(self.entry_bytes_remaining);

            if *unconsumed != 0 {
                a.read_consume(*unconsumed as i64);
                *unconsumed = 0;
            }

            // Read the long name into memory.
            let name: Vec<u8> = match a.read_ahead(bsd_name_length).data {
                None => {
                    a.set_error(ARCHIVE_ERRNO_MISC, "Truncated input file");
                    return Status::Fatal;
                }
                // Store it in the entry (strncpy + NUL terminator).
                Some(b) => cstr(&b[..bsd_name_length]).to_vec(),
            };

            a.read_consume(bsd_name_length as i64);

            entry.copy_pathname(&name);
            return Status::Ok;
        }

        // "/" is the SVR4/GNU archive symbol table.
        // "/SYM64/" is the SVR4/GNU 64-bit variant archive symbol table.
        if cstr(&filename) == b"/" || cstr(&filename) == b"/SYM64/" {
            entry.copy_pathname(cstr(&filename));
            // Parse the time, owner, mode, size fields.
            let r = self.parse_common_header(entry, h);
            // Force the file type to a regular file.
            entry.set_filetype(AE_IFREG);
            return r;
        }

        // "__.SYMDEF" is a BSD archive symbol table.
        if cstr(&filename) == b"__.SYMDEF" {
            entry.copy_pathname(cstr(&filename));
            // Parse the time, owner, mode, size fields.
            return self.parse_common_header(entry, h);
        }

        // Otherwise, this is a standard entry.  The filename has already been trimmed
        // as much as possible, based on our current knowledge of the format.
        entry.copy_pathname(cstr(&filename));
        self.parse_common_header(entry, h)
    }

    // C: ar_parse_common_header (libarchive/archive_read_support_format_ar.c:416)
    fn parse_common_header(&mut self, entry: &mut Entry, h: &[u8; 60]) -> Status {
        // Copy remaining header
        entry.set_mtime(ar_atol10(&h[AR_DATE_OFFSET..], AR_DATE_SIZE) as i64, 0);
        entry.set_uid(ar_atol10(&h[AR_UID_OFFSET..], AR_UID_SIZE) as u32 as i64);
        entry.set_gid(ar_atol10(&h[AR_GID_OFFSET..], AR_GID_SIZE) as u32 as i64);
        entry.set_mode(ar_atol8(&h[AR_MODE_OFFSET..], AR_MODE_SIZE) as u32);
        entry.set_filetype(AE_IFREG);
        let n = ar_atol10(&h[AR_SIZE_OFFSET..], AR_SIZE_SIZE);

        self.entry_offset = 0;
        self.entry_padding = (n % 2) as i64;
        entry.set_size(n as i64);
        self.entry_bytes_remaining = n as i64;
        Status::Ok
    }

    // C: ar_parse_gnu_filename_table (libarchive/archive_read_support_format_ar.c:517)
    fn parse_gnu_filename_table(&mut self, a: &mut ArchiveRead) -> Status {
        let size = self.strtab_size;
        let strtab = match self.strtab.as_mut() {
            Some(s) => s,
            None => return Status::Fatal,
        };

        let mut bad = false;
        let mut p: usize = 0;
        while p < size - 1 {
            if strtab[p] == b'/' {
                strtab[p] = 0;
                p += 1;
                if strtab[p] != b'\n' {
                    bad = true;
                    break;
                }
                strtab[p] = 0;
            }
            p += 1;
        }
        // GNU ar always pads the table to an even size.  The pad character is either
        // '\n' or '`'.
        if !bad && p != size && strtab[p] != b'\n' && strtab[p] != b'`' {
            bad = true;
        }

        if bad {
            a.set_error(EINVAL, "Invalid string table");
            self.strtab = None;
            return Status::Fatal;
        }

        // Enforce zero termination.
        strtab[size - 1] = 0;

        Status::Ok
    }
}

/// `*p` of the C code: the byte at `i`, or NUL past the end of the buffer.
fn at(p: &[u8], i: usize) -> u8 {
    p.get(i).copied().unwrap_or(0)
}

/// Shared body of `ar_atol8` / `ar_atol10`.
fn ar_atol(p: &[u8], mut char_cnt: u32, base: u32) -> u64 {
    let limit = u64::MAX / base as u64;
    let last_digit_limit = u64::MAX % base as u64;
    let mut i = 0usize;

    while (at(p, i) == b' ' || at(p, i) == b'\t') && {
        let c = char_cnt;
        char_cnt = char_cnt.wrapping_sub(1);
        c > 0
    } {
        i += 1;
    }

    let mut l: u64 = 0;
    let mut digit = (at(p, i) as u32).wrapping_sub(b'0' as u32);
    while at(p, i) >= b'0' && digit < base && {
        let c = char_cnt;
        char_cnt = char_cnt.wrapping_sub(1);
        c > 0
    } {
        if l > limit || (l == limit && digit as u64 > last_digit_limit) {
            l = u64::MAX; // Truncate on overflow.
            break;
        }
        l = l * base as u64 + digit as u64;
        i += 1;
        digit = (at(p, i) as u32).wrapping_sub(b'0' as u32);
    }
    l
}

// C: ar_atol8 (libarchive/archive_read_support_format_ar.c:561)
fn ar_atol8(p: &[u8], char_cnt: usize) -> u64 {
    ar_atol(p, char_cnt as u32, 8)
}

// C: ar_atol10 (libarchive/archive_read_support_format_ar.c:590)
fn ar_atol10(p: &[u8], char_cnt: usize) -> u64 {
    ar_atol(p, char_cnt as u32, 10)
}
