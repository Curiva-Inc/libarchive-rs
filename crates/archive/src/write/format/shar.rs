//! C: libarchive/archive_write_set_format_shar.c

use crate::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFREG};
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

/// `struct shar`.
struct Shar {
    dump: bool,
    end_of_line: bool,
    entry: Option<Entry>,
    has_data: bool,
    last_dir: Option<Vec<u8>>,

    /// Line buffer for uuencoded dump format
    outbuff: [u8; 45],
    outpos: usize,

    wrote_header: bool,
    work: Vec<u8>,
    quoted_name: Vec<u8>,
}

/// The bytes of `s` up to (not including) the first NUL: the C string view.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

// C: shar_quote (libarchive/archive_write_set_format_shar.c:75): copy the given string to
// the buffer, quoting all shell meta characters found.
fn shar_quote(buf: &mut Vec<u8>, str: &[u8], in_shell: bool) {
    const META: &[u8] = b"\n \t'`\";&<>()|*?{}[]\\$!#^~";

    let mut i = 0;
    while i < str.len() && str[i] != 0 {
        // strcspn(str, meta)
        let len = str[i..]
            .iter()
            .take_while(|c| **c != 0 && !META.contains(c))
            .count();
        if len != 0 {
            buf.extend_from_slice(&str[i..i + len]);
            i += len;
        } else if str[i] == b'\n' {
            if in_shell {
                buf.extend_from_slice(b"\"\n\"");
            } else {
                buf.extend_from_slice(b"\\n");
            }
            i += 1;
        } else {
            buf.push(b'\\');
            buf.push(str[i]);
            i += 1;
        }
    }
}

fn install(a: &mut ArchiveWrite, dump: bool) -> Status {
    // If someone else was already registered, unregister them; then register.
    a.install_format(
        FormatInfo {
            name: "shar",
            format: if dump {
                ARCHIVE_FORMAT_SHAR_DUMP
            } else {
                ARCHIVE_FORMAT_SHAR_BASE
            },
            format_name: if dump { "shar dump" } else { "shar" },
        },
        Box::new(Shar {
            dump,
            end_of_line: false,
            entry: None,
            has_data: false,
            last_dir: None,
            outbuff: [0; 45],
            outpos: 0,
            wrote_header: false,
            work: Vec::new(),
            quoted_name: Vec::new(),
        }),
    );
    Status::Ok
}

/// C: `archive_write_set_format_shar` (libarchive/archive_write_set_format_shar.c:100):
/// set output format to 'shar' format.
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_shar"
    );
    install(a, false)
}

/// C: `archive_write_set_format_shar_dump` (libarchive/archive_write_set_format_shar.c:134):
/// an alternate 'shar' that uses uudecode instead of 'sed' to encode file contents and can
/// therefore be used to archive binary files. In addition, this variant also attempts to
/// restore ownership, file modes, and other extended file information.
pub fn set_format_shar_dump(a: &mut ArchiveWrite) -> Status {
    // DEVIATION: C ignores the result of archive_write_set_format_shar and goes on to
    // dereference the format data (undefined if the magic/state check failed).
    let r = set_format(a);
    if r != Status::Ok {
        return r;
    }
    install(a, true);
    Status::Ok
}

/// `UUENC(c)`
fn uuenc(c: u32) -> u8 {
    if c != 0 {
        ((c & 0o77) as u8) + b' '
    } else {
        b'`'
    }
}

// C: uuencode_group (libarchive/archive_write_set_format_shar.c:437)
fn uuencode_group(inp: [u8; 3]) -> [u8; 4] {
    let t: u32 = ((inp[0] as u32) << 16) | ((inp[1] as u32) << 8) | inp[2] as u32;
    [
        uuenc(0x3f & (t >> 18)),
        uuenc(0x3f & (t >> 12)),
        uuenc(0x3f & (t >> 6)),
        uuenc(0x3f & t),
    ]
}

impl FormatWriter for Shar {
    // C: archive_write_shar_header (libarchive/archive_write_set_format_shar.c:152)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        if !self.wrote_header {
            self.work.extend_from_slice(b"#!/bin/sh\n");
            self.work.extend_from_slice(b"# This is a shell archive\n");
            self.wrote_header = true;
        }

        // Save the entry for the closing.
        self.entry = Some(entry.clone());
        // DEVIATION: a NULL pathname crashes the C; treat it as "".
        let name: Vec<u8> = cstr(entry.pathname().unwrap_or_default()).to_vec();

        // Handle some preparatory issues.
        match entry.filetype() {
            AE_IFREG => {
                // Only regular files have non-zero size.
            }
            AE_IFDIR => {
                entry.set_size(0);
                // Don't bother trying to recreate '.'
                if name == b"." || name == b"./" {
                    return Status::Ok;
                }
            }
            AE_IFIFO | AE_IFCHR | AE_IFBLK => {
                // All other file types have zero size in the archive.
                entry.set_size(0);
            }
            _ => {
                entry.set_size(0);
                if entry.hardlink().is_none() && entry.symlink().is_none() {
                    crate::write::format::entry_filetype_unsupported(a, entry, "shar");
                    return Status::Warn;
                }
            }
        }

        self.quoted_name.clear();
        shar_quote(&mut self.quoted_name, &name, true);

        // Stock preparation for all file types.
        self.work.extend_from_slice(b"echo x ");
        self.work.extend_from_slice(&self.quoted_name);
        self.work.push(b'\n');

        if entry.filetype() != AE_IFDIR {
            // Try to create the dir.
            let mut p = name.clone();
            // If there is a / character, try to create the dir.
            if let Some(pp) = p.iter().rposition(|&c| c == b'/') {
                p.truncate(pp);

                // Try to avoid a lot of redundant mkdir commands.
                if p == b"." {
                    // Don't try to "mkdir ."
                } else if self.last_dir.is_none() {
                    self.work.extend_from_slice(b"mkdir -p ");
                    shar_quote(&mut self.work, &p, true);
                    self.work.extend_from_slice(b" > /dev/null 2>&1\n");
                    self.last_dir = Some(p);
                } else if Some(&p) == self.last_dir.as_ref() {
                    // We've already created this exact dir.
                } else if p.len() < self.last_dir.as_ref().map_or(0, |l| l.len())
                    && self.last_dir.as_ref().is_some_and(|l| l.starts_with(&p))
                {
                    // We've already created a subdir.
                } else {
                    self.work.extend_from_slice(b"mkdir -p ");
                    shar_quote(&mut self.work, &p, true);
                    self.work.extend_from_slice(b" > /dev/null 2>&1\n");
                    self.last_dir = Some(p);
                }
            }
        }

        // Handle file-type specific issues.
        self.has_data = false;
        if let Some(linkname) = entry.hardlink() {
            self.work.extend_from_slice(b"ln -f ");
            shar_quote(&mut self.work, linkname, true);
            self.work.push(b' ');
            self.work.extend_from_slice(&self.quoted_name);
            self.work.push(b'\n');
        } else if let Some(linkname) = entry.symlink() {
            self.work.extend_from_slice(b"ln -fs ");
            shar_quote(&mut self.work, linkname, true);
            self.work.push(b' ');
            self.work.extend_from_slice(&self.quoted_name);
            self.work.push(b'\n');
        } else {
            match entry.filetype() {
                AE_IFREG => {
                    if entry.size() == 0 {
                        // More portable than "touch."
                        self.work.extend_from_slice(b"test -e \"");
                        self.work.extend_from_slice(&self.quoted_name);
                        self.work.extend_from_slice(b"\" || :> \"");
                        self.work.extend_from_slice(&self.quoted_name);
                        self.work.extend_from_slice(b"\"\n");
                    } else {
                        if self.dump {
                            let mode = entry.mode() & 0o777;
                            self.work.extend_from_slice(b"uudecode -p > ");
                            self.work.extend_from_slice(&self.quoted_name);
                            self.work.extend_from_slice(b" << 'SHAR_END'\n");
                            self.work
                                .extend_from_slice(format!("begin {:o} ", mode).as_bytes());
                            shar_quote(&mut self.work, &name, false);
                            self.work.push(b'\n');
                        } else {
                            self.work.extend_from_slice(b"sed 's/^X//' > ");
                            self.work.extend_from_slice(&self.quoted_name);
                            self.work.extend_from_slice(b" << 'SHAR_END'\n");
                        }
                        self.has_data = true;
                        self.end_of_line = true;
                        self.outpos = 0;
                    }
                }
                AE_IFDIR => {
                    self.work.extend_from_slice(b"mkdir -p ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.extend_from_slice(b" > /dev/null 2>&1\n");
                    // Record that we just created this directory.
                    let mut ld = name.clone();
                    // Trim a trailing '/'.
                    if let Some(pp) = ld.iter().rposition(|&c| c == b'/') {
                        if pp + 1 == ld.len() {
                            ld.truncate(pp);
                        }
                    }
                    self.last_dir = Some(ld);
                    // TODO: Put dir name/mode on a list to be fixed up at end of archive.
                }
                AE_IFIFO => {
                    self.work.extend_from_slice(b"mkfifo ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.push(b'\n');
                }
                AE_IFCHR => {
                    self.work.extend_from_slice(b"mknod ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.extend_from_slice(
                        format!(" c {} {}\n", entry.rdevmajor(), entry.rdevminor()).as_bytes(),
                    );
                }
                AE_IFBLK => {
                    self.work.extend_from_slice(b"mknod ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.extend_from_slice(
                        format!(" b {} {}\n", entry.rdevmajor(), entry.rdevminor()).as_bytes(),
                    );
                }
                _ => return Status::Warn,
            }
        }

        Status::Ok
    }

    // C: archive_write_shar_data_sed / archive_write_shar_data_uuencode
    fn write_data(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        if self.dump {
            self.data_uuencode(a, buff)
        } else {
            self.data_sed(a, buff)
        }
    }

    // C: archive_write_shar_finish_entry (libarchive/archive_write_set_format_shar.c:561)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        if self.entry.is_none() {
            return Status::Ok;
        }

        if self.dump {
            // Finish uuencoded data.
            if self.has_data {
                if self.outpos > 0 {
                    let line = self.outbuff;
                    if self.uuencode_line(a, &line[..self.outpos]) != Status::Ok {
                        return Status::Fatal;
                    }
                }
                self.work.extend_from_slice(b"`\nend\n");
                self.work.extend_from_slice(b"SHAR_END\n");
            }
            // Restore file mode, owner, flags.
            // TODO: Don't immediately restore mode for directories; defer that to end
            // of script.
            let e = self.entry.as_mut().unwrap();
            self.work
                .extend_from_slice(format!("chmod {:o} ", e.mode() & 0o7777).as_bytes());
            let pathname = e.pathname().map(|p| cstr(p).to_vec());
            shar_quote(
                &mut self.work,
                pathname.as_deref().unwrap_or_default(),
                true,
            );
            self.work.push(b'\n');

            let u = e.uname().map(|s| cstr(s).to_vec());
            let g = e.gname().map(|s| cstr(s).to_vec());
            if u.is_some() || g.is_some() {
                self.work.extend_from_slice(b"chown ");
                if let Some(u) = &u {
                    shar_quote(&mut self.work, u, true);
                }
                if let Some(g) = &g {
                    self.work.push(b':');
                    shar_quote(&mut self.work, g, true);
                }
                self.work.push(b' ');
                shar_quote(
                    &mut self.work,
                    pathname.as_deref().unwrap_or_default(),
                    true,
                );
                self.work.push(b'\n');
            }

            if let Some(p) = e.fflags_text().map(|s| cstr(s).to_vec()) {
                self.work.extend_from_slice(b"chflags ");
                self.work.extend_from_slice(&p);
                self.work.push(b' ');
                shar_quote(
                    &mut self.work,
                    pathname.as_deref().unwrap_or_default(),
                    true,
                );
                self.work.push(b'\n');
            }

            // TODO: restore ACLs
        } else if self.has_data {
            // Finish sed-encoded data:  ensure last line ends.
            if !self.end_of_line {
                self.work.push(b'\n');
            }
            self.work.extend_from_slice(b"SHAR_END\n");
        }

        self.entry = None;

        if self.work.len() < 65536 {
            return Status::Ok;
        }

        if a.write_output(&self.work) != Status::Ok {
            return Status::Fatal;
        }
        self.work.clear();

        Status::Ok
    }

    // C: archive_write_shar_close (libarchive/archive_write_set_format_shar.c:628)
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        // TODO: Accumulate list of directory names/modes and fix them all up at
        // end-of-archive.

        // Only write the end-of-archive markers if the archive was actually started.
        // This avoids problems if someone sets shar format, then sets another format
        // (which would invoke shar_finish to free the format-specific data).
        if !self.wrote_header {
            return Status::Ok;
        }

        self.work.extend_from_slice(b"exit\n");

        if a.write_output(&self.work) != Status::Ok {
            return Status::Fatal;
        }

        // Shar output is never padded.
        a.set_bytes_in_last_block(1);
        // TODO: shar should also suppress padding of uncompressed data within
        // gzip/bzip2 streams.

        Status::Ok
    }

    // C: archive_write_shar_free (libarchive/archive_write_set_format_shar.c:661)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.entry = None;
        self.last_dir = None;
        self.work = Vec::new();
        self.quoted_name = Vec::new();
        Status::Ok
    }
}

impl Shar {
    // C: archive_write_shar_data_sed (libarchive/archive_write_set_format_shar.c:338)
    fn data_sed(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        const ENSURED: usize = 65533;
        let n = buff.len();

        if !self.has_data || n == 0 {
            return 0;
        }

        // ensure is the number of bytes in buffer before expanding the current
        // character.  Each operation writes the current character and optionally the
        // start-of-new-line marker.  This can happen twice before entering the loop, so
        // make sure three additional bytes can be written.
        if self.work.len() > ENSURED {
            if a.write_output(&self.work) != Status::Ok {
                return ARCHIVE_FATAL as isize;
            }
            self.work.clear();
        }

        if self.end_of_line {
            self.work.push(b'X');
            self.end_of_line = false;
        }

        let mut remaining = n;
        for &c in buff {
            remaining -= 1;
            self.work.push(c);
            if c == b'\n' {
                if remaining == 0 {
                    self.end_of_line = true;
                } else {
                    self.work.push(b'X');
                }
            }

            if self.work.len() >= ENSURED {
                if a.write_output(&self.work) != Status::Ok {
                    return ARCHIVE_FATAL as isize;
                }
                self.work.clear();
            }
        }

        n as isize
    }

    // C: _uuencode_line (libarchive/archive_write_set_format_shar.c:451)
    fn uuencode_line(&mut self, a: &mut ArchiveWrite, inbuf: &[u8]) -> Status {
        let mut len = inbuf.len();
        let _ = a;
        let mut i = 0;
        // len <= 45 -> expanded to 60 + len byte + new line
        self.work.push(uuenc(len as u32));
        while len >= 3 {
            self.work
                .extend_from_slice(&uuencode_group([inbuf[i], inbuf[i + 1], inbuf[i + 2]]));
            len -= 3;
            i += 3;
        }
        if len != 0 {
            let mut tmp_buf = [0u8; 3];
            tmp_buf[0] = inbuf[i];
            if len == 1 {
                tmp_buf[1] = 0;
            } else {
                tmp_buf[1] = inbuf[i + 1];
            }
            tmp_buf[2] = 0;
            self.work.extend_from_slice(&uuencode_group(tmp_buf));
        }
        self.work.push(b'\n');
        Status::Ok
    }

    // C: archive_write_shar_data_uuencode (libarchive/archive_write_set_format_shar.c:513)
    fn data_uuencode(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let length = buff.len();

        if !self.has_data {
            return ARCHIVE_OK as isize;
        }
        let mut src = 0usize;
        let mut n;

        if self.outpos != 0 {
            n = 45 - self.outpos;
            if n > length {
                n = length;
            }
            self.outbuff[self.outpos..self.outpos + n].copy_from_slice(&buff[..n]);
            if self.outpos + n < 45 {
                self.outpos += n;
                return length as isize;
            }
            let line = self.outbuff;
            if self.uuencode_line(a, &line) != Status::Ok {
                return ARCHIVE_FATAL as isize;
            }
            src += n;
            n = length - n;
        } else {
            n = length;
        }

        while n >= 45 {
            if self.uuencode_line(a, &buff[src..src + 45]) != Status::Ok {
                return ARCHIVE_FATAL as isize;
            }
            src += 45;
            n -= 45;

            if self.work.len() < 65536 {
                continue;
            }
            if a.write_output(&self.work) != Status::Ok {
                return ARCHIVE_FATAL as isize;
            }
            self.work.clear();
        }
        if n != 0 {
            self.outbuff[..n].copy_from_slice(&buff[src..src + n]);
            self.outpos = n;
        }
        length as isize
    }
}
