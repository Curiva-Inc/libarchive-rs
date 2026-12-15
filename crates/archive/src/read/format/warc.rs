//! C: libarchive/archive_read_support_format_warc.c

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::time::{timegm, Tm};
use crate::util::*;

/// `warc_type_t`
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // the unsupported record types mirror `warc_type_t`; the C never yields them either
enum WarcType {
    None,
    /// warcinfo
    Info,
    /// metadata
    Meta,
    /// resource
    Rsrc,
    /// request, unsupported
    Req,
    /// response, unsupported
    Rsp,
    /// revisit, unsupported
    Rvis,
    /// conversion, unsupported
    Conv,
    /// continuation, unsupported at the moment
    Cont,
}

/// `struct warc_s`.
struct Warc {
    /// content length ahead
    cntlen: usize,
    /// and how much we've processed so far
    cntoff: usize,
    /// and how much we need to consume between calls
    unconsumed: usize,
}

/// C: `archive_read_support_format_warc` (libarchive/archive_read_support_format_warc.c:128)
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_warc"
    );
    let w = Warc {
        cntlen: 0,
        cntoff: 0,
        unconsumed: 0,
    };
    ar.register_format("warc", Box::new(w))
}

impl FormatReader for Warc {
    // C: _warc_bid (libarchive/archive_read_support_format_warc.c:176)
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        // check first line of file, it should be a record already
        let ah = ar.read_ahead(12);
        let hdr = match ah.data {
            // no idea what to do
            None => return -1,
            Some(h) => h,
        };
        if ah.avail < 12 {
            // nah, not for us, our magic cookie is at least 12 bytes
            return -1;
        }

        // otherwise snarf the record's version number
        let ver = warc_rdver(hdr);
        if !(1200..=10000).contains(&ver) {
            // we only support WARC 0.12 to 1.0
            return -1;
        }

        // otherwise be confident
        64
    }

    // C: _warc_rdhdr (libarchive/archive_read_support_format_warc.c:209)
    fn read_header(&mut self, a: &mut ArchiveRead, entry: &mut Entry) -> Status {
        const HDR_PROBE_LEN: usize = 12;

        loop {
            // start_over:
            // just use read_ahead() they keep track of unconsumed bits and bobs for us;
            // no need to put an extra shift in and reproduce that functionality here
            //
            // Everything that needs the window is computed inside this block, so the
            // borrow of `a` ends before the buffer is consumed.
            let (ver, cntlen, rtime, ftyp, fnam, mtime, eoh) = {
                let ah = a.read_ahead(HDR_PROBE_LEN);
                if ah.avail < 0 {
                    // no good
                    a.set_error(ARCHIVE_ERRNO_MISC, "Bad record header");
                    return Status::Fatal;
                }
                let buf = match ah.data {
                    // there should be room for at least WARC/bla\r\n must be EOF therefore
                    None => return Status::Eof,
                    Some(b) => b,
                };
                // looks good so far, try and find the end of the header now
                let eoh = match warc_find_eoh(buf) {
                    Some(e) => e,
                    None => {
                        // still no good, the header end might be beyond the probe we've
                        // requested, but then again who'd cram so much stuff into the
                        // header *and* be 28500-compliant
                        a.set_error(ARCHIVE_ERRNO_MISC, "Bad record header");
                        return Status::Fatal;
                    }
                };
                let hdr = &buf[..eoh];
                let ver = warc_rdver(hdr);
                // we currently support WARC 0.12 to 1.0
                if ver == 0 {
                    a.set_error(ARCHIVE_ERRNO_MISC, "Invalid record version");
                    return Status::Fatal;
                } else if !(1200..=10000).contains(&ver) {
                    a.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Unsupported record version: {}.{}",
                            ver / 10000,
                            (ver % 10000) / 100
                        ),
                    );
                    return Status::Fatal;
                }
                let cntlen = warc_rdlen(hdr);
                if cntlen < 0 {
                    // nightmare!  the specs say content-length is mandatory so I don't
                    // feel overly bad stopping the reader here
                    a.set_error(EINVAL, "Bad content length");
                    return Status::Fatal;
                }
                let rtime = warc_rdrtm(hdr);
                if rtime == -1 {
                    // record time is mandatory as per WARC/1.0, so just barf here, fast
                    // and loud
                    a.set_error(EINVAL, "Bad record time");
                    return Status::Fatal;
                }

                // start off with the type
                let ftyp = warc_rdtyp(hdr);
                let mut fnam: Option<Vec<u8>> = None;
                let mut mtime: i64 = 0; // Avoid compiling error on some platform.
                if matches!(ftyp, WarcType::Rsrc | WarcType::Rsp) {
                    // only try and read the filename in the cases that are guaranteed
                    // to have one
                    let uri = warc_rduri(hdr);
                    // check the last character in the URI to avoid creating directory
                    // endpoints as files, see Todo above
                    if !(uri.is_empty() || uri[uri.len() - 1] == b'/') {
                        fnam = Some(uri.to_vec());

                        // snarf mtime or deduce from rtime this is a custom header added
                        // by our writer, it's quite hard to believe anyone else would go
                        // through with it (apart from being part of some http responses
                        // of course)
                        mtime = warc_rdmtm(hdr);
                        if mtime == -1 {
                            mtime = rtime;
                        }
                    }
                }
                (ver, cntlen, rtime, ftyp, fnam, mtime, eoh)
            };
            let _ = ver;

            // let the world know we're a WARC archive
            a.archive.archive_format = ARCHIVE_FORMAT_WARC;
            // (C stringifies the version into `w->sver` here; nothing reads it.)
            // and let future calls know about the content
            self.cntlen = cntlen as usize;
            self.cntoff = 0;

            // now eat some of those delicious buffer bits
            a.read_consume(eoh as i64);

            if matches!(ftyp, WarcType::Rsrc | WarcType::Rsp) {
                if let Some(fnam) = fnam {
                    // populate entry object
                    entry.set_filetype(AE_IFREG);
                    // archive_entry_copy_pathname takes a C string
                    entry.copy_pathname(cstr(&fnam));
                    entry.set_size(cntlen as i64);
                    entry.set_perm(0o644);
                    // rtime is the new ctime, mtime stays mtime
                    entry.set_ctime(rtime, 0);
                    entry.set_mtime(mtime, 0);
                    return Status::Ok;
                }
            }
            // consume the content and start over
            if self.skip(a) < Status::Ok {
                return Status::Fatal;
            }
        }
    }

    // C: _warc_read (libarchive/archive_read_support_format_warc.c:376)
    fn read_data(&mut self, a: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.cntoff >= self.cntlen {
            return self.read_eof(block);
        }

        if self.unconsumed != 0 {
            a.read_consume(self.unconsumed as i64);
            self.unconsumed = 0;
        }

        let ah = a.read_ahead(1);
        let mut nrd = ah.avail;
        if nrd < 0 {
            // big catastrophe
            block.data.clear();
            return if nrd == ARCHIVE_FATAL as isize {
                Status::Fatal
            } else if nrd == ARCHIVE_FAILED as isize {
                Status::Failed
            } else if nrd == ARCHIVE_WARN as isize {
                Status::Warn
            } else if nrd == ARCHIVE_RETRY as isize {
                Status::Retry
            } else {
                Status::Fatal
            };
        } else if nrd == 0 {
            return self.read_eof(block);
        } else if nrd as usize > self.cntlen - self.cntoff {
            // clamp to content-length
            nrd = (self.cntlen - self.cntoff) as isize;
        }
        let rab = match ah.data {
            Some(d) => d,
            None => return self.read_eof(block),
        };
        block.offset = self.cntoff as i64;
        block.data.clear();
        block.data.extend_from_slice(&rab[..nrd as usize]);

        self.cntoff += nrd as usize;
        self.unconsumed = nrd as usize;
        Status::Ok
    }

    // C: _warc_skip (libarchive/archive_read_support_format_warc.c:412)
    fn read_data_skip(&mut self, a: &mut ArchiveRead) -> Status {
        self.skip(a)
    }

    // C: _warc_cleanup (libarchive/archive_read_support_format_warc.c:155)
    fn cleanup(&mut self, _a: &mut ArchiveRead) -> Status {
        Status::Ok
    }
}

impl Warc {
    /// The `eof:` label of `_warc_read`.
    fn read_eof(&mut self, block: &mut DataBlock) -> Status {
        // it's our lucky day, no work, we can leave early
        block.data.clear();
        block.offset = self.cntoff as i64;
        self.unconsumed = 0;
        Status::Eof
    }

    // C: _warc_skip (libarchive/archive_read_support_format_warc.c:412)
    fn skip(&mut self, a: &mut ArchiveRead) -> Status {
        if a.read_consume(self.cntlen as i64) < 0 || a.read_consume(4) < 0
        /* \r\n\r\n separator */
        {
            return Status::Fatal;
        }
        self.cntlen = 0;
        self.cntoff = 0;
        Status::Ok
    }
}

/// The bytes of `s` up to (not including) the first NUL: the C string view.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

/// C: `xmemmem` (libarchive/archive_read_support_format_warc.c:450): index of the first
/// occurrence of `needle` in `hay` (the C checksum trick returns exactly that).
fn xmemmem(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `*p` of the C code: the byte at `i`, or NUL past the end of the buffer.
fn at(p: &[u8], i: usize) -> u8 {
    p.get(i).copied().unwrap_or(0)
}

// C: strtoi_lim (libarchive/archive_read_support_format_warc.c:517)
fn strtoi_lim(s: &[u8], start: usize, llim: i32, ulim: i32) -> (i32, usize) {
    let mut res: i32 = 0;
    let mut sp = start;
    // we keep track of the number of digits via rulim
    let mut rulim = if ulim > 10 { ulim } else { 10 };

    while res * 10 <= ulim && rulim != 0 && at(s, sp).is_ascii_digit() {
        res *= 10;
        res += (at(s, sp) - b'0') as i32;
        sp += 1;
        rulim /= 10;
    }
    if sp == start {
        res = -1;
    } else if res < llim || res > ulim {
        res = -2;
    }
    (res, sp)
}

// C: xstrpisotime (libarchive/archive_read_support_format_warc.c:572): like strptime() but
// strictly for ISO 8601 Zulu strings. Returns the time and the offset of `*endptr`.
fn xstrpisotime(s: &[u8]) -> (i64, usize) {
    let mut tm = Tm::default();
    let mut res: i64 = -1;
    let mut i = 0usize;

    // as a courtesy to our callers, and since this is a non-standard routine, we skip
    // leading whitespace
    while at(s, i) == b' ' || at(s, i) == b'\t' {
        i += 1;
    }

    'out: {
        // read year
        let (v, e) = strtoi_lim(s, i, 1583, 4095);
        i = e;
        tm.tm_year = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b'-'
        } {
            break 'out;
        }
        // read month
        let (v, e) = strtoi_lim(s, i, 1, 12);
        i = e;
        tm.tm_mon = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b'-'
        } {
            break 'out;
        }
        // read day-of-month
        let (v, e) = strtoi_lim(s, i, 1, 31);
        i = e;
        tm.tm_mday = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b'T'
        } {
            break 'out;
        }
        // read hour
        let (v, e) = strtoi_lim(s, i, 0, 23);
        i = e;
        tm.tm_hour = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b':'
        } {
            break 'out;
        }
        // read minute
        let (v, e) = strtoi_lim(s, i, 0, 59);
        i = e;
        tm.tm_min = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b':'
        } {
            break 'out;
        }
        // read second
        let (v, e) = strtoi_lim(s, i, 0, 60);
        i = e;
        tm.tm_sec = v;
        if v < 0 || {
            let c = at(s, i);
            i += 1;
            c != b'Z'
        } {
            break 'out;
        }

        // massage TM to fulfill some of POSIX' constraints
        tm.tm_year -= 1900;
        tm.tm_mon -= 1;

        // now convert our custom tm struct to a unix stamp using UTC (timegm)
        res = timegm(&tm).unwrap_or(-1);
    }
    (res, i)
}

// C: _warc_rdver (libarchive/archive_read_support_format_warc.c:644)
fn warc_rdver(buf: &[u8]) -> u32 {
    const MAGIC: &[u8] = b"WARC/";
    let mut ver: u32 = 0;
    let mut end: u32 = 0;

    if buf.len() < 12 || &buf[..MAGIC.len()] != MAGIC {
        // buffer too small or invalid magic
        return ver;
    }
    // looks good so far, read the version number for a laugh
    let buf = &buf[MAGIC.len()..];

    if buf[0].is_ascii_digit() && buf[1] == b'.' && buf[2].is_ascii_digit() {
        // we support a maximum of 2 digits in the minor version
        if buf[3].is_ascii_digit() {
            end = 1;
        }
        // set up major version
        ver = (buf[0] - b'0') as u32 * 10000;
        // set up minor version
        if end == 1 {
            ver += (buf[2] - b'0') as u32 * 1000;
            ver += (buf[3] - b'0') as u32 * 100;
        } else {
            ver += (buf[2] - b'0') as u32 * 100;
        }
        // WARC below version 0.12 has a space-separated header
        // WARC 0.12 and above terminates the version with a CRLF
        let c = 3 + end as usize;
        if ver >= 1200 {
            if &buf[c..c + 2] != b"\r\n" {
                ver = 0;
            }
        } else {
            // ver < 1200
            if buf[c] != b' ' && buf[c] != b'\t' {
                ver = 0;
            }
        }
    }
    ver
}

// C: _warc_rdtyp (libarchive/archive_read_support_format_warc.c:689)
fn warc_rdtyp(buf: &[u8]) -> WarcType {
    const KEY: &[u8] = b"\r\nWARC-Type:";

    // no bother
    let val = match xmemmem(buf, KEY) {
        None => return WarcType::None,
        Some(i) => i + KEY.len(),
    };
    // no end of line
    let eol = match warc_find_eol(&buf[val..]) {
        None => return WarcType::None,
        Some(i) => val + i,
    };

    // overread whitespace
    let mut val = val;
    while val < eol && (buf[val] == b' ' || buf[val] == b'\t') {
        val += 1;
    }

    if val + 8 == eol {
        if &buf[val..val + 8] == b"resource" {
            return WarcType::Rsrc;
        } else if &buf[val..val + 8] == b"response" {
            return WarcType::Rsp;
        }
    }
    WarcType::None
}

// C: _warc_rduri (libarchive/archive_read_support_format_warc.c:719): the URI as a slice
// of `buf` (empty = `{0, NULL}`).
fn warc_rduri(buf: &[u8]) -> &[u8] {
    const KEY: &[u8] = b"\r\nWARC-Target-URI:";
    let res: &[u8] = &[];

    // no bother
    let val = match xmemmem(buf, KEY) {
        None => return res,
        Some(i) => i + KEY.len(),
    };
    // overread whitespace
    // no end of line
    let eol = match warc_find_eol(&buf[val..]) {
        None => return res,
        Some(i) => val + i,
    };

    let mut val = val;
    while val < eol && (buf[val] == b' ' || buf[val] == b'\t') {
        val += 1;
    }

    // overread URL designators
    let mut uri = match xmemmem(&buf[val..eol], b"://") {
        // not touching that!
        None => return res,
        Some(i) => val + i,
    };

    // spaces inside uri are not allowed, CRLF should follow
    for &c in &buf[val..eol] {
        // isspace in the C locale
        if matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
            return res;
        }
    }

    // there must be at least space for ftp
    if uri < val + 3 {
        return res;
    }

    // move uri to point to after ://
    uri += 3;

    // now then, inspect the URI
    if &buf[val..val + 4] == b"file" {
        // perfect, nothing left to do here
    } else if &buf[val..val + 4] == b"http" || &buf[val..val + 3] == b"ftp" {
        // overread domain, and the first /
        while uri < eol {
            let c = buf[uri];
            uri += 1;
            if c == b'/' {
                break;
            }
        }
    } else {
        // not sure what to do? best to bugger off
        return res;
    }
    &buf[uri..eol]
}

// C: _warc_rdlen (libarchive/archive_read_support_format_warc.c:785)
fn warc_rdlen(buf: &[u8]) -> isize {
    const KEY: &[u8] = b"\r\nContent-Length:";

    // no bother
    let val = match xmemmem(buf, KEY) {
        None => return -1,
        Some(i) => i + KEY.len(),
    };
    // no end of line
    let eol = match warc_find_eol(&buf[val..]) {
        None => return -1,
        Some(i) => val + i,
    };

    // skip leading whitespace
    let mut val = val;
    while val < eol && (buf[val] == b' ' || buf[val] == b'\t') {
        val += 1;
    }
    // there must be at least one digit
    if !at(buf, val).is_ascii_digit() {
        return -1;
    }
    // strtol(val, &on, 10): digits only (the first character is a digit)
    let mut len: i64 = 0;
    let mut on = val;
    while at(buf, on).is_ascii_digit() {
        len = match len
            .checked_mul(10)
            .and_then(|l| l.checked_add((buf[on] - b'0') as i64))
        {
            Some(l) => l,
            None => return -1, // errno == ERANGE
        };
        on += 1;
    }
    if on != eol {
        // line must end here
        return -1;
    }

    len as isize
}

// C: _warc_rdrtm (libarchive/archive_read_support_format_warc.c:820)
fn warc_rdrtm(buf: &[u8]) -> i64 {
    warc_rdtime(buf, b"\r\nWARC-Date:")
}

// C: _warc_rdmtm (libarchive/archive_read_support_format_warc.c:847)
fn warc_rdmtm(buf: &[u8]) -> i64 {
    warc_rdtime(buf, b"\r\nLast-Modified:")
}

/// Common body of `_warc_rdrtm` and `_warc_rdmtm`.
fn warc_rdtime(buf: &[u8], key: &[u8]) -> i64 {
    // no bother
    let val = match xmemmem(buf, key) {
        None => return -1,
        Some(i) => i + key.len(),
    };
    // no end of line
    let eol = match warc_find_eol(&buf[val..]) {
        None => return -1,
        Some(i) => val + i,
    };

    // xstrpisotime() kindly overreads whitespace for us, so use that
    let (res, on) = xstrpisotime(&buf[val..]);
    if val + on != eol {
        // line must end here
        return -1;
    }
    res
}

// C: _warc_find_eoh (libarchive/archive_read_support_format_warc.c:874): offset just past
// the "\r\n\r\n" marker.
fn warc_find_eoh(buf: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"\r\n\r\n";
    xmemmem(buf, MARKER).map(|i| i + MARKER.len())
}

// C: _warc_find_eol (libarchive/archive_read_support_format_warc.c:885)
fn warc_find_eol(buf: &[u8]) -> Option<usize> {
    xmemmem(buf, b"\r\n")
}
