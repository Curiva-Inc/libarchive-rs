//! C: libarchive/archive_write_set_format_warc.c

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::random::archive_random;
use crate::time::gmtime;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

/// `struct warc_s`.
struct Warc {
    omit_warcinfo: bool,

    now: i64,
    typ: u32,
    /// populated size
    populz: u64,
}

/// `warcinfo[]`
fn warcinfo() -> String {
    format!(
        "software: libarchive/{}\r\nformat: WARC file version 1.0\r\n",
        ARCHIVE_VERSION_ONLY_STRING
    )
}

/// `warc_type_t` (only the values `_popul_ehdr` can render).
#[derive(Clone, Copy, PartialEq, Eq)]
enum WarcType {
    Info,
    Rsrc,
}

/// `warc_essential_hdr_t`
struct EssentialHdr<'a> {
    type_: WarcType,
    tgturi: Option<&'a [u8]>,
    recid: Option<&'a str>,
    rtime: i64,
    mtime: i64,
    cnttyp: Option<&'a str>,
    cntlen: u64,
}

/// C: `archive_write_set_format_warc` (libarchive/archive_write_set_format_warc.c:99):
/// set output format to ISO 28500 (aka WARC) format.
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_warc"
    );

    // obtain current time for date fields
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or_else(|e| -(e.duration().as_secs() as i64), |d| d.as_secs() as i64);

    // If another format was already registered, unregister it; then register.
    a.install_format(
        FormatInfo {
            name: "WARC/1.0",
            format: ARCHIVE_FORMAT_WARC,
            format_name: "WARC/1.0",
        },
        Box::new(Warc {
            // by default we're emitting a file wide header
            omit_warcinfo: false,
            now,
            // reset file type info
            typ: 0,
            populz: 0,
        }),
    );
    Status::Ok
}

impl FormatWriter for Warc {
    // C: _warc_options (libarchive/archive_write_set_format_warc.c:142)
    fn options(&mut self, _a: &mut ArchiveWrite, key: &str, val: Option<&str>) -> Option<Status> {
        if key == "omit-warcinfo" && matches!(val, None | Some("true")) {
            // great
            self.omit_warcinfo = true;
            return Some(Status::Ok);
        }

        // Note: The "warn" return is just to inform the options supervisor that we
        // didn't handle it.  It will generate a suitable error if no one used this
        // option.
        Some(Status::Warn)
    }

    // C: _warc_header (libarchive/archive_write_set_format_warc.c:158)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        const MAX_HDR_SIZE: usize = 512;

        // check whether warcinfo record needs outputting
        if !self.omit_warcinfo {
            let wi = EssentialHdr {
                type_: WarcType::Info,
                tgturi: None,
                recid: None,
                rtime: self.now,
                mtime: self.now,
                cnttyp: Some("application/warc-fields"),
                cntlen: warcinfo().len() as u64,
            };

            let mut hdr = Vec::new();
            let r = popul_ehdr(&mut hdr, MAX_HDR_SIZE, &wi);
            if r >= 0 {
                // jackpot!
                // now also use HDR buffer for the actual warcinfo
                hdr.extend_from_slice(warcinfo().as_bytes());

                // append end-of-record indicator
                hdr.extend_from_slice(b"\r\n\r\n");

                // write to output stream
                a.write_output(&hdr);
            }
            // indicate we're done with file header writing
            self.omit_warcinfo = true;
        }

        let pathname = match entry.pathname() {
            None => {
                a.set_error(EINVAL, "Invalid filename");
                return Status::Warn;
            }
            Some(p) => p.to_vec(),
        };

        self.typ = entry.filetype();
        self.populz = 0;
        if self.typ == AE_IFREG {
            let rh = EssentialHdr {
                type_: WarcType::Rsrc,
                tgturi: Some(cstr(&pathname)),
                recid: None,
                rtime: self.now,
                mtime: entry.mtime(),
                cnttyp: None,
                cntlen: entry.size() as u64,
            };

            let mut hdr = Vec::new();
            let r = popul_ehdr(&mut hdr, MAX_HDR_SIZE, &rh);
            if r < 0 {
                // don't bother
                a.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "cannot archive file");
                return Status::Warn;
            }
            // otherwise append to output stream
            a.write_output(&hdr[..r as usize]);
            // and let subsequent calls to _data() know about the size
            self.populz = rh.cntlen;
            return Status::Ok;
        }
        // just resort to erroring as per Tim's advice
        crate::write::format::entry_filetype_unsupported(a, entry, "WARC");
        Status::Failed
    }

    // C: _warc_data (libarchive/archive_write_set_format_warc.c:240)
    fn write_data(&mut self, a: &mut ArchiveWrite, buf: &[u8]) -> isize {
        let mut len = buf.len();

        if self.typ == AE_IFREG {
            // never write more bytes than announced
            if len as u64 > self.populz {
                len = self.populz as usize;
            }

            // now then, out we put the whole shebang
            let rc = a.write_output(&buf[..len]);
            if rc != Status::Ok {
                return rc as i32 as isize;
            }
        }
        len as isize
    }

    // C: _warc_finish_entry (libarchive/archive_write_set_format_warc.c:261)
    fn finish_entry(&mut self, a: &mut ArchiveWrite) -> Status {
        const EOR: &[u8] = b"\r\n\r\n";

        if self.typ == AE_IFREG {
            let rc = a.write_output(EOR);

            if rc != Status::Ok {
                return rc;
            }
        }
        // reset type info
        self.typ = 0;
        Status::Ok
    }

    // C: _warc_close (libarchive/archive_write_set_format_warc.c:279)
    fn close(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }

    // C: _warc_free (libarchive/archive_write_set_format_warc.c:286)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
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

// C: xstrftime (libarchive/archive_write_set_format_warc.c:299): like strftime(3) but for
// time_t objects; `label` is the text before the date and the format is always
// "%Y-%m-%dT%H:%M:%SZ\r\n".
fn xstrftime(as_: &mut Vec<u8>, label: &str, t: i64) {
    let rt = match gmtime(t) {
        Some(rt) => rt,
        None => return,
    };
    // leave the hard yacker to our role model strftime()
    let year = rt.tm_year as i64 + 1900;
    as_.extend_from_slice(
        format!(
            "{}{}-{:02}-{:02}T{:02}:{:02}:{:02}Z\r\n",
            label,
            year,
            rt.tm_mon + 1,
            rt.tm_mday,
            rt.tm_hour,
            rt.tm_min,
            rt.tm_sec
        )
        .as_bytes(),
    );
}

// C: _popul_ehdr (libarchive/archive_write_set_format_warc.c:331)
fn popul_ehdr(tgt: &mut Vec<u8>, tsz: usize, hdr: &EssentialHdr<'_>) -> isize {
    const VER: &[u8] = b"WARC/1.0\r\n";

    tgt.clear();
    tgt.extend_from_slice(VER);

    let typ = match hdr.type_ {
        WarcType::Info => "warcinfo",
        WarcType::Rsrc => "resource",
    };
    tgt.extend_from_slice(format!("WARC-Type: {}\r\n", typ).as_bytes());

    if let Some(tgturi) = hdr.tgturi {
        // check if there's a xyz://
        let chk = tgturi.iter().position(|&c| c == b':');
        let u: &[u8] = match chk {
            Some(i) if tgturi.get(i + 1) == Some(&b'/') && tgturi.get(i + 2) == Some(&b'/') => {
                // yep, it's definitely a URI
                b""
            }
            // hm, best to prepend file:// then
            _ => b"file://",
        };
        tgt.extend_from_slice(b"WARC-Target-URI: ");
        tgt.extend_from_slice(u);
        tgt.extend_from_slice(tgturi);
        tgt.extend_from_slice(b"\r\n");
    }

    // record time is usually when the http is sent off, just treat the archive writing
    // as such for a moment
    xstrftime(tgt, "WARC-Date: ", hdr.rtime);

    // while we're at it, record the mtime
    xstrftime(tgt, "Last-Modified: ", hdr.mtime);

    let std_uuid: String;
    let recid = match hdr.recid {
        Some(r) => r,
        None => {
            // generate one, grrrr
            let u = gen_uuid();
            std_uuid = format!(
                "<urn:uuid:{:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:08x}>",
                u[0],
                u[1] >> 16,
                u[1] & 0xffff,
                u[2] >> 16,
                u[2] & 0xffff,
                u[3]
            );
            &std_uuid
        }
    };

    // record-id is mandatory, fingers crossed we won't fail
    tgt.extend_from_slice(format!("WARC-Record-ID: {}\r\n", recid).as_bytes());

    if let Some(cnttyp) = hdr.cnttyp {
        tgt.extend_from_slice(format!("Content-Type: {}\r\n", cnttyp).as_bytes());
    }

    // next one is mandatory
    tgt.extend_from_slice(format!("Content-Length: {}\r\n", hdr.cntlen).as_bytes());

    tgt.extend_from_slice(b"\r\n");

    if tgt.len() >= tsz {
        -1
    } else {
        tgt.len() as isize
    }
}

// C: _gen_uuid (libarchive/archive_write_set_format_warc.c:416)
fn gen_uuid() -> [u32; 4] {
    let mut bytes = [0u8; 16];
    archive_random(&mut bytes);
    let mut u = [0u32; 4];
    for (i, w) in u.iter_mut().enumerate() {
        *w = u32::from_ne_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
    }
    // obey uuid version 4 rules
    u[1] &= 0xffff_0fff;
    u[1] |= 0x4000;
    u[2] &= 0x3fff_ffff;
    u[2] |= 0x8000_0000;
    u
}
