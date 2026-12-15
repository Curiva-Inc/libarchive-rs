//! C: libarchive/archive_read_support_format_cpio.c

use std::borrow::Cow;
use std::sync::Arc;

use crate::entry::{Entry, AE_IFLNK, AE_IFMT, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::StringConv;
use crate::util::*;

const BIN_HEADER_SIZE: usize = 26;
const ODC_HEADER_SIZE: usize = 76;
const NEWC_HEADER_SIZE: usize = 110;
const AFIOL_HEADER_SIZE: usize = 116;

// afio large header offsets
const AFIOL_DEV_OFFSET: usize = 6;
const AFIOL_DEV_SIZE: usize = 8;
const AFIOL_INO_OFFSET: usize = 14;
const AFIOL_INO_SIZE: usize = 16;
const AFIOL_INO_M_OFFSET: usize = 30;
const AFIOL_MODE_OFFSET: usize = 31;
const AFIOL_MODE_SIZE: usize = 6;
const AFIOL_UID_OFFSET: usize = 37;
const AFIOL_UID_SIZE: usize = 8;
const AFIOL_GID_OFFSET: usize = 45;
const AFIOL_GID_SIZE: usize = 8;
const AFIOL_NLINK_OFFSET: usize = 53;
const AFIOL_NLINK_SIZE: usize = 8;
const AFIOL_RDEV_OFFSET: usize = 61;
const AFIOL_RDEV_SIZE: usize = 8;
const AFIOL_MTIME_OFFSET: usize = 69;
const AFIOL_MTIME_SIZE: usize = 16;
const AFIOL_MTIME_N_OFFSET: usize = 85;
const AFIOL_NAMESIZE_OFFSET: usize = 86;
const AFIOL_NAMESIZE_SIZE: usize = 4;
const AFIOL_XSIZE_S_OFFSET: usize = 98;
const AFIOL_FILESIZE_OFFSET: usize = 99;
const AFIOL_FILESIZE_SIZE: usize = 16;
const AFIOL_FILESIZE_C_OFFSET: usize = 115;

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    /// `cpio->read_header == NULL` (never bid): cannot happen after a successful bid.
    None,
    Odc,
    Newc,
    BinBe,
    BinLe,
}

/// `struct links_entry` (the list is kept newest-first like the C linked list).
struct LinksEntry {
    links: u32,
    dev: u64,
    ino: i64,
    name: Vec<u8>,
}

/// `struct cpio`.
struct Cpio {
    read_header: HeaderKind,
    links: Vec<LinksEntry>,
    entry_bytes_remaining: i64,
    entry_bytes_unconsumed: i64,
    entry_offset: i64,
    entry_padding: i64,

    opt_sconv: Option<Arc<StringConv>>,
    sconv_default: Option<Arc<StringConv>>,
    init_default_conversion: bool,

    option_pwb: bool,
}

/// C: `archive_read_support_format_cpio` (libarchive/archive_read_support_format_cpio.c:216)
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_cpio"
    );
    let cpio = Cpio {
        read_header: HeaderKind::None,
        links: Vec::new(),
        entry_bytes_remaining: 0,
        entry_bytes_unconsumed: 0,
        entry_offset: 0,
        entry_padding: 0,
        opt_sconv: None,
        sconv_default: None,
        init_default_conversion: false,
        option_pwb: false,
    };
    let _ = ar.register_format("cpio", Box::new(cpio));
    Status::Ok
}

impl FormatReader for Cpio {
    // C: archive_read_format_cpio_bid (libarchive/archive_read_support_format_cpio.c:253)
    fn bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        let p = match ar.read_ahead(6).data {
            Some(p) => p,
            None => return -1,
        };
        let mut bid = 0;
        if &p[..6] == b"070707" {
            // ASCII cpio archive (odc, POSIX.1)
            self.read_header = HeaderKind::Odc;
            bid += 48;
        } else if &p[..6] == b"070727" {
            // afio large ASCII cpio archive
            self.read_header = HeaderKind::Odc;
            bid += 48;
        } else if &p[..6] == b"070701" {
            // ASCII cpio archive (SVR4 without CRC)
            self.read_header = HeaderKind::Newc;
            bid += 48;
        } else if &p[..6] == b"070702" {
            // ASCII cpio archive (SVR4 with CRC)
            self.read_header = HeaderKind::Newc;
            bid += 48;
        } else if p[0] as i32 * 256 + p[1] as i32 == 0o70707 {
            // big-endian binary cpio archives
            self.read_header = HeaderKind::BinBe;
            bid += 16;
        } else if p[0] as i32 + p[1] as i32 * 256 == 0o70707 {
            // little-endian binary cpio archives
            self.read_header = HeaderKind::BinLe;
            bid += 16;
        } else {
            return ARCHIVE_WARN;
        }
        bid
    }

    // C: archive_read_format_cpio_options (libarchive/archive_read_support_format_cpio.c:322)
    fn options(&mut self, ar: &mut ArchiveRead, key: &str, val: Option<&str>) -> Option<Status> {
        let mut ret = Status::Failed;
        if key == "compat-2x" {
            // Handle filenames as libarchive 2.x
            self.init_default_conversion = val.is_some();
            return Some(Status::Ok);
        } else if key == "hdrcharset" {
            match val {
                None | Some("") => ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "cpio: hdrcharset option needs a character-set name",
                ),
                Some(v) => match StringConv::from_charset(v, false) {
                    Ok(sc) => {
                        self.opt_sconv = Some(Arc::new(sc));
                        ret = Status::Ok;
                    }
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        ret = Status::Fatal;
                    }
                },
            }
            return Some(ret);
        } else if key == "pwb" {
            if matches!(val, Some(v) if !v.is_empty()) {
                self.option_pwb = true;
            }
            return Some(Status::Ok);
        }

        // Note: The "warn" return is just to inform the options supervisor that we
        // didn't handle it.
        Some(Status::Warn)
    }

    // C: archive_read_format_cpio_read_header (libarchive/archive_read_support_format_cpio.c:360)
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut sconv = self.opt_sconv.clone();
        if sconv.is_none() {
            if !self.init_default_conversion {
                // archive_string_default_conversion_for_read: always NULL off Windows.
                self.sconv_default = None;
                self.init_default_conversion = true;
            }
            sconv = self.sconv_default.clone();
        }

        let (mut r, namelength, name_pad) = match self.read_header {
            HeaderKind::Odc => self.header_odc(ar, entry),
            HeaderKind::Newc => self.header_newc(ar, entry),
            HeaderKind::BinBe => self.header_bin_be(ar, entry),
            HeaderKind::BinLe => self.header_bin_le(ar, entry),
            HeaderKind::None => (Status::Fatal, 0, 0),
        };

        if r < Status::Warn {
            return r;
        }

        // Read name from buffer.
        let h: Vec<u8> = match ar.read_ahead(namelength.wrapping_add(name_pad)).data {
            Some(d) => d[..namelength].to_vec(),
            None => return Status::Fatal,
        };
        if entry.copy_pathname_l(Some(&h), sconv.as_deref()) != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Pathname can't be converted from {} to current locale.",
                    sconv.as_deref().map_or("", |s| s.charset_name())
                ),
            );
            r = Status::Warn;
        }
        self.entry_offset = 0;

        ar.read_consume(namelength.wrapping_add(name_pad) as i64);

        // If this is a symlink, read the link contents.
        if entry.filetype() == AE_IFLNK {
            if self.entry_bytes_remaining > 1024 * 1024 {
                ar.set_error(
                    ENOMEM,
                    "Rejecting malformed cpio archive: symlink contents exceed 1 megabyte",
                );
                return Status::Fatal;
            }
            let n = self.entry_bytes_remaining as usize;
            let hl: Vec<u8> = match ar.read_ahead(n).data {
                Some(d) => d[..n].to_vec(),
                None => return Status::Fatal,
            };
            if entry.copy_symlink_l(Some(&hl), sconv.as_deref()) != 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Linkname can't be converted from {} to current locale.",
                        sconv.as_deref().map_or("", |s| s.charset_name())
                    ),
                );
                r = Status::Warn;
            }
            ar.read_consume(self.entry_bytes_remaining);
            self.entry_bytes_remaining = 0;
        }

        // Compare name to "TRAILER!!!" to test for end-of-archive.
        if namelength == 11 && h.starts_with(b"TRAILER!!!") {
            ar.clear_error();
            return Status::Eof;
        }

        // Detect and record hardlinks to previously-extracted entries.
        if self.record_hardlink(entry) != Status::Ok {
            return Status::Fatal;
        }

        r
    }

    // C: archive_read_format_cpio_read_data (libarchive/archive_read_support_format_cpio.c:459)
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_bytes_unconsumed != 0 {
            ar.read_consume(self.entry_bytes_unconsumed);
            self.entry_bytes_unconsumed = 0;
        }

        if self.entry_bytes_remaining > 0 {
            let ah = ar.read_ahead(1);
            let mut bytes_read = ah.avail;
            if bytes_read <= 0 {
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
            self.entry_bytes_unconsumed = bytes_read as i64;
            block.offset = self.entry_offset;
            self.entry_offset += bytes_read as i64;
            self.entry_bytes_remaining -= bytes_read as i64;
            Status::Ok
        } else {
            if self.entry_padding != ar.read_consume(self.entry_padding) {
                return Status::Fatal;
            }
            self.entry_padding = 0;
            block.data.clear();
            block.offset = self.entry_offset;
            Status::Eof
        }
    }

    // C: archive_read_format_cpio_skip (libarchive/archive_read_support_format_cpio.c:494)
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        let to_skip = self
            .entry_bytes_remaining
            .wrapping_add(self.entry_padding)
            .wrapping_add(self.entry_bytes_unconsumed);

        if to_skip != ar.read_consume(to_skip) {
            return Status::Fatal;
        }
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        self.entry_bytes_unconsumed = 0;
        Status::Ok
    }

    // C: archive_read_format_cpio_cleanup (libarchive/archive_read_support_format_cpio.c:805)
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.links.clear();
        Status::Ok
    }
}

// C: is_hex (libarchive/archive_read_support_format_cpio.c:513)
fn is_hex(p: &[u8]) -> bool {
    p.iter().all(|c| c.is_ascii_hexdigit())
}

/// Result of scanning a read-ahead window for a header.
enum Scan {
    /// A valid header starts at this offset of the window.
    Found(usize),
    /// Nothing found: skip this many bytes of the window and read ahead again.
    Skip(usize),
}

// C: find_newc_header (libarchive/archive_read_support_format_cpio.c:527)
fn find_newc_header(ar: &mut ArchiveRead) -> Status {
    let mut skipped: usize = 0;

    loop {
        let skip = {
            let ah = ar.read_ahead(NEWC_HEADER_SIZE);
            let h = match ah.data {
                Some(h) => h,
                None => return Status::Fatal,
            };
            let q = h.len();

            // Try the typical case first, then go into the slow search.
            if &h[..5] == b"07070"
                && (h[5] == b'1' || h[5] == b'2')
                && is_hex(&h[..NEWC_HEADER_SIZE])
            {
                return Status::Ok;
            }

            // Scan ahead until we find something that looks like a newc header.
            let mut p = 0usize;
            let mut found = None;
            while p + NEWC_HEADER_SIZE <= q {
                match h[p + 5] {
                    b'1' | b'2' => {
                        if &h[p..p + 5] == b"07070" && is_hex(&h[p..p + NEWC_HEADER_SIZE]) {
                            found = Some(p);
                            break;
                        }
                        p += 2;
                    }
                    b'0' => p += 1,
                    _ => p += 6,
                }
            }
            match found {
                Some(p) => Scan::Found(p),
                None => Scan::Skip(p),
            }
        };
        match skip {
            Scan::Found(skip) => {
                ar.read_consume(skip as i64);
                skipped += skip;
                if skipped > 0 {
                    ar.set_error(
                        0,
                        format!(
                            "Skipped {} bytes before finding valid header",
                            skipped as i32
                        ),
                    );
                    return Status::Warn;
                }
                return Status::Ok;
            }
            Scan::Skip(skip) => {
                ar.read_consume(skip as i64);
                skipped += skip;
            }
        }
    }
}

// C: is_octal (libarchive/archive_read_support_format_cpio.c:655)
fn is_octal(p: &[u8]) -> bool {
    p.iter().all(|c| (b'0'..=b'7').contains(c))
}

// C: is_afio_large (libarchive/archive_read_support_format_cpio.c:667)
fn is_afio_large(h: &[u8], len: usize) -> bool {
    if len < AFIOL_HEADER_SIZE {
        return false;
    }
    if h[AFIOL_INO_M_OFFSET] != b'm'
        || h[AFIOL_MTIME_N_OFFSET] != b'n'
        || h[AFIOL_XSIZE_S_OFFSET] != b's'
        || h[AFIOL_FILESIZE_C_OFFSET] != b':'
    {
        return false;
    }
    if !is_hex(&h[AFIOL_DEV_OFFSET..AFIOL_INO_M_OFFSET]) {
        return false;
    }
    if !is_hex(&h[AFIOL_MODE_OFFSET..AFIOL_MTIME_N_OFFSET]) {
        return false;
    }
    if !is_hex(&h[AFIOL_NAMESIZE_OFFSET..AFIOL_XSIZE_S_OFFSET]) {
        return false;
    }
    if !is_hex(&h[AFIOL_FILESIZE_OFFSET..AFIOL_FILESIZE_OFFSET + AFIOL_FILESIZE_SIZE]) {
        return false;
    }
    true
}

// C: find_odc_header (libarchive/archive_read_support_format_cpio.c:700)
fn find_odc_header(ar: &mut ArchiveRead) -> Status {
    let mut skipped: usize = 0;

    loop {
        let scan = {
            let ah = ar.read_ahead(ODC_HEADER_SIZE);
            let h = match ah.data {
                Some(h) => h,
                None => return Status::Fatal,
            };
            let bytes = h.len();
            let q = bytes;

            // Try the typical case first, then go into the slow search.
            if &h[..6] == b"070707" && is_octal(&h[..ODC_HEADER_SIZE]) {
                return Status::Ok;
            }
            if &h[..6] == b"070727" && is_afio_large(h, bytes) {
                ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_AFIO_LARGE;
                return Status::Ok;
            }

            // Scan ahead until we find something that looks like an odc header.
            let mut p = 0usize;
            let mut found = None;
            while p + ODC_HEADER_SIZE <= q {
                match h[p + 5] {
                    b'7' => {
                        if (&h[p..p + 6] == b"070707" && is_octal(&h[p..p + ODC_HEADER_SIZE]))
                            || (&h[p..p + 6] == b"070727" && is_afio_large(&h[p..], q - p))
                        {
                            found = Some((p, h[p + 4] == b'2'));
                            break;
                        }
                        p += 2;
                    }
                    b'0' => p += 1,
                    _ => p += 6,
                }
            }
            match found {
                Some((p, afio)) => (Scan::Found(p), afio),
                None => (Scan::Skip(p), false),
            }
        };
        match scan {
            (Scan::Found(skip), afio) => {
                ar.read_consume(skip as i64);
                skipped += skip;
                if afio {
                    ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_AFIO_LARGE;
                }
                if skipped > 0 {
                    ar.set_error(
                        0,
                        format!(
                            "Skipped {} bytes before finding valid header",
                            skipped as i32
                        ),
                    );
                    return Status::Warn;
                }
                return Status::Ok;
            }
            (Scan::Skip(skip), _) => {
                ar.read_consume(skip as i64);
                skipped += skip;
            }
        }
    }
}

// C: le4 (libarchive/archive_read_support_format_cpio.c:979)
fn le4(p: &[u8]) -> i64 {
    ((p[0] as i32) << 16) as i64 | ((p[1] as i64) << 24) | (p[2] as i64) | ((p[3] as i64) << 8)
}

// C: be4 (libarchive/archive_read_support_format_cpio.c:986)
fn be4(p: &[u8]) -> i64 {
    ((p[0] as i64) << 24) | ((p[1] as i64) << 16) | ((p[2] as i64) << 8) | (p[3] as i64)
}

// C: atol8 (libarchive/archive_read_support_format_cpio.c:998)
fn atol8(p: &[u8]) -> i64 {
    let mut l: u64 = 0;
    for &c in p {
        if (b'0'..=b'7').contains(&c) {
            l <<= 3;
            l |= (c - b'0') as u64;
        } else {
            return l as i64;
        }
    }
    l as i64
}

// C: atol16 (libarchive/archive_read_support_format_cpio.c:1018)
fn atol16(p: &[u8]) -> i64 {
    atol16u(p) as i64
}

// C: atol16u (libarchive/archive_read_support_format_cpio.c:1024)
fn atol16u(p: &[u8]) -> u64 {
    let mut l: u64 = 0;
    for &c in p {
        let digit = match c {
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            b'0'..=b'9' => c - b'0',
            _ => return l,
        };
        l <<= 4;
        l |= digit as u64;
    }
    l
}

impl Cpio {
    // C: header_newc (libarchive/archive_read_support_format_cpio.c:574)
    fn header_newc(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> (Status, usize, usize) {
        let r = find_newc_header(ar);
        if r < Status::Warn {
            return (r, 0, 0);
        }

        // Read fixed-size portion of header.
        let header: [u8; NEWC_HEADER_SIZE] = match ar.read_ahead(NEWC_HEADER_SIZE).data {
            Some(h) => h[..NEWC_HEADER_SIZE].try_into().unwrap(),
            None => return (Status::Fatal, 0, 0),
        };

        // Parse out hex fields.
        if &header[0..6] == b"070701" {
            ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_SVR4_NOCRC;
            ar.archive.archive_format_name = Some(Cow::Borrowed("ASCII cpio (SVR4 with no CRC)"));
        } else if &header[0..6] == b"070702" {
            ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_SVR4_CRC;
            ar.archive.archive_format_name = Some(Cow::Borrowed("ASCII cpio (SVR4 with CRC)"));
        }

        entry.set_devmajor(atol16(&header[62..70]) as u64);
        entry.set_devminor(atol16(&header[70..78]) as u64);
        entry.set_ino(atol16(&header[6..14]));
        entry.set_mode(atol16(&header[14..22]) as u32);
        entry.set_uid(atol16(&header[22..30]));
        entry.set_gid(atol16(&header[30..38]));
        entry.set_nlink(atol16(&header[38..46]) as u32);
        entry.set_rdevmajor(atol16(&header[78..86]) as u64);
        entry.set_rdevminor(atol16(&header[86..94]) as u64);
        entry.set_mtime(atol16(&header[46..54]), 0);
        let namelength = atol16(&header[94..102]) as usize;
        // Pad name to 2 more than a multiple of 4.
        let name_pad = 2usize.wrapping_sub(namelength) & 3;

        // Make sure that the padded name length fits into size_t.
        if name_pad > usize::MAX - namelength {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "cpio archive has invalid namelength",
            );
            return (Status::Fatal, namelength, name_pad);
        }

        // Note: entry_bytes_remaining is at least 64 bits and therefore guaranteed to
        // be big enough for a 33-bit file size.
        self.entry_bytes_remaining = atol16(&header[54..62]);
        entry.set_size(self.entry_bytes_remaining);
        // Pad file contents to a multiple of 4.
        self.entry_padding = 3 & self.entry_bytes_remaining.wrapping_neg();
        ar.read_consume(NEWC_HEADER_SIZE as i64);
        (r, namelength, name_pad)
    }

    // C: header_odc (libarchive/archive_read_support_format_cpio.c:763)
    fn header_odc(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> (Status, usize, usize) {
        ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_POSIX;
        ar.archive.archive_format_name = Some(Cow::Borrowed("POSIX octet-oriented cpio"));

        // Find the start of the next header.
        let r = find_odc_header(ar);
        if r < Status::Warn {
            return (r, 0, 0);
        }

        if ar.archive.archive_format == ARCHIVE_FORMAT_CPIO_AFIO_LARGE {
            let (r2, nl, np) = self.header_afiol(ar, entry);
            if r2 == Status::Ok {
                return (r, nl, np);
            } else {
                return (r2, nl, np);
            }
        }

        // Read fixed-size portion of header.
        let header: [u8; ODC_HEADER_SIZE] = match ar.read_ahead(ODC_HEADER_SIZE).data {
            Some(h) => h[..ODC_HEADER_SIZE].try_into().unwrap(),
            None => return (Status::Fatal, 0, 0),
        };

        // Parse out octal fields.
        entry.set_dev(atol8(&header[6..12]) as u64);
        entry.set_ino(atol8(&header[12..18]));
        entry.set_mode(atol8(&header[18..24]) as u32);
        entry.set_uid(atol8(&header[24..30]));
        entry.set_gid(atol8(&header[30..36]));
        entry.set_nlink(atol8(&header[36..42]) as u32);
        entry.set_rdev(atol8(&header[42..48]) as u64);
        entry.set_mtime(atol8(&header[48..59]), 0);
        let namelength = atol8(&header[59..65]) as usize;
        let name_pad = 0; // No padding of filename.

        // Note: entry_bytes_remaining is at least 64 bits and therefore guaranteed to
        // be big enough for a 33-bit file size.
        self.entry_bytes_remaining = atol8(&header[65..76]);
        entry.set_size(self.entry_bytes_remaining);
        self.entry_padding = 0;
        ar.read_consume(ODC_HEADER_SIZE as i64);
        (r, namelength, name_pad)
    }

    // C: header_afiol (libarchive/archive_read_support_format_cpio.c:830)
    fn header_afiol(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> (Status, usize, usize) {
        ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_AFIO_LARGE;
        ar.archive.archive_format_name = Some(Cow::Borrowed("afio large ASCII"));

        // Read fixed-size portion of header.
        let header: [u8; AFIOL_HEADER_SIZE] = match ar.read_ahead(AFIOL_HEADER_SIZE).data {
            Some(h) => h[..AFIOL_HEADER_SIZE].try_into().unwrap(),
            None => return (Status::Fatal, 0, 0),
        };

        entry.set_dev(atol16(&header[AFIOL_DEV_OFFSET..AFIOL_DEV_OFFSET + AFIOL_DEV_SIZE]) as u64);
        let u = atol16u(&header[AFIOL_INO_OFFSET..AFIOL_INO_OFFSET + AFIOL_INO_SIZE]);
        entry.set_ino((u & i64::MAX as u64) as i64);
        entry.set_mode(
            atol8(&header[AFIOL_MODE_OFFSET..AFIOL_MODE_OFFSET + AFIOL_MODE_SIZE]) as u32,
        );
        entry.set_uid(atol16(
            &header[AFIOL_UID_OFFSET..AFIOL_UID_OFFSET + AFIOL_UID_SIZE],
        ));
        entry.set_gid(atol16(
            &header[AFIOL_GID_OFFSET..AFIOL_GID_OFFSET + AFIOL_GID_SIZE],
        ));
        entry.set_nlink(
            atol16(&header[AFIOL_NLINK_OFFSET..AFIOL_NLINK_OFFSET + AFIOL_NLINK_SIZE]) as u32,
        );
        entry.set_rdev(
            atol16(&header[AFIOL_RDEV_OFFSET..AFIOL_RDEV_OFFSET + AFIOL_RDEV_SIZE]) as u64,
        );
        entry.set_mtime(
            atol16(&header[AFIOL_MTIME_OFFSET..AFIOL_MTIME_OFFSET + AFIOL_MTIME_SIZE]),
            0,
        );
        let namelength =
            atol16(&header[AFIOL_NAMESIZE_OFFSET..AFIOL_NAMESIZE_OFFSET + AFIOL_NAMESIZE_SIZE])
                as usize;
        let name_pad = 0; // No padding of filename.

        let t = atol16(&header[AFIOL_FILESIZE_OFFSET..AFIOL_FILESIZE_OFFSET + AFIOL_FILESIZE_SIZE]);
        if t < 0 {
            ar.set_error(0, "Nonsensical file size");
            return (Status::Fatal, namelength, name_pad);
        }
        self.entry_bytes_remaining = t;
        entry.set_size(self.entry_bytes_remaining);
        self.entry_padding = 0;
        ar.read_consume(AFIOL_HEADER_SIZE as i64);
        (Status::Ok, namelength, name_pad)
    }

    // C: header_bin_le (libarchive/archive_read_support_format_cpio.c:896)
    fn header_bin_le(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> (Status, usize, usize) {
        ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_BIN_LE;
        ar.archive.archive_format_name = Some(Cow::Borrowed("cpio (little-endian binary)"));

        // Read fixed-size portion of header.
        let header: [u8; BIN_HEADER_SIZE] = match ar.read_ahead(BIN_HEADER_SIZE).data {
            Some(h) => h[..BIN_HEADER_SIZE].try_into().unwrap(),
            None => {
                ar.set_error(0, "End of file trying to read next cpio header");
                return (Status::Fatal, 0, 0);
            }
        };

        let w = |o: usize| header[o] as i64 + header[o + 1] as i64 * 256;
        entry.set_dev(w(2) as u64);
        entry.set_ino(w(4));
        entry.set_mode(w(6) as u32);
        if self.option_pwb {
            // turn off random bits left over from V6 inode
            entry.set_mode(entry.mode() & 0o67777);
            if (entry.mode() & AE_IFMT) == 0 {
                entry.set_mode(entry.mode() | AE_IFREG);
            }
        }
        entry.set_uid(w(8));
        entry.set_gid(w(10));
        entry.set_nlink(w(12) as u32);
        entry.set_rdev(w(14) as u64);
        entry.set_mtime(le4(&header[16..20]), 0);
        let namelength = w(20) as usize;
        let name_pad = namelength & 1; // Pad to even.

        self.entry_bytes_remaining = le4(&header[22..26]);
        entry.set_size(self.entry_bytes_remaining);
        self.entry_padding = self.entry_bytes_remaining & 1; // Pad to even.
        ar.read_consume(BIN_HEADER_SIZE as i64);
        (Status::Ok, namelength, name_pad)
    }

    // C: header_bin_be (libarchive/archive_read_support_format_cpio.c:945)
    fn header_bin_be(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> (Status, usize, usize) {
        ar.archive.archive_format = ARCHIVE_FORMAT_CPIO_BIN_BE;
        ar.archive.archive_format_name = Some(Cow::Borrowed("cpio (big-endian binary)"));

        // Read fixed-size portion of header.
        let header: [u8; BIN_HEADER_SIZE] = match ar.read_ahead(BIN_HEADER_SIZE).data {
            Some(h) => h[..BIN_HEADER_SIZE].try_into().unwrap(),
            None => {
                ar.set_error(0, "End of file trying to read next cpio header");
                return (Status::Fatal, 0, 0);
            }
        };

        let w = |o: usize| header[o] as i64 * 256 + header[o + 1] as i64;
        entry.set_dev(w(2) as u64);
        entry.set_ino(w(4));
        entry.set_mode(w(6) as u32);
        if self.option_pwb {
            // turn off random bits left over from V6 inode
            entry.set_mode(entry.mode() & 0o67777);
            if (entry.mode() & AE_IFMT) == 0 {
                entry.set_mode(entry.mode() | AE_IFREG);
            }
        }
        entry.set_uid(w(8));
        entry.set_gid(w(10));
        entry.set_nlink(w(12) as u32);
        entry.set_rdev(w(14) as u64);
        entry.set_mtime(be4(&header[16..20]), 0);
        let namelength = w(20) as usize;
        let name_pad = namelength & 1; // Pad to even.

        self.entry_bytes_remaining = be4(&header[22..26]);
        entry.set_size(self.entry_bytes_remaining);
        self.entry_padding = self.entry_bytes_remaining & 1; // Pad to even.
        ar.read_consume(BIN_HEADER_SIZE as i64);
        (Status::Ok, namelength, name_pad)
    }

    // C: record_hardlink (libarchive/archive_read_support_format_cpio.c:1056)
    fn record_hardlink(&mut self, entry: &mut Entry) -> Status {
        if entry.nlink() <= 1 {
            return Status::Ok;
        }

        let dev = entry.dev();
        let ino = entry.ino64();

        // First look in the list of multiply-linked files.  If we've already dumped it,
        // convert this entry to a hard link entry.
        if let Some(i) = self
            .links
            .iter()
            .position(|le| le.dev == dev && le.ino == ino)
        {
            entry.copy_hardlink(&self.links[i].name);
            // `links` is `unsigned int`: `--le->links <= 0` means it reached zero.
            self.links[i].links = self.links[i].links.wrapping_sub(1);
            if self.links[i].links == 0 {
                self.links.remove(i);
            }
            return Status::Ok;
        }

        // New entries go to the head of the list (index 0 is the C `links_head`).
        // DEVIATION: a NULL pathname (failed conversion) is recorded as "" (C: strdup(NULL) crash).
        let name = entry.pathname().unwrap_or_default().to_vec();
        self.links.insert(
            0,
            LinksEntry {
                dev,
                ino,
                links: entry.nlink().wrapping_sub(1),
                name,
            },
        );
        Status::Ok
    }
}
