//! Read formats. One file per C `archive_read_support_format_*.c`; each exposes
//! `pub fn support(ar: &mut ArchiveRead) -> Status` (plus the variants named in
//! `docs/api-design.md`) which registers a [`FormatReader`](super::FormatReader)
//! with `ar.register_format(name, Box::new(..))`.
//!
//! C: libarchive/archive_read_support_format_all.c, _by_code.c,
//! archive_read_set_format.c

use super::ArchiveRead;
use crate::error::*;
use crate::util::*;

pub mod ar;
pub mod cab;
pub mod cpio;
pub mod empty;
pub mod iso9660;
pub mod lha;
pub mod mtree;
pub mod rar;
pub mod rar5;
pub mod raw;
#[path = "7zip.rs"]
pub mod sevenzip;
pub mod tar;
pub mod warc;
pub mod xar;
pub mod zip;

/// Placeholder body for a format whose port has not landed yet: registers
/// nothing, sets a message and returns `ARCHIVE_WARN`.
pub fn unavailable(ar: &mut ArchiveRead, name: &str) -> Status {
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        format!("Cannot read {name}: format not implemented yet"),
    );
    Status::Warn
}

impl ArchiveRead {
    /// `archive_read_support_format_all`: lets the reader detect every format (tar, pax, cpio, zip, 7-Zip,
    /// ar, xar, ISO 9660, cab, lha, rar, rar5, mtree, warc, and the empty archive). `raw` (any byte stream
    /// as a single entry) is not part of "all": add it with `read::format::raw::support`.
    pub fn support_format_all(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_support_format_all"
        );

        // These bidders are all pretty cheap; they just examine a small initial
        // part of the archive. If one of these bids high, we can maybe avoid
        // running any of the more expensive bidders below.
        ar::support(self);
        cpio::support(self);
        empty::support(self);
        lha::support(self);
        mtree::support(self);
        tar::support(self);
        xar::support(self);
        warc::support(self);

        // Install expensive bidders last. By doing them last, we increase the
        // chance that a high bid from someone else will make it unnecessary for
        // these to do anything at all.
        // These have potentially large look-ahead.
        sevenzip::support(self);
        cab::support(self);
        rar::support(self);
        rar5::support(self);
        iso9660::support(self);
        // Seek is really bad, since it forces the read-ahead logic to discard
        // buffered data.
        zip::support(self);

        // Note: We always return ARCHIVE_OK here, even if some of the above return
        // ARCHIVE_WARN. Clear any warning messages set by the above functions.
        self.archive.clear_error();
        Status::Ok
    }

    /// `archive_read_support_format_by_code`.
    pub fn support_format_by_code(&mut self, format_code: i32) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_support_format_by_code"
        );
        match format_code & ARCHIVE_FORMAT_BASE_MASK {
            ARCHIVE_FORMAT_7ZIP => return sevenzip::support(self),
            ARCHIVE_FORMAT_AR => return ar::support(self),
            ARCHIVE_FORMAT_CAB => return cab::support(self),
            ARCHIVE_FORMAT_CPIO => return cpio::support(self),
            ARCHIVE_FORMAT_EMPTY => return empty::support(self),
            ARCHIVE_FORMAT_ISO9660 => return iso9660::support(self),
            ARCHIVE_FORMAT_LHA => return lha::support(self),
            ARCHIVE_FORMAT_MTREE => return mtree::support(self),
            ARCHIVE_FORMAT_RAR => return rar::support(self),
            ARCHIVE_FORMAT_RAR_V5 => return rar5::support(self),
            ARCHIVE_FORMAT_RAW => return raw::support(self),
            ARCHIVE_FORMAT_TAR => return tar::support(self),
            ARCHIVE_FORMAT_WARC => return warc::support(self),
            ARCHIVE_FORMAT_XAR => return xar::support(self),
            ARCHIVE_FORMAT_ZIP => return zip::support(self),
            _ => {}
        }
        self.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Invalid format code specified");
        Status::Fatal
    }

    /// `archive_read_set_format`: force the format (skipping bidding).
    pub fn set_format(&mut self, code: i32) -> Status {
        let r1 = self.support_format_by_code(code);
        if r1 < Status::Ok {
            return r1;
        }
        let r2 = if self.has_active_format() {
            Status::Warn
        } else {
            Status::Ok
        };
        let mut r1 = Status::Ok;
        let name = match code & ARCHIVE_FORMAT_BASE_MASK {
            ARCHIVE_FORMAT_7ZIP => "7zip",
            ARCHIVE_FORMAT_AR => "ar",
            ARCHIVE_FORMAT_CAB => "cab",
            ARCHIVE_FORMAT_CPIO => "cpio",
            ARCHIVE_FORMAT_EMPTY => "empty",
            ARCHIVE_FORMAT_ISO9660 => "iso9660",
            ARCHIVE_FORMAT_LHA => "lha",
            ARCHIVE_FORMAT_MTREE => "mtree",
            ARCHIVE_FORMAT_RAR => "rar",
            ARCHIVE_FORMAT_RAR_V5 => "rar5",
            ARCHIVE_FORMAT_RAW => "raw",
            ARCHIVE_FORMAT_TAR => "tar",
            ARCHIVE_FORMAT_WARC => "warc",
            ARCHIVE_FORMAT_XAR => "xar",
            ARCHIVE_FORMAT_ZIP => "zip",
            _ => {
                self.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Invalid format code specified");
                return Status::Fatal;
            }
        };
        match self.format_index(name) {
            Some(i) => self.set_active_format(Some(i)),
            None => {
                self.set_error(
                    ARCHIVE_ERRNO_PROGRAMMER,
                    "Internal error: Unable to set format",
                );
                r1 = Status::Fatal;
            }
        }
        if r1 < r2 {
            r1
        } else {
            r2
        }
    }
}
