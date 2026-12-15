//! C: libarchive/archive_write_set_format_raw.c

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

/// `struct raw`.
struct Raw {
    entries_written: i32,
}

/// C: `archive_write_set_format_raw` (libarchive/archive_write_set_format_raw.c:46):
/// set output format to 'raw' format.
pub fn set_format(a: &mut ArchiveWrite) -> Status {
    check_magic!(
        a,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_raw"
    );

    // If someone else was already registered, unregister them; then register.
    // No options exist for this format; nothing needs to be done on closing.
    a.install_format(
        FormatInfo {
            name: "raw",
            format: ARCHIVE_FORMAT_RAW,
            format_name: "RAW",
        },
        Box::new(Raw { entries_written: 0 }),
    );
    Status::Ok
}

impl FormatWriter for Raw {
    // C: archive_write_raw_header (libarchive/archive_write_set_format_raw.c:80)
    fn write_header(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        if entry.filetype() != AE_IFREG {
            a.set_error(ERANGE, "Raw format only supports filetype AE_IFREG");
            return Status::Fatal;
        }

        if self.entries_written > 0 {
            a.set_error(ERANGE, "Raw format only supports one entry per archive");
            return Status::Fatal;
        }
        self.entries_written += 1;

        Status::Ok
    }

    // C: archive_write_raw_data (libarchive/archive_write_set_format_raw.c:101)
    fn write_data(&mut self, a: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let ret = a.write_output(buff);
        if ret >= Status::Ok {
            buff.len() as isize
        } else {
            ret as i32 as isize
        }
    }

    // C: archive_write_raw_free (libarchive/archive_write_set_format_raw.c:112)
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
}
