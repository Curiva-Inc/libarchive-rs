//! C: libarchive/archive_write_add_filter_lzop.c
//!
//! The oracle (and every build without liblzo) uses the external `lzop`
//! program path; so does this port.
// DEVIATION: the in-process liblzo branch of the C (HAVE_LZO_LZOCONF_H) is
// not ported: liblzo is a non-Rust dependency and is OFF in the reference build.

use crate::error::*;
use crate::util::*;
use crate::write::filter::program::ProgramData;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

struct WriteLzop {
    compression_level: i32,
    pdata: ProgramData,
}

/// C: `archive_write_add_filter_lzop`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_lzop"
    );
    let data = WriteLzop {
        compression_level: 0,
        pdata: ProgramData::allocate("lzop"),
    };
    ar.add_filter("lzop", ARCHIVE_FILTER_LZOP, Box::new(data));
    // Note: We return "warn" to inform of using an external lzop program.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external lzop program for lzop compression",
    );
    Status::Warn
}

impl FilterWriter for WriteLzop {
    /// C: `archive_write_lzop_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        if key == "compression-level" {
            let v = value.map(|v| v.as_bytes()).unwrap_or(b"");
            if value.is_none()
                || !(v.first().is_some_and(|c| (b'1'..=b'9').contains(c)))
                || v.len() != 1
            {
                return Some(Status::Warn);
            }
            self.compression_level = (v[0] - b'0') as i32;
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_write_lzop_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut as_ = String::from("lzop");
        // Specify compression level.
        if self.compression_level > 0 {
            as_.push(' ');
            as_.push('-');
            as_.push((b'0' + self.compression_level as u8) as char);
        }
        self.pdata.open(f, &as_)
    }

    /// C: `archive_write_lzop_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        self.pdata.write(f, buff)
    }

    /// C: `archive_write_lzop_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.pdata.close(f)
    }

    /// C: `archive_write_lzop_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.pdata.free()
    }
}
