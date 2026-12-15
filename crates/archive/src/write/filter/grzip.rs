//! C: libarchive/archive_write_add_filter_grzip.c
//!
//! Always an external `grzip` program (as in the C, which warns about it).

use crate::check_magic::*;
use crate::error::*;
use crate::util::*;
use crate::write::filter::program::ProgramData;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

struct WriteGrzip {
    pdata: ProgramData,
}

/// C: `archive_write_add_filter_grzip`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_grzip"
    );
    let data = WriteGrzip {
        pdata: ProgramData::allocate("grzip"),
    };
    ar.add_filter("grzip", ARCHIVE_FILTER_GRZIP, Box::new(data));
    // Note: This filter always uses an external program, so we return "warn"
    // to inform of the fact.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external grzip program for grzip compression",
    );
    Status::Warn
}

impl FilterWriter for WriteGrzip {
    /// C: `archive_write_grzip_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        _key: &str,
        _value: Option<&str>,
    ) -> Option<Status> {
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_write_grzip_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.pdata.open(f, "grzip")
    }

    /// C: `archive_write_grzip_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        self.pdata.write(f, buff)
    }

    /// C: `archive_write_grzip_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.pdata.close(f)
    }

    /// C: `archive_write_grzip_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.pdata.free()
    }
}
