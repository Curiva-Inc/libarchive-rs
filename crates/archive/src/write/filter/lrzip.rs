//! C: libarchive/archive_write_add_filter_lrzip.c
//!
//! Always an external `lrzip` program (as in the C, which warns about it).

use crate::error::*;
use crate::util::*;
use crate::write::filter::program::ProgramData;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Compression {
    Lzma,
    Bzip2,
    Gzip,
    Lzo,
    None,
    Zpaq,
}

struct WriteLrzip {
    pdata: ProgramData,
    compression_level: i32,
    compression: Compression,
}

/// C: `archive_write_add_filter_lrzip`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_lrzip"
    );
    let data = WriteLrzip {
        pdata: ProgramData::allocate("lrzip"),
        compression_level: 0,
        compression: Compression::Lzma,
    };
    ar.add_filter("lrzip", ARCHIVE_FILTER_LRZIP, Box::new(data));
    // Note: This filter always uses an external program, so we return "warn"
    // to inform of the fact.
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        "Using external lrzip program for lrzip compression",
    );
    Status::Warn
}

impl FilterWriter for WriteLrzip {
    /// C: `archive_write_lrzip_options`
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        if key == "compression" {
            match value {
                None => return Some(Status::Warn),
                Some("bzip2") => self.compression = Compression::Bzip2,
                Some("gzip") => self.compression = Compression::Gzip,
                Some("lzo") => self.compression = Compression::Lzo,
                Some("none") => self.compression = Compression::None,
                Some("zpaq") => self.compression = Compression::Zpaq,
                Some(_) => return Some(Status::Warn),
            }
            return Some(Status::Ok);
        } else if key == "compression-level" {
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

    /// C: `archive_write_lrzip_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut as_ = String::from("lrzip -q");

        // Specify compression type.
        match self.compression {
            Compression::Lzma => {} // default compression
            Compression::Bzip2 => as_.push_str(" -b"),
            Compression::Gzip => as_.push_str(" -g"),
            Compression::Lzo => as_.push_str(" -l"),
            Compression::None => as_.push_str(" -n"),
            Compression::Zpaq => as_.push_str(" -z"),
        }

        // Specify compression level.
        if self.compression_level > 0 {
            as_.push_str(" -L ");
            as_.push((b'0' + self.compression_level as u8) as char);
        }

        self.pdata.open(f, &as_)
    }

    /// C: `archive_write_lrzip_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        self.pdata.write(f, buff)
    }

    /// C: `archive_write_lrzip_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.pdata.close(f)
    }

    /// C: `archive_write_lrzip_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.pdata.free()
    }
}
