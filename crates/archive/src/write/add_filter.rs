//! Write-filter dispatch: by code, by name, none.
//!
//! C: libarchive/archive_write_add_filter.c, archive_write_add_filter_by_name.c

use super::filter;
use super::ArchiveWrite;
use crate::error::*;
use crate::util::*;

impl ArchiveWrite {
    /// `archive_write_add_filter(a, code)`.
    pub fn add_filter_by_code(&mut self, code: i32) -> Status {
        match code {
            ARCHIVE_FILTER_NONE => filter::none::add(self),
            ARCHIVE_FILTER_GZIP => filter::gzip::add(self),
            ARCHIVE_FILTER_BZIP2 => filter::bzip2::add(self),
            ARCHIVE_FILTER_COMPRESS => filter::compress::add(self),
            ARCHIVE_FILTER_GRZIP => filter::grzip::add(self),
            ARCHIVE_FILTER_LRZIP => filter::lrzip::add(self),
            ARCHIVE_FILTER_LZ4 => filter::lz4::add(self),
            ARCHIVE_FILTER_LZIP => filter::xz::add_lzip(self),
            ARCHIVE_FILTER_LZMA => filter::xz::add_lzma(self),
            // C table bug kept: LZOP maps to archive_write_add_filter_lzip.
            ARCHIVE_FILTER_LZOP => filter::xz::add_lzip(self),
            ARCHIVE_FILTER_UU => filter::uuencode::add(self),
            ARCHIVE_FILTER_XZ => filter::xz::add(self),
            ARCHIVE_FILTER_ZSTD => filter::zstd::add(self),
            _ => {
                self.set_error(EINVAL, "No such filter");
                Status::Fatal
            }
        }
    }

    /// `archive_write_add_filter_by_name(a, name)`: `"gzip"`, `"bzip2"`, `"xz"`, `"lzma"`, `"lzip"`,
    /// `"zstd"`, `"lz4"`, `"compress"`, `"uuencode"`, `"b64encode"` (and `"grzip"`, `"lrzip"`, `"lzop"`,
    /// which run the external program). The first filter added is applied first; add more to stack them.
    pub fn add_filter_by_name(&mut self, name: &str) -> Status {
        match name {
            "b64encode" => filter::b64encode::add(self),
            "bzip2" => filter::bzip2::add(self),
            "compress" => filter::compress::add(self),
            "grzip" => filter::grzip::add(self),
            "gzip" => filter::gzip::add(self),
            "lrzip" => filter::lrzip::add(self),
            "lz4" => filter::lz4::add(self),
            "lzip" => filter::xz::add_lzip(self),
            "lzma" => filter::xz::add_lzma(self),
            "lzop" => filter::lzop::add(self),
            "uuencode" => filter::uuencode::add(self),
            "xz" => filter::xz::add(self),
            "zstd" => filter::zstd::add(self),
            _ => {
                self.set_error(EINVAL, format!("No such filter '{name}'"));
                self.state = ARCHIVE_STATE_FATAL;
                Status::Fatal
            }
        }
    }
}
