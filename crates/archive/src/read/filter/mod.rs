//! Read filters (decompressors and other stream transforms). One file per
//! C `archive_read_support_filter_*.c`; each exposes
//! `pub fn support(ar: &mut ArchiveRead) -> Status` (plus the variants named in
//! `docs/api-design.md`) which registers a [`FilterBidder`](super::FilterBidder)
//! with `ar.register_bidder(..)`.
//!
//! C: libarchive/archive_read_support_filter_all.c, _by_code.c, _none.c

use super::ArchiveRead;
use crate::error::*;
use crate::util::*;

pub mod bzip2;
pub mod compress;
pub mod grzip;
pub mod gzip;
pub mod lrzip;
pub mod lz4;
pub mod lzop;
pub mod none;
pub mod program;
pub mod rpm;
pub mod uu;
pub mod xz;
pub mod zstd;

/// Placeholder body for a filter whose port has not landed yet: behaves like the
/// C when the codec is unavailable (`ARCHIVE_WARN` with a message) and
/// registers nothing.
pub fn unavailable(ar: &mut ArchiveRead, name: &str) -> Status {
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        format!("Cannot read {name}: filter not implemented yet"),
    );
    Status::Warn
}

impl ArchiveRead {
    /// `archive_read_support_filter_all`: lets the reader detect and undo every filter (gzip, bzip2, xz,
    /// lzma, lzip, zstd, lz4, compress, uuencode/base64, rpm, and the external-program ones). Filters may be
    /// stacked; [`ArchiveRead::filter_count`] and [`ArchiveRead::filter_name`] report what was found.
    pub fn support_filter_all(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_support_filter_all"
        );

        // Bzip falls back to "bunzip2" command-line.
        bzip2::support(self);
        // The decompress code doesn't use an outside library.
        compress::support(self);
        // Gzip decompress falls back to "gzip -d" command-line.
        gzip::support(self);
        // Lzip falls back to "unlzip" command-line program.
        xz::support_lzip(self);
        // The LZMA file format has a very weak signature, so it may not be
        // feasible to keep this here, but we'll try.
        xz::support_lzma(self);
        // Xz falls back to "unxz" command-line program.
        xz::support(self);
        // The decode code doesn't use an outside library.
        uu::support(self);
        // The decode code doesn't use an outside library.
        rpm::support(self);
        // The decode code always uses "lrzip -q -d" command-line.
        lrzip::support(self);
        // Lzop decompress falls back to "lzop -d" command-line.
        lzop::support(self);
        // The decode code always uses "grzip -d" command-line.
        grzip::support(self);
        // Lz4 falls back to "lz4 -d" command-line program.
        lz4::support(self);
        // Zstd falls back to "zstd -d" command-line program.
        zstd::support(self);

        // Note: We always return ARCHIVE_OK here, even if some of the above return
        // ARCHIVE_WARN. The intent here is to enable "as much as possible."
        // Clear any warning messages set by the above functions.
        self.archive.clear_error();
        Status::Ok
    }

    /// `archive_read_support_filter_by_code`.
    pub fn support_filter_by_code(&mut self, filter_code: i32) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_support_filter_by_code"
        );
        match filter_code {
            ARCHIVE_FILTER_NONE => none::support(self),
            ARCHIVE_FILTER_GZIP => gzip::support(self),
            ARCHIVE_FILTER_BZIP2 => bzip2::support(self),
            ARCHIVE_FILTER_COMPRESS => compress::support(self),
            ARCHIVE_FILTER_LZMA => xz::support_lzma(self),
            ARCHIVE_FILTER_XZ => xz::support(self),
            ARCHIVE_FILTER_UU => uu::support(self),
            ARCHIVE_FILTER_RPM => rpm::support(self),
            ARCHIVE_FILTER_LZIP => xz::support_lzip(self),
            ARCHIVE_FILTER_LRZIP => lrzip::support(self),
            ARCHIVE_FILTER_LZOP => lzop::support(self),
            ARCHIVE_FILTER_GRZIP => grzip::support(self),
            ARCHIVE_FILTER_LZ4 => lz4::support(self),
            ARCHIVE_FILTER_ZSTD => zstd::support(self),
            _ => Status::Fatal,
        }
    }
}
