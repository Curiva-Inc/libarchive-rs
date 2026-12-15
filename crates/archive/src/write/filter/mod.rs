//! Write filters (compressors and other stream transforms). One file per C
//! `archive_write_add_filter_*.c`; each exposes
//! `pub fn add(ar: &mut ArchiveWrite) -> Status` (plus the variants named in
//! `docs/api-design.md`) which does its `check_magic!(NEW)` and then
//! `ar.add_filter(name, code, Box::new(..))`.
//!
//! C: libarchive/archive_write_add_filter.c and friends

use super::ArchiveWrite;
use crate::error::*;

pub mod b64encode;
pub mod bzip2;
pub mod compress;
pub mod grzip;
pub mod gzip;
pub mod lrzip;
pub mod lz4;
pub mod lzop;
pub mod none;
pub mod program;
pub mod uuencode;
pub mod xz;
pub mod zstd;

/// Placeholder body for a write filter whose port has not landed yet. Unlike a
/// read filter, silently skipping it would write uncompressed data, so this
/// reports `ARCHIVE_FATAL`.
pub fn unavailable(ar: &mut ArchiveWrite, name: &str) -> Status {
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        format!("Cannot write {name}: filter not implemented yet"),
    );
    Status::Fatal
}
