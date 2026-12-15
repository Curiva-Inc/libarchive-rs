//! `archive-oracle`: the original C libarchive 3.8.4 (scalar build, reference codecs) as a test oracle.
//!
//! * [`ffi`] is the raw `extern "C"` surface of `archive.h` / `archive_entry.h` (what the upstream C
//!   tests use, and what an `archive-capi` build must match).
//! * [`read_archive`] / [`write_archive`] are the safe wrappers every differential test uses.
//!   They never panic on C errors: every status code and `archive_error_string` text is recorded.
//!
//! See `docs/oracle.md` for the stable API contract.  This crate links the C library, so a test binary
//! must not also link another libarchive-compatible library.

// Casts adapt platform C types (time_t, dev_t, wchar_t, long, ...) whose widths differ per target;
// on aarch64 Linux some of them are identity casts.
#![allow(clippy::unnecessary_cast)]

pub mod ffi;
mod read;
mod types;
mod write;

pub use read::{read_archive, version_details};
pub use types::*;
pub use write::write_archive;
