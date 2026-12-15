//! Rust port of libarchive 3.8.4.
#![deny(unsafe_code)]

#[macro_use]
pub mod check_magic;
pub mod error;
pub mod options;
pub mod read;
pub mod util;
pub mod virtual_;
pub mod write;

// Owned by other workers (core-entry / string / charset); merged from port/entry.
pub mod entry;
pub mod string;

pub use error::{ErrorState, Status};
pub use read::{ArchiveRead, ReadSource};
pub use util::Archive;
pub use virtual_::ArchiveObject;
pub use write::{ArchiveWrite, WriteSink};
