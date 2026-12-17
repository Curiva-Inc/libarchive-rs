//! Rust port of libarchive 3.8.4.
#![deny(unsafe_code)]

#[macro_use]
pub mod check_magic;
pub mod error;
pub mod match_;
pub mod options;
pub mod read;
pub mod util;
pub mod virtual_;
pub mod write;

// Owned by other workers (core-entry / string / charset); merged from port/entry.
pub mod entry;
pub mod string;

// Owned by the util worker (port/util); one file each, directly under src/.
pub mod cmdline;
pub mod crc32;
pub mod endian;
pub mod getdate;
pub mod pathmatch;
pub mod ppmd7;
pub mod ppmd8;
pub mod ppmd_util;
pub mod random;
pub mod rb;
pub mod time;
pub mod xattr_names;

// L3 (disk): the only module tree allowed to opt in to `unsafe` (PORTING.md rule 4).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod disk;
pub mod plat;

pub use error::{ErrorState, Status};
pub use read::{ArchiveRead, ReadSource};
pub use util::Archive;
pub use virtual_::ArchiveObject;
pub use write::{ArchiveWrite, WriteSink};
