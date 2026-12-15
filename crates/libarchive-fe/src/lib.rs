//! Shared front-end of the libarchive tools (`libarchive_fe`), plus helpers the four tools share.
//!
//! Unsafe code is confined to `passphrase.rs` and `sys.rs` (libc calls), each block documented.

pub mod err;
pub mod line_reader;
pub mod passphrase;
pub mod pending;
pub mod pending_cpio;
pub mod api;
pub mod regex;
pub mod sys;

pub use err::{getprogname, lossy, setprogname};
