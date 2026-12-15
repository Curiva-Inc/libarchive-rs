//! C ABI over the `archive` crate: every function of libarchive 3.8.4's public headers
//! `archive.h` and `archive_entry.h` (shipped unchanged under `include/`).
//!
//! Design (see also docs/api-design.md):
//! * `struct archive *` is a `Box<Handle>`; a [`Handle`] holds one of the Rust archive objects
//!   (read / write / the stubbed disk and match kinds) plus per-handle C-string storage.
//! * `struct archive_entry *` is a `Box<archive::entry::Entry>` (entries returned by
//!   `archive_read_next_header` point into the reader, as in C).
//! * C callbacks are adapted into the `ReadSource` / `WriteSink` / passphrase traits of the
//!   `archive` crate. An `archive_set_error` issued from inside a client callback is parked in the
//!   handle's [`handle::Side`] mailbox and applied when the callback returns, so the callback never
//!   aliases the `&mut` borrow the framework holds on the archive.
//! * Every entry point runs under `catch_unwind` ([`guard`]): a panic becomes `ARCHIVE_FATAL`
//!   with an error message (last line of defence; PORTING.md rule 7).
//!
//! `unsafe` is confined to this crate (the ABI boundary); each block has a `// SAFETY:` note.
#![allow(
    unused_unsafe,
    non_camel_case_types,
    non_snake_case,
    clippy::missing_safety_doc,
    clippy::too_many_arguments,
    clippy::not_unsafe_ptr_arg_deref,
    clippy::type_complexity,
    clippy::unnecessary_cast
)]

#[macro_use]
mod macros;
mod common;
mod disk;
mod entry;
mod handle;
mod match_;
mod read;
mod strings;
mod varargs;
mod version;
mod write;

#[cfg(feature = "test-internals")]
mod internal;

pub(crate) use handle::guard;
pub use handle::Handle;
