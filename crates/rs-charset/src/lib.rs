#![forbid(unsafe_code)]
//! Table-driven charset conversion for the libarchive port.
//!
//! This crate replaces everything libarchive uses `iconv(3)` and the Win32
//! code-page functions for. It reproduces libarchive's `archive_string.c`
//! conversion layer: converter selection, UTF-8/UTF-16 handling, NFC/NFD
//! normalization, replacement characters and the best-effort fallbacks, on top
//! of generated tables that carry glibc's exact mappings.
//!
//! ```
//! use rs_charset::{Converter, ConvStatus, SCONV_FROM_CHARSET};
//! let mut c = Converter::new("CP437", "UTF-8", SCONV_FROM_CHARSET).unwrap();
//! let mut out = Vec::new();
//! assert_eq!(c.convert(&[0x41, 0x82], &mut out), Ok(ConvStatus::Complete));
//! assert_eq!(out, "A\u{e9}".as_bytes());
//! ```

pub mod blob;
mod codec;
mod conv;
mod flags;
pub mod mb;
mod names;
mod norm;
mod tables;
mod unicode;

pub use conv::{ConvError, ConvStatus, Converter, Locale};
pub use flags::{
    SCONV_BEST_EFFORT, SCONV_FROM_CHARSET, SCONV_SET_OPT_NORMALIZATION_C,
    SCONV_SET_OPT_NORMALIZATION_D, SCONV_SET_OPT_UTF8_LIBARCHIVE2X, SCONV_TO_CHARSET,
};
pub use names::resolve as canonical_name;
