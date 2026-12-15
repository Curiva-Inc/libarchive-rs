//! `SCONV_*` flag bits of `archive_string.c`.

/// MBS is being converted to the specified charset (write side).
pub const SCONV_TO_CHARSET: u32 = 1;
/// MBS is being converted from the specified charset (read side).
pub const SCONV_FROM_CHARSET: u32 = 1 << 1;
/// Copy at least ASCII when no real conversion exists.
pub const SCONV_BEST_EFFORT: u32 = 1 << 2;
/// Incorrect UTF-8 made by libarchive 2.x.
pub(crate) const SCONV_UTF8_LIBARCHIVE_2: u32 = 1 << 4;
/// Output must be NFC.
pub(crate) const SCONV_NORMALIZATION_C: u32 = 1 << 6;
/// Output must be NFD.
pub(crate) const SCONV_NORMALIZATION_D: u32 = 1 << 7;
pub(crate) const SCONV_TO_UTF8: u32 = 1 << 8;
pub(crate) const SCONV_FROM_UTF8: u32 = 1 << 9;
pub(crate) const SCONV_TO_UTF16BE: u32 = 1 << 10;
pub(crate) const SCONV_FROM_UTF16BE: u32 = 1 << 11;
pub(crate) const SCONV_TO_UTF16LE: u32 = 1 << 12;
pub(crate) const SCONV_FROM_UTF16LE: u32 = 1 << 13;
pub(crate) const SCONV_TO_UTF16: u32 = SCONV_TO_UTF16BE | SCONV_TO_UTF16LE;
pub(crate) const SCONV_FROM_UTF16: u32 = SCONV_FROM_UTF16BE | SCONV_FROM_UTF16LE;

/// `archive_string_conversion_set_opt` options.
pub const SCONV_SET_OPT_UTF8_LIBARCHIVE2X: u32 = 1;
pub const SCONV_SET_OPT_NORMALIZATION_C: u32 = 2;
pub const SCONV_SET_OPT_NORMALIZATION_D: u32 = 4;
