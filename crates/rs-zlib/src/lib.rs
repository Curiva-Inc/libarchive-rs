//! Pure-Rust port of zlib 1.3.1 (madler/zlib tag v1.3.1). Zero dependencies, no `unsafe`.
//! Compressed bytes and inflate behaviour are checked against the original C by the differential tests in
//! `crates/webp-difftest/tests/zlib_*.rs` (see `cargo xtask fetch-zlib-png`).
//!
//! The API keeps zlib's shape: functions return the `Z_*` status codes, and the streaming types
//! [`Deflater`] / [`Inflater`] take input and output slices and report how many bytes they consumed and produced.
//!
//! ```
//! use rs_zlib::{compress2, compress_bound, crc32, uncompress2, Z_OK};
//!
//! let data = b"hello hello hello hello";
//! let mut packed = vec![0u8; compress_bound(data.len() as u64) as usize];
//! let (ret, n) = compress2(&mut packed, data, 9);
//! assert_eq!(ret, Z_OK);
//!
//! let (ret, unpacked, _consumed) = uncompress2(&packed[..n], data.len());
//! assert_eq!(ret, Z_OK);
//! assert_eq!(unpacked, data);
//! assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
//! ```
#![forbid(unsafe_code)]
// The code follows the C line by line (ranges as `a < 0 || a > n`, index loops over the static tables, ...); these
// style lints would rewrite it away from the C it mirrors.
#![allow(
    clippy::manual_range_contains,
    clippy::needless_range_loop,
    clippy::manual_div_ceil,
    clippy::implicit_saturating_sub
)]

pub mod adler32;
pub mod compress;
pub mod consts;
pub mod crc32;
pub mod deflate;
pub mod gzheader;
pub mod inffast;
pub mod inflate;
pub mod inftrees;
pub(crate) mod trees;
pub mod uncompress;
pub mod zutil;

pub use adler32::{adler32, adler32_combine, adler32_z};
pub use compress::{compress, compress2, compress_bound};
pub use consts::*;
pub use crc32::{
    crc32, crc32_combine, crc32_combine_gen, crc32_combine_op, crc32_z, get_crc_table,
};
pub use deflate::Deflater;
pub use gzheader::GzHeader;
pub use inflate::Inflater;
pub use uncompress::{uncompress, uncompress2};
