//! Pure-Rust port of zlib 1.3.1 (madler/zlib tag v1.3.1). Zero dependencies, no `unsafe`.
//! Compressed bytes and inflate behaviour are checked against the original C by the differential tests in
//! `crates/webp-difftest/tests/zlib_*.rs` (see `cargo xtask fetch-zlib-png`).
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
