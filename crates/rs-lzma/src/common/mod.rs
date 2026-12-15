//! Shared definitions: return codes, options, checks, presets, range-coder constants.
pub mod check;
pub mod coder;
pub mod crc32;
pub mod crc64;
pub mod delta;
pub mod filter_common;
pub mod lzma_common;
pub mod presets;
pub mod rc;
pub mod sha256;
pub mod simple;
pub mod stream;
pub mod types;
pub mod vli;

pub use coder::NextCoder;
pub use types::*;
