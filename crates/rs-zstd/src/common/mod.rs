//! Shared building blocks (C: lib/common/*).

pub mod bitstream;
pub mod buffer;
pub mod consts;
pub mod error;
pub mod frame;
pub mod fse;
pub mod huf;
pub mod mem;
pub mod xxhash64;

pub use error::{ErrorCode, ZResult};
