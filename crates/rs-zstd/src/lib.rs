//! Pure-Rust port of libzstd 1.5.5.
//!
//! * `common` - shared by decoder and encoder (owned by the decoder worker, kept stable):
//!   error codes, xxhash64, bit streams, FSE/Huffman shared structures, constants, frame types.
//! * `dec`    - decoder (owned by the decoder worker).
//! * `enc`    - encoder (owned by the encoder worker).
#![forbid(unsafe_code)]

pub mod common;
pub mod dec;
pub mod enc;
