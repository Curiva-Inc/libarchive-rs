//! Pure-Rust port of libzstd 1.5.5.
//!
//! * `common` - shared by decoder and encoder (owned by the decoder worker, kept stable):
//!   error codes, xxhash64, bit streams, FSE/Huffman shared structures, constants, frame types.
//! * `dec`    - decoder (owned by the decoder worker).
//! * `enc`    - encoder (owned by the encoder worker).
//!
//! One-shot use goes through `enc::ctx::compress` and `dec::frame::decompress`; `enc::ctx::CCtx` /
//! `dec::ctx::DCtx` are the reusable contexts with the parameter, dictionary and streaming calls
//! (`compress_stream2`, `decompress_stream` over `common::buffer::{InBuffer, OutBuffer}`).
//!
//! ```
//! use rs_zstd::dec::frame::decompress;
//! use rs_zstd::enc::ctx::{compress, compress_bound};
//!
//! let data = b"hello hello hello hello";
//! let mut frame = vec![0u8; compress_bound(data.len())];
//! let n = compress(&mut frame, data, 3).unwrap();
//!
//! let mut out = vec![0u8; data.len()];
//! let m = decompress(&mut out, &frame[..n]).unwrap();
//! assert_eq!(&out[..m], data);
//! ```
#![forbid(unsafe_code)]

pub mod common;
pub mod dec;
pub mod enc;
