//! Pure-Rust port of xz-utils / liblzma 5.4.5 (public domain original by Lasse Collin).
//!
//! * `common` -- shared types, checks, presets, range-coder constants (owned by the decoder worker, kept stable).
//! * `dec`    -- decoders (LZMA1, LZMA2, .lzma, .xz, BCJ, delta, raw chains, stream API).
//! * `enc`    -- encoders (owned by the encoder worker).
//!
//! The API keeps liblzma's shape: calls return a [`common::Ret`] code, buffer functions advance `in_pos` /
//! `out_pos`, and [`common::stream::Stream`] is the `lzma_stream` used for streaming (`easy_encoder`,
//! `stream_decoder`, `auto_decoder`, ... then `code`).
//!
//! ```
//! use rs_lzma::common::{Check, Ret};
//! use rs_lzma::dec::lzma_stream_buffer_decode;
//! use rs_lzma::enc::api::{lzma_easy_buffer_encode, lzma_stream_buffer_bound};
//!
//! let data = b"hello hello hello hello";
//! let mut xz = vec![0u8; lzma_stream_buffer_bound(data.len())];
//! let mut xz_len = 0;
//! assert_eq!(lzma_easy_buffer_encode(6, Check::CRC64, data, &mut xz, &mut xz_len), Ret::Ok);
//!
//! let mut memlimit = u64::MAX;
//! let mut out = vec![0u8; data.len()];
//! let (mut in_pos, mut out_pos) = (0, 0);
//! let ret = lzma_stream_buffer_decode(&mut memlimit, 0, &xz[..xz_len], &mut in_pos, &mut out, &mut out_pos);
//! assert_eq!(ret, Ret::Ok);
//! assert_eq!(&out[..out_pos], data);
//! ```
#![forbid(unsafe_code)]

pub mod common;
pub mod dec;
pub mod enc;
