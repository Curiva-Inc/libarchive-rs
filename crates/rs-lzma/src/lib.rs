//! Pure-Rust port of xz-utils / liblzma 5.4.5 (public domain original by Lasse Collin).
//!
//! * `common` -- shared types, checks, presets, range-coder constants (owned by the decoder worker, kept stable).
//! * `dec`    -- decoders (LZMA1, LZMA2, .lzma, .xz, BCJ, delta, raw chains, stream API).
//! * `enc`    -- encoders (owned by the encoder worker).
#![forbid(unsafe_code)]

pub mod common;
pub mod dec;
pub mod enc;
