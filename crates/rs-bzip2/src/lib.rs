//! Pure-Rust port of bzip2 / libbzip2 1.0.8 (BSD-style licence, Julian Seward).
//!
//! The streaming API mirrors `BZ2_bzCompress*` / `BZ2_bzDecompress*`: status
//! codes are the exact `BZ_*` values, `avail_in`/`avail_out` become slice
//! lengths and `next_in`/`next_out` advance is returned as `consumed` /
//! `produced`.  The compressed bytes are identical to libbz2 1.0.8 for every
//! block size, work factor, flush pattern and buffer-size pattern.
//!
//! DEVIATIONS from the C (see `docs/deviations.md` in the workspace):
//! * `verbosity` is validated and stored but no diagnostics are printed.
//! * The `BZ2_bzRead*/BZ2_bzWrite*/BZ2_bzopen` `FILE*` helpers are not ported
//!   (libarchive does not use them).
//! * `bzalloc`/`bzfree` callbacks do not exist; allocation failure maps to
//!   `BZ_MEM_ERROR` through `try_reserve`.
//! * Reads of uninitialised memory that the C performs on corrupt input
//!   (`perm` table entries) see zeros here.

#![forbid(unsafe_code)]
// The port keeps the C loop shapes (index loops, explicit swaps, `x - 1 >= y`) so it can be
// diffed against bzip2 1.0.8 line by line; these style lints would obscure that.
#![allow(
    clippy::needless_range_loop,
    clippy::manual_swap,
    clippy::int_plus_one,
    clippy::manual_rotate,
    clippy::manual_clamp
)]

mod blocksort;
mod bzlib;
mod compress;
mod crctable;
mod decompress;
mod huffman;
mod randtable;

pub use bzlib::{
    buff_to_buff_compress, buff_to_buff_decompress, version, Compressor, Decompressor, StreamResult,
};

pub const BZ_RUN: i32 = 0;
pub const BZ_FLUSH: i32 = 1;
pub const BZ_FINISH: i32 = 2;

pub const BZ_OK: i32 = 0;
pub const BZ_RUN_OK: i32 = 1;
pub const BZ_FLUSH_OK: i32 = 2;
pub const BZ_FINISH_OK: i32 = 3;
pub const BZ_STREAM_END: i32 = 4;
pub const BZ_SEQUENCE_ERROR: i32 = -1;
pub const BZ_PARAM_ERROR: i32 = -2;
pub const BZ_MEM_ERROR: i32 = -3;
pub const BZ_DATA_ERROR: i32 = -4;
pub const BZ_DATA_ERROR_MAGIC: i32 = -5;
pub const BZ_IO_ERROR: i32 = -6;
pub const BZ_UNEXPECTED_EOF: i32 = -7;
pub const BZ_OUTBUFF_FULL: i32 = -8;
pub const BZ_CONFIG_ERROR: i32 = -9;

/// `BZ_MAX_UNUSED` of bzlib.h.
pub const BZ_MAX_UNUSED: usize = 5000;

pub(crate) const BZ_HDR_B: u8 = 0x42;
pub(crate) const BZ_HDR_Z: u8 = 0x5a;
pub(crate) const BZ_HDR_H: u8 = 0x68;
pub(crate) const BZ_HDR_0: u8 = 0x30;

pub(crate) const BZ_MAX_ALPHA_SIZE: usize = 258;
pub(crate) const BZ_MAX_CODE_LEN: usize = 23;
pub(crate) const BZ_RUNA: u16 = 0;
pub(crate) const BZ_RUNB: u16 = 1;
pub(crate) const BZ_N_GROUPS: usize = 6;
pub(crate) const BZ_G_SIZE: usize = 50;
pub(crate) const BZ_N_ITERS: usize = 4;
pub(crate) const BZ_MAX_SELECTORS: usize = 2 + (900_000 / BZ_G_SIZE);

pub(crate) const BZ_N_RADIX: i32 = 2;
pub(crate) const BZ_N_QSORT: i32 = 12;
pub(crate) const BZ_N_SHELL: i32 = 18;
pub(crate) const BZ_N_OVERSHOOT: i32 = BZ_N_RADIX + BZ_N_QSORT + BZ_N_SHELL + 2;
