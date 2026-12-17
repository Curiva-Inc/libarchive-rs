//! Pure-Rust port of lz4 1.9.4 (block, HC, frame format and xxhash32).
//!
//! Zero dependencies, no `unsafe`. Behaviour (compressed bytes, return values,
//! error codes) follows the C reference `lib/lz4.c`, `lib/lz4hc.c`,
//! `lib/lz4frame.c` at tag `v1.9.4` on a 64-bit little-endian target.
//!
//! Known deviations from the C (all in call sequences that are undefined behaviour in C):
//! * `frame::Dctx::decompress` reports `src_consumed = dst_written = 0` on an error, where C
//!   leaves `*srcSizePtr`/`*dstSizePtr` at their input values; output written before the error
//!   in the same call is not compared.
//! * An invalid `block_mode` (> 1) combined with a mid-stream `flush` is not modelled (C then
//!   overwrites its own dictionary inside the tmp buffer).
//! * A `block_checksum_flag` > 1 is accepted but its (C: out-of-bounds) effect is not modelled.
//! * `frame::CompressOptions::src_contiguous` replaces the C pointer-equality test used to
//!   detect that `src` continues the previous `src` in memory (see `block::Stream`'s
//!   `contiguous` argument).
//!
//! The frame format (what the `lz4` tool reads and writes) lives in [`frame`]; raw blocks are
//! compressed with [`block`] / [`hc`] and decoded with [`decode`].
//!
//! ```
//! use rs_lz4::frame::{compress_frame, compress_frame_bound, decompress_all};
//!
//! let data = b"hello hello hello hello";
//! let mut lz4 = vec![0u8; compress_frame_bound(data.len(), None)];
//! let n = compress_frame(&mut lz4, data, None).unwrap();
//!
//! let out = decompress_all(&lz4[..n], data.len()).unwrap();
//! assert_eq!(out, data);
//! ```
#![forbid(unsafe_code)]

pub mod block;
pub mod decode;
pub mod frame;
pub mod hc;
pub mod legacy;
pub mod xxh32;

/// `LZ4_VERSION_NUMBER` (1.9.4).
pub const VERSION_NUMBER: i32 = 10904;
/// `LZ4_VERSION_STRING`.
pub const VERSION_STRING: &str = "1.9.4";
/// `LZ4_MAX_INPUT_SIZE`.
pub const MAX_INPUT_SIZE: i32 = 0x7E00_0000;

/// `LZ4_COMPRESSBOUND`.
// C: lib/lz4.h LZ4_COMPRESSBOUND / lz4.c:730 LZ4_compressBound
pub fn compress_bound(isize: i32) -> i32 {
    if (isize as u32) > (MAX_INPUT_SIZE as u32) {
        0
    } else {
        isize + isize / 255 + 16
    }
}
