//! LZ4 "legacy" frame format (magic `0x184C2102`), as written by `lz4 -l` and read by
//! libarchive's `archive_read_support_filter_lz4.c`.
//!
//! Layout: the 4-byte magic, then any number of blocks, each a little-endian `u32` compressed
//! size followed by one plain LZ4 block that decodes to at most [`BLOCK_SIZE`] bytes. There is
//! no end mark and no checksum: the stream ends at end of input, or where the next 4 bytes are
//! not a plausible block size (they are then the magic of a following frame).

use crate::block::compress_fast;
use crate::decode::decompress_safe;
use crate::hc::compress_hc;

/// `LZ4_LEGACY` magic number.
pub const MAGIC: u32 = 0x184C_2102;
/// `LEGACY_BLOCK_SIZE` (8 MiB): uncompressed size of every block but the last.
pub const BLOCK_SIZE: usize = 8 * 1024 * 1024;

/// `LZ4_COMPRESSBOUND(LEGACY_BLOCK_SIZE)`: the largest compressed-size field a block may carry.
pub const MAX_COMPRESSED_BLOCK: u32 = (BLOCK_SIZE + BLOCK_SIZE / 255 + 16) as u32;

/// Errors of the legacy reader (messages are those of libarchive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// "truncated lz4 input"
    Truncated,
    /// "lz4 decompression failed"
    DecompressionFailed,
}

impl Error {
    /// The `archive_error_string` text libarchive uses for this error.
    pub fn message(self) -> &'static str {
        match self {
            Error::Truncated => "truncated lz4 input",
            Error::DecompressionFailed => "lz4 decompression failed",
        }
    }
}

/// Result of [`read_block`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// One block decoded: `consumed` input bytes (size field included), `produced` output bytes.
    Block { consumed: usize, produced: usize },
    /// The legacy stream is over. Nothing is consumed: the 4 bytes (if any) belong to whatever
    /// follows (next magic number or end of input).
    End,
}

/// Decode the next legacy block of `input` (positioned just after the magic or a previous block).
///
/// `first` is true for the first block after the magic: running out of input there is an error
/// (`Truncated`), later it just ends the stream. `out` should be [`BLOCK_SIZE`] bytes.
// C: libarchive/archive_read_support_filter_lz4.c:727 lz4_filter_read_legacy_stream
pub fn read_block(input: &[u8], first: bool, out: &mut [u8]) -> Result<Step, Error> {
    if input.len() < 4 {
        return if first {
            Err(Error::Truncated)
        } else {
            Ok(Step::End)
        };
    }
    let compressed = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
    if compressed > MAX_COMPRESSED_BLOCK {
        return Ok(Step::End);
    }
    let compressed = compressed as usize;
    if input.len() < 4 + compressed {
        return Err(Error::Truncated);
    }
    let cap = out.len().min(i32::MAX as usize);
    let ret = decompress_safe(&input[4..4 + compressed], &mut out[..cap]);
    if ret < 0 {
        return Err(Error::DecompressionFailed);
    }
    Ok(Step::Block {
        consumed: 4 + compressed,
        produced: ret as usize,
    })
}

/// Decode one legacy stream: `input` starts at the magic number. Returns the decoded bytes and
/// the number of input bytes belonging to the stream (so a caller can continue with the next
/// frame). `None` when `input` does not start with the legacy magic.
pub fn decompress_stream(input: &[u8]) -> Option<Result<(Vec<u8>, usize), Error>> {
    if input.len() < 4 || u32::from_le_bytes([input[0], input[1], input[2], input[3]]) != MAGIC {
        return None;
    }
    let mut pos = 4;
    let mut out = Vec::new();
    let mut buf = vec![0u8; BLOCK_SIZE];
    let mut first = true;
    loop {
        match read_block(&input[pos..], first, &mut buf) {
            Err(e) => return Some(Err(e)),
            Ok(Step::End) => return Some(Ok((out, pos))),
            Ok(Step::Block { consumed, produced }) => {
                out.extend_from_slice(&buf[..produced]);
                pos += consumed;
                first = false;
            }
        }
    }
}

/// Compress one block the way `lz4 -l` does (`LZ4IO_compressFilename_Legacy`): levels below 3
/// use `LZ4_compress_default`-class compression (acceleration 1), the others `LZ4_compress_HC`.
/// Appends the size field and the block to `dst`. `src` must be at most [`BLOCK_SIZE`] bytes.
pub fn compress_block(src: &[u8], level: i32, dst: &mut Vec<u8>) {
    assert!(src.len() <= BLOCK_SIZE);
    let cap = crate::compress_bound(src.len() as i32) as usize;
    let start = dst.len();
    dst.resize(start + 4 + cap, 0);
    let n = if level < 3 {
        compress_fast(src, &mut dst[start + 4..], 1)
    } else {
        compress_hc(src, &mut dst[start + 4..], level)
    };
    // a compressBound-sized destination cannot fail
    let n = n.max(0) as usize;
    dst[start..start + 4].copy_from_slice(&(n as u32).to_le_bytes());
    dst.truncate(start + 4 + n);
}

/// Compress `src` into a complete legacy stream (magic, then one block per 8 MiB of input;
/// empty input gives the bare magic number, like the `lz4` tool).
pub fn compress(src: &[u8], level: i32) -> Vec<u8> {
    let mut out = MAGIC.to_le_bytes().to_vec();
    for chunk in src.chunks(BLOCK_SIZE) {
        compress_block(chunk, level, &mut out);
    }
    out
}
