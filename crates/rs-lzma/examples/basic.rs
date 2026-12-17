//! Compress a buffer to an .xz stream, decompress it again and print the sizes.
//!
//! Run with `cargo run -p rs-lzma --example basic`.

use rs_lzma::common::{Check, Ret};
use rs_lzma::dec::lzma_stream_buffer_decode;
use rs_lzma::enc::api::{lzma_easy_buffer_encode, lzma_stream_buffer_bound};

fn main() {
    let input = "xz round trip. ".repeat(1000).into_bytes();

    // preset 6 (the xz default), CRC64 integrity check
    let mut compressed = vec![0u8; lzma_stream_buffer_bound(input.len())];
    let mut out_pos = 0;
    let ret = lzma_easy_buffer_encode(6, Check::CRC64, &input, &mut compressed, &mut out_pos);
    assert_eq!(ret, Ret::Ok);
    compressed.truncate(out_pos);
    assert_eq!(compressed[..6], [0xFD, b'7', b'z', b'X', b'Z', 0x00]);

    let mut memlimit = u64::MAX;
    let mut restored = vec![0u8; input.len()];
    let (mut in_pos, mut out_pos) = (0, 0);
    let ret = lzma_stream_buffer_decode(
        &mut memlimit,
        0,
        &compressed,
        &mut in_pos,
        &mut restored,
        &mut out_pos,
    );
    assert_eq!(ret, Ret::Ok);
    assert_eq!(restored[..out_pos], input[..]);

    println!(
        "xz: {} bytes -> {} bytes -> {} bytes (round trip ok, CRC64 check)",
        input.len(),
        compressed.len(),
        out_pos
    );
}
