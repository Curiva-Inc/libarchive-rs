//! Compress a buffer as an LZ4 frame and as a raw LZ4 block, decompress both and print the sizes.
//!
//! Run with `cargo run -p rs-lz4 --example basic`.

use rs_lz4::block::compress_default;
use rs_lz4::decode::decompress_safe;
use rs_lz4::frame::{compress_frame, compress_frame_bound, decompress_all};

fn main() {
    let input = "lz4 round trip. ".repeat(1000).into_bytes();

    // Frame format (what the `lz4` tool writes): self-describing, with an end mark.
    let mut frame = vec![0u8; compress_frame_bound(input.len(), None)];
    let n = compress_frame(&mut frame, &input, None).expect("compress_frame");
    frame.truncate(n);
    assert_eq!(frame[..4], [0x04, 0x22, 0x4D, 0x18]); // frame magic
    let restored = decompress_all(&frame, input.len()).expect("decompress_all");
    assert_eq!(restored, input);

    // Raw block: the caller keeps track of the decompressed size.
    let mut block = vec![0u8; rs_lz4::compress_bound(input.len() as i32) as usize];
    let b = compress_default(&input, &mut block);
    assert!(b > 0);
    let mut out = vec![0u8; input.len()];
    assert_eq!(
        decompress_safe(&block[..b as usize], &mut out),
        input.len() as i32
    );
    assert_eq!(out, input);

    println!(
        "lz4 {}: {} bytes -> frame {} bytes / block {} bytes -> {} bytes (round trip ok)",
        rs_lz4::VERSION_STRING,
        input.len(),
        frame.len(),
        b,
        restored.len()
    );
}
