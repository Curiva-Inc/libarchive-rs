//! Compress a buffer to a zstd frame, decompress it again and print the sizes.
//!
//! Run with `cargo run -p rs-zstd --example basic`.

use rs_zstd::dec::frame::{decompress, get_frame_content_size};
use rs_zstd::enc::ctx::{compress, compress_bound};

fn main() {
    let input = "zstd round trip. ".repeat(1000).into_bytes();

    let mut compressed = vec![0u8; compress_bound(input.len())];
    let n = compress(&mut compressed, &input, 19).expect("compress");
    compressed.truncate(n);
    assert_eq!(compressed[..4], [0x28, 0xB5, 0x2F, 0xFD]); // frame magic
    assert_eq!(get_frame_content_size(&compressed), input.len() as u64);

    let mut restored = vec![0u8; input.len()];
    let m = decompress(&mut restored, &compressed).expect("decompress");
    assert_eq!(restored[..m], input[..]);

    println!(
        "zstd: {} bytes -> {} bytes (level 19) -> {} bytes (round trip ok)",
        input.len(),
        compressed.len(),
        m
    );
}
