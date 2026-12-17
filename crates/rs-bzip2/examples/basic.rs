//! Compress a buffer to .bz2 bytes, decompress it again and print the sizes.
//!
//! Run with `cargo run -p rs-libarchive-bzip2 --example basic`.

use rs_bzip2::{buff_to_buff_compress, buff_to_buff_decompress, version};

fn main() {
    let input = "bzip2 round trip. ".repeat(500).into_bytes();

    // block size 9 (900 KB), verbosity 0, default work factor
    let mut compressed = vec![0u8; input.len() + input.len() / 100 + 600];
    let n = buff_to_buff_compress(&mut compressed, &input, 9, 0, 0).expect("compress");
    compressed.truncate(n);
    assert_eq!(&compressed[..4], b"BZh9");

    let mut restored = vec![0u8; input.len()];
    let m = buff_to_buff_decompress(&mut restored, &compressed, 0, 0).expect("decompress");
    assert_eq!(&restored[..m], &input[..]);

    println!(
        "bzip2 {}: {} bytes -> {} bytes -> {} bytes (round trip ok)",
        version(),
        input.len(),
        compressed.len(),
        m
    );
}
