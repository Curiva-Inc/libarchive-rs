//! Compress a buffer with zlib, decompress it again and print the sizes and checksums.
//!
//! Run with `cargo run -p rs-libarchive-zlib --example basic`.

use rs_zlib::{adler32, compress2, compress_bound, crc32, uncompress2, Z_BEST_COMPRESSION, Z_OK};

fn main() {
    let input = "zlib round trip. ".repeat(200).into_bytes();

    let mut compressed = vec![0u8; compress_bound(input.len() as u64) as usize];
    let (ret, n) = compress2(&mut compressed, &input, Z_BEST_COMPRESSION);
    assert_eq!(ret, Z_OK);
    compressed.truncate(n);

    let (ret, restored, _) = uncompress2(&compressed, input.len());
    assert_eq!(ret, Z_OK);
    assert_eq!(restored, input);

    // Standard check values of "123456789".
    assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(adler32(1, b"123456789"), 0x091E_01DE);

    println!(
        "zlib: {} bytes -> {} bytes -> {} bytes (round trip ok, crc32 {:08x}, adler32 {:08x})",
        input.len(),
        compressed.len(),
        restored.len(),
        crc32(0, &input),
        adler32(1, &input)
    );
}
