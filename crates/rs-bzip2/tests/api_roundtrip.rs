//! Oracle-free API tests for rs-bzip2: buffer-to-buffer and streaming round trips, the .bz2 framing magics, and the
//! `BZ_*` error codes for bad parameters, short buffers, truncated and corrupted input.

use rs_bzip2::*;

/// Deterministic pseudo-random bytes (64-bit LCG, high byte).
fn lcg(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 56) as u8
        })
        .collect()
}

fn text(n: usize) -> Vec<u8> {
    b"bzip2 sorts blocks with the Burrows-Wheeler transform. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn bound(n: usize) -> usize {
    // bzip2 documents 1% + 600 bytes as always sufficient
    n + n / 100 + 600
}

fn compress(data: &[u8], block: i32) -> Vec<u8> {
    let mut dest = vec![0u8; bound(data.len())];
    let n = buff_to_buff_compress(&mut dest, data, block, 0, 0).expect("compress");
    dest.truncate(n);
    dest
}

fn decompress(data: &[u8], cap: usize, small: i32) -> Result<Vec<u8>, i32> {
    let mut dest = vec![0u8; cap];
    let n = buff_to_buff_decompress(&mut dest, data, small, 0)?;
    dest.truncate(n);
    Ok(dest)
}

fn stream_compress(data: &[u8], block: i32, step: usize, out_step: usize) -> Vec<u8> {
    let mut c = Compressor::new(block, 0, 30).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    // feed with BZ_RUN
    while pos < data.len() {
        let end = (pos + step).min(data.len());
        let r = c.compress(&data[pos..end], &mut buf, BZ_RUN);
        assert_eq!(r.status, BZ_RUN_OK);
        pos += r.consumed;
        out.extend_from_slice(&buf[..r.produced]);
    }
    loop {
        let r = c.compress(&[], &mut buf, BZ_FINISH);
        out.extend_from_slice(&buf[..r.produced]);
        if r.status == BZ_STREAM_END {
            break;
        }
        assert_eq!(r.status, BZ_FINISH_OK);
    }
    assert_eq!(c.total_in(), data.len() as u64);
    assert_eq!(c.total_out(), out.len() as u64);
    out
}

fn stream_decompress(data: &[u8], step: usize, out_step: usize, small: bool) -> Vec<u8> {
    let mut d = Decompressor::new(small);
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let r = d.decompress(&data[pos..end], &mut buf);
        pos += r.consumed;
        out.extend_from_slice(&buf[..r.produced]);
        if r.status == BZ_STREAM_END {
            break;
        }
        assert_eq!(r.status, BZ_OK);
        assert!(r.consumed > 0 || r.produced > 0, "no progress at {pos}");
    }
    assert_eq!(d.total_out(), out.len() as u64);
    out
}

#[test]
fn version_is_1_0_8() {
    assert!(version().starts_with("1.0.8"));
}

#[test]
fn roundtrip_sizes_and_block_sizes() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![b'x'],
        vec![0u8; 300_000],
        text(120_000),
        lcg(150_000, 1),
    ];
    for data in &inputs {
        for block in [1, 5, 9] {
            let c = compress(data, block);
            assert!(c.len() <= bound(data.len()));
            assert_eq!(
                decompress(&c, data.len() + 1, 0).unwrap(),
                *data,
                "len {} block {block}",
                data.len()
            );
            assert_eq!(
                decompress(&c, data.len() + 1, 1).unwrap(),
                *data,
                "small mode"
            );
        }
    }
}

#[test]
fn stream_header_and_trailer_magics() {
    for block in [1, 9] {
        let c = compress(b"hello, bzip2", block);
        assert_eq!(&c[..3], b"BZh");
        assert_eq!(c[3], b'0' + block as u8);
        // block header magic: BCD of pi
        assert_eq!(c[4..10], [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
    }
}

#[test]
fn redundant_input_compresses_well() {
    assert!(compress(&vec![0u8; 1_000_000], 9).len() < 100);
    assert!(compress(&text(200_000), 9).len() < 2_000);
}

#[test]
fn multiple_blocks_roundtrip() {
    // 100k block size and 350 KB of incompressible-ish data: several blocks
    let data = lcg(350_000, 42);
    let c = compress(&data, 1);
    assert_eq!(decompress(&c, data.len(), 0).unwrap(), data);
}

#[test]
fn streaming_small_buffers_roundtrip() {
    let mut data = text(60_000);
    data.extend(lcg(60_000, 8));
    for (step, out_step) in [(1, 1), (17, 5), (4096, 333), (1 << 20, 1 << 20)] {
        let c = stream_compress(&data, 2, step, out_step);
        assert_eq!(decompress(&c, data.len(), 0).unwrap(), data);
        assert_eq!(stream_decompress(&c, step, out_step, false), data);
        assert_eq!(stream_decompress(&c, step.max(64), out_step, true), data);
    }
}

#[test]
fn streaming_matches_buffer_api() {
    let data = text(50_000);
    assert_eq!(stream_compress(&data, 9, 1000, 1000), compress(&data, 9));
}

#[test]
fn flush_ends_a_block_and_stream_still_roundtrips() {
    let a = text(10_000);
    let b = lcg(10_000, 3);
    let mut c = Compressor::new(9, 0, 30).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 100_000];
    let r = c.compress(&a, &mut buf, BZ_RUN);
    assert_eq!((r.status, r.consumed), (BZ_RUN_OK, a.len()));
    out.extend_from_slice(&buf[..r.produced]);
    let r = c.compress(&[], &mut buf, BZ_FLUSH);
    assert_eq!(r.status, BZ_RUN_OK); // flush completed in one call
    out.extend_from_slice(&buf[..r.produced]);
    assert!(out.len() > 10, "flush wrote the first block");
    let r = c.compress(&b, &mut buf, BZ_FINISH);
    assert_eq!(r.status, BZ_STREAM_END);
    out.extend_from_slice(&buf[..r.produced]);
    let mut ab = a;
    ab.extend_from_slice(&b);
    assert_eq!(decompress(&out, ab.len(), 0).unwrap(), ab);
}

#[test]
fn run_after_finish_is_sequence_error() {
    let mut c = Compressor::new(9, 0, 30).unwrap();
    let mut buf = [0u8; 4];
    let r = c.compress(b"abc", &mut buf, BZ_FINISH);
    assert_eq!(r.status, BZ_FINISH_OK);
    let r = c.compress(b"", &mut buf, BZ_RUN);
    assert_eq!(r.status, BZ_SEQUENCE_ERROR);
}

#[test]
fn bad_parameters() {
    let mut d = [0u8; 100];
    assert_eq!(
        buff_to_buff_compress(&mut d, b"x", 0, 0, 0),
        Err(BZ_PARAM_ERROR)
    );
    assert_eq!(
        buff_to_buff_compress(&mut d, b"x", 10, 0, 0),
        Err(BZ_PARAM_ERROR)
    );
    assert_eq!(
        buff_to_buff_compress(&mut d, b"x", 9, 5, 0),
        Err(BZ_PARAM_ERROR)
    );
    assert_eq!(
        buff_to_buff_compress(&mut d, b"x", 9, 0, 251),
        Err(BZ_PARAM_ERROR)
    );
    assert_eq!(
        buff_to_buff_decompress(&mut d, b"x", 2, 0),
        Err(BZ_PARAM_ERROR)
    );
    assert!(Compressor::new(0, 0, 30).is_err());
    assert!(Decompressor::with_params(5, 0).is_err());
    assert!(Decompressor::with_params(0, 2).is_err());
}

#[test]
fn output_buffer_too_small() {
    let data = lcg(10_000, 5);
    let mut tiny = [0u8; 50];
    assert_eq!(
        buff_to_buff_compress(&mut tiny, &data, 9, 0, 0),
        Err(BZ_OUTBUFF_FULL)
    );
    let c = compress(&data, 9);
    let mut short = vec![0u8; data.len() - 1];
    assert_eq!(
        buff_to_buff_decompress(&mut short, &c, 0, 0),
        Err(BZ_OUTBUFF_FULL)
    );
}

#[test]
fn truncated_input_is_unexpected_eof() {
    let data = text(20_000);
    let c = compress(&data, 9);
    for cut in [4, 10, c.len() / 2, c.len() - 1] {
        assert_eq!(
            decompress(&c[..cut], data.len() + 1, 0),
            Err(BZ_UNEXPECTED_EOF),
            "cut {cut}"
        );
    }
}

#[test]
fn bad_magic_is_data_error_magic() {
    let c = compress(b"some data", 9);
    for i in 0..4 {
        let mut bad = c.clone();
        bad[i] ^= 0x20;
        assert_eq!(
            decompress(&bad, 100, 0),
            Err(BZ_DATA_ERROR_MAGIC),
            "byte {i}"
        );
    }
}

#[test]
fn corrupted_body_is_data_error() {
    let data = text(20_000);
    let c = compress(&data, 9);
    // block CRC (bytes 10..14) mismatch
    let mut bad = c.clone();
    bad[12] ^= 0x01;
    assert_eq!(decompress(&bad, data.len() + 1, 0), Err(BZ_DATA_ERROR));
    // bad block header magic
    let mut bad = c.clone();
    bad[5] ^= 0xFF;
    assert_eq!(decompress(&bad, data.len() + 1, 0), Err(BZ_DATA_ERROR));
    // random flips in the payload are never accepted silently
    for i in (20..c.len() - 10).step_by(7) {
        let mut bad = c.clone();
        bad[i] ^= 0x55;
        match decompress(&bad, data.len() + 1, 0) {
            Ok(out) => assert_ne!(out, data, "flip at {i} decoded to the original"),
            Err(e) => assert!(e < 0, "flip at {i}: status {e}"),
        }
    }
}

#[test]
fn decoder_stops_at_end_of_first_stream() {
    let a = compress(b"first", 9);
    let b = compress(b"second", 9);
    let mut both = a.clone();
    both.extend_from_slice(&b);
    let mut d = Decompressor::new(false);
    let mut out = [0u8; 64];
    let r = d.decompress(&both, &mut out);
    assert_eq!(r.status, BZ_STREAM_END);
    assert_eq!(r.consumed, a.len());
    assert_eq!(&out[..r.produced], b"first");
}
