//! Oracle-free sanity tests for rs-bzip2 (the differential tests live in
//! `crates/bzip2-oracle`).

use rs_bzip2::*;

fn pseudo(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn compress(data: &[u8], bs: i32) -> Vec<u8> {
    let mut dest = vec![0u8; data.len() + data.len() / 50 + 1000];
    let n = buff_to_buff_compress(&mut dest, data, bs, 0, 30).unwrap();
    dest.truncate(n);
    dest
}

#[test]
fn empty_stream_is_the_canonical_14_bytes() {
    let c = compress(&[], 9);
    assert_eq!(
        c,
        [0x42, 0x5a, 0x68, 0x39, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0, 0, 0, 0]
    );
    let mut out = [0u8; 4];
    assert_eq!(buff_to_buff_decompress(&mut out, &c, 0, 0), Ok(0));
}

#[test]
fn known_vector_hello() {
    // `printf 'hello\n' | bzip2 -9` (system bzip2 1.0.8)
    let expect: [u8; 42] = [
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xc1, 0xc0, 0x80, 0xe2, 0x00,
        0x00, 0x01, 0x41, 0x00, 0x00, 0x10, 0x02, 0x44, 0xa0, 0x00, 0x30, 0xcd, 0x00, 0xc3, 0x46,
        0x29, 0x97, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0xc1, 0xc0, 0x80, 0xe2,
    ];
    let c = compress(b"hello\n", 9);
    assert_eq!(c, expect);
    let mut out = [0u8; 16];
    let n = buff_to_buff_decompress(&mut out, &c, 0, 0).unwrap();
    assert_eq!(&out[..n], b"hello\n");
}

#[test]
fn round_trip_all_block_sizes_both_modes() {
    let mut data = pseudo(300_000, 1);
    data.extend(std::iter::repeat_n(b'z', 70_000));
    data.extend(pseudo(1000, 2).iter().map(|b| b % 4));
    for bs in 1..=9 {
        let c = compress(&data, bs);
        for small in [0, 1] {
            let mut out = vec![0u8; data.len()];
            let n = buff_to_buff_decompress(&mut out, &c, small, 0).unwrap();
            assert_eq!(&out[..n], &data[..], "bs={bs} small={small}");
        }
    }
}

#[test]
fn streaming_status_codes() {
    let mut c = Compressor::new(1, 0, 0).unwrap();
    let mut out = vec![0u8; 100];
    // RUN with no input and nothing pending is "no progress" -> PARAM_ERROR
    assert_eq!(c.compress(&[], &mut out, BZ_RUN).status, BZ_PARAM_ERROR);
    assert_eq!(c.compress(b"abc", &mut out, 7).status, BZ_PARAM_ERROR);
    let r = c.compress(b"abc", &mut out, BZ_RUN);
    assert_eq!((r.status, r.consumed, r.produced), (BZ_RUN_OK, 3, 0));
    let r = c.compress(&[], &mut out, BZ_FINISH);
    assert_eq!(r.status, BZ_STREAM_END);
    assert_eq!(c.total_out() as usize, r.produced);
    assert_eq!(c.total_in(), 3);
    assert_eq!(
        c.compress(&[], &mut out, BZ_FINISH).status,
        BZ_SEQUENCE_ERROR
    );
}

#[test]
fn decoder_reports_errors() {
    let mut d = Decompressor::new(false);
    let mut out = [0u8; 16];
    assert_eq!(d.decompress(b"XZ", &mut out).status, BZ_DATA_ERROR_MAGIC);
    let mut d = Decompressor::new(true);
    let c = compress(b"some data some data", 1);
    let mut bad = c.clone();
    let l = bad.len();
    bad[l - 6] ^= 0x40;
    let mut big = [0u8; 64];
    let r = d.decompress(&bad, &mut big);
    assert_eq!(r.status, BZ_DATA_ERROR);
    // truncated: needs more input
    let mut d = Decompressor::new(false);
    let r = d.decompress(&c[..c.len() - 3], &mut big);
    assert_eq!(r.status, BZ_OK);
    assert_eq!(r.consumed, c.len() - 3);
}
