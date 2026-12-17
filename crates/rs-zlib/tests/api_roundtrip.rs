//! Oracle-free API tests for rs-zlib: round trips through the one-shot and streaming entry points,
//! RFC 1950/1951/1952 framing facts and the standard CRC-32 / Adler-32 check values.

use rs_zlib::*;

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
    b"The quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn zcompress(data: &[u8], level: i32) -> Vec<u8> {
    let mut dest = vec![0u8; compress_bound(data.len() as u64) as usize];
    let (ret, n) = compress2(&mut dest, data, level);
    assert_eq!(ret, Z_OK, "compress2 level {level}");
    dest.truncate(n);
    dest
}

fn zuncompress(data: &[u8], cap: usize) -> Vec<u8> {
    let (ret, out, used) = uncompress2(data, cap);
    assert_eq!(ret, Z_OK);
    assert_eq!(used, data.len());
    out
}

/// Stream `data` through a Deflater with `window_bits`, feeding `step` input bytes and offering `out_step` output
/// bytes per call.
fn deflate_stream(
    data: &[u8],
    level: i32,
    window_bits: i32,
    step: usize,
    out_step: usize,
) -> Vec<u8> {
    let mut d = Deflater::new(
        level,
        Z_DEFLATED,
        window_bits,
        DEF_MEM_LEVEL,
        Z_DEFAULT_STRATEGY,
    )
    .unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let flush = if end == data.len() {
            Z_FINISH
        } else {
            Z_NO_FLUSH
        };
        let (ret, used, produced) = d.deflate(&data[pos..end], &mut buf, flush);
        out.extend_from_slice(&buf[..produced]);
        pos += used;
        if ret == Z_STREAM_END {
            break;
        }
        assert!(ret == Z_OK || ret == Z_BUF_ERROR, "deflate returned {ret}");
    }
    assert_eq!(pos, data.len());
    assert_eq!(d.total_in(), data.len() as u64);
    assert_eq!(d.total_out(), out.len() as u64);
    assert_eq!(d.end(), Z_OK);
    out
}

fn inflate_stream(data: &[u8], window_bits: i32, step: usize, out_step: usize) -> Vec<u8> {
    let mut inf = Inflater::new(window_bits).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let (ret, used, produced) = inf.inflate(&data[pos..end], &mut buf, Z_NO_FLUSH);
        out.extend_from_slice(&buf[..produced]);
        pos += used;
        if ret == Z_STREAM_END {
            break;
        }
        assert!(ret == Z_OK || ret == Z_BUF_ERROR, "inflate returned {ret}");
        assert!(
            used > 0 || produced > 0 || pos < data.len(),
            "inflate made no progress"
        );
    }
    assert_eq!(pos, data.len());
    out
}

#[test]
fn check_values_of_123456789() {
    // CRC-32 (ISO-HDLC) check value and the Adler-32 of the same string (RFC 1950 algorithm).
    assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(adler32(1, b"123456789"), 0x091E_01DE);
    assert_eq!(crc32(0, b""), 0);
    assert_eq!(adler32(1, b""), 1);
    assert_eq!(crc32_z(0, None), 0);
    assert_eq!(adler32_z(0, None), 1);
    assert_eq!(get_crc_table()[1], 0x7707_3096);
}

#[test]
fn checksums_incremental_and_combine() {
    let data = lcg(10_000, 1);
    let (a, b) = data.split_at(3_333);
    assert_eq!(crc32(crc32(0, a), b), crc32(0, &data));
    assert_eq!(adler32(adler32(1, a), b), adler32(1, &data));
    let (ca, cb) = (crc32(0, a), crc32(0, b));
    assert_eq!(crc32_combine(ca, cb, b.len() as i64), crc32(0, &data));
    let op = crc32_combine_gen(b.len() as i64);
    assert_eq!(crc32_combine_op(ca, cb, op), crc32(0, &data));
    let (aa, ab) = (adler32(1, a), adler32(1, b));
    assert_eq!(adler32_combine(aa, ab, b.len() as i64), adler32(1, &data));
}

#[test]
fn roundtrip_all_levels_and_sizes() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x42],
        vec![0u8; 100_000],
        text(50_000),
        lcg(70_000, 7),
    ];
    for data in &inputs {
        for level in [Z_DEFAULT_COMPRESSION, 0, 1, 2, 5, 6, 9] {
            let c = zcompress(data, level);
            assert!(c.len() as u64 <= compress_bound(data.len() as u64));
            assert_eq!(
                zuncompress(&c, data.len().max(1)),
                *data,
                "len {} level {level}",
                data.len()
            );
        }
    }
}

#[test]
fn compress_shrinks_redundant_data() {
    let zeros = vec![0u8; 100_000];
    assert!(zcompress(&zeros, 9).len() < 1_000);
    let t = text(100_000);
    assert!(zcompress(&t, 6).len() < 2_000);
    // level 0 stores: output is a bit larger than input
    assert!(zcompress(&t, 0).len() > t.len());
}

#[test]
fn zlib_header_follows_rfc1950() {
    // CMF 0x78 = deflate with 32K window; FLEVEL bits depend on the level; FCHECK makes it a multiple of 31.
    for (level, flg) in [(1, 0x01u8), (6, 0x9c), (9, 0xda)] {
        let c = zcompress(b"hello", level);
        assert_eq!(c[0], 0x78);
        assert_eq!(c[1], flg, "level {level}");
        assert_eq!((u16::from(c[0]) << 8 | u16::from(c[1])) % 31, 0);
        // trailer = big-endian Adler-32 of the data
        assert_eq!(c[c.len() - 4..], adler32(1, b"hello").to_be_bytes());
    }
    // The canonical empty zlib stream.
    assert_eq!(
        zcompress(b"", Z_DEFAULT_COMPRESSION),
        [0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]
    );
}

#[test]
fn compress_dest_too_small_is_buf_error() {
    let data = lcg(1000, 3);
    let mut dest = [0u8; 10];
    let (ret, _) = compress2(&mut dest, &data, 6);
    assert_eq!(ret, Z_BUF_ERROR);
}

#[test]
fn uncompress_dest_too_small_is_buf_error() {
    let data = text(5000);
    let c = zcompress(&data, 6);
    let (ret, out, _) = uncompress2(&c, 100);
    assert_eq!(ret, Z_BUF_ERROR);
    assert_eq!(out, data[..100]);
}

#[test]
fn truncated_input_is_data_error() {
    let data = text(5000);
    let c = zcompress(&data, 6);
    for cut in [1, 2, c.len() / 2, c.len() - 1] {
        let (ret, _, _) = uncompress2(&c[..cut], data.len() + 10);
        assert_eq!(ret, Z_DATA_ERROR, "cut at {cut}");
    }
}

#[test]
fn corrupted_input_is_rejected() {
    let data = lcg(5000, 9);
    let c = zcompress(&data, 6);
    // bad header check bits
    let mut bad = c.clone();
    bad[1] ^= 0x01;
    assert_eq!(uncompress2(&bad, data.len()).0, Z_DATA_ERROR);
    // wrong Adler-32 trailer
    let mut bad = c.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert_eq!(uncompress2(&bad, data.len()).0, Z_DATA_ERROR);
    // garbage
    assert_ne!(uncompress2(&[0xFFu8; 64], 1000).0, Z_OK);
}

#[test]
fn invalid_parameters_are_stream_errors() {
    assert_eq!(
        Deflater::new(10, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY).err(),
        Some(Z_STREAM_ERROR)
    );
    assert_eq!(
        Deflater::new(6, Z_DEFLATED, MAX_WBITS, 0, Z_DEFAULT_STRATEGY).err(),
        Some(Z_STREAM_ERROR)
    );
    assert_eq!(Inflater::new(7).err(), Some(Z_STREAM_ERROR));
    assert_eq!(Inflater::new(-16).err(), Some(Z_STREAM_ERROR));
    // gzip (+16) with a 7-bit window is still out of range
    assert_eq!(Inflater::new(7 + 16).err(), Some(Z_STREAM_ERROR));
    // windowBits 0 (+16: gzip) means "use the size in the header" and is valid
    assert!(Inflater::new(16).is_ok());
}

#[test]
fn streaming_small_buffers_roundtrip() {
    let data = text(40_000);
    let mut mixed = data.clone();
    mixed.extend(lcg(20_000, 5));
    for (step, out_step) in [(1, 1), (7, 13), (1000, 64), (1 << 20, 1 << 20)] {
        let c = deflate_stream(&mixed, 6, MAX_WBITS, step, out_step);
        assert_eq!(zuncompress(&c, mixed.len()), mixed);
        assert_eq!(inflate_stream(&c, MAX_WBITS, step, out_step), mixed);
    }
}

#[test]
fn raw_deflate_roundtrip() {
    let data = text(20_000);
    let c = deflate_stream(&data, 9, -MAX_WBITS, 4096, 4096);
    // raw deflate has no zlib header: not 0x78
    assert_ne!(c[0], 0x78);
    assert_eq!(inflate_stream(&c, -MAX_WBITS, 4096, 4096), data);
}

#[test]
fn gzip_wrapper_roundtrip_with_header() {
    let data = text(10_000);
    let mut d = Deflater::new(
        6,
        Z_DEFLATED,
        MAX_WBITS + 16,
        DEF_MEM_LEVEL,
        Z_DEFAULT_STRATEGY,
    )
    .unwrap();
    let head = GzHeader {
        time: 1_700_000_000,
        os: 3,
        name: Some(b"hello.txt".to_vec()),
        ..Default::default()
    };
    assert_eq!(d.set_header(head), Z_OK);
    let mut out = vec![0u8; 20_000];
    let (ret, used, produced) = d.deflate(&data, &mut out, Z_FINISH);
    assert_eq!(ret, Z_STREAM_END);
    assert_eq!(used, data.len());
    out.truncate(produced);

    // RFC 1952: magic, CM=8, FNAME flag, MTIME little-endian, trailer CRC-32 + ISIZE.
    assert_eq!(out[..3], [0x1f, 0x8b, 0x08]);
    assert_ne!(out[3] & 0x08, 0);
    assert_eq!(out[4..8], 1_700_000_000u32.to_le_bytes());
    assert_eq!(out[9], 3);
    let n = out.len();
    assert_eq!(out[n - 8..n - 4], crc32(0, &data).to_le_bytes());
    assert_eq!(out[n - 4..], (data.len() as u32).to_le_bytes());

    // Inflate with gzip decoding and header capture.
    let mut inf = Inflater::new(MAX_WBITS + 16).unwrap();
    let want = GzHeader {
        name: Some(Vec::new()),
        name_max: 64,
        ..Default::default()
    };
    assert_eq!(inf.get_header(want), Z_OK);
    let mut back = vec![0u8; data.len() + 10];
    let (ret, used, produced) = inf.inflate(&out, &mut back, Z_FINISH);
    assert_eq!(ret, Z_STREAM_END);
    assert_eq!(used, out.len());
    assert_eq!(&back[..produced], &data[..]);
    let h = inf.header().unwrap();
    assert_eq!(h.done, 1);
    assert_eq!(h.time, 1_700_000_000);
    assert_eq!(h.os, 3);
    assert!(h.name.as_ref().unwrap().starts_with(b"hello.txt"));

    // auto-detect (windowBits + 32) also accepts gzip
    assert_eq!(inflate_stream(&out, MAX_WBITS + 32, 100, 100), data);
}

#[test]
fn sync_flush_makes_prefix_decodable() {
    let a = text(3000);
    let b = lcg(3000, 11);
    let mut d = Deflater::new(6, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY).unwrap();
    let mut buf = vec![0u8; 10_000];
    let (ret, used, n1) = d.deflate(&a, &mut buf, Z_SYNC_FLUSH);
    assert_eq!((ret, used), (Z_OK, a.len()));
    // A sync flush ends with an empty stored block: 00 00 ff ff.
    assert_eq!(buf[n1 - 4..n1], [0x00, 0x00, 0xff, 0xff]);
    let first = buf[..n1].to_vec();

    // Everything flushed so far inflates to exactly `a`.
    let mut inf = Inflater::new(MAX_WBITS).unwrap();
    let mut out = vec![0u8; 10_000];
    let (ret, _, produced) = inf.inflate(&first, &mut out, Z_SYNC_FLUSH);
    assert_eq!(ret, Z_OK);
    assert_eq!(&out[..produced], &a[..]);

    let (ret, _, n2) = d.deflate(&b, &mut buf, Z_FINISH);
    assert_eq!(ret, Z_STREAM_END);
    let mut all = first;
    all.extend_from_slice(&buf[..n2]);
    let mut ab = a.clone();
    ab.extend_from_slice(&b);
    assert_eq!(zuncompress(&all, ab.len()), ab);
}

#[test]
fn preset_dictionary_roundtrip() {
    let dict = b"common prefix shared by many small records: ";
    let data = b"common prefix shared by many small records: record #1".to_vec();
    let mut d = Deflater::new(9, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY).unwrap();
    assert_eq!(d.set_dictionary(dict), Z_OK);
    let mut c = vec![0u8; 1000];
    let (ret, _, n) = d.deflate(&data, &mut c, Z_FINISH);
    assert_eq!(ret, Z_STREAM_END);
    c.truncate(n);
    // FDICT flag set, DICTID = Adler-32 of the dictionary (RFC 1950).
    assert_ne!(c[1] & 0x20, 0);
    assert_eq!(c[2..6], adler32(1, dict).to_be_bytes());

    let mut inf = Inflater::new(MAX_WBITS).unwrap();
    let mut out = vec![0u8; 1000];
    let (ret, used, _) = inf.inflate(&c, &mut out, Z_NO_FLUSH);
    assert_eq!(ret, Z_NEED_DICT);
    // the wrong dictionary is refused
    assert_eq!(inf.set_dictionary(b"wrong"), Z_DATA_ERROR);
    assert_eq!(inf.set_dictionary(dict), Z_OK);
    let (ret, _, produced) = inf.inflate(&c[used..], &mut out, Z_NO_FLUSH);
    assert_eq!(ret, Z_STREAM_END);
    assert_eq!(&out[..produced], &data[..]);
}

#[test]
fn strategies_roundtrip() {
    let mut data = text(20_000);
    data.extend(vec![7u8; 5000]);
    data.extend(lcg(5000, 2));
    for strategy in [
        Z_DEFAULT_STRATEGY,
        Z_FILTERED,
        Z_HUFFMAN_ONLY,
        Z_RLE,
        Z_FIXED,
    ] {
        let mut d = Deflater::new(6, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, strategy).unwrap();
        let mut c = vec![0u8; d.bound(data.len() as u64) as usize];
        let (ret, _, n) = d.deflate(&data, &mut c, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END, "strategy {strategy}");
        c.truncate(n);
        assert_eq!(zuncompress(&c, data.len()), data, "strategy {strategy}");
    }
}

#[test]
fn params_change_mid_stream() {
    let a = text(30_000);
    let b = lcg(30_000, 4);
    let mut d = Deflater::new(1, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 100_000];
    let (ret, used, n) = d.deflate(&a, &mut buf, Z_NO_FLUSH);
    assert_eq!((ret, used), (Z_OK, a.len()));
    out.extend_from_slice(&buf[..n]);
    // switch to level 9; params flushes what it has into `buf`
    let (ret, _, n) = d.params(9, Z_DEFAULT_STRATEGY, &[], &mut buf);
    assert_eq!(ret, Z_OK);
    out.extend_from_slice(&buf[..n]);
    let (ret, _, n) = d.deflate(&b, &mut buf, Z_FINISH);
    assert_eq!(ret, Z_STREAM_END);
    out.extend_from_slice(&buf[..n]);
    let mut ab = a;
    ab.extend_from_slice(&b);
    assert_eq!(zuncompress(&out, ab.len()), ab);
}

#[test]
fn reset_reuses_streams() {
    let data = text(5000);
    let mut d = Deflater::new(6, Z_DEFLATED, MAX_WBITS, DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY).unwrap();
    let mut inf = Inflater::new(MAX_WBITS).unwrap();
    for _ in 0..3 {
        let mut c = vec![0u8; 10_000];
        let (ret, _, n) = d.deflate(&data, &mut c, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END);
        let mut out = vec![0u8; data.len()];
        let (ret, _, m) = inf.inflate(&c[..n], &mut out, Z_FINISH);
        assert_eq!((ret, m), (Z_STREAM_END, data.len()));
        assert_eq!(out, data);
        assert_eq!(d.reset(), Z_OK);
        assert_eq!(inf.reset(), Z_OK);
    }
}
