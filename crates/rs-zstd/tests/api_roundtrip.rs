//! Oracle-free API tests for rs-zstd: one-shot, parameterised and streaming round trips, frames hand-built from
//! RFC 8878 (raw, RLE and skippable), frame-header queries, and the errors for truncated, corrupted and
//! too-small-buffer cases.

use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::common::consts::{ZSTD_CONTENTSIZE_UNKNOWN, ZSTD_MAGICNUMBER};
use rs_zstd::common::error::ErrorCode;
use rs_zstd::dec::ctx::DCtx;
use rs_zstd::dec::frame::{
    decompress, find_frame_compressed_size, get_frame_content_size, is_frame, is_skippable_frame,
    read_skippable_frame,
};
use rs_zstd::enc::ctx::{compress, compress_bound, CCtx, EndOp};
use rs_zstd::enc::params::{
    C_CHECKSUM_FLAG, C_COMPRESSION_LEVEL, C_CONTENT_SIZE_FLAG, ZSTD_MAX_CLEVEL,
};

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
    b"Zstandard frames hold blocks of literals and sequences. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn zc(data: &[u8], level: i32) -> Vec<u8> {
    let mut dst = vec![0u8; compress_bound(data.len())];
    let n = compress(&mut dst, data, level).expect("compress");
    dst.truncate(n);
    dst
}

fn zd(data: &[u8], cap: usize) -> Result<Vec<u8>, ErrorCode> {
    let mut dst = vec![0u8; cap];
    let n = decompress(&mut dst, data)?;
    dst.truncate(n);
    Ok(dst)
}

fn stream_compress(c: &mut CCtx, data: &[u8], step: usize, out_step: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let last = end == data.len();
        let mut inp = InBuffer::new(&data[pos..end]);
        let mut ob = OutBuffer::new(&mut buf);
        let op = if last { EndOp::End } else { EndOp::Continue };
        let remaining = c
            .compress_stream2(&mut ob, &mut inp, op)
            .expect("compress_stream2");
        let produced = ob.pos;
        pos += inp.pos;
        out.extend_from_slice(&buf[..produced]);
        if last && pos == data.len() && remaining == 0 {
            return out;
        }
    }
}

fn stream_decompress(data: &[u8], step: usize, out_step: usize) -> Result<Vec<u8>, ErrorCode> {
    let mut d = DCtx::new();
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let mut inp = InBuffer::new(&data[pos..end]);
        let mut ob = OutBuffer::new(&mut buf);
        let hint = d.decompress_stream(&mut ob, &mut inp)?;
        let produced = ob.pos;
        pos += inp.pos;
        out.extend_from_slice(&buf[..produced]);
        if hint == 0 {
            return Ok(out);
        }
        if pos == data.len() && produced < out_step {
            // input exhausted with the frame unfinished
            return Err(ErrorCode::SrcSizeWrong);
        }
    }
}

#[test]
fn frame_starts_with_magic_number() {
    assert_eq!(ZSTD_MAGICNUMBER, 0xFD2F_B528);
    let c = zc(b"hello", 3);
    assert_eq!(c[..4], [0x28, 0xB5, 0x2F, 0xFD]);
    assert!(is_frame(&c));
    assert!(!is_skippable_frame(&c));
    assert!(!is_frame(b"hello world"));
}

#[test]
fn one_shot_roundtrip_levels_and_sizes() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![7],
        vec![0u8; 300_000],
        text(150_000),
        lcg(100_000, 1),
    ];
    for data in &inputs {
        for level in [-5, -1, 1, 3, 9, 19] {
            let c = zc(data, level);
            assert!(c.len() <= compress_bound(data.len()));
            assert_eq!(get_frame_content_size(&c), data.len() as u64);
            assert_eq!(find_frame_compressed_size(&c), Ok(c.len()));
            assert_eq!(
                zd(&c, data.len()).unwrap(),
                *data,
                "len {} level {level}",
                data.len()
            );
        }
    }
}

#[test]
fn max_level_roundtrip() {
    let data = text(50_000);
    let c = zc(&data, ZSTD_MAX_CLEVEL);
    assert_eq!(zd(&c, data.len()).unwrap(), data);
}

#[test]
fn redundant_input_compresses_well() {
    assert!(zc(&vec![0u8; 1_000_000], 3).len() < 200);
    assert!(zc(&text(200_000), 3).len() < 1_000);
    // incompressible input expands by at most the bound
    let r = lcg(100_000, 2);
    assert!(zc(&r, 3).len() <= compress_bound(r.len()));
}

#[test]
fn decoder_handles_raw_block_frame_from_rfc8878() {
    // magic, FHD = Single_Segment (FCS 1 byte), FCS = 5, block header: last=1, type=Raw, size=5
    let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x05];
    let bh: u32 = 1 | (5 << 3);
    f.extend_from_slice(&bh.to_le_bytes()[..3]);
    f.extend_from_slice(b"hello");
    assert_eq!(get_frame_content_size(&f), 5);
    assert_eq!(zd(&f, 5).unwrap(), b"hello");
}

#[test]
fn decoder_handles_rle_block_frame_from_rfc8878() {
    // FCS = 10, block header: last=1, type=RLE (1), size=10, then the single byte to repeat
    let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 10];
    let bh: u32 = 1 | (1 << 1) | (10 << 3);
    f.extend_from_slice(&bh.to_le_bytes()[..3]);
    f.push(b'z');
    assert_eq!(zd(&f, 10).unwrap(), b"zzzzzzzzzz");
}

#[test]
fn skippable_frames() {
    // magic 0x184D2A5? (here variant 3), 4-byte little-endian size, user data
    let mut s = 0x184D_2A53u32.to_le_bytes().to_vec();
    s.extend_from_slice(&4u32.to_le_bytes());
    s.extend_from_slice(b"meta");
    assert!(is_frame(&s));
    assert!(is_skippable_frame(&s));
    let mut buf = [0u8; 16];
    assert_eq!(read_skippable_frame(&mut buf, &s), Ok((4, 3)));
    assert_eq!(&buf[..4], b"meta");
    assert_eq!(find_frame_compressed_size(&s), Ok(12));

    // decompress() skips skippable frames between real ones
    let mut all = s.clone();
    all.extend(zc(b"payload", 3));
    all.extend_from_slice(&s);
    assert_eq!(zd(&all, 100).unwrap(), b"payload");
}

#[test]
fn concatenated_frames_decode_to_concatenation() {
    let mut all = zc(b"first ", 1);
    all.extend(zc(b"second ", 9));
    all.extend(zc(b"", 3));
    all.extend(zc(b"third", -1));
    assert_eq!(zd(&all, 100).unwrap(), b"first second third");
}

#[test]
fn checksum_flag_adds_and_verifies_xxh64() {
    let data = text(20_000);
    let mut c = CCtx::new();
    c.set_parameter(C_COMPRESSION_LEVEL, 5).unwrap();
    c.set_parameter(C_CHECKSUM_FLAG, 1).unwrap();
    let mut with = vec![0u8; compress_bound(data.len())];
    let n = c.compress2(&mut with, &data).unwrap();
    with.truncate(n);
    // FHD bit 2 = Content_Checksum_flag
    assert_ne!(with[4] & 0x04, 0);
    assert_eq!(zd(&with, data.len()).unwrap(), data);
    // a wrong checksum is detected
    let mut bad = with.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert_eq!(zd(&bad, data.len()), Err(ErrorCode::ChecksumWrong));

    let without = zc(&data, 5);
    assert_eq!(without[4] & 0x04, 0);
}

#[test]
fn content_size_flag_off_means_unknown() {
    let data = text(5_000);
    let mut c = CCtx::new();
    c.set_parameter(C_CONTENT_SIZE_FLAG, 0).unwrap();
    let mut out = vec![0u8; compress_bound(data.len())];
    let n = c.compress2(&mut out, &data).unwrap();
    out.truncate(n);
    assert_eq!(get_frame_content_size(&out), ZSTD_CONTENTSIZE_UNKNOWN);
    assert_eq!(zd(&out, data.len()).unwrap(), data);
}

#[test]
fn streaming_compress_and_decompress_small_buffers() {
    let mut data = text(100_000);
    data.extend(lcg(50_000, 3));
    for (step, out_step) in [(1, 1), (100, 7), (5000, 333), (1 << 20, 1 << 20)] {
        let mut c = CCtx::new();
        c.set_parameter(C_COMPRESSION_LEVEL, 3).unwrap();
        c.set_parameter(C_CHECKSUM_FLAG, 1).unwrap();
        let z = stream_compress(&mut c, &data, step, out_step);
        assert_eq!(zd(&z, data.len()).unwrap(), data, "step {step}");
        assert_eq!(
            stream_decompress(&z, step, out_step).unwrap(),
            data,
            "step {step} out {out_step}"
        );
    }
}

#[test]
fn flush_makes_prefix_decodable() {
    let a = text(10_000);
    let b = lcg(10_000, 5);
    let mut c = CCtx::new();
    let mut buf = vec![0u8; 100_000];
    let mut ob = OutBuffer::new(&mut buf);
    let mut ia = InBuffer::new(&a);
    let left = c.compress_stream2(&mut ob, &mut ia, EndOp::Flush).unwrap();
    assert_eq!(left, 0);
    assert_eq!(ia.pos, a.len());
    let flushed = ob.pos;
    let mut ib = InBuffer::new(&b);
    let left = c.compress_stream2(&mut ob, &mut ib, EndOp::End).unwrap();
    assert_eq!(left, 0);
    let total = ob.pos;

    // the streaming decoder yields all of `a` from the flushed prefix alone
    let mut d = DCtx::new();
    let mut out = vec![0u8; 50_000];
    let mut ob2 = OutBuffer::new(&mut out);
    let mut inp = InBuffer::new(&buf[..flushed]);
    d.decompress_stream(&mut ob2, &mut inp).unwrap();
    assert_eq!(ob2.pos, a.len());
    assert_eq!(&out[..a.len()], &a[..]);

    let mut ab = a.clone();
    ab.extend_from_slice(&b);
    assert_eq!(zd(&buf[..total], ab.len()).unwrap(), ab);
}

#[test]
fn dictionary_roundtrip() {
    let dict =
        b"{\"type\":\"event\",\"user\":\"\",\"action\":\"click\",\"target\":\"button\"}".repeat(4);
    let data =
        b"{\"type\":\"event\",\"user\":\"alice\",\"action\":\"click\",\"target\":\"button\"}"
            .to_vec();
    let mut c = CCtx::new();
    let mut out = vec![0u8; compress_bound(data.len()) + 64];
    let n = c.compress_using_dict(&mut out, &data, &dict, 3).unwrap();
    let with_dict = n;
    let without = zc(&data, 3).len();
    assert!(with_dict < without, "dict {with_dict} vs plain {without}");

    let mut d = DCtx::new();
    let mut back = vec![0u8; data.len()];
    let m = d
        .decompress_using_dict(&mut back, &out[..n], &dict)
        .unwrap();
    assert_eq!(&back[..m], &data[..]);
    // without the dictionary the frame does not decode to the data
    let mut d = DCtx::new();
    let r = d.decompress_dctx(&mut back, &out[..n]);
    assert!(r.is_err() || back[..r.unwrap()] != data[..]);
}

#[test]
fn truncated_frames_are_rejected() {
    let data = text(30_000);
    let c = zc(&data, 3);
    // (an empty input is zero frames, which ZSTD_decompress accepts as 0 bytes)
    assert_eq!(zd(&[], 10), Ok(Vec::new()));
    for cut in [3, 5, c.len() / 2, c.len() - 1] {
        assert!(zd(&c[..cut], data.len()).is_err(), "cut {cut}");
        assert!(
            stream_decompress(&c[..cut], 1 << 20, 1 << 20).is_err(),
            "stream cut {cut}"
        );
    }
}

#[test]
fn corrupted_frames_are_rejected() {
    let data = text(30_000);
    let c = zc(&data, 3);
    let mut bad = c.clone();
    bad[0] ^= 0xFF;
    assert_eq!(zd(&bad, data.len()), Err(ErrorCode::PrefixUnknown));
    // reserved bit 3 of the frame header descriptor must be zero
    let mut bad = c.clone();
    bad[4] |= 0x08;
    assert!(zd(&bad, data.len()).is_err());
    // flips in the payload of a checksummed frame: always an error, never a panic
    let mut cc = CCtx::new();
    cc.set_parameter(C_CHECKSUM_FLAG, 1).unwrap();
    let mut z = vec![0u8; compress_bound(data.len())];
    let n = cc.compress2(&mut z, &data).unwrap();
    z.truncate(n);
    for i in (6..z.len()).step_by(5) {
        let mut bad = z.clone();
        bad[i] ^= 0x41;
        assert!(zd(&bad, data.len() + 100).is_err(), "flip at {i} accepted");
    }
}

#[test]
fn destination_too_small() {
    let data = text(10_000);
    let c = zc(&data, 3);
    assert_eq!(zd(&c, data.len() - 1), Err(ErrorCode::DstSizeTooSmall));
    let mut tiny = [0u8; 8];
    assert_eq!(
        compress(&mut tiny, &lcg(1000, 9), 3),
        Err(ErrorCode::DstSizeTooSmall)
    );
}

#[test]
fn bad_parameters_are_rejected() {
    let mut c = CCtx::new();
    assert!(c.set_parameter(9999, 1).is_err());
    assert!(c.set_parameter(C_CHECKSUM_FLAG, 1).is_ok());
}

#[test]
fn cctx_and_dctx_are_reusable() {
    let mut c = CCtx::new();
    let mut d = DCtx::new();
    for i in 0..4u64 {
        let data = lcg(10_000 + i as usize * 1000, i);
        let mut z = vec![0u8; compress_bound(data.len())];
        let n = c.compress_level(&mut z, &data, 1 + i as i32).unwrap();
        let mut back = vec![0u8; data.len()];
        assert_eq!(d.decompress_dctx(&mut back, &z[..n]), Ok(data.len()));
        assert_eq!(back, data);
    }
}
