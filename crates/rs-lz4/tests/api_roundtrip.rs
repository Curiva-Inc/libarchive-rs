//! Oracle-free API tests for rs-lz4: block, HC, frame and legacy-frame round trips, blocks hand-built from the
//! LZ4 block format specification, frame layout facts from the LZ4 frame format specification, the XXH32 value
//! of the empty input, and the errors for truncated, corrupted and too-small-buffer cases.

use rs_lz4::block::{compress_default, compress_fast};
use rs_lz4::decode::{decompress_safe, decompress_safe_partial};
use rs_lz4::frame::{
    self, compress_frame, compress_frame_bound, decompress_all, Cctx, Dctx, Error, Preferences,
    BLOCK_INDEPENDENT, MAX_256KB, MAX_4MB, MAX_64KB,
};
use rs_lz4::hc::{compress_hc, CLEVEL_MAX, CLEVEL_MIN};
use rs_lz4::xxh32::{xxh32, Xxh32State};
use rs_lz4::{compress_bound, legacy};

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
    b"LZ4 favours speed: literals, offsets and match lengths. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn block_roundtrip(data: &[u8], compressed: &[u8]) {
    let mut out = vec![0u8; data.len()];
    let n = decompress_safe(compressed, &mut out);
    assert_eq!(n, data.len() as i32);
    assert_eq!(out, data);
}

fn frame_encode(data: &[u8], prefs: Option<&Preferences>) -> Vec<u8> {
    let mut dst = vec![0u8; compress_frame_bound(data.len(), prefs)];
    let n = compress_frame(&mut dst, data, prefs).expect("compress_frame");
    dst.truncate(n);
    dst
}

fn prefs(
    level: i32,
    block_size_id: u32,
    independent: bool,
    content_checksum: bool,
    block_checksum: bool,
) -> Preferences {
    let mut p = Preferences::init();
    p.compression_level = level;
    p.frame_info.block_size_id = block_size_id;
    if independent {
        p.frame_info.block_mode = BLOCK_INDEPENDENT;
    }
    p.frame_info.content_checksum_flag = content_checksum as u32;
    p.frame_info.block_checksum_flag = block_checksum as u32;
    p
}

#[test]
fn xxh32_empty_and_streaming() {
    assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
    let data = lcg(1000, 1);
    for seed in [0, 1, 0x9E37_79B1] {
        let want = xxh32(&data, seed);
        let mut s = Xxh32State::new(seed);
        for c in data.chunks(7) {
            s.update(c);
        }
        assert_eq!(s.digest(), want);
    }
    assert_ne!(xxh32(&data, 0), xxh32(&data, 1));
}

#[test]
fn compress_bound_formula() {
    assert_eq!(compress_bound(0), 16);
    assert_eq!(compress_bound(255), 255 + 1 + 16);
    assert_eq!(compress_bound(-1), 0);
    assert_eq!(compress_bound(rs_lz4::MAX_INPUT_SIZE + 1), 0);
}

#[test]
fn decode_hand_built_blocks() {
    // only literals: token 0x50 = 5 literals, no match
    let mut out = [0u8; 16];
    assert_eq!(decompress_safe(b"\x50hello", &mut out), 5);
    assert_eq!(&out[..5], b"hello");
    // 3 literals + match (offset 3, length 4+5 = 9), then 5 trailing literals
    let block = b"\x35abc\x03\x00\x50hello";
    let mut out = [0u8; 32];
    assert_eq!(decompress_safe(block, &mut out), 17);
    assert_eq!(&out[..17], b"abcabcabcabchello");
    // the empty block is a single zero token
    assert_eq!(decompress_safe(&[0x00], &mut out), 0);
    // literal length extension: 15 + 5 = 20 literals
    let mut ext = vec![0xF0, 5];
    ext.extend_from_slice(b"abcdefghijklmnopqrst");
    assert_eq!(decompress_safe(&ext, &mut out), 20);
    assert_eq!(&out[..20], b"abcdefghijklmnopqrst");
}

#[test]
fn block_rejects_bad_offsets_and_short_buffers() {
    let mut out = [0u8; 32];
    // (offset 0 is invalid per the format spec, but the 1.9.4 reference decoder does not check it, so neither
    // does the port: not asserted here)
    // offset reaching before the start of the output
    assert!(decompress_safe(b"\x35abc\x09\x00\x50hello", &mut out) < 0);
    // output buffer too small
    assert!(decompress_safe(b"\x35abc\x03\x00\x50hello", &mut out[..10]) < 0);
    // literals running past the end of the input
    assert!(decompress_safe(b"\x50hel", &mut out) < 0);
}

#[test]
fn block_roundtrip_fast_and_default() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![1],
        vec![0u8; 100_000],
        text(80_000),
        lcg(70_000, 2),
    ];
    for data in &inputs {
        let mut c = vec![0u8; compress_bound(data.len() as i32) as usize];
        let n = compress_default(data, &mut c);
        assert!(n > 0, "len {}", data.len());
        block_roundtrip(data, &c[..n as usize]);
        for accel in [1, 8, 100, 65537] {
            let n = compress_fast(data, &mut c, accel);
            assert!(n > 0);
            block_roundtrip(data, &c[..n as usize]);
        }
    }
}

#[test]
fn block_roundtrip_hc_levels() {
    let mut data = text(60_000);
    data.extend(lcg(20_000, 3));
    let mut c = vec![0u8; compress_bound(data.len() as i32) as usize];
    let fast = compress_default(&data, &mut c);
    for level in CLEVEL_MIN..=CLEVEL_MAX {
        let n = compress_hc(&data, &mut c, level);
        assert!(n > 0, "level {level}");
        assert!(
            n <= fast,
            "HC level {level} ({n}) not smaller than fast ({fast})"
        );
        block_roundtrip(&data, &c[..n as usize]);
    }
}

#[test]
fn block_compress_into_small_buffer_fails() {
    let data = lcg(10_000, 4);
    let mut tiny = [0u8; 100];
    assert_eq!(compress_default(&data, &mut tiny), 0);
    assert_eq!(compress_hc(&data, &mut tiny, 9), 0);
}

#[test]
fn block_partial_decode_returns_prefix() {
    let data = text(10_000);
    let mut c = vec![0u8; compress_bound(data.len() as i32) as usize];
    let n = compress_default(&data, &mut c) as usize;
    let mut out = vec![0u8; data.len()];
    let got = decompress_safe_partial(&c[..n], &mut out, 1234);
    assert!(got >= 1234 || got == data.len() as i32, "got {got}");
    let got = got as usize;
    assert_eq!(out[..got.min(1234)], data[..got.min(1234)]);
}

#[test]
fn truncated_block_never_yields_the_original() {
    let data = text(20_000);
    let mut c = vec![0u8; compress_bound(data.len() as i32) as usize];
    let n = compress_default(&data, &mut c) as usize;
    for cut in [1, n / 3, n / 2, n - 1] {
        let mut out = vec![0u8; data.len()];
        let r = decompress_safe(&c[..cut], &mut out);
        assert!(r < 0 || out[..r as usize] != data[..], "cut {cut}: {r}");
    }
}

#[test]
fn frame_layout_follows_spec() {
    let data = text(1000);
    let f = frame_encode(&data, Some(&prefs(0, MAX_64KB, false, true, false)));
    // magic, FLG version 01, BD block-size id in bits 6..4
    assert_eq!(f[..4], [0x04, 0x22, 0x4D, 0x18]);
    assert_eq!(f[4] >> 6, 0b01);
    assert_ne!(f[4] & 0x04, 0, "content checksum flag");
    assert_eq!((f[5] >> 4) & 0x7, 4);
    // ... EndMark (0u32) then the content checksum = XXH32(data, 0)
    let n = f.len();
    assert_eq!(f[n - 8..n - 4], [0, 0, 0, 0]);
    assert_eq!(f[n - 4..], xxh32(&data, 0).to_le_bytes());
    // header size: 7 bytes without content size / dict id
    assert_eq!(frame::header_size(&f), Ok(7));
}

#[test]
fn frame_roundtrip_options() {
    let mut data = text(300_000);
    data.extend(lcg(100_000, 5));
    let empty: Vec<u8> = Vec::new();
    for (level, bsid, indep, cck, bck) in [
        (0, MAX_64KB, false, false, false),
        (1, MAX_256KB, true, true, false),
        (9, MAX_64KB, false, true, true),
        (12, MAX_4MB, true, false, true),
        (-5, MAX_64KB, true, false, false),
    ] {
        let p = prefs(level, bsid, indep, cck, bck);
        for d in [&data, &empty] {
            let f = frame_encode(d, Some(&p));
            assert_eq!(
                decompress_all(&f, d.len()).unwrap(),
                *d,
                "level {level} bsid {bsid}"
            );
        }
    }
    // default preferences
    let f = frame_encode(&data, None);
    assert_eq!(decompress_all(&f, data.len()).unwrap(), data);
}

#[test]
fn frame_content_size_is_recorded() {
    let data = text(5000);
    let mut p = Preferences::init();
    p.frame_info.content_size = data.len() as u64;
    let f = frame_encode(&data, Some(&p));
    assert_ne!(f[4] & 0x08, 0, "content size flag");
    assert_eq!(f[6..14], (data.len() as u64).to_le_bytes());
    let mut d = Dctx::new(frame::VERSION);
    let (_, hint, info) = d.get_frame_info(&f);
    assert!(hint.is_ok());
    assert_eq!(info.unwrap().content_size, data.len() as u64);
}

#[test]
fn frame_streaming_compress_and_decompress() {
    let mut data = text(200_000);
    data.extend(lcg(50_000, 6));
    for (step, out_step) in [(1, 1), (100, 17), (70_000, 4096)] {
        let p = prefs(3, MAX_64KB, false, true, true);
        let mut c = Cctx::new(frame::VERSION);
        let mut buf = vec![0u8; frame::compress_bound(step, Some(&p)).max(frame::HEADER_SIZE_MAX)];
        let mut f = Vec::new();
        let n = c.compress_begin(&mut buf, Some(&p)).unwrap();
        f.extend_from_slice(&buf[..n]);
        for chunk in data.chunks(step) {
            let n = c.compress_update(&mut buf, chunk, None).unwrap();
            f.extend_from_slice(&buf[..n]);
        }
        let mut end = vec![0u8; frame::compress_bound(0, Some(&p))];
        let n = c.compress_end(&mut end, None).unwrap();
        f.extend_from_slice(&end[..n]);
        assert_eq!(decompress_all(&f, data.len()).unwrap(), data, "step {step}");

        // decode in small pieces
        let mut d = Dctx::new(frame::VERSION);
        let mut out = Vec::new();
        let mut ob = vec![0u8; out_step];
        let mut pos = 0;
        loop {
            let end = (pos + step).min(f.len());
            let r = d.decompress(&mut ob, &f[pos..end], None);
            pos += r.src_consumed;
            out.extend_from_slice(&ob[..r.dst_written]);
            if r.hint.unwrap() == 0 {
                break;
            }
            assert!(
                r.src_consumed > 0 || r.dst_written > 0 || pos < f.len(),
                "no progress"
            );
        }
        assert_eq!(pos, f.len());
        assert_eq!(out, data, "decode step {step} out {out_step}");
    }
}

#[test]
fn frame_errors() {
    let data = text(50_000);
    let f = frame_encode(&data, Some(&prefs(0, MAX_64KB, false, true, true)));
    // bad magic
    let mut bad = f.clone();
    bad[0] ^= 0xFF;
    assert_eq!(
        decompress_all(&bad, data.len()),
        Err(Error::FrameTypeUnknown)
    );
    // bad header checksum
    let mut bad = f.clone();
    bad[6] ^= 0xFF;
    assert_eq!(
        decompress_all(&bad, data.len()),
        Err(Error::HeaderChecksumInvalid)
    );
    // wrong content checksum
    let mut bad = f.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert_eq!(
        decompress_all(&bad, data.len()),
        Err(Error::ContentChecksumInvalid)
    );
    // flipped payload byte: block checksum catches it
    let mut bad = f.clone();
    bad[20] ^= 0x01;
    assert!(decompress_all(&bad, data.len()).is_err());
    // truncated
    for cut in [3, 6, f.len() / 2, f.len() - 1] {
        assert!(decompress_all(&f[..cut], data.len()).is_err(), "cut {cut}");
    }
    // destination too small for one-shot frame compression
    let mut tiny = [0u8; 10];
    assert!(compress_frame(&mut tiny, &data, None).is_err());
}

fn concatenated_with_skippable() -> Vec<u8> {
    let mut all = frame_encode(b"first ", None);
    // skippable frame: magic 0x184D2A5X, LE size, payload
    all.extend_from_slice(&0x184D_2A5Fu32.to_le_bytes());
    all.extend_from_slice(&3u32.to_le_bytes());
    all.extend_from_slice(b"xyz");
    all.extend(frame_encode(b"second", None));
    all
}

#[test]
fn dctx_decodes_concatenated_and_skippable_frames() {
    // LZ4F_decompress returns 0 at the end of each frame; calling on continues with the next one.
    let all = concatenated_with_skippable();
    let mut d = Dctx::new(frame::VERSION);
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    let mut pos = 0;
    while pos < all.len() {
        let r = d.decompress(&mut buf, &all[pos..], None);
        r.hint.unwrap();
        assert!(
            r.src_consumed > 0 || r.dst_written > 0,
            "no progress at {pos}"
        );
        pos += r.src_consumed;
        out.extend_from_slice(&buf[..r.dst_written]);
    }
    assert_eq!(out, b"first second");
}

#[test]
fn decompress_all_decodes_concatenated_frames() {
    let mut two = frame_encode(b"first ", None);
    two.extend(frame_encode(b"second", None));
    assert_eq!(decompress_all(&two, 100).unwrap(), b"first second");
    assert_eq!(
        decompress_all(&concatenated_with_skippable(), 100).unwrap(),
        b"first second"
    );
    // Fixed in 0.1.2: before, decoding stopped after the first frame.
    let mut garbage = frame_encode(b"first ", None);
    garbage.extend_from_slice(b"not a frame");
    assert!(decompress_all(&garbage, 100).is_err(), "bytes after the last frame are an error");
    let mut truncated = frame_encode(b"first ", None);
    let second = frame_encode(b"second", None);
    truncated.extend_from_slice(&second[..second.len() - 2]);
    assert!(decompress_all(&truncated, 100).is_err(), "a truncated second frame is an error");
}

#[test]
fn legacy_frame_roundtrip() {
    let data = text(100_000);
    for level in [1, 9] {
        let c = legacy::compress(&data, level);
        assert_eq!(c[..4], [0x02, 0x21, 0x4C, 0x18]);
        let (out, used) = legacy::decompress_stream(&c).unwrap().unwrap();
        assert_eq!(used, c.len());
        assert_eq!(out, data);
    }
    assert_eq!(legacy::compress(&[], 1), [0x02, 0x21, 0x4C, 0x18]);
    assert!(legacy::decompress_stream(b"not lz4").is_none());
    let c = legacy::compress(&data, 1);
    assert!(legacy::decompress_stream(&c[..c.len() - 3])
        .unwrap()
        .is_err());
}
