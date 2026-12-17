//! Oracle-free API tests for rs-lzma: .xz / .lzma / raw round trips through the buffer and streaming entry points,
//! filter chains (delta, BCJ), the .xz and .lzma container facts from their specifications, the standard CRC-32 /
//! CRC-64 / SHA-256 check values, and the error codes for truncated, corrupted and over-limit input.

use rs_lzma::common::crc32::lzma_crc32;
use rs_lzma::common::crc64::lzma_crc64;
use rs_lzma::common::presets::lzma_lzma_preset;
use rs_lzma::common::sha256::Sha256;
use rs_lzma::common::stream::Stream;
use rs_lzma::common::*;
use rs_lzma::dec::{lzma_raw_buffer_decode, lzma_stream_buffer_decode};
use rs_lzma::enc::api::{
    lzma_easy_buffer_encode, lzma_raw_buffer_encode, lzma_stream_buffer_bound,
    lzma_stream_buffer_encode,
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
    b"LZMA2 in an .xz container, with a check. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn preset(p: u32) -> LzmaOptions {
    let mut o = LzmaOptions::default();
    assert!(!lzma_lzma_preset(&mut o, p), "preset {p}");
    o
}

fn lzma2(p: u32) -> Filter {
    Filter {
        id: LZMA_FILTER_LZMA2,
        options: FilterOptions::Lzma(preset(p)),
    }
}

fn xz_encode(data: &[u8], p: u32, check: Check) -> Vec<u8> {
    let mut out = vec![0u8; lzma_stream_buffer_bound(data.len())];
    let mut pos = 0;
    assert_eq!(
        lzma_easy_buffer_encode(p, check, data, &mut out, &mut pos),
        Ret::Ok
    );
    out.truncate(pos);
    out
}

fn xz_decode(data: &[u8], cap: usize) -> Result<Vec<u8>, Ret> {
    let mut memlimit = u64::MAX;
    let mut out = vec![0u8; cap];
    let (mut ip, mut op) = (0, 0);
    match lzma_stream_buffer_decode(&mut memlimit, 0, data, &mut ip, &mut out, &mut op) {
        Ret::Ok => {
            assert_eq!(ip, data.len());
            out.truncate(op);
            Ok(out)
        }
        e => Err(e),
    }
}

/// Run `s` over `data` with `step`-byte input and `out_step`-byte output pieces until StreamEnd.
fn pump(s: &mut Stream, data: &[u8], step: usize, out_step: usize) -> Result<Vec<u8>, Ret> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; out_step];
    let mut pos = 0;
    loop {
        let end = (pos + step).min(data.len());
        let action = if end == data.len() {
            Action::Finish
        } else {
            Action::Run
        };
        let (ret, used, produced) = s.code(action, &data[pos..end], &mut buf);
        pos += used;
        out.extend_from_slice(&buf[..produced]);
        match ret {
            Ret::StreamEnd => return Ok(out),
            Ret::Ok => {}
            e => return Err(e),
        }
    }
}

#[test]
fn check_values_of_123456789() {
    assert_eq!(lzma_crc32(b"123456789", 0), 0xCBF4_3926);
    assert_eq!(lzma_crc64(b"123456789", 0), 0x995D_C9BB_DF19_39FA);
    // incremental
    assert_eq!(lzma_crc32(b"6789", lzma_crc32(b"12345", 0)), 0xCBF4_3926);
    assert_eq!(
        lzma_crc64(b"6789", lzma_crc64(b"12345", 0)),
        0x995D_C9BB_DF19_39FA
    );
    let mut h = Sha256::new();
    h.update(b"ab");
    h.update(b"c");
    let d: String = h.finish().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        d,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn xz_container_magics() {
    let c = xz_encode(b"hello", 6, Check::CRC64);
    // stream header magic + flags (check id), footer magic "YZ"
    assert_eq!(c[..6], [0xFD, b'7', b'z', b'X', b'Z', 0x00]);
    assert_eq!(c[6..8], [0x00, 0x04]);
    assert_eq!(c[c.len() - 2..], *b"YZ");
    // the stream flags are repeated in the footer
    assert_eq!(c[c.len() - 4..c.len() - 2], [0x00, 0x04]);
    assert_eq!(c.len() % 4, 0);
}

#[test]
fn xz_buffer_roundtrip_sizes_presets_checks() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xAB],
        vec![0u8; 200_000],
        text(100_000),
        lcg(60_000, 1),
    ];
    for data in &inputs {
        for p in [0, 1, 6, 9 | LZMA_PRESET_EXTREME] {
            for check in [Check::NONE, Check::CRC32, Check::CRC64, Check::SHA256] {
                let c = xz_encode(data, p, check);
                assert!(c.len() <= lzma_stream_buffer_bound(data.len()));
                assert_eq!(
                    xz_decode(&c, data.len()).unwrap(),
                    *data,
                    "len {} preset {p:#x} {check:?}",
                    data.len()
                );
            }
        }
    }
}

#[test]
fn redundant_input_compresses_well() {
    assert!(xz_encode(&vec![0u8; 1_000_000], 6, Check::CRC64).len() < 500);
    assert!(xz_encode(&text(200_000), 6, Check::CRC64).len() < 1_000);
}

#[test]
fn streaming_encoder_and_decoder_small_buffers() {
    let mut data = text(50_000);
    data.extend(lcg(30_000, 2));
    for (step, out_step) in [(1, 1), (13, 7), (4096, 100), (1 << 20, 1 << 20)] {
        let mut enc = Stream::new();
        assert_eq!(enc.easy_encoder(3, Check::CRC32), Ret::Ok);
        let c = pump(&mut enc, &data, step, out_step).unwrap();
        assert_eq!(enc.get_progress(), (data.len() as u64, c.len() as u64));
        assert_eq!(xz_decode(&c, data.len()).unwrap(), data);

        let mut dec = Stream::new();
        assert_eq!(dec.stream_decoder(u64::MAX, 0), Ret::Ok);
        assert_eq!(
            pump(&mut dec, &c, step, out_step).unwrap(),
            data,
            "step {step} out {out_step}"
        );
        assert_eq!(dec.get_check(), Check::CRC32);
    }
}

#[test]
fn sync_flush_then_finish_roundtrips() {
    let a = text(5000);
    let b = lcg(5000, 3);
    let mut enc = Stream::new();
    assert_eq!(enc.easy_encoder(6, Check::CRC64), Ret::Ok);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut rest: &[u8] = &a;
    loop {
        let (ret, used, n) = enc.code(Action::SyncFlush, rest, &mut buf);
        rest = &rest[used..];
        out.extend_from_slice(&buf[..n]);
        if ret == Ret::StreamEnd {
            break;
        }
        assert_eq!(ret, Ret::Ok);
    }
    let flushed = out.len();
    assert!(flushed > 12, "sync flush produced output");
    let mut rest: &[u8] = &b;
    loop {
        let (ret, used, n) = enc.code(Action::Finish, rest, &mut buf);
        rest = &rest[used..];
        out.extend_from_slice(&buf[..n]);
        if ret == Ret::StreamEnd {
            break;
        }
        assert_eq!(ret, Ret::Ok);
    }
    let mut ab = a;
    ab.extend_from_slice(&b);
    assert_eq!(xz_decode(&out, ab.len()).unwrap(), ab);
}

#[test]
fn lzma_alone_roundtrip_and_header() {
    let data = text(30_000);
    let opts = preset(6);
    let mut enc = Stream::new();
    assert_eq!(enc.alone_encoder(&opts), Ret::Ok);
    let c = pump(&mut enc, &data, 1000, 1000).unwrap();
    // .lzma header: properties byte (lc=3, lp=0, pb=2 -> 0x5D), dictionary size LE, size unknown (all ones)
    assert_eq!(c[0], 0x5D);
    assert_eq!(c[1..5], opts.dict_size.to_le_bytes());
    assert_eq!(c[5..13], [0xFF; 8]);

    let mut dec = Stream::new();
    assert_eq!(dec.alone_decoder(u64::MAX), Ret::Ok);
    assert_eq!(pump(&mut dec, &c, 777, 555).unwrap(), data);
}

#[test]
fn auto_decoder_accepts_xz_and_lzma() {
    let data = text(10_000);
    let xz = xz_encode(&data, 1, Check::CRC32);
    let mut enc = Stream::new();
    assert_eq!(enc.alone_encoder(&preset(1)), Ret::Ok);
    let alone = pump(&mut enc, &data, 1 << 20, 1 << 20).unwrap();
    for c in [&xz, &alone] {
        let mut dec = Stream::new();
        assert_eq!(dec.auto_decoder(u64::MAX, 0), Ret::Ok);
        assert_eq!(pump(&mut dec, c, 100, 100).unwrap(), data);
    }
}

#[test]
fn raw_lzma2_and_lzma1_roundtrip() {
    let data = text(20_000);
    for id in [LZMA_FILTER_LZMA2, LZMA_FILTER_LZMA1] {
        let chain = [Filter {
            id,
            options: FilterOptions::Lzma(preset(6)),
        }];
        let mut out = vec![0u8; data.len() + 1000];
        let mut pos = 0;
        assert_eq!(
            lzma_raw_buffer_encode(&chain, &data, &mut out, &mut pos),
            Ret::Ok
        );
        out.truncate(pos);
        // a raw stream has no container magic
        assert_ne!(out[0], 0xFD);

        let mut back = vec![0u8; data.len()];
        let (mut ip, mut op) = (0, 0);
        let r = lzma_raw_buffer_decode(&chain, &out, &mut ip, &mut back, &mut op);
        // LZMA1 without an end marker needs the exact output size; both must decode everything
        assert!(r == Ret::Ok, "{id:#x}: {r:?}");
        assert_eq!(op, data.len());
        assert_eq!(back, data);
    }
}

#[test]
fn filter_chains_roundtrip() {
    // 16-bit samples of a slow ramp: the delta filter helps; x86-ish bytes: BCJ must be lossless
    let ramp: Vec<u8> = (0..40_000u32)
        .flat_map(|i| ((i * 3) as u16).to_le_bytes())
        .collect();
    let mut code = Vec::new();
    for i in 0..5000u32 {
        code.push(0xE8); // CALL rel32
        code.extend_from_slice(&(i * 16).to_le_bytes());
        code.extend_from_slice(&[0x90, 0x90, 0x55]);
    }
    let chains = vec![
        (
            ramp.clone(),
            vec![
                Filter {
                    id: LZMA_FILTER_DELTA,
                    options: FilterOptions::Delta(DeltaOptions {
                        delta_type: 0,
                        dist: 2,
                    }),
                },
                lzma2(6),
            ],
        ),
        (
            code.clone(),
            vec![
                Filter {
                    id: LZMA_FILTER_X86,
                    options: FilterOptions::None,
                },
                lzma2(6),
            ],
        ),
        (
            lcg(20_000, 4),
            vec![
                Filter {
                    id: LZMA_FILTER_ARM64,
                    options: FilterOptions::Bcj(BcjOptions { start_offset: 0 }),
                },
                lzma2(1),
            ],
        ),
    ];
    for (data, chain) in chains {
        let mut out = vec![0u8; lzma_stream_buffer_bound(data.len())];
        let mut pos = 0;
        assert_eq!(
            lzma_stream_buffer_encode(&chain, Check::CRC64, &data, &mut out, &mut pos),
            Ret::Ok
        );
        out.truncate(pos);
        assert_eq!(
            xz_decode(&out, data.len()).unwrap(),
            data,
            "chain {:?}",
            chain.iter().map(|f| f.id).collect::<Vec<_>>()
        );
    }
}

#[test]
fn delta_filter_improves_ramp_compression() {
    let ramp: Vec<u8> = (0..100_000u32)
        .flat_map(|i| (i.wrapping_mul(7)).to_le_bytes())
        .collect();
    let plain = {
        let mut out = vec![0u8; lzma_stream_buffer_bound(ramp.len())];
        let mut pos = 0;
        assert_eq!(
            lzma_stream_buffer_encode(&[lzma2(6)], Check::NONE, &ramp, &mut out, &mut pos),
            Ret::Ok
        );
        pos
    };
    let delta = {
        let chain = [
            Filter {
                id: LZMA_FILTER_DELTA,
                options: FilterOptions::Delta(DeltaOptions {
                    delta_type: 0,
                    dist: 4,
                }),
            },
            lzma2(6),
        ];
        let mut out = vec![0u8; lzma_stream_buffer_bound(ramp.len())];
        let mut pos = 0;
        assert_eq!(
            lzma_stream_buffer_encode(&chain, Check::NONE, &ramp, &mut out, &mut pos),
            Ret::Ok
        );
        pos
    };
    assert!(delta < plain, "delta {delta} vs plain {plain}");
}

#[test]
fn truncated_input_is_rejected() {
    let data = text(20_000);
    let c = xz_encode(&data, 6, Check::CRC64);
    for cut in [0, 6, 12, c.len() / 2, c.len() - 1] {
        let r = xz_decode(&c[..cut], data.len());
        assert!(
            matches!(r, Err(Ret::DataError) | Err(Ret::BufError)),
            "cut {cut}: {r:?}"
        );
    }
    // streaming: Finish on a truncated stream never reports StreamEnd
    let mut dec = Stream::new();
    assert_eq!(dec.stream_decoder(u64::MAX, 0), Ret::Ok);
    assert!(pump(&mut dec, &c[..c.len() - 5], 1 << 20, 1 << 20).is_err());
}

#[test]
fn corruption_is_detected() {
    let data = text(20_000);
    // bad magic
    let mut c = xz_encode(&data, 6, Check::CRC64);
    c[1] ^= 0xFF;
    assert_eq!(xz_decode(&c, data.len()), Err(Ret::FormatError));
    // wrong check value (the 8 bytes of CRC64 sit right before the index)
    for check in [Check::CRC32, Check::CRC64, Check::SHA256] {
        let clean = xz_encode(&data, 6, check);
        let mut found_data_error = false;
        // flip each byte of the payload region; every flip must be rejected
        for i in (12..clean.len() - 12).step_by(3) {
            let mut bad = clean.clone();
            bad[i] ^= 0x01;
            match xz_decode(&bad, data.len() + 100) {
                Ok(out) => panic!("{check:?}: flip at {i} accepted ({} bytes)", out.len()),
                Err(e) => found_data_error |= e == Ret::DataError,
            }
        }
        assert!(found_data_error);
    }
    // garbage
    assert_eq!(xz_decode(&[0u8; 64], 100), Err(Ret::FormatError));
}

#[test]
fn output_buffer_too_small_is_buf_error() {
    let data = text(10_000);
    let c = xz_encode(&data, 6, Check::CRC32);
    assert_eq!(xz_decode(&c, data.len() - 1), Err(Ret::BufError));
    let mut tiny = [0u8; 8];
    let mut pos = 0;
    assert_eq!(
        lzma_easy_buffer_encode(6, Check::CRC32, &data, &mut tiny, &mut pos),
        Ret::BufError
    );
}

#[test]
fn memlimit_is_enforced() {
    let data = text(1000);
    let c = xz_encode(&data, 9, Check::CRC32); // 64 MiB dictionary
    let mut memlimit = 1 << 20;
    let mut out = vec![0u8; data.len()];
    let (mut ip, mut op) = (0, 0);
    assert_eq!(
        lzma_stream_buffer_decode(&mut memlimit, 0, &c, &mut ip, &mut out, &mut op),
        Ret::MemlimitError
    );
    // the needed limit is reported back
    assert!(memlimit > 1 << 20);
    let (mut ip, mut op) = (0, 0);
    assert_eq!(
        lzma_stream_buffer_decode(&mut memlimit, 0, &c, &mut ip, &mut out, &mut op),
        Ret::Ok
    );
    assert_eq!(out, data);
}

#[test]
fn concatenated_streams() {
    let a = xz_encode(b"first ", 1, Check::CRC32);
    let b = xz_encode(b"second", 1, Check::CRC64);
    let mut both = a.clone();
    both.extend_from_slice(&b);
    // with LZMA_CONCATENATED the decoder continues into the next stream
    let mut dec = Stream::new();
    assert_eq!(dec.stream_decoder(u64::MAX, LZMA_CONCATENATED), Ret::Ok);
    assert_eq!(pump(&mut dec, &both, 5, 5).unwrap(), b"first second");
    // the buffer decoder stops after the first stream; `in_pos` tells where it ended
    let mut memlimit = u64::MAX;
    let mut out = [0u8; 100];
    let (mut ip, mut op) = (0, 0);
    assert_eq!(
        lzma_stream_buffer_decode(&mut memlimit, 0, &both, &mut ip, &mut out, &mut op),
        Ret::Ok
    );
    assert_eq!(ip, a.len());
    assert_eq!(&out[..op], b"first ");
}

#[test]
fn invalid_options_are_rejected() {
    let mut enc = Stream::new();
    assert_eq!(enc.easy_encoder(10, Check::CRC32), Ret::OptionsError);
    assert_ne!(enc.easy_encoder(6, Check(99)), Ret::Ok);
    let mut o = LzmaOptions::default();
    assert!(lzma_lzma_preset(&mut o, 10), "preset 10 does not exist");
    // code() before any coder is installed
    let mut s = Stream::new();
    let mut buf = [0u8; 4];
    assert_eq!(s.code(Action::Run, b"x", &mut buf).0, Ret::ProgError);
}
