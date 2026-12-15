//! Differential tests: rs-bzip2 decoder vs libbz2.so.1 on valid, truncated,
//! mutated, garbage and concatenated inputs, in normal and small mode.

mod common;
use common::*;
use rs_bzip2 as rs;

struct Sample {
    name: &'static str,
    plain: Vec<u8>,
    comp: Vec<u8>,
}

fn samples() -> Vec<Sample> {
    let mk = |name: &'static str, plain: Vec<u8>, bs: i32| {
        let comp = c_compress_all(&plain, bs, 30);
        Sample { name, plain, comp }
    };
    vec![
        mk("empty", vec![], 9),
        mk("1byte", vec![b'x'], 1),
        mk("hello", b"hello, hello, hello, world\n".to_vec(), 9),
        mk("text-30k", text(30_000, 51), 1),
        mk("text-250k-3blocks", text(250_000, 52), 1),
        mk("random-20k", random_bytes(20_000, 53), 9),
        mk("runs-60k", runs(60_000, 54), 2),
        mk("zeros-300k", vec![0u8; 300_000], 2),
        mk("allbytes", all_bytes(5000), 3),
        mk("mixed-150k", mixed(150_000, 55), 1),
        mk("period-40k", periodic(40_000, 13, 56), 4),
    ]
}

fn mutate(src: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut v = src.to_vec();
    if v.is_empty() {
        return vec![rng.byte()];
    }
    match rng.below(10) {
        0 | 1 => {
            let i = rng.below(v.len());
            v[i] ^= 1 << rng.below(8);
        }
        2 => {
            for _ in 0..2 + rng.below(2) {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
        }
        3 => {
            let i = rng.below(v.len());
            v[i] = rng.byte();
        }
        4 => {
            let n = rng.below(v.len() + 1);
            v.truncate(n);
        }
        5 => {
            let n = rng.below(v.len() + 1);
            v.truncate(n);
            for _ in 0..rng.below(20) {
                v.push(rng.byte());
            }
        }
        6 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
        }
        7 => {
            let i = rng.below(v.len());
            v.remove(i);
        }
        8 => {
            // header-region damage
            let lim = v.len().min(80);
            let i = rng.below(lim);
            v[i] ^= 1 << rng.below(8);
            if rng.below(2) == 0 {
                let j = rng.below(lim);
                v[j] ^= 1 << rng.below(8);
            }
        }
        _ => {
            let i = rng.below(v.len());
            let j = rng.below(v.len());
            v.swap(i, j);
        }
    }
    v
}

/// Compare full decodes in both modes with a few chunkings.
fn check_input(input: &[u8], big: bool, ctx: &str, rng: &mut Rng) {
    for small in [false, true] {
        let tag = format!("{ctx} small={small}");
        drive_decode(input, small, usize::MAX / 2, 65_536, &tag);
        if !big {
            let ic = [1usize, 3, 7, 4096][rng.below(4)];
            let oc = [1usize, 7, 4096][rng.below(3)];
            drive_decode(input, small, ic, oc, &format!("{tag} in={ic} out={oc}"));
        } else if rng.below(8) == 0 {
            drive_decode(input, small, 1000, 4096, &format!("{tag} in=1000 out=4096"));
        }
    }
}

#[test]
fn valid_streams_all_chunkings() {
    for smp in samples() {
        let sizes: &[usize] = if smp.plain.len() > 100_000 {
            &[usize::MAX / 2, 4096, 1000]
        } else {
            &[usize::MAX / 2, 4096, 7, 1]
        };
        let outs: &[usize] = if smp.plain.len() > 100_000 {
            &[1 << 20, 4096, 7]
        } else {
            &[1 << 20, 4096, 7, 1]
        };
        for small in [false, true] {
            for &ic in sizes {
                for &oc in outs {
                    if smp.plain.len() > 100_000 && ic == 1000 && oc == 7 {
                        continue;
                    }
                    let ctx = format!("{} small={small} in={ic} out={oc}", smp.name);
                    let (st, out, used) = drive_decode(&smp.comp, small, ic, oc, &ctx);
                    assert_eq!(st, rs::BZ_STREAM_END, "[{ctx}]");
                    assert_eq!(out, smp.plain, "[{ctx}]");
                    assert_eq!(used, smp.comp.len(), "[{ctx}]");
                }
            }
        }
    }
}

#[test]
fn truncated_streams() {
    let mut rng = Rng::new(7);
    for smp in samples() {
        let n = smp.comp.len();
        let cuts: Vec<usize> = if n <= 600 {
            (0..n).collect()
        } else {
            let mut v: Vec<usize> = (0..80).collect();
            v.extend((n - 40)..n);
            for _ in 0..300 {
                v.push(rng.below(n));
            }
            v
        };
        for cut in cuts {
            let part = &smp.comp[..cut];
            for small in [false, true] {
                let ctx = format!("{} cut={cut} small={small}", smp.name);
                let (st, _out, _used) = drive_decode(part, small, usize::MAX / 2, 65_536, &ctx);
                assert_eq!(
                    st,
                    rs::BZ_OK,
                    "[{ctx}] truncated stream must ask for more input"
                );
            }
        }
        // one-shot reports for truncated input
        for cut in [0usize, 1, 4, n / 2, n.saturating_sub(1)] {
            if cut > n {
                continue;
            }
            for small in [0, 1] {
                let mut a = vec![0u8; smp.plain.len() + 100];
                let mut b = vec![0u8; smp.plain.len() + 100];
                let c = bzip2_oracle::c_buff_to_buff_decompress(&mut a, &smp.comp[..cut], small, 0);
                let r = rs::buff_to_buff_decompress(&mut b, &smp.comp[..cut], small, 0);
                assert_eq!(c, r, "{} cut={cut}", smp.name);
            }
        }
    }
}

#[test]
fn bit_flip_and_byte_mutations() {
    // >= 2000 mutations per sample (plus a full single-bit sweep of the header region)
    let all = samples();
    std::thread::scope(|s| {
        for (si, smp) in all.iter().enumerate() {
            s.spawn(move || {
                let mut rng = Rng::new(0xB21F + si as u64);
                let big = smp.plain.len() > 20_000;
                // deterministic single-bit sweep of the first 64 bytes
                for byte in 0..smp.comp.len().min(64) {
                    for bit in 0..8 {
                        let mut v = smp.comp.clone();
                        v[byte] ^= 1 << bit;
                        check_input(
                            &v,
                            big,
                            &format!("{} sweep byte={byte} bit={bit}", smp.name),
                            &mut rng,
                        );
                    }
                }
                for k in 0..2000 {
                    let v = mutate(&smp.comp, &mut rng);
                    check_input(&v, big, &format!("{} mut#{k}", smp.name), &mut rng);
                }
                // flips on the payload only (keeps header sane: reaches deep decoder states)
                let n = smp.comp.len();
                if n > 20 {
                    for k in 0..1000 {
                        let mut v = smp.comp.clone();
                        for _ in 0..1 + rng.below(3) {
                            let i = 14 + rng.below(n - 14);
                            v[i] ^= 1 << rng.below(8);
                        }
                        check_input(&v, big, &format!("{} payload-mut#{k}", smp.name), &mut rng);
                    }
                }
            });
        }
    });
}

#[test]
fn garbage_inputs() {
    let mut rng = Rng::new(99);
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    inputs.push(("empty".into(), vec![]));
    for n in [1usize, 2, 3, 4, 5, 10, 14, 100, 1000] {
        inputs.push((format!("random-{n}"), random_bytes(n, n as u64)));
        inputs.push((format!("zeros-{n}"), vec![0u8; n]));
        inputs.push((format!("ff-{n}"), vec![0xffu8; n]));
    }
    for d in b'0'..=b'9' {
        for tail in [0usize, 10, 200, 2000] {
            let mut v = vec![b'B', b'Z', b'h', d];
            for _ in 0..tail {
                v.push(rng.byte());
            }
            inputs.push((format!("BZh{}+{tail}", d as char), v));
            // valid header + block magic + random
            let mut v = vec![b'B', b'Z', b'h', d, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
            for _ in 0..tail {
                v.push(rng.byte());
            }
            inputs.push((format!("BZh{}+blockmagic+{tail}", d as char), v));
            // valid header + end magic + random crc
            let mut v = vec![b'B', b'Z', b'h', d, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
            for _ in 0..tail.min(8) {
                v.push(rng.byte());
            }
            inputs.push((format!("BZh{}+endmagic+{tail}", d as char), v));
        }
    }
    for pre in [
        &b"BZ"[..],
        b"BZ0",
        b"BZx9",
        b"bZh9",
        b"BZh0",
        b"BZh:",
        b"\x1f\x8b\x08",
        b"PK\x03\x04",
    ] {
        let mut v = pre.to_vec();
        v.extend(random_bytes(64, 5));
        inputs.push((format!("prefix {:?}", String::from_utf8_lossy(pre)), v));
    }
    // random garbage after a valid header+block magic, many seeds
    for k in 0..1500u64 {
        let mut r = Rng::new(k + 5000);
        let d = b'1' + r.below(9) as u8;
        let mut v = vec![b'B', b'Z', b'h', d, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
        for _ in 0..(8 + r.below(3000)) {
            v.push(r.byte());
        }
        inputs.push((format!("deep-garbage#{k}"), v));
    }
    for (name, data) in &inputs {
        check_input(data, false, name, &mut rng);
    }
}

fn bz_crc(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04c1_1db7
            } else {
                c << 1
            };
        }
        *t = c;
    }
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = (crc << 8) ^ table[((crc >> 24) ^ u32::from(b)) as usize];
    }
    !crc
}

fn get_bits(v: &[u8], bitpos: usize, n: usize) -> u64 {
    let mut r = 0u64;
    for i in 0..n {
        let p = bitpos + i;
        r = (r << 1) | u64::from((v[p / 8] >> (7 - p % 8)) & 1);
    }
    r
}

fn set_bits(v: &mut [u8], bitpos: usize, n: usize, val: u64) {
    for i in 0..n {
        let p = bitpos + i;
        let bit = ((val >> (n - 1 - i)) & 1) as u8;
        v[p / 8] = (v[p / 8] & !(1 << (7 - p % 8))) | (bit << (7 - p % 8));
    }
}

/// Turn a single-block stream into a *valid* randomised-block stream: set the
/// randomised bit, let libbz2 decode (CRC will fail), take its output and
/// patch both CRCs so the stream verifies.
fn make_randomised(stream: &[u8]) -> Option<Vec<u8>> {
    let mut s = stream.to_vec();
    if s.len() < 30 || s[4..10] != [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] {
        return None;
    }
    s[14] |= 0x80;
    let mut d = bzip2_oracle::CDecompressor::new(false).ok()?;
    let mut out = vec![0u8; 4_000_000];
    let r = d.decompress(&s, &mut out);
    if r.status != rs::BZ_DATA_ERROR && r.status != rs::BZ_STREAM_END {
        return None;
    }
    let o = &out[..r.produced];
    let crc = bz_crc(o);
    s[10..14].copy_from_slice(&crc.to_be_bytes());
    // locate the end-of-stream magic + combined CRC
    let total_bits = s.len() * 8;
    for pad in 0..8usize {
        let crc_pos = total_bits - pad - 32;
        if crc_pos < 48 {
            continue;
        }
        if get_bits(&s, crc_pos - 48, 48) == 0x1772_4538_5090 {
            set_bits(&mut s, crc_pos, 32, u64::from(crc));
            return Some(s);
        }
    }
    None
}

#[test]
fn randomised_blocks() {
    let mut valid = 0;
    let mut tried = 0;
    for seed in 0..120u64 {
        let mut r = Rng::new(seed + 700);
        let plain = match seed % 4 {
            0 => text(200 + r.below(30_000), seed),
            1 => runs(100 + r.below(20_000), seed),
            2 => random_bytes(100 + r.below(5000), seed),
            _ => mixed(5000 + r.below(40_000), seed),
        };
        let comp = c_compress_all(&plain, 1 + (seed % 9) as i32, 30);
        let Some(rnd) = make_randomised(&comp) else {
            continue;
        };
        tried += 1;
        let mut got_end = false;
        for small in [false, true] {
            for (ic, oc) in [(usize::MAX / 2, 1 << 20), (7, 13), (4096, 4096)] {
                let ctx = format!("rand#{seed} small={small} in={ic} out={oc}");
                let (st, _out, _used) = drive_decode(&rnd, small, ic, oc, &ctx);
                if st == rs::BZ_STREAM_END {
                    got_end = true;
                }
            }
        }
        if got_end {
            valid += 1;
        }
    }
    eprintln!("randomised blocks: {tried} built, {valid} decode to STREAM_END");
    assert!(
        valid >= 20,
        "not enough valid randomised streams to be meaningful ({valid})"
    );
}

#[test]
fn concatenated_streams_and_trailing_bytes() {
    let a_plain = text(30_000, 61);
    let b_plain = runs(20_000, 62);
    let a = c_compress_all(&a_plain, 1, 30);
    let b = c_compress_all(&b_plain, 5, 30);
    let mut ab = a.clone();
    ab.extend_from_slice(&b);
    let mut with_trailer = a.clone();
    with_trailer.extend_from_slice(b"TRAILING GARBAGE");
    let mut rng = Rng::new(3);
    for small in [false, true] {
        for (ic, oc) in [
            (usize::MAX / 2, 1 << 20),
            (4096, 4096),
            (7, 13),
            (1, 1 << 20),
        ] {
            for (name, input, first_plain) in [
                ("a+b", &ab, &a_plain),
                ("a+trailer", &with_trailer, &a_plain),
                ("a", &a, &a_plain),
            ] {
                let ctx = format!("{name} small={small} in={ic} out={oc}");
                let (st, out, used) = drive_decode(input, small, ic, oc, &ctx);
                assert_eq!(st, rs::BZ_STREAM_END, "[{ctx}]");
                assert_eq!(&out, first_plain, "[{ctx}]");
                assert!(
                    used <= a.len() && used <= input.len(),
                    "[{ctx}] used={used}"
                );
            }
        }
        // after STREAM_END: further calls are SEQUENCE_ERROR in both; then a
        // fresh decoder on the leftover decodes the next stream (libarchive style).
        let ctx = format!("after-end small={small}");
        let mut p = DPair::new(small, &ctx);
        let r = p.call(&ab, 1 << 20);
        assert_eq!(r.status, rs::BZ_STREAM_END);
        assert_eq!(r.consumed, a.len());
        let rest = &ab[r.consumed..];
        let r2 = p.call(rest, 1 << 20);
        assert_eq!(r2.status, rs::BZ_SEQUENCE_ERROR);
        let r3 = p.call(&[], 10);
        assert_eq!(r3.status, rs::BZ_SEQUENCE_ERROR);
        let (st2, out2, used2) = drive_decode(rest, small, 4096, 4096, &ctx);
        assert_eq!(st2, rs::BZ_STREAM_END);
        assert_eq!(out2, b_plain);
        assert_eq!(used2, b.len());
        let _ = &mut rng;
    }
    // one-shot helpers on concatenated input: only the first stream is decoded
    for small in [0, 1] {
        let mut x = vec![0u8; a_plain.len() + 10];
        let mut y = vec![0u8; a_plain.len() + 10];
        let c = bzip2_oracle::c_buff_to_buff_decompress(&mut x, &ab, small, 0);
        let r = rs::buff_to_buff_decompress(&mut y, &ab, small, 0);
        assert_eq!(c, r);
        assert_eq!(c, Ok(a_plain.len()));
        assert_eq!(x, y);
    }
}

#[test]
fn one_shot_decompress_status_codes() {
    let plain = text(40_000, 71);
    let comp = c_compress_all(&plain, 3, 30);
    for small in [0, 1, 2, -1] {
        for vb in [0, 4, 5, -1] {
            for dest_len in [
                0usize,
                1,
                100,
                plain.len() - 1,
                plain.len(),
                plain.len() + 1,
            ] {
                let mut x = vec![0u8; dest_len];
                let mut y = vec![0u8; dest_len];
                let c = bzip2_oracle::c_buff_to_buff_decompress(&mut x, &comp, small, vb);
                let r = rs::buff_to_buff_decompress(&mut y, &comp, small, vb);
                assert_eq!(c, r, "small={small} vb={vb} dest={dest_len}");
                if c.is_ok() {
                    assert_eq!(x, y);
                }
            }
        }
    }
    // truncated / bad magic
    for input in [
        &b""[..],
        b"B",
        b"BZh9",
        b"BZh0",
        b"XZh9....",
        &comp[..comp.len() - 1],
        &comp[..20],
    ] {
        for small in [0, 1] {
            let mut x = vec![0u8; plain.len() + 5];
            let mut y = vec![0u8; plain.len() + 5];
            let c = bzip2_oracle::c_buff_to_buff_decompress(&mut x, input, small, 0);
            let r = rs::buff_to_buff_decompress(&mut y, input, small, 0);
            assert_eq!(c, r);
        }
    }
    // Decompressor::with_params validation vs one-shot param checks
    assert_eq!(
        rs::Decompressor::with_params(0, 2).err(),
        Some(rs::BZ_PARAM_ERROR)
    );
    assert_eq!(
        rs::Decompressor::with_params(5, 0).err(),
        Some(rs::BZ_PARAM_ERROR)
    );
    assert_eq!(
        rs::Decompressor::with_params(-1, 0).err(),
        Some(rs::BZ_PARAM_ERROR)
    );
    assert!(rs::Decompressor::with_params(4, 1).is_ok());
}

#[test]
fn calls_after_an_error_or_end_agree() {
    // The C resumes its state machine after an error; keep calling and make
    // sure the port does the same thing.
    let smp = &samples()[3];
    let mut rng = Rng::new(0xE44);
    for k in 0..600 {
        let v = mutate(&smp.comp, &mut rng);
        for small in [false, true] {
            let ctx = format!("after-error#{k} small={small}");
            let mut p = DPair::new(small, &ctx);
            let mut pos = 0usize;
            let mut errors = 0;
            for _ in 0..40 {
                let end = (pos + 2000).min(v.len());
                let r = p.call(&v[pos..end], 8192);
                pos += r.consumed;
                if r.status < 0 || r.status == rs::BZ_STREAM_END {
                    errors += 1;
                    if errors > 4 {
                        break;
                    }
                }
                if pos >= v.len() && r.status == rs::BZ_OK && r.produced == 0 {
                    break;
                }
            }
        }
    }
}
