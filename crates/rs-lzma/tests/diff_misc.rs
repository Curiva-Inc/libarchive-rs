mod common;
use common::*;
use lzma_oracle as o;
use rs_lzma::common::stream::Stream;
use rs_lzma::common::types::*;

const UNLIMITED: u64 = u64::MAX;

#[test]
fn crc32_crc64_match_oracle() {
    let mut r = Rng(77);
    for len in [
        0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1000, 4097, 100_000,
    ] {
        let data = random_sample(len, len as u64 + 1);
        for init32 in [0u32, 1, 0xdead_beef, u32::MAX] {
            // SAFETY: plain pure function
            let a = unsafe { o::lzma_crc32(data.as_ptr(), data.len(), init32) };
            assert_eq!(
                a,
                rs_lzma::common::crc32::lzma_crc32(&data, init32),
                "crc32 len {len}"
            );
        }
        for init64 in [0u64, 1, 0xdead_beef_cafe_f00d, u64::MAX] {
            // SAFETY: plain pure function
            let a = unsafe { o::lzma_crc64(data.as_ptr(), data.len(), init64) };
            assert_eq!(
                a,
                rs_lzma::common::crc64::lzma_crc64(&data, init64),
                "crc64 len {len}"
            );
        }
        // split updates
        let cut = r.below(len + 1);
        let whole = rs_lzma::common::crc32::lzma_crc32(&data, 0);
        let part = rs_lzma::common::crc32::lzma_crc32(
            &data[cut..],
            rs_lzma::common::crc32::lzma_crc32(&data[..cut], 0),
        );
        assert_eq!(whole, part);
    }
}

#[test]
fn sha256_known_vectors() {
    use rs_lzma::common::sha256::Sha256;
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut s = Sha256::new();
    assert_eq!(
        hex(s.finish()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut s = Sha256::new();
    s.update(b"abc");
    assert_eq!(
        hex(s.finish()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut s = Sha256::new();
    s.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    assert_eq!(
        hex(s.finish()),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let mut s = Sha256::new();
    for _ in 0..1000 {
        s.update(&[b'a'; 1000]);
    }
    assert_eq!(
        hex(s.finish()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // chunked == whole at awkward boundaries
    let data = random_sample(1000, 3);
    let mut a = Sha256::new();
    a.update(&data);
    let da = a.finish();
    let mut b = Sha256::new();
    for c in data.chunks(7) {
        b.update(c);
    }
    assert_eq!(da, b.finish());
}

#[test]
fn check_queries_and_presets_match_oracle() {
    for id in 0..=40u32 {
        // SAFETY: pure queries
        let (sup, sz) = unsafe {
            (
                o::lzma_check_is_supported(id as i32),
                o::lzma_check_size(id as i32),
            )
        };
        assert_eq!(
            sup != 0,
            rs_lzma::common::check::lzma_check_is_supported(Check(id)),
            "supported {id}"
        );
        assert_eq!(
            sz,
            rs_lzma::common::check::lzma_check_size(Check(id)),
            "size {id}"
        );
    }
    for preset in
        (0..=40u32).flat_map(|p| [p, p | 0x8000_0000, p | 0x4000_0000, p | 0x8000_0001 | 0x100])
    {
        let mut oo = o::lzma_options_lzma::zeroed();
        // SAFETY: valid pointer
        let bad = unsafe { o::lzma_lzma_preset(&mut oo, preset) } != 0;
        let mut ro = LzmaOptions::default();
        let rbad = rs_lzma::common::presets::lzma_lzma_preset(&mut ro, preset);
        assert_eq!(bad, rbad, "preset {preset:x}");
        if !bad {
            assert_eq!(
                (
                    oo.dict_size,
                    oo.lc,
                    oo.lp,
                    oo.pb,
                    oo.mode,
                    oo.nice_len,
                    oo.mf,
                    oo.depth
                ),
                (
                    ro.dict_size,
                    ro.lc,
                    ro.lp,
                    ro.pb,
                    ro.mode as u32,
                    ro.nice_len,
                    ro.mf as u32,
                    ro.depth
                ),
                "preset {preset:x}"
            );
        }
    }
}

#[test]
fn vli_matches_oracle() {
    use rs_lzma::common::vli::*;
    let mut vals = vec![
        0u64,
        1,
        0x7f,
        0x80,
        0x3fff,
        0x4000,
        0xffff_ffff,
        1 << 35,
        (1 << 56) - 1,
        1 << 56,
        VLI_MAX,
        VLI_MAX + 1,
        u64::MAX,
    ];
    let mut r = Rng(5);
    for _ in 0..500 {
        vals.push(r.next() >> r.below(64));
    }
    for v in vals {
        let mut ob = [0u8; 16];
        let mut op = 0usize;
        // SAFETY: valid buffers
        let ore =
            unsafe { o::lzma_vli_encode(v, std::ptr::null_mut(), ob.as_mut_ptr(), &mut op, 16) };
        let mut rb = [0u8; 16];
        let mut rp = 0usize;
        let rre = lzma_vli_encode_single(v, &mut rb, &mut rp);
        assert_eq!(ore, rre as i32, "enc ret {v}");
        assert_eq!(op, rp);
        if ore == 0 {
            assert_eq!(ob[..op], rb[..rp]);
        }
        // SAFETY: pure
        assert_eq!(unsafe { o::lzma_vli_size(v) }, lzma_vli_size(v));
    }
    // decoding random byte strings, single-call and incremental
    for _ in 0..20_000 {
        let n = 1 + r.below(12);
        let mut buf: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        if r.below(2) == 0 {
            // make it mostly well-formed
            for b in buf.iter_mut().take(n - 1) {
                *b |= 0x80;
            }
            if r.below(2) == 0 {
                buf[n - 1] &= 0x7f;
            }
        }
        // single
        let (mut ov, mut oip) = (0u64, 0usize);
        // SAFETY: valid buffer
        let ore = unsafe {
            o::lzma_vli_decode(
                &mut ov,
                std::ptr::null_mut(),
                buf.as_ptr(),
                &mut oip,
                buf.len(),
            )
        };
        let (mut rv, mut rip) = (0u64, 0usize);
        let rre = lzma_vli_decode_single(&mut rv, &buf, &mut rip);
        assert_eq!((ore, oip), (rre as i32, rip), "single {buf:?}");
        if ore == 0 {
            assert_eq!(ov, rv);
        }
        // incremental, 1 byte at a time
        let (mut ov, mut ovp) = (0u64, 0usize);
        let (mut rv, mut rvp) = (0u64, 0usize);
        for i in 0..buf.len() {
            let (mut oip, mut rip) = (0usize, 0usize);
            // SAFETY: valid buffer
            let ore =
                unsafe { o::lzma_vli_decode(&mut ov, &mut ovp, buf[i..].as_ptr(), &mut oip, 1) };
            let rre = lzma_vli_decode(&mut rv, &mut rvp, &buf[i..i + 1], &mut rip);
            assert_eq!((ore, oip, ovp), (rre as i32, rip, rvp), "incr {buf:?} @{i}");
            if ore != 0 {
                if ore == 1 {
                    assert_eq!(ov, rv);
                }
                break;
            }
        }
    }
}

// ---- stream API behaviour (lzma_code state machine) ---------------------------------------------------------

#[test]
fn lzma_code_state_machine_matches() {
    let data = text_sample(4000, 33);
    let xz = o::easy_encode(2, 4, &data);
    // scripted call sequences: (action, input range, out size)
    let scripts: Vec<Vec<(u32, usize, usize)>> = vec![
        vec![(0, 10, 100), (0, 10, 100), (3, 10, 100)],
        vec![(3, 100, 10), (0, 100, 10)], // FINISH then RUN -> PROG_ERROR
        vec![(3, 100, 10), (3, 90, 10), (3, 90, 10)],
        vec![(3, 100, 10), (3, 50, 10)], // avail_in changed after FINISH
        vec![(1, 100, 10)],              // SYNC_FLUSH unsupported
        vec![(2, 100, 10)],              // FULL_FLUSH unsupported
        vec![(4, 100, 10)],              // FULL_BARRIER unsupported
        vec![(0, 0, 0), (0, 0, 0), (0, 0, 0)], // BUF_ERROR on second no-progress
        vec![(0, 0, 10), (0, 0, 10)],
        vec![(3, xz.len(), 1 << 20), (3, 0, 1 << 20), (0, 0, 10)], // after STREAM_END
    ];
    for (si, script) in scripts.iter().enumerate() {
        let mut a = o::Decoder::stream(UNLIMITED, 0).unwrap();
        let mut b = Stream::new();
        assert_eq!(b.stream_decoder(UNLIMITED, 0), Ret::Ok);
        let mut ia = 0usize;
        let mut ib = 0usize;
        for (ci, &(act, nin, nout)) in script.iter().enumerate() {
            let ea = (ia + nin).min(xz.len());
            let eb = (ib + nin).min(xz.len());
            let mut oa = vec![0u8; nout];
            let mut ob = vec![0u8; nout];
            let ra = a.code(&xz[ia..ea], &mut oa, act as i32);
            let (rr, ci_, co_) = b.code(Action::from_u32(act).unwrap(), &xz[ib..eb], &mut ob);
            assert_eq!(
                (ra.0, ra.1, ra.2),
                (rr as i32, ci_, co_),
                "script {si} call {ci}"
            );
            assert_eq!(oa[..ra.2], ob[..co_]);
            ia += ra.1;
            ib += ci_;
            assert_eq!(a.totals(), (b.total_in, b.total_out));
        }
    }
    // never initialised stream
    let mut s = Stream::new();
    let mut out = [0u8; 4];
    assert_eq!(s.code(Action::Run, &[], &mut out).0, Ret::ProgError);
}

#[test]
fn memlimit_flow_matches() {
    let data = text_sample(20_000, 44);
    for preset in [0u32, 3, 6, 9] {
        let xz = o::easy_encode(preset, 4, &data);
        let need = unsafe { o::lzma_easy_decoder_memusage(preset) };
        for limit in [0u64, 1, 100, 32768, need - 1, need, need + 1, UNLIMITED] {
            for flags in [0u32, 0x08] {
                for &(ic, oc) in &[(0usize, 0usize), (1, 7), (13, 4096)] {
                    let label = format!("memlimit-p{preset}-l{limit}-f{flags}-{ic}-{oc}");
                    let mut a = o::Decoder::stream(limit, flags).unwrap();
                    let mut b = Stream::new();
                    assert_eq!(b.stream_decoder(limit, flags), Ret::Ok);
                    assert_eq!(
                        (a.memusage(), a.memlimit_get()),
                        (b.memusage(), b.memlimit_get()),
                        "{label} initial"
                    );
                    let icu = if ic == 0 { xz.len() } else { ic };
                    let ocu = if oc == 0 { 1 << 20 } else { oc };
                    let mut off_a = 0usize;
                    let mut off_b = 0usize;
                    let mut out_a = Vec::new();
                    let mut out_b = Vec::new();
                    let mut raised = false;
                    for step in 0..2_000_000 {
                        let wa = (off_a + icu).min(xz.len());
                        let wb = (off_b + icu).min(xz.len());
                        let act = if wa == xz.len() { 3 } else { 0 };
                        let mut ba = vec![0u8; ocu];
                        let mut bb = vec![0u8; ocu];
                        let ra = a.code(&xz[off_a..wa], &mut ba, act);
                        let (rr, ci, co) = b.code(
                            Action::from_u32(act as u32).unwrap(),
                            &xz[off_b..wb],
                            &mut bb,
                        );
                        assert_eq!(
                            (ra.0, ra.1, ra.2),
                            (rr as i32, ci, co),
                            "{label} step {step}"
                        );
                        assert_eq!(
                            (a.memusage(), a.memlimit_get()),
                            (b.memusage(), b.memlimit_get()),
                            "{label} step {step} mem"
                        );
                        off_a += ra.1;
                        off_b += ci;
                        out_a.extend_from_slice(&ba[..ra.2]);
                        out_b.extend_from_slice(&bb[..co]);
                        if ra.0 == 6 {
                            // MEMLIMIT_ERROR: first try something too small, then raise
                            let small = a.memusage() - 1;
                            assert_eq!(
                                a.memlimit_set(small),
                                b.memlimit_set(small) as i32,
                                "{label} set small"
                            );
                            assert_eq!(
                                a.memlimit_set(0),
                                b.memlimit_set(0) as i32,
                                "{label} set 0"
                            );
                            assert_eq!(
                                (a.memusage(), a.memlimit_get()),
                                (b.memusage(), b.memlimit_get())
                            );
                            assert!(!raised, "limit raised twice");
                            raised = true;
                            let nl = a.memusage() + 5;
                            assert_eq!(
                                a.memlimit_set(nl),
                                b.memlimit_set(nl) as i32,
                                "{label} set ok"
                            );
                            assert_eq!(
                                (a.memusage(), a.memlimit_get()),
                                (b.memusage(), b.memlimit_get())
                            );
                            continue;
                        }
                        if ra.0 != 0 {
                            break;
                        }
                    }
                    assert_eq!(out_a, out_b, "{label}");
                }
            }
        }
    }
}

// ---- buffer decoders ------------------------------------------------------------------------------------------

#[test]
fn stream_buffer_decode_matches() {
    let t = text_sample(3000, 55);
    let samples = [
        o::easy_encode(1, 4, &t),
        o::easy_encode(6, 1, &t),
        o::easy_encode(0, 0, &t),
        o::easy_encode(2, 10, &[]),
        o::stream_encode_blocks(&o::Chain::new(&[lz2(1)]), 4, &[&t[..1000], &t[1000..]]),
    ];
    let mut r = Rng(0x5eed);
    for (si, xz) in samples.iter().enumerate() {
        for i in 0..1500 {
            let mut input = xz.clone();
            if i > 0 {
                input = mutate(&input, &mut r, None);
                if r.below(3) == 0 {
                    fix_crcs(&mut input);
                }
            }
            let flags = [0u32, 0x08, 0x10, 0x04, 0x01, 0x02, 0x18][r.below(7)];
            let ml = [UNLIMITED, 1, 40_000, 70_000, 300_000, 1 << 21, 1 << 40][r.below(7)];
            let out_len = [0usize, 1, 100, 2999, 3000, 3001, 1 << 16][r.below(7)];
            let mut oa = vec![0u8; out_len];
            let (rr, ip, op, mlo) = o::stream_buffer_decode(ml, flags, &input, &mut oa);
            let mut ob = vec![0u8; out_len];
            let (mut ipb, mut opb) = (0usize, 0usize);
            let mut mlb = ml;
            let rb = rs_lzma::dec::lzma_stream_buffer_decode(
                &mut mlb, flags, &input, &mut ipb, &mut ob, &mut opb,
            );
            assert_eq!(
                (rr, ip, op, mlo),
                (rb as i32, ipb, opb, mlb),
                "sample {si} mutation {i} flags {flags:x} ml {ml} out {out_len}"
            );
            if rr == 0 {
                assert_eq!(oa[..op], ob[..opb]);
            }
        }
    }
}

#[test]
fn raw_buffer_decode_matches() {
    let t = text_sample(3000, 66);
    let mut r = Rng(0x7a77);
    let chains: Vec<Vec<o::Spec>> = vec![
        vec![lz2(1)],
        vec![lz1(3)],
        vec![bcj(4), lz2(2)],
        vec![o::Spec::Delta { dist: 2 }, lz1(1)],
    ];
    for chain in chains {
        let raw = o::raw_encode(&o::Chain::new(&chain), &t);
        for i in 0..1500 {
            let input = if i == 0 {
                raw.clone()
            } else {
                mutate(&raw, &mut r, None)
            };
            let out_len = [0usize, 1, 100, 2999, 3000, 3001, 1 << 16][r.below(7)];
            let mut oa = vec![0u8; out_len];
            let (rr, ip, op) = o::raw_buffer_decode(&o::Chain::new(&chain), &input, &mut oa);
            let mut ob = vec![0u8; out_len];
            let (mut ipb, mut opb) = (0usize, 0usize);
            let rb = rs_lzma::dec::lzma_raw_buffer_decode(
                &rs_chain(&chain),
                &input,
                &mut ipb,
                &mut ob,
                &mut opb,
            );
            assert_eq!(
                (rr, ip, op),
                (rb as i32, ipb, opb),
                "chain {chain:?} mutation {i} out {out_len}"
            );
            if rr == 0 {
                assert_eq!(oa[..op], ob[..opb]);
            }
        }
    }
}

#[test]
fn easy_roundtrip_data_is_exact() {
    // The differential tests compare traces; this one also checks the decoded bytes equal the original input.
    for (name, data) in payloads(50_000, 99) {
        for preset in [0u32, 4, 6, 9 | 0x8000_0000] {
            let xz = o::easy_encode(preset, 10, &data);
            let mut s = Stream::new();
            assert_eq!(s.stream_decoder(UNLIMITED, 0), Ret::Ok);
            let mut out = vec![0u8; data.len() + 10];
            let (r, ci, co) = s.code(Action::Finish, &xz, &mut out);
            assert_eq!(r, Ret::StreamEnd, "{name}");
            assert_eq!((ci, co), (xz.len(), data.len()), "{name}");
            assert_eq!(&out[..co], &data[..], "{name} p{preset:x}");
            assert_eq!(s.get_check(), Check::SHA256);
        }
    }
}
