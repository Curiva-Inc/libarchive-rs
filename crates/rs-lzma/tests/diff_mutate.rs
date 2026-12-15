//! At least 2,000 fixed-seed mutations per sample, compared call-by-call (ret, consumed, produced) and byte-for-byte
//! with liblzma 5.4.5 under tiny/odd buffer sizes.
mod common;
use common::*;
use lzma_oracle as o;

const UNLIMITED: u64 = u64::MAX;
const DEFAULT_MUTATIONS: usize = 2000;

/// `LZMA_MUTATIONS` raises the per-sample count and `LZMA_SEED` perturbs every sample's seed (soak runs).
fn mutations() -> usize {
    std::env::var("LZMA_MUTATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MUTATIONS)
}
fn seed_xor() -> u64 {
    std::env::var("LZMA_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}
const XZ_FLAGS: [u32; 8] = [
    0,
    0x08,        // CONCATENATED
    0x08 | 0x04, // CONCATENATED | TELL_ANY_CHECK
    0x01,        // TELL_NO_CHECK
    0x02,        // TELL_UNSUPPORTED_CHECK
    0x10,        // IGNORE_CHECK
    0x08 | 0x10,
    0x08 | 0x01 | 0x02,
];

enum Kind {
    Lzip,
    Xz,
    Alone,
    Raw(Vec<o::Spec>),
    Garbage,
}

fn xz_focus(xz: &[u8]) -> Option<(usize, usize)> {
    if xz.len() > 40 && xz[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        let hs = (xz[12] as usize + 1) * 4;
        let a = 12 + hs;
        if xz.len() > a + 12 {
            return Some((a, xz.len() - 12));
        }
    }
    None
}

fn run_sample(name: &str, kind: &Kind, base: &[u8], seed: u64) {
    let mut r = Rng(seed ^ seed_xor().wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let focus = match kind {
        Kind::Xz => xz_focus(base),
        Kind::Alone => Some((13.min(base.len()), base.len())),
        _ => None,
    };
    // the unmutated sample first, every schedule
    for i in 0..=mutations() {
        let input = if i == 0 {
            base.to_vec()
        } else {
            mutate(base, &mut r, focus)
        };
        let (ic, oc) = SCHEDULES[r.below(SCHEDULES.len())];
        let label = format!("{name}-{i}");
        let max_out = 1 << 20;
        match kind {
            Kind::Xz | Kind::Garbage => {
                let flags = XZ_FLAGS[r.below(XZ_FLAGS.len())];
                if r.below(4) == 0 {
                    compare(
                        &label,
                        o_auto_dec(UNLIMITED, flags),
                        rs_auto_dec(UNLIMITED, flags),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                } else {
                    compare(
                        &label,
                        o_stream_dec(UNLIMITED, flags),
                        rs_stream_dec(UNLIMITED, flags),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                }
            }
            Kind::Lzip => {
                let flags = XZ_FLAGS[r.below(XZ_FLAGS.len())];
                if r.below(3) == 0 {
                    compare(
                        &label,
                        o_auto_dec(UNLIMITED, flags),
                        rs_auto_dec(UNLIMITED, flags),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                } else {
                    compare(
                        &label,
                        o_lzip_dec(UNLIMITED, flags),
                        rs_lzip_dec(UNLIMITED, flags),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                }
            }
            Kind::Alone => {
                if r.below(3) == 0 {
                    compare(
                        &label,
                        o_auto_dec(UNLIMITED, 0),
                        rs_auto_dec(UNLIMITED, 0),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                } else {
                    compare(
                        &label,
                        o_alone_dec(UNLIMITED),
                        rs_alone_dec(UNLIMITED),
                        &input,
                        ic,
                        oc,
                        max_out,
                    );
                }
            }
            Kind::Raw(chain) => {
                compare(
                    &label,
                    o_raw_dec(chain.clone()),
                    rs_raw_dec(chain.clone()),
                    &input,
                    ic,
                    oc,
                    max_out,
                );
            }
        }
    }
}

fn xz(chain: &[o::Spec], check: i32, data: &[u8]) -> Vec<u8> {
    o::stream_encode(&o::Chain::new(chain), check, data)
}

#[test]
fn mutate_xz_easy_presets() {
    let text = text_sample(6000, 100);
    let x86 = x86_sample(6000, 101);
    let rnd = random_sample(3000, 102);
    for (name, preset, check, data) in [
        ("p6-crc64-text", 6u32, CRC64, &text),
        ("p0-crc32-text", 0, CRC32, &text),
        ("p9e-sha256-x86", 9 | 0x8000_0000, SHA256, &x86),
        ("p1-none-random", 1, NONE, &rnd),
        ("p3-crc64-random", 3, CRC64, &rnd),
        ("p5-crc32-zeros", 5, CRC32, &vec![0u8; 8000]),
    ] {
        let f = o::easy_encode(preset, check, data);
        run_sample(&format!("xz-{name}"), &Kind::Xz, &f, 0x1234 + preset as u64);
    }
}

#[test]
fn mutate_xz_filter_chains() {
    let x86 = x86_sample(5000, 110);
    let risc = risc_sample(5000, 111);
    let table = table_sample(5000, 112);
    for id in BCJ_IDS {
        let data = if id == 4 { &x86 } else { &risc };
        let f = xz(&[bcj(id), lz2(3)], CRC64, data);
        run_sample(&format!("xz-bcj{id:x}"), &Kind::Xz, &f, 0x9000 + id);
    }
    let f = xz(&[o::Spec::Delta { dist: 4 }, lz2(2)], CRC32, &table);
    run_sample("xz-delta4", &Kind::Xz, &f, 0xd1);
    let f = xz(
        &[o::Spec::Delta { dist: 2 }, bcj(0x04), bcj(0x07), lz2(1)],
        SHA256,
        &x86,
    );
    run_sample("xz-delta-x86-arm", &Kind::Xz, &f, 0xd2);
}

#[test]
fn mutate_xz_multiblock_and_concatenated() {
    let t = text_sample(9000, 120);
    let chunks: Vec<&[u8]> = vec![&t[..2000], &t[2000..2001], &t[2001..5500], &t[5500..]];
    for check in [CRC32, CRC64, SHA256, NONE] {
        let f = o::stream_encode_blocks(&o::Chain::new(&[lz2(2)]), check, &chunks);
        run_sample(
            &format!("xz-multiblock-c{check}"),
            &Kind::Xz,
            &f,
            0x7700 + check as u64,
        );
    }
    let a = o::easy_encode(1, CRC64, &t[..3000]);
    let b = o::easy_encode(3, CRC32, &t[3000..6000]);
    let mut cat = a.clone();
    cat.extend_from_slice(&[0, 0, 0, 0]);
    cat.extend_from_slice(&b);
    cat.extend_from_slice(&[0u8; 8]);
    run_sample("xz-concatenated", &Kind::Xz, &cat, 0xcc);
}

#[test]
fn mutate_alone() {
    let t = text_sample(6000, 130);
    let tbl = table_sample(4000, 131);
    for (name, preset, dict, data) in [
        ("p6", 6u32, None, &t),
        ("p0", 0, None, &t),
        ("table-d4k", 3, Some(4096u32), &tbl),
    ] {
        let f = o::alone_encode(preset, dict, data);
        run_sample(
            &format!("alone-{name}"),
            &Kind::Alone,
            &f,
            0xa10 + preset as u64,
        );
    }
}

#[test]
fn mutate_raw() {
    let t = text_sample(6000, 140);
    let x86 = x86_sample(5000, 141);
    let table = table_sample(4000, 142);
    for (name, chain, data) in [
        ("lzma1-p6", vec![lz1(6)], &t),
        ("lzma1-p0", vec![lz1(0)], &x86),
        ("lzma2-p3", vec![lz2(3)], &t),
        ("lzma2-p9e", vec![lz2(9 | 0x8000_0000)], &t),
        ("lzma2-random", vec![lz2(1)], &random_sample(5000, 143)),
        (
            "delta+lzma2",
            vec![o::Spec::Delta { dist: 4 }, lz2(2)],
            &table,
        ),
        ("x86+lzma1", vec![bcj(4), lz1(4)], &x86),
    ] {
        let raw = o::raw_encode(&o::Chain::new(&chain), data);
        run_sample(
            &format!("raw-{name}"),
            &Kind::Raw(chain),
            &raw,
            0x5000 + raw.len() as u64,
        );
    }
}

#[test]
fn garbage_inputs() {
    let mut r = Rng(0xfeed);
    let mut samples: Vec<Vec<u8>> = Vec::new();
    for n in [0usize, 1, 2, 5, 6, 11, 12, 13, 24, 100, 1000] {
        samples.push(random_sample(n, n as u64 + 900));
    }
    // plausible prefixes followed by garbage
    let mut a = vec![0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x04];
    a.extend_from_slice(&[0x1B, 0x6E, 0xE0, 0xF8]); // stream header crc for check=4 (not verified here)
    a.extend_from_slice(&random_sample(200, 5));
    samples.push(a);
    let mut b = vec![
        0x5D, 0x00, 0x00, 0x80, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    b.extend_from_slice(&random_sample(500, 6));
    samples.push(b);
    let mut c = vec![
        0x5D, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    c.extend_from_slice(&random_sample(500, 7));
    samples.push(c);
    for (i, s) in samples.iter().enumerate() {
        run_sample(
            &format!("garbage-xz-{i}"),
            &Kind::Garbage,
            s,
            0x6000 + i as u64,
        );
        run_sample(
            &format!("garbage-alone-{i}"),
            &Kind::Alone,
            s,
            0x6100 + i as u64,
        );
        run_sample(
            &format!("garbage-raw-{i}"),
            &Kind::Raw(vec![lz1(1)]),
            s,
            0x6200 + i as u64,
        );
        run_sample(
            &format!("garbage-raw2-{i}"),
            &Kind::Raw(vec![lz2(1)]),
            s,
            0x6300 + i as u64,
        );
    }
    let _ = &mut r;
}

#[test]
fn mutate_lzip() {
    let t = text_sample(5000, 150);
    for (name, ver) in [("v1", 1u8), ("v0", 0u8)] {
        let m = lzip_member(&t, ver, 23);
        let mut cat = m.clone();
        cat.extend_from_slice(&lzip_member(&t[..1000], 1, 20));
        run_sample(
            &format!("lzip-{name}"),
            &Kind::Lzip,
            &m,
            0x1210 + ver as u64,
        );
        run_sample(
            &format!("lzip-cat-{name}"),
            &Kind::Lzip,
            &cat,
            0x1220 + ver as u64,
        );
    }
}

#[test]
fn mutate_small_dictionaries_and_preset_dicts() {
    let data = wrap_payload(14_000, 9);
    for (name, spec) in [
        (
            "lzma1-d4096",
            o::Spec::Lzma {
                id: 0x4000000000000001,
                preset: 5,
                dict_size: Some(4096),
                lc_lp_pb: None,
            },
        ),
        (
            "lzma2-d4096",
            o::Spec::Lzma {
                id: 0x21,
                preset: 5,
                dict_size: Some(4096),
                lc_lp_pb: None,
            },
        ),
        (
            "lzma1-d5000-lp1",
            o::Spec::Lzma {
                id: 0x4000000000000001,
                preset: 2,
                dict_size: Some(5000),
                lc_lp_pb: Some((1, 1, 1)),
            },
        ),
        (
            "lzma2-d4111",
            o::Spec::Lzma {
                id: 0x21,
                preset: 1,
                dict_size: Some(4111),
                lc_lp_pb: None,
            },
        ),
        (
            "lzma1-presetdict",
            o::Spec::LzmaDict {
                id: 0x4000000000000001,
                preset: 3,
                dict_size: Some(8192),
                dict: text_sample(3000, 4),
            },
        ),
        (
            "lzma2-presetdict",
            o::Spec::LzmaDict {
                id: 0x21,
                preset: 3,
                dict_size: Some(8192),
                dict: text_sample(3000, 4),
            },
        ),
    ] {
        let chain = vec![spec];
        let raw = o::raw_encode(&o::Chain::new(&chain), &data);
        run_sample(
            &format!("small-{name}"),
            &Kind::Raw(chain),
            &raw,
            0x4400 + raw.len() as u64,
        );
    }
}

#[test]
fn garbage_alone_with_huge_dictionaries() {
    for dict in [0xFFFF_FFFFu32, 0xF000_0000, 0x4000_0000, 0x0100_0000, 0] {
        for usize_ in [u64::MAX, 0u64, 1, 100, 1 << 37, (1 << 38) + 5] {
            let mut h = vec![0x5Du8];
            h.extend_from_slice(&dict.to_le_bytes());
            h.extend_from_slice(&usize_.to_le_bytes());
            h.extend_from_slice(&random_sample(300, dict as u64 ^ usize_));
            run_sample(
                &format!("alone-huge-{dict:x}-{usize_:x}"),
                &Kind::Alone,
                &h,
                0x7000 + dict as u64,
            );
        }
    }
}
