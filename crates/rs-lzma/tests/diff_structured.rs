//! Hand-built / CRC-repaired .xz files: header fields, sizes, unsupported checks, index and padding errors.
mod common;
use common::*;
use lzma_oracle as o;

const UNLIMITED: u64 = u64::MAX;
const FLAG_SETS: [u32; 8] = [
    0,
    0x08,
    0x01,
    0x02,
    0x04,
    0x10,
    0x08 | 0x01 | 0x02,
    0x08 | 0x04,
];

fn all_flags(label: &str, input: &[u8], sched: &[(usize, usize)]) {
    for flags in FLAG_SETS {
        for &(ic, oc) in sched {
            compare(
                &format!("{label}-f{flags}"),
                o_stream_dec(UNLIMITED, flags),
                rs_stream_dec(UNLIMITED, flags),
                input,
                ic,
                oc,
                1 << 22,
            );
        }
    }
}

#[test]
fn every_check_id_including_unsupported() {
    let data = text_sample(3000, 5);
    for check in 0..=15u32 {
        let blk = simple_block(&data, check);
        let f = build_xz(&[blk], check);
        all_flags(&format!("checkid{check}"), &f, &SCHEDULES[..5]);
        // wrong check bytes (supported ones must fail, unsupported ones are skipped)
        let mut blk = simple_block(&data, check);
        for b in blk.check_bytes.iter_mut() {
            *b ^= 0x5a;
        }
        let f = build_xz(&[blk], check);
        all_flags(&format!("checkid{check}-bad"), &f, &SCHEDULES[..3]);
    }
}

#[test]
fn block_header_size_fields() {
    let data = text_sample(2500, 6);
    for check in [1u32, 4, 10, 0] {
        for sizes in [(false, false), (true, false), (false, true), (true, true)] {
            let mut blk = simple_block(&data, check);
            blk.sizes_in_header = sizes;
            let f = build_xz(&[blk], check);
            all_flags(&format!("bhsz-{sizes:?}-c{check}"), &f, &SCHEDULES[..4]);
            for (oc, ou) in [
                (Some(1u64), None),
                (Some(0), None),
                (None, Some(0)),
                (None, Some(1)),
                (Some(1 << 40), None),
                (None, Some(1 << 62)),
                (Some(1u64 << 62), Some(5)),
                (None, Some(2499)),
                (None, Some(2501)),
            ] {
                let mut blk = simple_block(&data, check);
                blk.sizes_in_header = (true, true);
                blk.size_override = (oc, ou);
                let f = build_xz(&[blk], check);
                all_flags(
                    &format!("bhsz-ov-{oc:?}-{ou:?}-c{check}"),
                    &f,
                    &SCHEDULES[..4],
                );
            }
        }
    }
}

#[test]
fn lzma2_dict_props_and_pre_filters() {
    let data = x86_sample(4000, 7);
    for prop in [0u8, 1, 2, 15, 16, 17, 38, 39, 40, 41, 0x80, 0xFF] {
        let mut blk = simple_block(&data, 4);
        blk.lzma2_dict_prop = prop;
        let f = build_xz(&[blk], 4);
        all_flags(&format!("dictprop{prop}"), &f, &SCHEDULES[..3]);
    }
    // pre-filters with bad / odd property blobs
    for (id, props) in [
        (0x04u64, vec![]),
        (0x04, vec![0, 0, 0, 0]),
        (0x04, vec![1, 0, 0, 0]),
        (0x04, vec![5]),
        (0x07, vec![3, 0, 0, 0]),
        (0x07, vec![4, 0, 0, 0]),
        (0x03, vec![0]),
        (0x03, vec![255]),
        (0x03, vec![]),
        (0x03, vec![0, 0]),
        (0x0B, vec![]),
        (0x21, vec![16]),
        (0x4000000000000001u64 >> 1, vec![]),
        (0x4000_0000_0000_0000, vec![]),
        (0x0A, vec![]),
        (0x09, vec![0x10, 0, 0, 0]),
    ] {
        let mut blk = simple_block(&data, 1);
        blk.check_bytes = real_check(1, &data);
        blk.pre_filters = vec![(id, props.clone())];
        let f = build_xz(&[blk], 1);
        all_flags(&format!("prefilter-{id:x}-{props:?}"), &f, &SCHEDULES[..3]);
    }
}

#[test]
fn many_blocks_and_index_corruption() {
    let t = text_sample(6000, 8);
    let blocks: Vec<BlockSpec> = (0..5)
        .map(|i| simple_block(&t[i * 1000..(i + 1) * 1000 + i * 7], 4))
        .collect();
    let f = build_xz(&blocks, 4);
    all_flags("five-blocks", &f, &SCHEDULES);
    // every single-byte change in the last 80 bytes (index + footer) with CRC repair, and without
    let n = f.len();
    for pos in n.saturating_sub(80)..n {
        for delta in [1u8, 0x80, 0xFF] {
            let mut g = f.clone();
            g[pos] ^= delta;
            compare(
                &format!("idx-raw-{pos}-{delta}"),
                o_stream_dec(UNLIMITED, 8),
                rs_stream_dec(UNLIMITED, 8),
                &g,
                0,
                0,
                1 << 22,
            );
            fix_crcs(&mut g);
            for &(ic, oc) in &SCHEDULES[..4] {
                compare(
                    &format!("idx-fix-{pos}-{delta}"),
                    o_stream_dec(UNLIMITED, 8),
                    rs_stream_dec(UNLIMITED, 8),
                    &g,
                    ic,
                    oc,
                    1 << 22,
                );
            }
        }
    }
}

#[test]
fn crc_repaired_mutations() {
    let t = text_sample(5000, 9);
    let samples: Vec<(&str, Vec<u8>)> = vec![
        ("easy", o::easy_encode(2, 1, &t)),
        ("sha", o::easy_encode(1, 10, &t)),
        (
            "built",
            build_xz(
                &[simple_block(&t[..2000], 4), simple_block(&t[2000..], 4)],
                4,
            ),
        ),
        (
            "chain",
            o::stream_encode(
                &o::Chain::new(&[bcj(4), o::Spec::Delta { dist: 3 }, lz2(1)]),
                4,
                &t,
            ),
        ),
    ];
    for (name, base) in samples {
        let mut r = Rng(0xabc0 + base.len() as u64);
        // mutate only the structural regions: first 12+header and last 60 bytes
        let hs = (base[12] as usize + 1) * 4;
        for i in 0..2000 {
            let mut v = base.clone();
            let region = r.below(3);
            let (a, b) = match region {
                0 => (0, 12 + hs),
                1 => (base.len().saturating_sub(60), base.len()),
                _ => (0, base.len()),
            };
            for _ in 0..(1 + r.below(2)) {
                let p = a + r.below(b - a);
                v[p] = match r.below(3) {
                    0 => v[p] ^ (1 << r.below(8)),
                    1 => r.next() as u8,
                    _ => 0,
                };
            }
            if r.below(5) == 0 {
                let cut = r.below(v.len());
                v.truncate(cut);
            }
            fix_crcs(&mut v);
            let (ic, oc) = SCHEDULES[r.below(SCHEDULES.len())];
            let flags = FLAG_SETS[r.below(FLAG_SETS.len())];
            compare(
                &format!("crcfix-{name}-{i}"),
                o_stream_dec(UNLIMITED, flags),
                rs_stream_dec(UNLIMITED, flags),
                &v,
                ic,
                oc,
                1 << 22,
            );
        }
    }
}

#[test]
fn stream_padding_and_concatenation() {
    let t = text_sample(2000, 10);
    let a = o::easy_encode(1, 4, &t[..800]);
    let b = o::easy_encode(2, 1, &t[800..]);
    for pad in [0usize, 1, 3, 4, 8, 12] {
        for tail in [0usize, 1, 4] {
            let mut v = a.clone();
            v.extend(std::iter::repeat_n(0u8, pad));
            v.extend_from_slice(&b);
            v.extend(std::iter::repeat_n(0u8, tail));
            all_flags(&format!("pad{pad}-tail{tail}"), &v, &SCHEDULES);
            let mut w = a.clone();
            w.extend(std::iter::repeat_n(0u8, pad));
            w.extend_from_slice(&[0xFD, 0x37]);
            all_flags(&format!("pad{pad}-truncnext"), &w, &SCHEDULES[..4]);
            let mut w = a.clone();
            w.extend(std::iter::repeat_n(0u8, pad));
            w.extend_from_slice(b"garbage after the stream");
            all_flags(&format!("pad{pad}-garbage"), &w, &SCHEDULES[..4]);
        }
    }
}

#[test]
fn empty_and_tiny_streams() {
    // an .xz with zero blocks
    let f = build_xz(&[], 4);
    all_flags("zero-blocks", &f, &SCHEDULES);
    for n in 0..f.len() {
        compare(
            &format!("zero-blocks-trunc{n}"),
            o_stream_dec(UNLIMITED, 0),
            rs_stream_dec(UNLIMITED, 0),
            &f[..n],
            1,
            1,
            100,
        );
    }
    let e = o::easy_encode(6, 1, b"");
    all_flags("empty-payload", &e, &SCHEDULES);
    for n in 0..e.len() {
        compare(
            &format!("empty-trunc{n}"),
            o_stream_dec(UNLIMITED, 8),
            rs_stream_dec(UNLIMITED, 8),
            &e[..n],
            0,
            0,
            100,
        );
    }
}
