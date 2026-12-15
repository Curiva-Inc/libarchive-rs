mod common;
use common::*;
use lzma_oracle as o;

const UNLIMITED: u64 = u64::MAX;

fn xz_cmp(label: &str, input: &[u8], flags: u32, sched: &[(usize, usize)], max_out: usize) {
    for &(ic, oc) in sched {
        compare(
            label,
            o_stream_dec(UNLIMITED, flags),
            rs_stream_dec(UNLIMITED, flags),
            input,
            ic,
            oc,
            max_out,
        );
    }
}

#[test]
fn smoke_easy_roundtrip() {
    let data = text_sample(10_000, 1);
    let xz = o::easy_encode(6, 4, &data);
    let mut s = rs_lzma::common::stream::Stream::new();
    assert_eq!(
        s.stream_decoder(u64::MAX, 0),
        rs_lzma::common::types::Ret::Ok
    );
    let mut out = vec![0u8; 20_000];
    let (r, ci, co) = s.code(rs_lzma::common::types::Action::Finish, &xz, &mut out);
    assert_eq!(r, rs_lzma::common::types::Ret::StreamEnd);
    assert_eq!(ci, xz.len());
    assert_eq!(&out[..co], &data[..]);
}

#[test]
fn easy_all_presets_all_checks_all_schedules() {
    let data = text_sample(30_000, 7);
    for preset in (0..=9u32).flat_map(|p| [p, p | 0x8000_0000]) {
        for check in CHECKS {
            let xz = o::easy_encode(preset, check, &data);
            xz_cmp(
                &format!("easy-p{preset:x}-c{check}"),
                &xz,
                0,
                &SCHEDULES,
                1 << 20,
            );
        }
    }
}

#[test]
fn payload_matrix_clean() {
    for (name, data) in payloads(20_000, 3) {
        for check in CHECKS {
            for preset in [0u32, 1, 3, 6, 9 | 0x8000_0000] {
                let xz = o::easy_encode(preset, check, &data);
                xz_cmp(
                    &format!("pm-{name}-p{preset:x}-c{check}"),
                    &xz,
                    0,
                    &SCHEDULES[..4],
                    1 << 20,
                );
            }
        }
    }
}
