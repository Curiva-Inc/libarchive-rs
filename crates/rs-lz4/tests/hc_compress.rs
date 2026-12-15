mod common;
use common::*;

fn check_hc(name: &str, data: &[u8], level: i32, cap: Option<usize>) {
    let bound = rs_lz4::compress_bound(data.len() as i32) as usize;
    let cap = cap.unwrap_or(bound);
    let mut c = vec![0u8; cap];
    let mut r = vec![0u8; cap];
    let rc = lz4_oracle::compress_hc(data, &mut c, level);
    let rr = rs_lz4::hc::compress_hc(data, &mut r, level);
    assert_eq!(rc, rr, "{name} level={level} cap={cap}: ret");
    if rc > 0 {
        assert_eq!(
            &c[..rc as usize],
            &r[..rr as usize],
            "{name} level={level} cap={cap}: bytes"
        );
    }
}

#[test]
fn hc_levels_on_corpus() {
    for s in corpus() {
        let levels: Vec<i32> = if s.data.len() > 500_000 {
            vec![2, 3, 5, 9, 10, 12]
        } else {
            (-1..=14).collect()
        };
        for l in levels {
            check_hc(&s.name, &s.data, l, None);
        }
    }
}

#[test]
fn hc_limited_output() {
    for s in corpus().into_iter().filter(|s| s.data.len() < 200_000) {
        let bound = rs_lz4::compress_bound(s.data.len() as i32) as usize;
        for level in [2, 3, 6, 9, 10, 11, 12] {
            let mut c = vec![0u8; bound];
            let full = lz4_oracle::compress_hc(&s.data, &mut c, level);
            if full <= 0 {
                continue;
            }
            let f = full as usize;
            for cap in [f - 1, f, f + 1, f / 2, 0, 1, 5, 16] {
                check_hc(&s.name, &s.data, level, Some(cap));
            }
        }
    }
}

#[test]
fn hc_boundaries_4m() {
    for s in boundary_samples() {
        for level in [2, 3, 9, 10, 12] {
            check_hc(&s.name, &s.data, level, None);
        }
    }
}

#[test]
fn hc_8mb_mixed() {
    let d = big_mixed();
    for level in [2, 3, 4, 6, 9, 10, 11, 12] {
        check_hc("mixed8m", &d, level, None);
    }
}

#[test]
fn hc_dest_size() {
    for s in corpus() {
        let n = s.data.len();
        let bound = rs_lz4::compress_bound(n as i32) as usize;
        let targets = [
            1usize,
            2,
            5,
            13,
            16,
            22,
            40,
            100,
            256,
            1000,
            4096,
            65536,
            bound,
            bound + 10,
            n / 2 + 1,
        ];
        for level in [2, 3, 9, 10, 12] {
            if n > 300_000 && level > 3 {
                continue;
            }
            for &t in &targets {
                if t == 0 || t > bound + 100 {
                    continue;
                }
                let mut c = vec![0u8; t];
                let mut r = vec![0u8; t];
                let mut sc = n as i32;
                let mut sr = n as i32;
                let rc = lz4_oracle::compress_hc_dest_size(&s.data, &mut c, &mut sc, level);
                let mut st = rs_lz4::hc::StreamHc::new();
                let rr =
                    rs_lz4::hc::compress_hc_dest_size(&mut st, &s.data, &mut r, &mut sr, level);
                assert_eq!((rc, sc), (rr, sr), "{} level={level} target={t}", s.name);
                if rc > 0 {
                    assert_eq!(
                        &c[..rc as usize],
                        &r[..rr as usize],
                        "{} level={level} target={t}",
                        s.name
                    );
                }
            }
        }
    }
}
