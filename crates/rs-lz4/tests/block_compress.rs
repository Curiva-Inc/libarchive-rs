mod common;
use common::*;

fn accels() -> Vec<i32> {
    let mut v: Vec<i32> = (-2..=70).collect();
    v.extend([
        99,
        100,
        101,
        127,
        128,
        255,
        256,
        257,
        1000,
        4095,
        4096,
        9999,
        32767,
        32768,
        65535,
        65536,
        65537,
        65538,
        100000,
        i32::MAX,
        i32::MIN,
    ]);
    v
}

fn check_default(name: &str, data: &[u8]) {
    let bound = rs_lz4::compress_bound(data.len() as i32) as usize;
    assert_eq!(bound as i32, lz4_oracle::compress_bound(data.len() as i32));
    // exact bound, exact fit, one too small, tiny
    let mut caps = vec![bound, bound + 7];
    let mut a = vec![0u8; bound + 7];
    let ra = lz4_oracle::compress_default(data, &mut a[..bound]);
    if ra > 0 {
        caps.push(ra as usize);
        caps.push(ra as usize - 1);
        caps.push(ra as usize + 1);
    }
    caps.extend([0usize, 1, 2, 5, 16]);
    for cap in caps {
        let mut c = vec![0xAAu8; cap];
        let mut r = vec![0xAAu8; cap];
        let rc = lz4_oracle::compress_default(data, &mut c);
        let rr = rs_lz4::block::compress_default(data, &mut r);
        assert_eq!(rc, rr, "{name} cap={cap}: default ret");
        if rc > 0 {
            assert_eq!(
                &c[..rc as usize],
                &r[..rr as usize],
                "{name} cap={cap}: default bytes"
            );
        }
    }
}

fn check_fast(name: &str, data: &[u8], accel: i32) {
    let bound = rs_lz4::compress_bound(data.len() as i32) as usize;
    let mut c = vec![0u8; bound];
    let mut r = vec![0u8; bound];
    let rc = lz4_oracle::compress_fast(data, &mut c, accel);
    let rr = rs_lz4::block::compress_fast(data, &mut r, accel);
    assert_eq!(rc, rr, "{name} accel={accel}: ret");
    assert_eq!(
        &c[..rc as usize],
        &r[..rr as usize],
        "{name} accel={accel}: bytes"
    );
}

#[test]
fn default_matches_oracle_on_corpus() {
    for s in corpus() {
        check_default(&s.name, &s.data);
    }
}

#[test]
fn fast_all_accelerations_on_corpus() {
    for s in corpus() {
        let accs = if s.data.len() > 300_000 {
            vec![1, 2, 3, 7, 64, 1000, 65537, 65538, -1]
        } else {
            accels()
        };
        for a in accs {
            check_fast(&s.name, &s.data, a);
        }
    }
}

#[test]
fn fast_every_acceleration_1_to_65537_small() {
    // exhaustive acceleration sweep on a few inputs of different shapes
    let inputs = [
        mixed(70_000, 1),
        text(20_000, 2),
        random(5_000, 3),
        runs(66_000, 4),
    ];
    for (i, d) in inputs.iter().enumerate() {
        for a in 1..=65537 {
            // keep this cheap: only compare on a stride after 128
            if a > 128 && a % 251 != 0 && a != 65537 && a != 65536 {
                continue;
            }
            check_fast(&format!("sweep{i}"), d, a);
        }
    }
}

#[test]
fn fast_limited_output_boundaries() {
    for s in corpus().into_iter().filter(|s| s.data.len() < 300_000) {
        let bound = rs_lz4::compress_bound(s.data.len() as i32) as usize;
        let mut c = vec![0u8; bound];
        let full = lz4_oracle::compress_fast(&s.data, &mut c, 1);
        if full <= 0 {
            continue;
        }
        for cap in [
            full - 1,
            full,
            full + 1,
            full / 2,
            (full as usize).saturating_sub(17) as i32,
        ] {
            if cap < 0 {
                continue;
            }
            let mut c = vec![0u8; cap as usize];
            let mut r = vec![0u8; cap as usize];
            let rc = lz4_oracle::compress_fast(&s.data, &mut c, 1);
            let rr = rs_lz4::block::compress_fast(&s.data, &mut r, 1);
            assert_eq!(rc, rr, "{} cap={cap}", s.name);
            if rc > 0 {
                assert_eq!(&c[..rc as usize], &r[..rr as usize]);
            }
        }
    }
}

#[test]
fn boundary_sizes_4m() {
    for s in boundary_samples() {
        for a in [1, 5, 100] {
            check_fast(&s.name, &s.data, a);
        }
        check_default(&s.name, &s.data);
    }
}

#[test]
fn big_8mb_mixed() {
    let d = big_mixed();
    for a in [1, 2, 9, 1000, 65537] {
        check_fast("mixed8m", &d, a);
    }
}

#[test]
fn dest_size_matches_oracle() {
    for s in corpus() {
        let n = s.data.len();
        let bound = rs_lz4::compress_bound(n as i32) as usize;
        let mut targets: Vec<usize> = vec![
            1, 2, 5, 8, 13, 16, 20, 21, 22, 30, 64, 100, 255, 256, 257, 300, 1000, 4096, 65535,
            65536, 70000,
        ];
        targets.push(bound);
        targets.push(bound + 1);
        targets.push(n / 2);
        targets.push(n / 3 + 1);
        for t in targets {
            if t == 0 || t > bound + 100 {
                continue;
            }
            let mut c = vec![0u8; t];
            let mut r = vec![0u8; t];
            let mut sc = n as i32;
            let mut sr = n as i32;
            let rc = lz4_oracle::compress_dest_size(&s.data, &mut c, &mut sc);
            let rr = rs_lz4::block::compress_dest_size(&s.data, &mut r, &mut sr);
            assert_eq!((rc, sc), (rr, sr), "{} target={t}", s.name);
            if rc > 0 {
                assert_eq!(
                    &c[..rc as usize],
                    &r[..rr as usize],
                    "{} target={t}",
                    s.name
                );
            }
        }
    }
}
