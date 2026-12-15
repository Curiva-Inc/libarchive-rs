//! Fixed-seed mutation fuzzing (>= 2000 mutants per filter) plus concatenated
//! streams, trailing garbage, truncation at every length and the synthetic rpm.

use rfilters_difftest::*;

fn small_sets() -> Vec<(&'static str, Vec<u8>)> {
    datasets()
        .into_iter()
        .filter(|(n, _)| *n != "empty")
        .map(|(n, d)| (n, d[..d.len().min(3000)].to_vec()))
        .collect()
}

/// A minimal but structurally valid rpm: lead, signature header, padding,
/// metadata header, then a gzip payload.
pub fn make_rpm(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 96];
    v[..4].copy_from_slice(&[0xED, 0xAB, 0xEE, 0xDB]);
    v[4] = 3;
    let header = |nindex: u32, data: &[u8]| {
        let mut h = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        h.extend_from_slice(&nindex.to_be_bytes());
        h.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for i in 0..nindex {
            h.extend_from_slice(&[0, 0, 0, i as u8, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 1]);
        }
        h.extend_from_slice(data);
        h
    };
    v.extend(header(2, b"signature data\0\0"));
    while !v.len().is_multiple_of(8) {
        v.push(0);
    }
    v.extend(header(3, b"meta data of the package\0"));
    v.extend_from_slice(payload);
    v
}

fn bases(filter: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (_, d) in small_sets() {
        match filter {
            "rpm" => out.push(make_rpm(&c_compress(&d, "gzip", &[]))),
            "uu" => out.push(c_compress(&d, "uuencode", &[])),
            "lrzip" => out.push([b"LRZI\0\x06".as_slice(), &d].concat()),
            "lzop" => out.push([b"\x89LZO\0\r\n\x1a\n".as_slice(), &d].concat()),
            "grzip" => out.push(
                [
                    &[
                        0x47, 0x52, 0x5a, 0x69, 0x70, 0x49, 0x49, 0x00, 0x02, 0x04, 0x3a, 0x29,
                    ][..],
                    &d,
                ]
                .concat(),
            ),
            f => out.push(c_compress(&d, f, &[])),
        }
    }
    if filter == "lz4" {
        for o in [
            "lz4:block-dependence=1",
            "lz4:block-checksum=1",
            "lz4:stream-checksum=0",
        ] {
            out.push(c_compress(&small_sets()[3].1, "lz4", &[o]));
        }
    }
    out
}

fn fuzz_filter(filter: &str, seed: u64, count: usize) {
    let bases = bases(filter);
    let mut rng = Rng(seed);
    let mut errors = 0;
    let mut ok = 0;
    for i in 0..count {
        let base = &bases[rng.below(bases.len())];
        let m = mutate(&mut rng, base);
        let chunk = [None, None, Some(1), Some(13), Some(1000)][rng.below(5)];
        let fl: Vec<&str> = if i % 3 == 0 { vec![] } else { vec![filter] };
        let c = c_read(&m, &fl, chunk);
        let r = rust_read(&m, &fl, chunk);
        assert_same(
            &format!("{filter} mutant {i} chunk {chunk:?} filters {fl:?}"),
            &c,
            &r,
        );
        if c.data_err.is_some() || c.open_err.is_some() {
            errors += 1;
        } else {
            ok += 1;
        }
    }
    println!("{filter}: {count} mutants ({errors} error outcomes, {ok} clean)");
    assert!(errors > 50, "{filter}: mutants rarely fail ({errors})");
}

macro_rules! fuzz {
    ($name:ident, $f:expr, $seed:expr) => {
        #[test]
        fn $name() {
            fuzz_filter($f, $seed, 2500);
        }
    };
}
fuzz!(fuzz_gzip, "gzip", 1);
fuzz!(fuzz_bzip2, "bzip2", 2);
fuzz!(fuzz_xz, "xz", 3);
fuzz!(fuzz_lzma, "lzma", 4);
fuzz!(fuzz_lzip, "lzip", 5);
fuzz!(fuzz_lz4, "lz4", 6);
fuzz!(fuzz_zstd, "zstd", 7);
fuzz!(fuzz_compress, "compress", 8);
fuzz!(fuzz_uu, "uu", 9);
fuzz!(fuzz_rpm, "rpm", 10);
fuzz!(fuzz_lrzip, "lrzip", 11);
fuzz!(fuzz_lzop, "lzop", 12);
fuzz!(fuzz_grzip, "grzip", 13);

#[test]
fn concatenated_and_garbage() {
    let mut n = 0;
    let sets = small_sets();
    for flt in ["gzip", "bzip2", "xz", "lzma", "lzip", "lz4", "zstd"] {
        let a = c_compress(&sets[2].1, flt, &[]);
        let b = c_compress(&sets[3].1, flt, &[]);
        let c = c_compress(&sets[0].1, flt, &[]);
        let garbage: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("two", [a.clone(), b.clone()].concat()),
            ("three", [a.clone(), b.clone(), c.clone()].concat()),
            ("garbage", [a.clone(), garbage.clone()].concat()),
            (
                "two+garbage",
                [a.clone(), b.clone(), garbage.clone()].concat(),
            ),
            ("zeros", [a.clone(), vec![0u8; 100]].concat()),
            ("garbage-first", [garbage.clone(), a.clone()].concat()),
        ];
        for (cn, bytes) in cases {
            for chunk in [None, Some(1), Some(50), Some(4096)] {
                for fl in [vec![flt], vec![]] {
                    let c = c_read(&bytes, &fl, chunk);
                    let r = rust_read(&bytes, &fl, chunk);
                    assert_same(&format!("{flt}/{cn}/{fl:?}/{chunk:?}"), &c, &r);
                    n += 1;
                }
            }
        }
    }
    // skippable frames in lz4 / zstd
    for flt in ["lz4", "zstd"] {
        let a = c_compress(&sets[3].1, flt, &[]);
        let skip = |n: usize| {
            let mut v = 0x184D2A50u32.to_le_bytes().to_vec();
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v.extend(std::iter::repeat_n(0xAA, n));
            v
        };
        for bytes in [
            [skip(10), a.clone()].concat(),
            [skip(0), skip(5), a.clone(), skip(9), a.clone()].concat(),
            [a.clone(), skip(100)].concat(),
            [skip(70000), a.clone()].concat(),
            [skip(3), skip(4)].concat(),
        ] {
            for chunk in [None, Some(7)] {
                for fl in [vec![flt], vec![]] {
                    let c = c_read(&bytes, &fl, chunk);
                    let r = rust_read(&bytes, &fl, chunk);
                    assert_same(&format!("{flt}/skippable/{fl:?}/{chunk:?}"), &c, &r);
                    n += 1;
                }
            }
        }
    }
    println!("{n} comparisons");
}

#[test]
fn truncation_every_length() {
    let mut n = 0;
    for flt in [
        "gzip", "bzip2", "xz", "lzma", "lzip", "lz4", "zstd", "compress", "uu",
    ] {
        let src = if flt == "uu" { "uuencode" } else { flt };
        let full = c_compress(&small_sets()[2].1[..600], src, &[]);
        for len in 0..=full.len() {
            let c = c_read(&full[..len], &[flt], None);
            let r = rust_read(&full[..len], &[flt], None);
            assert_same(&format!("{flt}/trunc {len}"), &c, &r);
            n += 1;
        }
    }
    // rpm structure truncated
    let rpm = make_rpm(&c_compress(&small_sets()[2].1, "gzip", &[]));
    for len in 0..=rpm.len().min(400) {
        let c = c_read(&rpm[..len], &[], None);
        let r = rust_read(&rpm[..len], &[], None);
        assert_same(&format!("rpm/trunc {len}"), &c, &r);
        n += 1;
    }
    let c = c_read(&rpm, &[], None);
    let r = rust_read(&rpm, &[], None);
    assert_same("rpm/full", &c, &r);
    assert_eq!(r.filters.len(), 3);
    assert!(
        r.data().len() > 100 && r.data_err.is_none(),
        "{:?} {:?} {} {:?}",
        r.data_err,
        r.open_err,
        r.data().len(),
        r.filters
    );
    println!("{n} comparisons");
}

#[test]
fn filter_chains() {
    // uu(gzip(bzip2(data))) etc: several filters stacked.
    let d = &small_sets()[3].1;
    let layers = ["gzip", "bzip2", "xz", "zstd", "lz4", "lzip", "compress"];
    let mut n = 0;
    for a in layers {
        for b in layers {
            let inner = c_compress(d, a, &[]);
            let outer = c_compress(&inner, b, &[]);
            let x = [vec![], vec![a, b]];
            for fl in x {
                let c = c_read(&outer, &fl, None);
                let r = rust_read(&outer, &fl, None);
                assert_same(&format!("{b}({a})/{fl:?}"), &c, &r);
                if fl.is_empty() {
                    assert_eq!(r.filters.len(), 3, "{:?}", r.filters);
                    assert_eq!(r.data(), *d);
                }
                n += 1;
            }
        }
    }
    let uu = c_compress(&c_compress(d, "gzip", &[]), "uuencode", &[]);
    let c = c_read(&uu, &[], None);
    let r = rust_read(&uu, &[], None);
    assert_same("gzip+uu", &c, &r);
    assert_eq!(r.data(), *d);
    println!("{n} comparisons");
}
