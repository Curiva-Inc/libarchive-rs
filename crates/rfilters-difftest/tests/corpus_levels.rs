use rfilters_difftest::*;

#[test]
fn corpus_levels() {
    let mut n = 0;
    for (dn, data) in datasets() {
        let mut cases: Vec<(String, &str, Vec<String>)> = vec![];
        for l in 1..=9 {
            cases.push((
                format!("gzip{l}"),
                "gzip",
                vec![format!("gzip:compression-level={l}")],
            ));
            cases.push((
                format!("bzip2{l}"),
                "bzip2",
                vec![format!("bzip2:compression-level={l}")],
            ));
        }
        for l in 0..=9 {
            cases.push((
                format!("xz{l}"),
                "xz",
                vec![format!("xz:compression-level={l}")],
            ));
            cases.push((
                format!("lzma{l}"),
                "lzma",
                vec![format!("lzma:compression-level={l}")],
            ));
            cases.push((
                format!("lzip{l}"),
                "lzip",
                vec![format!("lzip:compression-level={l}")],
            ));
        }
        for l in [1, 3, 9] {
            cases.push((
                format!("lz4-{l}"),
                "lz4",
                vec![format!("lz4:compression-level={l}")],
            ));
        }
        for (name, extra) in [
            ("lz4-bd", "lz4:block-dependence=1"),
            ("lz4-sc0", "lz4:stream-checksum=0"),
            ("lz4-bc", "lz4:block-checksum=1"),
            ("lz4-b4", "lz4:block-size=4"),
            ("lz4-b5", "lz4:block-size=5"),
            ("lz4-b6", "lz4:block-size=6"),
        ] {
            cases.push((name.into(), "lz4", vec![extra.into()]));
        }
        for l in [1, 3, 9, 19, 22] {
            cases.push((
                format!("zstd{l}"),
                "zstd",
                vec![format!("zstd:compression-level={l}")],
            ));
        }
        cases.push(("compress".into(), "compress", vec![]));
        cases.push(("uuencode".into(), "uuencode", vec![]));
        for (cn, flt, opts) in cases {
            // The C lz4 writer crashes (SIGSEGV in the oracle) on empty input.
            if data.is_empty() && flt == "lz4" && cn.starts_with("lz4-") {
                continue;
            }
            let o: Vec<&str> = opts.iter().map(|s| s.as_str()).collect();
            eprintln!("case {dn}/{cn}");
            let bytes = c_compress(&data, flt, &o);
            for chunk in [None, Some(4096usize)] {
                for fl in [vec![flt], vec![]] {
                    let fl: Vec<&str> = if flt == "uuencode" && !fl.is_empty() {
                        vec!["uu"]
                    } else {
                        fl
                    };
                    let c = c_read(&bytes, &fl, chunk);
                    let r = rust_read(&bytes, &fl, chunk);
                    assert_same(&format!("{dn}/{cn}/{fl:?}/{chunk:?}"), &c, &r);
                    if !data.is_empty() {
                        assert_eq!(r.data(), data, "{dn}/{cn}: decoded payload");
                        assert!(c.data_err.is_none() && r.data_err.is_none());
                    }
                    n += 1;
                }
            }
        }
    }
    println!("{n} comparisons");
}
