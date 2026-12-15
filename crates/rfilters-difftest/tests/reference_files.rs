//! Every upstream reference `.uu` file, as text and decoded, through every
//! filter (all-filters bidding and each filter alone), several block sizes.

use rfilters_difftest::*;

fn files() -> Vec<(String, Vec<u8>)> {
    let dir = oracle_test_dir();
    let mut v: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".uu"))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn reference_uu_files() {
    let files = files();
    assert!(files.len() > 300, "found {} files", files.len());
    let mut n = 0;
    let mut decoded_nonempty = 0;
    for (name, text) in &files {
        // Decompression bomb: only compare the filter chain that bidding builds.
        let bomb = name.contains("recursive");
        let dec = uudecode(text);
        if !dec.is_empty() {
            decoded_nonempty += 1;
        }
        for (label, bytes) in [("text", text), ("decoded", &dec)] {
            let chunks: &[Option<usize>] = if bytes.len() < 4000 {
                &[None, Some(1), Some(7), Some(512)]
            } else {
                &[None, Some(1000), Some(65536)]
            };
            for &chunk in chunks {
                let c = c_read_ex(bytes, &[], chunk, !bomb);
                let r = rust_read_ex(bytes, &[], chunk, !bomb);
                assert_same(&format!("{name}/{label}/all/{chunk:?}"), &c, &r);
                n += 1;
            }
            for f in ALL_FILTERS {
                let c = c_read_ex(bytes, &[f], None, !bomb);
                let r = rust_read_ex(bytes, &[f], None, !bomb);
                assert_same(&format!("{name}/{label}/{f}"), &c, &r);
                n += 1;
            }
        }
    }
    println!(
        "{} files ({} decode non-empty), {n} comparisons",
        files.len(),
        decoded_nonempty
    );
}

/// The compressed reference streams decode to non-trivial data through the
/// matching filter (guards against both sides failing identically).
#[test]
fn reference_streams_decode() {
    let dir = oracle_test_dir();
    let cases = [
        ("test_compat_gzip_1.tgz.uu", "gzip"),
        ("test_compat_gzip_2.tgz.uu", "gzip"),
        ("test_compat_bzip2_1.tbz.uu", "bzip2"),
        ("test_compat_bzip2_2.tbz.uu", "bzip2"),
        ("test_compat_xz_1.txz.uu", "xz"),
        ("test_compat_lzip_1.tlz.uu", "lzip"),
        ("test_compat_lzip_3.lz.uu", "lzip"),
        ("test_compat_lzma_1.tlz.uu", "lzma"),
        ("test_compat_lz4_1.tar.lz4.uu", "lz4"),
        ("test_compat_lz4_B4.tar.lz4.uu", "lz4"),
        ("test_compat_lz4_B7BD.tar.lz4.uu", "lz4"),
        ("test_compat_lz4_skippable_frames_B4.tar.lz4.uu", "lz4"),
        ("test_compat_zstd_1.tar.zst.uu", "zstd"),
        ("test_compat_mac-1.tar.Z.uu", "compress"),
        ("test_compat_uudecode_large.tar.Z.uu", "compress"),
    ];
    for (f, flt) in cases {
        let dec = uudecode(&std::fs::read(dir.join(f)).unwrap());
        let r = rust_read(&dec, &[flt], None);
        assert!(r.open_err.is_none() && r.data_err.is_none(), "{f}: {r:?}");
        assert!(r.data().len() > 500, "{f}: {} bytes", r.data().len());
        assert!(
            r.filters[0].1.starts_with(flt) || flt == "compress",
            "{f}: {:?}",
            r.filters
        );
        let c = c_read(&dec, &[flt], None);
        assert_same(f, &c, &r);
    }
}
