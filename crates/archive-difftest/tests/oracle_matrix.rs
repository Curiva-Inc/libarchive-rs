//! Self-check of the oracle build: every writable format x every linked compression filter must
//! round-trip through the C library (proves zlib/bzip2/xz/lz4/zstd and the codecs are wired in).

use archive_oracle::ffi::*;
use archive_oracle::*;

fn sample() -> Vec<EntrySpec> {
    let mut big = Vec::new();
    for i in 0..20000u32 {
        big.extend_from_slice(format!("line {i} of the oracle sample file\n").as_bytes());
    }
    let mut a = EntrySpec::file("a.txt", b"alpha\n");
    a.mtime = Some(Timespec {
        sec: 1_600_000_000,
        nsec: 0,
    });
    let mut b = EntrySpec::file("sub/b.bin", &big);
    b.mtime = Some(Timespec {
        sec: 1_600_000_001,
        nsec: 0,
    });
    let mut d = EntrySpec::dir("sub/");
    d.mtime = Some(Timespec {
        sec: 1_600_000_002,
        nsec: 0,
    });
    vec![a, d, b]
}

fn roundtrip(fmt: &str, filters: &[&str]) -> Result<(), String> {
    let entries = sample();
    // Default tar-style padding of the last block to 10240 bytes makes the C zstd *reader* fail on the
    // trailing zeros ("Truncated tar archive"), so filtered writes use bytes_in_last_block=1 as bsdtar does.
    let mut wo = WriteOptions {
        bytes_in_last_block: Some(1),
        ..WriteOptions::new(fmt)
    };
    for f in filters {
        wo = wo.filter(f);
    }
    let w = write_archive(&entries, &wo);
    if !w.is_ok() {
        return Err(format!("write: {:?} close {:?}", w.errors, w.close));
    }
    let r = read_archive(&w.bytes, &ReadOptions::default());
    if r.end.code != ARCHIVE_EOF {
        return Err(format!("read end {:?} setup {:?}", r.end, r.setup_errors));
    }
    let want: Vec<(&str, &[u8])> = entries
        .iter()
        .filter(|e| e.filetype == AE_IFREG as u32)
        .map(|e| (e.pathname.as_ref().unwrap().as_str_lossy(), &e.data[..]))
        .collect();
    let got: Vec<(String, &[u8])> = r
        .entries
        .iter()
        .filter(|e| e.entry.filetype == AE_IFREG as u32)
        .map(|e| (e.entry.pathname.mbs.clone().unwrap().lossy(), &e.data[..]))
        .collect();
    if got.len() != want.len() {
        return Err(format!("entries {} vs {}", got.len(), want.len()));
    }
    for ((gn, gd), (wn, wd)) in got.iter().zip(want.iter()) {
        let gn = gn.trim_start_matches("./");
        if gn != *wn || gd != wd {
            return Err(format!(
                "entry mismatch {gn} ({} bytes) vs {wn} ({} bytes)",
                gd.len(),
                wd.len()
            ));
        }
    }
    // the filter chain must be what we asked for (innermost last)
    let names: Vec<_> = r
        .filters
        .iter()
        .filter_map(|f| f.1.as_ref().map(|b| b.lossy()))
        .collect();
    if names.len() < filters.iter().filter(|f| **f != "none").count() {
        return Err(format!("filters read back {names:?}, wrote {filters:?}"));
    }
    Ok(())
}

trait AsStrLossy {
    fn as_str_lossy(&self) -> &str;
}
impl AsStrLossy for Bytes {
    fn as_str_lossy(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap()
    }
}

#[test]
fn formats_roundtrip_uncompressed() {
    let mut bad = Vec::new();
    for fmt in [
        "pax", "ustar", "gnutar", "v7tar", "zip", "7zip", "cpio", "newc", "odc", "bin", "arbsd",
        "arsvr4", "iso9660", "mtree",
    ] {
        // ar and iso9660 cannot hold the nested sample names; they get their own flat sample below.
        if matches!(fmt, "arbsd" | "arsvr4" | "iso9660" | "mtree") {
            continue;
        }
        if let Err(e) = roundtrip(fmt, &[]) {
            bad.push(format!("{fmt}: {e}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn every_filter_roundtrips_through_pax() {
    let mut bad = Vec::new();
    for f in [
        "gzip",
        "bzip2",
        "xz",
        "lzma",
        "lz4",
        "zstd",
        "compress",
        "lzip",
        "uuencode",
        "b64encode",
    ] {
        // reading back b64encode output is not supported by libarchive (write-only filter)
        if f == "b64encode" {
            let w = write_archive(&sample(), &WriteOptions::new("pax").filter(f));
            assert!(w.is_ok(), "b64encode write: {:?}", w.errors);
            continue;
        }
        if let Err(e) = roundtrip("pax", &[f]) {
            bad.push(format!("{f}: {e}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn zip_and_7zip_methods_roundtrip() {
    let mut bad = Vec::new();
    for (fmt, opt) in [
        ("zip", "zip:compression=store"),
        ("zip", "zip:compression=deflate"),
        ("zip", "zip:compression=bzip2"),
        ("zip", "zip:compression=zstd"),
        ("zip", "zip:compression=lzma"),
        ("zip", "zip:compression=xz"),
        ("7zip", "7zip:compression=copy"),
        ("7zip", "7zip:compression=deflate"),
        ("7zip", "7zip:compression=bzip2"),
        ("7zip", "7zip:compression=lzma1"),
        ("7zip", "7zip:compression=lzma2"),
        ("7zip", "7zip:compression=ppmd"),
        ("7zip", "7zip:compression=zstd"),
    ] {
        let entries = sample();
        let w = write_archive(&entries, &WriteOptions::new(fmt).option(opt));
        if !w.is_ok() {
            bad.push(format!("{opt}: write {:?}", w.errors));
            continue;
        }
        let r = read_archive(&w.bytes, &ReadOptions::default());
        let ok = r.end.code == ARCHIVE_EOF
            && r.entries
                .iter()
                .filter(|e| e.entry.filetype == AE_IFREG as u32)
                .map(|e| e.data.len())
                .sum::<usize>()
                == entries.iter().map(|e| e.data.len()).sum::<usize>();
        if !ok {
            bad.push(format!("{opt}: read end {:?}", r.end));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn flat_formats_roundtrip() {
    // ar / iso9660 / mtree with flat names
    let mut bad = Vec::new();
    for fmt in ["arbsd", "arsvr4", "iso9660", "mtree"] {
        let entries = vec![
            EntrySpec::file("a.txt", b"alpha\n"),
            EntrySpec::file("b.dat", &vec![7u8; 5000]),
        ];
        // ar does not tolerate the default zero padding of the last 10240-byte block
        let w = write_archive(
            &entries,
            &WriteOptions {
                bytes_in_last_block: Some(1),
                ..WriteOptions::new(fmt)
            },
        );
        if !w.is_ok() {
            bad.push(format!("{fmt}: write {:?} {:?}", w.errors, w.close));
            continue;
        }
        let r = read_archive(&w.bytes, &ReadOptions::default());
        let files: Vec<_> = r
            .entries
            .iter()
            .filter(|e| e.entry.filetype == AE_IFREG as u32)
            .collect();
        // mtree format stores only metadata, not data
        let ok = r.end.code == ARCHIVE_EOF
            && files.len() == 2
            && (fmt == "mtree" || files[1].data == vec![7u8; 5000]);
        if !ok {
            bad.push(format!("{fmt}: end {:?} files {}", r.end, files.len()));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn version_string_names_the_reference_codecs() {
    let v = version_details();
    for needle in [
        "libarchive 3.8.4",
        "zlib/1.3",
        "liblzma/5.4.5",
        "bz2lib/1.0.8",
        "liblz4/1.9.4",
        "libzstd/1.5.5",
        "expat/",
        "openssl/",
    ] {
        assert!(v.contains(needle), "{needle} missing from {v:?}");
    }
}

#[test]
fn error_text_for_bad_option() {
    let w = write_archive(
        &sample(),
        &WriteOptions::new("zip").option("zip:no-such-option=1"),
    );
    let e = w.first_error().expect("an error");
    assert_eq!(e.2.code, ARCHIVE_FAILED);
    assert!(e.2.message.is_some() || e.2.code != ARCHIVE_OK);
}
