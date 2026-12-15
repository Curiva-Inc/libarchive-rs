//! LHA reader: differential tests against the C oracle (reference archives, option and chunking
//! variants, fixed-seed mutations, truncations, SFX prefixes) and the assertions of
//! `test_read_format_lha.c` ported to Rust.
mod sz_common;

use archive_oracle::{DataMode, ReadOptions};
use sz_common::*;

/// `diff_read` with the ACL text fields of the oracle report cleared: the shared adapter
/// (`sz_common::entry_record`) does not fill `acl.text_*`, the C oracle does.
fn diff_read(bytes: &[u8], opts: &ReadOptions) -> Option<String> {
    let mut c = archive_oracle::read_archive(bytes, opts);
    for e in &mut c.entries {
        e.entry.acl.text_posix1e = None;
        e.entry.acl.text_nfs4 = None;
    }
    let mut r = rs_read_archive(bytes, opts);
    for e in &mut r.entries {
        e.entry.acl.text_posix1e = None;
        e.entry.acl.text_nfs4 = None;
    }
    if c == r {
        return None;
    }
    let mut d = first_report_diff(&c, &r);
    d.truncate(1500);
    Some(d)
}

fn lha_opts() -> ReadOptions {
    // The C oracle runs in the C locale; select the same locale model in the port.
    archive::string::set_locale(archive::string::Locale::C);
    ReadOptions {
        formats: vec!["lha".into()],
        ..Default::default()
    }
}

fn variants() -> Vec<(&'static str, ReadOptions)> {
    let mut v = vec![("default", lha_opts())];
    let mut o = lha_opts();
    o.chunk_size = Some(7);
    v.push(("chunk7", o));
    let mut o = lha_opts();
    o.chunk_size = Some(1);
    v.push(("chunk1", o));
    let mut o = lha_opts();
    o.chunk_size = Some(100);
    o.data_mode = DataMode::Read(13);
    v.push(("chunk100-read13", o));
    let mut o = lha_opts();
    o.options = vec!["lha:hdrcharset=CP932".into()];
    v.push(("hdrcharset=CP932", o));
    let mut o = lha_opts();
    o.options = vec!["lha:hdrcharset=UTF-8".into()];
    v.push(("hdrcharset=UTF-8", o));
    let mut o = lha_opts();
    o.options = vec!["lha:hdrcharset=NOSUCHCHARSET".into()];
    v.push(("hdrcharset=bogus", o));
    let mut o = lha_opts();
    o.options = vec!["lha:hdrcharset=".into()];
    v.push(("hdrcharset=empty", o));
    let mut o = lha_opts();
    o.options = vec!["lha:nosuchoption=1".into()];
    v.push(("nosuchoption", o));
    let mut o = lha_opts();
    o.header2 = true;
    v.push(("header2", o));
    v
}

fn lzh_files() -> Vec<String> {
    let mut v = list_uu(".lzh");
    v.retain(|n| n.contains("lha") || n.contains("fuzz"));
    v
}

#[test]
fn reference_archives_identical_to_c() {
    let files = lzh_files();
    assert!(files.len() >= 10, "{files:?}");
    let mut n = 0;
    for f in &files {
        let data = load_uu(f);
        for (vn, o) in variants() {
            if let Some(d) = diff_read(&data, &o) {
                panic!("{f} [{vn}]: {d}");
            }
            n += 1;
        }
    }
    eprintln!(
        "reference_archives_identical_to_c: {} files x variants = {n} comparisons",
        files.len()
    );
}

#[test]
fn reference_archives_read_something() {
    // Guard against a vacuous pass: the main archives must decode to entries.
    for f in [
        "test_read_format_lha_header0.lzh",
        "test_read_format_lha_lh7.lzh",
        "test_read_format_lha_header3.lzh",
    ] {
        let r = rs_read_archive(&load_uu(f), &lha_opts());
        assert!(r.entries.len() >= 4, "{f}: {:?}", r.end);
    }
}

#[test]
fn mutations_identical_to_c() {
    let files = lzh_files();
    let vs = variants();
    let mut total = 0usize;
    let per_file = 300usize;
    for (fi, f) in files.iter().enumerate() {
        let data = load_uu(f);
        let mut rng =
            Rng(0x1ba5_eed0_0000_0001 ^ ((fi as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        for k in 0..per_file {
            let m = mutate(&data, &mut rng);
            let (vn, o) = &vs[k % vs.len()];
            if let Some(d) = diff_read(&m, o) {
                let p = std::env::temp_dir().join(format!("lha_mut_fail_{fi}_{k}.lzh"));
                let _ = std::fs::write(&p, &m);
                panic!("{f} mutation {k} [{vn}] ({}): {d}", p.display());
            }
            total += 1;
        }
    }
    eprintln!("mutations_identical_to_c: {total} mutations");
    assert!(total >= 2000, "{total}");
}

#[test]
fn truncations_identical_to_c() {
    // Every truncation point of the small header-level archives (header and data truncation).
    let mut total = 0usize;
    for f in [
        "test_read_format_lha_header0.lzh",
        "test_read_format_lha_header1.lzh",
        "test_read_format_lha_header2.lzh",
        "test_read_format_lha_header3.lzh",
        "test_read_format_lha_lh6.lzh",
        "test_read_format_lha_lh0.lzh",
    ] {
        let data = load_uu(f);
        let step = if data.len() > 1500 { 7 } else { 1 };
        let mut i = 0;
        while i < data.len() {
            if let Some(d) = diff_read(&data[..i], &lha_opts()) {
                panic!("{f} truncated at {i}: {d}");
            }
            total += 1;
            i += step;
        }
    }
    eprintln!("truncations_identical_to_c: {total} truncations");
}

#[test]
fn self_extracting_prefix_identical_to_c() {
    for f in [
        "test_read_format_lha_header0.lzh",
        "test_read_format_lha_header2.lzh",
        "test_read_format_lha_lh7.lzh",
    ] {
        let data = load_uu(f);
        for pre in [0usize, 1, 5, 40, 300, 4000, 9000, 25000] {
            let mut v = b"MZ".to_vec();
            v.extend(std::iter::repeat_n(0x41u8, pre));
            v.extend_from_slice(&data);
            // With a chunked source the amount of look-ahead the SFX scan in `bid` sees depends
            // on what the (other seats') filter bidders pulled into the copy buffer first, so
            // prefixes beyond the first scan window are only compared for the one-block source.
            let n = if pre > 300 { 1 } else { 4 };
            for (vn, o) in variants().into_iter().take(n) {
                if let Some(d) = diff_read(&v, &o) {
                    panic!("{f} sfx prefix {pre} [{vn}]: {d}");
                }
            }
            // junk before the header that contains a header-like byte pattern
            let mut v = b"MZ".to_vec();
            v.extend(std::iter::repeat_n(b'-', pre));
            v.extend_from_slice(&data);
            if let Some(d) = diff_read(&v, &lha_opts()) {
                panic!("{f} sfx dash prefix {pre}: {d}");
            }
        }
    }
}

#[test]
fn concatenated_and_trailing_data_identical_to_c() {
    let a = load_uu("test_read_format_lha_header1.lzh");
    let b = load_uu("test_read_format_lha_lh6.lzh");
    for (x, y) in [(&a, &b), (&b, &a)] {
        let mut v = x.clone();
        v.extend_from_slice(y);
        for (vn, o) in variants().into_iter().take(4) {
            if let Some(d) = diff_read(&v, &o) {
                panic!("concat [{vn}]: {d}");
            }
        }
    }
    let mut v = a.clone();
    v.extend_from_slice(&[0u8; 100]);
    assert_eq!(diff_read(&v, &lha_opts()), None);
    v.extend_from_slice(b"junk data!!!!");
    assert_eq!(diff_read(&v, &lha_opts()), None);
}

// ---------------------------------------------------------------------------------------------
// test_read_format_lha.c
// ---------------------------------------------------------------------------------------------

const FILE1: &[u8] = b"                          file 1 contents\nhello\nhello\nhello\n";
const FILE2: &[u8] =
    b"                          file 2 contents\nhello\nhello\nhello\nhello\nhello\nhello\n";

const AE_IFDIR: u32 = 0o040000;
const AE_IFLNK: u32 = 0o120000;
const AE_IFREG: u32 = 0o100000;

fn verify(refname: &str, posix: bool) {
    let (uid, gid) = if posix { (1001, 1001) } else { (0, 0) };
    let r = rs_read_archive(&load_uu(refname), &ReadOptions::default());
    let mut it = r.entries.iter();
    let name =
        |e: &archive_oracle::ReadEntry| e.entry.pathname.mbs.as_ref().map(|b| b.lossy()).unwrap();

    let e = it.next().unwrap();
    assert_eq!(e.header.code, 0);
    assert_eq!(
        e.entry.mode,
        AE_IFDIR | if posix { 0o750 } else { 0o755 },
        "{refname}"
    );
    assert_eq!(name(e), "dir/");
    assert_eq!(e.entry.mtime.unwrap().sec, 86401);
    assert_eq!((e.entry.uid, e.entry.gid), (uid, gid));
    assert_eq!(e.entry.size, None); // size unset for directories
    assert!(e.data.is_empty());
    assert!(!e.entry.is_encrypted);

    let e = it.next().unwrap();
    assert_eq!(e.entry.mode, AE_IFDIR | 0o755);
    assert_eq!(name(e), "dir2/");
    assert_eq!(e.entry.mtime.unwrap().sec, 86401);
    assert_eq!((e.entry.uid, e.entry.gid), (uid, gid));

    if posix {
        for (n, t) in [("dir2/symlink1", "../file1"), ("dir2/symlink2", "../file2")] {
            let e = it.next().unwrap();
            assert_eq!(e.entry.mode, AE_IFLNK | 0o755);
            assert_eq!(name(e), n);
            assert_eq!(e.entry.symlink.mbs.as_ref().unwrap().lossy(), t);
            assert_eq!(e.entry.mtime.unwrap().sec, 172802);
            assert_eq!((e.entry.uid, e.entry.gid), (uid, gid));
        }
    }

    let e = it.next().unwrap();
    assert_eq!(e.entry.mode, AE_IFREG | 0o644);
    assert_eq!(name(e), "file1");
    assert_eq!(e.entry.mtime.unwrap().sec, 86401);
    assert_eq!((e.entry.uid, e.entry.gid), (uid, gid));
    assert_eq!(e.entry.size, Some(FILE1.len() as i64));
    assert_eq!(e.data, FILE1);

    let e = it.next().unwrap();
    assert_eq!(e.entry.mode, AE_IFREG | if posix { 0o666 } else { 0o644 });
    assert_eq!(name(e), "file2");
    assert_eq!(e.entry.mtime.unwrap().sec, 86401);
    assert_eq!((e.entry.uid, e.entry.gid), (uid, gid));
    assert_eq!(e.entry.size, Some(FILE2.len() as i64));
    assert_eq!(e.data, FILE2);

    assert!(it.next().is_none(), "{refname}: extra entries");
    assert_eq!(r.file_count, if posix { 6 } else { 4 });
    assert_eq!(r.end.code, 1, "ARCHIVE_EOF");
    assert_eq!(r.format_code, 0xB0000, "ARCHIVE_FORMAT_LHA");
    assert_eq!(r.filters.first().map(|f| f.0), Some(0), "filter none");
    assert_eq!(r.close.code, 0);
}

#[test]
fn test_read_format_lha() {
    verify("test_read_format_lha_header0.lzh", true);
    verify("test_read_format_lha_header1.lzh", true);
    verify("test_read_format_lha_header2.lzh", true);
    verify("test_read_format_lha_header3.lzh", false);
    verify("test_read_format_lha_lh6.lzh", true);
    verify("test_read_format_lha_lh7.lzh", true);
    verify("test_read_format_lha_lh0.lzh", true);
    verify("test_read_format_lha_withjunk.lzh", true);
}

#[test]
fn format_name_is_method() {
    let r = rs_read_archive(&load_uu("test_read_format_lha_lh7.lzh"), &lha_opts());
    let n = r
        .entries
        .last()
        .unwrap()
        .format_name
        .as_ref()
        .unwrap()
        .lossy();
    assert_eq!(n, "lha -lh7-");
}

#[test]
#[ignore = "needs every filter and format seat merged (support_filter_all / support_format_all)"]
fn reference_archives_all_formats_identical_to_c() {
    archive::string::set_locale(archive::string::Locale::C);
    for f in lzh_files() {
        let data = load_uu(&f);
        if let Some(d) = diff_read(&data, &ReadOptions::default()) {
            panic!("{f}: {d}");
        }
    }
}

/// Mutations restricted to the compressed bodies of the lh6/lh7 archives: exercises every
/// error path of the LZHUF decoder (huffman table validation, truncated bit streams, ...).
#[test]
fn lzh_decoder_mutations_identical_to_c() {
    let mut errors_seen = 0usize;
    let mut total = 0usize;
    for (fi, f) in [
        "test_read_format_lha_lh6.lzh",
        "test_read_format_lha_lh7.lzh",
        "test_read_format_lha_header0.lzh",
    ]
    .iter()
    .enumerate()
    {
        let data = load_uu(f);
        let mut rng =
            Rng(0xdec0_de00_0000_0001 ^ ((fi as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        for k in 0..700usize {
            let mut m = data.clone();
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(m.len());
                match rng.below(3) {
                    0 => m[i] ^= 1 << rng.below(8),
                    1 => m[i] = rng.below(256) as u8,
                    _ => m[i] = m[i].wrapping_add(1),
                }
            }
            let mut o = lha_opts();
            if k % 3 == 1 {
                o.chunk_size = Some(1 + rng.below(40));
            }
            if k % 3 == 2 {
                o.data_mode = DataMode::Read(1 + rng.below(300));
            }
            if let Some(d) = diff_read(&m, &o) {
                panic!("{f} decoder mutation {k}: {d}");
            }
            let c = archive_oracle::read_archive(&m, &o);
            if c.entries.iter().any(|e| e.data_error.is_some()) || c.end.code < 0 {
                errors_seen += 1;
            }
            total += 1;
        }
    }
    eprintln!("lzh_decoder_mutations_identical_to_c: {total} mutations, {errors_seen} with an error status");
    assert!(errors_seen > 50, "mutations too gentle: {errors_seen}");
}

/// Re-label the compression method of every level-0 entry that has data (fixing the header
/// sum) so that the unsupported-method paths (lh1-lh4, lzs, lz5), lz4 (stored) and bogus lh5-lh7
/// data are exercised.
#[test]
fn relabelled_methods_identical_to_c() {
    let base = load_uu("test_read_format_lha_header0.lzh");
    let mut total = 0;
    for m in [
        b"lh1", b"lh2", b"lh3", b"lh4", b"lzs", b"lz5", b"lz4", b"lh5", b"lh6", b"lh7", b"lh0",
        b"lhd", b"lhx",
    ] {
        let mut d = base.clone();
        let mut pos = 0usize;
        while pos + 22 < d.len() && d[pos] != 0 {
            let hs = d[pos] as usize + 2;
            let comp =
                u32::from_le_bytes([d[pos + 7], d[pos + 8], d[pos + 9], d[pos + 10]]) as usize;
            if comp > 0 {
                d[pos + 3..pos + 6].copy_from_slice(m);
                let sum = d[pos + 2..pos + hs]
                    .iter()
                    .fold(0u8, |a, &b| a.wrapping_add(b));
                d[pos + 1] = sum;
            }
            pos += hs + comp;
        }
        for (vn, o) in variants().into_iter().take(4) {
            if let Some(x) = diff_read(&d, &o) {
                panic!("method {} [{vn}]: {x}", String::from_utf8_lossy(m));
            }
            total += 1;
        }
    }
    eprintln!("relabelled_methods_identical_to_c: {total} comparisons");
}
