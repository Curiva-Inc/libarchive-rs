//! Differential tests of the CAB reader against the C oracle, plus ports of the
//! assertions of `test_read_format_cab.c` / `test_read_format_cab_filename.c`.
mod sz_common;

use archive_oracle::{DataMode, ReadOptions};
use sz_common::*;

/// `diff_read` with the ACL text fields masked (the shared adapter's ACL-text rendering of a
/// mode-only ACL differs from the C and is not CAB-related).
fn diff_read(bytes: &[u8], opts: &ReadOptions) -> Option<String> {
    let mut c = archive_oracle::read_archive(bytes, opts);
    let mut r = rs_read_archive(bytes, opts);
    for rep in [&mut c, &mut r] {
        for e in rep.entries.iter_mut() {
            e.entry.acl.text_posix1e = None;
            e.entry.acl.text_nfs4 = None;
        }
    }
    if c == r {
        None
    } else {
        Some(first_report_diff(&c, &r))
    }
}

/// The C oracle process runs in the C locale; make the port's locale model match.
fn init() {
    archive::string::set_locale(archive::string::Locale::C);
}

fn cab_opts() -> ReadOptions {
    ReadOptions {
        formats: vec!["cab".into()],
        ..Default::default()
    }
}

fn reference_cabs() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for n in list_uu(".cab") {
        v.push((n.clone(), load_uu(&n)));
    }
    assert!(v.len() >= 5, "reference cab files missing: {}", v.len());
    v
}

fn variants() -> Vec<ReadOptions> {
    let mut v = Vec::new();
    v.push(cab_opts());
    v.push(ReadOptions {
        formats: vec![],
        ..Default::default()
    });
    for cs in [1usize, 7, 100, 4096] {
        v.push(ReadOptions {
            chunk_size: Some(cs),
            ..cab_opts()
        });
    }
    v.push(ReadOptions {
        data_mode: DataMode::None,
        ..cab_opts()
    });
    v.push(ReadOptions {
        data_mode: DataMode::Read(5),
        chunk_size: Some(333),
        ..cab_opts()
    });
    v.push(ReadOptions {
        header2: true,
        data_mode: DataMode::Read(1000),
        ..cab_opts()
    });
    v.push(ReadOptions {
        options: vec!["cab:hdrcharset=CP932".into()],
        ..cab_opts()
    });
    v.push(ReadOptions {
        options: vec!["cab:hdrcharset=UTF-8".into()],
        ..cab_opts()
    });
    v.push(ReadOptions {
        options: vec!["cab:hdrcharset=NOSUCH-CHARSET".into()],
        ..cab_opts()
    });
    v.push(ReadOptions {
        options: vec!["cab:hdrcharset=".into()],
        ..cab_opts()
    });
    v.push(ReadOptions {
        options: vec!["cab:bogus=1".into()],
        ..cab_opts()
    });
    v
}

#[test]
fn reference_files_match_oracle() {
    init();
    let mut n = 0;
    for (name, data) in reference_cabs() {
        for (i, o) in variants().iter().enumerate() {
            if let Some(d) = diff_read(&data, o) {
                panic!("{name} variant {i} {:?}: {}", o.options, compact(&d));
            }
            n += 1;
        }
    }
    eprintln!("reference comparisons: {n}");
}

fn mutation_run(name: &str, data: &[u8], seed: u64, count: usize, opts: &ReadOptions) -> usize {
    let mut rng = Rng(seed);
    let mut bad = 0;
    for k in 0..count {
        let m = mutate(data, &mut rng);
        if let Some(d) = diff_read(&m, opts) {
            bad += 1;
            if bad <= 3 {
                eprintln!("MUTATION DIFF {name} #{k}: {}", compact(&d));
            }
        }
    }
    bad
}

#[test]
fn mutated_reference_files_match_oracle() {
    init();
    let mut total = 0;
    let mut bad = 0;
    for (i, (name, data)) in reference_cabs().iter().enumerate() {
        let opts = if i % 2 == 0 {
            cab_opts()
        } else {
            ReadOptions {
                chunk_size: Some(61),
                ..cab_opts()
            }
        };
        bad += mutation_run(name, data, 0x1234_5678 + i as u64 * 77, 600, &opts);
        total += 600;
    }
    eprintln!("mutations run: {total}, differing: {bad}");
    assert_eq!(bad, 0);
}

#[test]
fn mutated_reference_files_skip_mode_match_oracle() {
    init();
    let mut bad = 0;
    for (i, (name, data)) in reference_cabs().iter().enumerate() {
        let opts = ReadOptions {
            data_mode: DataMode::None,
            ..cab_opts()
        };
        bad += mutation_run(name, data, 0xABCD_0000 + i as u64 * 31, 300, &opts);
    }
    assert_eq!(bad, 0);
}

// ---------------------------------------------------------------------------------------------
// Synthetic cabinets
// ---------------------------------------------------------------------------------------------

fn csum(p: &[u8], seed: u32) -> u32 {
    let mut s = seed;
    let n = p.len() / 4;
    for k in 0..n {
        s ^= u32::from_le_bytes([p[k * 4], p[k * 4 + 1], p[k * 4 + 2], p[k * 4 + 3]]);
    }
    let mut t = 0u32;
    let rem = &p[n * 4..];
    match rem.len() {
        3 => t = (rem[0] as u32) << 16 | (rem[1] as u32) << 8 | rem[2] as u32,
        2 => t = (rem[0] as u32) << 8 | rem[1] as u32,
        1 => t = rem[0] as u32,
        _ => {}
    }
    s ^ t
}

struct Blk {
    comp: Vec<u8>,
    usize_: u16,
}

struct Fol {
    ctype: u16,
    blocks: Vec<Blk>,
}

struct Fil {
    name: Vec<u8>,
    size: u32,
    off: u32,
    folder: u16,
    attr: u16,
}

struct Spec {
    folders: Vec<Fol>,
    files: Vec<Fil>,
    reserve: Option<(u16, u8, u8)>,
    checksums: bool,
}

fn build(s: &Spec) -> Vec<u8> {
    let (hres, fres, dres) = s.reserve.unwrap_or((0, 0, 0));
    let flags: u16 = if s.reserve.is_some() { 4 } else { 0 };
    let mut hdr_len = 36usize;
    if s.reserve.is_some() {
        hdr_len += 4 + hres as usize;
    }
    let folders_len = s.folders.len() * (8 + fres as usize);
    let files_off = hdr_len + folders_len;
    let mut files_bytes = Vec::new();
    for f in &s.files {
        files_bytes.extend_from_slice(&f.size.to_le_bytes());
        files_bytes.extend_from_slice(&f.off.to_le_bytes());
        files_bytes.extend_from_slice(&f.folder.to_le_bytes());
        files_bytes.extend_from_slice(&0x2102u16.to_le_bytes()); // 1980-... date
        files_bytes.extend_from_slice(&0x6000u16.to_le_bytes()); // time
        files_bytes.extend_from_slice(&f.attr.to_le_bytes());
        files_bytes.extend_from_slice(&f.name);
        files_bytes.push(0);
    }
    let data_start = files_off + files_bytes.len();
    // data section
    let mut data = Vec::new();
    let mut fold_offsets = Vec::new();
    for f in &s.folders {
        fold_offsets.push(data_start + data.len());
        for b in &f.blocks {
            let mut resv = vec![0xA5u8; dres as usize];
            if dres > 0 {
                resv[0] = 0x11;
            }
            let mut sumb = Vec::new();
            sumb.extend_from_slice(&(b.comp.len() as u16).to_le_bytes());
            sumb.extend_from_slice(&b.usize_.to_le_bytes());
            sumb.extend_from_slice(&resv);
            let sum = if s.checksums {
                csum(&sumb, csum(&b.comp, 0))
            } else {
                0
            };
            data.extend_from_slice(&sum.to_le_bytes());
            data.extend_from_slice(&sumb);
            data.extend_from_slice(&b.comp);
        }
    }
    let total = data_start + data.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF\0\0\0\0");
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(files_off as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.push(3); // minor
    out.push(1); // major
    out.extend_from_slice(&(s.folders.len() as u16).to_le_bytes());
    out.extend_from_slice(&(s.files.len() as u16).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&1234u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    if s.reserve.is_some() {
        out.extend_from_slice(&hres.to_le_bytes());
        out.push(fres);
        out.push(dres);
        out.extend(std::iter::repeat_n(0x77, hres as usize));
    }
    for (i, f) in s.folders.iter().enumerate() {
        out.extend_from_slice(&(fold_offsets[i] as u32).to_le_bytes());
        out.extend_from_slice(&(f.blocks.len() as u16).to_le_bytes());
        out.extend_from_slice(&f.ctype.to_le_bytes());
        out.extend(std::iter::repeat_n(0x33, fres as usize));
    }
    out.extend_from_slice(&files_bytes);
    out.extend_from_slice(&data);
    out
}

/// MSZIP block: "CK" + raw deflate of `data`; `stored` = hand-made stored blocks.
fn mszip(data: &[u8], stored: bool) -> Vec<u8> {
    let mut v = vec![b'C', b'K'];
    if stored {
        v.push(1);
        v.extend_from_slice(&(data.len() as u16).to_le_bytes());
        v.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        v.extend_from_slice(data);
    } else {
        let mut dest = vec![0u8; data.len() * 2 + 64];
        let (r, n) = rs_zlib::compress2(&mut dest, data, 6);
        assert_eq!(r, 0);
        v.extend_from_slice(&dest[2..n - 4]);
    }
    v
}

/// LZX stream consisting of one uncompressed block (type 3) for `data`.
fn lzx_uncompressed(data: &[u8], first: bool) -> Vec<u8> {
    // bit writer over 16-bit little-endian words, MSB first.
    struct Bw {
        words: Vec<u16>,
        acc: u32,
        nb: u32,
    }
    impl Bw {
        fn put(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.acc = (self.acc << 1) | ((v >> i) & 1);
                self.nb += 1;
                if self.nb == 16 {
                    self.words.push(self.acc as u16);
                    self.acc = 0;
                    self.nb = 0;
                }
            }
        }
    }
    let mut w = Bw {
        words: Vec::new(),
        acc: 0,
        nb: 0,
    };
    if first {
        w.put(0, 1); // no translation
    }
    w.put(3, 3);
    w.put((data.len() >> 16) as u32 & 0xff, 8);
    w.put(data.len() as u32 & 0xffff, 16);
    // align to 16 bits (a full pad word when already aligned)
    if w.nb != 0 {
        let pad = 16 - w.nb;
        w.put(0, pad);
    } else {
        w.put(0, 16);
    }
    let words = w.words;
    let mut out = Vec::new();
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for r in [1u32, 1, 1] {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out.extend_from_slice(data);
    if data.len() & 1 == 1 {
        out.push(0);
    }
    out
}

fn synth_set() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    let text1: Vec<u8> = (0..70000u32).map(|i| (i * 7 + i / 13) as u8).collect();
    let text2 = b"hello hello hello\n".repeat(50);

    // none, two folders, readonly + utf8 attr, backslash names, empty file, reserve fields.
    for reserve in [None, Some((5u16, 3u8, 2u8))] {
        for checksums in [false, true] {
            let blocks1: Vec<Blk> = text1
                .chunks(0x8000)
                .map(|c| Blk {
                    comp: c.to_vec(),
                    usize_: c.len() as u16,
                })
                .collect();
            let spec = Spec {
                folders: vec![
                    Fol {
                        ctype: 0,
                        blocks: blocks1,
                    },
                    Fol {
                        ctype: 0,
                        blocks: vec![Blk {
                            comp: text2.clone(),
                            usize_: text2.len() as u16,
                        }],
                    },
                ],
                files: vec![
                    Fil {
                        name: b"dir\\a.bin".to_vec(),
                        size: 40000,
                        off: 0,
                        folder: 0,
                        attr: 1,
                    },
                    Fil {
                        name: b"empty".to_vec(),
                        size: 0,
                        off: 40000,
                        folder: 0,
                        attr: 0,
                    },
                    Fil {
                        name: b"b.bin".to_vec(),
                        size: 30000,
                        off: 40000,
                        folder: 0,
                        attr: 0x20,
                    },
                    Fil {
                        name: "caf\u{e9}\\\u{3042}.txt".as_bytes().to_vec(),
                        size: 900,
                        off: 0,
                        folder: 1,
                        attr: 0x80,
                    },
                    Fil {
                        name: b"\x95\\\x5c.txt".to_vec(),
                        size: 0,
                        off: 900,
                        folder: 1,
                        attr: 0,
                    },
                ],
                reserve,
                checksums,
            };
            v.push((
                format!("none r{} c{}", reserve.is_some(), checksums),
                build(&spec),
            ));
        }
    }

    // mszip, stored and compressed, multi block
    for stored in [true, false] {
        let blocks: Vec<Blk> = text1
            .chunks(0x8000)
            .map(|c| Blk {
                comp: mszip(c, stored),
                usize_: c.len() as u16,
            })
            .collect();
        let spec = Spec {
            folders: vec![Fol { ctype: 1, blocks }],
            files: vec![
                Fil {
                    name: b"x".to_vec(),
                    size: 50000,
                    off: 0,
                    folder: 0,
                    attr: 0,
                },
                Fil {
                    name: b"y".to_vec(),
                    size: 20000,
                    off: 50000,
                    folder: 0,
                    attr: 0,
                },
            ],
            reserve: None,
            checksums: true,
        };
        v.push((format!("mszip stored={stored}"), build(&spec)));
    }

    // lzx uncompressed blocks, window 15 bits (compdata = 15 << 8)
    {
        let mut blocks = Vec::new();
        let chunks: Vec<&[u8]> = text1.chunks(0x8000).collect();
        for (i, c) in chunks.iter().enumerate() {
            blocks.push(Blk {
                comp: lzx_uncompressed(c, i == 0),
                usize_: c.len() as u16,
            });
        }
        let spec = Spec {
            folders: vec![Fol {
                ctype: 3 | (15 << 8),
                blocks,
            }],
            files: vec![
                Fil {
                    name: b"p".to_vec(),
                    size: 10,
                    off: 0,
                    folder: 0,
                    attr: 0,
                },
                Fil {
                    name: b"q".to_vec(),
                    size: 60000,
                    off: 10,
                    folder: 0,
                    attr: 0,
                },
            ],
            reserve: None,
            checksums: true,
        };
        v.push(("lzx uncompressed".to_string(), build(&spec)));
    }

    // quantum / unknown compression, multivolume flag etc.
    for ct in [2u16 | (0x15 << 8), 9] {
        let spec = Spec {
            folders: vec![Fol {
                ctype: ct,
                blocks: vec![Blk {
                    comp: text2.clone(),
                    usize_: text2.len() as u16,
                }],
            }],
            files: vec![Fil {
                name: b"q".to_vec(),
                size: 100,
                off: 0,
                folder: 0,
                attr: 0,
            }],
            reserve: None,
            checksums: false,
        };
        v.push((format!("unsupported {ct}"), build(&spec)));
    }
    v
}

#[test]
fn synthetic_cabinets_match_oracle() {
    init();
    for (name, data) in synth_set() {
        for (i, o) in variants().iter().enumerate() {
            if let Some(d) = diff_read(&data, o) {
                panic!("{name} variant {i}: {}", compact(&d));
            }
        }
        let r = rs_read_archive(&data, &cab_opts());
        assert!(!r.entries.is_empty(), "{name}: no entries read");
    }
}

#[test]
fn synthetic_cabinets_read_correctly() {
    init();
    for (name, data) in synth_set() {
        if name.starts_with("unsupported") {
            continue;
        }
        let r = rs_read_archive(&data, &cab_opts());
        assert!(r.entries.len() >= 2, "{name}");
        let want: Vec<u8> = (0..70000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for e in &r.entries {
            assert_eq!(e.data_error, None, "{name}");
        }
        if name.starts_with("mszip") {
            assert_eq!(r.entries[0].data, want[..50000]);
            assert_eq!(r.entries[1].data, want[50000..70000]);
        }
        if name.starts_with("lzx") {
            assert_eq!(r.entries[0].data, want[..10]);
            assert_eq!(r.entries[1].data, want[10..60010]);
        }
        if name.starts_with("none") {
            assert_eq!(r.entries[0].data, want[..40000]);
        }
    }
}

#[test]
fn mutated_synthetic_cabinets_match_oracle() {
    init();
    let mut bad = 0;
    let mut total = 0;
    for (i, (name, data)) in synth_set().iter().enumerate() {
        let opts = if i % 3 == 0 {
            cab_opts()
        } else {
            ReadOptions {
                chunk_size: Some(1000 + i),
                ..cab_opts()
            }
        };
        bad += mutation_run(name, data, 0x5eed + i as u64 * 1009, 150, &opts);
        total += 150;
    }
    eprintln!("synthetic mutations: {total}, differing: {bad}");
    assert_eq!(bad, 0);
}

#[test]
fn sfx_prefix_matches_oracle() {
    init();
    let (_, data) = &reference_cabs()[0];
    let mut pe = b"MZ".to_vec();
    pe.extend(std::iter::repeat_n(0x90, 5000));
    pe.extend_from_slice(b"MSCF MSCF\0\0\0 junk");
    pe.extend(std::iter::repeat_n(0x91, 300));
    pe.extend_from_slice(data);
    for cs in [None, Some(100usize), Some(5000)] {
        let o = ReadOptions {
            chunk_size: cs,
            ..cab_opts()
        };
        if let Some(d) = diff_read(&pe, &o) {
            panic!("sfx: {d}");
        }
        let o = ReadOptions {
            chunk_size: cs,
            formats: vec![],
            ..Default::default()
        };
        if let Some(d) = diff_read(&pe, &o) {
            panic!("sfx all: {d}");
        }
    }
    let r = rs_read_archive(&pe, &cab_opts());
    assert!(!r.entries.is_empty());
    let mut rng = Rng(99);
    for _ in 0..100 {
        let m = mutate(&pe, &mut rng);
        if let Some(d) = diff_read(&m, &cab_opts()) {
            panic!("sfx mutation: {d}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Ports of test_read_format_cab.c / test_read_format_cab_filename.c assertions
// ---------------------------------------------------------------------------------------------

const FILE1: &[u8] = b"                          file 1 contents\nhello\nhello\nhello\n";
const FILE2: &[u8] =
    b"                          file 2 contents\nhello\nhello\nhello\nhello\nhello\nhello\n";

fn verify(refname: &str, comp: u8) {
    let data = load_uu(refname);
    let r = rs_read_archive(&data, &ReadOptions::default());
    let mut it = r.entries.iter();
    let e = it.next().unwrap();
    assert_eq!(e.entry.mode, 0o100666);
    assert_eq!(e.entry.pathname.mbs.as_ref().unwrap().0, b"empty");
    assert_eq!(e.entry.size, Some(0));
    if comp != 0 {
        let e = it.next().unwrap();
        assert_eq!(e.entry.pathname.mbs.as_ref().unwrap().0, b"zero");
        assert_eq!(e.entry.size, Some(33000));
        assert_eq!(e.data, vec![0u8; 33000]);
    }
    let e = it.next().unwrap();
    assert_eq!(e.entry.pathname.mbs.as_ref().unwrap().0, b"dir1/file1");
    assert_eq!(e.data, FILE1);
    let e = it.next().unwrap();
    assert_eq!(e.entry.pathname.mbs.as_ref().unwrap().0, b"dir2/file2");
    assert_eq!(e.data, FILE2);
    assert!(it.next().is_none());
    assert_eq!(r.end.code, 1);
    assert_eq!(r.file_count, if comp != 0 { 4 } else { 3 });
    assert_eq!(r.format_code, 0xC0000);
    assert_eq!(r.close.code, 0);
}

#[test]
fn upstream_verify_store() {
    init();
    verify("test_read_format_cab_1.cab", 0);
}
#[test]
fn upstream_verify_mszip() {
    init();
    verify("test_read_format_cab_2.cab", 1);
}
#[test]
fn upstream_verify_lzx() {
    init();
    verify("test_read_format_cab_3.cab", 3);
}

#[test]
fn upstream_format_names() {
    init();
    for (n, want) in [
        ("test_read_format_cab_1.cab", "CAB 1.3 (NONE)"),
        ("test_read_format_cab_2.cab", "CAB 1.3 (MSZIP)"),
        ("test_read_format_cab_3.cab", "CAB 1.3 (LZX)"),
    ] {
        let r = rs_read_archive(&load_uu(n), &cab_opts());
        assert_eq!(
            r.entries[0].format_name.as_ref().unwrap().0,
            want.as_bytes()
        );
    }
}

#[test]
fn upstream_skip_first_entries_read_last() {
    init();
    // verify2: skip data of earlier entries (DataMode::None), then read the last one.
    for n in [
        "test_read_format_cab_1.cab",
        "test_read_format_cab_2.cab",
        "test_read_format_cab_3.cab",
    ] {
        let data = load_uu(n);
        let o = ReadOptions {
            data_mode: DataMode::None,
            ..Default::default()
        };
        assert!(diff_read(&data, &o).is_none(), "{n}");
        let r = rs_read_archive(&data, &ReadOptions::default());
        assert_eq!(r.entries.last().unwrap().data, FILE2);
    }
}

#[test]
fn upstream_filename_cp932_utf8() {
    init();
    let data = load_uu("test_read_format_cab_filename_cp932.cab");
    let o = ReadOptions {
        options: vec!["hdrcharset=CP932".into()],
        ..cab_opts()
    };
    assert!(diff_read(&data, &o).is_none());
    let r = rs_read_archive(&data, &o);
    assert_eq!(r.entries.len(), 2);
    for e in &r.entries {
        assert_eq!(e.entry.size, Some(5));
    }
    // Without a charset option the name is passed through (C locale / UTF-8): same as the C.
    assert!(diff_read(&data, &cab_opts()).is_none());
}

#[test]
fn bid_and_errors() {
    init();
    // Not a cab at all / truncated header.
    for d in [
        b"".to_vec(),
        b"MSCF".to_vec(),
        b"MSCF\0\0\0\0".to_vec(),
        vec![0u8; 100],
        b"MZ".repeat(100),
    ] {
        assert!(diff_read(&d, &cab_opts()).is_none());
    }
    let (_, data) = &reference_cabs()[0];
    for cut in [8usize, 20, 41, 42, 43, 60, 100, 150] {
        let t = &data[..cut.min(data.len())];
        assert!(diff_read(t, &cab_opts()).is_none(), "cut {cut}");
    }
}

/// Compact first-difference description of two debug strings (for readable failures).
#[allow(dead_code)]
fn compact(d: &str) -> String {
    let mut lines = d.lines();
    let head = lines.next().unwrap_or("").to_string();
    let c = lines.next().unwrap_or("").get(4..).unwrap_or("");
    let r = lines.next().unwrap_or("").get(4..).unwrap_or("");
    let k = c
        .bytes()
        .zip(r.bytes())
        .position(|(a, b)| a != b)
        .unwrap_or(0);
    let lo = k.saturating_sub(80);
    format!(
        "{head}\n C: ...{}\n R: ...{}",
        &c[lo..(k + 120).min(c.len())],
        &r[lo..(k + 120).min(r.len())]
    )
}

// ---------------------------------------------------------------------------------------------
// A small LZX encoder (fixed canonical trees) so verbatim, aligned-offset, uncompressed blocks,
// repeated offsets, E8 translation and multi-window sizes are exercised against the C.
// ---------------------------------------------------------------------------------------------

struct Bw {
    words: Vec<u16>,
    acc: u32,
    nb: u32,
}

impl Bw {
    fn new() -> Bw {
        Bw {
            words: Vec::new(),
            acc: 0,
            nb: 0,
        }
    }
    fn put(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.nb += 1;
            if self.nb == 16 {
                self.words.push(self.acc as u16);
                self.acc = 0;
                self.nb = 0;
            }
        }
    }
    fn is_aligned(&self) -> bool {
        self.nb == 0
    }
    fn align(&mut self) {
        if self.nb != 0 {
            let pad = 16 - self.nb;
            self.put(0, pad);
        }
    }
    fn bytes(mut self) -> Vec<u8> {
        self.align();
        let mut out = Vec::new();
        for w in self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Canonical codes (shorter first, ascending symbol) for `lens`.
fn canon(lens: &[u8]) -> Vec<(u32, u32)> {
    let mut codes = vec![(0u32, 0u32); lens.len()];
    let mut ptn = 0u32;
    for l in 1..=16u8 {
        for (s, &sl) in lens.iter().enumerate() {
            if sl == l {
                codes[s] = (ptn, l as u32);
                ptn += 1;
            }
        }
        ptn <<= 1;
    }
    codes
}

/// A complete code over `n` symbols: the first `2^L - n` get length L-1, the rest L.
fn complete_lens(n: usize) -> Vec<u8> {
    let mut l = 1;
    while (1usize << l) < n {
        l += 1;
    }
    let short = (1usize << l) - n;
    (0..n)
        .map(|i| if i < short { (l - 1) as u8 } else { l as u8 })
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Verbatim,
    Aligned,
    Uncompressed,
}

struct Lzx {
    w_bits: u32,
    translation: Option<u32>,
    first: bool,
    main_prev: Vec<u8>,
    len_prev: Vec<u8>,
    main_lens: Vec<u8>,
    len_lens: Vec<u8>,
    pos_base: Vec<(i32, i32)>,
    r: [i32; 3],
    hist: Vec<u8>,
}

impl Lzx {
    fn new(w_bits: u32, translation: Option<u32>) -> Lzx {
        let slots = [30, 32, 34, 36, 38, 42, 50, 66, 98, 162, 290][(w_bits - 15) as usize];
        let n = 256 + slots * 8;
        let mut base_inc = [0i32; 18];
        for (f, b) in base_inc.iter_mut().enumerate() {
            *b = 1 << f;
        }
        let (mut base, mut footer) = (0i32, 0i32);
        let mut pos = Vec::new();
        for slot in 0..slots as i32 {
            if footer == 0 {
                base = slot;
            } else {
                base += base_inc[footer as usize];
            }
            if footer < 17 {
                footer = -2;
                let mut n = base;
                while n != 0 {
                    footer += 1;
                    n >>= 1;
                }
                if footer <= 0 {
                    footer = 0;
                }
            }
            pos.push((base, footer));
        }
        Lzx {
            w_bits,
            translation,
            first: true,
            main_prev: vec![0; n],
            len_prev: vec![0; 249],
            main_lens: complete_lens(n),
            len_lens: complete_lens(249),
            pos_base: pos,
            r: [1, 1, 1],
            hist: Vec::new(),
        }
    }

    /// Pretree: write 20 4-bit lengths for the symbols in `used`, return the canonical codes.
    fn write_pretree(bw: &mut Bw, used: &[usize]) -> Vec<(u32, u32)> {
        let mut u: Vec<usize> = used.to_vec();
        u.sort();
        u.dedup();
        let mut k = 0;
        while u.len() < 2 {
            // dummy symbol
            while u.contains(&k) || k == 17 || k == 18 || k == 19 {
                k += 1;
            }
            u.push(k);
            u.sort();
        }
        let mut lens = vec![0u8; 20];
        match u.len() {
            2 => {
                lens[u[0]] = 1;
                lens[u[1]] = 1;
            }
            3 => {
                lens[u[0]] = 1;
                lens[u[1]] = 2;
                lens[u[2]] = 2;
            }
            _ => panic!("pretree with {} symbols", u.len()),
        }
        for l in &lens {
            bw.put(*l as u32, 4);
        }
        canon(&lens)
    }

    fn write_lens(bw: &mut Bw, prev: &mut [u8], new: &[u8], lo: usize, hi: usize) {
        let syms: Vec<usize> = (lo..hi)
            .map(|i| ((prev[i] as i32 - new[i] as i32 + 17) % 17) as usize)
            .collect();
        let codes = Lzx::write_pretree(bw, &syms);
        for s in syms {
            bw.put(codes[s].0, codes[s].1);
        }
        prev[lo..hi].copy_from_slice(&new[lo..hi]);
    }

    fn slot_for(&self, f: i32) -> usize {
        let mut s = 0;
        for (i, (b, _)) in self.pos_base.iter().enumerate() {
            if *b <= f {
                s = i;
            }
        }
        s
    }

    fn encode(&mut self, chunk: &[u8], kind: Kind) -> Vec<u8> {
        let mut bw = Bw::new();
        if self.first {
            match self.translation {
                None => bw.put(0, 1),
                Some(sz) => {
                    bw.put(1, 1);
                    bw.put(sz >> 16, 16);
                    bw.put(sz & 0xffff, 16);
                }
            }
            self.first = false;
        }
        let bt = match kind {
            Kind::Verbatim => 1,
            Kind::Aligned => 2,
            Kind::Uncompressed => 3,
        };
        bw.put(bt, 3);
        bw.put((chunk.len() >> 16) as u32 & 0xff, 8);
        bw.put(chunk.len() as u32 & 0xffff, 16);
        if kind == Kind::Uncompressed {
            if bw.is_aligned() {
                bw.put(0, 16);
            } else {
                bw.align();
            }
            let mut out = bw.bytes();
            for r in self.r {
                out.extend_from_slice(&(r as u32).to_le_bytes());
            }
            out.extend_from_slice(chunk);
            if chunk.len() & 1 == 1 {
                out.push(0);
            }
            self.hist.extend_from_slice(chunk);
            return out;
        }
        if kind == Kind::Aligned {
            for _ in 0..8 {
                bw.put(3, 3);
            }
        }
        let n = self.main_lens.len();
        let (ml, ll) = (self.main_lens.clone(), self.len_lens.clone());
        let mut mp = std::mem::take(&mut self.main_prev);
        let mut lp = std::mem::take(&mut self.len_prev);
        Lzx::write_lens(&mut bw, &mut mp, &ml, 0, 256);
        Lzx::write_lens(&mut bw, &mut mp, &ml, 256, n);
        Lzx::write_lens(&mut bw, &mut lp, &ll, 0, 249);
        self.main_prev = mp;
        self.len_prev = lp;
        let mc = canon(&ml);
        let lc = canon(&ll);

        // greedy matcher
        let hist_base = self.hist.len();
        let mut all = self.hist.clone();
        all.extend_from_slice(chunk);
        let wsize = 1usize << self.w_bits;
        let mut heads: std::collections::HashMap<[u8; 3], Vec<usize>> = Default::default();
        let from = hist_base.saturating_sub(wsize);
        for p in from..hist_base.saturating_sub(2) {
            heads
                .entry([all[p], all[p + 1], all[p + 2]])
                .or_default()
                .push(p);
        }
        let mut i = hist_base;
        let end = all.len();
        while i < end {
            let max_len = (end - i).min(257);
            let mut best: Option<(usize, usize)> = None; // (len, dist)
            let try_dist = |d: usize, best: &mut Option<(usize, usize)>| {
                if d == 0 || d > i || d > wsize - 1 {
                    return;
                }
                let mut l = 0;
                while l < max_len && all[i + l] == all[i + l - d] {
                    l += 1;
                }
                if l >= 2 && best.is_none_or(|b| l > b.0) {
                    *best = Some((l, d));
                }
            };
            for rd in self.r {
                try_dist(rd as usize, &mut best);
            }
            if i + 2 < end {
                if let Some(v) = heads.get(&[all[i], all[i + 1], all[i + 2]]) {
                    for &p in v.iter().rev().take(24) {
                        try_dist(i - p, &mut best);
                    }
                }
            }
            match best {
                Some((len, d)) if len >= 3 || self.r.contains(&(d as i32)) => {
                    let lh = (len - 2).min(7);
                    let (slot, footer_val): (usize, Option<(i32, i32)>);
                    if d as i32 == self.r[0] {
                        slot = 0;
                        footer_val = None;
                    } else if d as i32 == self.r[1] {
                        slot = 1;
                        footer_val = None;
                        self.r.swap(0, 1);
                    } else if d as i32 == self.r[2] {
                        slot = 2;
                        footer_val = None;
                        self.r.swap(0, 2);
                    } else {
                        let f = d as i32 + 2;
                        slot = self.slot_for(f);
                        let (b, fb) = self.pos_base[slot];
                        footer_val = Some((f - b, fb));
                        self.r = [d as i32, self.r[0], self.r[1]];
                    }
                    let sym = 256 + (slot << 3 | lh);
                    bw.put(mc[sym].0, mc[sym].1);
                    if lh == 7 {
                        let ls = len - 9;
                        bw.put(lc[ls].0, lc[ls].1);
                    }
                    if let Some((v, fb)) = footer_val {
                        if kind == Kind::Aligned && fb >= 3 {
                            bw.put((v >> 3) as u32, (fb - 3) as u32);
                            bw.put((v & 7) as u32, 3);
                        } else {
                            bw.put(v as u32, fb as u32);
                        }
                    }
                    for k in i..i + len {
                        if k + 2 < end && k >= hist_base {
                            heads
                                .entry([all[k], all[k + 1], all[k + 2]])
                                .or_default()
                                .push(k);
                        }
                    }
                    i += len;
                }
                _ => {
                    let c = all[i] as usize;
                    bw.put(mc[c].0, mc[c].1);
                    if i + 2 < end {
                        heads
                            .entry([all[i], all[i + 1], all[i + 2]])
                            .or_default()
                            .push(i);
                    }
                    i += 1;
                }
            }
        }
        self.hist = all;
        bw.bytes()
    }
}

fn lzx_plain(size: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    let words: [&[u8]; 6] = [
        b"alpha ",
        b"beta ",
        b"gamma\n",
        b"delta delta ",
        b"\xe8\x10\x00\x00\x00 ",
        b"epsilon\x00\x00",
    ];
    let mut v = Vec::new();
    while v.len() < size {
        match rng.below(10) {
            0 => {
                for _ in 0..rng.below(30) {
                    v.push(rng.next() as u8);
                }
            }
            1 if v.len() > 6000 => {
                let s = rng.below(v.len() - 3000);
                let l = 100 + rng.below(2000);
                let seg: Vec<u8> = v[s..s + l].to_vec();
                v.extend_from_slice(&seg);
            }
            2 => {
                v.push(0xE8);
                v.extend_from_slice(&(rng.below(200000) as i32 - 5000).to_le_bytes());
            }
            _ => v.extend_from_slice(words[rng.below(words.len())]),
        }
    }
    v.truncate(size);
    v
}

fn lzx_cab(w_bits: u32, translation: Option<u32>, plain: &[u8], kinds: &[Kind]) -> Vec<u8> {
    let mut enc = Lzx::new(w_bits, translation);
    let mut blocks = Vec::new();
    for (i, c) in plain.chunks(0x8000).enumerate() {
        let k = kinds[i % kinds.len()];
        blocks.push(Blk {
            comp: enc.encode(c, k),
            usize_: c.len() as u16,
        });
    }
    let half = plain.len() as u32 / 2;
    let spec = Spec {
        folders: vec![Fol {
            ctype: 3 | ((w_bits as u16) << 8),
            blocks,
        }],
        files: vec![
            Fil {
                name: b"one.bin".to_vec(),
                size: half,
                off: 0,
                folder: 0,
                attr: 0,
            },
            Fil {
                name: b"two.bin".to_vec(),
                size: plain.len() as u32 - half,
                off: half,
                folder: 0,
                attr: 0,
            },
        ],
        reserve: None,
        checksums: true,
    };
    build(&spec)
}

/// Undo `lzx_translation` so the expected plaintext can be checked without the C.
fn lzx_expected(plain: &[u8], translation: Option<u32>) -> Vec<u8> {
    // The encoder does not pre-translate, so a decoder with translation enabled turns E8 call
    // operands into something else; just return the raw data when translation is off.
    let _ = translation;
    plain.to_vec()
}

type LzxCase = (String, Vec<u8>, Vec<u8>, Option<u32>);

fn lzx_configs() -> Vec<LzxCase> {
    let mut v = Vec::new();
    let kinds_sets: [(&str, Vec<Kind>); 4] = [
        ("verb", vec![Kind::Verbatim]),
        ("aln", vec![Kind::Aligned]),
        (
            "mix",
            vec![
                Kind::Verbatim,
                Kind::Aligned,
                Kind::Uncompressed,
                Kind::Aligned,
            ],
        ),
        ("unc", vec![Kind::Verbatim, Kind::Uncompressed]),
    ];
    for w in [15u32, 16, 17, 19, 21] {
        for (kn, ks) in &kinds_sets {
            for tr in [None, Some(0x0010_0000u32)] {
                let size = 0x8000 * 3 + 12345 + w as usize;
                let plain = lzx_plain(size, 7 + w as u64);
                let cab = lzx_cab(w, tr, &plain, ks);
                v.push((format!("lzx w{w} {kn} tr{}", tr.is_some()), cab, plain, tr));
            }
        }
    }
    v
}

#[test]
fn lzx_encoded_cabinets_match_oracle_and_plaintext() {
    init();
    for (name, cab, plain, tr) in lzx_configs() {
        let o = cab_opts();
        if let Some(d) = diff_read(&cab, &o) {
            panic!("{name}: {}", compact(&d));
        }
        let o2 = ReadOptions {
            chunk_size: Some(777),
            data_mode: DataMode::Read(1000),
            ..cab_opts()
        };
        if let Some(d) = diff_read(&cab, &o2) {
            panic!("{name} chunked: {}", compact(&d));
        }
        let o3 = ReadOptions {
            data_mode: DataMode::None,
            ..cab_opts()
        };
        if let Some(d) = diff_read(&cab, &o3) {
            panic!("{name} skip: {}", compact(&d));
        }
        let r = rs_read_archive(&cab, &cab_opts());
        assert_eq!(r.entries.len(), 2, "{name}");
        let got: Vec<u8> = r.entries.iter().flat_map(|e| e.data.clone()).collect();
        if tr.is_none() {
            assert_eq!(
                got,
                lzx_expected(&plain, tr),
                "{name}: decoded data differs"
            );
        } else {
            assert_eq!(got.len(), plain.len(), "{name}");
        }
        for e in &r.entries {
            assert_eq!(e.data_error, None, "{name}");
        }
    }
}

#[test]
fn mutated_lzx_encoded_cabinets_match_oracle() {
    init();
    let mut bad = 0;
    let mut total = 0;
    for (i, (name, cab, _, _)) in lzx_configs().iter().enumerate() {
        if i % 2 == 1 {
            continue;
        }
        let o = if i % 4 == 0 {
            cab_opts()
        } else {
            ReadOptions {
                chunk_size: Some(500 + i),
                ..cab_opts()
            }
        };
        bad += mutation_run(name, cab, 0x77aa + i as u64, 40, &o);
        total += 40;
    }
    eprintln!("lzx mutations: {total}, differing: {bad}");
    assert_eq!(bad, 0);
}

// ---------------------------------------------------------------------------------------------
// MSZIP with the previous CFDATA as preset dictionary (what makecab does)
// ---------------------------------------------------------------------------------------------

fn mszip_dict_cab(plain: &[u8], level: i32) -> Vec<u8> {
    let mut blocks = Vec::new();
    let mut d = rs_zlib::Deflater::new(level, 8, -15, 8, 0).unwrap();
    for (i, c) in plain.chunks(0x8000).enumerate() {
        d.reset();
        if i > 0 {
            let prev = &plain[(i - 1) * 0x8000..i * 0x8000];
            assert_eq!(d.set_dictionary(prev), 0);
        }
        let mut out = vec![0u8; c.len() * 2 + 100];
        let (r, _cin, cout) = d.deflate(c, &mut out, rs_zlib::Z_FINISH);
        assert_eq!(r, rs_zlib::Z_STREAM_END);
        let mut comp = vec![b'C', b'K'];
        comp.extend_from_slice(&out[..cout]);
        blocks.push(Blk {
            comp,
            usize_: c.len() as u16,
        });
    }
    let half = plain.len() as u32 / 3;
    build(&Spec {
        folders: vec![Fol { ctype: 1, blocks }],
        files: vec![
            Fil {
                name: b"m1".to_vec(),
                size: half,
                off: 0,
                folder: 0,
                attr: 0,
            },
            Fil {
                name: b"m2".to_vec(),
                size: plain.len() as u32 - half,
                off: half,
                folder: 0,
                attr: 0,
            },
        ],
        reserve: None,
        checksums: true,
    })
}

#[test]
fn mszip_with_dictionary_matches_oracle_and_plaintext() {
    init();
    for level in [1, 6, 9] {
        let plain = lzx_plain(0x8000 * 3 + 999, 4242 + level as u64);
        let cab = mszip_dict_cab(&plain, level);
        for (i, o) in variants().iter().enumerate() {
            if let Some(d) = diff_read(&cab, o) {
                panic!("level {level} variant {i}: {}", compact(&d));
            }
        }
        let r = rs_read_archive(&cab, &cab_opts());
        let got: Vec<u8> = r.entries.iter().flat_map(|e| e.data.clone()).collect();
        assert_eq!(got, plain, "level {level}");
        let bad = mutation_run("mszip-dict", &cab, 31337 + level as u64, 150, &cab_opts());
        assert_eq!(bad, 0);
    }
}

// ---------------------------------------------------------------------------------------------
// Header-focused tests: PREV/NEXT cabinet strings, multivolume warning, header mutations
// ---------------------------------------------------------------------------------------------

/// Insert `strings` after the fixed 36-byte header (no reserve area) and set `flags`.
fn patch_header(cab: &[u8], flags: u16, strings: &[u8], cabinet: u16) -> Vec<u8> {
    let add = strings.len() as u32;
    let mut v = cab[..36].to_vec();
    v.extend_from_slice(strings);
    v.extend_from_slice(&cab[36..]);
    let bump = |v: &mut Vec<u8>, at: usize| {
        let x = u32::from_le_bytes([v[at], v[at + 1], v[at + 2], v[at + 3]]) + add;
        v[at..at + 4].copy_from_slice(&x.to_le_bytes());
    };
    bump(&mut v, 8);
    bump(&mut v, 16);
    let nfold = u16::from_le_bytes([v[26], v[27]]) as usize;
    for i in 0..nfold {
        bump(&mut v, 36 + strings.len() + i * 8);
    }
    v[30..32].copy_from_slice(&flags.to_le_bytes());
    v[34..36].copy_from_slice(&cabinet.to_le_bytes());
    v
}

#[test]
fn prev_next_cabinet_headers_match_oracle() {
    init();
    let base = synth_set()
        .into_iter()
        .find(|(n, _)| n.starts_with("mszip stored=false"))
        .unwrap()
        .1;
    let cases: Vec<(u16, Vec<u8>, u16)> = vec![
        (2, b"next.cab\0disk2\0".to_vec(), 0),
        (1, b"prev.cab\0disk0\0".to_vec(), 1),
        (3, b"prev.cab\0disk0\0next.cab\0disk2\0".to_vec(), 1),
        (2, b"\0disk2\0".to_vec(), 0),    // empty name: invalid
        (2, b"next.cab\0\0".to_vec(), 0), // empty disk: invalid
        (2, vec![b'a'; 300], 0),          // unterminated within 255: invalid
        (0, vec![], 5),                   // cabinet number only
    ];
    for (i, (flags, s, cabinet)) in cases.iter().enumerate() {
        let cab = patch_header(&base, *flags, s, *cabinet);
        for (j, o) in variants().iter().enumerate() {
            if let Some(d) = diff_read(&cab, o) {
                panic!("case {i} variant {j}: {}", compact(&d));
            }
        }
        let bad = mutation_run("hdr", &cab, 5000 + i as u64, 60, &cab_opts());
        assert_eq!(bad, 0);
    }
    // The multivolume warning is reported by the first header call.
    let cab = patch_header(&base, 2, b"next.cab\0disk2\0", 0);
    let r = rs_read_archive(&cab, &cab_opts());
    assert_eq!(r.entries[0].header.code, -20);
    assert_eq!(
        r.entries[0].header.message.as_ref().unwrap().0,
        b"Multivolume cabinet file is unsupported"
    );
}

#[test]
fn header_region_mutations_match_oracle() {
    init();
    let mut bad = 0;
    let mut total = 0;
    let mut corpus: Vec<(String, Vec<u8>)> = reference_cabs();
    corpus.extend(synth_set());
    for (ci, (name, data)) in corpus.iter().enumerate() {
        let mut rng = Rng(0xfeed + ci as u64);
        let region = data.len().min(200);
        for k in 0..120 {
            let mut m = data.clone();
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(region);
                m[at] = match rng.below(4) {
                    0 => m[at] ^ (1 << rng.below(8)),
                    1 => rng.next() as u8,
                    2 => 0xff,
                    _ => 0,
                };
            }
            total += 1;
            if let Some(d) = diff_read(&m, &cab_opts()) {
                bad += 1;
                if bad <= 3 {
                    eprintln!("HDR MUTATION DIFF {name} #{k}: {}", compact(&d));
                }
            }
        }
    }
    eprintln!("header mutations: {total}, differing: {bad}");
    assert_eq!(bad, 0);
}
