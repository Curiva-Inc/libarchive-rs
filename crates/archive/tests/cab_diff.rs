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
        out.extend(std::iter::repeat(0x77).take(hres as usize));
    }
    for (i, f) in s.folders.iter().enumerate() {
        out.extend_from_slice(&(fold_offsets[i] as u32).to_le_bytes());
        out.extend_from_slice(&(f.blocks.len() as u16).to_le_bytes());
        out.extend_from_slice(&f.ctype.to_le_bytes());
        out.extend(std::iter::repeat(0x33).take(fres as usize));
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
    let mut w = Bw { words: Vec::new(), acc: 0, nb: 0 };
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
            v.push((format!("none r{} c{}", reserve.is_some(), checksums), build(&spec)));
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
    pe.extend(std::iter::repeat(0x90).take(5000));
    pe.extend_from_slice(b"MSCF MSCF\0\0\0 junk");
    pe.extend(std::iter::repeat(0x91).take(300));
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
        let mut o = ReadOptions::default();
        o.data_mode = DataMode::None;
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
