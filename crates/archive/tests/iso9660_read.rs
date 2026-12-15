//! Differential tests of the iso9660 reader against the C oracle.
//!
//! * every reference `.iso.Z.uu` of the C test suite (uudecode + `gzip -dc` for the `.Z` layer, both
//!   test-side only), read with several option / chunking / data-mode combinations;
//! * fixed-seed mutations of those images (>= 2000), biased to the volume descriptors and directory
//!   sectors;
//! * images written by the C oracle writer over generated entry sets (joliet / rockridge / zisofs /
//!   levels) and mutated variants of them.
//!
//! Report equality covers entry metadata, data bytes, block boundaries, status codes and error
//! strings.

mod iso_common;

use archive_oracle::{DataMode, EntrySpec, ReadOptions, Timespec, WriteOptions};
use iso_common::*;
use std::io::Write;
use std::process::{Command, Stdio};

fn gunzip_z(z: &[u8]) -> Vec<u8> {
    let mut child = Command::new("gzip")
        .args(["-dc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("gzip");
    let mut stdin = child.stdin.take().unwrap();
    let input = z.to_vec();
    let t = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = child.wait_with_output().unwrap();
    t.join().unwrap();
    out.stdout
}

fn ref_isos() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for n in list_uu("iso") {
        // `test_read_format_isojoliet_*.c` are not archives; only `.iso.Z` images.
        if !n.ends_with(".iso.Z") {
            continue;
        }
        let z = load_uu(&n);
        v.push((n.clone(), gunzip_z(&z)));
    }
    v
}

fn opts_variants() -> Vec<ReadOptions> {
    let base = ReadOptions {
        formats: vec!["iso9660".into()],
        filters: vec![],
        ..Default::default()
    };
    let mut v = vec![base.clone()];
    for o in [
        "iso9660:joliet=off",
        "iso9660:rockridge=off",
        "iso9660:!rockridge",
        "iso9660:joliet",
    ] {
        let mut b = base.clone();
        b.options = vec![o.to_string()];
        v.push(b);
    }
    let mut b = base.clone();
    b.chunk_size = Some(4096);
    v.push(b);
    let mut b = base.clone();
    b.chunk_size = Some(100_000);
    b.data_mode = DataMode::Read(1000);
    v.push(b);
    let mut b = base.clone();
    b.header2 = true;
    b.data_mode = DataMode::None;
    v.push(b);
    v
}

#[test]
fn reference_images_match_c() {
    let imgs = ref_isos();
    assert!(imgs.len() >= 14, "found {} reference images", imgs.len());
    let mut fails = Vec::new();
    let mut total = 0;
    for (name, bytes) in &imgs {
        for (i, o) in opts_variants().iter().enumerate() {
            total += 1;
            if let Some(d) = diff_read(bytes, o) {
                fails.push(format!("{name} variant {i}: {d}"));
            }
        }
        // And with support_format_all (bidding between all formats).
        total += 1;
        if let Some(d) = diff_read(bytes, &ReadOptions::default()) {
            fails.push(format!("{name} all-formats: {d}"));
        }
    }
    println!(
        "reference images: {} images, {} comparisons",
        imgs.len(),
        total
    );
    assert!(
        fails.is_empty(),
        "{} of {} differ; first:\n{}",
        fails.len(),
        total,
        fails[0]
    );
}

#[test]
fn reference_images_sanity() {
    // The C reads at least one entry from every reference image (guards against a vacuous pass).
    for (name, bytes) in ref_isos() {
        let c = archive_oracle::read_archive(
            &bytes,
            &ReadOptions {
                formats: vec!["iso9660".into()],
                ..Default::default()
            },
        );
        assert!(
            !c.entries.is_empty() || name.contains("fuzz"),
            "{name}: no entries"
        );
        let r = rs_read_archive(
            &bytes,
            &ReadOptions {
                formats: vec!["iso9660".into()],
                ..Default::default()
            },
        );
        assert_eq!(c.entries.len(), r.entries.len(), "{name}");
    }
}

/// Mutation biased to the sectors that are not all zero (descriptors, directories, CE blocks).
fn mutate_iso(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut d = data.to_vec();
    if d.len() < 2048 * 20 {
        return mutate(data, rng);
    }
    let n = 1 + rng.below(3);
    for _ in 0..n {
        let nsec = d.len() / 2048;
        if nsec < 20 {
            break;
        }
        // pick a sector: 70% a descriptor or an early non-empty sector, else anywhere
        let sec = if rng.below(10) < 7 {
            let mut s;
            let mut tries = 0;
            loop {
                s = 16 + rng.below(nsec.saturating_sub(16).clamp(1, 80));
                tries += 1;
                if tries > 8
                    || d[s * 2048..(s * 2048 + 2048).min(d.len())]
                        .iter()
                        .any(|&b| b != 0)
                {
                    break;
                }
            }
            s
        } else {
            rng.below(nsec)
        };
        let base = sec * 2048;
        let off = if rng.below(2) == 0 {
            rng.below(256)
        } else {
            rng.below(2048)
        };
        let i = (base + off).min(d.len() - 1);
        match rng.below(6) {
            0 | 1 => d[i] ^= 1 << rng.below(8),
            2 => d[i] = rng.next() as u8,
            3 => d[i] = [0u8, 0xff, 0x7f, 0x80, 1, 2][rng.below(6)],
            4 => {
                // swap two bytes within a directory-record-sized window
                let j = (i + rng.below(34)).min(d.len() - 1);
                d.swap(i, j);
            }
            _ => {
                // truncate (rarely)
                if rng.below(8) == 0 {
                    d.truncate(i.max(40000));
                } else {
                    d[i] = d[i].wrapping_add(1);
                }
            }
        }
    }
    d
}

#[test]
fn mutated_reference_images_match_c() {
    let imgs = ref_isos();
    let mut rng = Rng(0x1509_6609_dead_beef);
    let mut fails = Vec::new();
    let mut total = 0usize;
    let mut stats: std::collections::BTreeMap<String, usize> = Default::default();
    let per = 2400 / imgs.len() + 1;
    let o = ReadOptions {
        formats: vec!["iso9660".into()],
        ..Default::default()
    };
    let mut o_nodata = o.clone();
    o_nodata.data_mode = DataMode::Blocks;
    for (name, bytes) in &imgs {
        for k in 0..per {
            let m = mutate_iso(bytes, &mut rng);
            total += 1;
            let opt = if k % 7 == 3 {
                let mut x = o.clone();
                x.options = vec!["iso9660:joliet=off".into()];
                x
            } else if k % 7 == 5 {
                let mut x = o.clone();
                x.options = vec!["iso9660:rockridge=off".into()];
                x
            } else {
                o_nodata.clone()
            };
            {
                let c = archive_oracle::read_archive(&m, &opt);
                let mut keys: Vec<String> = vec![format!(
                    "end={} {}",
                    c.end.code,
                    c.end
                        .message
                        .as_ref()
                        .map(|b| b.lossy())
                        .unwrap_or_default()
                )];
                for e in &c.entries {
                    if e.header.code != 0 {
                        keys.push(format!(
                            "hdr={} {}",
                            e.header.code,
                            e.header
                                .message
                                .as_ref()
                                .map(|b| b.lossy())
                                .unwrap_or_default()
                        ));
                    }
                    if let Some(de) = &e.data_error {
                        keys.push(format!(
                            "data={} {}",
                            de.code,
                            de.message.as_ref().map(|b| b.lossy()).unwrap_or_default()
                        ));
                    }
                }
                for k2 in keys {
                    // strip numbers so that e.g. offsets do not split the buckets
                    let k2: String = k2.chars().filter(|c| !c.is_ascii_digit()).collect();
                    *stats.entry(k2).or_insert(0usize) += 1;
                }
            }
            if let Some(d) = diff_read(&m, &opt) {
                fails.push(format!("{name} mutation {k}: {d}"));
                if fails.len() > 5 {
                    break;
                }
            }
        }
    }
    println!("mutation comparisons: {total}");
    println!(
        "distinct C outcomes among mutations (end/header messages): {}",
        stats.len()
    );
    for (k, v) in &stats {
        println!("  {v:5}  {k}");
    }
    assert!(total >= 2000);
    assert!(
        fails.is_empty(),
        "{} differ; first:\n{}",
        fails.len(),
        fails[0]
    );
}

fn tree_entries(seed: u64) -> Vec<EntrySpec> {
    let mut rng = Rng(seed);
    let mut v: Vec<EntrySpec> = Vec::new();
    let mtime = Some(Timespec {
        sec: 1_600_000_000,
        nsec: 0,
    });
    let mut dirs = vec![String::new()];
    let names = [
        "alpha", "beta", "gamma", "delta", "Epsilon", "zeta.txt", "eta-1", "theta_2", "iota",
        "kappa",
    ];
    for i in 0..30 {
        let parent = dirs[rng.below(dirs.len())].clone();
        let nm = format!("{}{}", names[rng.below(names.len())], i);
        let path = if parent.is_empty() {
            nm.clone()
        } else {
            format!("{parent}/{nm}")
        };
        let depth = path.matches('/').count();
        match rng.below(6) {
            0 if depth < 5 => {
                let mut e = EntrySpec::dir(&path);
                e.mtime = mtime;
                v.push(e);
                dirs.push(path);
            }
            1 => {
                let mut e =
                    EntrySpec::symlink(&path, &format!("../{}", names[rng.below(names.len())]));
                e.mtime = mtime;
                v.push(e);
            }
            2 => {
                let mut e = EntrySpec::file(&path, b"");
                e.mtime = mtime;
                v.push(e);
            }
            _ => {
                let len = match rng.below(4) {
                    0 => rng.below(100),
                    1 => 2048,
                    2 => 2049 + rng.below(5000),
                    _ => rng.below(70_000),
                };
                let data: Vec<u8> = (0..len).map(|j| ((j * 7 + i) % 251) as u8).collect();
                let mut e = EntrySpec::file(&path, &data);
                e.mtime = mtime;
                e.uid = 1000 + rng.below(3) as i64;
                e.gid = 100 + rng.below(3) as i64;
                v.push(e);
            }
        }
    }
    v
}

fn gen_sets() -> Vec<(String, Vec<EntrySpec>, Vec<&'static str>)> {
    let mut out = Vec::new();
    let optsets: Vec<Vec<&'static str>> = vec![
        vec![],
        vec!["iso9660:rockridge"],
        vec!["iso9660:joliet"],
        vec!["iso9660:joliet", "iso9660:rockridge"],
        vec!["iso9660:iso-level=1"],
        vec!["iso9660:iso-level=3", "iso9660:rockridge"],
        vec!["iso9660:iso-level=4", "iso9660:rockridge", "iso9660:joliet"],
        vec!["iso9660:rockridge", "iso9660:zisofs"],
        vec!["iso9660:joliet", "iso9660:zisofs"],
        vec!["iso9660:limit-depth=0", "iso9660:rockridge"],
    ];
    for (i, o) in optsets.into_iter().enumerate() {
        out.push((format!("set{i}"), tree_entries(0x1000 + i as u64), o));
    }
    // Hard links and a few special cases.
    let mut e = tree_entries(77);
    e.push(EntrySpec::file("hl_a", b"shared body data"));
    e.push(EntrySpec::hardlink("hl_b", "hl_a"));
    e.push(EntrySpec::hardlink("hl_c", "hl_a"));
    out.push(("hardlinks".into(), e.clone(), vec!["iso9660:rockridge"]));
    out.push((
        "hardlinks-joliet".into(),
        e,
        vec!["iso9660:rockridge", "iso9660:joliet"],
    ));
    // Unicode names (joliet) and long names.
    let mut e = vec![
        EntrySpec::file("caf\u{e9}.txt", b"unicode"),
        EntrySpec::file("\u{65e5}\u{672c}\u{8a9e}.txt", b"japanese"),
        EntrySpec::file(&"x".repeat(100), b"long"),
        EntrySpec::dir("d\u{e9}pt"),
        EntrySpec::file("d\u{e9}pt/f", b"in dir"),
    ];
    for x in &mut e {
        x.mtime = Some(Timespec {
            sec: 1_500_000_000,
            nsec: 0,
        });
    }
    out.push((
        "unicode".into(),
        e,
        vec![
            "iso9660:joliet",
            "iso9660:rockridge",
            "iso9660:allow-lowercase",
        ],
    ));
    out
}

#[test]
fn c_written_images_match_c_reader() {
    let mut fails = Vec::new();
    let mut total = 0;
    let mut images: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, entries, opts) in gen_sets() {
        let mut wo = WriteOptions::new("iso9660");
        for o in &opts {
            wo = wo.option(o);
        }
        let rep = archive_oracle::write_archive(&entries, &wo);
        if rep.bytes.is_empty() {
            // Some option/entry combinations are rejected by the C writer; nothing to read.
            println!("skip {name}: {:?}", rep.first_error());
            continue;
        }
        images.push((name, rep.bytes));
    }
    assert!(images.len() >= 10, "only {} images written", images.len());
    for (name, bytes) in &images {
        for (i, o) in opts_variants().iter().enumerate() {
            total += 1;
            if let Some(d) = diff_read(bytes, o) {
                fails.push(format!("{name} variant {i}: {d}"));
            }
        }
    }
    println!(
        "c-written images: {} images, {} comparisons",
        images.len(),
        total
    );
    assert!(
        fails.is_empty(),
        "{} differ; first:\n{}",
        fails.len(),
        fails[0]
    );

    // Mutations of the generated images.
    let mut rng = Rng(0xfeed_f00d_1234);
    let o = ReadOptions {
        formats: vec!["iso9660".into()],
        ..Default::default()
    };
    let mut mtotal = 0;
    for (name, bytes) in &images {
        for k in 0..60 {
            let m = mutate_iso(bytes, &mut rng);
            mtotal += 1;
            if let Some(d) = diff_read(&m, &o) {
                fails.push(format!("{name} mutation {k}: {d}"));
            }
        }
    }
    println!("mutations of c-written images: {mtotal}");
    assert!(
        fails.is_empty(),
        "{} differ; first:\n{}",
        fails.len(),
        fails[0]
    );
}

/// Mutations confined to the directory / path-table sectors (not the descriptors), so that the
/// parsing of directory records, SUSP entries and CE blocks is reached far more often.
#[test]
fn mutated_directory_sectors_match_c() {
    let mut imgs = ref_isos();
    // plus a few C-written images with Rock Ridge / Joliet / zisofs
    for (name, entries, opts) in gen_sets() {
        let mut wo = WriteOptions::new("iso9660");
        for o in &opts {
            wo = wo.option(o);
        }
        let rep = archive_oracle::write_archive(&entries, &wo);
        if !rep.bytes.is_empty() {
            imgs.push((name, rep.bytes));
        }
    }
    let mut rng = Rng(0x0d1c_7004_5eed);
    let o = ReadOptions {
        formats: vec!["iso9660".into()],
        ..Default::default()
    };
    let mut total = 0usize;
    let mut fails = Vec::new();
    let mut errs = 0usize;
    for (name, bytes) in &imgs {
        let nsec = bytes.len() / 2048;
        let cand: Vec<usize> = (19..nsec.min(400))
            .filter(|s| bytes[s * 2048..s * 2048 + 2048].iter().any(|&b| b != 0))
            .filter(|s| bytes[s * 2048] != 0 || bytes[s * 2048 + 1] != 0)
            .collect();
        if cand.is_empty() {
            continue;
        }
        for k in 0..70 {
            let mut m = bytes.clone();
            for _ in 0..1 + rng.below(3) {
                let s = cand[rng.below(cand.len())];
                let lim = if rng.below(2) == 0 { 160 } else { 2048 };
                let i = s * 2048 + rng.below(lim);
                match rng.below(5) {
                    0 => m[i] ^= 1 << rng.below(8),
                    1 => m[i] = rng.next() as u8,
                    2 => m[i] = [0u8, 0xff, 0x80, 0x7f, 1, 2, 34][rng.below(7)],
                    3 => m[i] = m[i].wrapping_add(1),
                    _ => m[i] = m[i].wrapping_sub(1),
                }
            }
            total += 1;
            let c = archive_oracle::read_archive(&m, &o);
            if c.end.code != 1 {
                errs += 1;
            }
            let r = rs_read_archive(&m, &o);
            if c != r {
                fails.push(format!(
                    "{name} dir-mutation {k}: {}",
                    first_report_diff(&c, &r)
                ));
                if fails.len() > 3 {
                    break;
                }
            }
        }
    }
    println!("directory mutations: {total} ({errs} ended in an error in C)");
    assert!(total >= 1000, "total {total}");
    assert!(
        fails.is_empty(),
        "{} differ; first:\n{}",
        fails.len(),
        fails[0]
    );
}
