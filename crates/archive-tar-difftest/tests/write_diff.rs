//! WRITE side: the Rust tar writers against the C writers (byte-identical output, identical
//! status codes and error strings), plus the C reader reading the Rust output back.

use archive_oracle::*;
use archive_tar_difftest::*;

fn assert_write_equal(what: &str, c: &WriteReport, r: &WriteReport) {
    if c.bytes != r.bytes {
        let n = c
            .bytes
            .iter()
            .zip(&r.bytes)
            .take_while(|(a, b)| a == b)
            .count();
        let lo = n.saturating_sub(16);
        let blk = n / 512 * 512;
        let show = |b: &[u8]| -> String {
            String::from_utf8_lossy(&b[blk.min(b.len())..(blk + 1536).min(b.len())]).into_owned()
        };
        eprintln!(
            "C blocks at {blk}:\n{:?}\nRust:\n{:?}",
            show(&c.bytes),
            show(&r.bytes)
        );
        panic!(
            "{what}: bytes differ at offset {n} (C len {}, Rust len {})\n C:    {:?}\n Rust: {:?}\n errors C {:?}\n errors R {:?}",
            c.bytes.len(),
            r.bytes.len(),
            &c.bytes[lo..(n + 48).min(c.bytes.len())],
            &r.bytes[lo..(n + 48).min(r.bytes.len())],
            c.errors,
            r.errors
        );
    }
    // `Archive::error_string` is a Rust `String`, so a C message embedding non-UTF-8 name bytes
    // can only be compared after lossy decoding (framework limitation, not a writer one).
    let norm = |errs: &[(String, Option<usize>, Status)]| -> Vec<(String, Option<usize>, Status)> {
        errs.iter()
            .map(|(a, b, st)| {
                let mut st = st.clone();
                st.message = st.message.map(|m| Bytes(m.lossy().into_bytes()));
                (a.clone(), *b, st)
            })
            .collect()
    };
    assert_eq!(norm(&c.errors), norm(&r.errors), "{what}: errors differ");
    assert_eq!(c.format_code, r.format_code, "{what}: format code");
    assert_eq!(c.format_name, r.format_name, "{what}: format name");
    assert_eq!(c.close, r.close, "{what}: close status");
}

fn writers() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("pax", vec![]),
        ("pax", vec!["pax:hdrcharset=BINARY"]),
        ("pax", vec!["pax:hdrcharset=UTF-8"]),
        ("pax", vec!["pax:xattrheader=SCHILY"]),
        ("pax", vec!["pax:xattrheader=LIBARCHIVE"]),
        ("pax", vec!["pax:xattrheader=ALL"]),
        ("pax", vec!["pax:hdrcharset=bogus"]),
        ("pax", vec!["pax:xattrheader=bogus"]),
        ("pax", vec!["pax:xattrheader"]),
        ("pax", vec!["pax:nosuchoption=1"]),
        ("bsdtar", vec![]),
        ("paxr", vec!["hdrcharset=BINARY"]),
        ("ustar", vec![]),
        ("ustar", vec!["ustar:hdrcharset=UTF-8"]),
        ("ustar", vec!["ustar:hdrcharset=ISO-8859-1"]),
        ("ustar", vec!["ustar:hdrcharset=NOSUCHCHARSET"]),
        ("ustar", vec!["ustar:hdrcharset"]),
        ("gnutar", vec![]),
        ("gnutar", vec!["gnutar:hdrcharset=UTF-8"]),
        ("gnutar", vec!["gnutar:hdrcharset=ISO-8859-1"]),
        ("v7tar", vec![]),
        ("v7tar", vec!["v7tar:hdrcharset=UTF-8"]),
        ("oldtar", vec![]),
    ]
}

fn wopts(fmt: &str, opts: &[&str]) -> WriteOptions {
    let mut wo = WriteOptions::new(fmt);
    for o in opts {
        wo = wo.option(o);
    }
    wo.bytes_in_last_block = Some(1);
    wo
}

fn check(what: &str, set: &[EntrySpec], wo: &WriteOptions) {
    // The C library has no data-block entry point for the tar writers
    // ("archive_write_data_block not supported"); write data in one call instead.
    let set: Vec<EntrySpec> = set
        .iter()
        .cloned()
        .map(|mut e| {
            if matches!(e.write_mode, WriteMode::Blocks) {
                e.write_mode = WriteMode::Whole;
            }
            e
        })
        .collect();
    let set = &set[..];
    let c = write_archive(set, wo);
    let r = rust_write(set, wo);
    assert_write_equal(what, &c, &r);
    // The bytes are identical to the C writer's, so the C reader reads the Rust output exactly as
    // it reads the C output; make sure it does read it (no crash, same entry count).
    let ro = tar_read_opts();
    let n_c = read_archive(&c.bytes, &ro).entries.len();
    let n_r = read_archive(&r.bytes, &ro).entries.len();
    assert_eq!(n_c, n_r, "{what}: C reader entry count on Rust output");
}

#[test]
fn rich_sets_whole_and_per_entry() {
    for seed in 1..6u64 {
        let set = rich_entry_set(seed);
        for (fmt, opts) in writers() {
            let wo = wopts(fmt, &opts);
            check(&format!("{fmt} {opts:?} seed {seed}"), &set, &wo);
            for (i, e) in set.iter().enumerate() {
                check(
                    &format!("{fmt} {opts:?} seed {seed} entry {i}"),
                    std::slice::from_ref(e),
                    &wo,
                );
            }
        }
    }
}

fn rand_bytes(rng: &mut Rng, n: usize, alphabet: &[u8]) -> Vec<u8> {
    (0..n)
        .map(|_| alphabet[rng.below(alphabet.len())])
        .collect()
}

fn rand_bytes_upto(rng: &mut Rng, max: usize, alphabet: &[u8]) -> Vec<u8> {
    let n = rng.below(max);
    rand_bytes(rng, n, alphabet)
}

fn rand_name(rng: &mut Rng) -> Vec<u8> {
    let mut alpha: Vec<u8> = b"abcdefgh/./".to_vec();
    match rng.below(4) {
        0 => alpha.extend_from_slice(b"\xc3\xa9\xe2\x82\xac"),
        1 => alpha.extend_from_slice(b"\xff\xfe"),
        _ => {}
    }
    let len = match rng.below(6) {
        0 => rng.below(10) + 1,
        1 => 95 + rng.below(12),
        2 => 150 + rng.below(20),
        3 => 250 + rng.below(20),
        _ => rng.below(300) + 1,
    };
    let mut v = rand_bytes(rng, len, &alpha);
    if rng.chance(1, 4) {
        // force a few separators at interesting positions
        for pos in [0usize, 99, 100, 154, 155, 156] {
            if pos < v.len() && rng.chance(1, 3) {
                v[pos] = b'/';
            }
        }
    }
    if rng.chance(1, 8) {
        v.extend_from_slice(b"/");
    }
    v
}

fn rand_entry(rng: &mut Rng) -> EntrySpec {
    let types = [
        archive_oracle::ffi::AE_IFREG,
        archive_oracle::ffi::AE_IFREG,
        archive_oracle::ffi::AE_IFDIR,
        archive_oracle::ffi::AE_IFLNK,
        archive_oracle::ffi::AE_IFCHR,
        archive_oracle::ffi::AE_IFBLK,
        archive_oracle::ffi::AE_IFIFO,
        archive_oracle::ffi::AE_IFSOCK,
    ];
    let ft = types[rng.below(types.len())] as u32;
    let size = match rng.below(5) {
        0 => 0usize,
        1 => rng.below(600),
        _ => rng.below(40),
    };
    let data: Vec<u8> = (0..size).map(|k| (k * 3) as u8).collect();
    let mut e = EntrySpec::file("x", &data);
    e.filetype = ft;
    e.pathname = Some(rand_name(rng).into());
    e.perm = (rng.next() & 0o7777) as u32;
    let big = |rng: &mut Rng| -> i64 {
        match rng.below(6) {
            0 => 0,
            1 => rng.below(1000) as i64,
            2 => (1 << 18) + rng.below(10) as i64,
            3 => (1i64 << 21) + rng.below(10) as i64,
            4 => (rng.next() >> 20) as i64,
            _ => -(rng.below(5) as i64) - 1,
        }
    };
    e.uid = big(rng);
    e.gid = big(rng);
    if rng.chance(2, 3) {
        e.uname = Some(rand_bytes_upto(rng, 40, b"abcdefg\xc3\xa9").into());
    }
    if rng.chance(2, 3) {
        e.gname = Some(rand_bytes_upto(rng, 40, b"abcdefg\xc3\xa9").into());
    }
    let mtimes: [i64; 8] = [
        0,
        1_000_000_000,
        -5,
        0x1_ffff_fffe,
        0x1_ffff_ffff,
        0x2_0000_0000,
        0xfff_ffff_ffff,
        i64::MIN / 4,
    ];
    let ns = if rng.chance(1, 3) {
        rng.below(1_000_000_000) as i64
    } else {
        0
    };
    e.mtime = Some(Timespec {
        sec: mtimes[rng.below(8)],
        nsec: ns,
    });
    if rng.chance(1, 4) {
        e.atime = Some(Timespec {
            sec: mtimes[rng.below(8)],
            nsec: ns,
        });
    }
    if rng.chance(1, 4) {
        e.ctime = Some(Timespec {
            sec: mtimes[rng.below(8)],
            nsec: 0,
        });
    }
    if rng.chance(1, 5) {
        e.birthtime = Some(Timespec {
            sec: rng.below(1000) as i64,
            nsec: 7,
        });
    }
    if rng.chance(1, 3) {
        let l = rand_name(rng);
        if rng.chance(1, 2) {
            e.hardlink = Some(l.into());
        } else {
            e.symlink = Some(l.into());
            if rng.chance(1, 2) {
                e.symlink_type = Some(1 + rng.below(2) as i32);
            }
        }
    }
    if ft == archive_oracle::ffi::AE_IFLNK as u32 && e.symlink.is_none() && e.hardlink.is_none() {
        e.symlink = Some(rand_name(rng).into());
    }
    e.rdevmajor = big(rng).unsigned_abs();
    e.rdevminor = big(rng).unsigned_abs();
    if rng.chance(1, 4) {
        e.fflags_text = Some(b"nodump,uappnd".to_vec().into());
    }
    if rng.chance(1, 4) {
        for _ in 0..rng.below(3) + 1 {
            let n = rand_bytes_upto(rng, 12, b"user.ab=%\xc3\xa9 ");
            let v = rand_bytes_upto(rng, 20, b"\x00\x01abc\xff");
            e.xattrs.push((n.into(), v.into()));
        }
    }
    if ft == archive_oracle::ffi::AE_IFREG as u32 && rng.chance(1, 5) {
        let sz = e.size.unwrap_or(0).max(0);
        if sz > 4 {
            e.sparse = vec![(1, 2), (sz - 1, 1)];
            e.write_mode = WriteMode::Whole;
        }
    }
    if rng.chance(1, 8) {
        e.mac_metadata = Some(rand_bytes_upto(rng, 700, b"mac\x00\x01").into());
    }
    if rng.chance(1, 10) {
        e.pathname = None;
    }
    e
}

#[test]
fn random_entries() {
    let count: usize = std::env::var("WRITE_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(600);
    let fmts = writers();
    let mut rng = Rng(0xfeed_beef_1234_5678);
    for case in 0..count {
        let n = 1 + rng.below(4);
        let mut set: Vec<EntrySpec> = (0..n).map(|_| rand_entry(&mut rng)).collect();
        let (fmt, opts) = &fmts[case % fmts.len()];
        if *fmt == "gnutar" {
            // KNOWN framework difference: `write::format::entry_filetype_unsupported` renders a
            // missing pathname as "" where glibc prints "(null)".
            for e in &mut set {
                if e.pathname.is_none() {
                    e.pathname = Some("".into());
                }
            }
        }
        let wo = wopts(fmt, opts);
        check(&format!("{fmt} {opts:?} case {case}"), &set, &wo);
    }
}
