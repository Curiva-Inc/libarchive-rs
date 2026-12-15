//! Generated entry sets: the Rust writer's bytes must equal the C writer's, the C reader and the
//! port's reader must agree on them, and on fixed-seed mutations of them.

use archive_cpio_difftest::gen::{entry_set, mutate, Rng};
use archive_cpio_difftest::{
    assert_writes_equal, normalize_warc, port_read_archive, port_write_archive,
};
use archive_difftest::assert_reports_equal;
use archive_oracle::*;

fn ropts(format: &str, chunk: Option<usize>) -> ReadOptions {
    ReadOptions {
        formats: vec![format.to_string()],
        filters: vec!["none".to_string()],
        chunk_size: chunk,
        data_mode: DataMode::Blocks,
        ..Default::default()
    }
}

/// Write with both, compare, and return the C archive bytes.
fn write_both(what: &str, entries: &[EntrySpec], wo: &WriteOptions) -> Vec<u8> {
    let c = write_archive(entries, wo);
    let r = port_write_archive(entries, wo);
    if wo.format == "warc" {
        let (mut c2, mut r2) = (c.clone(), r.clone());
        c2.bytes = normalize_warc(&c.bytes);
        r2.bytes = normalize_warc(&r.bytes);
        assert_writes_equal(what, &c2, &r2);
    } else {
        assert_writes_equal(what, &c, &r);
    }
    c.bytes
}

fn read_both(what: &str, bytes: &[u8], read_format: &str, chunk: Option<usize>) {
    let o = ropts(read_format, chunk);
    let c = read_archive(bytes, &o);
    let r = port_read_archive(bytes, &o);
    assert_reports_equal(what, &c, &r);
}

fn run_format(wfmt: &str, rfmt: &str, seeds: u64, mutations: usize) {
    let mut rng = Rng(0xC0FFEE ^ wfmt.len() as u64);
    let mut total_reads = 0usize;
    let mut ok_entries = 0usize;
    for seed in 1..=seeds {
        for &(binsafe, big, n) in &[(true, true, 12usize), (true, false, 8)] {
            let entries = entry_set(seed * 7919 + n as u64, n, binsafe, big);
            for wo in [
                WriteOptions::new(wfmt),
                WriteOptions {
                    bytes_per_block: Some(0),
                    bytes_in_last_block: Some(1),
                    ..WriteOptions::new(wfmt)
                },
            ] {
                let what = format!("{wfmt} seed {seed} big={big} bpb={:?}", wo.bytes_per_block);
                let bytes = write_both(&what, &entries, &wo);
                for chunk in [None, Some(1), Some(13), Some(4096)] {
                    read_both(&format!("{what} read chunk {chunk:?}"), &bytes, rfmt, chunk);
                    total_reads += 1;
                }
                if !big && wo.bytes_per_block.is_none() {
                    ok_entries += read_archive(&bytes, &ropts(rfmt, None)).entries.len();
                    for m in 0..mutations {
                        let mb = mutate(&mut rng, &bytes);
                        read_both(
                            &format!("{what} mutation {m}"),
                            &mb,
                            rfmt,
                            if m % 3 == 0 { Some(5) } else { None },
                        );
                        total_reads += 1;
                    }
                }
            }
        }
    }
    println!("{wfmt}: {total_reads} reads compared, {ok_entries} entries read from clean archives");
    assert!(ok_entries > 0, "{wfmt}: the oracle read nothing back");
}

#[test]
fn cpio_odc() {
    run_format("odc", "cpio", 40, 60);
}
#[test]
fn cpio_cpio() {
    run_format("cpio", "cpio", 40, 55);
}
#[test]
fn cpio_newc() {
    run_format("newc", "cpio", 40, 60);
}
#[test]
fn cpio_bin() {
    run_format("bin", "cpio", 40, 60);
}
#[test]
fn cpio_pwb() {
    run_format("pwb", "cpio", 40, 55);
}

#[test]
fn ar_bsd() {
    run_ar("ar");
}
#[test]
fn ar_svr4() {
    run_ar("arsvr4");
}

/// ar only holds regular files; use short and long names.
fn run_ar(wfmt: &str) {
    let mut rng = Rng(0xA2 ^ wfmt.len() as u64);
    let mut reads = 0;
    let mut got = 0;
    for seed in 1..=40u64 {
        let mut entries = Vec::new();
        for i in 0..(2 + seed % 9) {
            let len = rng.below(if seed % 4 == 0 { 3000 } else { 40 }) as usize;
            let nlen = [3usize, 15, 16, 17, 40, 100][rng.below(6) as usize];
            let name = format!("{}{}", i, "n".repeat(nlen));
            let mut e = EntrySpec::file(&name, &rng.bytes(len));
            e.uid = rng.below(1000) as i64;
            e.gid = rng.below(1000) as i64;
            e.mtime = Some(Timespec {
                sec: rng.below(1_900_000_000) as i64,
                nsec: 0,
            });
            if rng.below(5) == 0 {
                e.pathname = Some(Bytes::from(format!("s p/{name}").as_str()));
            }
            if rng.below(6) == 0 {
                e.filetype = 0o040000;
                e.write_mode = WriteMode::Whole;
            }
            entries.push(e);
        }
        let what = format!("{wfmt} seed {seed}");
        let bytes = write_both(&what, &entries, &WriteOptions::new(wfmt));
        for chunk in [None, Some(1), Some(7), Some(60)] {
            read_both(&format!("{what} chunk {chunk:?}"), &bytes, "ar", chunk);
            reads += 1;
        }
        got += read_archive(&bytes, &ropts("ar", None)).entries.len();
        for m in 0..60 {
            let mb = mutate(&mut rng, &bytes);
            read_both(
                &format!("{what} mutation {m}"),
                &mb,
                "ar",
                if m % 3 == 0 { Some(9) } else { None },
            );
            reads += 1;
        }
    }
    println!("{wfmt}: {reads} reads compared, {got} entries");
    assert!(got > 0);
}

#[test]
fn shar_and_dump() {
    for (fmt, binsafe) in [("shar", false), ("shardump", true), ("shardump", false)] {
        for seed in 1..=40u64 {
            let entries = entry_set(seed * 31, 10, binsafe, seed % 3 == 0);
            write_both(
                &format!("{fmt} seed {seed} binsafe={binsafe}"),
                &entries,
                &WriteOptions::new(fmt),
            );
        }
    }
}

#[test]
fn raw_writer() {
    for seed in 1..=40u64 {
        let mut entries = entry_set(seed, 1 + (seed as usize % 3), true, false);
        if seed % 5 == 0 {
            entries.truncate(1);
        }
        write_both(
            &format!("raw seed {seed}"),
            &entries,
            &WriteOptions::new("raw"),
        );
    }
}

#[test]
fn warc_roundtrip() {
    let mut rng = Rng(0x3A4C);
    let mut reads = 0;
    let mut got = 0;
    for seed in 1..=40u64 {
        let mut entries = entry_set(seed * 13, 6, true, seed % 4 == 0);
        for e in &mut entries {
            if e.pathname.is_some() && seed % 2 == 0 {
                e.pathname = Some(Bytes::from(
                    format!("http://example.com/{seed}/x?y=z").as_str(),
                ));
            }
        }
        for wo in [
            WriteOptions::new("warc"),
            WriteOptions {
                options: vec!["warc:omit-warcinfo".to_string()],
                ..WriteOptions::new("warc")
            },
        ] {
            let what = format!("warc seed {seed} {:?}", wo.options);
            let c = write_archive(&entries, &wo);
            let r = port_write_archive(&entries, &wo);
            assert_eq!(c.errors, r.errors, "{what}: errors");
            assert_eq!(c.close, r.close, "{what}: close");
            assert_eq!(
                normalize_warc(&c.bytes),
                normalize_warc(&r.bytes),
                "{what}: bytes"
            );
            // read the C-written archive with both readers (the port output has other dates/uuids)
            for chunk in [None, Some(1), Some(33), Some(4096)] {
                read_both(&format!("{what} chunk {chunk:?}"), &c.bytes, "warc", chunk);
                reads += 1;
            }
            got += read_archive(&c.bytes, &ropts("warc", None)).entries.len();
            // and the C reader reads the port's bytes just like it reads C's (modulo dates/uuids)
            let rc = read_archive(&c.bytes, &ropts("warc", None)).entries.len();
            let rr = read_archive(&r.bytes, &ropts("warc", None)).entries.len();
            assert_eq!(rc, rr, "{what}: C reader entry count on port output");
            for m in 0..40 {
                let mb = mutate(&mut rng, &c.bytes);
                read_both(
                    &format!("{what} mutation {m}"),
                    &mb,
                    "warc",
                    if m % 3 == 0 { Some(11) } else { None },
                );
                reads += 1;
            }
        }
    }
    println!("warc: {reads} reads compared, {got} entries");
    assert!(got > 0);
}
