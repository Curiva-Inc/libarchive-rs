//! Option handling, crc/afio variants and other targeted comparisons.

use archive_cpio_difftest::gen::{entry_set, mutate, Rng};
use archive_cpio_difftest::{
    assert_writes_equal, normalize_warc, port_read_archive, port_write_archive,
};
use archive_difftest::assert_reports_equal;
use archive_oracle::*;

fn ropts(format: &str, options: &[&str], chunk: Option<usize>) -> ReadOptions {
    ReadOptions {
        formats: vec![format.to_string()],
        filters: vec!["none".to_string()],
        options: options.iter().map(|s| s.to_string()).collect(),
        chunk_size: chunk,
        data_mode: DataMode::Blocks,
        ..Default::default()
    }
}

fn both_read(what: &str, bytes: &[u8], o: &ReadOptions) -> ReadReport {
    if std::env::var("DBG_SIDE").as_deref() == Ok("c") {
        return read_archive(bytes, o);
    }
    if std::env::var("DBG_SIDE").as_deref() == Ok("r") {
        return port_read_archive(bytes, o);
    }
    let c = read_archive(bytes, o);
    let r = port_read_archive(bytes, o);
    assert_reports_equal(what, &c, &r);
    c
}

fn both_write(what: &str, e: &[EntrySpec], wo: &WriteOptions) -> WriteReport {
    let mut c = write_archive(e, wo);
    let mut r = port_write_archive(e, wo);
    if wo.format == "warc" {
        c.bytes = normalize_warc(&c.bytes);
        r.bytes = normalize_warc(&r.bytes);
    }
    assert_writes_equal(what, &c, &r);
    c
}

#[test]
fn writer_options_and_errors() {
    for fmt in [
        "odc", "newc", "bin", "pwb", "ar", "arsvr4", "shar", "shardump", "raw", "warc", "cpio",
    ] {
        for seed in 1..=6u64 {
            let entries = entry_set(seed * 5, 6, true, false);
            for opts in [
                vec![format!("{fmt}:hdrcharset=UTF-8")],
                vec![format!("{fmt}:hdrcharset=ISO-8859-1")],
                vec![format!("{fmt}:hdrcharset=NO-SUCH-CHARSET")],
                vec![format!("{fmt}:hdrcharset")],
                vec![format!("{fmt}:bogus=1")],
                vec![format!("{fmt}:!hdrcharset")],
                vec!["warc:omit-warcinfo".to_string()],
                vec!["omit-warcinfo".to_string()],
            ] {
                let wo = WriteOptions {
                    options: opts.clone(),
                    ..WriteOptions::new(fmt)
                };
                both_write(&format!("{fmt} seed {seed} {opts:?}"), &entries, &wo);
            }
        }
    }
}

#[test]
fn reader_options() {
    let mut rng = Rng(77);
    for fmt in ["odc", "newc", "bin", "pwb"] {
        for seed in 1..=8u64 {
            let entries = entry_set(seed * 3, 6, true, false);
            let bytes = write_archive(&entries, &WriteOptions::new(fmt)).bytes;
            for o in [
                &["cpio:hdrcharset=UTF-8"][..],
                &["cpio:hdrcharset=ISO-8859-1"],
                &["cpio:hdrcharset=bogus"],
                &["cpio:pwb"],
                &["cpio:!pwb"],
                &["cpio:compat-2x"],
                &["cpio:compat-2x", "cpio:hdrcharset=KOI8-R"],
                &["cpio:nonsense"],
                &["hdrcharset"],
                &["pwb=1"],
            ] {
                both_read(
                    &format!("{fmt} {seed} {o:?}"),
                    &bytes,
                    &ropts("cpio", o, None),
                );
                // The C reader itself crashes (SIGSEGV in the oracle, not the port) on some
                // mutated inputs with a non-UTF-8 hdrcharset, so mutations skip those options.
                let skip = o
                    .iter()
                    .any(|x| x.contains("hdrcharset=") && !x.contains("UTF-8"));
                for m in 0..if skip { 0 } else { 5 } {
                    let mb = mutate(&mut rng, &bytes);
                    both_read(
                        &format!("{fmt} {seed} {o:?} mut {m}"),
                        &mb,
                        &ropts("cpio", o, Some(17)),
                    );
                }
            }
        }
    }
    // ar / warc option handling (they have none: every option is unknown)
    let ar = write_archive(&entry_set(9, 3, true, false)[..1], &WriteOptions::new("ar")).bytes;
    for o in [&["ar:foo"][..], &["foo"], &["ar:foo=1"]] {
        both_read("ar opts", &ar, &ropts("ar", o, None));
    }
}

/// crc newc ("070702") and the afio large-ascii variants never come out of the C writer, so make
/// them by patching archives.
#[test]
fn crc_and_afio_variants() {
    let mut rng = Rng(4242);
    for seed in 1..=30u64 {
        let entries = entry_set(seed * 11, 8, true, false);
        let newc = write_archive(&entries, &WriteOptions::new("newc")).bytes;
        // patch every "070701" header magic to "070702" (checksum field stays 0)
        let mut crc = newc.clone();
        let mut i = 0;
        while i + 6 <= crc.len() {
            if &crc[i..i + 6] == b"070701" {
                crc[i + 5] = b'2';
                i += 110;
            } else {
                i += 1;
            }
        }
        both_read(&format!("crc {seed}"), &crc, &ropts("cpio", &[], None));
        both_read(
            &format!("crc {seed} c1"),
            &crc,
            &ropts("cpio", &[], Some(1)),
        );
        // afio "large" headers: magic 070727 with the odc layout plus the 'afio' 16-char fields:
        // approximate with patched odc magic so the scanner paths are exercised
        let odc = write_archive(&entries, &WriteOptions::new("odc")).bytes;
        let mut afio = odc.clone();
        let mut i = 0;
        while i + 6 <= afio.len() {
            if &afio[i..i + 6] == b"070707" {
                afio[i + 4] = b'2';
                i += 76;
            } else {
                i += 1;
            }
        }
        both_read(&format!("afio {seed}"), &afio, &ropts("cpio", &[], None));
        for m in 0..30 {
            let mb = mutate(&mut rng, &crc);
            both_read(
                &format!("crc {seed} mut {m}"),
                &mb,
                &ropts("cpio", &[], None),
            );
            let mb = mutate(&mut rng, &afio);
            both_read(
                &format!("afio {seed} mut {m}"),
                &mb,
                &ropts("cpio", &[], Some(3)),
            );
        }
    }
}

/// Hardlinks: cpio newc and odc readers resolve the "hardlink sets" (the writer does not).
#[test]
fn hardlinks_newc_odc() {
    for fmt in ["newc", "odc", "bin"] {
        let mut v = Vec::new();
        for i in 0..6 {
            let mut e = EntrySpec::file(&format!("link{i}"), if i == 3 { b"payload" } else { b"" });
            e.ino = Some(500 + (i % 2));
            e.dev = Some(7);
            e.nlink = Some(3);
            v.push(e);
        }
        let b = both_write(&format!("{fmt} links"), &v, &WriteOptions::new(fmt)).bytes;
        for chunk in [None, Some(1), Some(10)] {
            both_read(
                &format!("{fmt} links chunk {chunk:?}"),
                &b,
                &ropts("cpio", &[], chunk),
            );
        }
    }
}

/// Empty archives, tiny inputs and every prefix of a small archive of each format.
#[test]
fn prefixes_and_empty() {
    for (wf, rf) in [
        ("odc", "cpio"),
        ("newc", "cpio"),
        ("bin", "cpio"),
        ("ar", "ar"),
        ("arsvr4", "ar"),
        ("warc", "warc"),
    ] {
        let entries = entry_set(3, 3, true, false);
        let entries: Vec<_> = entries
            .into_iter()
            .filter(|e| e.filetype == 0o100000)
            .collect();
        let b = write_archive(&entries, &WriteOptions::new(wf)).bytes;
        let mut cnt = 0;
        for n in 0..b.len().min(1500) {
            both_read(
                &format!("{wf} prefix {n}"),
                &b[..n],
                &ropts(rf, &[], Some(13)),
            );
            cnt += 1;
        }
        both_read(&format!("{wf} full"), &b, &ropts(rf, &[], None));
        let empty = write_archive(&[], &WriteOptions::new(wf));
        both_write(&format!("{wf} empty"), &[], &WriteOptions::new(wf));
        both_read(
            &format!("{wf} empty read"),
            &empty.bytes,
            &ropts(rf, &[], None),
        );
        println!("{wf}: {cnt} prefixes");
    }
}
