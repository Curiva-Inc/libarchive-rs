//! Generated entry sets: the Rust writer's bytes must equal the C writer's, the C reader and the
//! port's reader must agree on them, and on fixed-seed mutations of them.

use archive_cpio_difftest::gen::{entry_set, mutate, Rng};
use archive_cpio_difftest::{assert_writes_equal, normalize_warc, port_read_archive, port_write_archive};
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
                WriteOptions { bytes_per_block: Some(0), bytes_in_last_block: Some(1), ..WriteOptions::new(wfmt) },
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
                        read_both(&format!("{what} mutation {m}"), &mb, rfmt, if m % 3 == 0 { Some(5) } else { None });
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
    run_format("odc", "cpio", 40, 40);
}
#[test]
fn cpio_cpio() {
    run_format("cpio", "cpio", 10, 10);
}
#[test]
fn cpio_newc() {
    run_format("newc", "cpio", 40, 40);
}
#[test]
fn cpio_bin() {
    run_format("bin", "cpio", 40, 40);
}
#[test]
fn cpio_pwb() {
    run_format("pwb", "cpio", 20, 20);
}
