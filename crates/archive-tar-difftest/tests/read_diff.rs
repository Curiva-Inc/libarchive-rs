//! READ side: the Rust tar reader against the C reader on reference files, oracle-written
//! archives and fixed-seed mutations.

use archive_difftest::assert_reports_equal;
use archive_oracle::*;
use archive_tar_difftest::*;

/// Old-GNU sparse headers: the C keeps using the (stale) header pointer after reading the
/// extended blocks, which yields garbage when the client chunking compacts the filter buffer.
/// The port uses the intact header (documented DEVIATION), so chunked reads of such archives
/// are not comparable.
fn has_old_gnu_sparse(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<512>()
        .0
        .iter()
        .any(|b| &b[257..265] == b"ustar  \0" && b[386] != 0)
}

fn compare(what: &str, bytes: &[u8], opts: &ReadOptions) {
    if opts.chunk_size.is_some_and(|c| c < bytes.len()) && has_old_gnu_sparse(bytes) {
        return;
    }
    let mut c = read_archive(bytes, opts).mask_tar_synthetic_ino();
    let mut r = rust_read(bytes, opts).mask_tar_synthetic_ino();
    // The synthetic `dev` (1 + a process-global counter bumped every 0xffff entries) drifts
    // between the C and Rust process-global counters; it only matters when no SCHILY.dev
    // attribute can have set it.
    if !bytes.windows(10).any(|w| w == b"SCHILY.dev") {
        for rep in [&mut c, &mut r] {
            for e in &mut rep.entries {
                e.entry.dev = None;
                e.entry.devmajor = 0;
                e.entry.devminor = 0;
            }
        }
    }
    assert_reports_equal(what, &c, &r);
}

fn variants() -> Vec<ReadOptions> {
    let base = tar_read_opts();
    vec![
        base.clone(),
        ReadOptions {
            chunk_size: Some(7),
            ..base.clone()
        },
        ReadOptions {
            chunk_size: Some(512),
            data_mode: DataMode::Read(100),
            ..base.clone()
        },
        ReadOptions {
            header2: true,
            chunk_size: Some(10240),
            ..base.clone()
        },
    ]
}

#[test]
fn reference_uu_files() {
    let dir = upstream_test_dir();
    let mut n = 0;
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("oracle test dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "uu"))
        .collect();
    files.sort();
    for p in files {
        let text = std::fs::read(&p).unwrap();
        let (_name, bytes) = match uudecode(&text) {
            Some(x) => x,
            None => continue,
        };
        for (vi, o) in variants().iter().enumerate() {
            compare(&format!("{} variant {vi}", p.display()), &bytes, o);
        }
        n += 1;
    }
    eprintln!("compared {n} .uu files");
    assert!(n > 100);
}

fn writers() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("pax", vec![]),
        ("pax", vec!["pax:hdrcharset=BINARY"]),
        ("bsdtar", vec![]),
        ("ustar", vec![]),
        ("gnutar", vec![]),
        ("v7tar", vec![]),
    ]
}

#[test]
fn oracle_written_archives() {
    for seed in 1..4u64 {
        let set = rich_entry_set(seed);
        for (fmt, opts) in writers() {
            let mut wo = WriteOptions::new(fmt);
            for o in &opts {
                wo = wo.option(o);
            }
            wo.bytes_in_last_block = Some(1);
            // write entry by entry so one failing entry does not hide the rest
            let w = write_archive(&set, &wo);
            for (vi, o) in variants().iter().enumerate() {
                compare(
                    &format!("{fmt} {opts:?} seed {seed} variant {vi}"),
                    &w.bytes,
                    o,
                );
            }
            // each entry alone
            for (i, e) in set.iter().enumerate() {
                let w = write_archive(std::slice::from_ref(e), &wo);
                compare(
                    &format!("{fmt} {opts:?} seed {seed} entry {i}"),
                    &w.bytes,
                    &tar_read_opts(),
                );
            }
        }
    }
}

#[test]
fn mutations() {
    let per_format: usize = std::env::var("MUTATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2500);
    for (k, (fmt, opts)) in writers().into_iter().enumerate() {
        let set = rich_entry_set(99);
        let mut wo = WriteOptions::new(fmt);
        for o in &opts {
            wo = wo.option(o);
        }
        wo.bytes_in_last_block = Some(1);
        let w = write_archive(&set, &wo);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (k as u64 + 1));
        let vs = variants();
        for i in 0..per_format {
            // mutate a window of the archive so mutations hit headers often
            let m = mutate(&w.bytes, &mut rng);
            let o = &vs[i % vs.len()];
            compare(&format!("{fmt} {opts:?} mutation {i}"), &m, o);
        }
    }
}
