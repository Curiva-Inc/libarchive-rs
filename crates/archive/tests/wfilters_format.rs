//! Flush / entry-boundary behaviour of the write filters through a real format
//! (cpio newc): the Rust writer's output must equal the C writer's. Skips when
//! the newc writer is not available in this tree.

use archive::entry::Entry;
use archive::error::Status;
use archive::write::{ArchiveWrite, MemoryOutput};
use archive_oracle::{write_archive, EntrySpec, WriteOptions};

fn data(seed: u8, n: usize) -> Vec<u8> {
    let mut x = seed as u32 | 0x100;
    (0..n)
        .map(|i| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            if (i / 512) % 3 == 0 {
                (x >> 24) as u8
            } else {
                b"abcdefgh"[(i / 7) % 8]
            }
        })
        .collect()
}

fn specs() -> Vec<(String, Vec<u8>)> {
    vec![
        ("a.txt".into(), data(1, 5000)),
        ("b.bin".into(), data(2, 70000)),
        ("empty".into(), Vec::new()),
        ("c/d.bin".into(), data(3, 300_000)),
        ("e".into(), data(4, 10)),
        ("f.bin".into(), data(5, 40_000)),
    ]
}

fn rust_write(filter: &str, fopts: &[(&str, Option<&str>)]) -> Option<Vec<u8>> {
    let mut ar = ArchiveWrite::new();
    if archive::write::format::cpio_newc::set_format(&mut ar) != Status::Ok {
        return None;
    }
    assert!(ar.add_filter_by_name(filter) >= Status::Warn);
    for (k, v) in fopts {
        ar.set_filter_option(None, Some(k), *v);
    }
    let out = MemoryOutput::with_capacity(64 << 20);
    assert_eq!(ar.open_memory(&out), Status::Ok);
    for (name, d) in specs() {
        let mut e = Entry::new();
        e.set_pathname(name.as_str());
        e.set_filetype(0o100000);
        e.set_perm(0o644);
        e.set_size(d.len() as i64);
        e.set_mtime(0, 0);
        assert_eq!(ar.write_header(&mut e), Status::Ok);
        assert_eq!(ar.write_data(&d), d.len() as isize);
    }
    assert_eq!(ar.close(), Status::Ok);
    drop(ar);
    Some(out.to_vec())
}

fn c_write(filter: &str, fopts: &[(&str, Option<&str>)]) -> Vec<u8> {
    let mut o = WriteOptions::new("newc").filter(filter);
    o.memory_cap = Some(64 << 20);
    for (k, v) in fopts {
        o.filter_options
            .push((None, k.to_string(), v.map(|v| v.to_string())));
    }
    let es: Vec<EntrySpec> = specs().iter().map(|(n, d)| EntrySpec::file(n, d)).collect();
    let rep = write_archive(&es, &o);
    assert!(rep.is_ok(), "{:?}", rep.first_error());
    rep.bytes
}

type Opts<'a> = Vec<(&'a str, Option<&'a str>)>;

#[test]
fn flush_through_format() {
    let cases: Vec<(&str, Opts)> = vec![
        ("zstd", vec![]),
        ("zstd", vec![("frame-per-file", Some("1"))]),
        (
            "zstd",
            vec![
                ("frame-per-file", Some("1")),
                ("min-frame-in", Some("20000")),
            ],
        ),
        ("zstd", vec![("max-frame-in", Some("50000"))]),
        (
            "zstd",
            vec![
                ("max-frame-out", Some("20000")),
                ("compression-level", Some("1")),
            ],
        ),
        ("gzip", vec![("timestamp", None)]),
        ("bzip2", vec![]),
        ("xz", vec![]),
        ("lzma", vec![]),
        ("lzip", vec![]),
        ("lz4", vec![]),
        (
            "lz4",
            vec![("block-dependence", Some("1")), ("block-size", Some("4"))],
        ),
        ("compress", vec![]),
        ("uuencode", vec![]),
        ("b64encode", vec![]),
    ];
    for (f, o) in cases {
        let Some(r) = rust_write(f, &o) else {
            eprintln!("cpio newc writer not available: skipped");
            return;
        };
        let c = c_write(f, &o);
        assert_eq!(c.len(), r.len(), "{f} {o:?}: length");
        assert!(c == r, "{f} {o:?}: bytes differ");
    }
}
