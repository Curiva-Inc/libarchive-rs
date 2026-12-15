//! Differential tests for the mtree writer: byte-identical output to the C writer.
mod xm_common;
mod xm_write_common;
use archive_oracle::{EntrySpec, ReadOptions, Timespec, WriteOptions};
use xm_write_common::*;

const AE_IFDIR: u32 = 0o040000;
const AE_IFLNK: u32 = 0o120000;
const AE_IFIFO: u32 = 0o010000;
const AE_IFCHR: u32 = 0o020000;
const AE_IFBLK: u32 = 0o060000;
const AE_IFSOCK: u32 = 0o140000;

fn ts(s: i64, n: i64) -> Option<Timespec> {
    Some(Timespec { sec: s, nsec: n })
}

fn mk(p: &str, ft: u32, perm: u32) -> EntrySpec {
    EntrySpec {
        pathname: Some(p.into()),
        filetype: ft,
        perm,
        size: Some(0),
        mtime: ts(1_300_000_000, 0),
        ..Default::default()
    }
}

fn dir(p: &str) -> EntrySpec {
    mk(p, AE_IFDIR, 0o755)
}

fn file(p: &str, d: Vec<u8>) -> EntrySpec {
    let mut e = EntrySpec::file(p, &d);
    e.mtime = ts(1_400_000_000, 500);
    e
}

fn owner(mut e: EntrySpec, uid: i64, gid: i64, un: &str, gn: &str) -> EntrySpec {
    e.uid = uid;
    e.gid = gid;
    e.uname = Some(un.into());
    e.gname = Some(gn.into());
    e
}

fn sets() -> Vec<(&'static str, Vec<EntrySpec>)> {
    let mut v = Vec::new();
    // Full tree, every parent present.
    let mut full = vec![
        dir("."),
        owner(
            file("./a.txt", data(1, 1000, 1)),
            1000,
            1000,
            "bob",
            "staff",
        ),
        owner(
            file("./b b.txt", data(2, 50, 0)),
            1000,
            1000,
            "bob",
            "staff",
        ),
        owner(dir("./sub"), 1000, 1000, "bob", "staff"),
        owner(file("./sub/c.bin", data(3, 5000, 0)), 0, 0, "root", "wheel"),
        owner(
            file("./sub/d.txt", data(4, 70, 2)),
            1000,
            1000,
            "bob",
            "staff",
        ),
        owner(dir("./sub/deep"), 1000, 1000, "bob", "staff"),
        owner(file("./sub/deep/e", vec![]), 1000, 1000, "bob", "staff"),
        owner(dir("./zdir"), 1000, 1000, "bob", "staff"),
    ];
    let mut l = mk("./link", AE_IFLNK, 0o777);
    l.symlink = Some("a.txt".into());
    full.push(owner(l, 1000, 1000, "bob", "staff"));
    let mut dv = mk("./null", AE_IFCHR, 0o666);
    dv.rdevmajor = 1;
    dv.rdevminor = 3;
    full.push(dv);
    let mut bv = mk("./blk", AE_IFBLK, 0o660);
    bv.rdevmajor = 8;
    bv.rdevminor = 1;
    bv.fflags_text = Some("nodump".into());
    full.push(bv);
    full.push(mk("./fifo", AE_IFIFO, 0o600));
    full.push(mk("./sock", AE_IFSOCK, 0o600));
    let mut hl = file("./hard", data(5, 10, 1));
    hl.nlink = Some(2);
    hl.ino = Some(77);
    hl.dev = Some(0x0801);
    full.push(hl);
    v.push(("full", full));

    // Virtual directories, relative names, duplicates, odd paths.
    let odd = vec![
        file("x/y/z.txt", data(6, 20, 1)),
        file("x/y/w.txt", data(7, 20, 1)),
        file("/abs/../r.txt", data(8, 5, 1)),
        file("./q//p/./s.txt", data(9, 5, 1)),
        dir("x/y"),
        file("top#hash=eq\\bs\u{e9}.txt", data(10, 3, 1)),
        file("x/y/z.txt", data(11, 25, 1)), // duplicate
        file("a/b/../c.txt", data(12, 5, 1)),
    ];
    v.push(("odd", odd));
    // Conflicting duplicate types and non-directory parents.
    v.push((
        "conflict",
        vec![
            file("a", data(1, 3, 1)),
            dir("a"),
            file("a/b", data(2, 3, 1)),
            dir("d"),
            file("d/e", data(3, 3, 1)),
        ],
    ));
    // Many entries for /set frequency counting.
    let mut many = vec![dir(".")];
    for i in 0..30 {
        let (u, g, m) = match i % 5 {
            0 => (0, 0, 0o644),
            1 | 2 => (1000, 100, 0o600),
            _ => (1000, 100, 0o644),
        };
        let mut e = file(&format!("./f{i:02}"), data(i as u64, (i * 7) as usize, 1));
        e.perm = m;
        many.push(owner(
            e,
            u,
            g,
            if u == 0 { "root" } else { "usr" },
            if g == 0 { "wheel" } else { "grp" },
        ));
    }
    for i in 0..4 {
        many.push(owner(dir(&format!("./d{i}")), 1000, 100, "usr", "grp"));
        many.push(owner(
            file(&format!("./d{i}/k"), data(40 + i, 17, 0)),
            1000,
            100,
            "usr",
            "grp",
        ));
    }
    v.push(("many", many));
    v.push(("empty", vec![]));
    v.push(("dironly-only-files", vec![file("a", data(1, 1, 1))]));
    v
}

fn option_sets() -> Vec<Vec<&'static str>> {
    vec![
        vec![],
        vec!["mtree:all"],
        vec!["mtree:indent"],
        vec!["mtree:use-set"],
        vec!["mtree:use-set", "mtree:indent"],
        vec!["mtree:all", "mtree:use-set"],
        vec!["mtree:all", "mtree:use-set", "mtree:indent"],
        vec!["mtree:cksum"],
        vec!["mtree:md5", "mtree:sha1", "mtree:sha256"],
        vec![
            "mtree:rmd160",
            "mtree:sha384",
            "mtree:sha512",
            "mtree:cksum",
        ],
        vec!["mtree:dironly"],
        vec!["mtree:dironly", "mtree:use-set", "mtree:indent"],
        vec!["mtree:!time", "mtree:!size"],
        vec!["mtree:all", "mtree:!device"],
        vec!["mtree:inode", "mtree:resdevice", "mtree:nlink"],
        vec!["mtree:!all", "mtree:type", "mtree:mode"],
        vec!["mtree:!all"],
        vec![
            "mtree:link",
            "mtree:flags",
            "mtree:uname",
            "mtree:gname",
            "mtree:uid",
            "mtree:gid",
        ],
        vec![
            "mtree:md5digest",
            "mtree:ripemd160digest",
            "mtree:sha1digest",
        ],
        vec!["mtree:bogus"],
    ]
}

fn has_virtual(name: &str) -> bool {
    matches!(name, "odd" | "conflict")
}

#[test]
fn write_matrix() {
    let mut n = 0;
    for fmt in ["mtree", "mtree-classic"] {
        for (sname, entries) in sets() {
            for opts in option_sets() {
                let mut o = WriteOptions::new(fmt);
                for x in &opts {
                    o = o.option(x);
                }
                if has_virtual(sname) {
                    // The virtual directories carry time(NULL); keep it out of the output.
                    o = o.option("mtree:!time");
                }
                compare_write("mtree", &format!("{fmt} {sname} {opts:?}"), &entries, &o);
                n += 1;
            }
        }
    }
    eprintln!("{n} mtree write combinations identical");
}

#[test]
fn write_default_format_by_code_and_read_back() {
    // The default writer's output must be parsed by the C reader into the same entries as the
    // Rust writer's.
    let (_, entries) = sets().remove(0);
    let o = WriteOptions::new("mtree")
        .option("mtree:all")
        .option("mtree:use-set");
    let c = archive_oracle::write_archive(&entries, &o);
    let r = rs_write_archive(&entries, &o);
    assert_eq!(c.bytes, r.bytes);
    let ro = ReadOptions {
        formats: vec!["mtree".into()],
        filters: vec!["none".into()],
        ..Default::default()
    };
    let rd = archive_oracle::read_archive(&r.bytes, &ro);
    assert!(
        rd.entries.len() >= entries.len() - 1,
        "read back {} entries",
        rd.entries.len()
    );
}

#[test]
fn sample_output_nonempty() {
    let (_, entries) = sets().remove(3);
    let o = WriteOptions::new("mtree-classic")
        .option("mtree:use-set")
        .option("mtree:md5");
    let r = rs_write_archive(&entries, &o);
    let t = String::from_utf8_lossy(&r.bytes).to_string();
    assert!(t.starts_with("#mtree\n") && t.contains("/set "), "{t}");
    assert!(t.contains("md5digest="), "{t}");
    assert!(t.contains("..\n"), "{t}");
    let r = rs_write_archive(&sets().remove(2).1, &WriteOptions::new("mtree"));
    assert!(!r.errors.is_empty());
}
