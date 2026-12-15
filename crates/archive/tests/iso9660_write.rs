//! Differential tests of the iso9660 writer against the C oracle writer.
//!
//! Both writers run over the same entry description (fixed mtimes, uids, gids) and their output bytes
//! are compared. The only input the tests cannot fix is `time(NULL)` (volume creation/modification
//! dates, root directory record dates): to compare byte-for-byte without normalising, each pair of
//! writes is started right after a wall-clock second boundary (so both fall in the same second) and a
//! pair is retried up to 5 times when its outputs differ. A persistent difference is a real bug.
//! Then the C reader must read the Rust output exactly as it reads the C output.

mod iso_common;

use archive_oracle::{EntrySpec, ReadOptions, Timespec, WriteOptions};
use iso_common::*;

fn wait_for_second_start() {
    loop {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_millis();
        if n < 350 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis((1000 - n + 5) as u64));
    }
}

fn first_diff_desc(a: &[u8], b: &[u8]) -> String {
    let n = a.len().min(b.len());
    let i = (0..n).find(|&i| a[i] != b[i]);
    match i {
        Some(i) => format!(
            "len C {} R {}; first diff at byte {} (sector {}, offset {}): C {:02x} R {:02x}",
            a.len(),
            b.len(),
            i,
            i / 2048,
            i % 2048,
            a[i],
            b[i]
        ),
        None => format!("len C {} R {}; common prefix equal", a.len(), b.len()),
    }
}

/// Close statuses are equal. "Can't read temporary file(0)" is raised by the C with whatever `errno` the thread
/// happened to hold (a read that returned 0 sets none), so only code and message are compared for it.
fn same_close(c: &archive_oracle::Status, r: &archive_oracle::Status) -> bool {
    if c == r {
        return true;
    }
    let stale = c.message.as_deref() == Some(&b"Can't read temporary file(0)"[..]);
    stale && c.code == r.code && c.message == r.message
}

/// Write with both, assert identical bytes / errors; returns the C report.
fn compare(name: &str, entries: &[EntrySpec], wo: &WriteOptions) -> archive_oracle::WriteReport {
    eprintln!("case {name}");
    let mut last = String::new();
    for _attempt in 0..5 {
        wait_for_second_start();
        let c = archive_oracle::write_archive(entries, wo);
        let r = rs_write_archive(entries, wo);
        let same_err = c.errors == r.errors && same_close(&c.close, &r.close);
        if c.bytes == r.bytes
            && same_err
            && c.format_code == r.format_code
            && c.format_name == r.format_name
        {
            // The C reader must read the Rust output exactly as the C output.
            if !c.bytes.is_empty() {
                let ro = ReadOptions {
                    formats: vec!["iso9660".into()],
                    ..Default::default()
                };
                let rc = archive_oracle::read_archive(&c.bytes, &ro);
                let rr = archive_oracle::read_archive(&r.bytes, &ro);
                assert_eq!(rc, rr, "{name}: C reader differs on Rust output");
                // and the port reader agrees too
                if let Some(d) = diff_read(&r.bytes, &ro) {
                    panic!("{name}: port reader vs C reader on written image: {d}");
                }
            }
            eprintln!(
                "  ok bytes={} errors={} attempt={}",
                c.bytes.len(),
                c.errors.len(),
                _attempt
            );
            return c;
        }
        last = format!(
            "{name}: bytes equal={} ; {} ; errors C {:?} R {:?} ; close C {:?} R {:?}",
            c.bytes == r.bytes,
            first_diff_desc(&c.bytes, &r.bytes),
            c.errors,
            r.errors,
            c.close,
            r.close
        );
    }
    panic!("{last}");
}

/// Zero the `time(NULL)`-derived fields of an image: the four volume dates and the root directory
/// record date of every PVD/SVD, the dates of the root directory's "." and ".." records, and the
/// `ctime` text on the first line of the "INFO" information block.
fn normalise_times(img: &[u8]) -> Vec<u8> {
    let mut v = img.to_vec();
    for sec in 16..24usize {
        let b = sec * 2048;
        if b + 2048 > v.len() {
            break;
        }
        if v[b..].starts_with(b"INFO ") {
            let end = v[b..].iter().position(|&c| c == b'\n').unwrap_or(0);
            for x in &mut v[b + 5..b + end] {
                *x = 0;
            }
            continue;
        }
        let ty = v[b];
        if ty != 1 && ty != 2 {
            continue;
        }
        for x in &mut v[b + 813..b + 881] {
            *x = 0;
        }
        for x in &mut v[b + 156 + 18..b + 156 + 25] {
            *x = 0;
        }
        // Every directory sector from the root on: record dates and Rock Ridge TF timestamps.
        let loc = u32::from_le_bytes([v[b + 158], v[b + 159], v[b + 160], v[b + 161]]) as usize;
        let mut sector = loc;
        while sector * 2048 + 2048 <= v.len() && v[sector * 2048] != 0 {
            let sb = sector * 2048;
            let mut off = 0usize;
            while off < 2048 && v[sb + off] != 0 {
                let rl = v[sb + off] as usize;
                let idl = v[sb + off + 32] as usize;
                for x in &mut v[sb + off + 18..sb + off + 25] {
                    *x = 0;
                }
                let mut su = off + 33 + idl + (1 - idl % 2);
                while su + 4 <= off + rl {
                    let l = v[sb + su + 2] as usize;
                    if l < 4 || su + l > off + rl {
                        break;
                    }
                    if &v[sb + su..sb + su + 2] == b"TF" {
                        for x in &mut v[sb + su + 5..sb + su + l] {
                            *x = 0;
                        }
                    }
                    su += l;
                }
                off += rl;
            }
            sector += 1;
            // Directory sectors are contiguous and never start with a zero byte.
            if sector * 2048 + 2048 > v.len() || v[sector * 2048] == 0 {
                break;
            }
        }
    }
    v
}

/// Like `compare` but for runs too slow to land in one wall-clock second: only the images with the
/// `time(NULL)` fields zeroed (see `normalise_times`) are compared.
fn compare_normalised(name: &str, entries: &[EntrySpec], wo: &WriteOptions) {
    eprintln!("case {name} (normalised)");
    let c = archive_oracle::write_archive(entries, wo);
    let r = rs_write_archive(entries, wo);
    assert_eq!(c.errors, r.errors, "{name}: errors");
    assert!(
        same_close(&c.close, &r.close),
        "{name}: close C {:?} R {:?}",
        c.close,
        r.close
    );
    let (nc, nr) = (normalise_times(&c.bytes), normalise_times(&r.bytes));
    assert!(nc == nr, "{name}: {}", first_diff_desc(&nc, &nr));
}

const MT: Option<Timespec> = Some(Timespec {
    sec: 1_600_000_000,
    nsec: 0,
});

fn f(path: &str, data: &[u8]) -> EntrySpec {
    let mut e = EntrySpec::file(path, data);
    e.mtime = MT;
    e.atime = MT;
    e.ctime = MT;
    e.uid = 1000;
    e.gid = 100;
    e
}
fn d(path: &str) -> EntrySpec {
    let mut e = EntrySpec::dir(path);
    e.mtime = MT;
    e.atime = MT;
    e.ctime = MT;
    e.uid = 1000;
    e.gid = 100;
    e
}
fn l(path: &str, target: &str) -> EntrySpec {
    let mut e = EntrySpec::symlink(path, target);
    e.mtime = MT;
    e.uid = 1000;
    e.gid = 100;
    e
}
fn hl(path: &str, target: &str) -> EntrySpec {
    let mut e = EntrySpec::hardlink(path, target);
    e.mtime = MT;
    e.uid = 1000;
    e.gid = 100;
    e
}

fn body(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + seed * 7) % 251) as u8).collect()
}

fn opts(o: &[&str]) -> WriteOptions {
    let mut w = WriteOptions::new("iso9660");
    for x in o {
        w = w.option(x);
    }
    w
}

fn basic_tree() -> Vec<EntrySpec> {
    vec![
        d("dir1"),
        f("dir1/a.txt", &body(100, 1)),
        f("dir1/B_FILE.DAT", &body(5000, 2)),
        d("dir1/sub"),
        f("dir1/sub/deep.bin", &body(70_000, 3)),
        f("top.txt", b"top level"),
        f("empty", b""),
        l("link", "top.txt"),
        d("dir2"),
        f("dir2/zz", &body(2048, 4)),
    ]
}

#[test]
fn plain_levels() {
    for lvl in 1..=4 {
        let o = format!("iso9660:iso-level={lvl}");
        compare(&format!("level{lvl}"), &basic_tree(), &opts(&[&o]));
    }
    compare("default", &basic_tree(), &opts(&[]));
}

#[test]
fn rockridge_and_joliet() {
    for o in [
        vec!["iso9660:rockridge"],
        vec!["iso9660:!rockridge"],
        vec!["iso9660:rockridge=useful"],
        vec!["iso9660:rockridge=strict"],
        vec!["iso9660:joliet"],
        vec!["iso9660:joliet=long"],
        vec!["iso9660:joliet", "iso9660:rockridge"],
        vec!["iso9660:iso-level=3", "iso9660:joliet", "iso9660:rockridge"],
        vec!["iso9660:iso-level=1", "iso9660:joliet"],
        vec![
            "iso9660:iso-level=4",
            "iso9660:joliet=long",
            "iso9660:rockridge",
        ],
    ] {
        compare(&format!("rrj {o:?}"), &basic_tree(), &opts(&o));
    }
}

#[test]
fn hardlinks_symlinks_and_types() {
    let mut e = vec![
        f("a", b"shared"),
        hl("b", "a"),
        hl("c", "a"),
        d("x"),
        hl("x/d", "a"),
    ];
    e.push(l("sl", "../up/../x"));
    e.push(l("sl2", "/abs/path/to"));
    let mut dev = EntrySpec::file("chr", b"");
    dev.filetype = 0o020000;
    dev.rdevmajor = 4;
    dev.rdevminor = 7;
    dev.mtime = MT;
    e.push(dev);
    let mut fifo = EntrySpec::file("fifo", b"");
    fifo.filetype = 0o010000;
    fifo.mtime = MT;
    e.push(fifo);
    for o in [
        vec![],
        vec!["iso9660:rockridge"],
        vec!["iso9660:rockridge", "iso9660:joliet"],
        vec!["iso9660:joliet"],
    ] {
        compare(&format!("types {o:?}"), &e, &opts(&o));
    }
}

#[test]
fn long_names_and_unicode() {
    let mut e = vec![
        f(&"x".repeat(100), b"long"),
        f(
            &format!("{}.{}", "y".repeat(40), "z".repeat(30)),
            b"long ext",
        ),
        f("caf\u{e9}.txt", b"unicode"),
        f("\u{65e5}\u{672c}\u{8a9e}.txt", b"japanese"),
        d("d\u{e9}pt"),
        f("d\u{e9}pt/f", b"in dir"),
        f("UPPER.TXT", b"u"),
        f("lower.txt", b"l"),
        f("two.dots.in.name", b"m"),
        f("semi;colon", b"s"),
        f("sp ace", b"s"),
        f(".hidden", b"h"),
    ];
    for o in [
        vec!["iso9660:joliet", "iso9660:rockridge"],
        vec!["iso9660:joliet=long", "iso9660:rockridge"],
        vec!["iso9660:iso-level=1", "iso9660:joliet"],
        vec!["iso9660:iso-level=4", "iso9660:rockridge"],
        vec!["iso9660:allow-lowercase", "iso9660:rockridge"],
        vec!["iso9660:allow-vernum"],
        vec![
            "iso9660:allow-vernum",
            "iso9660:allow-multidot",
            "iso9660:allow-period",
        ],
        vec!["iso9660:allow-sharp-tilde", "iso9660:allow-ldots"],
    ] {
        compare(&format!("names {o:?}"), &e, &opts(&o));
    }
    // rr strict with 255+ chars name
    e.push(f(&"n".repeat(250), b"2"));
    compare(
        "name250",
        &e,
        &opts(&["iso9660:rockridge", "iso9660:joliet=long"]),
    );
}

#[test]
fn deep_and_wide_trees() {
    // NOTE: the C writer itself segfaults for iso-level=4 + joliet over a tree deeper than 8, so that
    // combination is not compared (iso-level=4 is tested on a depth-6 tree below).
    let mut e = Vec::new();
    let mut p = String::new();
    for i in 0..12 {
        p = if p.is_empty() {
            format!("d{i}")
        } else {
            format!("{p}/d{i}")
        };
        e.push(d(&p));
        e.push(f(&format!("{p}/f{i}"), &body(10 + i * 100, i)));
    }
    for o in [
        vec![],
        vec!["iso9660:rockridge"],
        vec!["iso9660:limit-depth=0", "iso9660:rockridge"],
        vec!["iso9660:limit-depth=1"],
    ] {
        compare(&format!("deep {o:?}"), &e, &opts(&o));
    }
    for o in [
        vec!["iso9660:iso-level=4"],
        vec!["iso9660:iso-level=4", "iso9660:joliet", "iso9660:rockridge"],
    ] {
        compare(&format!("deep6 {o:?}"), &e[..12], &opts(&o));
    }
    let mut w = Vec::new();
    for i in 0..300 {
        w.push(f(&format!("file{i:04}.txt"), &body(i % 40, i)));
    }
    for i in 0..40 {
        w.push(d(&format!("dir{i:03}")));
        w.push(f(&format!("dir{i:03}/x"), b"x"));
    }
    for o in [
        vec![],
        vec!["iso9660:rockridge", "iso9660:joliet"],
        vec!["iso9660:limit-dirs=0"],
        vec!["iso9660:iso-level=3"],
    ] {
        compare(&format!("wide {o:?}"), &w, &opts(&o));
    }
}

#[test]
fn text_options() {
    let o = [
        "iso9660:abstract-file=abs.txt",
        "iso9660:biblio-file=bib.txt",
        "iso9660:copyright-file=copy.txt",
        "iso9660:application-id=MY APP",
        "iso9660:publisher=Some Publisher",
        "iso9660:volume-id=MYVOL",
        "iso9660:vdd-version=1",
        "iso9660:pad",
        "iso9660:!pad",
        "iso9660:compression-level=3",
    ];
    let mut e = basic_tree();
    e.push(f("abs.txt", b"abstract"));
    e.push(f("bib.txt", b"biblio"));
    e.push(f("copy.txt", b"copyright"));
    for x in o {
        compare(&format!("opt {x}"), &e, &opts(&[x]));
    }
    compare(
        "all text opts",
        &e,
        &opts(&[
            "iso9660:abstract-file=abs.txt",
            "iso9660:biblio-file=bib.txt",
            "iso9660:copyright-file=copy.txt",
            "iso9660:application-id=APP",
            "iso9660:publisher=PUB",
            "iso9660:volume-id=VOL",
            "iso9660:rockridge",
            "iso9660:joliet",
        ]),
    );
    compare("pad rr", &e, &opts(&["iso9660:pad", "iso9660:rockridge"]));
}

#[test]
fn invalid_options_and_errors() {
    let e = basic_tree();
    for o in [
        "iso9660:iso-level=0",
        "iso9660:iso-level=5",
        "iso9660:iso-level=x",
        "iso9660:compression-level=0",
        "iso9660:compression-level=10",
        "iso9660:vdd-version=3",
        "iso9660:abstract-file=missing.txt",
        "iso9660:biblio-file=missing.txt",
        "iso9660:copyright-file=missing.txt",
        "iso9660:volume-id=THIS_VOLUME_ID_IS_FAR_TOO_LONG_FOR_32_BYTES_XXXXXXXXXXXX",
        "iso9660:application-id=THIS APPLICATION ID IS FAR TOO LONG FOR THE 128 BYTES FIELD THIS APPLICATION ID IS FAR TOO LONG FOR THE 128 BYTES FIELD THIS APPLICATION ID IS FAR TOO LONG",
        "iso9660:boot-type=bogus",
        "iso9660:boot-load-seg=zzz",
        "iso9660:boot-load-size=70000",
        "iso9660:boot=nonexistent.img",
        "iso9660:zisofs=bogus",
        "iso9660:rockridge=bogus",
        "iso9660:joliet=bogus",
        "iso9660:unknown-option",
        "iso9660:limit-depth=x",
        "iso9660:limit-dirs=x",
    ] {
        compare(&format!("err {o}"), &e, &opts(&[o]));
    }
    // duplicate entries, absolute paths, odd names
    let dup = vec![f("a", b"1"), f("a", b"2"), d("a")];
    compare("dup", &dup, &opts(&[]));
    let abs = vec![f("/abs/file", b"1"), f("./rel/./x", b"2"), f("a//b", b"3")];
    compare("abs", &abs, &opts(&["iso9660:rockridge"]));
    let nopath = vec![EntrySpec::default()];
    compare("nopath", &nopath, &opts(&[]));
    // empty archive
    compare("empty", &[], &opts(&[]));
    compare(
        "empty rr joliet",
        &[],
        &opts(&["iso9660:rockridge", "iso9660:joliet"]),
    );
}

#[test]
fn zisofs() {
    let mut e = vec![
        f("zero.bin", &vec![0u8; 200_000]),
        f("text.txt", &b"the quick brown fox ".repeat(5000)),
        f("rand.bin", &body(100_000, 9)),
        f("small", b"tiny"),
        f("empty", b""),
        d("sub"),
        f("sub/z", &vec![7u8; 70_000]),
    ];
    for x in &mut e {
        x.mtime = MT;
    }
    for o in [
        vec!["iso9660:zisofs"],
        vec!["iso9660:zisofs", "iso9660:rockridge"],
        vec!["iso9660:zisofs", "iso9660:rockridge", "iso9660:joliet"],
        vec![
            "iso9660:zisofs",
            "iso9660:compression-level=1",
            "iso9660:rockridge",
        ],
        vec![
            "iso9660:zisofs",
            "iso9660:compression-level=9",
            "iso9660:rockridge",
        ],
        vec!["iso9660:zisofs", "iso9660:iso-level=4", "iso9660:rockridge"],
        vec!["iso9660:zisofs", "iso9660:iso-level=1", "iso9660:rockridge"],
    ] {
        compare(&format!("zisofs {o:?}"), &e, &opts(&o));
    }
}

fn boot_tree() -> Vec<EntrySpec> {
    let mut img = vec![0u8; 4096];
    for (i, b) in img.iter_mut().enumerate() {
        *b = (i * 13 % 251) as u8;
    }
    img[510] = 0x55;
    img[511] = 0xaa;
    vec![
        d("boot"),
        f("boot/boot.img", &img),
        f("boot/cat", b""),
        f("readme", b"readme"),
    ]
}

#[test]
fn boot_options() {
    let e = boot_tree();
    for o in [
        vec!["iso9660:boot=boot/boot.img"],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:boot-catalog=boot/catalog",
        ],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:boot-load-size=4",
            "iso9660:boot-load-seg=0x7c0",
        ],
        vec!["iso9660:boot=boot/boot.img", "iso9660:boot-info-table"],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:boot-type=no-emulation",
            "iso9660:boot-info-table",
        ],
        vec!["iso9660:boot=boot/boot.img", "iso9660:boot-type=hard-disk"],
        vec!["iso9660:boot=boot/boot.img", "iso9660:boot-type=fd"],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:rockridge",
            "iso9660:joliet",
        ],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:boot-catalog=cat",
            "iso9660:iso-level=3",
        ],
        vec![
            "iso9660:boot=boot/boot.img",
            "iso9660:zisofs",
            "iso9660:rockridge",
        ],
    ] {
        compare(&format!("boot {o:?}"), &e, &opts(&o));
    }
    // floppy-size images
    for (sz, ty) in [
        (1024 * 1200, "fd"),
        (1024 * 1440, "fd"),
        (1024 * 2880, "fd"),
    ] {
        let mut img = vec![0u8; sz];
        img[510] = 0x55;
        img[511] = 0xaa;
        let e = vec![f("fd.img", &img), f("x", b"x")];
        compare(
            &format!("floppy {sz}"),
            &e,
            &opts(&["iso9660:boot=fd.img", &format!("iso9660:boot-type={ty}")]),
        );
        compare(
            &format!("floppy auto {sz}"),
            &e,
            &opts(&["iso9660:boot=fd.img"]),
        );
    }
}

#[test]
fn big_and_misc() {
    let e = vec![
        f("big", &body(3_000_000, 5)),
        f("exact2048", &body(2048, 1)),
        f("p1", &body(2049, 1)),
        f("m1", &body(2047, 1)),
    ];
    compare("big", &e, &opts(&["iso9660:rockridge"]));
    // many small files with rockridge CE overflow (long names, symlinks, many fields)
    let mut m = Vec::new();
    for i in 0..30 {
        m.push(l(
            &format!("very_long_symlink_name_number_{i:03}_{}", "q".repeat(60)),
            &format!("{}/{}", "t".repeat(100), "u".repeat(100)),
        ));
    }
    compare("rr ce", &m, &opts(&["iso9660:rockridge"]));
    compare(
        "rr ce joliet",
        &m,
        &opts(&["iso9660:rockridge", "iso9660:joliet=long"]),
    );
    // uid/gid/mode variety
    let mut v = Vec::new();
    for i in 0..10u32 {
        let mut x = f(&format!("m{i}"), b"m");
        x.perm = 0o100 * (i % 8) + 0o44;
        x.uid = i as i64 * 1000;
        x.gid = i as i64 * 7;
        v.push(x);
    }
    compare("modes rr", &v, &opts(&["iso9660:rockridge"]));
    compare("modes", &v, &opts(&[]));
    // times: none set / different / out-of-range
    let mut t = vec![f("t0", b"a"), f("t1", b"b"), f("t2", b"c")];
    t[0].mtime = None;
    t[0].atime = None;
    t[0].ctime = None;
    t[1].mtime = Some(Timespec { sec: -5, nsec: 0 });
    t[2].mtime = Some(Timespec {
        sec: 4_000_000_000,
        nsec: 500,
    });
    t[2].birthtime = Some(Timespec {
        sec: 1_000_000_000,
        nsec: 0,
    });
    compare("times", &t, &opts(&["iso9660:rockridge"]));
    compare("times plain", &t, &opts(&[]));
    // empty dirs and nested empty dirs
    let ed = vec![d("e1"), d("e1/e2"), d("e3"), f("e3/f", b"x")];
    compare(
        "empty dirs",
        &ed,
        &opts(&["iso9660:rockridge", "iso9660:joliet"]),
    );
    // RR relocation (depth > 8)
    let mut deep = Vec::new();
    let mut p = String::new();
    for i in 0..10 {
        p = if p.is_empty() {
            format!("a{i}")
        } else {
            format!("{p}/a{i}")
        };
        deep.push(d(&p));
    }
    deep.push(f(&format!("{p}/leaf"), b"leaf"));
    compare("relocate", &deep, &opts(&["iso9660:rockridge"]));
    compare(
        "relocate joliet",
        &deep,
        &opts(&["iso9660:rockridge", "iso9660:joliet"]),
    );
}

#[test]
fn limits_and_data_edge_cases() {
    let mut deep = Vec::new();
    let mut p = String::new();
    for i in 0..10 {
        p = if p.is_empty() {
            format!("q{i}")
        } else {
            format!("{p}/q{i}")
        };
        deep.push(d(&p));
    }
    deep.push(f(&format!("{p}/leaf"), b"leaf"));
    for o in [
        // NOTE: `!limit-depth` (with or without rockridge/joliet) makes the C writer itself segfault on a tree
        // deeper than 8 (the port completes), so it is not compared.
        vec!["iso9660:limit-depth", "iso9660:rockridge"],
        vec!["iso9660:!limit-dirs"],
    ] {
        compare(&format!("limits {o:?}"), &deep, &opts(&o));
    }
    // More than 65535 directories: the default limit-dirs rejects, !limit-dirs allows.
    let mut many = Vec::new();
    for i in 0..66_000 {
        many.push(d(&format!("m{i:05}")));
    }
    for o in [vec![], vec!["iso9660:!limit-dirs"]] {
        compare_normalised(&format!("many dirs {o:?}"), &many, &opts(&o));
    }
    // data shorter / longer than the declared size, size unset, data on a directory
    let mut short = f("short", b"abc");
    short.size = Some(10);
    let mut long = f("long", b"abcdefghij");
    long.size = Some(4);
    let mut nosize = f("nosize", b"abc");
    nosize.size = None;
    let mut dd = d("dirdata");
    dd.data = b"junk".to_vec();
    let e = vec![short, long, nosize, dd, f("after", b"after")];
    compare("data edge", &e, &opts(&[]));
    compare(
        "data edge rr",
        &e,
        &opts(&["iso9660:rockridge", "iso9660:joliet"]),
    );
    // hardlink to a missing target; hardlink chains; hardlink carrying data
    let h = vec![
        hl("h1", "nothere"),
        f("t", b"target"),
        hl("h2", "t"),
        hl("h3", "h2"),
    ];
    compare("hardlinks missing", &h, &opts(&["iso9660:rockridge"]));
}
