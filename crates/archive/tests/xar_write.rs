//! Tests of the xar writer.  The C oracle is built without libxml2 so it cannot write xar: the
//! writer is validated by reading its output back with the port's reader and the C reader
//! (expat), by checking the TOC and the heap layout against the C source, and by porting
//! `test_write_format_xar.c` / `test_write_format_xar_empty.c`.
mod xm_common;
mod xm_write_common;
use archive_oracle::{EntrySpec, ReadOptions, Timespec, WriteOptions};
use rs_digest::{Digest, Md5, Sha1};
use std::sync::Mutex;
use xm_common::*;
use xm_write_common::*;

const AE_IFREG: u32 = 0o100000;
const AE_IFDIR: u32 = 0o040000;
const AE_IFLNK: u32 = 0o120000;
const AE_IFIFO: u32 = 0o010000;
const AE_IFCHR: u32 = 0o020000;
const AE_IFBLK: u32 = 0o060000;
const AE_IFSOCK: u32 = 0o140000;

/// The locale model is process-global; the tests that read hold this lock.
static LOCALE: Mutex<()> = Mutex::new(());

fn locked(utf8: bool) -> std::sync::MutexGuard<'static, ()> {
    let g = LOCALE.lock().unwrap_or_else(|e| e.into_inner());
    archive::string::set_locale(if utf8 {
        archive::string::Locale::Utf8
    } else {
        archive::string::Locale::C
    });
    g
}

fn ts(s: i64, n: i64) -> Option<Timespec> {
    Some(Timespec { sec: s, nsec: n })
}

fn read_opts() -> ReadOptions {
    ReadOptions {
        formats: vec!["xar".into()],
        filters: vec!["none".into()],
        ..Default::default()
    }
}

fn wopts(options: &[&str]) -> WriteOptions {
    let mut o = WriteOptions::new("xar");
    o.filters = vec!["none".into()];
    o.options = options.iter().map(|s| s.to_string()).collect();
    o
}

/// Write with the port, demand a clean write, and demand that the port reader and the C reader
/// agree on the result.
fn write_ok(what: &str, entries: &[EntrySpec], options: &[&str]) -> Vec<u8> {
    let rep = rs_write_archive(entries, &wopts(options));
    assert!(
        rep.is_ok(),
        "{what}: write errors {:?} close {:?}",
        rep.errors,
        rep.close
    );
    assert_eq!(rep.format_code, 0xA0000);
    assert_eq!(
        rep.format_name.as_ref().map(|b| b.0.clone()),
        Some(b"xar".to_vec())
    );
    if let Some(d) = diff_read(&rep.bytes, &read_opts()) {
        panic!("{what}: C reader and port reader disagree on the written archive: {d}");
    }
    rep.bytes
}

/// The decompressed TOC and the heap start of an archive.
fn toc_of(a: &[u8]) -> (String, usize) {
    assert_eq!(&a[..4], b"xar!");
    let hs = u16::from_be_bytes([a[4], a[5]]) as usize;
    assert_eq!(hs, 28);
    assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
    let clen = u64::from_be_bytes(a[8..16].try_into().unwrap()) as usize;
    let ulen = u64::from_be_bytes(a[16..24].try_into().unwrap()) as usize;
    let mut inf = rs_zlib::Inflater::new(15).unwrap();
    let mut out = vec![0u8; ulen + 16];
    let (r, used, prod) = inf.inflate(&a[hs..hs + clen], &mut out, 4);
    assert_eq!(r, 1, "TOC is a complete zlib stream");
    assert_eq!(used, clen);
    assert_eq!(prod, ulen);
    out.truncate(prod);
    (String::from_utf8(out).unwrap(), hs + clen)
}

fn rs_entries(bytes: &[u8]) -> Vec<archive_oracle::ReadEntry> {
    let rep = rs_read_archive(bytes, &read_opts());
    assert_eq!(rep.end.code, 1, "clean end: {:?}", rep.end);
    rep.entries
}

// -------------------------------------------------------------------------------------------------
// test_write_format_xar_empty.c
// -------------------------------------------------------------------------------------------------

#[test]
fn upstream_empty() {
    let _g = locked(false);
    for p in [".", "..", "/", "../", "../../.", "..//.././"] {
        let mut e = EntrySpec {
            pathname: Some(p.into()),
            filetype: AE_IFDIR,
            perm: 0o755,
            atime: ts(2, 0),
            ctime: ts(4, 0),
            mtime: ts(5, 0),
            ..Default::default()
        };
        e.size = None;
        let mut o = wopts(&[]);
        o.bytes_per_block = Some(1);
        o.bytes_in_last_block = Some(1);
        let rep = rs_write_archive(&[e], &o);
        assert!(rep.is_ok(), "{p}: {:?}", rep.errors);
        assert!(rep.bytes.is_empty(), "{p}: nothing is written");
    }
    // all together
    let es: Vec<EntrySpec> = [".", "..", "/", "../", "../../.", "..//.././"]
        .iter()
        .map(|p| EntrySpec::dir(p))
        .collect();
    let rep = rs_write_archive(&es, &wopts(&[]));
    assert!(rep.is_ok());
    assert!(rep.bytes.is_empty());
}

// -------------------------------------------------------------------------------------------------
// test_write_format_xar.c
// -------------------------------------------------------------------------------------------------

fn upstream_entries() -> Vec<EntrySpec> {
    let base = |p: &str, ft: u32| EntrySpec {
        pathname: Some(p.into()),
        filetype: ft,
        perm: 0o755,
        atime: ts(2, 20),
        ctime: ts(4, 40),
        mtime: ts(5, 50),
        ..Default::default()
    };
    let mut v = Vec::new();
    // "file": 8 bytes of data and two xattrs
    let mut e = base("file", AE_IFREG);
    e.nlink = Some(2);
    e.size = Some(8);
    e.xattrs = vec![
        ("user.data1".into(), "ABCDEFG".into()),
        ("user.data2".into(), "XYZ".into()),
    ];
    e.data = b"12345678\0".to_vec(); // archive_write_data(a, "12345678", 9) accepts 8
    v.push(e);
    // "file2" is a symbolic link to file
    let mut e = base("file2", AE_IFLNK);
    e.symlink = Some("file".into());
    e.size = Some(0);
    v.push(e);
    // "dir/file"
    let mut e = base("dir/file", AE_IFREG);
    e.size = Some(8);
    e.data = b"abcdefgh\0".to_vec();
    v.push(e);
    // "dir/dir2/file4" is a hard link to file
    let mut e = base("dir/dir2/file4", AE_IFREG);
    e.hardlink = Some("file".into());
    e.nlink = Some(2);
    e.size = Some(0);
    v.push(e);
    // "dir/dir3" is a directory
    let mut e = base("dir/dir3", AE_IFDIR);
    e.size = None;
    v.push(e);
    // a wrong path
    let mut e = base("dir/dir2/file4/wrong", AE_IFREG);
    e.nlink = Some(1);
    e.size = Some(0);
    v.push(e);
    // a name that requires base64 encoding
    let mut e = base("dir/file\u{1F574}", AE_IFREG);
    e.size = Some(8);
    e.data = b"ghijklmn\0".to_vec();
    v.push(e);
    v
}

const UPSTREAM_OPTIONS: &[&str] = &[
    "",
    "!toc-checksum",
    "toc-checksum=none",
    "toc-checksum=sha1",
    "toc-checksum=md5",
    "!checksum",
    "checksum=none",
    "checksum=sha1",
    "checksum=md5",
    "!compression",
    "compression=none",
    "compression=gzip",
    "compression=gzip,compression-level=1",
    "compression=gzip,compression-level=9",
    "compression=bzip2",
    "compression=bzip2,compression-level=1",
    "compression=bzip2,compression-level=9",
    "compression=lzma",
    "compression=lzma,compression-level=1",
    "compression=lzma,compression-level=9",
    "compression=xz",
    "compression=xz,compression-level=1",
    "compression=xz,compression-level=9",
];

fn pn(e: &archive_oracle::ReadEntry) -> Vec<u8> {
    e.entry
        .pathname
        .utf8
        .clone()
        .map(|b| b.0)
        .unwrap_or_default()
}

#[test]
fn upstream_write_format_xar() {
    let _g = locked(true);
    for opt in UPSTREAM_OPTIONS {
        let what = format!("option `{opt}`");
        let opts: Vec<&str> = if opt.is_empty() { vec![] } else { vec![opt] };
        // The upstream test runs in en_US.UTF-8; the oracle reader below runs in the C locale.
        archive::string::set_locale(archive::string::Locale::Utf8);
        let rep = rs_write_archive(&upstream_entries(), &wopts(&opts));
        archive::string::set_locale(archive::string::Locale::C);
        // Only the wrong path is refused (ARCHIVE_FAILED).
        assert_eq!(rep.errors.len(), 1, "{what}: {:?}", rep.errors);
        let (call, idx, st) = &rep.errors[0];
        assert_eq!(
            (call.as_str(), *idx, st.code),
            ("write_header", Some(5), -25),
            "{what}"
        );
        assert_eq!(
            st.message
                .as_ref()
                .map(|b| String::from_utf8_lossy(&b.0).to_string()),
            Some(
                "`dir/dir2/file4' is not directory, we cannot insert `dir/dir2/file4/wrong' "
                    .to_string()
            ),
            "{what}"
        );
        assert_eq!(rep.close.code, 0, "{what}");
        let bytes = rep.bytes;
        if let Some(d) = diff_read(&bytes, &read_opts()) {
            panic!("{what}: C reader and port reader disagree: {d}");
        }

        let es = rs_entries(&bytes);
        assert_eq!(es.len(), 6, "{what}");
        let secs = |t: &Option<Timespec>| t.map(|t| (t.sec, t.nsec));
        for e in &es {
            let r = &e.entry;
            assert_eq!(secs(&r.atime), Some((2, 0)), "{what}");
            assert_eq!(secs(&r.ctime), Some((4, 0)), "{what}");
            assert_eq!(secs(&r.mtime), Some((5, 0)), "{what}");
        }
        // "file"
        let e = &es[0];
        assert_eq!(pn(e), b"file");
        assert_eq!(e.entry.mode, AE_IFREG | 0o755);
        assert_eq!(e.entry.nlink, 2);
        assert_eq!(e.entry.size, Some(8));
        let mut x: Vec<(Vec<u8>, Vec<u8>)> = e
            .entry
            .xattrs
            .iter()
            .map(|(a, b)| (a.0.clone(), b.0.clone()))
            .collect();
        // The upstream test reads them back as data2, data1 (not sorted: the order is the C's).
        let order: Vec<&[u8]> = x.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(
            order,
            vec![&b"user.data2"[..], &b"user.data1"[..]],
            "{what}: xattr order"
        );
        x.sort();
        assert_eq!(
            x,
            vec![
                (b"user.data1".to_vec(), b"ABCDEFG".to_vec()),
                (b"user.data2".to_vec(), b"XYZ".to_vec())
            ],
            "{what}"
        );
        assert_eq!(e.data, b"12345678", "{what}");
        // "file2"
        let e = &es[1];
        assert_eq!(pn(e), b"file2");
        assert_eq!(
            e.entry.symlink.utf8.as_ref().map(|b| b.0.clone()),
            Some(b"file".to_vec())
        );
        assert_eq!(e.entry.mode, AE_IFLNK | 0o755);
        assert_eq!(e.entry.size, Some(0));
        // "dir/file"
        let e = &es[2];
        assert_eq!(pn(e), b"dir/file");
        assert_eq!(e.entry.mode, AE_IFREG | 0o755);
        assert_eq!(e.entry.size, Some(8));
        assert_eq!(e.data, b"abcdefgh", "{what}");
        // "dir/dir2/file4"
        let e = &es[3];
        assert_eq!(pn(e), b"dir/dir2/file4");
        assert_eq!(
            e.entry.hardlink.utf8.as_ref().map(|b| b.0.clone()),
            Some(b"file".to_vec())
        );
        assert_eq!(e.entry.mode, AE_IFREG | 0o755);
        assert_eq!(e.entry.nlink, 2);
        assert_eq!(e.entry.size, Some(0));
        // "dir/dir3"
        let e = &es[4];
        assert_eq!(pn(e), b"dir/dir3");
        assert_eq!(e.entry.mode, AE_IFDIR | 0o755);
        // the base64 name (the oracle's C locale cannot hold it, so the raw name is checked in
        // the TOC below and the round trip in `unicode_name_roundtrip`)
        let e = &es[5];
        assert_eq!(e.entry.mode, AE_IFREG | 0o755);
        assert_eq!(e.entry.size, Some(8));
        assert_eq!(e.data, b"ghijklmn", "{what}");

        let (toc, _) = toc_of(&bytes);
        assert!(
            toc.contains("<name enctype=\"base64\">ZmlsZfCflbQ=</name>"),
            "{what}: {toc}"
        );
    }
}

#[test]
fn unicode_name_roundtrip() {
    let _g = locked(true);
    let mut e = EntrySpec::file("dir/file\u{1F574}", b"ghijklmn");
    e.mtime = ts(5, 0);
    let rep = rs_write_archive(&[e], &wopts(&[]));
    assert!(rep.is_ok());
    let es = rs_entries(&rep.bytes);
    // the implied directory "dir" is not reported by the reader (name and type only)
    assert_eq!(es.len(), 1);
    assert_eq!(pn(&es[0]), "dir/file\u{1F574}".as_bytes());
    assert_eq!(es[0].data, b"ghijklmn");
    archive::string::set_locale(archive::string::Locale::C);
}

// -------------------------------------------------------------------------------------------------
// TOC and heap layout, against the C source
// -------------------------------------------------------------------------------------------------

fn strip_creation_time(toc: &str) -> String {
    let a = toc.find("<creation-time>").unwrap();
    let b = toc.find("</creation-time>").unwrap();
    let t = &toc[a + 15..b];
    assert_eq!(t.len(), 19, "{t}");
    assert!(t.as_bytes()[10] == b'T' && !t.ends_with('Z'), "{t}");
    format!("{}<creation-time>@T@{}", &toc[..a], &toc[b..])
}

#[test]
fn toc_golden_default() {
    let _g = locked(false);
    let mut f = EntrySpec::file("d/a.txt", b"hello xar");
    f.mtime = ts(1_000_000_000, 0);
    f.uid = 501;
    f.gid = 20;
    f.uname = Some("alice".into());
    f.gname = Some("staff".into());
    f.perm = 0o644;
    f.ino = Some(77);
    f.dev = Some(9);
    let mut l = EntrySpec::file("d/l", b"");
    l.filetype = AE_IFLNK;
    l.symlink = Some("a.txt".into());
    l.size = Some(0);
    let bytes = write_ok("golden", &[f, l], &[]);
    let (toc, heap) = toc_of(&bytes);
    let sha_a = hex(&Sha1::digest(b"hello xar"));
    // archived data = the gzip stream; its checksum is in the TOC as well.
    let gz = {
        let a = toc.find("<data>").unwrap();
        let s = &toc[a..];
        let off: usize = between(s, "<offset>", "</offset>").parse().unwrap();
        let len: usize = between(s, "<length>", "</length>").parse().unwrap();
        bytes[heap + off..heap + off + len].to_vec()
    };
    let sha_g = hex(&Sha1::digest(&gz));
    let expect = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<xar>\n\
\x20<toc>\n\
\x20 <creation-time>@T@</creation-time>\n\
\x20 <checksum style=\"sha1\">\n\
\x20  <offset>0</offset>\n\
\x20  <size>20</size>\n\
\x20 </checksum>\n\
\x20 <file id=\"1\">\n\
\x20  <name>d</name>\n\
\x20  <type>directory</type>\n\
\x20  <file id=\"2\">\n\
\x20   <name>a.txt</name>\n\
\x20   <type>file</type>\n\
\x20   <inode>77</inode>\n\
\x20   <deviceno>9</deviceno>\n\
\x20   <mode>0644</mode>\n\
\x20   <uid>501</uid>\n\
\x20   <user>alice</user>\n\
\x20   <gid>20</gid>\n\
\x20   <group>staff</group>\n\
\x20   <mtime>2001-09-09T01:46:40Z</mtime>\n\
\x20   <data>\n\
\x20    <length>{glen}</length>\n\
\x20    <offset>20</offset>\n\
\x20    <size>9</size>\n\
\x20    <encoding style=\"application/x-gzip\"/>\n\
\x20    <archived-checksum style=\"sha1\">{sha_g}</archived-checksum>\n\
\x20    <extracted-checksum style=\"sha1\">{sha_a}</extracted-checksum>\n\
\x20   </data>\n\
\x20  </file>\n\
\x20  <file id=\"3\">\n\
\x20   <name>l</name>\n\
\x20   <type>symlink</type>\n\
\x20   <link type=\"broken\">a.txt</link>\n\
\x20   <inode>0</inode>\n\
\x20   <mode>0644</mode>\n\
\x20   <uid>0</uid>\n\
\x20   <gid>0</gid>\n\
\x20   <mtime>1970-01-01T00:00:00Z</mtime>\n\
\x20  </file>\n\
\x20 </file>\n\
\x20</toc>\n\
</xar>\n",
        glen = gz.len()
    );
    assert_eq!(strip_creation_time(&toc), expect);
    // header: toc-checksum alg = sha1 (1); the TOC checksum starts the heap.
    assert_eq!(u32::from_be_bytes(bytes[24..28].try_into().unwrap()), 1);
    let clen = heap - 28;
    assert_eq!(
        &bytes[heap..heap + 20],
        Sha1::digest(&bytes[28..28 + clen]).as_ref()
    );
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap() + a.len();
    let j = s[i..].find(b).unwrap() + i;
    &s[i..j]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn toc_checksum_and_header_algorithms() {
    let _g = locked(false);
    let f = EntrySpec::file("a", b"data");
    for (opt, alg, size) in [
        ("toc-checksum=sha1", 1u32, 20usize),
        ("toc-checksum=md5", 2, 16),
        ("toc-checksum=none", 0, 0),
        ("!toc-checksum", 0, 0),
    ] {
        let bytes = write_ok(opt, std::slice::from_ref(&f), &[opt]);
        assert_eq!(
            u32::from_be_bytes(bytes[24..28].try_into().unwrap()),
            alg,
            "{opt}"
        );
        let (toc, heap) = toc_of(&bytes);
        let clen = heap - 28;
        match alg {
            1 => assert_eq!(
                &bytes[heap..heap + size],
                Sha1::digest(&bytes[28..heap]).as_ref()
            ),
            2 => assert_eq!(
                &bytes[heap..heap + size],
                Md5::digest(&bytes[28..heap]).as_ref()
            ),
            _ => assert!(!toc.contains("<checksum style=\"") || toc.contains("<file")),
        }
        assert_eq!(toc.contains("<checksum style=\""), size > 0, "{opt}");
        if size > 0 {
            assert!(toc.contains(&format!("<size>{size}</size>")), "{opt}");
        }
        let _ = clen;
    }
}

#[test]
fn flags_scripts_devices_hardlinks_in_toc() {
    let _g = locked(false);
    let mut script = EntrySpec::file("bin/run.sh", b"#! /bin/sh -e\necho hi\n");
    script.perm = 0o755;
    let mut script2 = EntrySpec::file("bin/run2.sh", b"#!/usr/bin/env python3\n");
    script2.perm = 0o755;
    let mut flagged = EntrySpec::file("flagged", b"x");
    flagged.fflags_text = Some("nodump,uchg,bogus,schg,compress".into());
    let mut chr = EntrySpec::file("dev/null", b"");
    chr.filetype = AE_IFCHR;
    chr.rdevmajor = 1;
    chr.rdevminor = 3;
    chr.size = Some(0);
    let mut blk = EntrySpec::file("dev/sda", b"");
    blk.filetype = AE_IFBLK;
    blk.rdevmajor = 8;
    blk.rdevminor = 0;
    blk.size = Some(0);
    let mut fifo = EntrySpec::file("fifo", b"");
    fifo.filetype = AE_IFIFO;
    fifo.size = Some(0);
    let mut sock = EntrySpec::file("sock", b"");
    sock.filetype = AE_IFSOCK;
    sock.size = Some(0);
    let mut target = EntrySpec::file("t", b"shared");
    target.nlink = Some(3);
    let mut l1 = EntrySpec::file("l1", b"");
    l1.hardlink = Some("t".into());
    l1.nlink = Some(3);
    l1.size = Some(0);
    let mut l2 = EntrySpec::file("l2", b"");
    l2.hardlink = Some("t".into());
    l2.nlink = Some(3);
    l2.size = Some(0);
    let bytes = write_ok(
        "misc",
        &[
            script, script2, flagged, chr, blk, fifo, sock, target, l1, l2,
        ],
        &["compression=none"],
    );
    let (toc, _) = toc_of(&bytes);
    assert!(toc.contains("<content>\n"), "{toc}");
    assert!(toc.contains("<interpreter>/bin/sh</interpreter>"), "{toc}");
    assert!(
        toc.contains("<interpreter>/usr/bin/env</interpreter>"),
        "{toc}"
    );
    assert!(toc.contains("<type>script</type>"), "{toc}");
    // BSD flags and ext2 flags: the xarname elements are written empty by the C
    assert!(toc.contains("<flags/>"), "{toc}");
    assert!(toc.contains("<ext2/>"), "{toc}");
    assert!(toc.contains("<type>character special</type>"));
    assert!(toc.contains("<device>\n"));
    assert!(toc.contains("<major>1</major>") && toc.contains("<minor>3</minor>"));
    assert!(toc.contains("<type>block special</type>"));
    assert!(toc.contains("<type>fifo</type>") && toc.contains("<type>socket</type>"));
    assert!(
        toc.contains("<type link=\"original\">hardlink</type>"),
        "{toc}"
    );
    assert_eq!(toc.matches("<type link=\"").count(), 3, "{toc}");
    // "t" is file id N; l1 and l2 point at its id
    let es = rs_entries(&bytes);
    let l1 = es.iter().find(|e| pn(e) == b"l1").unwrap();
    assert_eq!(
        l1.entry.hardlink.utf8.as_ref().map(|b| b.0.clone()),
        Some(b"t".to_vec())
    );
    assert_eq!(l1.entry.nlink, 3);
    let t = es.iter().find(|e| pn(e) == b"t").unwrap();
    assert_eq!(t.data, b"shared");
}

#[test]
fn virtual_directories_and_dup_entries() {
    let _g = locked(false);
    let mut v = vec![
        EntrySpec::file("a/b/c/f1", b"1"),
        EntrySpec::file("a/b/f2", b"2"),
    ];
    // a directory that was only implied becomes real when it is written
    let mut d = EntrySpec::dir("a/b");
    d.mtime = ts(123, 0);
    v.push(d);
    let bytes = write_ok("virtual", &v, &["compression=none"]);
    let (toc, _) = toc_of(&bytes);
    // "a" is virtual (name and type only)
    assert!(
        toc.contains("<name>a</name>\n   <type>directory</type>\n   <file id=\"2\">"),
        "{toc}"
    );
    let es = rs_entries(&bytes);
    let names: Vec<Vec<u8>> = es.iter().map(pn).collect();
    assert!(
        !names.contains(&b"a".to_vec()) && names.contains(&b"a/b".to_vec()),
        "{names:?}"
    );
    let b = es.iter().find(|e| pn(e) == b"a/b").unwrap();
    assert_eq!(b.entry.mtime.map(|t| t.sec), Some(123));

    // The same file twice: the C keeps the first `struct file`, whose data length keeps
    // accumulating (length 2 for size 1), so the archive it makes does not read back.  Both
    // readers must agree on that.
    let v = vec![EntrySpec::file("f", b"2"), EntrySpec::file("f", b"2")];
    let bytes = write_ok("dup", &v, &["compression=none"]);
    let (toc, _) = toc_of(&bytes);
    assert!(
        toc.contains("<length>2</length>\n    <offset>21</offset>\n    <size>1</size>"),
        "{toc}"
    );
    // a type clash is refused and the entry stays out
    let rep = rs_write_archive(
        &[EntrySpec::file("x", b"1"), EntrySpec::dir("x")],
        &wopts(&[]),
    );
    assert_eq!(rep.errors.len(), 1);
    assert_eq!(rep.errors[0].2.code, -25);
    assert_eq!(
        rep.errors[0]
            .2
            .message
            .as_ref()
            .map(|b| String::from_utf8_lossy(&b.0).to_string()),
        Some("Found duplicate entries `x' and its file type is different".to_string())
    );
}

#[test]
fn path_normalisation() {
    let _g = locked(false);
    let v = vec![
        EntrySpec::file("./x/./y//z", b"1"),
        EntrySpec::file("/abs/path", b"2"),
        EntrySpec::file("../up/../w", b"3"),
        EntrySpec::file("p/q/../r", b"4"),
        EntrySpec::dir("trail/"),
        EntrySpec::dir("trail2/."),
    ];
    let bytes = write_ok("paths", &v, &["compression=none"]);
    let es = rs_entries(&bytes);
    let names: Vec<String> = es
        .iter()
        .map(|e| String::from_utf8_lossy(&pn(e)).to_string())
        .collect();
    // implied directories are not reported by the reader; they are in the TOC
    assert_eq!(names, ["x/y/z", "abs/path", "w", "p/r", "trail", "trail2"]);
    let (toc, _) = toc_of(&bytes);
    for n in ["x", "y", "abs", "p"] {
        assert!(toc.contains(&format!("<name>{n}</name>")), "{n}");
    }
}

// -------------------------------------------------------------------------------------------------
// options
// -------------------------------------------------------------------------------------------------

fn opt_err(opts: &[&str]) -> Vec<(String, i32, Option<String>)> {
    let rep = rs_write_archive(&[EntrySpec::file("a", b"1")], &wopts(opts));
    rep.errors
        .iter()
        .map(|(c, _, s)| {
            (
                c.clone(),
                s.code,
                s.message
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(&b.0).to_string()),
            )
        })
        .collect()
}

#[test]
fn option_errors() {
    let _g = locked(false);
    // Without a module name the C masks a FAILED from the format with "not handled" (WARN, as
    // no filter takes the option either).
    let e = opt_err(&["checksum=foo"]);
    assert_eq!(
        e[0].2.as_deref(),
        Some("Undefined option: `checksum'"),
        "{e:?}"
    );
    let e = opt_err(&["xar:checksum=foo"]);
    assert_eq!(e[0].1, -25, "{e:?}");
    assert_eq!(e[0].2.as_deref(), Some("Unknown checksum name: `foo'"));
    let e = opt_err(&["xar:toc-checksum=foo"]);
    assert_eq!(e[0].2.as_deref(), Some("Unknown checksum name: `foo'"));
    let e = opt_err(&["xar:compression=foo"]);
    assert_eq!(e[0].2.as_deref(), Some("Unknown compression name: `foo'"));
    let e = opt_err(&["xar:compression-level=10"]);
    assert_eq!(e[0].2.as_deref(), Some("Illegal value `10'"));
    let e = opt_err(&["xar:compression-level=x"]);
    assert_eq!(e[0].2.as_deref(), Some("Illegal value `x'"));
    let e = opt_err(&["xar:!compression-level"]);
    assert_eq!(e[0].2.as_deref(), Some("Illegal value `(null)'"), "{e:?}");
    assert_eq!(e[0].1, -25, "{e:?}");
    let e = opt_err(&["xar:threads=abc"]);
    assert_eq!(e[0].2.as_deref(), Some("Illegal value `abc'"));
    // `threads` is recorded but the C then falls through to "not handled"
    let e = opt_err(&["threads=2"]);
    assert!(!e.is_empty(), "{e:?}");
    // an unknown option
    let e = opt_err(&["bogus=1"]);
    assert!(!e.is_empty(), "{e:?}");
    // the valid ones
    for ok in [
        "checksum=md5",
        "!checksum",
        "compression-level=0",
        "compression-level=9",
        "toc-checksum=md5",
    ] {
        assert!(opt_err(&[ok]).is_empty(), "{ok}");
    }
    // bzip2 level 0 is invalid for the library
    let rep = rs_write_archive(
        &[EntrySpec::file("a", b"1")],
        &wopts(&["compression=bzip2,compression-level=0"]),
    );
    assert!(!rep.is_ok(), "{:?}", rep.errors);
}

// -------------------------------------------------------------------------------------------------
// read-back matrix
// -------------------------------------------------------------------------------------------------

fn matrix_entries() -> Vec<EntrySpec> {
    let mut v = vec![EntrySpec::dir("top")];
    let mut e = EntrySpec::file("top/empty", b"");
    e.uname = Some("root".into());
    v.push(e);
    let mut e = EntrySpec::file("top/text", &data(1, 5000, 1));
    e.mtime = ts(1_600_000_000, 0);
    e.uid = 1000;
    e.gid = 100;
    e.uname = Some("user".into());
    e.gname = Some("grp".into());
    e.xattrs = vec![
        ("user.a".into(), data(2, 300, 1).as_slice().into()),
        ("user.b".into(), "short".into()),
        ("user.empty".into(), "".into()),
    ];
    v.push(e);
    // crosses the 64 KiB write buffer in both the compressed and the stored case
    v.push(EntrySpec::file("top/random", &data(3, 150_000, 0)));
    v.push(EntrySpec::file("top/zeros", &data(4, 300_000, 2)));
    let mut e = EntrySpec::file("top/chunked", &data(5, 70_000, 1));
    e.write_mode = archive_oracle::WriteMode::Chunked(777);
    v.push(e);
    let mut l = EntrySpec::file("top/link", b"");
    l.filetype = AE_IFLNK;
    l.symlink = Some("text".into());
    l.size = Some(0);
    v.push(l);
    let mut t = EntrySpec::file("top/orig", b"hardlinked content");
    t.nlink = Some(2);
    v.push(t);
    let mut h = EntrySpec::file("top/copy", b"");
    h.hardlink = Some("top/orig".into());
    h.nlink = Some(2);
    h.size = Some(0);
    v.push(h);
    let mut s = EntrySpec::file("top/sh", b"#!/bin/bash\nexit 0\n");
    s.perm = 0o755;
    v.push(s);
    v
}

#[test]
fn read_back_matrix() {
    let _g = locked(false);
    let entries = matrix_entries();
    let mut combos = 0;
    for comp in ["none", "gzip", "bzip2", "lzma", "xz"] {
        for cs in ["none", "sha1", "md5"] {
            for toc in ["none", "sha1", "md5"] {
                let level = match (combos % 3, comp) {
                    (0, _) => "1",
                    (1, _) => "6",
                    _ => "9",
                };
                let opts = format!(
                    "compression={comp},compression-level={level},checksum={cs},toc-checksum={toc}"
                );
                let bytes = write_ok(&opts, &entries, &[opts.as_str()]);
                let es = rs_entries(&bytes);
                let find = |n: &str| {
                    es.iter()
                        .find(|e| pn(e) == n.as_bytes())
                        .unwrap_or_else(|| panic!("{opts}: {n}"))
                };
                for spec in &entries {
                    let name = String::from_utf8(spec.pathname.clone().unwrap().0).unwrap();
                    let e = find(&name);
                    if spec.filetype == AE_IFREG && spec.hardlink.is_none() {
                        assert_eq!(e.data, spec.data, "{opts}: {name}");
                        assert_eq!(e.entry.size, spec.size, "{opts}: {name}");
                    }
                    assert_eq!(e.entry.filetype, spec.filetype, "{opts}: {name}");
                    assert_eq!(e.entry.perm, spec.perm, "{opts}: {name}");
                    if let Some(m) = spec.mtime {
                        assert_eq!(e.entry.mtime.map(|t| t.sec), Some(m.sec), "{opts}: {name}");
                    }
                    if spec.hardlink.is_none() {
                        let want: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> = spec
                            .xattrs
                            .iter()
                            .map(|(a, b)| (a.0.clone(), b.0.clone()))
                            .collect();
                        let got: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> = e
                            .entry
                            .xattrs
                            .iter()
                            .map(|(a, b)| (a.0.clone(), b.0.clone()))
                            .collect();
                        assert_eq!(got, want, "{opts}: {name} xattrs");
                    }
                }
                let (tocx, _) = toc_of(&bytes);
                let enc = match comp {
                    "gzip" => "application/x-gzip",
                    "bzip2" => "application/x-bzip2",
                    "lzma" => "application/x-lzma",
                    "xz" => "application/x-xz",
                    _ => "application/octet-stream",
                };
                assert!(
                    tocx.contains(&format!("<encoding style=\"{enc}\"/>")),
                    "{opts}"
                );
                assert_eq!(tocx.contains("<archived-checksum"), cs != "none", "{opts}");
                combos += 1;
            }
        }
    }
    assert_eq!(combos, 45);
}

#[test]
fn many_entries_and_short_writes() {
    let _g = locked(false);
    // 300 files over a directory tree, with data of mixed sizes
    let mut v = Vec::new();
    for i in 0..300 {
        let n = (i * 37) % 2000;
        v.push(EntrySpec::file(
            &format!("d{}/e{}/f{}", i % 7, i % 3, i),
            &data(i as u64, n, (i % 3) as u8),
        ));
    }
    let bytes = write_ok("many", &v, &["compression=gzip"]);
    let es = rs_entries(&bytes);
    for spec in &v {
        let name = String::from_utf8(spec.pathname.clone().unwrap().0).unwrap();
        let e = es.iter().find(|e| pn(e) == name.as_bytes()).unwrap();
        assert_eq!(e.data, spec.data, "{name}");
    }
    // an entry whose data is shorter than its size is padded with zeros by finish_entry
    for comp in ["none", "gzip", "xz"] {
        let mut e = EntrySpec::file("short", b"abc");
        e.size = Some(2048 * 3);
        let bytes = write_ok(comp, &[e], &[&format!("compression={comp}")]);
        let es = rs_entries(&bytes);
        let mut want = b"abc".to_vec();
        want.resize(2048 * 3, 0);
        assert_eq!(es[0].data, want, "{comp}");
    }
    // an entry of unknown size is stored empty
    let mut e = EntrySpec::file("nosize", b"abc");
    e.size = None;
    let bytes = write_ok("nosize", &[e], &[]);
    let es = rs_entries(&bytes);
    assert_eq!(es[0].entry.size, Some(0));
}

// -------------------------------------------------------------------------------------------------
// the reference archives (made by the xar tool), rewritten by the port
// -------------------------------------------------------------------------------------------------

fn spec_of(e: &archive_oracle::ReadEntry) -> EntrySpec {
    let r = &e.entry;
    let u = |f: &archive_oracle::StrField| f.utf8.clone();
    EntrySpec {
        pathname: u(&r.pathname),
        filetype: r.filetype,
        perm: r.perm,
        uid: r.uid,
        gid: r.gid,
        uname: u(&r.uname),
        gname: u(&r.gname),
        size: r.size,
        atime: r.atime,
        ctime: r.ctime,
        mtime: r.mtime,
        hardlink: u(&r.hardlink),
        symlink: u(&r.symlink),
        dev: r.dev,
        ino: r.ino,
        nlink: Some(r.nlink),
        rdevmajor: r.rdevmajor,
        rdevminor: r.rdevminor,
        fflags_text: r.fflags_text.clone(),
        xattrs: r.xattrs.clone(),
        data: e.data.clone(),
        ..Default::default()
    }
}

#[test]
fn rewrite_reference_archives() {
    let _g = locked(false);
    let mut n = 0;
    for name in list_uu("xar") {
        let orig = uudecode_file(&name);
        let rep = rs_read_archive(&orig, &read_opts());
        let specs: Vec<EntrySpec> = rep
            .entries
            .iter()
            .filter(|e| e.entry.pathname.utf8.is_some())
            .map(spec_of)
            .collect();
        if specs.is_empty() {
            continue;
        }
        for comp in ["gzip", "none", "xz"] {
            let w = rs_write_archive(&specs, &wopts(&[&format!("compression={comp}")]));
            let bytes = w.bytes;
            if let Some(d) = diff_read(&bytes, &read_opts()) {
                panic!("{name} {comp}: C reader and port reader disagree: {d}");
            }
            let back = rs_read_archive(&bytes, &read_opts());
            // same non-implied entries, same content
            let want: Vec<&archive_oracle::ReadEntry> = rep
                .entries
                .iter()
                .filter(|e| e.entry.pathname.utf8.is_some())
                .collect();
            assert_eq!(back.entries.len(), want.len(), "{name} {comp}");
            for (b, o) in back.entries.iter().zip(want) {
                assert_eq!(pn(b), pn(o), "{name} {comp}");
                assert_eq!(b.entry.filetype, o.entry.filetype, "{name} {comp}");
                assert_eq!(b.entry.perm, o.entry.perm, "{name} {comp}");
                assert_eq!(b.entry.uid, o.entry.uid, "{name} {comp}");
                assert_eq!(b.entry.mtime, o.entry.mtime, "{name} {comp}");
                assert_eq!(b.data, o.data, "{name} {comp}");
            }
            n += 1;
        }
    }
    assert!(n >= 2, "{n}");
}
