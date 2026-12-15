//! Ports of upstream libarchive per-format C tests (`libarchive/test/test_*.c`) to Rust tests
//! driving the Rust `archive` crate directly: `test_write_format_tar_empty`,
//! `test_write_format_tar_ustar`, `test_write_format_tar_v7tar` (field layout),
//! `test_write_format_gnutar` (long names), `test_pax_xattr_header`.

use archive::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use archive::error::Status;
use archive::write::ArchiveWrite;
use archive_tar_difftest::{open_vec_sink, upstream_test_dir, uudecode};

fn new_writer(
    fmt: &str,
    opts: Option<&str>,
) -> (ArchiveWrite, std::rc::Rc<std::cell::RefCell<Vec<u8>>>) {
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name(fmt), Status::Ok);
    if let Some(o) = opts {
        assert_eq!(a.set_options(Some(o)), Status::Ok);
    }
    // archive_write_open_memory / open_filename on a regular file: no padding of the last block.
    assert_eq!(a.set_bytes_in_last_block(1), Status::Ok);
    let (rc, out) = open_vec_sink(&mut a);
    assert_eq!(rc, Status::Ok);
    (a, out)
}

fn is_null(b: &[u8]) -> bool {
    b.iter().all(|&c| c == 0)
}

/// `myAssertEqualMem`: verify then erase.
fn eq_mem(e: &mut [u8], off: usize, exp: &[u8], n: usize) {
    let mut want = exp.to_vec();
    want.resize(n, 0);
    assert_eq!(&e[off..off + n], &want[..], "field at {off}");
    for b in &mut e[off..off + n] {
        *b = 0;
    }
}

// test_write_format_tar_empty
#[test]
fn write_format_tar_empty() {
    for fmt in ["ustar", "pax", "gnutar", "v7tar"] {
        let mut a = ArchiveWrite::new();
        assert_eq!(a.set_format_by_name(fmt), Status::Ok);
        assert_eq!(a.set_bytes_per_block(512), Status::Ok);
        assert_eq!(a.set_bytes_in_last_block(512), Status::Ok);
        let (rc, out) = open_vec_sink(&mut a);
        assert_eq!(rc, Status::Ok);
        assert_eq!(a.close(), Status::Ok);
        assert_eq!(a.free(), Status::Ok);
        let o = out.borrow();
        assert_eq!(o.len(), 1024, "{fmt}");
        assert!(
            is_null(&o),
            "Empty tar archive should be all nulls ({fmt})."
        );
    }
}

fn entry(path: &str, mode_type: u32, perm: u32, mtime: (i64, i64)) -> Entry {
    let mut e = Entry::new();
    e.set_mtime(mtime.0, mtime.1);
    e.set_pathname(path);
    e.set_filetype(mode_type);
    e.set_perm(perm);
    e
}

fn ids(e: &mut Entry, uid: i64, gid: i64, dev: u64, ino: i64, nlink: u32) {
    e.set_uid(uid);
    e.set_gid(gid);
    e.set_dev(dev);
    e.set_ino(ino);
    e.set_nlink(nlink);
}

// test_write_format_tar_ustar
#[test]
fn write_format_tar_ustar() {
    let f99: String = (0..99).map(|i| (b'a' + i % 26) as char).collect();
    let f100: String = (0..100).map(|i| (b'A' + i % 26) as char).collect();
    let mut f256: Vec<u8> = (0..256).map(|i| b'A' + (i % 26) as u8).collect();
    f256[155] = b'/';
    let f256 = String::from_utf8(f256).unwrap();

    let (mut a, out) = new_writer("ustar", None);

    let mut e = entry("file", AE_IFREG, 0o664, (1, 10));
    e.set_size(10);
    ids(&mut e, 80, 90, 12, 89, 2);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.write_data(b"1234567890"), 10);

    let mut e = entry("linkfile", AE_IFREG, 0o664, (1, 10));
    ids(&mut e, 80, 90, 12, 89, 2);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    // Write of data to a zero-size entry writes nothing.
    assert_eq!(a.write_data(b"1234567890"), 0);

    let mut e = entry("dir", AE_IFDIR, 0o775, (2, 20));
    e.set_size(10);
    e.set_nlink(2);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.write_data(b"1234567890"), 0);

    let mut e = entry("symlink", AE_IFLNK, 0o664, (3, 30));
    e.set_symlink("file");
    e.set_size(0);
    ids(&mut e, 88, 98, 12, 90, 1);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.write_data(b"1234567890"), 0);

    for name in [&f99, &f100, &f256] {
        let mut e = entry(name, AE_IFREG, 0o664, (1, 10));
        e.set_size(0);
        ids(&mut e, 82, 93, 102, 7, 1);
        assert_eq!(a.write_header(&mut e), Status::Ok);
    }
    assert_eq!(a.free(), Status::Ok);

    let mut buf = out.borrow().clone();
    let used = buf.len();
    let mut p = 0usize;
    let mut common = |e: &mut [u8]| {
        eq_mem(e, 257, b"ustar\x0000", 8);
        eq_mem(e, 329, b"000000 ", 8);
        eq_mem(e, 337, b"000000 ", 8);
    };

    // "file"
    {
        let e = &mut buf[p..p + 1024];
        eq_mem(e, 0, b"file", 5);
        eq_mem(e, 100, b"000664 ", 8);
        eq_mem(e, 108, b"000120 ", 8);
        eq_mem(e, 116, b"000132 ", 8);
        eq_mem(e, 124, b"00000000012 ", 12);
        eq_mem(e, 136, b"00000000001 ", 12);
        eq_mem(e, 148, b"010034\0 ", 8);
        eq_mem(e, 156, b"0", 1);
        common(e);
        assert!(is_null(&e[..512]));
        eq_mem(e, 512, b"1234567890", 10);
        assert!(is_null(&e[512..]));
    }
    p += 1024;
    // (name, mode, uid, gid, size, mtime, checksum, typeflag, linkname)
    type Row<'a> = (
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a [u8],
    );
    let rows: Vec<Row> = vec![
        (
            b"linkfile",
            b"000664 ",
            b"000120 ",
            b"000132 ",
            b"00000000000 ",
            b"00000000001 ",
            b"010707\0 ",
            b"0",
        ),
        (
            b"dir/",
            b"000775 ",
            b"000000 ",
            b"000000 ",
            b"00000000000 ",
            b"00000000002 ",
            b"007747\0 ",
            b"5",
        ),
        (
            b"symlink",
            b"000664 ",
            b"000130 ",
            b"000142 ",
            b"00000000000 ",
            b"00000000003 ",
            b"011446\0 ",
            b"2",
        ),
        (
            f99.as_bytes(),
            b"000664 ",
            b"000122 ",
            b"000135 ",
            b"00000000000 ",
            b"00000000001 ",
            b"034242\0 ",
            b"0",
        ),
        (
            f100.as_bytes(),
            b"000664 ",
            b"000122 ",
            b"000135 ",
            b"00000000000 ",
            b"00000000001 ",
            b"026230\0 ",
            b"0",
        ),
    ];
    for (name, mode, uid, gid, size, mtime, ck, flag) in rows {
        let e = &mut buf[p..p + 512];
        eq_mem(
            e,
            0,
            name,
            if name.len() >= 100 {
                100
            } else {
                name.len() + 1
            },
        );
        eq_mem(e, 100, mode, 8);
        eq_mem(e, 108, uid, 8);
        eq_mem(e, 116, gid, 8);
        eq_mem(e, 124, size, 12);
        eq_mem(e, 136, mtime, 12);
        eq_mem(e, 148, ck, 8);
        eq_mem(e, 156, flag, 1);
        if name == b"symlink" {
            eq_mem(e, 157, b"file", 5);
        }
        common(e);
        assert!(is_null(e));
        p += 512;
    }
    // File with 256-char filename
    {
        let e = &mut buf[p..p + 512];
        eq_mem(e, 0, &f256.as_bytes()[156..256], 100);
        eq_mem(e, 100, b"000664 ", 8);
        eq_mem(e, 108, b"000122 ", 8);
        eq_mem(e, 116, b"000135 ", 8);
        eq_mem(e, 124, b"00000000000 ", 12);
        eq_mem(e, 136, b"00000000001 ", 12);
        eq_mem(e, 148, b"055570\0 ", 8);
        eq_mem(e, 156, b"0", 1);
        common(e);
        eq_mem(e, 345, &f256.as_bytes()[..155], 155);
        assert!(is_null(e));
        p += 512;
    }
    // Last entry is end-of-archive marker.
    assert!(is_null(&buf[p..p + 1024]));
    p += 1024;
    assert_eq!(used, p);
}

// test_write_format_tar_v7tar: v7 has no magic/uname fields, typeflag 0 is NUL for files and
// directories (no trailing-slash type), symlinks '2', no devices.
#[test]
fn write_format_tar_v7tar() {
    let (mut a, out) = new_writer("v7tar", None);
    let mut e = entry("file", AE_IFREG, 0o664, (1, 10));
    e.set_size(10);
    ids(&mut e, 80, 90, 12, 89, 2);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.write_data(b"1234567890"), 10);
    let mut e = entry("dir", AE_IFDIR, 0o775, (2, 20));
    assert_eq!(a.write_header(&mut e), Status::Ok);
    let mut e = entry("symlink", AE_IFLNK, 0o664, (3, 30));
    e.set_symlink("file");
    assert_eq!(a.write_header(&mut e), Status::Ok);
    // A 100-char name does not fit (v7tar needs the terminating NUL in strict mode).
    let long: String = "x".repeat(100);
    let mut e = entry(&long, AE_IFREG, 0o664, (1, 10));
    assert_eq!(a.write_header(&mut e), Status::Failed);
    assert_eq!(a.error_string(), Some("Pathname too long"));
    // Devices are not supported.
    let mut e = entry("dev", archive::entry::AE_IFCHR, 0o664, (1, 10));
    assert_eq!(a.write_header(&mut e), Status::Failed);
    assert_eq!(a.free(), Status::Ok);

    let mut buf = out.borrow().clone();
    {
        let e = &mut buf[0..1024];
        eq_mem(e, 0, b"file", 5);
        eq_mem(e, 100, b"000664 ", 8);
        eq_mem(e, 108, b"000120 ", 8);
        eq_mem(e, 116, b"000132 ", 8);
        eq_mem(e, 124, b"00000000012 ", 12);
        eq_mem(e, 136, b"00000000001 ", 12);
        eq_mem(e, 148, b"005335\0 ", 8);
        assert!(is_null(&e[..512]));
        eq_mem(e, 512, b"1234567890", 10);
    }
    // "dir/" has typeflag NUL and 'dir/' name
    assert_eq!(&buf[1024..1028], b"dir/");
    assert_eq!(buf[1024 + 156], 0);
    assert_eq!(buf[1536 + 156], b'2');
    assert_eq!(&buf[1536 + 157..1536 + 161], b"file");
    // no ustar magic anywhere
    assert!(is_null(&buf[257..265]));
}

// test_write_format_gnutar: long name / long link use ././@LongName / ././@LongLink entries.
#[test]
fn write_format_gnutar_long_names() {
    let (mut a, out) = new_writer("gnutar", None);
    let long: String = (0..150).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let mut e = entry(&long, AE_IFREG, 0o644, (1, 0));
    e.set_size(0);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    let mut e = entry("sl", AE_IFLNK, 0o777, (1, 0));
    e.set_symlink(&long);
    assert_eq!(a.write_header(&mut e), Status::Ok);
    assert_eq!(a.free(), Status::Ok);
    let b = out.borrow().clone();
    // 'L' header
    assert_eq!(&b[0..13], b"././@LongName");
    assert_eq!(b[156], b'L');
    assert_eq!(&b[124..135], b"00000000227");
    assert_eq!(&b[512..512 + 150], long.as_bytes());
    assert_eq!(b[512 + 150], 0);
    // file header carries the first 100 chars
    assert_eq!(&b[1024..1124], &long.as_bytes()[..100]);
    assert_eq!(&b[1024 + 257..1024 + 265], b"ustar  \0");
    // symlink: 'K' header then entry
    assert_eq!(&b[1536..1549], b"././@LongLink");
    assert_eq!(b[1536 + 156], b'K');
    assert_eq!(b[2560 + 156], b'2');
}

// test_pax_xattr_header
#[test]
fn pax_xattr_header() {
    let cases = [
        (None, "test_pax_xattr_header_all.tar"),
        (
            Some("xattrheader=SCHILY"),
            "test_pax_xattr_header_schily.tar",
        ),
        (
            Some("xattrheader=LIBARCHIVE"),
            "test_pax_xattr_header_libarchive.tar",
        ),
        (Some("xattrheader=ALL"), "test_pax_xattr_header_all.tar"),
    ];
    for (opt, reffile) in cases {
        let (mut a, out) = new_writer("pax", opt);
        let mut ae = Entry::new();
        ae.set_atime(2, 20);
        ae.set_ctime(4, 40);
        ae.set_mtime(5, 50);
        ae.copy_pathname("file");
        ae.set_mode(AE_IFREG | 0o755);
        ae.set_nlink(2);
        ae.set_size(8);
        ae.xattr_add_entry(b"user.data1", b"ABCDEFG");
        ae.xattr_add_entry(b"user.data2", b"XYZ");
        assert_eq!(a.write_header(&mut ae), Status::Ok);
        assert_eq!(a.write_data(b"12345678\0"), 8);
        assert_eq!(a.close(), Status::Ok);
        assert_eq!(a.free(), Status::Ok);

        let path = upstream_test_dir().join(format!("{reffile}.uu"));
        let text = std::fs::read(&path).unwrap();
        let (_, want) = uudecode(&text).unwrap();
        // The reference archives are padded to the default 10240-byte block.
        let got = out.borrow().clone();
        assert_eq!(got.len(), want.len(), "{reffile}: length");
        assert!(got == want, "{reffile}: content");
    }
}
