//! Rust ports of `test_archive_string.c` and the data-independent parts of
//! `test_archive_string_conversion.c` (canonicalisation, mstring set/get, update_utf8).

use crate::string::sconv::StringConv;
use crate::string::{ArchiveMString, ArchiveString, ArchiveWString, FmtArg};

const EXTENT: usize = 32;

fn exact(s: &ArchiveString, len: usize, buflen: usize, data: Option<&str>) {
    assert_eq!(s.len(), len);
    assert_eq!(s.buffer_length(), buflen);
    match data {
        None => assert!(!s.is_allocated()),
        Some(d) => assert_eq!(s.as_bytes(), d.as_bytes()),
    }
}

#[test]
fn string_ensure() {
    let mut s = ArchiveString::new();
    exact(&s, 0, 0, None);
    s.ensure(5);
    assert_eq!((s.len(), s.buffer_length()), (0, EXTENT));
    s.ensure(EXTENT - 1);
    assert_eq!(s.buffer_length(), EXTENT);
    s.ensure(EXTENT);
    assert_eq!(s.buffer_length(), EXTENT);
    s.ensure(EXTENT + 1);
    assert_eq!(s.buffer_length(), 2 * EXTENT);
    s.free();
    exact(&s, 0, 0, None);
}

#[test]
fn string_strcat_strncat_strncpy_strcpy() {
    let mut s = ArchiveString::new();
    s.strcat(b"");
    exact(&s, 0, EXTENT, Some(""));
    s.strcat(b"");
    exact(&s, 0, EXTENT, Some(""));
    s.strcat(b"fubar");
    exact(&s, 5, EXTENT, Some("fubar"));
    s.strcat(b"baz");
    exact(&s, 8, EXTENT, Some("fubarbaz"));

    let mut s = ArchiveString::new();
    s.strappend_char(b'X');
    exact(&s, 1, EXTENT, Some("X"));
    s.strappend_char(b'Y');
    exact(&s, 2, EXTENT, Some("XY"));

    let mut s = ArchiveString::new();
    s.strncat(b"snafu", 5);
    exact(&s, 5, EXTENT, Some("snafu"));
    s.strncat(b"barbazqux", 3);
    exact(&s, 8, EXTENT, Some("snafubar"));
    s.strncat(b"snafu", 8);
    exact(&s, 13, EXTENT, Some("snafubarsnafu"));

    let mut s = ArchiveString::new();
    s.strncpy(b"fubar", 5);
    exact(&s, 5, EXTENT, Some("fubar"));
    s.strncpy(b"snafubar", 5);
    exact(&s, 5, EXTENT, Some("snafu"));
    s.strncpy(b"snafu", 8);
    exact(&s, 5, EXTENT, Some("snafu"));

    let mut s = ArchiveString::new();
    s.strcpy(b"snafu");
    exact(&s, 5, EXTENT, Some("snafu"));
    s.strcpy(b"foo");
    exact(&s, 3, EXTENT, Some("foo"));
    s.strcpy(b"");
    exact(&s, 0, EXTENT, Some(""));
}

#[test]
fn string_concat_copy() {
    let (mut s, mut t, mut u, mut v) = (
        ArchiveString::new(),
        ArchiveString::new(),
        ArchiveString::new(),
        ArchiveString::new(),
    );
    t.concat(&s);
    exact(&s, 0, 0, None);
    exact(&t, 0, EXTENT, Some(""));
    s.strcpy(b"");
    u.concat(&s);
    exact(&u, 0, EXTENT, Some(""));
    s.strcpy(b"foo");
    v.concat(&s);
    exact(&v, 3, EXTENT, Some("foo"));
    s.strcpy(b"");
    t.strcpy(b"");
    t.concat(&s);
    exact(&t, 0, EXTENT, Some(""));
    s.strcpy(b"snafu");
    t.strcpy(b"");
    t.concat(&s);
    exact(&t, 5, EXTENT, Some("snafu"));

    let (mut s, mut t, mut u, mut v) = (
        ArchiveString::new(),
        ArchiveString::new(),
        ArchiveString::new(),
        ArchiveString::new(),
    );
    t.copy_from(&s);
    exact(&t, 0, EXTENT, Some(""));
    u.copy_from(&t);
    exact(&u, 0, EXTENT, Some(""));
    s.strcpy(b"snafubar");
    v.copy_from(&s);
    exact(&v, 8, EXTENT, Some("snafubar"));
    t.copy_from(&s);
    exact(&t, 8, EXTENT, Some("snafubar"));
    s.strcpy(b"fubar");
    t.copy_from(&s);
    exact(&t, 5, EXTENT, Some("fubar"));
}

#[test]
fn string_sprintf() {
    let s16 = "0123456789abcdef";
    let s32 = s16.repeat(2);
    let s33 = format!("{s32}0");
    let s64 = s32.repeat(2);
    let s65 = format!("{s64}0");
    let s128 = s64.repeat(2);
    let s129 = format!("{s128}0");
    let mut s = ArchiveString::new();
    s.sprintf(b"%s", &[FmtArg::Str(Some(b""))]);
    exact(&s, 0, 2 * EXTENT, Some(""));
    for (x, mult) in [
        (&s32, 2),
        (&s33, 2),
        (&s64, 4),
        (&s65, 4),
        (&s128, 8),
        (&s129, 8),
    ] {
        s.empty();
        s.sprintf(b"%s", &[FmtArg::Str(Some(x.as_bytes()))]);
        exact(&s, x.len(), mult * EXTENT, Some(x));
    }
    s.empty();
    s.sprintf(b"%d", &[FmtArg::Int(1234567890)]);
    exact(&s, 10, 8 * EXTENT, Some("1234567890"));
}

#[test]
fn string_dirname() {
    let pairs = [
        ("", "."),
        ("/", "/"),
        ("//", "/"),
        ("///", "/"),
        ("./", "."),
        (".", "."),
        ("..", "."),
        ("foo", "."),
        ("foo/", "."),
        ("foo//", "."),
        ("foo/bar", "foo"),
        ("foo/bar/", "foo"),
        ("foo/bar//", "foo"),
        ("foo//bar", "foo"),
        ("foo//bar/", "foo"),
        ("foo//bar//", "foo"),
        ("/foo", "/"),
        ("//foo", "/"),
        ("//foo/", "/"),
        ("//foo//", "/"),
    ];
    let mut s = ArchiveString::new();
    for (str_, exp) in pairs {
        s.strcpy(str_.as_bytes());
        s.dirname();
        assert_eq!(s.as_bytes(), exp.as_bytes(), "dirname({str_:?})");
    }
}

#[test]
fn wstring_growth() {
    let mut w = ArchiveWString::new();
    w.ensure(1);
    assert_eq!(w.buffer_length(), 32); // bytes, like archive_wstring_ensure(s * sizeof(wchar_t))
    w.ensure(9);
    assert_eq!(w.buffer_length(), 64);
    w.wstrcat(&[0x263a, 0x41]);
    assert_eq!(w.as_slice(), &[0x263a, 0x41]);
}

#[test]
fn sconv_canonicalization() {
    let _g = super::tests::utf8_guard();
    for (name, want) in [
        ("UTF-8", "UTF-8"),
        ("UTF8", "UTF-8"),
        ("utf8", "UTF-8"),
        ("UTF-16BE", "UTF-16BE"),
        ("UTF16BE", "UTF-16BE"),
        ("utf16be", "UTF-16BE"),
        ("UTF-16LE", "UTF-16LE"),
        ("UTF16LE", "UTF-16LE"),
        ("utf16le", "UTF-16LE"),
    ] {
        let sc = StringConv::to_charset(name, true).expect(name);
        assert_eq!(sc.charset_name(), want);
    }
    let e = StringConv::to_charset("NO-SUCH-CHARSET", false).unwrap_err();
    assert_eq!(
        e.message,
        "iconv_open failed : Cannot handle ``NO-SUCH-CHARSET''"
    );
}

fn check_string(m: &ArchiveMString, sc: &StringConv, exp: &str) {
    let wexp: Vec<u32> = exp.chars().map(|c| c as u32).collect();
    let mut m2 = ArchiveMString::new();
    m2.copy_from(m);
    assert_eq!(m2.get_mbs(), (0, Some(exp.as_bytes())));
    m2.copy_from(m);
    assert_eq!(m2.get_utf8(), (0, Some(exp.as_bytes())));
    m2.copy_from(m);
    assert_eq!(m2.get_wcs(), (0, Some(&wexp[..])));
    m2.copy_from(m);
    let (r, p) = m2.get_mbs_l(Some(sc));
    assert_eq!(r, 0);
    assert_eq!(p.as_deref(), Some(exp.as_bytes()));
}

#[test]
fn mstring_set_get() {
    let _g = super::tests::utf8_guard();
    let sc = StringConv::to_charset("UTF-8", true).unwrap();
    let mut m = ArchiveMString::new();
    assert_eq!(m.copy_mbs(Some(b"AAA")), 0);
    check_string(&m, &sc, "AAA");
    assert_eq!(m.copy_utf8(Some(b"BBBB")), 4);
    check_string(&m, &sc, "BBBB");
    let w: Vec<u32> = "CCC12".chars().map(|c| c as u32).collect();
    assert_eq!(m.copy_wcs(Some(&w)), 0);
    check_string(&m, &sc, "CCC12");
    assert_eq!(m.copy_mbs_len_l(Some(b"DDDD-l"), 6, Some(&sc)), 0);
    check_string(&m, &sc, "DDDD-l");
    assert_eq!(m.update_utf8(Some(b"EEEEE---H")), 0);
    check_string(&m, &sc, "EEEEE---H");
}

#[test]
fn mstring_update_utf8_utf8_locale() {
    let _g = super::tests::utf8_guard();
    let utf8 = "\u{43f}\u{440}\u{438}";
    let mut m = ArchiveMString::new();
    assert_eq!(m.update_utf8(Some(utf8.as_bytes())), 0);
    assert_eq!(m.get_utf8(), (0, Some(utf8.as_bytes())));
    assert_eq!(m.get_mbs(), (0, Some(utf8.as_bytes())));
    let w: Vec<u32> = utf8.chars().map(|c| c as u32).collect();
    assert_eq!(m.get_wcs(), (0, Some(&w[..])));
}
