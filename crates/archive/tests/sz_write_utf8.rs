//! Names that need the charset conversion (locale UTF-8 on both sides).
mod sz_write_common;
use archive_oracle::{EntrySpec, Timespec, WriteOptions};
use sz_write_common::*;

extern "C" {
    fn setlocale(category: i32, locale: *const std::ffi::c_char) -> *mut std::ffi::c_char;
}

#[test]
fn unicode_names() {
    // LC_ALL = 6.  glibc ships C.UTF-8 built in.
    let r = unsafe { setlocale(6, c"C.UTF-8".as_ptr()) };
    assert!(!r.is_null(), "C.UTF-8 locale unavailable");
    archive::string::set_locale(archive::string::Locale::Utf8);
    let mut es = vec![];
    for (i, n) in [
        "caf\u{e9}.txt",
        "\u{4e2d}\u{6587}/\u{65e5}\u{672c}\u{8a9e}.bin",
        "emoji-\u{1F600}",
        "dir-\u{e9}\u{e8}",
        "\u{ff}",
    ]
    .iter()
    .enumerate()
    {
        let mut e = EntrySpec::file(n, &data(i as u64, 100 + i * 50, 1));
        e.mtime = Some(Timespec {
            sec: 1_500_000_000,
            nsec: 1,
        });
        es.push(e);
    }
    let mut d = EntrySpec {
        pathname: Some("dir-\u{e9}\u{e8}".into()),
        filetype: 0o040000,
        perm: 0o755,
        ..Default::default()
    };
    d.mtime = Some(Timespec { sec: 5, nsec: 0 });
    es.push(d);
    // invalid UTF-8: the conversion fails with a warning in both implementations
    let mut bad = EntrySpec::file("x", b"bad");
    bad.pathname = Some(archive_oracle::Bytes(vec![b'b', 0xff, 0xfe, b'd']));
    es.push(bad);
    for m in ["copy", "deflate", "lzma2", "ppmd"] {
        let o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
        compare_write(&format!("unicode {m}"), &es, &o);
    }
}
