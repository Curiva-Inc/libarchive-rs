#![cfg(have_c_oracle)]
//! Differential test of the command-line splitter.

mod common;
use archive_util_difftest::cmdline::ArchiveCmdline;
use common::Rng;
use std::ffi::{c_char, c_int, CString};

extern "C" {
    fn shim_cmdline(cmd: *const c_char, rc: *mut c_int, buf: *mut c_char, cap: usize) -> c_int;
}

/// (status, strings) from the C implementation.
fn c_split(cmd: &[u8]) -> (i32, Vec<Vec<u8>>) {
    let c = CString::new(cmd).unwrap();
    let mut buf = vec![0u8; 4096];
    let mut rc = 0;
    // SAFETY: `c` is NUL-terminated, `buf` is writable for its length.
    let n = unsafe { shim_cmdline(c.as_ptr(), &mut rc, buf.as_mut_ptr().cast(), buf.len()) };
    let mut out = Vec::new();
    let mut pos = 0;
    for _ in 0..n {
        let end = pos + buf[pos..].iter().position(|&b| b == 0).unwrap();
        out.push(buf[pos..end].to_vec());
        pos = end + 1;
    }
    (rc, out)
}

fn rust_split(cmd: &[u8]) -> (i32, Vec<Vec<u8>>) {
    let mut d = ArchiveCmdline::new();
    let rc = match d.parse(cmd) {
        Ok(()) => 0,
        Err(e) => e,
    };
    let mut v = Vec::new();
    if let Some(p) = &d.path {
        v.push(p.clone());
    }
    v.extend(d.argv.iter().cloned());
    (rc, v)
}

#[test]
fn cmdline_directed() {
    let cases: &[&[u8]] = &[
        b"",
        b" ",
        b"gzip",
        b"gzip -d",
        b"  gzip   -d  -c ",
        b"/usr/bin/gzip -d",
        b"a 'b c' d",
        b"a \"b c\" d",
        b"a 'b",
        b"a \"b",
        b"a 'b\\'c' d",
        b"a \"b\\\"c\" d",
        b"a b\\ c",
        b"a \\",
        b"a\\ b c",
        b"'' x",
        b"\"\" x",
        b"a 'b'c d",
        b"a \"b\"'c' d",
        b"/ x",
        b"dir/ x",
        b"/bin/",
        b"a\tb",
        b"a\nb",
        b"'a b'",
        b"\\x",
        b"x\\",
        b"cmd \\'",
        b"cmd \"\\\\\"",
        b"cmd '\\\\'",
        b"cmd 'a\\\\b'",
        b"\"a\"\"b\" c",
    ];
    for c in cases {
        assert_eq!(
            rust_split(c),
            c_split(c),
            "cmd={:?}",
            String::from_utf8_lossy(c)
        );
    }
}

#[test]
fn cmdline_random() {
    let alpha: &[&[u8]] = &[
        b"a", b"b", b"/", b" ", b" ", b"  ", b"'", b"\"", b"\\", b"-", b"x", b"\t", b"\xe9",
        b"'q w'", b"\"q w\"",
    ];
    let mut r = Rng::new(0xc0de1);
    let mut fails = 0;
    for _ in 0..100_000 {
        let n = r.below(14);
        let mut cmd = Vec::new();
        for _ in 0..n {
            cmd.extend_from_slice(r.pick(alpha));
        }
        let (rc, v) = c_split(&cmd);
        assert_eq!(
            rust_split(&cmd),
            (rc, v),
            "cmd={:?}",
            String::from_utf8_lossy(&cmd)
        );
        if rc != 0 {
            fails += 1;
        }
    }
    assert!(fails > 100, "corpus never exercised failures");
}
