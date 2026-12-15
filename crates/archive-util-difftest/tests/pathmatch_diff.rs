#![cfg(have_c_oracle)]
//! Differential test of `pathmatch` against `__archive_pathmatch[_w]`.

mod common;
use archive_util_difftest::pathmatch::*;
use common::Rng;
use std::ffi::{c_char, c_int, CString};

extern "C" {
    fn __archive_pathmatch(p: *const c_char, s: *const c_char, flags: c_int) -> c_int;
    fn __archive_pathmatch_w(p: *const i32, s: *const i32, flags: c_int) -> c_int;
}

/// The C steps past the terminating NUL when a negated class (`[!a]`,
/// `[^]`) matches it (undefined behaviour there).  The port reads NULs beyond
/// the end, so the C side is given zero padding to make the comparison
/// well-defined.
const PAD: usize = 64;

fn c_match(p: &[u8], s: &[u8], flags: i32) -> bool {
    let mut p = p.to_vec();
    p.extend_from_slice(&[0; PAD]);
    let mut s = s.to_vec();
    s.extend_from_slice(&[0; PAD]);
    // SAFETY: both are NUL-terminated (with zero padding behind the terminator).
    unsafe { __archive_pathmatch(p.as_ptr().cast(), s.as_ptr().cast(), flags) != 0 }
}

fn c_match_w(p: &[i32], s: &[i32], flags: i32) -> bool {
    let mut pw = p.to_vec();
    pw.extend_from_slice(&[0; PAD]);
    let mut sw = s.to_vec();
    sw.extend_from_slice(&[0; PAD]);
    // SAFETY: NUL-terminated wide strings.
    unsafe { __archive_pathmatch_w(pw.as_ptr(), sw.as_ptr(), flags) != 0 }
}

const ALPHA: &[&[u8]] = &[
    b"a", b"b", b"c", b"/", b"/", b".", b".", b"*", b"?", b"[", b"]", b"!", b"^", b"-", b"\\",
    b"$", b"x", b"\x80", b"\xe9", b"\xff", b"ab", b"./", b"..",
];

fn rand_bytes(r: &mut Rng, maxlen: u64) -> Vec<u8> {
    let n = r.below(maxlen + 1);
    let mut v = Vec::new();
    for _ in 0..n {
        v.extend_from_slice(r.pick(ALPHA));
    }
    v
}

/// A string derived from `pat` so that matches are frequent.
fn derive(r: &mut Rng, pat: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < pat.len() {
        let c = pat[i];
        match c {
            b'*' => {
                for _ in 0..r.below(4) {
                    out.extend_from_slice(r.pick(&[&b"a"[..], b"b", b"/", b".", b"xy", b"\xe9"]));
                }
            }
            b'?' => out.extend_from_slice(r.pick(&[&b"a"[..], b"/", b"\xff", b"z"])),
            b'[' => {
                // copy a plausible member
                out.push(*r.pick(&[b'a', b'b', b'c', b'-', b']', b'!', 0x80u8, 0xe9u8]));
                while i < pat.len() && pat[i] != b']' {
                    i += 1;
                }
            }
            b'\\' => {
                i += 1;
                if i < pat.len() {
                    out.push(pat[i]);
                } else {
                    out.push(b'\\');
                }
            }
            b'^' | b'$' => {
                if r.chance(1, 2) {
                    out.push(c)
                }
            }
            _ => out.push(c),
        }
        if r.chance(1, 30) {
            out.push(b'/');
        }
        i += 1;
    }
    if r.chance(1, 8) {
        out.extend_from_slice(r.pick(&[&b"/"[..], b"/.", b"//", b"/sub", b"./"]));
    }
    out
}

#[test]
fn pathmatch_byte_random() {
    let mut r = Rng::new(0x5eed_0001);
    let (mut pos, mut total) = (0u64, 0u64);
    for _ in 0..400_000 {
        let p = rand_bytes(&mut r, 8);
        let s = if r.chance(1, 2) {
            derive(&mut r, &p)
        } else {
            rand_bytes(&mut r, 8)
        };
        let flags = r.below(4) as i32;
        let (p, s) = (p.iter().copied().filter(|&c| c != 0).collect::<Vec<_>>(), s);
        let want = c_match(&p, &s, flags);
        let got = archive_pathmatch(&p, &s, flags);
        assert_eq!(
            got,
            want,
            "p={:?} s={:?} flags={}",
            String::from_utf8_lossy(&p),
            String::from_utf8_lossy(&s),
            flags
        );
        total += 1;
        pos += u64::from(want);
    }
    eprintln!("pathmatch byte: {total} pairs, {pos} matching");
    assert!(pos > total / 20, "corpus too negative: {pos}/{total}");
}

#[test]
fn pathmatch_wide_random() {
    let wide_alpha: &[i32] = &[
        'a' as i32,
        'b' as i32,
        'c' as i32,
        '/' as i32,
        '/' as i32,
        '.' as i32,
        '*' as i32,
        '?' as i32,
        '[' as i32,
        ']' as i32,
        '!' as i32,
        '^' as i32,
        '-' as i32,
        '\\' as i32,
        '$' as i32,
        0x80,
        0xff,
        0x100,
        0x1F600,
        0x7FFF_FFFF,
        -1,
        -2,
    ];
    let mut r = Rng::new(0x5eed_0002);
    let (mut pos, mut total) = (0u64, 0u64);
    for _ in 0..200_000 {
        let mk = |r: &mut Rng| -> Vec<i32> {
            let n = r.below(9);
            (0..n).map(|_| *r.pick(wide_alpha)).collect()
        };
        let p = mk(&mut r);
        let s = if r.chance(1, 2) {
            // derive from pattern: copy literal chars
            let mut v: Vec<i32> = p
                .iter()
                .copied()
                .filter(|&c| {
                    c != '*' as i32 && c != '?' as i32 && c != '[' as i32 && c != '\\' as i32
                })
                .collect();
            if r.chance(1, 3) {
                v.push('/' as i32);
            }
            v
        } else {
            mk(&mut r)
        };
        let flags = r.below(4) as i32;
        let want = c_match_w(&p, &s, flags);
        let got = archive_pathmatch_w(&p, &s, flags);
        assert_eq!(got, want, "p={p:?} s={s:?} flags={flags}");
        total += 1;
        pos += u64::from(want);
    }
    eprintln!("pathmatch wide: {total} pairs, {pos} matching");
    assert!(pos > total / 20);
}

#[test]
fn pathmatch_null_arguments() {
    for (p, s) in [
        (None, None),
        (None, Some(&b""[..])),
        (None, Some(&b"x"[..])),
        (Some(&b""[..]), None),
        (Some(&b"x"[..]), None),
        (Some(&b"*"[..]), None),
        (Some(&b"*"[..]), Some(&b""[..])),
    ] {
        let want = unsafe {
            let pc = p.map(|v| CString::new(v).unwrap());
            let sc = s.map(|v| CString::new(v).unwrap());
            // (all of these stay within their buffers)
            __archive_pathmatch(
                pc.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                sc.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                0,
            ) != 0
        };
        assert_eq!(archive_pathmatch_opt(p, s, 0), want, "p={p:?} s={s:?}");
    }
}

/// The directed cases of libarchive/test/test_archive_pathmatch.c, checked
/// against both implementations.
#[test]
fn pathmatch_upstream_cases() {
    let cases: &[(&str, &str, i32)] = &[
        ("a/c", "a/c", 0),
        ("a/c", "a/d", 0),
        ("a?c", "abc", 0),
        ("a?c", "a/c", 0),
        ("a*c", "ac", 0),
        ("a*c", "abbc", 0),
        ("a*c", "abbd", 0),
        ("a*c", "a/c", 0),
        ("*a", "dir/a", 0),
        ("dir/*", "dir/a", 0),
        ("a[bc]d", "abd", 0),
        ("a[!bc]d", "abd", 0),
        ("a[^bc]d", "aed", 0),
        ("a[b-d]e", "ace", 0),
        ("a[b-d-z]e", "a-e", 0),
        ("a[\\]]e", "a]e", 0),
        ("a[]e", "a[]e", 0),
        ("a[", "a[", 0),
        ("a\\*", "a*", 0),
        ("a\\", "a\\", 0),
        ("/a", "/a", 0),
        ("/a", "a", 0),
        ("a/", "a", 0),
        ("a", "a/", 0),
        ("a", "a/.", 0),
        ("./a", "a", 0),
        ("a", "./a", 0),
        (".//a", "a", 0),
        ("a$", "a/", PATHMATCH_NO_ANCHOR_END),
        ("a$", "a/b", PATHMATCH_NO_ANCHOR_END),
        ("a", "a/b", PATHMATCH_NO_ANCHOR_END),
        ("b", "a/b", PATHMATCH_NO_ANCHOR_START),
        ("^b", "a/b", PATHMATCH_NO_ANCHOR_START),
        (
            "b",
            "a/b/c",
            PATHMATCH_NO_ANCHOR_START | PATHMATCH_NO_ANCHOR_END,
        ),
        (
            "b$",
            "a/b/c",
            PATHMATCH_NO_ANCHOR_START | PATHMATCH_NO_ANCHOR_END,
        ),
        ("", "", 0),
        ("", "x", 0),
        ("**", "a/b", 0),
        ("a/**/b", "a/x/y/b", 0),
        ("[a-]", "-", 0),
        ("[-a]", "-", 0),
        ("[\\-a]", "-", 0),
        ("[a\\-d]", "b", 0),
        ("[\\a-\\d]", "b", 0),
        ("[a-d-e]", "-", 0),
        ("[a-d-e]", "e", 0),
        ("[!]", "x", 0),
    ];
    for &(p, s, f) in cases {
        let want = c_match(p.as_bytes(), s.as_bytes(), f);
        assert_eq!(
            archive_pathmatch(p.as_bytes(), s.as_bytes(), f),
            want,
            "{p:?} {s:?} {f}"
        );
    }
}
