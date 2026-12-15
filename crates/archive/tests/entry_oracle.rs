//! Differential tests of `archive::entry` (entry, ACL, strings, charset conversion, link
//! resolver) against the original C library (`archive-oracle`).
//!
//! Every test applies the same random operation sequence to a Rust [`Entry`] and to a C
//! `struct archive_entry` and compares every observable (return values at each step, a full
//! snapshot at the end).  Seeds are deterministic; set `ENTRY_ORACLE_SEEDS=<n>` for more.
//!
//! The `unsafe` here is test-side only (calls into the C oracle); each call site is a thin
//! wrapper over a pointer the wrapper itself owns.
#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::unnecessary_cast,
    clippy::useless_conversion
)]

use archive::entry::acl::*;
use archive::entry::link_resolver::LinkResolver;
use archive::entry::stat::Stat;
use archive::entry::*;
use archive::string::sconv::StringConv;
use archive::string::{ArchiveString, ArchiveWString, FmtArg};
use archive_oracle::ffi as c;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::Once;

// ---------------------------------------------------------------------------------------------
// C-side declarations that archive-oracle's ffi does not carry (internal headers)
// ---------------------------------------------------------------------------------------------

#[repr(C)]
struct CArchiveString {
    s: *mut c_char,
    length: usize,
    buffer_length: usize,
}

#[repr(C)]
struct CArchiveWString {
    s: *mut u32,
    length: usize,
    buffer_length: usize,
}

extern "C" {
    fn setlocale(category: c_int, locale: *const c_char) -> *const c_char;
    fn free(p: *mut c_void);

    fn archive_string_conversion_to_charset(
        a: *mut c::archive,
        cs: *const c_char,
        best_effort: c_int,
    ) -> *mut c_void;
    fn archive_string_conversion_from_charset(
        a: *mut c::archive,
        cs: *const c_char,
        best_effort: c_int,
    ) -> *mut c_void;
    fn archive_string_conversion_free(a: *mut c::archive);
    fn archive_string_conversion_charset_name(sc: *mut c_void) -> *const c_char;
    fn archive_string_conversion_set_opt(sc: *mut c_void, opt: c_int);
    fn archive_error_string(a: *mut c::archive) -> *const c_char;
    fn archive_clear_error(a: *mut c::archive);

    #[link_name = "_archive_entry_pathname_l"]
    fn archive_entry_pathname_l(
        e: *mut c::archive_entry,
        p: *mut *const c_char,
        len: *mut usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_hardlink_l"]
    fn archive_entry_hardlink_l(
        e: *mut c::archive_entry,
        p: *mut *const c_char,
        len: *mut usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_symlink_l"]
    fn archive_entry_symlink_l(
        e: *mut c::archive_entry,
        p: *mut *const c_char,
        len: *mut usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_gname_l"]
    fn archive_entry_gname_l(
        e: *mut c::archive_entry,
        p: *mut *const c_char,
        len: *mut usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_uname_l"]
    fn archive_entry_uname_l(
        e: *mut c::archive_entry,
        p: *mut *const c_char,
        len: *mut usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_pathname_l"]
    fn archive_entry_copy_pathname_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_hardlink_l"]
    fn archive_entry_copy_hardlink_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_symlink_l"]
    fn archive_entry_copy_symlink_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_link_l"]
    fn archive_entry_copy_link_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_gname_l"]
    fn archive_entry_copy_gname_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_copy_uname_l"]
    fn archive_entry_copy_uname_l(
        e: *mut c::archive_entry,
        p: *const c_char,
        len: usize,
        sc: *mut c_void,
    ) -> c_int;
    #[link_name = "_archive_entry_acl_to_text_l"]
    fn archive_entry_acl_to_text_l(
        e: *mut c::archive_entry,
        len: *mut isize,
        flags: c_int,
        sc: *mut c_void,
    ) -> *mut c_char;
    #[link_name = "_archive_entry_acl_from_text_l"]
    fn archive_entry_acl_from_text_l(
        e: *mut c::archive_entry,
        text: *const c_char,
        type_: c_int,
        sc: *mut c_void,
    ) -> c_int;

    fn archive_string_ensure(a: *mut CArchiveString, s: usize) -> *mut CArchiveString;
    fn archive_strncat(a: *mut CArchiveString, p: *const c_void, n: usize) -> *mut CArchiveString;
    fn archive_string_free(a: *mut CArchiveString);
    fn archive_string_concat(dest: *mut CArchiveString, src: *mut CArchiveString);
    fn archive_string_dirname(a: *mut CArchiveString) -> *mut CArchiveString;
    fn archive_strappend_char(a: *mut CArchiveString, c: c_char) -> *mut CArchiveString;
    fn archive_array_append(
        a: *mut CArchiveString,
        p: *const c_char,
        s: usize,
    ) -> *mut CArchiveString;
    fn archive_string_sprintf(a: *mut CArchiveString, fmt: *const c_char, ...);
    fn archive_wstring_ensure(a: *mut CArchiveWString, s: usize) -> *mut CArchiveWString;
    fn archive_wstrncat(a: *mut CArchiveWString, p: *const u32, n: usize) -> *mut CArchiveWString;
    fn archive_wstrappend_wchar(a: *mut CArchiveWString, c: u32) -> *mut CArchiveWString;
}

const LC_ALL: c_int = 6;

static INIT: Once = Once::new();
fn init() {
    INIT.call_once(|| {
        // SAFETY: valid NUL-terminated strings; called once before any conversion.
        unsafe {
            let r = setlocale(LC_ALL, c"C.UTF-8".as_ptr());
            assert!(!r.is_null(), "C.UTF-8 locale not available");
        }
        archive::string::set_locale(archive::string::Locale::Utf8);
    });
}

fn seeds() -> u64 {
    std::env::var("ENTRY_ORACLE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500)
}

// ---------------------------------------------------------------------------------------------
// RNG and generators
// ---------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

fn gen_i64(r: &mut Rng) -> i64 {
    match r.below(9) {
        0 => 0,
        1 => 1,
        2 => -1,
        3 => r.below(1000) as i64,
        4 => i64::MAX,
        5 => i64::MIN,
        6 => r.next() as i64,
        7 => (r.below(4_000_000_000) as i64) - 2_000_000_000,
        _ => r.below(1 << 40) as i64,
    }
}

fn gen_ns(r: &mut Rng) -> i64 {
    match r.below(7) {
        0 => 0,
        1 => 999_999_999,
        2 => 1_000_000_000,
        3 => -1,
        4 => -2_500_000_000,
        5 => 123_456_789,
        _ => (r.next() as i64) % 5_000_000_000,
    }
}

fn gen_u64(r: &mut Rng) -> u64 {
    match r.below(6) {
        0 => 0,
        1 => r.below(256),
        2 => r.below(1 << 20),
        3 => u64::MAX,
        4 => r.next() & 0xFFFF_FFFF,
        _ => r.next(),
    }
}

const INTERESTING_CPS: [u32; 28] = [
    0x00e9, 0x0301, 0x00c5, 0x212b, 0x0041, 0x030a, 0xac00, 0x1100, 0x1161, 0x11a8, 0x1e9b, 0x0323,
    0x0307, 0x0344, 0x2126, 0x03a9, 0xfffd, 0xffff, 0xfeff, 0x1f600, 0x10ffff, 0x10000, 0x3042,
    0x30ab, 0x3099, 0x0430, 0x4e2d, 0x00df,
];

fn gen_cp(r: &mut Rng) -> u32 {
    match r.below(8) {
        0 | 1 => 0x20 + r.below(0x5f) as u32,
        2 => 0x80 + r.below(0x780) as u32,
        3 => {
            let c = 0x800 + r.below(0xf800) as u32;
            if (0xd800..0xe000).contains(&c) {
                0x4e00
            } else {
                c
            }
        }
        4 => 0x10000 + r.below(0x100000) as u32,
        _ => r.pick(&INTERESTING_CPS),
    }
}

fn push_utf8(v: &mut Vec<u8>, cp: u32) {
    match char::from_u32(cp) {
        Some(ch) => {
            let mut b = [0u8; 4];
            v.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
        }
        None => v.push(b'?'),
    }
}

/// A non-NUL byte string: ASCII, valid UTF-8, invalid UTF-8, latin-1-ish bytes, paths.
fn gen_bytes(r: &mut Rng) -> Vec<u8> {
    let mut v = Vec::new();
    match r.below(9) {
        0 => {}
        1 | 2 => {
            let n = 1 + r.below(12);
            for _ in 0..n {
                v.push(r.pick(b"abcXYZ/._- 0189~:,"));
            }
        }
        3 | 4 => {
            let n = 1 + r.below(6);
            for _ in 0..n {
                let cp = gen_cp(r);
                push_utf8(&mut v, cp);
            }
        }
        5 => {
            let n = 1 + r.below(10);
            for _ in 0..n {
                v.push(1 + r.below(255) as u8);
            }
        }
        6 => {
            let bad: [&[u8]; 12] = [
                &[0xc0, 0x80],
                &[0xed, 0xa0, 0x80],
                &[0xf4, 0x90, 0x80, 0x80],
                &[0xe2, 0x82],
                &[0xff],
                &[0xc3],
                &[0x80],
                &[0xf8, 0x88, 0x80, 0x80, 0x80],
                &[0xe0, 0x80, 0x80],
                &[0xf0, 0x80, 0x80, 0x80],
                &[0xed, 0xb0, 0x80],
                &[0xef, 0xbf, 0xbe],
            ];
            let n = 1 + r.below(3);
            for _ in 0..n {
                if r.chance(2) {
                    v.extend_from_slice(r.pick(&bad));
                } else {
                    v.push(b'a' + r.below(26) as u8);
                }
            }
        }
        7 => {
            let n = 1 + r.below(10);
            for _ in 0..n {
                v.push(0x80 + r.below(128) as u8);
            }
        }
        _ => {
            let n = 1 + r.below(300);
            for _ in 0..n {
                v.push(b'a' + r.below(26) as u8);
            }
        }
    }
    v
}

fn gen_wide(r: &mut Rng) -> Vec<u32> {
    let mut v = Vec::new();
    let n = if r.chance(8) { 0 } else { 1 + r.below(8) };
    for _ in 0..n {
        let cp = match r.below(10) {
            0 => 0xd800 + r.below(0x800) as u32,
            1 => r.pick(&[0x110000u32, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1fffff]),
            _ => gen_cp(r),
        };
        v.push(cp);
    }
    v
}

fn gen_opt_bytes(r: &mut Rng) -> Option<Vec<u8>> {
    if r.chance(12) {
        None
    } else {
        Some(gen_bytes(r))
    }
}

// ---------------------------------------------------------------------------------------------
// C helpers
// ---------------------------------------------------------------------------------------------

fn cbytes(p: *const c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the C library returns a NUL-terminated string valid until the next mutation.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    }
}

fn cwide(p: *const u32) -> Option<Vec<u32>> {
    if p.is_null() {
        return None;
    }
    let mut v = Vec::new();
    // SAFETY: wide string returned by the C library, NUL terminated.
    unsafe {
        let mut q = p;
        while *q != 0 {
            v.push(*q);
            q = q.add(1);
        }
    }
    Some(v)
}

fn cs(b: &[u8]) -> CString {
    CString::new(b.to_vec()).expect("generator never yields NUL")
}

fn wz(w: &[u32]) -> Vec<u32> {
    let mut v = w.to_vec();
    v.push(0);
    v
}

fn bptr(o: &Option<CString>) -> *const c_char {
    o.as_ref().map_or(std::ptr::null(), |c| c.as_ptr())
}

fn ocs(o: &Option<Vec<u8>>) -> Option<CString> {
    o.as_ref().map(|b| cs(b))
}

// ---------------------------------------------------------------------------------------------
// The pair under test
// ---------------------------------------------------------------------------------------------

struct Pair {
    r: Entry,
    c: *mut c::archive_entry,
}

impl Pair {
    fn new() -> Pair {
        // SAFETY: plain constructor.
        let c = unsafe { c::archive_entry_new() };
        assert!(!c.is_null());
        Pair { r: Entry::new(), c }
    }
}
impl Drop for Pair {
    fn drop(&mut self) {
        // SAFETY: `c` was created by `archive_entry_new`/`clone` and is freed exactly once.
        unsafe { c::archive_entry_free(self.c) }
    }
}

type Snap = Vec<(String, String)>;

fn put<T: std::fmt::Debug>(s: &mut Snap, label: &str, v: T) {
    s.push((label.to_string(), format!("{v:?}")));
}

macro_rules! same {
    ($log:expr, $label:expr, $a:expr, $b:expr) => {{
        let (a, b) = ($a, $b);
        if a != b {
            panic!(
                "MISMATCH {}: rust={:?} c={:?}\nlast ops:\n{}",
                $label,
                a,
                b,
                tail($log)
            );
        }
    }};
}

fn tail(log: &[String]) -> String {
    let n = log.len().saturating_sub(25);
    log[n..].join("\n")
}

const AE_STRINGS: [&str; 6] = [
    "pathname",
    "hardlink",
    "symlink",
    "gname",
    "uname",
    "sourcepath",
];

fn all_acl_text_flags() -> Vec<i32> {
    let types = [
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_TYPE_DENY | ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        0,
    ];
    let styles = [
        0,
        ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
        ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
        ARCHIVE_ENTRY_ACL_STYLE_SOLARIS,
        ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
        ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
        ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID | ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
        ARCHIVE_ENTRY_ACL_STYLE_SOLARIS | ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
        ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
            | ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT
            | ARCHIVE_ENTRY_ACL_STYLE_SOLARIS
            | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
            | ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
    ];
    let mut v = Vec::new();
    for t in types {
        for s in styles {
            v.push(t | s);
        }
    }
    v
}

/// ACL listing as `(count, [(rc, type, permset, tag, id, name)])` for one `want_type`.
fn acl_listing_r(
    e: &mut Entry,
    want: i32,
) -> (i32, i32, Vec<(i32, i32, i32, i32, i32, Option<Vec<u8>>)>) {
    let count = e.acl_count(want);
    let reset = e.acl_reset(want);
    let mut v = Vec::new();
    for _ in 0..64 {
        let (rc, it) = e.acl_next(want);
        v.push((rc, it.type_, it.permset, it.tag, it.id, cut(it.name)));
        if rc != ARCHIVE_OK {
            break;
        }
    }
    (count, reset, v)
}

fn acl_listing_c(
    e: *mut c::archive_entry,
    want: i32,
) -> (i32, i32, Vec<(i32, i32, i32, i32, i32, Option<Vec<u8>>)>) {
    // SAFETY: valid entry pointer; out-pointers are locals.
    unsafe {
        let count = c::archive_entry_acl_count(e, want);
        let reset = c::archive_entry_acl_reset(e, want);
        let mut v = Vec::new();
        for _ in 0..64 {
            let (mut t, mut p, mut tag, mut id) = (0, 0, 0, 0);
            let mut name: *const c_char = std::ptr::null();
            let rc =
                c::archive_entry_acl_next(e, want, &mut t, &mut p, &mut tag, &mut id, &mut name);
            v.push((rc, t, p, tag, id, cbytes(name)));
            if rc != ARCHIVE_OK {
                break;
            }
        }
        (count, reset, v)
    }
}

const WANTS: [i32; 9] = [
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
    ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
    ARCHIVE_ENTRY_ACL_TYPE_DENY,
    ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
    ARCHIVE_ENTRY_ACL_TYPE_ALARM,
    ARCHIVE_ENTRY_ACL_TYPE_NFS4,
    0x7fff_ffff,
];

fn acl_text_c(e: *mut c::archive_entry, flags: i32) -> (Option<Vec<u8>>, isize) {
    // SAFETY: C returns a malloc'd string (or NULL) that we free.
    unsafe {
        let mut len: isize = -7;
        let p = c::archive_entry_acl_to_text(e, &mut len, flags);
        let r = cbytes(p);
        if !p.is_null() {
            free(p as *mut c_void);
        }
        (r, len)
    }
}

fn acl_text_w_c(e: *mut c::archive_entry, flags: i32) -> (Option<Vec<u32>>, isize) {
    // SAFETY: as above.
    unsafe {
        let mut len: isize = -7;
        let p = c::archive_entry_acl_to_text_w(e, &mut len, flags);
        let r = cwide(p);
        if !p.is_null() {
            free(p as *mut c_void);
        }
        (r, len)
    }
}

/// Full observable state of an entry, read in the order selected by `perm` (the lazily cached
/// string forms make the order observable).
/// The C accessors return NUL-terminated strings, so embedded NULs end them.
fn cut<T: Copy + Default + PartialEq>(v: Option<&[T]>) -> Option<Vec<T>> {
    v.map(|x| {
        x.iter()
            .take_while(|&&c| c != T::default())
            .copied()
            .collect()
    })
}

fn snap_r(e: &mut Entry, perm: u8) -> Snap {
    let mut s = Snap::new();
    put(
        &mut s,
        "atime",
        (e.atime(), e.atime_nsec(), e.atime_is_set()),
    );
    put(
        &mut s,
        "birthtime",
        (e.birthtime(), e.birthtime_nsec(), e.birthtime_is_set()),
    );
    put(
        &mut s,
        "ctime",
        (e.ctime(), e.ctime_nsec(), e.ctime_is_set()),
    );
    put(
        &mut s,
        "mtime",
        (e.mtime(), e.mtime_nsec(), e.mtime_is_set()),
    );
    put(
        &mut s,
        "dev",
        (e.dev(), e.devmajor(), e.devminor(), e.dev_is_set()),
    );
    put(
        &mut s,
        "rdev",
        (e.rdev(), e.rdevmajor(), e.rdevminor(), e.rdev_is_set()),
    );
    put(
        &mut s,
        "type",
        (
            e.filetype(),
            e.filetype_is_set(),
            e.mode(),
            e.perm(),
            e.perm_is_set(),
        ),
    );
    put(&mut s, "gid", (e.gid(), e.gid_is_set()));
    put(&mut s, "uid", (e.uid(), e.uid_is_set()));
    put(&mut s, "ino", (e.ino(), e.ino64(), e.ino_is_set()));
    put(&mut s, "nlink", e.nlink());
    put(&mut s, "size", (e.size(), e.size_is_set()));
    put(&mut s, "fflags", e.fflags());
    put(&mut s, "fflags_text", e.fflags_text().map(|t| t.to_vec()));
    let forms = |e: &mut Entry, s: &mut Snap, perm: u8| {
        for (i, name) in AE_STRINGS.iter().enumerate() {
            let order = match perm % 6 {
                0 => [0, 1, 2],
                1 => [0, 2, 1],
                2 => [1, 0, 2],
                3 => [1, 2, 0],
                4 => [2, 0, 1],
                _ => [2, 1, 0],
            };
            for o in order {
                match (i, o) {
                    (0, 0) => put(s, "pathname", cut(e.pathname())),
                    (0, 1) => put(s, "pathname_utf8", cut(e.pathname_utf8())),
                    (0, 2) => put(s, "pathname_w", cut(e.pathname_w())),
                    (1, 0) => put(s, "hardlink", cut(e.hardlink())),
                    (1, 1) => put(s, "hardlink_utf8", cut(e.hardlink_utf8())),
                    (1, 2) => put(s, "hardlink_w", cut(e.hardlink_w())),
                    (2, 0) => put(s, "symlink", cut(e.symlink())),
                    (2, 1) => put(s, "symlink_utf8", cut(e.symlink_utf8())),
                    (2, 2) => put(s, "symlink_w", cut(e.symlink_w())),
                    (3, 0) => put(s, "gname", cut(e.gname())),
                    (3, 1) => put(s, "gname_utf8", cut(e.gname_utf8())),
                    (3, 2) => put(s, "gname_w", cut(e.gname_w())),
                    (4, 0) => put(s, "uname", cut(e.uname())),
                    (4, 1) => put(s, "uname_utf8", cut(e.uname_utf8())),
                    (4, 2) => put(s, "uname_w", cut(e.uname_w())),
                    (5, 0) => put(s, "sourcepath", cut(e.sourcepath())),
                    (5, 2) => put(s, "sourcepath_w", cut(e.sourcepath_w())),
                    _ => {}
                }
            }
            let _ = name;
        }
    };
    forms(e, &mut s, perm);
    put(&mut s, "hardlink_is_set", e.hardlink_is_set());
    put(&mut s, "symlink_type", e.symlink_type());
    put(
        &mut s,
        "encrypted",
        (
            e.is_data_encrypted(),
            e.is_metadata_encrypted(),
            e.is_encrypted(),
        ),
    );
    put(&mut s, "mac", e.mac_metadata().map(|x| x.to_vec()));
    for t in 0..=7 {
        put(&mut s, "digest", (t, e.digest(t).map(|x| x.to_vec())));
    }
    // xattrs
    let n = e.xattr_count();
    let rc = e.xattr_reset();
    let mut xs = Vec::new();
    while let Some((k, v)) = e.xattr_next() {
        xs.push((k.to_vec(), v.to_vec()));
    }
    put(&mut s, "xattr", (n, rc, xs));
    // sparse
    let n = e.sparse_count();
    let rc = e.sparse_reset();
    let mut sp = Vec::new();
    while let Some(x) = e.sparse_next() {
        sp.push(x);
    }
    put(&mut s, "sparse", (n, rc, sp));
    // acl
    put(&mut s, "acl_types", e.acl_types());
    for w in WANTS {
        put(&mut s, "acl_list", (w, acl_listing_r(e, w)));
    }
    for f in all_acl_text_flags() {
        let t = e.acl_to_text(f);
        put(
            &mut s,
            "acl_text",
            (f, t.as_ref().map(|t| (t.clone(), t.len() as isize))),
        );
        put(&mut s, "acl_text_w", (f, e.acl_to_text_w(f)));
    }
    for f in [
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
        ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E,
    ] {
        put(
            &mut s,
            "acl_text_old",
            (f, e.acl_text(f).map(|x| x.to_vec())),
        );
        put(
            &mut s,
            "acl_text_old_w",
            (f, e.acl_text_w(f).map(|x| x.to_vec())),
        );
    }
    put(&mut s, "strmode", e.strmode().to_vec());
    let st = e.stat();
    put(&mut s, "stat", *st);
    s
}

fn snap_c(e: *mut c::archive_entry, perm: u8) -> Snap {
    let mut s = Snap::new();
    // SAFETY: `e` is a valid entry; every returned pointer is read before the next call.
    unsafe {
        put(
            &mut s,
            "atime",
            (
                c::archive_entry_atime(e),
                c::archive_entry_atime_nsec(e) as i64,
                c::archive_entry_atime_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "birthtime",
            (
                c::archive_entry_birthtime(e),
                c::archive_entry_birthtime_nsec(e) as i64,
                c::archive_entry_birthtime_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "ctime",
            (
                c::archive_entry_ctime(e),
                c::archive_entry_ctime_nsec(e) as i64,
                c::archive_entry_ctime_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "mtime",
            (
                c::archive_entry_mtime(e),
                c::archive_entry_mtime_nsec(e) as i64,
                c::archive_entry_mtime_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "dev",
            (
                c::archive_entry_dev(e) as u64,
                c::archive_entry_devmajor(e) as u64,
                c::archive_entry_devminor(e) as u64,
                c::archive_entry_dev_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "rdev",
            (
                c::archive_entry_rdev(e) as u64,
                c::archive_entry_rdevmajor(e) as u64,
                c::archive_entry_rdevminor(e) as u64,
                c::archive_entry_rdev_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "type",
            (
                c::archive_entry_filetype(e) as u32,
                c::archive_entry_filetype_is_set(e) != 0,
                c::archive_entry_mode(e) as u32,
                c::archive_entry_perm(e) as u32,
                c::archive_entry_perm_is_set(e) != 0,
            ),
        );
        put(
            &mut s,
            "gid",
            (c::archive_entry_gid(e), c::archive_entry_gid_is_set(e) != 0),
        );
        put(
            &mut s,
            "uid",
            (c::archive_entry_uid(e), c::archive_entry_uid_is_set(e) != 0),
        );
        put(
            &mut s,
            "ino",
            (
                c::archive_entry_ino(e),
                c::archive_entry_ino64(e),
                c::archive_entry_ino_is_set(e) != 0,
            ),
        );
        put(&mut s, "nlink", c::archive_entry_nlink(e));
        put(
            &mut s,
            "size",
            (
                c::archive_entry_size(e),
                c::archive_entry_size_is_set(e) != 0,
            ),
        );
        let (mut set, mut clr) = (0u64, 0u64);
        c::archive_entry_fflags(e, &mut set, &mut clr);
        put(&mut s, "fflags", (set, clr));
        put(
            &mut s,
            "fflags_text",
            cbytes(c::archive_entry_fflags_text(e)),
        );
        let order = match perm % 6 {
            0 => [0, 1, 2],
            1 => [0, 2, 1],
            2 => [1, 0, 2],
            3 => [1, 2, 0],
            4 => [2, 0, 1],
            _ => [2, 1, 0],
        };
        for i in 0..6 {
            for o in order {
                let (label, v): (&str, String) = match (i, o) {
                    (0, 0) => (
                        "pathname",
                        format!("{:?}", cbytes(c::archive_entry_pathname(e))),
                    ),
                    (0, 1) => (
                        "pathname_utf8",
                        format!("{:?}", cbytes(c::archive_entry_pathname_utf8(e))),
                    ),
                    (0, 2) => (
                        "pathname_w",
                        format!("{:?}", cwide(c::archive_entry_pathname_w(e) as *const u32)),
                    ),
                    (1, 0) => (
                        "hardlink",
                        format!("{:?}", cbytes(c::archive_entry_hardlink(e))),
                    ),
                    (1, 1) => (
                        "hardlink_utf8",
                        format!("{:?}", cbytes(c::archive_entry_hardlink_utf8(e))),
                    ),
                    (1, 2) => (
                        "hardlink_w",
                        format!("{:?}", cwide(c::archive_entry_hardlink_w(e) as *const u32)),
                    ),
                    (2, 0) => (
                        "symlink",
                        format!("{:?}", cbytes(c::archive_entry_symlink(e))),
                    ),
                    (2, 1) => (
                        "symlink_utf8",
                        format!("{:?}", cbytes(c::archive_entry_symlink_utf8(e))),
                    ),
                    (2, 2) => (
                        "symlink_w",
                        format!("{:?}", cwide(c::archive_entry_symlink_w(e) as *const u32)),
                    ),
                    (3, 0) => ("gname", format!("{:?}", cbytes(c::archive_entry_gname(e)))),
                    (3, 1) => (
                        "gname_utf8",
                        format!("{:?}", cbytes(c::archive_entry_gname_utf8(e))),
                    ),
                    (3, 2) => (
                        "gname_w",
                        format!("{:?}", cwide(c::archive_entry_gname_w(e) as *const u32)),
                    ),
                    (4, 0) => ("uname", format!("{:?}", cbytes(c::archive_entry_uname(e)))),
                    (4, 1) => (
                        "uname_utf8",
                        format!("{:?}", cbytes(c::archive_entry_uname_utf8(e))),
                    ),
                    (4, 2) => (
                        "uname_w",
                        format!("{:?}", cwide(c::archive_entry_uname_w(e) as *const u32)),
                    ),
                    (5, 0) => (
                        "sourcepath",
                        format!("{:?}", cbytes(c::archive_entry_sourcepath(e))),
                    ),
                    (5, 2) => (
                        "sourcepath_w",
                        format!(
                            "{:?}",
                            cwide(c::archive_entry_sourcepath_w(e) as *const u32)
                        ),
                    ),
                    _ => continue,
                };
                s.push((label.to_string(), v));
            }
        }
        put(
            &mut s,
            "hardlink_is_set",
            c::archive_entry_hardlink_is_set(e) != 0,
        );
        put(&mut s, "symlink_type", c::archive_entry_symlink_type(e));
        put(
            &mut s,
            "encrypted",
            (
                c::archive_entry_is_data_encrypted(e) != 0,
                c::archive_entry_is_metadata_encrypted(e) != 0,
                c::archive_entry_is_encrypted(e),
            ),
        );
        let mut mlen = 0usize;
        let mp = c::archive_entry_mac_metadata(e, &mut mlen);
        let mac = if mp.is_null() {
            None
        } else {
            Some(std::slice::from_raw_parts(mp as *const u8, mlen).to_vec())
        };
        put(&mut s, "mac", mac);
        for t in 0..=7 {
            let len = match t {
                1 => 16,
                2 | 3 => 20,
                4 => 32,
                5 => 48,
                6 => 64,
                _ => 0,
            };
            let p = c::archive_entry_digest(e, t);
            let d = if p.is_null() {
                None
            } else {
                Some(std::slice::from_raw_parts(p, len).to_vec())
            };
            put(&mut s, "digest", (t, d));
        }
        let n = c::archive_entry_xattr_count(e);
        let rc = c::archive_entry_xattr_reset(e);
        let mut xs = Vec::new();
        loop {
            let mut name: *const c_char = std::ptr::null();
            let mut val: *const c_void = std::ptr::null();
            let mut sz = 0usize;
            let r = c::archive_entry_xattr_next(e, &mut name, &mut val, &mut sz);
            if r != 0 || name.is_null() {
                break;
            }
            let v = if val.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(val as *const u8, sz).to_vec()
            };
            xs.push((cbytes(name).unwrap(), v));
        }
        put(&mut s, "xattr", (n, rc, xs));
        let n = c::archive_entry_sparse_count(e);
        let rc = c::archive_entry_sparse_reset(e);
        let mut sp = Vec::new();
        loop {
            let (mut o, mut l) = (0i64, 0i64);
            if c::archive_entry_sparse_next(e, &mut o, &mut l) != 0 {
                break;
            }
            sp.push((o, l));
        }
        put(&mut s, "sparse", (n, rc, sp));
        put(&mut s, "acl_types", c::archive_entry_acl_types(e));
        for w in WANTS {
            put(&mut s, "acl_list", (w, acl_listing_c(e, w)));
        }
        for f in all_acl_text_flags() {
            let (t, l) = acl_text_c(e, f);
            put(&mut s, "acl_text", (f, t.map(|t| (t, l))));
            let (t, _) = acl_text_w_c(e, f);
            put(&mut s, "acl_text_w", (f, t));
        }
        for f in [
            ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
            ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            ARCHIVE_ENTRY_ACL_TYPE_POSIX1E,
        ] {
            put(
                &mut s,
                "acl_text_old",
                (f, cbytes(c::archive_entry_acl_text(e, f))),
            );
            put(
                &mut s,
                "acl_text_old_w",
                (f, cwide(c::archive_entry_acl_text_w(e, f) as *const u32)),
            );
        }
        let sm = CStr::from_ptr(c::archive_entry_strmode(e))
            .to_bytes()
            .to_vec();
        put(&mut s, "strmode", sm);
        let st = &*c::archive_entry_stat(e);
        put(
            &mut s,
            "stat",
            Stat {
                st_dev: st.st_dev,
                st_ino: st.st_ino,
                st_mode: st.st_mode,
                st_nlink: st.st_nlink as u32,
                st_uid: st.st_uid,
                st_gid: st.st_gid,
                st_rdev: st.st_rdev,
                st_size: st.st_size,
                st_atime: st.st_atime,
                st_atime_nsec: st.st_atime_nsec,
                st_mtime: st.st_mtime,
                st_mtime_nsec: st.st_mtime_nsec,
                st_ctime: st.st_ctime,
                st_ctime_nsec: st.st_ctime_nsec,
            },
        );
    }
    s
}

fn compare_snaps(a: &Snap, b: &Snap, log: &[String], what: &str) {
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x != y {
            panic!(
                "SNAPSHOT MISMATCH ({what}) #{i} {}: rust={} c={}\nlast ops:\n{}",
                x.0,
                x.1,
                y.1,
                tail(log)
            );
        }
    }
    assert_eq!(a.len(), b.len(), "snapshot length ({what})");
}

fn check(p: &mut Pair, perm: u8, log: &[String], what: &str) {
    let a = snap_r(&mut p.r, perm);
    let b = snap_c(p.c, perm);
    compare_snaps(&a, &b, log, what);
}

// ---------------------------------------------------------------------------------------------
// ACL text generators
// ---------------------------------------------------------------------------------------------

fn gen_acl_name(r: &mut Rng) -> String {
    match r.below(6) {
        0 => "bob".into(),
        1 => "joe smith".into(),
        2 => "a:b".into(),
        3 => "a,b".into(),
        4 => "naïve".into(),
        _ => format!("user{}", r.below(1000)),
    }
}

/// A (mostly) well-formed ACL text, then possibly mutated.
fn gen_acl_text(r: &mut Rng) -> Vec<u8> {
    loop {
        let t = gen_acl_text_raw(r);
        if !c_crashes_on(&t) {
            return t;
        }
    }
}

/// C's `archive_acl_from_text*` dereferences a NULL field pointer for an entry that consists
/// of just `d` / `default...` (no colon), which segfaults the oracle; such texts are not driven.
fn c_crashes_on(text: &[u8]) -> bool {
    text.split(|&c| c == b',' || c == b'\n').any(|e| {
        let t: Vec<u8> = e
            .iter()
            .copied()
            .skip_while(|c| c.is_ascii_whitespace())
            .collect();
        if t.contains(&b':') || t.first() == Some(&b'#') {
            return false;
        }
        let t: Vec<u8> = t
            .iter()
            .copied()
            .take_while(|c| !c.is_ascii_whitespace())
            .collect();
        t == b"d" || (t.len() == 7 && t.starts_with(b"default"))
    })
}

fn gen_acl_text_raw(r: &mut Rng) -> Vec<u8> {
    let nfs4 = r.chance(2);
    let mut parts: Vec<String> = Vec::new();
    let n = 1 + r.below(6);
    for _ in 0..n {
        if nfs4 {
            let tag = r.pick(&[
                "owner@",
                "group@",
                "everyone@",
                "user",
                "group",
                "u",
                "g",
                "bogus",
            ]);
            let name = if matches!(tag, "user" | "group" | "u" | "g") {
                gen_acl_name(r)
            } else {
                String::new()
            };
            let perms = if r.chance(3) {
                // compact
                let mut p = String::new();
                for ch in "rwxpdDaARWcCos".chars() {
                    p.push(if r.chance(2) { ch } else { '-' });
                }
                p
            } else {
                let mut p: Vec<&str> = Vec::new();
                for w in [
                    "read_data",
                    "write_data",
                    "execute",
                    "append_data",
                    "delete_child",
                    "delete",
                    "read_attributes",
                    "write_attributes",
                    "read_xattr",
                    "write_xattr",
                    "read_acl",
                    "write_acl",
                    "write_owner",
                    "synchronize",
                    "list_directory",
                    "add_file",
                    "add_subdirectory",
                    "bogus_perm",
                ] {
                    if r.chance(3) {
                        p.push(w);
                    }
                }
                p.join("/")
            };
            let flags = if r.chance(3) {
                let mut f = String::new();
                for ch in "fdinSFI".chars() {
                    f.push(if r.chance(2) { ch } else { '-' });
                }
                f
            } else {
                let mut f: Vec<&str> = Vec::new();
                for w in [
                    "file_inherit",
                    "dir_inherit",
                    "inherit_only",
                    "no_propagate",
                    "successful_access",
                    "failed_access",
                    "inherited",
                ] {
                    if r.chance(3) {
                        f.push(w);
                    }
                }
                f.join("/")
            };
            let ty = r.pick(&["allow", "deny", "audit", "alarm", "nope"]);
            let id = if r.chance(3) {
                format!(":{}", r.below(70000))
            } else {
                String::new()
            };
            let mut item = format!("{tag}:{name}:{perms}:{flags}:{ty}{id}");
            if r.chance(5) {
                item = format!("{tag}:{name}:{perms}:{ty}");
            }
            parts.push(item);
        } else {
            let pre = if r.chance(5) {
                r.pick(&["default:", "d:", "defaults:"])
            } else {
                ""
            };
            let tag = r.pick(&[
                "user",
                "group",
                "other",
                "mask",
                "u",
                "g",
                "o",
                "m",
                "owner@",
                "bogus",
                "user::",
                "everyone@",
            ]);
            let name = if r.chance(2) {
                gen_acl_name(r)
            } else {
                String::new()
            };
            let perm = if r.chance(3) {
                let mut p = String::new();
                for ch in "rwx".chars() {
                    p.push(if r.chance(2) { ch } else { '-' });
                }
                if r.chance(8) {
                    p.push('X');
                }
                p
            } else {
                r.pick(&["7", "5", "0", "9", "rwx", "r-x", "rw", "---", "x"])
                    .to_string()
            };
            let id = if r.chance(3) {
                format!(":{}", r.below(70000))
            } else {
                String::new()
            };
            let mut item = format!("{pre}{tag}:{name}:{perm}{id}");
            if r.chance(8) {
                item = format!("{pre}{tag}:{name}");
            }
            if r.chance(10) {
                item = format!("# comment {item}");
            }
            parts.push(item);
        }
    }
    let sep = match r.below(4) {
        0 => ",",
        1 => "\n",
        2 => ", ",
        _ => "\n",
    };
    let mut text = parts.join(sep);
    if r.chance(6) {
        text.push_str(sep);
    }
    let mut b = text.into_bytes();
    // mutations
    for _ in 0..r.below(3) {
        if b.is_empty() {
            break;
        }
        let i = r.below(b.len() as u64) as usize;
        match r.below(4) {
            0 => {
                b.remove(i);
            }
            1 => b.insert(i, r.pick(b":,\n#@ -/ux1")),
            2 => b[i] = r.pick(b":,\n#@ -/ux1"),
            _ => b.truncate(i),
        }
    }
    b
}

fn acl_type_wants() -> [i32; 8] {
    [
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
        0,
    ]
}

fn gen_acl_add(r: &mut Rng) -> (i32, i32, i32, i32, Option<Vec<u8>>) {
    let posix = r.chance(2);
    let ty = if r.chance(20) {
        r.pick(&[0, 1, 0x100 | 0x400, 0x4000, 0x1111])
    } else if posix {
        r.pick(&[
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ])
    } else {
        r.pick(&[
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
            ARCHIVE_ENTRY_ACL_TYPE_DENY,
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
            ARCHIVE_ENTRY_ACL_TYPE_ALARM,
        ])
    };
    let tag = if r.chance(20) {
        r.pick(&[0, 1, 10000, 10008, 99999])
    } else if posix {
        r.pick(&[
            ARCHIVE_ENTRY_ACL_USER,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            ARCHIVE_ENTRY_ACL_GROUP,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            ARCHIVE_ENTRY_ACL_MASK,
            ARCHIVE_ENTRY_ACL_OTHER,
        ])
    } else {
        r.pick(&[
            ARCHIVE_ENTRY_ACL_USER,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            ARCHIVE_ENTRY_ACL_GROUP,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            ARCHIVE_ENTRY_ACL_EVERYONE,
        ])
    };
    let permset = if r.chance(15) {
        r.below(1 << 20) as i32
    } else if posix {
        r.below(8) as i32
    } else {
        (r.below(1 << 16) as i32)
            | (r.pick(&[
                0,
                ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
                ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
                ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
            ]))
    };
    let id = if r.chance(3) {
        -1
    } else {
        r.below(100000) as i32
    };
    let name = match r.below(8) {
        0 => Some(Vec::new()),
        1..=4 => Some(gen_acl_name(r).into_bytes()),
        _ => None,
    };
    (ty, permset, tag, id, name)
}

// ---------------------------------------------------------------------------------------------
// The random-operation differential test
// ---------------------------------------------------------------------------------------------

fn random_stat(r: &mut Rng) -> (libc::stat, Stat) {
    // SAFETY: all-zero is a valid `struct stat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_dev = gen_u64(r);
    st.st_ino = gen_u64(r);
    st.st_mode = r.next() as u32;
    st.st_nlink = r.next() as u32;
    st.st_uid = r.next() as u32;
    st.st_gid = r.next() as u32;
    st.st_rdev = gen_u64(r);
    st.st_size = gen_i64(r);
    st.st_atime = gen_i64(r);
    st.st_atime_nsec = gen_ns(r);
    st.st_mtime = gen_i64(r);
    st.st_mtime_nsec = gen_ns(r);
    st.st_ctime = gen_i64(r);
    st.st_ctime_nsec = gen_ns(r);
    let rs = Stat {
        st_dev: st.st_dev,
        st_ino: st.st_ino,
        st_mode: st.st_mode,
        st_nlink: st.st_nlink as u32,
        st_uid: st.st_uid,
        st_gid: st.st_gid,
        st_rdev: st.st_rdev,
        st_size: st.st_size,
        st_atime: st.st_atime,
        st_atime_nsec: st.st_atime_nsec,
        st_mtime: st.st_mtime,
        st_mtime_nsec: st.st_mtime_nsec,
        st_ctime: st.st_ctime,
        st_ctime_nsec: st.st_ctime_nsec,
    };
    (st, rs)
}

/// Apply one random operation to both entries; compares every return value.
fn random_op(r: &mut Rng, p: &mut Pair, log: &mut Vec<String>) {
    let e = p.c;
    let k = r.below(130);
    match k {
        // ---- times
        0..=3 => {
            let (t, ns) = (gen_i64(r), gen_ns(r));
            let which = r.below(4);
            log.push(format!("set_time{which}({t},{ns})"));
            // SAFETY: valid entry.
            unsafe {
                match which {
                    0 => {
                        p.r.set_atime(t, ns);
                        c::archive_entry_set_atime(e, t, ns as _);
                    }
                    1 => {
                        p.r.set_birthtime(t, ns);
                        c::archive_entry_set_birthtime(e, t, ns as _);
                    }
                    2 => {
                        p.r.set_ctime(t, ns);
                        c::archive_entry_set_ctime(e, t, ns as _);
                    }
                    _ => {
                        p.r.set_mtime(t, ns);
                        c::archive_entry_set_mtime(e, t, ns as _);
                    }
                }
            }
        }
        4 => {
            let which = r.below(4);
            log.push(format!("unset_time{which}"));
            // SAFETY: valid entry.
            unsafe {
                match which {
                    0 => {
                        p.r.unset_atime();
                        c::archive_entry_unset_atime(e);
                    }
                    1 => {
                        p.r.unset_birthtime();
                        c::archive_entry_unset_birthtime(e);
                    }
                    2 => {
                        p.r.unset_ctime();
                        c::archive_entry_unset_ctime(e);
                    }
                    _ => {
                        p.r.unset_mtime();
                        c::archive_entry_unset_mtime(e);
                    }
                }
            }
        }
        // ---- numbers
        5..=7 => {
            let v = gen_u64(r);
            let which = r.below(6);
            log.push(format!("set_dev{which}({v})"));
            // SAFETY: valid entry.
            unsafe {
                match which {
                    0 => {
                        p.r.set_dev(v);
                        c::archive_entry_set_dev(e, v as _);
                    }
                    1 => {
                        p.r.set_devmajor(v);
                        c::archive_entry_set_devmajor(e, v as _);
                    }
                    2 => {
                        p.r.set_devminor(v);
                        c::archive_entry_set_devminor(e, v as _);
                    }
                    3 => {
                        p.r.set_rdev(v);
                        c::archive_entry_set_rdev(e, v as _);
                    }
                    4 => {
                        p.r.set_rdevmajor(v);
                        c::archive_entry_set_rdevmajor(e, v as _);
                    }
                    _ => {
                        p.r.set_rdevminor(v);
                        c::archive_entry_set_rdevminor(e, v as _);
                    }
                }
            }
        }
        8 | 9 => {
            let rnd = r.next() as u32;
            let v = r.pick(&[
                AE_IFREG, AE_IFDIR, AE_IFLNK, AE_IFCHR, AE_IFBLK, AE_IFIFO, AE_IFSOCK, 0, 0o170000,
                0o030000, rnd,
            ]);
            let which = r.below(4);
            log.push(format!("set_mode{which}({v:o})"));
            // SAFETY: valid entry.
            unsafe {
                match which {
                    0 => {
                        p.r.set_filetype(v);
                        c::archive_entry_set_filetype(e, v);
                    }
                    1 => {
                        p.r.set_mode(v);
                        c::archive_entry_set_mode(e, v as _);
                    }
                    2 => {
                        p.r.set_perm(v);
                        c::archive_entry_set_perm(e, v as _);
                    }
                    _ => {
                        p.r.set_mode(v | 0o644);
                        c::archive_entry_set_mode(e, (v | 0o644) as _);
                    }
                }
            }
        }
        10 => {
            let v = gen_i64(r);
            let which = r.below(5);
            log.push(format!("set_id{which}({v})"));
            // SAFETY: valid entry.
            unsafe {
                match which {
                    0 => {
                        p.r.set_gid(v);
                        c::archive_entry_set_gid(e, v);
                    }
                    1 => {
                        p.r.set_uid(v);
                        c::archive_entry_set_uid(e, v);
                    }
                    2 => {
                        p.r.set_ino(v);
                        c::archive_entry_set_ino(e, v);
                    }
                    3 => {
                        p.r.set_ino64(v);
                        c::archive_entry_set_ino64(e, v);
                    }
                    _ => {
                        p.r.set_size(v);
                        c::archive_entry_set_size(e, v);
                    }
                }
            }
        }
        11 => {
            let v = r.next() as u32;
            log.push(format!("set_nlink({v})"));
            p.r.set_nlink(v);
            // SAFETY: valid entry.
            unsafe { c::archive_entry_set_nlink(e, v) }
        }
        12 => {
            log.push("unset_size".into());
            p.r.unset_size();
            // SAFETY: valid entry.
            unsafe { c::archive_entry_unset_size(e) }
        }
        13 => {
            let (set, clr) = (gen_u64(r), gen_u64(r));
            log.push(format!("set_fflags({set},{clr})"));
            p.r.set_fflags(set, clr);
            // SAFETY: valid entry.
            unsafe { c::archive_entry_set_fflags(e, set, clr) }
        }
        14 | 15 => {
            let txt: &str = r.pick(&[
                "",
                "nodump",
                "nodump,uappend",
                "nouchg,sappend,arch",
                "bogus",
                "nodump,,uchg",
                "opaque",
                "NODUMP",
                "nodump bogus,uchg",
            ]);
            let txt = if r.chance(5) {
                String::from_utf8_lossy(&gen_bytes(r)).into_owned()
            } else {
                txt.to_string()
            };
            let c_txt = CString::new(txt.clone()).unwrap();
            log.push(format!("copy_fflags_text({txt:?})"));
            let rr = p.r.copy_fflags_text(txt.as_bytes());
            // SAFETY: valid entry; returned pointer points into `c_txt` or is NULL.
            let cr = unsafe {
                let q = c::archive_entry_copy_fflags_text(e, c_txt.as_ptr());
                if q.is_null() {
                    None
                } else {
                    Some(q.offset_from(c_txt.as_ptr()) as usize)
                }
            };
            same!(log, "copy_fflags_text", rr, cr);
        }
        16 => {
            let txt = "nodump,uappend,bogus";
            let w: Vec<u32> = txt.chars().map(|c| c as u32).collect();
            let wz = wz(&w);
            log.push("copy_fflags_text_w".into());
            let rr = p.r.copy_fflags_text_w(&w);
            // SAFETY: valid entry; wide string is NUL terminated.
            let cr = unsafe {
                let q = c::archive_entry_copy_fflags_text_w(e, wz.as_ptr() as *const _);
                if q.is_null() {
                    None
                } else {
                    Some(q.offset_from(wz.as_ptr() as *const _) as usize)
                }
            };
            same!(log, "copy_fflags_text_w", rr, cr);
        }
        // ---- strings: byte forms
        17..=44 => {
            let field = r.below(5) as usize; // pathname, hardlink, symlink, gname, uname
            let how = r.below(5);
            let v = gen_opt_bytes(r);
            let cv = ocs(&v);
            let cp = bptr(&cv);
            log.push(format!(
                "{}.how{how}({:?})",
                AE_STRINGS[field],
                v.as_ref().map(|b| String::from_utf8_lossy(b).into_owned())
            ));
            let rv = v.as_deref();
            // SAFETY: valid entry; `cp` is NULL or NUL terminated.
            unsafe {
                macro_rules! go {
                    ($set:ident, $setu:ident, $copy:ident, $upd:ident, $cset:ident, $csetu:ident, $ccopy:ident, $cupd:ident) => {
                        match how {
                            0 => {
                                p.r.$set(rv);
                                c::$cset(e, cp);
                            }
                            1 => {
                                p.r.$setu(rv);
                                c::$csetu(e, cp);
                            }
                            2 | 3 => {
                                p.r.$copy(rv);
                                c::$ccopy(e, cp);
                            }
                            _ => {
                                let a = p.r.$upd(rv);
                                let b = c::$cupd(e, cp);
                                same!(log, "update_utf8", a, b);
                            }
                        }
                    };
                }
                match field {
                    0 => go!(
                        set_pathname,
                        set_pathname_utf8,
                        copy_pathname,
                        update_pathname_utf8,
                        archive_entry_set_pathname,
                        archive_entry_set_pathname_utf8,
                        archive_entry_copy_pathname,
                        archive_entry_update_pathname_utf8
                    ),
                    1 => go!(
                        set_hardlink,
                        set_hardlink_utf8,
                        copy_hardlink,
                        update_hardlink_utf8,
                        archive_entry_set_hardlink,
                        archive_entry_set_hardlink_utf8,
                        archive_entry_copy_hardlink,
                        archive_entry_update_hardlink_utf8
                    ),
                    2 => go!(
                        set_symlink,
                        set_symlink_utf8,
                        copy_symlink,
                        update_symlink_utf8,
                        archive_entry_set_symlink,
                        archive_entry_set_symlink_utf8,
                        archive_entry_copy_symlink,
                        archive_entry_update_symlink_utf8
                    ),
                    3 => go!(
                        set_gname,
                        set_gname_utf8,
                        copy_gname,
                        update_gname_utf8,
                        archive_entry_set_gname,
                        archive_entry_set_gname_utf8,
                        archive_entry_copy_gname,
                        archive_entry_update_gname_utf8
                    ),
                    _ => go!(
                        set_uname,
                        set_uname_utf8,
                        copy_uname,
                        update_uname_utf8,
                        archive_entry_set_uname,
                        archive_entry_set_uname_utf8,
                        archive_entry_copy_uname,
                        archive_entry_update_uname_utf8
                    ),
                }
            }
        }
        45..=52 => {
            // "link" (hardlink or symlink depending on state) and sourcepath
            let v = gen_opt_bytes(r);
            let cv = ocs(&v);
            let cp = bptr(&cv);
            let how = r.below(5);
            log.push(format!(
                "link.how{how}({:?})",
                v.as_ref().map(|b| String::from_utf8_lossy(b).into_owned())
            ));
            let rv = v.as_deref();
            // SAFETY: valid entry.
            unsafe {
                match how {
                    0 => {
                        p.r.set_link(rv);
                        c::archive_entry_set_link(e, cp);
                    }
                    1 => {
                        p.r.set_link_utf8(rv);
                        c::archive_entry_set_link_utf8(e, cp);
                    }
                    2 => {
                        p.r.copy_link(rv);
                        c::archive_entry_copy_link(e, cp);
                    }
                    3 => {
                        p.r.copy_sourcepath(rv);
                        c::archive_entry_copy_sourcepath(e, cp);
                    }
                    _ => {
                        let a = p.r.update_link_utf8(rv);
                        let b = c::archive_entry_update_link_utf8(e, cp);
                        same!(log, "update_link_utf8", a, b);
                    }
                }
            }
        }
        // ---- strings: wide forms
        53..=66 => {
            let field = r.below(7) as usize;
            let w = if r.chance(10) {
                None
            } else {
                Some(gen_wide(r))
            };
            let wzv = w.as_ref().map(|w| wz(w));
            let wp: *const u32 = wzv.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
            log.push(format!("copy_w.{field}({w:?})"));
            let rv = w.as_deref();
            // SAFETY: valid entry; `wp` NULL or NUL terminated.
            unsafe {
                match field {
                    0 => {
                        p.r.copy_pathname_w(rv);
                        c::archive_entry_copy_pathname_w(e, wp as _);
                    }
                    1 => {
                        p.r.copy_hardlink_w(rv);
                        c::archive_entry_copy_hardlink_w(e, wp as _);
                    }
                    2 => {
                        p.r.copy_symlink_w(rv);
                        c::archive_entry_copy_symlink_w(e, wp as _);
                    }
                    3 => {
                        p.r.copy_gname_w(rv);
                        c::archive_entry_copy_gname_w(e, wp as _);
                    }
                    4 => {
                        p.r.copy_uname_w(rv);
                        c::archive_entry_copy_uname_w(e, wp as _);
                    }
                    5 => {
                        p.r.copy_sourcepath_w(rv);
                        c::archive_entry_copy_sourcepath_w(e, wp as _);
                    }
                    _ => {
                        p.r.copy_link_w(rv);
                        c::archive_entry_copy_link_w(e, wp as _);
                    }
                }
            }
        }
        67 | 68 => {
            log.push("set_link_to_*".into());
            // SAFETY: valid entry.
            unsafe {
                if r.chance(2) {
                    p.r.set_link_to_hardlink();
                    c::archive_entry_set_link_to_hardlink(e);
                } else {
                    p.r.set_link_to_symlink();
                    c::archive_entry_set_link_to_symlink(e);
                }
            }
        }
        69 => {
            let v = r.below(4) as i32;
            log.push(format!("set_symlink_type({v})"));
            p.r.set_symlink_type(v);
            // SAFETY: valid entry.
            unsafe { c::archive_entry_set_symlink_type(e, v) }
        }
        70 => {
            let (a, b) = (r.chance(2), r.chance(2));
            log.push(format!("encrypted({a},{b})"));
            p.r.set_is_data_encrypted(a);
            p.r.set_is_metadata_encrypted(b);
            // SAFETY: valid entry.
            unsafe {
                c::archive_entry_set_is_data_encrypted(e, a as _);
                c::archive_entry_set_is_metadata_encrypted(e, b as _);
            }
        }
        71 | 72 => {
            let data: Option<Vec<u8>> = if r.chance(3) {
                None
            } else {
                Some((0..r.below(20)).map(|_| r.next() as u8).collect())
            };
            log.push(format!("mac({data:?})"));
            p.r.copy_mac_metadata(data.as_deref());
            // SAFETY: valid entry; pointer/len describe `data`.
            unsafe {
                match &data {
                    None => c::archive_entry_copy_mac_metadata(e, std::ptr::null(), 0),
                    Some(d) => {
                        c::archive_entry_copy_mac_metadata(e, d.as_ptr() as *const c_void, d.len())
                    }
                }
            }
        }
        73..=75 => {
            let t = r.pick(&[1, 2, 3, 4, 5, 6, 0, 7, -1]);
            let d: Vec<u8> = (0..64).map(|_| r.next() as u8).collect();
            log.push(format!("set_digest({t})"));
            let a = p.r.set_digest(t, &d);
            // SAFETY: valid entry; 64 bytes cover the largest digest.
            let b = unsafe { c::archive_entry_set_digest(e, t, d.as_ptr()) };
            same!(log, "set_digest", a, b);
        }
        // ---- xattr / sparse
        76 | 77 => {
            let name = gen_bytes(r);
            let val: Vec<u8> = (0..r.below(10)).map(|_| r.next() as u8).collect();
            log.push(format!(
                "xattr_add({:?},{:?})",
                String::from_utf8_lossy(&name),
                val
            ));
            p.r.xattr_add_entry(&name, &val);
            let n = cs(&name);
            // SAFETY: valid entry; `val` pointer/len valid.
            unsafe {
                c::archive_entry_xattr_add_entry(
                    e,
                    n.as_ptr(),
                    val.as_ptr() as *const c_void,
                    val.len(),
                )
            }
        }
        78 => {
            log.push("xattr_clear".into());
            p.r.xattr_clear();
            // SAFETY: valid entry.
            unsafe { c::archive_entry_xattr_clear(e) }
        }
        79..=82 => {
            let (o, l) = if r.chance(2) {
                (r.below(40) as i64, r.below(10) as i64)
            } else {
                (gen_i64(r), gen_i64(r))
            };
            log.push(format!("sparse_add({o},{l})"));
            p.r.sparse_add_entry(o, l);
            // SAFETY: valid entry.
            unsafe { c::archive_entry_sparse_add_entry(e, o, l) }
        }
        83 => {
            log.push("sparse_clear".into());
            p.r.sparse_clear();
            // SAFETY: valid entry.
            unsafe { c::archive_entry_sparse_clear(e) }
        }
        // ---- ACL
        84..=95 => {
            let (ty, ps, tag, id, name) = gen_acl_add(r);
            log.push(format!("acl_add({ty:#x},{ps:#x},{tag},{id},{name:?})"));
            let a = p.r.acl_add_entry(ty, ps, tag, id, name.as_deref());
            let cn = ocs(&name);
            // SAFETY: valid entry.
            let b = unsafe { c::archive_entry_acl_add_entry(e, ty, ps, tag, id, bptr(&cn)) };
            same!(log, "acl_add_entry", a, b);
        }
        96 | 97 => {
            let (ty, ps, tag, id, name) = gen_acl_add(r);
            // C's archive_entry_acl_add_entry_w calls wcslen(NULL) for a NULL name (segfault), so
            // the wide variant is only driven with real names.
            let wname: Option<Vec<u32>> = Some(
                String::from_utf8_lossy(name.as_deref().unwrap_or(b""))
                    .chars()
                    .map(|c| c as u32)
                    .collect(),
            );
            log.push(format!("acl_add_w({ty:#x},{ps:#x},{tag},{id},{wname:?})"));
            let a = p.r.acl_add_entry_w(ty, ps, tag, id, wname.as_deref());
            let wzn = wname.as_ref().map(|w| wz(w));
            // SAFETY: valid entry; wide name NUL terminated or NULL.
            let b = unsafe {
                c::archive_entry_acl_add_entry_w(
                    e,
                    ty,
                    ps,
                    tag,
                    id,
                    wzn.as_ref()
                        .map_or(std::ptr::null(), |v| v.as_ptr() as *const _),
                )
            };
            same!(log, "acl_add_entry_w", a, b);
        }
        98 => {
            log.push("acl_clear".into());
            p.r.acl_clear();
            // SAFETY: valid entry.
            unsafe { c::archive_entry_acl_clear(e) }
        }
        99..=104 => {
            let txt = gen_acl_text(r);
            let ty = r.pick(&acl_type_wants());
            log.push(format!(
                "acl_from_text({:?},{ty:#x})",
                String::from_utf8_lossy(&txt)
            ));
            let a = p.r.acl_from_text(&txt, ty);
            let t = cs(&txt);
            // SAFETY: valid entry.
            let b = unsafe { c::archive_entry_acl_from_text(e, t.as_ptr(), ty) };
            same!(log, "acl_from_text", a, b);
        }
        105 | 106 => {
            let txt = gen_acl_text(r);
            let w: Vec<u32> = String::from_utf8_lossy(&txt)
                .chars()
                .map(|c| c as u32)
                .collect();
            let ty = r.pick(&acl_type_wants());
            log.push(format!(
                "acl_from_text_w({:?},{ty:#x})",
                String::from_utf8_lossy(&txt)
            ));
            if std::env::var("ENTRY_ORACLE_TRACE").is_ok() {
                eprintln!("about to: {}", log.last().unwrap());
            }
            let a = p.r.acl_from_text_w(&w, ty);
            let wzv = wz(&w);
            // SAFETY: valid entry; NUL terminated.
            let b = unsafe { c::archive_entry_acl_from_text_w(e, wzv.as_ptr() as *const _, ty) };
            same!(log, "acl_from_text_w", a, b);
        }
        // ---- stat, clone, clear
        107 | 108 => {
            let (st, rs) = random_stat(r);
            log.push(format!("copy_stat({rs:?})"));
            p.r.copy_stat(&rs);
            // SAFETY: valid entry and stat.
            unsafe { c::archive_entry_copy_stat(e, &st) }
        }
        109 => {
            log.push("clone".into());
            // SAFETY: valid entry; the old C entry is freed by Pair::drop of the replaced value.
            let nc = unsafe { c::archive_entry_clone(e) };
            assert!(!nc.is_null());
            let nr = p.r.clone();
            let old = std::mem::replace(p, Pair { r: nr, c: nc });
            drop(old);
        }
        110 if r.chance(3) => {
            log.push("clear".into());
            p.r.clear();
            // SAFETY: valid entry.
            unsafe { c::archive_entry_clear(e) };
        }
        // ---- reads in the middle (exercise lazy caches)
        _ => {
            let field = r.below(6) as usize;
            let form = r.below(3);
            log.push(format!("read.{field}.{form}"));
            // SAFETY: valid entry.
            unsafe {
                macro_rules! rd {
                    ($m:ident, $mu:ident, $mw:ident, $cm:ident, $cmu:ident, $cmw:ident) => {
                        match form {
                            0 => same!(log, "read mbs", cut(p.r.$m()), cbytes(c::$cm(e))),
                            1 => same!(log, "read utf8", cut(p.r.$mu()), cbytes(c::$cmu(e))),
                            _ => same!(
                                log,
                                "read wcs",
                                cut(p.r.$mw()),
                                cwide(c::$cmw(e) as *const u32)
                            ),
                        }
                    };
                }
                match field {
                    0 => rd!(
                        pathname,
                        pathname_utf8,
                        pathname_w,
                        archive_entry_pathname,
                        archive_entry_pathname_utf8,
                        archive_entry_pathname_w
                    ),
                    1 => rd!(
                        hardlink,
                        hardlink_utf8,
                        hardlink_w,
                        archive_entry_hardlink,
                        archive_entry_hardlink_utf8,
                        archive_entry_hardlink_w
                    ),
                    2 => rd!(
                        symlink,
                        symlink_utf8,
                        symlink_w,
                        archive_entry_symlink,
                        archive_entry_symlink_utf8,
                        archive_entry_symlink_w
                    ),
                    3 => rd!(
                        gname,
                        gname_utf8,
                        gname_w,
                        archive_entry_gname,
                        archive_entry_gname_utf8,
                        archive_entry_gname_w
                    ),
                    4 => rd!(
                        uname,
                        uname_utf8,
                        uname_w,
                        archive_entry_uname,
                        archive_entry_uname_utf8,
                        archive_entry_uname_w
                    ),
                    _ => {
                        if form == 1 {
                            same!(
                                log,
                                "stat",
                                p.r.stat().st_mode,
                                (*c::archive_entry_stat(e)).st_mode
                            );
                        } else if form == 0 {
                            same!(
                                log,
                                "strmode",
                                p.r.strmode().to_vec(),
                                CStr::from_ptr(c::archive_entry_strmode(e))
                                    .to_bytes()
                                    .to_vec()
                            );
                        } else {
                            same!(log, "mode", p.r.mode(), c::archive_entry_mode(e) as u32);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn oracle_random_entries() {
    init();
    for seed in 0..seeds() {
        let mut r = Rng::new(seed);
        let mut p = Pair::new();
        let mut log = vec![format!("seed {seed}")];
        let n = 5 + r.below(60);
        for i in 0..n {
            random_op(&mut r, &mut p, &mut log);
            if std::env::var("ENTRY_ORACLE_TRACE").is_ok() {
                eprintln!("seed {seed}: {}", log.last().unwrap());
            }
            if i % 17 == 16 {
                let perm = r.below(6) as u8;
                check(&mut p, perm, &log, "mid");
            }
        }
        let perm = r.below(6) as u8;
        check(&mut p, perm, &log, "final");
        // clone must agree too
        // SAFETY: valid entry.
        let nc = unsafe { c::archive_entry_clone(p.c) };
        let nr = p.r.clone();
        let mut q = Pair { r: nr, c: nc };
        check(&mut q, perm, &log, "clone");
    }
}

// ---------------------------------------------------------------------------------------------
// ACL text round trips, malformed strings, all formats
// ---------------------------------------------------------------------------------------------

#[test]
fn oracle_acl_text() {
    init();
    for seed in 0..seeds() / 15 {
        let mut r = Rng::new(1_000_000 + seed);
        let mut p = Pair::new();
        let mut log = vec![format!("acl seed {seed}")];
        // Build an ACL either from entries or from text.
        for _ in 0..r.below(8) {
            let (ty, ps, tag, id, name) = gen_acl_add(&mut r);
            let a = p.r.acl_add_entry(ty, ps, tag, id, name.as_deref());
            let cn = ocs(&name);
            // SAFETY: valid entry.
            let b = unsafe { c::archive_entry_acl_add_entry(p.c, ty, ps, tag, id, bptr(&cn)) };
            log.push(format!("add {ty:#x} {ps:#x} {tag} {id} {name:?} -> {a}"));
            same!(&log, "acl_add_entry", a, b);
        }
        if r.chance(2) {
            let txt = gen_acl_text(&mut r);
            let ty = r.pick(&acl_type_wants());
            log.push(format!(
                "from_text {:?} {ty:#x}",
                String::from_utf8_lossy(&txt)
            ));
            let a = p.r.acl_from_text(&txt, ty);
            let t = cs(&txt);
            // SAFETY: valid entry.
            let b = unsafe { c::archive_entry_acl_from_text(p.c, t.as_ptr(), ty) };
            same!(&log, "acl_from_text", a, b);
        }
        check(&mut p, 0, &log, "acl");
        // Round trip every text style into a fresh entry of both flavours.
        for f in all_acl_text_flags() {
            let Some(text) = p.r.acl_to_text(f) else {
                continue;
            };
            for want in acl_type_wants() {
                let mut q = Pair::new();
                let a = q.r.acl_from_text(&text, want);
                let t = cs(&text);
                // SAFETY: valid entry.
                let b = unsafe { c::archive_entry_acl_from_text(q.c, t.as_ptr(), want) };
                log.push(format!(
                    "roundtrip flags={f:#x} want={want:#x} text={:?}",
                    String::from_utf8_lossy(&text)
                ));
                same!(&log, "roundtrip from_text", a, b);
                check(&mut q, 0, &log, "roundtrip");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Charset conversion (`_l` API with named charsets)
// ---------------------------------------------------------------------------------------------

const CHARSETS: [&str; 40] = [
    "UTF-8",
    "UTF8",
    "utf-8",
    "UTF-16LE",
    "UTF-16BE",
    "UTF16LE",
    "UTF-16",
    "UTF-32LE",
    "UTF-32",
    "UCS-2BE",
    "ISO-8859-1",
    "ISO-8859-2",
    "ISO-8859-15",
    "ISO-8859-5",
    "ISO-8859-7",
    "CP437",
    "CP850",
    "CP866",
    "CP1250",
    "CP1251",
    "CP1252",
    "KOI8-R",
    "SJIS",
    "CP932",
    "EUC-JP",
    "EUC-KR",
    "GB2312",
    "GBK",
    "GB18030",
    "BIG5",
    "BIG5-HKSCS",
    "ASCII",
    "US-ASCII",
    "ISO-2022-JP",
    "MACINTOSH",
    "TIS-620",
    "WINDOWS-1253",
    "NO-SUCH-CHARSET",
    "",
    "UTF-7",
];

/// Charsets glibc iconv knows that `rs-charset` does not implement (stateful ISO-2022 family).
const KNOWN_UNSUPPORTED: [&str; 3] = ["ISO-2022-JP", "", "UTF-7"];

struct CConv {
    a: *mut c::archive,
    sc: *mut c_void,
}
impl Drop for CConv {
    fn drop(&mut self) {
        // SAFETY: frees the conversions cached on `a`, then `a` itself.
        unsafe {
            archive_string_conversion_free(self.a);
            c::archive_read_free(self.a);
        }
    }
}

/// Create both sides' conversion object for (charset, direction, best_effort).
fn conv_pair(
    charset: &str,
    to: bool,
    best: bool,
) -> (
    Result<StringConv, archive::string::sconv::SconvError>,
    Option<CConv>,
    Option<Vec<u8>>,
) {
    let rs = if to {
        StringConv::to_charset(charset, best)
    } else {
        StringConv::from_charset(charset, best)
    };
    // SAFETY: read handle created and owned by CConv.
    unsafe {
        let a = c::archive_read_new();
        let n = CString::new(charset).unwrap();
        let sc = if to {
            archive_string_conversion_to_charset(a, n.as_ptr(), best as c_int)
        } else {
            archive_string_conversion_from_charset(a, n.as_ptr(), best as c_int)
        };
        let msg = cbytes(archive_error_string(a));
        if sc.is_null() {
            archive_clear_error(a);
            c::archive_read_free(a);
            (rs, None, msg)
        } else {
            (rs, Some(CConv { a, sc }), msg)
        }
    }
}

#[test]
fn oracle_charset_conversion() {
    init();
    let n_seeds = seeds() / 15;
    for charset in CHARSETS {
        for to in [false, true] {
            for best in [false, true] {
                let (rs, cc, cmsg) = conv_pair(charset, to, best);
                let label = format!("{charset} to={to} best={best}");
                match (&rs, &cc) {
                    (Err(e), None) => {
                        assert_eq!(
                            Some(e.message.clone().into_bytes()),
                            cmsg,
                            "error text for {label}"
                        );
                        continue;
                    }
                    (Ok(_), Some(_)) => {}
                    (Ok(_), None) => {
                        panic!("rust created a converter, C did not: {label} (C error {cmsg:?})")
                    }
                    (Err(e), Some(_)) => {
                        // rs-charset does not implement this charset (see docs/deviations.md).
                        assert!(
                            KNOWN_UNSUPPORTED.contains(&charset),
                            "C created a converter, rust did not: {label} ({})",
                            e.message
                        );
                        continue;
                    }
                }
                if KNOWN_UNSUPPORTED.contains(&charset) {
                    // Best-effort fallbacks mask the missing charset; skip (documented gap).
                    continue;
                }
                let (rs, cc) = (rs.unwrap(), cc.unwrap());
                // SAFETY: valid conversion pointer.
                let cname = unsafe { cbytes(archive_string_conversion_charset_name(cc.sc)) };
                assert_eq!(
                    Some(rs.charset_name().as_bytes().to_vec()),
                    cname,
                    "charset_name {label}"
                );
                for seed in 0..n_seeds {
                    let mut r = Rng::new(
                        seed ^ ((charset.len() as u64) << 32)
                            ^ ((to as u64) << 40)
                            ^ ((best as u64) << 41),
                    );
                    let mut p = Pair::new();
                    let mut log = vec![format!("charset {label} seed {seed}")];
                    for _ in 0..r.below(6) {
                        let field = r.below(6);
                        let v = gen_bytes(&mut r);
                        let cv = cs(&v);
                        log.push(format!("conv.{field}({v:?}) {label}"));
                        // SAFETY: valid entry and conversion.
                        let (a, b) = unsafe {
                            match field {
                                0 => (
                                    p.r.copy_pathname_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_pathname_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                                1 => (
                                    p.r.copy_hardlink_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_hardlink_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                                2 => (
                                    p.r.copy_symlink_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_symlink_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                                3 => (
                                    p.r.copy_gname_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_gname_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                                4 => (
                                    p.r.copy_uname_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_uname_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                                _ => (
                                    p.r.copy_link_l(Some(&v), Some(&rs)),
                                    archive_entry_copy_link_l(p.c, cv.as_ptr(), v.len(), cc.sc),
                                ),
                            }
                        };
                        same!(&log, "copy_*_l status", a, b);
                        // Read back through the same conversion and all native forms.
                        // SAFETY: valid entry and conversion; out-pointers are locals.
                        unsafe {
                            let (mut q, mut l): (*const c_char, usize) = (std::ptr::null(), 0);
                            let (rr, rb) = match field {
                                0 => (
                                    p.r.pathname_l(Some(&rs)),
                                    archive_entry_pathname_l(p.c, &mut q, &mut l, cc.sc),
                                ),
                                1 => (
                                    p.r.hardlink_l(Some(&rs)),
                                    archive_entry_hardlink_l(p.c, &mut q, &mut l, cc.sc),
                                ),
                                2 | 5 => (
                                    p.r.symlink_l(Some(&rs)),
                                    archive_entry_symlink_l(p.c, &mut q, &mut l, cc.sc),
                                ),
                                3 => (
                                    p.r.gname_l(Some(&rs)),
                                    archive_entry_gname_l(p.c, &mut q, &mut l, cc.sc),
                                ),
                                _ => (
                                    p.r.uname_l(Some(&rs)),
                                    archive_entry_uname_l(p.c, &mut q, &mut l, cc.sc),
                                ),
                            };
                            let cbytes_out = if q.is_null() {
                                None
                            } else {
                                Some(std::slice::from_raw_parts(q as *const u8, l).to_vec())
                            };
                            same!(&log, "get_*_l status", rr.0, rb);
                            same!(
                                &log,
                                "get_*_l bytes",
                                rr.1.map(|c| c.into_owned()),
                                cbytes_out
                            );
                        }
                        check(&mut p, r.below(6) as u8, &log, "conv");
                    }
                    // ACL text through the charset
                    let (ty, ps, tag, id, name) = gen_acl_add(&mut r);
                    let nm = if r.chance(2) {
                        Some(b"na\xc3\xafve".to_vec())
                    } else {
                        name
                    };
                    let _ = p.r.acl_add_entry(ty, ps, tag, id, nm.as_deref());
                    let cn = ocs(&nm);
                    // SAFETY: valid entry.
                    unsafe { c::archive_entry_acl_add_entry(p.c, ty, ps, tag, id, bptr(&cn)) };
                    for f in [
                        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                        ARCHIVE_ENTRY_ACL_TYPE_NFS4,
                        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
                    ] {
                        let a = p.r.acl_to_text_l(f, Some(&rs));
                        // SAFETY: valid entry and conversion; malloc'd result freed.
                        let b = unsafe {
                            let mut len: isize = 0;
                            let t = archive_entry_acl_to_text_l(p.c, &mut len, f, cc.sc);
                            let o = cbytes(t);
                            if !t.is_null() {
                                free(t as *mut c_void);
                            }
                            o
                        };
                        same!(&log, "acl_to_text_l", a, b);
                    }
                    // DEVIATION (docs/deviations.md): C's best_effort_strncat_in_locale ignores its
                    // length argument and reads to the next NUL, so a name inside a longer text
                    // swallows the rest of the text; the port stays within the slice.
                    if charset == "NO-SUCH-CHARSET" && best {
                        continue;
                    }
                    let txt = gen_acl_text(&mut r);
                    let want = r.pick(&acl_type_wants());
                    log.push(format!(
                        "acl_from_text_l({:?}, {want:#x})",
                        String::from_utf8_lossy(&txt)
                    ));
                    let a = p.r.acl_from_text_l(&txt, want, Some(&rs));
                    let t = cs(&txt);
                    // SAFETY: valid entry and conversion.
                    let b = unsafe { archive_entry_acl_from_text_l(p.c, t.as_ptr(), want, cc.sc) };
                    same!(&log, "acl_from_text_l", a, b);
                    check(&mut p, 0, &log, "conv-acl");
                }
            }
        }
    }
}

/// Unicode normalisation (NFC on read, NFD with the set_opt) over strings full of composable
/// code points, through UTF-8 / UTF-16 conversions.
#[test]
fn oracle_normalization() {
    init();
    for (charset, to) in [
        ("UTF-8", false),
        ("UTF-8", true),
        ("UTF-16BE", false),
        ("UTF-16LE", false),
        ("UTF-16BE", true),
        ("UTF-16LE", true),
    ] {
        for opt in [0, 2, 4, 1] {
            let (rs, cc, _) = conv_pair(charset, to, true);
            let (mut rs, cc) = (rs.unwrap(), cc.unwrap());
            if opt != 0 {
                rs.set_opt(opt);
                // SAFETY: valid conversion.
                unsafe { archive_string_conversion_set_opt(cc.sc, opt) };
            }
            for seed in 0..seeds() / 2 {
                let mut r = Rng::new(77 + seed);
                // Source text built from composable code points, encoded in `charset`.
                let mut cps = Vec::new();
                for _ in 0..1 + r.below(8) {
                    cps.push(if r.chance(2) {
                        r.pick(&INTERESTING_CPS)
                    } else {
                        gen_cp(&mut r)
                    });
                }
                let mut v = Vec::new();
                for &cp in &cps {
                    if charset.starts_with("UTF-16") {
                        let ch = char::from_u32(cp).unwrap_or('?');
                        let mut b = [0u16; 2];
                        for u in ch.encode_utf16(&mut b) {
                            v.extend_from_slice(&if charset.ends_with("BE") {
                                u.to_be_bytes()
                            } else {
                                u.to_le_bytes()
                            });
                        }
                    } else {
                        push_utf8(&mut v, cp);
                    }
                }
                if r.chance(10) && !v.is_empty() {
                    let i = r.below(v.len() as u64) as usize;
                    v[i] = (r.below(255) + 1) as u8;
                }
                let mut p = Pair::new();
                let log = vec![format!(
                    "norm {charset} to={to} opt={opt} seed={seed} {v:?}"
                )];
                // Conversion bytes come in NUL-terminated (UTF-16 units too), so strip NULs.
                let cv = if charset.starts_with("UTF-16") {
                    let mut z = v.clone();
                    z.extend_from_slice(&[0, 0]);
                    z
                } else {
                    let mut z: Vec<u8> = v.iter().copied().filter(|&b| b != 0).collect();
                    z.push(0);
                    z
                };
                let vin: Vec<u8> =
                    cv[..cv.len() - if charset.starts_with("UTF-16") { 2 } else { 1 }].to_vec();
                // SAFETY: valid entry and conversion; `cv` is zero terminated.
                let b = unsafe {
                    archive_entry_copy_pathname_l(
                        p.c,
                        cv.as_ptr() as *const c_char,
                        vin.len(),
                        cc.sc,
                    )
                };
                let a = p.r.copy_pathname_l(Some(&vin), Some(&rs));
                same!(&log, "normalization status", a, b);
                check(&mut p, 0, &log, "norm");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// archive_string (buffer growth, strcat/strncpy/dirname/sprintf/wide)
// ---------------------------------------------------------------------------------------------

struct CStr1(CArchiveString);
impl CStr1 {
    fn new() -> CStr1 {
        CStr1(CArchiveString {
            s: std::ptr::null_mut(),
            length: 0,
            buffer_length: 0,
        })
    }
    fn dump(&self) -> (Option<Vec<u8>>, usize, usize) {
        let content = if self.0.s.is_null() {
            None
        } else {
            // SAFETY: `s` has `length` valid bytes plus the NUL.
            Some(
                unsafe { std::slice::from_raw_parts(self.0.s as *const u8, self.0.length) }
                    .to_vec(),
            )
        };
        (content, self.0.length, self.0.buffer_length)
    }
}
impl Drop for CStr1 {
    fn drop(&mut self) {
        // SAFETY: frees the buffer allocated by the C string functions.
        unsafe { archive_string_free(&mut self.0) }
    }
}

fn dump_r(s: &ArchiveString) -> (Option<Vec<u8>>, usize, usize) {
    (
        if s.is_allocated() {
            Some(s.as_bytes().to_vec())
        } else {
            None
        },
        s.len(),
        s.buffer_length(),
    )
}

#[test]
fn oracle_archive_string() {
    init();
    for seed in 0..seeds() * 2 {
        let mut r = Rng::new(5_000_000 + seed);
        let mut rs = [ArchiveString::new(), ArchiveString::new()];
        let mut cstr = [CStr1::new(), CStr1::new()];
        let mut log = vec![format!("string seed {seed}")];
        for _ in 0..r.below(40) {
            let i = r.below(2) as usize;
            let op = r.below(15);
            let bytes = gen_bytes(&mut r);
            let cb = cs(&bytes);
            let n = r.below(40) as usize;
            log.push(format!(
                "op{op} on {i} bytes={:?} n={n}",
                String::from_utf8_lossy(&bytes)
            ));
            // SAFETY: C string objects are owned by this test; pointers are valid for the calls.
            unsafe {
                match op {
                    0 => {
                        rs[i].ensure(n);
                        archive_string_ensure(&mut cstr[i].0, n);
                    }
                    1 => {
                        rs[i].strcat(&bytes);
                        archive_strncat(&mut cstr[i].0, cb.as_ptr() as *const c_void, 0x1000000);
                    }
                    2 => {
                        rs[i].strncat(&bytes, n);
                        archive_strncat(&mut cstr[i].0, cb.as_ptr() as *const c_void, n);
                    }
                    3 => {
                        rs[i].strncpy(&bytes, n);
                        cstr[i].0.length = 0;
                        archive_strncat(&mut cstr[i].0, cb.as_ptr() as *const c_void, n);
                    }
                    4 => {
                        rs[i].strcpy(&bytes);
                        cstr[i].0.length = 0;
                        archive_strncat(&mut cstr[i].0, cb.as_ptr() as *const c_void, 0x1000000);
                    }
                    5 => {
                        rs[i].strappend_char(b'q');
                        archive_strappend_char(&mut cstr[i].0, b'q' as c_char);
                    }
                    6 => {
                        let (a, b) = if i == 0 { (0, 1) } else { (1, 0) };
                        let src = rs[b].clone();
                        rs[a].concat(&src);
                        let (x, y) = cstr.split_at_mut(1);
                        if a == 0 {
                            archive_string_concat(&mut x[0].0, &mut y[0].0)
                        } else {
                            archive_string_concat(&mut y[0].0, &mut x[0].0)
                        }
                    }
                    7 => {
                        let (a, b) = if i == 0 { (0, 1) } else { (1, 0) };
                        let src = rs[b].clone();
                        rs[a].copy_from(&src);
                        let (x, y) = cstr.split_at_mut(1);
                        if a == 0 {
                            x[0].0.length = 0;
                            archive_string_concat(&mut x[0].0, &mut y[0].0)
                        } else {
                            y[0].0.length = 0;
                            archive_string_concat(&mut y[0].0, &mut x[0].0)
                        }
                    }
                    8 => {
                        if cstr[i].0.length > 0 || cstr[i].0.s.is_null() {
                            // archive_string_dirname needs an allocated string.
                            rs[i].ensure(1);
                            archive_string_ensure(&mut cstr[i].0, 1);
                            rs[i].dirname();
                            archive_string_dirname(&mut cstr[i].0);
                        }
                    }
                    9 => {
                        rs[i].empty();
                        if !cstr[i].0.s.is_null() {
                            cstr[i].0.length = 0;
                        }
                    }
                    10 => {
                        rs[i].free();
                        archive_string_free(&mut cstr[i].0);
                    }
                    11 => {
                        rs[i].sprintf(b"%d", &[FmtArg::Int(n as i64 - 20)]);
                        archive_string_sprintf(&mut cstr[i].0, c"%d".as_ptr(), (n as c_int) - 20);
                    }
                    12 => {
                        let before = rs[i].clone();
                        rs[i].sprintf(
                            b"[%s|%c]",
                            &[FmtArg::Str(Some(&bytes)), FmtArg::Int(b'z' as i64)],
                        );
                        archive_string_sprintf(
                            &mut cstr[i].0,
                            c"[%s|%c]".as_ptr(),
                            cb.as_ptr(),
                            b'z' as c_int,
                        );
                        let _ = before;
                    }
                    13 => {
                        rs[i].append(&bytes);
                        archive_array_append(&mut cstr[i].0, cb.as_ptr(), bytes.len());
                    }
                    _ => {
                        rs[i].sprintf(
                            b"%o %u %x %X %%",
                            &[
                                FmtArg::Uint(n as u64),
                                FmtArg::Uint(n as u64 * 977),
                                FmtArg::Uint(0xbeef),
                                FmtArg::Uint(0xbeef),
                            ],
                        );
                        archive_string_sprintf(
                            &mut cstr[i].0,
                            c"%o %u %x %X %%".as_ptr(),
                            n as c_uint_,
                            (n * 977) as c_uint_,
                            0xbeefu32 as c_uint_,
                            0xbeefu32 as c_uint_,
                        );
                    }
                }
            }
            for k in 0..2 {
                same!(
                    &log,
                    format!("string state {k}"),
                    dump_r(&rs[k]),
                    cstr[k].dump()
                );
            }
        }
    }
}
#[allow(non_camel_case_types)]
type c_uint_ = std::ffi::c_uint;

#[test]
fn oracle_archive_wstring() {
    init();
    for seed in 0..seeds() {
        let mut r = Rng::new(6_000_000 + seed);
        let mut rw = ArchiveWString::new();
        let mut cw = CArchiveWString {
            s: std::ptr::null_mut(),
            length: 0,
            buffer_length: 0,
        };
        let mut log = vec![format!("wstring seed {seed}")];
        for _ in 0..r.below(30) {
            let op = r.below(3);
            let w = gen_wide(&mut r);
            let n = r.below(40) as usize;
            log.push(format!("op{op} {w:?} n={n}"));
            let wzv = wz(&w);
            // SAFETY: C wide string owned here; pointers valid.
            unsafe {
                match op {
                    0 => {
                        rw.ensure(n);
                        archive_wstring_ensure(&mut cw, n);
                    }
                    1 => {
                        rw.wstrncat(&w, n);
                        archive_wstrncat(&mut cw, wzv.as_ptr(), n);
                    }
                    _ => {
                        rw.wstrappend_wchar(0x263a);
                        archive_wstrappend_wchar(&mut cw, 0x263a);
                    }
                }
            }
            let c_content = if cw.s.is_null() {
                None
            } else {
                // SAFETY: `length` valid wide chars.
                Some(unsafe { std::slice::from_raw_parts(cw.s, cw.length) }.to_vec())
            };
            let rr = (
                if rw.is_allocated() {
                    Some(rw.as_slice().to_vec())
                } else {
                    None
                },
                rw.len(),
                rw.buffer_length(),
            );
            same!(
                &log,
                "wstring state",
                rr,
                (c_content, cw.length, cw.buffer_length)
            );
        }
        // SAFETY: release the C buffer.
        unsafe { free(cw.s as *mut c_void) };
    }
}

// ---------------------------------------------------------------------------------------------
// Link resolver
// ---------------------------------------------------------------------------------------------

fn gen_link_entry(r: &mut Rng) -> (Entry, *mut c::archive_entry) {
    let mut p = Pair::new();
    let mut log = Vec::new();
    // A handful of dev/ino values so collisions happen; random type and nlink.
    let ft = r.pick(&[
        AE_IFREG, AE_IFREG, AE_IFREG, AE_IFDIR, AE_IFLNK, AE_IFCHR, AE_IFIFO,
    ]);
    let nlink = r.pick(&[1u32, 2, 2, 3, 4]);
    let dev = r.below(3);
    let ino = r.below(5) as i64;
    let name = format!("f{}", r.below(40));
    let size = r.below(100) as i64;
    p.r.set_filetype(ft);
    p.r.set_perm(0o644);
    p.r.set_nlink(nlink);
    p.r.set_dev(dev);
    p.r.set_ino(ino);
    p.r.set_pathname(name.as_str());
    p.r.set_size(size);
    // SAFETY: valid entry.
    unsafe {
        c::archive_entry_set_filetype(p.c, ft);
        c::archive_entry_set_perm(p.c, 0o644);
        c::archive_entry_set_nlink(p.c, nlink);
        c::archive_entry_set_dev(p.c, dev as _);
        c::archive_entry_set_ino(p.c, ino);
        c::archive_entry_set_pathname(p.c, cs(name.as_bytes()).as_ptr());
        c::archive_entry_set_size(p.c, size);
    }
    log.push(String::new());
    let c = p.c;
    let rr = std::mem::take(&mut p.r);
    p.c = std::ptr::null_mut();
    drop(p);
    (rr, c)
}

#[test]
fn oracle_link_resolver() {
    init();
    let strategies = [
        0x30000 | 1, // ustar-ish tar
        0x10000 | 1, // cpio old
        0x10000 | 4, // cpio newc
        0x80000,     // mtree
        0x50000,     // zip
        0x40000,     // iso9660
        0x20000,     // shar
        0xE0000,     // 7zip
        0x70000,     // ar
        0xA0000,     // xar
        0x123456,    // unknown
    ];
    for fmt in strategies {
        for seed in 0..seeds() / 10 {
            let mut r = Rng::new(9_000_000 + seed);
            let mut lr = LinkResolver::new();
            lr.set_strategy(fmt);
            // SAFETY: C resolver created/freed here.
            let cl = unsafe { c::archive_entry_linkresolver_new() };
            unsafe { c::archive_entry_linkresolver_set_strategy(cl, fmt) };
            let mut log = vec![format!("linkresolver fmt={fmt:#x} seed={seed}")];
            let mut out_r: Vec<Option<Snap>> = Vec::new();
            let mut out_c: Vec<Option<Snap>> = Vec::new();
            let finish = |lr: &mut LinkResolver,
                          e: Option<(Entry, *mut c::archive_entry)>,
                          log: &mut Vec<String>,
                          out_r: &mut Vec<Option<Snap>>,
                          out_c: &mut Vec<Option<Snap>>| {
                let (mut re, mut rf): (Option<Entry>, Option<Entry>);
                let (mut ce, mut cf): (*mut c::archive_entry, *mut c::archive_entry);
                match e {
                    Some((x, y)) => {
                        re = Some(x);
                        ce = y;
                    }
                    None => {
                        re = None;
                        ce = std::ptr::null_mut();
                    }
                }
                rf = None;
                cf = std::ptr::null_mut();
                lr.linkify(&mut re, &mut rf);
                // SAFETY: resolver and entries valid; ownership of returned entries is ours.
                unsafe { c::archive_entry_linkify(cl, &mut ce, &mut cf) };
                for (a, b) in [(&mut re, ce), (&mut rf, cf)] {
                    match (a.as_mut(), b.is_null()) {
                        (None, true) => {
                            out_r.push(None);
                            out_c.push(None);
                        }
                        (Some(x), false) => {
                            out_r.push(Some(snap_r(x, 0)));
                            out_c.push(Some(snap_c(b, 0)));
                            // SAFETY: we own the returned entry.
                            unsafe { c::archive_entry_free(b) };
                        }
                        (x, y) => panic!(
                            "linkify presence mismatch: rust={} c={}\n{}",
                            x.is_some(),
                            !y,
                            tail(log)
                        ),
                    }
                }
            };
            for _ in 0..r.below(25) {
                let e = gen_link_entry(&mut r);
                log.push("linkify(entry)".into());
                finish(&mut lr, Some(e), &mut log, &mut out_r, &mut out_c);
                if r.chance(6) {
                    log.push("linkify(NULL)".into());
                    finish(&mut lr, None, &mut log, &mut out_r, &mut out_c);
                }
            }
            for _ in 0..30 {
                log.push("drain".into());
                finish(&mut lr, None, &mut log, &mut out_r, &mut out_c);
            }
            // partial links
            let mut n;
            loop {
                let (mut a, nn) = lr.partial_links();
                n = nn;
                let mut cn = 0u32;
                // SAFETY: valid resolver.
                let b = unsafe { c::archive_entry_partial_links(cl, &mut cn) };
                same!(&log, "partial_links count", n, cn);
                match (a.as_mut(), b.is_null()) {
                    (None, true) => break,
                    (Some(x), false) => {
                        out_r.push(Some(snap_r(x, 0)));
                        out_c.push(Some(snap_c(b, 0)));
                        // SAFETY: we own the returned entry.
                        unsafe { c::archive_entry_free(b) };
                    }
                    _ => panic!("partial_links presence mismatch\n{}", tail(&log)),
                }
            }
            for (i, (a, b)) in out_r.iter().zip(out_c.iter()).enumerate() {
                match (a, b) {
                    (Some(a), Some(b)) => compare_snaps(a, b, &log, &format!("linkify result {i}")),
                    (None, None) => {}
                    _ => panic!("presence mismatch at result {i}"),
                }
            }
            assert_eq!(out_r.len(), out_c.len());
            // SAFETY: free the C resolver once.
            unsafe { c::archive_entry_linkresolver_free(cl) };
        }
    }
}
