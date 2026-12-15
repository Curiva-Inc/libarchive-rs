//! Private libarchive symbols that the upstream C test runner links against (feature
//! `test-internals`; not part of the public ABI): `archive_string`, `archive_mstring`,
//! string conversions, `__archive_pathmatch`, `__archive_cmdline_*`, `__archive_digest` and the
//! passphrase / read-ahead helpers.
//!
//! The structs mirror the C layouts because the tests read their fields directly.

use std::os::raw::{c_char, c_int, c_void};
use std::ptr::null_mut;

/// `struct archive_string`.
#[repr(C)]
pub struct CString_ {
    pub s: *mut c_char,
    pub length: usize,
    pub buffer_length: usize,
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_free(a: *mut CString_) {
    let a = &mut *a;
    a.length = 0;
    a.buffer_length = 0;
    libc::free(a.s as *mut c_void);
    a.s = null_mut();
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_ensure(a: *mut CString_, s: usize) -> *mut CString_ {
    let r = &mut *a;
    if !r.s.is_null() && s <= r.buffer_length {
        return a;
    }
    let mut new_length;
    if r.buffer_length < 32 {
        new_length = 32;
    } else if r.buffer_length < 8192 {
        new_length = r.buffer_length + r.buffer_length;
    } else {
        new_length = r.buffer_length + r.buffer_length / 4;
        if new_length < r.buffer_length {
            archive_string_free(a);
            return null_mut();
        }
    }
    if new_length < s {
        new_length = s;
    }
    let p = libc::realloc(r.s as *mut c_void, new_length) as *mut c_char;
    if p.is_null() {
        archive_string_free(a);
        return null_mut();
    }
    r.s = p;
    r.buffer_length = new_length;
    a
}

#[no_mangle]
pub unsafe extern "C" fn archive_strncat(
    a: *mut CString_,
    p: *const c_void,
    n: usize,
) -> *mut CString_ {
    let src = p as *const u8;
    let mut len = 0usize;
    while len < n && *src.add(len) != 0 {
        len += 1;
    }
    let cur = (*a).length;
    if archive_string_ensure(a, cur + len + 1).is_null() {
        return null_mut();
    }
    let r = &mut *a;
    if len > 0 {
        std::ptr::copy_nonoverlapping(src, (r.s as *mut u8).add(r.length), len);
    }
    r.length += len;
    *r.s.add(r.length) = 0;
    a
}

#[no_mangle]
pub unsafe extern "C" fn archive_strcat(a: *mut CString_, p: *const c_void) -> *mut CString_ {
    archive_strncat(a, p, usize::MAX >> 1)
}

#[no_mangle]
pub unsafe extern "C" fn archive_strappend_char(a: *mut CString_, c: c_char) -> *mut CString_ {
    if archive_string_ensure(a, (*a).length + 2).is_null() {
        // C: __archive_errx(1, "Out of memory")
        std::process::abort();
    }
    let r = &mut *a;
    *r.s.add(r.length) = c;
    r.length += 1;
    *r.s.add(r.length) = 0;
    a
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_concat(dest: *mut CString_, src: *mut CString_) {
    let (p, n) = ((*src).s, (*src).length);
    if archive_string_ensure(dest, (*dest).length + n + 1).is_null() {
        std::process::abort();
    }
    let d = &mut *dest;
    if n > 0 {
        std::ptr::copy(p as *const u8, (d.s as *mut u8).add(d.length), n);
    }
    d.length += n;
    *d.s.add(d.length) = 0;
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_dirname(a: *mut CString_) -> *mut CString_ {
    let r = &mut *a;
    while r.length > 1 && *r.s.add(r.length - 1) == b'/' as c_char {
        r.length -= 1;
    }
    while r.length > 0 && *r.s.add(r.length - 1) != b'/' as c_char {
        r.length -= 1;
    }
    if r.length == 0 {
        return archive_strcat(a, c".".as_ptr() as *const c_void);
    }
    while r.length > 1 && *r.s.add(r.length - 1) == b'/' as c_char {
        r.length -= 1;
    }
    *r.s.add(r.length) = 0;
    a
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_sprintf(
    a: *mut CString_,
    fmt: *const c_char,
    mut args: ...
) {
    // C: `archive_string_ensure(as, 64)` first (absolute size), NULL format empties the string.
    if archive_string_ensure(a, 64).is_null() {
        return;
    }
    if fmt.is_null() {
        *(*a).s = 0;
        return;
    }
    let f = std::slice::from_raw_parts(fmt as *const u8, libc::strlen(fmt));
    let out = crate::varargs::format_va(f, &mut args);
    // The result is appended to the string.
    archive_strncat(a, out.as_ptr() as *const c_void, out.len());
}

use std::collections::HashMap;
use std::sync::Mutex;

use archive::string::sconv::StringConv;
use archive::string::{ArchiveMString, ArchiveString};
use rs_digest::Digest;

use crate::handle::{with_read, with_write, Handle};
use crate::strings::{cstr, fill_buf, intern, wchar_t, wstr};

// ---- archive_strncpy_l ----

#[no_mangle]
pub unsafe extern "C" fn archive_strncpy_l(
    a: *mut CString_,
    p: *const c_void,
    n: usize,
    sc: *mut StringConv,
) -> c_int {
    let src: &[u8] = if p.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(
            p as *const u8,
            if n == usize::MAX {
                libc::strlen(p as *const c_char)
            } else {
                n
            },
        )
    };
    let mut out = ArchiveString::new();
    let r = out.strncpy_l(src, src.len(), sc.as_ref());
    let bytes = out.as_bytes();
    (*a).length = 0;
    if archive_string_ensure(a, bytes.len() + 1).is_null() {
        return -1;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), (*a).s as *mut u8, bytes.len());
    (*a).length = bytes.len();
    *(*a).s.add(bytes.len()) = 0;
    r
}

// ---- string conversions ----

static SCONVS: Mutex<Option<HashMap<(usize, String, bool, bool), usize>>> = Mutex::new(None);

unsafe fn sconv(a: *mut Handle, charset: *const c_char, best: c_int, to: bool) -> *mut StringConv {
    let name = String::from_utf8_lossy(cstr(charset).unwrap_or(b"")).into_owned();
    let key = (a as usize, name.clone(), to, best != 0);
    let mut g = SCONVS.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if let Some(&p) = m.get(&key) {
        return p as *mut StringConv;
    }
    let r = if to {
        StringConv::to_charset(&name, best != 0)
    } else {
        StringConv::from_charset(&name, best != 0)
    };
    match r {
        Ok(sc) => {
            let p = Box::into_raw(Box::new(sc));
            m.insert(key, p as usize);
            p
        }
        Err(e) => {
            if let Some(ar) = crate::handle::archive_of(a) {
                ar.set_error(e.errno, e.message);
            }
            null_mut()
        }
    }
}
#[no_mangle]
pub unsafe extern "C" fn archive_string_conversion_to_charset(
    a: *mut Handle,
    c: *const c_char,
    best: c_int,
) -> *mut StringConv {
    sconv(a, c, best, true)
}
#[no_mangle]
pub unsafe extern "C" fn archive_string_conversion_from_charset(
    a: *mut Handle,
    c: *const c_char,
    best: c_int,
) -> *mut StringConv {
    sconv(a, c, best, false)
}
#[no_mangle]
pub unsafe extern "C" fn archive_string_conversion_charset_name(
    sc: *mut StringConv,
) -> *const c_char {
    match sc.as_ref() {
        Some(s) => intern(s.charset_name()),
        None => std::ptr::null(),
    }
}
#[no_mangle]
pub unsafe extern "C" fn archive_string_conversion_set_opt(sc: *mut StringConv, opt: c_int) {
    if let Some(s) = sc.as_mut() {
        s.set_opt(opt);
    }
}

// ---- archive_mstring ----

/// `struct archive_mstring` (104 bytes in C): zeroed = empty; the first word owns a Rust value.
#[repr(C)]
pub struct CMString {
    inner: *mut ArchiveMString,
    conv: *mut Vec<u8>,
    _pad: [usize; 11],
}
unsafe fn ms<'a>(p: *mut CMString) -> &'a mut ArchiveMString {
    if (*p).inner.is_null() {
        (*p).inner = Box::into_raw(Box::new(ArchiveMString::new()));
    }
    &mut *(*p).inner
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_clean(p: *mut CMString) {
    if !(*p).inner.is_null() {
        drop(Box::from_raw((*p).inner));
        (*p).inner = null_mut();
    }
    if !(*p).conv.is_null() {
        drop(Box::from_raw((*p).conv));
        (*p).conv = null_mut();
    }
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy(d: *mut CMString, s: *mut CMString) {
    let src = ms(s).clone();
    ms(d).copy_from(&src);
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_mbs(p: *mut CMString, s: *const c_char) -> c_int {
    ms(p).copy_mbs(cstr(s))
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_mbs_len(
    p: *mut CMString,
    s: *const c_char,
    n: usize,
) -> c_int {
    ms(p).copy_mbs_len(cstr_n(s), n)
}
unsafe fn cstr_n<'a>(s: *const c_char) -> Option<&'a [u8]> {
    cstr(s)
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_mbs_len_l(
    p: *mut CMString,
    s: *const c_char,
    n: usize,
    sc: *mut StringConv,
) -> c_int {
    let src: Option<&[u8]> = if s.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(s as *const u8, n))
    };
    ms(p).copy_mbs_len_l(src, n, sc.as_ref())
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_utf8(p: *mut CMString, s: *const c_char) -> c_int {
    ms(p).copy_utf8(cstr(s))
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_wcs(p: *mut CMString, s: *const wchar_t) -> c_int {
    ms(p).copy_wcs(wstr(s))
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_copy_wcs_len(
    p: *mut CMString,
    s: *const wchar_t,
    n: usize,
) -> c_int {
    let w: Option<&[u32]> = if s.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(s as *const u32, n))
    };
    ms(p).copy_wcs_len(w, n)
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_get_mbs(
    _a: *mut Handle,
    p: *mut CMString,
    out: *mut *const c_char,
) -> c_int {
    let (r, s) = ms(p).get_mbs();
    *out = crate::strings::cptr(s);
    r
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_get_utf8(
    _a: *mut Handle,
    p: *mut CMString,
    out: *mut *const c_char,
) -> c_int {
    let (r, s) = ms(p).get_utf8();
    *out = crate::strings::cptr(s);
    r
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_get_wcs(
    _a: *mut Handle,
    p: *mut CMString,
    out: *mut *const wchar_t,
) -> c_int {
    let (r, s) = ms(p).get_wcs();
    *out = crate::strings::wptr(s);
    r
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_get_mbs_l(
    _a: *mut Handle,
    p: *mut CMString,
    out: *mut *const c_char,
    len: *mut usize,
    sc: *mut StringConv,
) -> c_int {
    let (r, s) = ms(p).get_mbs_l(sc.as_ref());
    match s {
        Some(c) => {
            if !len.is_null() {
                *len = c.len();
            }
            match c {
                // Borrowed: the mstring's own NUL-terminated MBS.
                std::borrow::Cow::Borrowed(b) => *out = b.as_ptr() as *const c_char,
                // Converted: kept in a buffer owned by the mstring.
                std::borrow::Cow::Owned(v) => {
                    if (*p).conv.is_null() {
                        (*p).conv = Box::into_raw(Box::new(Vec::new()));
                    }
                    *out = fill_buf(&mut *(*p).conv, &v);
                }
            }
        }
        None => {
            if !len.is_null() {
                *len = 0;
            }
            *out = std::ptr::null();
        }
    }
    r
}
#[no_mangle]
pub unsafe extern "C" fn archive_mstring_update_utf8(
    _a: *mut Handle,
    p: *mut CMString,
    s: *const c_char,
) -> c_int {
    ms(p).update_utf8(cstr(s))
}

// ---- pathmatch ----

#[no_mangle]
pub unsafe extern "C" fn __archive_pathmatch(
    p: *const c_char,
    s: *const c_char,
    flags: c_int,
) -> c_int {
    archive::pathmatch::archive_pathmatch_opt(cstr(p), cstr(s), flags) as c_int
}
#[no_mangle]
pub unsafe extern "C" fn __archive_pathmatch_w(
    p: *const wchar_t,
    s: *const wchar_t,
    flags: c_int,
) -> c_int {
    let (p, s) = (wstr(p).unwrap_or(&[]), wstr(s).unwrap_or(&[]));
    // SAFETY: u32 and i32 have the same layout.
    let (p, s) = (
        std::slice::from_raw_parts(p.as_ptr() as *const i32, p.len()),
        std::slice::from_raw_parts(s.as_ptr() as *const i32, s.len()),
    );
    archive::pathmatch::archive_pathmatch_w(p, s, flags) as c_int
}

// ---- cmdline ----

/// `struct archive_cmdline`.
#[repr(C)]
pub struct CCmdline {
    path: *mut c_char,
    argv: *mut *mut c_char,
    argc: c_int,
}
unsafe fn dup_bytes(b: &[u8]) -> *mut c_char {
    let p = libc::malloc(b.len() + 1) as *mut u8;
    std::ptr::copy_nonoverlapping(b.as_ptr(), p, b.len());
    *p.add(b.len()) = 0;
    p as *mut c_char
}
#[no_mangle]
pub unsafe extern "C" fn __archive_cmdline_allocate() -> *mut CCmdline {
    libc::calloc(1, std::mem::size_of::<CCmdline>()) as *mut CCmdline
}
#[no_mangle]
pub unsafe extern "C" fn __archive_cmdline_parse(d: *mut CCmdline, cmd: *const c_char) -> c_int {
    let mut c = archive::cmdline::ArchiveCmdline::new();
    let r = c.parse(cstr(cmd).unwrap_or(b""));
    // Whatever was parsed before an error stays in the structure (C builds it incrementally).
    if let Some(p) = &c.path {
        (*d).path = dup_bytes(p);
    }
    let n = c.argv.len();
    (*d).argv = libc::calloc(n + 1, std::mem::size_of::<*mut c_char>()) as *mut *mut c_char;
    for (i, a) in c.argv.iter().enumerate() {
        *(*d).argv.add(i) = dup_bytes(a);
    }
    (*d).argc = n as c_int;
    match r {
        Ok(()) => 0,
        Err(e) => e,
    }
}
#[no_mangle]
pub unsafe extern "C" fn __archive_cmdline_free(d: *mut CCmdline) -> c_int {
    if d.is_null() {
        return 0;
    }
    libc::free((*d).path as *mut c_void);
    if !(*d).argv.is_null() {
        for i in 0..(*d).argc as usize {
            libc::free(*(*d).argv.add(i) as *mut c_void);
        }
        libc::free((*d).argv as *mut c_void);
    }
    libc::free(d as *mut c_void);
    0
}

// ---- digests ----

unsafe extern "C" fn d_init<D: Digest>(ctx: *mut *mut c_void) -> c_int {
    *ctx = Box::into_raw(Box::new(D::new())) as *mut c_void;
    0
}
unsafe extern "C" fn d_update<D: Digest>(
    ctx: *mut *mut c_void,
    buf: *const c_void,
    n: usize,
) -> c_int {
    if n > 0 {
        (*(*ctx as *mut D)).update(std::slice::from_raw_parts(buf as *const u8, n));
    }
    0
}
unsafe extern "C" fn d_final<D: Digest>(ctx: *mut *mut c_void, out: *mut c_void) -> c_int {
    let mut d = Box::from_raw(*ctx as *mut D);
    let o = d.finalize();
    let b = o.as_ref();
    std::ptr::copy_nonoverlapping(b.as_ptr(), out as *mut u8, b.len());
    *ctx = null_mut();
    0
}
type Init = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
type Upd = unsafe extern "C" fn(*mut *mut c_void, *const c_void, usize) -> c_int;
type Fin = unsafe extern "C" fn(*mut *mut c_void, *mut c_void) -> c_int;
/// `struct archive_digest` (md5, rmd160, sha1, sha256, sha384, sha512 x init/update/final).
#[repr(C)]
pub struct DigestTable([(Init, Upd, Fin); 6]);
unsafe impl Sync for DigestTable {}
macro_rules! dg {
    ($t:ty) => {
        (
            d_init::<$t> as Init,
            d_update::<$t> as Upd,
            d_final::<$t> as Fin,
        )
    };
}
#[no_mangle]
pub static __archive_digest: DigestTable = DigestTable([
    dg!(rs_digest::Md5),
    dg!(rs_digest::Rmd160),
    dg!(rs_digest::Sha1),
    dg!(rs_digest::Sha256),
    dg!(rs_digest::Sha384),
    dg!(rs_digest::Sha512),
]);

// ---- read / write private helpers ----

#[no_mangle]
pub unsafe extern "C" fn __archive_read_ahead(
    a: *mut Handle,
    min: usize,
    avail: *mut isize,
) -> *const c_void {
    with_read(a, "__archive_read_ahead", std::ptr::null(), |ar| {
        let r = ar.read_ahead(min);
        if !avail.is_null() {
            *avail = r.avail;
        }
        match r.data {
            Some(d) => d.as_ptr() as *const c_void,
            None => std::ptr::null(),
        }
    })
}
#[no_mangle]
pub unsafe extern "C" fn __archive_read_reset_passphrase(a: *mut Handle) {
    with_read(a, "__archive_read_reset_passphrase", (), |ar| {
        ar.reset_passphrase()
    })
}
#[no_mangle]
pub unsafe extern "C" fn __archive_read_next_passphrase(a: *mut Handle) -> *const c_char {
    let p = with_read(a, "__archive_read_next_passphrase", None, |ar| {
        ar.next_passphrase()
    });
    match p {
        Some(p) => fill_buf(&mut (*a).bufs.scratch, p.as_bytes()),
        None => std::ptr::null(),
    }
}
#[no_mangle]
pub unsafe extern "C" fn __archive_write_get_passphrase(a: *mut Handle) -> *const c_char {
    let p = with_write(a, "__archive_write_get_passphrase", None, |ar| {
        ar.get_passphrase()
    });
    match p {
        Some(p) => fill_buf(&mut (*a).bufs.scratch, p.as_bytes()),
        None => std::ptr::null(),
    }
}
