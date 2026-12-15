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
pub unsafe extern "C" fn archive_strncat(a: *mut CString_, p: *const c_void, n: usize) -> *mut CString_ {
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
        return archive_strcat(a, b".\0".as_ptr() as *const c_void);
    }
    while r.length > 1 && *r.s.add(r.length - 1) == b'/' as c_char {
        r.length -= 1;
    }
    *r.s.add(r.length) = 0;
    a
}

#[no_mangle]
pub unsafe extern "C" fn archive_string_sprintf(a: *mut CString_, fmt: *const c_char, mut args: ...) {
    let f = std::slice::from_raw_parts(fmt as *const u8, libc::strlen(fmt));
    let out = crate::varargs::format_va(f, &mut args);
    // C: the result replaces nothing, it is appended to the string.
    archive_strncat(a, out.as_ptr() as *const c_void, out.len());
    // `archive_strncat` stops at NUL; formatted text has none unless "%c" of 0.
    let _ = out;
}

// ---- stage 1: link-only placeholders (replaced by real ports below as they land) ----
macro_rules! todo_sym {
    ($($name:ident),* $(,)?) => {$(
        #[no_mangle]
        pub unsafe extern "C" fn $name() -> c_int {
            eprintln!(concat!("archive-capi: ", stringify!($name), " is not implemented yet"));
            std::process::abort()
        }
    )*};
}
todo_sym!(
    __archive_cmdline_allocate, __archive_cmdline_free, __archive_cmdline_parse,
    archive_mstring_clean, archive_mstring_copy, archive_mstring_copy_mbs,
    archive_mstring_copy_mbs_len_l, archive_mstring_copy_utf8, archive_mstring_copy_wcs,
    archive_mstring_get_mbs, archive_mstring_get_mbs_l, archive_mstring_get_utf8,
    archive_mstring_get_wcs, archive_mstring_update_utf8,
    __archive_pathmatch, __archive_pathmatch_w,
    __archive_read_ahead, __archive_read_next_passphrase, __archive_read_reset_passphrase,
    __archive_write_get_passphrase,
    archive_string_conversion_charset_name, archive_string_conversion_from_charset,
    archive_string_conversion_set_opt, archive_string_conversion_to_charset,
    archive_strncpy_l,
);
#[no_mangle]
pub static __archive_digest: [usize; 18] = [0; 18];
