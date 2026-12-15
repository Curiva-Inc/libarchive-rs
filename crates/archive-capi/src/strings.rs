//! C string helpers: borrowing `const char *` / `const wchar_t *` as Rust slices and handing
//! NUL-terminated storage back to C.

use std::borrow::Cow;
use std::collections::HashSet;
use std::os::raw::c_char;
use std::sync::Mutex;

/// `wchar_t` on LP64 Linux.
pub type wchar_t = i32;

/// Length of the C string at `p` (`strlen`).
pub unsafe fn c_strlen(p: *const c_char) -> usize {
    // SAFETY: caller guarantees `p` is NUL-terminated.
    libc::strlen(p)
}

/// `const char *` -> bytes without the NUL; `NULL` -> `None`.
pub unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` is a NUL-terminated string valid for the duration of the call.
        Some(std::slice::from_raw_parts(p as *const u8, c_strlen(p)))
    }
}

/// `const char *` as text (invalid UTF-8 becomes U+FFFD); `NULL` -> `None`.
pub unsafe fn cstring<'a>(p: *const c_char) -> Option<Cow<'a, str>> {
    cstr(p).map(String::from_utf8_lossy)
}

/// `const wchar_t *` -> code units without the NUL; `NULL` -> `None`.
pub unsafe fn wstr<'a>(p: *const wchar_t) -> Option<&'a [u32]> {
    if p.is_null() {
        return None;
    }
    let mut n = 0usize;
    // SAFETY: `p` is a NUL-terminated wide string.
    while *p.add(n) != 0 {
        n += 1;
    }
    Some(std::slice::from_raw_parts(p as *const u32, n))
}

/// A wide string as UTF-8 text (invalid code points become U+FFFD).
pub unsafe fn wstring(p: *const wchar_t) -> Option<String> {
    wstr(p).map(|w| {
        w.iter()
            .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
            .collect()
    })
}

/// Pointer to a slice that is known to be followed by a NUL (the strings of `Entry` are kept
/// NUL-terminated); `None` -> `NULL`.
pub fn cptr(s: Option<&[u8]>) -> *const c_char {
    match s {
        Some(s) => s.as_ptr() as *const c_char,
        None => std::ptr::null(),
    }
}

/// Wide variant of [`cptr`].
pub fn wptr(s: Option<&[u32]>) -> *const wchar_t {
    match s {
        Some(s) => s.as_ptr() as *const wchar_t,
        None => std::ptr::null(),
    }
}

static INTERNED: Mutex<Option<HashSet<&'static [u8]>>> = Mutex::new(None);

/// A process-lifetime, NUL-terminated copy of `s` (for the small closed set of format / filter /
/// version names that C returns as `const char *`).
pub fn intern(s: &str) -> *const c_char {
    let mut g = INTERNED.lock().unwrap_or_else(|e| e.into_inner());
    let set = g.get_or_insert_with(HashSet::new);
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    if let Some(&x) = set.get(&v[..]) {
        return x.as_ptr() as *const c_char;
    }
    let leaked: &'static [u8] = Box::leak(v.into_boxed_slice());
    set.insert(leaked);
    leaked.as_ptr() as *const c_char
}

/// Replace the content of `buf` with `s` + NUL and return the pointer (valid until the next
/// call that reuses `buf`).
pub fn fill_buf(buf: &mut Vec<u8>, s: &[u8]) -> *const c_char {
    buf.clear();
    buf.extend_from_slice(s);
    buf.push(0);
    buf.as_ptr() as *const c_char
}
