//! `archive_entry.h`: every `archive_entry_*` function over `archive::entry::Entry`.
//!
//! `struct archive_entry *` is a `*mut Entry`. The string getters hand out pointers into the
//! entry's own (NUL-terminated) string storage, valid until the entry is modified, as in C.
//! Results that have no NUL-terminated home inside the `Entry` (`archive_entry_strmode`, the
//! xattr and ACL names, `archive_entry_stat`) live in a per-entry side table that is dropped by
//! `archive_entry_free`.

use std::collections::HashMap;
use std::os::raw::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use archive::entry::acl::ArchiveAcl;
use archive::entry::{Entry, LinkResolver, Stat};
use archive::error::*;

use crate::strings::{cptr, cstr, wchar_t, wptr, wstr};

// ---------------------------------------------------------------------------------------------
// Per-entry side storage
// ---------------------------------------------------------------------------------------------

struct Aux {
    stat: Box<libc::stat>,
    strmode: [u8; 12],
    /// NUL-terminated copies of names handed out (deduplicated, never moved).
    names: Vec<Box<[u8]>>,
    wnames: Vec<Box<[u32]>>,
}

static AUX: Mutex<Option<HashMap<usize, Aux>>> = Mutex::new(None);

fn with_aux<R>(e: *const Entry, f: impl FnOnce(&mut Aux) -> R) -> R {
    let mut g = AUX.lock().unwrap_or_else(|x| x.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    let aux = map.entry(e as usize).or_insert_with(|| Aux {
        // SAFETY: `libc::stat` is plain old data; all-zero is a valid value.
        stat: Box::new(unsafe { std::mem::zeroed() }),
        strmode: [0; 12],
        names: Vec::new(),
        wnames: Vec::new(),
    });
    f(aux)
}

fn drop_aux(e: *const Entry) {
    let mut g = AUX.lock().unwrap_or_else(|x| x.into_inner());
    if let Some(m) = g.as_mut() {
        m.remove(&(e as usize));
    }
}

/// A NUL-terminated copy of `s`, owned by the entry's side table.
fn nul_copy(e: *const Entry, s: &[u8]) -> *const c_char {
    with_aux(e, |aux| {
        if let Some(b) = aux
            .names
            .iter()
            .find(|b| b.len() == s.len() + 1 && &b[..s.len()] == s)
        {
            return b.as_ptr() as *const c_char;
        }
        let mut v = s.to_vec();
        v.push(0);
        let b = v.into_boxed_slice();
        let p = b.as_ptr() as *const c_char;
        aux.names.push(b);
        p
    })
}

/// Wide variant of [`nul_copy`].
fn wnul_copy(e: *const Entry, s: &[u32]) -> *const wchar_t {
    with_aux(e, |aux| {
        if let Some(b) = aux
            .wnames
            .iter()
            .find(|b| b.len() == s.len() + 1 && &b[..s.len()] == s)
        {
            return b.as_ptr() as *const wchar_t;
        }
        let mut v = s.to_vec();
        v.push(0);
        let b = v.into_boxed_slice();
        let p = b.as_ptr() as *const wchar_t;
        aux.wnames.push(b);
        p
    })
}

// ---------------------------------------------------------------------------------------------
// Lifetime
// ---------------------------------------------------------------------------------------------

capi! { fn archive_entry_new() -> *mut Entry, null_mut() => { Box::into_raw(Box::new(Entry::new())) } }
capi! { fn archive_entry_new2(_a: *mut crate::Handle) -> *mut Entry, null_mut() => { Box::into_raw(Box::new(Entry::new())) } }
pub(crate) unsafe fn free_entry(e: *mut Entry) {
    if !e.is_null() {
        drop_aux(e);
        drop(Box::from_raw(e));
    }
}
capi! { fn archive_entry_free(e: *mut Entry) {
    free_entry(e);
} }
capi! { fn archive_entry_clear(e: *mut Entry) -> *mut Entry, null_mut() => {
    if let Some(x) = e.as_mut() { x.clear(); }
    e
} }
capi! { fn archive_entry_clone(e: *mut Entry) -> *mut Entry, null_mut() => {
    match e.as_ref() {
        Some(x) => Box::into_raw(Box::new(x.clone())),
        None => null_mut(),
    }
} }

// ---------------------------------------------------------------------------------------------
// Mechanical getters / setters
// ---------------------------------------------------------------------------------------------

/// `int`/integer getters: `name => method : type`.
macro_rules! get_int {
    ($($name:ident => $m:ident : $ret:ty),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry) -> $ret, 0 as $ret => {
            e.as_mut().map_or(0 as $ret, |e| e.$m() as $ret)
        } }
    )*};
}
/// `AE_SET_*` flag getters: C returns `ae_set & MASK`, i.e. the flag's own bit value.
macro_rules! get_bit {
    ($($name:ident => $m:ident : $mask:expr),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry) -> c_int, 0 => {
            if e.as_mut().is_some_and(|e| e.$m()) { $mask } else { 0 }
        } }
    )*};
}
get_bit! {
    archive_entry_atime_is_set => atime_is_set: 4,
    archive_entry_ctime_is_set => ctime_is_set: 8,
    archive_entry_mtime_is_set => mtime_is_set: 16,
    archive_entry_birthtime_is_set => birthtime_is_set: 32,
    archive_entry_size_is_set => size_is_set: 64,
    archive_entry_ino_is_set => ino_is_set: 128,
    archive_entry_dev_is_set => dev_is_set: 256,
    archive_entry_perm_is_set => perm_is_set: 512,
    archive_entry_filetype_is_set => filetype_is_set: 1024,
    archive_entry_uid_is_set => uid_is_set: 2048,
    archive_entry_gid_is_set => gid_is_set: 4096,
    archive_entry_rdev_is_set => rdev_is_set: 8192,
}
get_int! {
    archive_entry_atime => atime: i64,
    archive_entry_atime_nsec => atime_nsec: c_long,
    archive_entry_birthtime => birthtime: i64,
    archive_entry_birthtime_nsec => birthtime_nsec: c_long,
    archive_entry_ctime => ctime: i64,
    archive_entry_ctime_nsec => ctime_nsec: c_long,
    archive_entry_mtime => mtime: i64,
    archive_entry_mtime_nsec => mtime_nsec: c_long,
    archive_entry_dev => dev: u64,
    archive_entry_devmajor => devmajor: u64,
    archive_entry_devminor => devminor: u64,
    archive_entry_rdev => rdev: u64,
    archive_entry_rdevmajor => rdevmajor: u64,
    archive_entry_rdevminor => rdevminor: u64,
    archive_entry_filetype => filetype: u32,
    archive_entry_gid => gid: i64,
    archive_entry_uid => uid: i64,
    archive_entry_hardlink_is_set => hardlink_is_set: c_int,
    archive_entry_ino => ino: i64,
    archive_entry_ino64 => ino64: i64,
    archive_entry_mode => mode: u32,
    archive_entry_nlink => nlink: c_uint,
    archive_entry_perm => perm: u32,
    archive_entry_size => size: i64,
    archive_entry_symlink_type => symlink_type: c_int,
    archive_entry_is_data_encrypted => is_data_encrypted: c_int,
    archive_entry_is_metadata_encrypted => is_metadata_encrypted: c_int,
    archive_entry_is_encrypted => is_encrypted: c_int,
    archive_entry_xattr_count => xattr_count: c_int,
    archive_entry_xattr_reset => xattr_reset: c_int,
    archive_entry_sparse_count => sparse_count: c_int,
    archive_entry_sparse_reset => sparse_reset: c_int,
    archive_entry_acl_types => acl_types: c_int,
}

/// `void` setters / unsetters with one scalar argument.
macro_rules! set1 {
    ($($name:ident => $m:ident ( $ty:ty )),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry, v: $ty) {
            if let Some(e) = e.as_mut() { e.$m(v as _); }
        } }
    )*};
}
set1! {
    archive_entry_set_dev => set_dev(u64),
    archive_entry_set_devmajor => set_devmajor(u64),
    archive_entry_set_devminor => set_devminor(u64),
    archive_entry_set_rdev => set_rdev(u64),
    archive_entry_set_rdevmajor => set_rdevmajor(u64),
    archive_entry_set_rdevminor => set_rdevminor(u64),
    archive_entry_set_filetype => set_filetype(c_uint),
    archive_entry_set_gid => set_gid(i64),
    archive_entry_set_uid => set_uid(i64),
    archive_entry_set_ino => set_ino(i64),
    archive_entry_set_ino64 => set_ino64(i64),
    archive_entry_set_mode => set_mode(u32),
    archive_entry_set_nlink => set_nlink(c_uint),
    archive_entry_set_perm => set_perm(u32),
    archive_entry_set_size => set_size(i64),
    archive_entry_set_symlink_type => set_symlink_type(c_int),
}
capi! { fn archive_entry_set_is_data_encrypted(e: *mut Entry, v: c_char) {
    if let Some(e) = e.as_mut() { e.set_is_data_encrypted(v != 0); }
} }
capi! { fn archive_entry_set_is_metadata_encrypted(e: *mut Entry, v: c_char) {
    if let Some(e) = e.as_mut() { e.set_is_metadata_encrypted(v != 0); }
} }

macro_rules! set_time {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry, t: i64, ns: c_long) {
            if let Some(e) = e.as_mut() { e.$m(t, ns as i64); }
        } }
    )*};
}
set_time! {
    archive_entry_set_atime => set_atime,
    archive_entry_set_birthtime => set_birthtime,
    archive_entry_set_ctime => set_ctime,
    archive_entry_set_mtime => set_mtime,
}

macro_rules! unset0 {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry) { if let Some(e) = e.as_mut() { e.$m(); } } }
    )*};
}
unset0! {
    archive_entry_unset_atime => unset_atime,
    archive_entry_unset_birthtime => unset_birthtime,
    archive_entry_unset_ctime => unset_ctime,
    archive_entry_unset_mtime => unset_mtime,
    archive_entry_unset_size => unset_size,
    archive_entry_set_link_to_hardlink => set_link_to_hardlink,
    archive_entry_set_link_to_symlink => set_link_to_symlink,
    archive_entry_acl_clear => acl_clear,
    archive_entry_xattr_clear => xattr_clear,
    archive_entry_sparse_clear => sparse_clear,
}

/// `const char *` getters straight out of the entry's NUL-terminated storage.
macro_rules! get_str {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry) -> *const c_char, null() => {
            e.as_ref().map_or(null(), |e| cptr(e.$m()))
        } }
    )*};
}
get_str! {
    archive_entry_gname => gname,
    archive_entry_gname_utf8 => gname_utf8,
    archive_entry_hardlink => hardlink,
    archive_entry_hardlink_utf8 => hardlink_utf8,
    archive_entry_pathname => pathname,
    archive_entry_pathname_utf8 => pathname_utf8,
    archive_entry_sourcepath => sourcepath,
    archive_entry_symlink => symlink,
    archive_entry_symlink_utf8 => symlink_utf8,
    archive_entry_uname => uname,
    archive_entry_uname_utf8 => uname_utf8,
}

macro_rules! get_wstr {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry) -> *const wchar_t, null() => {
            e.as_ref().map_or(null(), |e| wptr(e.$m()))
        } }
    )*};
}
get_wstr! {
    archive_entry_gname_w => gname_w,
    archive_entry_hardlink_w => hardlink_w,
    archive_entry_pathname_w => pathname_w,
    archive_entry_sourcepath_w => sourcepath_w,
    archive_entry_symlink_w => symlink_w,
    archive_entry_uname_w => uname_w,
}

/// `void f(entry, const char *)` setters.
macro_rules! set_str {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry, s: *const c_char) {
            if let Some(e) = e.as_mut() { e.$m(cstr(s)); }
        } }
    )*};
}
set_str! {
    archive_entry_set_gname => set_gname,
    archive_entry_set_gname_utf8 => set_gname_utf8,
    archive_entry_copy_gname => copy_gname,
    archive_entry_set_hardlink => set_hardlink,
    archive_entry_set_hardlink_utf8 => set_hardlink_utf8,
    archive_entry_copy_hardlink => copy_hardlink,
    archive_entry_set_link => set_link,
    archive_entry_set_link_utf8 => set_link_utf8,
    archive_entry_copy_link => copy_link,
    archive_entry_set_pathname => set_pathname,
    archive_entry_set_pathname_utf8 => set_pathname_utf8,
    archive_entry_copy_pathname => copy_pathname,
    archive_entry_copy_sourcepath => copy_sourcepath,
    archive_entry_set_symlink => set_symlink,
    archive_entry_set_symlink_utf8 => set_symlink_utf8,
    archive_entry_copy_symlink => copy_symlink,
    archive_entry_set_uname => set_uname,
    archive_entry_set_uname_utf8 => set_uname_utf8,
    archive_entry_copy_uname => copy_uname,
}

macro_rules! set_wstr {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry, s: *const wchar_t) {
            if let Some(e) = e.as_mut() { e.$m(wstr(s)); }
        } }
    )*};
}
set_wstr! {
    archive_entry_copy_gname_w => copy_gname_w,
    archive_entry_copy_hardlink_w => copy_hardlink_w,
    archive_entry_copy_link_w => copy_link_w,
    archive_entry_copy_pathname_w => copy_pathname_w,
    archive_entry_copy_sourcepath_w => copy_sourcepath_w,
    archive_entry_copy_symlink_w => copy_symlink_w,
    archive_entry_copy_uname_w => copy_uname_w,
}

macro_rules! update_str {
    ($($name:ident => $m:ident),* $(,)?) => {$(
        capi! { fn $name(e: *mut Entry, s: *const c_char) -> c_int, 0 => {
            e.as_mut().map_or(0, |e| e.$m(cstr(s)))
        } }
    )*};
}
update_str! {
    archive_entry_update_gname_utf8 => update_gname_utf8,
    archive_entry_update_hardlink_utf8 => update_hardlink_utf8,
    archive_entry_update_link_utf8 => update_link_utf8,
    archive_entry_update_pathname_utf8 => update_pathname_utf8,
    archive_entry_update_symlink_utf8 => update_symlink_utf8,
    archive_entry_update_uname_utf8 => update_uname_utf8,
}

// ---------------------------------------------------------------------------------------------
// Special cases
// ---------------------------------------------------------------------------------------------

capi! { fn archive_entry_fflags(e: *mut Entry, set: *mut c_ulong, clear: *mut c_ulong) {
    if let Some(e) = e.as_ref() {
        let (s, c) = e.fflags();
        if !set.is_null() { *set = s as c_ulong; }
        if !clear.is_null() { *clear = c as c_ulong; }
    }
} }
capi! { fn archive_entry_set_fflags(e: *mut Entry, set: c_ulong, clear: c_ulong) {
    if let Some(e) = e.as_mut() { e.set_fflags(set as u64, clear as u64); }
} }
capi! { fn archive_entry_fflags_text(e: *mut Entry) -> *const c_char, null() => {
    e.as_mut().map_or(null(), |e| cptr(e.fflags_text()))
} }
capi! { fn archive_entry_copy_fflags_text(e: *mut Entry, flags: *const c_char) -> *const c_char, null() => {
    match (e.as_mut(), cstr(flags)) {
        (Some(e), Some(f)) => match e.copy_fflags_text(f) {
            Some(off) => flags.add(off),
            None => null(),
        },
        _ => null(),
    }
} }
capi! { fn archive_entry_copy_fflags_text_len(e: *mut Entry, flags: *const c_char, len: usize) -> *const c_char, null() => {
    if flags.is_null() { return null(); }
    match e.as_mut() {
        Some(e) => {
            let s = std::slice::from_raw_parts(flags as *const u8, len);
            match e.copy_fflags_text_len(s, len) {
                Some(off) => flags.add(off),
                None => null(),
            }
        }
        None => null(),
    }
} }
capi! { fn archive_entry_copy_fflags_text_w(e: *mut Entry, flags: *const wchar_t) -> *const wchar_t, null() => {
    match (e.as_mut(), wstr(flags)) {
        (Some(e), Some(f)) => match e.copy_fflags_text_w(f) {
            Some(off) => flags.add(off),
            None => null(),
        },
        _ => null(),
    }
} }

capi! { fn archive_entry_strmode(e: *mut Entry) -> *const c_char, null() => {
    match e.as_ref() {
        Some(x) => {
            let m = x.to_strmode();
            with_aux(e, |aux| {
                aux.strmode[..11].copy_from_slice(&m);
                aux.strmode[11] = 0;
                aux.strmode.as_ptr() as *const c_char
            })
        }
        None => null(),
    }
} }

capi! { fn archive_entry_stat(e: *mut Entry) -> *const libc::stat, null() => {
    let st: Stat = match e.as_mut() {
        Some(x) => *x.stat(),
        None => return null(),
    };
    with_aux(e, |aux| {
        let s = &mut *aux.stat;
        s.st_dev = st.st_dev as _;
        s.st_ino = st.st_ino as _;
        s.st_mode = st.st_mode as _;
        s.st_nlink = st.st_nlink as _;
        s.st_uid = st.st_uid as _;
        s.st_gid = st.st_gid as _;
        s.st_rdev = st.st_rdev as _;
        s.st_size = st.st_size as _;
        s.st_atime = st.st_atime as _;
        s.st_atime_nsec = st.st_atime_nsec as _;
        s.st_mtime = st.st_mtime as _;
        s.st_mtime_nsec = st.st_mtime_nsec as _;
        s.st_ctime = st.st_ctime as _;
        s.st_ctime_nsec = st.st_ctime_nsec as _;
        &*aux.stat as *const libc::stat
    })
} }
capi! { fn archive_entry_copy_stat(e: *mut Entry, st: *const libc::stat) {
    if let (Some(e), Some(s)) = (e.as_mut(), st.as_ref()) {
        e.copy_stat(&Stat {
            st_dev: s.st_dev as u64,
            st_ino: s.st_ino as u64,
            st_mode: s.st_mode as u32,
            st_nlink: s.st_nlink as u32,
            st_uid: s.st_uid as u32,
            st_gid: s.st_gid as u32,
            st_rdev: s.st_rdev as u64,
            st_size: s.st_size as i64,
            st_atime: s.st_atime as i64,
            st_atime_nsec: s.st_atime_nsec as i64,
            st_mtime: s.st_mtime as i64,
            st_mtime_nsec: s.st_mtime_nsec as i64,
            st_ctime: s.st_ctime as i64,
            st_ctime_nsec: s.st_ctime_nsec as i64,
        });
    }
} }

capi! { fn archive_entry_mac_metadata(e: *mut Entry, size: *mut usize) -> *const c_void, null() => {
    match e.as_ref().and_then(|e| e.mac_metadata()) {
        Some(m) => {
            if !size.is_null() { *size = m.len(); }
            m.as_ptr() as *const c_void
        }
        None => {
            if !size.is_null() { *size = 0; }
            null()
        }
    }
} }
capi! { fn archive_entry_copy_mac_metadata(e: *mut Entry, p: *const c_void, s: usize) {
    if let Some(e) = e.as_mut() {
        let data = if p.is_null() || s == 0 { None } else { Some(std::slice::from_raw_parts(p as *const u8, s)) };
        e.copy_mac_metadata(data);
    }
} }

fn digest_len(t: c_int) -> usize {
    use archive::entry::*;
    match t {
        ARCHIVE_ENTRY_DIGEST_MD5 => 16,
        ARCHIVE_ENTRY_DIGEST_RMD160 | ARCHIVE_ENTRY_DIGEST_SHA1 => 20,
        ARCHIVE_ENTRY_DIGEST_SHA256 => 32,
        ARCHIVE_ENTRY_DIGEST_SHA384 => 48,
        ARCHIVE_ENTRY_DIGEST_SHA512 => 64,
        _ => 0,
    }
}
capi! { fn archive_entry_digest(e: *mut Entry, t: c_int) -> *const c_uchar, null() => {
    e.as_ref().and_then(|e| e.digest(t)).map_or(null(), |d| d.as_ptr())
} }
capi! { fn archive_entry_set_digest(e: *mut Entry, t: c_int, d: *const c_uchar) -> c_int, ARCHIVE_FAILED => {
    let e = match e.as_mut() { Some(e) => e, None => return ARCHIVE_FAILED };
    let n = digest_len(t);
    let s: &[u8] = if d.is_null() || n == 0 { &[] } else { std::slice::from_raw_parts(d, n) };
    e.set_digest(t, s)
} }

// ---- ACL ----

capi! { fn archive_entry_acl_add_entry(e: *mut Entry, t: c_int, perm: c_int, tag: c_int, id: c_int, name: *const c_char) -> c_int, ARCHIVE_FAILED => {
    e.as_mut().map_or(ARCHIVE_FAILED, |e| e.acl_add_entry(t, perm, tag, id, cstr(name)))
} }
capi! { fn archive_entry_acl_add_entry_w(e: *mut Entry, t: c_int, perm: c_int, tag: c_int, id: c_int, name: *const wchar_t) -> c_int, ARCHIVE_FAILED => {
    e.as_mut().map_or(ARCHIVE_FAILED, |e| e.acl_add_entry_w(t, perm, tag, id, wstr(name)))
} }
capi! { fn archive_entry_acl_reset(e: *mut Entry, t: c_int) -> c_int, 0 => {
    e.as_mut().map_or(0, |e| e.acl_reset(t))
} }
capi! { fn archive_entry_acl_count(e: *mut Entry, t: c_int) -> c_int, 0 => {
    e.as_ref().map_or(0, |e| e.acl_count(t))
} }
capi! { fn archive_entry_acl_next(e: *mut Entry, want: c_int, t: *mut c_int, perm: *mut c_int, tag: *mut c_int, id: *mut c_int, name: *mut *const c_char) -> c_int, ARCHIVE_FATAL => {
    let ep = e;
    let e = match e.as_mut() { Some(e) => e, None => return ARCHIVE_FATAL };
    let (r, item) = e.acl_next(want);
    let nm = item.name.map(|n| n.to_vec());
    let (ty, ps, tg, i) = (item.type_, item.permset, item.tag, item.id);
    if !t.is_null() { *t = ty; }
    if !perm.is_null() { *perm = ps; }
    if !tag.is_null() { *tag = tg; }
    if !id.is_null() { *id = i; }
    if !name.is_null() {
        *name = match nm { Some(n) => nul_copy(ep, &n), None => null() };
    }
    r
} }

/// malloc'd NUL-terminated copy, for the `acl_to_text` family (the caller `free()`s).
unsafe fn malloc_copy<T: Copy + Default>(v: &[T]) -> *mut T {
    let sz = std::mem::size_of::<T>();
    let p = libc::malloc((v.len() + 1) * sz) as *mut T;
    if p.is_null() {
        return p;
    }
    std::ptr::copy_nonoverlapping(v.as_ptr(), p, v.len());
    *p.add(v.len()) = T::default();
    p
}
capi! { fn archive_entry_acl_to_text(e: *mut Entry, len: *mut isize, flags: c_int) -> *mut c_char, null_mut() => {
    match e.as_ref().and_then(|e| e.acl_to_text(flags)) {
        Some(t) => {
            // The text may or may not carry its terminator: cut at the first NUL.
            let n = t.iter().position(|&c| c == 0).unwrap_or(t.len());
            if !len.is_null() { *len = n as isize; }
            malloc_copy(&t[..n]) as *mut c_char
        }
        None => { if !len.is_null() { *len = 0; } null_mut() }
    }
} }
capi! { fn archive_entry_acl_to_text_w(e: *mut Entry, len: *mut isize, flags: c_int) -> *mut wchar_t, null_mut() => {
    match e.as_ref().and_then(|e| e.acl_to_text_w(flags)) {
        Some(t) => {
            let n = t.iter().position(|&c| c == 0).unwrap_or(t.len());
            if !len.is_null() { *len = n as isize; }
            malloc_copy(&t[..n]) as *mut wchar_t
        }
        None => { if !len.is_null() { *len = 0; } null_mut() }
    }
} }
capi! { fn archive_entry_acl_from_text(e: *mut Entry, text: *const c_char, t: c_int) -> c_int, ARCHIVE_FATAL => {
    match (e.as_mut(), cstr(text)) {
        (Some(e), Some(s)) => e.acl_from_text(s, t),
        _ => ARCHIVE_FATAL,
    }
} }
capi! { fn archive_entry_acl_from_text_w(e: *mut Entry, text: *const wchar_t, t: c_int) -> c_int, ARCHIVE_FATAL => {
    match (e.as_mut(), wstr(text)) {
        (Some(e), Some(s)) => e.acl_from_text_w(s, t),
        _ => ARCHIVE_FATAL,
    }
} }
capi! { fn archive_entry_acl_text(e: *mut Entry, flags: c_int) -> *const c_char, null() => {
    let ep = e;
    match e.as_mut().and_then(|e| e.acl_text(flags).map(|t| t.to_vec())) {
        Some(t) => {
            let n = t.iter().position(|&c| c == 0).unwrap_or(t.len());
            nul_copy(ep, &t[..n])
        }
        None => null(),
    }
} }
capi! { fn archive_entry_acl_text_w(e: *mut Entry, flags: c_int) -> *const wchar_t, null() => {
    let ep = e;
    match e.as_mut().and_then(|e| e.acl_text_w(flags).map(|t| t.to_vec())) {
        Some(t) => {
            let n = t.iter().position(|&c| c == 0).unwrap_or(t.len());
            wnul_copy(ep, &t[..n])
        }
        None => null(),
    }
} }
capi! { fn archive_entry_acl(e: *mut Entry) -> *mut ArchiveAcl, null_mut() => {
    e.as_mut().map_or(null_mut(), |e| e.acl_mut() as *mut ArchiveAcl)
} }

// ---- xattr / sparse ----

capi! { fn archive_entry_xattr_add_entry(e: *mut Entry, name: *const c_char, value: *const c_void, size: usize) {
    if let (Some(e), Some(n)) = (e.as_mut(), cstr(name)) {
        let v: &[u8] = if value.is_null() || size == 0 { &[] } else { std::slice::from_raw_parts(value as *const u8, size) };
        e.xattr_add_entry(n, v);
    }
} }
capi! { fn archive_entry_xattr_next(e: *mut Entry, name: *mut *const c_char, value: *mut *const c_void, size: *mut usize) -> c_int, ARCHIVE_FATAL => {
    let ep = e;
    let e = match e.as_mut() { Some(e) => e, None => return ARCHIVE_FATAL };
    match e.xattr_next() {
        Some((n, v)) => {
            let (nv, vptr, vlen) = (n.to_vec(), v.as_ptr(), v.len());
            *name = nul_copy(ep, &nv);
            *value = vptr as *const c_void;
            *size = vlen;
            ARCHIVE_OK
        }
        None => {
            *name = null();
            *value = null();
            *size = 0;
            ARCHIVE_WARN
        }
    }
} }
capi! { fn archive_entry_sparse_add_entry(e: *mut Entry, offset: i64, length: i64) {
    if let Some(e) = e.as_mut() { e.sparse_add_entry(offset, length); }
} }
capi! { fn archive_entry_sparse_next(e: *mut Entry, offset: *mut i64, length: *mut i64) -> c_int, ARCHIVE_FATAL => {
    match e.as_mut() {
        Some(e) => match e.sparse_next() {
            Some((o, l)) => { *offset = o; *length = l; ARCHIVE_OK }
            None => { *offset = 0; *length = 0; ARCHIVE_WARN }
        },
        None => ARCHIVE_FATAL,
    }
} }

// ---------------------------------------------------------------------------------------------
// Link resolver
// ---------------------------------------------------------------------------------------------

capi! { fn archive_entry_linkresolver_new() -> *mut LinkResolver, null_mut() => {
    Box::into_raw(Box::new(LinkResolver::new()))
} }
capi! { fn archive_entry_linkresolver_set_strategy(lr: *mut LinkResolver, fmt: c_int) {
    if let Some(l) = lr.as_mut() { l.set_strategy(fmt); }
} }
capi! { fn archive_entry_linkresolver_free(lr: *mut LinkResolver) {
    if !lr.is_null() { drop(Box::from_raw(lr)); }
} }

/// Take ownership of the entry behind `*pp` (leaving `*pp` dangling until rewritten).
unsafe fn take_entry(pp: *mut *mut Entry) -> Option<Entry> {
    if pp.is_null() || (*pp).is_null() {
        return None;
    }
    drop_aux(*pp);
    Some(*Box::from_raw(*pp))
}
unsafe fn put_entry(pp: *mut *mut Entry, e: Option<Entry>) {
    if pp.is_null() {
        return;
    }
    *pp = match e {
        Some(e) => Box::into_raw(Box::new(e)),
        None => null_mut(),
    };
}
capi! { fn archive_entry_linkify(lr: *mut LinkResolver, entry: *mut *mut Entry, spare: *mut *mut Entry) {
    let l = match lr.as_mut() { Some(l) => l, None => return };
    let mut e = take_entry(entry);
    let mut f: Option<Entry> = None;
    l.linkify(&mut e, &mut f);
    put_entry(entry, e);
    put_entry(spare, f);
} }
capi! { fn archive_entry_partial_links(lr: *mut LinkResolver, links: *mut c_uint) -> *mut Entry, null_mut() => {
    let l = match lr.as_mut() { Some(l) => l, None => return null_mut() };
    let (e, n) = l.partial_links();
    if !links.is_null() { *links = n; }
    match e { Some(e) => Box::into_raw(Box::new(e)), None => null_mut() }
} }
