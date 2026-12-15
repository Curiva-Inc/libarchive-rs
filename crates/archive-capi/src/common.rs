//! Functions of archive_virtual.c / archive_util.c that work on any kind of archive object.

use std::os::raw::{c_char, c_int, c_void};
use std::ptr::null;
use std::rc::Rc;

use archive::entry::Entry;
use archive::error::*;
use archive::util::*;
use archive::virtual_::ArchiveObject;

use crate::handle::{archive_of, Handle, Kind};
use crate::strings::{cstr, intern};

/// Free the object behind `a` and the handle itself.
pub(crate) unsafe fn free_handle(a: *mut Handle) -> c_int {
    // SAFETY: `a` came from `Handle::new` and is not used by the caller afterwards.
    let kind = std::mem::replace(&mut (*a).kind, Kind::Dead);
    let r = match kind {
        Kind::Read(r) => r.free().code(),
        Kind::Write(w) => w.free().code(),
        Kind::ReadDisk(r) => ArchiveObject::free(r).code(),
        Kind::WriteDisk(w) => ArchiveObject::free(w).code(),
        Kind::Match(m) => match Rc::try_unwrap(m) {
            Ok(m) => m.into_inner().free().code(),
            // Still shared with a read_disk that outlives it; dropped with the last owner.
            Err(_) => ARCHIVE_OK,
        },
        Kind::Dead => ARCHIVE_OK,
    };
    if !(*a).entry.is_null() {
        crate::entry::free_entry((*a).entry);
    }
    drop(Box::from_raw(a));
    r
}

/// `archive_free`, `archive_read_free`, `archive_write_free`, `archive_read_finish`, ...
macro_rules! free_fn {
    ($($name:ident),*) => {$(
        capi! { fn $name(a: *mut Handle) -> c_int, ARCHIVE_FATAL => {
            if a.is_null() { return ARCHIVE_OK; }
            free_handle(a)
        } }
    )*};
}
free_fn!(
    archive_free,
    archive_read_free,
    archive_write_free,
    archive_read_finish,
    archive_write_finish
);

macro_rules! close_fn {
    ($($name:ident),*) => {$(
        capi! { fn $name(a: *mut Handle) -> c_int, ARCHIVE_FATAL => {
            if a.is_null() { return ARCHIVE_FATAL; }
            match obj(a) {
                Some(o) => o.close().code(),
                None => match archive_of(a) {
                    Some(ar) => stub_fail(ar, stringify!($name)),
                    None => ARCHIVE_FATAL,
                },
            }
        } }
    )*};
}
close_fn!(archive_read_close, archive_write_close);

/// Failure of an operation whose Rust implementation is not wired in (disk / match kinds).
pub(crate) fn stub_fail(ar: &mut Archive, name: &str) -> c_int {
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        format!("{name}: not implemented in the Rust port yet"),
    );
    ARCHIVE_FATAL
}

// ---- error state ----

capi! { fn archive_errno(a: *mut Handle) -> c_int, -1 => {
    archive_of(a).map_or(-1, |ar| ar.errno())
} }
capi! { fn archive_error_string(a: *mut Handle) -> *const c_char, null() => {
    crate::handle::error_cstr(a)
} }
capi! { fn archive_clear_error(a: *mut Handle) {
    if let Some(ar) = archive_of(a) {
        // SAFETY: shared borrow of the `side` field only.
        let side = &(*a).side;
        if side.in_callback() {
            side.push(crate::handle::Pending::Clear);
        } else {
            ar.clear_error();
        }
    }
} }
capi! { fn archive_copy_error(a: *mut Handle, src: *mut Handle) {
    if a.is_null() || src.is_null() { return; }
    let (e, m) = match archive_of(src) {
        Some(s) => (s.error.errno, s.error.message.clone()),
        None => return,
    };
    // C: `archive_copy_error` copies the number and (possibly empty) string.
    crate::handle::set_error_on(a, e, Some(m.unwrap_or_default()));
} }
capi! { fn archive_file_count(a: *mut Handle) -> c_int, -1 => {
    archive_of(a).map_or(-1, |ar| ar.file_count())
} }
capi! { fn archive_format(a: *mut Handle) -> c_int, -1 => {
    archive_of(a).map_or(-1, |ar| ar.format())
} }
capi! { fn archive_format_name(a: *mut Handle) -> *const c_char, null() => {
    match archive_of(a).and_then(|ar| ar.format_name().map(str::to_owned)) {
        Some(n) => intern(&n),
        None => null(),
    }
} }

// ---- filters / positions ----

fn obj<'a>(a: *mut Handle) -> Option<&'a mut dyn ArchiveObject> {
    // SAFETY: handle created by this crate.
    unsafe { crate::handle::object_of(a) }
}

capi! { fn archive_filter_count(a: *mut Handle) -> c_int, 0 => {
    obj(a).map_or(0, |o| o.filter_count())
} }
capi! { fn archive_filter_bytes(a: *mut Handle, n: c_int) -> i64, -1 => {
    obj(a).map_or(-1, |o| o.filter_bytes(n))
} }
capi! { fn archive_filter_code(a: *mut Handle, n: c_int) -> c_int, -1 => {
    obj(a).map_or(-1, |o| o.filter_code(n))
} }
capi! { fn archive_filter_name(a: *mut Handle, n: c_int) -> *const c_char, null() => {
    match obj(a).and_then(|o| o.filter_name(n).map(str::to_owned)) {
        Some(s) => intern(&s),
        None => null(),
    }
} }
capi! { fn archive_position_compressed(a: *mut Handle) -> i64, -1 => {
    obj(a).map_or(-1, |o| archive::virtual_::archive_position_compressed(&*o))
} }
capi! { fn archive_position_uncompressed(a: *mut Handle) -> i64, -1 => {
    obj(a).map_or(-1, |o| archive::virtual_::archive_position_uncompressed(&*o))
} }
capi! { fn archive_compression(a: *mut Handle) -> c_int, -1 => {
    obj(a).map_or(-1, |o| archive::virtual_::archive_compression(&*o))
} }
capi! { fn archive_compression_name(a: *mut Handle) -> *const c_char, null() => {
    match obj(a).and_then(|o| archive::virtual_::archive_compression_name(&*o).map(str::to_owned)) {
        Some(s) => intern(&s),
        None => null(),
    }
} }

// ---- virtual read / write calls ----

capi! { fn archive_write_header(a: *mut Handle, e: *mut Entry) -> c_int, ARCHIVE_FATAL => {
    match (obj(a), e.as_mut()) {
        (Some(o), Some(e)) => o.write_header(e).code(),
        _ => ARCHIVE_FATAL,
    }
} }
capi! { fn archive_write_finish_entry(a: *mut Handle) -> c_int, ARCHIVE_FATAL => {
    obj(a).map_or(ARCHIVE_FATAL, |o| o.write_finish_entry().code())
} }
capi! { fn archive_write_data(a: *mut Handle, buff: *const c_void, s: usize) -> isize, ARCHIVE_FATAL as isize => {
    match obj(a) {
        Some(o) => o.write_data(raw_slice(buff, s)),
        None => ARCHIVE_FATAL as isize,
    }
} }
capi! { fn archive_write_data_block(a: *mut Handle, buff: *const c_void, s: usize, offset: i64) -> isize, ARCHIVE_FATAL as isize => {
    match obj(a) {
        Some(o) => {
            let r = o.write_data_block(raw_slice(buff, s), offset);
            // `archive_write_disk` returns ARCHIVE_OK (not the byte count) on success in 3.x
            // (`ARCHIVE_VERSION_NUMBER < 3999000`).
            if r >= 0 && matches!((*a).kind, Kind::WriteDisk(_)) { ARCHIVE_OK as isize } else { r }
        }
        None => ARCHIVE_FATAL as isize,
    }
} }
capi! { fn archive_read_next_header(a: *mut Handle, entryp: *mut *mut Entry) -> c_int, ARCHIVE_FATAL => {
    match obj(a) {
        Some(o) => {
            // The entry is owned by the handle (like `a->entry` in C) and lives until
            // `archive_read_free`; a client freeing it itself is its own responsibility, as in C.
            if (*a).entry.is_null() {
                (*a).entry = Box::into_raw(Box::new(Entry::new()));
            }
            let e = (*a).entry;
            let r = o.read_next_header2(&mut *e);
            if !entryp.is_null() {
                *entryp = e;
            }
            r.code()
        }
        None => ARCHIVE_FATAL,
    }
} }
capi! { fn archive_read_next_header2(a: *mut Handle, e: *mut Entry) -> c_int, ARCHIVE_FATAL => {
    match (obj(a), e.as_mut()) {
        (Some(o), Some(e)) => o.read_next_header2(e).code(),
        _ => ARCHIVE_FATAL,
    }
} }
capi! { fn archive_read_data_block(a: *mut Handle, buff: *mut *const c_void, size: *mut usize, offset: *mut i64) -> c_int, ARCHIVE_FATAL => {
    match obj(a) {
        Some(o) => {
            let (r, data, off) = o.read_data_block();
            *buff = if data.is_empty() { std::ptr::null() } else { data.as_ptr() as *const c_void };
            *size = data.len();
            *offset = off;
            r.code()
        }
        None => ARCHIVE_FATAL,
    }
} }

/// A (possibly NULL) `(ptr, len)` pair as a slice.
pub(crate) unsafe fn raw_slice<'a>(p: *const c_void, n: usize) -> &'a [u8] {
    if p.is_null() || n == 0 {
        &[]
    } else {
        // SAFETY: the caller promises `p` points to `n` readable bytes.
        std::slice::from_raw_parts(p as *const u8, n)
    }
}

// ---- archive_utility_string_sort ----

capi! { fn archive_utility_string_sort(strings: *mut *mut c_char) -> c_int, ARCHIVE_FATAL => {
    let mut n = 0usize;
    while !(*strings.add(n)).is_null() { n += 1; }
    let s = std::slice::from_raw_parts_mut(strings, n);
    s.sort_by(|x, y| cstr(*x as *const c_char).cmp(&cstr(*y as *const c_char)));
    ARCHIVE_OK
} }

// ---- archive_getdate.c ----

capi! { fn archive_parse_date(now: i64, datestr: *const c_char) -> i64, -1 => {
    match cstr(datestr) {
        Some(s) => archive::getdate::archive_parse_date(now, s),
        None => -1,
    }
} }
