//! `archive_match_*` over `archive::match_`.

use std::cell::RefCell;
use std::os::raw::{c_char, c_int, c_long};
use std::ptr::null_mut;
use std::rc::Rc;

use archive::entry::Entry;
use archive::error::*;
use archive::match_::ArchiveMatch;

use crate::handle::{with_match, Handle, Kind};
use crate::strings::{cstr, fill_buf, wchar_t, wstr};

capi! { fn archive_match_new() -> *mut Handle, null_mut() => {
    Handle::new(Kind::Match(Rc::new(RefCell::new(ArchiveMatch::new()))))
} }
capi! { fn archive_match_free(a: *mut Handle) -> c_int, ARCHIVE_FATAL => {
    if a.is_null() { return ARCHIVE_OK; }
    crate::common::free_handle(a)
} }

macro_rules! m {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty, $fatal:expr => |$ar:ident| $body:expr) => {
        capi! { fn $name(a: *mut Handle $(, $arg: $ty)*) -> $ret, $fatal => {
            with_match(a, stringify!($name), $fatal, |$ar| $body)
        } }
    };
}

m!(archive_match_excluded(e: *mut Entry) -> c_int, ARCHIVE_FATAL => |ar| ar.excluded(e.as_ref()));
m!(archive_match_path_excluded(e: *mut Entry) -> c_int, ARCHIVE_FATAL => |ar| ar.path_excluded(e.as_ref()));
m!(archive_match_time_excluded(e: *mut Entry) -> c_int, ARCHIVE_FATAL => |ar| ar.time_excluded(e.as_ref()));
m!(archive_match_owner_excluded(e: *mut Entry) -> c_int, ARCHIVE_FATAL => |ar| ar.owner_excluded(e.as_ref()));
m!(archive_match_set_inclusion_recursion(v: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.set_inclusion_recursion(v != 0).code());

m!(archive_match_exclude_pattern(p: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.exclude_pattern(cstr(p)).code());
m!(archive_match_exclude_pattern_w(p: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.exclude_pattern_w(wstr(p)).code());
m!(archive_match_exclude_pattern_from_file(p: *const c_char, n: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.exclude_pattern_from_file(cstr(p).unwrap_or(b""), n != 0).code());
m!(archive_match_exclude_pattern_from_file_w(p: *const wchar_t, n: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.exclude_pattern_from_file_w(wstr(p).unwrap_or(&[]), n != 0).code());
m!(archive_match_include_pattern(p: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.include_pattern(cstr(p)).code());
m!(archive_match_include_pattern_w(p: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.include_pattern_w(wstr(p)).code());
m!(archive_match_include_pattern_from_file(p: *const c_char, n: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.include_pattern_from_file(cstr(p).unwrap_or(b""), n != 0).code());
m!(archive_match_include_pattern_from_file_w(p: *const wchar_t, n: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.include_pattern_from_file_w(wstr(p).unwrap_or(&[]), n != 0).code());
m!(archive_match_path_unmatched_inclusions() -> c_int, ARCHIVE_FATAL => |ar| ar.path_unmatched_inclusions());

capi! { fn archive_match_path_unmatched_inclusions_next(a: *mut Handle, out: *mut *const c_char) -> c_int, ARCHIVE_FATAL => {
    let (r, p) = with_match(a, "archive_match_path_unmatched_inclusions_next", (Status::Fatal, None), |ar| ar.path_unmatched_inclusions_next());
    *out = match p { Some(p) => fill_buf(&mut (*a).bufs.scratch, &p), None => std::ptr::null() };
    r.code()
} }
capi! { fn archive_match_path_unmatched_inclusions_next_w(a: *mut Handle, out: *mut *const wchar_t) -> c_int, ARCHIVE_FATAL => {
    let (r, p) = with_match(a, "archive_match_path_unmatched_inclusions_next_w", (Status::Fatal, None), |ar| ar.path_unmatched_inclusions_next_w());
    *out = match p {
        Some(mut p) => {
            p.push(0);
            (*a).bufs.wscratch = p;
            (*a).bufs.wscratch.as_ptr() as *const wchar_t
        }
        None => std::ptr::null(),
    };
    r.code()
} }

m!(archive_match_include_time(flag: c_int, sec: i64, nsec: c_long) -> c_int, ARCHIVE_FATAL => |ar| ar.include_time(flag, sec, nsec as i64).code());
m!(archive_match_include_date(flag: c_int, s: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.include_date(flag, cstr(s)).code());
m!(archive_match_include_date_w(flag: c_int, s: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.include_date_w(flag, wstr(s)).code());
m!(archive_match_include_file_time(flag: c_int, s: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.include_file_time(flag, cstr(s)).code());
m!(archive_match_include_file_time_w(flag: c_int, s: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.include_file_time_w(flag, wstr(s)).code());
m!(archive_match_exclude_entry(flag: c_int, e: *mut Entry) -> c_int, ARCHIVE_FATAL => |ar| ar.exclude_entry(flag, e.as_ref()).code());

m!(archive_match_include_uid(id: i64) -> c_int, ARCHIVE_FATAL => |ar| ar.include_uid(id).code());
m!(archive_match_include_gid(id: i64) -> c_int, ARCHIVE_FATAL => |ar| ar.include_gid(id).code());
m!(archive_match_include_uname(s: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.include_uname(cstr(s)).code());
m!(archive_match_include_uname_w(s: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.include_uname_w(wstr(s)).code());
m!(archive_match_include_gname(s: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.include_gname(cstr(s)).code());
m!(archive_match_include_gname_w(s: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.include_gname_w(wstr(s)).code());
