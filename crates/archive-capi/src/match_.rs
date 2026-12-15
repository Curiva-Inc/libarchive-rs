//! `archive_match_*`: placeholder kind until `archive::match_` lands.

use std::os::raw::{c_char, c_int};
use std::ptr::null_mut;

use archive::entry::Entry;
use archive::error::*;
use archive::util::*;

use crate::common::stub_fail;
use crate::disk::new_stub;
use crate::handle::{archive_of, Handle};
use crate::strings::wchar_t;

capi! { fn archive_match_new() -> *mut Handle, null_mut() => { new_stub(ARCHIVE_MATCH_MAGIC) } }
capi! { fn archive_match_free(a: *mut Handle) -> c_int, ARCHIVE_FATAL => {
    if a.is_null() { return ARCHIVE_OK; }
    crate::common::free_handle(a)
} }

macro_rules! stub_match {
    ($($name:ident ( $($arg:ident : $ty:ty),* )),* $(,)?) => {$(
        capi! { fn $name(a: *mut Handle $(, $arg: $ty)*) -> c_int, ARCHIVE_FATAL => {
            $(let _ = &$arg;)*
            match archive_of(a) {
                Some(ar) => stub_fail(ar, stringify!($name)),
                None => ARCHIVE_FATAL,
            }
        } }
    )*};
}
stub_match! {
    archive_match_excluded(e: *mut Entry),
    archive_match_path_excluded(e: *mut Entry),
    archive_match_set_inclusion_recursion(v: c_int),
    archive_match_exclude_pattern(p: *const c_char),
    archive_match_exclude_pattern_w(p: *const wchar_t),
    archive_match_exclude_pattern_from_file(p: *const c_char, null_sep: c_int),
    archive_match_exclude_pattern_from_file_w(p: *const wchar_t, null_sep: c_int),
    archive_match_include_pattern(p: *const c_char),
    archive_match_include_pattern_w(p: *const wchar_t),
    archive_match_include_pattern_from_file(p: *const c_char, null_sep: c_int),
    archive_match_include_pattern_from_file_w(p: *const wchar_t, null_sep: c_int),
    archive_match_path_unmatched_inclusions(),
    archive_match_path_unmatched_inclusions_next(p: *mut *const c_char),
    archive_match_path_unmatched_inclusions_next_w(p: *mut *const wchar_t),
    archive_match_time_excluded(e: *mut Entry),
    archive_match_include_time(flag: c_int, sec: i64, nsec: std::os::raw::c_long),
    archive_match_include_date(flag: c_int, s: *const c_char),
    archive_match_include_date_w(flag: c_int, s: *const wchar_t),
    archive_match_include_file_time(flag: c_int, s: *const c_char),
    archive_match_include_file_time_w(flag: c_int, s: *const wchar_t),
    archive_match_exclude_entry(flag: c_int, e: *mut Entry),
    archive_match_owner_excluded(e: *mut Entry),
    archive_match_include_uid(id: i64),
    archive_match_include_gid(id: i64),
    archive_match_include_uname(s: *const c_char),
    archive_match_include_uname_w(s: *const wchar_t),
    archive_match_include_gname(s: *const c_char),
    archive_match_include_gname_w(s: *const wchar_t),
}
