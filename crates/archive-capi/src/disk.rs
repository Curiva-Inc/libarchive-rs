//! `archive_read_disk_*` / `archive_write_disk_*`: placeholder kinds until the L3 disk layer of
//! the `archive` crate lands (then these bodies call into `archive::disk`).
//!
//! The objects already have the right magic, so the generic accessors (`archive_errno`,
//! `archive_error_string`, `archive_free`, ...) work; every real operation fails with
//! `ARCHIVE_FATAL` and a message naming the function.

use std::os::raw::{c_char, c_int, c_void};
use std::ptr::{null, null_mut};

use archive::entry::Entry;
use archive::error::*;
use archive::util::*;

use crate::common::stub_fail;
use crate::handle::{archive_of, Handle, Kind, Stub};
use crate::strings::wchar_t;

pub unsafe fn extract2(a: *mut Handle, _e: *mut Entry, _ad: *mut Handle) -> c_int {
    match archive_of(a) {
        Some(ar) => stub_fail(ar, "archive_read_extract2"),
        None => ARCHIVE_FATAL,
    }
}

pub(crate) fn new_stub(magic: u32) -> *mut Handle {
    Handle::new(Kind::Stub(Box::new(Stub {
        archive: Archive::new(magic),
        cleanup: Vec::new(),
    })))
}

/// `int f(struct archive *, ...)` that always fails.
macro_rules! stub_int {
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

pub type GidLookup = Option<unsafe extern "C" fn(*mut c_void, *const c_char, i64) -> i64>;
pub type NameLookup = Option<unsafe extern "C" fn(*mut c_void, i64) -> *const c_char>;
pub type Cleanup = Option<unsafe extern "C" fn(*mut c_void)>;
pub type ExcludedFn = Option<unsafe extern "C" fn(*mut Handle, *mut c_void, *mut Entry)>;
pub type MetaFilterFn = Option<unsafe extern "C" fn(*mut Handle, *mut c_void, *mut Entry) -> c_int>;

capi! { fn archive_write_disk_new() -> *mut Handle, null_mut() => { new_stub(ARCHIVE_WRITE_DISK_MAGIC) } }
capi! { fn archive_read_disk_new() -> *mut Handle, null_mut() => { new_stub(ARCHIVE_READ_DISK_MAGIC) } }

stub_int! {
    archive_write_disk_set_skip_file(dev: i64, ino: i64),
    archive_write_disk_set_options(flags: c_int),
    archive_write_disk_set_standard_lookup(),
    archive_write_disk_set_group_lookup(d: *mut c_void, l: GidLookup, c: Cleanup),
    archive_write_disk_set_user_lookup(d: *mut c_void, l: GidLookup, c: Cleanup),
    archive_read_disk_set_symlink_logical(),
    archive_read_disk_set_symlink_physical(),
    archive_read_disk_set_symlink_hybrid(),
    archive_read_disk_entry_from_file(e: *mut Entry, fd: c_int, st: *const libc::stat),
    archive_read_disk_set_standard_lookup(),
    archive_read_disk_set_gname_lookup(d: *mut c_void, l: NameLookup, c: Cleanup),
    archive_read_disk_set_uname_lookup(d: *mut c_void, l: NameLookup, c: Cleanup),
    archive_read_disk_open(path: *const c_char),
    archive_read_disk_open_w(path: *const wchar_t),
    archive_read_disk_descend(),
    archive_read_disk_can_descend(),
    archive_read_disk_current_filesystem(),
    archive_read_disk_current_filesystem_is_synthetic(),
    archive_read_disk_current_filesystem_is_remote(),
    archive_read_disk_set_atime_restored(),
    archive_read_disk_set_behavior(flags: c_int),
    archive_read_disk_set_matching(m: *mut Handle, f: ExcludedFn, d: *mut c_void),
    archive_read_disk_set_metadata_filter_callback(f: MetaFilterFn, d: *mut c_void),
}

capi! { fn archive_write_disk_gid(a: *mut Handle, _name: *const c_char, default: i64) -> i64, default => { default } }
capi! { fn archive_write_disk_uid(a: *mut Handle, _name: *const c_char, default: i64) -> i64, default => { default } }
capi! { fn archive_read_disk_gname(a: *mut Handle, _gid: i64) -> *const c_char, null() => { null() } }
capi! { fn archive_read_disk_uname(a: *mut Handle, _uid: i64) -> *const c_char, null() => { null() } }
