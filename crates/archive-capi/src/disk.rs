//! `archive_read_disk_*` / `archive_write_disk_*` over `archive::disk`, and
//! `archive_read_extract2`.

use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr::null_mut;

use archive::disk::read_disk::ArchiveReadDisk;
use archive::disk::read_disk_lookup::ReadDiskLookup;
use archive::disk::write_disk::ArchiveWriteDisk;
use archive::disk::write_disk_lookup::WriteDiskLookup;
use archive::entry::Entry;
use archive::error::*;
use archive::util::*;
use archive::virtual_::ArchiveObject;

use crate::handle::{with_rdisk, with_read, with_wdisk, Handle, Kind};
use crate::strings::{cstr, fill_buf, wchar_t, wstr};

pub type GidLookup = Option<unsafe extern "C" fn(*mut c_void, *const c_char, i64) -> i64>;
pub type NameLookup = Option<unsafe extern "C" fn(*mut c_void, i64) -> *const c_char>;
pub type Cleanup = Option<unsafe extern "C" fn(*mut c_void)>;
pub type ExcludedFn = Option<unsafe extern "C" fn(*mut Handle, *mut c_void, *mut Entry)>;
pub type MetaFilterFn = Option<unsafe extern "C" fn(*mut Handle, *mut c_void, *mut Entry) -> c_int>;

/// `archive_read_extract2(a, entry, ad)`: `ad` must be an `archive_write_disk`.
pub unsafe fn extract2(a: *mut Handle, e: *mut Entry, ad: *mut Handle) -> c_int {
    if ad.is_null() || e.is_null() {
        return ARCHIVE_FATAL;
    }
    // The disk writer lives in another handle, so borrowing it next to `a` is disjoint.
    let adk: *mut Kind = &mut (*ad).kind;
    with_read(
        a,
        "archive_read_extract2",
        ARCHIVE_FATAL,
        |ar| match &mut *adk {
            // SAFETY: `e` is a live entry owned by the client.
            Kind::WriteDisk(w) => ar.extract2(&mut *e, &mut **w).code(),
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "archive_read_extract2: not a write_disk archive",
                );
                ARCHIVE_FATAL
            }
        },
    )
}

capi! { fn archive_write_disk_new() -> *mut Handle, null_mut() => {
    Handle::new(Kind::WriteDisk(Box::new(ArchiveWriteDisk::new())))
} }
capi! { fn archive_read_disk_new() -> *mut Handle, null_mut() => {
    Handle::new(Kind::ReadDisk(Box::new(ArchiveReadDisk::new())))
} }

// ---- lookups ----

struct CWriteLookup {
    data: *mut c_void,
    f: unsafe extern "C" fn(*mut c_void, *const c_char, i64) -> i64,
    cleanup: Cleanup,
}
impl WriteDiskLookup for CWriteLookup {
    fn lookup(&mut self, name: Option<&[u8]>, id: i64) -> i64 {
        let cn = name.and_then(|n| CString::new(n).ok());
        let p = cn.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
        // SAFETY: client callback with the client's own data pointer.
        unsafe { (self.f)(self.data, p, id) }
    }
}
impl Drop for CWriteLookup {
    fn drop(&mut self) {
        if let Some(c) = self.cleanup {
            // SAFETY: client cleanup callback, called exactly once.
            unsafe { c(self.data) }
        }
    }
}

struct CReadLookup {
    data: *mut c_void,
    f: unsafe extern "C" fn(*mut c_void, i64) -> *const c_char,
    cleanup: Cleanup,
}
impl ReadDiskLookup for CReadLookup {
    fn lookup(&mut self, _a: &mut Archive, id: i64) -> Option<Vec<u8>> {
        // SAFETY: client callback; the returned string is copied immediately.
        unsafe { cstr((self.f)(self.data, id)).map(|s| s.to_vec()) }
    }
}
impl Drop for CReadLookup {
    fn drop(&mut self) {
        if let Some(c) = self.cleanup {
            // SAFETY: client cleanup callback, called exactly once.
            unsafe { c(self.data) }
        }
    }
}

fn wlookup(d: *mut c_void, f: GidLookup, c: Cleanup) -> Option<Box<dyn WriteDiskLookup>> {
    match f {
        Some(f) => Some(Box::new(CWriteLookup {
            data: d,
            f,
            cleanup: c,
        })),
        None => {
            if let Some(c) = c {
                // SAFETY: client cleanup callback.
                unsafe { c(d) }
            }
            None
        }
    }
}
fn rlookup(d: *mut c_void, f: NameLookup, c: Cleanup) -> Option<Box<dyn ReadDiskLookup>> {
    match f {
        Some(f) => Some(Box::new(CReadLookup {
            data: d,
            f,
            cleanup: c,
        })),
        None => {
            if let Some(c) = c {
                // SAFETY: client cleanup callback.
                unsafe { c(d) }
            }
            None
        }
    }
}

// ---- write_disk ----

macro_rules! wd {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty, $fatal:expr => |$ar:ident| $body:expr) => {
        capi! { fn $name(a: *mut Handle $(, $arg: $ty)*) -> $ret, $fatal => {
            with_wdisk(a, stringify!($name), $fatal, |$ar| $body)
        } }
    };
}
wd!(archive_write_disk_set_skip_file(dev: i64, ino: i64) -> c_int, ARCHIVE_FATAL => |ar| ar.set_skip_file(dev, ino).code());
wd!(archive_write_disk_set_options(flags: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.set_options(flags).code());
wd!(archive_write_disk_set_standard_lookup() -> c_int, ARCHIVE_FATAL => |ar| ar.set_standard_lookup().code());
wd!(archive_write_disk_set_group_lookup(d: *mut c_void, f: GidLookup, c: Cleanup) -> c_int, ARCHIVE_FATAL => |ar| ar.set_group_lookup(wlookup(d, f, c)).code());
wd!(archive_write_disk_set_user_lookup(d: *mut c_void, f: GidLookup, c: Cleanup) -> c_int, ARCHIVE_FATAL => |ar| ar.set_user_lookup(wlookup(d, f, c)).code());
wd!(archive_write_disk_gid(name: *const c_char, default: i64) -> i64, default => |ar| ar.gid(cstr(name), default));
wd!(archive_write_disk_uid(name: *const c_char, default: i64) -> i64, default => |ar| ar.uid(cstr(name), default));

// ---- read_disk ----

macro_rules! rdd {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty, $fatal:expr => |$ar:ident| $body:expr) => {
        capi! { fn $name(a: *mut Handle $(, $arg: $ty)*) -> $ret, $fatal => {
            with_rdisk(a, stringify!($name), $fatal, |$ar| $body)
        } }
    };
}
rdd!(archive_read_disk_set_symlink_logical() -> c_int, ARCHIVE_FATAL => |ar| ar.set_symlink_logical().code());
rdd!(archive_read_disk_set_symlink_physical() -> c_int, ARCHIVE_FATAL => |ar| ar.set_symlink_physical().code());
rdd!(archive_read_disk_set_symlink_hybrid() -> c_int, ARCHIVE_FATAL => |ar| ar.set_symlink_hybrid().code());
rdd!(archive_read_disk_set_standard_lookup() -> c_int, ARCHIVE_FATAL => |ar| ar.set_standard_lookup().code());
rdd!(archive_read_disk_set_gname_lookup(d: *mut c_void, f: NameLookup, c: Cleanup) -> c_int, ARCHIVE_FATAL => |ar| ar.set_gname_lookup(rlookup(d, f, c)).code());
rdd!(archive_read_disk_set_uname_lookup(d: *mut c_void, f: NameLookup, c: Cleanup) -> c_int, ARCHIVE_FATAL => |ar| ar.set_uname_lookup(rlookup(d, f, c)).code());
rdd!(archive_read_disk_open(p: *const c_char) -> c_int, ARCHIVE_FATAL => |ar| ar.open(cstr(p).unwrap_or(b"")).code());
rdd!(archive_read_disk_open_w(p: *const wchar_t) -> c_int, ARCHIVE_FATAL => |ar| ar.open_w(wstr(p).unwrap_or(&[])).code());
rdd!(archive_read_disk_descend() -> c_int, ARCHIVE_FATAL => |ar| ar.descend().code());
rdd!(archive_read_disk_can_descend() -> c_int, ARCHIVE_FATAL => |ar| ar.can_descend());
rdd!(archive_read_disk_current_filesystem() -> c_int, ARCHIVE_FATAL => |ar| ar.current_filesystem());
rdd!(archive_read_disk_current_filesystem_is_synthetic() -> c_int, ARCHIVE_FATAL => |ar| ar.current_filesystem_is_synthetic());
rdd!(archive_read_disk_current_filesystem_is_remote() -> c_int, ARCHIVE_FATAL => |ar| ar.current_filesystem_is_remote());
rdd!(archive_read_disk_set_atime_restored() -> c_int, ARCHIVE_FATAL => |ar| ar.set_atime_restored().code());
rdd!(archive_read_disk_set_behavior(flags: c_int) -> c_int, ARCHIVE_FATAL => |ar| ar.set_behavior(flags).code());

capi! { fn archive_read_disk_entry_from_file(a: *mut Handle, e: *mut Entry, fd: c_int, st: *const libc::stat) -> c_int, ARCHIVE_FATAL => {
    with_rdisk(a, "archive_read_disk_entry_from_file", ARCHIVE_FATAL, |ar| match e.as_mut() {
        Some(e) => {
            let st = st.as_ref().map(archive::disk::sys::to_entry_stat);
            ar.entry_from_file(e, fd, st.as_ref()).code()
        }
        None => ARCHIVE_FATAL,
    })
} }
capi! { fn archive_read_disk_gname(a: *mut Handle, gid: i64) -> *const c_char, std::ptr::null() => {
    let n = with_rdisk(a, "archive_read_disk_gname", None, |ar| ar.gname(gid));
    match n { Some(n) => fill_buf(&mut (*a).bufs.scratch, &n), None => std::ptr::null() }
} }
capi! { fn archive_read_disk_uname(a: *mut Handle, uid: i64) -> *const c_char, std::ptr::null() => {
    let n = with_rdisk(a, "archive_read_disk_uname", None, |ar| ar.uname(uid));
    match n { Some(n) => fill_buf(&mut (*a).bufs.scratch, &n), None => std::ptr::null() }
} }
capi! { fn archive_read_disk_set_matching(a: *mut Handle, m: *mut Handle, f: ExcludedFn, d: *mut c_void) -> c_int, ARCHIVE_FATAL => {
    let matching = if m.is_null() {
        None
    } else {
        match &(*m).kind {
            Kind::Match(r) => Some(r.clone()),
            _ => None,
        }
    };
    let h = a as usize;
    let cb: Option<archive::disk::read_disk::ExcludedCallback> = f.map(|f| {
        Box::new(move |_ar: &Archive, e: &mut Entry| {
            // SAFETY: client callback; `h` is the read_disk handle, alive while it is installed.
            unsafe { f(h as *mut Handle, d, e as *mut Entry) }
        }) as archive::disk::read_disk::ExcludedCallback
    });
    with_rdisk(a, "archive_read_disk_set_matching", ARCHIVE_FATAL, |ar| ar.set_matching(matching, cb).code())
} }
capi! { fn archive_read_disk_set_metadata_filter_callback(a: *mut Handle, f: MetaFilterFn, d: *mut c_void) -> c_int, ARCHIVE_FATAL => {
    let h = a as usize;
    let cb: Option<archive::disk::read_disk::MetadataFilterCallback> = f.map(|f| {
        Box::new(move |_ar: &Archive, e: &mut Entry| {
            // SAFETY: client callback; `h` is the read_disk handle, alive while it is installed.
            unsafe { f(h as *mut Handle, d, e as *mut Entry) != 0 }
        }) as archive::disk::read_disk::MetadataFilterCallback
    });
    with_rdisk(a, "archive_read_disk_set_metadata_filter_callback", ARCHIVE_FATAL, |ar| ar.set_metadata_filter_callback(cb).code())
} }

/// `archive_read_data` on an `archive_read_disk` (C goes through the vtable's read_data_block).
pub(crate) fn disk_read_data(o: &mut dyn ArchiveObject, buff: &mut [u8]) -> isize {
    let mut s = buff.len();
    let mut bytes_read = 0usize;
    let mut dest = 0usize;
    while s > 0 {
        {
            let ar = o.archive();
            if ar.read_data_offset == ar.read_data_output_offset && ar.read_data_remaining == 0 {
                let (r, data, off) = o.read_data_block();
                let data = data.to_vec();
                let ar = o.archive_mut();
                ar.read_data_remaining = data.len();
                ar.read_data_buf = data;
                ar.read_data_pos = 0;
                ar.read_data_offset = off;
                if r == Status::Eof
                    && ar.read_data_offset == ar.read_data_output_offset
                    && ar.read_data_remaining == 0
                {
                    return bytes_read as isize;
                }
                if r < Status::Ok {
                    return r.code() as isize;
                }
            }
        }
        let ar = o.archive_mut();
        if ar.read_data_offset < ar.read_data_output_offset {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Encountered out-of-order sparse blocks",
            );
            return Status::Retry.code() as isize;
        }
        let len = if ar.read_data_output_offset + (s as i64) < ar.read_data_offset {
            s
        } else if ar.read_data_output_offset < ar.read_data_offset {
            (ar.read_data_offset - ar.read_data_output_offset) as usize
        } else {
            0
        };
        buff[dest..dest + len].fill(0);
        s -= len;
        ar.read_data_output_offset += len as i64;
        dest += len;
        bytes_read += len;
        if s > 0 {
            let len = ar.read_data_remaining.min(s);
            if len > 0 {
                let pos = ar.read_data_pos;
                buff[dest..dest + len].copy_from_slice(&ar.read_data_buf[pos..pos + len]);
                s -= len;
                ar.read_data_pos += len;
                ar.read_data_remaining -= len;
                ar.read_data_output_offset += len as i64;
                dest += len;
                bytes_read += len;
            }
        }
    }
    bytes_read as isize
}
