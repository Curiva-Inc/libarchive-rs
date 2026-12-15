//! The `archive_read_*` functions: reader construction, `support_*` registration, client
//! callbacks, open, data access, options, passphrases and extraction.

use std::cell::Cell;
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

use archive::check_magic::archive_check_magic;
use archive::entry::Entry;
use archive::error::*;
use archive::read::filter as rf;
use archive::read::format as rfmt;
use archive::util::*;
use archive::{ArchiveRead, ReadSource};

use crate::common::raw_slice;
use crate::handle::{with_read, Handle, Kind, Side};
use crate::strings::{cstring, wstring};

// ---------------------------------------------------------------------------------------------
// Client callbacks
// ---------------------------------------------------------------------------------------------

pub type OpenCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> c_int;
pub type ReadCb = unsafe extern "C" fn(*mut Handle, *mut c_void, *mut *const c_void) -> isize;
pub type SkipCb = unsafe extern "C" fn(*mut Handle, *mut c_void, i64) -> i64;
pub type SeekCb = unsafe extern "C" fn(*mut Handle, *mut c_void, i64, c_int) -> i64;
pub type CloseCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> c_int;
pub type SwitchCb = unsafe extern "C" fn(*mut Handle, *mut c_void, *mut c_void) -> c_int;
pub type PassphraseCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> *const c_char;

/// The callback set shared by every data node of one read archive (`a->client.opener` ...).
#[derive(Default)]
pub struct ReadCbs {
    open: Cell<Option<OpenCb>>,
    read: Cell<Option<ReadCb>>,
    skip: Cell<Option<SkipCb>>,
    seek: Cell<Option<SeekCb>>,
    close: Cell<Option<CloseCb>>,
    switch: Cell<Option<SwitchCb>>,
}

/// One data node: the shared callbacks plus this node's `client_data`.
struct CNode {
    cb: Rc<ReadCbs>,
    side: Rc<Side>,
    h: *mut Handle,
    data: *mut c_void,
}

impl ReadSource for CNode {
    fn open(&mut self, a: &mut Archive) -> Status {
        match self.cb.open.get() {
            None => Status::Ok,
            // SAFETY: the callback is a C function pointer supplied by the client.
            Some(f) => Status::from_code(self.side.call(a, || unsafe { f(self.h, self.data) })),
        }
    }

    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status> {
        let f = match self.cb.read.get() {
            Some(f) => f,
            None => return Err(Status::Fatal),
        };
        let mut p: *const c_void = std::ptr::null();
        // SAFETY: client callback; `p` receives a buffer valid until the next callback.
        let n = self
            .side
            .call(a, || unsafe { f(self.h, self.data, &mut p) });
        if n < 0 {
            return Err(Status::Fatal);
        }
        if n == 0 {
            return Ok(&[]);
        }
        if p.is_null() {
            return Err(Status::Fatal);
        }
        // SAFETY: the client promises `n` readable bytes at `p` until its next callback.
        Ok(unsafe { std::slice::from_raw_parts(p as *const u8, n as usize) })
    }

    fn has_skip(&self) -> bool {
        self.cb.skip.get().is_some()
    }
    fn skip(&mut self, a: &mut Archive, request: i64) -> i64 {
        match self.cb.skip.get() {
            None => 0,
            // SAFETY: client callback.
            Some(f) => self
                .side
                .call(a, || unsafe { f(self.h, self.data, request) }),
        }
    }

    fn has_seek(&self) -> bool {
        self.cb.seek.get().is_some()
    }
    fn seek(&mut self, a: &mut Archive, offset: i64, whence: i32) -> i64 {
        match self.cb.seek.get() {
            None => ARCHIVE_FAILED as i64,
            // SAFETY: client callback.
            Some(f) => self
                .side
                .call(a, || unsafe { f(self.h, self.data, offset, whence) }),
        }
    }

    fn close(&mut self, a: &mut Archive) -> Status {
        match self.cb.close.get() {
            None => Status::Ok,
            // SAFETY: client callback.
            Some(f) => Status::from_code(self.side.call(a, || unsafe { f(self.h, self.data) })),
        }
    }

    fn has_switch(&self) -> bool {
        self.cb.switch.get().is_some()
    }
    fn switch(&mut self, a: &mut Archive, next: &mut dyn ReadSource) -> Status {
        match self.cb.switch.get() {
            None => Status::Ok,
            Some(f) => {
                // SAFETY: every node of a C-callback archive is a `CNode` (nodes are only ever
                // added by this module), so the data pointer of `next` is a `CNode`.
                let next_data = unsafe { (*(next as *mut dyn ReadSource as *mut CNode)).data };
                // SAFETY: client callback.
                Status::from_code(
                    self.side
                        .call(a, || unsafe { f(self.h, self.data, next_data) }),
                )
            }
        }
    }
}

unsafe fn node(a: *mut Handle, data: *mut c_void) -> Box<CNode> {
    // SAFETY: `a` is a live read handle created by `archive_read_new`.
    let cb = (*a).rcb.clone().unwrap_or_default();
    Box::new(CNode {
        cb,
        side: (*a).side.clone(),
        h: a,
        data,
    })
}

// ---------------------------------------------------------------------------------------------
// Construction and generic helpers
// ---------------------------------------------------------------------------------------------

capi! { fn archive_read_new() -> *mut Handle, null_mut() => {
    let h = Handle::new(Kind::Read(Box::new(ArchiveRead::new())));
    (*h).rcb = Some(Rc::new(ReadCbs::default()));
    h
} }

/// A read function: `rd!(name(args) => |a, ar| expr)` with `ar: &mut ArchiveRead`.
macro_rules! rd {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty, $fatal:expr => |$h:ident, $ar:ident| $body:expr) => {
        capi! { fn $name($h: *mut Handle $(, $arg: $ty)*) -> $ret, $fatal => {
            with_read($h, stringify!($name), $fatal, |$ar| $body)
        } }
    };
    ($name:ident ( $($arg:ident : $ty:ty),* ) => |$h:ident, $ar:ident| $body:expr) => {
        rd!($name($($arg: $ty),*) -> c_int, ARCHIVE_FATAL => |$h, $ar| $body);
    };
}

macro_rules! check_new {
    ($ar:expr, $name:expr) => {
        if archive_check_magic(
            &mut $ar.archive,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            $name,
        ) == Status::Fatal
        {
            return ARCHIVE_FATAL;
        }
    };
}

// ---- support_filter / support_compression ----

macro_rules! support {
    ($($name:ident => $f:path),* $(,)?) => {$(
        rd!($name() => |_h, ar| $f(ar).code());
    )*};
}
support! {
    archive_read_support_filter_all => ArchiveRead::support_filter_all,
    archive_read_support_filter_bzip2 => rf::bzip2::support,
    archive_read_support_filter_compress => rf::compress::support,
    archive_read_support_filter_gzip => rf::gzip::support,
    archive_read_support_filter_grzip => rf::grzip::support,
    archive_read_support_filter_lrzip => rf::lrzip::support,
    archive_read_support_filter_lz4 => rf::lz4::support,
    archive_read_support_filter_lzip => rf::xz::support_lzip,
    archive_read_support_filter_lzma => rf::xz::support_lzma,
    archive_read_support_filter_lzop => rf::lzop::support,
    archive_read_support_filter_none => rf::none::support,
    archive_read_support_filter_rpm => rf::rpm::support,
    archive_read_support_filter_uu => rf::uu::support,
    archive_read_support_filter_xz => rf::xz::support,
    archive_read_support_filter_zstd => rf::zstd::support,
    // Deprecated names.
    archive_read_support_compression_all => ArchiveRead::support_filter_all,
    archive_read_support_compression_bzip2 => rf::bzip2::support,
    archive_read_support_compression_compress => rf::compress::support,
    archive_read_support_compression_gzip => rf::gzip::support,
    archive_read_support_compression_lzip => rf::xz::support_lzip,
    archive_read_support_compression_lzma => rf::xz::support_lzma,
    archive_read_support_compression_none => rf::none::support,
    archive_read_support_compression_rpm => rf::rpm::support,
    archive_read_support_compression_uu => rf::uu::support,
    archive_read_support_compression_xz => rf::xz::support,
    // Formats.
    archive_read_support_format_7zip => rfmt::sevenzip::support,
    archive_read_support_format_all => ArchiveRead::support_format_all,
    archive_read_support_format_ar => rfmt::ar::support,
    archive_read_support_format_cab => rfmt::cab::support,
    archive_read_support_format_cpio => rfmt::cpio::support,
    archive_read_support_format_empty => rfmt::empty::support,
    archive_read_support_format_gnutar => rfmt::tar::support_gnutar,
    archive_read_support_format_iso9660 => rfmt::iso9660::support,
    archive_read_support_format_lha => rfmt::lha::support,
    archive_read_support_format_mtree => rfmt::mtree::support,
    archive_read_support_format_rar => rfmt::rar::support,
    archive_read_support_format_rar5 => rfmt::rar5::support,
    archive_read_support_format_raw => rfmt::raw::support,
    archive_read_support_format_tar => rfmt::tar::support,
    archive_read_support_format_warc => rfmt::warc::support,
    archive_read_support_format_xar => rfmt::xar::support,
    archive_read_support_format_zip => rfmt::zip::support,
    archive_read_support_format_zip_streamable => rfmt::zip::support_streamable,
    archive_read_support_format_zip_seekable => rfmt::zip::support_seekable,
}
rd!(archive_read_support_filter_by_code(code: c_int) => |a, ar| ar.support_filter_by_code(code).code());
rd!(archive_read_support_format_by_code(code: c_int) => |a, ar| ar.support_format_by_code(code).code());
rd!(archive_read_set_format(code: c_int) => |a, ar| ar.set_format(code).code());
rd!(archive_read_append_filter(code: c_int) => |a, ar| ar.append_filter(code).code());

rd!(archive_read_support_filter_program(cmd: *const c_char) => |a, ar| {
    match cstring(cmd) { Some(c) => rf::program::support(ar, &c).code(), None => ARCHIVE_FATAL }
});
rd!(archive_read_support_compression_program(cmd: *const c_char) => |a, ar| {
    match cstring(cmd) { Some(c) => rf::program::support(ar, &c).code(), None => ARCHIVE_FATAL }
});
rd!(archive_read_support_filter_program_signature(cmd: *const c_char, sig: *const c_void, n: usize) => |a, ar| {
    match cstring(cmd) {
        Some(c) => rf::program::support_signature(ar, &c, sig_slice(sig, n)).code(),
        None => ARCHIVE_FATAL,
    }
});
rd!(archive_read_support_compression_program_signature(cmd: *const c_char, sig: *const c_void, n: usize) => |a, ar| {
    match cstring(cmd) {
        Some(c) => rf::program::support_signature(ar, &c, sig_slice(sig, n)).code(),
        None => ARCHIVE_FATAL,
    }
});
rd!(archive_read_append_filter_program(cmd: *const c_char) => |a, ar| {
    match cstring(cmd) { Some(c) => ar.append_filter_program(&c).code(), None => ARCHIVE_FATAL }
});
rd!(archive_read_append_filter_program_signature(cmd: *const c_char, sig: *const c_void, n: usize) => |a, ar| {
    match cstring(cmd) {
        Some(c) => ar.append_filter_program_signature(&c, sig_slice(sig, n)).code(),
        None => ARCHIVE_FATAL,
    }
});

unsafe fn sig_slice<'a>(sig: *const c_void, n: usize) -> Option<&'a [u8]> {
    if sig.is_null() {
        None
    } else {
        Some(raw_slice(sig, n))
    }
}

// ---- callback registration ----

macro_rules! set_cb {
    ($name:ident, $field:ident, $ty:ty) => {
        capi! { fn $name(a: *mut Handle, cb: Option<$ty>) -> c_int, ARCHIVE_FATAL => {
            with_read(a, stringify!($name), ARCHIVE_FATAL, |ar| {
                check_new!(ar, stringify!($name));
                if let Some(t) = (*a).rcb.as_ref() { t.$field.set(cb); }
                ARCHIVE_OK
            })
        } }
    };
}
set_cb!(archive_read_set_open_callback, open, OpenCb);
set_cb!(archive_read_set_read_callback, read, ReadCb);
set_cb!(archive_read_set_seek_callback, seek, SeekCb);
set_cb!(archive_read_set_skip_callback, skip, SkipCb);
set_cb!(archive_read_set_close_callback, close, CloseCb);
set_cb!(archive_read_set_switch_callback, switch, SwitchCb);

rd!(archive_read_set_callback_data(data: *mut c_void) => |a, ar| ar.set_source(node(a, data)).code());
rd!(archive_read_set_callback_data2(data: *mut c_void, i: c_uint) => |a, ar| ar.set_source_at(node(a, data), i as usize).code());
rd!(archive_read_add_callback_data(data: *mut c_void, i: c_uint) => |a, ar| ar.add_source(node(a, data), i as usize).code());
rd!(archive_read_append_callback_data(data: *mut c_void) => |a, ar| ar.append_source(node(a, data)).code());
rd!(archive_read_prepend_callback_data(data: *mut c_void) => |a, ar| ar.prepend_source(node(a, data)).code());

// ---- open ----

rd!(archive_read_open1() => |a, ar| {
    check_new!(ar, "archive_read_open");
    ar.archive.clear_error();
    let has_reader = (*a).rcb.as_ref().is_some_and(|t| t.read.get().is_some());
    if !has_reader {
        ar.set_error(EINVAL, "No reader function provided to archive_read_open");
        ar.state = ARCHIVE_STATE_FATAL;
        return ARCHIVE_FATAL;
    }
    if ar.client_nodes() == 0 {
        ar.set_source(node(a, null_mut()));
    }
    ar.open1().code()
});

unsafe fn open_with(
    a: *mut Handle,
    data: *mut c_void,
    open: Option<OpenCb>,
    read: Option<ReadCb>,
    skip: Option<SkipCb>,
    close: Option<CloseCb>,
) -> c_int {
    // C: archive_read_open2 is the five setters followed by archive_read_open1.
    archive_read_set_open_callback(a, open);
    archive_read_set_read_callback(a, read);
    archive_read_set_skip_callback(a, skip);
    archive_read_set_close_callback(a, close);
    archive_read_set_callback_data(a, data);
    archive_read_open1(a)
}

capi! { fn archive_read_open2(a: *mut Handle, data: *mut c_void, open: Option<OpenCb>, read: Option<ReadCb>, skip: Option<SkipCb>, close: Option<CloseCb>) -> c_int, ARCHIVE_FATAL => {
    open_with(a, data, open, read, skip, close)
} }
capi! { fn archive_read_open(a: *mut Handle, data: *mut c_void, open: Option<OpenCb>, read: Option<ReadCb>, close: Option<CloseCb>) -> c_int, ARCHIVE_FATAL => {
    open_with(a, data, open, read, None, close)
} }

rd!(archive_read_open_filename(name: *const c_char, bs: usize) => |a, ar| {
    let n = cstring(name);
    ar.open_filename(n.as_deref().filter(|s| !s.is_empty()), bs).code()
});
rd!(archive_read_open_file(name: *const c_char, bs: usize) => |a, ar| {
    let n = cstring(name);
    ar.open_file(n.as_deref().filter(|s| !s.is_empty()), bs).code()
});
rd!(archive_read_open_filename_w(name: *const crate::strings::wchar_t, bs: usize) => |a, ar| {
    let n = wstring(name);
    ar.open_filename(n.as_deref().filter(|s| !s.is_empty()), bs).code()
});
rd!(archive_read_open_filenames(names: *const *const c_char, bs: usize) => |a, ar| {
    let mut v: Vec<String> = Vec::new();
    if !names.is_null() {
        let mut i = 0;
        while !(*names.add(i)).is_null() {
            v.push(cstring(*names.add(i)).unwrap_or_default().into_owned());
            i += 1;
        }
    }
    let refs: Vec<&str> = v.iter().map(String::as_str).collect();
    ar.open_filenames(&refs, bs).code()
});
rd!(archive_read_open_memory(buff: *const c_void, size: usize) => |a, ar| {
    ar.open_memory(raw_slice(buff, size).to_vec()).code()
});
rd!(archive_read_open_memory2(buff: *const c_void, size: usize, rs: usize) => |a, ar| {
    ar.open_memory2(raw_slice(buff, size).to_vec(), rs).code()
});
rd!(archive_read_open_fd(fd: c_int, bs: usize) => |a, ar| {
    if fd < 0 {
        ar.archive.clear_error();
        ar.set_error(EBADF, format!("Can't stat fd {fd}"));
        return ARCHIVE_FATAL;
    }
    // SAFETY: the fd is the client's; the source releases it with `into_raw_fd` on close.
    let f = File::from_raw_fd(fd);
    ar.open_fd(f, bs).code()
});
rd!(archive_read_open_FILE(file: *mut libc::FILE) => |a, ar| {
    if file.is_null() { return ARCHIVE_FATAL; }
    let fd = libc::dup(libc::fileno(file));
    if fd < 0 {
        ar.set_error(EBADF, "Can't dup FILE");
        return ARCHIVE_FATAL;
    }
    ar.open_file_handle(File::from_raw_fd(fd)).code()
});

// ---- headers / data ----

rd!(archive_read_header_position() -> i64, ARCHIVE_FATAL as i64 => |a, ar| ar.header_position());
rd!(archive_read_has_encrypted_entries() => |a, ar| ar.has_encrypted_entries());
rd!(archive_read_format_capabilities() => |a, ar| ar.format_capabilities());
capi! { fn archive_read_data(a: *mut Handle, buff: *mut c_void, size: usize) -> isize, ARCHIVE_FATAL as isize => {
    let s: &mut [u8] = if buff.is_null() || size == 0 { &mut [] } else { std::slice::from_raw_parts_mut(buff as *mut u8, size) };
    if let Kind::ReadDisk(_) = &(*a).kind {
        return match crate::handle::object_of(a) { Some(o) => crate::disk::disk_read_data(o, s), None => ARCHIVE_FATAL as isize };
    }
    with_read(a, "archive_read_data", ARCHIVE_FATAL as isize, |ar| ar.read_data(s))
} }
rd!(archive_seek_data(offset: i64, whence: c_int) -> i64, ARCHIVE_FATAL as i64 => |a, ar| ar.seek_data(offset, whence));
rd!(archive_read_data_skip() => |a, ar| ar.data_skip().code());
rd!(archive_read_data_into_fd(fd: c_int) => |a, ar| {
    if fd < 0 { ar.set_error(EBADF, "Invalid file descriptor"); return ARCHIVE_FATAL; }
    // SAFETY: the client owns `fd`; `ManuallyDrop` keeps `File` from closing it.
    let mut f = ManuallyDrop::new(File::from_raw_fd(fd));
    ar.data_into_fd(&mut f).code()
});

// ---- options / passphrases ----

fn opt(s: Option<std::borrow::Cow<'_, str>>) -> Option<String> {
    s.map(|c| c.into_owned())
}
rd!(archive_read_set_format_option(m: *const c_char, o: *const c_char, v: *const c_char) => |a, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_format_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
rd!(archive_read_set_filter_option(m: *const c_char, o: *const c_char, v: *const c_char) => |a, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_filter_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
rd!(archive_read_set_option(m: *const c_char, o: *const c_char, v: *const c_char) => |a, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
rd!(archive_read_set_options(s: *const c_char) => |a, ar| {
    let s = opt(cstring(s));
    ar.set_options(s.as_deref()).code()
});
rd!(archive_read_add_passphrase(p: *const c_char) => |a, ar| {
    let p = opt(cstring(p));
    ar.add_passphrase(p.as_deref()).code()
});
rd!(archive_read_set_passphrase_callback(data: *mut c_void, cb: Option<PassphraseCb>) => |a, ar| {
    check_new!(ar, "archive_read_set_passphrase_callback");
    let f = match cb { Some(f) => f, None => return ARCHIVE_OK };
    let side = (*a).side.clone();
    let h = a;
    ar.set_passphrase_callback(Box::new(move |arch: &mut Archive| {
        // SAFETY: client callback; the returned string is copied immediately.
        let p = side.call(arch, || unsafe { f(h, data) });
        unsafe { cstring(p).map(|c| c.into_owned()) }
    })).code()
});

// ---- extraction ----

capi! { fn archive_read_extract(a: *mut Handle, e: *mut Entry, flags: c_int) -> c_int, ARCHIVE_FATAL => {
    with_read(a, "archive_read_extract", ARCHIVE_FATAL, |ar| match e.as_mut() {
        Some(e) => ar.extract(e, flags).code(),
        None => ARCHIVE_FATAL,
    })
} }
capi! { fn archive_read_extract2(a: *mut Handle, e: *mut Entry, ad: *mut Handle) -> c_int, ARCHIVE_FATAL => {
    // The disk writer (`archive_write_disk`) is wired in by crate::disk.
    crate::disk::extract2(a, e, ad)
} }
capi! { fn archive_read_extract_set_skip_file(a: *mut Handle, dev: i64, ino: i64) {
    with_read(a, "archive_read_extract_set_skip_file", (), |ar| ar.extract_set_skip_file(dev, ino))
} }
capi! { fn archive_read_extract_set_progress_callback(a: *mut Handle, cb: Option<unsafe extern "C" fn(*mut c_void)>, data: *mut c_void) {
    with_read(a, "archive_read_extract_set_progress_callback", (), |ar| {
        let side = (*a).side.clone();
        if let Some(f) = cb {
            ar.extract_set_progress_callback(Box::new(move || {
                // SAFETY: client callback.
                let _ = &side;
                unsafe { f(data) }
            }));
        }
    })
} }
