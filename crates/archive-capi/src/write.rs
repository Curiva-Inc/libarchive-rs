//! The `archive_write_*` functions: writer construction, filters, formats, client sinks, open,
//! options and passphrases. (`header`/`data`/`close`/`free` are the generic ones in common.rs.)

use std::fs::File;
use std::os::fd::FromRawFd;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

use archive::check_magic::archive_check_magic;
use archive::error::*;
use archive::util::*;
use archive::write::filter as wf;
use archive::write::format as wfmt;
use archive::{ArchiveWrite, WriteSink};

use crate::handle::{with_write, Handle, Kind, Side};
use crate::read::PassphraseCb;
use crate::strings::{cstring, wchar_t, wstring};

pub type WriteCb = unsafe extern "C" fn(*mut Handle, *mut c_void, *const c_void, usize) -> isize;
pub type OpenCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> c_int;
pub type CloseCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> c_int;
pub type FreeCb = unsafe extern "C" fn(*mut Handle, *mut c_void) -> c_int;

/// The client sink of `archive_write_open2`.
struct CSink {
    side: Rc<Side>,
    h: *mut Handle,
    data: *mut c_void,
    open: Option<OpenCb>,
    write: Option<WriteCb>,
    close: Option<CloseCb>,
    free: Option<FreeCb>,
}

impl WriteSink for CSink {
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        match self.open {
            None => Status::Ok,
            // SAFETY: client callback.
            Some(f) => Status::from_code(
                self.side
                    .call(&mut a.archive, || unsafe { f(self.h, self.data) }),
            ),
        }
    }
    fn write(&mut self, a: &mut ArchiveWrite, buf: &[u8]) -> isize {
        match self.write {
            None => ARCHIVE_FATAL as isize,
            // SAFETY: client callback; `buf` is valid for the call.
            Some(f) => self.side.call(&mut a.archive, || unsafe {
                f(self.h, self.data, buf.as_ptr() as *const c_void, buf.len())
            }),
        }
    }
    fn close(&mut self, a: &mut ArchiveWrite) -> Status {
        match self.close {
            None => Status::Ok,
            // SAFETY: client callback.
            Some(f) => Status::from_code(
                self.side
                    .call(&mut a.archive, || unsafe { f(self.h, self.data) }),
            ),
        }
    }
    fn free(&mut self, a: &mut ArchiveWrite) -> Status {
        match self.free {
            None => Status::Ok,
            // SAFETY: client callback.
            Some(f) => Status::from_code(
                self.side
                    .call(&mut a.archive, || unsafe { f(self.h, self.data) }),
            ),
        }
    }
}

/// `archive_write_open_memory`: the client's own buffer plus the `*used` counter.
struct UserMemSink {
    buff: *mut u8,
    size: usize,
    used: usize,
    client_size: *mut usize,
}
impl WriteSink for UserMemSink {
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        self.used = 0;
        if !self.client_size.is_null() {
            // SAFETY: the client passed a valid `size_t *`.
            unsafe { *self.client_size = 0 };
        }
        if a.get_bytes_in_last_block() == -1 {
            a.set_bytes_in_last_block(1);
        }
        Status::Ok
    }
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        if self.used + data.len() > self.size {
            a.set_error(ENOMEM, "Buffer exhausted");
            return ARCHIVE_FATAL as isize;
        }
        // SAFETY: `buff` holds `size` writable bytes and `used + len <= size`.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.buff.add(self.used), data.len())
        };
        self.used += data.len();
        if !self.client_size.is_null() {
            // SAFETY: as above.
            unsafe { *self.client_size = self.used };
        }
        data.len() as isize
    }
}

capi! { fn archive_write_new() -> *mut Handle, null_mut() => {
    Handle::new(Kind::Write(Box::new(ArchiveWrite::new())))
} }

macro_rules! wr {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty, $fatal:expr => |$h:ident, $ar:ident| $body:expr) => {
        capi! { fn $name($h: *mut Handle $(, $arg: $ty)*) -> $ret, $fatal => {
            with_write($h, stringify!($name), $fatal, |$ar| $body)
        } }
    };
    ($name:ident ( $($arg:ident : $ty:ty),* ) => |$h:ident, $ar:ident| $body:expr) => {
        wr!($name($($arg: $ty),*) -> c_int, ARCHIVE_FATAL => |$h, $ar| $body);
    };
}

wr!(archive_write_set_bytes_per_block(n: c_int) => |_h, ar| ar.set_bytes_per_block(n).code());
wr!(archive_write_get_bytes_per_block() => |_h, ar| ar.get_bytes_per_block());
wr!(archive_write_set_bytes_in_last_block(n: c_int) => |_h, ar| ar.set_bytes_in_last_block(n).code());
wr!(archive_write_get_bytes_in_last_block() => |_h, ar| ar.get_bytes_in_last_block());
wr!(archive_write_set_skip_file(dev: i64, ino: i64) => |_h, ar| ar.set_skip_file(dev, ino).code());
wr!(archive_write_fail() => |_h, ar| ar.fail());

// ---- filters ----

macro_rules! add_filter {
    ($($name:ident => $f:path),* $(,)?) => {$(
        wr!($name() => |_h, ar| $f(ar).code());
    )*};
}
add_filter! {
    archive_write_add_filter_b64encode => wf::b64encode::add,
    archive_write_add_filter_bzip2 => wf::bzip2::add,
    archive_write_add_filter_compress => wf::compress::add,
    archive_write_add_filter_grzip => wf::grzip::add,
    archive_write_add_filter_gzip => wf::gzip::add,
    archive_write_add_filter_lrzip => wf::lrzip::add,
    archive_write_add_filter_lz4 => wf::lz4::add,
    archive_write_add_filter_lzip => wf::xz::add_lzip,
    archive_write_add_filter_lzma => wf::xz::add_lzma,
    archive_write_add_filter_lzop => wf::lzop::add,
    archive_write_add_filter_none => wf::none::add,
    archive_write_add_filter_uuencode => wf::uuencode::add,
    archive_write_add_filter_xz => wf::xz::add,
    archive_write_add_filter_zstd => wf::zstd::add,
}

/// Deprecated `archive_write_set_compression_*`: drop the filters, then add one.
macro_rules! set_compression {
    ($($name:ident => $f:path),* $(,)?) => {$(
        wr!($name() => |_h, ar| { ar.filters_free(); $f(ar).code() });
    )*};
}
set_compression! {
    archive_write_set_compression_bzip2 => wf::bzip2::add,
    archive_write_set_compression_compress => wf::compress::add,
    archive_write_set_compression_gzip => wf::gzip::add,
    archive_write_set_compression_lzip => wf::xz::add_lzip,
    archive_write_set_compression_lzma => wf::xz::add_lzma,
    archive_write_set_compression_none => wf::none::add,
    archive_write_set_compression_xz => wf::xz::add,
}
wr!(archive_write_add_filter(code: c_int) => |_h, ar| ar.add_filter_by_code(code).code());
wr!(archive_write_add_filter_by_name(name: *const c_char) => |_h, ar| {
    match cstring(name) { Some(n) => ar.add_filter_by_name(&n).code(), None => ARCHIVE_FATAL }
});
wr!(archive_write_add_filter_program(cmd: *const c_char) => |_h, ar| {
    match cstring(cmd) { Some(c) => wf::program::add(ar, &c).code(), None => ARCHIVE_FATAL }
});
wr!(archive_write_set_compression_program(cmd: *const c_char) => |_h, ar| {
    ar.filters_free();
    match cstring(cmd) { Some(c) => wf::program::add(ar, &c).code(), None => ARCHIVE_FATAL }
});

// ---- formats ----

macro_rules! set_format {
    ($($name:ident => $f:path),* $(,)?) => {$(
        wr!($name() => |_h, ar| $f(ar).code());
    )*};
}
set_format! {
    archive_write_set_format_7zip => wfmt::sevenzip::set_format,
    archive_write_set_format_ar_bsd => wfmt::ar::set_format_ar_bsd,
    archive_write_set_format_ar_svr4 => wfmt::ar::set_format_ar_svr4,
    archive_write_set_format_cpio => wfmt::cpio::set_format,
    archive_write_set_format_cpio_bin => wfmt::cpio_binary::set_format_cpio_bin,
    archive_write_set_format_cpio_newc => wfmt::cpio_newc::set_format,
    archive_write_set_format_cpio_odc => wfmt::cpio_odc::set_format,
    archive_write_set_format_cpio_pwb => wfmt::cpio_binary::set_format_cpio_pwb,
    archive_write_set_format_gnutar => wfmt::gnutar::set_format,
    archive_write_set_format_iso9660 => wfmt::iso9660::set_format,
    archive_write_set_format_mtree => wfmt::mtree::set_format,
    archive_write_set_format_mtree_classic => wfmt::mtree::set_format_mtree_classic,
    archive_write_set_format_pax => wfmt::pax::set_format,
    archive_write_set_format_pax_restricted => wfmt::pax::set_format_pax_restricted,
    archive_write_set_format_raw => wfmt::raw::set_format,
    archive_write_set_format_shar => wfmt::shar::set_format,
    archive_write_set_format_shar_dump => wfmt::shar::set_format_shar_dump,
    archive_write_set_format_ustar => wfmt::ustar::set_format,
    archive_write_set_format_v7tar => wfmt::v7tar::set_format,
    archive_write_set_format_warc => wfmt::warc::set_format,
    archive_write_set_format_xar => wfmt::xar::set_format,
    archive_write_set_format_zip => wfmt::zip::set_format,
}
wr!(archive_write_set_format(code: c_int) => |_h, ar| ar.set_format_by_code(code).code());
wr!(archive_write_set_format_by_name(name: *const c_char) => |_h, ar| {
    match cstring(name) { Some(n) => ar.set_format_by_name(&n).code(), None => ARCHIVE_FATAL }
});
wr!(archive_write_set_format_filter_by_ext(name: *const c_char) => |_h, ar| {
    match cstring(name) { Some(n) => ar.set_format_filter_by_ext(&n).code(), None => ARCHIVE_FATAL }
});
wr!(archive_write_set_format_filter_by_ext_def(name: *const c_char, def: *const c_char) => |_h, ar| {
    match cstring(name) {
        Some(n) => {
            let d = cstring(def);
            ar.set_format_filter_by_ext_def(&n, d.as_deref()).code()
        }
        None => ARCHIVE_FATAL,
    }
});

/// `archive_write_zip_set_compression_*`: select the zip method through the format option.
fn zip_compression(ar: &mut ArchiveWrite, name: &str, value: &str) -> c_int {
    if archive_check_magic(
        &mut ar.archive,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW | ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
        name,
    ) == Status::Fatal
    {
        return ARCHIVE_FATAL;
    }
    if ar.archive.archive_format != ARCHIVE_FORMAT_ZIP {
        ar.set_error(
            ARCHIVE_ERRNO_MISC,
            format!("Can only use {name} with zip format"),
        );
        return ARCHIVE_FATAL;
    }
    // The C setters poke `zip->requested_compression` directly in any of NEW/HEADER/DATA, whereas
    // the option route insists on NEW: present the archive as NEW for the duration of the call.
    let saved = ar.archive.state;
    ar.archive.state = ARCHIVE_STATE_NEW;
    let r = ar.set_format_option(Some("zip"), Some("compression"), Some(value));
    ar.archive.state = saved;
    r.code()
}
macro_rules! zipc {
    ($($name:ident => $v:expr),* $(,)?) => {$(
        wr!($name() => |_h, ar| zip_compression(ar, stringify!($name), $v));
    )*};
}
zipc! {
    archive_write_zip_set_compression_deflate => "deflate",
    archive_write_zip_set_compression_store => "store",
    archive_write_zip_set_compression_lzma => "lzma",
    archive_write_zip_set_compression_xz => "xz",
    archive_write_zip_set_compression_bzip2 => "bzip2",
    archive_write_zip_set_compression_zstd => "zstd",
}

// ---- open ----

capi! { fn archive_write_open2(a: *mut Handle, data: *mut c_void, open: Option<OpenCb>, write: Option<WriteCb>, close: Option<CloseCb>, free: Option<FreeCb>) -> c_int, ARCHIVE_FATAL => {
    with_write(a, "archive_write_open", ARCHIVE_FATAL, |ar| {
        ar.open(Box::new(CSink { side: (*a).side.clone(), h: a, data, open, write, close, free })).code()
    })
} }
capi! { fn archive_write_open(a: *mut Handle, data: *mut c_void, open: Option<OpenCb>, write: Option<WriteCb>, close: Option<CloseCb>) -> c_int, ARCHIVE_FATAL => {
    archive_write_open2(a, data, open, write, close, None)
} }
wr!(archive_write_open_fd(fd: c_int) => |_h, ar| {
    if fd < 0 {
        ar.archive.clear_error();
        ar.set_error(EBADF, format!("Failed to open fd {fd}"));
        return ARCHIVE_FATAL;
    }
    // SAFETY: the client owns `fd`; the sink releases it with `into_raw_fd` on close.
    ar.open_fd(File::from_raw_fd(fd)).code()
});
wr!(archive_write_open_filename(name: *const c_char) => |_h, ar| {
    let n = cstring(name);
    ar.open_filename(n.as_deref().filter(|s| !s.is_empty())).code()
});
wr!(archive_write_open_file(name: *const c_char) => |_h, ar| {
    let n = cstring(name);
    ar.open_file(n.as_deref().filter(|s| !s.is_empty())).code()
});
wr!(archive_write_open_filename_w(name: *const wchar_t) => |_h, ar| {
    let n = wstring(name);
    ar.open_filename(n.as_deref().filter(|s| !s.is_empty())).code()
});
wr!(archive_write_open_FILE(file: *mut libc::FILE) => |_h, ar| {
    if file.is_null() { return ARCHIVE_FATAL; }
    libc::fflush(file);
    let fd = libc::dup(libc::fileno(file));
    if fd < 0 {
        ar.set_error(EBADF, "Can't dup FILE");
        return ARCHIVE_FATAL;
    }
    ar.open_file_handle(File::from_raw_fd(fd)).code()
});
wr!(archive_write_open_memory(buff: *mut c_void, size: usize, used: *mut usize) => |_h, ar| {
    ar.open(Box::new(UserMemSink { buff: buff as *mut u8, size, used: 0, client_size: used })).code()
});

// ---- options / passphrase ----

fn opt(s: Option<std::borrow::Cow<'_, str>>) -> Option<String> {
    s.map(|c| c.into_owned())
}
wr!(archive_write_set_format_option(m: *const c_char, o: *const c_char, v: *const c_char) => |_h, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_format_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
wr!(archive_write_set_filter_option(m: *const c_char, o: *const c_char, v: *const c_char) => |_h, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_filter_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
wr!(archive_write_set_option(m: *const c_char, o: *const c_char, v: *const c_char) => |_h, ar| {
    let (m, o, v) = (opt(cstring(m)), opt(cstring(o)), opt(cstring(v)));
    ar.set_option(m.as_deref(), o.as_deref(), v.as_deref()).code()
});
wr!(archive_write_set_options(s: *const c_char) => |_h, ar| {
    let s = opt(cstring(s));
    ar.set_options(s.as_deref()).code()
});
wr!(archive_write_set_passphrase(p: *const c_char) => |_h, ar| {
    let p = opt(cstring(p));
    ar.set_passphrase(p.as_deref()).code()
});
wr!(archive_write_set_passphrase_callback(data: *mut c_void, cb: Option<PassphraseCb>) => |a, ar| {
    let f = match cb { Some(f) => f, None => return ARCHIVE_OK };
    let side = (*a).side.clone();
    let h = a;
    ar.set_passphrase_callback(Box::new(move |arch: &mut Archive| {
        // SAFETY: client callback; the returned string is copied immediately.
        let p = side.call(arch, || unsafe { f(h, data) });
        unsafe { cstring(p).map(|c| c.into_owned()) }
    })).code()
});
