//! The opaque `struct archive`.

use std::cell::{Cell, RefCell};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use archive::check_magic::archive_check_magic;
use archive::error::ARCHIVE_ERRNO_MISC;
use archive::util::*;
use archive::virtual_::ArchiveObject;
use archive::{ArchiveRead, ArchiveWrite};

/// Placeholder object for the archive kinds whose Rust port is not wired in yet
/// (`archive_read_disk`, `archive_write_disk`, `archive_match`): it has the right magic so the
/// generic accessors (`archive_errno`, `archive_free`, ...) work, every real operation fails.
pub struct Stub {
    pub archive: Archive,
    /// Pending C lookup/callback state owned by the stub (kept alive until free).
    pub cleanup: Vec<Box<dyn FnOnce()>>,
}

pub enum Kind {
    Read(Box<ArchiveRead>),
    Write(Box<ArchiveWrite>),
    Stub(Box<Stub>),
    /// Freed (only ever observed through a use-after-free in the client).
    Dead,
}

/// Mailbox for errors set from inside client callbacks (see crate docs).
#[derive(Default)]
pub struct Side {
    depth: Cell<u32>,
    pending: RefCell<Vec<Pending>>,
}

pub enum Pending {
    Set(i32, Option<String>),
    Clear,
}

impl Side {
    pub fn in_callback(&self) -> bool {
        self.depth.get() > 0
    }
    pub fn push(&self, p: Pending) {
        self.pending.borrow_mut().push(p);
    }
    /// Run a client callback: errors it sets are applied to `a` afterwards, in order.
    pub fn call<R>(&self, a: &mut Archive, f: impl FnOnce() -> R) -> R {
        self.depth.set(self.depth.get() + 1);
        let r = f();
        self.depth.set(self.depth.get() - 1);
        let pend: Vec<Pending> = std::mem::take(&mut *self.pending.borrow_mut());
        for p in pend {
            match p {
                Pending::Set(errno, Some(m)) => a.set_error(errno, m),
                Pending::Set(errno, None) => a.set_errno_only(errno),
                Pending::Clear => a.clear_error(),
            }
        }
        r
    }
}

/// Per-handle C-string storage for getters that return a pointer.
#[derive(Default)]
pub struct Bufs {
    pub error: Vec<u8>,
    pub scratch: Vec<u8>,
}

pub struct Handle {
    pub kind: Kind,
    pub side: Rc<Side>,
    pub bufs: Bufs,
    /// Callback table of a read archive created through the C ABI.
    pub rcb: Option<Rc<crate::read::ReadCbs>>,
}

impl Handle {
    pub fn new(kind: Kind) -> *mut Handle {
        Box::into_raw(Box::new(Handle {
            kind,
            side: Rc::new(Side::default()),
            bufs: Bufs::default(),
            rcb: None,
        }))
    }

    pub fn archive(&self) -> Option<&Archive> {
        match &self.kind {
            Kind::Read(r) => Some(&r.archive),
            Kind::Write(w) => Some(&w.archive),
            Kind::Stub(s) => Some(&s.archive),
            Kind::Dead => None,
        }
    }

    pub fn archive_mut(&mut self) -> Option<&mut Archive> {
        match &mut self.kind {
            Kind::Read(r) => Some(&mut r.archive),
            Kind::Write(w) => Some(&mut w.archive),
            Kind::Stub(s) => Some(&mut s.archive),
            Kind::Dead => None,
        }
    }
}

/// `&mut` to the archive header of `a` through a raw pointer, touching only the `kind` field.
pub unsafe fn archive_of<'a>(a: *mut Handle) -> Option<&'a mut Archive> {
    if a.is_null() {
        return None;
    }
    // SAFETY: `a` came from `Handle::new`; only the `kind` field is borrowed.
    match &mut (*a).kind {
        Kind::Read(r) => Some(&mut r.archive),
        Kind::Write(w) => Some(&mut w.archive),
        Kind::Stub(s) => Some(&mut s.archive),
        Kind::Dead => None,
    }
}

/// The vtable view of a read / write handle, borrowing only its `kind` field.
pub unsafe fn object_of<'a>(a: *mut Handle) -> Option<&'a mut dyn ArchiveObject> {
    if a.is_null() {
        return None;
    }
    // SAFETY: see `archive_of`.
    match &mut (*a).kind {
        Kind::Read(r) => Some(&mut **r as &mut dyn ArchiveObject),
        Kind::Write(w) => Some(&mut **w as &mut dyn ArchiveObject),
        _ => None,
    }
}

/// Run `f` on the read archive `a`, or fail like `archive_check_magic` does for a handle of the
/// wrong kind (and for `NULL`).
pub unsafe fn with_read<R>(
    a: *mut Handle,
    name: &str,
    fatal: R,
    f: impl FnOnce(&mut ArchiveRead) -> R,
) -> R {
    if a.is_null() {
        return fatal;
    }
    // SAFETY: see `archive_of`.
    match &mut (*a).kind {
        Kind::Read(r) => f(r),
        Kind::Dead => fatal,
        _ => {
            if let Some(ar) = archive_of(a) {
                archive_check_magic(ar, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_ANY, name);
            }
            fatal
        }
    }
}

/// As [`with_read`] for write archives.
pub unsafe fn with_write<R>(
    a: *mut Handle,
    name: &str,
    fatal: R,
    f: impl FnOnce(&mut ArchiveWrite) -> R,
) -> R {
    if a.is_null() {
        return fatal;
    }
    // SAFETY: see `archive_of`.
    match &mut (*a).kind {
        Kind::Write(w) => f(w),
        Kind::Dead => fatal,
        _ => {
            if let Some(ar) = archive_of(a) {
                archive_check_magic(ar, ARCHIVE_WRITE_MAGIC, ARCHIVE_STATE_ANY, name);
            }
            fatal
        }
    }
}

/// Apply an error to handle `a`, going through the callback mailbox when called re-entrantly.
pub unsafe fn set_error_on(a: *mut Handle, errno: i32, msg: Option<String>) {
    if a.is_null() {
        return;
    }
    // SAFETY: shared borrow of the `side` field only.
    let side = &(*a).side;
    if side.in_callback() {
        side.push(Pending::Set(errno, msg));
        return;
    }
    if let Some(ar) = archive_of(a) {
        match msg {
            Some(m) => ar.set_error(errno, m),
            None => ar.set_errno_only(errno),
        }
    }
}

/// Run an entry point body; a panic becomes `fatal` with a message on the handle.
pub fn guard<R>(name: &'static str, a: *mut Handle, fatal: R, f: impl FnOnce() -> R) -> R {
    sync_locale();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => {
            let msg = if let Some(s) = p.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = p.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            // SAFETY: `a` is the handle the entry point was called with (or NULL).
            unsafe {
                if let Some(ar) = archive_of(a) {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("Internal error: panic in {name}: {msg}"),
                    );
                    ar.state = ARCHIVE_STATE_FATAL;
                }
            }
            fatal
        }
    }
}

/// `const char *` of the error string of `a` (valid until the next call on this handle).
pub unsafe fn error_cstr(a: *mut Handle) -> *const c_char {
    if a.is_null() {
        return std::ptr::null();
    }
    // SAFETY: disjoint field borrows of `kind` (shared) and `bufs` (mutable).
    let h = &mut *a;
    let ar = match &h.kind {
        Kind::Read(r) => &r.archive,
        Kind::Write(w) => &w.archive,
        Kind::Stub(s) => &s.archive,
        Kind::Dead => return std::ptr::null(),
    };
    match ar.error_string() {
        Some(s) => crate::strings::fill_buf(&mut h.bufs.error, s.as_bytes()),
        None => std::ptr::null(),
    }
}

/// Mirror the C program's `LC_CTYPE` (set with `setlocale`) into the port's locale model.
fn sync_locale() {
    use archive::string::{locale, set_locale, Locale};
    // SAFETY: `setlocale(cat, NULL)` only queries; the returned string is read immediately.
    let want = unsafe {
        let p = libc::setlocale(libc::LC_CTYPE, std::ptr::null());
        if p.is_null() {
            return;
        }
        let name = std::ffi::CStr::from_ptr(p).to_bytes();
        let up = name.to_ascii_uppercase();
        if up == b"C" || up == b"POSIX" {
            Locale::C
        } else {
            Locale::Utf8
        }
    };
    if locale() != want {
        set_locale(want);
    }
}
