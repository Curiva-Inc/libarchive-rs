//! The libc calls bsdcpio cannot avoid (signals, locale, passwd/group lookup, utimes, strftime).
//! This is the only file of the crate with `unsafe`; each block carries its `// SAFETY:`.

use std::ffi::{CStr, CString};

/// `sigaction(SIGPIPE, SIG_IGN)` and `sigaction(SIGCHLD, SIG_DFL)`.
// C: cpio/cpio.c:main (HAVE_SIGACTION block)
pub fn setup_signals() {
    // SAFETY: `sa` is fully initialised (zeroed, then mask and handler set) and the pointers
    // passed to sigemptyset/sigaction are valid for the duration of the calls.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        sa.sa_sigaction = libc::SIG_IGN;
        libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut());
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
    }
}

/// `setlocale(LC_ALL, "") != NULL`.
pub fn setlocale_default() -> bool {
    let empty = CString::new("").expect("no NUL");
    // SAFETY: `empty` is a valid NUL-terminated string that outlives the call.
    unsafe { !libc::setlocale(libc::LC_ALL, empty.as_ptr()).is_null() }
}

/// `geteuid()`.
pub fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn set_errno(v: i32) {
    // SAFETY: `__errno_location` returns the valid thread-local errno slot.
    unsafe { *libc::__errno_location() = v }
}

fn get_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `getpwnam(name)`: `(pw_uid, pw_gid, pw_name)`.
pub fn getpwnam(name: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let c = CString::new(name).ok()?;
    // SAFETY: `c` is a valid C string; the returned record (static storage) is read
    // immediately and `pw_name` is a valid NUL-terminated string when the record is non-null.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            return None;
        }
        Some((
            (*pw).pw_uid,
            (*pw).pw_gid,
            CStr::from_ptr((*pw).pw_name).to_bytes().to_vec(),
        ))
    }
}

/// `getgrnam(name)`: `(gr_gid, gr_name)`.
pub fn getgrnam(name: &[u8]) -> Option<(u32, Vec<u8>)> {
    let c = CString::new(name).ok()?;
    // SAFETY: as in `getpwnam`.
    unsafe {
        let gr = libc::getgrnam(c.as_ptr());
        if gr.is_null() {
            return None;
        }
        Some((
            (*gr).gr_gid,
            CStr::from_ptr((*gr).gr_name).to_bytes().to_vec(),
        ))
    }
}

/// `getpwuid(uid)` with `errno = 0` beforehand: `(name, errno after the call)`.
pub fn getpwuid(uid: u32) -> (Option<Vec<u8>>, i32) {
    set_errno(0);
    // SAFETY: getpwuid has no pointer arguments; the record is read immediately.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return (None, get_errno());
        }
        (Some(CStr::from_ptr((*pw).pw_name).to_bytes().to_vec()), 0)
    }
}

/// `getgrgid(gid)` with `errno = 0` beforehand: `(name, errno after the call)`.
pub fn getgrgid(gid: u32) -> (Option<Vec<u8>>, i32) {
    set_errno(0);
    // SAFETY: as in `getpwuid`.
    unsafe {
        let gr = libc::getgrgid(gid);
        if gr.is_null() {
            return (None, get_errno());
        }
        (Some(CStr::from_ptr((*gr).gr_name).to_bytes().to_vec()), 0)
    }
}

/// `localtime_r` + `strftime(date, 32, fmt, &tm)`; `None` when `localtime_r` fails.
// DEVIATION: when the result does not fit in 32 bytes strftime returns 0 and C prints the
// unspecified buffer; this returns an empty string.
pub fn localtime_strftime(t: i64, fmt: &[u8]) -> Option<Vec<u8>> {
    let cfmt = CString::new(fmt).ok()?;
    let tt: libc::time_t = t as libc::time_t;
    let mut buf = [0u8; 32];
    // SAFETY: `tm` is zero-initialised plain data; all pointers are valid for the calls and
    // `buf` is 32 bytes, the size passed to strftime.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&tt, &mut tm).is_null() {
            return None;
        }
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            cfmt.as_ptr(),
            &tm,
        );
        Some(buf[..n].to_vec())
    }
}

fn timevals(atime: (i64, i64), mtime: (i64, i64)) -> [libc::timeval; 2] {
    [
        libc::timeval {
            tv_sec: atime.0 as libc::time_t,
            tv_usec: (atime.1 / 1000) as libc::suseconds_t,
        },
        libc::timeval {
            tv_sec: mtime.0 as libc::time_t,
            tv_usec: (mtime.1 / 1000) as libc::suseconds_t,
        },
    ]
}

/// `futimes(fd, times) == 0`; `atime`/`mtime` are `(seconds, nanoseconds)`.
pub fn futimes(fd: i32, atime: (i64, i64), mtime: (i64, i64)) -> bool {
    let times = timevals(atime, mtime);
    // SAFETY: `times` is an array of two valid timevals; `fd` is an open descriptor owned by
    // the caller (an invalid one just makes the call fail).
    unsafe { libc::futimes(fd, times.as_ptr()) == 0 }
}

/// `lutimes(name, times)`: `Ok` or the errno.
pub fn lutimes(name: &[u8], atime: (i64, i64), mtime: (i64, i64)) -> Result<(), i32> {
    let times = timevals(atime, mtime);
    let c = CString::new(name).map_err(|_| libc::EINVAL)?;
    // SAFETY: `c` is a valid C string and `times` holds two valid timevals.
    if unsafe { libc::lutimes(c.as_ptr(), times.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(get_errno())
    }
}
