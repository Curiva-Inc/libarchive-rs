//! The libc calls bsdunzip cannot avoid (all unsafe code of this crate lives here).

use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;

extern "C" {
    fn tzset();
}

fn cpath(path: &[u8]) -> Option<CString> {
    CString::new(path.to_vec()).ok()
}

/// `isatty(STDOUT_FILENO)`.
pub fn stdout_is_tty() -> bool {
    // SAFETY: isatty has no memory-safety preconditions.
    unsafe { libc::isatty(1) == 1 }
}

/// `setlocale(LC_ALL, "")`; `false` when it fails.
pub fn setlocale_all() -> bool {
    // SAFETY: the argument is a valid NUL-terminated string; the result is only tested for NULL.
    unsafe { !libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null() }
}

/// `write(STDOUT_FILENO, buf, len)` repeated until everything is written.
/// `Err(errno)` on failure.
pub fn write_stdout(mut buf: &[u8]) -> Result<(), i32> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid readable region of `buf.len()` bytes.
        let n = unsafe { libc::write(1, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.raw_os_error().unwrap_or(libc::EIO));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

fn times(mtime_sec: i64, mtime_nsec: i64) -> [libc::timespec; 2] {
    // ts[0] = now, ts[1] = mtime (C: unzip/bsdunzip.c extract_file)
    // SAFETY: timespec is plain data; all fields are set below.
    let mut ts: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
    ts[0].tv_sec = 0;
    ts[0].tv_nsec = libc::UTIME_NOW;
    ts[1].tv_sec = mtime_sec as libc::time_t;
    ts[1].tv_nsec = mtime_nsec as _;
    ts
}

/// `futimens(fd, {UTIME_NOW, mtime})`; `Err(errno)`.
pub fn futimens(f: &File, mtime_sec: i64, mtime_nsec: i64) -> Result<(), i32> {
    let ts = times(mtime_sec, mtime_nsec);
    // SAFETY: fd is open (borrowed from `f`); `ts` points at two valid timespecs.
    let r = unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// `utimensat(AT_FDCWD, path, {UTIME_NOW, mtime}, AT_SYMLINK_NOFOLLOW)`.
pub fn utimensat_nofollow(path: &[u8], mtime_sec: i64, mtime_nsec: i64) -> Result<(), i32> {
    let Some(c) = cpath(path) else {
        return Err(libc::EINVAL);
    };
    let ts = times(mtime_sec, mtime_nsec);
    // SAFETY: `c` is NUL-terminated; `ts` points at two valid timespecs.
    let r = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// `lchmod(path, mode)` (glibc implements it as `fchmodat(AT_FDCWD, ..., AT_SYMLINK_NOFOLLOW)`).
pub fn lchmod(path: &[u8], mode: u32) -> Result<(), i32> {
    let Some(c) = cpath(path) else {
        return Err(libc::EINVAL);
    };
    // SAFETY: `c` is NUL-terminated.
    let r = unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            c.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// `strftime(buf, 20, fmt, localtime(&t))`; empty when localtime fails or the result does not fit.
pub fn local_strftime(t: i64, fmt: &std::ffi::CStr) -> Vec<u8> {
    let t = t as libc::time_t;
    // SAFETY: tm is plain data, filled by localtime_r.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: tzset has no preconditions; localtime_r gets valid pointers.
    let ok = unsafe {
        tzset();
        !libc::localtime_r(&t, &mut tm).is_null()
    };
    if !ok {
        return Vec::new();
    }
    let mut buf = [0u8; 20];
    // SAFETY: buffer of 20 bytes, fmt NUL-terminated, tm initialised.
    let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), &tm) };
    buf[..n].to_vec()
}
