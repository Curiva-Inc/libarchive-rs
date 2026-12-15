//! Thin safe wrappers over the `libc` system calls used by the disk layer.
//!
//! Every wrapper keeps the C convention of the call it wraps (`-1` and `errno` on failure) so the
//! ported libarchive code can stay line-for-line; [`errno`] must be read right after the failing
//! call.  Paths are byte strings; a path is cut at its first NUL byte, as a C string would be.
//!
//! This is the only place (with the lookup and ACL files) that contains `unsafe`.

use std::ffi::CString;

/// `errno` of the calling thread.
pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Set `errno` of the calling thread.
pub fn set_errno(e: i32) {
    // SAFETY: __errno_location returns a valid pointer to the thread-local errno.
    unsafe {
        *libc::__errno_location() = e;
    }
}

/// A path as a C string (cut at the first NUL byte).
pub fn cpath(p: &[u8]) -> CString {
    let n = p.iter().position(|&c| c == 0).unwrap_or(p.len());
    // SAFETY-free: no NUL bytes remain inside p[..n].
    CString::new(&p[..n]).unwrap_or_default()
}

/// An all-zero `struct stat`.
pub fn zeroed_stat() -> libc::stat {
    // SAFETY: `struct stat` is plain old data; all-zero is a valid value.
    unsafe { std::mem::zeroed() }
}

pub const AT_FDCWD: i32 = libc::AT_FDCWD;
pub const AT_SYMLINK_NOFOLLOW: i32 = libc::AT_SYMLINK_NOFOLLOW;

pub fn s_isdir(m: u32) -> bool {
    (m & libc::S_IFMT as u32) == libc::S_IFDIR as u32
}
pub fn s_isreg(m: u32) -> bool {
    (m & libc::S_IFMT as u32) == libc::S_IFREG as u32
}
pub fn s_islnk(m: u32) -> bool {
    (m & libc::S_IFMT as u32) == libc::S_IFLNK as u32
}

pub fn open(path: &[u8], flags: i32, mode: u32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is a valid NUL-terminated string.
    unsafe { libc::open(c.as_ptr(), flags, mode as libc::c_uint) }
}

pub fn openat(dirfd: i32, path: &[u8], flags: i32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is a valid NUL-terminated string.
    unsafe { libc::openat(dirfd, c.as_ptr(), flags, 0 as libc::c_uint) }
}

pub fn close(fd: i32) -> i32 {
    // SAFETY: closing a descriptor number has no memory-safety requirement.
    unsafe { libc::close(fd) }
}

pub fn read(fd: i32, buf: &mut [u8]) -> isize {
    // SAFETY: buf is a valid writable region of buf.len() bytes.
    unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) as isize }
}

pub fn write(fd: i32, buf: &[u8]) -> isize {
    // SAFETY: buf is a valid readable region of buf.len() bytes.
    unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) as isize }
}

pub fn lseek(fd: i32, off: i64, whence: i32) -> i64 {
    // SAFETY: plain system call.
    unsafe { libc::lseek(fd, off as libc::off_t, whence) as i64 }
}

pub fn ftruncate(fd: i32, len: i64) -> i32 {
    // SAFETY: plain system call.
    unsafe { libc::ftruncate(fd, len as libc::off_t) }
}

pub fn fstat(fd: i32) -> Result<libc::stat, i32> {
    let mut st = zeroed_stat();
    // SAFETY: st is a valid out-pointer.
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Ok(st)
    } else {
        Err(errno())
    }
}

pub fn stat(path: &[u8]) -> Result<libc::stat, i32> {
    let c = cpath(path);
    let mut st = zeroed_stat();
    // SAFETY: c is NUL-terminated and st is a valid out-pointer.
    if unsafe { libc::stat(c.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(errno())
    }
}

pub fn lstat(path: &[u8]) -> Result<libc::stat, i32> {
    let c = cpath(path);
    let mut st = zeroed_stat();
    // SAFETY: c is NUL-terminated and st is a valid out-pointer.
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(errno())
    }
}

pub fn fstatat(dirfd: i32, path: &[u8], flags: i32) -> Result<libc::stat, i32> {
    let c = cpath(path);
    let mut st = zeroed_stat();
    // SAFETY: c is NUL-terminated and st is a valid out-pointer.
    if unsafe { libc::fstatat(dirfd, c.as_ptr(), &mut st, flags) } == 0 {
        Ok(st)
    } else {
        Err(errno())
    }
}

pub fn mkdir(path: &[u8], mode: u32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::mkdir(c.as_ptr(), mode as libc::mode_t) }
}

pub fn rmdir(path: &[u8]) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::rmdir(c.as_ptr()) }
}

pub fn unlink(path: &[u8]) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::unlink(c.as_ptr()) }
}

pub fn unlinkat(dirfd: i32, path: &[u8], flags: i32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::unlinkat(dirfd, c.as_ptr(), flags) }
}

pub fn rename(from: &[u8], to: &[u8]) -> i32 {
    let a = cpath(from);
    let b = cpath(to);
    // SAFETY: both are NUL-terminated.
    unsafe { libc::rename(a.as_ptr(), b.as_ptr()) }
}

pub fn symlink(target: &[u8], linkpath: &[u8]) -> i32 {
    let a = cpath(target);
    let b = cpath(linkpath);
    // SAFETY: both are NUL-terminated.
    unsafe { libc::symlink(a.as_ptr(), b.as_ptr()) }
}

pub fn linkat(old: &[u8], new: &[u8], flags: i32) -> i32 {
    let a = cpath(old);
    let b = cpath(new);
    // SAFETY: both are NUL-terminated.
    unsafe { libc::linkat(libc::AT_FDCWD, a.as_ptr(), libc::AT_FDCWD, b.as_ptr(), flags) }
}

pub fn mknod(path: &[u8], mode: u32, dev: u64) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::mknod(c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) }
}

pub fn mkfifo(path: &[u8], mode: u32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::mkfifo(c.as_ptr(), mode as libc::mode_t) }
}

pub fn fchmod(fd: i32, mode: u32) -> i32 {
    // SAFETY: plain system call.
    unsafe { libc::fchmod(fd, mode as libc::mode_t) }
}

pub fn chmod(path: &[u8], mode: u32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) }
}

/// glibc `lchmod`: `fchmodat(AT_FDCWD, path, mode, AT_SYMLINK_NOFOLLOW)`.
pub fn lchmod(path: &[u8], mode: u32) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) }
}

pub fn fchown(fd: i32, uid: i64, gid: i64) -> i32 {
    // SAFETY: plain system call; ids are converted like the C implicit conversion.
    unsafe { libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) }
}

pub fn lchown(path: &[u8], uid: i64, gid: i64) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) }
}

pub fn umask(mask: u32) -> u32 {
    // SAFETY: umask cannot fail.
    unsafe { libc::umask(mask as libc::mode_t) as u32 }
}

/// `umask(a->user_umask = umask(0))`: read the process umask without changing it.
pub fn get_umask() -> u32 {
    let m = umask(0);
    umask(m);
    m
}

pub fn geteuid() -> i64 {
    // SAFETY: cannot fail.
    unsafe { libc::geteuid() as i64 }
}

pub fn time_now() -> i64 {
    // SAFETY: time(NULL) cannot fail in a way that matters.
    unsafe { libc::time(std::ptr::null_mut()) as i64 }
}

pub fn fchdir(fd: i32) -> i32 {
    // SAFETY: plain system call.
    unsafe { libc::fchdir(fd) }
}

pub fn chdir(path: &[u8]) -> i32 {
    let c = cpath(path);
    // SAFETY: c is NUL-terminated.
    unsafe { libc::chdir(c.as_ptr()) }
}

/// `futimens` / `utimensat(AT_FDCWD, name, ts, AT_SYMLINK_NOFOLLOW)`.
pub fn set_file_times(fd: i32, name: &[u8], atime: i64, atime_nsec: i64, mtime: i64, mtime_nsec: i64) -> i32 {
    let ts = [
        libc::timespec {
            tv_sec: atime as libc::time_t,
            tv_nsec: atime_nsec as _,
        },
        libc::timespec {
            tv_sec: mtime as libc::time_t,
            tv_nsec: mtime_nsec as _,
        },
    ];
    if fd >= 0 {
        // SAFETY: ts is a valid array of two timespecs.
        return unsafe { libc::futimens(fd, ts.as_ptr()) };
    }
    let c = cpath(name);
    // SAFETY: c is NUL-terminated and ts is a valid array of two timespecs.
    unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) }
}

/// `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` (`_IOR('f', 1, long)` / `_IOW('f', 2, long)`).
pub const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
pub const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;

/// `ioctl(fd, FS_IOC_GETFLAGS, &flags)`; returns the flags.
pub fn fs_get_flags(fd: i32) -> Result<i32, i32> {
    let mut v: libc::c_int = 0;
    // SAFETY: the request reads/writes one int; v is a valid out-pointer.
    let r = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut v as *mut libc::c_int) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(v)
    }
}

/// `ioctl(fd, FS_IOC_SETFLAGS, &flags)`.
pub fn fs_set_flags(fd: i32, flags: i32) -> i32 {
    let mut v: libc::c_int = flags;
    // SAFETY: the request reads one int; v is a valid pointer.
    unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as _, &mut v as *mut libc::c_int) }
}

pub fn fsetxattr(fd: i32, name: &[u8], value: &[u8], flags: i32) -> i32 {
    let n = cpath(name);
    // SAFETY: n is NUL-terminated; value is a valid region.
    unsafe { libc::fsetxattr(fd, n.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), flags) }
}

pub fn lsetxattr(path: &[u8], name: &[u8], value: &[u8], flags: i32) -> i32 {
    let p = cpath(path);
    let n = cpath(name);
    // SAFETY: both strings are NUL-terminated; value is a valid region.
    unsafe { libc::lsetxattr(p.as_ptr(), n.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), flags) }
}

/// `getxattr` family helper: `None` path/`Some(fd)` selects `fgetxattr`, else `lgetxattr` (when
/// `follow` is false) or `getxattr`.  Returns the value, or `Err(errno)`.
pub fn getxattr_value(path: Option<&[u8]>, fd: i32, name: &[u8], follow: bool) -> Result<Vec<u8>, i32> {
    let n = cpath(name);
    let p = path.map(cpath);
    let call = |buf: *mut libc::c_void, size: usize| -> isize {
        // SAFETY: strings are NUL-terminated; buf is either null (size 0) or valid for size bytes.
        unsafe {
            if fd >= 0 {
                libc::fgetxattr(fd, n.as_ptr(), buf, size) as isize
            } else if follow {
                libc::getxattr(p.as_ref().unwrap().as_ptr(), n.as_ptr(), buf, size) as isize
            } else {
                libc::lgetxattr(p.as_ref().unwrap().as_ptr(), n.as_ptr(), buf, size) as isize
            }
        }
    };
    loop {
        let sz = call(std::ptr::null_mut(), 0);
        if sz < 0 {
            return Err(errno());
        }
        let mut v = vec![0u8; sz as usize];
        let r = call(v.as_mut_ptr() as *mut libc::c_void, v.len());
        if r < 0 {
            let e = errno();
            if e == libc::ERANGE {
                continue;
            }
            return Err(e);
        }
        v.truncate(r as usize);
        return Ok(v);
    }
}

/// `listxattr` family helper returning the raw NUL-separated name list.
pub fn listxattr_raw(path: Option<&[u8]>, fd: i32, follow: bool) -> Result<Vec<u8>, i32> {
    let p = path.map(cpath);
    let call = |buf: *mut libc::c_char, size: usize| -> isize {
        // SAFETY: path is NUL-terminated; buf is null (size 0) or valid for size bytes.
        unsafe {
            if fd >= 0 {
                libc::flistxattr(fd, buf, size) as isize
            } else if follow {
                libc::listxattr(p.as_ref().unwrap().as_ptr(), buf, size) as isize
            } else {
                libc::llistxattr(p.as_ref().unwrap().as_ptr(), buf, size) as isize
            }
        }
    };
    loop {
        let sz = call(std::ptr::null_mut(), 0);
        if sz < 0 {
            return Err(errno());
        }
        if sz == 0 {
            return Ok(Vec::new());
        }
        let mut v = vec![0u8; sz as usize];
        let r = call(v.as_mut_ptr() as *mut libc::c_char, v.len());
        if r < 0 {
            let e = errno();
            if e == libc::ERANGE {
                continue;
            }
            return Err(e);
        }
        v.truncate(r as usize);
        return Ok(v);
    }
}

pub fn readlink(path: &[u8], size_hint: usize) -> Result<Vec<u8>, i32> {
    let c = cpath(path);
    let mut size = size_hint.max(64);
    loop {
        let mut v = vec![0u8; size];
        // SAFETY: c is NUL-terminated; v is a valid writable region.
        let r = unsafe { libc::readlink(c.as_ptr(), v.as_mut_ptr() as *mut libc::c_char, v.len()) };
        if r < 0 {
            return Err(errno());
        }
        if (r as usize) < v.len() {
            v.truncate(r as usize);
            return Ok(v);
        }
        size *= 2;
    }
}

pub fn readlinkat(dirfd: i32, path: &[u8], size_hint: usize) -> Result<Vec<u8>, i32> {
    let c = cpath(path);
    let mut size = size_hint.max(64);
    loop {
        let mut v = vec![0u8; size];
        // SAFETY: c is NUL-terminated; v is a valid writable region.
        let r = unsafe { libc::readlinkat(dirfd, c.as_ptr(), v.as_mut_ptr() as *mut libc::c_char, v.len()) };
        if r < 0 {
            return Err(errno());
        }
        if (r as usize) < v.len() {
            v.truncate(r as usize);
            return Ok(v);
        }
        size *= 2;
    }
}

/// `makedev`-free accessor helpers for `struct stat` (kept here so callers never touch libc types).
pub fn st_mode(st: &libc::stat) -> u32 {
    st.st_mode as u32
}

/// Convert a `struct stat` to the crate's portable [`crate::entry::Stat`].
pub fn to_entry_stat(st: &libc::stat) -> crate::entry::Stat {
    crate::entry::Stat {
        st_dev: st.st_dev as u64,
        st_ino: st.st_ino as u64,
        st_mode: st.st_mode as u32,
        st_nlink: st.st_nlink as u32,
        st_uid: st.st_uid as u32,
        st_gid: st.st_gid as u32,
        st_rdev: st.st_rdev as u64,
        st_size: st.st_size as i64,
        st_atime: st.st_atime as i64,
        st_atime_nsec: st.st_atime_nsec as i64,
        st_mtime: st.st_mtime as i64,
        st_mtime_nsec: st.st_mtime_nsec as i64,
        st_ctime: st.st_ctime as i64,
        st_ctime_nsec: st.st_ctime_nsec as i64,
    }
}

const TEMP_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// `__archive_mkstemp` on a byte path: the trailing run of `X` is replaced by random characters
/// and the file is created `O_RDWR|O_CREAT|O_EXCL` with mode 0600.  Returns `(fd, path)`.
pub fn mkstemp(template: &[u8]) -> Result<(i32, Vec<u8>), i32> {
    let xs = template.iter().rev().take_while(|&&b| b == b'X').count();
    if xs == 0 {
        return Err(libc::EINVAL);
    }
    let prefix = &template[..template.len() - xs];
    loop {
        let mut rnd = vec![0u8; xs];
        crate::random::archive_random(&mut rnd);
        let mut path = prefix.to_vec();
        path.extend(rnd.iter().map(|b| TEMP_ALPHABET[(*b as usize) % TEMP_ALPHABET.len()]));
        let fd = open(&path, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600);
        if fd >= 0 {
            return Ok((fd, path));
        }
        let e = errno();
        if e != libc::EEXIST {
            return Err(e);
        }
    }
}
