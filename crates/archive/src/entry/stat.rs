//! `struct stat` as seen by `archive_entry_stat` / `archive_entry_copy_stat`
//! (C: libarchive/archive_entry_stat.c, libarchive/archive_entry_copy_stat.c).
//!
//! DEVIATION: the port does not depend on `libc` here, so the Linux `struct stat` fields
//! libarchive touches are mirrored in this plain struct; `archive-capi` converts to and from
//! the real `libc::stat`.

/// The subset of Linux `struct stat` used by libarchive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
}

/// glibc `major()` (`gnu_dev_major`): returns `unsigned int`.
pub fn dev_major(x: u64) -> u64 {
    let mut major: u32 = ((x & 0x0000_0000_000f_ff00) >> 8) as u32;
    major |= ((x & 0xffff_f000_0000_0000) >> 32) as u32;
    major as u64
}

/// glibc `minor()` (`gnu_dev_minor`): returns `unsigned int`.
pub fn dev_minor(x: u64) -> u64 {
    let mut minor: u32 = (x & 0x0000_0000_0000_00ff) as u32;
    minor |= ((x & 0x0000_0fff_fff0_0000) >> 12) as u32;
    minor as u64
}

/// glibc `makedev()` (`gnu_dev_makedev`): the arguments are truncated to `unsigned int`.
pub fn makedev(major: u64, minor: u64) -> u64 {
    let major = major as u32;
    let minor = minor as u32;
    let mut dev: u64 = ((major & 0x0000_0fff) as u64) << 8;
    dev |= ((major & 0xffff_f000) as u64) << 32;
    dev |= (minor & 0x0000_00ff) as u64;
    dev |= ((minor & 0xffff_ff00) as u64) << 12;
    dev
}
