//! Port of `libarchive/archive_entry.c` (and the small `archive_entry_*.c` helpers): the
//! in-memory description of one archive member.
//!
//! API shape: getters return `Option<&[u8]>` (the C `NULL` is `None`), setters take anything that
//! implements [`OptBytes`] (`&str`, `&[u8]`, `Option<..>`, ...), where `None` is the C `NULL`.
//! Every `archive_entry_*` function of `archive_entry.h` has a method here, named by dropping the
//! `archive_entry_` prefix, so `archive-capi` can wrap them one to one.
//!
//! ```
//! use archive::entry::{Entry, AE_IFLNK, AE_IFREG};
//!
//! let mut e = Entry::new();
//! e.set_pathname("bin/tool");
//! e.set_mode(AE_IFREG | 0o755); // file type and permissions in one, as in `st_mode`
//! e.set_size(4096);
//! e.set_mtime(1_700_000_000, 0); // seconds and nanoseconds
//! e.set_uname("root");
//! assert_eq!(e.pathname(), Some(&b"bin/tool"[..])); // names are bytes, not necessarily UTF-8
//! assert_eq!((e.filetype(), e.perm()), (AE_IFREG, 0o755));
//! assert_eq!(e.strmode(), b"-rwxr-xr-x ");
//!
//! let mut link = Entry::new();
//! link.set_pathname("bin/t");
//! link.set_mode(AE_IFLNK | 0o777);
//! link.set_symlink("tool");
//! assert_eq!(link.symlink(), Some(&b"tool"[..]));
//! assert_eq!(link.hardlink(), None);
//! ```
//!
//! DEVIATIONS:
//! * No `struct archive *` back pointer: conversions never report errors to an archive.
//! * `stat()` / `copy_stat()` use the crate's own [`Stat`] (Linux field set) instead of
//!   `struct stat`; `archive-capi` converts.
//! * `archive_entry_copy_bhfi` (Windows) is the platform-independent `Entry::copy_bhfi`.
//!
//! C: libarchive/archive_entry.c, archive_entry_private.h, archive_entry_sparse.c,
//! archive_entry_xattr.c, archive_entry_strmode.c, archive_entry_stat.c, archive_entry_copy_stat.c

use std::borrow::Cow;

use self::acl::{AclItem, ArchiveAcl, ARCHIVE_OK, ARCHIVE_WARN};
use crate::string::sconv::StringConv;
use crate::string::ArchiveMString;

#[path = "../acl.rs"]
pub mod acl;
mod bhfi;
pub mod fflags;
pub mod link_resolver;
mod sparse;
pub mod stat;
mod strmode;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_string;
mod xattr;

pub use bhfi::ByHandleFileInfo;
pub use link_resolver::LinkResolver;
pub use stat::Stat;

// File type bits (`AE_IF*`).
pub const AE_IFMT: u32 = 0o170000;
pub const AE_IFREG: u32 = 0o100000;
pub const AE_IFLNK: u32 = 0o120000;
pub const AE_IFSOCK: u32 = 0o140000;
pub const AE_IFCHR: u32 = 0o020000;
pub const AE_IFBLK: u32 = 0o060000;
pub const AE_IFDIR: u32 = 0o040000;
pub const AE_IFIFO: u32 = 0o010000;

// Symlink types.
pub const AE_SYMLINK_TYPE_UNDEFINED: i32 = 0;
pub const AE_SYMLINK_TYPE_FILE: i32 = 1;
pub const AE_SYMLINK_TYPE_DIRECTORY: i32 = 2;

// `ae_set` bitmap.
pub const AE_SET_HARDLINK: i32 = 1;
pub const AE_SET_SYMLINK: i32 = 2;
pub const AE_SET_ATIME: i32 = 4;
pub const AE_SET_CTIME: i32 = 8;
pub const AE_SET_MTIME: i32 = 16;
pub const AE_SET_BIRTHTIME: i32 = 32;
pub const AE_SET_SIZE: i32 = 64;
pub const AE_SET_INO: i32 = 128;
pub const AE_SET_DEV: i32 = 256;
pub const AE_SET_PERM: i32 = 512;
pub const AE_SET_FILETYPE: i32 = 1024;
pub const AE_SET_UID: i32 = 2048;
pub const AE_SET_GID: i32 = 4096;
pub const AE_SET_RDEV: i32 = 8192;

// Encryption bits.
pub const AE_ENCRYPTION_NONE: i32 = 0;
pub const AE_ENCRYPTION_DATA: i32 = 1;
pub const AE_ENCRYPTION_METADATA: i32 = 2;

// Digest types (`ARCHIVE_ENTRY_DIGEST_*`) and the "digest was set" bits.
pub const ARCHIVE_ENTRY_DIGEST_MD5: i32 = 0x0000_0001;
pub const ARCHIVE_ENTRY_DIGEST_RMD160: i32 = 0x0000_0002;
pub const ARCHIVE_ENTRY_DIGEST_SHA1: i32 = 0x0000_0003;
pub const ARCHIVE_ENTRY_DIGEST_SHA256: i32 = 0x0000_0004;
pub const ARCHIVE_ENTRY_DIGEST_SHA384: i32 = 0x0000_0005;
pub const ARCHIVE_ENTRY_DIGEST_SHA512: i32 = 0x0000_0006;
pub const AE_MSET_DIGEST_MD5: u32 = 1;
pub const AE_MSET_DIGEST_RMD160: u32 = 2;
pub const AE_MSET_DIGEST_SHA1: u32 = 4;
pub const AE_MSET_DIGEST_SHA256: u32 = 8;
pub const AE_MSET_DIGEST_SHA384: u32 = 16;
pub const AE_MSET_DIGEST_SHA512: u32 = 32;

/// Anything that can stand for a C `const char *` argument: a byte string or `NULL`.
pub trait OptBytes {
    fn opt_bytes(&self) -> Option<&[u8]>;
}
impl OptBytes for &str {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(self.as_bytes())
    }
}
impl OptBytes for &[u8] {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(self)
    }
}
impl<const N: usize> OptBytes for &[u8; N] {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(&self[..])
    }
}
impl OptBytes for &String {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(self.as_bytes())
    }
}
impl OptBytes for String {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(self.as_bytes())
    }
}
impl OptBytes for &Vec<u8> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(&self[..])
    }
}
impl OptBytes for Vec<u8> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        Some(&self[..])
    }
}
impl OptBytes for Option<&str> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        self.map(|s| s.as_bytes())
    }
}
impl OptBytes for Option<&[u8]> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        *self
    }
}
impl OptBytes for Option<&Vec<u8>> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        self.map(|v| &v[..])
    }
}
impl OptBytes for Option<&String> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        self.map(|v| v.as_bytes())
    }
}
impl OptBytes for Option<String> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        self.as_ref().map(|v| v.as_bytes())
    }
}
impl OptBytes for Option<Vec<u8>> {
    fn opt_bytes(&self) -> Option<&[u8]> {
        self.as_ref().map(|v| &v[..])
    }
}

/// Wide (`wchar_t`, 32 bit) counterpart of [`OptBytes`].
pub trait OptWide {
    fn opt_wide(&self) -> Option<&[u32]>;
}
impl OptWide for &[u32] {
    fn opt_wide(&self) -> Option<&[u32]> {
        Some(self)
    }
}
impl<const N: usize> OptWide for &[u32; N] {
    fn opt_wide(&self) -> Option<&[u32]> {
        Some(&self[..])
    }
}
impl OptWide for &Vec<u32> {
    fn opt_wide(&self) -> Option<&[u32]> {
        Some(&self[..])
    }
}
impl OptWide for Option<&[u32]> {
    fn opt_wide(&self) -> Option<&[u32]> {
        *self
    }
}
impl OptWide for Option<&Vec<u32>> {
    fn opt_wide(&self) -> Option<&[u32]> {
        self.map(|v| &v[..])
    }
}

/// `struct aest`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Aest {
    atime: i64,
    atime_nsec: u32,
    ctime: i64,
    ctime_nsec: u32,
    mtime: i64,
    mtime_nsec: u32,
    birthtime: i64,
    birthtime_nsec: u32,
    gid: i64,
    ino: i64,
    nlink: u32,
    size: u64,
    uid: i64,
    dev_is_broken_down: bool,
    dev: u64,
    devmajor: u64,
    devminor: u64,
    rdev_is_broken_down: bool,
    rdev: u64,
    rdevmajor: u64,
    rdevminor: u64,
}

/// `struct ae_digest`.
#[derive(Clone, Debug)]
struct AeDigest {
    md5: [u8; 16],
    rmd160: [u8; 20],
    sha1: [u8; 20],
    sha256: [u8; 32],
    sha384: [u8; 48],
    sha512: [u8; 64],
}

impl Default for AeDigest {
    fn default() -> Self {
        AeDigest {
            md5: [0; 16],
            rmd160: [0; 20],
            sha1: [0; 20],
            sha256: [0; 32],
            sha384: [0; 48],
            sha512: [0; 64],
        }
    }
}

/// One extended attribute (`struct ae_xattr`).
#[derive(Clone, Debug)]
pub(crate) struct AeXattr {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// `struct archive_entry`.
#[derive(Debug, Default)]
pub struct Entry {
    /// Cached result of `stat()`; valid while `stat_valid`.
    stat_cache: Stat,
    stat_valid: bool,
    ae_stat: Aest,
    /// Bitmap of fields that are currently set (`AE_SET_*`).
    ae_set: i32,
    ae_fflags_text: ArchiveMString,
    ae_fflags_set: u64,
    ae_fflags_clear: u64,
    ae_gname: ArchiveMString,
    ae_linkname: ArchiveMString,
    ae_pathname: ArchiveMString,
    ae_uname: ArchiveMString,
    ae_sourcepath: ArchiveMString,
    encryption: i32,
    mac_metadata: Option<Vec<u8>>,
    mset_digest: u32,
    digest: AeDigest,
    acl: ArchiveAcl,
    /// Head of the C list is the LAST element (so adding is `push`).
    xattrs: Vec<AeXattr>,
    /// Number of list nodes not yet visited (they are `xattrs[..xattr_p]`, visited from the back).
    xattr_p: usize,
    sparse: Vec<(i64, i64)>,
    sparse_p: usize,
    strmode: [u8; 12],
    ae_symlink_type: i32,
}

fn mbs_of(m: &ArchiveMString) -> Option<&[u8]> {
    match m.get_mbs() {
        (0, p) => p,
        _ => None,
    }
}
fn utf8_of(m: &ArchiveMString) -> Option<&[u8]> {
    match m.get_utf8() {
        (0, p) => p,
        _ => None,
    }
}
fn wcs_of(m: &ArchiveMString) -> Option<&[u32]> {
    match m.get_wcs() {
        (0, p) => p,
        _ => None,
    }
}

/// `FIX_NS`.
fn fix_ns(t: i64, ns: i64) -> (i64, u32) {
    let mut t = t.wrapping_add(ns / 1_000_000_000);
    let mut ns = ns % 1_000_000_000;
    if ns < 0 {
        t = t.wrapping_sub(1);
        ns += 1_000_000_000;
    }
    (t, ns as u32)
}

macro_rules! string_field {
    ($field:ident, $get:ident, $get_utf8:ident, $get_w:ident, $get_l:ident,
     $set:ident, $set_utf8:ident, $copy:ident, $copy_w:ident, $update:ident, $copy_l:ident) => {
        /// C: `archive_entry_<field>`.
        pub fn $get(&self) -> Option<&[u8]> {
            mbs_of(&self.$field)
        }
        /// C: `archive_entry_<field>_utf8`.
        pub fn $get_utf8(&self) -> Option<&[u8]> {
            utf8_of(&self.$field)
        }
        /// C: `archive_entry_<field>_w`.
        pub fn $get_w(&self) -> Option<&[u32]> {
            wcs_of(&self.$field)
        }
        /// C: `_archive_entry_<field>_l`.
        pub fn $get_l(&self, sc: Option<&StringConv>) -> (i32, Option<Cow<'_, [u8]>>) {
            self.$field.get_mbs_l(sc)
        }
        /// C: `archive_entry_set_<field>`.
        pub fn $set(&mut self, name: impl OptBytes) {
            self.$field.copy_mbs(name.opt_bytes());
        }
        /// C: `archive_entry_set_<field>_utf8`.
        pub fn $set_utf8(&mut self, name: impl OptBytes) {
            self.$field.copy_utf8(name.opt_bytes());
        }
        /// C: `archive_entry_copy_<field>`.
        pub fn $copy(&mut self, name: impl OptBytes) {
            self.$field.copy_mbs(name.opt_bytes());
        }
        /// C: `archive_entry_copy_<field>_w`.
        pub fn $copy_w(&mut self, name: impl OptWide) {
            self.$field.copy_wcs(name.opt_wide());
        }
        /// C: `archive_entry_update_<field>_utf8`; 1 on success, 0 if the conversions failed.
        pub fn $update(&mut self, name: impl OptBytes) -> i32 {
            if self.$field.update_utf8(name.opt_bytes()) == 0 {
                1
            } else {
                0
            }
        }
        /// C: `_archive_entry_copy_<field>_l`.
        pub fn $copy_l(&mut self, name: Option<&[u8]>, sc: Option<&StringConv>) -> i32 {
            self.$field
                .copy_mbs_len_l(name, name.map_or(0, |n| n.len()), sc)
        }
    };
}

impl Entry {
    /// `archive_entry_new` / `archive_entry_new2`: an empty entry. One `Entry` can be reused for every
    /// header of a read loop, and [`Entry::clear`] resets it for the next member when writing.
    pub fn new() -> Entry {
        Entry::default()
    }

    /// `archive_entry_clear`.
    pub fn clear(&mut self) -> &mut Entry {
        *self = Entry::default();
        self
    }

    // ---------------------------------------------------------------------------------------
    // Times
    // ---------------------------------------------------------------------------------------

    pub fn atime(&self) -> i64 {
        self.ae_stat.atime
    }
    pub fn atime_nsec(&self) -> i64 {
        self.ae_stat.atime_nsec as i64
    }
    pub fn atime_is_set(&self) -> bool {
        self.ae_set & AE_SET_ATIME != 0
    }
    pub fn birthtime(&self) -> i64 {
        self.ae_stat.birthtime
    }
    pub fn birthtime_nsec(&self) -> i64 {
        self.ae_stat.birthtime_nsec as i64
    }
    pub fn birthtime_is_set(&self) -> bool {
        self.ae_set & AE_SET_BIRTHTIME != 0
    }
    pub fn ctime(&self) -> i64 {
        self.ae_stat.ctime
    }
    pub fn ctime_nsec(&self) -> i64 {
        self.ae_stat.ctime_nsec as i64
    }
    pub fn ctime_is_set(&self) -> bool {
        self.ae_set & AE_SET_CTIME != 0
    }
    pub fn mtime(&self) -> i64 {
        self.ae_stat.mtime
    }
    pub fn mtime_nsec(&self) -> i64 {
        self.ae_stat.mtime_nsec as i64
    }
    pub fn mtime_is_set(&self) -> bool {
        self.ae_set & AE_SET_MTIME != 0
    }

    pub fn set_atime(&mut self, t: i64, ns: i64) {
        let (t, ns) = fix_ns(t, ns);
        self.stat_valid = false;
        self.ae_set |= AE_SET_ATIME;
        self.ae_stat.atime = t;
        self.ae_stat.atime_nsec = ns;
    }
    pub fn unset_atime(&mut self) {
        self.set_atime(0, 0);
        self.ae_set &= !AE_SET_ATIME;
    }
    pub fn set_birthtime(&mut self, t: i64, ns: i64) {
        let (t, ns) = fix_ns(t, ns);
        self.stat_valid = false;
        self.ae_set |= AE_SET_BIRTHTIME;
        self.ae_stat.birthtime = t;
        self.ae_stat.birthtime_nsec = ns;
    }
    pub fn unset_birthtime(&mut self) {
        self.set_birthtime(0, 0);
        self.ae_set &= !AE_SET_BIRTHTIME;
    }
    pub fn set_ctime(&mut self, t: i64, ns: i64) {
        let (t, ns) = fix_ns(t, ns);
        self.stat_valid = false;
        self.ae_set |= AE_SET_CTIME;
        self.ae_stat.ctime = t;
        self.ae_stat.ctime_nsec = ns;
    }
    pub fn unset_ctime(&mut self) {
        self.set_ctime(0, 0);
        self.ae_set &= !AE_SET_CTIME;
    }
    pub fn set_mtime(&mut self, t: i64, ns: i64) {
        let (t, ns) = fix_ns(t, ns);
        self.stat_valid = false;
        self.ae_set |= AE_SET_MTIME;
        self.ae_stat.mtime = t;
        self.ae_stat.mtime_nsec = ns;
    }
    pub fn unset_mtime(&mut self) {
        self.set_mtime(0, 0);
        self.ae_set &= !AE_SET_MTIME;
    }

    // ---------------------------------------------------------------------------------------
    // Device numbers
    // ---------------------------------------------------------------------------------------

    pub fn dev(&self) -> u64 {
        if self.ae_stat.dev_is_broken_down {
            stat::makedev(self.ae_stat.devmajor, self.ae_stat.devminor)
        } else {
            self.ae_stat.dev
        }
    }
    pub fn dev_is_set(&self) -> bool {
        self.ae_set & AE_SET_DEV != 0
    }
    pub fn devmajor(&self) -> u64 {
        if self.ae_stat.dev_is_broken_down {
            self.ae_stat.devmajor
        } else {
            stat::dev_major(self.ae_stat.dev)
        }
    }
    pub fn devminor(&self) -> u64 {
        if self.ae_stat.dev_is_broken_down {
            self.ae_stat.devminor
        } else {
            stat::dev_minor(self.ae_stat.dev)
        }
    }
    pub fn rdev_is_set(&self) -> bool {
        self.ae_set & AE_SET_RDEV != 0
    }
    pub fn rdev(&self) -> u64 {
        if self.rdev_is_set() {
            if self.ae_stat.rdev_is_broken_down {
                stat::makedev(self.ae_stat.rdevmajor, self.ae_stat.rdevminor)
            } else {
                self.ae_stat.rdev
            }
        } else {
            0
        }
    }
    pub fn rdevmajor(&self) -> u64 {
        if self.rdev_is_set() {
            if self.ae_stat.rdev_is_broken_down {
                self.ae_stat.rdevmajor
            } else {
                stat::dev_major(self.ae_stat.rdev)
            }
        } else {
            0
        }
    }
    pub fn rdevminor(&self) -> u64 {
        if self.rdev_is_set() {
            if self.ae_stat.rdev_is_broken_down {
                self.ae_stat.rdevminor
            } else {
                stat::dev_minor(self.ae_stat.rdev)
            }
        } else {
            0
        }
    }
    pub fn set_dev(&mut self, d: u64) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = false;
        self.ae_stat.dev = d;
    }
    pub fn set_devmajor(&mut self, m: u64) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = true;
        self.ae_stat.devmajor = m;
    }
    pub fn set_devminor(&mut self, m: u64) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = true;
        self.ae_stat.devminor = m;
    }
    pub fn set_rdev(&mut self, m: u64) {
        self.stat_valid = false;
        self.ae_stat.rdev = m;
        self.ae_stat.rdev_is_broken_down = false;
        self.ae_stat.rdevmajor = 0;
        self.ae_stat.rdevminor = 0;
        self.ae_set |= AE_SET_RDEV;
    }
    pub fn set_rdevmajor(&mut self, m: u64) {
        self.stat_valid = false;
        self.ae_stat.rdev_is_broken_down = true;
        self.ae_stat.rdev = 0;
        self.ae_stat.rdevmajor = m;
        self.ae_set |= AE_SET_RDEV;
    }
    pub fn set_rdevminor(&mut self, m: u64) {
        self.stat_valid = false;
        self.ae_stat.rdev_is_broken_down = true;
        self.ae_stat.rdev = 0;
        self.ae_stat.rdevminor = m;
        self.ae_set |= AE_SET_RDEV;
    }

    // ---------------------------------------------------------------------------------------
    // Mode, type, ids, size, ino, nlink
    // ---------------------------------------------------------------------------------------

    pub fn filetype(&self) -> u32 {
        AE_IFMT & self.acl.mode
    }
    pub fn filetype_is_set(&self) -> bool {
        self.ae_set & AE_SET_FILETYPE != 0
    }
    pub fn set_filetype(&mut self, type_: u32) {
        self.stat_valid = false;
        self.acl.mode &= !AE_IFMT;
        self.acl.mode |= AE_IFMT & type_;
        self.ae_set |= AE_SET_FILETYPE;
    }
    pub fn mode(&self) -> u32 {
        self.acl.mode
    }
    pub fn set_mode(&mut self, m: u32) {
        self.stat_valid = false;
        self.acl.mode = m;
        self.ae_set |= AE_SET_PERM | AE_SET_FILETYPE;
    }
    pub fn perm(&self) -> u32 {
        !AE_IFMT & self.acl.mode
    }
    pub fn perm_is_set(&self) -> bool {
        self.ae_set & AE_SET_PERM != 0
    }
    pub fn set_perm(&mut self, p: u32) {
        self.stat_valid = false;
        self.acl.mode &= AE_IFMT;
        self.acl.mode |= !AE_IFMT & p;
        self.ae_set |= AE_SET_PERM;
    }

    pub fn gid(&self) -> i64 {
        self.ae_stat.gid
    }
    pub fn gid_is_set(&self) -> bool {
        self.ae_set & AE_SET_GID != 0
    }
    pub fn set_gid(&mut self, g: i64) {
        let g = if g < 0 { 0 } else { g };
        self.stat_valid = false;
        self.ae_stat.gid = g;
        self.ae_set |= AE_SET_GID;
    }
    pub fn uid(&self) -> i64 {
        self.ae_stat.uid
    }
    pub fn uid_is_set(&self) -> bool {
        self.ae_set & AE_SET_UID != 0
    }
    pub fn set_uid(&mut self, u: i64) {
        let u = if u < 0 { 0 } else { u };
        self.stat_valid = false;
        self.ae_stat.uid = u;
        self.ae_set |= AE_SET_UID;
    }

    pub fn ino(&self) -> i64 {
        self.ae_stat.ino
    }
    pub fn ino64(&self) -> i64 {
        self.ae_stat.ino
    }
    pub fn ino_is_set(&self) -> bool {
        self.ae_set & AE_SET_INO != 0
    }
    pub fn set_ino(&mut self, ino: i64) {
        self.set_ino64(ino);
    }
    pub fn set_ino64(&mut self, ino: i64) {
        if ino < 0 {
            self.stat_valid = false;
            self.ae_set &= !AE_SET_INO;
            return;
        }
        self.stat_valid = false;
        self.ae_set |= AE_SET_INO;
        self.ae_stat.ino = ino;
    }

    pub fn nlink(&self) -> u32 {
        self.ae_stat.nlink
    }
    pub fn set_nlink(&mut self, nlink: u32) {
        self.stat_valid = false;
        self.ae_stat.nlink = nlink;
    }

    /// `archive_entry_size` (`la_int64_t`).
    pub fn size(&self) -> i64 {
        self.ae_stat.size as i64
    }
    pub fn size_is_set(&self) -> bool {
        self.ae_set & AE_SET_SIZE != 0
    }
    pub fn set_size(&mut self, s: i64) {
        let s = if s < 0 { 0 } else { s };
        self.stat_valid = false;
        self.ae_stat.size = s as u64;
        self.ae_set |= AE_SET_SIZE;
    }
    pub fn unset_size(&mut self) {
        self.set_size(0);
        self.ae_set &= !AE_SET_SIZE;
    }

    // ---------------------------------------------------------------------------------------
    // File flags
    // ---------------------------------------------------------------------------------------

    /// `archive_entry_fflags`: `(set, clear)`.
    pub fn fflags(&self) -> (u64, u64) {
        (self.ae_fflags_set, self.ae_fflags_clear)
    }

    /// `archive_entry_fflags_text`.  If text was provided this just returns that text; otherwise
    /// it is built from the bitmaps and remembered.
    pub fn fflags_text(&mut self) -> Option<&[u8]> {
        if let (0, Some(_)) = self.ae_fflags_text.get_mbs() {
            return mbs_of(&self.ae_fflags_text);
        }
        if self.ae_fflags_set == 0 && self.ae_fflags_clear == 0 {
            return None;
        }
        let p = fflags::fflagstostr(self.ae_fflags_set, self.ae_fflags_clear)?;
        self.ae_fflags_text.copy_mbs(Some(&p));
        mbs_of(&self.ae_fflags_text)
    }

    pub fn set_fflags(&mut self, set: u64, clear: u64) {
        self.ae_fflags_text.clean();
        self.ae_fflags_set = set;
        self.ae_fflags_clear = clear;
    }

    /// `archive_entry_copy_fflags_text`: returns the byte offset of the first unrecognized
    /// token (the C pointer), or `None` if every token was recognized.
    pub fn copy_fflags_text(&mut self, flags: &[u8]) -> Option<usize> {
        let n = flags.iter().position(|&c| c == 0).unwrap_or(flags.len());
        self.copy_fflags_text_len(flags, n)
    }

    /// `archive_entry_copy_fflags_text_len`.
    pub fn copy_fflags_text_len(&mut self, flags: &[u8], len: usize) -> Option<usize> {
        self.ae_fflags_text.copy_mbs_len(Some(flags), len);
        let (set, clear, failed) = fflags::strtofflags(flags, len);
        self.ae_fflags_set = set;
        self.ae_fflags_clear = clear;
        failed
    }

    /// `archive_entry_copy_fflags_text_w` (the text ends at the first NUL).
    pub fn copy_fflags_text_w(&mut self, flags: &[u32]) -> Option<usize> {
        self.ae_fflags_text.copy_wcs(Some(flags));
        let n = flags.iter().position(|&c| c == 0).unwrap_or(flags.len());
        let (set, clear, failed) = fflags::wcstofflags(&flags[..n]);
        self.ae_fflags_set = set;
        self.ae_fflags_clear = clear;
        failed
    }

    // ---------------------------------------------------------------------------------------
    // Names
    // ---------------------------------------------------------------------------------------

    string_field!(
        ae_gname,
        gname,
        gname_utf8,
        gname_w,
        gname_l,
        set_gname,
        set_gname_utf8,
        copy_gname,
        copy_gname_w,
        update_gname_utf8,
        copy_gname_l
    );
    string_field!(
        ae_uname,
        uname,
        uname_utf8,
        uname_w,
        uname_l,
        set_uname,
        set_uname_utf8,
        copy_uname,
        copy_uname_w,
        update_uname_utf8,
        copy_uname_l
    );

    /// `archive_entry_pathname`: the MBS form; if it cannot be derived (`EILSEQ`) the UTF-8
    /// form is tried.
    pub fn pathname(&self) -> Option<&[u8]> {
        if let (0, p) = self.ae_pathname.get_mbs() {
            return p;
        }
        utf8_of(&self.ae_pathname)
    }
    pub fn pathname_utf8(&self) -> Option<&[u8]> {
        utf8_of(&self.ae_pathname)
    }
    pub fn pathname_w(&self) -> Option<&[u32]> {
        wcs_of(&self.ae_pathname)
    }
    pub fn pathname_l(&self, sc: Option<&StringConv>) -> (i32, Option<Cow<'_, [u8]>>) {
        self.ae_pathname.get_mbs_l(sc)
    }
    pub fn set_pathname(&mut self, name: impl OptBytes) {
        self.ae_pathname.copy_mbs(name.opt_bytes());
    }
    pub fn set_pathname_utf8(&mut self, name: impl OptBytes) {
        self.ae_pathname.copy_utf8(name.opt_bytes());
    }
    pub fn copy_pathname(&mut self, name: impl OptBytes) {
        self.ae_pathname.copy_mbs(name.opt_bytes());
    }
    pub fn copy_pathname_w(&mut self, name: impl OptWide) {
        self.ae_pathname.copy_wcs(name.opt_wide());
    }
    pub fn update_pathname_utf8(&mut self, name: impl OptBytes) -> i32 {
        if self.ae_pathname.update_utf8(name.opt_bytes()) == 0 {
            1
        } else {
            0
        }
    }
    pub fn copy_pathname_l(&mut self, name: Option<&[u8]>, sc: Option<&StringConv>) -> i32 {
        self.ae_pathname
            .copy_mbs_len_l(name, name.map_or(0, |n| n.len()), sc)
    }

    pub fn sourcepath(&self) -> Option<&[u8]> {
        mbs_of(&self.ae_sourcepath)
    }
    pub fn sourcepath_w(&self) -> Option<&[u32]> {
        wcs_of(&self.ae_sourcepath)
    }
    pub fn copy_sourcepath(&mut self, path: impl OptBytes) {
        self.ae_sourcepath.copy_mbs(path.opt_bytes());
    }
    pub fn copy_sourcepath_w(&mut self, path: impl OptWide) {
        self.ae_sourcepath.copy_wcs(path.opt_wide());
    }

    // ---------------------------------------------------------------------------------------
    // Hardlink / symlink (both live in `ae_linkname`, told apart by `ae_set`)
    // ---------------------------------------------------------------------------------------

    pub fn set_link_to_hardlink(&mut self) {
        if self.ae_set & AE_SET_SYMLINK != 0 {
            self.ae_set &= !AE_SET_SYMLINK;
        }
        self.ae_set |= AE_SET_HARDLINK;
    }
    pub fn set_link_to_symlink(&mut self) {
        if self.ae_set & AE_SET_HARDLINK != 0 {
            self.ae_set &= !AE_SET_HARDLINK;
        }
        self.ae_set |= AE_SET_SYMLINK;
    }

    pub fn hardlink(&self) -> Option<&[u8]> {
        if self.ae_set & AE_SET_HARDLINK == 0 {
            return None;
        }
        mbs_of(&self.ae_linkname)
    }
    pub fn hardlink_utf8(&self) -> Option<&[u8]> {
        if self.ae_set & AE_SET_HARDLINK == 0 {
            return None;
        }
        utf8_of(&self.ae_linkname)
    }
    pub fn hardlink_w(&self) -> Option<&[u32]> {
        if self.ae_set & AE_SET_HARDLINK == 0 {
            return None;
        }
        wcs_of(&self.ae_linkname)
    }
    pub fn hardlink_is_set(&self) -> bool {
        self.ae_set & AE_SET_HARDLINK != 0
    }
    pub fn hardlink_l(&self, sc: Option<&StringConv>) -> (i32, Option<Cow<'_, [u8]>>) {
        if self.ae_set & AE_SET_HARDLINK == 0 {
            return (0, None);
        }
        self.ae_linkname.get_mbs_l(sc)
    }
    pub fn set_hardlink(&mut self, target: impl OptBytes) {
        let target = target.opt_bytes();
        if target.is_none() {
            self.ae_set &= !AE_SET_HARDLINK;
            if self.ae_set & AE_SET_SYMLINK != 0 {
                return;
            }
        } else {
            self.ae_set |= AE_SET_HARDLINK;
        }
        self.ae_set &= !AE_SET_SYMLINK;
        self.ae_linkname.copy_mbs(target);
    }
    pub fn set_hardlink_utf8(&mut self, target: impl OptBytes) {
        let target = target.opt_bytes();
        if target.is_none() && self.ae_set & AE_SET_SYMLINK != 0 {
            return;
        }
        self.ae_linkname.copy_utf8(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }
    pub fn copy_hardlink(&mut self, target: impl OptBytes) {
        let target = target.opt_bytes();
        if target.is_none() && self.ae_set & AE_SET_SYMLINK != 0 {
            return;
        }
        self.ae_linkname.copy_mbs(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }
    pub fn copy_hardlink_w(&mut self, target: impl OptWide) {
        let target = target.opt_wide();
        if target.is_none() && self.ae_set & AE_SET_SYMLINK != 0 {
            return;
        }
        self.ae_linkname.copy_wcs(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }
    pub fn update_hardlink_utf8(&mut self, target: impl OptBytes) -> i32 {
        let target = target.opt_bytes();
        if target.is_none() && self.ae_set & AE_SET_SYMLINK != 0 {
            return 0;
        }
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
        if self.ae_linkname.update_utf8(target) == 0 {
            1
        } else {
            0
        }
    }
    pub fn copy_hardlink_l(&mut self, target: Option<&[u8]>, sc: Option<&StringConv>) -> i32 {
        if target.is_none() && self.ae_set & AE_SET_SYMLINK != 0 {
            return 0;
        }
        let r = self
            .ae_linkname
            .copy_mbs_len_l(target, target.map_or(0, |n| n.len()), sc);
        if target.is_some() && r == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
        r
    }

    pub fn symlink(&self) -> Option<&[u8]> {
        if self.ae_set & AE_SET_SYMLINK == 0 {
            return None;
        }
        mbs_of(&self.ae_linkname)
    }
    pub fn symlink_utf8(&self) -> Option<&[u8]> {
        if self.ae_set & AE_SET_SYMLINK == 0 {
            return None;
        }
        utf8_of(&self.ae_linkname)
    }
    pub fn symlink_w(&self) -> Option<&[u32]> {
        if self.ae_set & AE_SET_SYMLINK == 0 {
            return None;
        }
        wcs_of(&self.ae_linkname)
    }
    pub fn symlink_l(&self, sc: Option<&StringConv>) -> (i32, Option<Cow<'_, [u8]>>) {
        if self.ae_set & AE_SET_SYMLINK == 0 {
            return (0, None);
        }
        self.ae_linkname.get_mbs_l(sc)
    }
    pub fn symlink_type(&self) -> i32 {
        self.ae_symlink_type
    }
    pub fn set_symlink_type(&mut self, type_: i32) {
        self.ae_symlink_type = type_;
    }
    pub fn set_symlink(&mut self, linkname: impl OptBytes) {
        let linkname = linkname.opt_bytes();
        if linkname.is_none() && self.ae_set & AE_SET_HARDLINK != 0 {
            return;
        }
        self.ae_linkname.copy_mbs(linkname);
        self.ae_set &= !AE_SET_HARDLINK;
        if linkname.is_none() {
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set |= AE_SET_SYMLINK;
        }
    }
    pub fn set_symlink_utf8(&mut self, linkname: impl OptBytes) {
        let linkname = linkname.opt_bytes();
        if linkname.is_none() && self.ae_set & AE_SET_HARDLINK != 0 {
            return;
        }
        self.ae_linkname.copy_utf8(linkname);
        self.ae_set &= !AE_SET_HARDLINK;
        if linkname.is_none() {
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set |= AE_SET_SYMLINK;
        }
    }
    pub fn copy_symlink(&mut self, linkname: impl OptBytes) {
        self.set_symlink(linkname);
    }
    pub fn copy_symlink_w(&mut self, linkname: impl OptWide) {
        let linkname = linkname.opt_wide();
        if linkname.is_none() && self.ae_set & AE_SET_HARDLINK != 0 {
            return;
        }
        self.ae_linkname.copy_wcs(linkname);
        self.ae_set &= !AE_SET_HARDLINK;
        if linkname.is_none() {
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set |= AE_SET_SYMLINK;
        }
    }
    pub fn update_symlink_utf8(&mut self, linkname: impl OptBytes) -> i32 {
        let linkname = linkname.opt_bytes();
        if linkname.is_none() && self.ae_set & AE_SET_HARDLINK != 0 {
            return 0;
        }
        self.ae_set &= !AE_SET_HARDLINK;
        if linkname.is_none() {
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set |= AE_SET_SYMLINK;
        }
        if self.ae_linkname.update_utf8(linkname) == 0 {
            1
        } else {
            0
        }
    }
    pub fn copy_symlink_l(&mut self, linkname: Option<&[u8]>, sc: Option<&StringConv>) -> i32 {
        if linkname.is_none() && self.ae_set & AE_SET_HARDLINK != 0 {
            return 0;
        }
        self.ae_set &= !AE_SET_HARDLINK;
        let r = self
            .ae_linkname
            .copy_mbs_len_l(linkname, linkname.map_or(0, |n| n.len()), sc);
        if linkname.is_none() || r != 0 {
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set |= AE_SET_SYMLINK;
        }
        r
    }

    /// Set symlink if symlink is already set, else set hardlink.
    pub fn set_link(&mut self, target: impl OptBytes) {
        self.ae_linkname.copy_mbs(target.opt_bytes());
        if self.ae_set & AE_SET_SYMLINK == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }
    pub fn set_link_utf8(&mut self, target: impl OptBytes) {
        self.ae_linkname.copy_utf8(target.opt_bytes());
        if self.ae_set & AE_SET_SYMLINK == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }
    pub fn copy_link(&mut self, target: impl OptBytes) {
        self.set_link(target);
    }
    pub fn copy_link_w(&mut self, target: impl OptWide) {
        self.ae_linkname.copy_wcs(target.opt_wide());
        if self.ae_set & AE_SET_SYMLINK == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }
    pub fn update_link_utf8(&mut self, target: impl OptBytes) -> i32 {
        let r = self.ae_linkname.update_utf8(target.opt_bytes());
        if self.ae_set & AE_SET_SYMLINK == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        }
        if r == 0 {
            1
        } else {
            0
        }
    }
    pub fn copy_link_l(&mut self, target: Option<&[u8]>, sc: Option<&StringConv>) -> i32 {
        let r = self
            .ae_linkname
            .copy_mbs_len_l(target, target.map_or(0, |n| n.len()), sc);
        if self.ae_set & AE_SET_SYMLINK == 0 {
            self.ae_set |= AE_SET_HARDLINK;
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // Encryption, mac metadata, digests
    // ---------------------------------------------------------------------------------------

    pub fn is_data_encrypted(&self) -> bool {
        self.encryption & AE_ENCRYPTION_DATA == AE_ENCRYPTION_DATA
    }
    pub fn is_metadata_encrypted(&self) -> bool {
        self.encryption & AE_ENCRYPTION_METADATA == AE_ENCRYPTION_METADATA
    }
    /// Non-zero if data or metadata is encrypted (the C function returns the masked bits).
    pub fn is_encrypted(&self) -> i32 {
        self.encryption & (AE_ENCRYPTION_DATA | AE_ENCRYPTION_METADATA)
    }
    pub fn set_is_data_encrypted(&mut self, is_encrypted: bool) {
        if is_encrypted {
            self.encryption |= AE_ENCRYPTION_DATA;
        } else {
            self.encryption &= !AE_ENCRYPTION_DATA;
        }
    }
    pub fn set_is_metadata_encrypted(&mut self, is_encrypted: bool) {
        if is_encrypted {
            self.encryption |= AE_ENCRYPTION_METADATA;
        } else {
            self.encryption &= !AE_ENCRYPTION_METADATA;
        }
    }

    pub fn mac_metadata(&self) -> Option<&[u8]> {
        self.mac_metadata.as_deref()
    }
    /// `archive_entry_copy_mac_metadata`: `None` or an empty slice clears it.
    pub fn copy_mac_metadata(&mut self, p: Option<&[u8]>) {
        self.mac_metadata = match p {
            Some(p) if !p.is_empty() => Some(p.to_vec()),
            _ => None,
        };
    }

    /// `archive_entry_digest`: the digest bytes for `type_`, `None` for an unknown type.
    pub fn digest(&self, type_: i32) -> Option<&[u8]> {
        match type_ {
            ARCHIVE_ENTRY_DIGEST_MD5 => Some(&self.digest.md5),
            ARCHIVE_ENTRY_DIGEST_RMD160 => Some(&self.digest.rmd160),
            ARCHIVE_ENTRY_DIGEST_SHA1 => Some(&self.digest.sha1),
            ARCHIVE_ENTRY_DIGEST_SHA256 => Some(&self.digest.sha256),
            ARCHIVE_ENTRY_DIGEST_SHA384 => Some(&self.digest.sha384),
            ARCHIVE_ENTRY_DIGEST_SHA512 => Some(&self.digest.sha512),
            _ => None,
        }
    }

    /// `archive_entry_set_digest`.  C copies exactly the digest size from the pointer; a shorter
    /// slice is zero-extended here (DEVIATION: C would read out of bounds).
    pub fn set_digest(&mut self, type_: i32, digest: &[u8]) -> i32 {
        fn put(dst: &mut [u8], src: &[u8]) {
            let n = dst.len().min(src.len());
            dst[..n].copy_from_slice(&src[..n]);
            dst[n..].fill(0);
        }
        match type_ {
            ARCHIVE_ENTRY_DIGEST_MD5 => {
                put(&mut self.digest.md5, digest);
                self.mset_digest |= AE_MSET_DIGEST_MD5;
            }
            ARCHIVE_ENTRY_DIGEST_RMD160 => {
                put(&mut self.digest.rmd160, digest);
                self.mset_digest |= AE_MSET_DIGEST_RMD160;
            }
            ARCHIVE_ENTRY_DIGEST_SHA1 => {
                put(&mut self.digest.sha1, digest);
                self.mset_digest |= AE_MSET_DIGEST_SHA1;
            }
            ARCHIVE_ENTRY_DIGEST_SHA256 => {
                put(&mut self.digest.sha256, digest);
                self.mset_digest |= AE_MSET_DIGEST_SHA256;
            }
            ARCHIVE_ENTRY_DIGEST_SHA384 => {
                put(&mut self.digest.sha384, digest);
                self.mset_digest |= AE_MSET_DIGEST_SHA384;
            }
            ARCHIVE_ENTRY_DIGEST_SHA512 => {
                put(&mut self.digest.sha512, digest);
                self.mset_digest |= AE_MSET_DIGEST_SHA512;
            }
            _ => return ARCHIVE_WARN,
        }
        ARCHIVE_OK
    }

    /// Which digests have been set (`AE_MSET_DIGEST_*`); internal in C.
    pub fn mset_digest(&self) -> u32 {
        self.mset_digest
    }

    // ---------------------------------------------------------------------------------------
    // ACL wrappers (the `archive_entry_acl_*` functions)
    // ---------------------------------------------------------------------------------------

    /// `archive_entry_acl`.
    pub fn acl(&self) -> &ArchiveAcl {
        &self.acl
    }
    pub fn acl_mut(&mut self) -> &mut ArchiveAcl {
        &mut self.acl
    }
    pub fn acl_clear(&mut self) {
        self.acl.clear();
    }
    pub fn acl_add_entry(
        &mut self,
        type_: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: impl OptBytes,
    ) -> i32 {
        self.acl
            .add_entry(type_, permset, tag, id, name.opt_bytes())
    }
    pub fn acl_add_entry_w(
        &mut self,
        type_: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: impl OptWide,
    ) -> i32 {
        let name = name.opt_wide();
        // C: wcslen(name).
        let len = name.map_or(0, |n| n.iter().position(|&c| c == 0).unwrap_or(n.len()));
        self.acl.add_entry_w_len(type_, permset, tag, id, name, len)
    }
    pub fn acl_types(&self) -> i32 {
        self.acl.types()
    }
    pub fn acl_count(&self, want_type: i32) -> i32 {
        self.acl.count(want_type)
    }
    pub fn acl_reset(&mut self, want_type: i32) -> i32 {
        self.acl.reset(want_type)
    }
    pub fn acl_next(&mut self, want_type: i32) -> (i32, AclItem<'_>) {
        self.acl.next(want_type)
    }
    pub fn acl_to_text_w(&self, flags: i32) -> Option<Vec<u32>> {
        self.acl.to_text_w(flags)
    }
    pub fn acl_to_text(&self, flags: i32) -> Option<Vec<u8>> {
        self.acl.to_text_l(flags, None)
    }
    pub fn acl_to_text_l(&self, flags: i32, sc: Option<&StringConv>) -> Option<Vec<u8>> {
        self.acl.to_text_l(flags, sc)
    }
    pub fn acl_from_text_w(&mut self, wtext: &[u32], type_: i32) -> i32 {
        self.acl.from_text_w(wtext, type_)
    }
    pub fn acl_from_text(&mut self, text: &[u8], type_: i32) -> i32 {
        self.acl.from_text_l(text, type_, None)
    }
    pub fn acl_from_text_l(&mut self, text: &[u8], type_: i32, sc: Option<&StringConv>) -> i32 {
        self.acl.from_text_l(text, type_, sc)
    }

    /// Deprecated flag translation; returns `true` when the (POSIX.1e style) text is wanted.
    fn acl_text_compat(flags: &mut i32) -> bool {
        use self::acl::*;
        if *flags & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E == 0 {
            return false;
        }
        if *flags & OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID != 0 {
            *flags |= ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID;
        }
        if *flags & OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT != 0 {
            *flags |= ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT;
        }
        *flags |= ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA;
        true
    }
    /// Deprecated `archive_entry_acl_text_w`.
    pub fn acl_text_w(&mut self, flags: i32) -> Option<&[u32]> {
        let mut flags = flags;
        self.acl.acl_text_w = None;
        if Self::acl_text_compat(&mut flags) {
            self.acl.acl_text_w = self.acl.to_text_w(flags);
        }
        self.acl.acl_text_w.as_deref()
    }
    /// Deprecated `archive_entry_acl_text`.
    pub fn acl_text(&mut self, flags: i32) -> Option<&[u8]> {
        let mut flags = flags;
        self.acl.acl_text = None;
        if Self::acl_text_compat(&mut flags) {
            self.acl.acl_text = self.acl.to_text_l(flags, None);
        }
        self.acl.acl_text.as_deref()
    }
    /// Deprecated `_archive_entry_acl_text_l`.
    pub fn acl_text_l(&mut self, flags: i32, sc: Option<&StringConv>) -> Option<&[u8]> {
        let mut flags = flags;
        self.acl.acl_text = None;
        if Self::acl_text_compat(&mut flags) {
            self.acl.acl_text = self.acl.to_text_l(flags, sc);
        }
        self.acl.acl_text.as_deref()
    }

    // ---------------------------------------------------------------------------------------
    // stat
    // ---------------------------------------------------------------------------------------

    /// The `struct stat` equivalent of this entry, computed without touching the cache.
    pub fn to_stat(&self) -> Stat {
        let size = self.size();
        Stat {
            st_dev: self.dev(),
            st_ino: self.ino64() as u64,
            st_mode: self.mode(),
            st_nlink: self.nlink(),
            st_uid: self.uid() as u32,
            st_gid: self.gid() as u32,
            st_rdev: self.rdev(),
            st_size: if size < 0 { 0 } else { size },
            st_atime: self.atime(),
            st_atime_nsec: self.atime_nsec(),
            st_mtime: self.mtime(),
            st_mtime_nsec: self.mtime_nsec(),
            st_ctime: self.ctime(),
            st_ctime_nsec: self.ctime_nsec(),
        }
    }

    /// `archive_entry_stat`: regenerated only when a field has changed since the last call.
    pub fn stat(&mut self) -> &Stat {
        if !self.stat_valid {
            self.stat_cache = self.to_stat();
            self.stat_valid = true;
        }
        &self.stat_cache
    }

    /// `archive_entry_copy_stat`.
    pub fn copy_stat(&mut self, st: &Stat) {
        self.set_atime(st.st_atime, st.st_atime_nsec);
        self.set_ctime(st.st_ctime, st.st_ctime_nsec);
        self.set_mtime(st.st_mtime, st.st_mtime_nsec);
        // No birthtime in the Linux `struct stat`.
        self.unset_birthtime();
        self.set_dev(st.st_dev);
        self.set_gid(st.st_gid as i64);
        self.set_uid(st.st_uid as i64);
        self.set_ino(st.st_ino as i64);
        self.set_nlink(st.st_nlink);
        self.set_rdev(st.st_rdev);
        self.set_size(st.st_size);
        self.set_mode(st.st_mode);
    }
}

impl Clone for Entry {
    /// `archive_entry_clone` (including its quirks: the xattr list order is reversed and the
    /// "digest was set" bits are not copied).
    fn clone(&self) -> Entry {
        let mut e = Entry::new();
        e.ae_stat = self.ae_stat;
        e.ae_fflags_set = self.ae_fflags_set;
        e.ae_fflags_clear = self.ae_fflags_clear;
        e.ae_fflags_text.copy_from(&self.ae_fflags_text);
        e.ae_gname.copy_from(&self.ae_gname);
        e.ae_linkname.copy_from(&self.ae_linkname);
        e.ae_pathname.copy_from(&self.ae_pathname);
        e.ae_sourcepath.copy_from(&self.ae_sourcepath);
        e.ae_set = self.ae_set;
        e.ae_uname.copy_from(&self.ae_uname);
        e.ae_symlink_type = self.ae_symlink_type;
        e.encryption = self.encryption;
        e.digest = self.digest.clone();
        e.acl.copy_from(&self.acl);
        e.mac_metadata = self.mac_metadata.clone();
        // Copy xattr data over (head first; each add prepends).
        for xp in self.xattrs.iter().rev() {
            e.xattr_add_entry(&xp.name, &xp.value);
        }
        // Copy sparse data over.
        for &(o, l) in self.sparse.iter() {
            e.sparse_add_entry(o, l);
        }
        e
    }
}
