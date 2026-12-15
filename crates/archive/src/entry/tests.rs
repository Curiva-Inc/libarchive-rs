//! Rust ports of the libarchive unit tests `test_entry.c`, `test_acl_text.c`,
//! `test_acl_posix1e.c`, `test_acl_nfs4.c`, `test_entry_strmode.c`, `test_link_resolver.c` and
//! the entry parts of `test_sparse_basic.c`, plus extra property tests.

#![allow(
    clippy::type_complexity,
    clippy::field_reassign_with_default,
    clippy::manual_is_multiple_of
)]

use super::acl::*;
use super::*;
use crate::string::{set_locale, Locale};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard};

// ---------------------------------------------------------------------------------------------
// Locale serialisation: the locale is process-wide (like C's `setlocale`).
// ---------------------------------------------------------------------------------------------

static LOCALE_LOCK: RwLock<()> = RwLock::new(());
static LOCALE_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Shared guard for tests that rely on the default (UTF-8) locale.
pub(crate) fn utf8_guard() -> RwLockReadGuard<'static, ()> {
    LOCALE_LOCK.read().unwrap_or_else(|e| e.into_inner())
}

/// Runs `f` with the C locale selected, excluding every other locale-dependent test.
pub(crate) fn with_c_locale<R>(f: impl FnOnce() -> R) -> R {
    let _w: MutexGuard<'_, ()> = LOCALE_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _g = LOCALE_LOCK.write().unwrap_or_else(|e| e.into_inner());
    set_locale(Locale::C);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    set_locale(Locale::Utf8);
    match r {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

fn w(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).collect()
}
fn bs(s: &str) -> Option<&[u8]> {
    Some(s.as_bytes())
}
fn ws(v: &[u32]) -> Option<&[u32]> {
    Some(v)
}

// ---------------------------------------------------------------------------------------------
// test_entry
// ---------------------------------------------------------------------------------------------

#[test]
fn ae_constants_match_s_if() {
    assert_eq!(libc_like::S_IFREG, AE_IFREG);
    assert_eq!(libc_like::S_IFLNK, AE_IFLNK);
    assert_eq!(libc_like::S_IFSOCK, AE_IFSOCK);
    assert_eq!(libc_like::S_IFCHR, AE_IFCHR);
    assert_eq!(libc_like::S_IFBLK, AE_IFBLK);
    assert_eq!(libc_like::S_IFDIR, AE_IFDIR);
    assert_eq!(libc_like::S_IFIFO, AE_IFIFO);
}

/// Linux `sys/stat.h` values.
mod libc_like {
    pub const S_IFREG: u32 = 0o100000;
    pub const S_IFLNK: u32 = 0o120000;
    pub const S_IFSOCK: u32 = 0o140000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFIFO: u32 = 0o010000;
}

#[test]
fn test_entry_basic_fields() {
    let _g = utf8_guard();
    let mut e = Entry::new();

    // atime
    e.set_atime(13579, 24680);
    assert_eq!(e.atime(), 13579);
    assert_eq!(e.atime_nsec(), 24680);
    e.set_atime(13580, 1000000001);
    assert_eq!(e.atime(), 13581);
    assert_eq!(e.atime_nsec(), 1);
    e.set_atime(13580, -7);
    assert_eq!(e.atime(), 13579);
    assert_eq!(e.atime_nsec(), 999999993);
    e.unset_atime();
    assert_eq!(e.atime(), 0);
    assert_eq!(e.atime_nsec(), 0);
    assert!(!e.atime_is_set());

    // birthtime
    e.set_birthtime(17579, 24990);
    assert_eq!(e.birthtime(), 17579);
    assert_eq!(e.birthtime_nsec(), 24990);
    e.set_birthtime(17580, 1234567890);
    assert_eq!(e.birthtime(), 17581);
    assert_eq!(e.birthtime_nsec(), 234567890);
    e.set_birthtime(17581, -24990);
    assert_eq!(e.birthtime(), 17580);
    assert_eq!(e.birthtime_nsec(), 999975010);
    e.unset_birthtime();
    assert_eq!(e.birthtime(), 0);
    assert_eq!(e.birthtime_nsec(), 0);
    assert!(!e.birthtime_is_set());

    // ctime
    e.set_ctime(13580, 24681);
    assert_eq!(e.ctime(), 13580);
    assert_eq!(e.ctime_nsec(), 24681);
    e.set_ctime(13581, 2008182348);
    assert_eq!(e.ctime(), 13583);
    assert_eq!(e.ctime_nsec(), 8182348);
    e.set_ctime(13582, -24681);
    assert_eq!(e.ctime(), 13581);
    assert_eq!(e.ctime_nsec(), 999975319);
    e.unset_ctime();
    assert_eq!(e.ctime(), 0);
    assert_eq!(e.ctime_nsec(), 0);
    assert!(!e.ctime_is_set());

    // dev
    assert!(!e.dev_is_set());
    e.set_dev(235);
    assert!(e.dev_is_set());
    assert_eq!(e.dev(), 235);

    // filetype
    e.set_filetype(AE_IFREG);
    assert_eq!(e.filetype(), AE_IFREG);

    // gid
    e.set_gid(204);
    assert_eq!(e.gid(), 204);

    // gname
    e.set_gname("group");
    assert_eq!(e.gname(), bs("group"));
    assert_eq!(e.gname_utf8(), bs("group"));
    assert_eq!(e.gname_w(), ws(&w("group")));
    let mut wbuff = w("wgroup");
    e.copy_gname_w(&wbuff[..]);
    assert_eq!(e.gname_w(), ws(&w("wgroup")));
    wbuff.fill(0);
    assert_eq!(e.gname_w(), ws(&w("wgroup")));
    assert_eq!(e.gname_utf8(), bs("wgroup"));
    assert_eq!(e.gname(), bs("wgroup"));
    e.set_gname_utf8("group");
    assert_eq!(e.gname_utf8(), bs("group"));
    assert_eq!(e.gname_w(), ws(&w("group")));
    assert_eq!(e.gname(), bs("group"));
    e.update_gname_utf8("group2");
    assert_eq!(e.gname_utf8(), bs("group2"));
    assert_eq!(e.gname_w(), ws(&w("group2")));
    assert_eq!(e.gname(), bs("group2"));

    // hardlink
    e.set_hardlink("hardlinkname");
    assert_eq!(e.hardlink(), bs("hardlinkname"));
    assert_eq!(e.hardlink_utf8(), bs("hardlinkname"));
    assert_eq!(e.hardlink_w(), ws(&w("hardlinkname")));
    let mut buff = b"hardlinkname2".to_vec();
    e.copy_hardlink(&buff);
    assert_eq!(e.hardlink(), bs("hardlinkname2"));
    assert_eq!(e.hardlink_w(), ws(&w("hardlinkname2")));
    assert_eq!(e.hardlink_utf8(), bs("hardlinkname2"));
    buff.fill(0);
    assert_eq!(e.hardlink(), bs("hardlinkname2"));
    assert_eq!(e.hardlink_utf8(), bs("hardlinkname2"));
    assert_eq!(e.hardlink_w(), ws(&w("hardlinkname2")));
    e.copy_hardlink(None::<&[u8]>);
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.hardlink_w(), None);
    assert_eq!(e.hardlink_utf8(), None);
    let mut wbuff = w("whardlink");
    e.copy_hardlink_w(&wbuff[..]);
    assert_eq!(e.hardlink_w(), ws(&w("whardlink")));
    assert_eq!(e.hardlink_utf8(), bs("whardlink"));
    assert_eq!(e.hardlink(), bs("whardlink"));
    wbuff.fill(0);
    assert_eq!(e.hardlink_w(), ws(&w("whardlink")));
    e.copy_hardlink_w(None::<&[u32]>);
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.hardlink_w(), None);
    e.set_hardlink_utf8("hardlinkname");
    assert_eq!(e.hardlink_utf8(), bs("hardlinkname"));
    assert_eq!(e.hardlink_w(), ws(&w("hardlinkname")));
    assert_eq!(e.hardlink(), bs("hardlinkname"));
    e.update_hardlink_utf8("hardlinkname2");
    assert_eq!(e.hardlink_utf8(), bs("hardlinkname2"));
    assert_eq!(e.hardlink_w(), ws(&w("hardlinkname2")));
    assert_eq!(e.hardlink(), bs("hardlinkname2"));

    // ino
    assert!(!e.ino_is_set());
    e.set_ino(8593);
    assert!(e.ino_is_set());
    assert_eq!(e.ino(), 8593);
    assert_eq!(e.ino64(), 8593);
    e.set_ino64(8594);
    assert!(e.ino_is_set());
    assert_eq!(e.ino(), 8594);
    assert_eq!(e.ino64(), 8594);

    // link
    e.set_hardlink("hardlinkname");
    e.set_symlink(None::<&str>);
    e.set_link("link");
    assert_eq!(e.hardlink(), bs("link"));
    assert_eq!(e.symlink(), None);
    e.copy_link("link2");
    assert_eq!(e.hardlink(), bs("link2"));
    assert_eq!(e.symlink(), None);
    e.copy_link_w(&w("link3")[..]);
    assert_eq!(e.hardlink(), bs("link3"));
    assert_eq!(e.symlink(), None);
    e.set_hardlink(None::<&str>);
    e.set_symlink("symlink");
    e.set_link("link");
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.symlink(), bs("link"));
    e.copy_link("link2");
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.symlink(), bs("link2"));
    e.copy_link_w(&w("link3")[..]);
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.symlink(), bs("link3"));
    // Arbitrarily override symlink if both hardlink and symlink set.
    e.set_hardlink("hardlink");
    e.set_symlink("symlink");
    e.set_link("link");
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.symlink(), bs("link"));

    // mode
    e.set_mode(0o123456);
    assert_eq!(e.mode(), 0o123456);

    // mtime
    e.set_mtime(13581, 24682);
    assert_eq!(e.mtime(), 13581);
    assert_eq!(e.mtime_nsec(), 24682);
    e.set_mtime(13582, 1358297468);
    assert_eq!(e.mtime(), 13583);
    assert_eq!(e.mtime_nsec(), 358297468);
    e.set_mtime(13583, -24682);
    assert_eq!(e.mtime(), 13582);
    assert_eq!(e.mtime_nsec(), 999975318);
    e.unset_mtime();
    assert_eq!(e.mtime(), 0);
    assert_eq!(e.mtime_nsec(), 0);
    assert!(!e.mtime_is_set());

    // nlink
    e.set_nlink(736);
    assert_eq!(e.nlink(), 736);

    // pathname
    e.set_pathname("path");
    assert_eq!(e.pathname(), bs("path"));
    assert_eq!(e.pathname_utf8(), bs("path"));
    assert_eq!(e.pathname_w(), ws(&w("path")));
    let mut buff = b"path2".to_vec();
    e.copy_pathname(&buff);
    assert_eq!(e.pathname(), bs("path2"));
    assert_eq!(e.pathname_w(), ws(&w("path2")));
    assert_eq!(e.pathname_utf8(), bs("path2"));
    buff.fill(0);
    assert_eq!(e.pathname(), bs("path2"));
    let mut wbuff = w("wpath");
    e.copy_pathname_w(&wbuff[..]);
    assert_eq!(e.pathname_w(), ws(&w("wpath")));
    assert_eq!(e.pathname_utf8(), bs("wpath"));
    assert_eq!(e.pathname(), bs("wpath"));
    wbuff.fill(0);
    assert_eq!(e.pathname_w(), ws(&w("wpath")));
    e.set_pathname_utf8("path");
    assert_eq!(e.pathname_w(), ws(&w("path")));
    assert_eq!(e.pathname(), bs("path"));
    assert_eq!(e.pathname_utf8(), bs("path"));
    e.update_pathname_utf8("path2");
    assert_eq!(e.pathname_w(), ws(&w("path2")));
    assert_eq!(e.pathname(), bs("path2"));
    assert_eq!(e.pathname_utf8(), bs("path2"));

    // rdev
    e.set_rdev(532);
    assert_eq!(e.rdev(), 532);

    // size
    e.set_size(987654321);
    assert_eq!(e.size(), 987654321);
    e.unset_size();
    assert_eq!(e.size(), 0);
    assert!(!e.size_is_set());

    // sourcepath
    e.copy_sourcepath("path1");
    assert_eq!(e.sourcepath(), bs("path1"));

    // symlink
    e.set_symlink("symlinkname");
    assert_eq!(e.symlink(), bs("symlinkname"));
    assert_eq!(e.symlink_utf8(), bs("symlinkname"));
    assert_eq!(e.symlink_w(), ws(&w("symlinkname")));
    e.copy_symlink("symlinkname2");
    assert_eq!(e.symlink(), bs("symlinkname2"));
    assert_eq!(e.symlink_w(), ws(&w("symlinkname2")));
    e.copy_symlink_w(None::<&[u32]>);
    assert_eq!(e.symlink_w(), None);
    assert_eq!(e.symlink(), None);
    assert_eq!(e.symlink_utf8(), None);
    e.copy_symlink_w(&w("wsymlink")[..]);
    assert_eq!(e.symlink_w(), ws(&w("wsymlink")));
    assert_eq!(e.symlink_utf8(), bs("wsymlink"));
    assert_eq!(e.symlink(), bs("wsymlink"));
    e.copy_symlink(None::<&str>);
    assert_eq!(e.symlink_w(), None);
    assert_eq!(e.symlink(), None);
    assert_eq!(e.symlink_utf8(), None);
    e.set_symlink_utf8("symlinkname");
    assert_eq!(e.symlink_w(), ws(&w("symlinkname")));
    assert_eq!(e.symlink(), bs("symlinkname"));
    assert_eq!(e.symlink_utf8(), bs("symlinkname"));
    e.update_symlink_utf8("symlinkname2");
    assert_eq!(e.symlink_w(), ws(&w("symlinkname2")));
    assert_eq!(e.symlink(), bs("symlinkname2"));
    assert_eq!(e.symlink_utf8(), bs("symlinkname2"));

    // uid
    e.set_uid(83);
    assert_eq!(e.uid(), 83);

    // uname
    e.set_uname("user");
    assert_eq!(e.uname(), bs("user"));
    assert_eq!(e.uname_utf8(), bs("user"));
    assert_eq!(e.uname_w(), ws(&w("user")));
    e.copy_uname_w(&w("wuser")[..]);
    assert_eq!(e.uname_w(), ws(&w("wuser")));
    assert_eq!(e.uname_utf8(), bs("wuser"));
    assert_eq!(e.uname(), bs("wuser"));
    e.set_uname_utf8("user");
    assert_eq!(e.uname_utf8(), bs("user"));
    assert_eq!(e.uname_w(), ws(&w("user")));
    assert_eq!(e.uname(), bs("user"));
    e.update_uname_utf8("user2");
    assert_eq!(e.uname_w(), ws(&w("user2")));
    assert_eq!(e.uname(), bs("user2"));
    assert_eq!(e.uname_utf8(), bs("user2"));

    // fflags: raw bitmap round trip.
    e.set_fflags(0x55, 0xAA);
    assert_eq!(e.fflags(), (0x55, 0xAA));

    // Linux flag text.
    assert!(e
        .copy_fflags_text_w(&w("sappnd,schg,dump,noundel"))
        .is_none());
    assert_eq!(
        e.fflags(),
        (
            fflags::FS_APPEND_FL | fflags::FS_IMMUTABLE_FL,
            fflags::FS_NODUMP_FL | fflags::FS_UNRM_FL
        )
    );
    assert!(e.copy_fflags_text(b"sappnd,schg,dump,noundel").is_none());
    assert_eq!(
        e.fflags(),
        (
            fflags::FS_APPEND_FL | fflags::FS_IMMUTABLE_FL,
            fflags::FS_NODUMP_FL | fflags::FS_UNRM_FL
        )
    );

    // xattrs
    e.xattr_add_entry(b"xattr1", b"xattrvalue1\0");
    assert_eq!(e.xattr_reset(), 1);
    assert_eq!(
        e.xattr_next(),
        Some((&b"xattr1"[..], &b"xattrvalue1\0"[..]))
    );
    assert_eq!(e.xattr_count(), 1);
    assert_eq!(e.xattr_next(), None);
    e.xattr_clear();
    assert_eq!(e.xattr_reset(), 0);
    assert_eq!(e.xattr_next(), None);
    e.xattr_add_entry(b"xattr1", b"xattrvalue1\0");
    assert_eq!(e.xattr_reset(), 1);
    e.xattr_add_entry(b"xattr2", b"xattrvalue2\0");
    assert_eq!(e.xattr_reset(), 2);
    assert!(e.xattr_next().is_some());
    assert!(e.xattr_next().is_some());
    assert_eq!(e.xattr_next(), None);
}

fn assert_clone_matches(e2: &mut Entry) {
    assert_eq!(e2.atime(), 13579);
    assert_eq!(e2.atime_nsec(), 24680);
    assert_eq!(e2.birthtime(), 13779);
    assert_eq!(e2.birthtime_nsec(), 24990);
    assert_eq!(e2.ctime(), 13580);
    assert_eq!(e2.ctime_nsec(), 24681);
    assert_eq!(e2.dev(), 235);
    assert_eq!(e2.fflags(), (0x55, 0xAA));
    assert_eq!(e2.gid(), 204);
    assert_eq!(e2.gname(), bs("group"));
    assert_eq!(e2.hardlink(), bs("hardlinkname"));
    assert_eq!(e2.ino(), 8593);
    assert_eq!(e2.mode(), 0o123456);
    assert_eq!(e2.mtime(), 13581);
    assert_eq!(e2.mtime_nsec(), 24682);
    assert_eq!(e2.nlink(), 736);
    assert_eq!(e2.pathname(), bs("path"));
    assert_eq!(e2.rdev(), 532);
    assert_eq!(e2.size(), 987654321);
    assert_eq!(e2.sourcepath(), bs("source"));
    assert_eq!(e2.symlink(), None);
    assert_eq!(e2.uid(), 83);
    assert_eq!(e2.uname(), bs("user"));
    // Verify ACL was copied.
    assert_eq!(e2.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 4);
    let (r, i) = e2.acl_next(ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    assert_eq!(r, 0);
    assert_eq!(
        (i.type_, i.permset, i.tag, i.id, i.name),
        (
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            4,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            None
        )
    );
    let (r, i) = e2.acl_next(ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    assert_eq!(r, 0);
    assert_eq!(
        (i.type_, i.permset, i.tag, i.id, i.name),
        (
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            5,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            -1,
            None
        )
    );
    let (r, i) = e2.acl_next(ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    assert_eq!(r, 0);
    assert_eq!(
        (i.type_, i.permset, i.tag, i.id, i.name),
        (
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            6,
            ARCHIVE_ENTRY_ACL_OTHER,
            -1,
            None
        )
    );
    let (r, i) = e2.acl_next(ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    assert_eq!(r, 0);
    assert_eq!(
        (i.type_, i.permset, i.tag, i.id, i.name),
        (
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_USER,
            77,
            bs("user77")
        )
    );
}

#[test]
fn test_entry_clone_clear_stat() {
    let _g = utf8_guard();
    let mut e = Entry::new();
    e.set_atime(13579, 24680);
    e.set_birthtime(13779, 24990);
    e.set_ctime(13580, 24681);
    e.set_dev(235);
    e.set_fflags(0x55, 0xAA);
    e.set_gid(204);
    e.set_gname("group");
    e.set_hardlink("hardlinkname");
    e.set_ino(8593);
    e.set_mode(0o123456);
    e.set_mtime(13581, 24682);
    e.set_nlink(736);
    e.set_pathname("path");
    e.set_rdev(532);
    e.set_size(987654321);
    e.copy_sourcepath("source");
    e.set_uid(83);
    e.set_uname("user");
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        77,
        "user77",
    );
    e.xattr_add_entry(b"xattr1", b"xattrvalue\0");

    let mut e2 = e.clone();
    assert_clone_matches(&mut e2);
    assert_eq!(e2.xattr_reset(), 1);
    assert_eq!(
        e2.xattr_next(),
        Some((&b"xattr1"[..], &b"xattrvalue\0"[..]))
    );
    assert_eq!(e2.xattr_next(), None);

    // Change the original.
    e.set_atime(13580, 24690);
    e.set_birthtime(13980, 24999);
    e.set_ctime(13590, 24691);
    e.set_dev(245);
    e.set_fflags(0x85, 0xDA);
    e.set_filetype(AE_IFLNK);
    e.set_gid(214);
    e.set_gname("grouper");
    e.set_hardlink("hardlinkpath");
    e.set_ino(8763);
    e.set_mode(0o123654);
    e.set_mtime(18351, 28642);
    e.set_nlink(73);
    e.set_pathname("pathest");
    e.set_rdev(132);
    e.set_size(987456321);
    e.copy_sourcepath("source2");
    e.set_symlink("symlinkpath");
    e.set_uid(93);
    e.set_uname("username");
    e.acl_clear();
    e.xattr_clear();

    // Clone still has the same contents.
    assert_clone_matches(&mut e2);
    // Last ACL read returns EOF with the "empty" output.
    let (r, i) = e2.acl_next(ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    assert_eq!(r, 1);
    assert_eq!(
        (i.type_, i.permset, i.tag, i.id, i.name),
        (0, 0, 0, -1, None)
    );
    assert_eq!(e2.xattr_reset(), 1);

    // Verify that symlink is copied over by `clone`.
    e.set_symlink("symlinkpath");
    let e2 = e.clone();
    assert_eq!(e2.hardlink(), None);
    assert_eq!(e2.symlink(), bs("symlinkpath"));

    // clear()
    e.clear();
    assert_eq!(e.atime(), 0);
    assert_eq!(e.atime_nsec(), 0);
    assert_eq!(e.birthtime(), 0);
    assert_eq!(e.ctime(), 0);
    assert_eq!(e.dev(), 0);
    assert_eq!(e.fflags(), (0, 0));
    assert_eq!(e.filetype(), 0);
    assert_eq!(e.gid(), 0);
    assert_eq!(e.gname(), None);
    assert_eq!(e.hardlink(), None);
    assert_eq!(e.ino(), 0);
    assert_eq!(e.mode(), 0);
    assert_eq!(e.mtime(), 0);
    assert_eq!(e.nlink(), 0);
    assert_eq!(e.pathname(), None);
    assert_eq!(e.rdev(), 0);
    assert_eq!(e.size(), 0);
    assert_eq!(e.symlink(), None);
    assert_eq!(e.uid(), 0);
    assert_eq!(e.uname(), None);
    assert_eq!(e.acl_count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
    assert_eq!(e.acl_count(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 0);
    assert_eq!(e.xattr_count(), 0);

    // copy_stat
    let mut st = Stat::default();
    st.st_atime = 456789;
    st.st_ctime = 345678;
    st.st_dev = 123;
    st.st_gid = 34;
    st.st_ino = 234;
    st.st_mode = 0o77777;
    st.st_mtime = 234567;
    st.st_nlink = 345;
    st.st_size = 123456789;
    st.st_uid = 23;
    e.copy_stat(&st);
    assert_eq!(e.atime(), 456789);
    assert_eq!(e.ctime(), 345678);
    assert_eq!(e.dev(), 123);
    assert_eq!(e.gid(), 34);
    assert_eq!(e.ino(), 234);
    assert_eq!(e.mode(), 0o77777);
    assert_eq!(e.mtime(), 234567);
    assert_eq!(e.nlink(), 345);
    assert_eq!(e.size(), 123456789);
    assert_eq!(e.uid(), 23);
    assert!(!e.birthtime_is_set());

    // stat()
    e.copy_stat(&Stat::default());
    e.set_atime(456789, 321);
    e.set_ctime(345678, 432);
    e.set_dev(123);
    e.set_gid(34);
    e.set_ino(234);
    e.set_mode(0o12345);
    e.set_mode(0o12345);
    e.set_mtime(234567, 543);
    e.set_nlink(345);
    e.set_size(123456789);
    e.set_uid(23);
    let pst = *e.stat();
    assert_eq!(pst.st_atime, 456789);
    assert_eq!(pst.st_atime_nsec, 321);
    assert_eq!(pst.st_ctime, 345678);
    assert_eq!(pst.st_ctime_nsec, 432);
    assert_eq!(pst.st_dev, 123);
    assert_eq!(pst.st_gid, 34);
    assert_eq!(pst.st_ino, 234);
    assert_eq!(pst.st_mode, 0o12345);
    assert_eq!(pst.st_mtime, 234567);
    assert_eq!(pst.st_mtime_nsec, 543);
    assert_eq!(pst.st_nlink, 345);
    assert_eq!(pst.st_size, 123456789);
    assert_eq!(pst.st_uid, 23);
    e.set_atime(456788, 0);
    assert_eq!(e.stat().st_atime, 456788);
    e.set_ctime(345677, 431);
    assert_eq!(e.stat().st_ctime, 345677);
    e.set_dev(122);
    assert_eq!(e.stat().st_dev, 122);
    e.set_gid(33);
    assert_eq!(e.stat().st_gid, 33);
    e.set_ino(233);
    assert_eq!(e.stat().st_ino, 233);
    e.set_mode(0o12344);
    assert_eq!(e.stat().st_mode, 0o12344);
    e.set_mtime(234566, 542);
    assert_eq!(e.stat().st_mtime, 234566);
    e.set_nlink(344);
    assert_eq!(e.stat().st_nlink, 344);
    e.set_size(123456788);
    assert_eq!(e.stat().st_size, 123456788);
    e.set_uid(22);
    assert_eq!(e.stat().st_uid, 22);
    e.set_size(i64::MAX - 1);
    assert_eq!(e.stat().st_size, i64::MAX - 1);
}

#[test]
fn test_entry_dev_major_minor() {
    let mut e = Entry::new();
    e.set_dev(0x12345678);
    assert_eq!(e.devmajor(), stat::dev_major(0x12345678));
    assert_eq!(e.devminor(), stat::dev_minor(0x12345678));
    assert_eq!(e.dev(), 0x12345678);
    e.set_devmajor(0xfe);
    e.set_devminor(0xdcba98);
    assert_eq!(e.devmajor(), 0xfe);
    assert_eq!(e.devminor(), 0xdcba98);
    assert_eq!(e.dev(), stat::makedev(0xfe, 0xdcba98));
    e.set_rdev(0x12345678);
    assert_eq!(e.rdevmajor(), stat::dev_major(0x12345678));
    assert_eq!(e.rdevminor(), stat::dev_minor(0x12345678));
    assert_eq!(e.rdev(), 0x12345678);
    e.set_rdevmajor(0xfe);
    e.set_rdevminor(0xdcba98);
    assert_eq!(e.rdevmajor(), 0xfe);
    assert_eq!(e.rdevminor(), 0xdcba98);
    assert_eq!(e.rdev(), stat::makedev(0xfe, 0xdcba98));
    // glibc's encoding of a few well known device numbers.
    assert_eq!(stat::makedev(8, 1), 0x801);
    assert_eq!(stat::dev_major(0x801), 8);
    assert_eq!(stat::dev_minor(0x801), 1);
    assert_eq!(stat::dev_major(stat::makedev(0x12345, 0x6789ab)), 0x12345);
    assert_eq!(stat::dev_minor(stat::makedev(0x12345, 0x6789ab)), 0x6789ab);
}

#[test]
fn test_entry_charset_failures_utf8_locale() {
    let _g = utf8_guard();
    let mut e = Entry::new();
    let bad: &[u8] = b"abc\xcc\x8cmno\xfcxyz";
    e.copy_pathname(bad);
    assert_eq!(
        e.pathname_w(),
        None,
        "invalid UTF-8 cannot become wide characters"
    );
    e.copy_gname(bad);
    assert_eq!(e.gname_w(), None);
    e.copy_uname(bad);
    assert_eq!(e.uname_w(), None);
    e.copy_hardlink(bad);
    assert_eq!(e.hardlink_w(), None);
    e.copy_symlink(bad);
    assert_eq!(e.symlink_w(), None);
}

#[test]
fn test_entry_charset_failures_c_locale() {
    with_c_locale(|| {
        // A Unicode filename that cannot be converted to the C locale multibyte form.
        let mut wbuff = w("xxxAyyyBzzz");
        wbuff[3] = 0x12345678;
        wbuff[7] = 0x5678;
        let mut e = Entry::new();
        e.copy_pathname_w(&wbuff[..]);
        assert_eq!(e.pathname(), None);
    });
}

// ---------------------------------------------------------------------------------------------
// ACL tests
// ---------------------------------------------------------------------------------------------

struct TAcl {
    type_: i32,
    permset: i32,
    tag: i32,
    qual: i32,
    name: &'static str,
}

const fn ta(type_: i32, permset: i32, tag: i32, qual: i32, name: &'static str) -> TAcl {
    TAcl {
        type_,
        permset,
        tag,
        qual,
        name,
    }
}

fn set_acls(ae: &mut Entry, acls: &[TAcl]) -> bool {
    ae.acl_clear();
    let mut ok = true;
    for a in acls {
        if ae.acl_add_entry(a.type_, a.permset, a.tag, a.qual, a.name) != 0 {
            ok = false;
        }
    }
    ok
}

fn acl_match(a: &TAcl, type_: i32, permset: i32, tag: i32, qual: i32, name: Option<&[u8]>) -> bool {
    if type_ != a.type_ || permset != a.permset || tag != a.tag {
        return false;
    }
    if matches!(
        tag,
        ARCHIVE_ENTRY_ACL_USER_OBJ
            | ARCHIVE_ENTRY_ACL_GROUP_OBJ
            | ARCHIVE_ENTRY_ACL_EVERYONE
            | ARCHIVE_ENTRY_ACL_OTHER
    ) {
        return true;
    }
    if qual != a.qual {
        return false;
    }
    match name {
        None => a.name.is_empty(),
        Some(n) => n == a.name.as_bytes(),
    }
}

/// `assertion_entry_compare_acls`.
fn compare_acls(ae: &mut Entry, acls: &[TAcl], want_type: i32, mode: u32) {
    let mut marker: Vec<usize> = (0..acls.len())
        .filter(|&i| acls[i].type_ & want_type != 0)
        .collect();
    assert!(
        !marker.is_empty(),
        "No ACL's to compare, type mask: {want_type}"
    );
    let entry_mode = ae.mode();
    let mut r;
    loop {
        let (rr, item) = ae.acl_next(want_type);
        r = rr;
        if r != 0 {
            break;
        }
        let mut matched = false;
        let mut k = 0;
        while k < marker.len() && !matched {
            if acl_match(
                &acls[marker[k]],
                item.type_,
                item.permset,
                item.tag,
                item.id,
                item.name,
            ) {
                marker.swap_remove(k);
                matched = true;
            } else {
                k += 1;
            }
        }
        if item.type_ == ARCHIVE_ENTRY_ACL_TYPE_ACCESS && item.tag == ARCHIVE_ENTRY_ACL_USER_OBJ {
            assert!(matched, "No match for user_obj perm");
            assert_eq!((item.permset << 6) as u32, mode & 0o700);
        } else if item.type_ == ARCHIVE_ENTRY_ACL_TYPE_ACCESS
            && item.tag == ARCHIVE_ENTRY_ACL_GROUP_OBJ
        {
            assert!(matched, "No match for group_obj perm");
            assert_eq!((item.permset << 3) as u32, mode & 0o070);
        } else if item.type_ == ARCHIVE_ENTRY_ACL_TYPE_ACCESS && item.tag == ARCHIVE_ENTRY_ACL_OTHER
        {
            assert!(matched, "No match for other perm");
            assert_eq!(item.permset as u32, mode & 0o007);
        } else {
            assert!(matched, "Could not find match for ACL {:?}", item);
        }
    }
    assert_eq!(r, 1, "Should not exit before EOF");
    if want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
        assert_eq!(
            mode & 0o777,
            entry_mode & 0o777,
            "Mode and entry mode mismatch"
        );
    }
    assert!(marker.is_empty(), "Unmatched ACLs remain");
}

static ACLS_TEXT0: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        100,
        "user100",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        0,
        ARCHIVE_ENTRY_ACL_USER,
        1000,
        "user1000",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
        ARCHIVE_ENTRY_ACL_GROUP,
        78,
        "group78",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        0,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        101,
        "user101",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_GROUP,
        79,
        "group79",
    ),
];

static ACLS_TEXT1: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA
            | ARCHIVE_ENTRY_ACL_WRITE_DATA
            | ARCHIVE_ENTRY_ACL_APPEND_DATA
            | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_READ_ACL
            | ARCHIVE_ENTRY_ACL_WRITE_OWNER,
        ARCHIVE_ENTRY_ACL_USER,
        77,
        "user77",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DENY,
        ARCHIVE_ENTRY_ACL_WRITE_DATA
            | ARCHIVE_ENTRY_ACL_APPEND_DATA
            | ARCHIVE_ENTRY_ACL_DELETE_CHILD
            | ARCHIVE_ENTRY_ACL_DELETE
            | ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT
            | ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT
            | ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY
            | ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
        ARCHIVE_ENTRY_ACL_USER,
        101,
        "user101",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA
            | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_READ_ACL
            | ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
        ARCHIVE_ENTRY_ACL_GROUP,
        78,
        "group78",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA
            | ARCHIVE_ENTRY_ACL_WRITE_DATA
            | ARCHIVE_ENTRY_ACL_EXECUTE
            | ARCHIVE_ENTRY_ACL_APPEND_DATA
            | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_READ_ACL
            | ARCHIVE_ENTRY_ACL_WRITE_ACL
            | ARCHIVE_ENTRY_ACL_WRITE_OWNER,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        0,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA
            | ARCHIVE_ENTRY_ACL_WRITE_DATA
            | ARCHIVE_ENTRY_ACL_APPEND_DATA
            | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_READ_ACL,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        0,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA
            | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
            | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
            | ARCHIVE_ENTRY_ACL_READ_ACL
            | ARCHIVE_ENTRY_ACL_SYNCHRONIZE,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        0,
        "",
    ),
];

static ACLTEXT: [&str; 12] = [
    "user::rwx\ngroup::r-x\nother::r-x\nuser:user100:r-x\nuser:user1000:---\ngroup:group78:rwx\ndefault:user::r-x\ndefault:group::r-x\ndefault:other::---\ndefault:user:user101:r-x\ndefault:group:group79:--x",
    "user::rwx\ngroup::r-x\nother::r-x\nuser:user100:r-x:100\nuser:user1000:---:1000\ngroup:group78:rwx:78\ndefault:user::r-x\ndefault:group::r-x\ndefault:other::---\ndefault:user:user101:r-x:101\ndefault:group:group79:--x:79",
    "u::rwx\ng::r-x\no::r-x\nu:user100:r-x:100\nu:user1000:---:1000\ng:group78:rwx:78\nd:user::r-x\nd:group::r-x\nd:other::---\nd:user:user101:r-x:101\nd:group:group79:--x:79",
    "user::rwx\ngroup::r-x\nother::r-x\nuser:user100:r-x\nuser:user1000:---\ngroup:group78:rwx",
    "user::rwx,group::r-x,other::r-x,user:user100:r-x,user:user1000:---,group:group78:rwx",
    "user::rwx\ngroup::r-x\nother::r-x\nuser:user100:r-x:100\nuser:user1000:---:1000\ngroup:group78:rwx:78",
    "user::r-x\ngroup::r-x\nother::---\nuser:user101:r-x\ngroup:group79:--x",
    "user::r-x\ngroup::r-x\nother::---\nuser:user101:r-x:101\ngroup:group79:--x:79",
    "default:user::r-x\ndefault:group::r-x\ndefault:other::---\ndefault:user:user101:r-x\ndefault:group:group79:--x",
    "user:user77:rw-p--a-R-c-o-:-------:allow\nuser:user101:-w-pdD--------:fdin---:deny\ngroup:group78:r-----a-R-c---:------I:allow\nowner@:rwxp--aARWcCo-:-------:allow\ngroup@:rw-p--a-R-c---:-------:allow\neveryone@:r-----a-R-c--s:-------:allow",
    "user:user77:rw-p--a-R-c-o-:-------:allow:77\nuser:user101:-w-pdD--------:fdin---:deny:101\ngroup:group78:r-----a-R-c---:------I:allow:78\nowner@:rwxp--aARWcCo-:-------:allow\ngroup@:rw-p--a-R-c---:-------:allow\neveryone@:r-----a-R-c--s:-------:allow",
    "user:user77:rwpaRco::allow:77\nuser:user101:wpdD:fdin:deny:101\ngroup:group78:raRc:I:allow:78\nowner@:rwxpaARWcCo::allow\ngroup@:rwpaRc::allow\neveryone@:raRcs::allow",
];

#[test]
fn test_acl_from_text() {
    let _g = utf8_guard();
    let mut ae = Entry::new();
    let n = ACLS_TEXT0.len();
    let _ = n;

    // 1a. Read POSIX.1e access ACLs from text.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[5].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_ACCESS),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 6);
    // 1b. Now read POSIX.1e default ACLs and append them.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[7].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_DEFAULT),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();

    // 1a and 1b with wide strings.
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[5]), ARCHIVE_ENTRY_ACL_TYPE_ACCESS),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 6);
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[7]), ARCHIVE_ENTRY_ACL_TYPE_DEFAULT),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();

    // 2. Read POSIX.1e default ACLs from text.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[7].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_DEFAULT),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 5);
    ae.acl_clear();
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[7]), ARCHIVE_ENTRY_ACL_TYPE_DEFAULT),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 5);
    ae.acl_clear();

    // 3. Read POSIX.1e access and default ACLs from text.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[1].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_POSIX1E),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[1]), ARCHIVE_ENTRY_ACL_TYPE_POSIX1E),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();

    // 4. Short form.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[2].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_POSIX1E),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[2]), ARCHIVE_ENTRY_ACL_TYPE_POSIX1E),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT0, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0o755);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 11);
    ae.acl_clear();

    // 5. Read NFSv4 ACLs from text.
    assert_eq!(
        ae.acl_from_text(ACLTEXT[10].as_bytes(), ARCHIVE_ENTRY_ACL_TYPE_NFS4),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT1, ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 6);
    ae.acl_clear();
    assert_eq!(
        ae.acl_from_text_w(&w(ACLTEXT[10]), ARCHIVE_ENTRY_ACL_TYPE_NFS4),
        0
    );
    compare_acls(&mut ae, ACLS_TEXT1, ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 6);
    ae.acl_clear();
}

fn compare_acl_text(ae: &Entry, flags: i32, s: &str) {
    let text = ae.acl_to_text(flags).expect("text");
    assert_eq!(String::from_utf8(text).unwrap(), s);
    let wtext = ae.acl_to_text_w(flags).expect("wide text");
    assert_eq!(wtext, w(s));
}

#[test]
fn test_acl_to_text() {
    let _g = utf8_guard();
    let mut ae = Entry::new();
    assert!(set_acls(&mut ae, ACLS_TEXT0));
    compare_acl_text(&ae, 0, ACLTEXT[0]);
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ACLTEXT[0],
    );
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS
            | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
            | ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
        ACLTEXT[0],
    );
    compare_acl_text(&ae, ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID, ACLTEXT[1]);
    compare_acl_text(&ae, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ACLTEXT[3]);
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
        ACLTEXT[4],
    );
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
        ACLTEXT[5],
    );
    compare_acl_text(&ae, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ACLTEXT[6]);
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
        ACLTEXT[7],
    );
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT | ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT,
        ACLTEXT[8],
    );
    assert!(set_acls(&mut ae, ACLS_TEXT1));
    compare_acl_text(&ae, 0, ACLTEXT[9]);
    compare_acl_text(&ae, ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID, ACLTEXT[10]);
    compare_acl_text(
        &ae,
        ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID | ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
        ACLTEXT[11],
    );
}

static ACLS_P0: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        0,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        0,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_WRITE,
        ARCHIVE_ENTRY_ACL_OTHER,
        0,
        "",
    ),
];
static ACLS_P1: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        77,
        "user77",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_WRITE,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        "",
    ),
];
static ACLS_P2: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        77,
        "user77",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        0,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "user78",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        0o007,
        ARCHIVE_ENTRY_ACL_GROUP,
        78,
        "group78",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        "",
    ),
];
static ACLS_P_NFS4: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DENY,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALARM,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
        ARCHIVE_ENTRY_ACL_USER,
        79,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
];

#[test]
fn test_acl_posix1e() {
    let _g = utf8_guard();
    let mut ae = Entry::new();
    ae.set_pathname("file");
    ae.set_mode(AE_IFREG | 0o777);

    // Basic owner/owning group should just update mode bits.
    assert!(set_acls(&mut ae, ACLS_P0));
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
    assert_eq!(ae.mode() & 0o777, 0o142);

    // With any extended ACL entry, we should read back a full set.
    assert!(set_acls(&mut ae, ACLS_P1));
    assert_eq!(ae.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
    assert_ne!(ae.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 4);
    compare_acls(&mut ae, ACLS_P1, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0o142);
    assert_eq!(ae.mode() & 0o777, 0o142);

    // A more extensive set of ACLs.
    assert!(set_acls(&mut ae, ACLS_P2));
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 6);
    compare_acls(&mut ae, ACLS_P2, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0o543);
    assert_eq!(ae.mode() & 0o777, 0o543);

    // Clearing ACLs gets rid of them all.
    assert!(set_acls(&mut ae, ACLS_P0));
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
    assert_eq!(ae.mode() & 0o777, 0o142);

    // Malformed ACL entries must fail when added to existing POSIX.1e ACLs.
    assert!(set_acls(&mut ae, ACLS_P2));
    for (i, p) in ACLS_P_NFS4.iter().enumerate() {
        assert_eq!(
            ae.acl_add_entry(p.type_, p.permset, p.tag, p.qual, p.name),
            ARCHIVE_FAILED,
            "Malformed ACL test #{i}"
        );
        assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 6);
    }
}

static ACLS_N1: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DENY,
        ARCHIVE_ENTRY_ACL_READ_DATA,
        ARCHIVE_ENTRY_ACL_USER,
        77,
        "user77",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ_DATA,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DENY,
        ARCHIVE_ENTRY_ACL_WRITE_DATA,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
];

fn acls_n2() -> Vec<TAcl> {
    use super::acl::*;
    let u =
        |t: i32, p: i32, id: i32, name: &'static str| ta(t, p, ARCHIVE_ENTRY_ACL_USER, id, name);
    let al = ARCHIVE_ENTRY_ACL_TYPE_ALLOW;
    vec![
        u(al, 0, 108, "user108"),
        u(ARCHIVE_ENTRY_ACL_TYPE_DENY, 0, 109, "user109"),
        u(ARCHIVE_ENTRY_ACL_TYPE_AUDIT, 0, 110, "user110"),
        u(ARCHIVE_ENTRY_ACL_TYPE_ALARM, 0, 111, "user111"),
        u(al, ARCHIVE_ENTRY_ACL_EXECUTE, 112, "user112"),
        u(al, ARCHIVE_ENTRY_ACL_READ_DATA, 113, "user113"),
        u(al, ARCHIVE_ENTRY_ACL_LIST_DIRECTORY, 114, "user114"),
        u(al, ARCHIVE_ENTRY_ACL_WRITE_DATA, 115, "user115"),
        u(al, ARCHIVE_ENTRY_ACL_ADD_FILE, 116, "user116"),
        u(al, ARCHIVE_ENTRY_ACL_APPEND_DATA, 117, "user117"),
        u(al, ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY, 118, "user118"),
        u(al, ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS, 119, "user119"),
        u(al, ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS, 120, "user120"),
        u(al, ARCHIVE_ENTRY_ACL_DELETE_CHILD, 121, "user121"),
        u(al, ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES, 122, "user122"),
        u(al, ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES, 123, "user123"),
        u(al, ARCHIVE_ENTRY_ACL_DELETE, 124, "user124"),
        u(al, ARCHIVE_ENTRY_ACL_READ_ACL, 125, "user125"),
        u(al, ARCHIVE_ENTRY_ACL_WRITE_ACL, 126, "user126"),
        u(al, ARCHIVE_ENTRY_ACL_WRITE_OWNER, 127, "user127"),
        u(al, ARCHIVE_ENTRY_ACL_SYNCHRONIZE, 128, "user128"),
        u(
            al,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
            129,
            "user129",
        ),
        u(
            al,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT,
            130,
            "user130",
        ),
        u(
            al,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
            131,
            "user131",
        ),
        u(
            al,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
            132,
            "user132",
        ),
        u(
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS,
            133,
            "user133",
        ),
        u(
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
            ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
            134,
            "user134",
        ),
        u(al, ARCHIVE_ENTRY_ACL_EXECUTE, 135, "user135"),
        ta(
            al,
            ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            "",
        ),
        ta(
            al,
            ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_GROUP,
            136,
            "group136",
        ),
        ta(
            al,
            ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            -1,
            "",
        ),
        ta(
            al,
            ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_EVERYONE,
            -1,
            "",
        ),
    ]
}

static ACLS_N_BAD: &[TAcl] = &[
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_USER,
        78,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_MASK,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_READ,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
        ARCHIVE_ENTRY_ACL_WRITE,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW | ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
    ta(
        ARCHIVE_ENTRY_ACL_TYPE_NFS4,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_EVERYONE,
        -1,
        "",
    ),
];

#[test]
fn test_acl_nfs4() {
    let _g = utf8_guard();
    let mut ae = Entry::new();
    ae.set_pathname("file");
    ae.set_mode(AE_IFREG | 0o777);

    assert!(set_acls(&mut ae, ACLS_N1));
    assert_eq!(ae.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, 0);
    assert_ne!(ae.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 4);
    compare_acls(&mut ae, ACLS_N1, ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);

    let n2 = acls_n2();
    assert!(set_acls(&mut ae, &n2));
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 32);
    compare_acls(&mut ae, &n2, ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);

    assert!(set_acls(&mut ae, ACLS_N1));
    assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 4);

    assert!(set_acls(&mut ae, &n2));
    for (i, p) in ACLS_N_BAD.iter().enumerate() {
        assert_eq!(
            ae.acl_add_entry(p.type_, p.permset, p.tag, p.qual, p.name),
            ARCHIVE_FAILED,
            "Malformed ACL test #{i}"
        );
        assert_eq!(ae.acl_reset(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 32);
    }
}

// ---------------------------------------------------------------------------------------------
// ACL text: malformed input and round trips
// ---------------------------------------------------------------------------------------------

#[test]
fn acl_from_text_malformed() {
    let _g = utf8_guard();
    // (text, type, expected return) -- values taken from the C implementation's rules.
    let cases: &[(&str, i32, i32)] = &[
        ("", ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_OK),
        ("user::rwx", ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_OK),
        ("bogus::rwx", ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_WARN),
        ("user::rwz", ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_WARN),
        (
            "user:bob:rwx\nother:x:rwx",
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_WARN,
        ),
        ("owner@:rwx::allow", ARCHIVE_ENTRY_ACL_TYPE_NFS4, ARCHIVE_OK),
        (
            "owner@:rwx::bogus",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            ARCHIVE_WARN,
        ),
        (
            "owner@:rwq::allow",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            ARCHIVE_WARN,
        ),
        (
            "owner@:rwx:q:allow",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            ARCHIVE_WARN,
        ),
        (
            "nobody@:rwx::allow",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            ARCHIVE_WARN,
        ),
        ("user::rwx", 0, ARCHIVE_FATAL),
        ("user::rwx", ARCHIVE_ENTRY_ACL_TYPE_ALLOW, ARCHIVE_FATAL),
        (
            "# a comment\nuser::rwx",
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_OK,
        ),
    ];
    for (text, ty, want) in cases {
        let mut e = Entry::new();
        assert_eq!(
            e.acl_from_text(text.as_bytes(), *ty),
            *want,
            "narrow {text:?} type {ty:#x}"
        );
        let mut e = Entry::new();
        assert_eq!(
            e.acl_from_text_w(&w(text), *ty),
            *want,
            "wide {text:?} type {ty:#x}"
        );
    }
}

fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 33
}

fn build_random_posix_acl(rng: &mut u64) -> Vec<(i32, i32, i32, i32, String)> {
    let mut v = Vec::new();
    let mut seen: Vec<(i32, i32, i32)> = Vec::new();
    for ty in [
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
    ] {
        let n = lcg(rng) % 5;
        for _ in 0..n {
            let tag = match lcg(rng) % 4 {
                0 => ARCHIVE_ENTRY_ACL_USER,
                1 => ARCHIVE_ENTRY_ACL_GROUP,
                2 => ARCHIVE_ENTRY_ACL_MASK,
                _ => ARCHIVE_ENTRY_ACL_OTHER,
            };
            let id = if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
                (lcg(rng) % 5000) as i32 + 1
            } else {
                -1
            };
            if seen.contains(&(ty, tag, id)) {
                continue;
            }
            seen.push((ty, tag, id));
            let perm = (lcg(rng) % 8) as i32;
            let name = if id >= 0 {
                format!("n{id}x")
            } else {
                String::new()
            };
            v.push((ty, perm, tag, id, name));
        }
        // base entries
        for tag in [ARCHIVE_ENTRY_ACL_USER_OBJ, ARCHIVE_ENTRY_ACL_GROUP_OBJ] {
            if seen.contains(&(ty, tag, -1)) {
                continue;
            }
            seen.push((ty, tag, -1));
            v.push((ty, (lcg(rng) % 8) as i32, tag, -1, String::new()));
        }
        if !seen.contains(&(ty, ARCHIVE_ENTRY_ACL_OTHER, -1)) {
            seen.push((ty, ARCHIVE_ENTRY_ACL_OTHER, -1));
            v.push((
                ty,
                (lcg(rng) % 8) as i32,
                ARCHIVE_ENTRY_ACL_OTHER,
                -1,
                String::new(),
            ));
        }
    }
    v
}

fn dump_acl(e: &mut Entry, want: i32) -> Vec<(i32, i32, i32, i32, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    e.acl_reset(want);
    loop {
        let (r, item) = e.acl_next(want);
        if r != 0 {
            break;
        }
        out.push((
            item.type_,
            item.permset,
            item.tag,
            item.id,
            item.name.map(|n| n.to_vec()),
        ));
    }
    out
}

#[test]
fn acl_posix_text_roundtrip_all_styles() {
    let _g = utf8_guard();
    let mut rng = 12345u64;
    for _ in 0..200 {
        let acl = build_random_posix_acl(&mut rng);
        let mut e = Entry::new();
        for (ty, perm, tag, id, name) in &acl {
            assert_eq!(e.acl_add_entry(*ty, *perm, *tag, *id, name.as_str()), 0);
        }
        let want0 = dump_acl(&mut e, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E);
        // Every style that carries enough information must reproduce the ACL (IDs are only
        // reconstructable with EXTRA_ID or from the names).
        for flags in [
            0,
            ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
            ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
            ARCHIVE_ENTRY_ACL_STYLE_SOLARIS | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
        ] {
            let Some(text) = e.acl_to_text(flags) else {
                // Empty ACL (only the base entries of one type): nothing to round trip.
                continue;
            };
            let wtext = e.acl_to_text_w(flags).unwrap();
            let mut e2 = Entry::new();
            let r = e2.acl_from_text(&text, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E);
            assert_eq!(r, 0, "text {:?}", String::from_utf8_lossy(&text));
            let mut e3 = Entry::new();
            assert_eq!(
                e3.acl_from_text_w(&wtext, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E),
                0
            );
            let got = dump_acl(&mut e2, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E);
            let gotw = dump_acl(&mut e3, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E);
            assert_eq!(got, gotw);
            // Without EXTRA_ID the numeric id of a named entry is not in the text.
            let norm = |v: &Vec<(i32, i32, i32, i32, Option<Vec<u8>>)>| -> Vec<(i32, i32, i32, i32, Option<Vec<u8>>)> {
                let mut v: Vec<_> = v
                    .iter()
                    .map(|x| {
                        let mut x = x.clone();
                        if flags & ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID == 0 && x.4.is_some() {
                            x.3 = -1;
                        }
                        x
                    })
                    .collect();
                v.sort();
                v
            };
            let a = norm(&want0);
            let b = norm(&got);
            // The default ACL's base entries only appear when there are default entries, so
            // every reparsed entry must exist in the original.
            for item in &b {
                assert!(
                    a.contains(item),
                    "reparsed entry {item:?} missing from the original"
                );
            }
        }
    }
}

#[test]
fn acl_nfs4_text_roundtrip() {
    let _g = utf8_guard();
    let mut rng = 777u64;
    let perms = [
        ARCHIVE_ENTRY_ACL_READ_DATA,
        ARCHIVE_ENTRY_ACL_WRITE_DATA,
        ARCHIVE_ENTRY_ACL_EXECUTE,
        ARCHIVE_ENTRY_ACL_APPEND_DATA,
        ARCHIVE_ENTRY_ACL_DELETE,
        ARCHIVE_ENTRY_ACL_DELETE_CHILD,
        ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES,
        ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES,
        ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS,
        ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS,
        ARCHIVE_ENTRY_ACL_READ_ACL,
        ARCHIVE_ENTRY_ACL_WRITE_ACL,
        ARCHIVE_ENTRY_ACL_WRITE_OWNER,
        ARCHIVE_ENTRY_ACL_SYNCHRONIZE,
        ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
        ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT,
        ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
        ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
        ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS,
        ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
        ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
    ];
    for _ in 0..200 {
        let mut e = Entry::new();
        let n = 1 + lcg(&mut rng) % 6;
        for k in 0..n {
            let mut ps = 0;
            for p in perms {
                if lcg(&mut rng) % 3 == 0 {
                    ps |= p;
                }
            }
            let ty = [
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_TYPE_DENY,
                ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
                ARCHIVE_ENTRY_ACL_TYPE_ALARM,
            ][(lcg(&mut rng) % 4) as usize];
            let (tag, id, name) = match lcg(&mut rng) % 5 {
                0 => (ARCHIVE_ENTRY_ACL_USER, 100 + k as i32, format!("u{k}")),
                1 => (ARCHIVE_ENTRY_ACL_GROUP, 200 + k as i32, format!("g{k}")),
                2 => (ARCHIVE_ENTRY_ACL_USER_OBJ, -1, String::new()),
                3 => (ARCHIVE_ENTRY_ACL_GROUP_OBJ, -1, String::new()),
                _ => (ARCHIVE_ENTRY_ACL_EVERYONE, -1, String::new()),
            };
            assert_eq!(e.acl_add_entry(ty, ps, tag, id, name.as_str()), 0);
        }
        let want = dump_acl(&mut e, ARCHIVE_ENTRY_ACL_TYPE_NFS4);
        for flags in [
            0,
            ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
            ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
            ARCHIVE_ENTRY_ACL_STYLE_COMPACT | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
            ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
        ] {
            let text = e.acl_to_text(flags).unwrap();
            let wtext = e.acl_to_text_w(flags).unwrap();
            assert_eq!(wtext, text.iter().map(|&b| b as u32).collect::<Vec<_>>());
            let mut e2 = Entry::new();
            assert_eq!(
                e2.acl_from_text(&text, ARCHIVE_ENTRY_ACL_TYPE_NFS4),
                0,
                "{}",
                String::from_utf8_lossy(&text)
            );
            let mut e3 = Entry::new();
            assert_eq!(e3.acl_from_text_w(&wtext, ARCHIVE_ENTRY_ACL_TYPE_NFS4), 0);
            let strip = |v: Vec<(i32, i32, i32, i32, Option<Vec<u8>>)>| -> Vec<(i32, i32, i32, Option<Vec<u8>>)> { v.into_iter().map(|x| (x.0, x.1, x.2, x.4)).collect() };
            let got = dump_acl(&mut e2, ARCHIVE_ENTRY_ACL_TYPE_NFS4);
            let gotw = dump_acl(&mut e3, ARCHIVE_ENTRY_ACL_TYPE_NFS4);
            assert_eq!(strip(got.clone()), strip(want.clone()));
            assert_eq!(got, gotw);
        }
    }
}

#[test]
fn acl_mixed_types_give_no_text() {
    let mut e = Entry::new();
    assert_eq!(
        e.acl_add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            4,
            ARCHIVE_ENTRY_ACL_USER,
            7,
            "x"
        ),
        0
    );
    // NFS4 and POSIX.1e never mix.
    assert_eq!(
        e.acl_add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
            ARCHIVE_ENTRY_ACL_READ_DATA,
            ARCHIVE_ENTRY_ACL_USER,
            8,
            "y"
        ),
        ARCHIVE_FAILED
    );
    // Mode-only ACLs have no text for default-only requests.
    let mut e = Entry::new();
    assert_eq!(e.acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), None);
    assert!(
        e.acl_to_text(0).is_some(),
        "access base entries always print"
    );
    e.set_mode(0o640);
    assert_eq!(
        String::from_utf8(e.acl_to_text(0).unwrap()).unwrap(),
        "user::rw-\ngroup::r--\nother::---"
    );
}

#[test]
fn acl_deprecated_text_functions() {
    let _g = utf8_guard();
    let mut e = Entry::new();
    set_acls(&mut e, ACLS_TEXT0);
    // Old style flags select comma separated POSIX.1e text.
    let t = e
        .acl_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS)
        .map(|b| String::from_utf8(b.to_vec()).unwrap());
    assert_eq!(
        t.as_deref(),
        Some(
            "user::rwx,group::r-x,other::r-x,user:user100:r-x,user:user1000:---,group:group78:rwx"
        )
    );
    let t = e
        .acl_text_w(ARCHIVE_ENTRY_ACL_TYPE_ACCESS | OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID)
        .map(|x| x.to_vec());
    assert_eq!(t, Some(w("user::rwx,group::r-x,other::r-x,user:user100:r-x:100,user:user1000:---:1000,group:group78:rwx:78")));
    assert_eq!(
        e.acl_text(0),
        None,
        "no POSIX1E type bit: compat returns NULL"
    );
}

// ---------------------------------------------------------------------------------------------
// strmode, link resolver, sparse, fflags, misc
// ---------------------------------------------------------------------------------------------

#[test]
fn test_entry_strmode() {
    let mut e = Entry::new();
    e.set_mode(AE_IFREG | 0o642);
    assert_eq!(e.strmode(), b"-rw-r---w- ");
    e.set_mode(AE_IFREG | 0o644);
    e.set_hardlink("link");
    assert_eq!(e.strmode(), b"-rw-r--r-- ");
    e.set_mode(0o640);
    e.set_hardlink("link");
    assert_eq!(e.strmode(), b"hrw-r----- ");
    e.set_hardlink(None::<&str>);
    e.set_mode(AE_IFDIR | 0o777);
    assert_eq!(e.strmode(), b"drwxrwxrwx ");
    e.set_mode(AE_IFBLK | 0o3642);
    assert_eq!(e.strmode(), b"brw-r-S-wT ");
    e.set_mode(AE_IFCHR | 0o5777);
    assert_eq!(e.strmode(), b"crwsrwxrwt ");
    e.set_mode(AE_IFSOCK | 0o222);
    assert_eq!(e.strmode(), b"s-w--w--w- ");
    e.set_mode(AE_IFIFO | 0o444);
    assert_eq!(e.strmode(), b"pr--r--r-- ");
    e.set_mode(AE_IFLNK | 0o4000);
    assert_eq!(e.strmode(), b"l--S------ ");
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        0o007,
        ARCHIVE_ENTRY_ACL_GROUP,
        78,
        "group78",
    );
    assert_eq!(e.strmode(), b"l--S------+");
    assert_eq!(&e.to_strmode()[..], b"l--S------+");
}

const FORMAT_TAR_USTAR: i32 = 0x30001;
const FORMAT_CPIO_POSIX: i32 = 0x10001;
const FORMAT_CPIO_SVR4_NOCRC: i32 = 0x10004;

#[test]
fn test_linkify_tar() {
    let _g = utf8_guard();
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_TAR_USTAR);
    let mut entry = Some(Entry::new());
    let mut e2 = None;
    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test1");
        e.set_ino(1);
        e.set_dev(2);
        e.set_nlink(1);
        e.set_size(10);
    }
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().size(), 10);
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test1"));

    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test2");
        e.set_nlink(2);
        e.set_ino(2);
    }
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test2"));
    assert_eq!(entry.as_ref().unwrap().hardlink(), None);
    assert_eq!(entry.as_ref().unwrap().size(), 10);

    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test2"));
    assert_eq!(entry.as_ref().unwrap().hardlink(), bs("test2"));
    assert_eq!(entry.as_ref().unwrap().size(), 0);

    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test3");
        e.set_nlink(2);
        e.set_filetype(AE_IFDIR);
        e.set_ino(3);
        e.set_hardlink(None::<&str>);
    }
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test3"));
    assert_eq!(entry.as_ref().unwrap().hardlink(), None);
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test3"));
    assert_eq!(entry.as_ref().unwrap().hardlink(), None);
}

#[test]
fn test_linkify_old_cpio() {
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_CPIO_POSIX);
    let mut entry = Some(Entry::new());
    let mut e2 = None;
    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test1");
        e.set_ino(1);
        e.set_dev(2);
        e.set_nlink(2);
        e.set_size(10);
    }
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().size(), 10);
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test1"));
    assert_eq!(entry.as_ref().unwrap().hardlink(), None);
    assert_eq!(entry.as_ref().unwrap().size(), 10);
}

#[test]
fn test_linkify_new_cpio() {
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_CPIO_SVR4_NOCRC);
    let mut entry = Some(Entry::new());
    let mut e2 = None;
    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test1");
        e.set_ino(1);
        e.set_dev(2);
        e.set_nlink(1);
        e.set_size(10);
    }
    res.linkify(&mut entry, &mut e2);
    assert!(e2.is_none());
    assert_eq!(entry.as_ref().unwrap().size(), 10);
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test1"));

    {
        let e = entry.as_mut().unwrap();
        e.set_pathname("test2");
        e.set_nlink(3);
        e.set_ino(2);
    }
    res.linkify(&mut entry, &mut e2);
    // First time, it just gets swallowed.
    assert!(entry.is_none());
    assert!(e2.is_none());

    let mut e = Entry::new();
    e.set_pathname("test3");
    e.set_ino(2);
    e.set_dev(2);
    e.set_nlink(2);
    e.set_size(10);
    entry = Some(e);
    res.linkify(&mut entry, &mut e2);
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test2"));
    assert_eq!(entry.as_ref().unwrap().size(), 0);
    assert!(e2.is_none());

    let mut e = Entry::new();
    e.set_pathname("test4");
    e.set_ino(2);
    e.set_dev(2);
    e.set_nlink(3);
    e.set_size(10);
    entry = Some(e);
    res.linkify(&mut entry, &mut e2);
    assert_eq!(entry.as_ref().unwrap().pathname(), bs("test3"));
    assert_eq!(entry.as_ref().unwrap().size(), 0);
    assert_eq!(e2.as_ref().unwrap().pathname(), bs("test4"));
    assert_eq!(e2.as_ref().unwrap().size(), 10);
}

#[test]
fn test_linkify_partial_and_deferred() {
    // Deferred entries come back from linkify(None) and partial groups from partial_links.
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_CPIO_SVR4_NOCRC);
    let mut e2 = None;
    for (i, name) in ["a", "b"].iter().enumerate() {
        let mut e = Entry::new();
        e.set_pathname(*name);
        e.set_ino(10 + i as i64);
        e.set_dev(2);
        e.set_nlink(3);
        e.set_size(5);
        let mut entry = Some(e);
        res.linkify(&mut entry, &mut e2);
        assert!(entry.is_none());
    }
    let mut none = None;
    res.linkify(&mut none, &mut e2);
    let first = none.take().expect("deferred entry");
    assert!(matches!(first.pathname(), Some(b"a") | Some(b"b")));
    let mut none = None;
    res.linkify(&mut none, &mut e2);
    assert!(none.is_some());
    let mut none = None;
    res.linkify(&mut none, &mut e2);
    assert!(none.is_none());
    // Tar strategy keeps canonical entries; with links missing they show up as partial.
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_TAR_USTAR);
    let mut e = Entry::new();
    e.set_pathname("solo");
    e.set_ino(5);
    e.set_dev(1);
    e.set_nlink(3);
    let mut entry = Some(e);
    res.linkify(&mut entry, &mut e2);
    let (p, links) = res.partial_links();
    assert_eq!(p.unwrap().pathname(), bs("solo"));
    assert_eq!(links, 2);
    assert!(res.partial_links().0.is_none());
}

#[test]
fn test_linkify_many_entries_grow_hash() {
    let mut res = LinkResolver::new();
    res.set_strategy(FORMAT_TAR_USTAR);
    let mut e2 = None;
    let n = 5000i64;
    for i in 0..n {
        let mut e = Entry::new();
        e.set_pathname(format!("f{i}"));
        e.set_ino(i + 1);
        e.set_dev(1);
        e.set_nlink(2);
        e.set_size(1);
        let mut entry = Some(e);
        res.linkify(&mut entry, &mut e2);
        assert_eq!(entry.as_ref().unwrap().hardlink(), None);
    }
    for i in (0..n).rev() {
        let mut e = Entry::new();
        e.set_pathname(format!("g{i}"));
        e.set_ino(i + 1);
        e.set_dev(1);
        e.set_nlink(2);
        e.set_size(1);
        let mut entry = Some(e);
        res.linkify(&mut entry, &mut e2);
        let e = entry.unwrap();
        assert_eq!(e.hardlink(), Some(format!("f{i}").as_bytes()));
        assert_eq!(e.size(), 0);
    }
    assert!(res.partial_links().0.is_none());
}

#[test]
fn test_sparse() {
    let mut e = Entry::new();
    e.set_size(1000);
    // Invalid values are ignored.
    e.sparse_add_entry(-1, 5);
    e.sparse_add_entry(5, -1);
    e.sparse_add_entry(900, 200);
    e.sparse_add_entry(i64::MAX, 5);
    assert_eq!(e.sparse_count(), 0);
    e.sparse_add_entry(10, 20);
    e.sparse_add_entry(30, 10); // adjacent: merged
    e.sparse_add_entry(35, 5); // overlapping: ignored
    e.sparse_add_entry(100, 50);
    assert_eq!(e.sparse_count(), 2);
    assert_eq!(e.sparse_reset(), 2);
    assert_eq!(e.sparse_next(), Some((10, 30)));
    assert_eq!(e.sparse_next(), Some((100, 50)));
    assert_eq!(e.sparse_next(), None);
    // A single block covering the whole file is dropped.
    e.sparse_clear();
    e.sparse_add_entry(0, 1000);
    assert_eq!(e.sparse_count(), 0);
    assert_eq!(e.sparse_reset(), 0);
    assert_eq!(e.sparse_next(), None);
    // Clones carry the map along.
    e.sparse_add_entry(0, 10);
    e.sparse_add_entry(20, 10);
    let mut c = e.clone();
    assert_eq!(c.sparse_reset(), 2);
    assert_eq!(c.sparse_next(), Some((0, 10)));
}

#[test]
fn test_fflags_text() {
    let mut e = Entry::new();
    assert_eq!(e.fflags_text(), None);
    e.set_fflags(
        fflags::FS_NODUMP_FL | fflags::FS_APPEND_FL,
        fflags::FS_IMMUTABLE_FL,
    );
    // bitset: sappnd; bitclear -> "noschg"; nodump: set=0, clear=FS_NODUMP; so a *set* nodump
    // bit prints as "nodump"'s opposite sense.
    let t = e
        .fflags_text()
        .map(|t| String::from_utf8(t.to_vec()).unwrap());
    assert_eq!(t.as_deref(), Some("sappnd,noschg,nodump"));
    // Unknown tokens are reported by offset.
    assert_eq!(e.copy_fflags_text(b"nodump,frobnicate"), Some(7));
    assert_eq!(e.fflags(), (fflags::FS_NODUMP_FL, 0));
    assert_eq!(
        e.fflags_text(),
        Some(&b"nodump,frobnicate"[..]),
        "text given by the caller is returned verbatim"
    );
    e.set_fflags(1, 0);
    assert_eq!(
        e.fflags_text().map(|t| t.to_vec()),
        Some(b"secdel".to_vec())
    );
    let (s, c, f) = fflags::wcstofflags(&w(" ,nosync, nocow ,\tnotail"));
    assert_eq!(
        (s, c, f),
        (
            fflags::FS_NOCOW_FL | fflags::FS_NOTAIL_FL,
            fflags::FS_SYNC_FL,
            None
        )
    );
}

#[test]
fn test_misc_setters() {
    let mut e = Entry::new();
    // Negative ids and sizes are clamped to zero.
    e.set_uid(-5);
    e.set_gid(-5);
    e.set_size(-5);
    assert_eq!((e.uid(), e.gid(), e.size()), (0, 0, 0));
    assert!(e.uid_is_set() && e.gid_is_set() && e.size_is_set());
    // Negative inode unsets the flag.
    e.set_ino(5);
    e.set_ino(-1);
    assert!(!e.ino_is_set());
    // set_mode sets both flags; set_perm only preserves the type.
    e.set_mode(AE_IFREG | 0o644);
    assert!(e.perm_is_set() && e.filetype_is_set());
    e.set_perm(0o7777_0000 | 0o600);
    assert_eq!(e.mode(), AE_IFREG | (0o7777_0000 & !AE_IFMT) | 0o600);
    // Encryption and digests.
    assert_eq!(e.is_encrypted(), 0);
    e.set_is_data_encrypted(true);
    assert!(e.is_data_encrypted() && !e.is_metadata_encrypted());
    assert_eq!(e.is_encrypted(), AE_ENCRYPTION_DATA);
    e.set_is_metadata_encrypted(true);
    assert_eq!(e.is_encrypted(), 3);
    assert_eq!(e.set_digest(ARCHIVE_ENTRY_DIGEST_SHA1, &[7u8; 20]), 0);
    assert_eq!(e.digest(ARCHIVE_ENTRY_DIGEST_SHA1), Some(&[7u8; 20][..]));
    assert_eq!(e.mset_digest(), AE_MSET_DIGEST_SHA1);
    assert_eq!(e.set_digest(99, &[0u8; 4]), -20);
    assert_eq!(e.digest(99), None);
    // The clone copies digest bytes but not the "was set" bits (C quirk).
    let c = e.clone();
    assert_eq!(c.digest(ARCHIVE_ENTRY_DIGEST_SHA1), Some(&[7u8; 20][..]));
    assert_eq!(c.mset_digest(), 0);
    assert!(c.is_data_encrypted() && c.is_metadata_encrypted());
    // mac metadata
    assert_eq!(e.mac_metadata(), None);
    e.copy_mac_metadata(Some(b"abc"));
    assert_eq!(e.mac_metadata(), Some(&b"abc"[..]));
    e.copy_mac_metadata(Some(b""));
    assert_eq!(e.mac_metadata(), None);
    // symlink type survives clone
    e.set_symlink_type(AE_SYMLINK_TYPE_DIRECTORY);
    assert_eq!(e.clone().symlink_type(), AE_SYMLINK_TYPE_DIRECTORY);
    // xattrs are cloned in reverse order (C quirk of archive_entry_clone).
    let mut e = Entry::new();
    e.xattr_add_entry(b"a", b"1");
    e.xattr_add_entry(b"b", b"2");
    e.xattr_reset();
    assert_eq!(e.xattr_next().map(|x| x.0.to_vec()), Some(b"b".to_vec()));
    let mut c = e.clone();
    c.xattr_reset();
    assert_eq!(c.xattr_next().map(|x| x.0.to_vec()), Some(b"a".to_vec()));
}

#[test]
fn test_random_entries_roundtrip() {
    let _g = utf8_guard();
    let mut rng = 4242u64;
    for iter in 0..300 {
        let mut e = Entry::new();
        let t = (lcg(&mut rng) % 1_000_000) as i64;
        let ns = (lcg(&mut rng) % 3_000_000_000) as i64 - 1_000_000_000;
        e.set_atime(t, ns);
        e.set_mtime(t + 1, ns / 2);
        e.set_ctime(t + 2, -ns);
        e.set_birthtime(t + 3, ns);
        let dev = lcg(&mut rng);
        e.set_dev(dev);
        e.set_rdev(lcg(&mut rng));
        e.set_ino((lcg(&mut rng) >> 1) as i64);
        e.set_nlink(lcg(&mut rng) as u32);
        e.set_size((lcg(&mut rng) >> 1) as i64);
        e.set_uid((lcg(&mut rng) % 100000) as i64);
        e.set_gid((lcg(&mut rng) % 100000) as i64);
        e.set_mode(
            [
                AE_IFREG, AE_IFDIR, AE_IFLNK, AE_IFCHR, AE_IFBLK, AE_IFIFO, AE_IFSOCK,
            ][(lcg(&mut rng) % 7) as usize]
                | (lcg(&mut rng) % 0o10000) as u32,
        );
        let name = format!("dir{}/f\u{e9}\u{4e2d}{}", iter, lcg(&mut rng));
        e.set_pathname_utf8(name.as_str());
        e.set_uname("owner");
        e.set_gname_utf8("grp\u{e9}");
        if iter % 3 == 0 {
            e.set_symlink("target");
        } else if iter % 3 == 1 {
            e.set_hardlink("hl");
        }
        let c = e.clone();
        assert_eq!(c.atime_nsec(), e.atime_nsec());
        assert!((0..1_000_000_000).contains(&e.atime_nsec()));
        assert!((0..1_000_000_000).contains(&e.ctime_nsec()));
        assert_eq!(c.to_stat(), e.to_stat());
        assert_eq!(c.pathname(), e.pathname());
        assert_eq!(c.pathname_w(), e.pathname_w());
        assert_eq!(c.gname_utf8(), e.gname_utf8());
        assert_eq!(c.symlink(), e.symlink());
        assert_eq!(c.hardlink(), e.hardlink());
        assert_eq!(c.mode(), e.mode());
        assert_eq!(c.dev(), dev);
        assert_eq!(e.pathname_utf8(), Some(name.as_bytes()));
        assert_eq!(
            e.pathname_w().unwrap(),
            name.chars()
                .map(|c| c as u32)
                .collect::<Vec<_>>()
                .as_slice()
        );
        let st = e.to_stat();
        let mut e2 = Entry::new();
        e2.copy_stat(&st);
        assert_eq!(e2.to_stat(), st);
    }
}
