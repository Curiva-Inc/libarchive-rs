//! `archive_write_disk`: restore archive entries to the file system (POSIX).
//!
//! C: libarchive/archive_write_disk_posix.c
//!
//! API shape: [`ArchiveWriteDisk`] has one method per `archive_write_disk_*` /
//! `archive_write_*` function (prefix dropped), and implements [`ArchiveObject`] and the
//! extract hook [`DiskWriter`].  Messages are `String`s, so a path that is not UTF-8 is shown
//! lossily inside an error message (DEVIATION); the file system calls always use the exact
//! bytes.
//!
//! DEVIATIONS (Linux only build, see docs/deviations.md):
//! * The macOS-only parts (HFS compression, AppleDouble merging, `copyfile` mac metadata,
//!   `fchflags`) are not ported: on Linux the C build does not compile them either
//!   (`set_mac_metadata`/`fixup_appledouble` are the no-op stubs).
//! * ACLs are restored through `crate::disk::acl` (POSIX.1e via the `system.posix_acl_*`
//!   extended attributes, what libacl does underneath).
#![allow(clippy::unnecessary_cast)] // DEVIATION: casts keep the code portable across libc targets.

use crate::archive_set_error;
use crate::disk::acl;
use crate::disk::sys;
use crate::disk::write_disk_lookup::{StandardLookup, WriteDiskLookup};
use crate::entry::acl::ArchiveAcl;
use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
};
use crate::error::*;
use crate::read::extract::DiskWriter;
use crate::string::ArchiveString;
use crate::util::*;
use crate::virtual_::ArchiveObject;

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;

// `fixup_entry.fixup` / `archive_write_disk.todo` bits.
const TODO_MODE_FORCE: i32 = 0x4000_0000;
const TODO_MODE_BASE: i32 = 0x2000_0000;
const TODO_SUID: i32 = 0x1000_0000;
const TODO_SUID_CHECK: i32 = 0x0800_0000;
const TODO_SGID: i32 = 0x0400_0000;
const TODO_SGID_CHECK: i32 = 0x0200_0000;
const TODO_APPLEDOUBLE: i32 = 0x0100_0000;
const TODO_MODE: i32 = TODO_MODE_BASE | TODO_SUID | TODO_SGID;
const TODO_TIMES: i32 = ARCHIVE_EXTRACT_TIME;
const TODO_OWNER: i32 = ARCHIVE_EXTRACT_OWNER;
const TODO_FFLAGS: i32 = ARCHIVE_EXTRACT_FFLAGS;
const TODO_ACLS: i32 = ARCHIVE_EXTRACT_ACL;
const TODO_XATTR: i32 = ARCHIVE_EXTRACT_XATTR;
const TODO_MAC_METADATA: i32 = ARCHIVE_EXTRACT_MAC_METADATA;
const TODO_HFS_COMPRESSION: i32 = ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED;

const DEFAULT_DIR_MODE: u32 = 0o777;
const MINIMUM_DIR_MODE: u32 = 0o700;
const MAXIMUM_DIR_MODE: u32 = 0o775;

const PATH_MAX: usize = 4096;

/// `FS_*_FL` flags that are restored late (after the file is complete) or cleared before an
/// overwrite.
const FS_IMMUTABLE_FL: i32 = 0x0000_0010;
const FS_APPEND_FL: i32 = 0x0000_0020;
const FS_JOURNAL_DATA_FL: i32 = 0x0000_4000;

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// `struct fixup_entry`.
struct FixupEntry {
    acl: ArchiveAcl,
    mode: u32,
    filetype: u32,
    atime: i64,
    birthtime: i64,
    mtime: i64,
    ctime: i64,
    atime_nanos: i64,
    birthtime_nanos: i64,
    mtime_nanos: i64,
    ctime_nanos: i64,
    fflags_set: u64,
    mac_metadata: Option<Vec<u8>>,
    fixup: i32,
    name: Vec<u8>,
}

/// `struct archive_write_disk`.
pub struct ArchiveWriteDisk {
    pub archive: Archive,
    pub(crate) user_umask: u32,
    /// `fixup_list`: oldest first (the C list has the newest at its head).
    fixups: Vec<FixupEntry>,
    current_fixup: Option<usize>,
    user_uid: i64,
    skip_file: Option<(i64, i64)>,
    start_time: i64,
    lookup_gid: Option<Box<dyn WriteDiskLookup>>,
    lookup_uid: Option<Box<dyn WriteDiskLookup>>,
    st: libc::stat,
    pst: bool,
    entry: Option<Entry>,
    /// `a->name` is `name_buf[name_off..]`.
    name_buf: Vec<u8>,
    name_off: usize,
    tmpname: Option<Vec<u8>>,
    todo: i32,
    deferred: i32,
    flags: i32,
    fd: i32,
    offset: i64,
    fd_offset: i64,
    total_bytes_written: i64,
    filesize: i64,
    restore_pwd: i32,
    mode: u32,
    uid: i64,
    gid: i64,
}

impl Default for ArchiveWriteDisk {
    fn default() -> Self {
        ArchiveWriteDisk::new()
    }
}

// C: libarchive/archive_write_disk_posix.c:1417 (archive_write_disk_new)
impl ArchiveWriteDisk {
    /// `archive_write_disk_new`.
    pub fn new() -> ArchiveWriteDisk {
        let mut a = Archive::new(ARCHIVE_WRITE_DISK_MAGIC);
        a.state = ARCHIVE_STATE_HEADER;
        ArchiveWriteDisk {
            archive: a,
            user_umask: sys::get_umask(),
            fixups: Vec::new(),
            current_fixup: None,
            user_uid: sys::geteuid(),
            skip_file: None,
            start_time: sys::time_now(),
            lookup_gid: None,
            lookup_uid: None,
            st: sys::zeroed_stat(),
            pst: false,
            entry: None,
            name_buf: Vec::new(),
            name_off: 0,
            tmpname: None,
            todo: 0,
            deferred: 0,
            flags: 0,
            fd: -1,
            offset: 0,
            fd_offset: 0,
            total_bytes_written: 0,
            filesize: 0,
            restore_pwd: -1,
            mode: 0,
            uid: 0,
            gid: 0,
        }
    }

    fn name(&self) -> &[u8] {
        &self.name_buf[self.name_off..]
    }

    /// `archive_write_disk_set_options`.
    // C: libarchive/archive_write_disk_posix.c:352
    pub fn set_options(&mut self, flags: i32) -> Status {
        self.flags = flags;
        Status::Ok
    }

    /// `archive_write_disk_set_skip_file`.
    // C: libarchive/archive_write_disk_posix.c:690
    pub fn set_skip_file(&mut self, d: i64, i: i64) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_disk_set_skip_file"
        );
        self.skip_file = Some((d, i));
        Status::Ok
    }

    /// `archive_write_disk_set_group_lookup`; `None` clears (runs the cleanup of) the old one.
    // C: libarchive/archive_write_disk_posix.c:1362
    pub fn set_group_lookup(&mut self, l: Option<Box<dyn WriteDiskLookup>>) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_disk_set_group_lookup"
        );
        self.lookup_gid = l;
        Status::Ok
    }

    /// `archive_write_disk_set_user_lookup`.
    // C: libarchive/archive_write_disk_posix.c:1378
    pub fn set_user_lookup(&mut self, l: Option<Box<dyn WriteDiskLookup>>) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_disk_set_user_lookup"
        );
        self.lookup_uid = l;
        Status::Ok
    }

    /// `archive_write_disk_set_standard_lookup`.
    // C: libarchive/archive_write_disk_set_standard_lookup.c:77
    pub fn set_standard_lookup(&mut self) -> Status {
        self.set_group_lookup(Some(Box::new(StandardLookup::new_group())));
        self.set_user_lookup(Some(Box::new(StandardLookup::new_user())));
        Status::Ok
    }

    /// `archive_write_disk_gid`.
    // C: libarchive/archive_write_disk_posix.c:1394
    pub fn gid(&mut self, name: Option<&[u8]>, id: i64) -> i64 {
        if archive_check_magic_i(&mut self.archive, "archive_write_disk_gid") {
            return ARCHIVE_FATAL as i64;
        }
        match self.lookup_gid.as_mut() {
            Some(l) => l.lookup(name, id),
            None => id,
        }
    }

    /// `archive_write_disk_uid`.
    // C: libarchive/archive_write_disk_posix.c:1404
    pub fn uid(&mut self, name: Option<&[u8]>, id: i64) -> i64 {
        if archive_check_magic_i(&mut self.archive, "archive_write_disk_uid") {
            return ARCHIVE_FATAL as i64;
        }
        match self.lookup_uid.as_mut() {
            Some(l) => l.lookup(name, id),
            None => id,
        }
    }

    // ---- stat helpers -------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:292
    fn lazy_stat(&mut self) -> Status {
        if self.pst {
            return Status::Ok;
        }
        if self.fd >= 0 {
            if let Ok(st) = sys::fstat(self.fd) {
                self.st = st;
                self.pst = true;
                return Status::Ok;
            }
        }
        match sys::lstat(self.name()) {
            Ok(st) => {
                self.st = st;
                self.pst = true;
                Status::Ok
            }
            Err(e) => {
                self.archive.set_error(e, "Couldn't stat file");
                Status::Warn
            }
        }
    }

    // C: libarchive/archive_write_disk_posix.c:221
    fn la_mktemp(&mut self) -> i32 {
        let mut tmp = ArchiveString::new();
        tmp.strcpy(self.name());
        tmp.dirname();
        tmp.strcat(b"/tar.XXXXXXXX");
        let (fd, path) = match sys::mkstemp(tmp.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                sys::set_errno(e);
                return -1;
            }
        };
        self.tmpname = Some(path);
        let mode = self.mode & 0o777 & !self.user_umask;
        if sys::fchmod(fd, mode) == -1 {
            let oerrno = sys::errno();
            sys::close(fd);
            sys::set_errno(oerrno);
            return -1;
        }
        fd
    }

    // ---- header -------------------------------------------------------------------------

    /// `archive_write_header` on a disk archive.
    // C: libarchive/archive_write_disk_posix.c:379 (_archive_write_disk_header)
    pub fn write_header(&mut self, entry: &mut Entry) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_write_disk_header"
        );
        self.archive.clear_error();
        if self.archive.state & ARCHIVE_STATE_DATA != 0 {
            let r = self.finish_entry();
            if r == Status::Fatal {
                return r;
            }
        }

        // Set up for this particular entry.
        self.pst = false;
        self.current_fixup = None;
        self.deferred = 0;
        self.entry = Some(entry.clone());
        self.fd = -1;
        self.fd_offset = 0;
        self.offset = 0;
        self.restore_pwd = -1;
        self.uid = self.user_uid;
        let (emode, esize_set, esize, epath) = {
            let e = self.entry.as_ref().unwrap();
            (
                e.mode(),
                e.size_is_set(),
                e.size(),
                e.pathname().map(|p| cstr(p).to_vec()),
            )
        };
        self.mode = emode;
        self.filesize = if esize_set { esize } else { -1 };

        self.name_buf = epath.unwrap_or_default();
        self.name_off = 0;
        self.archive.clear_error();

        // Ensure a valid, cleaned-up pathname.
        let ret = self.cleanup_pathname();
        if ret != Status::Ok {
            return ret;
        }

        // Skip a hardlink to the file itself.
        let linkname = self
            .entry
            .as_ref()
            .unwrap()
            .hardlink()
            .map(|l| cstr(l).to_vec());
        if let Some(l) = linkname {
            if self.name() == l.as_slice() {
                let n = lossy(self.name());
                archive_set_error!(
                    self.archive,
                    ARCHIVE_ERRNO_MISC,
                    "Skipping hardlink pointing to itself: {}",
                    n
                );
                return Status::Warn;
            }
        }

        // Query the umask so we get predictable mode settings.
        self.user_umask = sys::get_umask();

        // Always create the file with the mode base, then fix up later.
        self.todo = TODO_MODE_BASE;
        if self.flags & ARCHIVE_EXTRACT_PERM != 0 {
            self.todo |= TODO_MODE_FORCE; // Be pushy about permissions.
                                          // If someone asks for ownership/permissions, make sure SUID/SGID bits are checked.
            if self.mode & S_ISGID != 0 {
                self.todo |= TODO_SGID | TODO_SGID_CHECK;
            }
            if self.mode & S_ISUID != 0 {
                self.todo |= TODO_SUID | TODO_SUID_CHECK;
            }
        } else {
            // Not asked for permissions: no setuid/setgid/sticky, honour the umask.
            self.mode &= !S_ISUID;
            self.mode &= !S_ISGID;
            self.mode &= !S_ISVTX;
            self.mode &= !self.user_umask;
        }
        if self.flags & ARCHIVE_EXTRACT_OWNER != 0 {
            self.todo |= TODO_OWNER;
        }
        if self.flags & ARCHIVE_EXTRACT_TIME != 0 {
            self.todo |= TODO_TIMES;
        }
        let is_dir = self.entry.as_ref().unwrap().filetype() == AE_IFDIR;
        if self.flags & ARCHIVE_EXTRACT_ACL != 0 {
            if is_dir {
                self.deferred |= TODO_ACLS;
            } else {
                self.todo |= TODO_ACLS;
            }
        }
        if self.flags & ARCHIVE_EXTRACT_MAC_METADATA != 0 {
            if is_dir {
                self.deferred |= TODO_MAC_METADATA;
            } else {
                self.todo |= TODO_MAC_METADATA;
            }
        }
        if self.flags & ARCHIVE_EXTRACT_XATTR != 0 {
            self.todo |= TODO_XATTR;
        }
        if self.flags & ARCHIVE_EXTRACT_FFLAGS != 0 {
            self.todo |= TODO_FFLAGS;
        }
        if self.flags & ARCHIVE_EXTRACT_SECURE_SYMLINKS != 0 {
            let ret = self.check_symlinks();
            if ret != Status::Ok {
                return ret;
            }
        }
        self.edit_deep_directories();

        let mut ret = self.restore_entry();

        // Change back to the initial working directory.
        if self.restore_pwd >= 0 {
            let r = sys::fchdir(self.restore_pwd);
            if r != 0 {
                let e = sys::errno();
                self.archive.set_error(e, "chdir() failure");
                ret = Status::Fatal;
            }
            sys::close(self.restore_pwd);
            self.restore_pwd = -1;
        }

        // If we're not root, we won't be able to set the mode/times of directories now: defer.
        // Create any fixup entries that restore_entry() asked for.
        let epathname = entry.pathname().map(|p| p.to_vec()).unwrap_or_default();
        if self.deferred & TODO_MODE != 0 {
            let idx = self.current_fixup_for(&epathname);
            let fe = &mut self.fixups[idx];
            fe.filetype = entry.filetype();
            fe.fixup |= TODO_MODE_BASE;
            fe.mode = self.mode;
        }
        if self.deferred & TODO_TIMES != 0 && (entry.mtime_is_set() || entry.atime_is_set()) {
            let idx = self.current_fixup_for(&epathname);
            let start_time = self.start_time;
            let mode = self.mode;
            let fe = &mut self.fixups[idx];
            fe.filetype = entry.filetype();
            fe.mode = mode;
            fe.fixup |= TODO_TIMES;
            if entry.atime_is_set() {
                fe.atime = entry.atime();
                fe.atime_nanos = entry.atime_nsec();
            } else {
                // If the time isn't set, it becomes the start time.
                fe.atime = start_time;
                fe.atime_nanos = 0;
            }
            if entry.mtime_is_set() {
                fe.mtime = entry.mtime();
                fe.mtime_nanos = entry.mtime_nsec();
            } else {
                fe.mtime = start_time;
                fe.mtime_nanos = 0;
            }
            if entry.birthtime_is_set() {
                fe.birthtime = entry.birthtime();
                fe.birthtime_nanos = entry.birthtime_nsec();
            } else {
                // If nothing else, birthtime is the same as mtime.
                fe.birthtime = fe.mtime;
                fe.birthtime_nanos = fe.mtime_nanos;
            }
        }
        if self.deferred & TODO_ACLS != 0 {
            let idx = self.current_fixup_for(&epathname);
            let fe = &mut self.fixups[idx];
            fe.filetype = entry.filetype();
            fe.fixup |= TODO_ACLS;
            fe.acl.copy_from(entry.acl());
        }
        if self.deferred & TODO_MAC_METADATA != 0 {
            let md = self
                .entry
                .as_ref()
                .unwrap()
                .mac_metadata()
                .map(|m| m.to_vec());
            if let Some(md) = md {
                if !md.is_empty() {
                    let idx = self.current_fixup_for(&epathname);
                    let fe = &mut self.fixups[idx];
                    fe.filetype = entry.filetype();
                    fe.mac_metadata = Some(md);
                    fe.fixup |= TODO_MAC_METADATA;
                }
            }
        }
        if self.deferred & TODO_FFLAGS != 0 {
            let idx = self.current_fixup_for(&epathname);
            let fe = &mut self.fixups[idx];
            fe.filetype = entry.filetype();
            fe.fixup |= TODO_FFLAGS;
            // The fflags themselves are restored by set_fflags_platform().
        }

        // We've created the object and are ready to pour data into it.
        if ret >= Status::Warn {
            self.archive.state = ARCHIVE_STATE_DATA;
        }
        // If it's not open, tell our client not to try writing.  In particular, dirs, links,
        // etc, don't get written to.
        if self.fd < 0 {
            entry.set_size(0);
            self.filesize = 0;
        }
        ret
    }

    // ---- data ---------------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:703 (write_data_block)
    fn write_data_block_impl(&mut self, mut buff: &[u8]) -> isize {
        let mut size = buff.len() as u64;
        let mut start_size = size;
        let mut block_size: i64 = 0;

        if size == 0 {
            return ARCHIVE_OK as isize;
        }
        if self.filesize == 0 || self.fd < 0 {
            self.archive
                .set_error(0, "Attempt to write to an empty file");
            return ARCHIVE_WARN as isize;
        }
        if self.flags & ARCHIVE_EXTRACT_SPARSE != 0 {
            let r = self.lazy_stat();
            if r != Status::Ok {
                return r.code() as isize;
            }
            block_size = self.st.st_blksize as i64;
        }

        // If the offset is past the maximum filesize, truncate.
        if self.filesize >= 0 && (self.offset as u64).wrapping_add(size) as i64 > self.filesize {
            // DEVIATION: a negative remainder (offset beyond the file size) wraps to a huge
            // `size_t` in C and over-reads; clamp it to zero here.
            size = (self.filesize - self.offset).max(0) as u64;
            start_size = size;
            buff = &buff[..(size as usize).min(buff.len())];
        }

        while size > 0 {
            let bytes_to_write: usize = if block_size == 0 {
                size as usize
            } else {
                // We're sparsifying the file: skip a run of zeros.
                let n = buff.iter().take_while(|&&b| b == 0).count();
                self.offset += n as i64;
                size -= n as u64;
                buff = &buff[n..];
                if size == 0 {
                    break;
                }
                // Calculate the next block boundary after offset.
                let block_end = (self.offset / block_size + 1) * block_size;
                // If the adjusted write would cross block boundary, truncate it to the block boundary.
                let mut btw = size as i64;
                if self.offset + btw > block_end {
                    btw = block_end - self.offset;
                }
                btw as usize
            };
            // Seek if necessary to the specified offset.
            if self.offset != self.fd_offset {
                if sys::lseek(self.fd, self.offset, libc::SEEK_SET) < 0 {
                    let e = sys::errno();
                    self.archive.set_error(e, "Seek failed");
                    return ARCHIVE_FATAL as isize;
                }
                self.fd_offset = self.offset;
            }
            let bytes_written = sys::write(self.fd, &buff[..bytes_to_write]);
            if bytes_written < 0 {
                let e = sys::errno();
                self.archive.set_error(e, "Write failed");
                return ARCHIVE_WARN as isize;
            }
            buff = &buff[bytes_written as usize..];
            size -= bytes_written as u64;
            self.total_bytes_written += bytes_written as i64;
            self.offset += bytes_written as i64;
            self.fd_offset = self.offset;
        }
        (start_size - size) as isize
    }

    /// `archive_write_data_block` on a disk archive.
    // C: libarchive/archive_write_disk_posix.c:1180
    pub fn write_data_block(&mut self, buff: &[u8], offset: i64) -> isize {
        check_magic_or!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_write_data_block",
            ARCHIVE_FATAL as isize
        );
        self.offset = offset;
        let r = if self.todo & TODO_HFS_COMPRESSION != 0 {
            // HFS compression is Apple-only and never requested on Linux.
            ARCHIVE_OK as isize
        } else {
            self.write_data_block_impl(buff)
        };
        if r < ARCHIVE_OK as isize {
            return r;
        }
        if (r as usize) < buff.len() {
            let fs = self.filesize;
            archive_set_error!(
                self.archive,
                0,
                "Too much data: Truncating file at {} bytes",
                fs as u64
            );
            return ARCHIVE_WARN as isize;
        }
        // ARCHIVE_VERSION_NUMBER < 3999000: the C returns ARCHIVE_OK, not the size.
        ARCHIVE_OK as isize
    }

    /// `archive_write_data` on a disk archive.
    // C: libarchive/archive_write_disk_posix.c:1207
    pub fn write_data(&mut self, buff: &[u8]) -> isize {
        check_magic_or!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_write_data",
            ARCHIVE_FATAL as isize
        );
        self.write_data_block_impl(buff)
    }

    fn close_file_descriptor(&mut self) {
        if self.fd >= 0 {
            sys::close(self.fd);
            self.fd = -1;
        }
    }

    /// `archive_write_finish_entry` on a disk archive.
    // C: libarchive/archive_write_disk_posix.c:1217 (_archive_write_disk_finish_entry)
    pub fn finish_entry(&mut self) -> Status {
        let mut ret = Status::Ok;
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_write_finish_entry"
        );
        if self.archive.state & ARCHIVE_STATE_HEADER != 0 {
            return Status::Ok;
        }
        self.archive.clear_error();
        if self.fd < 0 {
            // Do nothing if closed.
        } else if self.filesize < 0 {
            // Unknown final size: nothing to do.
        } else if self.fd_offset == self.filesize {
            // We've already written the whole file.
        } else {
            // Last write ended at the end of the file: not sparse.  Truncate or extend the file
            // to the correct size.
            if sys::ftruncate(self.fd, self.filesize) == -1 && self.filesize == 0 {
                let e = sys::errno();
                self.archive.set_error(e, "File size could not be restored");
                self.close_file_descriptor();
                return Status::Failed;
            }
            // Not all platforms implement the XSI option to extend files this way, so
            // consider it a non-fatal error if ftruncate fails.  If we still need to extend
            // it, write a NUL byte at the end.
            self.pst = false;
            ret = self.lazy_stat();
            if ret != Status::Ok {
                self.close_file_descriptor();
                return ret;
            }
            if (self.st.st_size as i64) < self.filesize {
                if sys::lseek(self.fd, self.filesize - 1, libc::SEEK_SET) < 0 {
                    let e = sys::errno();
                    self.archive.set_error(e, "Seek failed");
                    self.close_file_descriptor();
                    return Status::Fatal;
                }
                if sys::write(self.fd, &[0u8]) < 0 {
                    let e = sys::errno();
                    self.archive.set_error(e, "Write to restore size failed");
                    self.close_file_descriptor();
                    return Status::Fatal;
                }
                self.pst = false;
            }
        }

        // Restore metadata.
        let mut skip_metadata = false;
        if self.todo & TODO_APPLEDOUBLE != 0 {
            // fixup_appledouble is the no-op stub on Linux.
            let r2 = Status::Ok;
            if r2 == Status::Eof {
                skip_metadata = true;
            } else if r2 < ret {
                ret = r2;
            }
        }
        if !skip_metadata {
            // If we aren't root, we try to set the owner, the xattrs later in this function
            // (before the mode) so that they are not lost to restrictive modes.
            if self.todo & (TODO_OWNER | TODO_SUID | TODO_SGID) != 0 {
                let (un, ui) = {
                    let e = self.entry.as_ref().unwrap();
                    (e.uname().map(|u| u.to_vec()), e.uid())
                };
                self.uid = self.uid(un.as_deref(), ui);
            }
            if self.todo & (TODO_OWNER | TODO_SGID | TODO_SUID) != 0 {
                let (gn, gi) = {
                    let e = self.entry.as_ref().unwrap();
                    (e.gname().map(|u| u.to_vec()), e.gid())
                };
                self.gid = self.gid(gn.as_deref(), gi);
            }
            // Restore ownership before set_mode, so that SUID/SGID can be checked.
            if self.todo & TODO_OWNER != 0 {
                let r2 = self.set_ownership();
                if r2 < ret {
                    ret = r2;
                }
            }
            // set_mode must precede ACLs/xattrs for non-root so the file is still writable;
            // see C comments.
            if self.user_uid != 0 && self.todo & TODO_XATTR != 0 {
                let r2 = self.set_xattrs();
                if r2 < ret {
                    ret = r2;
                }
            }
            if self.todo & TODO_MODE != 0 {
                let m = self.mode as i32;
                let r2 = self.set_mode(m);
                if r2 < ret {
                    ret = r2;
                }
            }
            if self.user_uid == 0 && self.todo & TODO_XATTR != 0 {
                let r2 = self.set_xattrs();
                if r2 < ret {
                    ret = r2;
                }
            }
            // Set file flags after the mode: the file may become immutable.
            if self.todo & TODO_FFLAGS != 0 {
                let r2 = self.set_fflags();
                if r2 < ret {
                    ret = r2;
                }
            }
            // Time must follow most other metadata; otherwise atime will get changed.
            if self.todo & TODO_TIMES != 0 {
                let r2 = self.set_times_from_entry();
                if r2 < ret {
                    ret = r2;
                }
            }
            // Mac extended metadata is a no-op on Linux (set_mac_metadata stub).
            if self.todo & TODO_MAC_METADATA != 0 {
                // set_mac_metadata(): returns ARCHIVE_OK.
            }
            // If there's an fd, we can set the ACL via it.
            if self.todo & TODO_ACLS != 0 {
                let (name, acl, mode) = {
                    let e = self.entry.as_ref().unwrap();
                    (
                        e.pathname().map(|p| p.to_vec()).unwrap_or_default(),
                        e.acl().clone(),
                        e.mode(),
                    )
                };
                let fd = self.fd;
                let r2 = acl::set_acls(self, fd, &name, &acl, mode);
                if r2 < ret {
                    ret = r2;
                }
            }
        }

        // finish_metadata:
        // If we opened the file earlier in this run, close it now.
        if self.fd >= 0 {
            sys::close(self.fd);
            self.fd = -1;
            if let Some(tmp) = self.tmpname.take() {
                if sys::rename(&tmp, self.name()) == -1 {
                    let e = sys::errno();
                    self.archive.set_error(e, "Failed to rename temporary file");
                    ret = Status::Failed;
                    sys::unlink(&tmp);
                }
            }
        }
        self.entry = None;
        self.archive.state = ARCHIVE_STATE_HEADER;
        ret
    }

    // ---- restore ------------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:1438 (edit_deep_directories)
    fn edit_deep_directories(&mut self) {
        let mut tail = self.name_off;
        if self.name().len() < PATH_MAX {
            return;
        }
        // Try to record our starting dir.
        self.restore_pwd = sys::open(b".", libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_PATH, 0);
        if self.restore_pwd < 0 {
            return;
        }
        // As long as the path is too long...
        while self.name_buf.len() - tail >= PATH_MAX {
            // Locate a dir prefix shorter than PATH_MAX.
            tail += PATH_MAX - 8;
            while tail > self.name_off && self.name_buf[tail] != b'/' {
                tail -= 1;
            }
            // Create the intermediate dir and chdir to it.
            if tail <= self.name_off {
                return;
            }
            let prefix = self.name_buf[self.name_off..tail].to_vec();
            let mut ret = self.create_dir(&prefix);
            if ret == Status::Ok && sys::chdir(&prefix) != 0 {
                ret = Status::Failed;
            }
            if ret != Status::Ok {
                return;
            }
            tail += 1;
            self.name_off = tail;
        }
    }

    // C: libarchive/archive_write_disk_posix.c:1470 (restore_entry)
    fn restore_entry(&mut self) -> Status {
        let ret = Status::Ok;
        let mut en: i32;

        if self.flags & ARCHIVE_EXTRACT_UNLINK != 0 && !sys::s_isdir(self.mode) {
            // If unlink is requested, don't bother with the create_filesystem_object().
            if self.flags & ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS != 0 {
                let _ = self.clear_nochange_fflags();
            }
            if sys::unlink(self.name()) == 0 {
                // We removed it, reset cached stat.
                self.pst = false;
            } else if sys::errno() == libc::ENOENT {
                // File didn't exist, that's just as good.
            } else if sys::rmdir(self.name()) == 0 {
                // It was a dir, but now it's gone.
                self.pst = false;
            } else {
                // We tried, but couldn't get rid of it.
                let e = sys::errno();
                self.archive.set_error(e, "Could not unlink");
                return Status::Failed;
            }
        }

        // Try creating it first; if this fails, we'll try to recover.
        en = self.create_filesystem_object();

        if (en == libc::ENOTDIR || en == libc::ENOENT)
            && self.flags & ARCHIVE_EXTRACT_NO_AUTODIR == 0
        {
            // If the parent dir doesn't exist, try creating it.
            let n = self.name().to_vec();
            self.create_parent_dir(&n);
            // Now try to create the object again.
            en = self.create_filesystem_object();
        }

        let hl = self.entry.as_ref().unwrap().hardlink().map(|h| h.to_vec());
        if let (libc::ENOENT, Some(hl)) = (en, hl.as_ref()) {
            let h = lossy(hl);
            archive_set_error!(self.archive, en, "Hard-link target '{}' does not exist.", h);
            return Status::Failed;
        }

        if (en == libc::EISDIR || en == libc::EEXIST)
            && self.flags & ARCHIVE_EXTRACT_NO_OVERWRITE != 0
        {
            // If we're not allowed to overwrite, we're done.
            if sys::s_isdir(self.mode) {
                // If the new object is a dir, the old one is: don't change its metadata.
                self.todo = 0;
            }
            self.entry.as_mut().unwrap().unset_size();
            return Status::Ok;
        }

        // Some platforms return EISDIR if you call open() on a directory.
        if en == libc::EISDIR {
            // A dir is in the way of a non-dir, rmdir it.
            if sys::rmdir(self.name()) != 0 {
                let e = sys::errno();
                self.archive
                    .set_error(e, "Can't remove already-existing dir");
                return Status::Failed;
            }
            self.pst = false;
            // Try again.
            en = self.create_filesystem_object();
        } else if en == libc::EEXIST {
            // We know something is in the way, but we don't know what.
            let mut r = 0;
            if sys::s_isdir(self.mode) {
                match sys::stat(self.name()) {
                    Ok(st) => {
                        self.st = st;
                        r = 0;
                    }
                    Err(_) => r = -1,
                }
            }
            if r != 0 || !sys::s_isdir(self.mode) {
                match sys::lstat(self.name()) {
                    Ok(st) => {
                        self.st = st;
                        r = 0;
                    }
                    Err(_) => r = -1,
                }
            }
            if r != 0 {
                let e = sys::errno();
                self.archive.set_error(e, "Can't stat existing object");
                return Status::Failed;
            }

            // If we're not overwriting older objects, and the existing one is a non-directory
            // that is not older, we're done.
            if self.flags & ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER != 0
                && !sys::s_isdir(self.st.st_mode as u32)
                && !older(&self.st, self.entry.as_ref().unwrap())
            {
                self.entry.as_mut().unwrap().unset_size();
                return Status::Ok;
            }

            // If the file is the archive we're reading, do not overwrite it.
            if let Some((sd, si)) = self.skip_file {
                if self.st.st_dev as u64 == sd as u64 && self.st.st_ino as u64 == si as u64 {
                    self.archive.set_error(0, "Refusing to overwrite archive");
                    return Status::Failed;
                }
            }

            if !sys::s_isdir(self.st.st_mode as u32) {
                // A non-dir is in the way, unlink it.
                if self.flags & ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS != 0 {
                    let _ = self.clear_nochange_fflags();
                }
                if self.flags & ARCHIVE_EXTRACT_SAFE_WRITES != 0 && sys::s_isreg(self.mode) {
                    self.fd = self.la_mktemp();
                    if self.fd == -1 {
                        let e = sys::errno();
                        self.archive.set_error(e, "Can't create temporary file");
                        return Status::Failed;
                    }
                    self.pst = false;
                    en = 0;
                } else {
                    if sys::unlink(self.name()) != 0 {
                        let e = sys::errno();
                        self.archive
                            .set_error(e, "Can't unlink already-existing object");
                        return Status::Failed;
                    }
                    self.pst = false;
                    // Try again.
                    en = self.create_filesystem_object();
                }
            } else if !sys::s_isdir(self.mode) {
                // A dir is in the way of a non-dir, rmdir it.
                if self.flags & ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS != 0 {
                    let _ = self.clear_nochange_fflags();
                }
                if sys::rmdir(self.name()) != 0 {
                    let e = sys::errno();
                    self.archive
                        .set_error(e, "Can't replace existing directory with non-directory");
                    return Status::Failed;
                }
                // Try again.
                en = self.create_filesystem_object();
            } else {
                // There's an existing dir; remember to set mode/perms if forced.
                if self.mode != self.st.st_mode as u32 && self.todo & TODO_MODE_FORCE != 0 {
                    self.deferred |= self.todo & TODO_MODE;
                }
                // Ownership doesn't need deferring: already exists.
                en = 0;
            }
        }

        if en != 0 {
            // If we still can't create the entry, report the error.
            if self.archive.error.message.is_none() {
                let n = lossy(self.name());
                archive_set_error!(self.archive, en, "Can't create '{}'", n);
            }
            return Status::Failed;
        }

        // Since we've created the object, any stat data is now invalid.
        self.pst = false;
        ret
    }

    // C: libarchive/archive_write_disk_posix.c:1592 (create_filesystem_object)
    fn create_filesystem_object(&mut self) -> i32 {
        // Create the entry; returns 0 or an errno.
        let (hardlink, symlink, rdev) = {
            let e = self.entry.as_ref().unwrap();
            (
                e.hardlink().map(|h| cstr(h).to_vec()),
                e.symlink().map(|h| cstr(h).to_vec()),
                e.rdev(),
            )
        };

        if let Some(linkname) = hardlink {
            // Hard link: the target must be cleaned and checked as a path of its own.
            let mut linkname_copy = linkname.clone();
            if let Err((eno, es)) = cleanup_pathname_fsobj(&mut linkname_copy, self.flags) {
                self.archive.set_error(eno, es);
                return libc::EPERM;
            }
            let (r, eno, es) = check_symlinks_fsobj(&linkname_copy, self.flags, true);
            if r != Status::Ok {
                self.archive.set_error(eno, es);
                return libc::EPERM;
            }
            // Set linkname to the (unclean) original: the check is for safety only.
            if self.flags & ARCHIVE_EXTRACT_SAFE_WRITES != 0 {
                sys::unlink(self.name());
            }
            let mut r = if sys::linkat(&linkname, self.name(), 0) != 0 {
                sys::errno()
            } else {
                0
            };
            // New cpio and pax formats allow hardlink entries to carry data: restore it.
            if r == 0 && self.filesize <= 0 {
                // Nothing to do; the metadata of the existing file stays.
                self.todo = 0;
                self.deferred = 0;
            } else if r == 0 && self.filesize > 0 {
                match sys::lstat(self.name()) {
                    Err(e) => r = e,
                    Ok(st) => {
                        self.st = st;
                        if (st.st_mode as u32 & AE_IFMT) == AE_IFREG {
                            self.fd = sys::open(
                                self.name(),
                                libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                                0,
                            );
                            if self.fd < 0 {
                                r = sys::errno();
                            }
                        }
                    }
                }
            }
            return r;
        }
        if let Some(linkname) = symlink {
            if self.flags & ARCHIVE_EXTRACT_SAFE_WRITES != 0 {
                sys::unlink(self.name());
            }
            return if sys::symlink(&linkname, self.name()) != 0 {
                sys::errno()
            } else {
                0
            };
        }

        // The mode of the file to create: only the permission bits, minus the umask.
        let final_mode = self.mode & 0o7777;
        let mut mode = final_mode & 0o777 & !self.user_umask;

        // Always create writable such that [f]setxattr() works if we're not root.
        if self.user_uid != 0 && self.todo & (TODO_HFS_COMPRESSION | TODO_XATTR) != 0 {
            mode |= 0o200;
        }

        let r: i32;
        match self.mode & AE_IFMT {
            AE_IFCHR => {
                r = sys::mknod(self.name(), mode | libc::S_IFCHR as u32, rdev);
            }
            AE_IFBLK => {
                r = sys::mknod(self.name(), mode | libc::S_IFBLK as u32, rdev);
            }
            AE_IFDIR => {
                mode = (mode | MINIMUM_DIR_MODE) & MAXIMUM_DIR_MODE;
                r = sys::mkdir(self.name(), mode);
                if r == 0 {
                    // Defer setting dir times/modes until the end of the extraction.
                    self.deferred |= self.todo & TODO_TIMES;
                    self.todo &= !TODO_TIMES;
                    // Never use an immediate chmod().
                    if mode != final_mode || self.flags & ARCHIVE_EXTRACT_PERM != 0 {
                        self.deferred |= self.todo & TODO_MODE;
                    }
                    self.todo &= !TODO_MODE;
                }
            }
            AE_IFIFO => {
                r = sys::mkfifo(self.name(), mode);
            }
            _ => {
                // AE_IFREG and everything else (`default:` falls into the regular-file case).
                self.tmpname = None;
                self.fd = sys::open(
                    self.name(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                    mode,
                );
                r = (self.fd < 0) as i32;
            }
        }

        // All the system calls above set errno on failure.
        if r != 0 {
            return sys::errno();
        }

        // If we managed to set the final mode, we've avoided a chmod().
        if mode == final_mode {
            self.todo &= !TODO_MODE;
        }
        0
    }

    // ---- close / free -------------------------------------------------------------------

    /// `archive_write_close` on a disk archive: apply the deferred directory fixups.
    // C: libarchive/archive_write_disk_posix.c:1729 (_archive_write_disk_close)
    pub fn close(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_write_disk_close"
        );
        let ret = self.finish_entry();

        // Sort dir list so directories are fixed up in reverse (deepest-first) order.
        let list: Vec<FixupEntry> = self.fixups.drain(..).rev().collect();
        self.current_fixup = None;
        let sorted = sort_dir_list(list);
        for mut p in sorted {
            self.pst = false;
            // Strip trailing slashes.
            let mut end = p.name.len();
            while end > 0 && p.name[end - 1] == b'/' {
                end -= 1;
            }
            p.name.truncate(end);
            let mut fd = -1;
            'fix: {
                if p.fixup == 0 {
                    break 'fix;
                }
                // We must use open() and fstat() to check the type: the object may have been
                // replaced since the entry was written.
                let mut openflags = libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_CLOEXEC;
                if p.filetype == AE_IFDIR {
                    openflags |= libc::O_DIRECTORY;
                }
                fd = sys::open(&p.name, openflags, 0);
                if fd == -1 || p.filetype != AE_IFDIR {
                    if fd > 0
                        && match sys::fstat(fd) {
                            Err(_) => true,
                            Ok(st) => !la_verify_filetype(st.st_mode as u32, p.filetype),
                        }
                    {
                        break 'fix;
                    } else {
                        match sys::lstat(&p.name) {
                            Err(_) => break 'fix,
                            Ok(st) => {
                                if !la_verify_filetype(st.st_mode as u32, p.filetype) {
                                    break 'fix;
                                }
                            }
                        }
                    }
                }
                if p.fixup & TODO_TIMES != 0 {
                    self.set_times(
                        fd,
                        p.mode as i32,
                        &p.name,
                        p.atime,
                        p.atime_nanos,
                        p.birthtime,
                        p.birthtime_nanos,
                        p.mtime,
                        p.mtime_nanos,
                        p.ctime,
                        p.ctime_nanos,
                    );
                }
                if p.fixup & TODO_MODE_BASE != 0 {
                    if fd >= 0 {
                        sys::fchmod(fd, p.mode & 0o7777);
                    } else {
                        sys::lchmod(&p.name, p.mode & 0o7777);
                    }
                }
                if p.fixup & TODO_ACLS != 0 {
                    acl::set_acls(self, fd, &p.name, &p.acl, p.mode);
                }
                if p.fixup & TODO_FFLAGS != 0 {
                    self.set_fflags_platform(fd, &p.name, p.mode, p.fflags_set, 0);
                }
                if p.fixup & TODO_MAC_METADATA != 0 {
                    // set_mac_metadata(): no-op stub on Linux.
                }
            }
            if fd >= 0 {
                sys::close(fd);
            }
        }
        ret
    }

    /// `archive_write_free` on a disk archive.
    // C: libarchive/archive_write_disk_posix.c:1845 (_archive_write_disk_free)
    pub fn free(mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_DISK_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_write_disk_free"
        );
        let ret = self.close();
        self.lookup_gid = None;
        self.lookup_uid = None;
        self.entry = None;
        self.archive.magic = 0;
        ret
    }

    // ---- symlink / path checks ----------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:2175 (check_symlinks)
    fn check_symlinks(&mut self) -> Status {
        let name = self.name().to_vec();
        let (rc, eno, es) = check_symlinks_fsobj(&name, self.flags, false);
        if rc != Status::Ok {
            self.archive.set_error(eno, es);
        }
        self.pst = false;
        rc
    }

    // C: libarchive/archive_write_disk_posix.c:2304 (cleanup_pathname)
    fn cleanup_pathname(&mut self) -> Status {
        let mut name = self.name().to_vec();
        match cleanup_pathname_fsobj(&mut name, self.flags) {
            Ok(()) => {
                self.name_buf = name;
                self.name_off = 0;
                Status::Ok
            }
            Err((eno, es)) => {
                self.archive.set_error(eno, es);
                Status::Failed
            }
        }
    }

    // C: libarchive/archive_write_disk_posix.c:2320 (create_parent_dir)
    fn create_parent_dir(&mut self, path: &[u8]) -> Status {
        // Remove tail element to obtain parent name.
        match path.iter().rposition(|&c| c == b'/') {
            None => Status::Ok,
            Some(slash) => self.create_dir(&path[..slash]),
        }
    }

    // C: libarchive/archive_write_disk_posix.c:2333 (create_dir)
    fn create_dir(&mut self, path: &[u8]) -> Status {
        let slash = path.iter().rposition(|&c| c == b'/');
        let base: &[u8] = match slash {
            None => path,
            Some(s) => &path[s + 1..],
        };

        // Check for special names and just skip them.
        if base.is_empty() || base == b"." || base == b".." {
            if let Some(s) = slash {
                return self.create_dir(&path[..s]);
            }
            return Status::Ok;
        }

        match sys::stat(path) {
            Ok(st) => {
                if sys::s_isdir(st.st_mode as u32) {
                    return Status::Ok;
                }
                if self.flags & ARCHIVE_EXTRACT_NO_OVERWRITE != 0 {
                    let p = lossy(path);
                    archive_set_error!(
                        self.archive,
                        libc::EEXIST,
                        "Can't create directory '{}'",
                        p
                    );
                    return Status::Failed;
                }
                if sys::unlink(path) != 0 {
                    let e = sys::errno();
                    let p = lossy(path);
                    archive_set_error!(
                        self.archive,
                        e,
                        "Can't create directory '{}': Conflicting file cannot be removed",
                        p
                    );
                    return Status::Failed;
                }
            }
            Err(e) if e != libc::ENOENT && e != libc::ENOTDIR => {
                let p = lossy(path);
                archive_set_error!(self.archive, e, "Can't test directory '{}'", p);
                return Status::Failed;
            }
            Err(_) => {
                if let Some(s) = slash {
                    // Couldn't stat it; try creating the parent first.
                    let r = self.create_dir(&path[..s]);
                    if r != Status::Ok {
                        return r;
                    }
                }
            }
        }

        // The "final" mode of the directory we're about to create; we need write+exec so we
        // can create things in it, so the mode is fixed up later if it differs.
        let mode_final = DEFAULT_DIR_MODE & !self.user_umask;
        let mut mode = mode_final;
        mode |= MINIMUM_DIR_MODE;
        mode &= MAXIMUM_DIR_MODE;
        if sys::mkdir(path, mode) == 0 {
            if mode != mode_final {
                let idx = self.new_fixup(path);
                let le = &mut self.fixups[idx];
                le.fixup |= TODO_MODE_BASE;
                le.mode = mode_final;
            }
            return Status::Ok;
        }

        // Without the following check, a/b/../b/c/d fails at the second visit to 'b'; the
        // directory exists by then.
        if let Ok(st) = sys::stat(path) {
            if sys::s_isdir(st.st_mode as u32) {
                return Status::Ok;
            }
        }
        // C reports the `errno` left by this `la_stat` when it fails (ENOENT for a directory the failed mkdir
        // did not create), not the mkdir's.
        let e = sys::errno();
        let p = lossy(path);
        archive_set_error!(self.archive, e, "Failed to create dir '{}'", p);
        Status::Failed
    }

    // ---- fixups -------------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:1930 (new_fixup)
    fn new_fixup(&mut self, pathname: &[u8]) -> usize {
        self.fixups.push(FixupEntry {
            acl: ArchiveAcl::new(),
            mode: 0,
            filetype: 0,
            atime: 0,
            birthtime: 0,
            mtime: 0,
            ctime: 0,
            atime_nanos: 0,
            birthtime_nanos: 0,
            mtime_nanos: 0,
            ctime_nanos: 0,
            fflags_set: 0,
            mac_metadata: None,
            fixup: 0,
            name: cstr(pathname).to_vec(),
        });
        self.fixups.len() - 1
    }

    // C: libarchive/archive_write_disk_posix.c:1947 (current_fixup)
    fn current_fixup_for(&mut self, pathname: &[u8]) -> usize {
        if self.current_fixup.is_none() {
            let i = self.new_fixup(pathname);
            self.current_fixup = Some(i);
        }
        self.current_fixup.unwrap()
    }

    // ---- ownership, times, mode ----------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:2403 (set_ownership)
    fn set_ownership(&mut self) -> Status {
        // On Linux a non-root user may still chown to his own groups; just try.
        if self.fd >= 0 && sys::fchown(self.fd, self.uid, self.gid) == 0 {
            // We've set owner and know uid/gid are correct.
            self.todo &= !(TODO_OWNER | TODO_SGID_CHECK | TODO_SUID_CHECK);
            return Status::Ok;
        }
        if sys::lchown(self.name(), self.uid, self.gid) == 0 {
            self.todo &= !(TODO_OWNER | TODO_SGID_CHECK | TODO_SUID_CHECK);
            return Status::Ok;
        }
        let e = sys::errno();
        let (u, g, n) = (self.uid, self.gid, lossy(self.name()));
        archive_set_error!(
            self.archive,
            e,
            "Can't set user={}/group={} for {}",
            u,
            g,
            n
        );
        Status::Warn
    }

    // C: libarchive/archive_write_disk_posix.c:2435 (set_time)
    fn set_time(
        fd: i32,
        name: &[u8],
        atime: i64,
        atime_nsec: i64,
        mtime: i64,
        mtime_nsec: i64,
    ) -> i32 {
        sys::set_file_times(fd, name, atime, atime_nsec, mtime, mtime_nsec)
    }

    // C: libarchive/archive_write_disk_posix.c:2515 (set_times)
    #[allow(clippy::too_many_arguments)]
    fn set_times(
        &mut self,
        fd: i32,
        _mode: i32,
        name: &[u8],
        atime: i64,
        atime_nanos: i64,
        _birthtime: i64,
        _birthtime_nanos: i64,
        mtime: i64,
        mtime_nanos: i64,
        _ctime: i64,
        _ctime_nanos: i64,
    ) -> Status {
        // No st_birthtime on Linux: only the access/modification times are restored.
        let r1 = 0;
        let r2 = Self::set_time(fd, name, atime, atime_nanos, mtime, mtime_nanos);
        if r1 != 0 || r2 != 0 {
            let e = sys::errno();
            self.archive.set_error(e, "Can't restore time");
            return Status::Warn;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_disk_posix.c:2555 (set_times_from_entry)
    fn set_times_from_entry(&mut self) -> Status {
        // Suitable defaults.
        let start = self.start_time;
        let (mut atime, mut birthtime, mut mtime, mut cctime) = (start, start, start, start);
        let (mut atime_nsec, mut birthtime_nsec, mut mtime_nsec, mut ctime_nsec) =
            (0i64, 0i64, 0i64, 0i64);
        let e = self.entry.as_ref().unwrap();
        // If no time was provided, we don't have to set any time.
        if !e.atime_is_set() && !e.mtime_is_set() {
            return Status::Ok;
        }
        if e.atime_is_set() {
            atime = e.atime();
            atime_nsec = e.atime_nsec();
        }
        if e.birthtime_is_set() {
            birthtime = e.birthtime();
            birthtime_nsec = e.birthtime_nsec();
        }
        if e.mtime_is_set() {
            mtime = e.mtime();
            mtime_nsec = e.mtime_nsec();
        }
        if e.ctime_is_set() {
            cctime = e.ctime();
            ctime_nsec = e.ctime_nsec();
        }
        let (fd, mode, name) = (self.fd, self.mode as i32, self.name().to_vec());
        self.set_times(
            fd,
            mode,
            &name,
            atime,
            atime_nsec,
            birthtime,
            birthtime_nsec,
            mtime,
            mtime_nsec,
            cctime,
            ctime_nsec,
        )
    }

    // C: libarchive/archive_write_disk_posix.c:2590 (set_mode)
    fn set_mode(&mut self, mut mode: i32) -> Status {
        let mut r = Status::Ok;
        mode &= 0o7777;
        // Ownership may have been set: check that the SUID/SGID bits are still safe to set.
        if self.todo & TODO_SGID_CHECK != 0 {
            // The ownership may fail: check the actual ownership of the file.
            r = self.lazy_stat();
            if r != Status::Ok {
                return r;
            }
            if self.st.st_gid as i64 != self.gid {
                mode &= !(S_ISGID as i32);
                if self.flags & ARCHIVE_EXTRACT_OWNER != 0 {
                    self.archive.set_error(-1, "Can't restore SGID bit");
                    r = Status::Warn;
                }
            }
            // While we're here, double-check the UID.
            if self.st.st_uid as i64 != self.uid && self.todo & TODO_SUID != 0 {
                mode &= !(S_ISUID as i32);
                if self.flags & ARCHIVE_EXTRACT_OWNER != 0 {
                    self.archive.set_error(-1, "Can't restore SUID bit");
                    r = Status::Warn;
                }
            }
            self.todo &= !TODO_SGID_CHECK;
            self.todo &= !TODO_SUID_CHECK;
        } else if self.todo & TODO_SUID_CHECK != 0 {
            // If we don't know the UID, make the file non-SUID if the user isn't the owner.
            if self.user_uid != self.uid {
                mode &= !(S_ISUID as i32);
                if self.flags & ARCHIVE_EXTRACT_OWNER != 0 {
                    self.archive.set_error(-1, "Can't make file SUID");
                    r = Status::Warn;
                }
            }
            self.todo &= !TODO_SUID_CHECK;
        }

        if sys::s_islnk(self.mode) {
            if sys::lchmod(self.name(), mode as u32) != 0 {
                let e = sys::errno();
                // ENOTSUP == EOPNOTSUPP on Linux.
                if e != libc::ENOTSUP && e != libc::ENOSYS && e != libc::EOPNOTSUPP {
                    archive_set_error!(
                        self.archive,
                        e,
                        "Can't set permissions to 0{:o}",
                        mode as u32
                    );
                    r = Status::Warn;
                }
            }
        } else if !sys::s_isdir(self.mode) {
            // If this is an inode that cannot be a directory/symlink, use fchmod if possible.
            let r2 = if self.fd >= 0 {
                sys::fchmod(self.fd, mode as u32)
            } else {
                sys::chmod(self.name(), mode as u32)
            };
            if r2 != 0 {
                let e = sys::errno();
                archive_set_error!(
                    self.archive,
                    e,
                    "Can't set permissions to 0{:o}",
                    mode as u32
                );
                r = Status::Warn;
            }
        }
        // For directories, the mode is set through the fixup list at close.
        r
    }

    // ---- file flags ---------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:2662 (set_fflags)
    fn set_fflags(&mut self) -> Status {
        let critical_flags: u64 = (FS_APPEND_FL | FS_IMMUTABLE_FL | FS_JOURNAL_DATA_FL) as u64;
        let (mode, set, clear, filetype) = {
            let e = self.entry.as_ref().unwrap();
            let (set, clear) = e.fflags();
            (e.mode(), set, clear, e.filetype())
        };
        if self.todo & TODO_FFLAGS != 0 {
            if set & critical_flags != 0 {
                // Fix up permissions at the end, after the file is complete.
                let name = self.name().to_vec();
                let idx = self.current_fixup_for(&name);
                let le = &mut self.fixups[idx];
                le.filetype = filetype;
                le.fixup |= TODO_FFLAGS;
                le.fflags_set = set;
                // The widest of mode (for `set`-ting immutable flags later).
                if le.fixup & TODO_MODE == 0 {
                    le.mode = mode;
                }
            } else {
                let (fd, name) = (self.fd, self.name().to_vec());
                let r = self.set_fflags_platform(fd, &name, mode, set, clear);
                if r != Status::Ok {
                    return r;
                }
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_disk_posix.c:2716 (clear_nochange_fflags)
    fn clear_nochange_fflags(&mut self) -> Status {
        let nochange_flags: u64 = (FS_APPEND_FL | FS_IMMUTABLE_FL) as u64;
        let mode = self.entry.as_ref().unwrap().mode();
        let (fd, name) = (self.fd, self.name().to_vec());
        self.set_fflags_platform(fd, &name, mode, 0, nochange_flags)
    }

    // C: libarchive/archive_write_disk_posix.c:2800 (set_fflags_platform, FS_IOC_GETFLAGS variant)
    fn set_fflags_platform(
        &mut self,
        fd: i32,
        name: &[u8],
        mode: u32,
        set: u64,
        clear: u64,
    ) -> Status {
        let sf_mask: i32 = FS_IMMUTABLE_FL | FS_APPEND_FL | FS_JOURNAL_DATA_FL;
        if set == 0 && clear == 0 {
            return Status::Ok;
        }
        // Only regular files and dirs can have flags set via the ioctl.
        let ft = mode & AE_IFMT;
        if ft != AE_IFREG && ft != AE_IFDIR {
            return Status::Ok;
        }
        let mut myfd = fd;
        if myfd < 0 {
            myfd = sys::open(
                name,
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0,
            );
        }
        if myfd < 0 {
            return Status::Ok;
        }
        let mut ret = Status::Ok;
        'work: {
            let mut oldflags = match sys::fs_get_flags(myfd) {
                Ok(v) => v,
                Err(_) => {
                    let e = sys::errno();
                    self.archive.set_error(e, "Failed to set file flags");
                    ret = Status::Warn;
                    break 'work;
                }
            };
            let mut newflags = (oldflags & !(clear as i32)) | set as i32;
            if sys::fs_set_flags(myfd, newflags) >= 0 {
                break 'work;
            }
            let e = sys::errno();
            if e != libc::EPERM {
                self.archive.set_error(e, "Failed to set file flags");
                ret = Status::Warn;
                break 'work;
            }
            // Try again, without the privileged flags.
            newflags &= !sf_mask;
            oldflags &= sf_mask;
            newflags |= oldflags;
            if sys::fs_set_flags(myfd, newflags) >= 0 {
                break 'work;
            }
            let e = sys::errno();
            self.archive.set_error(e, "Failed to set file flags");
            ret = Status::Warn;
        }
        if fd < 0 {
            sys::close(myfd);
        }
        ret
    }

    // ---- xattrs -------------------------------------------------------------------------

    // C: libarchive/archive_write_disk_posix.c:3173 (set_xattrs, ARCHIVE_XATTR_LINUX)
    fn set_xattrs(&mut self) -> Status {
        use crate::xattr_names::{linux_write_action, XattrWriteAction};
        let (items, pathname) = {
            let entry = self.entry.as_mut().unwrap();
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut i = entry.xattr_reset();
            while i > 0 {
                i -= 1;
                if let Some((n, v)) = entry.xattr_next() {
                    items.push((n.to_vec(), v.to_vec()));
                }
            }
            (
                items,
                entry.pathname().map(|p| p.to_vec()).unwrap_or_default(),
            )
        };
        let mut errlist: Vec<u8> = Vec::new();
        let mut ret = Status::Ok;
        let mut fail = false;
        for (name, value) in items {
            match linux_write_action(&name) {
                XattrWriteAction::Skip => continue,
                XattrWriteAction::Fail => {
                    fail = true;
                    errlist.extend_from_slice(&name);
                    errlist.push(b' ');
                    continue;
                }
                XattrWriteAction::Set => {}
            }
            let e = if self.fd >= 0 {
                sys::fsetxattr(self.fd, &name, &value, 0)
            } else {
                sys::lsetxattr(&pathname, &name, &value, 0)
            };
            if e == -1 {
                let en = sys::errno();
                ret = Status::Warn;
                errlist.extend_from_slice(&name);
                errlist.push(b' ');
                if en != libc::ENOTSUP && en != libc::ENOSYS {
                    fail = true;
                }
            }
        }
        if ret == Status::Warn {
            if fail && !errlist.is_empty() {
                errlist.pop();
                let l = lossy(&errlist);
                archive_set_error!(
                    self.archive,
                    ARCHIVE_ERRNO_MISC,
                    "Cannot restore extended attributes: {}",
                    l
                );
            } else {
                self.archive.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Cannot restore extended attributes on this file system.",
                );
            }
        }
        ret
    }
}

/// `archive_check_magic` used by the lookup accessors (which return a value, not a status):
/// returns true when the check failed.
fn archive_check_magic_i(a: &mut Archive, func: &str) -> bool {
    crate::check_magic::archive_check_magic(a, ARCHIVE_WRITE_DISK_MAGIC, ARCHIVE_STATE_ANY, func)
        == Status::Fatal
}

// C: libarchive/archive_write_disk_posix.c:182 (la_verify_filetype)
fn la_verify_filetype(mode: u32, filetype: u32) -> bool {
    let fmt = mode & libc::S_IFMT as u32;
    match filetype {
        AE_IFREG => fmt == libc::S_IFREG as u32,
        AE_IFDIR => fmt == libc::S_IFDIR as u32,
        AE_IFLNK => fmt == libc::S_IFLNK as u32,
        AE_IFSOCK => fmt == libc::S_IFSOCK as u32,
        AE_IFCHR => fmt == libc::S_IFCHR as u32,
        AE_IFBLK => fmt == libc::S_IFBLK as u32,
        AE_IFIFO => fmt == libc::S_IFIFO as u32,
        _ => false,
    }
}

// C: libarchive/archive_write_disk_posix.c:3336 (older)
fn older(st: &libc::stat, entry: &Entry) -> bool {
    if (st.st_mtime as i64) < entry.mtime() {
        return true;
    }
    if (st.st_mtime as i64) > entry.mtime() {
        return false;
    }
    if (st.st_mtime_nsec as i64) < entry.mtime_nsec() {
        return true;
    }
    false
}

// C: libarchive/archive_write_disk_posix.c:1886 (sort_dir_list): merge sort, names descending.
fn sort_dir_list(mut p: Vec<FixupEntry>) -> Vec<FixupEntry> {
    let n = p.len();
    if n <= 1 {
        return p;
    }
    // Find the split point exactly as the C does with its two cursors.
    let mut t = 0usize;
    let mut a = 2usize;
    while a < n {
        a += 2;
        t += 1;
    }
    let b_part = p.split_off(t + 1);
    let a_s = sort_dir_list(p);
    let b_s = sort_dir_list(b_part);
    let mut out = Vec::with_capacity(n);
    let mut ai = a_s.into_iter().peekable();
    let mut bi = b_s.into_iter().peekable();
    loop {
        match (ai.peek(), bi.peek()) {
            (Some(x), Some(y)) => {
                if x.name.as_slice() > y.name.as_slice() {
                    out.push(ai.next().unwrap());
                } else {
                    out.push(bi.next().unwrap());
                }
            }
            (Some(_), None) => out.push(ai.next().unwrap()),
            (None, Some(_)) => out.push(bi.next().unwrap()),
            (None, None) => break,
        }
    }
    out
}

// C: libarchive/archive_write_disk_posix.c:1954 (fsobj_error)
fn fsobj_error(err: i32, errstr: &str, path: &[u8]) -> (i32, String) {
    (err, format!("{}{}", errstr, lossy(path)))
}

/// `check_symlinks_fsobj`: returns `(status, errno, message)`; errno/message are meaningful only
/// when the status is not `Ok`.
// C: libarchive/archive_write_disk_posix.c:1963
fn check_symlinks_fsobj(path: &[u8], flags: i32, checking_linkname: bool) -> (Status, i32, String) {
    let path = cstr(path);
    let mut res = Status::Ok;
    let mut eno = 0;
    let mut estr = String::new();
    macro_rules! err {
        ($e:expr, $s:expr) => {{
            let (a, b) = fsobj_error($e, $s, path);
            eno = a;
            estr = b;
        }};
    }
    if path.is_empty() {
        return (Status::Ok, 0, estr);
    }

    // Open a handle on the current directory: all lookups are relative to it.
    let mut chdir_fd = sys::openat(
        sys::AT_FDCWD,
        b".",
        libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_PATH,
    );
    if chdir_fd < 0 {
        err!(sys::errno(), "Could not open ");
        return (Status::Fatal, eno, estr);
    }

    let len = path.len();
    let at = |i: usize| -> u8 {
        if i < len {
            path[i]
        } else {
            0
        }
    };
    let mut head = 0usize;
    let mut tail = 0usize;
    let mut last = false;
    // TODO: reintroduce a safe cache here?
    if tail == 0 && at(tail) == b'/' {
        tail += 1;
    }
    while !last {
        // Skip the separator we just consumed, plus any redundant ones.
        while at(tail) == b'/' {
            tail += 1;
        }
        // Skip the next path element.
        while at(tail) != 0 && at(tail) != b'/' {
            tail += 1;
        }
        // is this the last path component?
        last = at(tail) == 0 || (at(tail) == b'/' && at(tail + 1) == 0);
        // Temporarily truncate the string here.
        let seg = &path[head..tail.min(len)];
        // Check that the element isn't a symlink.
        match sys::fstatat(chdir_fd, seg, sys::AT_SYMLINK_NOFOLLOW) {
            Err(e) => {
                if e == libc::ENOENT {
                    break;
                } else {
                    err!(e, "Could not stat ");
                    res = Status::Failed;
                    break;
                }
            }
            Ok(st) => {
                if sys::s_isdir(st.st_mode as u32) {
                    if !last {
                        let fd = sys::openat(
                            chdir_fd,
                            seg,
                            libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_PATH,
                        );
                        let r = if fd < 0 {
                            -1
                        } else {
                            sys::close(chdir_fd);
                            chdir_fd = fd;
                            0
                        };
                        if r != 0 {
                            err!(sys::errno(), "Could not chdir ");
                            res = Status::Fatal;
                            break;
                        }
                        // Skip over the separator.
                        head = tail + 1;
                    }
                } else if sys::s_islnk(st.st_mode as u32) {
                    if last && checking_linkname {
                        // Hardlink targets may be symlinks: linkat() does not follow them.
                        res = Status::Ok;
                        break;
                    } else if last {
                        // The last element is a symlink: replace it (unless checking a target).
                        let r = sys::unlinkat(chdir_fd, seg, 0);
                        if r != 0 {
                            err!(sys::errno(), "Could not remove symlink ");
                            res = Status::Failed;
                            break;
                        }
                        res = Status::Ok;
                        break;
                    } else if flags & ARCHIVE_EXTRACT_UNLINK != 0 {
                        let r = sys::unlinkat(chdir_fd, seg, 0);
                        if r != 0 {
                            err!(0, "Cannot remove intervening symlink ");
                            res = Status::Failed;
                            break;
                        }
                    } else if flags & ARCHIVE_EXTRACT_SECURE_SYMLINKS == 0 {
                        // We are not being asked to be secure: follow the symlink if it points
                        // at a directory.
                        match sys::fstatat(chdir_fd, seg, 0) {
                            Err(e) => {
                                if e == libc::ENOENT {
                                    break;
                                } else {
                                    err!(e, "Could not stat ");
                                    res = Status::Failed;
                                    break;
                                }
                            }
                            Ok(st2) => {
                                if sys::s_isdir(st2.st_mode as u32) {
                                    let fd = sys::openat(
                                        chdir_fd,
                                        seg,
                                        libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_PATH,
                                    );
                                    let r = if fd < 0 {
                                        -1
                                    } else {
                                        sys::close(chdir_fd);
                                        chdir_fd = fd;
                                        0
                                    };
                                    if r != 0 {
                                        err!(sys::errno(), "Could not chdir ");
                                        res = Status::Fatal;
                                        break;
                                    }
                                    head = tail + 1;
                                } else {
                                    err!(0, "Cannot extract through symlink ");
                                    res = Status::Failed;
                                    break;
                                }
                            }
                        }
                    } else {
                        err!(0, "Cannot extract through symlink ");
                        res = Status::Failed;
                        break;
                    }
                }
            }
        }
        // Restore the separator and step over it.
        if at(tail) != 0 {
            tail += 1;
        }
    }
    if chdir_fd >= 0 {
        sys::close(chdir_fd);
    }
    (res, eno, estr)
}

/// `cleanup_pathname_fsobj`: normalise `path` in place (collapse `//`, drop `./`, reject `..` and
/// absolute names when asked).  Returns `(errno, message)` on failure.
// C: libarchive/archive_write_disk_posix.c:2239
fn cleanup_pathname_fsobj(path: &mut Vec<u8>, flags: i32) -> Result<(), (i32, String)> {
    let src_all = cstr(path).to_vec();
    let src = &src_all[..];
    let at = |i: usize| -> u8 { src.get(i).copied().unwrap_or(0) };
    let mut dest: Vec<u8> = Vec::with_capacity(src.len());
    let mut separator: u8 = 0;
    let mut si = 0usize;

    if at(si) == 0 {
        return Err(fsobj_error(
            ARCHIVE_ERRNO_MISC,
            "Invalid empty ",
            b"pathname",
        ));
    }
    // Skip leading '/'.
    if at(si) == b'/' {
        if flags & ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS != 0 {
            return Err(fsobj_error(ARCHIVE_ERRNO_MISC, "Path is ", b"absolute"));
        }
        separator = at(si);
        si += 1;
    }

    // Scan the pathname one element at a time.
    loop {
        // src points to first character after '/'
        if at(si) == 0 {
            break;
        } else if at(si) == b'/' {
            // This is a '//': skip it.
            si += 1;
            continue;
        } else if at(si) == b'.' {
            if at(si + 1) == 0 {
                // Ignore trailing '.'
                break;
            } else if at(si + 1) == b'/' {
                // Skip './'.
                si += 2;
                continue;
            } else if at(si + 1) == b'.' {
                // Disallow '../' or trailing '..' if requested.
                if (at(si + 2) == b'/' || at(si + 2) == 0)
                    && flags & ARCHIVE_EXTRACT_SECURE_NODOTDOT != 0
                {
                    return Err(fsobj_error(ARCHIVE_ERRNO_MISC, "Path contains ", b"'..'"));
                }
            }
        }

        // Copy current element, including leading '/' if needed.
        if separator != 0 {
            dest.push(b'/');
        }
        while at(si) != 0 && at(si) != b'/' {
            dest.push(at(si));
            si += 1;
        }
        // Skip '/' separator, remember it.
        if at(si) == 0 {
            break;
        }
        separator = at(si);
        si += 1;
    }
    // A path of only "/" is just "/"; an otherwise empty path is ".".
    if dest.is_empty() {
        if separator != 0 {
            dest.push(b'/');
        } else {
            dest.push(b'.');
        }
    }
    *path = dest;
    Ok(())
}

impl Drop for ArchiveWriteDisk {
    fn drop(&mut self) {
        // The C object would leak its descriptors if freed without close; don't.
        if self.fd >= 0 {
            sys::close(self.fd);
            self.fd = -1;
        }
        if self.restore_pwd >= 0 {
            sys::close(self.restore_pwd);
            self.restore_pwd = -1;
        }
    }
}

impl ArchiveObject for ArchiveWriteDisk {
    fn archive(&self) -> &Archive {
        &self.archive
    }
    fn archive_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
    fn close(&mut self) -> Status {
        ArchiveWriteDisk::close(self)
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveWriteDisk::free(*self)
    }
    fn write_header(&mut self, entry: &mut Entry) -> Status {
        ArchiveWriteDisk::write_header(self, entry)
    }
    fn write_finish_entry(&mut self) -> Status {
        ArchiveWriteDisk::finish_entry(self)
    }
    fn write_data(&mut self, buff: &[u8]) -> isize {
        ArchiveWriteDisk::write_data(self, buff)
    }
    fn write_data_block(&mut self, buff: &[u8], offset: i64) -> isize {
        ArchiveWriteDisk::write_data_block(self, buff, offset)
    }
    // C: libarchive/archive_write_disk_posix.c:340 (_archive_write_disk_filter_bytes)
    fn filter_bytes(&self, n: i32) -> i64 {
        if n == -1 || n == 0 {
            return self.total_bytes_written;
        }
        -1
    }
}

impl DiskWriter for ArchiveWriteDisk {
    fn set_options(&mut self, flags: i32) -> Status {
        ArchiveWriteDisk::set_options(self, flags)
    }
    fn set_skip_file(&mut self, dev: i64, ino: i64) {
        ArchiveWriteDisk::set_skip_file(self, dev, ino);
    }
    fn write_header(&mut self, entry: &mut Entry) -> Status {
        ArchiveWriteDisk::write_header(self, entry)
    }
    fn write_data_block(&mut self, data: &[u8], offset: i64) -> isize {
        ArchiveWriteDisk::write_data_block(self, data, offset)
    }
    fn finish_entry(&mut self) -> Status {
        ArchiveWriteDisk::finish_entry(self)
    }
    fn errno(&self) -> i32 {
        self.archive.errno()
    }
    fn error_string(&self) -> Option<String> {
        self.archive.error_string().map(|s| s.to_string())
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveWriteDisk::free(*self)
    }
}
