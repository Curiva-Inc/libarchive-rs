//! `archive_read_disk`: walk a directory tree and produce entries and data (POSIX).
//!
//! C: libarchive/archive_read_disk_posix.c (and archive_read_disk.c, the lookup plumbing)
//!
//! API shape: [`ArchiveReadDisk`] has one method per `archive_read_disk_*` function (prefix
//! dropped) and implements [`ArchiveObject`].  Callbacks are boxed closures; the C `private_data`
//! pointers are what the closures capture.  The matching archive of
//! `archive_read_disk_set_matching` is shared as `Rc<RefCell<ArchiveMatch>>`.
//!
//! Like the C code, tree walking changes the process working directory (`fchdir`) while an
//! entry is being read and restores it before returning; do not run several disk readers
//! concurrently in one process.
//!
//! DEVIATIONS (see docs/deviations.md): messages are `String`s, so a path that is not UTF-8 is
//! shown lossily inside an error message (the file system calls use the exact bytes); the macOS
//! `copyfile`/AppleDouble handling is not ported (Linux build).
#![allow(clippy::unnecessary_cast)] // DEVIATION: casts keep the code portable across libc targets.

use crate::archive_set_error;
use crate::disk::read_disk_lookup::{ReadDiskLookup, StandardLookup};
use crate::disk::sys;
use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::match_::ArchiveMatch;
use crate::util::*;
use crate::virtual_::ArchiveObject;
use std::cell::RefCell;
use std::rc::Rc;

// struct tree_entry flags.
const IS_DIR: i32 = 1;
const IS_DIR_LINK: i32 = 2;
const NEEDS_FIRST_VISIT: i32 = 4;
const NEEDS_DESCENT: i32 = 8;
const NEEDS_OPEN: i32 = 16;
const NEEDS_ASCENT: i32 = 32;
// struct tree flags.
const HAS_STAT: i32 = 16;
const HAS_LSTAT: i32 = 32;
const ON_WORKING_DIR: i32 = 64;
const NEEDS_RESTORE_TIMES: i32 = 128;
const ON_INITIAL_DIR: i32 = 256;

const MAX_FILESYSTEM_ID: i32 = 1_000_000;

pub(crate) const TREE_REGULAR: i32 = 1;
pub(crate) const TREE_POSTDESCENT: i32 = 2;
pub(crate) const TREE_POSTASCENT: i32 = 3;
pub(crate) const TREE_ERROR_DIR: i32 = -1;
pub(crate) const TREE_ERROR_FATAL: i32 = -2;

/// `FS_NODUMP_FL`.
const FS_NODUMP_FL: i32 = 0x0000_0040;

// Linux filesystem magic numbers used by setup_current_filesystem.
const AFS_SUPER_MAGIC: i64 = 0x5346_414f;
const CIFS_SUPER_MAGIC: i64 = 0xFF53_4D42;
const CODA_SUPER_MAGIC: i64 = 0x7375_7245;
const NCP_SUPER_MAGIC: i64 = 0x564c;
const NFS_SUPER_MAGIC: i64 = 0x6969;
const SMB_SUPER_MAGIC: i64 = 0x517b;
const DEVFS_SUPER_MAGIC: i64 = 0x1373;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const USBDEVICE_SUPER_MAGIC: i64 = 0x9fa2;

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `struct restore_time`.
#[derive(Clone, Default)]
pub(crate) struct RestoreTime {
    name: Vec<u8>,
    mtime: i64,
    mtime_nsec: i64,
    atime: i64,
    atime_nsec: i64,
    filetype: u32,
    noatime: bool,
}

/// `struct tree_entry`.
struct TreeEntry {
    parent: Option<usize>,
    name: Vec<u8>,
    dirname_length: usize,
    dev: i64,
    ino: i64,
    flags: i32,
    #[allow(dead_code)]
    filesystem_id: i32,
    symlink_parent_fd: i32,
    restore_time: RestoreTime,
}

/// `struct filesystem`.
#[derive(Default)]
struct Filesystem {
    dev: i64,
    synthetic: i32,
    remote: i32,
    noatime: bool,
    incr_xfer_size: i64,
    max_xfer_size: i64,
    min_xfer_size: i64,
    xfer_align: i64,
    /// `allocation_ptr` / `buff` / `buff_size`.
    buff: Option<Vec<u8>>,
}

/// `struct tree`.
pub(crate) struct Tree {
    stack: Vec<TreeEntry>,
    current: Option<usize>,
    d: Option<sys::Dir>,
    flags: i32,
    visit_type: i32,
    tree_errno: i32,
    path: Vec<u8>,
    basename_off: usize,
    dirname_length: usize,
    depth: i32,
    open_count: i32,
    max_open_count: i32,
    initial_dir_fd: i32,
    working_dir_fd: i32,
    lst: libc::stat,
    st: libc::stat,
    descend: bool,
    nlink: u32,
    restore_time: RestoreTime,
    /// `sparse_list` (offset, length) and `current_sparse` (an index).
    sparse_list: Vec<(i64, i64)>,
    current_sparse: usize,
    initial_symlink_mode: u8,
    symlink_mode: u8,
    current_filesystem: Option<usize>,
    filesystem_table: Vec<Filesystem>,
    initial_filesystem_id: i32,
    current_filesystem_id: i32,
    entry_fd: i32,
    entry_eof: bool,
    entry_remaining_bytes: i64,
    entry_total: i64,
}

impl Tree {
    pub(crate) fn working_dir_fd(&self) -> i32 {
        self.working_dir_fd
    }

    // C: tree_open
    fn open(path: &[u8], symlink_mode: u8, restore_time: bool) -> Tree {
        let mut t = Tree {
            stack: Vec::new(),
            current: None,
            d: None,
            flags: 0,
            visit_type: 0,
            tree_errno: 0,
            path: Vec::with_capacity(32),
            basename_off: 0,
            dirname_length: 0,
            depth: 0,
            open_count: 0,
            max_open_count: 0,
            initial_dir_fd: -1,
            working_dir_fd: -1,
            lst: sys::zeroed_stat(),
            st: sys::zeroed_stat(),
            descend: false,
            nlink: 0,
            restore_time: RestoreTime::default(),
            sparse_list: Vec::new(),
            current_sparse: 0,
            initial_symlink_mode: symlink_mode,
            symlink_mode,
            current_filesystem: None,
            filesystem_table: Vec::new(),
            initial_filesystem_id: -1,
            current_filesystem_id: 0,
            entry_fd: -1,
            entry_eof: false,
            entry_remaining_bytes: 0,
            entry_total: 0,
        };
        t.reopen(path, restore_time);
        t
    }

    // C: tree_reopen
    fn reopen(&mut self, path: &[u8], restore_time: bool) {
        self.flags = if restore_time { NEEDS_RESTORE_TIMES } else { 0 };
        self.flags |= ON_INITIAL_DIR;
        self.visit_type = 0;
        self.tree_errno = 0;
        self.dirname_length = 0;
        self.depth = 0;
        self.descend = false;
        self.current = None;
        self.d = None;
        self.symlink_mode = self.initial_symlink_mode;
        self.path.clear();
        self.entry_fd = -1;
        self.entry_eof = false;
        self.entry_remaining_bytes = 0;
        self.initial_filesystem_id = -1;
        self.push(path, 0, 0, 0, None);
        let top = self.stack.len() - 1;
        self.stack[top].flags = NEEDS_FIRST_VISIT;
        self.max_open_count = 1;
        self.open_count = 1;
        self.initial_dir_fd = sys::open(b".", libc::O_RDONLY | libc::O_CLOEXEC, 0);
        if self.initial_dir_fd < 0 {
            self.initial_dir_fd = sys::open(b".", libc::O_PATH | libc::O_CLOEXEC, 0);
        }
        sys::ensure_cloexec(self.initial_dir_fd);
        self.working_dir_fd = sys::dup_cloexec(self.initial_dir_fd);
    }

    // C: tree_push
    fn push(
        &mut self,
        path: &[u8],
        filesystem_id: i32,
        dev: i64,
        ino: i64,
        rt: Option<&RestoreTime>,
    ) {
        let mut te = TreeEntry {
            parent: self.current,
            name: path.to_vec(),
            dirname_length: self.dirname_length,
            dev,
            ino,
            flags: NEEDS_DESCENT | NEEDS_OPEN | NEEDS_ASCENT,
            filesystem_id,
            symlink_parent_fd: -1,
            restore_time: RestoreTime::default(),
        };
        te.restore_time.name = te.name.clone();
        if let Some(rt) = rt {
            te.restore_time.mtime = rt.mtime;
            te.restore_time.mtime_nsec = rt.mtime_nsec;
            te.restore_time.atime = rt.atime;
            te.restore_time.atime_nsec = rt.atime_nsec;
            te.restore_time.filetype = rt.filetype;
            te.restore_time.noatime = rt.noatime;
        }
        self.stack.push(te);
    }

    // C: tree_append
    fn append(&mut self, name: &[u8]) {
        self.path.truncate(self.dirname_length);
        let mut name_length = name.len();
        while name_length > 1 && name[name_length - 1] == b'/' {
            name_length -= 1;
        }
        if self.dirname_length > 0 && self.path.last() != Some(&b'/') {
            self.path.push(b'/');
        }
        self.basename_off = self.path.len();
        self.path.extend_from_slice(&name[..name_length]);
        self.restore_time.name = self.path[self.basename_off..].to_vec();
    }

    fn access_path(&self) -> &[u8] {
        &self.path[self.basename_off.min(self.path.len())..]
    }

    fn current_path(&self) -> &[u8] {
        &self.path
    }

    // C: open_on_current_dir
    fn open_on_current_dir(&self, path: &[u8], flags: i32) -> i32 {
        sys::openat(self.working_dir_fd, path, flags)
    }

    // C: tree_descent
    fn descent(&mut self) -> i32 {
        self.dirname_length = self.path.len();
        let flag = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY;
        let name = self.stack.last().unwrap().name.clone();
        let new_fd = self.open_on_current_dir(&name, flag);
        sys::ensure_cloexec(new_fd);
        if new_fd < 0 {
            self.tree_errno = sys::errno();
            TREE_ERROR_DIR
        } else {
            self.depth += 1;
            if self.stack.last().unwrap().flags & IS_DIR_LINK != 0 {
                let wfd = self.working_dir_fd;
                self.stack.last_mut().unwrap().symlink_parent_fd = wfd;
                self.open_count += 1;
                if self.open_count > self.max_open_count {
                    self.max_open_count = self.open_count;
                }
            } else {
                sys::close(self.working_dir_fd);
            }
            self.working_dir_fd = new_fd;
            self.flags &= !ON_WORKING_DIR;
            0
        }
    }

    // C: tree_ascend
    fn ascend(&mut self) -> i32 {
        let top = self.stack.len() - 1;
        let prev_dir_fd = self.working_dir_fd;
        let is_link = self.stack[top].flags & IS_DIR_LINK != 0;
        let new_fd = if is_link {
            self.stack[top].symlink_parent_fd
        } else {
            let fd = self.open_on_current_dir(b"..", libc::O_RDONLY | libc::O_CLOEXEC);
            sys::ensure_cloexec(fd);
            fd
        };
        if new_fd < 0 {
            self.tree_errno = sys::errno();
            TREE_ERROR_FATAL
        } else {
            self.working_dir_fd = new_fd;
            self.flags &= !ON_WORKING_DIR;
            let rt = self.stack[top].restore_time.clone();
            self.close_and_restore_time(prev_dir_fd, &rt);
            if is_link {
                self.open_count -= 1;
                self.stack[top].symlink_parent_fd = -1;
            }
            self.depth -= 1;
            0
        }
    }

    // C: tree_enter_initial_dir
    pub(crate) fn enter_initial_dir(&mut self) -> i32 {
        let mut r = 0;
        if self.flags & ON_INITIAL_DIR == 0 {
            r = sys::fchdir(self.initial_dir_fd);
            if r == 0 {
                self.flags &= !ON_WORKING_DIR;
                self.flags |= ON_INITIAL_DIR;
            }
        }
        r
    }

    // C: tree_enter_working_dir
    pub(crate) fn enter_working_dir(&mut self) -> i32 {
        let mut r = 0;
        if self.depth > 0 && self.flags & ON_WORKING_DIR == 0 {
            r = sys::fchdir(self.working_dir_fd);
            if r == 0 {
                self.flags &= !ON_INITIAL_DIR;
                self.flags |= ON_WORKING_DIR;
            }
        }
        r
    }

    // C: tree_pop
    fn pop(&mut self) {
        self.path.truncate(self.dirname_length);
        if let Some(c) = self.current {
            if c + 1 == self.stack.len() {
                self.current = self.stack[c].parent;
            }
        }
        let te = self.stack.pop().unwrap();
        self.dirname_length = te.dirname_length;
        let mut off = self.dirname_length.min(self.path.len());
        while off < self.path.len() && self.path[off] == b'/' {
            off += 1;
        }
        self.basename_off = off;
    }

    // C: tree_next
    fn next(&mut self) -> i32 {
        while !self.stack.is_empty() {
            if self.d.is_some() {
                let r = self.dir_next_posix();
                if r == 0 {
                    continue;
                }
                return r;
            }
            let top = self.stack.len() - 1;
            let fl = self.stack[top].flags;
            if fl & NEEDS_FIRST_VISIT != 0 {
                self.current = Some(top);
                let name = self.stack[top].name.clone();
                self.append(&name);
                self.stack[top].flags &= !NEEDS_FIRST_VISIT;
                self.visit_type = TREE_REGULAR;
                return TREE_REGULAR;
            } else if fl & NEEDS_DESCENT != 0 {
                self.current = Some(top);
                let name = self.stack[top].name.clone();
                self.append(&name);
                self.stack[top].flags &= !NEEDS_DESCENT;
                let r = self.descent();
                if r != 0 {
                    self.pop();
                    self.visit_type = r;
                } else {
                    self.visit_type = TREE_POSTDESCENT;
                }
                return self.visit_type;
            } else if fl & NEEDS_OPEN != 0 {
                self.stack[top].flags &= !NEEDS_OPEN;
                let r = self.dir_next_posix();
                if r == 0 {
                    continue;
                }
                return r;
            } else if fl & NEEDS_ASCENT != 0 {
                let r = self.ascend();
                self.pop();
                self.visit_type = if r != 0 { r } else { TREE_POSTASCENT };
                return self.visit_type;
            } else {
                self.pop();
                self.flags &= !HAS_LSTAT;
                self.flags &= !HAS_STAT;
            }
        }
        self.visit_type = 0;
        0
    }

    // C: tree_dir_next_posix
    fn dir_next_posix(&mut self) -> i32 {
        if self.d.is_none() {
            let mut en = 0;
            if self.working_dir_fd >= 0 {
                let fd = sys::dup_cloexec(self.working_dir_fd);
                if fd != -1 {
                    self.d = sys::Dir::from_fd(fd);
                    if self.d.is_none() {
                        en = sys::errno();
                        sys::close(fd);
                    }
                } else {
                    en = sys::errno();
                }
            }
            if self.d.is_none() {
                let r = self.ascend();
                self.pop();
                self.tree_errno = en;
                self.visit_type = if r != 0 { r } else { TREE_ERROR_DIR };
                return self.visit_type;
            }
        }
        loop {
            match self.d.as_mut().unwrap().read() {
                Err(e) => {
                    self.d = None;
                    self.tree_errno = e;
                    self.visit_type = TREE_ERROR_DIR;
                    return self.visit_type;
                }
                Ok(None) => {
                    self.d = None;
                    return 0;
                }
                Ok(Some(name)) => {
                    self.flags &= !HAS_LSTAT;
                    self.flags &= !HAS_STAT;
                    if name == b"." || name == b".." {
                        continue;
                    }
                    self.append(&name);
                    self.visit_type = TREE_REGULAR;
                    return TREE_REGULAR;
                }
            }
        }
    }

    // C: tree_current_stat; `Err(errno)` is C's NULL.
    fn current_stat(&mut self) -> Result<(), i32> {
        if self.flags & HAS_STAT == 0 {
            self.st = sys::fstatat(self.working_dir_fd, self.access_path(), 0)?;
            self.flags |= HAS_STAT;
        }
        Ok(())
    }

    // C: tree_current_lstat
    fn current_lstat(&mut self) -> Result<(), i32> {
        if self.flags & HAS_LSTAT == 0 {
            self.lst = sys::fstatat(
                self.working_dir_fd,
                self.access_path(),
                libc::AT_SYMLINK_NOFOLLOW,
            )?;
            self.flags |= HAS_LSTAT;
        }
        Ok(())
    }

    // C: tree_current_is_dir
    fn is_dir(&mut self) -> bool {
        if self.flags & HAS_LSTAT != 0 {
            if self.current_lstat().is_err() {
                return false;
            }
            let m = sys::st_mode(&self.lst);
            if sys::s_isdir(m) {
                return true;
            }
            if !sys::s_islnk(m) {
                return false;
            }
        }
        if self.current_stat().is_err() {
            return false;
        }
        sys::s_isdir(sys::st_mode(&self.st))
    }

    // C: tree_current_is_physical_dir
    fn is_physical_dir(&mut self) -> bool {
        if self.flags & HAS_STAT != 0 {
            if self.current_stat().is_err() {
                return false;
            }
            if !sys::s_isdir(sys::st_mode(&self.st)) {
                return false;
            }
        }
        if self.current_lstat().is_err() {
            return false;
        }
        sys::s_isdir(sys::st_mode(&self.lst))
    }

    // C: tree_target_is_same_as_parent
    fn target_is_same_as_parent(&self, st: &libc::stat) -> bool {
        let mut te = self.current.and_then(|c| self.stack[c].parent);
        while let Some(i) = te {
            let e = &self.stack[i];
            if e.dev == st.st_dev as i64 && e.ino == st.st_ino as i64 {
                return true;
            }
            te = e.parent;
        }
        false
    }

    // C: tree_current_is_symblic_link_target
    fn is_symlink_target(&mut self) -> bool {
        let l = self.current_lstat().is_ok();
        let s = self.current_stat().is_ok();
        let cf_dev = self
            .current_filesystem
            .map(|i| self.filesystem_table[i].dev)
            .unwrap_or(0);
        s && l && self.st.st_dev as i64 == cf_dev && self.st.st_dev != self.lst.st_dev
    }

    // C: close_and_restore_time
    fn close_and_restore_time(&mut self, fd: i32, rt: &RestoreTime) -> i32 {
        if self.flags & NEEDS_RESTORE_TIMES == 0 || rt.noatime {
            if fd >= 0 {
                return sys::close(fd);
            } else {
                return 0;
            }
        }
        if sys::futimens_fd(fd, rt.atime, rt.atime_nsec, rt.mtime, rt.mtime_nsec) == 0 {
            return sys::close(fd);
        }
        sys::close(fd);
        if sys::utimes_at(
            self.working_dir_fd,
            &rt.name,
            true,
            rt.atime,
            rt.atime_nsec,
            rt.mtime,
            rt.mtime_nsec,
        ) == 0
        {
            return 0;
        }
        if sys::utimes_at(
            libc::AT_FDCWD,
            &rt.name,
            false,
            rt.atime,
            rt.atime_nsec,
            rt.mtime,
            rt.mtime_nsec,
        ) != 0
        {
            return -1;
        }
        0
    }

    // C: tree_close
    fn close(&mut self) {
        if self.entry_fd >= 0 {
            let rt = self.restore_time.clone();
            self.close_and_restore_time(self.entry_fd, &rt);
            self.entry_fd = -1;
        }
        self.d = None;
        while let Some(top) = self.stack.last() {
            if top.flags & IS_DIR_LINK != 0 {
                sys::close(top.symlink_parent_fd);
            }
            self.pop();
        }
        if self.working_dir_fd >= 0 {
            sys::close(self.working_dir_fd);
            self.working_dir_fd = -1;
        }
        if self.initial_dir_fd >= 0 {
            sys::close(self.initial_dir_fd);
            self.initial_dir_fd = -1;
        }
    }
}

/// `archive_read_disk` callbacks.
pub type ExcludedCallback = Box<dyn FnMut(&Archive, &mut Entry)>;
pub type MetadataFilterCallback = Box<dyn FnMut(&Archive, &mut Entry) -> bool>;

/// `struct archive_read_disk`.
pub struct ArchiveReadDisk {
    pub archive: Archive,
    entry: Option<Entry>,
    pub(crate) symlink_mode: u8,
    pub(crate) follow_symlinks: bool,
    pub(crate) tree: Option<Tree>,
    pub(crate) flags: i32,
    lookup_gname: Option<Box<dyn ReadDiskLookup>>,
    lookup_uname: Option<Box<dyn ReadDiskLookup>>,
    metadata_filter: Option<MetadataFilterCallback>,
    matching: Option<Rc<RefCell<ArchiveMatch>>>,
    excluded_cb: Option<ExcludedCallback>,
}

impl Default for ArchiveReadDisk {
    fn default() -> Self {
        ArchiveReadDisk::new()
    }
}

impl ArchiveReadDisk {
    /// `archive_read_disk_new`.
    // C: archive_read_disk_posix.c:231
    pub fn new() -> ArchiveReadDisk {
        let mut a = Archive::new(ARCHIVE_READ_DISK_MAGIC);
        a.state = ARCHIVE_STATE_NEW;
        ArchiveReadDisk {
            archive: a,
            entry: Some(Entry::new()),
            symlink_mode: 0,
            follow_symlinks: false,
            tree: None,
            flags: ARCHIVE_READDISK_MAC_COPYFILE,
            lookup_gname: None,
            lookup_uname: None,
            metadata_filter: None,
            matching: None,
            excluded_cb: None,
        }
    }

    pub(crate) fn t(&mut self) -> &mut Tree {
        self.tree.as_mut().expect("archive_read_disk: no tree")
    }

    /// `archive_read_disk_gname`.
    // C: archive_read_disk_posix.c:178
    pub fn gname(&mut self, gid: i64) -> Option<Vec<u8>> {
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_gname",
        ) != Status::Ok
        {
            return None;
        }
        match self.lookup_gname.as_mut() {
            Some(l) => l.lookup(&mut self.archive, gid),
            None => None,
        }
    }

    /// `archive_read_disk_uname`.
    // C: archive_read_disk_posix.c:190
    pub fn uname(&mut self, uid: i64) -> Option<Vec<u8>> {
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_uname",
        ) != Status::Ok
        {
            return None;
        }
        match self.lookup_uname.as_mut() {
            Some(l) => l.lookup(&mut self.archive, uid),
            None => None,
        }
    }

    /// `archive_read_disk_set_gname_lookup`.
    pub fn set_gname_lookup(&mut self, lookup: Option<Box<dyn ReadDiskLookup>>) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_gname_lookup"
        );
        self.lookup_gname = lookup;
        Status::Ok
    }

    /// `archive_read_disk_set_uname_lookup`.
    pub fn set_uname_lookup(&mut self, lookup: Option<Box<dyn ReadDiskLookup>>) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_uname_lookup"
        );
        self.lookup_uname = lookup;
        Status::Ok
    }

    /// `archive_read_disk_set_standard_lookup`.
    pub fn set_standard_lookup(&mut self) -> Status {
        self.set_gname_lookup(Some(Box::new(StandardLookup::new_group())));
        self.set_uname_lookup(Some(Box::new(StandardLookup::new_user())));
        Status::Ok
    }

    /// `_archive_read_close`.
    // C: archive_read_disk_posix.c:289
    pub fn close(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_read_close"
        );
        if self.archive.state != ARCHIVE_STATE_FATAL {
            self.archive.state = ARCHIVE_STATE_CLOSED;
        }
        if let Some(t) = self.tree.as_mut() {
            t.close();
        }
        Status::Ok
    }

    /// `_archive_read_free`.
    // C: archive_read_disk_posix.c:259
    pub fn free(mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_read_free"
        );
        if self.archive.state != ARCHIVE_STATE_CLOSED {
            self.close()
        } else {
            Status::Ok
        }
    }

    fn setup_symlink_mode(&mut self, symlink_mode: u8, follow_symlinks: bool) {
        self.symlink_mode = symlink_mode;
        self.follow_symlinks = follow_symlinks;
        if let Some(t) = self.tree.as_mut() {
            t.initial_symlink_mode = symlink_mode;
            t.symlink_mode = symlink_mode;
        }
    }

    /// `archive_read_disk_set_symlink_logical`.
    pub fn set_symlink_logical(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_symlink_logical"
        );
        self.setup_symlink_mode(b'L', true);
        Status::Ok
    }

    /// `archive_read_disk_set_symlink_physical`.
    pub fn set_symlink_physical(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_symlink_physical"
        );
        self.setup_symlink_mode(b'P', false);
        Status::Ok
    }

    /// `archive_read_disk_set_symlink_hybrid`.
    pub fn set_symlink_hybrid(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_symlink_hybrid"
        );
        self.setup_symlink_mode(b'H', true);
        Status::Ok
    }

    /// `archive_read_disk_set_atime_restored`.
    pub fn set_atime_restored(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_restore_atime"
        );
        self.flags |= ARCHIVE_READDISK_RESTORE_ATIME;
        if let Some(t) = self.tree.as_mut() {
            t.flags |= NEEDS_RESTORE_TIMES;
        }
        Status::Ok
    }

    /// `archive_read_disk_set_behavior`.
    pub fn set_behavior(&mut self, flags: i32) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_honor_nodump"
        );
        let mut r = Status::Ok;
        self.flags = flags;
        if flags & ARCHIVE_READDISK_RESTORE_ATIME != 0 {
            r = self.set_atime_restored();
        } else if let Some(t) = self.tree.as_mut() {
            t.flags &= !NEEDS_RESTORE_TIMES;
        }
        r
    }

    /// `archive_read_disk_set_matching`.
    pub fn set_matching(
        &mut self,
        matching: Option<Rc<RefCell<ArchiveMatch>>>,
        excluded: Option<ExcludedCallback>,
    ) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_matching"
        );
        self.matching = matching;
        self.excluded_cb = excluded;
        Status::Ok
    }

    /// `archive_read_disk_set_metadata_filter_callback`.
    pub fn set_metadata_filter_callback(&mut self, f: Option<MetadataFilterCallback>) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_set_metadata_filter_callback"
        );
        self.metadata_filter = f;
        Status::Ok
    }

    /// `archive_read_disk_can_descend`.
    pub fn can_descend(&mut self) -> i32 {
        crate::check_magic_or!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_read_disk_can_descend",
            ARCHIVE_FATAL
        );
        let t = self.t();
        (t.visit_type == TREE_REGULAR && t.descend) as i32
    }

    /// `archive_read_disk_descend`.
    pub fn descend(&mut self) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_read_disk_descend"
        );
        if self.can_descend() == 0 {
            return Status::Ok;
        }
        let t = self.t();
        let basename = t.access_path().to_vec();
        if t.is_physical_dir() {
            let (fsid, dev, ino, rt) = (
                t.current_filesystem_id,
                t.lst.st_dev as i64,
                t.lst.st_ino as i64,
                t.restore_time.clone(),
            );
            t.push(&basename, fsid, dev, ino, Some(&rt));
            let top = t.stack.len() - 1;
            let grand = t.stack[top].parent.and_then(|p| t.stack[p].parent);
            t.stack[top].flags |= if grand.is_some() { IS_DIR } else { IS_DIR_LINK };
        } else if t.is_dir() {
            let (fsid, dev, ino, rt) = (
                t.current_filesystem_id,
                t.st.st_dev as i64,
                t.st.st_ino as i64,
                t.restore_time.clone(),
            );
            t.push(&basename, fsid, dev, ino, Some(&rt));
            let top = t.stack.len() - 1;
            t.stack[top].flags |= IS_DIR_LINK;
        }
        t.descend = false;
        Status::Ok
    }

    /// `archive_read_disk_open`.
    pub fn open(&mut self, pathname: &[u8]) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_NEW | ARCHIVE_STATE_CLOSED,
            "archive_read_disk_open"
        );
        self.archive.clear_error();
        self.open_impl(pathname)
    }

    /// `archive_read_disk_open_w`.
    pub fn open_w(&mut self, pathname: &[u32]) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_NEW | ARCHIVE_STATE_CLOSED,
            "archive_read_disk_open_w"
        );
        self.archive.clear_error();
        let mut path = crate::string::ArchiveString::new();
        if path.append_from_wcs(pathname) != 0 {
            self.archive
                .set_error(ARCHIVE_ERRNO_MISC, "Can't convert a path to a char string");
            self.archive.state = ARCHIVE_STATE_FATAL;
            Status::Fatal
        } else {
            let p = path.as_bytes().to_vec();
            self.open_impl(&p)
        }
    }

    // C: _archive_read_disk_open
    fn open_impl(&mut self, pathname: &[u8]) -> Status {
        let restore = self.flags & ARCHIVE_READDISK_RESTORE_ATIME != 0;
        match self.tree.as_mut() {
            Some(t) => t.reopen(pathname, restore),
            None => self.tree = Some(Tree::open(pathname, self.symlink_mode, restore)),
        }
        self.archive.state = ARCHIVE_STATE_HEADER;
        Status::Ok
    }

    /// `archive_read_disk_current_filesystem`.
    pub fn current_filesystem(&mut self) -> i32 {
        crate::check_magic_or!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_disk_current_filesystem",
            ARCHIVE_FATAL
        );
        self.t().current_filesystem_id
    }

    /// `archive_read_disk_current_filesystem_is_synthetic`.
    pub fn current_filesystem_is_synthetic(&mut self) -> i32 {
        crate::check_magic_or!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_disk_current_filesystem",
            ARCHIVE_FATAL
        );
        let t = self.t();
        t.current_filesystem
            .map(|i| t.filesystem_table[i].synthetic)
            .unwrap_or(0)
    }

    /// `archive_read_disk_current_filesystem_is_remote`.
    pub fn current_filesystem_is_remote(&mut self) -> i32 {
        crate::check_magic_or!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_disk_current_filesystem",
            ARCHIVE_FATAL
        );
        let t = self.t();
        t.current_filesystem
            .map(|i| t.filesystem_table[i].remote)
            .unwrap_or(0)
    }

    // C: update_current_filesystem
    fn update_current_filesystem(&mut self, dev: i64) -> Status {
        let t = self.tree.as_mut().unwrap();
        if let Some(cf) = t.current_filesystem {
            if t.filesystem_table[cf].dev == dev {
                return Status::Ok;
            }
        }
        for i in 0..t.filesystem_table.len() {
            if t.filesystem_table[i].dev == dev {
                t.current_filesystem_id = i as i32;
                t.current_filesystem = Some(i);
                return Status::Ok;
            }
        }
        let fid = t.filesystem_table.len() as i32;
        if fid > MAX_FILESYSTEM_ID {
            self.archive.set_error(libc::ENOMEM, "Too many filesystems");
            return Status::Fatal;
        }
        t.filesystem_table.push(Filesystem {
            dev,
            ..Filesystem::default()
        });
        t.current_filesystem_id = fid;
        t.current_filesystem = Some(fid as usize);
        self.setup_current_filesystem()
    }

    // C: get_xfer_size (fd variant); returns (result, errno after).
    fn get_xfer_size(fs: &mut Filesystem, fd: i32) -> (i32, i32) {
        fs.xfer_align = -1;
        sys::set_errno(0);
        fs.incr_xfer_size = sys::fpathconf(fd, libc::_PC_REC_INCR_XFER_SIZE);
        fs.max_xfer_size = sys::fpathconf(fd, libc::_PC_REC_MAX_XFER_SIZE);
        fs.min_xfer_size = sys::fpathconf(fd, libc::_PC_REC_MIN_XFER_SIZE);
        fs.xfer_align = sys::fpathconf(fd, libc::_PC_REC_XFER_ALIGN);
        let en = sys::errno();
        if fs.xfer_align == -1 {
            (if en == libc::EINVAL { 1 } else { -1 }, en)
        } else {
            (0, en)
        }
    }

    // C: setup_current_filesystem (the statfs + linux/magic.h variant)
    fn setup_current_filesystem(&mut self) -> Status {
        let t = self.tree.as_mut().unwrap();
        let cf = t.current_filesystem.unwrap();
        let (sfs, svfs, xr, r_err, xr_errno);
        let mut vr_failed = false;
        let fd;
        let mut opened = false;
        if t.is_symlink_target() {
            let ap = t.access_path().to_vec();
            fd = t.open_on_current_dir(&ap, libc::O_RDONLY | libc::O_CLOEXEC);
            sys::ensure_cloexec(fd);
            if fd < 0 {
                let e = sys::errno();
                self.archive.set_error(e, "openat failed");
                return Status::Failed;
            }
            opened = true;
        } else {
            fd = t.working_dir_fd;
        }
        let vr = sys::fstatvfs(fd);
        let r = sys::fstatfs(fd);
        let mut xr_v = 0;
        let mut xr_e = 0;
        if r.is_ok() {
            let (x, e) = Self::get_xfer_size(&mut t.filesystem_table[cf], fd);
            xr_v = x;
            xr_e = e;
        }
        if opened {
            sys::close(fd);
        }
        if vr.is_err() {
            vr_failed = true;
        }
        r_err = r.as_ref().err().copied();
        sfs = r.ok();
        svfs = vr.ok();
        xr = xr_v;
        xr_errno = xr_e;
        if r_err.is_some() || xr == -1 || vr_failed {
            let fs = &mut t.filesystem_table[cf];
            fs.synthetic = -1;
            fs.remote = -1;
            let e = r_err.unwrap_or(xr_errno);
            self.archive.set_error(e, "statfs failed");
            return Status::Failed;
        }
        let sfs = sfs.unwrap();
        let svfs = svfs.unwrap();
        let fs = &mut t.filesystem_table[cf];
        if xr == 1 {
            // set_statvfs_transfer_size
            fs.xfer_align = if svfs.f_frsize > 0 {
                svfs.f_frsize as i64
            } else {
                -1
            };
            fs.max_xfer_size = -1;
            fs.min_xfer_size = if svfs.f_bsize > 0 {
                svfs.f_bsize as i64
            } else {
                -1
            };
            fs.incr_xfer_size = fs.min_xfer_size;
        }
        match sfs.f_type as i64 {
            AFS_SUPER_MAGIC | CIFS_SUPER_MAGIC | CODA_SUPER_MAGIC | NCP_SUPER_MAGIC
            | NFS_SUPER_MAGIC | SMB_SUPER_MAGIC => {
                fs.remote = 1;
                fs.synthetic = 0;
            }
            DEVFS_SUPER_MAGIC | PROC_SUPER_MAGIC | USBDEVICE_SUPER_MAGIC => {
                fs.remote = 0;
                fs.synthetic = 1;
            }
            _ => {
                fs.remote = 0;
                fs.synthetic = 0;
            }
        }
        fs.noatime = svfs.f_flag & libc::ST_NOATIME != 0;
        Status::Ok
    }

    // C: setup_suitable_read_buffer
    fn setup_suitable_read_buffer(&mut self) -> Status {
        let t = self.tree.as_mut().unwrap();
        let cf = &mut t.filesystem_table[t.current_filesystem.unwrap()];
        if cf.buff.is_none() {
            let xfer_align: i64 = if cf.xfer_align == -1 {
                4096
            } else {
                cf.xfer_align
            };
            let mut asize: i64;
            if cf.max_xfer_size != -1 {
                asize = cf.max_xfer_size + xfer_align;
            } else {
                let mut incr = cf.incr_xfer_size;
                if incr < 0 {
                    incr = cf.min_xfer_size;
                }
                if cf.min_xfer_size < 0 {
                    incr = xfer_align;
                    asize = xfer_align;
                } else {
                    asize = cf.min_xfer_size;
                }
                while asize < 1024 * 64 {
                    if incr <= 0 {
                        break;
                    }
                    asize += incr;
                }
                asize += xfer_align;
            }
            cf.buff = Some(vec![0u8; (asize - xfer_align).max(0) as usize]);
        }
        Status::Ok
    }

    // C: archive_read_disk_entry_from_file.c: open_on_current_dir via the function pointers
    pub(crate) fn open_on_current_dir(&mut self, path: &[u8], flags: i32) -> i32 {
        self.t().open_on_current_dir(path, flags)
    }

    // C: abort_read_data
    fn abort_read(&mut self, r: Status) -> Result<(usize, i64), (Status, i64)> {
        let t = self.t();
        let off = t.entry_total;
        if t.entry_fd >= 0 {
            let rt = t.restore_time.clone();
            let fd = t.entry_fd;
            t.close_and_restore_time(fd, &rt);
            t.entry_fd = -1;
        }
        Err((r, off))
    }

    // C: _archive_read_data_block
    fn read_data_block_impl(&mut self) -> Result<(usize, i64), (Status, i64)> {
        {
            let t = self.t();
            if t.entry_eof || t.entry_remaining_bytes <= 0 {
                return self.abort_read(Status::Eof);
            }
        }
        if self.t().entry_fd < 0 {
            let t = self.tree.as_mut().unwrap();
            let mut flags = libc::O_RDONLY | libc::O_CLOEXEC;
            if t.flags & NEEDS_RESTORE_TIMES != 0 && !t.restore_time.noatime {
                flags |= libc::O_NOATIME;
            }
            let ap = t.access_path().to_vec();
            t.entry_fd = t.open_on_current_dir(&ap, flags);
            sys::ensure_cloexec(t.entry_fd);
            if flags & libc::O_NOATIME != 0 && t.entry_fd >= 0 {
                t.restore_time.noatime = true;
            }
            if t.entry_fd < 0 {
                let e = sys::errno();
                let p = lossy(t.current_path());
                self.archive.set_error(e, format!("Couldn't open {}", p));
                self.t().enter_initial_dir();
                return self.abort_read(Status::Failed);
            }
            t.enter_initial_dir();
        }
        let need_buf = {
            let t = self.t();
            t.filesystem_table[t.current_filesystem.unwrap()]
                .buff
                .is_none()
        };
        if need_buf {
            let r = self.setup_suitable_read_buffer();
            if r != Status::Ok {
                self.archive.state = ARCHIVE_STATE_FATAL;
                return self.abort_read(r);
            }
        }
        let t = self.tree.as_mut().unwrap();
        let cfi = t.current_filesystem.unwrap();
        let buff_size = t.filesystem_table[cfi].buff.as_ref().unwrap().len();
        let mut buffbytes = buff_size;
        let cs = t.sparse_list[t.current_sparse];
        if (buffbytes as i64) > cs.1 {
            buffbytes = cs.1.max(0) as usize;
        }
        let empty_sparse_region = cs.1 == 0;
        if cs.0 > t.entry_total {
            if sys::lseek(t.entry_fd, cs.0, libc::SEEK_SET) != cs.0 {
                let e = sys::errno();
                self.archive.set_error(e, "Seek error");
                self.archive.state = ARCHIVE_STATE_FATAL;
                return self.abort_read(Status::Fatal);
            }
            let sparse_bytes = cs.0 - t.entry_total;
            t.entry_remaining_bytes -= sparse_bytes;
            t.entry_total += sparse_bytes;
        }
        let bytes: isize = if buffbytes > 0 {
            let fd = t.entry_fd;
            let b = sys::read(
                fd,
                &mut t.filesystem_table[cfi].buff.as_mut().unwrap()[..buffbytes],
            );
            if b < 0 {
                let e = sys::errno();
                self.archive.set_error(e, "Read error");
                self.archive.state = ARCHIVE_STATE_FATAL;
                return self.abort_read(Status::Fatal);
            }
            b
        } else {
            0
        };
        if bytes == 0 && !empty_sparse_region {
            t.entry_eof = true;
            return self.abort_read(Status::Eof);
        }
        let offset = t.entry_total;
        t.entry_total += bytes as i64;
        t.entry_remaining_bytes -= bytes as i64;
        if t.entry_remaining_bytes == 0 {
            let rt = t.restore_time.clone();
            let fd = t.entry_fd;
            t.close_and_restore_time(fd, &rt);
            t.entry_fd = -1;
            t.entry_eof = true;
        }
        let cur = t.current_sparse;
        t.sparse_list[cur].0 += bytes as i64;
        t.sparse_list[cur].1 -= bytes as i64;
        if t.sparse_list[cur].1 == 0 && !t.entry_eof {
            t.current_sparse += 1;
        }
        Ok((bytes as usize, offset))
    }

    /// `archive_read_data_block`: `(status, data, offset)`.
    pub fn read_data_block(&mut self) -> (Status, &[u8], i64) {
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_data_block",
        ) == Status::Fatal
        {
            return (Status::Fatal, &[], 0);
        }
        match self.read_data_block_impl() {
            Ok((n, off)) => {
                let t = self.tree.as_ref().unwrap();
                let buf = t.filesystem_table[t.current_filesystem.unwrap()]
                    .buff
                    .as_ref()
                    .unwrap();
                (Status::Ok, &buf[..n], off)
            }
            Err((r, off)) => (r, &[], off),
        }
    }

    fn call_excluded(&mut self, entry: &mut Entry) {
        if let Some(mut f) = self.excluded_cb.take() {
            f(&self.archive, entry);
            self.excluded_cb = Some(f);
        }
    }

    // Matching archive failure: C: archive_set_error(&a->archive, errno, "Failed : %s", ...)
    fn match_failed(&mut self, m: &Rc<RefCell<ArchiveMatch>>) {
        let (e, s) = {
            let mb = m.borrow();
            (
                mb.archive.errno(),
                mb.archive.error_string().unwrap_or("(null)").to_string(),
            )
        };
        archive_set_error!(self.archive, e, "Failed : {}", s);
    }

    // C: next_entry
    fn next_entry(&mut self, entry: &mut Entry) -> Status {
        let mut delayed = Status::Ok;
        let mut delayed_errno = 0;
        let mut delayed_str: Vec<u8> = Vec::new();
        self.t().descend = false;
        loop {
            let t = self.tree.as_mut().unwrap();
            let mut have_lst = false;
            match t.next() {
                TREE_ERROR_FATAL => {
                    let (e, p) = (t.tree_errno, lossy(t.current_path()));
                    self.archive.set_error(
                        e,
                        format!("{}: Unable to continue traversing directory tree", p),
                    );
                    self.archive.state = ARCHIVE_STATE_FATAL;
                    t.enter_initial_dir();
                    return Status::Fatal;
                }
                TREE_ERROR_DIR => {
                    let (e, p) = (t.tree_errno, lossy(t.current_path()));
                    self.archive
                        .set_error(e, format!("{}: Couldn't visit directory", p));
                    t.enter_initial_dir();
                    return Status::Failed;
                }
                0 => {
                    t.enter_initial_dir();
                    return Status::Eof;
                }
                TREE_POSTDESCENT | TREE_POSTASCENT => {}
                _ => match t.current_lstat() {
                    Ok(()) => have_lst = true,
                    Err(e) => {
                        if e == libc::ENOENT && t.depth > 0 {
                            delayed = Status::Warn;
                            delayed_errno = e;
                            if delayed_str.is_empty() {
                                delayed_str.extend_from_slice(t.current_path());
                            } else {
                                delayed_str.push(b' ');
                                delayed_str.extend_from_slice(t.current_path());
                            }
                        } else {
                            let p = lossy(t.current_path());
                            self.archive.set_error(e, format!("{}: Cannot stat", p));
                            t.enter_initial_dir();
                            return Status::Failed;
                        }
                    }
                },
            }
            if have_lst {
                break;
            }
        }
        let path = self.t().current_path().to_vec();
        entry.copy_pathname(&path[..]);
        if let Some(m) = self.matching.clone() {
            let r = m.borrow_mut().path_excluded(Some(entry));
            if r < 0 {
                self.match_failed(&m);
                return Status::from_code(r);
            }
            if r != 0 {
                self.call_excluded(entry);
                return Status::Retry;
            }
        }
        let mode = self.t().symlink_mode;
        let mut descend = false;
        let mut st = sys::zeroed_stat();
        let mut logical = false;
        if mode == b'H' || mode == b'L' {
            if mode == b'H' {
                self.t().symlink_mode = b'P';
            }
            descend = self.t().is_dir();
            self.symlink_mode = b'L';
            self.follow_symlinks = true;
            let t = self.tree.as_mut().unwrap();
            if t.current_stat().is_ok() {
                let s = t.st;
                if !t.target_is_same_as_parent(&s) {
                    st = s;
                    logical = true;
                }
            }
        }
        if !logical {
            let t = self.tree.as_mut().unwrap();
            descend = t.is_physical_dir();
            self.symlink_mode = b'P';
            self.follow_symlinks = false;
            st = t.lst;
        }
        if self.update_current_filesystem(st.st_dev as i64) != Status::Ok {
            self.archive.state = ARCHIVE_STATE_FATAL;
            self.t().enter_initial_dir();
            return Status::Fatal;
        }
        let flags = self.flags;
        let t = self.tree.as_mut().unwrap();
        if t.initial_filesystem_id == -1 {
            t.initial_filesystem_id = t.current_filesystem_id;
        }
        if flags & ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS != 0
            && t.initial_filesystem_id != t.current_filesystem_id
        {
            descend = false;
        }
        t.descend = descend;
        if flags & ARCHIVE_READDISK_HONOR_NODUMP != 0 {
            let m = sys::st_mode(&st);
            if sys::s_isreg(m) || sys::s_isdir(m) {
                let ap = t.access_path().to_vec();
                t.entry_fd =
                    t.open_on_current_dir(&ap, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
                sys::ensure_cloexec(t.entry_fd);
                if t.entry_fd >= 0 {
                    if let Ok(f) = sys::fs_get_flags(t.entry_fd) {
                        if f & FS_NODUMP_FL != 0 {
                            return Status::Retry;
                        }
                    }
                }
            }
        }
        entry.copy_stat(&sys::to_entry_stat(&st));
        let t = self.tree.as_mut().unwrap();
        t.restore_time.mtime = entry.mtime();
        t.restore_time.mtime_nsec = entry.mtime_nsec();
        t.restore_time.atime = entry.atime();
        t.restore_time.atime_nsec = entry.atime_nsec();
        t.restore_time.filetype = entry.filetype();
        t.restore_time.noatime = t.filesystem_table[t.current_filesystem.unwrap()].noatime;
        if let Some(m) = self.matching.clone() {
            let r = m.borrow_mut().time_excluded(Some(entry));
            if r < 0 {
                self.match_failed(&m);
                return Status::from_code(r);
            }
            if r != 0 {
                self.call_excluded(entry);
                return Status::Retry;
            }
        }
        if let Some(n) = self.uname(entry.uid()) {
            entry.copy_uname(&n[..]);
        }
        if let Some(n) = self.gname(entry.gid()) {
            entry.copy_gname(&n[..]);
        }
        if let Some(m) = self.matching.clone() {
            let r = m.borrow_mut().owner_excluded(Some(entry));
            if r < 0 {
                self.match_failed(&m);
                return Status::from_code(r);
            }
            if r != 0 {
                self.call_excluded(entry);
                return Status::Retry;
            }
        }
        if let Some(mut f) = self.metadata_filter.take() {
            let keep = f(&self.archive, entry);
            self.metadata_filter = Some(f);
            if !keep {
                return Status::Retry;
            }
        }
        let ap = self.t().access_path().to_vec();
        entry.copy_sourcepath(&ap[..]);
        let efd = self.t().entry_fd;
        let mut r = self.entry_from_file(entry, efd, Some(&sys::to_entry_stat(&st)));
        if r == Status::Ok {
            r = delayed;
            if r != Status::Ok {
                delayed_str.extend_from_slice(b": File removed before we read it");
                self.archive.set_error(delayed_errno, lossy(&delayed_str));
            }
        }
        r
    }

    /// `archive_read_next_header2`.
    // C: _archive_read_next_header2
    pub fn next_header2(&mut self, entry: &mut Entry) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_read_next_header2"
        );
        {
            let t = self.t();
            if t.entry_fd >= 0 {
                let rt = t.restore_time.clone();
                let fd = t.entry_fd;
                t.close_and_restore_time(fd, &rt);
                t.entry_fd = -1;
            }
        }
        entry.clear();
        let mut r;
        loop {
            r = self.next_entry(entry);
            let t = self.t();
            if t.entry_fd >= 0 {
                sys::close(t.entry_fd);
                t.entry_fd = -1;
            }
            if r == Status::Retry {
                entry.clear();
                continue;
            }
            break;
        }
        self.t().enter_initial_dir();
        match r {
            Status::Eof => self.archive.state = ARCHIVE_STATE_EOF,
            Status::Ok | Status::Warn => {
                let p = self.t().current_path().to_vec();
                entry.copy_sourcepath(&p[..]);
                let t = self.t();
                t.entry_total = 0;
                if entry.filetype() == AE_IFREG {
                    t.nlink = entry.nlink();
                    t.entry_remaining_bytes = entry.size();
                    t.entry_eof = t.entry_remaining_bytes == 0;
                    if !t.entry_eof && self.setup_sparse(entry) != Status::Ok {
                        return Status::Fatal;
                    }
                } else {
                    t.entry_remaining_bytes = 0;
                    t.entry_eof = true;
                }
                self.archive.state = ARCHIVE_STATE_DATA;
            }
            Status::Retry => {}
            Status::Fatal => self.archive.state = ARCHIVE_STATE_FATAL,
            _ => {}
        }
        self.archive.reset_read_data();
        r
    }

    /// `archive_read_next_header`.
    pub fn next_header(&mut self) -> (Status, Option<&mut Entry>) {
        let mut e = self.entry.take().unwrap_or_default();
        let r = self.next_header2(&mut e);
        self.entry = Some(e);
        (r, self.entry.as_mut())
    }

    // C: setup_sparse
    fn setup_sparse(&mut self, entry: &mut Entry) -> Status {
        let t = self.tree.as_mut().unwrap();
        let count = entry.sparse_reset();
        t.sparse_list.clear();
        for _ in 0..count {
            let (offset, length) = entry.sparse_next().unwrap_or((0, 0));
            t.sparse_list.push((offset, length));
        }
        if count == 0 {
            t.sparse_list.push((0, entry.size()));
        } else {
            t.sparse_list.push((entry.size(), 0));
        }
        t.current_sparse = 0;
        Status::Ok
    }
}

impl Drop for ArchiveReadDisk {
    fn drop(&mut self) {
        if let Some(t) = self.tree.as_mut() {
            t.close();
        }
    }
}

impl ArchiveObject for ArchiveReadDisk {
    fn archive(&self) -> &Archive {
        &self.archive
    }
    fn archive_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
    fn close(&mut self) -> Status {
        ArchiveReadDisk::close(self)
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveReadDisk::free(*self)
    }
    fn read_next_header(&mut self) -> (Status, Option<&mut Entry>) {
        ArchiveReadDisk::next_header(self)
    }
    fn read_next_header2(&mut self, entry: &mut Entry) -> Status {
        ArchiveReadDisk::next_header2(self, entry)
    }
    fn read_data_block(&mut self) -> (Status, &[u8], i64) {
        ArchiveReadDisk::read_data_block(self)
    }
}
