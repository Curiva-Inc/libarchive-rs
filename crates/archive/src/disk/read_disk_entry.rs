//! Fill an entry from a file on disk: stat, symlink target, flags, ACLs, xattrs, sparse map.
//!
//! C: libarchive/archive_read_disk_entry_from_file.c

use crate::archive_set_error;
use crate::disk::acl;
use crate::disk::read_disk::ArchiveReadDisk;
use crate::disk::sys;
use crate::entry::{Entry, Stat, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::util::*;
use crate::xattr_names::linux_skip_on_read;

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl ArchiveReadDisk {
    /// `archive_read_disk_entry_setup_path`: the path to use for system calls about `entry`
    /// (`None`, with the error set, when there is none); may open `fd`.
    // C: archive_read_disk_entry_from_file.c:98
    pub(crate) fn entry_setup_path(
        &mut self,
        entry: &Entry,
        fd: Option<&mut i32>,
    ) -> Option<Vec<u8>> {
        let mut path = entry.sourcepath().map(|p| p.to_vec());
        if path.is_none() || (self.tree.is_some() && self.t().enter_working_dir() != 0) {
            path = entry.pathname().map(|p| p.to_vec());
        }
        match &path {
            None => {
                self.archive
                    .set_error(ARCHIVE_ERRNO_MISC, "Couldn't determine path");
            }
            Some(p) => {
                if let Some(fd) = fd {
                    if *fd < 0
                        && self.tree.is_some()
                        && (self.follow_symlinks || entry.filetype() != AE_IFLNK)
                    {
                        *fd = self.open_on_current_dir(p, libc::O_RDONLY | libc::O_NONBLOCK);
                    }
                }
            }
        }
        path
    }

    /// `archive_read_disk_entry_from_file`.
    // C: archive_read_disk_entry_from_file.c:122
    pub fn entry_from_file(&mut self, entry: &mut Entry, fd: i32, st: Option<&Stat>) -> Status {
        crate::check_magic!(
            self,
            ARCHIVE_READ_DISK_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_disk_entry_from_file"
        );
        self.archive.clear_error();
        let mut fd = fd;
        let initial_fd = fd;
        let path: Vec<u8> = entry
            .sourcepath()
            .or_else(|| entry.pathname())
            .map(|p| p.to_vec())
            .unwrap_or_default();
        let have_path = entry.sourcepath().is_some() || entry.pathname().is_some();
        let s: Stat;
        let st = if self.tree.is_none() {
            let st = match st {
                Some(st) => *st,
                None => {
                    let r = if fd >= 0 {
                        sys::fstat(fd).map_err(|e| (e, "Can't fstat".to_string()))
                    } else if !self.follow_symlinks {
                        sys::lstat(&path).map_err(|e| (e, format!("Can't lstat {}", lossy(&path))))
                    } else {
                        sys::stat(&path).map_err(|e| (e, format!("Can't stat {}", lossy(&path))))
                    };
                    match r {
                        Ok(ls) => sys::to_entry_stat(&ls),
                        Err((e, msg)) => {
                            self.archive.set_error(e, msg);
                            return Status::Failed;
                        }
                    }
                }
            };
            entry.copy_stat(&st);
            s = st;
            &s
        } else {
            // With a tree the caller (next_entry) has already copied the stat into the entry.
            match st {
                Some(st) => st,
                None => {
                    s = Stat::default();
                    &s
                }
            }
        };
        if let Some(n) = self.uname(entry.uid()) {
            entry.copy_uname(&n[..]);
        }
        if let Some(n) = self.gname(entry.gid()) {
            entry.copy_gname(&n[..]);
        }
        let mode = st.st_mode;
        if self.flags & ARCHIVE_READDISK_NO_FFLAGS == 0
            && (sys::s_isreg(mode) || sys::s_isdir(mode))
        {
            if fd < 0 {
                if self.tree.is_some() {
                    fd = self.open_on_current_dir(
                        &path,
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    );
                } else {
                    fd = sys::open(
                        &path,
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        0,
                    );
                }
                sys::ensure_cloexec(fd);
            }
            if fd >= 0 {
                if let Ok(stflags) = sys::fs_get_flags(fd) {
                    if stflags != 0 {
                        entry.set_fflags(stflags as u64, 0);
                    }
                }
            }
        }
        if sys::s_islnk(mode) {
            let linkbuffer_len = st.st_size.max(0) as usize;
            let r = if self.tree.is_some() {
                let dfd = self.t().working_dir_fd();
                sys::readlinkat(dfd, &path, linkbuffer_len)
            } else {
                sys::readlink(&path, linkbuffer_len)
            };
            match r {
                Ok(mut v) => {
                    // C: the buffer has st_size bytes; a longer target is truncated.
                    v.truncate(linkbuffer_len);
                    entry.set_symlink(&v[..]);
                }
                Err(e) => {
                    self.archive.set_error(e, "Couldn't read link data");
                    return Status::Failed;
                }
            }
        }
        let _ = have_path;
        let mut r = Status::Ok;
        if self.flags & ARCHIVE_READDISK_NO_ACL == 0 {
            r = acl::setup_acls(self, entry, &mut fd);
        }
        if self.flags & ARCHIVE_READDISK_NO_XATTR == 0 {
            let r1 = self.setup_xattrs(entry, &mut fd);
            if r1 < r {
                r = r1;
            }
        }
        if self.flags & ARCHIVE_READDISK_NO_SPARSE == 0 {
            let r1 = self.setup_sparse_entry(entry, &mut fd);
            if r1 < r {
                r = r1;
            }
        }
        if initial_fd != fd {
            sys::close(fd);
        }
        r
    }

    // C: setup_xattr
    fn setup_xattr(
        &mut self,
        entry: &mut Entry,
        name: &[u8],
        fd: i32,
        accpath: Option<&[u8]>,
    ) -> Status {
        let follow = self.follow_symlinks;
        let size = sys::getxattr_call(accpath, fd, name, follow, None);
        if size == -1 {
            let e = sys::errno();
            self.archive
                .set_error(e, "Couldn't query extended attribute");
            return Status::Warn;
        }
        let mut value = vec![0u8; size as usize];
        let size = if size > 0 {
            sys::getxattr_call(accpath, fd, name, follow, Some(&mut value))
        } else {
            sys::getxattr_call(accpath, fd, name, follow, None)
        };
        if size == -1 {
            let e = sys::errno();
            self.archive
                .set_error(e, "Couldn't read extended attribute");
            return Status::Warn;
        }
        value.truncate(size as usize);
        entry.xattr_add_entry(name, &value);
        Status::Ok
    }

    // C: setup_xattrs (ARCHIVE_XATTR_LINUX)
    fn setup_xattrs(&mut self, entry: &mut Entry, fd: &mut i32) -> Status {
        let mut path: Option<Vec<u8>> = None;
        if *fd < 0 {
            path = self.entry_setup_path(entry, Some(fd));
            if path.is_none() {
                return Status::Warn;
            }
        }
        let follow = self.follow_symlinks;
        let list_size = sys::listxattr_call(path.as_deref(), *fd, follow, None);
        if list_size == -1 {
            let e = sys::errno();
            if e == libc::ENOTSUP || e == libc::ENOSYS {
                return Status::Ok;
            }
            self.archive
                .set_error(e, "Couldn't list extended attributes");
            return Status::Warn;
        }
        if list_size == 0 {
            return Status::Ok;
        }
        let mut list = vec![0u8; list_size as usize];
        let list_size = sys::listxattr_call(path.as_deref(), *fd, follow, Some(&mut list));
        if list_size == -1 {
            let e = sys::errno();
            self.archive
                .set_error(e, "Couldn't retrieve extended attributes");
            return Status::Warn;
        }
        list.truncate(list_size as usize);
        let mut off = 0;
        while off < list.len() {
            let end = list[off..]
                .iter()
                .position(|&c| c == 0)
                .map(|p| off + p)
                .unwrap_or(list.len());
            let name = list[off..end].to_vec();
            off = end + 1;
            if linux_skip_on_read(&name) {
                continue;
            }
            self.setup_xattr(entry, &name, *fd, path.as_deref());
        }
        Status::Ok
    }

    // C: setup_sparse_fiemap
    fn setup_sparse_fiemap(&mut self, entry: &mut Entry, fd: &mut i32) -> Status {
        if entry.filetype() != AE_IFREG || entry.size() <= 0 || entry.hardlink().is_some() {
            return Status::Ok;
        }
        if *fd < 0 {
            let path = match self.entry_setup_path(entry, None) {
                Some(p) => p,
                None => return Status::Failed,
            };
            *fd = if self.tree.is_some() {
                self.open_on_current_dir(&path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            } else {
                sys::open(
                    &path,
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    0,
                )
            };
            if *fd < 0 {
                let e = sys::errno();
                archive_set_error!(self.archive, e, "Can't open `{}'", lossy(&path));
                return Status::Failed;
            }
            sys::ensure_cloexec(*fd);
        }
        let mut fm = Box::new(sys::Fiemap::new());
        fm.fm_start = 0;
        fm.fm_length = !0u64;
        fm.fm_flags = sys::FIEMAP_FLAG_SYNC;
        fm.fm_extent_count = sys::FIEMAP_EXTENTS as u32;
        let mut do_fiemap = true;
        let size = entry.size();
        let mut iters = 0;
        loop {
            if sys::fiemap(*fd, &mut fm) < 0 {
                break;
            }
            if fm.fm_mapped_extents == 0 {
                if iters == 0 {
                    entry.sparse_add_entry(0, 0);
                }
                break;
            }
            for fe in fm
                .fm_extents
                .iter()
                .take(fm.fm_mapped_extents as usize)
                .copied()
            {
                if fe.fe_flags & sys::FIEMAP_EXTENT_UNWRITTEN == 0 {
                    let mut length = fe.fe_length as i64;
                    if fe.fe_logical.wrapping_add(length as u64) > size as u64 {
                        length -= (fe.fe_logical.wrapping_add(length as u64)) as i64 - size;
                    }
                    if fe.fe_logical == 0 && length == size {
                        do_fiemap = false;
                        break;
                    }
                    if length > 0 {
                        entry.sparse_add_entry(fe.fe_logical as i64, length);
                    }
                }
                if fe.fe_flags & sys::FIEMAP_EXTENT_LAST != 0 {
                    do_fiemap = false;
                }
            }
            if do_fiemap {
                let fe = fm.fm_extents[fm.fm_mapped_extents as usize - 1];
                fm.fm_start = fe.fe_logical + fe.fe_length;
            } else {
                break;
            }
            iters += 1;
        }
        Status::Ok
    }

    // C: setup_sparse (SEEK_HOLE/SEEK_DATA)
    fn setup_sparse_entry(&mut self, entry: &mut Entry, fd: &mut i32) -> Status {
        if entry.filetype() != AE_IFREG || entry.size() <= 0 || entry.hardlink().is_some() {
            return Status::Ok;
        }
        let path = if *fd < 0 {
            self.entry_setup_path(entry, Some(fd))
        } else {
            None
        };
        let initial_off;
        if *fd >= 0 {
            initial_off = sys::lseek(*fd, 0, libc::SEEK_CUR);
            if initial_off != 0 {
                sys::lseek(*fd, 0, libc::SEEK_SET);
            }
        } else {
            let path = match &path {
                Some(p) => p,
                None => return Status::Failed,
            };
            *fd = sys::open(path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC, 0);
            if *fd < 0 {
                let e = sys::errno();
                archive_set_error!(self.archive, e, "Can't open `{}'", lossy(path));
                return Status::Failed;
            }
            sys::ensure_cloexec(*fd);
            initial_off = 0;
        }
        // _PC_MIN_HOLE_SIZE is not defined on Linux: probe with SEEK_HOLE.
        let off_s = sys::lseek(*fd, 0, libc::SEEK_HOLE);
        if off_s < 0 {
            return self.setup_sparse_fiemap(entry, fd);
        } else if off_s > 0 {
            sys::lseek(*fd, 0, libc::SEEK_SET);
        }
        let mut off_s: i64 = 0;
        let size = entry.size();
        let mut exit_sts = Status::Ok;
        let mut check_fully_sparse = false;
        'outer: {
            while off_s < size {
                off_s = sys::lseek(*fd, off_s, libc::SEEK_DATA);
                if off_s == -1 {
                    let e = sys::errno();
                    if e == libc::ENXIO {
                        if entry.sparse_count() == 0 {
                            check_fully_sparse = true;
                        }
                        break;
                    }
                    self.archive.set_error(e, "lseek(SEEK_HOLE) failed");
                    exit_sts = Status::Failed;
                    break 'outer;
                }
                let off_e = sys::lseek(*fd, off_s, libc::SEEK_HOLE);
                if off_e == -1 {
                    let e = sys::errno();
                    if e == libc::ENXIO {
                        let oe = sys::lseek(*fd, 0, libc::SEEK_END);
                        if oe != -1 {
                            break;
                        }
                    }
                    self.archive.set_error(e, "lseek(SEEK_DATA) failed");
                    exit_sts = Status::Failed;
                    break 'outer;
                }
                if off_s == 0 && off_e == size {
                    break;
                }
                entry.sparse_add_entry(off_s, off_e - off_s);
                off_s = off_e;
            }
            if check_fully_sparse
                && sys::lseek(*fd, 0, libc::SEEK_HOLE) == 0
                && sys::lseek(*fd, 0, libc::SEEK_END) == size
            {
                entry.sparse_add_entry(0, 0);
            }
        }
        sys::lseek(*fd, initial_off, libc::SEEK_SET);
        exit_sts
    }
}
