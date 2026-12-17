//! Platform shims for the std-only (non-`disk`) part of the library.
//!
//! On Unix every item is a re-export of the `std::os::unix` original, so the Unix build is byte-for-byte what
//! it was before this module existed. On Windows the same names are provided with the closest std-only
//! semantics, which is what lets `archive` (formats, filters, open-by-name, `match`) build for
//! `x86_64-pc-windows-gnu` without any `unsafe`.
//!
//! DEVIATION (Windows only, see docs/deviations.md "Windows"): `st_dev`/`st_ino`/`st_uid`/`st_gid`/`st_rdev` have
//! no std equivalent and read as 0, `st_nlink` as 1, `st_mode` is synthesised from the file attributes, and
//! `OpenOptions::mode` is a no-op.

use std::borrow::Cow;
use std::ffi::OsStr;

#[cfg(unix)]
pub use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

/// `OsStr::from_bytes`: the exact bytes on Unix; lossy UTF-8 on Windows (paths there are UTF-16 and
/// libarchive's Windows build converts through the wide-character API).
#[cfg(unix)]
pub fn os_str(b: &[u8]) -> Cow<'_, OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(OsStr::from_bytes(b))
}

#[cfg(windows)]
pub fn os_str(b: &[u8]) -> Cow<'_, OsStr> {
    match String::from_utf8_lossy(b) {
        Cow::Borrowed(s) => Cow::Borrowed(OsStr::new(s)),
        Cow::Owned(s) => Cow::Owned(std::ffi::OsString::from(s)),
    }
}

/// `Command::arg0` on Unix; Windows has no separate `argv[0]` (the program name is part of the command line).
pub trait CommandArg0 {
    fn arg0_compat(&mut self, a: &OsStr) -> &mut Self;
}

impl CommandArg0 for std::process::Command {
    #[cfg(unix)]
    fn arg0_compat(&mut self, a: &OsStr) -> &mut Self {
        use std::os::unix::process::CommandExt;
        self.arg0(a)
    }
    #[cfg(windows)]
    fn arg0_compat(&mut self, _a: &OsStr) -> &mut Self {
        self
    }
}

/// An `ExitStatus` from a `waitpid`-style raw value (`exit_code << 8 | signal` on Unix; the code on Windows).
pub fn exit_status_from_raw(raw: i32) -> std::process::ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(raw)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw((raw >> 8) as u32)
    }
}

/// The terminating signal of a child, if any (never on Windows).
pub fn exit_signal(st: &std::process::ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        st.signal()
    }
    #[cfg(windows)]
    {
        let _ = st;
        None
    }
}

#[cfg(windows)]
mod win {
    use std::fs::{FileType, Metadata, OpenOptions};
    use std::os::windows::fs::MetadataExt as WinMeta;

    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

    /// FILETIME (100 ns ticks since 1601) -> (unix seconds, nanoseconds).
    fn ft(t: u64) -> (i64, i64) {
        let (s, n) = crate::time::ntfs_to_unix(t);
        (s, i64::from(n))
    }

    /// The Unix `MetadataExt` accessors, synthesised from what Windows std exposes.
    pub trait MetadataExt {
        fn dev(&self) -> u64;
        fn ino(&self) -> u64;
        fn mode(&self) -> u32;
        fn nlink(&self) -> u64;
        fn uid(&self) -> u32;
        fn gid(&self) -> u32;
        fn rdev(&self) -> u64;
        fn size(&self) -> u64;
        fn atime(&self) -> i64;
        fn atime_nsec(&self) -> i64;
        fn mtime(&self) -> i64;
        fn mtime_nsec(&self) -> i64;
        fn ctime(&self) -> i64;
        fn ctime_nsec(&self) -> i64;
    }

    impl MetadataExt for Metadata {
        fn dev(&self) -> u64 {
            0
        }
        fn ino(&self) -> u64 {
            0
        }
        fn mode(&self) -> u32 {
            let a = self.file_attributes();
            let perm = if a & FILE_ATTRIBUTE_READONLY != 0 {
                0o444
            } else {
                0o666
            };
            if a & FILE_ATTRIBUTE_DIRECTORY != 0 {
                0o040000 | perm | 0o111
            } else {
                0o100000 | perm
            }
        }
        fn nlink(&self) -> u64 {
            1
        }
        fn uid(&self) -> u32 {
            0
        }
        fn gid(&self) -> u32 {
            0
        }
        fn rdev(&self) -> u64 {
            0
        }
        fn size(&self) -> u64 {
            self.len()
        }
        fn atime(&self) -> i64 {
            ft(self.last_access_time()).0
        }
        fn atime_nsec(&self) -> i64 {
            ft(self.last_access_time()).1
        }
        fn mtime(&self) -> i64 {
            ft(self.last_write_time()).0
        }
        fn mtime_nsec(&self) -> i64 {
            ft(self.last_write_time()).1
        }
        // C (archive_entry_copy_bhfi): the creation time doubles as ctime.
        fn ctime(&self) -> i64 {
            ft(self.creation_time()).0
        }
        fn ctime_nsec(&self) -> i64 {
            ft(self.creation_time()).1
        }
    }

    /// Device / FIFO classification does not exist for Windows files.
    pub trait FileTypeExt {
        fn is_block_device(&self) -> bool;
        fn is_char_device(&self) -> bool;
        fn is_fifo(&self) -> bool;
        fn is_socket(&self) -> bool;
    }

    impl FileTypeExt for FileType {
        fn is_block_device(&self) -> bool {
            false
        }
        fn is_char_device(&self) -> bool {
            false
        }
        fn is_fifo(&self) -> bool {
            false
        }
        fn is_socket(&self) -> bool {
            false
        }
    }

    /// `OpenOptions::mode` does not exist on Windows (no permission bits at creation).
    pub trait OpenOptionsExt {
        fn mode(&mut self, mode: u32) -> &mut Self;
    }

    impl OpenOptionsExt for OpenOptions {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
    }
}

#[cfg(windows)]
pub use win::{FileTypeExt, MetadataExt, OpenOptionsExt};

/// The raw descriptor number of `f` (Windows has no small-integer descriptors: -1).
pub fn raw_fd(f: &std::fs::File) -> i32 {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        f.as_raw_fd()
    }
    #[cfg(windows)]
    {
        let _ = f;
        -1
    }
}

/// Give `f` up without closing it (the caller owns the underlying handle; C's "the fd stays open").
pub fn release_file(f: std::fs::File) {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        let _ = f.into_raw_fd();
    }
    #[cfg(windows)]
    {
        std::mem::forget(f);
    }
}
