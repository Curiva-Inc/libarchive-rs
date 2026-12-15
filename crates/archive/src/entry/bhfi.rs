//! `archive_entry_copy_bhfi`: fill an entry from a Windows `BY_HANDLE_FILE_INFORMATION`.
//!
//! C: libarchive/archive_entry_copy_bhfi.c (compiled only for `_WIN32`).
//!
//! The Rust port is a pure function over a plain struct holding the fields of the Win32 record, so it needs no
//! Windows API, builds and is unit-tested on every platform; a Windows caller fills [`ByHandleFileInfo`] from
//! `GetFileInformationByHandle`.

use super::Entry;
use crate::time::ntfs_to_unix;

/// The fields of `BY_HANDLE_FILE_INFORMATION` that `archive_entry_copy_bhfi` reads. Times are `FILETIME`s
/// (100 ns ticks since 1601-01-01 UTC) already joined from `dwHighDateTime:dwLowDateTime`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByHandleFileInfo {
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub volume_serial_number: u32,
    pub file_size_high: u32,
    pub file_size_low: u32,
    pub number_of_links: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
}

impl Entry {
    /// C: libarchive/archive_entry_copy_bhfi.c:36 (`archive_entry_copy_bhfi`)
    pub fn copy_bhfi(&mut self, bhfi: &ByHandleFileInfo) {
        let (secs, nsecs) = ntfs_to_unix(bhfi.last_access_time);
        self.set_atime(secs, i64::from(nsecs));
        let (secs, nsecs) = ntfs_to_unix(bhfi.last_write_time);
        self.set_mtime(secs, i64::from(nsecs));
        let (secs, nsecs) = ntfs_to_unix(bhfi.creation_time);
        self.set_birthtime(secs, i64::from(nsecs));
        self.set_ctime(secs, i64::from(nsecs));
        self.set_dev(u64::from(bhfi.volume_serial_number));
        self.set_ino64(
            (i64::from(bhfi.file_index_high) << 32).wrapping_add(i64::from(bhfi.file_index_low)),
        );
        self.set_nlink(bhfi.number_of_links);
        self.set_size(
            (i64::from(bhfi.file_size_high) << 32).wrapping_add(i64::from(bhfi.file_size_low)),
        );
        // C: archive_entry_set_mode(entry, st->st_mode); is commented out in the original.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_every_field() {
        // 2001-09-09 01:46:40 UTC (unix 1_000_000_000) + 0.5 s, as FILETIME ticks.
        let ticks = (1_000_000_000u64 + 11_644_473_600) * 10_000_000 + 5_000_000;
        let info = ByHandleFileInfo {
            creation_time: ticks,
            last_access_time: ticks + 10_000_000,
            last_write_time: ticks + 20_000_000,
            volume_serial_number: 0xDEAD_BEEF,
            file_size_high: 1,
            file_size_low: 7,
            number_of_links: 3,
            file_index_high: 2,
            file_index_low: 9,
        };
        let mut e = Entry::new();
        e.copy_bhfi(&info);
        assert_eq!((e.atime(), e.atime_nsec()), (1_000_000_001, 500_000_000));
        assert_eq!((e.mtime(), e.mtime_nsec()), (1_000_000_002, 500_000_000));
        assert_eq!(
            (e.birthtime(), e.birthtime_nsec()),
            (1_000_000_000, 500_000_000)
        );
        assert_eq!((e.ctime(), e.ctime_nsec()), (1_000_000_000, 500_000_000));
        assert_eq!(e.dev(), 0xDEAD_BEEF);
        assert_eq!(e.ino64(), (2i64 << 32) + 9);
        assert_eq!(e.nlink(), 3);
        assert_eq!(e.size(), (1i64 << 32) + 7);
    }
}
