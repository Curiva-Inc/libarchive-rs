//! PENDING additions requested by the bsdcpio seat (see `pending.rs`).  Bodies are `todo!()`.
#![allow(unused_variables)]

use crate::pending::ArchiveWriteDisk;

impl ArchiveWriteDisk {
    /// `archive_filter_bytes(a, n)` on a write-disk archive: `total_bytes_written` for
    /// `n == -1 || n == 0`, `-1` otherwise.
    pub fn filter_bytes(&self, n: i32) -> i64 {
        todo!()
    }
}
