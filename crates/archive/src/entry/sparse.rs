//! Sparse-file block map of an entry.
//!
//! C: libarchive/archive_entry_sparse.c

use super::Entry;

impl Entry {
    /// `archive_entry_sparse_clear`.
    pub fn sparse_clear(&mut self) {
        self.sparse.clear();
    }

    /// `archive_entry_sparse_add_entry`: silently ignores invalid blocks.
    pub fn sparse_add_entry(&mut self, offset: i64, length: i64) {
        if offset < 0 || length < 0 {
            // Invalid value.
            return;
        }
        if offset > i64::MAX - length || offset + length > self.size() {
            // A value of "length" parameter is too large.
            return;
        }
        if let Some(sp) = self.sparse.last_mut() {
            if sp.0 + sp.1 > offset {
                // Invalid value.
                return;
            }
            if sp.0 + sp.1 == offset {
                if sp.0 + sp.1 + length < 0 {
                    // A value of "length" parameter is too large.
                    return;
                }
                // Expand existing sparse block size.
                sp.1 += length;
                return;
            }
        }
        // Add a new sparse block to the tail of list.
        self.sparse.push((offset, length));
    }

    /// `archive_entry_sparse_count`: number of the sparse entries.  A single block covering the
    /// whole file is removed and reported as zero.
    pub fn sparse_count(&mut self) -> i32 {
        let mut count = self.sparse.len() as i32;
        // Sanity check if this entry is exactly sparse.
        if count == 1 {
            let sp = self.sparse[0];
            if sp.0 == 0 && sp.1 >= self.size() {
                count = 0;
                self.sparse_clear();
            }
        }
        count
    }

    /// `archive_entry_sparse_reset`.
    pub fn sparse_reset(&mut self) -> i32 {
        self.sparse_p = 0;
        self.sparse_count()
    }

    /// `archive_entry_sparse_next`: `Some((offset, length))` or `None` (`ARCHIVE_WARN`, where C
    /// yields 0/0).
    pub fn sparse_next(&mut self) -> Option<(i64, i64)> {
        if self.sparse_p < self.sparse.len() {
            let r = self.sparse[self.sparse_p];
            self.sparse_p += 1;
            Some(r)
        } else {
            None
        }
    }
}
