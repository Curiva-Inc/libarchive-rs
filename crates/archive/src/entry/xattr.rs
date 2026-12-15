//! Extended attributes of an entry.
//!
//! C: libarchive/archive_entry_xattr.c

use super::{AeXattr, Entry};

impl Entry {
    /// `archive_entry_xattr_clear`.
    pub fn xattr_clear(&mut self) {
        self.xattrs.clear();
    }

    /// `archive_entry_xattr_add_entry`: the new attribute becomes the head of the list.  The
    /// name stops at its first NUL (C `strdup`).
    pub fn xattr_add_entry(&mut self, name: &[u8], value: &[u8]) {
        let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        self.xattrs.push(AeXattr {
            name: name[..n].to_vec(),
            value: value.to_vec(),
        });
    }

    /// `archive_entry_xattr_count`.
    pub fn xattr_count(&self) -> i32 {
        self.xattrs.len() as i32
    }

    /// `archive_entry_xattr_reset`: returns the number of attributes.
    pub fn xattr_reset(&mut self) -> i32 {
        self.xattr_p = self.xattrs.len();
        self.xattr_count()
    }

    /// `archive_entry_xattr_next`: `Some((name, value))` ( `ARCHIVE_OK`) or `None`
    /// (`ARCHIVE_WARN`, where C yields NULL/NULL/0).
    pub fn xattr_next(&mut self) -> Option<(&[u8], &[u8])> {
        // `xattr_p` can only be stale-large if the list was cleared since `reset`.
        let p = self.xattr_p.min(self.xattrs.len());
        if p == 0 {
            self.xattr_p = 0;
            return None;
        }
        self.xattr_p = p - 1;
        let xp = &self.xattrs[p - 1];
        Some((&xp.name, &xp.value))
    }
}
