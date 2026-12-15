//! `archive_read_disk_set_standard_lookup`: uid/gid to user/group name lookups with a cache.
//!
//! C: libarchive/archive_read_disk_set_standard_lookup.c

use crate::disk::sys;
use crate::util::Archive;

/// A name lookup installed into an `archive_read_disk` (`archive_read_disk_set_uname_lookup` /
/// `_set_gname_lookup`): returns the name of `id` (`None` is C's NULL).  The `Archive` is the
/// disk reader's header, so a lookup can report errors on it.  The C cleanup callback is this
/// object's `Drop`.
pub trait ReadDiskLookup {
    fn lookup(&mut self, a: &mut Archive, id: i64) -> Option<Vec<u8>>;
}

const NAME_CACHE_SIZE: usize = 127;

#[derive(Clone)]
enum Slot {
    Empty,
    /// `NO_NAME`: a cached negative answer.
    NoName(u32),
    Name(u32, Vec<u8>),
}

/// `struct name_cache` with `getpwuid_r` / `getgrgid_r` as the helper.
pub struct StandardLookup {
    cache: Vec<Slot>,
    group: bool,
}

impl StandardLookup {
    pub fn new_user() -> StandardLookup {
        StandardLookup {
            cache: vec![Slot::Empty; NAME_CACHE_SIZE],
            group: false,
        }
    }
    pub fn new_group() -> StandardLookup {
        StandardLookup {
            cache: vec![Slot::Empty; NAME_CACHE_SIZE],
            group: true,
        }
    }

    // C: lookup_uname_helper / lookup_gname_helper
    fn helper(&self, a: &mut Archive, id: u32) -> Option<Vec<u8>> {
        let (r, what) = if self.group {
            (sys::group_name(id), "group")
        } else {
            (sys::user_name(id), "user")
        };
        match r {
            Err(e) => {
                a.set_error(e, format!("Can't lookup {} for id {}", what, id as i32));
                None
            }
            Ok(n) => n,
        }
    }
}

impl ReadDiskLookup for StandardLookup {
    // C: lookup_name
    fn lookup(&mut self, a: &mut Archive, id: i64) -> Option<Vec<u8>> {
        let id = id as u32; // (id_t)uid
        let slot = (id as usize) % NAME_CACHE_SIZE;
        match &self.cache[slot] {
            Slot::Name(cid, n) if *cid == id => return Some(n.clone()),
            Slot::NoName(cid) if *cid == id => return None,
            _ => {}
        }
        self.cache[slot] = Slot::Empty;
        match self.helper(a, id) {
            None => {
                self.cache[slot] = Slot::NoName(id);
                None
            }
            Some(n) => {
                self.cache[slot] = Slot::Name(id, n.clone());
                Some(n)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_cached_and_unknown_ids_are_negative_cached() {
        let mut a = Archive::new(crate::util::ARCHIVE_READ_DISK_MAGIC);
        let mut u = StandardLookup::new_user();
        assert_eq!(u.lookup(&mut a, 0).as_deref(), Some(&b"root"[..]));
        assert_eq!(u.lookup(&mut a, 0).as_deref(), Some(&b"root"[..]));
        assert_eq!(u.lookup(&mut a, 4_000_000_001), None);
        assert!(matches!(
            u.cache[4_000_000_001u32 as usize % NAME_CACHE_SIZE],
            Slot::NoName(4_000_000_001)
        ));
        let mut g = StandardLookup::new_group();
        assert_eq!(
            g.lookup(&mut a, 0).as_deref().map(|n| !n.is_empty()),
            Some(true)
        );
    }
}
