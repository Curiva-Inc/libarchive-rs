//! Port of `libarchive/archive_entry_link_resolver.c`: hardlink matching for archive writers.
//!
//! The hash table layout (bucket order, LIFO insertion, bucket doubling) is kept because the
//! order in which deferred entries are returned by [`LinkResolver::linkify`] with a `None`
//! entry depends on it.
//!
//! C: libarchive/archive_entry_link_resolver.c

use super::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR};

// Format codes of archive.h that select a strategy.
const ARCHIVE_FORMAT_BASE_MASK: i32 = 0xff0000;
const ARCHIVE_FORMAT_CPIO: i32 = 0x10000;
const ARCHIVE_FORMAT_CPIO_SVR4_NOCRC: i32 = ARCHIVE_FORMAT_CPIO | 4;
const ARCHIVE_FORMAT_CPIO_SVR4_CRC: i32 = ARCHIVE_FORMAT_CPIO | 5;
const ARCHIVE_FORMAT_SHAR: i32 = 0x20000;
const ARCHIVE_FORMAT_TAR: i32 = 0x30000;
const ARCHIVE_FORMAT_ISO9660: i32 = 0x40000;
const ARCHIVE_FORMAT_ZIP: i32 = 0x50000;
const ARCHIVE_FORMAT_AR: i32 = 0x70000;
const ARCHIVE_FORMAT_MTREE: i32 = 0x80000;
const ARCHIVE_FORMAT_XAR: i32 = 0xA0000;
const ARCHIVE_FORMAT_7ZIP: i32 = 0xE0000;

// Strategies (`ARCHIVE_ENTRY_LINKIFY_LIKE_*`).
const LIKE_TAR: i32 = 0;
const LIKE_MTREE: i32 = 1;
const LIKE_OLD_CPIO: i32 = 2;
const LIKE_NEW_CPIO: i32 = 3;

/// Initial size of link cache.
const LINKS_CACHE_INITIAL_SIZE: usize = 1024;

const NEXT_ENTRY_DEFERRED: i32 = 1;
const NEXT_ENTRY_PARTIAL: i32 = 2;
const NEXT_ENTRY_ALL: i32 = NEXT_ENTRY_DEFERRED | NEXT_ENTRY_PARTIAL;

struct LinksEntry {
    canonical: Option<Entry>,
    entry: Option<Entry>,
    hash: usize,
    /// Number of links not yet seen.
    links: u32,
}

/// Where `find_entry` found its match.
#[derive(Copy, Clone)]
enum Found {
    InTable(usize, usize),
    Spare,
}

/// Hardlink resolver (`struct archive_entry_linkresolver`).
pub struct LinkResolver {
    /// Each bucket is stored head-last: the C list head is `bucket.last()`.
    buckets: Vec<Vec<LinksEntry>>,
    /// Entry removed from the table whose release is deferred (C `spare`).
    spare: Option<LinksEntry>,
    number_entries: u64,
    strategy: i32,
}

impl Default for LinkResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkResolver {
    /// `archive_entry_linkresolver_new`.
    pub fn new() -> LinkResolver {
        let mut buckets = Vec::with_capacity(LINKS_CACHE_INITIAL_SIZE);
        buckets.resize_with(LINKS_CACHE_INITIAL_SIZE, Vec::new);
        LinkResolver {
            buckets,
            spare: None,
            number_entries: 0,
            strategy: 0,
        }
    }

    /// `archive_entry_linkresolver_set_strategy`.
    pub fn set_strategy(&mut self, fmt: i32) {
        let fmtbase = fmt & ARCHIVE_FORMAT_BASE_MASK;
        self.strategy = match fmtbase {
            ARCHIVE_FORMAT_7ZIP | ARCHIVE_FORMAT_AR | ARCHIVE_FORMAT_ZIP => LIKE_OLD_CPIO,
            ARCHIVE_FORMAT_CPIO => match fmt {
                ARCHIVE_FORMAT_CPIO_SVR4_NOCRC | ARCHIVE_FORMAT_CPIO_SVR4_CRC => LIKE_NEW_CPIO,
                _ => LIKE_OLD_CPIO,
            },
            ARCHIVE_FORMAT_MTREE => LIKE_MTREE,
            ARCHIVE_FORMAT_ISO9660
            | ARCHIVE_FORMAT_SHAR
            | ARCHIVE_FORMAT_TAR
            | ARCHIVE_FORMAT_XAR => LIKE_TAR,
            _ => LIKE_OLD_CPIO,
        };
    }

    /// `archive_entry_linkify`.  `*e` is the entry to write (or `None` to ask for a deferred
    /// one); on return `*e` / `*f` hold the entries to write now (`*f` is a second entry).
    pub fn linkify(&mut self, e: &mut Option<Entry>, f: &mut Option<Entry>) {
        *f = None; // Default: Don't return a second entry.
        if e.is_none() {
            if self.next_entry(NEXT_ENTRY_DEFERRED) {
                if let Some(le) = self.spare.as_mut() {
                    *e = le.entry.take();
                }
            }
            return;
        }
        {
            let entry = e.as_ref().expect("checked");
            // If it has only one link, then we're done.
            if entry.nlink() == 1 {
                return;
            }
            // Directories, devices never have hardlinks.
            let ft = entry.filetype();
            if ft == AE_IFDIR || ft == AE_IFBLK || ft == AE_IFCHR {
                return;
            }
        }
        match self.strategy {
            LIKE_TAR => {
                let found = self.find_entry(e.as_ref().expect("checked"));
                match found {
                    Some(fd) => {
                        let target = self.canonical_pathname(fd);
                        let entry = e.as_mut().expect("checked");
                        entry.unset_size();
                        entry.copy_hardlink(target.as_deref());
                    }
                    None => {
                        self.insert_entry(e.as_ref().expect("checked"));
                    }
                }
            }
            LIKE_MTREE => {
                let found = self.find_entry(e.as_ref().expect("checked"));
                match found {
                    Some(fd) => {
                        let target = self.canonical_pathname(fd);
                        let entry = e.as_mut().expect("checked");
                        entry.copy_hardlink(target.as_deref());
                    }
                    None => {
                        self.insert_entry(e.as_ref().expect("checked"));
                    }
                }
            }
            LIKE_OLD_CPIO => {
                // This one is trivial.
            }
            LIKE_NEW_CPIO => {
                let found = self.find_entry(e.as_ref().expect("checked"));
                match found {
                    Some(fd) => {
                        // Put the new entry in le, return the old entry from le.
                        let target = self.canonical_pathname(fd);
                        let le = self.le_mut(fd);
                        let t = e.take();
                        *e = std::mem::replace(&mut le.entry, t);
                        // Make the old entry into a hardlink.
                        if let Some(old) = e.as_mut() {
                            old.unset_size();
                            old.copy_hardlink(target.as_deref());
                        }
                        // If we ran out of links, return the final entry as well.
                        if le.links == 0 {
                            *f = le.entry.take();
                        }
                    }
                    None => {
                        // If we haven't seen it, tuck it away for future use.
                        if let Some(b) = self.insert_entry(e.as_ref().expect("checked")) {
                            if let Some(le) = self.buckets[b].last_mut() {
                                le.entry = e.take();
                            }
                        }
                        // XXX We should return an error code XXX
                    }
                }
            }
            _ => {}
        }
    }

    fn le_mut(&mut self, fd: Found) -> &mut LinksEntry {
        match fd {
            Found::InTable(b, p) => &mut self.buckets[b][p],
            Found::Spare => self.spare.as_mut().expect("spare present"),
        }
    }

    fn canonical_pathname(&mut self, fd: Found) -> Option<Vec<u8>> {
        self.le_mut(fd)
            .canonical
            .as_ref()
            .and_then(|c| c.pathname().map(|p| p.to_vec()))
    }

    /// C: `find_entry`.
    fn find_entry(&mut self, entry: &Entry) -> Option<Found> {
        if !entry.ino_is_set() || !entry.dev_is_set() {
            return None;
        }
        // Free a held entry.
        self.spare = None;
        let dev = entry.dev();
        let ino = entry.ino64();
        let hash = (dev ^ ino as u64) as usize;
        // Try to locate this entry in the links cache.
        let bucket = hash & (self.buckets.len() - 1);
        let b = &mut self.buckets[bucket];
        for pos in (0..b.len()).rev() {
            let le = &mut b[pos];
            let matches = le.hash == hash
                && le
                    .canonical
                    .as_ref()
                    .is_some_and(|c| dev == c.dev() && ino == c.ino64());
            if !matches {
                continue;
            }
            // Decrement link count each time and release the entry if it hits zero.  This saves
            // memory and is necessary for detecting missed links.
            le.links = le.links.wrapping_sub(1);
            if le.links > 0 {
                return Some(Found::InTable(bucket, pos));
            }
            // Remove it from this hash bucket.
            let le = b.remove(pos);
            self.number_entries -= 1;
            // Defer freeing this entry.
            self.spare = Some(le);
            return Some(Found::Spare);
        }
        None
    }

    /// C: `next_entry`; on success the entry is in `self.spare`.
    fn next_entry(&mut self, mode: i32) -> bool {
        // Free a held entry.
        self.spare = None;
        // Look for next non-empty bucket in the links cache.
        for bucket in 0..self.buckets.len() {
            let b = &self.buckets[bucket];
            for pos in (0..b.len()).rev() {
                let le = &b[pos];
                if le.entry.is_some() && (mode & NEXT_ENTRY_DEFERRED) == 0 {
                    continue;
                }
                if le.entry.is_none() && (mode & NEXT_ENTRY_PARTIAL) == 0 {
                    continue;
                }
                // Remove it from this hash bucket.
                let le = self.buckets[bucket].remove(pos);
                self.number_entries -= 1;
                // Defer freeing this entry.
                self.spare = Some(le);
                return true;
            }
        }
        false
    }

    /// C: `insert_entry`; returns the bucket the new entry is the head of.
    fn insert_entry(&mut self, entry: &Entry) -> Option<usize> {
        if !entry.ino_is_set() || !entry.dev_is_set() {
            return None;
        }
        // Add this entry to the links cache.
        let canonical = entry.clone();
        // If the links cache is getting too full, enlarge the hash table.
        if self.number_entries > self.buckets.len() as u64 * 2 {
            self.grow_hash();
        }
        let hash = (entry.dev() ^ entry.ino64() as u64) as usize;
        let bucket = hash & (self.buckets.len() - 1);
        // If we could allocate the entry, record it.
        self.number_entries += 1;
        self.buckets[bucket].push(LinksEntry {
            canonical: Some(canonical),
            entry: None,
            hash,
            links: entry.nlink().wrapping_sub(1),
        });
        Some(bucket)
    }

    /// C: `grow_hash`.
    fn grow_hash(&mut self) {
        // Try to enlarge the bucket list.
        let new_size = self.buckets.len() * 2;
        let mut new_buckets: Vec<Vec<LinksEntry>> = Vec::with_capacity(new_size);
        new_buckets.resize_with(new_size, Vec::new);
        for old in self.buckets.iter_mut() {
            // Remove entries from the old bucket head first and push each as the new head.
            while let Some(le) = old.pop() {
                let bucket = le.hash & (new_size - 1);
                new_buckets[bucket].push(le);
            }
        }
        self.buckets = new_buckets;
    }

    /// `archive_entry_partial_links`: return the next canonical entry of a hardlink group whose
    /// remaining links were never seen, together with the number of missing links.
    pub fn partial_links(&mut self) -> (Option<Entry>, u32) {
        // Free a held entry.
        self.spare = None;
        if self.next_entry(NEXT_ENTRY_PARTIAL) {
            if let Some(le) = self.spare.as_mut() {
                return (le.canonical.take(), le.links);
            }
        }
        (None, 0)
    }
}

impl Drop for LinkResolver {
    /// `archive_entry_linkresolver_free`.
    fn drop(&mut self) {
        while self.next_entry(NEXT_ENTRY_ALL) {}
    }
}
