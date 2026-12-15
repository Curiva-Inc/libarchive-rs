//! PENDING: API contract of three `archive` pieces that have not landed on `main` yet
//! (`archive_match`, `archive_read_disk`, `archive_write_disk`).  The tools code against the types
//! below through `libarchive_fe::api`; every body is `todo!()`.  When the real modules land,
//! replace the `pub use pending::*` line in `api.rs` with the real paths and fix any signature
//! drift (method names follow the C names minus the `archive_<object>_` prefix).  Nothing else in
//! the tools should name `pending`.
#![allow(unused_variables, clippy::new_without_default)]

use archive::entry::Entry;
use archive::Status;
use std::cell::RefCell;
use std::fs::File;
use std::rc::Rc;

// ArchiveMatch landed (port/disk, archive::match_): re-exported instead of declared here.
pub use archive::match_::ArchiveMatch;

/// `archive_read_disk_new()` object: walks the file system and yields entries.
pub struct ArchiveReadDisk {
    _p: (),
}

pub type DiskCallback = Box<dyn FnMut(&mut ArchiveReadDisk, &mut Entry)>;
pub type DiskFilterCallback = Box<dyn FnMut(&mut ArchiveReadDisk, &mut Entry) -> bool>;

impl ArchiveReadDisk {
    pub fn new() -> ArchiveReadDisk { todo!() }
    pub fn set_symlink_physical(&mut self) -> Status { todo!() }
    pub fn set_symlink_logical(&mut self) -> Status { todo!() }
    pub fn set_symlink_hybrid(&mut self) -> Status { todo!() }
    pub fn set_standard_lookup(&mut self) -> Status { todo!() }
    pub fn set_behavior(&mut self, flags: i32) -> Status { todo!() }
    /// `archive_read_disk_set_matching(a, matching, excluded_func, client_data)`; `None` clears.
    pub fn set_matching(&mut self, matching: Option<Rc<RefCell<ArchiveMatch>>>, excluded: Option<DiskCallback>) -> Status { todo!() }
    /// `archive_read_disk_set_metadata_filter_callback`; the callback returns true to keep the entry.
    pub fn set_metadata_filter_callback(&mut self, f: Option<DiskFilterCallback>) -> Status { todo!() }
    pub fn open(&mut self, path: &str) -> Status { todo!() }
    pub fn descend(&mut self) -> Status { todo!() }
    pub fn can_descend(&self) -> bool { todo!() }
    pub fn current_filesystem_is_remote(&self) -> bool { todo!() }
    pub fn uname(&mut self, uid: i64) -> Option<String> { todo!() }
    pub fn gname(&mut self, gid: i64) -> Option<String> { todo!() }
    /// `archive_read_disk_entry_from_file(a, entry, fd, st)`; `fd` of `None` means stat by pathname.
    pub fn entry_from_file(&mut self, entry: &mut Entry, fd: Option<&File>) -> Status { todo!() }
    pub fn next_header2(&mut self, entry: &mut Entry) -> Status { todo!() }
    pub fn read_data_block(&mut self) -> (Status, Vec<u8>, i64) { todo!() }
    pub fn close(&mut self) -> Status { todo!() }
    pub fn errno(&self) -> i32 { todo!() }
    pub fn error_string(&self) -> Option<String> { todo!() }
}

// ArchiveWriteDisk landed (port/disk, archive::disk::write_disk).
pub use archive::disk::write_disk::ArchiveWriteDisk;
