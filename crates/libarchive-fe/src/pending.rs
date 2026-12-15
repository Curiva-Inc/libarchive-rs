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

/// `struct archive *` created by `archive_match_new()`.
pub struct ArchiveMatch {
    _p: (),
}

impl ArchiveMatch {
    pub fn new() -> ArchiveMatch { todo!() }
    pub fn include_pattern(&mut self, pattern: &str) -> Status { todo!() }
    pub fn exclude_pattern(&mut self, pattern: &str) -> Status { todo!() }
    pub fn include_pattern_from_file(&mut self, path: &str, null_separator: bool) -> Status { todo!() }
    pub fn exclude_pattern_from_file(&mut self, path: &str, null_separator: bool) -> Status { todo!() }
    /// `flag` = `ARCHIVE_MATCH_{MTIME,CTIME}|{NEWER,OLDER,EQUAL}`.
    pub fn include_date(&mut self, flag: i32, datestr: &str) -> Status { todo!() }
    pub fn include_file_time(&mut self, flag: i32, pathname: &str) -> Status { todo!() }
    pub fn exclude_entry(&mut self, flag: i32, entry: &mut Entry) -> Status { todo!() }
    pub fn excluded(&mut self, entry: &mut Entry) -> bool { todo!() }
    pub fn path_excluded(&mut self, entry: &mut Entry) -> bool { todo!() }
    /// Number of inclusion patterns not yet matched (negative on error).
    pub fn path_unmatched_inclusions(&mut self) -> i32 { todo!() }
    /// `archive_match_path_unmatched_inclusions_next`: `(status, pattern)`.
    pub fn path_unmatched_inclusions_next(&mut self) -> (Status, Option<String>) { todo!() }
    pub fn set_inclusion_recursion(&mut self, enabled: bool) -> Status { todo!() }
    pub fn error_string(&self) -> Option<String> { todo!() }
}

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

/// `archive_write_disk_new()` object: extracts entries onto the file system.
pub struct ArchiveWriteDisk {
    _p: (),
}

impl ArchiveWriteDisk {
    pub fn new() -> ArchiveWriteDisk { todo!() }
    pub fn set_options(&mut self, flags: i32) -> Status { todo!() }
    pub fn set_standard_lookup(&mut self) -> Status { todo!() }
    pub fn write_header(&mut self, entry: &mut Entry) -> Status { todo!() }
    pub fn write_data_block(&mut self, data: &[u8], offset: i64) -> isize { todo!() }
    pub fn write_data(&mut self, data: &[u8]) -> isize { todo!() }
    pub fn finish_entry(&mut self) -> Status { todo!() }
    pub fn close(&mut self) -> Status { todo!() }
    pub fn errno(&self) -> i32 { todo!() }
    pub fn error_string(&self) -> Option<String> { todo!() }
}

impl archive::read::extract::DiskWriter for ArchiveWriteDisk {
    fn set_options(&mut self, _flags: i32) -> Status { todo!() }
    fn set_skip_file(&mut self, dev: i64, ino: i64) { todo!() }
    fn write_header(&mut self, entry: &mut Entry) -> Status { ArchiveWriteDisk::write_header(self, entry) }
    fn write_data_block(&mut self, data: &[u8], offset: i64) -> isize { ArchiveWriteDisk::write_data_block(self, data, offset) }
    fn finish_entry(&mut self) -> Status { ArchiveWriteDisk::finish_entry(self) }
    fn errno(&self) -> i32 { ArchiveWriteDisk::errno(self) }
    fn error_string(&self) -> Option<String> { ArchiveWriteDisk::error_string(self) }
    fn free(self: Box<Self>) -> Status { Status::Ok }
}
