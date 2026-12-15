//! L3 disk layer (archive_read_disk_*, archive_write_disk_*, archive_disk_acl_*, platform
//! xattr/acl/fflags). Owned by the disk worker; each file below is a stub until then.
//!
//! This is the only module tree of the crate that may contain `unsafe` (PORTING.md rule 4);
//! the disk worker flips the lint here with `#![allow(unsafe_code)]`.

#![allow(unsafe_code)]

pub mod acl;
pub mod read_disk;
pub mod read_disk_entry;
pub mod read_disk_lookup;
pub mod sys;
pub mod write_disk;
pub mod write_disk_lookup;
