//! Stub (in progress).
use crate::disk::write_disk::ArchiveWriteDisk;
use crate::entry::acl::ArchiveAcl;
use crate::error::Status;

pub fn set_acls(_a: &mut ArchiveWriteDisk, _fd: i32, _name: &[u8], _acl: &ArchiveAcl, _mode: u32) -> Status {
    Status::Ok
}
