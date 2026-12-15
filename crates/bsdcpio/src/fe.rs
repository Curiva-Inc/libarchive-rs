//! Single import point of bsdcpio for the three disk/match types.  `ArchiveMatch` and
//! `ArchiveWriteDisk` are the real ports (branch port/disk); `ArchiveReadDisk` too (all three
//! are real ports on port/disk).

pub use archive::disk::read_disk::ArchiveReadDisk;
pub use archive::disk::write_disk::ArchiveWriteDisk;
pub use archive::match_::ArchiveMatch;
