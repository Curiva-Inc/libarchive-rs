//! Single import point of bsdcpio for the three disk/match types.  `ArchiveMatch` and
//! `ArchiveWriteDisk` are the real ports (branch port/disk); `ArchiveReadDisk` is still the
//! `libarchive_fe::api` contract stub until `archive_read_disk` lands.  Switching it is the
//! one `pub use` line below.

pub use archive::disk::write_disk::ArchiveWriteDisk;
pub use archive::match_::ArchiveMatch;
pub use libarchive_fe::api::ArchiveReadDisk;
