//! Formerly the PENDING contract of `archive_match`, `archive_read_disk` and `archive_write_disk`;
//! all three have landed (port/disk), so this module now only re-exports the real types.
//! DEVIATION from the contract: the real read-disk callbacks receive `&Archive` (not the disk
//! object), so `descend` cannot be requested from inside them; bsdtar emulates the
//! excluded/metadata-filter callbacks itself (see crates/bsdtar/src/write.rs).

pub use archive::disk::read_disk::ArchiveReadDisk;
pub use archive::disk::write_disk::ArchiveWriteDisk;
pub use archive::match_::ArchiveMatch;
