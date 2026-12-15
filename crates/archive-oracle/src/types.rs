//! Plain-data types of the oracle wrapper API (stable; see docs/oracle.md).

use crate::ffi;
use std::fmt;
use std::ops::Deref;

/// Raw bytes (pathnames, error strings and data are not necessarily UTF-8).
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    pub fn lossy(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}
impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() > 96 {
            write!(
                f,
                "b{:?}..(+{} bytes)",
                String::from_utf8_lossy(&self.0[..96]),
                self.0.len() - 96
            )
        } else {
            write!(f, "b{:?}", String::from_utf8_lossy(&self.0))
        }
    }
}
impl From<&str> for Bytes {
    fn from(s: &str) -> Self {
        Bytes(s.as_bytes().to_vec())
    }
}
impl From<&[u8]> for Bytes {
    fn from(s: &[u8]) -> Self {
        Bytes(s.to_vec())
    }
}
impl From<Vec<u8>> for Bytes {
    fn from(s: Vec<u8>) -> Self {
        Bytes(s)
    }
}

/// Result of one libarchive call: `ARCHIVE_*` code plus the archive's `errno` and
/// `archive_error_string` at that moment (`None` when the library has no message).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub code: i32,
    pub errno: i32,
    pub message: Option<Bytes>,
}

/// A time with nanoseconds, as `archive_entry_<x>` / `archive_entry_<x>_nsec` expose it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

/// A string field of an entry in every encoding the entry API offers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrField {
    /// `archive_entry_<x>()` (multibyte, current locale: C/UTF-8).
    pub mbs: Option<Bytes>,
    /// `archive_entry_<x>_utf8()` (absent for `sourcepath`).
    pub utf8: Option<Bytes>,
    /// `archive_entry_<x>_w()` as `wchar_t` code units.
    pub wide: Option<Vec<u32>>,
}

/// One ACL entry as returned by `archive_entry_acl_next`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclEntry {
    pub atype: i32,
    pub permset: i32,
    pub tag: i32,
    pub qual: i32,
    pub name: Option<Bytes>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclRecord {
    /// `archive_entry_acl_types`
    pub types: i32,
    /// `archive_entry_acl_count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS|DEFAULT|NFS4)` is the length of `entries`.
    pub entries: Vec<AclEntry>,
    /// `archive_entry_acl_to_text` (POSIX.1e flags) and NFS4 flags; `None` when the library returned NULL.
    pub text_posix1e: Option<Bytes>,
    pub text_nfs4: Option<Bytes>,
}

/// Every metadata field an entry exposes, as read from the C `archive_entry`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryRecord {
    pub pathname: StrField,
    pub sourcepath: StrField,
    pub hardlink: StrField,
    pub symlink: StrField,
    pub uname: StrField,
    pub gname: StrField,
    pub filetype: u32,
    pub mode: u32,
    pub perm: u32,
    pub strmode: Bytes,
    pub uid: i64,
    pub gid: i64,
    pub size: Option<i64>,
    pub atime: Option<Timespec>,
    pub birthtime: Option<Timespec>,
    pub ctime: Option<Timespec>,
    pub mtime: Option<Timespec>,
    pub dev: Option<u64>,
    pub devmajor: u64,
    pub devminor: u64,
    pub ino: Option<i64>,
    pub nlink: u32,
    pub rdev: u64,
    pub rdevmajor: u64,
    pub rdevminor: u64,
    pub fflags_set: u64,
    pub fflags_clear: u64,
    pub fflags_text: Option<Bytes>,
    pub is_data_encrypted: bool,
    pub is_metadata_encrypted: bool,
    pub is_encrypted: bool,
    pub symlink_type: i32,
    pub xattrs: Vec<(Bytes, Bytes)>,
    pub sparse: Vec<(i64, i64)>,
    /// `(name, digest)` for md5, rmd160, sha1, sha256, sha384, sha512; `None` = not set.
    pub digests: Vec<(&'static str, Option<Vec<u8>>)>,
    pub acl: AclRecord,
    pub mac_metadata: Option<Bytes>,
}

/// How entry data is pulled from the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataMode {
    /// Skip data (`archive_read_data_skip` implied by `next_header`).
    None,
    /// `archive_read_data_block` until EOF; keeps block boundaries and offsets.
    Blocks,
    /// `archive_read_data` in `buf` byte reads (holes are zero-filled by the library).
    Read(usize),
}

/// One entry as returned by the reader loop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadEntry {
    /// Status of the `archive_read_next_header(2)` call that produced this entry.
    pub header: Status,
    pub entry: EntryRecord,
    /// `archive_format()` / `archive_format_name()` right after the header.
    pub format_code: i32,
    pub format_name: Option<Bytes>,
    /// Concatenated data (holes zero-filled), as `archive_read_data` would deliver it.
    pub data: Vec<u8>,
    /// `(offset, bytes)` per block for [`DataMode::Blocks`].
    pub blocks: Vec<(i64, Vec<u8>)>,
    /// Non-OK status that ended data reading (`ARCHIVE_EOF` is not recorded).
    pub data_error: Option<Status>,
}

#[derive(Clone, Debug)]
pub struct ReadOptions {
    /// Format names to enable; empty = `archive_read_support_format_all`.
    /// Accepted: all, 7zip, ar, cab, cpio, empty, gnutar, iso9660, lha, mtree, rar, rar5, raw, tar,
    /// warc, xar, zip, zip_seekable, zip_streamable.
    pub formats: Vec<String>,
    /// Filter names to enable; empty = `archive_read_support_filter_all`.
    /// Accepted: all, bzip2, compress, gzip, grzip, lrzip, lz4, lzip, lzma, lzop, none, rpm, uu, xz, zstd.
    pub filters: Vec<String>,
    pub passphrases: Vec<String>,
    /// Strings for `archive_read_set_options`, e.g. `"zip:hdrcharset=UTF-8"`.
    pub options: Vec<String>,
    /// `archive_read_open_memory2` read size; `None` = whole buffer (`archive_read_open_memory`).
    pub chunk_size: Option<usize>,
    pub data_mode: DataMode,
    /// Use `archive_read_next_header2` with a reused entry instead of `archive_read_next_header`.
    pub header2: bool,
    /// Stop after this many header calls (guards against endless RETRY/FAILED loops).
    pub max_entries: usize,
    /// `archive_read_set_format(code)` before opening (`None` = auto detect).
    pub set_format: Option<i32>,
}

impl Default for ReadOptions {
    fn default() -> Self {
        ReadOptions {
            formats: Vec::new(),
            filters: Vec::new(),
            passphrases: Vec::new(),
            options: Vec::new(),
            chunk_size: None,
            data_mode: DataMode::Blocks,
            header2: false,
            max_entries: 100_000,
            set_format: None,
        }
    }
}

/// Outcome of reading a whole archive from memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadReport {
    /// Statuses of the setup calls that were not `ARCHIVE_OK` (`call`, status); open failures included.
    pub setup_errors: Vec<(String, Status)>,
    pub entries: Vec<ReadEntry>,
    /// Status that terminated the header loop (`ARCHIVE_EOF` on a clean read).
    pub end: Status,
    /// Final `archive_format`/`archive_format_name`.
    pub format_code: i32,
    pub format_name: Option<Bytes>,
    /// `(archive_filter_code, archive_filter_name)` for filters `0..archive_filter_count`.
    pub filters: Vec<(i32, Option<Bytes>)>,
    pub file_count: i32,
    pub close: Status,
}

/// Content of a regular file / special entry to write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntrySpec {
    pub pathname: Option<Bytes>,
    /// `AE_IFREG`, `AE_IFDIR`, `AE_IFLNK`, `AE_IFCHR`, `AE_IFBLK`, `AE_IFIFO`, `AE_IFSOCK`.
    pub filetype: u32,
    pub perm: u32,
    pub uid: i64,
    pub gid: i64,
    pub uname: Option<Bytes>,
    pub gname: Option<Bytes>,
    pub size: Option<i64>,
    pub atime: Option<Timespec>,
    pub birthtime: Option<Timespec>,
    pub ctime: Option<Timespec>,
    pub mtime: Option<Timespec>,
    pub hardlink: Option<Bytes>,
    pub symlink: Option<Bytes>,
    pub symlink_type: Option<i32>,
    pub dev: Option<u64>,
    pub ino: Option<i64>,
    pub nlink: Option<u32>,
    pub rdevmajor: u64,
    pub rdevminor: u64,
    pub fflags_text: Option<Bytes>,
    pub xattrs: Vec<(Bytes, Bytes)>,
    /// `(offset, length)` sparse map (`archive_entry_sparse_add_entry`).
    pub sparse: Vec<(i64, i64)>,
    /// Entry ACL entries: `(type, permset, tag, qual, name)`.
    pub acl: Vec<AclEntry>,
    pub mac_metadata: Option<Bytes>,
    /// `Some(..)` selects encrypted-entry flags where the format supports them (unused by default).
    pub data: Vec<u8>,
    /// How `data` is handed to the writer.
    pub write_mode: WriteMode,
}

impl EntrySpec {
    /// A regular file with the given path and content (mode 0644, mtime 0).
    pub fn file(path: &str, data: &[u8]) -> Self {
        EntrySpec {
            pathname: Some(path.into()),
            filetype: ffi::AE_IFREG as u32,
            perm: 0o644,
            size: Some(data.len() as i64),
            mtime: Some(Timespec::default()),
            data: data.to_vec(),
            ..Default::default()
        }
    }
    /// A directory (mode 0755, mtime 0).
    pub fn dir(path: &str) -> Self {
        EntrySpec {
            pathname: Some(path.into()),
            filetype: ffi::AE_IFDIR as u32,
            perm: 0o755,
            size: Some(0),
            mtime: Some(Timespec::default()),
            ..Default::default()
        }
    }
    /// A symbolic link.
    pub fn symlink(path: &str, target: &str) -> Self {
        EntrySpec {
            pathname: Some(path.into()),
            filetype: ffi::AE_IFLNK as u32,
            perm: 0o777,
            size: Some(0),
            mtime: Some(Timespec::default()),
            symlink: Some(target.into()),
            ..Default::default()
        }
    }
    /// A hard link to `target` (a regular-file entry carrying `target` as `archive_entry_hardlink`).
    pub fn hardlink(path: &str, target: &str) -> Self {
        EntrySpec {
            pathname: Some(path.into()),
            filetype: ffi::AE_IFREG as u32,
            perm: 0o644,
            size: Some(0),
            mtime: Some(Timespec::default()),
            hardlink: Some(target.into()),
            ..Default::default()
        }
    }
}

/// How an entry's data is passed to `archive_write_data*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WriteMode {
    /// One `archive_write_data` call with the whole buffer.
    #[default]
    Whole,
    /// `archive_write_data` in pieces of this many bytes.
    Chunked(usize),
    /// `archive_write_data_block` with one block per `EntrySpec::sparse` extent, taking bytes from `data`.
    Blocks,
}

#[derive(Clone, Debug)]
pub struct WriteOptions {
    /// `archive_write_set_format_by_name` name: `pax`, `ustar`, `gnutar`, `v7tar`, `zip`, `7zip`, `cpio`,
    /// `newc`, `odc`, `bin`, `ar_bsd`, `ar_svr4`, `iso9660`, `mtree`, `xar`, `warc`, `shar`, `raw`, ...
    pub format: String,
    /// `archive_write_add_filter_by_name` names in order: `gzip`, `bzip2`, `xz`, `lzma`, `lz4`, `zstd`,
    /// `compress`, `uuencode`, `b64encode`, `lzip`, `lrzip`, `lzop`, `grzip`, `none`.
    pub filters: Vec<String>,
    /// Strings for `archive_write_set_options`, e.g. `"zip:compression=deflate"`.
    pub options: Vec<String>,
    pub passphrase: Option<String>,
    pub bytes_per_block: Option<i32>,
    pub bytes_in_last_block: Option<i32>,
    /// `archive_write_set_format_option`-style `(module, option, value)` triples.
    pub format_options: Vec<(Option<String>, String, Option<String>)>,
    /// `archive_write_set_filter_option`-style `(module, option, value)` triples.
    pub filter_options: Vec<(Option<String>, String, Option<String>)>,
    /// Use `archive_write_open_memory` with this fixed output cap (`None` = grow, via a callback sink).
    pub memory_cap: Option<usize>,
}

impl WriteOptions {
    pub fn new(format: &str) -> Self {
        WriteOptions {
            format: format.to_string(),
            filters: Vec::new(),
            options: Vec::new(),
            passphrase: None,
            bytes_per_block: None,
            bytes_in_last_block: None,
            format_options: Vec::new(),
            filter_options: Vec::new(),
            memory_cap: None,
        }
    }
    pub fn filter(mut self, f: &str) -> Self {
        self.filters.push(f.to_string());
        self
    }
    pub fn option(mut self, o: &str) -> Self {
        self.options.push(o.to_string());
        self
    }
}

/// Outcome of writing a whole archive to memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteReport {
    /// The archive bytes produced (also on error: whatever was emitted before the failure).
    pub bytes: Vec<u8>,
    /// Every call whose status was not `ARCHIVE_OK` (or, for data writes, negative): `(call, entry index, status)`.
    pub errors: Vec<(String, Option<usize>, Status)>,
    /// `archive_format()` / `archive_format_name()` after setup.
    pub format_code: i32,
    pub format_name: Option<Bytes>,
    pub close: Status,
}

impl WriteReport {
    /// First failing call, if any.
    pub fn first_error(&self) -> Option<&(String, Option<usize>, Status)> {
        self.errors.first()
    }
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty() && self.close.code == ffi::ARCHIVE_OK
    }
}

impl ReadReport {
    /// The C tar reader stamps every entry with `dev = 1 + default_dev` and `ino = ++default_inode`
    /// where `default_inode`/`default_dev` are process-wide statics (archive_read_support_format_tar.c:527;
    /// `default_dev` advances every 65535 entries), so the synthetic inode and device depend on how many tar
    /// entries this *process* has read before (and the Rust port keeps the same statics).  Call this before
    /// comparing two reads of tar-family archives: it clears `ino`, `dev` and `devmajor`/`devminor` on every
    /// entry whose format is in the TAR family (values carried explicitly by a pax header are lost too).
    pub fn mask_tar_synthetic_ino(mut self) -> Self {
        for e in &mut self.entries {
            if (e.format_code as i64 & ffi::ARCHIVE_FORMAT_BASE_MASK as i64)
                == ffi::ARCHIVE_FORMAT_TAR as i64
            {
                e.entry.ino = None;
                e.entry.dev = None;
                e.entry.devmajor = 0;
                e.entry.devminor = 0;
            }
        }
        self
    }
}
