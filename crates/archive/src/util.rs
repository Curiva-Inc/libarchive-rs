//! `struct archive` (the common header of every archive object), the constants
//! of `archive.h`, and the helpers of archive_util.c.
//!
//! [`Archive`] is what [`crate::ArchiveRead`] and [`crate::ArchiveWrite`] deref to: `error_string()`,
//! `errno()`, `format()` (an `ARCHIVE_FORMAT_*` code), `format_name()` and `file_count()` live here.
//! Compare a format with its family through the base mask:
//! `a.format() & ARCHIVE_FORMAT_BASE_MASK == ARCHIVE_FORMAT_TAR`.
//!
//! C: libarchive/archive_private.h, archive_util.c, archive.h

use std::borrow::Cow;
use std::fs::File;

use crate::error::*;

// ---------------------------------------------------------------------------
// archive.h constants
// ---------------------------------------------------------------------------

pub const ARCHIVE_VERSION_NUMBER: i32 = 3_008_004;
pub const ARCHIVE_VERSION_ONLY_STRING: &str = "3.8.4";
pub const ARCHIVE_VERSION_STRING: &str = "libarchive 3.8.4";

pub const ARCHIVE_WRITE_MAGIC: u32 = 0xb0c5_c0de;
pub const ARCHIVE_READ_MAGIC: u32 = 0x00de_b0c5;
pub const ARCHIVE_WRITE_DISK_MAGIC: u32 = 0xc001_b0c5;
pub const ARCHIVE_READ_DISK_MAGIC: u32 = 0x0bad_b0c5;
pub const ARCHIVE_MATCH_MAGIC: u32 = 0x0cad_11c9;

pub const ARCHIVE_STATE_NEW: u32 = 1;
pub const ARCHIVE_STATE_HEADER: u32 = 2;
pub const ARCHIVE_STATE_DATA: u32 = 4;
pub const ARCHIVE_STATE_EOF: u32 = 0x10;
pub const ARCHIVE_STATE_CLOSED: u32 = 0x20;
pub const ARCHIVE_STATE_FATAL: u32 = 0x8000;
pub const ARCHIVE_STATE_ANY: u32 = 0xFFFF & !ARCHIVE_STATE_FATAL;

pub const ARCHIVE_FILTER_NONE: i32 = 0;
pub const ARCHIVE_FILTER_GZIP: i32 = 1;
pub const ARCHIVE_FILTER_BZIP2: i32 = 2;
pub const ARCHIVE_FILTER_COMPRESS: i32 = 3;
pub const ARCHIVE_FILTER_PROGRAM: i32 = 4;
pub const ARCHIVE_FILTER_LZMA: i32 = 5;
pub const ARCHIVE_FILTER_XZ: i32 = 6;
pub const ARCHIVE_FILTER_UU: i32 = 7;
pub const ARCHIVE_FILTER_RPM: i32 = 8;
pub const ARCHIVE_FILTER_LZIP: i32 = 9;
pub const ARCHIVE_FILTER_LRZIP: i32 = 10;
pub const ARCHIVE_FILTER_LZOP: i32 = 11;
pub const ARCHIVE_FILTER_GRZIP: i32 = 12;
pub const ARCHIVE_FILTER_LZ4: i32 = 13;
pub const ARCHIVE_FILTER_ZSTD: i32 = 14;

pub const ARCHIVE_FORMAT_BASE_MASK: i32 = 0xff0000;
pub const ARCHIVE_FORMAT_CPIO: i32 = 0x10000;
pub const ARCHIVE_FORMAT_CPIO_POSIX: i32 = ARCHIVE_FORMAT_CPIO | 1;
pub const ARCHIVE_FORMAT_CPIO_BIN_LE: i32 = ARCHIVE_FORMAT_CPIO | 2;
pub const ARCHIVE_FORMAT_CPIO_BIN_BE: i32 = ARCHIVE_FORMAT_CPIO | 3;
pub const ARCHIVE_FORMAT_CPIO_SVR4_NOCRC: i32 = ARCHIVE_FORMAT_CPIO | 4;
pub const ARCHIVE_FORMAT_CPIO_SVR4_CRC: i32 = ARCHIVE_FORMAT_CPIO | 5;
pub const ARCHIVE_FORMAT_CPIO_AFIO_LARGE: i32 = ARCHIVE_FORMAT_CPIO | 6;
pub const ARCHIVE_FORMAT_CPIO_PWB: i32 = ARCHIVE_FORMAT_CPIO | 7;
pub const ARCHIVE_FORMAT_SHAR: i32 = 0x20000;
pub const ARCHIVE_FORMAT_SHAR_BASE: i32 = ARCHIVE_FORMAT_SHAR | 1;
pub const ARCHIVE_FORMAT_SHAR_DUMP: i32 = ARCHIVE_FORMAT_SHAR | 2;
pub const ARCHIVE_FORMAT_TAR: i32 = 0x30000;
pub const ARCHIVE_FORMAT_TAR_USTAR: i32 = ARCHIVE_FORMAT_TAR | 1;
pub const ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE: i32 = ARCHIVE_FORMAT_TAR | 2;
pub const ARCHIVE_FORMAT_TAR_PAX_RESTRICTED: i32 = ARCHIVE_FORMAT_TAR | 3;
pub const ARCHIVE_FORMAT_TAR_GNUTAR: i32 = ARCHIVE_FORMAT_TAR | 4;
pub const ARCHIVE_FORMAT_ISO9660: i32 = 0x40000;
pub const ARCHIVE_FORMAT_ISO9660_ROCKRIDGE: i32 = ARCHIVE_FORMAT_ISO9660 | 1;
pub const ARCHIVE_FORMAT_ZIP: i32 = 0x50000;
pub const ARCHIVE_FORMAT_EMPTY: i32 = 0x60000;
pub const ARCHIVE_FORMAT_AR: i32 = 0x70000;
pub const ARCHIVE_FORMAT_AR_GNU: i32 = ARCHIVE_FORMAT_AR | 1;
pub const ARCHIVE_FORMAT_AR_BSD: i32 = ARCHIVE_FORMAT_AR | 2;
pub const ARCHIVE_FORMAT_MTREE: i32 = 0x80000;
pub const ARCHIVE_FORMAT_RAW: i32 = 0x90000;
pub const ARCHIVE_FORMAT_XAR: i32 = 0xA0000;
pub const ARCHIVE_FORMAT_LHA: i32 = 0xB0000;
pub const ARCHIVE_FORMAT_CAB: i32 = 0xC0000;
pub const ARCHIVE_FORMAT_RAR: i32 = 0xD0000;
pub const ARCHIVE_FORMAT_7ZIP: i32 = 0xE0000;
pub const ARCHIVE_FORMAT_WARC: i32 = 0xF0000;
pub const ARCHIVE_FORMAT_RAR_V5: i32 = 0x100000;

pub const ARCHIVE_READ_FORMAT_CAPS_NONE: i32 = 0;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA: i32 = 1 << 0;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA: i32 = 1 << 1;
pub const ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED: i32 = -2;
pub const ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW: i32 = -1;

// archive_write_disk / archive_read_extract flags (shared by the L3 disk workers).
pub const ARCHIVE_EXTRACT_OWNER: i32 = 0x0001;
pub const ARCHIVE_EXTRACT_PERM: i32 = 0x0002;
pub const ARCHIVE_EXTRACT_TIME: i32 = 0x0004;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE: i32 = 0x0008;
pub const ARCHIVE_EXTRACT_UNLINK: i32 = 0x0010;
pub const ARCHIVE_EXTRACT_ACL: i32 = 0x0020;
pub const ARCHIVE_EXTRACT_FFLAGS: i32 = 0x0040;
pub const ARCHIVE_EXTRACT_XATTR: i32 = 0x0080;
pub const ARCHIVE_EXTRACT_SECURE_SYMLINKS: i32 = 0x0100;
pub const ARCHIVE_EXTRACT_SECURE_NODOTDOT: i32 = 0x0200;
pub const ARCHIVE_EXTRACT_NO_AUTODIR: i32 = 0x0400;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER: i32 = 0x0800;
pub const ARCHIVE_EXTRACT_SPARSE: i32 = 0x1000;
pub const ARCHIVE_EXTRACT_MAC_METADATA: i32 = 0x2000;
pub const ARCHIVE_EXTRACT_NO_HFS_COMPRESSION: i32 = 0x4000;
pub const ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED: i32 = 0x8000;
pub const ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS: i32 = 0x10000;
pub const ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS: i32 = 0x20000;
pub const ARCHIVE_EXTRACT_SAFE_WRITES: i32 = 0x40000;

pub const ARCHIVE_READDISK_RESTORE_ATIME: i32 = 0x0001;
pub const ARCHIVE_READDISK_HONOR_NODUMP: i32 = 0x0002;
pub const ARCHIVE_READDISK_MAC_COPYFILE: i32 = 0x0004;
pub const ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS: i32 = 0x0008;
pub const ARCHIVE_READDISK_NO_XATTR: i32 = 0x0010;
pub const ARCHIVE_READDISK_NO_ACL: i32 = 0x0020;
pub const ARCHIVE_READDISK_NO_FFLAGS: i32 = 0x0040;
pub const ARCHIVE_READDISK_NO_SPARSE: i32 = 0x0080;

/// `SEEK_SET` / `SEEK_CUR` / `SEEK_END` (Linux values), as used by the seek callbacks.
pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

// ---------------------------------------------------------------------------
// struct archive
// ---------------------------------------------------------------------------

/// The part of `struct archive` shared by `ArchiveRead`, `ArchiveWrite` and the
/// disk/match objects. Embedded as the public field `archive` of each of them;
/// `ArchiveRead`/`ArchiveWrite` also `Deref` to it, so `ar.set_error(..)`,
/// `ar.state`, `ar.file_count` work directly.
#[derive(Debug)]
pub struct Archive {
    /// One of the `ARCHIVE_*_MAGIC` values (identifies the kind of object).
    pub magic: u32,
    /// One of the `ARCHIVE_STATE_*` values.
    pub state: u32,
    /// `archive_format()` (an `ARCHIVE_FORMAT_*` value, 0 until known).
    pub archive_format: i32,
    /// `archive_format_name()` (`None` is C's NULL).
    pub archive_format_name: Option<Cow<'static, str>>,
    /// `archive_file_count()`
    pub file_count: i32,
    /// `archive_errno()` and `archive_error_string()`.
    pub error: ErrorState,
    /// Current ACP/OEM code page and charset name (see `crate::string`).
    pub current_code: Option<String>,
    pub current_codepage: u32,
    pub current_oemcp: u32,
    /// Used by `archive_read_data` to track blocks and copy data to client buffers
    /// (the C `read_data_block` pointer is `read_data_buf[read_data_pos..]`).
    pub read_data_buf: Vec<u8>,
    pub read_data_pos: usize,
    pub read_data_offset: i64,
    pub read_data_output_offset: i64,
    pub read_data_remaining: usize,
    /// Set by `archive_read_data` for formats/filters that can seek: the number
    /// of bytes requested by the client read.
    pub read_data_is_posix_read: bool,
    pub read_data_requested: usize,
    /// `skip_file_set/dev/ino` of `archive_read` and `archive_write`: dev/ino of
    /// the archive being read/written (never extract/add the archive to itself).
    pub skip_file: Option<(i64, i64)>,
}

impl Archive {
    /// A fresh object header: `state = NEW`, nothing set (C `calloc` + magic/state).
    pub fn new(magic: u32) -> Archive {
        Archive {
            magic,
            state: ARCHIVE_STATE_NEW,
            archive_format: 0,
            archive_format_name: None,
            file_count: 0,
            error: ErrorState::default(),
            current_code: None,
            current_codepage: 0,
            current_oemcp: 0,
            read_data_buf: Vec::new(),
            read_data_pos: 0,
            read_data_offset: 0,
            read_data_output_offset: 0,
            read_data_remaining: 0,
            read_data_is_posix_read: false,
            read_data_requested: 0,
            skip_file: None,
        }
    }

    /// `archive_set_error(a, error_number, "%s", msg)`
    pub fn set_error(&mut self, error_number: i32, msg: impl Into<String>) {
        self.error.errno = error_number;
        self.error.message = Some(msg.into());
    }

    /// `archive_set_error(a, error_number, NULL)`: set errno, leave the string NULL.
    pub fn set_errno_only(&mut self, error_number: i32) {
        self.error.errno = error_number;
        self.error.message = None;
    }

    /// `archive_clear_error`
    pub fn clear_error(&mut self) {
        self.error.clear();
    }

    /// `archive_copy_error(dest=self, src)`
    pub fn copy_error_from(&mut self, src: &Archive) {
        self.error.errno = src.error.errno;
        // C copies `error_string` (possibly empty) and points `error` at it,
        // so the destination's `a->error` is non-NULL even if `src->error` was.
        self.error.message = Some(src.error.message.clone().unwrap_or_default());
    }

    /// `archive_errno`
    pub fn errno(&self) -> i32 {
        self.error.errno
    }

    /// `archive_error_string`
    pub fn error_string(&self) -> Option<&str> {
        self.error.string()
    }

    /// `archive_file_count`
    pub fn file_count(&self) -> i32 {
        self.file_count
    }

    /// `archive_format`
    pub fn format(&self) -> i32 {
        self.archive_format
    }

    /// `archive_format_name`
    pub fn format_name(&self) -> Option<&str> {
        self.archive_format_name.as_deref()
    }

    /// `__archive_reset_read_data`
    pub fn reset_read_data(&mut self) {
        self.read_data_output_offset = 0;
        self.read_data_remaining = 0;
        self.read_data_is_posix_read = false;
        self.read_data_requested = 0;
        self.read_data_buf.clear();
        self.read_data_pos = 0;
        self.read_data_offset = 0;
    }
}

/// `archive_set_error(a, errno, fmt, ...)` with Rust formatting.
///
/// `a` is anything with a `set_error(i32, String)` method (`Archive`, or an
/// `ArchiveRead`/`ArchiveWrite` through `Deref`).
#[macro_export]
macro_rules! archive_set_error {
    ($a:expr, $errno:expr, $($arg:tt)+) => {
        $a.set_error($errno, ::std::format!($($arg)+))
    };
}

// ---------------------------------------------------------------------------
// archive_util.c
// ---------------------------------------------------------------------------

/// `archive_version_number`
pub fn archive_version_number() -> i32 {
    ARCHIVE_VERSION_NUMBER
}

/// `archive_version_string`
pub fn archive_version_string() -> &'static str {
    ARCHIVE_VERSION_STRING
}

/// `archive_version_details` (libarchive 3.8.4 with no external codec libraries:
/// every codec is a Rust crate, so there are no `zlib/`, `liblzma/`... components).
pub fn archive_version_details() -> String {
    ARCHIVE_VERSION_STRING.to_string()
}

/// `archive_utility_string_sort`: sort `strings` bytewise (C `strcmp`).
pub fn archive_utility_string_sort(strings: &mut [String]) -> Status {
    strings.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Status::Ok
}

/// `__archive_get_tempdir`: `$TMPDIR` (unless setuid/setgid) else `/tmp`, always
/// with a trailing `/`.
pub fn archive_get_tempdir() -> String {
    // DEVIATION: the C skips $TMPDIR when running setuid/setgid (`issetugid`);
    // detecting that needs `libc`, so the port always honours TMPDIR.
    let mut tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    if tmp.is_empty() || !tmp.ends_with('/') {
        tmp.push('/');
    }
    tmp
}

fn random_bytes(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    // Fallback: std's per-process random hasher keys.
    use std::hash::{BuildHasher, Hasher};
    let mut i = 0;
    while i < buf.len() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(i);
        for b in h.finish().to_le_bytes() {
            if i < buf.len() {
                buf[i] = b;
                i += 1;
            }
        }
    }
}

const TEMP_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// `__archive_mktemp`: create an anonymous (already unlinked) read/write
/// temporary file in `tmpdir` (default: [`archive_get_tempdir`]).
pub fn archive_mktemp(tmpdir: Option<&str>) -> std::io::Result<File> {
    use crate::plat::OpenOptionsExt;
    let mut dir = match tmpdir {
        None => archive_get_tempdir(),
        Some(d) => d.to_string(),
    };
    if dir.is_empty() || !dir.ends_with('/') {
        dir.push('/');
    }
    // DEVIATION: the C first tries O_TMPFILE; we always use create_new + unlink.
    loop {
        let mut rnd = [0u8; 10];
        random_bytes(&mut rnd);
        let name: String = rnd
            .iter()
            .map(|b| TEMP_ALPHABET[(*b as usize) % TEMP_ALPHABET.len()] as char)
            .collect();
        let path = format!("{dir}libarchive_{name}");
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => {
                let _ = std::fs::remove_file(&path);
                return Ok(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// `__archive_mkstemp`: `template` ends in a run of `X`; replaces it with random
/// characters and creates the file (mode 0600). Returns the open file and the
/// resulting path.
pub fn archive_mkstemp(template: &str) -> std::io::Result<(File, String)> {
    use crate::plat::OpenOptionsExt;
    let xs = template.bytes().rev().take_while(|&b| b == b'X').count();
    if xs == 0 {
        return Err(std::io::Error::from_raw_os_error(EINVAL));
    }
    let prefix = &template[..template.len() - xs];
    loop {
        let mut rnd = vec![0u8; xs];
        random_bytes(&mut rnd);
        let name: String = rnd
            .iter()
            .map(|b| TEMP_ALPHABET[(*b as usize) % TEMP_ALPHABET.len()] as char)
            .collect();
        let path = format!("{prefix}{name}");
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// `__archive_errx`: print a fatal internal error and exit.
pub fn archive_errx(retvalue: i32, msg: &str) -> ! {
    eprintln!("Fatal Internal Error in libarchive: {msg}");
    std::process::exit(retvalue)
}
