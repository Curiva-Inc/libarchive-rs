//! Status codes and per-archive error state.
//!
//! Every call on an archive returns a [`Status`] (or a count that is negative on failure). The usual test
//! is `status < Status::Warn` for "failed"; the message and `errno` are then on the archive:
//!
//! ```
//! use archive::{ArchiveRead, Status};
//!
//! let mut a = ArchiveRead::new();
//! a.support_format_all();
//! let status = a.open_memory(&b"not an archive"[..]);
//! assert_eq!(status, Status::Fatal);
//! assert!(status < Status::Warn);
//! assert_eq!(a.error_string(), Some("Unrecognized archive format"));
//! ```
//!
//! C: libarchive/archive.h (`ARCHIVE_OK` ... `ARCHIVE_FATAL`), archive_private.h
//! (`error`, `archive_error_number`, `error_string`), archive_platform.h
//! (`ARCHIVE_ERRNO_*`).

/// The libarchive return code. The discriminants are the exact C values and may
/// be cast with `as i32` for C-ABI use (`archive-capi`).
///
/// `RETRY < WARN < FAILED < FATAL` hold numerically exactly as in C, so the
/// idiom `if r < Status::Warn` stays `if (r as i32) < (Status::Warn as i32)`;
/// `Status` is `Ord` by *numeric value* (so `Fatal < Failed < Warn < Retry <
/// Ok < Eof`), which is what the C comparisons (`r < ARCHIVE_WARN`, `r1 < r`)
/// rely on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
pub enum Status {
    /// ARCHIVE_FATAL: no more operations are possible.
    Fatal = -30,
    /// ARCHIVE_FAILED: current operation cannot complete.
    Failed = -25,
    /// ARCHIVE_WARN: partial success.
    Warn = -20,
    /// ARCHIVE_RETRY: retry might succeed.
    Retry = -10,
    /// ARCHIVE_OK
    Ok = 0,
    /// ARCHIVE_EOF: found end of archive.
    Eof = 1,
}

pub const ARCHIVE_EOF: i32 = 1;
pub const ARCHIVE_OK: i32 = 0;
pub const ARCHIVE_RETRY: i32 = -10;
pub const ARCHIVE_WARN: i32 = -20;
pub const ARCHIVE_FAILED: i32 = -25;
pub const ARCHIVE_FATAL: i32 = -30;

impl Status {
    /// The C integer value.
    #[inline]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Map a raw C return code to a `Status`. Values that are not one of the six
    /// defined codes (only possible from foreign callbacks) are clamped to the
    /// nearest *worse* defined code: `> 0` is `Eof`, `-1..=-10` is `Retry`,
    /// `-11..=-20` `Warn`, `-21..=-25` `Failed`, anything lower `Fatal`.
    pub const fn from_code(c: i32) -> Status {
        if c > 0 {
            Status::Eof
        } else if c == 0 {
            Status::Ok
        } else if c >= -10 {
            Status::Retry
        } else if c >= -20 {
            Status::Warn
        } else if c >= -25 {
            Status::Failed
        } else {
            Status::Fatal
        }
    }

    /// `r == ARCHIVE_OK`
    #[inline]
    pub const fn is_ok(self) -> bool {
        matches!(self, Status::Ok)
    }

    /// `r < ARCHIVE_WARN` (failed or fatal; the C "this is an error" test).
    #[inline]
    pub const fn is_err(self) -> bool {
        (self as i32) < ARCHIVE_WARN
    }

    /// The numerically smaller of two statuses (C `err_combine`).
    #[inline]
    pub fn combine(self, other: Status) -> Status {
        if self < other {
            self
        } else {
            other
        }
    }
}

impl From<Status> for i32 {
    fn from(s: Status) -> i32 {
        s as i32
    }
}

/// `ARCHIVE_ERRNO_MISC`
pub const ARCHIVE_ERRNO_MISC: i32 = -1;
/// `ARCHIVE_ERRNO_PROGRAMMER` (`EINVAL`)
pub const ARCHIVE_ERRNO_PROGRAMMER: i32 = EINVAL;
/// `ARCHIVE_ERRNO_FILE_FORMAT` (`EILSEQ` on Linux)
pub const ARCHIVE_ERRNO_FILE_FORMAT: i32 = EILSEQ;

// Linux errno values used by the framework (LP64 Linux, the only supported host
// for these constants; the platform glue maps `std::io::Error::raw_os_error`).
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EEXIST: i32 = 17;
pub const ENOTDIR: i32 = 20;
pub const EINVAL: i32 = 22;
pub const ESPIPE: i32 = 29;
pub const ERANGE: i32 = 34;
pub const EILSEQ: i32 = 84;
pub const EOVERFLOW: i32 = 75;
pub const ENOSYS: i32 = 38;
pub const ENOSPC: i32 = 28;
pub const EFBIG: i32 = 27;

/// The error fields of `struct archive`: `archive_error_number` and the error
/// string (`a->error` / `a->error_string`).
///
/// `message == None` is C's `a->error == NULL`. `archive_error_string()` returns
/// `None` also when the message is the empty string (C tests `*a->error != '\0'`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorState {
    pub errno: i32,
    pub message: Option<String>,
}

impl ErrorState {
    /// `archive_clear_error`
    pub fn clear(&mut self) {
        self.errno = 0;
        self.message = None;
    }

    /// `archive_error_string`
    pub fn string(&self) -> Option<&str> {
        match &self.message {
            Some(s) if !s.is_empty() => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Map a `std::io::Error` to the errno C would have seen (`0` if it has none).
pub fn io_errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}
