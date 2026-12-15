//! `lafe_err`: program name and the `lafe_warnc` / `lafe_errc` diagnostics.
//!
//! C: libarchive/libarchive_fe/lafe_err.c

use std::fmt;
use std::io::Write;
use std::sync::Mutex;

static PROGNAME: Mutex<String> = Mutex::new(String::new());

/// `lafe_getprogname`.
pub fn getprogname() -> String {
    PROGNAME.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `lafe_setprogname(name, defaultname)`: keeps the part of `name` after the last `/`.
pub fn setprogname(name: Option<&str>, defaultname: &str) {
    // C: libarchive/libarchive_fe/lafe_err.c:30
    let name = name.unwrap_or(defaultname);
    let base = match name.rfind('/') {
        Some(i) => &name[i + 1..],
        None => name,
    };
    *PROGNAME.lock().unwrap_or_else(|e| e.into_inner()) = base.to_string();
}

/// `strerror(code)` text as glibc prints it (no `(os error N)` suffix).
pub fn strerror(code: i32) -> String {
    let s = std::io::Error::from_raw_os_error(code).to_string();
    match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// `lafe_vwarnc`: `"<prog>: <message>[: <strerror>]\n"` on stderr, written in one `write`.
pub fn vwarnc(code: i32, args: fmt::Arguments<'_>) {
    // C: libarchive/libarchive_fe/lafe_err.c:55
    let mut line = format!("{}: {}", getprogname(), args);
    if code != 0 {
        line.push_str(": ");
        line.push_str(&strerror(code));
    }
    line.push('\n');
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(line.as_bytes());
    let _ = e.flush();
}

/// `lafe_warnc(code, fmt, ...)`.
#[macro_export]
macro_rules! lafe_warnc {
    ($code:expr, $($arg:tt)*) => {
        $crate::err::vwarnc($code, format_args!($($arg)*))
    };
}

/// `lafe_errc(eval, code, fmt, ...)`: warn, flush stdout, exit with `eval`.
#[macro_export]
macro_rules! lafe_errc {
    ($eval:expr, $code:expr, $($arg:tt)*) => {
        $crate::err::errc($eval, $code, format_args!($($arg)*))
    };
}

/// Function behind [`lafe_errc!`].
pub fn errc(eval: i32, code: i32, args: fmt::Arguments<'_>) -> ! {
    // C: libarchive/libarchive_fe/lafe_err.c:81
    vwarnc(code, args);
    exit(eval)
}

/// `exit(3)`: flush Rust's stdout first (C's `exit` flushes stdio).
pub fn exit(code: i32) -> ! {
    let _ = std::io::stdout().flush();
    std::process::exit(code)
}

/// Lossy display of a byte string (pathnames in diagnostics).
// DEVIATION: C prints the raw bytes; non-UTF-8 bytes become U+FFFD here.
pub fn lossy(b: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(b)
}
