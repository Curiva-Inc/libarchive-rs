//! stdout buffering and the `error` / `warning` / `info` / `debug` message helpers.
//!
//! C: libarchive/unzip/bsdunzip.c:115 (error .. debug)

use std::io::Write;
use std::sync::Mutex;

struct Out {
    buf: Vec<u8>,
    /// `noeol`: the last `info`/`debug` message did not end in a newline.
    noeol: bool,
    /// `unzip_debug`.
    debug: bool,
    /// `q_opt` (set once the options are parsed).
    quiet: bool,
}

static OUT: Mutex<Out> = Mutex::new(Out {
    buf: Vec::new(),
    noeol: false,
    debug: false,
    quiet: false,
});

fn lock() -> std::sync::MutexGuard<'static, Out> {
    OUT.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn set_debug(on: bool) {
    lock().debug = on;
}

pub fn set_quiet(on: bool) {
    lock().quiet = on;
}

/// stdio `printf` on stdout (buffered until [`flush`]).
pub fn printf(b: &[u8]) {
    lock().buf.extend_from_slice(b);
}

/// `fflush(stdout)`.
pub fn flush() {
    let mut o = lock();
    flush_locked(&mut o);
}

fn flush_locked(o: &mut Out) {
    if !o.buf.is_empty() {
        let mut so = std::io::stdout().lock();
        let _ = so.write_all(&o.buf);
        let _ = so.flush();
        o.buf.clear();
    }
}

/// `exit(code)`: flush stdout first.
pub fn exit(code: i32) -> ! {
    flush();
    std::process::exit(code)
}

fn strerror(errno: i32) -> String {
    libarchive_fe::err::strerror(errno)
}

fn stderr_write(parts: &[&[u8]]) {
    let mut line = Vec::new();
    for p in parts {
        line.extend_from_slice(p);
    }
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(&line);
    let _ = e.flush();
}

/// Common prefix of the four diagnostics: pending newline, flush stdout.
fn prologue() {
    let mut o = lock();
    if o.noeol {
        o.buf.push(b'\n');
    }
    flush_locked(&mut o);
}

/// `error(fmt, ...)`: fatal, with `strerror(errno)`.
pub fn error(msg: &[u8], errno: i32) -> ! {
    prologue();
    stderr_write(&[b"unzip: ", msg, b": ", strerror(errno).as_bytes(), b"\n"]);
    exit(1)
}

/// `errorx(fmt, ...)`: fatal, no errno.
pub fn errorx(msg: &[u8]) -> ! {
    prologue();
    stderr_write(&[b"unzip: ", msg, b"\n"]);
    exit(1)
}

/// `warning(fmt, ...)`: non-fatal, with `strerror(errno)`.
pub fn warning(msg: &[u8], errno: i32) {
    prologue();
    stderr_write(&[b"unzip: ", msg, b": ", strerror(errno).as_bytes(), b"\n"]);
}

/// `warningx(fmt, ...)`: non-fatal, no errno.
pub fn warningx(msg: &[u8]) {
    prologue();
    stderr_write(&[b"unzip: ", msg, b"\n"]);
}

/// `info(fmt, ...)` (suppressed by `-q`); `ends_nl` says whether the *format* ends in `\n`.
pub fn info(msg: &[u8], ends_nl: bool) {
    let mut o = lock();
    if o.quiet && !o.debug {
        return;
    }
    o.buf.extend_from_slice(msg);
    flush_locked(&mut o);
    o.noeol = !ends_nl;
}

/// `debug(fmt, ...)` (only with `UNZIP_DEBUG`); `ends_nl` as for [`info`].
pub fn debug(msg: &[u8], ends_nl: bool) {
    let mut o = lock();
    if !o.debug {
        return;
    }
    stderr_write(&[msg]);
    o.noeol = !ends_nl;
}

/// Concatenate byte-string pieces (the `%s` formatting of the C messages).
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
