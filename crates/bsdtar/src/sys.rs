//! libc calls of bsdtar that have no safe std equivalent (signals, locale, wide-character
//! classification, `strftime`, `chroot`).  Every `unsafe` block has a `// SAFETY:` comment.
//!
//! C: tar/bsdtar.c (signal set-up, `siginfo_handler`, `need_report`), tar/util.c (`mbtowc`,
//! `iswprint`), tar/util.c `list_item_verbose` (`localtime_r`, `strftime`).

use std::ffi::{c_char, c_int, CString};
use std::sync::atomic::{AtomicBool, Ordering};

// C: tar/bsdtar.c:98 (static volatile int siginfo_occurred)
static SIGINFO_OCCURRED: AtomicBool = AtomicBool::new(false);

extern "C" fn siginfo_handler(_sig: c_int) {
    // C: tar/bsdtar.c:102
    SIGINFO_OCCURRED.store(true, Ordering::SeqCst);
}

/// `need_report()`: true once per SIGUSR1 (Linux has no SIGINFO).
pub fn need_report() -> bool {
    // C: tar/bsdtar.c:108
    SIGINFO_OCCURRED.swap(false, Ordering::SeqCst)
}

/// Signal set-up of `main()`.  On failure returns `(signal name, errno)` for
/// `lafe_errc(1, errno, "sigaction(%s) failed")`.
pub fn setup_signals() -> Result<(), (&'static str, i32)> {
    // C: tar/bsdtar.c:171
    // SAFETY: `sigaction` is plain data; zeroed is a valid initial value and the handler is an
    // `extern "C"` function that only touches an atomic (async-signal-safe).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = siginfo_handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        // SIGUSR1 is treated like SIGINFO (which Linux does not have).
        if libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()) != 0 {
            return Err(("SIGUSR1", errno()));
        }
        // Ignore SIGPIPE signals.
        sa.sa_sigaction = libc::SIG_IGN;
        libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut());
        // Do not ignore SIGCHLD.
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
    }
    Ok(())
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `setlocale(LC_ALL, "")`; false when it failed.
pub fn setlocale_all() -> bool {
    // SAFETY: the argument is a valid NUL-terminated empty string; called before any thread
    // is started.
    unsafe { !libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null() }
}

/// `geteuid()`.
pub fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// `chroot(".")`.
pub fn chroot_dot() -> Result<(), i32> {
    // C: tar/read.c:200
    // SAFETY: the argument is a valid NUL-terminated string.
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

extern "C" {
    fn mbtowc(pwc: *mut libc::wchar_t, s: *const c_char, n: usize) -> c_int;
    fn iswprint(wc: u32) -> c_int;
    fn strftime(s: *mut c_char, max: usize, format: *const c_char, tm: *const libc::tm) -> usize;
}

/// `mbtowc(NULL, NULL, 1)`: reset the shift state; false when it failed (-1).
pub fn mbtowc_reset() -> bool {
    // C: tar/util.c:128
    // SAFETY: a NULL `s` only resets the conversion state.
    unsafe { mbtowc(std::ptr::null_mut(), std::ptr::null(), 1) != -1 }
}

/// `mbtowc(&wc, p, length)` followed by `iswprint(wc) && wc != L'\\'`.
/// Returns `None` on conversion failure, else `(bytes consumed, printable)`.
pub fn mbtowc_printable(p: &[u8], length: usize) -> Option<(usize, bool)> {
    // C: tar/util.c:141
    let mut wc: libc::wchar_t = 0;
    let n = length.min(p.len());
    // SAFETY: `p` is readable for `n` bytes; `wc` is a valid out pointer.  Callers pass a
    // slice that ends at a NUL terminator, as in the C (`mbtowc` stops at NUL).
    let r = unsafe { mbtowc(&mut wc, p.as_ptr() as *const c_char, n) };
    if r == -1 {
        return None;
    }
    // SAFETY: iswprint accepts any wint_t.
    let printable = unsafe { iswprint(wc as u32) } != 0 && wc != '\\' as libc::wchar_t;
    Some((r as usize, printable))
}

/// `localtime_r` + `strftime(fmt)` (current locale and `TZ`).  Returns `None` when either fails
/// or the result is empty (the C then prints `-- -- ----`).  The buffer is 100 bytes as in C.
pub fn strftime_local(tim: i64, fmt: &str) -> Option<String> {
    // C: tar/util.c:737
    let t: libc::time_t = tim as libc::time_t;
    // SAFETY: `tm` is plain data; localtime_r writes it through a valid pointer.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the call.
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return None;
    }
    let cfmt = CString::new(fmt).ok()?;
    let mut buf = [0u8; 100];
    // SAFETY: `buf` is writable for 100 bytes; `cfmt` is NUL-terminated; `tm` was filled above.
    let n = unsafe {
        strftime(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            cfmt.as_ptr(),
            &tm,
        )
    };
    if n == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// `time(NULL)`.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `CString` helper kept for symmetry with the other modules.
#[allow(dead_code)]
pub fn cstring(b: &[u8]) -> Option<CString> {
    CString::new(b).ok()
}
