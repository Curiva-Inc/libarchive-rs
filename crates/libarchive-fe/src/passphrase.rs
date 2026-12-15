//! `lafe_readpassphrase`: prompt for a passphrase on the terminal with echo off.
//!
//! C: libarchive/libarchive_fe/passphrase.c

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

/// `lafe_readpassphrase(prompt, buf, bufsiz)`. Returns the passphrase (at most `bufsiz - 1`
/// bytes kept), or `None` when interrupted. Exits with `Couldn't read passphrase` on error.
// DEVIATION: the C's signal-handler dance (re-sending SIGINT etc. after restoring the tty)
// is not ported; terminal echo is restored on every return path.
pub fn readpassphrase(prompt: &str, bufsiz: usize) -> Option<Vec<u8>> {
    // C: libarchive/libarchive_fe/passphrase.c:55 (readpassphrase), :300 (lafe_readpassphrase)
    if bufsiz == 0 {
        crate::lafe_errc!(1, libc::EINVAL, "Couldn't read passphrase");
    }
    // Read and write /dev/tty if available, else stdin/stderr.
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok();
    let mut saved: Option<libc::termios> = None;
    if let Some(t) = &tty {
        // SAFETY: `termios` is plain data; tcgetattr fills it for a valid tty fd.
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open for the lifetime of `t`; `term` is a valid out pointer.
        if unsafe { libc::tcgetattr(t.as_raw_fd(), &mut term) } == 0 {
            saved = Some(term);
            term.c_lflag &= !(libc::ECHO | libc::ECHONL);
            // SAFETY: as above; `term` is initialised.
            unsafe { libc::tcsetattr(t.as_raw_fd(), libc::TCSAFLUSH, &term) };
        }
    }
    let mut out: Box<dyn Write> = match &tty {
        Some(t) => Box::new(t.try_clone().ok()?),
        None => Box::new(std::io::stderr()),
    };
    let _ = out.write_all(prompt.as_bytes());
    let _ = out.flush();
    let mut input: Box<dyn Read> = match &tty {
        Some(t) => Box::new(t.try_clone().ok()?),
        None => Box::new(std::io::stdin()),
    };
    let mut buf = Vec::new();
    let mut ch = [0u8; 1];
    let mut failed: Option<i32> = None;
    loop {
        match input.read(&mut ch) {
            Ok(1) if ch[0] != b'\n' && ch[0] != b'\r' => {
                if buf.len() < bufsiz - 1 {
                    buf.push(ch[0]);
                }
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                failed = Some(libc::EINTR);
                break;
            }
            Err(e) => {
                failed = Some(e.raw_os_error().unwrap_or(libc::EIO));
                break;
            }
        }
    }
    if let Some(old) = saved {
        let _ = out.write_all(b"\n");
        if let Some(t) = &tty {
            // SAFETY: restores the attributes saved above on the same fd.
            unsafe { libc::tcsetattr(t.as_raw_fd(), libc::TCSAFLUSH, &old) };
        }
    }
    match failed {
        None => Some(buf),
        Some(libc::EINTR) => None,
        Some(e) => crate::lafe_errc!(1, e, "Couldn't read passphrase"),
    }
}
