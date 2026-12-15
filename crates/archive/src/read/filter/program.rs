//! C: libarchive/archive_read_support_filter_program.c (+ the POSIX child
//! launcher of libarchive/filter_fork_posix.c).
//!
//! DEVIATION: the C talks to the child through two non-blocking pipes polled
//! with `poll(2)`. Safe Rust has no non-blocking pipe I/O, so the child's stdin
//! is fed by one helper thread and its stdout drained by another; the main
//! thread keeps the C algorithm (feed upstream while the child has nothing to
//! read, close stdin at upstream EOF, EPIPE on write is not an error, reap the
//! child with a sticky status and the same messages). A program that cannot be
//! executed behaves as in the C (`vfork` + failed `execvp` = a child that exits
//! with status 254): the filter initialises and fails on first read.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TryRecvError};
use std::thread;

use crate::cmdline::ArchiveCmdline;
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const OUT_BUF_LEN: usize = 65536;
/// Chunks handed to the stdin writer thread that it has not acknowledged yet.
const MAX_IN_FLIGHT: usize = 2;
const SIGPIPE: i32 = 13;

/// C: `archive_read_support_filter_program`
pub fn support(ar: &mut ArchiveRead, cmd: &str) -> Status {
    support_signature(ar, cmd, None)
}

/// C: `archive_read_support_filter_program_signature`
pub fn support_signature(ar: &mut ArchiveRead, cmd: &str, signature: Option<&[u8]>) -> Status {
    // Allocate our private state.
    let signature = match signature {
        Some(s) if !s.is_empty() => Some(s.to_vec()),
        _ => None,
    };
    let state = ProgramBidder {
        cmd: cmd.to_string(),
        signature,
        inhibit: false,
    };

    if ar.register_bidder(None, Box::new(state)) != Status::Ok {
        return Status::Fatal;
    }
    Status::Ok
}

/// The bidder object stores the command and the signature to watch for. The
/// `inhibit` entry is used to ensure that unchecked filters never bid twice in
/// the same pipeline.
struct ProgramBidder {
    cmd: String,
    signature: Option<Vec<u8>>,
    inhibit: bool,
}

impl FilterBidder for ProgramBidder {
    // C: program_bidder_bid
    /// If we do have a signature, bid only if that matches. If there's no
    /// signature, we bid INT_MAX the first time we're called, then never bid
    /// again.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        // If we have a signature, use that to match.
        if let Some(sig) = &self.signature {
            let a = up.ahead(sig.len());
            let p = match a.data {
                None => return 0,
                Some(p) => p,
            };
            // No match, so don't bid.
            if p[..sig.len()] != sig[..] {
                return 0;
            }
            return (sig.len() as i32).wrapping_mul(8);
        }

        // Otherwise, bid once and then never bid again.
        if self.inhibit {
            return 0;
        }
        self.inhibit = true;
        i32::MAX
    }

    // C: program_bidder_init
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        read_program(up, &self.cmd)
    }
}

/// Events from the two helper threads.
enum Ev {
    /// A chunk read from the child's stdout.
    Data(Vec<u8>),
    /// The child closed its stdout (or `EPIPE`).
    Eof,
    /// A read error other than `EPIPE`.
    ReadErr,
    /// A chunk was fully written to the child's stdin.
    Wrote,
    /// A write failed; `true` = `EPIPE`.
    WriteErr(bool),
}

/// How the child will be reaped.
enum Proc {
    Real(Child),
    /// `execvp` failed in the forked child: it exited with status 254.
    Failed,
    Reaped,
}

struct ProgramFilter {
    child: Proc,
    exit_status: ExitStatus,
    /// `waitpid` return value: `< 0` = failure; anything else = reaped.
    waitpid_return: i32,
    in_tx: Option<Sender<Vec<u8>>>,
    ev_rx: Option<Receiver<Ev>>,
    in_flight: usize,
    /// Upstream data fetched for the child but not yet sent.
    leftover: Vec<u8>,
    leftover_pos: usize,
    out_buf: Vec<u8>,
}

// C: __archive_create_child + __archive_read_program
fn read_program(up: &mut Upstream<'_>, cmd: &str) -> Result<FilterInit, Status> {
    let prefix = "Program: ";
    let description = format!("{prefix}{cmd}");

    let mut cmdline = ArchiveCmdline::new();
    let spawned: Result<(Proc, Option<std::process::ChildStdin>, Option<std::process::ChildStdout>), ()> =
        match cmdline.parse(cmd.as_bytes()) {
            Err(_) => Err(()),
            Ok(()) => {
                let path = cmdline.path.clone().unwrap_or_default();
                let mut c = Command::new(OsStr::from_bytes(&path));
                if let Some(a0) = cmdline.argv.first() {
                    c.arg0(OsStr::from_bytes(a0));
                }
                for a in cmdline.argv.iter().skip(1) {
                    c.arg(OsStr::from_bytes(a));
                }
                c.stdin(Stdio::piped()).stdout(Stdio::piped());
                match c.spawn() {
                    Ok(mut child) => {
                        let i = child.stdin.take();
                        let o = child.stdout.take();
                        Ok((Proc::Real(child), i, o))
                    }
                    // The C forks first and only the child discovers the
                    // failure to exec: it exits with status 254.
                    Err(_) => Ok((Proc::Failed, None, None)),
                }
            }
        };
    let (proc_, stdin, stdout) = match spawned {
        Err(()) => {
            up.archive().set_error(
                EINVAL,
                format!("Can't initialize filter; unable to run program \"{cmd}\""),
            );
            return Err(Status::Fatal);
        }
        Ok(t) => t,
    };

    let (ev_tx, ev_rx) = sync_channel::<Ev>(8);
    let mut in_tx = None;
    if let Some(stdin) = stdin {
        let (tx, rx) = channel::<Vec<u8>>();
        in_tx = Some(tx);
        let ev = ev_tx.clone();
        thread::spawn(move || writer_thread(stdin, rx, ev));
    }
    let mut ev_rx_opt = None;
    if let Some(stdout) = stdout {
        thread::spawn(move || reader_thread(stdout, ev_tx));
        ev_rx_opt = Some(ev_rx);
    } else {
        // No child stdout: the first read sees EOF (child already gone).
        drop(ev_tx);
        ev_rx_opt = ev_rx_opt.or(Some(ev_rx));
    }

    let state = ProgramFilter {
        child: proc_,
        exit_status: ExitStatus::from_raw(0),
        waitpid_return: 0,
        in_tx,
        ev_rx: ev_rx_opt,
        in_flight: 0,
        leftover: Vec::new(),
        leftover_pos: 0,
        out_buf: vec![0u8; OUT_BUF_LEN],
    };
    Ok(FilterInit {
        reader: Box::new(state),
        name: Cow::Owned(description),
        code: ARCHIVE_FILTER_PROGRAM,
    })
}

/// Same as [`read_program`] for the fixed-command filters (`lrzip`, `lzop`,
/// `grzip`): `__archive_read_program` then override code and name.
pub(crate) fn read_program_as(
    up: &mut Upstream<'_>,
    cmd: &str,
    code: i32,
    name: &'static str,
) -> Result<FilterInit, Status> {
    let mut init = read_program(up, cmd)?;
    init.code = code;
    init.name = Cow::Borrowed(name);
    Ok(init)
}

fn reader_thread(mut stdout: std::process::ChildStdout, tx: SyncSender<Ev>) {
    loop {
        let mut buf = vec![0u8; OUT_BUF_LEN];
        match stdout.read(&mut buf) {
            Ok(0) => {
                let _ = tx.send(Ev::Eof);
                return;
            }
            Ok(n) => {
                buf.truncate(n);
                if tx.send(Ev::Data(buf)).is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                let _ = tx.send(Ev::Eof);
                return;
            }
            Err(_) => {
                let _ = tx.send(Ev::ReadErr);
                return;
            }
        }
    }
}

fn writer_thread(mut stdin: std::process::ChildStdin, rx: Receiver<Vec<u8>>, tx: SyncSender<Ev>) {
    for chunk in rx {
        match stdin.write_all(&chunk) {
            Ok(()) => {
                if tx.send(Ev::Wrote).is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = tx.send(Ev::WriteErr(e.kind() == ErrorKind::BrokenPipe));
                return;
            }
        }
    }
    // Channel closed: dropping `stdin` closes the child's stdin.
}

impl ProgramFilter {
    // C: child_stop
    /// Shut down the child, return ARCHIVE_OK if it exited normally. The
    /// return value is sticky.
    fn child_stop(&mut self, ar: &mut crate::util::Archive) -> i32 {
        // Close our side of the I/O with the child.
        self.in_tx = None;
        self.ev_rx = None;

        match std::mem::replace(&mut self.child, Proc::Reaped) {
            Proc::Real(mut child) => {
                // Reap the child.
                match child.wait() {
                    Ok(st) => {
                        self.exit_status = st;
                        self.waitpid_return = 1;
                    }
                    Err(_) => self.waitpid_return = -1,
                }
            }
            Proc::Failed => {
                self.exit_status = ExitStatus::from_raw(254 << 8);
                self.waitpid_return = 1;
            }
            Proc::Reaped => {}
        }

        if self.waitpid_return < 0 {
            // waitpid() failed?  This is ugly.
            ar.set_error(ARCHIVE_ERRNO_MISC, "Error closing child process");
            return ARCHIVE_WARN;
        }

        if let Some(sig) = self.exit_status.signal() {
            // If the child died because we stopped reading before it was
            // done, that's okay. Some archive formats have padding at the end
            // that we routinely ignore.
            if sig == SIGPIPE {
                return ARCHIVE_OK;
            }
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Child process exited with signal {sig}"),
            );
            return ARCHIVE_WARN;
        }

        if let Some(code) = self.exit_status.code() {
            if code == 0 {
                return ARCHIVE_OK;
            }

            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Child process exited with status {code}"),
            );
            return ARCHIVE_WARN;
        }

        ARCHIVE_WARN
    }

    fn stdout_open(&self) -> bool {
        self.ev_rx.is_some()
    }

    // C: child_read
    /// Read up to `buf_len` bytes of the child's output into `out_buf[at..]`.
    /// Returns the byte count (> 0), 0 = EOF (child reaped normally), or a
    /// negative `ARCHIVE_*` / -1 on error.
    fn child_read(&mut self, up: &mut Upstream<'_>, at: usize, buf_len: usize) -> isize {
        let requested = buf_len.min(isize::MAX as usize);
        let mut stdin_open = self.in_tx.is_some();
        loop {
            // Data left over from the last chunk?
            if self.leftover_pos < self.leftover.len() {
                let n = requested.min(self.leftover.len() - self.leftover_pos);
                self.out_buf[at..at + n]
                    .copy_from_slice(&self.leftover[self.leftover_pos..self.leftover_pos + n]);
                self.leftover_pos += n;
                if self.leftover_pos == self.leftover.len() {
                    self.leftover.clear();
                    self.leftover_pos = 0;
                }
                return n as isize;
            }

            // Collect any event that is ready without waiting.
            let ev = match self.ev_rx.as_ref().map(|r| r.try_recv()) {
                Some(Ok(ev)) => Some(ev),
                Some(Err(TryRecvError::Disconnected)) | None => Some(Ev::Eof),
                Some(Err(TryRecvError::Empty)) => None,
            };
            if let Some(ev) = ev {
                match self.handle_event(ev, &mut stdin_open) {
                    Some(r) => return r(self, up),
                    None => continue,
                }
            }

            if stdin_open && self.in_flight < MAX_IN_FLIGHT {
                // Get some more data from upstream.
                let a = up.ahead(1);
                match a.data {
                    None => {
                        let avail = a.avail;
                        self.in_tx = None; // closes the child's stdin
                        stdin_open = false;
                        if avail < 0 {
                            return avail;
                        }
                        continue;
                    }
                    Some(p) => {
                        let n = (a.avail as usize).min(OUT_BUF_LEN);
                        let chunk = p[..n].to_vec();
                        if let Some(tx) = &self.in_tx {
                            if tx.send(chunk).is_ok() {
                                self.in_flight += 1;
                                // Consume whatever we managed to write.
                                up.consume(n as i64);
                                continue;
                            }
                        }
                        // Writer gone (the child closed its stdin).
                        self.in_tx = None;
                        stdin_open = false;
                        continue;
                    }
                }
            }

            // Block until the child has some I/O ready.
            let ev = match self.ev_rx.as_ref().map(|r| r.recv()) {
                Some(Ok(ev)) => ev,
                _ => Ev::Eof,
            };
            if let Some(r) = self.handle_event(ev, &mut stdin_open) {
                return r(self, up);
            }
        }
    }

    /// Apply one helper-thread event. `Some(f)` = `child_read` returns `f`.
    #[allow(clippy::type_complexity)]
    fn handle_event(
        &mut self,
        ev: Ev,
        stdin_open: &mut bool,
    ) -> Option<fn(&mut ProgramFilter, &mut Upstream<'_>) -> isize> {
        match ev {
            Ev::Data(d) => {
                self.leftover = d;
                self.leftover_pos = 0;
                None
            }
            Ev::Wrote => {
                self.in_flight = self.in_flight.saturating_sub(1);
                None
            }
            Ev::WriteErr(epipe) => {
                // Write failed: close stdin; if it was a bad error, we're
                // done; otherwise it was EPIPE or EOF, and we can still read
                // from the child.
                self.in_tx = None;
                *stdin_open = false;
                self.in_flight = 0;
                if !epipe {
                    return Some(|_, _| -1);
                }
                None
            }
            Ev::ReadErr => Some(|_, _| -1),
            // Child has closed its output; reap the child and return the status.
            Ev::Eof => Some(|s, up| s.child_stop(up.archive()) as isize),
        }
    }
}

impl FilterReader for ProgramFilter {
    // C: program_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        let mut total = 0usize;
        while self.stdout_open() && total < OUT_BUF_LEN {
            let bytes = self.child_read(up, total, OUT_BUF_LEN - total);
            if bytes < 0 {
                // No recovery is possible if we can no longer read from the
                // child.
                return Err(Status::Fatal);
            }
            if bytes == 0 {
                // We got EOF from the child.
                break;
            }
            total += bytes as usize;
        }

        Ok(&self.out_buf[..total])
    }

    // C: program_filter_close
    fn close(&mut self, up: &mut Upstream<'_>) -> Status {
        Status::from_code(self.child_stop(up.archive()))
    }
}

impl Drop for ProgramFilter {
    fn drop(&mut self) {
        // Do not leave a zombie behind if the filter was never closed.
        self.in_tx = None;
        self.ev_rx = None;
        if let Proc::Real(child) = &mut self.child {
            let _ = child.wait();
        }
    }
}
