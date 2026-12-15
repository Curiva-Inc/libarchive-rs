//! C: libarchive/archive_write_add_filter_program.c, filter_fork_posix.c
//!
//! The external-program write filter and the shared child-process helper
//! (`__archive_write_program_*`) used by grzip, lrzip and lzop.
//!
//! DEVIATION: the C forks, makes the pipes non-blocking and `poll`s; safe Rust
//! has no non-blocking pipes, so the child's stdout is drained by a reader
//! thread that hands chunks to the filter thread (the only thread that touches
//! the next filter). Output bytes are identical; the chunking of the writes to
//! the next filter may differ because the C only drains the child when a write
//! to it would block. If the program cannot be executed the C (fork path of
//! `__archive_create_child`) cannot tell either: the child `_exit(254)`s and
//! the failure shows up as a write error or at close ("Error closing
//! program"); that is reproduced with `ChildState::Dead`.

use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread::JoinHandle;

use crate::check_magic::*;
use crate::cmdline::ArchiveCmdline;
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

type Chunk = std::io::Result<Vec<u8>>;

struct Running {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Chunk>,
    reader: Option<JoinHandle<()>>,
}

enum ChildState {
    /// `data->child == 0`: not started, or already reaped.
    None,
    /// The exec failed: behaves as a child that exited with status 254 before
    /// anything was written.
    Dead,
    Running(Running),
}

/// C: `struct archive_write_program_data`
pub(crate) struct ProgramData {
    child: ChildState,
    program_name: String,
}

impl ProgramData {
    /// C: `__archive_write_program_allocate`
    pub(crate) fn allocate(program: &str) -> ProgramData {
        ProgramData {
            child: ChildState::None,
            program_name: program.to_string(),
        }
    }

    /// C: `__archive_write_program_free`
    pub(crate) fn free(&mut self) -> Status {
        Status::Ok
    }

    /// C: `__archive_write_program_open`
    pub(crate) fn open(&mut self, f: &mut FilterCtx<'_>, cmd: &str) -> Status {
        let mut cmdline = ArchiveCmdline::new();
        let parsed = cmdline.parse(cmd.as_bytes());
        let path = match (&parsed, &cmdline.path) {
            (Ok(()), Some(p)) => p.clone(),
            _ => {
                f.archive().set_error(
                    EINVAL,
                    format!("Can't launch external program: {cmd}"),
                );
                return Status::Fatal;
            }
        };
        let mut command = Command::new(std::ffi::OsStr::from_bytes(&path));
        if let Some(argv0) = cmdline.argv.first() {
            command.arg0(std::ffi::OsStr::from_bytes(argv0));
        }
        for a in cmdline.argv.iter().skip(1) {
            command.arg(std::ffi::OsStr::from_bytes(a));
        }
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        match command.spawn() {
            Ok(mut child) => {
                let stdin = child.stdin.take();
                let mut stdout = child.stdout.take().expect("piped stdout");
                let (tx, rx) = channel::<Chunk>();
                let reader = std::thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        match stdout.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if tx.send(Ok(buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                let _ = tx.send(Err(e));
                                break;
                            }
                        }
                    }
                });
                self.child = ChildState::Running(Running {
                    child,
                    stdin,
                    rx,
                    reader: Some(reader),
                });
            }
            Err(_) => {
                self.child = ChildState::Dead;
            }
        }
        Status::Ok
    }

    fn write_failed(&self, f: &mut FilterCtx<'_>) -> Status {
        f.archive().set_error(
            EIO,
            format!("Can't write to program: {}", self.program_name),
        );
        Status::Fatal
    }

    /// C: `__archive_write_program_write` (+ `child_write`)
    pub(crate) fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        let run = match &mut self.child {
            ChildState::None => return Status::Ok,
            ChildState::Dead => return self.write_failed(f),
            ChildState::Running(r) => r,
        };
        if buff.is_empty() {
            return Status::Ok;
        }
        let mut ok = match run.stdin.as_mut() {
            Some(stdin) => stdin.write_all(buff).is_ok(),
            None => false,
        };
        // Pass on whatever the child has produced so far.
        while ok {
            match run.rx.try_recv() {
                Ok(Ok(chunk)) => {
                    if f.write_next(&chunk) != Status::Ok {
                        ok = false;
                    }
                }
                Ok(Err(_)) => ok = false,
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
        if !ok {
            return self.write_failed(f);
        }
        Status::Ok
    }

    /// C: `__archive_write_program_close`
    pub(crate) fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let state = std::mem::replace(&mut self.child, ChildState::None);
        let mut ret = Status::Ok;
        let status_ok;
        match state {
            ChildState::None => return Status::Ok,
            ChildState::Dead => {
                status_ok = false;
            }
            ChildState::Running(mut run) => {
                // Close the child's stdin and collect its remaining output.
                drop(run.stdin.take());
                loop {
                    match run.rx.recv() {
                        Err(_) => break, // EOF
                        Ok(Ok(chunk)) => {
                            if f.write_next(&chunk) != Status::Ok {
                                ret = Status::Fatal;
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            f.archive().set_error(
                                e.raw_os_error().unwrap_or(EIO),
                                format!("Error reading from program: {}", self.program_name),
                            );
                            ret = Status::Fatal;
                            break;
                        }
                    }
                }
                // Shut down the child.
                drop(run.rx);
                status_ok = match run.child.wait() {
                    Ok(st) => st.success(),
                    Err(_) => false,
                };
                if let Some(h) = run.reader.take() {
                    let _ = h.join();
                }
            }
        }
        if !status_ok {
            f.archive().set_error(
                EIO,
                format!("Error closing program: {}", self.program_name),
            );
            ret = Status::Fatal;
        }
        ret
    }
}

/// C: `struct private_data` of archive_write_add_filter_program.c
struct Program {
    pdata: ProgramData,
    cmd: String,
}

/// C: `archive_write_add_filter_program`
pub fn add(ar: &mut ArchiveWrite, cmd: &str) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_program"
    );
    let data = Program {
        pdata: ProgramData::allocate(cmd),
        cmd: cmd.to_string(),
    };
    ar.add_filter(
        format!("Program: {cmd}"),
        ARCHIVE_FILTER_PROGRAM,
        Box::new(data),
    );
    Status::Ok
}

impl FilterWriter for Program {
    /// C: `archive_compressor_program_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let cmd = self.cmd.clone();
        self.pdata.open(f, &cmd)
    }

    /// C: `archive_compressor_program_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        self.pdata.write(f, buff)
    }

    /// C: `archive_compressor_program_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.pdata.close(f)
    }

    /// C: `archive_compressor_program_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.pdata.free()
    }
}
