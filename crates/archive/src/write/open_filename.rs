//! Write an archive to a named file.
//!
//! C: libarchive/archive_write_open_filename.c

use crate::plat::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::fs::File;
use std::io::Write;

use super::{ArchiveWrite, WriteSink};
use crate::error::*;

/// `struct write_file_data`.
pub struct FilenameSink {
    filename: String,
    file: Option<File>,
}

impl FilenameSink {
    pub fn new(filename: &str) -> FilenameSink {
        FilenameSink {
            filename: filename.to_string(),
            file: None,
        }
    }
}

impl WriteSink for FilenameSink {
    /// C: file_open
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        let f = match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o666)
            .open(&self.filename)
        {
            Ok(f) => f,
            Err(e) => {
                a.set_error(io_errno(&e), format!("Failed to open '{}'", self.filename));
                return Status::Fatal;
            }
        };
        let st = match f.metadata() {
            Ok(m) => m,
            Err(e) => {
                a.set_error(io_errno(&e), format!("Couldn't stat '{}'", self.filename));
                return Status::Fatal;
            }
        };
        let ft = st.file_type();
        // Set up default last block handling.
        if a.get_bytes_in_last_block() < 0 {
            if ft.is_char_device() || ft.is_block_device() || ft.is_fifo() {
                // Pad last block when writing to device or FIFO.
                a.set_bytes_in_last_block(0);
            } else {
                // Don't pad last block otherwise.
                a.set_bytes_in_last_block(1);
            }
        }
        // If the output file is a regular file, don't add it to itself. If it's
        // a device file, it's okay to add the device entry to the archive.
        if ft.is_file() {
            a.set_skip_file(st.dev() as i64, st.ino() as i64);
        }
        self.file = Some(f);
        Status::Ok
    }

    /// C: file_write
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        let f = match self.file.as_mut() {
            Some(f) => f,
            None => return -1,
        };
        loop {
            match f.write(data) {
                Ok(n) => return n as isize,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    a.set_error(io_errno(&e), "Write error");
                    return -1;
                }
            }
        }
    }

    /// C: file_close
    fn close(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.file = None;
        Status::Ok
    }
}

impl ArchiveWrite {
    /// `archive_write_open_filename`: creates (or truncates) the file and writes the archive to it
    /// (`None`/empty writes to standard output).
    pub fn open_filename(&mut self, filename: Option<&str>) -> Status {
        match filename {
            Some(f) if !f.is_empty() => self.open(Box::new(FilenameSink::new(f))),
            _ => self.open_stdout(),
        }
    }

    /// `archive_write_open_file` (alias of `open_filename`).
    pub fn open_file(&mut self, filename: Option<&str>) -> Status {
        self.open_filename(filename)
    }

    fn open_stdout(&mut self) -> Status {
        self.open(Box::new(StdoutSink))
    }
}

/// `archive_write_open_fd(a, 1)`.
struct StdoutSink;

impl WriteSink for StdoutSink {
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        // fd 1: pad the last block unless set (C: `mine->fd == 1`).
        if a.get_bytes_in_last_block() < 0 {
            a.set_bytes_in_last_block(0);
        }
        if let Ok(m) = std::fs::metadata("/proc/self/fd/1") {
            if m.file_type().is_file() {
                a.set_skip_file(m.dev() as i64, m.ino() as i64);
            }
        }
        Status::Ok
    }

    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        let out = std::io::stdout();
        let mut l = out.lock();
        loop {
            match l.write(data) {
                Ok(n) => {
                    let _ = l.flush();
                    return n as isize;
                }
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    a.set_error(io_errno(&e), "Write error");
                    return -1;
                }
            }
        }
    }
}
