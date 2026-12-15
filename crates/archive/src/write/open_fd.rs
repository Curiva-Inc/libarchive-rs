//! Write an archive to an open file descriptor.
//!
//! C: libarchive/archive_write_open_fd.c

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use super::{ArchiveWrite, WriteSink};
use crate::error::*;

/// `struct write_fd_data`. As in C the descriptor is not closed by the archive
/// (unless `close_on_close`).
pub struct FdSink {
    file: Option<File>,
    fd: i32,
    close_on_close: bool,
}

impl FdSink {
    pub fn new(file: File) -> FdSink {
        let fd = file.as_raw_fd();
        FdSink {
            file: Some(file),
            fd,
            close_on_close: false,
        }
    }

    /// Close the file when the archive is closed (default: leave it open).
    pub fn close_on_close(mut self, yes: bool) -> FdSink {
        self.close_on_close = yes;
        self
    }
}

impl WriteSink for FdSink {
    /// C: file_open
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        let st = match self.file.as_ref().unwrap().metadata() {
            Ok(m) => m,
            Err(e) => {
                a.set_error(io_errno(&e), format!("Couldn't stat fd {}", self.fd));
                return Status::Fatal;
            }
        };
        let ft = st.file_type();
        // If this is a regular file, don't add it to itself.
        if ft.is_file() {
            a.set_skip_file(st.dev() as i64, st.ino() as i64);
        }
        // If client hasn't explicitly set the last block handling, then set it
        // here.
        if a.get_bytes_in_last_block() < 0 {
            // If the output is a block or character device, fifo, or stdout, pad
            // the last block, otherwise leave it unpadded.
            if ft.is_char_device() || ft.is_block_device() || ft.is_fifo() || self.fd == 1 {
                a.set_bytes_in_last_block(0);
            } else {
                a.set_bytes_in_last_block(1);
            }
        }
        Status::Ok
    }

    /// C: file_write
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        let f = self.file.as_mut().unwrap();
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

    /// C: file_free (does not close the fd).
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        if let Some(f) = self.file.take() {
            if !self.close_on_close {
                use std::os::fd::IntoRawFd;
                let _ = f.into_raw_fd();
            }
        }
        Status::Ok
    }
}

impl ArchiveWrite {
    /// `archive_write_open_fd`.
    pub fn open_fd(&mut self, file: File) -> Status {
        self.open(Box::new(FdSink::new(file)))
    }
}
