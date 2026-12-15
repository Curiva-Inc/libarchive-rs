//! Read an archive from an open file descriptor.
//!
//! C: libarchive/archive_read_open_fd.c

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use super::{ArchiveRead, ReadSource};
use crate::error::*;
use crate::util::*;

/// `struct read_fd_data`. The fd is *not* closed by the archive (as in C): on
/// close the `File` is released with `into_raw_fd()` unless `close_on_close`.
pub struct FdSource {
    file: Option<File>,
    fd: i32,
    block_size: usize,
    size: i64,
    use_lseek: bool,
    buffer: Vec<u8>,
    close_on_close: bool,
}

impl FdSource {
    /// Build the source for `file`; `st` is only used for regular-file detection.
    pub fn new(file: File, block_size: usize) -> FdSource {
        let fd = file.as_raw_fd();
        FdSource {
            file: Some(file),
            fd,
            block_size,
            size: 0,
            use_lseek: false,
            buffer: vec![0u8; block_size],
            close_on_close: false,
        }
    }

    /// Close the descriptor when the archive is closed (default: leave it open,
    /// like `archive_read_open_fd`).
    pub fn close_on_close(mut self, yes: bool) -> FdSource {
        self.close_on_close = yes;
        self
    }
}

impl ReadSource for FdSource {
    /// C: file_read
    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status> {
        let file = self.file.as_mut().expect("fd source open");
        loop {
            match file.read(&mut self.buffer[..self.block_size]) {
                Ok(n) => return Ok(&self.buffer[..n]),
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    a.set_error(io_errno(&e), format!("Error reading fd {}", self.fd));
                    return Err(Status::Fatal);
                }
            }
        }
    }

    fn has_skip(&self) -> bool {
        true
    }

    /// C: file_skip
    fn skip(&mut self, a: &mut Archive, request: i64) -> i64 {
        if !self.use_lseek {
            return 0;
        }
        // off_t is i64 on LP64; no clamp needed.
        let mut skip = request;
        // Reduce 'skip' to the next smallest multiple of block_size.
        skip = (skip / self.block_size as i64) * self.block_size as i64;
        if skip == 0 {
            return 0;
        }
        let file = self.file.as_mut().expect("fd source open");
        let mut errno = 0;
        match file.stream_position() {
            Ok(old) => {
                let old = old as i64;
                if old >= self.size || skip > self.size - old {
                    // Do not seek past end of file.
                    errno = ESPIPE;
                } else {
                    match file.seek(SeekFrom::Current(skip)) {
                        Ok(new) => return new as i64 - old,
                        Err(e) => errno = io_errno(&e),
                    }
                }
            }
            Err(e) => errno = io_errno(&e),
        }
        // If seek failed once, it will probably fail again.
        self.use_lseek = false;
        // Let libarchive recover with read+discard.
        if errno == ESPIPE {
            return 0;
        }
        // An error other than ESPIPE: programmer error or corrupted archive.
        a.set_error(errno, "Error seeking");
        -1
    }

    fn has_seek(&self) -> bool {
        true
    }

    /// C: file_seek
    fn seek(&mut self, a: &mut Archive, request: i64, whence: i32) -> i64 {
        let file = self.file.as_mut().expect("fd source open");
        let pos = match whence {
            SEEK_SET => {
                if request < 0 {
                    Err(std::io::Error::from_raw_os_error(EINVAL))
                } else {
                    file.seek(SeekFrom::Start(request as u64))
                }
            }
            SEEK_CUR => file.seek(SeekFrom::Current(request)),
            SEEK_END => file.seek(SeekFrom::End(request)),
            _ => Err(std::io::Error::from_raw_os_error(EINVAL)),
        };
        match pos {
            Ok(r) => r as i64,
            Err(e) => {
                let errno = io_errno(&e);
                if errno == ESPIPE {
                    a.set_error(
                        errno,
                        format!("A file descriptor({}) is not seekable(PIPE)", self.fd),
                    );
                    ARCHIVE_FAILED as i64
                } else {
                    // If the input is corrupted or truncated, fail.
                    a.set_error(
                        errno,
                        format!("Error seeking in a file descriptor({})", self.fd),
                    );
                    ARCHIVE_FATAL as i64
                }
            }
        }
    }

    /// C: file_close (frees the state; the fd stays open).
    fn close(&mut self, _a: &mut Archive) -> Status {
        if let Some(f) = self.file.take() {
            if !self.close_on_close {
                use std::os::fd::IntoRawFd;
                let _ = f.into_raw_fd();
            }
        }
        Status::Ok
    }
}

impl ArchiveRead {
    /// `archive_read_open_fd`: read from `file` in blocks of `block_size`.
    pub fn open_fd(&mut self, file: File, block_size: usize) -> Status {
        self.archive.clear_error();
        let st = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                let fd = file.as_raw_fd();
                self.set_error(io_errno(&e), format!("Can't stat fd {fd}"));
                return Status::Fatal;
            }
        };
        let mut mine = FdSource::new(file, block_size);
        // Skip support is a performance optimization for anything that supports
        // lseek(); only enabled for regular files.
        if st.file_type().is_file() {
            self.extract_set_skip_file(st.dev() as i64, st.ino() as i64);
            mine.use_lseek = true;
            mine.size = st.len() as i64;
        }
        self.open(Box::new(mine))
    }
}
