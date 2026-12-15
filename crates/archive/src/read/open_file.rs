//! Read an archive from a `FILE *`-like handle.
//!
//! C: libarchive/archive_read_open_file.c (`archive_read_open_FILE`)

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use super::{ArchiveRead, ReadSource};
use crate::error::*;
use crate::util::*;

/// `struct read_FILE_data`.
pub struct FileSource {
    file: File,
    block_size: usize,
    size: i64,
    can_skip: bool,
    buffer: Vec<u8>,
}

impl FileSource {
    pub fn new(file: File) -> FileSource {
        let block_size = 128 * 1024;
        FileSource {
            file,
            block_size,
            size: 0,
            can_skip: false,
            buffer: vec![0u8; block_size],
        }
    }
}

impl ReadSource for FileSource {
    /// C: FILE_read (`fread` of a full block; short only at EOF/error)
    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status> {
        let mut total = 0usize;
        while total < self.block_size {
            match self.file.read(&mut self.buffer[total..self.block_size]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    a.set_error(io_errno(&e), "Error reading file");
                    break;
                }
            }
        }
        Ok(&self.buffer[..total])
    }

    fn has_skip(&self) -> bool {
        true
    }

    /// C: FILE_skip
    fn skip(&mut self, _a: &mut Archive, request: i64) -> i64 {
        if !self.can_skip {
            return 0;
        }
        if request == 0 {
            return 0;
        }
        if let Ok(old) = self.file.stream_position() {
            let old = old as i64;
            if old < self.size && request <= self.size - old {
                if let Ok(new) = self.file.seek(SeekFrom::Current(request)) {
                    return new as i64 - old;
                }
            }
        }
        self.can_skip = false;
        0
    }

    fn has_seek(&self) -> bool {
        true
    }

    /// C: FILE_seek
    fn seek(&mut self, a: &mut Archive, request: i64, whence: i32) -> i64 {
        let r = match whence {
            SEEK_SET if request >= 0 => self.file.seek(SeekFrom::Start(request as u64)),
            SEEK_CUR => self.file.seek(SeekFrom::Current(request)),
            SEEK_END => self.file.seek(SeekFrom::End(request)),
            _ => Err(std::io::Error::from_raw_os_error(EINVAL)),
        };
        match r {
            Ok(p) => p as i64,
            Err(e) => {
                a.set_error(io_errno(&e), "Error seeking in FILE* pointer");
                ARCHIVE_FATAL as i64
            }
        }
    }

    /// C: FILE_close (the FILE* stays open: the caller owns it).
    fn close(&mut self, _a: &mut Archive) -> Status {
        Status::Ok
    }
}

impl ArchiveRead {
    /// `archive_read_open_FILE`: read from `file` (128 KiB blocks). The handle is
    /// dropped (closed) with the archive.
    pub fn open_file_handle(&mut self, file: File) -> Status {
        self.archive.clear_error();
        let mut mine = FileSource::new(file);
        // If we can't fstat() the file, it may just be that it's not a file.
        if let Ok(st) = mine.file.metadata() {
            if st.file_type().is_file() {
                self.extract_set_skip_file(st.dev() as i64, st.ino() as i64);
                // Enable the seek optimization only for regular files.
                mine.can_skip = true;
                mine.size = st.len() as i64;
            }
        }
        let _ = mine.file.as_raw_fd();
        self.open(Box::new(mine))
    }
}
