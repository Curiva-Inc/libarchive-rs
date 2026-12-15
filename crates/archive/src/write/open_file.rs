//! `archive_write_open_FILE`.
//!
//! C: libarchive/archive_write_open_file.c

use std::fs::File;
use std::io::Write;

use super::{ArchiveWrite, WriteSink};
use crate::error::*;

/// `struct write_FILE_data`.
pub struct FileSink {
    file: File,
}

impl WriteSink for FileSink {
    /// C: file_write (`fwrite`; a short write is an error).
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        match self.file.write_all(data) {
            Ok(()) => data.len() as isize,
            Err(e) => {
                a.set_error(io_errno(&e), "Write error");
                0
            }
        }
    }
}

impl ArchiveWrite {
    /// `archive_write_open_FILE`.
    pub fn open_file_handle(&mut self, file: File) -> Status {
        self.open(Box::new(FileSink { file }))
    }
}
