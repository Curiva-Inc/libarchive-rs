//! Read an archive from a block of memory.
//!
//! C: libarchive/archive_read_open_memory.c

use super::{ArchiveRead, ReadSource};
use crate::error::*;
use crate::util::*;

/// `struct read_memory_data`: an owned copy of the buffer plus a cursor.
pub struct MemorySource {
    data: Vec<u8>,
    p: usize,
    read_size: usize,
}

impl MemorySource {
    /// `archive_read_open_memory2` source: serves `data` in blocks of at most
    /// `read_size` bytes (test harnesses use small values to exercise the
    /// buffering logic).
    pub fn new(data: Vec<u8>, read_size: usize) -> MemorySource {
        MemorySource {
            data,
            p: 0,
            read_size,
        }
    }
}

impl ReadSource for MemorySource {
    /// C: memory_read
    fn read(&mut self, _a: &mut Archive) -> Result<&[u8], Status> {
        let mut size = self.data.len() - self.p;
        if size > self.read_size {
            size = self.read_size;
        }
        let start = self.p;
        self.p += size;
        Ok(&self.data[start..start + size])
    }

    fn has_skip(&self) -> bool {
        true
    }

    /// C: memory_read_skip
    fn skip(&mut self, _a: &mut Archive, request: i64) -> i64 {
        let mut skip = request;
        let remain = (self.data.len() - self.p) as i64;
        if skip > remain {
            skip = remain;
        }
        if self.read_size == 0 {
            // C would divide by zero here.
            return 0;
        }
        // Round down to block size.
        let rs = self.read_size as i64;
        skip /= rs;
        skip *= rs;
        self.p += skip as usize;
        skip
    }

    fn has_seek(&self) -> bool {
        true
    }

    /// C: memory_read_seek
    fn seek(&mut self, _a: &mut Archive, offset: i64, whence: i32) -> i64 {
        let target: i128 = match whence {
            SEEK_SET => offset as i128,
            SEEK_CUR => self.p as i128 + offset as i128,
            SEEK_END => self.data.len() as i128 + offset as i128,
            _ => return ARCHIVE_FATAL as i64,
        };
        if target < 0 {
            self.p = 0;
            return ARCHIVE_FAILED as i64;
        }
        if target > self.data.len() as i128 {
            self.p = self.data.len();
            return ARCHIVE_FAILED as i64;
        }
        self.p = target as usize;
        self.p as i64
    }
}

impl ArchiveRead {
    /// `archive_read_open_memory`: reads the archive from a buffer (`Vec<u8>`, `&[u8]`, ...; a slice is
    /// copied). The source can seek, which the zip, 7-Zip, xar and ISO 9660 readers use.
    pub fn open_memory(&mut self, buff: impl Into<Vec<u8>>) -> Status {
        let v = buff.into();
        let n = v.len();
        self.open_memory2(v, n)
    }

    /// `archive_read_open_memory2`: like [`ArchiveRead::open_memory`], handing the data to the reader
    /// `read_size` bytes at a time (useful for testing a format against short reads).
    pub fn open_memory2(&mut self, buff: impl Into<Vec<u8>>, read_size: usize) -> Status {
        self.open(Box::new(MemorySource::new(buff.into(), read_size)))
    }
}
