//! Write an archive into a block of memory.
//!
//! C: libarchive/archive_write_open_memory.c

use std::sync::{Arc, Mutex};

use super::{ArchiveWrite, WriteSink};
use crate::error::*;

struct Inner {
    buf: Vec<u8>,
    /// Number of valid bytes in `buf`: C's `*used`, updated on every write.
    used: usize,
    /// Capacity limit (the C client buffer size).
    size: usize,
}

/// The client's output buffer: a fixed-capacity buffer whose fill level is
/// visible at any time, like the `buff`/`buffSize`/`used` triple of
/// `archive_write_open_memory`. Clone it to keep a handle after handing one to
/// the archive.
#[derive(Clone)]
pub struct MemoryOutput {
    inner: Arc<Mutex<Inner>>,
}

impl MemoryOutput {
    /// A buffer of `size` bytes (writes beyond it fail with "Buffer exhausted").
    pub fn with_capacity(size: usize) -> MemoryOutput {
        MemoryOutput {
            inner: Arc::new(Mutex::new(Inner {
                buf: Vec::new(),
                used: 0,
                size,
            })),
        }
    }

    /// `*used`.
    pub fn used(&self) -> usize {
        self.inner.lock().unwrap().used
    }

    /// The bytes written so far.
    pub fn to_vec(&self) -> Vec<u8> {
        let g = self.inner.lock().unwrap();
        g.buf[..g.used].to_vec()
    }
}

/// `struct write_memory_data`.
pub struct MemorySink {
    out: MemoryOutput,
}

impl WriteSink for MemorySink {
    /// C: memory_write_open
    fn open(&mut self, a: &mut ArchiveWrite) -> Status {
        let mut g = self.out.inner.lock().unwrap();
        g.used = 0;
        g.buf.clear();
        // Disable padding if it hasn't been set explicitly.
        if a.get_bytes_in_last_block() == -1 {
            a.set_bytes_in_last_block(1);
        }
        Status::Ok
    }

    /// C: memory_write
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        let mut g = self.out.inner.lock().unwrap();
        if g.used + data.len() > g.size {
            a.set_error(ENOMEM, "Buffer exhausted");
            return ARCHIVE_FATAL as isize;
        }
        g.buf.extend_from_slice(data);
        g.used += data.len();
        data.len() as isize
    }
}

impl ArchiveWrite {
    /// `archive_write_open_memory(a, buff, buffSize, &used)`: writes the archive into `out`. Keep `out`
    /// and take the bytes with [`MemoryOutput::to_vec`] after [`ArchiveWrite::close`]. Output beyond the
    /// capacity fails with "Buffer exhausted".
    pub fn open_memory(&mut self, out: &MemoryOutput) -> Status {
        self.open(Box::new(MemorySink { out: out.clone() }))
    }
}
