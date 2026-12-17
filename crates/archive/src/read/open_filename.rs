//! Read an archive from one or more named files (or stdin).
//!
//! C: libarchive/archive_read_open_filename.c (also `archive_read_open_file`).

use crate::plat::{FileTypeExt, MetadataExt};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use super::{ArchiveRead, ReadSource};
use crate::error::*;
use crate::util::*;

enum Input {
    None,
    Stdin,
    File(File),
}

/// `struct read_file_data`: one named file (a volume of a multi-volume set).
pub struct FilenameSource {
    /// `None` is C's empty filename: standard input.
    filename: Option<String>,
    block_size: usize,
    buffer: Vec<u8>,
    input: Input,
    is_reg_or_dev: bool,
    size: i64,
    use_lseek: bool,
}

impl FilenameSource {
    pub fn new(filename: Option<&str>, block_size: usize) -> FilenameSource {
        let filename = match filename {
            Some(f) if !f.is_empty() => Some(f.to_string()),
            _ => None,
        };
        FilenameSource {
            filename,
            block_size,
            buffer: Vec::new(),
            input: Input::None,
            is_reg_or_dev: false,
            size: 0,
            use_lseek: false,
        }
    }

    fn describe_seek_error(&self, a: &mut Archive, errno: i32) {
        match &self.filename {
            None => a.set_error(errno, "Error seeking in stdin"),
            Some(f) => a.set_error(errno, format!("Error seeking in '{f}'")),
        }
    }

    /// C: file_close2
    fn close2(&mut self) {
        // Only flush and close if open succeeded.
        match std::mem::replace(&mut self.input, Input::None) {
            Input::None => {}
            Input::Stdin => {
                // Pipes and sockets must be flushed; stdin is never closed.
                if !self.is_reg_or_dev {
                    let mut buf = vec![0u8; self.block_size.max(1)];
                    let stdin = std::io::stdin();
                    let mut l = stdin.lock();
                    while let Ok(n) = l.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
            Input::File(mut f) => {
                if !self.is_reg_or_dev {
                    let mut buf = vec![0u8; self.block_size.max(1)];
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
        }
        self.buffer = Vec::new();
    }

    /// C: file_open
    fn open_impl(&mut self, a: &mut Archive) -> Status {
        a.clear_error();
        let (input, meta, name_for_msg) = match &self.filename {
            None => {
                // DEVIATION: fstat(0) is done through /proc/self/fd/0.
                let m = std::fs::metadata("/proc/self/fd/0");
                (Input::Stdin, m, String::new())
            }
            Some(f) => match File::open(f) {
                Ok(file) => {
                    let m = file.metadata();
                    (Input::File(file), m, f.clone())
                }
                Err(e) => {
                    a.set_error(io_errno(&e), format!("Failed to open '{f}'"));
                    return Status::Fatal;
                }
            },
        };
        let st = match meta {
            Ok(m) => m,
            Err(e) => {
                a.set_error(io_errno(&e), format!("Can't stat '{name_for_msg}'"));
                return Status::Fatal;
            }
        };

        // Determine whether the input looks like a disk device.
        let ft = st.file_type();
        let mut is_disk_like = false;
        if ft.is_file() {
            // Safety: tell the extractor not to overwrite the input.
            a.skip_file = Some((st.dev() as i64, st.ino() as i64));
            // Regular files act like disks.
            is_disk_like = true;
        } else if ft.is_block_device() {
            // Linux: all block devices that seek are disk-like.
            if let Input::File(f) = &input {
                let mut f2 = f;
                let ok = f2.stream_position().map(|p| p == 0).unwrap_or(false)
                    && f2.seek(SeekFrom::Start(0)).is_ok()
                    && f2.seek(SeekFrom::End(0)).map(|p| p > 0).unwrap_or(false)
                    && f2.seek(SeekFrom::Start(0)).is_ok();
                is_disk_like = ok;
            }
        }
        self.is_reg_or_dev = ft.is_file() || ft.is_char_device() || ft.is_block_device();

        // Disk-like devices prefer power-of-two block sizes.
        if is_disk_like {
            let mut new_block_size: usize = 64 * 1024;
            while new_block_size < self.block_size && new_block_size < 64 * 1024 * 1024 {
                new_block_size *= 2;
            }
            self.block_size = new_block_size;
        }
        self.buffer = vec![0u8; self.block_size];
        // Disk-like inputs can use lseek() (DEVIATION: not on stdin).
        if is_disk_like && matches!(input, Input::File(_)) {
            self.use_lseek = true;
            self.size = st.len() as i64;
        }
        self.input = input;
        Status::Ok
    }
}

impl ReadSource for FilenameSource {
    fn open(&mut self, a: &mut Archive) -> Status {
        self.open_impl(a)
    }

    /// C: file_read
    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status> {
        loop {
            let res = match &mut self.input {
                Input::File(f) => f.read(&mut self.buffer[..self.block_size]),
                Input::Stdin => std::io::stdin()
                    .lock()
                    .read(&mut self.buffer[..self.block_size]),
                Input::None => Ok(0),
            };
            match res {
                Ok(n) => return Ok(&self.buffer[..n]),
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    match &self.filename {
                        None => a.set_error(io_errno(&e), "Error reading stdin"),
                        Some(f) => a.set_error(io_errno(&e), format!("Error reading '{f}'")),
                    }
                    return Err(Status::Fatal);
                }
            }
        }
    }

    fn has_skip(&self) -> bool {
        true
    }

    /// C: file_skip / file_skip_lseek
    fn skip(&mut self, a: &mut Archive, request: i64) -> i64 {
        if !self.use_lseek {
            return 0;
        }
        let skip = request;
        let f = match &mut self.input {
            Input::File(f) => f,
            _ => return 0,
        };
        let errno;
        match f.stream_position() {
            Ok(old) => {
                let old = old as i64;
                if old >= self.size || skip > self.size - old {
                    // Do not seek past end of file.
                    errno = ESPIPE;
                } else {
                    match f.seek(SeekFrom::Current(skip)) {
                        Ok(new) => return new as i64 - old,
                        Err(e) => errno = io_errno(&e),
                    }
                }
            }
            Err(e) => errno = io_errno(&e),
        }
        // If lseek() fails, don't bother trying again.
        self.use_lseek = false;
        // Let libarchive recover with read+discard.
        if errno == ESPIPE {
            return 0;
        }
        // If the input is corrupted or truncated, fail.
        self.describe_seek_error(a, errno);
        -1
    }

    fn has_seek(&self) -> bool {
        true
    }

    /// C: file_seek
    fn seek(&mut self, a: &mut Archive, request: i64, whence: i32) -> i64 {
        let r = match &mut self.input {
            Input::File(f) => match whence {
                SEEK_SET if request >= 0 => f.seek(SeekFrom::Start(request as u64)),
                SEEK_CUR => f.seek(SeekFrom::Current(request)),
                SEEK_END => f.seek(SeekFrom::End(request)),
                _ => Err(std::io::Error::from_raw_os_error(EINVAL)),
            },
            // DEVIATION: stdin cannot be repositioned through std (ESPIPE).
            _ => Err(std::io::Error::from_raw_os_error(ESPIPE)),
        };
        match r {
            Ok(p) => p as i64,
            Err(e) => {
                self.describe_seek_error(a, io_errno(&e));
                ARCHIVE_FATAL as i64
            }
        }
    }

    fn close(&mut self, _a: &mut Archive) -> Status {
        self.close2();
        Status::Ok
    }

    fn has_switch(&self) -> bool {
        true
    }

    /// C: file_switch (close the old node, open the new one).
    fn switch(&mut self, a: &mut Archive, next: &mut dyn ReadSource) -> Status {
        self.close2();
        next.open(a)
    }
}

impl ArchiveRead {
    /// `archive_read_open_filename`: reads the archive from a file (`None`/empty reads standard input),
    /// `block_size` bytes at a time; 10240 is the traditional value, anything from a few kB up works.
    pub fn open_filename(&mut self, filename: Option<&str>, block_size: usize) -> Status {
        self.open_filenames(&[filename.unwrap_or("")], block_size)
    }

    /// `archive_read_open_file` (alias of `open_filename`).
    pub fn open_file(&mut self, filename: Option<&str>, block_size: usize) -> Status {
        self.open_filename(filename, block_size)
    }

    /// `archive_read_open_filenames`: a multi-volume set; stops at the first
    /// empty name (the C list terminator).
    pub fn open_filenames(&mut self, filenames: &[&str], block_size: usize) -> Status {
        self.archive.clear_error();
        let mut first = true;
        for name in filenames {
            if !first && name.is_empty() {
                break;
            }
            first = false;
            let src = FilenameSource::new(Some(name), block_size);
            if self.append_source(Box::new(src)) != Status::Ok {
                return Status::Fatal;
            }
        }
        if first {
            // C: NULL list -> a single stdin node.
            let src = FilenameSource::new(None, block_size);
            if self.append_source(Box::new(src)) != Status::Ok {
                return Status::Fatal;
            }
        }
        self.open1()
    }
}
