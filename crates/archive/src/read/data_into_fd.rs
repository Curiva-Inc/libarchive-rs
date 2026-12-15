//! `archive_read_data_into_fd`.
//!
//! C: libarchive/archive_read_data_into_fd.c

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};

use super::ArchiveRead;
use crate::error::*;
use crate::util::*;

/// Maximum amount of data to write at one time.
const MAX_WRITE: usize = 1024 * 1024;

fn pad_to(
    a: &mut Archive,
    out: &mut File,
    can_lseek: bool,
    nulls: &[u8],
    target_offset: i64,
    mut actual_offset: i64,
) -> Status {
    if can_lseek {
        // lseek(fd, target - actual, SEEK_CUR)
        let r = out.seek(SeekFrom::Current(target_offset - actual_offset));
        match r {
            Ok(p) if p as i64 == target_offset => return Status::Ok,
            Ok(_) => {
                a.set_error(0, "Seek error");
                return Status::Fatal;
            }
            Err(e) => {
                a.set_error(io_errno(&e), "Seek error");
                return Status::Fatal;
            }
        }
    }
    while target_offset > actual_offset {
        let mut to_write = nulls.len();
        if target_offset < actual_offset + nulls.len() as i64 {
            to_write = (target_offset - actual_offset) as usize;
        }
        match out.write(&nulls[..to_write]) {
            Ok(n) => actual_offset += n as i64,
            Err(e) => {
                a.set_error(io_errno(&e), "Write error");
                return Status::Fatal;
            }
        }
    }
    Status::Ok
}

impl ArchiveRead {
    /// `archive_read_data_into_fd`: write the rest of the current entry into
    /// `out`, sparse-aware (seeks over holes when `out` is a regular file).
    pub fn data_into_fd(&mut self, out: &mut File) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_data_into_fd"
        );

        let can_lseek = out
            .metadata()
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        let nulls = if can_lseek {
            Vec::new()
        } else {
            vec![0u8; 16384]
        };
        let mut actual_offset: i64 = 0;
        let mut target_offset: i64;
        let mut r;

        loop {
            let (rr, data, off) = self.read_data_block();
            r = rr;
            target_offset = off;
            if r != Status::Ok {
                break;
            }
            let data = data.to_vec();
            if target_offset > actual_offset {
                r = pad_to(
                    &mut self.archive,
                    out,
                    can_lseek,
                    &nulls,
                    target_offset,
                    actual_offset,
                );
                if r != Status::Ok {
                    break;
                }
                actual_offset = target_offset;
            }
            let mut p = 0usize;
            while p < data.len() {
                let bytes_to_write = std::cmp::min(data.len() - p, MAX_WRITE);
                match out.write(&data[p..p + bytes_to_write]) {
                    Ok(n) => {
                        actual_offset += n as i64;
                        p += n;
                    }
                    Err(e) => {
                        self.set_error(io_errno(&e), "Write error");
                        return Status::Fatal;
                    }
                }
            }
        }

        if r == Status::Eof && target_offset > actual_offset {
            let r2 = pad_to(
                &mut self.archive,
                out,
                can_lseek,
                &nulls,
                target_offset,
                actual_offset,
            );
            if r2 != Status::Ok {
                r = r2;
            }
        }
        if r != Status::Eof {
            return r;
        }
        Status::Ok
    }
}
