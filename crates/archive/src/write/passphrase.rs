//! `archive_write_set_passphrase*`.
//!
//! C: libarchive/archive_write_set_passphrase.c

use super::{ArchiveWrite, WritePassphraseCallback};
use crate::error::*;
use crate::util::*;

impl ArchiveWrite {
    fn set_passphrase_inner(&mut self, p: Option<&str>) -> Status {
        match p {
            Some(p) if !p.is_empty() => {
                *self.passphrase_mut() = Some(p.to_string());
                Status::Ok
            }
            _ => {
                self.set_error(ARCHIVE_ERRNO_MISC, "Empty passphrase is unacceptable");
                Status::Failed
            }
        }
    }

    /// `archive_write_set_passphrase`: the passphrase for formats that encrypt. For zip, also choose the
    /// method with `set_options(Some("zip:encryption=aes256"))` (or `aes128`, `zipcrypt`).
    pub fn set_passphrase(&mut self, p: Option<&str>) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_write_set_passphrase"
        );
        self.set_passphrase_inner(p)
    }

    /// `archive_write_set_passphrase_callback`.
    pub fn set_passphrase_callback(&mut self, cb: WritePassphraseCallback) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_write_set_passphrase_callback"
        );
        *self.passphrase_callback_mut() = Some(cb);
        Status::Ok
    }

    /// `__archive_write_get_passphrase`.
    pub fn get_passphrase(&mut self) -> Option<String> {
        if self.passphrase_mut().is_some() {
            return self.passphrase_mut().clone();
        }
        if let Some(mut cb) = self.passphrase_callback_mut().take() {
            let p = cb(&mut self.archive);
            let _ = self.set_passphrase_inner(p.as_deref());
        }
        self.passphrase_mut().clone()
    }
}
