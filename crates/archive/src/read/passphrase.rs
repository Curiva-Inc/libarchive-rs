//! Decryption passphrase list shared by encrypted-format readers.
//!
//! C: libarchive/archive_read_add_passphrase.c

use super::{ArchiveRead, PassphraseCallback};
use crate::error::*;
use crate::util::*;

impl ArchiveRead {
    /// `archive_read_add_passphrase`: a passphrase to try on encrypted zip entries.
    /// Several may be added; call before opening the input.
    pub fn add_passphrase(&mut self, passphrase: Option<&str>) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_add_passphrase"
        );
        match passphrase {
            Some(p) if !p.is_empty() => {
                self.passphrases.list.push_back(p.to_string());
                Status::Ok
            }
            _ => {
                self.set_error(ARCHIVE_ERRNO_MISC, "Empty passphrase is unacceptable");
                Status::Failed
            }
        }
    }

    /// `archive_read_set_passphrase_callback`.
    pub fn set_passphrase_callback(&mut self, cb: PassphraseCallback) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_set_passphrase_callback"
        );
        self.passphrases.callback = Some(cb);
        Status::Ok
    }

    /// `__archive_read_reset_passphrase`: call in advance when you start to get
    /// a passphrase for decryption for an entry.
    pub fn reset_passphrase(&mut self) {
        self.passphrases.candidate = -1;
    }

    /// `__archive_read_next_passphrase`: the next passphrase to try, or `None`.
    pub fn next_passphrase(&mut self) -> Option<String> {
        let p: Option<String> = if self.passphrases.candidate < 0 {
            // Count out how many passphrases we have.
            self.passphrases.candidate = self.passphrases.list.len() as i32;
            self.passphrases.list.front().cloned()
        } else if self.passphrases.candidate > 1 {
            // Rotate a passphrase list.
            self.passphrases.candidate -= 1;
            if let Some(h) = self.passphrases.list.pop_front() {
                self.passphrases.list.push_back(h);
            }
            // Pick a new passphrase candidate up.
            self.passphrases.list.front().cloned()
        } else if self.passphrases.candidate == 1 {
            // This case is that all candidates failed to decrypt.
            self.passphrases.candidate = 0;
            if self.passphrases.list.len() > 1 {
                // Rotate a passphrase list.
                if let Some(h) = self.passphrases.list.pop_front() {
                    self.passphrases.list.push_back(h);
                }
            }
            None
        } else {
            // There is no passphrase candidate.
            None
        };

        if p.is_some() {
            return p;
        }
        if let Some(mut cb) = self.passphrases.callback.take() {
            // Get a passphrase through a call-back function since we tried all
            // passphrases out or we don't have it.
            let got = cb(&mut self.archive);
            self.passphrases.callback = Some(cb);
            if let Some(ph) = got {
                // insert_passphrase_to_head
                self.passphrases.list.push_front(ph.clone());
                self.passphrases.candidate = 1;
                return Some(ph);
            }
        }
        None
    }
}
