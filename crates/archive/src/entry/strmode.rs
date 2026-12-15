//! `ls -l` style mode string.
//!
//! C: libarchive/archive_entry_strmode.c

use super::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_IFSOCK};

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;

impl Entry {
    /// `archive_entry_strmode` computed into a fresh buffer (11 characters, no NUL).
    pub fn to_strmode(&self) -> [u8; 11] {
        const PERMBITS: [u32; 9] = [
            0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
        ];
        // Fill in a default string, then selectively override.
        let mut bp = *b"?rwxrwxrwx ";
        let mode = self.mode();
        match self.filetype() {
            AE_IFREG => bp[0] = b'-',
            AE_IFBLK => bp[0] = b'b',
            AE_IFCHR => bp[0] = b'c',
            AE_IFDIR => bp[0] = b'd',
            AE_IFLNK => bp[0] = b'l',
            AE_IFSOCK => bp[0] = b's',
            AE_IFIFO => bp[0] = b'p',
            _ => {
                if self.hardlink().is_some() {
                    bp[0] = b'h';
                }
            }
        }
        for (i, pb) in PERMBITS.iter().enumerate() {
            if mode & pb == 0 {
                bp[i + 1] = b'-';
            }
        }
        if mode & S_ISUID != 0 {
            bp[3] = if mode & 0o100 != 0 { b's' } else { b'S' };
        }
        if mode & S_ISGID != 0 {
            bp[6] = if mode & 0o010 != 0 { b's' } else { b'S' };
        }
        if mode & S_ISVTX != 0 {
            bp[9] = if mode & 0o001 != 0 { b't' } else { b'T' };
        }
        if self.acl_types() != 0 {
            bp[10] = b'+';
        }
        bp
    }

    /// `archive_entry_strmode`: the string is also kept in the entry (NUL terminated, so that
    /// `archive-capi` can hand out a pointer to it).
    pub fn strmode(&mut self) -> &[u8] {
        let b = self.to_strmode();
        self.strmode[..11].copy_from_slice(&b);
        self.strmode[11] = 0;
        &self.strmode[..11]
    }
}
