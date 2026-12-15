//! `archive_read_extract` / `archive_read_extract2`: copy an entry from a reader
//! into a disk writer. The disk side (`archive_write_disk`) lands with L3; until
//! then this module defines the [`DiskWriter`] contract it must satisfy.
//!
//! C: libarchive/archive_read_extract.c, archive_read_extract2.c

use super::ArchiveRead;
use crate::entry::Entry;
use crate::error::*;
use crate::util::*;

/// What `archive_read_extract2` needs from the "disk" archive (`struct archive
/// *ad`, an `archive_write_disk`): the L3 `ArchiveWriteDisk` implements this.
pub trait DiskWriter {
    /// `archive_write_disk_set_skip_file`.
    fn set_skip_file(&mut self, dev: i64, ino: i64);
    /// `archive_write_header`.
    fn write_header(&mut self, entry: &mut Entry) -> Status;
    /// `archive_write_data_block`.
    fn write_data_block(&mut self, data: &[u8], offset: i64) -> isize;
    /// `archive_write_finish_entry`.
    fn finish_entry(&mut self) -> Status;
    /// `archive_errno` / `archive_error_string` of the disk archive.
    fn errno(&self) -> i32;
    fn error_string(&self) -> Option<String>;
    /// `archive_write_free`.
    fn free(self: Box<Self>) -> Status;
}

/// `archive_write_disk_new` + `archive_write_disk_set_standard_lookup` +
/// `archive_write_disk_set_options(flags)`: installed by the L3 disk module
/// (`write::disk`) at start-up of the process via [`set_disk_factory`]. Until
/// then `archive_read_extract` fails with the C "Can't extract" error.
pub type DiskFactory = fn(flags: i32) -> Option<Box<dyn DiskWriter>>;

static DISK_FACTORY: std::sync::OnceLock<DiskFactory> = std::sync::OnceLock::new();

/// Register the constructor used by `archive_read_extract` (called once by the
/// disk module).
pub fn set_disk_factory(f: DiskFactory) {
    let _ = DISK_FACTORY.set(f);
}

/// `struct archive_read_extract`.
pub struct ReadExtract {
    /// The lazily created `archive_write_disk` object.
    pub ad: Option<Box<dyn DiskWriter>>,
    /// Progress function invoked during extract.
    pub extract_progress: Option<Box<dyn FnMut()>>,
}

/// `archive_read_extract_cleanup`.
pub(crate) fn cleanup(a: &mut ArchiveRead) -> Status {
    let mut ret = Status::Ok;
    if let Some(ex) = a.extract.take() {
        if let Some(ad) = ex.ad {
            ret = ad.free();
        }
    }
    ret
}

impl ArchiveRead {
    /// `__archive_read_get_extract`.
    pub fn get_extract(&mut self) -> &mut ReadExtract {
        self.extract.get_or_insert_with(|| ReadExtract {
            ad: None,
            extract_progress: None,
        })
    }

    /// `archive_read_extract_set_progress_callback`.
    pub fn extract_set_progress_callback(&mut self, f: Box<dyn FnMut()>) {
        self.get_extract().extract_progress = Some(f);
    }

    /// `archive_read_extract(a, entry, flags)`.
    pub fn extract(&mut self, entry: &mut Entry, flags: i32) -> Status {
        self.get_extract();
        // If we haven't initialized the archive_write_disk object, do it now.
        let need_init = self.extract.as_ref().unwrap().ad.is_none();
        if need_init {
            let ad = DISK_FACTORY.get().and_then(|f| f(flags));
            match ad {
                Some(ad) => self.extract.as_mut().unwrap().ad = Some(ad),
                None => {
                    self.set_error(ENOMEM, "Can't extract");
                    return Status::Fatal;
                }
            }
        }
        let mut ad = self.extract.as_mut().unwrap().ad.take().unwrap();
        let r = self.extract2(entry, &mut *ad);
        self.extract.as_mut().unwrap().ad = Some(ad);
        r
    }

    /// `archive_read_extract2(a, entry, ad)`.
    pub fn extract2(&mut self, entry: &mut Entry, ad: &mut dyn DiskWriter) -> Status {
        // Set up for this particular entry.
        if let Some((dev, ino)) = self.archive.skip_file {
            ad.set_skip_file(dev, ino);
        }
        let mut r = ad.write_header(entry);
        if r < Status::Warn {
            r = Status::Warn;
        }
        if r != Status::Ok {
            // If _write_header failed, copy the error.
            self.copy_disk_error(ad);
        } else if !entry.size_is_set() || entry.size() > 0 {
            // Otherwise, pour data into the entry.
            r = self.copy_data(ad);
        }
        let mut r2 = ad.finish_entry();
        if r2 < Status::Warn {
            r2 = Status::Warn;
        }
        // Use the first message.
        if r2 != Status::Ok && r == Status::Ok {
            self.copy_disk_error(ad);
        }
        // Use the worst error return.
        if r2 < r {
            r = r2;
        }
        r
    }

    fn copy_disk_error(&mut self, ad: &dyn DiskWriter) {
        self.archive.error.errno = ad.errno();
        self.archive.error.message = Some(ad.error_string().unwrap_or_default());
    }

    fn copy_data(&mut self, aw: &mut dyn DiskWriter) -> Status {
        self.get_extract();
        loop {
            let (r, data, offset) = self.read_data_block();
            if r == Status::Eof {
                return Status::Ok;
            }
            if r != Status::Ok {
                return r;
            }
            let data = data.to_vec();
            let w = aw.write_data_block(&data, offset);
            let mut r = Status::from_code(w.clamp(i32::MIN as isize, 0) as i32);
            if w > 0 {
                r = Status::Ok;
            }
            if r < Status::Warn {
                r = Status::Warn;
            }
            if r < Status::Ok {
                let (en, es) = (aw.errno(), aw.error_string());
                // archive_set_error(ar, errno(aw), "%s", error_string(aw))
                self.set_error(en, es.unwrap_or_else(|| "(null)".to_string()));
                return r;
            }
            if let Some(ex) = self.extract.as_mut() {
                if let Some(p) = ex.extract_progress.as_mut() {
                    p();
                }
            }
        }
    }
}
