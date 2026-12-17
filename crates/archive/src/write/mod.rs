//! The write side of the framework: `ArchiveWrite`, the client sink trait, the
//! write-filter chain and the format-writer registry.
//!
//! # Writing an archive
//!
//! 1. [`ArchiveWrite::new`], then choose the format ([`ArchiveWrite::set_format_by_name`]) and, if wanted,
//!    filters ([`ArchiveWrite::add_filter_by_name`]); or both from a file name
//!    ([`ArchiveWrite::set_format_filter_by_ext`]). Options go in with [`ArchiveWrite::set_options`].
//! 2. Open the output: [`ArchiveWrite::open_memory`], [`ArchiveWrite::open_filename`], `open_fd`, or any
//!    [`WriteSink`] through [`ArchiveWrite::open`].
//! 3. For each member: fill an [`Entry`], [`ArchiveWrite::write_header`], then [`ArchiveWrite::write_data`]
//!    as often as needed.
//! 4. [`ArchiveWrite::close`], and check its result: it writes the end of the archive and flushes the filters.
//!
//! ```
//! use archive::entry::{Entry, AE_IFDIR, AE_IFREG};
//! use archive::write::MemoryOutput;
//! use archive::{ArchiveWrite, Status};
//!
//! let mut a = ArchiveWrite::new();
//! assert_eq!(a.set_format_by_name("zip"), Status::Ok);
//! assert_eq!(a.set_options(Some("zip:compression=deflate")), Status::Ok);
//! let output = MemoryOutput::with_capacity(1 << 20);
//! assert_eq!(a.open_memory(&output), Status::Ok);
//!
//! let mut dir = Entry::new();
//! dir.set_pathname("docs/");
//! dir.set_mode(AE_IFDIR | 0o755);
//! assert_eq!(a.write_header(&mut dir), Status::Ok);
//!
//! let text = "all work and no play\n".repeat(100);
//! let mut file = Entry::new();
//! file.set_pathname("docs/novel.txt");
//! file.set_mode(AE_IFREG | 0o644);
//! file.set_size(text.len() as i64);
//! assert_eq!(a.write_header(&mut file), Status::Ok);
//! assert_eq!(a.write_data(text.as_bytes()), text.len() as isize);
//!
//! assert_eq!(a.close(), Status::Ok);
//! let zip = output.to_vec();
//! assert!(zip.starts_with(b"PK"));
//! assert!(zip.len() < text.len());
//!
//! // A mistake is reported with libarchive's message.
//! let mut a = ArchiveWrite::new();
//! assert_eq!(a.set_format_by_name("zipp"), Status::Fatal);
//! assert_eq!(a.error_string(), Some("No such format 'zipp'"));
//! ```
//!
//! C: libarchive/archive_write.c, archive_write_private.h

use std::borrow::Cow;
use std::ops::{Deref, DerefMut};

use crate::entry::Entry;
use crate::error::*;
use crate::util::*;

pub mod add_filter;
pub mod filter;
pub mod format;
pub mod open_fd;
pub mod open_file;
pub mod open_filename;
pub mod open_memory;
pub mod passphrase;
pub mod set_options;

pub use open_fd::FdSink;
pub use open_filename::FilenameSink;
pub use open_memory::{MemoryOutput, MemorySink};

pub const ARCHIVE_WRITE_FILTER_STATE_NEW: u32 = 1;
pub const ARCHIVE_WRITE_FILTER_STATE_OPEN: u32 = 2;
pub const ARCHIVE_WRITE_FILTER_STATE_CLOSED: u32 = 4;
pub const ARCHIVE_WRITE_FILTER_STATE_FATAL: u32 = 0x8000;

/// The client output (the C `archive_open_callback`/`archive_write_callback`/
/// `archive_close_callback`/`archive_free_callback` + `client_data`).
///
/// Unlike the read side the callbacks get the whole `ArchiveWrite` (the C
/// callbacks `archive_write_set_bytes_in_last_block(a, ..)` and
/// `archive_write_set_skip_file(a, ..)` in `open`).
pub trait WriteSink {
    /// `archive_open_callback`.
    fn open(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
    /// `archive_write_callback`: returns the number of bytes consumed, or a
    /// value `<= 0` for failure (set the error message first).
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize;
    /// `archive_close_callback`.
    fn close(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
    /// `archive_free_callback` (called when the client filter is freed).
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
}

/// `archive_passphrase_callback` for writers.
pub type WritePassphraseCallback = Box<dyn FnMut(&mut Archive) -> Option<String>>;

/// One write filter stage (the `write`, `open`, `flush`, `close`, `free`,
/// `options` entries of `struct archive_write_filter`; the per-filter `data` is
/// `self`). `Ok` defaults match the C `NULL` entries.
pub trait FilterWriter {
    /// `options`: `None` = filter has no options (C: `options == NULL`).
    fn options(
        &mut self,
        _f: &mut FilterCtx<'_>,
        _key: &str,
        _value: Option<&str>,
    ) -> Option<Status> {
        None
    }
    /// `open`: called when the archive is opened, last filter first.
    fn open(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        Status::Ok
    }
    /// `write`: consume `data`, writing transformed output with
    /// `f.write_next(..)`.
    fn write(&mut self, f: &mut FilterCtx<'_>, data: &[u8]) -> Status;
    /// `flush`: called at every entry boundary when `bytes_written > 0`.
    fn flush(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        Status::Ok
    }
    /// `close`: flush and finish the stream.
    fn close(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        Status::Ok
    }
    /// `free`: release resources (run at archive free; `Drop` also runs).
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        Status::Ok
    }
}

struct WriteFilter {
    bytes_written: i64,
    imp: Option<Box<dyn FilterWriter>>,
    name: Cow<'static, str>,
    code: i32,
    bytes_per_block: i32,
    bytes_in_last_block: i32,
    state: u32,
    /// C `f->write == NULL` after a fatal open failure.
    write_disabled: bool,
}

/// A handle to the write filter being run (what `struct archive_write_filter *f`
/// is in the C callbacks).
pub struct FilterCtx<'a> {
    ar: &'a mut ArchiveWrite,
    idx: usize,
}

impl<'a> FilterCtx<'a> {
    /// `__archive_write_filter(f->next_filter, data)`.
    pub fn write_next(&mut self, data: &[u8]) -> Status {
        let next = self.idx + 1;
        if next >= self.ar.filters.len() {
            // C would dereference a NULL next_filter; a filter chain always ends
            // with the client filter, so this is a programmer error.
            return Status::Fatal;
        }
        self.ar.filter_write(next, data)
    }

    /// Does this filter have a next filter?
    pub fn has_next(&self) -> bool {
        self.idx + 1 < self.ar.filters.len()
    }

    /// The common archive header (for `set_error`).
    pub fn archive(&mut self) -> &mut Archive {
        &mut self.ar.archive
    }

    /// The whole `ArchiveWrite` (e.g. `ar.passphrase()`, option getters).
    pub fn ar(&mut self) -> &mut ArchiveWrite {
        self.ar
    }

    /// `f->bytes_written`.
    pub fn bytes_written(&self) -> i64 {
        self.ar.filters[self.idx].bytes_written
    }
    /// `f->bytes_per_block` / `f->bytes_in_last_block` (set by the client filter).
    pub fn bytes_per_block(&self) -> i32 {
        self.ar.filters[self.idx].bytes_per_block
    }
    pub fn bytes_in_last_block(&self) -> i32 {
        self.ar.filters[self.idx].bytes_in_last_block
    }
    /// Set `f->name` / `f->code` (e.g. `"gzip"`, `ARCHIVE_FILTER_GZIP`).
    pub fn set_name(&mut self, name: impl Into<Cow<'static, str>>) {
        self.ar.filters[self.idx].name = name.into();
    }
    pub fn set_code(&mut self, code: i32) {
        self.ar.filters[self.idx].code = code;
    }
    /// C `f->write = NULL`: make later writes fail with `ARCHIVE_FATAL`.
    pub fn disable_write(&mut self) {
        self.ar.filters[self.idx].write_disabled = true;
    }
}

/// A format writer (`format_*` function pointers of `struct archive_write`; the
/// per-format `format_data` is `self`).
pub trait FormatWriter {
    /// `format_init`: called at the end of `open` (default: nothing).
    fn init(&mut self, _ar: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
    /// `format_options`: `None` = no options (C `format_options == NULL`).
    fn options(
        &mut self,
        _ar: &mut ArchiveWrite,
        _key: &str,
        _value: Option<&str>,
    ) -> Option<Status> {
        None
    }
    /// `format_write_header`.
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status;
    /// `format_write_data`: returns bytes accepted, or a negative status.
    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize;
    /// `format_finish_entry` (default: nothing).
    fn finish_entry(&mut self, _ar: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
    /// `format_close`.
    fn close(&mut self, _ar: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
    /// `format_free`.
    fn free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        Status::Ok
    }
}

/// Identity of an installed format (what `archive_write_set_format_X` assigns).
#[derive(Clone, Copy, Debug)]
pub struct FormatInfo {
    /// `a->format_name` (module name, e.g. "ustar"): used by option dispatch.
    pub name: &'static str,
    /// `a->archive.archive_format` (an `ARCHIVE_FORMAT_*` value).
    pub format: i32,
    /// `a->archive.archive_format_name` (e.g. "POSIX ustar").
    pub format_name: &'static str,
}

struct WriteFormat {
    name: &'static str,
    imp: Option<Box<dyn FormatWriter>>,
}

/// `struct archive_write`.
pub struct ArchiveWrite {
    pub archive: Archive,

    /// Utility: a block of nulls.
    nulls: Vec<u8>,

    bytes_per_block: i32,
    bytes_in_last_block: i32,

    filters: Vec<WriteFilter>,
    format: Option<WriteFormat>,

    passphrase: Option<String>,
    passphrase_callback: Option<WritePassphraseCallback>,
    freed: bool,
}

impl Deref for ArchiveWrite {
    type Target = Archive;
    fn deref(&self) -> &Archive {
        &self.archive
    }
}
impl DerefMut for ArchiveWrite {
    fn deref_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
}

impl Default for ArchiveWrite {
    fn default() -> Self {
        ArchiveWrite::new()
    }
}

/// The client (last) filter: owns the sink and does the final blocking.
struct ClientFilter {
    sink: Option<Box<dyn WriteSink>>,
    buffer_size: usize,
    avail: usize,
    buffer: Vec<u8>,
    next: usize,
}

impl ArchiveWrite {
    /// `archive_write_new`: a writer with no format and no filters yet. Choose a format before opening
    /// the output; without filters the archive is written uncompressed.
    pub fn new() -> ArchiveWrite {
        ArchiveWrite {
            archive: Archive::new(ARCHIVE_WRITE_MAGIC),
            nulls: vec![0u8; 1024],
            // The value 10240 here matches the traditional tar default, but is
            // otherwise arbitrary.
            bytes_per_block: 10240,
            bytes_in_last_block: -1, // Default
            filters: Vec::new(),
            format: None,
            passphrase: None,
            passphrase_callback: None,
            freed: false,
        }
    }

    /// `archive_write_set_bytes_per_block`.
    pub fn set_bytes_per_block(&mut self, bytes_per_block: i32) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_write_set_bytes_per_block"
        );
        if bytes_per_block < 0 {
            // Do nothing if the bytes_per_block is negative.
            return Status::Ok;
        }
        self.bytes_per_block = bytes_per_block;
        Status::Ok
    }

    /// `archive_write_get_bytes_per_block`.
    pub fn get_bytes_per_block(&mut self) -> i32 {
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_get_bytes_per_block",
        ) == Status::Fatal
        {
            return ARCHIVE_FATAL;
        }
        if self.bytes_per_block < 0 {
            // Don't return a negative value.
            return 1;
        }
        self.bytes_per_block
    }

    /// `archive_write_set_bytes_in_last_block`.
    pub fn set_bytes_in_last_block(&mut self, bytes: i32) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_set_bytes_in_last_block"
        );
        self.bytes_in_last_block = bytes;
        Status::Ok
    }

    /// `archive_write_get_bytes_in_last_block` (`-1` = not set).
    pub fn get_bytes_in_last_block(&mut self) -> i32 {
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_get_bytes_in_last_block",
        ) == Status::Fatal
        {
            return ARCHIVE_FATAL;
        }
        self.bytes_in_last_block
    }

    /// `archive_write_set_skip_file`: dev/ino of a file to be rejected (prevents
    /// adding an archive to itself).
    pub fn set_skip_file(&mut self, dev: i64, ino: i64) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_write_set_skip_file"
        );
        self.archive.skip_file = Some((dev, ino));
        Status::Ok
    }

    /// `archive_write_fail`: force the archive into the FATAL state; returns the
    /// state value (as the C does).
    pub fn fail(&mut self) -> i32 {
        self.archive.state = ARCHIVE_STATE_FATAL;
        self.archive.state as i32
    }

    // ----- filters -----

    /// `__archive_write_allocate_filter` + the common setup of every
    /// `archive_write_add_filter_*`: append `imp` as the next filter (closer to
    /// the client than the previous one). The caller has already done its own
    /// `check_magic(NEW)`.
    pub fn add_filter(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        code: i32,
        imp: Box<dyn FilterWriter>,
    ) {
        self.filters.push(WriteFilter {
            bytes_written: 0,
            imp: Some(imp),
            name: name.into(),
            code,
            bytes_per_block: 0,
            bytes_in_last_block: 0,
            state: ARCHIVE_WRITE_FILTER_STATE_NEW,
            write_disabled: false,
        });
    }

    /// Number of filters added so far (the client filter appears once open).
    pub fn num_filters(&self) -> usize {
        self.filters.len()
    }

    /// `__archive_write_filter(f, buff, length)` for filter index `idx`.
    fn filter_write(&mut self, idx: usize, buff: &[u8]) -> Status {
        // Never write to non-open filters.
        if self.filters[idx].state != ARCHIVE_WRITE_FILTER_STATE_OPEN {
            return Status::Fatal;
        }
        if buff.is_empty() {
            return Status::Ok;
        }
        if self.filters[idx].write_disabled {
            // If unset, a fatal error has already occurred, so this filter
            // didn't open. We cannot write anything.
            return Status::Fatal;
        }
        let mut imp = match self.filters[idx].imp.take() {
            Some(i) => i,
            None => return Status::Fatal,
        };
        let r = imp.write(&mut FilterCtx { ar: self, idx }, buff);
        self.filters[idx].imp = Some(imp);
        self.filters[idx].bytes_written = self.filters[idx]
            .bytes_written
            .wrapping_add(buff.len() as i64);
        r
    }

    /// `__archive_write_output(a, buff, length)`: write to the first filter.
    pub fn write_output(&mut self, buff: &[u8]) -> Status {
        if self.filters.is_empty() {
            return Status::Fatal;
        }
        self.filter_write(0, buff)
    }

    /// `__archive_write_nulls(a, length)`.
    pub fn write_nulls(&mut self, mut length: usize) -> Status {
        if length == 0 {
            return Status::Ok;
        }
        while length > 0 {
            let to_write = std::cmp::min(length, self.nulls.len());
            let nulls = std::mem::take(&mut self.nulls);
            let r = self.write_output(&nulls[..to_write]);
            self.nulls = nulls;
            if r < Status::Ok {
                return r;
            }
            length -= to_write;
        }
        Status::Ok
    }

    /// Recursive filter open: the last filter is opened first.
    fn open_filter(&mut self, idx: usize) -> Status {
        let mut ret = Status::Ok;
        if idx + 1 < self.filters.len() {
            ret = self.open_filter(idx + 1);
        }
        if ret != Status::Ok {
            return ret;
        }
        if self.filters[idx].state != ARCHIVE_WRITE_FILTER_STATE_NEW {
            return Status::Fatal;
        }
        let mut imp = match self.filters[idx].imp.take() {
            Some(i) => i,
            None => {
                self.filters[idx].state = ARCHIVE_WRITE_FILTER_STATE_OPEN;
                return Status::Ok;
            }
        };
        let ret = imp.open(&mut FilterCtx { ar: self, idx });
        self.filters[idx].imp = Some(imp);
        self.filters[idx].state = if ret == Status::Ok {
            ARCHIVE_WRITE_FILTER_STATE_OPEN
        } else {
            ARCHIVE_WRITE_FILTER_STATE_FATAL
        };
        ret
    }

    fn filters_open(&mut self) -> Status {
        if self.filters.is_empty() {
            return Status::Ok;
        }
        self.open_filter(0)
    }

    fn filters_close(&mut self) -> Status {
        let mut ret = Status::Ok;
        for idx in 0..self.filters.len() {
            // Do not close filters that are not open.
            if self.filters[idx].state == ARCHIVE_WRITE_FILTER_STATE_OPEN {
                let mut imp = match self.filters[idx].imp.take() {
                    Some(i) => i,
                    None => {
                        self.filters[idx].state = ARCHIVE_WRITE_FILTER_STATE_CLOSED;
                        continue;
                    }
                };
                let ret1 = imp.close(&mut FilterCtx { ar: self, idx });
                self.filters[idx].imp = Some(imp);
                if ret1 < ret {
                    ret = ret1;
                }
                self.filters[idx].state = if ret1 == Status::Ok {
                    ARCHIVE_WRITE_FILTER_STATE_CLOSED
                } else {
                    ARCHIVE_WRITE_FILTER_STATE_FATAL
                };
            }
        }
        ret
    }

    fn filters_flush(&mut self) -> Status {
        let mut ret = Status::Ok;
        for idx in 0..self.filters.len() {
            if self.filters[idx].bytes_written > 0 {
                if let Some(mut imp) = self.filters[idx].imp.take() {
                    let ret1 = imp.flush(&mut FilterCtx { ar: self, idx });
                    self.filters[idx].imp = Some(imp);
                    if ret1 < ret {
                        ret = ret1;
                    }
                    if ret1 < Status::Warn {
                        self.filters[idx].state = ARCHIVE_WRITE_FILTER_STATE_FATAL;
                    }
                }
            }
        }
        ret
    }

    /// `__archive_write_filters_free`.
    pub fn filters_free(&mut self) -> Status {
        let mut r = Status::Ok;
        for idx in 0..self.filters.len() {
            if let Some(mut imp) = self.filters[idx].imp.take() {
                let r1 = imp.free(&mut FilterCtx { ar: self, idx });
                if r > r1 {
                    r = r1;
                }
                self.filters[idx].imp = Some(imp);
            }
        }
        self.filters.clear();
        r
    }

    // ----- format -----

    /// What every `archive_write_set_format_X` does after its `check_magic(NEW)`:
    /// unregister any previous format (calling its `free`), then install this
    /// one and set `archive_format` / `archive_format_name`.
    pub fn install_format(&mut self, info: FormatInfo, imp: Box<dyn FormatWriter>) {
        self.free_format();
        self.archive.archive_format = info.format;
        self.archive.archive_format_name = Some(Cow::Borrowed(info.format_name));
        self.format = Some(WriteFormat {
            name: info.name,
            imp: Some(imp),
        });
    }

    /// Run `format_free` on the installed format (if any) and drop it.
    pub fn free_format(&mut self) -> Status {
        match self.format.take() {
            None => Status::Ok,
            Some(mut f) => match f.imp.take() {
                Some(mut imp) => imp.free(self),
                None => Status::Ok,
            },
        }
    }

    /// `a->format_name` of the installed format.
    pub fn format_module_name(&self) -> Option<&'static str> {
        self.format.as_ref().map(|f| f.name)
    }

    fn with_format<R>(
        &mut self,
        f: impl FnOnce(&mut dyn FormatWriter, &mut ArchiveWrite) -> R,
    ) -> R {
        let mut imp = self
            .format
            .as_mut()
            .and_then(|fm| fm.imp.take())
            .expect("format writer re-entered while running");
        let r = f(&mut *imp, self);
        if let Some(fm) = self.format.as_mut() {
            fm.imp = Some(imp);
        }
        r
    }

    // ----- open / write / close -----

    /// `archive_write_open2` (the sink bundles opener/writer/closer/freer).
    pub fn open(&mut self, sink: Box<dyn WriteSink>) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_write_open"
        );
        self.archive.clear_error();

        self.add_filter(
            "none",
            ARCHIVE_FILTER_NONE,
            Box::new(ClientFilter {
                sink: Some(sink),
                buffer_size: 0,
                avail: 0,
                buffer: Vec::new(),
                next: 0,
            }),
        );

        let ret = self.filters_open();
        if ret < Status::Warn {
            let r1 = self.filters_close();
            self.filters_free();
            return if r1 < ret { r1 } else { ret };
        }
        self.state = ARCHIVE_STATE_HEADER;
        let mut ret = ret;
        if self.format.is_some() {
            ret = self.with_format(|f, ar| f.init(ar));
        }
        ret
    }

    /// `archive_write_close`: finishes the last entry, writes the end of the archive, flushes the
    /// filters and closes the output. An error here means the archive is incomplete.
    pub fn close(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_write_close"
        );
        if self.state == ARCHIVE_STATE_NEW || self.state == ARCHIVE_STATE_CLOSED {
            return Status::Ok; // Okay to close() when not open.
        }
        self.archive.clear_error();

        let mut r = Status::Ok;
        // Finish the last entry if a finish callback is specified.
        if self.state == ARCHIVE_STATE_DATA && self.format.is_some() {
            r = self.with_format(|f, ar| f.finish_entry(ar));
        }

        // Finish off the archive.
        if self.format.is_some() {
            let r1 = self.with_format(|f, ar| f.close(ar));
            if r1 < r {
                r = r1;
            }
        }

        // Finish the compression and close the stream.
        let r1 = self.filters_close();
        if r1 < r {
            r = r1;
        }

        if self.state != ARCHIVE_STATE_FATAL {
            self.state = ARCHIVE_STATE_CLOSED;
        }
        r
    }

    /// `archive_write_free`: closes (unless fatal) and releases everything.
    /// Dropping an `ArchiveWrite` does the same, discarding the status.
    pub fn free(mut self) -> Status {
        self.free_impl()
    }

    fn free_impl(&mut self) -> Status {
        if self.freed {
            return Status::Ok;
        }
        self.freed = true;
        // It is okay to call free() in state FATAL.
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_write_free"
        );
        let mut r = Status::Ok;
        if self.state != ARCHIVE_STATE_FATAL {
            r = self.close();
        }

        // Release format resources.
        let r1 = self.free_format();
        if r1 < r {
            r = r1;
        }

        self.filters_free();

        // Release various dynamic buffers.
        self.nulls = Vec::new();
        self.passphrase = None;
        self.archive.magic = 0;
        r
    }

    /// `archive_write_header`: starts a new member (finishing the previous one). The entry needs at
    /// least a pathname and a file type; most formats also need the size before any data is written.
    /// `Warn` means the entry was written with a remark, for example a value the format cannot store.
    pub fn write_header(&mut self, entry: &mut Entry) -> Status {
        self.archive.file_count += 1;
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_DATA | ARCHIVE_STATE_HEADER,
            "archive_write_header"
        );
        self.archive.clear_error();

        if self.format.is_none() {
            self.set_error(-1, "Format must be set before you can write to an archive.");
            self.state = ARCHIVE_STATE_FATAL;
            return Status::Fatal;
        }

        // In particular, "retry" and "fatal" get returned immediately.
        let mut ret = self.finish_entry();
        if ret == Status::Fatal {
            self.state = ARCHIVE_STATE_FATAL;
            return Status::Fatal;
        }
        if ret < Status::Ok && ret != Status::Warn {
            return ret;
        }

        if let Some((dev, ino)) = self.archive.skip_file {
            if entry.dev_is_set()
                && entry.ino_is_set()
                && entry.dev() as i64 == dev
                && entry.ino64() == ino
            {
                self.set_error(0, "Can't add archive to itself");
                return Status::Failed;
            }
        }

        // Flush filters at boundary.
        let r2 = self.filters_flush();
        if r2 == Status::Failed {
            return Status::Failed;
        }
        if r2 == Status::Fatal {
            self.state = ARCHIVE_STATE_FATAL;
            return Status::Fatal;
        }
        if r2 < ret {
            ret = r2;
        }

        // Format and write header.
        let r2 = self.with_format(|f, ar| f.write_header(ar, entry));
        if r2 == Status::Failed {
            return Status::Failed;
        }
        if r2 == Status::Fatal {
            self.state = ARCHIVE_STATE_FATAL;
            return Status::Fatal;
        }
        if r2 < ret {
            ret = r2;
        }

        self.state = ARCHIVE_STATE_DATA;
        ret
    }

    /// `archive_write_finish_entry`: ends the current member, padding it if less data was written than
    /// the header announced. Optional: `write_header` and `close` do it too.
    pub fn finish_entry(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_write_finish_entry"
        );
        let mut ret = Status::Ok;
        if self.state & ARCHIVE_STATE_DATA != 0 && self.format.is_some() {
            ret = self.with_format(|f, ar| f.finish_entry(ar));
        }
        if ret == Status::Fatal {
            self.state = ARCHIVE_STATE_FATAL;
        } else {
            self.state = ARCHIVE_STATE_HEADER;
        }
        ret
    }

    /// `archive_write_data`: returns bytes written or a negative status.
    /// Data beyond the size given in the header is not written, and the count returned says so.
    pub fn write_data(&mut self, buff: &[u8]) -> isize {
        let max_write = i32::MAX as usize;
        if crate::check_magic::archive_check_magic(
            &mut self.archive,
            ARCHIVE_WRITE_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_write_data",
        ) == Status::Fatal
        {
            return ARCHIVE_FATAL as isize;
        }
        let s = std::cmp::min(buff.len(), max_write);
        self.archive.clear_error();
        let ret = self.with_format(|f, ar| f.write_data(ar, &buff[..s]));
        if ret == ARCHIVE_FATAL as isize {
            self.state = ARCHIVE_STATE_FATAL;
        }
        ret
    }

    // ----- filter info -----

    /// `archive_filter_count`.
    pub fn filter_count(&self) -> i32 {
        self.filters.len() as i32
    }

    fn filter_lookup(&self, n: i32) -> Option<usize> {
        if n == -1 {
            return if self.filters.is_empty() {
                None
            } else {
                Some(self.filters.len() - 1)
            };
        }
        if n < 0 {
            return None;
        }
        let n = n as usize;
        if n < self.filters.len() {
            Some(n)
        } else {
            None
        }
    }

    /// `archive_filter_code` (-1 if none).
    pub fn filter_code(&self, n: i32) -> i32 {
        self.filter_lookup(n).map_or(-1, |i| self.filters[i].code)
    }
    /// `archive_filter_name`.
    pub fn filter_name(&self, n: i32) -> Option<&str> {
        self.filter_lookup(n).map(|i| &*self.filters[i].name)
    }
    /// `archive_filter_bytes` (-1 if none).
    pub fn filter_bytes(&self, n: i32) -> i64 {
        self.filter_lookup(n)
            .map_or(-1, |i| self.filters[i].bytes_written)
    }

    // ----- passphrase (archive_write_set_passphrase.c); see passphrase.rs -----
    pub(crate) fn passphrase_mut(&mut self) -> &mut Option<String> {
        &mut self.passphrase
    }
    pub(crate) fn passphrase_callback_mut(&mut self) -> &mut Option<WritePassphraseCallback> {
        &mut self.passphrase_callback
    }

    // ----- option dispatch hooks (set_options.rs) -----
    pub(crate) fn run_format_options(&mut self, key: &str, value: Option<&str>) -> Option<Status> {
        self.format.as_ref()?;
        self.with_format(|f, ar| f.options(ar, key, value))
    }

    pub(crate) fn run_filter_options(
        &mut self,
        idx: usize,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        let mut imp = self.filters[idx].imp.take()?;
        let r = imp.options(&mut FilterCtx { ar: self, idx }, key, value);
        self.filters[idx].imp = Some(imp);
        r
    }

    pub(crate) fn filter_name_at(&self, idx: usize) -> &str {
        &self.filters[idx].name
    }
    pub(crate) fn filters_len(&self) -> usize {
        self.filters.len()
    }
}

impl Drop for ArchiveWrite {
    fn drop(&mut self) {
        let _ = self.free_impl();
    }
}

// ---------------------------------------------------------------------------
// The client filter: blocking + the client write callback
// ---------------------------------------------------------------------------

impl FilterWriter for ClientFilter {
    /// C: archive_write_client_open
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let bpb = f.ar.get_bytes_per_block();
        let bilb = f.ar.get_bytes_in_last_block();
        f.ar.filters[f.idx].bytes_per_block = bpb;
        f.ar.filters[f.idx].bytes_in_last_block = bilb;
        let buffer_size = if bpb < 0 { 0 } else { bpb as usize };
        let mut probe: Vec<u8> = Vec::new();
        if probe.try_reserve_exact(buffer_size).is_err() {
            f.archive()
                .set_error(ENOMEM, "Can't allocate data for output buffering");
            return Status::Fatal;
        }
        drop(probe);
        self.buffer = vec![0u8; buffer_size];
        self.buffer_size = buffer_size;
        self.next = 0;
        self.avail = buffer_size;
        let mut sink = self.sink.take().expect("sink present");
        let r = sink.open(f.ar);
        self.sink = Some(sink);
        r
    }

    /// C: archive_write_client_write
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        let mut sink = self.sink.take().expect("sink present");
        let r = self.client_write(&mut *sink, f, buff);
        self.sink = Some(sink);
        r
    }

    /// C: archive_write_client_close
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut sink = self.sink.take().expect("sink present");
        let mut ret = Status::Ok;
        // If there's pending data, pad and write the last block.
        if self.next != 0 {
            let mut block_length = (self.buffer_size - self.avail) as i64;
            let bytes_per_block = f.ar.bytes_per_block as i64;
            let bytes_in_last_block = f.ar.bytes_in_last_block as i64;
            // Tricky calculation to determine size of last block.
            let mut target_block_length = if bytes_in_last_block <= 0 {
                // Default or Zero: pad to full block.
                bytes_per_block
            } else {
                // Round to next multiple of bytes_in_last_block.
                bytes_in_last_block
                    * ((block_length + bytes_in_last_block - 1) / bytes_in_last_block)
            };
            if target_block_length > bytes_per_block {
                target_block_length = bytes_per_block;
            }
            if block_length < target_block_length {
                let (s, e) = (
                    self.next,
                    self.next + (target_block_length - block_length) as usize,
                );
                self.buffer[s..e].fill(0);
                block_length = target_block_length;
            }
            let mut p = 0usize;
            let mut to_write = block_length as usize;
            while to_write > 0 {
                let bytes_written = sink.write(f.ar, &self.buffer[p..p + to_write]);
                if bytes_written <= 0 {
                    ret = Status::Fatal;
                    break;
                }
                if bytes_written as usize > to_write {
                    f.archive().set_error(-1, "write overrun");
                    ret = Status::Fatal;
                    break;
                }
                p += bytes_written as usize;
                to_write -= bytes_written as usize;
            }
        }
        // C ignores the closer's return value here.
        let _ = sink.close(f.ar);
        self.sink = Some(sink);
        // Clear the close handler myself not to be called again.
        f.ar.filters[f.idx].state = ARCHIVE_WRITE_FILTER_STATE_CLOSED;
        ret
    }

    /// C: archive_write_client_free
    fn free(&mut self, f: &mut FilterCtx<'_>) -> Status {
        if let Some(mut sink) = self.sink.take() {
            let _ = sink.free(f.ar);
        }
        // Clear passphrase.
        f.ar.passphrase = None;
        self.buffer = Vec::new();
        Status::Ok
    }
}

impl ClientFilter {
    fn client_write(
        &mut self,
        sink: &mut dyn WriteSink,
        f: &mut FilterCtx<'_>,
        buff: &[u8],
    ) -> Status {
        let mut remaining = buff.len();
        let mut pos = 0usize;

        // If there is no buffer for blocking, just pass the data straight through
        // to the client write callback. In particular, this supports "no write
        // delay" operation for special applications. Just set the block size to
        // zero.
        if self.buffer_size == 0 {
            while remaining > 0 {
                let bytes_written = sink.write(f.ar, &buff[pos..pos + remaining]);
                if bytes_written <= 0 {
                    return Status::Fatal;
                }
                // C does not check for overrun in this path; clamp so that a
                // misbehaving sink cannot make us slice out of bounds.
                let bw = std::cmp::min(bytes_written as usize, remaining);
                remaining -= bw;
                pos += bw;
            }
            return Status::Ok;
        }

        // If the copy buffer isn't empty, try to fill it.
        if self.avail < self.buffer_size {
            // ... copy data into buffer ...
            let to_copy = std::cmp::min(remaining, self.avail);
            self.buffer[self.next..self.next + to_copy].copy_from_slice(&buff[pos..pos + to_copy]);
            self.next += to_copy;
            self.avail -= to_copy;
            pos += to_copy;
            remaining -= to_copy;
            // ... if it's full, write it out.
            if self.avail == 0 {
                let mut p = 0usize;
                let mut to_write = self.buffer_size;
                while to_write > 0 {
                    let bytes_written = sink.write(f.ar, &self.buffer[p..p + to_write]);
                    if bytes_written <= 0 {
                        return Status::Fatal;
                    }
                    if bytes_written as usize > to_write {
                        f.archive().set_error(-1, "write overrun");
                        return Status::Fatal;
                    }
                    p += bytes_written as usize;
                    to_write -= bytes_written as usize;
                }
                self.next = 0;
                self.avail = self.buffer_size;
            }
        }

        while remaining >= self.buffer_size {
            // Write out full blocks directly to client.
            let bytes_written = sink.write(f.ar, &buff[pos..pos + self.buffer_size]);
            if bytes_written <= 0 {
                return Status::Fatal;
            }
            // (C advances by the returned count without bounds checks.)
            let bw = std::cmp::min(bytes_written as usize, remaining);
            pos += bw;
            remaining -= bw;
        }

        if remaining > 0 {
            // Copy last bit into copy buffer.
            self.buffer[self.next..self.next + remaining]
                .copy_from_slice(&buff[pos..pos + remaining]);
            self.next += remaining;
            self.avail -= remaining;
        }
        Status::Ok
    }
}
