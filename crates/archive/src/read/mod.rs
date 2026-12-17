//! The read side of the framework: `ArchiveRead`, the client source trait, the
//! filter chain (bidding, read-ahead/consume/seek buffering) and the format
//! registry. See `docs/api-design.md` for the contract wave-2 workers build on.
//!
//! # Reading an archive
//!
//! 1. [`ArchiveRead::new`], then say what may be detected: [`ArchiveRead::support_filter_all`] and
//!    [`ArchiveRead::support_format_all`], or single ones (`support_format_by_code`, `read::format::zip::support`).
//! 2. Open the input: [`ArchiveRead::open_memory`], [`ArchiveRead::open_filename`], `open_fd`, or any
//!    [`ReadSource`] through [`ArchiveRead::open`].
//! 3. Loop on [`ArchiveRead::next_header2`] until it returns [`Status::Eof`]. For each entry, read the data
//!    with [`ArchiveRead::read_data`] or [`ArchiveRead::read_data_block`], or go straight to the next header.
//! 4. [`ArchiveRead::close`] (also done when the value is dropped).
//!
//! ```
//! use archive::entry::Entry;
//! use archive::{ArchiveRead, Status};
//!
//! /// Names and sizes of the members of an archive of any supported kind.
//! fn list(bytes: &[u8]) -> Result<Vec<(String, i64)>, String> {
//!     let mut a = ArchiveRead::new();
//!     a.support_filter_all();
//!     a.support_format_all();
//!     if a.open_memory(bytes) != Status::Ok {
//!         return Err(a.error_string().unwrap_or("cannot open").to_string());
//!     }
//!     let mut entry = Entry::new();
//!     let mut members = Vec::new();
//!     loop {
//!         match a.next_header2(&mut entry) {
//!             Status::Eof => return Ok(members),
//!             Status::Ok | Status::Warn => {}
//!             _ => return Err(a.error_string().unwrap_or("read error").to_string()),
//!         }
//!         let name = String::from_utf8_lossy(entry.pathname().unwrap_or(b"")).into_owned();
//!         members.push((name, entry.size()));
//!     }
//! }
//!
//! // No input at all is an empty archive; bytes that are no archive are an error, not a panic.
//! assert_eq!(list(b""), Ok(vec![]));
//! assert_eq!(list(b"this is not an archive"), Err("Unrecognized archive format".to_string()));
//! ```
//!
//! Damaged or truncated input ends in `Failed` or `Fatal` with a message in `error_string()`. Formats without
//! checksums (tar, cpio, ar) cannot notice changed file contents, and the gzip filter does not verify the
//! CRC-32 trailer (the C library does not either). A 7-Zip archive inside a filter cannot be read: its reader
//! seeks.
//!
//! C: libarchive/archive_read.c, archive_read_private.h

use std::borrow::Cow;
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};

use crate::entry::Entry;
use crate::error::*;
use crate::util::*;

pub mod append_filter;
pub mod data_into_fd;
pub mod extract;
pub mod filter;
pub mod format;
pub mod open_fd;
pub mod open_file;
pub mod open_filename;
pub mod open_memory;
pub mod passphrase;
pub mod set_options;

pub use open_fd::FdSource;
pub use open_file::FileSource;
pub use open_filename::FilenameSource;
pub use open_memory::MemorySource;

/// Maximum number of registered format readers / filter bidders (`formats[16]`,
/// `bidders[16]` in the C struct).
pub const MAX_FORMATS: usize = 16;
pub const MAX_BIDDERS: usize = 16;
/// `MAX_NUMBER_FILTERS`: longest filter pipeline `choose_filters` will build.
pub const MAX_NUMBER_FILTERS: usize = 25;

// ---------------------------------------------------------------------------
// Client I/O: the ReadSource trait (archive_open/read/skip/seek/close/switch)
// ---------------------------------------------------------------------------

/// The client data source (the C `archive_read_open*` callbacks + `client_data`
/// as one object). One `ReadSource` is one "data node"; a multi-volume set is
/// several nodes (see `ArchiveRead::append_source`).
///
/// Errors are reported by setting the error on `a` (`a.set_error(..)`) and
/// returning a failure status, exactly as the C callbacks do.
pub trait ReadSource {
    /// `archive_open_callback`. Called on node 0 at open time and, when a
    /// multi-volume read advances without a `switch`, on each later node.
    fn open(&mut self, _a: &mut Archive) -> Status {
        Status::Ok
    }

    /// `archive_read_callback`: return the next block. `Ok(&[])` is end of data;
    /// `Err(status)` is a read error (the filter becomes fatal). The slice is
    /// valid until the next call.
    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status>;

    /// True if this source provides `skip` (C: `skipper != NULL`).
    fn has_skip(&self) -> bool {
        false
    }
    /// `archive_skip_callback`: skip up to `request` bytes, returning the number
    /// of bytes skipped (`0` = could not, fall back to read+discard; negative =
    /// error).
    fn skip(&mut self, _a: &mut Archive, _request: i64) -> i64 {
        0
    }

    /// True if this source provides `seek` (C: `seeker != NULL`).
    fn has_seek(&self) -> bool {
        false
    }
    /// `archive_seek_callback`: seek and return the new absolute offset in this
    /// node, or a negative `ARCHIVE_*` status.
    fn seek(&mut self, _a: &mut Archive, _offset: i64, _whence: i32) -> i64 {
        ARCHIVE_FAILED as i64
    }

    /// `archive_close_callback`. Called for every node at close time.
    fn close(&mut self, _a: &mut Archive) -> Status {
        Status::Ok
    }

    /// True if this source provides `switch` (C: `switcher != NULL`).
    fn has_switch(&self) -> bool {
        false
    }
    /// `archive_switch_callback`: move from this node to `next`. When
    /// `has_switch()` is false the core calls `self.close()` then `next.open()`.
    fn switch(&mut self, _a: &mut Archive, _next: &mut dyn ReadSource) -> Status {
        Status::Ok
    }
}

struct ClientNode {
    source: Box<dyn ReadSource>,
    begin_position: i64,
    total_size: i64,
}

struct ReadClient {
    nodes: Vec<ClientNode>,
    cursor: usize,
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

/// Result of `read_ahead`: C's `(const void *ptr, ssize_t *avail)` pair.
///
/// * request satisfiable: `data = Some(slice)` (length `>= min`, may be much
///   larger) and `avail = slice.len()`;
/// * end of file before `min` bytes: `data = None`, `avail >= 0` = bytes that
///   are available (0 = clean EOF);
/// * error: `data = None`, `avail = ARCHIVE_FATAL` (< 0).
#[derive(Debug)]
pub struct Ahead<'a> {
    pub data: Option<&'a [u8]>,
    pub avail: isize,
}

/// A decompression/translation filter stage: the `read` and `close` vtable
/// entries of `struct archive_read_filter` (the reblocking buffer lives in the
/// core).
pub trait FilterReader {
    /// Produce the next block of output (C `vtable->read`). `Ok(&[])` is end of
    /// stream; `Err(status)` is a fatal read error (set the error message on
    /// `up.archive()` first, as the C does).
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status>;

    /// Close this stage only (C `vtable->close`; `free(self)` is `Drop`).
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }

    /// Read any header metadata (C `vtable->read_header`, e.g. gzip file name
    /// into the entry). Default: nothing.
    fn read_header(&mut self, _up: &mut Upstream<'_>, _entry: &mut Entry) -> Status {
        Status::Ok
    }
}

/// What a bidder's `init` hands back for the filter it creates.
pub struct FilterInit {
    pub reader: Box<dyn FilterReader>,
    /// `self->name` (e.g. "gzip") as reported by `archive_filter_name`.
    pub name: Cow<'static, str>,
    /// `self->code`, an `ARCHIVE_FILTER_*` value.
    pub code: i32,
}

/// A filter bidder (`struct archive_read_filter_bidder` + its vtable).
pub trait FilterBidder {
    /// Taste the stream: `up` is the current top filter. Return the number of
    /// bits matched (0 = not mine). C `vtable->bid`.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32;

    /// Initialise the filter this bidder won. `up` is the filter below it (the
    /// one it will read from). C `vtable->init`.
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status>;
}

struct BidderSlot {
    name: Option<Cow<'static, str>>,
    imp: Option<Box<dyn FilterBidder>>,
}

/// One stage of the pipeline (`struct archive_read_filter`). Index 0 of
/// `ArchiveRead::filters` is the client-facing stage ("none"), the last index is
/// the top (what formats read from).
struct ReadFilter {
    position: i64,
    bidder: Option<usize>,
    imp: Option<Box<dyn FilterReader>>,
    /// True for the stage that reads from the client sources.
    is_client: bool,
    name: Cow<'static, str>,
    code: i32,
    can_skip: bool,
    can_seek: bool,

    // reblocking state
    buffer: Vec<u8>,
    next: usize,
    avail: usize,
    client_buff: Vec<u8>,
    client_total: usize,
    client_next: usize,
    client_avail: usize,
    end_of_file: bool,
    closed: bool,
    fatal: bool,
}

impl ReadFilter {
    fn new_client() -> ReadFilter {
        let mut f = ReadFilter::blank();
        f.is_client = true;
        f.name = Cow::Borrowed("none");
        f.code = ARCHIVE_FILTER_NONE;
        f.can_skip = true;
        f.can_seek = true;
        f
    }

    fn blank() -> ReadFilter {
        ReadFilter {
            position: 0,
            bidder: None,
            imp: None,
            is_client: false,
            name: Cow::Borrowed(""),
            code: 0,
            can_skip: false,
            can_seek: false,
            buffer: Vec::new(),
            next: 0,
            avail: 0,
            client_buff: Vec::new(),
            client_total: 0,
            client_next: 0,
            client_avail: 0,
            end_of_file: false,
            closed: false,
            fatal: false,
        }
    }
}

/// A handle to the filter *below* the one being asked (what a filter reads
/// from). Mirrors `self->upstream` in the C filters.
///
/// `ahead`/`consume`/`seek` are `__archive_read_filter_ahead/consume/seek` on
/// that upstream. If there is no upstream (a filter appended before the archive
/// is opened) every read behaves as an empty stream.
pub struct Upstream<'a> {
    ar: &'a mut ArchiveRead,
    idx: Option<usize>,
}

impl<'a> Upstream<'a> {
    /// `__archive_read_filter_ahead(upstream, min, &avail)`.
    pub fn ahead(&mut self, min: usize) -> Ahead<'_> {
        match self.idx {
            Some(i) => self.ar.filter_ahead(i, min),
            None => Ahead {
                data: None,
                avail: 0,
            },
        }
    }

    /// `__archive_read_filter_consume(upstream, request)`.
    pub fn consume(&mut self, request: i64) -> i64 {
        match self.idx {
            Some(i) => self.ar.filter_consume(i, request),
            None => {
                if request < 0 {
                    ARCHIVE_FATAL as i64
                } else {
                    0
                }
            }
        }
    }

    /// `__archive_read_filter_seek(upstream, offset, whence)`.
    pub fn seek(&mut self, offset: i64, whence: i32) -> i64 {
        match self.idx {
            Some(i) => self.ar.filter_seek(i, offset, whence),
            None => ARCHIVE_FATAL as i64,
        }
    }

    /// `upstream->position`.
    pub fn position(&self) -> i64 {
        self.idx.map_or(0, |i| self.ar.filters[i].position)
    }

    /// The archive header (`&upstream->archive->archive`), for `set_error`.
    pub fn archive(&mut self) -> &mut Archive {
        &mut self.ar.archive
    }

    /// The whole `ArchiveRead` (`upstream->archive`), e.g. for passphrases.
    pub fn ar(&mut self) -> &mut ArchiveRead {
        self.ar
    }

    /// `__archive_read_header` of the upstream stage.
    pub fn read_header(&mut self, entry: &mut Entry) -> Status {
        match self.idx {
            Some(i) => self.ar.filter_read_header(i, entry),
            None => Status::Ok,
        }
    }
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/// One block of entry data handed back by `FormatReader::read_data`
/// (C `const void **buff, size_t *size, int64_t *offset`).
#[derive(Debug, Default)]
pub struct DataBlock {
    /// The bytes of this block. Cleared by the core before each call; the
    /// format appends/assigns. Empty at EOF.
    pub data: Vec<u8>,
    /// Offset of this block within the entry (sparse files: not contiguous).
    /// Must be set also on `Eof` (C sets `*offset` there too).
    pub offset: i64,
}

/// A format reader (`struct archive_format_descriptor` + its callbacks). The
/// per-format state is `self`.
pub trait FormatReader {
    /// `bid`: how well does the stream at the start (or the next entry) look
    /// like this format? `best_bid` is the best bid so far. Return `-1` to
    /// opt out, `0..` the bits matched, or `ARCHIVE_FATAL`.
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32;

    /// `options`: `None` = this format has no options (C: `options == NULL`, the
    /// format is skipped by `archive_read_set_format_option`). Otherwise the
    /// status of applying `key` = `value`.
    fn options(
        &mut self,
        _ar: &mut ArchiveRead,
        _key: &str,
        _value: Option<&str>,
    ) -> Option<Status> {
        None
    }

    /// `read_header`: fill `entry` from the next header.
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status;

    /// `read_data`: next block of the current entry (see [`DataBlock`]).
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status;

    /// `read_data_skip`. Default (C `read_data_skip == NULL`): read and discard
    /// blocks until the status is not `Ok`.
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        let mut block = DataBlock::default();
        loop {
            block.data.clear();
            let r = self.read_data(ar, &mut block);
            if r != Status::Ok {
                return r;
            }
        }
    }

    /// `seek_data`. Default (C `seek_data == NULL`): the programmer-error
    /// message and `ARCHIVE_FATAL`.
    fn seek_data(&mut self, ar: &mut ArchiveRead, _offset: i64, _whence: i32) -> i64 {
        ar.set_error(
            ARCHIVE_ERRNO_PROGRAMMER,
            "Internal error: No format_seek_data_block function registered",
        );
        ARCHIVE_FATAL as i64
    }

    /// `cleanup`: called for every registered format when the archive is freed.
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        Status::Ok
    }

    /// `format_capabilties`: an `ARCHIVE_READ_FORMAT_CAPS_*` mask.
    fn format_capabilities(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_CAPS_NONE
    }

    /// `has_encrypted_entries`. Default (C: NULL): "don't know".
    fn has_encrypted_entries(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW
    }
}

struct FormatSlot {
    name: &'static str,
    imp: Option<Box<dyn FormatReader>>,
}

// ---------------------------------------------------------------------------
// Passphrases
// ---------------------------------------------------------------------------

/// `archive_passphrase_callback`: return the next passphrase to try.
pub type PassphraseCallback = Box<dyn FnMut(&mut Archive) -> Option<String>>;

struct Passphrases {
    list: VecDeque<String>,
    candidate: i32,
    callback: Option<PassphraseCallback>,
}

// ---------------------------------------------------------------------------
// ArchiveRead
// ---------------------------------------------------------------------------

/// `struct archive_read`.
pub struct ArchiveRead {
    /// The common header (`a->archive`).
    pub archive: Archive,
    entry: Option<Entry>,
    block: DataBlock,

    client: ReadClient,
    bidders: Vec<BidderSlot>,
    filters: Vec<ReadFilter>,
    pub(crate) bypass_filter_bidding: bool,

    /// File offset of the beginning of the most recently read header.
    pub header_position: i64,
    pub data_start_node: u32,
    pub data_end_node: u32,

    formats: Vec<FormatSlot>,
    format: Option<usize>,

    /// State of `archive_read_extract` (disk side lands with L3).
    pub extract: Option<extract::ReadExtract>,

    passphrases: Passphrases,
    freed: bool,
}

impl Deref for ArchiveRead {
    type Target = Archive;
    fn deref(&self) -> &Archive {
        &self.archive
    }
}
impl DerefMut for ArchiveRead {
    fn deref_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
}

impl Default for ArchiveRead {
    fn default() -> Self {
        ArchiveRead::new()
    }
}

impl ArchiveRead {
    /// `archive_read_new`: a reader that detects nothing yet. Enable formats and filters
    /// ([`ArchiveRead::support_format_all`], [`ArchiveRead::support_filter_all`]) before opening the input.
    pub fn new() -> ArchiveRead {
        ArchiveRead {
            archive: Archive::new(ARCHIVE_READ_MAGIC),
            entry: Some(Entry::new()),
            block: DataBlock::default(),
            client: ReadClient {
                nodes: Vec::new(),
                cursor: 0,
            },
            bidders: Vec::new(),
            filters: Vec::new(),
            bypass_filter_bidding: false,
            header_position: 0,
            data_start_node: 0,
            data_end_node: 0,
            formats: Vec::new(),
            format: None,
            extract: None,
            passphrases: Passphrases {
                list: VecDeque::new(),
                candidate: 0,
                callback: None,
            },
            freed: false,
        }
    }

    // ----- registration (used by the support_* functions) -----

    /// `__archive_read_register_format`. `name` is the module name used by
    /// `archive_read_set_format_option` and `archive_read_set_format`; a second
    /// registration of the same name returns `Warn` (C compares the `bid`
    /// function pointer, which is 1:1 with the name).
    pub fn register_format(&mut self, name: &'static str, format: Box<dyn FormatReader>) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "__archive_read_register_format"
        );
        if self.formats.iter().any(|f| f.name == name) {
            return Status::Warn;
        }
        if self.formats.len() >= MAX_FORMATS {
            self.set_error(ENOMEM, "Not enough slots for format registration");
            return Status::Fatal;
        }
        self.formats.push(FormatSlot {
            name,
            imp: Some(format),
        });
        Status::Ok
    }

    /// `__archive_read_register_bidder`. `name` is `None` for a bidder that is
    /// named only after it wins (the program filter).
    pub fn register_bidder(
        &mut self,
        name: Option<&'static str>,
        bidder: Box<dyn FilterBidder>,
    ) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "__archive_read_register_bidder"
        );
        if self.bidders.len() >= MAX_BIDDERS {
            self.set_error(ENOMEM, "Not enough slots for filter registration");
            return Status::Fatal;
        }
        self.bidders.push(BidderSlot {
            name: name.map(Cow::Borrowed),
            imp: Some(bidder),
        });
        Status::Ok
    }

    pub(crate) fn bidder_index_by_name(&self, name: &str) -> Option<usize> {
        self.bidders
            .iter()
            .position(|b| b.name.as_deref() == Some(name))
    }

    pub(crate) fn bidders_len(&self) -> usize {
        self.bidders.len()
    }

    pub(crate) fn bidder_set_name(&mut self, i: usize, name: Cow<'static, str>) {
        self.bidders[i].name = Some(name);
    }

    pub(crate) fn bidder_is_unnamed(&self, i: usize) -> bool {
        self.bidders[i].name.is_none()
    }

    /// Number of registered formats / index of a format by module name.
    pub fn format_index(&self, name: &str) -> Option<usize> {
        self.formats.iter().position(|f| f.name == name)
    }

    /// The module name of the active (or currently bidding) format.
    pub fn format_module_name(&self) -> Option<&'static str> {
        self.format.map(|i| self.formats[i].name)
    }

    pub(crate) fn has_active_format(&self) -> bool {
        self.format.is_some()
    }

    pub(crate) fn set_active_format(&mut self, idx: Option<usize>) {
        self.format = idx;
    }

    pub(crate) fn formats_len(&self) -> usize {
        self.formats.len()
    }

    /// Run `f` with format slot `i` taken out of the registry (so the format
    /// can freely use `&mut ArchiveRead`).
    pub(crate) fn with_format<R>(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut dyn FormatReader, &mut ArchiveRead) -> R,
    ) -> R {
        let mut imp = self.formats[i]
            .imp
            .take()
            .expect("format handler re-entered while running");
        let r = f(&mut *imp, self);
        self.formats[i].imp = Some(imp);
        r
    }

    // ----- client sources -----

    /// `archive_read_set_callback_data` + callbacks: set node 0.
    pub fn set_source(&mut self, source: Box<dyn ReadSource>) -> Status {
        self.set_source_at(source, 0)
    }

    /// `archive_read_set_callback_data2`.
    pub fn set_source_at(&mut self, source: Box<dyn ReadSource>, index: usize) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_set_callback_data2"
        );
        if self.client.nodes.is_empty() {
            self.client.nodes.push(ClientNode {
                source,
                begin_position: -1,
                total_size: -1,
            });
            if index > 0 {
                self.set_error(EINVAL, "Invalid index specified.");
                return Status::Fatal;
            }
            return Status::Ok;
        }
        if index > self.client.nodes.len() - 1 {
            self.set_error(EINVAL, "Invalid index specified.");
            return Status::Fatal;
        }
        self.client.nodes[index] = ClientNode {
            source,
            begin_position: -1,
            total_size: -1,
        };
        Status::Ok
    }

    /// `archive_read_add_callback_data`.
    pub fn add_source(&mut self, source: Box<dyn ReadSource>, index: usize) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_add_callback_data"
        );
        if index > self.client.nodes.len() {
            self.set_error(EINVAL, "Invalid index specified.");
            return Status::Fatal;
        }
        self.client.nodes.insert(
            index,
            ClientNode {
                source,
                begin_position: -1,
                total_size: -1,
            },
        );
        // C resets begin/total of the shifted nodes to -1.
        for n in self.client.nodes.iter_mut().skip(index + 1) {
            n.begin_position = -1;
            n.total_size = -1;
        }
        Status::Ok
    }

    /// `archive_read_append_callback_data`.
    pub fn append_source(&mut self, source: Box<dyn ReadSource>) -> Status {
        let n = self.client.nodes.len();
        self.add_source(source, n)
    }

    /// `archive_read_prepend_callback_data`.
    pub fn prepend_source(&mut self, source: Box<dyn ReadSource>) -> Status {
        self.add_source(source, 0)
    }

    /// `archive_read_open` / `open2` / `open1` for a source: set node 0 and open.
    pub fn open(&mut self, source: Box<dyn ReadSource>) -> Status {
        let r = self.set_source(source);
        if r != Status::Ok {
            return r;
        }
        self.open1()
    }

    /// `archive_read_extract_set_skip_file`.
    pub fn extract_set_skip_file(&mut self, dev: i64, ino: i64) {
        if archive_check_magic_ok(
            &mut self.archive,
            ARCHIVE_STATE_ANY,
            "archive_read_extract_set_skip_file",
        ) {
            self.archive.skip_file = Some((dev, ino));
        }
    }

    // ----- client proxies -----

    fn read_client_close_proxy(&mut self) -> Status {
        let mut r = Status::Ok;
        let ar = &mut self.archive;
        for node in self.client.nodes.iter_mut() {
            let r2 = node.source.close(ar);
            if r > r2 {
                r = r2;
            }
        }
        r
    }

    fn client_open_node(&mut self, i: usize) -> Status {
        self.client.nodes[i].source.open(&mut self.archive)
    }

    /// `client_switch_proxy`.
    fn client_switch(&mut self, index: usize) -> Status {
        if self.client.cursor == index {
            return Status::Ok;
        }
        let prev = self.client.cursor;
        self.client.cursor = index;
        let (r1, r2);
        if self.client.nodes[prev].source.has_switch() {
            // Borrow node `prev` and node `index` simultaneously.
            let (cur, next) = two_mut(&mut self.client.nodes, prev, index);
            let r = cur.source.switch(&mut self.archive, &mut *next.source);
            r1 = r;
            r2 = r;
        } else {
            r1 = self.client.nodes[prev].source.close(&mut self.archive);
            r2 = self.client_open_node(index);
        }
        if r1 < r2 {
            r1
        } else {
            r2
        }
    }

    /// `client_skip_proxy`; `position` is the client filter's position.
    fn client_skip(&mut self, position: i64, request: i64) -> i64 {
        if request < 0 {
            archive_errx(1, "Negative skip requested.");
        }
        if request == 0 {
            return 0;
        }
        let cur = self.client.cursor;
        if self.client.nodes[cur].source.has_skip() {
            let mut total: i64 = 0;
            let mut request = request;
            loop {
                let ask = request;
                let get = self.client.nodes[cur].source.skip(&mut self.archive, ask);
                total = total.wrapping_add(get);
                if get == 0 || get == request {
                    return total;
                }
                if get > request {
                    return ARCHIVE_FATAL as i64;
                }
                request = request.wrapping_sub(get);
            }
        } else if self.client.nodes[cur].source.has_seek() && request > 64 * 1024 {
            let before = position;
            let after = self.client.nodes[cur]
                .source
                .seek(&mut self.archive, request, SEEK_CUR);
            if after != before.wrapping_add(request) {
                return ARCHIVE_FATAL as i64;
            }
            return after - before;
        }
        0
    }

    /// `client_seek_proxy`.
    fn client_seek(&mut self, offset: i64, whence: i32) -> i64 {
        let cur = self.client.cursor;
        if !self.client.nodes[cur].source.has_seek() {
            self.set_error(
                ARCHIVE_ERRNO_MISC,
                "Current client reader does not support seeking a device",
            );
            return ARCHIVE_FAILED as i64;
        }
        self.client.nodes[cur]
            .source
            .seek(&mut self.archive, offset, whence)
    }

    /// Number of client data nodes (volumes) and the active one.
    pub fn client_nodes(&self) -> usize {
        self.client.nodes.len()
    }
    pub fn client_cursor(&self) -> usize {
        self.client.cursor
    }

    // ----- open -----

    /// `archive_read_open1`.
    pub fn open1(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_read_open"
        );
        self.archive.clear_error();

        if self.client.nodes.is_empty() {
            self.set_error(EINVAL, "No reader function provided to archive_read_open");
            self.state = ARCHIVE_STATE_FATAL;
            return Status::Fatal;
        }

        // Open data source.
        let e = self.client_open_node(0);
        if e != Status::Ok {
            // If the open failed, call the closer to clean up.
            self.read_client_close_proxy();
            return e;
        }

        let mut e = Status::Ok;
        self.client.nodes[0].begin_position = 0;
        if self.filters.is_empty() || !self.bypass_filter_bidding {
            self.filters.clear();
            self.filters.push(ReadFilter::new_client());
            // Build out the input pipeline.
            e = self.choose_filters();
            if e < Status::Warn {
                self.state = ARCHIVE_STATE_FATAL;
                return Status::Fatal;
            }
        } else {
            // Need to add the "none" filter at the end of the filter chain.
            self.filters.insert(0, ReadFilter::new_client());
        }

        if self.format.is_none() {
            let slot = self.choose_format();
            if slot < 0 {
                self.close_filters();
                self.state = ARCHIVE_STATE_FATAL;
                return Status::Fatal;
            }
            self.format = Some(slot as usize);
        }

        self.state = ARCHIVE_STATE_HEADER;

        // Ensure libarchive starts from the first node in a multivolume set.
        self.client_switch(0);
        e
    }

    /// `choose_filters`: allow each registered stream transform to bid.
    fn choose_filters(&mut self) -> Status {
        for _ in 0..MAX_NUMBER_FILTERS {
            let mut best_bid = 0;
            let mut best_bidder: Option<usize> = None;
            for i in 0..self.bidders.len() {
                let mut imp = match self.bidders[i].imp.take() {
                    Some(b) => b,
                    None => continue,
                };
                let top = self.filters.len() - 1;
                let bid = imp.bid(&mut Upstream {
                    ar: self,
                    idx: Some(top),
                });
                self.bidders[i].imp = Some(imp);
                if bid > best_bid {
                    best_bid = bid;
                    best_bidder = Some(i);
                }
            }

            // If no bidder, we're done.
            let bi = match best_bidder {
                None => {
                    // Verify the filter by asking it for some data.
                    let top = self.filters.len() - 1;
                    let a = self.filter_ahead(top, 1);
                    if a.avail < 0 {
                        self.free_filters();
                        return Status::Fatal;
                    }
                    return Status::Ok;
                }
                Some(i) => i,
            };

            let r = self.push_bidder_filter(bi);
            if r != Status::Ok {
                self.free_filters();
                return Status::Fatal;
            }
        }
        self.set_error(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Input requires too many filters for decoding",
        );
        Status::Fatal
    }

    /// Create a new top filter for bidder `bi` and run its `init`.
    pub(crate) fn push_bidder_filter(&mut self, bi: usize) -> Status {
        let upstream_idx = if self.filters.is_empty() {
            None
        } else {
            Some(self.filters.len() - 1)
        };
        let mut f = ReadFilter::blank();
        f.bidder = Some(bi);
        self.filters.push(f);
        let mut imp = self.bidders[bi].imp.take().expect("bidder re-entered");
        let r = imp.init(&mut Upstream {
            ar: self,
            idx: upstream_idx,
        });
        self.bidders[bi].imp = Some(imp);
        match r {
            Ok(init) => {
                let top = self.filters.last_mut().unwrap();
                top.imp = Some(init.reader);
                top.name = init.name;
                top.code = init.code;
                Status::Ok
            }
            Err(s) => {
                if s == Status::Ok {
                    Status::Fatal
                } else {
                    s
                }
            }
        }
    }

    /// `choose_format`: allow each registered format to bid; returns the winning
    /// slot or a negative status.
    fn choose_format(&mut self) -> i32 {
        let slots = self.formats.len();
        let mut best_bid = -1;
        let mut best_bid_slot: i32 = -1;

        for i in 0..slots {
            // Set up a->format for convenience of bidders.
            self.format = Some(i);
            let bid = self.with_format(i, |f, ar| f.bid(ar, best_bid));
            if bid == ARCHIVE_FATAL {
                return ARCHIVE_FATAL;
            }
            let top = self.filters.len() - 1;
            if self.filters[top].position != 0 {
                self.filter_seek(top, 0, SEEK_SET);
            }
            if bid > best_bid || best_bid_slot < 0 {
                best_bid = bid;
                best_bid_slot = i as i32;
            }
        }

        // There were no bidders; this is a serious programmer error.
        if best_bid_slot < 0 {
            self.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "No formats registered");
            return ARCHIVE_FATAL;
        }

        // There were bidders, but no non-zero bids; we can't support this stream.
        if best_bid < 1 {
            self.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Unrecognized archive format");
            return ARCHIVE_FATAL;
        }

        best_bid_slot
    }

    // ----- headers -----

    /// `archive_read_next_header2`: advances to the next entry and fills `entry` with its header.
    ///
    /// Returns `Ok`, `Warn` (the entry is usable; see `error_string()`), `Eof` at the end of the archive,
    /// `Failed` (this entry is unusable, the next may be fine) or `Fatal`. Data of the previous entry that
    /// was not read is skipped.
    pub fn next_header2(&mut self, entry: &mut Entry) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
            "archive_read_next_header"
        );

        entry.clear();
        self.archive.clear_error();

        let mut r1 = Status::Ok;

        // If client didn't consume entire data, skip any remainder
        // (This is especially important for GNU incremental directories.)
        if self.state == ARCHIVE_STATE_DATA {
            r1 = self.data_skip();
            if r1 == Status::Eof {
                self.set_error(EIO, "Premature end-of-file.");
            }
            if r1 == Status::Eof || r1 == Status::Fatal {
                self.state = ARCHIVE_STATE_FATAL;
                return Status::Fatal;
            }
        }

        // Record start-of-header offset in uncompressed stream.
        self.header_position = self.filters.last().map_or(0, |f| f.position);

        self.archive.file_count += 1;
        let slot = self.format.expect("archive opened without a format");
        let r2 = self.with_format(slot, |f, ar| f.read_header(ar, entry));

        // EOF and FATAL are persistent at this layer.
        match r2 {
            Status::Eof => {
                self.state = ARCHIVE_STATE_EOF;
                self.archive.file_count -= 1; // Revert a file counter.
            }
            Status::Ok | Status::Warn => self.state = ARCHIVE_STATE_DATA,
            Status::Retry | Status::Failed => {}
            Status::Fatal => self.state = ARCHIVE_STATE_FATAL,
        }

        self.archive.reset_read_data();

        self.data_start_node = self.client.cursor as u32;
        // EOF always wins; otherwise return the worst error.
        if r2 < r1 || r2 == Status::Eof {
            r2
        } else {
            r1
        }
    }

    /// `archive_read_next_header`: reads into the archive's own entry and
    /// returns it alongside the status (the entry is valid even on error).
    pub fn next_header(&mut self) -> (Status, &mut Entry) {
        let mut e = self.entry.take().expect("entry in use");
        let r = self.next_header2(&mut e);
        self.entry = Some(e);
        (r, self.entry.as_mut().unwrap())
    }

    /// `archive_read_header_position`.
    pub fn header_position(&mut self) -> i64 {
        if archive_check_magic_fatal(
            &mut self.archive,
            ARCHIVE_STATE_ANY,
            "archive_read_header_position",
        ) {
            return ARCHIVE_FATAL as i64;
        }
        self.header_position
    }

    // ----- encryption / capabilities -----

    /// `archive_read_format_capabilities`.
    pub fn format_capabilities(&mut self) -> i32 {
        match self.format {
            Some(slot) => self.with_format(slot, |f, ar| f.format_capabilities(ar)),
            None => ARCHIVE_READ_FORMAT_CAPS_NONE,
        }
    }

    /// `archive_read_has_encrypted_entries`.
    pub fn has_encrypted_entries(&mut self) -> i32 {
        let caps = self.format_capabilities();
        let format_supports_encryption = caps
            & (ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA | ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA);
        if format_supports_encryption == 0 {
            return ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED;
        }
        match self.format {
            Some(slot) => self.with_format(slot, |f, ar| f.has_encrypted_entries(ar)),
            None => ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
        }
    }

    // ----- data -----

    /// `archive_read_data_block`: next block of the current entry as
    /// `(status, data, offset)`. `Eof` has empty data.
    pub fn read_data_block(&mut self) -> (Status, &[u8], i64) {
        let r = self.read_data_block_inner();
        (r, &self.block.data, self.block.offset)
    }

    fn read_data_block_inner(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_data_block"
        );
        let slot = self.format.expect("archive opened without a format");
        let mut block = std::mem::take(&mut self.block);
        block.data.clear();
        let r = self.with_format(slot, |f, ar| f.read_data(ar, &mut block));
        self.block = block;
        r
    }

    /// `archive_read_data`: read-style interface; sparse gaps are zero filled.
    /// Returns the number of bytes copied or a negative status (as `isize`).
    /// `0` is the end of the entry's data.
    pub fn read_data(&mut self, buff: &mut [u8]) -> isize {
        let mut s = buff.len();
        let mut bytes_read: usize = 0;
        let mut dest = 0usize;

        while s > 0 {
            if self.archive.read_data_offset == self.archive.read_data_output_offset
                && self.archive.read_data_remaining == 0
            {
                self.archive.read_data_is_posix_read = true;
                self.archive.read_data_requested = s;
                // C passes `&a->read_data_offset` as the offset out-parameter,
                // so a format that returns without setting it (e.g. RAR5
                // between compressed blocks) leaves the running offset alone.
                self.block.offset = self.archive.read_data_offset;
                let r = self.read_data_block_inner();
                // Adopt the block as the "current" block (C `read_data_block`).
                let data = std::mem::take(&mut self.block.data);
                self.archive.read_data_remaining = data.len();
                self.archive.read_data_buf = data;
                self.archive.read_data_pos = 0;
                self.archive.read_data_offset = self.block.offset;
                if r == Status::Eof
                    && self.archive.read_data_offset == self.archive.read_data_output_offset
                    && self.archive.read_data_remaining == 0
                {
                    return bytes_read as isize;
                }
                // Error codes are all negative, so the status return here
                // cannot be confused with a valid byte count.
                if r < Status::Ok {
                    return r.code() as isize;
                }
            }

            if self.archive.read_data_offset < self.archive.read_data_output_offset {
                self.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encountered out-of-order sparse blocks",
                );
                return Status::Retry.code() as isize;
            }

            // Compute the amount of zero padding needed.
            let len: usize = if self.archive.read_data_output_offset + (s as i64)
                < self.archive.read_data_offset
            {
                s
            } else if self.archive.read_data_output_offset < self.archive.read_data_offset {
                (self.archive.read_data_offset - self.archive.read_data_output_offset) as usize
            } else {
                0
            };

            // Add zeroes.
            buff[dest..dest + len].fill(0);
            s -= len;
            self.archive.read_data_output_offset += len as i64;
            dest += len;
            bytes_read += len;

            // Copy data if there is any space left.
            if s > 0 {
                let mut len = self.archive.read_data_remaining;
                if len > s {
                    len = s;
                }
                if len > 0 {
                    let pos = self.archive.read_data_pos;
                    buff[dest..dest + len]
                        .copy_from_slice(&self.archive.read_data_buf[pos..pos + len]);
                    s -= len;
                    self.archive.read_data_pos += len;
                    self.archive.read_data_remaining -= len;
                    self.archive.read_data_output_offset += len as i64;
                    self.archive.read_data_offset += len as i64;
                    dest += len;
                    bytes_read += len;
                }
            }
        }
        self.archive.read_data_is_posix_read = false;
        self.archive.read_data_requested = 0;
        bytes_read as isize
    }

    /// `archive_read_data_skip`: skips the rest of the current entry's data. Optional:
    /// [`ArchiveRead::next_header2`] does it when needed.
    pub fn data_skip(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_data_skip"
        );
        let slot = self.format.expect("archive opened without a format");
        let mut r = self.with_format(slot, |f, ar| f.read_data_skip(ar));
        if r == Status::Eof {
            r = Status::Ok;
        }
        self.state = ARCHIVE_STATE_HEADER;
        r
    }

    /// `archive_seek_data`.
    pub fn seek_data(&mut self, offset: i64, whence: i32) -> i64 {
        if archive_check_magic_fatal(
            &mut self.archive,
            ARCHIVE_STATE_DATA,
            "archive_seek_data_block",
        ) {
            return ARCHIVE_FATAL as i64;
        }
        let slot = self.format.expect("archive opened without a format");
        self.with_format(slot, |f, ar| f.seek_data(ar, offset, whence))
    }

    // ----- filter info (archive_filter_*) -----

    /// `archive_filter_count`.
    pub fn filter_count(&self) -> i32 {
        self.filters.len() as i32
    }

    fn get_filter(&self, n: i32) -> Option<usize> {
        // n == -1 is "the last filter", which is always the client proxy.
        if n == -1 {
            return if self.filters.is_empty() {
                None
            } else {
                Some(0)
            };
        }
        if n < 0 {
            return None;
        }
        let n = n as usize;
        if n < self.filters.len() {
            Some(self.filters.len() - 1 - n)
        } else {
            None
        }
    }

    /// `archive_filter_code` (-1 if no such filter).
    pub fn filter_code(&self, n: i32) -> i32 {
        self.get_filter(n).map_or(-1, |i| self.filters[i].code)
    }

    /// `archive_filter_name`.
    pub fn filter_name(&self, n: i32) -> Option<&str> {
        self.get_filter(n).map(|i| &*self.filters[i].name)
    }

    /// `archive_filter_bytes` (-1 if no such filter).
    pub fn filter_bytes(&self, n: i32) -> i64 {
        self.get_filter(n).map_or(-1, |i| self.filters[i].position)
    }

    // ----- close / free -----

    fn close_filters(&mut self) -> Status {
        let mut r = Status::Ok;
        // Close each filter in the pipeline, top first.
        for i in (0..self.filters.len()).rev() {
            if self.filters[i].closed {
                self.filters[i].buffer = Vec::new();
                continue;
            }
            let r1 = if self.filters[i].is_client {
                Some(self.read_client_close_proxy())
            } else if let Some(mut imp) = self.filters[i].imp.take() {
                let up_idx = if i > 0 { Some(i - 1) } else { None };
                let r1 = imp.close(&mut Upstream {
                    ar: self,
                    idx: up_idx,
                });
                self.filters[i].imp = Some(imp);
                Some(r1)
            } else {
                None
            };
            if let Some(r1) = r1 {
                self.filters[i].closed = true;
                if r1 < r {
                    r = r1;
                }
            }
            self.filters[i].buffer = Vec::new();
        }
        r
    }

    /// `__archive_read_free_filters`.
    pub fn free_filters(&mut self) {
        self.close_filters();
        self.filters.clear();
    }

    /// `archive_read_close`: finishes reading and closes the input. Dropping the reader does the same.
    pub fn close(&mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_read_close"
        );
        if self.state == ARCHIVE_STATE_CLOSED {
            return Status::Ok;
        }
        self.archive.clear_error();
        self.state = ARCHIVE_STATE_CLOSED;

        // TODO (as in C): clean up the formatters.

        // Release the filter objects.
        self.close_filters()
    }

    /// `archive_read_free`: closes if needed and releases everything. Dropping an
    /// `ArchiveRead` does the same, discarding the status.
    pub fn free(mut self) -> Status {
        self.free_impl()
    }

    fn free_impl(&mut self) -> Status {
        if self.freed {
            return Status::Ok;
        }
        self.freed = true;
        check_magic!(
            self,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_read_free"
        );
        let mut r = Status::Ok;
        if self.state != ARCHIVE_STATE_CLOSED && self.state != ARCHIVE_STATE_FATAL {
            r = self.close();
        }

        // Call cleanup functions registered by optional components.
        if self.extract.is_some() {
            r = extract::cleanup(self);
        }

        // Cleanup format-specific data.
        for i in 0..self.formats.len() {
            self.format = Some(i);
            let _ = self.with_format(i, |f, ar| f.cleanup(ar));
        }

        // Free the filters, release the bidders.
        self.free_filters();
        self.bidders.clear();
        self.passphrases.list.clear();
        self.archive.magic = 0;
        r
    }

    // ----- passphrases (archive_read_add_passphrase.c) -----
    // implemented in passphrase.rs

    // ----- the peek/consume/seek I/O layer -----

    /// `__archive_read_ahead(a, min, &avail)` on the top filter.
    pub fn read_ahead(&mut self, min: usize) -> Ahead<'_> {
        let top = self.filters.len().wrapping_sub(1);
        if self.filters.is_empty() {
            return Ahead {
                data: None,
                avail: ARCHIVE_FATAL as isize,
            };
        }
        self.filter_ahead(top, min)
    }

    /// `__archive_read_consume(a, request)` on the top filter.
    pub fn read_consume(&mut self, request: i64) -> i64 {
        if self.filters.is_empty() {
            return ARCHIVE_FATAL as i64;
        }
        let top = self.filters.len() - 1;
        self.filter_consume(top, request)
    }

    /// `__archive_read_seek(a, offset, whence)` on the top filter.
    pub fn read_seek(&mut self, offset: i64, whence: i32) -> i64 {
        if self.filters.is_empty() {
            return ARCHIVE_FATAL as i64;
        }
        let top = self.filters.len() - 1;
        self.filter_seek(top, offset, whence)
    }

    /// Position (bytes consumed so far) of the top filter: `a->filter->position`.
    pub fn position(&self) -> i64 {
        self.filters.last().map_or(0, |f| f.position)
    }

    /// `__archive_read_header`: read filter header metadata (top filter).
    pub fn read_filter_header(&mut self, entry: &mut Entry) -> Status {
        if self.filters.is_empty() {
            return Status::Ok;
        }
        let top = self.filters.len() - 1;
        self.filter_read_header(top, entry)
    }

    fn filter_read_header(&mut self, idx: usize, entry: &mut Entry) -> Status {
        match self.filters[idx].imp.take() {
            None => Status::Ok,
            Some(mut imp) => {
                let up_idx = if idx > 0 { Some(idx - 1) } else { None };
                let r = imp.read_header(
                    &mut Upstream {
                        ar: self,
                        idx: up_idx,
                    },
                    entry,
                );
                self.filters[idx].imp = Some(imp);
                r
            }
        }
    }

    /// Pull the next block out of filter `idx` into its `client_buff`.
    /// Returns bytes read (>0), 0 at EOF of the stage, or a negative status.
    fn filter_fetch(&mut self, idx: usize) -> isize {
        if self.filters[idx].is_client {
            let cur = self.client.cursor;
            let res = self.client.nodes[cur].source.read(&mut self.archive);
            match res {
                Ok(b) => {
                    let f = &mut self.filters[idx];
                    f.client_buff.clear();
                    f.client_buff.extend_from_slice(b);
                    b.len() as isize
                }
                Err(s) => {
                    self.filters[idx].client_buff.clear();
                    let c = s.code();
                    if c < 0 {
                        c as isize
                    } else {
                        ARCHIVE_FATAL as isize
                    }
                }
            }
        } else {
            let mut imp = match self.filters[idx].imp.take() {
                Some(i) => i,
                None => {
                    self.filters[idx].client_buff.clear();
                    return ARCHIVE_FATAL as isize;
                }
            };
            let res = imp.read(&mut Upstream {
                ar: self,
                idx: if idx > 0 { Some(idx - 1) } else { None },
            });
            let out = match res {
                Ok(b) => {
                    let f = &mut self.filters[idx];
                    f.client_buff.clear();
                    f.client_buff.extend_from_slice(b);
                    b.len() as isize
                }
                Err(s) => {
                    self.filters[idx].client_buff.clear();
                    let c = s.code();
                    if c < 0 {
                        c as isize
                    } else {
                        ARCHIVE_FATAL as isize
                    }
                }
            };
            self.filters[idx].imp = Some(imp);
            out
        }
    }

    /// `__archive_read_filter_ahead`.
    fn filter_ahead(&mut self, idx: usize, min: usize) -> Ahead<'_> {
        match self.filter_ahead_loc(idx, min) {
            Loc::Fatal => Ahead {
                data: None,
                avail: ARCHIVE_FATAL as isize,
            },
            Loc::Short(avail) => Ahead { data: None, avail },
            Loc::Copy(start, len) => Ahead {
                data: Some(&self.filters[idx].buffer[start..start + len]),
                avail: len as isize,
            },
            Loc::Client(start, len) => Ahead {
                // A zero-length "pointer" (min == 0 with nothing buffered) is
                // non-NULL in C; the client buffer may be empty with a stale
                // `client_next`, so never slice it for len == 0.
                data: Some(if len == 0 {
                    &[]
                } else {
                    &self.filters[idx].client_buff[start..start + len]
                }),
                avail: len as isize,
            },
        }
    }

    fn filter_ahead_loc(&mut self, idx: usize, min: usize) -> Loc {
        if self.filters[idx].fatal {
            return Loc::Fatal;
        }

        // Keep pulling more data until we can satisfy the request.
        loop {
            let f = &mut self.filters[idx];

            // If we can satisfy from the copy buffer (and the copy buffer isn't
            // empty), we're done. min == 0 is a perfectly well-defined request.
            if f.avail >= min && f.avail > 0 {
                return Loc::Copy(f.next, f.avail);
            }

            // We can satisfy directly from client buffer if everything
            // currently in the copy buffer is still in the client buffer.
            if f.client_total >= f.client_avail + f.avail && f.client_avail + f.avail >= min {
                // "Roll back" to client buffer.
                f.client_avail += f.avail;
                f.client_next -= f.avail;
                // Copy buffer is now empty.
                f.avail = 0;
                f.next = 0;
                // Return data from client buffer.
                return Loc::Client(f.client_next, f.client_avail);
            }

            // Move data forward in copy buffer if necessary.
            if f.next > 0 && f.next + min > f.buffer.len() {
                if f.avail > 0 {
                    f.buffer.copy_within(f.next..f.next + f.avail, 0);
                }
                f.next = 0;
            }

            // If we've used up the client data, get more.
            if f.client_avail == 0 {
                if f.end_of_file {
                    return Loc::Short(f.avail as isize);
                }
                let bytes_read = self.filter_fetch(idx);
                if bytes_read < 0 {
                    // Read error.
                    let f = &mut self.filters[idx];
                    f.client_total = 0;
                    f.client_avail = 0;
                    f.client_next = 0;
                    f.client_buff.clear();
                    f.fatal = true;
                    return Loc::Fatal;
                }
                if bytes_read == 0 {
                    // Check for another client object first.
                    if self.client.cursor + 1 != self.client.nodes.len() {
                        let next = self.client.cursor + 1;
                        if self.client_switch(next) == Status::Ok {
                            continue;
                        }
                    }
                    // Premature end-of-file.
                    let f = &mut self.filters[idx];
                    f.client_total = 0;
                    f.client_avail = 0;
                    f.client_next = 0;
                    f.client_buff.clear();
                    f.end_of_file = true;
                    // Return whatever we do have.
                    return Loc::Short(f.avail as isize);
                }
                let f = &mut self.filters[idx];
                f.client_total = bytes_read as usize;
                f.client_avail = f.client_total;
                f.client_next = 0;
            } else {
                // We can't satisfy the request from the copy buffer or the
                // existing client data, so we need to copy more client data
                // over to the copy buffer.

                // Ensure the buffer is big enough.
                if min > f.buffer.len() {
                    let mut s = f.buffer.len();
                    let mut t = s;
                    if s == 0 {
                        s = min;
                    }
                    while s < min {
                        t = t.wrapping_mul(2);
                        if t <= s {
                            // Integer overflow!
                            self.set_error(ENOMEM, "Unable to allocate copy buffer");
                            self.filters[idx].fatal = true;
                            return Loc::Fatal;
                        }
                        s = t;
                    }
                    // Now s >= min, so allocate a new buffer (a failed
                    // allocation is the C "malloc returned NULL" path).
                    let mut probe: Vec<u8> = Vec::new();
                    if probe.try_reserve_exact(s).is_err() {
                        self.set_error(ENOMEM, "Unable to allocate copy buffer");
                        self.filters[idx].fatal = true;
                        return Loc::Fatal;
                    }
                    drop(probe);
                    let mut p = vec![0u8; s];
                    let f = &mut self.filters[idx];
                    // Move data into newly-enlarged buffer.
                    if f.avail > 0 {
                        p[..f.avail].copy_from_slice(&f.buffer[f.next..f.next + f.avail]);
                    }
                    f.buffer = p;
                    f.next = 0;
                }

                let f = &mut self.filters[idx];
                // We can add client data to copy buffer.
                // First estimate: copy to fill rest of buffer.
                let mut tocopy = f.buffer.len() - (f.next + f.avail);
                // Don't waste time buffering more than we need to.
                if tocopy + f.avail > min {
                    tocopy = min - f.avail;
                }
                // Don't copy more than is available.
                if tocopy > f.client_avail {
                    tocopy = f.client_avail;
                }

                let dst = f.next + f.avail;
                f.buffer[dst..dst + tocopy]
                    .copy_from_slice(&f.client_buff[f.client_next..f.client_next + tocopy]);
                // Remove this data from client buffer.
                f.client_next += tocopy;
                f.client_avail -= tocopy;
                // add it to copy buffer.
                f.avail += tocopy;
            }
        }
    }

    /// `__archive_read_filter_consume`.
    fn filter_consume(&mut self, idx: usize, request: i64) -> i64 {
        if request < 0 {
            return ARCHIVE_FATAL as i64;
        }
        if request == 0 {
            return 0;
        }
        let mut skipped = self.advance_file_pointer(idx, request);
        if skipped == request {
            return skipped;
        }
        // We hit EOF before we satisfied the skip request.
        if skipped < 0 {
            // Map error code to 0 for error message below.
            skipped = 0;
        }
        self.set_error(
            ARCHIVE_ERRNO_MISC,
            format!("Truncated input file (needed {request} bytes, only {skipped} available)"),
        );
        ARCHIVE_FATAL as i64
    }

    /// `advance_file_pointer`.
    fn advance_file_pointer(&mut self, idx: usize, mut request: i64) -> i64 {
        let mut total_bytes_skipped: i64 = 0;

        if self.filters[idx].fatal {
            return -1;
        }

        {
            let f = &mut self.filters[idx];
            // Use up the copy buffer first.
            if f.avail > 0 {
                let min = std::cmp::min(request, f.avail as i64) as usize;
                f.next += min;
                f.avail -= min;
                request -= min as i64;
                f.position += min as i64;
                total_bytes_skipped += min as i64;
            }

            // Then use up the client buffer.
            if f.client_avail > 0 {
                let min = std::cmp::min(request, f.client_avail as i64) as usize;
                f.client_next += min;
                f.client_avail -= min;
                request -= min as i64;
                f.position += min as i64;
                total_bytes_skipped += min as i64;
            }
            if request == 0 {
                return total_bytes_skipped;
            }
        }

        // If there's an optimized skip function, use it.
        if self.filters[idx].can_skip {
            let pos = self.filters[idx].position;
            let bytes_skipped = self.client_skip(pos, request);
            if bytes_skipped < 0 {
                // error
                self.filters[idx].fatal = true;
                return bytes_skipped;
            }
            let f = &mut self.filters[idx];
            f.position += bytes_skipped;
            total_bytes_skipped += bytes_skipped;
            request -= bytes_skipped;
            if request == 0 {
                return total_bytes_skipped;
            }
        }

        // Use ordinary reads as necessary to complete the request.
        loop {
            let bytes_read = self.filter_fetch(idx);
            if bytes_read < 0 {
                let f = &mut self.filters[idx];
                f.client_buff.clear();
                f.fatal = true;
                return bytes_read as i64;
            }

            if bytes_read == 0 {
                if self.client.cursor + 1 != self.client.nodes.len() {
                    let next = self.client.cursor + 1;
                    if self.client_switch(next) == Status::Ok {
                        continue;
                    }
                }
                let f = &mut self.filters[idx];
                f.client_buff.clear();
                f.end_of_file = true;
                return total_bytes_skipped;
            }

            let bytes_read = bytes_read as i64;
            let f = &mut self.filters[idx];
            if bytes_read >= request {
                f.client_next = request as usize;
                f.client_avail = (bytes_read - request) as usize;
                f.client_total = bytes_read as usize;
                total_bytes_skipped += request;
                f.position += request;
                return total_bytes_skipped;
            }

            f.position += bytes_read;
            total_bytes_skipped += bytes_read;
            request -= bytes_read;
        }
    }

    /// `__archive_read_filter_seek`. Returns `ARCHIVE_FAILED` if seeking isn't
    /// supported.
    fn filter_seek(&mut self, idx: usize, mut offset: i64, whence: i32) -> i64 {
        if self.filters[idx].closed || self.filters[idx].fatal {
            return ARCHIVE_FATAL as i64;
        }
        if !self.filters[idx].can_seek {
            return ARCHIVE_FAILED as i64;
        }

        let nnodes = self.client.nodes.len();
        let mut cursor: usize;
        let mut r: i64;
        match whence {
            SEEK_CUR | SEEK_SET => {
                if whence == SEEK_CUR {
                    // Adjust the offset and use SEEK_SET instead.
                    offset += self.filters[idx].position;
                }
                cursor = 0;
                loop {
                    let n = &self.client.nodes[cursor];
                    if n.begin_position < 0
                        || n.total_size < 0
                        || n.begin_position + n.total_size - 1 > offset
                        || cursor + 1 >= nnodes
                    {
                        break;
                    }
                    r = n.begin_position + n.total_size;
                    cursor += 1;
                    self.client.nodes[cursor].begin_position = r;
                }
                loop {
                    let rr = self.client_switch(cursor);
                    if rr != Status::Ok {
                        return rr.code() as i64;
                    }
                    r = self.client_seek(0, SEEK_END);
                    if r < 0 {
                        return r;
                    }
                    self.client.nodes[cursor].total_size = r;
                    if self.client.nodes[cursor].begin_position
                        + self.client.nodes[cursor].total_size
                        - 1
                        > offset
                        || cursor + 1 >= nnodes
                    {
                        break;
                    }
                    r = self.client.nodes[cursor].begin_position
                        + self.client.nodes[cursor].total_size;
                    cursor += 1;
                    self.client.nodes[cursor].begin_position = r;
                }
                offset -= self.client.nodes[cursor].begin_position;
                if offset < 0 || offset > self.client.nodes[cursor].total_size {
                    return ARCHIVE_FATAL as i64;
                }
                r = self.client_seek(offset, SEEK_SET);
                if r < 0 {
                    return r;
                }
            }
            SEEK_END => {
                cursor = 0;
                loop {
                    let n = &self.client.nodes[cursor];
                    if n.begin_position < 0 || n.total_size < 0 || cursor + 1 >= nnodes {
                        break;
                    }
                    r = n.begin_position + n.total_size;
                    cursor += 1;
                    self.client.nodes[cursor].begin_position = r;
                }
                loop {
                    let rr = self.client_switch(cursor);
                    if rr != Status::Ok {
                        return rr.code() as i64;
                    }
                    r = self.client_seek(0, SEEK_END);
                    if r < 0 {
                        return r;
                    }
                    self.client.nodes[cursor].total_size = r;
                    r = self.client.nodes[cursor].begin_position
                        + self.client.nodes[cursor].total_size;
                    if cursor + 1 >= nnodes {
                        break;
                    }
                    cursor += 1;
                    self.client.nodes[cursor].begin_position = r;
                }
                loop {
                    if r + offset >= self.client.nodes[cursor].begin_position {
                        break;
                    }
                    offset += self.client.nodes[cursor].total_size;
                    if cursor == 0 {
                        break;
                    }
                    cursor -= 1;
                    r = self.client.nodes[cursor].begin_position
                        + self.client.nodes[cursor].total_size;
                }
                offset = (r + offset) - self.client.nodes[cursor].begin_position;
                let rr = self.client_switch(cursor);
                if rr != Status::Ok {
                    return rr.code() as i64;
                }
                r = self.client_seek(offset, SEEK_SET);
                if r < ARCHIVE_OK as i64 {
                    return r;
                }
            }
            _ => return ARCHIVE_FATAL as i64,
        }
        r += self.client.nodes[cursor].begin_position;

        if r >= 0 {
            // Ouch. Clearing the buffer like this hurts, especially at bid
            // time (see the C comment).
            let f = &mut self.filters[idx];
            f.avail = 0;
            f.client_avail = 0;
            f.next = 0;
            f.position = r;
            f.end_of_file = false;
        }
        r
    }
}

impl Drop for ArchiveRead {
    fn drop(&mut self) {
        let _ = self.free_impl();
    }
}

enum Loc {
    Fatal,
    Short(isize),
    Copy(usize, usize),
    Client(usize, usize),
}

/// `archive_check_magic` for the macro-less call sites: true if the check
/// passed.
fn archive_check_magic_ok(a: &mut Archive, states: u32, func: &str) -> bool {
    crate::check_magic::archive_check_magic(a, ARCHIVE_READ_MAGIC, states, func) != Status::Fatal
}

/// True if the check FAILED (fatal).
fn archive_check_magic_fatal(a: &mut Archive, states: u32, func: &str) -> bool {
    !archive_check_magic_ok(a, states, func)
}

/// Two disjoint mutable references into a slice (`a != b`).
fn two_mut<T>(v: &mut [T], a: usize, b: usize) -> (&mut T, &mut T) {
    assert!(a != b);
    if a < b {
        let (x, y) = v.split_at_mut(b);
        (&mut x[a], &mut y[0])
    } else {
        let (x, y) = v.split_at_mut(a);
        (&mut y[0], &mut x[b])
    }
}
