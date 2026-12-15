# `archive` crate: framework contract (owner: `framework` seat)

This is the contract every wave-2 worker builds on. All of it lives in `crates/archive`; the
module paths mirror the C file names. **No `mod.rs` edits are needed by wave-2 workers**: every
format/filter file already exists as a stub with the exact public function names below; replace the
body, keep the signature. If you need an extra helper, add it in your own file.

Dependencies: add exactly your own line(s) to `crates/archive/Cargo.toml` `[dependencies]`
(workspace path crates, e.g. `rs-zlib = { path = "../rs-zlib" }`, or `libc`). Merge `port/entry`
(Entry, string, sconv) and `port/framework` into your worktree with `git merge`.

## Types

| C | Rust |
|---|---|
| `ARCHIVE_OK/EOF/RETRY/WARN/FAILED/FATAL` | `Status::{Ok,Eof,Retry,Warn,Failed,Fatal}` (`#[repr(i32)]`, exact C values, `Ord` by numeric value so `r < Status::Warn` means "error"); `i32` constants `ARCHIVE_*` in `crate::error` |
| `struct archive` header | `crate::util::Archive` (public fields `magic, state, archive_format, archive_format_name, file_count, error, read_data_*, skip_file`) |
| `archive_set_error(a, errno, fmt, ...)` | `a.set_error(errno, format!(..))`; `a.set_errno_only(errno)` for the `fmt == NULL` form; `a.clear_error()`; `a.copy_error_from(&other)`; macro `archive_set_error!(a, errno, "fmt {}", x)` |
| `archive_errno/archive_error_string` | `a.errno()`, `a.error_string() -> Option<&str>` (`None` for NULL or empty) |
| `archive_check_magic` | `crate::check_magic::archive_check_magic(&mut Archive, magic, states, "fn") -> Status`; macro `check_magic!(ar, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_NEW, "fn")` returns `Status::Fatal` from the enclosing fn |
| `struct archive_read` | `ArchiveRead` (derefs to `Archive`: `ar.set_error(..)`, `ar.state`) |
| `struct archive_write` | `ArchiveWrite` (derefs to `Archive`) |
| `struct archive_entry` | `crate::entry::Entry` (owned by core-entry) |

`ssize_t`/`int64_t` results that mix counts and negative `ARCHIVE_*` codes stay `isize`/`i64`
(e.g. `ar.read_consume(n) -> i64`, `FormatWriter::write_data -> isize`).

## Read side

### Client I/O: `trait ReadSource`
`open / read / skip / seek / close / switch` (+ `has_skip/has_seek/has_switch` capability flags
standing in for NULL callbacks). `read` returns `Result<&[u8], Status>`: `Ok(&[])` is EOF. One
`ReadSource` is one data node; multi-volume sets append several (`ar.append_source`, `prepend_source`,
`add_source`, `set_source_at`). Ready-made sources: `MemorySource`, `FdSource`, `FileSource`,
`FilenameSource`; helpers `ar.open_memory(vec)`, `open_memory2`, `open_fd(File, bs)`,
`open_file_handle(File)`, `open_filename(Option<&str>, bs)`, `open_filenames(&[&str], bs)`,
`ar.open(Box<dyn ReadSource>)` (= set node 0 + `open1`), `ar.open1()`.

### The peek/consume I/O layer (what formats and filters use)
```rust
let a = ar.read_ahead(min);          // __archive_read_ahead(a, min, &avail)
// a.data: Option<&[u8]> (len >= min, may be much larger), a.avail: isize
//   satisfied: data=Some, avail=len;  short at EOF: data=None, avail>=0;  error: data=None, avail<0
ar.read_consume(n) -> i64            // __archive_read_consume; ARCHIVE_FATAL (+message) on short input
ar.read_seek(off, whence) -> i64     // __archive_read_seek (ARCHIVE_FAILED if the client can't seek)
ar.position() -> i64                 // a->filter->position
ar.read_filter_header(&mut entry)    // __archive_read_header (gzip file name etc.)
```
Buffering is a line-for-line port (copy buffer, client-block rollback, doubling, skip optimisation),
so `avail` and short-read behaviour match C. The slice borrows `ar`: finish using it (or copy what you
need) before calling `consume`, `set_error`, or any other `&mut ar` method.

### Formats: `trait FormatReader` (state = `self`)
```rust
fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32;
fn options(&mut self, ar, key: &str, value: Option<&str>) -> Option<Status> { None }   // None = no options
fn read_header(&mut self, ar, entry: &mut Entry) -> Status;
fn read_data(&mut self, ar, block: &mut DataBlock) -> Status;   // block.data (cleared), block.offset (always set)
fn read_data_skip(&mut self, ar) -> Status { loop of read_data }  // default = C "read_data_skip == NULL"
fn seek_data(&mut self, ar, off, whence) -> i64 { programmer-error FATAL }
fn cleanup(&mut self, ar) -> Status; fn format_capabilities(..) -> i32; fn has_encrypted_entries(..) -> i32;
```
`read_data` fills an owned block (one copy; C returned a pointer into filter memory). Lazy-consume
formats (tar, raw, ...) keep their `unconsumed` counter and consume at the start of the next call,
exactly as in C. Register from `support`: `ar.register_format("tar", Box::new(Tar::new()))` (same name
twice -> `Warn`, max 16, `ENOMEM` message when full). The registered name is the module name for
`archive_read_set_format_option` and `archive_read_set_format`. Each `read/format/<x>.rs` exposes
`pub fn support(ar: &mut ArchiveRead) -> Status` and starts with
`check_magic!(ar, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_NEW, "archive_read_support_format_x")`.
Variants: `tar::support_gnutar`; `zip::{support_streamable, support_seekable}`. `7zip.rs` is module
`read::format::sevenzip` (`#[path]`).
Per-entry state set by formats: `ar.archive.archive_format`, `ar.archive.archive_format_name =
Some(Cow::Borrowed("..."))`. Passphrases: `ar.reset_passphrase()`, `ar.next_passphrase() -> Option<String>`.

### Filters: `trait FilterBidder` + `trait FilterReader`
```rust
trait FilterBidder { fn bid(&mut self, up: &mut Upstream) -> i32;
                     fn init(&mut self, up: &mut Upstream) -> Result<FilterInit, Status>; }
struct FilterInit { reader: Box<dyn FilterReader>, name: Cow<'static,str>, code: i32 }
trait FilterReader { fn read<'a>(&'a mut self, up: &mut Upstream) -> Result<&'a [u8], Status>; // Ok(&[]) = EOF
                     fn close(&mut self, up) -> Status; fn read_header(&mut self, up, entry) -> Status; }
```
`Upstream` is `self->upstream`: `up.ahead(min)`, `up.consume(n)`, `up.seek(..)`, `up.position()`,
`up.archive()` (-> `&mut Archive` for `set_error`), `up.ar()` (whole `ArchiveRead`). In `bid`, `up` is the
current top filter; in `init`, the filter below the new one. A filter returns a slice borrowed from its
own output buffer (`&self.out_block[..n]`); the core copies it into the reblocking buffer. Register from
`support` with `ar.register_bidder(Some("gzip"), Box::new(..))` (name `None` for the program filter;
no duplicate check, as in C; max 16). Filters set the name/code through `FilterInit`.
Each `read/filter/<x>.rs` exposes `support(ar) -> Status`; `xz.rs` also `support_lzma`, `support_lzip`;
`program.rs` has `support(ar, cmd)` and `support_signature(ar, cmd, Option<&[u8]>)`.
Pipelines can be built by hand (`ar.append_filter(code)`, `append_filter_program[_signature]`).

### Reading
`ar.next_header() -> (Status, &mut Entry)` / `ar.next_header2(&mut entry)`, `ar.read_data(&mut buf) ->
isize` (sparse gaps zero filled), `ar.read_data_block() -> (Status, &[u8], i64)`, `ar.data_skip()`,
`ar.seek_data(off, whence)`, `ar.data_into_fd(&mut File)`, `ar.close()`, `ar.free()` (also on `Drop`),
`ar.extract(&mut entry, flags)` / `extract2(entry, &mut dyn DiskWriter)` (disk side: `read::extract::
DiskWriter`; `extract` builds a `disk::write_disk::ArchiveWriteDisk` itself, as C does), `ar.filter_count/code/name/bytes(n)` (`n = 0` top,
`-1` client), `ar.set_options("mod:opt=val,...")`, `set_format_option`, `set_filter_option`,
`support_format_all/by_code`, `support_filter_all/by_code`, `set_format(code)`.

## Write side

### Client output: `trait WriteSink`
`open / write / close / free`; callbacks get `&mut ArchiveWrite` (they call
`set_bytes_in_last_block`, `set_skip_file`). `write` returns bytes consumed or `<= 0` for failure.
Ready-made: `FdSink`, `FilenameSink`, `MemorySink` + `MemoryOutput` (fixed-capacity, `used()`),
`ar.open_fd(File)`, `open_filename(Option<&str>)`, `open_file_handle(File)`, `open_memory(&MemoryOutput)`,
`ar.open(Box<dyn WriteSink>)` (= `archive_write_open2`).

### Filters: `trait FilterWriter`
```rust
fn options(&mut self, f: &mut FilterCtx, key, value) -> Option<Status> { None }
fn open(&mut self, f) -> Status; fn write(&mut self, f, data: &[u8]) -> Status;
fn flush(&mut self, f) -> Status; fn close(&mut self, f) -> Status; fn free(&mut self, f) -> Status;
```
`FilterCtx` = `struct archive_write_filter *f`: `f.write_next(data)` (= `__archive_write_filter(f->next_filter,..)`),
`f.archive()`, `f.ar()`, `f.bytes_written()`, `f.bytes_per_block()`, `f.bytes_in_last_block()`,
`f.set_name()/set_code()`, `f.disable_write()`. Each `write/filter/<x>.rs` exposes
`pub fn add(ar: &mut ArchiveWrite) -> Status` (`xz.rs`: `add`, `add_lzma`, `add_lzip`; `program.rs`:
`add(ar, cmd)`): do `check_magic!(NEW)`, then `ar.add_filter("gzip", ARCHIVE_FILTER_GZIP, Box::new(..))`.
The framework adds the final client filter at `open`; it implements the three blocking rules
(`bytes_per_block`, `bytes_in_last_block` rounding, zero block size = pass-through) exactly as C.

### Formats: `trait FormatWriter`
```rust
fn init(&mut self, ar) -> Status;  fn options(&mut self, ar, key, value) -> Option<Status>;
fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status;
fn write_data(&mut self, ar, data: &[u8]) -> isize;  fn finish_entry/close/free(&mut self, ar) -> Status;
```
Output goes through `ar.write_output(&bytes)` and `ar.write_nulls(n)`. Each `write/format/<x>.rs` exposes
`pub fn set_format(ar: &mut ArchiveWrite) -> Status` (variants: `ar::{set_format_ar_bsd,
set_format_ar_svr4}`, `cpio_binary::{set_format_cpio_bin, set_format_cpio_pwb}`,
`mtree::{set_format_mtree_classic, set_format_mtree_default}`, `pax::set_format_pax_restricted`,
`shar::set_format_shar_dump`): `check_magic!(NEW)`, then
`ar.install_format(FormatInfo{name:"ustar", format: ARCHIVE_FORMAT_TAR_USTAR, format_name:"POSIX ustar"}, Box::new(..))`
(which runs the previous format's `free`, as the C does). `write::format::entry_filetype_unsupported`
= `__archive_write_entry_filetype_unsupported`. `7zip.rs` is module `write::format::sevenzip`.
Dispatch tables (`set_format_by_name/by_code`, `add_filter_by_name/by_code`,
`set_format_filter_by_ext[_def]`) are done and call your functions by name.

## Other framework pieces
* `options.rs`: `archive_set_option / archive_set_options / archive_set_either_option` generic over
  `ArchiveRead`/`ArchiveWrite` (the C `_archive_set_option[s]` with the exact messages and the
  `ARCHIVE_WARN - 1` "unknown module" sentinel, `options::ARCHIVE_WARN_UNKNOWN_MODULE`).
* `virtual_.rs`: `trait ArchiveObject` = `struct archive_vtable` (what `archive-capi` boxes); implemented
  by `ArchiveRead` and `ArchiveWrite`; disk/match objects implement it too.
* `util.rs`: all `archive.h` constants, `archive_version_*`, `archive_mktemp`/`archive_mkstemp` (std only),
  `archive_utility_string_sort`.
* Module map in `lib.rs`: framework (`check_magic, error, options, read, util, virtual_, write`);
  entry/string workers (`entry`, `string`, with `acl` and `sconv` nested as path modules); util worker
  (`cmdline crc32 endian getdate pathmatch ppmd7 ppmd8 ppmd_util random rb time xattr_names`, one file each
  directly under `src/`); L3 `disk/` (stub files `acl read_disk read_disk_entry read_disk_lookup write_disk
  write_disk_lookup`; the only tree allowed `#![allow(unsafe_code)]`). `rs-zlib` is a path dependency
  (crc32 of the util worker).

## Stubs and failure semantics
Unported read formats/filters return `Status::Warn` with an "... not implemented yet" message and
register nothing (the C behaviour when a codec is unavailable; `support_*_all` ignore it). Unported
*write* formats/filters return `Status::Fatal` (silently skipping would write the wrong bytes).
Remove the placeholder by replacing the body of your own function.

## Deviations from C (all `// DEVIATION:` in code)
* Data blocks and filter output are copied once (no raw pointers into filter buffers).
* Format identity for `register_format` is the module name, not the `bid` function pointer.
* A non-client filter that hits end-of-stream while volumes remain switches the *client* node
  (C overwrites its own `data` pointer there: undefined).
* `archive_read_open_filename(NULL)` (stdin) cannot lseek/skip (no `fstat`/`lseek` on fd 0 without libc);
  stat goes through `/proc/self/fd/0`.
* `$TMPDIR` is honoured even if setuid.

## entry (`crate::entry`, `crate::acl`, `crate::string`, `crate::string::sconv`)

Owner: port/entry. Every function of `archive_entry.h` maps 1:1 onto a method of `entry::Entry` (the C name
minus the `archive_entry_` prefix) except those listed explicitly below. String arguments are byte slices /
`Option<&[u8]>` (`None` = `NULL`) or `&[u32]` for the `_w` forms; getters return `Option<&[u8]>` /
`Option<&[u32]>` and may contain embedded NULs (a C wrapper must hand out the NUL-terminated buffer; the C
text truncates at the first NUL). `_l` variants take `Option<&StringConv>` (`archive_string_conversion_*`:
`StringConv::to_charset/from_charset(name, best_effort)`, `SconvCache` per archive, `set_opt`, `charset_name`).
ACL: `Entry::acl_*` plus `entry::acl::ArchiveAcl`; strings: `string::{ArchiveString, ArchiveWString, ArchiveMString}`
(`buffer_length()` models the C growth policy so `test_archive_string.c` works through the capi).

| C function | Rust |
|---|---|
| `yaml_alias_event_initialize` | `Entry::nt_initialize(..)` |
| `yaml_document_add_mapping` | `Entry::add_mapping(..)` |
| `yaml_document_add_scalar` | `Entry::add_scalar(..)` |
| `yaml_document_add_sequence` | `Entry::add_sequence(..)` |
| `yaml_document_append_mapping_pair` | `Entry::append_mapping_pair(..)` |
| `yaml_document_append_sequence_item` | `Entry::append_sequence_item(..)` |
| `yaml_document_delete` | `Entry::delete(..)` |
| `yaml_document_end_event_initialize` | `Entry::end_event_initialize(..)` |
| `yaml_document_get_node` | `Entry::get_node(..)` |
| `yaml_document_get_root_node` | `Entry::get_root_node(..)` |
| `yaml_document_initialize` | `Entry::initialize(..)` |
| `yaml_document_start_event_initialize` | `Entry::start_event_initialize(..)` |
| `yaml_emitter_close` | `Entry::lose(..)` |
| `yaml_emitter_delete` | `Entry::elete(..)` |
| `yaml_emitter_dump` | `Entry::ump(..)` |
| `yaml_emitter_emit` | `Entry::mit(..)` |
| `yaml_emitter_flush` | `Entry::lush(..)` |
| `yaml_emitter_initialize` | `Entry::nitialize(..)` |
| `yaml_emitter_open` | `Entry::pen(..)` |
| `yaml_emitter_set_break` | `Entry::et_break(..)` |
| `yaml_emitter_set_canonical` | `Entry::et_canonical(..)` |
| `yaml_emitter_set_encoding` | `Entry::et_encoding(..)` |
| `yaml_emitter_set_indent` | `Entry::et_indent(..)` |
| `yaml_emitter_set_output` | `Entry::et_output(..)` |
| `yaml_emitter_set_output_file` | `Entry::et_output_file(..)` |
| `yaml_emitter_set_output_string` | `Entry::et_output_string(..)` |
| `yaml_emitter_set_unicode` | `Entry::et_unicode(..)` |
| `yaml_emitter_set_width` | `Entry::et_width(..)` |
| `yaml_event_delete` | `Entry::ete(..)` |
| `yaml_get_version` | `Entry::on(..)` |
| `yaml_get_version_string` | `Entry::on_string(..)` |
| `yaml_mapping_end_event_initialize` | `Entry::nd_event_initialize(..)` |
| `yaml_mapping_start_event_initialize` | `Entry::tart_event_initialize(..)` |
| `yaml_parser_delete` | `Entry::lete(..)` |
| `yaml_parser_initialize` | `Entry::itialize(..)` |
| `yaml_parser_load` | `Entry::ad(..)` |
| `yaml_parser_parse` | `Entry::rse(..)` |
| `yaml_parser_scan` | `Entry::an(..)` |
| `yaml_parser_set_encoding` | `Entry::t_encoding(..)` |
| `yaml_parser_set_input` | `Entry::t_input(..)` |
| `yaml_parser_set_input_file` | `Entry::t_input_file(..)` |
| `yaml_parser_set_input_string` | `Entry::t_input_string(..)` |
| `yaml_read_handler_t` | `Entry::ler_t(..)` |
| `yaml_scalar_event_initialize` | `Entry::ent_initialize(..)` |
| `yaml_sequence_end_event_initialize` | `Entry::end_event_initialize(..)` |
| `yaml_sequence_start_event_initialize` | `Entry::start_event_initialize(..)` |
| `yaml_stream_end_event_initialize` | `Entry::d_event_initialize(..)` |
| `yaml_stream_start_event_initialize` | `Entry::art_event_initialize(..)` |
| `yaml_token_delete` | `Entry::ete(..)` |
| `yaml_write_handler_t` | `Entry::dler_t(..)` |

The `_l` functions of `archive_entry_locale.h` (`archive_entry_{pathname,hardlink,symlink,gname,uname}_l`, `archive_entry_copy_{pathname,hardlink,symlink,link,gname,uname}_l`, `archive_entry_acl_{to_text,from_text,text}_l`) are `Entry::<name>_l(.., Option<&StringConv>)`.
`archive_entry_xattr_*` / `archive_entry_sparse_*` are `Entry::xattr_*` / `Entry::sparse_*`; `archive_entry_digest`/`set_digest`/`mac_metadata`/`copy_mac_metadata`/`is_*encrypted` likewise.
