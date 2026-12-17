# Deviations from the C original

Everything here is also marked `// DEVIATION:` at the code it concerns. The list is grouped by area and deduplicated;
anything the C does through undefined behaviour (NULL dereference, out-of-bounds read, division by zero, endless loop on
corrupt input) is reported as an ordinary error or a defined value instead and is collected under "Defined behaviour
where the C is undefined" rather than repeated per format. Entries that say "measured" carry the numbers.

## Windows

`cargo check --target x86_64-pc-windows-gnu -p archive` passes (and the leaf crates `rs-zlib`, `rs-bzip2`, `rs-lzma`,
`rs-zstd`, `rs-lz4`, `rs-digest`, `rs-xml`, `rs-charset` build there too) with no `unsafe`; nothing below could be run,
only compiled. The platform differences are isolated in `crates/archive/src/plat.rs`.

| C file | Status |
|---|---|
| `archive_entry_copy_bhfi.c` | Ported as the platform-independent `Entry::copy_bhfi(&ByHandleFileInfo)`; the caller fills the plain struct from `GetFileInformationByHandle`. Unit-tested on Linux. |
| `archive_random.c` (Windows branch) | `RtlGenRandom`/`BCryptGenRandom` replaced by `std::hash::RandomState` keys, which std seeds from `BCryptGenRandom`. |
| `archive_digest.c`, `archive_hmac.c`, `archive_cryptor.c` (CNG / bcrypt branches) | Not needed: every digest, HMAC, PBKDF2 and AES is `rs-digest` on all platforms. |
| `filter_fork_windows.c` (program filters) | Replaced by `std::process::Command` (CreateProcess underneath). `argv[0]` cannot differ from the program path, a signal never terminates a child, and the 254 "exec failed" status is kept. |
| `archive_read_open_filename.c` / `archive_write_open_filename.c` (Windows paths) | `std::fs` with lossy UTF-8 path conversion (`plat::os_str`); `st_dev`/`st_ino`/`st_uid`/`st_gid`/`st_rdev` read as 0, `st_nlink` as 1, `st_mode` is synthesised from the file attributes, and file creation modes are ignored. |
| `archive_read_open_fd.c`, `archive_read_open_file.c`, `archive_write_open_fd.c` | Work on a `File`; the descriptor number is -1 on Windows (so the "fd 1 is stdout" padding rule does not fire). |
| `archive_write_disk_windows.c`, `archive_read_disk_windows.c`, `archive_windows.c` | **Not ported.** The whole `archive::disk` module is Linux/Android only; `ArchiveRead::extract` returns `ARCHIVE_FATAL` ("archive_write_disk is not available on this platform") on Windows. |
| `bsdtar_windows.c`, `cpio_windows.c`, the tools themselves | **Not ported.** The four tool crates, `libarchive-fe` and `archive-capi` use `libc` (termios, `fchdir`, `getpwnam`, ...) and do not build for Windows. |
| `archive_string.c` code-page paths (`SCONV_WIN_CP`, `MultiByteToWideChar`, `GetACP`) | **Not ported**; charset conversion is `rs-charset` everywhere. |
| `archive_read_open_filenames_w` and the other `_w` open functions | Not provided; the 19 upstream tests that need Windows-only behaviour are skips in the C baseline too. |

## Other platforms

* `archive::disk` (and with it `ArchiveRead::extract`) is compiled on Linux and Android only: it calls Linux system
  interfaces (`O_PATH`, `O_NOATIME`, `lgetxattr`, `__errno_location`). On macOS and the BSDs `archive` builds like on
  Windows, without the disk layer, and `extract` returns `ARCHIVE_FATAL`; `archive-capi` and the tools do not build there.
* macOS and BSD: HFS compression, `copyfile`/AppleDouble metadata, BSD file flags through `chflags`, `archive_disk_acl_darwin.c`,
  FreeBSD `extattr` are not ported. On Linux file flags use `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS`, as the Linux C build does.
* NFSv4 ACLs and RichACL are not supported (entries are ignored on write, never produced on read). POSIX.1e access and
  default ACLs are read and written through the `system.posix_acl_access`/`system.posix_acl_default` extended attributes,
  which is what libacl does underneath (entries sorted as `acl_set_file` sorts them). The oracle is built without an ACL
  library, so ACL code is covered by unit tests and a write-then-read round trip, not by a differential test.
* `iso9660_util.rs`: no `uname(2)` without libc; the system name written into the image is fixed per target OS.
* Program filters (`grzip`, `lrzip`, `lzop`, `program`): the in-process liblzo branches of the C are not ported
  (the reference build has no LZO either); `lzop` always runs the external `lzop` program.

## Strings and charsets

* Encoding set (`rs-charset`, tables dumped from glibc 2.39, 1.25 MB checked in): UTF-8, UTF-16 (BOM)/LE/BE,
  UTF-32/LE/BE, UCS-2/BE, UCS-4/LE, US-ASCII, ISO-8859-1..11 and 13..16, CP437 CP737 CP775 CP850 CP852 CP855 CP857 CP858
  CP860..CP866 CP869 CP874, CP1250..CP1258, KOI8-R, KOI8-U, MACINTOSH, TIS-620, Shift_JIS, CP932, EUC-JP, EUC-KR, UHC,
  EUC-CN, GBK, GB18030, Big5, Big5-HKSCS. The conversion layer is a port of `archive_string.c`'s sconv machinery and
  every differential test compares bytes and return codes over persistent converter state.
* Not implemented: ARMSCII-8, CP1046, CP1133, CP1361, EUC-TW, GEORGIAN-PS, IBM-943, ISO-2022-JP (stateful), JOHAB, KOI8-RU,
  KOI8-T, TCVN, UNICODE, UTF-7, VISCII, WCHAR_T, the empty charset name (glibc: "locale charset"), and the `//TRANSLIT` and
  `//IGNORE` suffixes (libarchive never asks for them). `Converter::new` returns `None` for them exactly where C would
  build no converter without best-effort; `archive_string_conversion_*` then fails with
  ``iconv_open failed : Cannot handle ``NAME''``.
* Locale: `string::set_locale(Locale)` models `LC_CTYPE` as `Utf8`, `C`, or `Charset(codeset)` for a locale whose
  `nl_langinfo(CODESET)` is a single- or multi-byte charset `rs-charset` implements. `mbrtowc`/`wcrtomb` are the charset
  tables, verified exhaustively against glibc for every one- and two-byte sequence and the whole BMP
  (`crates/archive/tests/locale_oracle.rs`). `archive-capi` re-reads `nl_langinfo(CODESET)` at every entry point. A
  codeset `rs-charset` lacks behaves like the C locale (ASCII only). Not modelled: stateful locale charsets
  (ISO-2022-JP), a locale whose `mbrtowc` yields two wide characters for one multibyte character (BIG5-HKSCS),
  `uselocale`/per-thread locales, and `LC_CTYPE` read by the Rust tools (they stay UTF-8 unless they call `set_locale`).
* `SCONV_UTF8_LIBARCHIVE_2` is the no-op glibc takes; the Apple NFD default for UTF-8-MAC is not applied. The dead
  `CP932` -> `SJIS` retry after a failed `iconv_open` is not ported (CP932 is implemented).
* Pairs where glibc's gconv chain is not modelled (legacy charset on both sides): any two of EUC-CN, GBK and Big5, and
  CP1255/CP1258 combined with another legacy charset. No UTF-8, US-ASCII or UTF-16/32 side is affected, and those are
  the only charsets libarchive's readers and writers convert between.
* glibc behaviours reproduced because C observes them: BOM sniffing tied to glibc's per-step invocation counter, lax
  UTF-8 decoding up to 6 bytes feeding UCS-4, Big5-HKSCS held U+00CA/U+00EA, CP1255/CP1258 combining state, glibc's error
  position after an unrepresentable character, UHC/UCS-2 tag-character quirks.
* Error messages are `String`s: a path that is not valid UTF-8 appears lossily inside a message (the system calls always
  receive the exact bytes). The same holds where the archive API takes `&str`: tool command lines, passphrases, program
  filter commands, `archive_match` pattern files and archive names given to the tools reach the library as lossy UTF-8.
* `Converter::convert` appends to a `Vec<u8>` and does not NUL-terminate; its only error is allocation failure.
  `errno` side channels (`EILSEQ`, `ENOMEM`) of the conversion helpers do not exist.
* `archive_entry_acl_add_entry_w(NULL name)` and `archive_acl_from_text*` on an entry that is only `d`/`default`
  crash in C; the port treats the first as "no name" and reports `ARCHIVE_WARN` for the second.

## Entry, match and utilities

* `Entry` has no `struct archive *` back pointer, so conversions never report errors to an archive; `stat()`/`copy_stat()`
  use the crate's own `Stat` (Linux field set) and `archive-capi` converts to `struct stat`.
* `archive_match_*_from_file` opens the file name through `&str` (non-UTF-8 names are converted lossily);
  `ArchiveRead::set_matching` takes `Rc<RefCell<ArchiveMatch>>`, and on a matching error the reported `errno` is the one
  stored in the match object, where C reads whatever `errno` was left over.
* Time zones: `TZ` is interpreted like glibc's `tzset` (unset reads `/etc/localtime`) in safe Rust, with the
  gnulib/glibc `mktime` probing algorithm. A POSIX TZ string with a DST name but no rule uses the US rules for every year;
  glibc loads `posixrules`, which is the same except for years before 2007.
* `archive_get_tempdir` always honours `$TMPDIR` (C skips it when setuid/setgid; detecting that needs `libc`).
  `archive_mktemp` always uses create-new-then-unlink, never `O_TMPFILE`.
* `archive_random` reads `/dev/urandom` (the same source `arc4random_buf` uses) and falls back to the bundled ARC4
  generator seeded from clock and pid only if that cannot be read; it never fails.
* `archive_read_open_filename(NULL)` (stdin) cannot `lseek`/skip (std cannot reposition fd 0); `fstat(0)` goes through
  `/proc/self/fd/0`.
* Data blocks and filter output are copied once, with no raw pointers into filter buffers; format identity for
  `register_format` is the module name, not the `bid` function pointer; a non-client filter that reaches end-of-stream
  while volumes remain switches the client node (C overwrites its own `data` pointer there: undefined).
  `ArchiveReadDisk::read_data_block` returns a slice of the reader's buffer valid until the next call.

## Disk reader, writer and matcher (`crates/archive/src/{disk,match_}.rs`, Unix only)

Linux only; behaviour was compared against the C oracle (`crates/archive-disk-difftest`).

* `ArchiveRead::extract` builds an `ArchiveWriteDisk` itself, as C does; the framework's `set_disk_factory` hook was
  removed. `write_data_block` returns `ARCHIVE_OK` on success, matching a C build with `ARCHIVE_VERSION_NUMBER <
  3999000` (the oracle's), not the byte count of newer libarchive.
* The read-disk walk uses the process-wide current directory (`fchdir`) exactly like C: disk readers must not run in
  parallel threads, and the difftests serialise on one lock. `fdopendir` failure closes the descriptor (C leaks it).
* The disk-reader callbacks receive `&Archive`, not the disk object, so a callback cannot request `descend`; bsdtar applies
  its excluded/metadata-filter callbacks to each entry the walker returns instead.
* A negative remainder in the sparse-write path (offset beyond the file size) is handled instead of wrapping to a huge value.
* File-level `#![allow(clippy::unnecessary_cast)]` in the disk files keeps `libc` casts that are identity on aarch64 but
  needed on other Linux targets.

## Formats

### zip
* The C registers two format descriptors named "zip" (streamable and seekable); the Rust framework keys formats by name,
  so one `Zip` object holds both readers and bids streamable-first. `support()` registers both,
  `support_streamable()`/`support_seekable()` one; calling the two separately registers only the first (the second
  returns `ARCHIVE_WARN`, as for any duplicate name).
* Reader: with a negative `entry_bytes_remaining` (WinZip AES + length-at-end + xz/lzma-alone) the C passes
  `(size_t)negative` as `avail_in` to liblzma; the port passes all available bytes. The default conversion for names is
  "none" on non-Windows hosts, as in the C oracle.
* Writer: `threads > 1` with `xz` uses the single-threaded `lzma_stream_encoder` (C: `lzma_stream_encoder_mt`, whose xz
  block layout differs); `threads` still reaches the zstd encoder. Encryption salts and the traditional-encryption header
  come from `archive_random`, so encrypted archives are verified by reading back and by length, not byte for byte.

### 7zip
* When a 7zip crypto coder is met the C marks `a->entry` data+metadata encrypted. The port does this exactly during
  `read_header`; while reading data it marks the archive's own `ArchiveRead` entry, and the C-ABI layer keeps its own
  `a->entry`, so for archives opened through `archive-capi` that data-phase flagging is not visible. No upstream test
  observes it. `LZMA_FILTER_RISCV` does not exist in liblzma 5.4.5 (the oracle's), so a RISC-V filter reports "Unexpected codec ID",
  like a C built without it (the one upstream test that needs it, `read_format_7zip_lzma2_riscv`, is a skip in the C baseline).

### tar, cpio, shar, mtree, iso9660, xar, rar, lha, cab, rpm
* tar: the 512-byte header block is copied before use; the C keeps a pointer into the filter buffer that goes stale when
  chunked delivery compacts the buffer (old-GNU sparse headers), yielding garbage. The port uses the intact header, so
  chunked reads of such archives are not comparable with C.
* xar writer: the multi-threaded xz encoder (`threads > 1`, `lzma_cputhreads`) is not used; a time whose year does not
  fit an `int` (C `gmtime_r` fails) is handled; a context the C may finalise twice and a double `bytes_remaining`
  decrement in the C are not reproduced. `rs-xml` supports only UTF-8 `StartDocument` and cuts strings at the first NUL.
* iso9660 writer: `time(NULL)` (image creation time) cannot be injected as the C `creation` option does under
  `DEBUG`; tests compare against C by running both within one wall-clock second. The zisofs reader fills its block-pointer
  table incrementally (a hostile `pz_uncompressed_size` cannot reserve gigabytes) and reports the C's out-of-memory error
  for block sizes above 2^28 instead of attempting the allocation.
* shar writer: a NULL pathname (crash in C) is treated as `""`, and the result of `set_format_shar` is checked before the
  format data is used (C ignores it). cpio reader: a NULL pathname after a failed conversion is recorded as `""`. zip writer:
  an entry without a pathname returns `ARCHIVE_FATAL` "Entry has no pathname". `cpio_binary` writer: the C installs the
  format before rejecting an unknown code; the port does not (unreachable).

## Filters, codecs and external programs

* Program filters (`read_program`, `write_program`, `grzip`, `lrzip`, `lzop`): the C forks and drives the child through
  two non-blocking pipes with `poll(2)`. Safe Rust has no non-blocking pipes, so one helper thread feeds the child's
  stdin and another drains its stdout; the algorithm, messages, sticky exit status and "exec failed = child exits 254"
  behaviour are the C's. Output bytes are identical; the chunking of writes to the next filter may differ.
* Copies instead of in-place returns: the `compress`, `lz4` and `rpm` readers copy a chunk the C returns in place.
* `rs-zstd` encoder: byte-identical to libzstd 1.5.5 (single-threaded) except `nbWorkers > 0` (the `threads` option
  is accepted but the single-threaded encoder runs; valid frames, not byte-identical to the multi-threaded output above
  the job-size minimum; measured on 3 MB mixed input L1 +363 bytes (oracle 922506, rs 922869, +0.04%), L3 +0, 100 KB
  L1/L3 +0; inputs at or below 512 KiB are identical because libzstd falls back to single-threaded itself),
  `ZSTD_c_enableDedicatedDictSearch` and `ZSTD_c_targetCBlockSize` (return `ParameterUnsupported`), external sequence
  producers, `ZSTD_compressSequences`/`ZSTD_generateSequences`. The overflow-correction path of the LDM window (indexes
  above ~1.6 GB) is not exercised by any test.
* `rs-lzma`: `lzma_stream_encoder_mt` is not provided, so the xz filter, the zip writer and the xar writer always use the
  single-threaded stream encoder whatever `threads` says (the multi-threaded block layout differs from the single-threaded
  one); decoders are exact.
* `rs-lz4`: only the 64-bit table types (`byU32`, `byU16`; `byPtr` is 32-bit only in C); the "overlapping
  input/dictionary space" fix-up of `LZ4_compress_fast_continue`/`LZ4_compressHC_continue_generic` and
  `LZ4_slideInputBufferHC` are not modelled; the `withPrefix64k` decode mode reads zeros where the C reads before the buffer.
* `rs-zlib` (zlib 1.3.1): `inflateBack`, `inflateUndermine` and allocation failures (`Z_MEM_ERROR`) are not ported; the
  `z_stream` pointer quartet is replaced by per-call input/output slices (a call is limited to `u32::MAX` bytes).
* `rs-bzip2` (1.0.8): `verbosity` is validated and stored but nothing is printed; the `BZ2_bzRead*/bzWrite*/bzopen`
  `FILE*` helpers are not ported (libarchive does not use them); there are no `bzalloc`/`bzfree` callbacks (allocation
  failure maps to `BZ_MEM_ERROR`).
* `rs-digest`, `rs-charset`, `rs-xml`: see the charset and xar notes above.

## Tools (`bsdtar`, `bsdcpio`, `bsdcat`, `bsdunzip`, `libarchive-fe`)

* `lafe_readpassphrase`: the C's signal-handler dance (re-sending SIGINT after restoring the tty) is not ported; terminal
  echo is restored on every return path.
* Regular expressions (`bsdtar -s`, `bsdunzip`, `bsdcpio -s`) are `libarchive_fe::regex`, a pure-Rust structural port of glibc 2.39
  `regcomp`/`regexec` verified differentially against glibc in the C locale. In a UTF-8 locale glibc treats a multibyte
  character as one character, folds case with Unicode and collates by locale; here every byte is a character. Patterns
  with more than 4M parse-tree nodes, nesting deeper than 1500 groups, or back-reference searches needing more than 20M
  states fail with `REG_ESPACE`/no match (glibc has no limit, only memory/stack exhaustion); the pattern is cut at its first NUL.
* `bsdunzip`'s `fnmatch` does not honour multibyte locales (every byte is a character); `POSIXLY_CORRECT` handling only
  matters to the Rust option parser.
* bsdtar: where a substitution reads past the terminating NUL (a zero-length match at the very end of a name, or a
  replacement ending in a lone backslash) the bytes beyond the end are taken to be empty; the C passes a stale `errno` to
  one error message where the Rust prints no error code; the SIGUSR1 progress report uses the counts recorded before the
  current entry started instead of querying the reader (`archive_filter_bytes`, `archive_file_count`).
* bsdcpio: `i64::MIN` prints correctly where the C negates it (UB); a `strftime` result that does not fit 32 bytes is an
  empty string where the C prints an unspecified buffer; the passphrase `Vec` is not scrubbed at exit as the C's heap buffer is.
* bsdcat: fd 1 cannot be duplicated when closed (C fails in `write(2)`).

## C-ABI layer (`archive-capi`)

* Exports exactly the 453 functions of `archive.h`/`archive_entry.h` (checked against `symbols.txt` by a test); with
  `--features test-internals` also the ~35 private symbols the upstream runner links.
* Every entry point is wrapped in `catch_unwind` and maps a panic to `ARCHIVE_FATAL` (last line of defence; a panic on
  malformed input is a bug).
* Non-UTF-8 file names given to `archive_read_open_filename` are converted lossily.
* `struct archive_mstring` has the C layout; the `aes_*` fields are mirrored after every call.

## Defined behaviour where the C is undefined

The port reports an ordinary error or a defined value (and never panics) where the C does one of the following; none of
these can be reproduced by a differential test.

* NULL dereference: `getdate` with a year outside `int` (returns -1), `localtime`/`gmtime` failure, RAR `struct tm`,
  zip/cpio/shar/iso9660 entries without a pathname, the iso9660 writer's `mvent->parent`.
* Out-of-bounds or freed memory on corrupt input: RAR (window read-ahead, a decode from freed memory, `dbo[cursor-1]`),
  mtree remainder read, bzip2 (`perm` entries read as zero, selector indexing `pos[]`), `lz4` prefix reads, 7zip array
  indexing, `Entry` sparse/xattr slices (zero-extended).
* Division by zero or an endless loop on corrupt data: PPMd7 and PPMd8 (RAR, zip PPMd8), `getdate`'s per-year loop
  (evaluated in closed form with identical value, including wrap-around of huge years); the xar reader when the
  header's compressed TOC length is larger than the zlib stream that follows (`expat_read_toc` makes no progress; the
  port fails with "Truncated xar TOC").
* `best_effort_strncat_in_locale` ignores its `length` argument and reads to the next NUL, so an ACL name inside a longer
  text swallows the rest when the best-effort path is used; the port never reads past the slice. Two further glibc/iconv
  bugs are not reproduced (the oracle shim pre-sizes buffers so the first cannot trigger; the harness skips the second):
  `iconv_strncat_in_locale` underflowing `avail` when a `?` substitution lands exactly on a full output buffer, and UHC input
  with the sequence A2 E8 near the end making the loop underflow `remaining`.
