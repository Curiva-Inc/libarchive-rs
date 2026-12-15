# Deviations from the C original

## rs-zstd encoder (crates/rs-zstd/src/enc)

Byte-identical to libzstd 1.5.5 (single-threaded) except for the cases below.

* `nbWorkers > 0` (libarchive `threads` option): the parameter is accepted but the frame is produced by the
  single-threaded encoder. The output is a valid zstd frame that libzstd decodes; it is not byte-identical to the
  multi-threaded libzstd output for inputs above the job-size minimum (the sizes can differ, see the measured
  differences in the test log). Inputs at or below 512 KiB are byte-identical because libzstd itself falls back to
  single-threaded mode.
* `ZSTD_c_enableDedicatedDictSearch`: not ported; `CDict::new_advanced2` returns `ParameterUnsupported`.
* `ZSTD_c_targetCBlockSize` (superblock splitting): not ported; compression returns `ParameterUnsupported`.
* External sequence producers, `ZSTD_compressSequences` and `ZSTD_generateSequences`: not ported.
* Stable in/out buffer modes are supported; the stability checks compare slice addresses.
* Measured nbWorkers>0 size delta (tests/enc_api.rs `nb_workers_roundtrip_and_size`): 100 KB text L1/L3 +0 bytes
  (single-job, identical); 3 MB mixed L1 +363 bytes (oracle 922506, rs 922869, +0.04%); 3 MB mixed L3 +0 bytes.
* LDM: the overflow-correction path of the LDM window (indexes above ~1.6 GB) is not exercised by any test.
## disk reader, writer and matcher (crates/archive/src/{disk,match_}.rs)

Linux only; behaviour was compared against the C oracle (`crates/archive-disk-difftest`).

* ACLs: POSIX.1e access and default ACLs are read and written through the `system.posix_acl_access` and
  `system.posix_acl_default` extended attributes, which is what libacl does underneath (entries are sorted the way
  `acl_set_file` sorts them). NFSv4 and RichACL are not supported (entries are ignored on write, never produced on
  read). The oracle is built without any ACL library, so the ACL code is covered by unit tests and a write-then-read
  round trip, not by a differential test.
* macOS and other non-Linux paths (HFS compression, `copyfile`/AppleDouble metadata, BSD file flags through
  `chflags`, Windows) are not ported. File flags use `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS`, as the Linux build does.
* Messages are `String`s: a path that is not valid UTF-8 appears lossily inside an error message. The system calls
  themselves always receive the exact bytes.
* `ArchiveReadDisk::read_data_block` returns a slice of the reader's internal buffer instead of a raw pointer; it is
  valid until the next call.
* `set_matching` takes the match object as `Rc<RefCell<ArchiveMatch>>`. When matching fails with an error the
  `errno` reported is the one stored in the match object, where C reads whatever `errno` was left over.
* `fdopendir` failure closes the descriptor (C leaks it).
* `ArchiveRead::extract` builds an `ArchiveWriteDisk` itself, as C does; the `set_disk_factory` hook of the framework
  was removed.
* `write_data_block` returns `ARCHIVE_OK` on success, matching a C build with `ARCHIVE_VERSION_NUMBER < 3999000`
  (the oracle's), not the byte count of newer libarchive.
* The read-disk walk uses the process-wide current directory (`fchdir`) exactly like C; readers must not run in
  parallel threads, and the difftests serialise on one lock.
* The `#![allow(clippy::unnecessary_cast)]` in the disk files keeps `libc` casts that are identity on aarch64 but
  needed on other Linux targets.

## zip reader and writer (crates/archive/src/{read,write}/format/zip.rs)

* Reader registration: the C registers two format descriptors named "zip" (streamable and seekable) and the Rust
  framework keys formats by name, so one combined `Zip` object holds both readers and bids streamable-first, then
  seekable. `support()` registers both, `support_streamable()` / `support_seekable()` register only that reader.
  Calling `support_streamable` and then `support_seekable` on one archive registers only the first (the second returns
  `ARCHIVE_WARN` as for any duplicate name); use `support()` for both.
* Reader: when `entry_bytes_remaining` is negative (WinZip AES + length-at-end + xz / lzma-alone) the C passes
  `(size_t)negative` as `avail_in` to liblzma (undefined behaviour past the buffer). The port passes all available
  bytes instead.
* Reader: the default conversion for names is "none" on non-Windows hosts, as in the C build used as the oracle.
* Writer: `threads > 1` with the `xz` method uses the single-threaded `lzma_stream_encoder` (the C uses
  `lzma_stream_encoder_mt`, whose xz block layout differs). `threads` is still passed to the zstd encoder, which
  itself is byte-identical to libzstd for small inputs (see the zstd section).
* Writer: an entry without a pathname makes the C dereference NULL; the port returns `ARCHIVE_FATAL` with
  "Entry has no pathname".
* Writer: encryption salts and the traditional-encryption header come from `archive_random`, so encrypted archives
  are verified by reading back (and by byte length), not byte for byte.
## rs-charset (crates/rs-charset, generator crates/rs-charset/gen, oracle crates/charset-oracle)

Implemented encoding set (everything libarchive's `archive_string.c` would hand to glibc `iconv`, tables dumped from glibc 2.39
and checked in under `src/tables`, 1.25 MB: 135 KB single-byte, 1.04 MB multibyte, 64 KB NFC/NFD, 15 KB catalog, 373 aliases):
UTF-8, UTF-16 (BOM) / LE / BE, UTF-32 / LE / BE, UCS-2 / BE, UCS-4 / LE, US-ASCII (ANSI_X3.4-1968),
ISO-8859-1..11 and 13..16 (no 12 exists), CP437 CP737 CP775 CP850 CP852 CP855 CP857 CP858 CP860..CP866 CP869 CP874
(IBM spelling in glibc), CP1250..CP1258, KOI8-R, KOI8-U, MACINTOSH, TIS-620, Shift_JIS, CP932, EUC-JP, EUC-KR, UHC (CP949),
EUC-CN (GB2312), GBK (CP936), GB18030, Big5 (CP950), Big5-HKSCS. The conversion layer (`Converter`) is a port of
`archive_string.c`'s sconv machinery (converter selection, NFC/NFD, `?`/U+FFFD replacement, best-effort fallbacks, UTF-8/16
direct paths, `canonical_charset_name`). The oracle compiles the unmodified `archive_string.c` over glibc iconv and every
differential test compares byte-for-byte including the return code, over persistent converter state.

* Not implemented: charsets outside the list above (glibc spellings accepted by C but refused here are enumerated in
  `UNSUPPORTED` in `crates/charset-oracle/tests/names_norm_chunks.rs`: ARMSCII-8, CP1046, CP1133, CP1361, EUC-TW, GEORGIAN-PS,
  IBM-943, ISO-2022-JP, JOHAB, KOI8-RU, KOI8-T, TCVN, UNICODE, UTF-7, VISCII, WCHAR_T), and the `//TRANSLIT` and `//IGNORE`
  name suffixes (libarchive never asks for them). `Converter::new` returns `None` for them exactly where C would build no
  converter without best-effort.
* Win32 code pages (`MultiByteToWideChar`, `GetACP`, the `SCONV_*` code-page paths) are not ported; this platform is glibc.
  `SCONV_UTF8_LIBARCHIVE_2` handling is the no-op glibc takes (`__STDC_ISO_10646__`), and the Apple NFD default for UTF-8-MAC
  is not applied. The process locale is modelled by `archive::string::Locale` (UTF-8, C, or `Charset(codeset)`; see the locale note
  at the end of the entry/string section).
* `Converter::convert` appends to a `Vec<u8>` and does not NUL-terminate; its only error is allocation failure.
* The dead `CP932` -> `SJIS` retry after a failed `iconv_open` is not ported (CP932 is implemented).
* C bugs deliberately not reproduced (the Rust side never reads or writes out of bounds):
  (1) `iconv_strncat_in_locale` writes a `?` substitution into the one spare byte and underflows `avail` when the substitution
  lands exactly on a full output buffer (reachable with UTF-32/UCS-4 targets), after which iconv writes past the buffer; the
  oracle shim pre-sizes the output buffer so this cannot trigger (results do not depend on buffer size otherwise);
  (2) UHC input containing the sequence A2 E8 near the end of the input makes glibc report an error after consuming the last
  bytes and the C loop underflows `remaining`; the harness skips those inputs (`ub_uhc`).
* glibc behaviours reproduced because C observes them: BOM sniffing/emission tied to glibc's per-step invocation counter
  (a failed first call does not consume the BOM state; a decode error does), lax UTF-8 decoding up to 6 bytes feeding UCS-4
  and rejection by narrower targets, Big5-HKSCS held U+00CA/U+00EA and the pending second character of a two-character code,
  CP1255/CP1258 combining state, glibc's error position after an unrepresentable character (the last input unit that produced
  output), UHC/UCS-2 tag-character quirks.
* Pairs where glibc's gconv chain is not modelled (legacy charset on both sides): any two of EUC-CN, GBK and Big5 (glibc converts
  EUC-CN -> GBK as a byte copy that buffers a trailing lead byte and treats the pairs differently from a decode/encode round
  trip), and CP1255/CP1258 combined with another legacy charset. They are skipped in `random_cross_charsets`
  (`known_pair_divergence`); no UTF-8, US-ASCII or UTF-16/32 side is affected, which are the only locales libarchive's readers and
  writers use.
# Deviations (entry / string / sconv / acl)

* `string::sconv`: every conversion that needs an iconv object is performed by `rs-charset`. Charsets that
  `rs-charset` does not implement (glibc iconv has them): `ISO-2022-JP` (stateful), `UTF-7`, and the empty
  charset name `""` (glibc: "locale charset"). `archive_string_conversion_*` fails with
  `iconv_open failed : Cannot handle ``NAME''` for those instead of converting.
* `best_effort_strncat_in_locale` (C 3.8.4) ignores its `length` argument and reads up to the next NUL
  (`remaining` is never decremented), so an ACL name inside a longer text swallows the rest of the text when
  the best-effort path is used. The port never reads past the slice it is given.
* `archive_entry_acl_add_entry_w(NULL name)` segfaults in C (`wcslen(NULL)`); the port treats it as no name.
  `archive_acl_from_text*` dereferences a NULL field for an entry that is only `d`/`default`; the port reports
  `ARCHIVE_WARN` for the entry.
* Locale: `string::set_locale(Locale)` selects the model of the process `LC_CTYPE`: `Utf8`, `C`, or `Charset(codeset)` for a
  locale whose `nl_langinfo(CODESET)` is a single/multi-byte charset `rs-charset` implements (KOI8-R, CP1251, IBM866, EUC-JP,
  SHIFT_JIS, GBK, ...). `mbrtowc`/`wcrtomb` of such a locale are the charset tables (`rs_charset::mb::MbLocale`), verified
  exhaustively against glibc for every one- and two-byte sequence and the whole BMP (`tests/locale_oracle.rs`); the locale
  charset name feeds `archive_string_conversion_{to,from}_charset` exactly like `nl_langinfo`. `archive-capi` re-reads
  `nl_langinfo(CODESET)` at every entry point (so a `setlocale` by the C program takes effect); pure-Rust users call
  `set_locale(locale_from_codeset(..))` / `locale_from_env()`. A codeset `rs-charset` lacks behaves like the C locale
  (ASCII only). Not modelled: stateful locale charsets (ISO-2022-JP), a locale whose `mbrtowc` yields two wide characters
  for one multibyte character (BIG5-HKSCS), `uselocale`/per-thread locales, and `LC_CTYPE` read by the Rust tools
  (they stay UTF-8 unless they call `set_locale`). `archive_entry_copy_bhfi` (Windows) is not ported.

## 7zip: `a->entry` flags set while reading data (C-ABI layer)

When a 7zip crypto coder is met, the C marks `a->entry` data+metadata encrypted. The port does this exactly during
`read_header` (the entry passed in, applied on return). While reading data it marks the archive's own `ArchiveRead`
entry; the C-ABI layer keeps its own `a->entry`, which is not reachable from a format callback, so for archives opened
through `archive-capi` that data-phase flagging is not visible. No upstream test observes it.
