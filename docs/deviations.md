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
