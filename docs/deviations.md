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
