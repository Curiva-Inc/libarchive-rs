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
