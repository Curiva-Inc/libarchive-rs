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
