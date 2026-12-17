# The C oracle and the upstream-test harness

Two oracles back the port (see `PORTING.md`):

1. **Upstream tests**: libarchive's own C test suites, run with `cargo xtask upstream-tests`.
2. **Differential oracle**: the original C library (v3.8.4, commit
   `d114ceee6de08a7a60ff1209492ba38bf9436f79`) compiled into `archive-oracle`, driven from Rust tests
   (`archive-difftest`).

Everything here is test-side. Nothing in `crates/archive` may depend on it.

## 1. Setup: `cargo xtask fetch-oracle`

```
cargo xtask fetch-oracle [--force] [--local]
```

* Clones libarchive (from `~/curiva/libarchive-rs-oracle-src/libarchive` when present, else
  `https://github.com/libarchive/libarchive`), checks out the pinned commit, verifies `HEAD`, prints the tree id and
  makes `oracle/libarchive` read-only (`chmod -R a-w`).
* Downloads `bzip2-1.0.8`, `xz-5.4.5` (never 5.6.0/5.6.1), `lz4-1.9.4` and `zstd-1.5.5` into
  `third_party/tarballs`, verifies each tarball's SHA-256 against a pin in `crates/xtask/src/fetch.rs`, copies their
  headers into `third_party/include`, checks `LZMA_VERSION` = 5.4.5, `LZ4_VERSION` = 1.9.4 and `ZSTD_VERSION` = 1.5.5
  inside the headers, and prints the SHA-256 of every installed header.
* The tarballs are also built: `lzma-oracle`, `lz4-oracle` and `zstd-oracle` compile liblzma, liblz4 and libzstd
  from them (`crates/lz4-oracle/pinned_so.rs`) as `liblzma.so.5`, `liblz4.so.1` and `libzstd.so.1` in their build
  directories. Cargo puts those directories first on the library path of `cargo test`, so every comparison (the
  codec crates' tests and the C libarchive of `archive-oracle`) runs against the pinned releases, whatever versions
  the system has installed. Before this, a system with lz4 1.10, zstd 1.5.7 or xz 5.8 made byte comparisons fail.

  | tarball | sha256 |
  |---|---|
  | bzip2-1.0.8.tar.gz | `ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269` |
  | xz-5.4.5.tar.gz | `135c90b934aee8fbc0d467de87a05cb70d627da36abe518c357a873709e5b7d6` |
  | lz4-1.9.4.tar.gz | `0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b` |
  | zstd-1.5.5.tar.gz | `9c4396cc829cfae319a6e2615202e82aad41372073482fce286fac78646d3ee4` |

  (bzip2, lz4 and zstd match the hashes published by their projects; the xz hash was recorded from the release asset of
  `tukaani-project/xz` v5.4.5 and the headers' version macros were checked against the installed liblzma 5.4.5.)
* By default it writes into the **main checkout** (`~/curiva/libarchive-rs/{oracle,third_party}`, both gitignored) so
  every linked worktree sees it. `archive-oracle/build.rs` and xtask look in the current tree first, then in the main
  checkout; override with `LIBARCHIVE_RS_ORACLE_SRC` / `LIBARCHIVE_RS_THIRD_PARTY_INCLUDE`. `--local` fetches into the
  current worktree instead.

## 2. What the oracle build enables

`crates/archive-oracle/build.rs` compiles the 123 library `.c` files of the CMake `archive_static` target (list in
`crates/archive-oracle/config/lists/archive_static.txt`) with `-O` per cargo profile, `-DNDEBUG`, no SIMD flags, and the
hand-kept `config/config.h`. That `config.h` is the output of one CMake run on this host (aarch64 Linux / glibc /
gcc 13.3), kept verbatim. The same file and lists are used by `cargo xtask upstream-tests` to build the C test runners
and tools, so both oracles are the same library.

| feature | state |
|---|---|
| zlib 1.3, bzip2 1.0.8, liblzma 5.4.5, liblz4 1.9.4, libzstd 1.5.5 | ON, shared libs linked by exact file name (`libz.so.1`, `libbz2.so.1`, `liblzma.so.5`, `liblz4.so.1`, `libzstd.so.1`); liblzma, liblz4 and libzstd are the pinned builds of the `*-oracle` crates, zlib and bzip2 the system's |
| expat 2.6.1 (xar **read**) | ON (`libexpat.so.1`) |
| OpenSSL 3.0.13 libcrypto digests (md5, rmd160, sha1/256/384/512) | ON (`libcrypto.so.3`) |
| iconv | ON (glibc) |
| xattr | ON (Linux `sys/xattr.h`) |
| **ACL (POSIX.1e / NFS4 platform)** | **OFF**: `<sys/acl.h>` and `acl/libacl.h` are not installed (only the runtime `libacl.so.1`). `archive_acl.c` / text ACL (pax/tar/zip/cpio ACL records) still work; only the disk (`archive_disk_acl_linux.c`) path is absent, so `acl_platform_*` and `bsdtar option_acls` skip |
| **xar write** | **OFF**: needs libxml2 headers (`xmlwriter.h`); not installed. xar *read* uses expat |
| libb2 (system), nettle, mbedtls, libxml2, lzo, pcre | OFF; BLAKE2 uses the bundled reference code |
| lrzip / grzip / lzop | external programs, not installed on this host |

The oracle is built with no `-fvisibility=hidden`, so its `archive_*` symbols are global in the test binary.
A test binary must link **only one** libarchive-compatible library (oracle XOR `archive-capi`).

## 3. The safe wrapper API (`archive_oracle`, stable)

Everything is plain data (`Clone + Debug + PartialEq`), so a differential test is `assert_eq!` / `assert_reports_equal`
between a report from the oracle and one from the port. The wrappers never panic on C errors; every status code and
`archive_error_string` text is captured.

```rust
use archive_oracle::*;

// ---- read ----
pub fn read_archive(bytes: &[u8], opts: &ReadOptions) -> ReadReport;
pub fn version_details() -> String;                       // archive_version_details()

pub struct ReadOptions {
    pub formats: Vec<String>,    // [] = support_format_all; else "tar","zip","7zip","cpio","iso9660","cab","lha",
                                 //   "rar","rar5","xar","mtree","ar","warc","raw","empty","gnutar",
                                 //   "zip_seekable","zip_streamable"
    pub filters: Vec<String>,    // [] = support_filter_all; else "gzip","bzip2","xz","lzma","lzip","lz4","zstd",
                                 //   "compress","uu","rpm","lrzip","lzop","grzip","none"
    pub passphrases: Vec<String>,
    pub options: Vec<String>,    // archive_read_set_options strings, e.g. "zip:hdrcharset=UTF-8"
    pub chunk_size: Option<usize>,   // archive_read_open_memory2 read size (None = one block)
    pub data_mode: DataMode,     // None | Blocks (archive_read_data_block) | Read(n) (archive_read_data)
    pub header2: bool,           // archive_read_next_header2 with a reused entry
    pub max_entries: usize,
    pub set_format: Option<i32>, // archive_read_set_format(code)
}                                // Default: all formats/filters, DataMode::Blocks

pub struct ReadReport {
    pub setup_errors: Vec<(String, Status)>,   // non-OK support_*/set_options/open calls
    pub entries: Vec<ReadEntry>,
    pub end: Status,                           // status that ended the loop: ARCHIVE_EOF, FATAL, ...
    pub format_code: i32, pub format_name: Option<Bytes>,
    pub filters: Vec<(i32, Option<Bytes>)>,    // archive_filter_code/name per filter in the chain
    pub file_count: i32,
    pub close: Status,
}
pub struct ReadEntry {
    pub header: Status,                        // return of next_header (+ errno + error string)
    pub entry: EntryRecord,                    // every accessor of archive_entry (see types.rs)
    pub format_code: i32, pub format_name: Option<Bytes>,
    pub data: Vec<u8>,                         // reassembled, holes zero-filled
    pub blocks: Vec<(i64, Vec<u8>)>,           // (offset, bytes) per archive_read_data_block
    pub data_error: Option<Status>,
}
pub struct Status { pub code: i32, pub errno: i32, pub message: Option<Bytes> }

// ---- write ----
pub fn write_archive(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport;

pub struct WriteOptions {
    pub format: String,             // archive_write_set_format_by_name: "pax","ustar","gnutar","v7tar","zip","7zip",
                                    //   "cpio","newc","odc","bin","arbsd","arsvr4","iso9660","mtree","shar","raw",...
    pub filters: Vec<String>,       // archive_write_add_filter_by_name, in order
    pub options: Vec<String>,       // archive_write_set_options, e.g. "zip:compression=deflate"
    pub passphrase: Option<String>,
    pub bytes_per_block: Option<i32>, pub bytes_in_last_block: Option<i32>,
    pub format_options: Vec<(Option<String>, String, Option<String>)>,
    pub filter_options: Vec<(Option<String>, String, Option<String>)>,
    pub memory_cap: Option<usize>,  // archive_write_open_memory instead of a growing callback sink
}                                   // WriteOptions::new("pax").filter("gzip").option("...")
pub struct EntrySpec { /* pathname, filetype, perm, uid/gid/uname/gname, size, a/b/c/mtime, hardlink,
                          symlink, dev/ino/nlink/rdev, fflags_text, xattrs, sparse, acl, mac_metadata,
                          data, write_mode (Whole | Chunked(n) | Blocks) */ }
                                    // EntrySpec::file / dir / symlink / hardlink constructors
pub struct WriteReport { pub bytes: Vec<u8>, pub errors: Vec<(String, Option<usize>, Status)>,
                         pub format_code: i32, pub format_name: Option<Bytes>, pub close: Status }
                                    // .is_ok(), .first_error()
```

Raw C API: `archive_oracle::ffi` (generated once from the preprocessed `archive.h` and `archive_entry.h`: 443 functions,
169 integer constants, callback typedefs). It exists for tests that need calls the wrappers do not cover
(`archive_read_open2` callbacks, `archive_match_*`, `archive_read_disk_*`, `archive_write_disk_*`).

### Pitfalls the wrappers surface (not bugs)

* **Tar inode is process-global.** `archive_read_support_format_tar.c:527` has `static int default_inode` and stamps
  `ino = ++default_inode` (and `dev = 1`) on every tar-family entry, so `entry.ino` depends on how many tar entries the
  *process* read before. Call `ReadReport::mask_tar_synthetic_ino()` on both sides before comparing tar reports.
* **Block boundaries follow the input chunking** (`DataMode::Blocks`): compare `data`, or use `DataMode::Read(n)`, when
  the two sides read with different `chunk_size`.
* **Default last-block padding.** `archive_write_*` pads the final block to 10240 bytes. The C readers for `ar` and for
  zstd-compressed streams reject the trailing zeros. Set `bytes_in_last_block: Some(1)` (as bsdtar does) for filtered or
  `ar` output you intend to read back.
* `archive_write_set_options` on an unknown option returns `ARCHIVE_FAILED` (-25) with the message in the error string.

## 4. `archive-difftest`

`crates/archive-difftest` holds helpers (`assert_reports_equal`, `assert_bytes_equal`, `assert_write_ok`,
`first_diff`) and examples to copy:

* `tests/oracle_tar_example.rs`: build a tiny ustar with the oracle writer, read it back with the oracle reader, check
  every field; read whole vs 7-byte chunks and compare with the helper; error code and text of unrecognised input.
* `tests/oracle_matrix.rs`: self-check of the oracle build (every writable format, every linked filter, zip and 7zip
  methods incl. bzip2/zstd/lzma/ppmd, version string lists the reference codecs).

Pattern for a port test: write with the oracle, read with oracle and with the port (an adapter that fills the same
`ReadReport`), `assert_reports_equal`; and the reverse (write with the port, read with the oracle).

## 5. `cargo xtask upstream-tests`

```
cargo xtask upstream-tests [--lib c-oracle|rust] [--suite libarchive|tar|cpio|cat|unzip|all]
                           [--jobs N] [--only NAME[,NAME|glob*]] [--timeout SECS]
                           [--no-retry] [--no-locales] [--keep]
```

* Builds, in `out-upstream/build` (gitignored), the C library (for `c-oracle`), the test runner of each suite
  (`libarchive_test`, `bsdtar_test`, `bsdcpio_test`, `bsdcat_test`, `bsdunzip_test`, sources from
  `config/lists/*_test.txt`, i.e. the CMake source lists), and for the tool suites the **original C tools**
  (`bsdtar`, `bsdcpio`, `bsdcat`, `bsdunzip`, + `libarchive_fe`). `list.h` is generated like CMake's `GENERATE_LIST_H`
  (every `DEFINE_TEST` line of `test_*.c` in the suite's directory).
* Runs **every test case in its own process** (`runner -vv -s -r <suite test dir> [-p <tool>] <name>`), cwd and
  `TMPDIR` = `out-upstream/run/<lib>/<suite>/<name>.p`, under `timeout -s KILL` (default 300 s), `--jobs` in parallel
  (default: all cores). A failing test gets one **serial retry** (`--no-retry` to disable); the retry result is final
  and marked `retried`. Exit codes of the runner: 0 PASS, 2 SKIP, 124/137 TIMEOUT, other FAIL. A passing test's
  directory is deleted; failing/skipped ones keep `xtask-output.txt`.
* Prints one line per test (`PASS|FAIL|SKIP|TIMEOUT name secs`, skip reason on the next line), totals per suite and
  writes `out-upstream/<suite>-<lib>.json` (`totals`, per-test `status/secs/retried/detail`, `env`, `locales_built`).
  Exit status is non-zero when any test FAILs or TIMEs out (skips do not).
* **Locales.** Many tests `setlocale()` into locales glibc here does not ship compiled. xtask builds, unprivileged and
  once, `en_US.UTF-8`, `ru_RU.CP1251`, `ru_RU.KOI8-R`, `ru_RU.CP866`, `ja_JP.eucJP`, `ja_JP.SJIS` with `localedef` into
  `out-upstream/locales` and exports `LOCPATH` to the test processes. `--no-locales` turns that off (the system-locale
  result is the "no locales" baseline below).
* `--lib rust` builds `crates/archive-capi` (`cargo build --release -p archive-capi`), links the C test runner of the
  libarchive suite against `target/release/libarchive_capi.a` (else `.so`), and for tool suites runs the Rust binaries
  `target/release/{bsdtar,bsdcpio,bsdcat,bsdunzip}`. It fails with a clear message when `crates/archive-capi` does not
  exist yet, and a tool suite is reported as unavailable (and counted as failure) when its binary is missing.
  The libarchive runner also references ~35 private (non-header) symbols (`archive_string_*`, `archive_mstring_*`,
  `__archive_pathmatch`, `__archive_cmdline_*`, `__archive_digest`, `__archive_read_ahead`, ...); xtask therefore builds
  `archive-capi` with `--features archive-capi/test-internals`, which exports them. A normal build exports exactly the
  453 functions of `archive.h` / `archive_entry.h` (`crates/archive-capi/tests/symbols.rs` checks the set against
  `crates/archive-capi/symbols.txt`). Per-module triage of the remaining failures: `docs/upstream-failures.md`.

## 6. Baseline: the C oracle on this host

Library: the C library built by xtask from the pinned source with the `config.h` above. libarchive 3.8.4,
zlib 1.3, liblzma 5.4.5, bz2lib 1.0.8, liblz4 1.9.4, libzstd 1.5.5, expat 2.6.1, openssl 3.0.13, bundled libb2.
Run as an unprivileged user, aarch64 Linux.

**The number the port is judged against: 794 of 855 upstream tests pass against the C oracle, 0 fail, 61 skip**
(`cargo xtask upstream-tests --suite all`, locales built, default flags). 61 skips are tests the C library itself
skips on this host and are not part of the target.

| suite | tests | PASS | FAIL | SKIP | TIMEOUT |
|---|---:|---:|---:|---:|---:|
| libarchive (`libarchive_test`) | 689 | 642 | 0 | 47 | 0 |
| tar (`bsdtar_test`) | 76 | 68 | 0 | 8 | 0 |
| cpio (`bsdcpio_test`) | 49 | 43 | 0 | 6 | 0 |
| cat (`bsdcat_test`) | 18 | 18 | 0 | 0 | 0 |
| unzip (`bsdunzip_test`) | 23 | 23 | 0 | 0 | 0 |
| **total** | **855** | **794** | **0** | **61** | **0** |

Without the locales (`--no-locales`, system locales only): 739 pass, 0 fail, 116 skip (libarchive 587, tar 68,
cpio 43, cat 18, unzip 23); the extra 55 passes come from `en_US.UTF-8`, KOI8-R, CP1251, CP866, EUC-JP and SJIS
locales (charset-conversion tests; the port must honour `setlocale` / `nl_langinfo(CODESET)` for them, or the lead may
choose the no-locale number as the target).

Cross-checks run: (a) `cmake` + `make` + `ctest -j16` of the same pinned source on the same host (system locales
only): 855 tests, 0 failed, exactly the same 116 skipped tests as `--no-locales`; (b) the xtask run with `--jobs 1
--no-retry` (3 min) gives the same totals as the default parallel run (about 25 s). Re-run any time:
`cargo xtask upstream-tests --suite all`.

### Why the 61 skips (all inside the C library or the host, none caused by the harness)

| n | reason | tests |
|---:|---|---|
| 23 | external `lrzip` / `grzip` / `lzop` programs not installed (cannot install without root); lzop/lrzip/grzip filters are "program" filters | `read_filter_{grzip,lrzip,lzop,lzop_multiple_parts}`, `write_filter_{lrzip,lzop}`, `compat_lzop`, `read_truncated_filter_lzop`, `archive_write_add_filter_by_name_{grzip,lrzip,lzop}`, tar/cpio `extract_*_{grz,lrz,lzo}`, `option_{grzip,lrzip,lzop}` |
| 19 | Windows-only (UTF-16 names, `Russian_Russia`, `archive_read_open_filenames_w`, ...) | `*_UTF16_win`, `*_Russian_Russia`, `*_CP866_CP1251_win`, `read_format_rar_multivolume_w`, `read_format_rar5_unicode`, `link_resolver_unicode_win`, `archive_string_conversion_utf{16_utf8,8_utf16}`, `archive_string_update_utf8_win`, tar `windows`, ... |
| 5 | macOS-only | `write_disk_appledouble{,_zip}`, `write_disk_hfs_compression`, `write_disk_no_hfs_compression`, `write_disk_mac_metadata` |
| 4 | ACL platform support off (no `<sys/acl.h>`/libacl headers) | `acl_platform_{posix1e_read,posix1e_restore,nfs4}`, tar `option_acls` |
| 4 | not applicable on LP64 / by design | `read_format_rar_newsub_huge`, `read_format_rar_symlink_huge` (32-bit only), `read_format_rar4_solid_encrypted` ("not currently available"), `write_disk_times` |
| 3 | xar **write** needs libxml2 headers (not installed) | `write_format_xar`, `write_format_xar_empty`, `archive_write_set_format_by_name_xar` |
| 2 | FreeBSD / UFS only | `extattr_freebsd`, `write_format_mtree_fflags` |
| 1 | liblzma 5.4.5 has no `LZMA_FILTER_RISCV` (xz >= 5.6 only; 5.6.0/5.6.1 are excluded on purpose) | `read_format_7zip_lzma2_riscv` |

There are no failing and no root-only/network tests in the baseline (none of the suites needs network; root-only
branches inside tests simply take the non-root path as for the C run). The biggest oracle gaps for differential work
are therefore: xar write, platform ACLs, and the lrzip/grzip/lzop program filters.

### Reading the xtask output

```
PASS   test_read_format_tar                      0.01s
SKIP   test_read_filter_lrzip                    0.03s
         -> lrzip command-line program not found
TOTAL libarchive/c-oracle: 689 tests: 642 pass, 0 fail, 47 skip, 0 timeout
```

Judge the port with `cargo xtask upstream-tests --lib rust --suite all` and compare against the table: a test that is
PASS above must be PASS there. Per-test JSON of the baseline is regenerated into `out-upstream/*-c-oracle.json`.
