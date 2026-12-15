# libarchive-rs

A Rust port of [libarchive](https://github.com/libarchive/libarchive) 3.8.4 (tag `v3.8.4`, commit
`d114ceee6de08a7a60ff1209492ba38bf9436f79`, BSD-2-Clause): the read and write framework, every archive format and
filter, the disk reader and writer, a C ABI that exports the whole `archive_*` / `archive_entry_*` API, and the four
tools `bsdtar`, `bsdcpio`, `bsdcat` and `bsdunzip`. The compression codecs, digests, charset conversion and XML writer
are Rust too; the port links none of libz, libbz2, liblzma, liblz4, libzstd, libxml2, expat, OpenSSL, nettle or iconv.

The goal is behavioural identity with the C library: the same entries, bytes, error codes and error strings for every
read, write and disk operation. Two oracles check that (`PORTING.md`): libarchive's own test suites, run unchanged
against the Rust library through the C ABI, and a differential harness that runs the original C library and the port on
the same inputs and compares the results.

## Crate map

| Crate | What it is |
|---|---|
| `crates/archive` | The port. Module paths mirror the C tree (`archive_read_support_format_tar.c` is `src/read/format/tar.rs`). `src/disk` is the Unix disk layer. Builds for Windows without the disk layer (`docs/deviations.md`). |
| `crates/archive-capi` | C ABI over `archive` (`cdylib` + `staticlib`): all 453 symbols of `archive.h` / `archive_entry.h`, built with the original headers. This is what the upstream C tests link against. |
| `crates/bsdtar` `bsdcpio` `bsdcat` `bsdunzip` | The four tools. `crates/libarchive-fe` is their shared front end (errors, passphrase, regex, pending files). |
| `crates/rs-zlib` `rs-bzip2` `rs-lzma` `rs-zstd` `rs-lz4` | Codecs: zlib 1.3.1, bzip2 1.0.8, xz 5.4.5 (decoders and encoders, LZMA1/2, filters), zstd 1.5.5, lz4 1.9.4. Encoders are byte-identical to the reference where `docs/deviations.md` does not say otherwise. |
| `crates/rs-digest` | MD5, SHA-1, SHA-2, RIPEMD-160, BLAKE2, HMAC, PBKDF2, AES. |
| `crates/rs-charset` | iconv replacement: encoding tables dumped from glibc 2.39, the `archive_string.c` conversion layer, locale `mbrtowc`/`wcrtomb` models. |
| `crates/rs-xml` | The subset of libxml2's `xmlTextWriter` that the XAR writer uses. |
| `crates/archive-oracle` | Compiles the original C libarchive and wraps it in a safe API for tests. `*-oracle` crates (`bzip2`, `lzma`, `zstd`, `lz4`, `digest`, `xml`, `charset`) do the same per codec. |
| `crates/archive-difftest`, `archive-{util,cpio,tar,zip,disk}-difftest`, `rar-difftest`, `rfilters-difftest`, `tools-difftest` | Differential suites (port against C). |
| `crates/xtask` | All scripting: `fetch-oracle`, `upstream-tests`. There are no shell scripts. |

Further reading: `PORTING.md` (conventions), `docs/api-design.md` (Rust API contract), `docs/oracle.md` (oracle and
harness), `docs/upstream-failures.md` (upstream results), `docs/deviations.md` (every known difference).

## Build and test

The Rust toolchain is all that is needed to build the library and the tools (`cargo build --release`). The tests need
the pinned C sources, fetched once:

```
cargo xtask fetch-oracle                         # clones libarchive at the pinned commit; headers of bzip2/xz/lz4
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release --no-fail-fast  # unit + differential tests
cargo xtask upstream-tests --lib rust            # the unchanged upstream C test suites against the port
cargo xtask upstream-tests --lib c-oracle        # the same suites against the C original (the baseline)
cargo check --target x86_64-pc-windows-gnu -p archive
```

`upstream-tests` accepts `--suite libarchive|tar|cpio|cat|unzip|all`, `--only NAME[,NAME|glob*]`, `--jobs N` and
`--timeout SECS`; it runs each test in its own process (details in `docs/oracle.md`). A C compiler, `localedef` and the
`xz`/`bzip2`/`lz4`/`zstd` development libraries are required for the oracle side only.

## Status

Measured on aarch64 Linux with the commands above.

### Upstream test suites (`cargo xtask upstream-tests --lib rust --suite all`)

| Suite | Tests | C original: pass / fail / skip | Rust port: pass / fail / skip |
|---|---:|---|---|
| libarchive | 689 | 642 / 0 / 47 | **645 / 0 / 44** |
| tar (`bsdtar`) | 76 | 68 / 0 / 8 | **68 / 0 / 8** |
| cpio (`bsdcpio`) | 49 | 43 / 0 / 6 | **43 / 0 / 6** |
| cat (`bsdcat`) | 18 | 18 / 0 / 0 | **18 / 0 / 0** |
| unzip (`bsdunzip`) | 23 | 23 / 0 / 0 | **23 / 0 / 0** |

No failures and no timeouts. Every test that passes against the C original passes against the port. The three extra
libarchive passes are the xar-writer tests, which the C baseline skips because the oracle build has no libxml2. The
remaining skips are the same as in C (external `lrzip`/`grzip`/`lzop` programs missing, Windows-only, macOS-only and
FreeBSD-only tests, platform ACLs, liblzma without RISC-V; see `docs/oracle.md`).

### Rust tests (`cargo test --workspace --release --no-fail-fast`)

1250 test functions pass, 0 fail, 5 ignored. Most differential tests loop over generated inputs (mutations,
truncations, option matrices, random operation sequences), so a count here is a count of test functions, not of
comparisons.

| Area | Passing tests | Compares against |
|---|---:|---|
| `archive` crate: unit tests | 58 | n/a |
| `archive` crate: framework read/write tests | 64 | n/a |
| `archive` crate: format/filter/entry/locale differential tests (7zip, cab, lha, iso9660, mtree, xar, wfilters, entry, locale, upstream regressions) | 136 | C library (`archive-oracle`) |
| `archive-difftest`, `archive-util-difftest`, `archive-cpio-difftest`, `archive-tar-difftest`, `archive-zip-difftest`, `rar-difftest`, `rfilters-difftest` | 10 + 22 + 16 + 10 + 15 + 18 + 23 = 114 | C library |
| `archive-disk-difftest` (disk reader, writer, extract, match) | 32 | C library |
| `bsdtar` command-line differential tests (create, extract, list, append, options, substitutions) | 429 | C `bsdtar` binary |
| `bsdcpio`, `bsdunzip` differential tests | 26 + 8 | C `bsdcpio`, `bsdunzip` binaries |
| `rs-lzma` (decoder + encoder, filters, mutations) | 94 | liblzma 5.4.5 |
| `rs-lz4` | 53 | liblz4 1.9.4 |
| `rs-zstd` (encoder matrix, LDM, strategies, API) | 50 (+ 17 in `zstd-oracle`) | libzstd 1.5.5 |
| `rs-bzip2` / `bzip2-oracle` | 5 + 20 | libbz2 1.0.8 |
| `rs-digest` / `digest-oracle` | 10 + 31 | the C library's digest backends (OpenSSL, libb2) |
| `rs-xml` / `xml-oracle` | 7 + 18 | libxml2 `xmlTextWriter` |
| `rs-charset` / `charset-oracle`, `libarchive-fe` regex | 12 + 17 | glibc iconv, `regcomp` |
| Tool unit tests, `bsdcat`, `archive-capi` symbol test, `tools-difftest`, doc test | 49 | n/a / C tools |

`rs-zlib` carries no tests in this repository (it is inherited from `libwebp-rs`, where it was verified byte-exact against
zlib 1.3.1); `rs-charset` is tested through `charset-oracle` and `archive/tests/locale_oracle.rs`.

Ignored (5): `fmt_xar` (the C oracle `bsdtar` has no xar writer), `differential_against_c_file` (needs an externally
generated `SUBST_DIFF_FILE`), `survey_cross_pairs` (a survey tool, not a check), `xz_threads_probe` (documents the
missing `lzma_stream_encoder_mt`), and one doc example. None of them hides a failure.

Windows: `cargo check --target x86_64-pc-windows-gnu -p archive` passes (and the leaf crates build there too); that is
compile-checking only, nothing was run on Windows.

## What is Rust and what is not

Everything that ships is Rust: the library, the C ABI crate, the codecs, digests, charset tables, XML writer, regular
expressions and the four tools. `crates/archive` is `#![deny(unsafe_code)]` at the root and the codec, digest, charset and
XML crates are `#![forbid(unsafe_code)]`.

`unsafe` blocks, functions and impls in shipped code (counted by `grep` over `crates/*/src`, excluding comments, on
this tree):

| Where | Count | Why |
|---|---:|---|
| `archive/src/disk/` (`sys.rs` 65, `write_disk_lookup.rs` 4) | 69 | `libc` system calls: stat, chown/chmod, `utimensat`, xattrs, `ioctl`, `fcntl`, `fchdir`, passwd/group lookups |
| `archive-capi/src/` | 131 | the C ABI boundary: raw pointers, varargs, `catch_unwind` wrappers |
| tool `sys.rs` files: `bsdtar` 10, `bsdcpio` 11, `bsdunzip` 10 | 31 | `libc` calls: signals (`sigaction`), `setlocale`, `localtime_r`/`strftime`, passwd/group lookups, `statvfs`, `geteuid`, terminal ioctls |
| `libarchive-fe/src/passphrase.rs` (termios) and `bsdunzip/src/fnmatch.rs` | 4 + 2 | the two spots outside a `sys.rs` |
| `archive` outside `disk/`, `rs-*` crates, `bsdcat` | 0 | |

So 237 `unsafe` sites in total, in the three places named by `PORTING.md` rule 4 (plus those two terminal/`fnmatch`
spots); every block carries a `// SAFETY:` comment. There is no `unsafe` in any format, filter, codec, digest or charset
code.

What is not Rust, all of it test-side:

* The C original, compiled by `archive-oracle/build.rs` (and by `xtask` for the upstream test runners and the reference
  tools) from `oracle/libarchive`; the system libz/libbz2/liblzma/liblz4/libzstd/OpenSSL linked into that build. The
  `*-oracle` and `archive-oracle` crates are dev-dependencies of the shipped crates (`archive`, `rs-lzma`, `rs-lz4`,
  `archive-disk-difftest`); the `*-difftest` crates are unpublished test harnesses. `rs-lzma` and `rs-zstd`
  tests also declare FFI to the system libraries directly.
* The upstream C test programs (`libarchive/test`, `tar/test`, `cpio/test`, `cat/test`, `unzip/test`) and their `.uu`
  data, compiled by `xtask` against `archive-capi`.
* Platform code the port does not carry: see "Known deviations and gaps".

`archive` depends on `libc` (Unix targets only) and on the workspace crates; there is no other third-party dependency in
the shipped crates (`cc` is used by the oracle crates and `xtask`).

## Known deviations and gaps

The complete, deduplicated list is `docs/deviations.md`; the points that matter when relying on the port:

* **Platforms.** Linux (glibc, aarch64 verified) is the supported platform. The disk reader and writer (`archive::disk`),
  `archive-capi` and the four tools are Unix-only: `archive_write_disk_windows.c`, `archive_read_disk_windows.c`,
  `archive_windows.c`, `bsdtar_windows.c`, `cpio_windows.c`, the Windows code-page conversions and the macOS/BSD pieces
  (HFS compression, AppleDouble/`copyfile`, `chflags`, `extattr`) are not ported. `archive` itself builds for
  `x86_64-pc-windows-gnu` and supports read/write of archives by name and by `File` there; `archive_entry_copy_bhfi` is
  `Entry::copy_bhfi`. CNG/bcrypt digest and crypto backends are unnecessary (`rs-digest` everywhere).
* **ACLs.** POSIX.1e ACLs work through the `system.posix_acl_*` extended attributes; NFSv4 and RichACL are ignored. The
  oracle has no ACL library, so ACLs are covered by unit and round-trip tests, not differentially.
* **Charsets and locale.** The encodings of `rs-charset` (UTF-8/16/32, ISO-8859, CP437..CP1258, KOI8, Shift_JIS/CP932,
  EUC-JP/KR/CN, GBK, GB18030, Big5/HKSCS, ...) are exact against glibc 2.39; ISO-2022-JP, UTF-7, EUC-TW, JOHAB, TCVN,
  VISCII and a few other legacy sets are not implemented. Locales are modelled as `Utf8 | C | Charset(codeset)`;
  stateful locale charsets, per-thread locales and BIG5-HKSCS's two-wide-character `mbrtowc` are not.
* **Threads.** `threads > 1` for xz (filter, zip, xar writers) and zstd use the single-threaded encoder: valid output, but
  not byte-identical to the multi-threaded one (zstd measured +0.04% on a 3 MB input; inputs up to 512 KiB are identical).
  zstd dedicated-dict-search and `targetCBlockSize` are unsupported.
* **Program filters** (`grzip`, `lrzip`, `lzop`, `--use-compress-program`) run external programs through helper threads
  rather than non-blocking pipes; the in-process liblzo path is not ported.
* **Undefined behaviour in C.** Where the C dereferences NULL, reads out of bounds, divides by zero or loops forever on
  corrupt input (RAR, PPMd, bzip2, `getdate`, a few writers given an entry without a pathname) the port returns an
  ordinary error or a defined value; a panic on untrusted bytes is treated as a bug.
* **Strings.** Error messages and tool arguments are `String`s, so non-UTF-8 bytes in a message or in an API that takes
  `&str` (command lines, passphrases, program commands) are lossy; system calls always receive the exact path bytes.
* **Process state.** The disk reader walks trees with `fchdir` exactly like C: do not run several disk readers in one
  process concurrently. The tar reader's synthetic `dev`/`ino` counters are process-global, as in C.
* **Regular expressions** in the tools are a pure-Rust port of glibc `regcomp`/`regexec` in the C locale (bytes, not
  UTF-8 characters), with resource limits glibc lacks.
* **7zip.** A crypto coder met while reading data (not while reading the header) flags the Rust-owned entry only; through
  `archive-capi` that flag is not visible.

## License

BSD-2-Clause, as libarchive. `LICENSE.libarchive` carries the libarchive copyright notices; `LICENSE.zlib` the zlib terms
for `rs-zlib`.
