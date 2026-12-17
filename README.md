# libarchive-rs

A Rust port of [libarchive](https://github.com/libarchive/libarchive) 3.8.4: a library that reads and writes tar,
pax, cpio, zip, 7-Zip, ar, xar, ISO 9660 and other archives through gzip, bzip2, xz, zstd, lz4 and other filters,
plus the tools `bsdtar`, `bsdcpio`, `bsdcat` and `bsdunzip` and a C ABI.

- **No C.** The compression codecs, digests, charset conversion and XML writer are Rust ports in this repository;
  nothing links libz, libbz2, liblzma, liblz4, libzstd, OpenSSL or iconv. The only outside crate is `libc`.
- **Same behaviour as the C library.** The goal is the same entries, bytes, error codes and error messages, checked
  by running libarchive's own test suites against the port and by comparing both on the same inputs. See [Status](#status).
- **Same API as the C library.** `archive_read_next_header2` is `ArchiveRead::next_header2`,
  `archive_entry_set_size` is `Entry::set_size`, so libarchive's documentation applies.

## Install

```toml
[dependencies]
rs-libarchive = "0.1"
```

The package is `rs-libarchive`; the library inside it is named `archive`, so code says `use archive::...`.

## Quick start

```rust
use archive::entry::{Entry, AE_IFREG};
use archive::write::MemoryOutput;
use archive::{ArchiveRead, ArchiveWrite, Status};

let mut writer = ArchiveWrite::new(); // a .tar.gz in memory
writer.set_format_by_name("pax");
writer.add_filter_by_name("gzip");
let output = MemoryOutput::with_capacity(1 << 20);
writer.open_memory(&output);
let mut entry = Entry::new();
entry.set_pathname("hello.txt");
entry.set_mode(AE_IFREG | 0o644);
entry.set_size(13);
writer.write_header(&mut entry);
writer.write_data(b"Hello, world!");
assert_eq!(writer.close(), Status::Ok);

let mut reader = ArchiveRead::new(); // format and compression are detected
reader.support_filter_all();
reader.support_format_all();
assert_eq!(reader.open_memory(output.to_vec()), Status::Ok);
while reader.next_header2(&mut entry) == Status::Ok {
    let mut data = vec![0u8; entry.size() as usize];
    reader.read_data(&mut data);
    println!("{}: {}", String::from_utf8_lossy(entry.pathname().unwrap()), String::from_utf8_lossy(&data));
}
```

Calls return a `Status` (`Ok`, `Eof`, `Warn`, `Failed`, `Fatal`); after a failure `error_string()` on the reader or
writer has libarchive's message. Damaged input gives an error, not a panic.

## What to use for what

| Task | Start at | Example |
|---|---|---|
| Write an archive into memory and read it back | `ArchiveWrite::open_memory`, `ArchiveRead::open_memory` | `in_memory` |
| Create an archive file, format chosen by file name | `ArchiveWrite::set_format_filter_by_ext`, `open_filename` | `create` |
| List any archive (format and filters detected) | `ArchiveRead::support_format_all`, `support_filter_all`, `next_header2` | `list` |
| Extract files | `ArchiveRead::read_data_block`; on Linux also `ArchiveRead::extract` | `extract` |
| Convert one format to another | `next_header2` + `write_header`, `read_data` + `write_data` | `convert` |
| Options, zip encryption | `set_options`, `set_passphrase`, `add_passphrase` | `tests/api_roundtrip.rs` |

The examples are in `crates/archive/examples`. Each runs with no arguments and also accepts file paths:
```
cargo run --release -p rs-libarchive --example in_memory
cargo run --release -p rs-libarchive --example create -- backup.tar.xz notes.txt photo.jpg
cargo run --release -p rs-libarchive --example list -- backup.tar.xz
cargo doc -p rs-libarchive --no-deps               # API documentation
```

Cargo builds the C comparison library (a dev-dependency) for the examples and tests of `archive`, so they need
the first step under [Tests](#tests). Using the crate as a dependency does not.

## Command-line tools

`bsdtar`, `bsdcpio`, `bsdcat` and `bsdunzip` are ported with the options and output of the originals (Linux only):
```
cargo run --release -p bsdtar -- -czf demo.tar.gz src
cargo run --release -p bsdtar -- -tvf demo.tar.gz
cargo run --release -p bsdtar -- -xf demo.tar.gz -C out
cargo run --release -p bsdtar -- -a -cf demo.zip src
cargo run --release -p bsdunzip -- -l demo.zip
cargo run --release -p bsdcat -- demo.tar.gz
```

## Repository layout

| Crate | What it is |
|---|---|
| `crates/archive` | The library |
| `crates/archive-capi` | C ABI (`cdylib` + `staticlib`) exporting the 453 functions of `archive.h` and `archive_entry.h` |
| `crates/bsdtar`, `bsdcpio`, `bsdcat`, `bsdunzip`, `libarchive-fe` | The four tools and their shared front end |
| `crates/rs-zlib`, `rs-bzip2`, `rs-lzma`, `rs-zstd`, `rs-lz4` | Rust ports of zlib, bzip2, xz, zstd and lz4 |
| `crates/rs-digest`, `rs-charset`, `rs-xml` | Digests and AES, iconv replacement, XML writer |
| `crates/archive-oracle`, `*-oracle`, `*-difftest` | Tests that compare the port with the original C code |
| `crates/xtask` | `fetch-oracle`, `upstream-tests` |

## Tests

The tests of `archive` link the original C libarchive, so its sources are fetched first. The comparison tests were
recorded on aarch64 Ubuntu 24.04 (expat 2.6.1, libxml2 2.9.14, OpenSSL 3.0.13), run as an ordinary user;
[test.Dockerfile](test.Dockerfile) recreates that and has the full command at the top. xz 5.4.5, lz4 1.9.4 and zstd
1.5.5 are built from the fetched, checksummed sources, so the installed versions of those don't matter:

```
cargo xtask fetch-oracle --local                         # libarchive at the pinned commit, codec headers
cargo test --release -p rs-libarchive --test api_roundtrip     # public API round trips; no comparison with C
cargo test --release -p rs-libarchive --doc
cargo test --release -p rs-libarchive                          # everything, including the comparisons with C
```
The whole workspace and libarchive's own C test suites: [docs/oracle.md](docs/oracle.md), [docs/status.md](docs/status.md).

## Status

- Every format, filter and tool of libarchive 3.8.4 that applies to Linux is ported. On aarch64 Linux, all of
  libarchive's own tests that pass against the C library pass against the port; the numbers are in
  [docs/status.md](docs/status.md).
- Linux (aarch64, glibc) is the platform that was verified. Elsewhere the library builds without the disk reader
  and writer (`archive::disk`, `ArchiveRead::extract`): on macOS (Apple silicon) the API round-trip tests and the
  examples pass when built from a crate outside this workspace; for Windows there is only a compile check. The C
  ABI and the tools are Linux only.
- Known differences from the C library are listed in [docs/deviations.md](docs/deviations.md).
- More: [docs/status.md](docs/status.md) (full record), [PORTING.md](PORTING.md) (conventions),
  [docs/api-design.md](docs/api-design.md) (traits for formats and filters).

## License

BSD-2-Clause, as libarchive. `LICENSE.libarchive` carries the libarchive copyright notices; `LICENSE.zlib` the zlib terms
for `rs-zlib`.
The other codec ports follow their originals and carry the upstream text in their crate directory: `rs-bzip2`
(bzip2 licence), `rs-zstd` (BSD-3-Clause), `rs-lz4` (BSD-2-Clause), `rs-lzma` (BSD-2-Clause; liblzma 5.4.5 is in the
public domain, see `COPYING.xz`).
