# Upstream test results and what the port does not run

Headline metric: `cargo xtask upstream-tests --lib rust` (the unchanged upstream C runners, linked against
`crates/archive-capi` and, for the tool suites, running the Rust `bsdtar`/`bsdcpio`/`bsdcat`/`bsdunzip`) against the C
oracle baseline of `docs/oracle.md`.

| suite | C oracle (pass / fail / skip) | Rust port (pass / fail / skip) |
|---|---|---|
| libarchive | 642 / 0 / 47 | 645 / 0 / 44 |
| tar | 68 / 0 / 8 | 68 / 0 / 8 |
| cpio | 43 / 0 / 6 | 43 / 0 / 6 |
| cat | 18 / 0 / 0 | 18 / 0 / 0 |
| unzip | 23 / 0 / 0 | 23 / 0 / 0 |

The port passes three more libarchive tests than the C oracle build because the oracle has no xar writer or libxml2
(`write_format_xar`, `write_format_xar_empty`, `archive_write_set_format_by_name_xar` are skips in the baseline and
passes here). The 44 libarchive skips are the C ones minus those three (lrzip/grzip/lzop programs not installed,
Windows-only and macOS-only tests, platform ACLs, FreeBSD-only, liblzma without RISC-V): see `docs/oracle.md` for the
list with reasons. No test is failing, timing out, or excluded from the run.

## Notes that matter when reading a failure

* `archive-capi` owns the C-ABI shims the upstream runner needs: the ~35 private symbols
  (`--features archive-capi/test-internals`, enabled by xtask), the C layout of `struct archive_mstring`, and the
  per-call re-read of `nl_langinfo(CODESET)` so `setlocale()` in a C test takes effect.
* About 50 libarchive tests `setlocale()` into `ru_RU.KOI8-R`, `ru_RU.CP1251`, `ru_RU.CP866`, `ja_JP.eucJP` and
  `ja_JP.SJIS`; xtask compiles those locales unprivileged into `out-upstream/locales`. The port models the process
  locale as `archive::string::Locale::{Utf8, C, Charset(codeset)}` (`docs/deviations.md`, "Strings and charsets").
* The 7zip data-phase encryption flag and a few other C-ABI-only observations are listed in `docs/deviations.md`.
