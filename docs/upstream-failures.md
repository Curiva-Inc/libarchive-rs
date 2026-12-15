# Upstream `libarchive_test` failures, by owning module

Headline metric: `cargo xtask upstream-tests --lib rust --suite libarchive` (the unchanged upstream C runner linked
against `crates/archive-capi`) versus the C oracle baseline of 642 pass / 689 (`docs/oracle.md`).

Measured on `port/capi` merged with `main` (disk, tar, rfilters, wfilters, sevenzip; no zip/rar/iso/mtree/xar yet):

    TOTAL libarchive/rust: 689 tests: 333 pass, 295 fail, 49 skip, 12 timeout

Measured on a scratch integration branch (`port/capi` + every other `port/*` branch that had unmerged work on
2026-12-15: charset, iso, iso-read, rar, xarmtree, zip) with the capi disk/match wiring below:

    TOTAL libarchive/rust: 689 tests: 583 pass, 58 fail, 48 skip, 0 timeout

C baseline: 642 pass, 0 fail, 47 skip. Remaining gap on the integration branch (58 tests):

* 50 tests depend on the locale model (list below): `*_filename_encoding_*`, `read_format_*_filename*`,
  `archive_string_update_utf8_koi8`, `read_format_rar_unicode_CP932`, `read_format_cab_filename`;
* 3 RAR5 (`read_format_rar5_block_by_block`, `read_format_rar5_only_unsupported_exfld`, `read_format_rar5_encrypted`:
  "Encountered out-of-order sparse blocks" from `archive_read_data` on a RAR5 entry);
* `read_format_7zip_encryption_header` (7zip: `archive_entry_is_data_encrypted` not set for header-encrypted archives);
* `archive_write_set_format_by_name_xar` (xar writer not ported);
* `archive_string_update_utf8_utf8` (capi: `struct archive_mstring` layout, below).

The 48 skips are the C ones plus `xar` reader tests (xar reading reported unsupported on this platform).

## What `archive-capi` owns and has done

* all 453 public symbols (`tests/symbols.rs` compares `nm -D` of the cdylib with `symbols.txt`);
* `archive_read_disk_*`, `archive_write_disk_*`, `archive_read_extract2`, `archive_match_*` are wired to
  `archive::disk` / `archive::match_`;
* the ~35 private symbols the upstream runner links (`--features test-internals`, enabled by xtask).

Known capi-side gaps (small):

| Gap | Tests |
| --- | --- |
| ~~`struct archive_mstring` is opaque~~ fixed: C layout shim, `aes_set` / `aes_*.s` mirrored | `archive_string_update_utf8_utf8`, `archive_string_update_utf8_koi8` (now pass) |
| non-UTF-8 file names given to `archive_read_open_filename` are converted lossily | none observed |

## Failures on `main` owned by format / filter / charset workers

Counts are tests that FAIL or TIME OUT in the main-only run (`307` rows; a test is listed once, under the first
matching owner; the split is by test name and first error line, so treat it as a work list, not a proof).

### zip (reader+writer): 111

Owner: `archive::read::format::zip`, `archive::write::format::zip` (+ `7zip` for `read_format_7zip_encryption_header`). Also `read_format_zip_*`, `compat_zip_*`, `write_format_zip*`, `zip_filename_encoding_*`.

`archive_write_set_format_by_name_zip`, `archive_write_set_format_filter_by_ext_jar`, `archive_write_set_format_filter_by_ext_zip`, `archive_write_set_format_filter_by_no_ext_def_zip`, `compat_zip_1`, `compat_zip_2`, `compat_zip_3`, `compat_zip_4`, `compat_zip_5`, `compat_zip_6`, `compat_zip_7`, `compat_zip_8`, `read_format_7zip_encryption_header`, `read_format_zip`, `read_format_zip_7z_deflate`, `read_format_zip_7z_lzma`, `read_format_zip_bz2_hang_on_invalid`, `read_format_zip_bzip2_multi`, `read_format_zip_bzip2_multi_blockread`, `read_format_zip_bzip2_one_file`, `read_format_zip_bzip2_one_file_blockread`, `read_format_zip_comment_stored`, `read_format_zip_encryption_data`, `read_format_zip_encryption_header`, `read_format_zip_encryption_partially`, `read_format_zip_extra_padding`, `read_format_zip_filename_CP866_CP1251`, `read_format_zip_filename_CP866_KOI8R`, `read_format_zip_filename_CP866_UTF8`, `read_format_zip_filename_CP932_CP932`, `read_format_zip_filename_CP932_UTF8`, `read_format_zip_filename_CP932_eucJP`, `read_format_zip_filename_KOI8R_CP1251`, `read_format_zip_filename_KOI8R_CP866`, `read_format_zip_filename_KOI8R_UTF8`, `read_format_zip_filename_KOI8R_UTF8_2`, `read_format_zip_filename_UTF8_CP1251`, `read_format_zip_filename_UTF8_CP866`, `read_format_zip_filename_UTF8_CP932`, `read_format_zip_filename_UTF8_KOI8R`, `read_format_zip_filename_UTF8_UTF8`, `read_format_zip_filename_UTF8_UTF8_ru`, `read_format_zip_filename_UTF8_eucJP`, `read_format_zip_high_compression`, `read_format_zip_high_compression2`, `read_format_zip_jar`, `read_format_zip_lzma_alone_leak`, `read_format_zip_lzma_multi`, `read_format_zip_lzma_multi_blockread`, `read_format_zip_lzma_one_file`, `read_format_zip_lzma_one_file_blockread`, `read_format_zip_lzma_stream_end`, `read_format_zip_lzma_stream_end_blockread`, `read_format_zip_mac_metadata`, `read_format_zip_malformed`, `read_format_zip_msdos`, `read_format_zip_nested`, `read_format_zip_nofiletype`, `read_format_zip_padded1`, `read_format_zip_padded2`, `read_format_zip_padded3`, `read_format_zip_ppmd8_crash_1`, `read_format_zip_ppmd8_crash_2`, `read_format_zip_ppmd_multi`, `read_format_zip_ppmd_multi_blockread`, `read_format_zip_ppmd_one_file`, `read_format_zip_ppmd_one_file_blockread`, `read_format_zip_sfx`, `read_format_zip_traditional_encryption_data`, `read_format_zip_utf8_paths`, `read_format_zip_winzip_aes128`, `read_format_zip_winzip_aes256`, `read_format_zip_winzip_aes256_large`, `read_format_zip_winzip_aes256_stored`, `read_format_zip_with_invalid_traditional_eocd`, `read_format_zip_xz_multi`, `read_format_zip_xz_multi_blockread`, `read_format_zip_zip64a`, `read_format_zip_zip64b`, `read_format_zip_zstd_multi`, `read_format_zip_zstd_multi_blockread`, `read_format_zip_zstd_one_file`, `read_format_zip_zstd_one_file_blockread`, `write_format_zip`, `write_format_zip64`, `write_format_zip64_stream`, `write_format_zip_compression_bzip2`, `write_format_zip_compression_lzmaxz`, `write_format_zip_compression_store`, `write_format_zip_compression_zstd`, `write_format_zip_empty`, `write_format_zip_empty_zip64`, `write_format_zip_file`, `write_format_zip_file_zip64`, `write_format_zip_large`, `write_format_zip_size_unset`, `write_format_zip_stream`, `write_format_zip_traditional_pkware_encryption`, `write_format_zip_windows_path`, `write_format_zip_winzip_aes128_encryption`, `write_format_zip_winzip_aes256_encryption`, `write_format_zip_zip64_oversize`, `write_read_format_zip`, `write_read_format_zip64`, `write_read_format_zip64_improved_streaming`, `write_read_format_zip_improved_streaming`, `zip_filename_encoding_CP932`, `zip_filename_encoding_EUCJP`, `zip_filename_encoding_KOI8R`, `zip_filename_encoding_UTF8`, `zip_filename_encoding_ru_RU_CP1251`

### rar: 88

Owner: `archive::read::format::rar` / `rar5` (`read_format_rar*`, `read_set_format`, `read_set_wrong_format`, `archive_read_multiple_data_objects` use RAR as the second format).

`read_format_rar4_encrypted`, `read_format_rar4_encrypted_filenames`, `read_format_rar4_solid_encrypted_filenames`, `read_format_rar5_arm_filter`, `read_format_rar5_arm_filter_on_window_boundary`, `read_format_rar5_bad_window_size_in_multiarchive_file`, `read_format_rar5_blake2`, `read_format_rar5_block_by_block`, `read_format_rar5_block_size_is_too_small`, `read_format_rar5_compressed`, `read_format_rar5_data_ready_pointer_leak`, `read_format_rar5_decode_number_out_of_bounds_read`, `read_format_rar5_different_solid_window_size`, `read_format_rar5_different_window_size`, `read_format_rar5_different_winsize_on_merge`, `read_format_rar5_distance_overflow`, `read_format_rar5_encrypted`, `read_format_rar5_encrypted_filenames`, `read_format_rar5_extra_field_version`, `read_format_rar5_extract_win32`, `read_format_rar5_fileattr`, `read_format_rar5_hardlink`, `read_format_rar5_invalid_dict_reference`, `read_format_rar5_invalidhash_and_validhtime_exfld`, `read_format_rar5_leftshift1`, `read_format_rar5_leftshift2`, `read_format_rar5_multiarchive_skip_all`, `read_format_rar5_multiarchive_skip_all_but_first`, `read_format_rar5_multiarchive_skip_all_but_second`, `read_format_rar5_multiarchive_solid_extr_all`, `read_format_rar5_multiarchive_solid_skip_all`, `read_format_rar5_multiarchive_solid_skip_all_but_first`, `read_format_rar5_multiarchive_solid_skip_all_but_last`, `read_format_rar5_multiarchive_solid_skip_all_but_scnd`, `read_format_rar5_multiarchive_solid_skip_all_but_third`, `read_format_rar5_multiple_files`, `read_format_rar5_multiple_files_solid`, `read_format_rar5_nonempty_dir_data`, `read_format_rar5_nonempty_dir_stream`, `read_format_rar5_only_crypt_exfld`, `read_format_rar5_only_unsupported_exfld`, `read_format_rar5_owner`, `read_format_rar5_read_data_block_uninitialized_offset`, `read_format_rar5_readtables_overflow`, `read_format_rar5_set_format`, `read_format_rar5_sfx`, `read_format_rar5_solid_encrypted`, `read_format_rar5_solid_encrypted_filenames`, `read_format_rar5_solid_skip_all`, `read_format_rar5_solid_skip_all_but_first`, `read_format_rar5_solid_skip_all_but_last`, `read_format_rar5_solid_skip_all_but_second`, `read_format_rar5_stored`, `read_format_rar5_stored_skip_all`, `read_format_rar5_stored_skip_all_but_first`, `read_format_rar5_stored_skip_all_in_part`, `read_format_rar5_stored_skip_in_part`, `read_format_rar5_symlink`, `read_format_rar5_truncated_huff`, `read_format_rar5_window_buf_and_size_desync`, `read_format_rar_basic`, `read_format_rar_binary`, `read_format_rar_compress_best`, `read_format_rar_compress_normal`, `read_format_rar_encryption_data`, `read_format_rar_encryption_header`, `read_format_rar_encryption_partially`, `read_format_rar_endarc_huge`, `read_format_rar_filter`, `read_format_rar_invalid1`, `read_format_rar_multi_lzss_blocks`, `read_format_rar_multivolume`, `read_format_rar_multivolume_seek_data`, `read_format_rar_multivolume_seek_multiple_files`, `read_format_rar_multivolume_skip`, `read_format_rar_multivolume_stored_file`, `read_format_rar_multivolume_stored_file_skip`, `read_format_rar_multivolume_uncompressed_files`, `read_format_rar_noeof`, `read_format_rar_overflow`, `read_format_rar_ppmd_lzss_conversion`, `read_format_rar_ppmd_use_after_free`, `read_format_rar_ppmd_use_after_free2`, `read_format_rar_set_format`, `read_format_rar_sfx`, `read_format_rar_subblock`, `read_format_rar_unicode_UTF8`, `read_format_rar_windows`

### mtree (reader+writer): 40

Owner: `read::format::mtree`, `write::format::mtree` (+ `archive_write_set_format_by_name_mtree*`, `write_format_mtree*`).

`archive_write_set_format_by_name_mtree`, `archive_write_set_format_by_name_mtree_classic`, `read_format_mtree`, `read_format_mtree_crash747`, `read_format_mtree_filenames_only`, `read_format_mtree_nochange`, `read_format_mtree_nomagic_v1_form`, `read_format_mtree_nomagic_v2_form`, `read_format_mtree_nomagic_v2_netbsd_form`, `read_format_mtree_nonexistent_contents_file`, `read_format_mtree_noprint`, `read_format_mtree_tab`, `write_format_mtree`, `write_format_mtree_absolute_path`, `write_format_mtree_classic`, `write_format_mtree_classic_indent`, `write_format_mtree_digests_md5_digest_set_empty_data`, `write_format_mtree_digests_md5_digest_set_no_data`, `write_format_mtree_digests_md5_digest_set_non_empty_data`, `write_format_mtree_digests_no_digests_set_empty_data`, `write_format_mtree_digests_no_digests_set_no_data`, `write_format_mtree_digests_no_digests_set_non_empty_data`, `write_format_mtree_digests_rmd160_digest_set_empty_data`, `write_format_mtree_digests_rmd160_digest_set_no_data`, `write_format_mtree_digests_rmd160_digest_set_non_empty_data`, `write_format_mtree_digests_sha1_digest_set_empty_data`, `write_format_mtree_digests_sha1_digest_set_no_data`, `write_format_mtree_digests_sha1_digest_set_non_empty_data`, `write_format_mtree_digests_sha256_digest_set_empty_data`, `write_format_mtree_digests_sha256_digest_set_no_data`, `write_format_mtree_digests_sha256_digest_set_non_empty_data`, `write_format_mtree_digests_sha384_digest_set_empty_data`, `write_format_mtree_digests_sha384_digest_set_no_data`, `write_format_mtree_digests_sha384_digest_set_non_empty_data`, `write_format_mtree_digests_sha512_digest_set_empty_data`, `write_format_mtree_digests_sha512_digest_set_no_data`, `write_format_mtree_digests_sha512_digest_set_non_empty_data`, `write_format_mtree_no_leading_dotslash`, `write_format_mtree_no_separator`, `write_format_mtree_quoted_filename`

### charset: locale model (see below): 34

Owner: `archive::string` locale model (`Locale::{Utf8,C}` only) and `sconv`; writers pass once the locale charset is honoured.

`gnutar_filename_encoding_CP1251_UTF8`, `gnutar_filename_encoding_CP932_UTF8`, `gnutar_filename_encoding_EUCJP_CP932`, `gnutar_filename_encoding_EUCJP_UTF8`, `gnutar_filename_encoding_KOI8R_CP866`, `gnutar_filename_encoding_KOI8R_UTF8`, `pax_filename_encoding_CP1251`, `pax_filename_encoding_CP932`, `pax_filename_encoding_EUCJP`, `pax_filename_encoding_KOI8R`, `read_format_cpio_filename_CP866_CP1251`, `read_format_cpio_filename_CP866_KOI8R`, `read_format_cpio_filename_KOI8R_CP1251`, `read_format_cpio_filename_KOI8R_CP866`, `read_format_cpio_filename_UTF8_CP1251`, `read_format_cpio_filename_UTF8_CP866`, `read_format_cpio_filename_UTF8_CP932`, `read_format_cpio_filename_UTF8_KOI8R`, `read_format_cpio_filename_UTF8_eucJP`, `read_format_cpio_filename_eucJP_CP932`, `read_format_gtar_filename_CP866_CP1251`, `read_format_gtar_filename_CP866_KOI8R`, `read_format_gtar_filename_KOI8R_CP1251`, `read_format_gtar_filename_KOI8R_CP866`, `read_format_gtar_filename_eucJP_CP932`, `read_format_lha_filename`, `read_format_tar_filename`, `read_format_ustar_filename`, `ustar_filename_encoding_CP1251_UTF8`, `ustar_filename_encoding_CP932_UTF8`, `ustar_filename_encoding_EUCJP_CP932`, `ustar_filename_encoding_EUCJP_UTF8`, `ustar_filename_encoding_KOI8R_CP866`, `ustar_filename_encoding_KOI8R_UTF8`

### iso9660 (reader+writer): 21

Owner: `read::format::iso9660`, `write::format::iso9660`, plus the `iso9660:*` option handling.

`archive_write_set_format_by_name_cd9660`, `archive_write_set_format_by_name_iso`, `archive_write_set_format_by_name_iso9660`, `archive_write_set_format_filter_by_ext_iso`, `read_format_iso_Z`, `read_format_iso_multi_extent`, `read_format_iso_xorriso`, `read_format_isojoliet_bz2`, `read_format_isojoliet_long`, `read_format_isojoliet_rr`, `read_format_isojoliet_versioned`, `read_format_isorr_bz2`, `read_format_isorr_ce`, `read_format_isorr_new_bz2`, `read_format_isorr_rr_moved`, `read_format_isozisofs_bz2`, `write_format_iso9660`, `write_format_iso9660_boot`, `write_format_iso9660_empty`, `write_format_iso9660_filename`, `write_format_iso9660_zisofs`

### iso9660 options: 6

Owner: `archive_{read,write}_set_{format_,}option(s)` expect "iso9660" to be a known module name (iso9660 reader/writer options).

`archive_read_set_format_option`, `archive_read_set_option`, `archive_read_set_options`, `archive_write_set_format_option`, `archive_write_set_option`, `archive_write_set_options`

### other: 3

Owner: see the names below; all three need the RAR reader.

`archive_read_multiple_data_objects`, `read_set_format`, `read_set_wrong_format`

### archive-capi internals (mstring layout): 2

Owner: `archive-capi` (above).

`archive_string_update_utf8_koi8`, `archive_string_update_utf8_utf8`

### xar writer: 1

Owner: `write::format::xar`.

`archive_write_set_format_by_name_xar`

### cab: 1

Owner: `read::format::cab` file-name conversion (locale model).

`read_format_cab_filename`

## Locale model (cross-cutting, owner: string/sconv) -- DONE (`port/locale`)

About 50 tests (`*_filename_encoding_*`, `read_format_{cpio,gtar,zip,tar,ustar,lha,cab}_filename*`,
`read_format_rar_unicode_CP932`, `archive_string_update_utf8_*`) `setlocale()` to `ru_RU.KOI8-R`, `ru_RU.CP1251`,
`ru_RU.CP866`, `ja_JP.eucJP`, `ja_JP.SJIS` (compiled by xtask into `out-upstream/locales`) and expect conversions between
the archive charset and that locale charset. `archive::string::Locale` is now `Utf8 | C | Charset(codeset)`:
`archive-capi` reads `nl_langinfo(CODESET)` at every entry point (`handle::sync_locale`) and maps it with
`string::locale_from_codeset`; `locale_charset()` (the C `default_iconv_charset("")`), the `mbrtowc`/`wcrtomb` helpers
(MBS<->WCS) and the converters' locale side use the codeset (`rs_charset::mb::MbLocale`, checked against glibc by
`crates/archive/tests/locale_oracle.rs`). `struct archive_mstring` in `archive-capi` now has the C layout
(`aes_mbs`, `aes_utf8`, `aes_wcs`, `aes_set` mirrored after every call).

Measured with `cargo xtask upstream-tests --lib rust --suite libarchive` (C oracle: 642 pass / 47 skip):

    main before:                 689 tests: 495 pass, 145 fail, 49 skip
    port/locale on main:         689 tests: 546 pass,  93 fail, 50 skip   (52 fixed, 0 new failures)
    port/locale + port/rar:      689 tests: 635 pass,   5 fail, 49 skip   (scratch merge)

Every locale-dependent failure below now passes (`test_read_format_ustar_filename` reports the same SKIP as C:
"Russian_Russia locale not available"). The 93 failures left on `main` are RAR (not merged), the xar writer and
`read_format_7zip_encryption_header`.

### Locale-dependent failures that were on the integration branch (50, all fixed)

`gnutar_filename_encoding_CP1251_UTF8`, `gnutar_filename_encoding_CP932_UTF8`, `gnutar_filename_encoding_EUCJP_CP932`, `gnutar_filename_encoding_EUCJP_UTF8`, `gnutar_filename_encoding_KOI8R_CP866`, `gnutar_filename_encoding_KOI8R_UTF8`, `pax_filename_encoding_CP1251`, `pax_filename_encoding_CP932`, `pax_filename_encoding_EUCJP`, `pax_filename_encoding_KOI8R`, `read_format_cab_filename`, `read_format_cpio_filename_CP866_CP1251`, `read_format_cpio_filename_CP866_KOI8R`, `read_format_cpio_filename_KOI8R_CP1251`, `read_format_cpio_filename_KOI8R_CP866`, `read_format_cpio_filename_UTF8_CP1251`, `read_format_cpio_filename_UTF8_CP866`, `read_format_cpio_filename_UTF8_CP932`, `read_format_cpio_filename_UTF8_KOI8R`, `read_format_cpio_filename_UTF8_eucJP`, `read_format_cpio_filename_eucJP_CP932`, `read_format_gtar_filename_CP866_CP1251`, `read_format_gtar_filename_CP866_KOI8R`, `read_format_gtar_filename_KOI8R_CP1251`, `read_format_gtar_filename_KOI8R_CP866`, `read_format_gtar_filename_eucJP_CP932`, `read_format_lha_filename`, `read_format_tar_filename`, `read_format_ustar_filename`, `read_format_zip_filename_CP866_CP1251`, `read_format_zip_filename_CP866_KOI8R`, `read_format_zip_filename_CP932_CP932`, `read_format_zip_filename_CP932_eucJP`, `read_format_zip_filename_KOI8R_CP1251`, `read_format_zip_filename_KOI8R_CP866`, `read_format_zip_filename_UTF8_CP1251`, `read_format_zip_filename_UTF8_CP866`, `read_format_zip_filename_UTF8_CP932`, `read_format_zip_filename_UTF8_KOI8R`, `read_format_zip_filename_UTF8_eucJP`, `ustar_filename_encoding_CP1251_UTF8`, `ustar_filename_encoding_CP932_UTF8`, `ustar_filename_encoding_EUCJP_CP932`, `ustar_filename_encoding_EUCJP_UTF8`, `ustar_filename_encoding_KOI8R_CP866`, `ustar_filename_encoding_KOI8R_UTF8`, `zip_filename_encoding_CP932`, `zip_filename_encoding_EUCJP`, `zip_filename_encoding_KOI8R`, `zip_filename_encoding_ru_RU_CP1251`

## Final state (`port/fixlast`)

    cargo xtask upstream-tests --lib rust --suite libarchive:  689 tests: 645 pass, 0 fail, 44 skip, 0 timeout
    (C oracle: 642 pass / 47 skip; tar 68/76, cpio 43/49, cat 18/18, unzip 23/23, all 0 fail)

The last five failures were: `archive_read_data` not carrying the running offset into the format's offset
out-parameter (RAR5 `block_by_block`, `only_unsupported_exfld`, `encrypted`: "out-of-order sparse blocks"); the 7zip
crypto-coder path not flagging the entry (`read_format_7zip_encryption_header`); and the xar writer cloning the
entry (which reverses the xattr list, as `archive_entry_clone` does) a second and third time, so `<ea>` names no
longer matched their heaps (`test_write_format_xar`; it is a skip in the C baseline only because the oracle build has no xar writer).
