//! Raw `extern "C"` bindings for `archive.h` and `archive_entry.h` of the pinned C libarchive (3.8.4).
//!
//! GENERATED once from the preprocessed headers (see docs/oracle.md); do not edit by hand.
#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    dead_code,
    clippy::missing_safety_doc,
    clippy::too_many_arguments
)]

pub use core::ffi::{
    c_char, c_int, c_long, c_longlong, c_short, c_uchar, c_uint, c_ulong, c_ulonglong, c_ushort,
    c_void,
};
pub use libc::{dev_t, gid_t, ino_t, mode_t, stat, time_t, uid_t, wchar_t, FILE};

#[repr(C)]
pub struct archive {
    _p: [u8; 0],
}
#[repr(C)]
pub struct archive_entry {
    _p: [u8; 0],
}
#[repr(C)]
pub struct archive_acl {
    _p: [u8; 0],
}
#[repr(C)]
pub struct archive_entry_linkresolver {
    _p: [u8; 0],
}
#[repr(C)]
pub struct archive_match {
    _p: [u8; 0],
}

pub type archive_read_callback =
    unsafe extern "C" fn(*mut archive, *mut c_void, *mut *const c_void) -> isize;
pub type archive_skip_callback = unsafe extern "C" fn(*mut archive, *mut c_void, i64) -> i64;
pub type archive_seek_callback = unsafe extern "C" fn(*mut archive, *mut c_void, i64, c_int) -> i64;
pub type archive_write_callback =
    unsafe extern "C" fn(*mut archive, *mut c_void, *const c_void, usize) -> isize;
pub type archive_open_callback = unsafe extern "C" fn(*mut archive, *mut c_void) -> c_int;
pub type archive_close_callback = unsafe extern "C" fn(*mut archive, *mut c_void) -> c_int;
pub type archive_free_callback = unsafe extern "C" fn(*mut archive, *mut c_void) -> c_int;
pub type archive_switch_callback =
    unsafe extern "C" fn(*mut archive, *mut c_void, *mut c_void) -> c_int;
pub type archive_passphrase_callback =
    unsafe extern "C" fn(*mut archive, *mut c_void) -> *const c_char;

pub const AE_IFBLK: i32 = 24576;
pub const AE_IFCHR: i32 = 8192;
pub const AE_IFDIR: i32 = 16384;
pub const AE_IFIFO: i32 = 4096;
pub const AE_IFLNK: i32 = 40960;
pub const AE_IFMT: i32 = 61440;
pub const AE_IFREG: i32 = 32768;
pub const AE_IFSOCK: i32 = 49152;
pub const AE_SYMLINK_TYPE_DIRECTORY: i32 = 2;
pub const AE_SYMLINK_TYPE_FILE: i32 = 1;
pub const AE_SYMLINK_TYPE_UNDEFINED: i32 = 0;
pub const ARCHIVE_COMPRESSION_BZIP2: i32 = 2;
pub const ARCHIVE_COMPRESSION_COMPRESS: i32 = 3;
pub const ARCHIVE_COMPRESSION_GZIP: i32 = 1;
pub const ARCHIVE_COMPRESSION_LRZIP: i32 = 10;
pub const ARCHIVE_COMPRESSION_LZIP: i32 = 9;
pub const ARCHIVE_COMPRESSION_LZMA: i32 = 5;
pub const ARCHIVE_COMPRESSION_NONE: i32 = 0;
pub const ARCHIVE_COMPRESSION_PROGRAM: i32 = 4;
pub const ARCHIVE_COMPRESSION_RPM: i32 = 8;
pub const ARCHIVE_COMPRESSION_UU: i32 = 7;
pub const ARCHIVE_COMPRESSION_XZ: i32 = 6;
pub const ARCHIVE_ENTRY_ACL_ADD_FILE: i32 = 16;
pub const ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY: i32 = 32;
pub const ARCHIVE_ENTRY_ACL_APPEND_DATA: i32 = 32;
pub const ARCHIVE_ENTRY_ACL_DELETE: i32 = 2048;
pub const ARCHIVE_ENTRY_ACL_DELETE_CHILD: i32 = 256;
pub const ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT: i32 = 67108864;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS: i32 = 1073741824;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT: i32 = 33554432;
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERITED: i32 = 16777216;
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY: i32 = 268435456;
pub const ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT: i32 = 134217728;
pub const ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS: i32 = 536870912;
pub const ARCHIVE_ENTRY_ACL_EVERYONE: i32 = 10107;
pub const ARCHIVE_ENTRY_ACL_EXECUTE: i32 = 1;
pub const ARCHIVE_ENTRY_ACL_GROUP: i32 = 10003;
pub const ARCHIVE_ENTRY_ACL_GROUP_OBJ: i32 = 10004;
pub const ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4: i32 = 2130706432;
pub const ARCHIVE_ENTRY_ACL_LIST_DIRECTORY: i32 = 8;
pub const ARCHIVE_ENTRY_ACL_MASK: i32 = 10005;
pub const ARCHIVE_ENTRY_ACL_OTHER: i32 = 10006;
pub const ARCHIVE_ENTRY_ACL_PERMS_NFS4: i32 = 65529;
pub const ARCHIVE_ENTRY_ACL_PERMS_POSIX1E: i32 = 7;
pub const ARCHIVE_ENTRY_ACL_READ: i32 = 4;
pub const ARCHIVE_ENTRY_ACL_READ_ACL: i32 = 4096;
pub const ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES: i32 = 512;
pub const ARCHIVE_ENTRY_ACL_READ_DATA: i32 = 8;
pub const ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS: i32 = 64;
pub const ARCHIVE_ENTRY_ACL_STYLE_COMPACT: i32 = 16;
pub const ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID: i32 = 1;
pub const ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT: i32 = 2;
pub const ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA: i32 = 8;
pub const ARCHIVE_ENTRY_ACL_STYLE_SOLARIS: i32 = 4;
pub const ARCHIVE_ENTRY_ACL_SYNCHRONIZE: i32 = 32768;
pub const ARCHIVE_ENTRY_ACL_TYPE_ACCESS: i32 = 256;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALARM: i32 = 8192;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALLOW: i32 = 1024;
pub const ARCHIVE_ENTRY_ACL_TYPE_AUDIT: i32 = 4096;
pub const ARCHIVE_ENTRY_ACL_TYPE_DEFAULT: i32 = 512;
pub const ARCHIVE_ENTRY_ACL_TYPE_DENY: i32 = 2048;
pub const ARCHIVE_ENTRY_ACL_TYPE_NFS4: i32 = 15360;
pub const ARCHIVE_ENTRY_ACL_TYPE_POSIX1E: i32 = 768;
pub const ARCHIVE_ENTRY_ACL_USER: i32 = 10001;
pub const ARCHIVE_ENTRY_ACL_USER_OBJ: i32 = 10002;
pub const ARCHIVE_ENTRY_ACL_WRITE: i32 = 2;
pub const ARCHIVE_ENTRY_ACL_WRITE_ACL: i32 = 8192;
pub const ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES: i32 = 1024;
pub const ARCHIVE_ENTRY_ACL_WRITE_DATA: i32 = 16;
pub const ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS: i32 = 128;
pub const ARCHIVE_ENTRY_ACL_WRITE_OWNER: i32 = 16384;
pub const ARCHIVE_ENTRY_DIGEST_MD5: i32 = 1;
pub const ARCHIVE_ENTRY_DIGEST_RMD160: i32 = 2;
pub const ARCHIVE_ENTRY_DIGEST_SHA1: i32 = 3;
pub const ARCHIVE_ENTRY_DIGEST_SHA256: i32 = 4;
pub const ARCHIVE_ENTRY_DIGEST_SHA384: i32 = 5;
pub const ARCHIVE_ENTRY_DIGEST_SHA512: i32 = 6;
pub const ARCHIVE_EOF: i32 = 1;
pub const ARCHIVE_EXTRACT_ACL: i32 = 32;
pub const ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS: i32 = 131072;
pub const ARCHIVE_EXTRACT_FFLAGS: i32 = 64;
pub const ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED: i32 = 32768;
pub const ARCHIVE_EXTRACT_MAC_METADATA: i32 = 8192;
pub const ARCHIVE_EXTRACT_NO_AUTODIR: i32 = 1024;
pub const ARCHIVE_EXTRACT_NO_HFS_COMPRESSION: i32 = 16384;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE: i32 = 8;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER: i32 = 2048;
pub const ARCHIVE_EXTRACT_OWNER: i32 = 1;
pub const ARCHIVE_EXTRACT_PERM: i32 = 2;
pub const ARCHIVE_EXTRACT_SAFE_WRITES: i32 = 262144;
pub const ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS: i32 = 65536;
pub const ARCHIVE_EXTRACT_SECURE_NODOTDOT: i32 = 512;
pub const ARCHIVE_EXTRACT_SECURE_SYMLINKS: i32 = 256;
pub const ARCHIVE_EXTRACT_SPARSE: i32 = 4096;
pub const ARCHIVE_EXTRACT_TIME: i32 = 4;
pub const ARCHIVE_EXTRACT_UNLINK: i32 = 16;
pub const ARCHIVE_EXTRACT_XATTR: i32 = 128;
pub const ARCHIVE_FAILED: i32 = -25;
pub const ARCHIVE_FATAL: i32 = -30;
pub const ARCHIVE_FILTER_BZIP2: i32 = 2;
pub const ARCHIVE_FILTER_COMPRESS: i32 = 3;
pub const ARCHIVE_FILTER_GRZIP: i32 = 12;
pub const ARCHIVE_FILTER_GZIP: i32 = 1;
pub const ARCHIVE_FILTER_LRZIP: i32 = 10;
pub const ARCHIVE_FILTER_LZ4: i32 = 13;
pub const ARCHIVE_FILTER_LZIP: i32 = 9;
pub const ARCHIVE_FILTER_LZMA: i32 = 5;
pub const ARCHIVE_FILTER_LZOP: i32 = 11;
pub const ARCHIVE_FILTER_NONE: i32 = 0;
pub const ARCHIVE_FILTER_PROGRAM: i32 = 4;
pub const ARCHIVE_FILTER_RPM: i32 = 8;
pub const ARCHIVE_FILTER_UU: i32 = 7;
pub const ARCHIVE_FILTER_XZ: i32 = 6;
pub const ARCHIVE_FILTER_ZSTD: i32 = 14;
pub const ARCHIVE_FORMAT_7ZIP: i32 = 917504;
pub const ARCHIVE_FORMAT_AR: i32 = 458752;
pub const ARCHIVE_FORMAT_AR_BSD: i32 = 458754;
pub const ARCHIVE_FORMAT_AR_GNU: i32 = 458753;
pub const ARCHIVE_FORMAT_BASE_MASK: i32 = 16711680;
pub const ARCHIVE_FORMAT_CAB: i32 = 786432;
pub const ARCHIVE_FORMAT_CPIO: i32 = 65536;
pub const ARCHIVE_FORMAT_CPIO_AFIO_LARGE: i32 = 65542;
pub const ARCHIVE_FORMAT_CPIO_BIN_BE: i32 = 65539;
pub const ARCHIVE_FORMAT_CPIO_BIN_LE: i32 = 65538;
pub const ARCHIVE_FORMAT_CPIO_POSIX: i32 = 65537;
pub const ARCHIVE_FORMAT_CPIO_PWB: i32 = 65543;
pub const ARCHIVE_FORMAT_CPIO_SVR4_CRC: i32 = 65541;
pub const ARCHIVE_FORMAT_CPIO_SVR4_NOCRC: i32 = 65540;
pub const ARCHIVE_FORMAT_EMPTY: i32 = 393216;
pub const ARCHIVE_FORMAT_ISO9660: i32 = 262144;
pub const ARCHIVE_FORMAT_ISO9660_ROCKRIDGE: i32 = 262145;
pub const ARCHIVE_FORMAT_LHA: i32 = 720896;
pub const ARCHIVE_FORMAT_MTREE: i32 = 524288;
pub const ARCHIVE_FORMAT_RAR: i32 = 851968;
pub const ARCHIVE_FORMAT_RAR_V5: i32 = 1048576;
pub const ARCHIVE_FORMAT_RAW: i32 = 589824;
pub const ARCHIVE_FORMAT_SHAR: i32 = 131072;
pub const ARCHIVE_FORMAT_SHAR_BASE: i32 = 131073;
pub const ARCHIVE_FORMAT_SHAR_DUMP: i32 = 131074;
pub const ARCHIVE_FORMAT_TAR: i32 = 196608;
pub const ARCHIVE_FORMAT_TAR_GNUTAR: i32 = 196612;
pub const ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE: i32 = 196610;
pub const ARCHIVE_FORMAT_TAR_PAX_RESTRICTED: i32 = 196611;
pub const ARCHIVE_FORMAT_TAR_USTAR: i32 = 196609;
pub const ARCHIVE_FORMAT_WARC: i32 = 983040;
pub const ARCHIVE_FORMAT_XAR: i32 = 655360;
pub const ARCHIVE_FORMAT_ZIP: i32 = 327680;
pub const ARCHIVE_MATCH_CTIME: i32 = 512;
pub const ARCHIVE_MATCH_EQUAL: i32 = 16;
pub const ARCHIVE_MATCH_MTIME: i32 = 256;
pub const ARCHIVE_MATCH_NEWER: i32 = 1;
pub const ARCHIVE_MATCH_OLDER: i32 = 2;
pub const ARCHIVE_OK: i32 = 0;
pub const ARCHIVE_READDISK_HONOR_NODUMP: i32 = 2;
pub const ARCHIVE_READDISK_MAC_COPYFILE: i32 = 4;
pub const ARCHIVE_READDISK_NO_ACL: i32 = 32;
pub const ARCHIVE_READDISK_NO_FFLAGS: i32 = 64;
pub const ARCHIVE_READDISK_NO_SPARSE: i32 = 128;
pub const ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS: i32 = 8;
pub const ARCHIVE_READDISK_NO_XATTR: i32 = 16;
pub const ARCHIVE_READDISK_RESTORE_ATIME: i32 = 1;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA: i32 = 1;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA: i32 = 2;
pub const ARCHIVE_READ_FORMAT_CAPS_NONE: i32 = 0;
pub const ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW: i32 = -1;
pub const ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED: i32 = -2;
pub const ARCHIVE_RETRY: i32 = -10;
pub const ARCHIVE_VERSION_NUMBER: i32 = 3008004;
pub const ARCHIVE_WARN: i32 = -20;

extern "C" {
    pub fn archive_version_number() -> c_int;
    pub fn archive_version_string() -> *const c_char;
    pub fn archive_version_details() -> *const c_char;
    pub fn archive_zlib_version() -> *const c_char;
    pub fn archive_liblzma_version() -> *const c_char;
    pub fn archive_bzlib_version() -> *const c_char;
    pub fn archive_liblz4_version() -> *const c_char;
    pub fn archive_libzstd_version() -> *const c_char;
    pub fn archive_liblzo2_version() -> *const c_char;
    pub fn archive_libexpat_version() -> *const c_char;
    pub fn archive_libbsdxml_version() -> *const c_char;
    pub fn archive_libxml2_version() -> *const c_char;
    pub fn archive_mbedtls_version() -> *const c_char;
    pub fn archive_nettle_version() -> *const c_char;
    pub fn archive_openssl_version() -> *const c_char;
    pub fn archive_libmd_version() -> *const c_char;
    pub fn archive_commoncrypto_version() -> *const c_char;
    pub fn archive_cng_version() -> *const c_char;
    pub fn archive_wincrypt_version() -> *const c_char;
    pub fn archive_librichacl_version() -> *const c_char;
    pub fn archive_libacl_version() -> *const c_char;
    pub fn archive_libattr_version() -> *const c_char;
    pub fn archive_libiconv_version() -> *const c_char;
    pub fn archive_libpcre_version() -> *const c_char;
    pub fn archive_libpcre2_version() -> *const c_char;
    pub fn archive_read_new() -> *mut archive;
    pub fn archive_read_support_compression_all(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_bzip2(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_compress(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_gzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_lzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_lzma(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_none(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_program(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_support_compression_program_signature(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_void,
        a3: usize,
    ) -> c_int;
    pub fn archive_read_support_compression_rpm(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_uu(a0: *mut archive) -> c_int;
    pub fn archive_read_support_compression_xz(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_all(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_by_code(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_support_filter_bzip2(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_compress(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_gzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_grzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_lrzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_lz4(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_lzip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_lzma(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_lzop(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_none(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_program(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_support_filter_program_signature(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_void,
        a3: usize,
    ) -> c_int;
    pub fn archive_read_support_filter_rpm(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_uu(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_xz(a0: *mut archive) -> c_int;
    pub fn archive_read_support_filter_zstd(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_7zip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_all(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_ar(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_by_code(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_support_format_cab(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_cpio(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_empty(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_gnutar(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_iso9660(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_lha(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_mtree(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_rar(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_rar5(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_raw(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_tar(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_warc(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_xar(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_zip(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_zip_streamable(a0: *mut archive) -> c_int;
    pub fn archive_read_support_format_zip_seekable(a0: *mut archive) -> c_int;
    pub fn archive_read_set_format(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_append_filter(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_append_filter_program(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_append_filter_program_signature(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_void,
        a3: usize,
    ) -> c_int;
    pub fn archive_read_set_callback_data(a0: *mut archive, a1: *mut c_void) -> c_int;
    pub fn archive_read_set_callback_data2(a0: *mut archive, a1: *mut c_void, a2: c_uint) -> c_int;
    pub fn archive_read_add_callback_data(a0: *mut archive, a1: *mut c_void, a2: c_uint) -> c_int;
    pub fn archive_read_append_callback_data(a0: *mut archive, a1: *mut c_void) -> c_int;
    pub fn archive_read_prepend_callback_data(a0: *mut archive, a1: *mut c_void) -> c_int;
    pub fn archive_read_open1(a0: *mut archive) -> c_int;
    pub fn archive_read_open(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<archive_open_callback>,
        a3: Option<archive_read_callback>,
        a4: Option<archive_close_callback>,
    ) -> c_int;
    pub fn archive_read_open2(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<archive_open_callback>,
        a3: Option<archive_read_callback>,
        a4: Option<archive_skip_callback>,
        a5: Option<archive_close_callback>,
    ) -> c_int;
    pub fn archive_read_open_filename(a0: *mut archive, a1: *const c_char, a2: usize) -> c_int;
    pub fn archive_read_open_filenames(
        a0: *mut archive,
        a1: *mut *const c_char,
        a2: usize,
    ) -> c_int;
    pub fn archive_read_open_filename_w(a0: *mut archive, a1: *const wchar_t, a2: usize) -> c_int;
    pub fn archive_read_open_file(a0: *mut archive, a1: *const c_char, a2: usize) -> c_int;
    pub fn archive_read_open_memory(a0: *mut archive, a1: *const c_void, a2: usize) -> c_int;
    pub fn archive_read_open_memory2(
        a0: *mut archive,
        a1: *const c_void,
        a2: usize,
        a3: usize,
    ) -> c_int;
    pub fn archive_read_open_fd(a0: *mut archive, a1: c_int, a2: usize) -> c_int;
    pub fn archive_read_open_FILE(a0: *mut archive, a1: *mut FILE) -> c_int;
    pub fn archive_read_next_header(a0: *mut archive, a1: *mut *mut archive_entry) -> c_int;
    pub fn archive_read_next_header2(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_read_header_position(a0: *mut archive) -> i64;
    pub fn archive_read_has_encrypted_entries(a0: *mut archive) -> c_int;
    pub fn archive_read_format_capabilities(a0: *mut archive) -> c_int;
    pub fn archive_read_data(a0: *mut archive, a1: *mut c_void, a2: usize) -> isize;
    pub fn archive_seek_data(a0: *mut archive, a1: i64, a2: c_int) -> i64;
    pub fn archive_read_data_block(
        a0: *mut archive,
        a1: *mut *const c_void,
        a2: *mut usize,
        a3: *mut i64,
    ) -> c_int;
    pub fn archive_read_data_skip(a0: *mut archive) -> c_int;
    pub fn archive_read_data_into_fd(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_set_format_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_read_set_filter_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_read_set_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_read_set_options(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_add_passphrase(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_extract(a0: *mut archive, a1: *mut archive_entry, a2: c_int) -> c_int;
    pub fn archive_read_extract2(
        a0: *mut archive,
        a1: *mut archive_entry,
        a2: *mut archive,
    ) -> c_int;
    pub fn archive_read_extract_set_skip_file(a0: *mut archive, a1: i64, a2: i64);
    pub fn archive_read_close(a0: *mut archive) -> c_int;
    pub fn archive_read_free(a0: *mut archive) -> c_int;
    pub fn archive_read_finish(a0: *mut archive) -> c_int;
    pub fn archive_write_new() -> *mut archive;
    pub fn archive_write_set_bytes_per_block(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_get_bytes_per_block(a0: *mut archive) -> c_int;
    pub fn archive_write_set_bytes_in_last_block(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_get_bytes_in_last_block(a0: *mut archive) -> c_int;
    pub fn archive_write_set_skip_file(a0: *mut archive, a1: i64, a2: i64) -> c_int;
    pub fn archive_write_set_compression_bzip2(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_compress(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_gzip(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_lzip(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_lzma(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_none(a0: *mut archive) -> c_int;
    pub fn archive_write_set_compression_program(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_set_compression_xz(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_add_filter_by_name(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_add_filter_b64encode(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_bzip2(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_compress(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_grzip(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_gzip(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_lrzip(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_lz4(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_lzip(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_lzma(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_lzop(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_none(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_program(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_add_filter_uuencode(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_xz(a0: *mut archive) -> c_int;
    pub fn archive_write_add_filter_zstd(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_set_format_by_name(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_set_format_7zip(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_ar_bsd(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_ar_svr4(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_cpio(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_cpio_bin(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_cpio_newc(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_cpio_odc(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_cpio_pwb(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_gnutar(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_iso9660(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_mtree(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_mtree_classic(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_pax(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_pax_restricted(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_raw(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_shar(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_shar_dump(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_ustar(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_v7tar(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_warc(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_xar(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_zip(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_filter_by_ext(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_set_format_filter_by_ext_def(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
    ) -> c_int;
    pub fn archive_write_zip_set_compression_deflate(a0: *mut archive) -> c_int;
    pub fn archive_write_zip_set_compression_store(a0: *mut archive) -> c_int;
    pub fn archive_write_zip_set_compression_lzma(a0: *mut archive) -> c_int;
    pub fn archive_write_zip_set_compression_xz(a0: *mut archive) -> c_int;
    pub fn archive_write_zip_set_compression_bzip2(a0: *mut archive) -> c_int;
    pub fn archive_write_zip_set_compression_zstd(a0: *mut archive) -> c_int;
    pub fn archive_write_open(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<archive_open_callback>,
        a3: Option<archive_write_callback>,
        a4: Option<archive_close_callback>,
    ) -> c_int;
    pub fn archive_write_open2(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<archive_open_callback>,
        a3: Option<archive_write_callback>,
        a4: Option<archive_close_callback>,
        a5: Option<archive_free_callback>,
    ) -> c_int;
    pub fn archive_write_open_fd(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_open_filename(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_open_filename_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_write_open_file(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_open_FILE(a0: *mut archive, a1: *mut FILE) -> c_int;
    pub fn archive_write_open_memory(
        a0: *mut archive,
        a1: *mut c_void,
        a2: usize,
        a3: *mut usize,
    ) -> c_int;
    pub fn archive_write_header(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_write_data(a0: *mut archive, a1: *const c_void, a2: usize) -> isize;
    pub fn archive_write_data_block(
        a0: *mut archive,
        a1: *const c_void,
        a2: usize,
        a3: i64,
    ) -> isize;
    pub fn archive_write_finish_entry(a0: *mut archive) -> c_int;
    pub fn archive_write_close(a0: *mut archive) -> c_int;
    pub fn archive_write_fail(a0: *mut archive) -> c_int;
    pub fn archive_write_free(a0: *mut archive) -> c_int;
    pub fn archive_write_finish(a0: *mut archive) -> c_int;
    pub fn archive_write_set_format_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_write_set_filter_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_write_set_option(
        a0: *mut archive,
        a1: *const c_char,
        a2: *const c_char,
        a3: *const c_char,
    ) -> c_int;
    pub fn archive_write_set_options(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_set_passphrase(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_write_disk_new() -> *mut archive;
    pub fn archive_write_disk_set_skip_file(a0: *mut archive, a1: i64, a2: i64) -> c_int;
    pub fn archive_write_disk_set_options(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_write_disk_set_standard_lookup(a0: *mut archive) -> c_int;
    pub fn archive_write_disk_set_group_lookup(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<unsafe extern "C" fn(*mut c_void, *const c_char, i64) -> i64>,
        a3: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    pub fn archive_write_disk_set_user_lookup(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<unsafe extern "C" fn(*mut c_void, *const c_char, i64) -> i64>,
        a3: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    pub fn archive_write_disk_gid(a0: *mut archive, a1: *const c_char, a2: i64) -> i64;
    pub fn archive_write_disk_uid(a0: *mut archive, a1: *const c_char, a2: i64) -> i64;
    pub fn archive_read_disk_new() -> *mut archive;
    pub fn archive_read_disk_set_symlink_logical(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_set_symlink_physical(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_set_symlink_hybrid(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_entry_from_file(
        a0: *mut archive,
        a1: *mut archive_entry,
        a2: c_int,
        a3: *const stat,
    ) -> c_int;
    pub fn archive_read_disk_gname(a0: *mut archive, a1: i64) -> *const c_char;
    pub fn archive_read_disk_uname(a0: *mut archive, a1: i64) -> *const c_char;
    pub fn archive_read_disk_set_standard_lookup(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_set_gname_lookup(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<unsafe extern "C" fn(*mut c_void, i64) -> *const c_char>,
        a3: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    pub fn archive_read_disk_set_uname_lookup(
        a0: *mut archive,
        a1: *mut c_void,
        a2: Option<unsafe extern "C" fn(*mut c_void, i64) -> *const c_char>,
        a3: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    pub fn archive_read_disk_open(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_read_disk_open_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_read_disk_descend(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_can_descend(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_current_filesystem(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_current_filesystem_is_synthetic(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_current_filesystem_is_remote(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_set_atime_restored(a0: *mut archive) -> c_int;
    pub fn archive_read_disk_set_behavior(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_read_disk_set_matching(
        a0: *mut archive,
        a1: *mut archive_match,
        a2: Option<unsafe extern "C" fn(*mut archive, *mut c_void, *mut archive_entry)>,
        a3: *mut c_void,
    ) -> c_int;
    pub fn archive_free(a0: *mut archive) -> c_int;
    pub fn archive_filter_count(a0: *mut archive) -> c_int;
    pub fn archive_filter_bytes(a0: *mut archive, a1: c_int) -> i64;
    pub fn archive_filter_code(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_filter_name(a0: *mut archive, a1: c_int) -> *const c_char;
    pub fn archive_position_compressed(a0: *mut archive) -> i64;
    pub fn archive_position_uncompressed(a0: *mut archive) -> i64;
    pub fn archive_compression_name(a0: *mut archive) -> *const c_char;
    pub fn archive_compression(a0: *mut archive) -> c_int;
    pub fn archive_parse_date(a0: time_t, a1: *const c_char) -> time_t;
    pub fn archive_errno(a0: *mut archive) -> c_int;
    pub fn archive_error_string(a0: *mut archive) -> *const c_char;
    pub fn archive_format_name(a0: *mut archive) -> *const c_char;
    pub fn archive_format(a0: *mut archive) -> c_int;
    pub fn archive_clear_error(a0: *mut archive);
    pub fn archive_set_error(a0: *mut archive, a1: c_int, a2: *const c_char, ...);
    pub fn archive_copy_error(a0: *mut archive, a1: *mut archive);
    pub fn archive_file_count(a0: *mut archive) -> c_int;
    pub fn archive_match_new() -> *mut archive;
    pub fn archive_match_free(a0: *mut archive) -> c_int;
    pub fn archive_match_excluded(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_match_path_excluded(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_match_set_inclusion_recursion(a0: *mut archive, a1: c_int) -> c_int;
    pub fn archive_match_exclude_pattern(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_match_exclude_pattern_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_match_exclude_pattern_from_file(
        a0: *mut archive,
        a1: *const c_char,
        a2: c_int,
    ) -> c_int;
    pub fn archive_match_exclude_pattern_from_file_w(
        a0: *mut archive,
        a1: *const wchar_t,
        a2: c_int,
    ) -> c_int;
    pub fn archive_match_include_pattern(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_match_include_pattern_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_match_include_pattern_from_file(
        a0: *mut archive,
        a1: *const c_char,
        a2: c_int,
    ) -> c_int;
    pub fn archive_match_include_pattern_from_file_w(
        a0: *mut archive,
        a1: *const wchar_t,
        a2: c_int,
    ) -> c_int;
    pub fn archive_match_path_unmatched_inclusions(a0: *mut archive) -> c_int;
    pub fn archive_match_path_unmatched_inclusions_next(
        a0: *mut archive,
        a1: *mut *const c_char,
    ) -> c_int;
    pub fn archive_match_path_unmatched_inclusions_next_w(
        a0: *mut archive,
        a1: *mut *const wchar_t,
    ) -> c_int;
    pub fn archive_match_time_excluded(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_match_include_time(
        a0: *mut archive_match,
        a1: c_int,
        a2: time_t,
        a3: c_long,
    ) -> c_int;
    pub fn archive_match_include_date(a0: *mut archive, a1: c_int, a2: *const c_char) -> c_int;
    pub fn archive_match_include_date_w(a0: *mut archive, a1: c_int, a2: *const wchar_t) -> c_int;
    pub fn archive_match_include_file_time(a0: *mut archive, a1: c_int, a2: *const c_char)
        -> c_int;
    pub fn archive_match_include_file_time_w(
        a0: *mut archive,
        a1: c_int,
        a2: *const wchar_t,
    ) -> c_int;
    pub fn archive_match_exclude_entry(
        a0: *mut archive,
        a1: c_int,
        a2: *mut archive_entry,
    ) -> c_int;
    pub fn archive_match_owner_excluded(a0: *mut archive, a1: *mut archive_entry) -> c_int;
    pub fn archive_match_include_uid(a0: *mut archive, a1: i64) -> c_int;
    pub fn archive_match_include_gid(a0: *mut archive, a1: i64) -> c_int;
    pub fn archive_match_include_uname(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_match_include_uname_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_match_include_gname(a0: *mut archive, a1: *const c_char) -> c_int;
    pub fn archive_match_include_gname_w(a0: *mut archive, a1: *const wchar_t) -> c_int;
    pub fn archive_utility_string_sort(a0: *mut *mut c_char) -> c_int;
    pub fn archive_entry_clear(a0: *mut archive_entry) -> *mut archive_entry;
    pub fn archive_entry_clone(a0: *mut archive_entry) -> *mut archive_entry;
    pub fn archive_entry_free(a0: *mut archive_entry);
    pub fn archive_entry_new() -> *mut archive_entry;
    pub fn archive_entry_new2(a0: *mut archive) -> *mut archive_entry;
    pub fn archive_entry_atime(a0: *mut archive_entry) -> time_t;
    pub fn archive_entry_atime_nsec(a0: *mut archive_entry) -> c_long;
    pub fn archive_entry_atime_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_birthtime(a0: *mut archive_entry) -> time_t;
    pub fn archive_entry_birthtime_nsec(a0: *mut archive_entry) -> c_long;
    pub fn archive_entry_birthtime_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_ctime(a0: *mut archive_entry) -> time_t;
    pub fn archive_entry_ctime_nsec(a0: *mut archive_entry) -> c_long;
    pub fn archive_entry_ctime_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_dev(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_dev_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_devmajor(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_devminor(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_filetype(a0: *mut archive_entry) -> mode_t;
    pub fn archive_entry_filetype_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_fflags(a0: *mut archive_entry, a1: *mut c_ulong, a2: *mut c_ulong);
    pub fn archive_entry_fflags_text(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_gid(a0: *mut archive_entry) -> i64;
    pub fn archive_entry_gid_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_gname(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_gname_utf8(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_gname_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_set_link_to_hardlink(a0: *mut archive_entry);
    pub fn archive_entry_hardlink(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_hardlink_utf8(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_hardlink_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_hardlink_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_ino(a0: *mut archive_entry) -> i64;
    pub fn archive_entry_ino64(a0: *mut archive_entry) -> i64;
    pub fn archive_entry_ino_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_mode(a0: *mut archive_entry) -> mode_t;
    pub fn archive_entry_mtime(a0: *mut archive_entry) -> time_t;
    pub fn archive_entry_mtime_nsec(a0: *mut archive_entry) -> c_long;
    pub fn archive_entry_mtime_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_nlink(a0: *mut archive_entry) -> c_uint;
    pub fn archive_entry_pathname(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_pathname_utf8(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_pathname_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_perm(a0: *mut archive_entry) -> mode_t;
    pub fn archive_entry_perm_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_rdev_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_rdev(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_rdevmajor(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_rdevminor(a0: *mut archive_entry) -> dev_t;
    pub fn archive_entry_sourcepath(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_sourcepath_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_size(a0: *mut archive_entry) -> i64;
    pub fn archive_entry_size_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_strmode(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_set_link_to_symlink(a0: *mut archive_entry);
    pub fn archive_entry_symlink(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_symlink_utf8(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_symlink_type(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_symlink_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_uid(a0: *mut archive_entry) -> i64;
    pub fn archive_entry_uid_is_set(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_uname(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_uname_utf8(a0: *mut archive_entry) -> *const c_char;
    pub fn archive_entry_uname_w(a0: *mut archive_entry) -> *const wchar_t;
    pub fn archive_entry_is_data_encrypted(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_is_metadata_encrypted(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_is_encrypted(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_set_atime(a0: *mut archive_entry, a1: time_t, a2: c_long);
    pub fn archive_entry_unset_atime(a0: *mut archive_entry);
    pub fn archive_entry_set_birthtime(a0: *mut archive_entry, a1: time_t, a2: c_long);
    pub fn archive_entry_unset_birthtime(a0: *mut archive_entry);
    pub fn archive_entry_set_ctime(a0: *mut archive_entry, a1: time_t, a2: c_long);
    pub fn archive_entry_unset_ctime(a0: *mut archive_entry);
    pub fn archive_entry_set_dev(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_devmajor(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_devminor(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_filetype(a0: *mut archive_entry, a1: c_uint);
    pub fn archive_entry_set_fflags(a0: *mut archive_entry, a1: c_ulong, a2: c_ulong);
    pub fn archive_entry_copy_fflags_text(
        a0: *mut archive_entry,
        a1: *const c_char,
    ) -> *const c_char;
    pub fn archive_entry_copy_fflags_text_len(
        a0: *mut archive_entry,
        a1: *const c_char,
        a2: usize,
    ) -> *const c_char;
    pub fn archive_entry_copy_fflags_text_w(
        a0: *mut archive_entry,
        a1: *const wchar_t,
    ) -> *const wchar_t;
    pub fn archive_entry_set_gid(a0: *mut archive_entry, a1: i64);
    pub fn archive_entry_set_gname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_gname_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_gname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_gname_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_gname_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_hardlink(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_hardlink_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_hardlink(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_hardlink_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_hardlink_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_ino(a0: *mut archive_entry, a1: i64);
    pub fn archive_entry_set_ino64(a0: *mut archive_entry, a1: i64);
    pub fn archive_entry_set_link(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_link_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_link(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_link_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_link_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_mode(a0: *mut archive_entry, a1: mode_t);
    pub fn archive_entry_set_mtime(a0: *mut archive_entry, a1: time_t, a2: c_long);
    pub fn archive_entry_unset_mtime(a0: *mut archive_entry);
    pub fn archive_entry_set_nlink(a0: *mut archive_entry, a1: c_uint);
    pub fn archive_entry_set_pathname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_pathname_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_pathname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_pathname_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_pathname_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_perm(a0: *mut archive_entry, a1: mode_t);
    pub fn archive_entry_set_rdev(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_rdevmajor(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_rdevminor(a0: *mut archive_entry, a1: dev_t);
    pub fn archive_entry_set_size(a0: *mut archive_entry, a1: i64);
    pub fn archive_entry_unset_size(a0: *mut archive_entry);
    pub fn archive_entry_copy_sourcepath(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_sourcepath_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_set_symlink(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_symlink_type(a0: *mut archive_entry, a1: c_int);
    pub fn archive_entry_set_symlink_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_symlink(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_symlink_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_symlink_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_uid(a0: *mut archive_entry, a1: i64);
    pub fn archive_entry_set_uname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_set_uname_utf8(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_uname(a0: *mut archive_entry, a1: *const c_char);
    pub fn archive_entry_copy_uname_w(a0: *mut archive_entry, a1: *const wchar_t);
    pub fn archive_entry_update_uname_utf8(a0: *mut archive_entry, a1: *const c_char) -> c_int;
    pub fn archive_entry_set_is_data_encrypted(a0: *mut archive_entry, a1: c_char);
    pub fn archive_entry_set_is_metadata_encrypted(a0: *mut archive_entry, a1: c_char);
    pub fn archive_entry_stat(a0: *mut archive_entry) -> *const stat;
    pub fn archive_entry_copy_stat(a0: *mut archive_entry, a1: *const stat);
    pub fn archive_entry_mac_metadata(a0: *mut archive_entry, a1: *mut usize) -> *const c_void;
    pub fn archive_entry_copy_mac_metadata(a0: *mut archive_entry, a1: *const c_void, a2: usize);
    pub fn archive_entry_digest(a0: *mut archive_entry, a1: c_int) -> *const c_uchar;
    pub fn archive_entry_set_digest(a0: *mut archive_entry, a1: c_int, a2: *const c_uchar)
        -> c_int;
    pub fn archive_entry_acl_clear(a0: *mut archive_entry);
    pub fn archive_entry_acl_add_entry(
        a0: *mut archive_entry,
        a1: c_int,
        a2: c_int,
        a3: c_int,
        a4: c_int,
        a5: *const c_char,
    ) -> c_int;
    pub fn archive_entry_acl_add_entry_w(
        a0: *mut archive_entry,
        a1: c_int,
        a2: c_int,
        a3: c_int,
        a4: c_int,
        a5: *const wchar_t,
    ) -> c_int;
    pub fn archive_entry_acl_reset(a0: *mut archive_entry, a1: c_int) -> c_int;
    pub fn archive_entry_acl_next(
        a0: *mut archive_entry,
        a1: c_int,
        a2: *mut c_int,
        a3: *mut c_int,
        a4: *mut c_int,
        a5: *mut c_int,
        a6: *mut *const c_char,
    ) -> c_int;
    pub fn archive_entry_acl_to_text_w(
        a0: *mut archive_entry,
        a1: *mut isize,
        a2: c_int,
    ) -> *mut wchar_t;
    pub fn archive_entry_acl_to_text(
        a0: *mut archive_entry,
        a1: *mut isize,
        a2: c_int,
    ) -> *mut c_char;
    pub fn archive_entry_acl_from_text_w(
        a0: *mut archive_entry,
        a1: *const wchar_t,
        a2: c_int,
    ) -> c_int;
    pub fn archive_entry_acl_from_text(
        a0: *mut archive_entry,
        a1: *const c_char,
        a2: c_int,
    ) -> c_int;
    pub fn archive_entry_acl_text_w(a0: *mut archive_entry, a1: c_int) -> *const wchar_t;
    pub fn archive_entry_acl_text(a0: *mut archive_entry, a1: c_int) -> *const c_char;
    pub fn archive_entry_acl_types(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_acl_count(a0: *mut archive_entry, a1: c_int) -> c_int;
    pub fn archive_entry_acl(a0: *mut archive_entry) -> *mut archive_acl;
    pub fn archive_entry_xattr_clear(a0: *mut archive_entry);
    pub fn archive_entry_xattr_add_entry(
        a0: *mut archive_entry,
        a1: *const c_char,
        a2: *const c_void,
        a3: usize,
    );
    pub fn archive_entry_xattr_count(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_xattr_reset(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_xattr_next(
        a0: *mut archive_entry,
        a1: *mut *const c_char,
        a2: *mut *const c_void,
        a3: *mut usize,
    ) -> c_int;
    pub fn archive_entry_sparse_clear(a0: *mut archive_entry);
    pub fn archive_entry_sparse_add_entry(a0: *mut archive_entry, a1: i64, a2: i64);
    pub fn archive_entry_sparse_count(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_sparse_reset(a0: *mut archive_entry) -> c_int;
    pub fn archive_entry_sparse_next(a0: *mut archive_entry, a1: *mut i64, a2: *mut i64) -> c_int;
    pub fn archive_entry_linkresolver_new() -> *mut archive_entry_linkresolver;
    pub fn archive_entry_linkresolver_set_strategy(a0: *mut archive_entry_linkresolver, a1: c_int);
    pub fn archive_entry_linkresolver_free(a0: *mut archive_entry_linkresolver);
    pub fn archive_entry_linkify(
        a0: *mut archive_entry_linkresolver,
        a1: *mut *mut archive_entry,
        a2: *mut *mut archive_entry,
    );
    pub fn archive_entry_partial_links(
        a0: *mut archive_entry_linkresolver,
        a1: *mut c_uint,
    ) -> *mut archive_entry;
}
