//! `archive_version_*` and the component-version functions.
//!
//! Every codec is a Rust crate here, so the `archive_<lib>_version()` functions report the
//! version of the reference library the port is byte-compatible with (the same versions the C
//! oracle build links, docs/oracle.md) for the codecs the port provides, and `NULL` for the
//! components it does not have at all (OpenSSL, nettle, ACL libraries, ...).

use std::os::raw::{c_char, c_int};
use std::ptr::null;

use crate::strings::intern;

capi! { fn archive_version_number() -> c_int, 0 => { archive::util::archive_version_number() } }
capi! { fn archive_version_string() -> *const c_char, null() => { intern(archive::util::archive_version_string()) } }
capi! { fn archive_version_details() -> *const c_char, null() => { intern(&archive::util::archive_version_details()) } }

macro_rules! component {
    ($name:ident, $v:expr) => {
        capi! { fn $name() -> *const c_char, null() => { $v } }
    };
}
component!(archive_zlib_version, intern("1.3"));
component!(archive_liblzma_version, intern("5.4.5"));
component!(archive_bzlib_version, intern("1.0.8, 13-Jul-2019"));
component!(archive_liblz4_version, intern("1.9.4"));
component!(archive_libzstd_version, intern("1.5.5"));
component!(archive_liblzo2_version, null());
component!(archive_libexpat_version, intern("expat_2.6.1"));
component!(archive_libbsdxml_version, null());
component!(archive_libxml2_version, null());
component!(archive_mbedtls_version, null());
component!(archive_nettle_version, null());
component!(archive_openssl_version, null());
component!(archive_libmd_version, null());
component!(archive_commoncrypto_version, null());
component!(archive_cng_version, null());
component!(archive_wincrypt_version, null());
component!(archive_librichacl_version, null());
component!(archive_libacl_version, null());
component!(archive_libattr_version, null());
component!(archive_libiconv_version, null());
component!(archive_libpcre_version, null());
component!(archive_libpcre2_version, null());
