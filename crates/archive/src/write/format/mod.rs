//! Write formats. One file per C `archive_write_set_format_*.c`; each exposes
//! `pub fn set_format(ar: &mut ArchiveWrite) -> Status` (plus the variants named
//! in `docs/api-design.md`) which does its `check_magic!(NEW)` and then
//! `ar.install_format(FormatInfo{..}, Box::new(..))`.
//!
//! C: libarchive/archive_write_set_format.c, _by_name.c, _filter_by_ext.c

use super::ArchiveWrite;
use crate::entry::Entry;
use crate::error::*;
use crate::util::*;

pub mod ar;
pub mod cpio;
pub mod cpio_binary;
pub mod cpio_newc;
pub mod cpio_odc;
pub mod gnutar;
pub mod iso9660;
pub mod mtree;
pub mod pax;
pub mod raw;
#[path = "7zip.rs"]
pub mod sevenzip;
pub mod shar;
pub mod ustar;
pub mod v7tar;
pub mod warc;
pub mod xar;
pub mod zip;

/// Placeholder body for a format whose port has not landed yet.
pub fn unavailable(ar: &mut ArchiveWrite, name: &str) -> Status {
    ar.set_error(
        ARCHIVE_ERRNO_MISC,
        format!("Cannot write {name}: format not implemented yet"),
    );
    Status::Fatal
}

impl ArchiveWrite {
    /// `archive_write_set_format(a, code)`.
    pub fn set_format_by_code(&mut self, code: i32) -> Status {
        match code {
            ARCHIVE_FORMAT_7ZIP => sevenzip::set_format(self),
            ARCHIVE_FORMAT_CPIO => cpio::set_format(self),
            ARCHIVE_FORMAT_CPIO_BIN_LE => cpio_binary::set_format_cpio_bin(self),
            ARCHIVE_FORMAT_CPIO_PWB => cpio_binary::set_format_cpio_pwb(self),
            ARCHIVE_FORMAT_CPIO_POSIX => cpio_odc::set_format(self),
            ARCHIVE_FORMAT_CPIO_SVR4_NOCRC => cpio_newc::set_format(self),
            ARCHIVE_FORMAT_ISO9660 => iso9660::set_format(self),
            ARCHIVE_FORMAT_MTREE => mtree::set_format(self),
            ARCHIVE_FORMAT_RAW => raw::set_format(self),
            ARCHIVE_FORMAT_SHAR | ARCHIVE_FORMAT_SHAR_BASE => shar::set_format(self),
            ARCHIVE_FORMAT_SHAR_DUMP => shar::set_format_shar_dump(self),
            ARCHIVE_FORMAT_TAR => pax::set_format_pax_restricted(self),
            ARCHIVE_FORMAT_TAR_GNUTAR => gnutar::set_format(self),
            ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE => pax::set_format(self),
            ARCHIVE_FORMAT_TAR_PAX_RESTRICTED => pax::set_format_pax_restricted(self),
            ARCHIVE_FORMAT_TAR_USTAR => ustar::set_format(self),
            ARCHIVE_FORMAT_WARC => warc::set_format(self),
            ARCHIVE_FORMAT_XAR => xar::set_format(self),
            ARCHIVE_FORMAT_ZIP => zip::set_format(self),
            _ => {
                self.set_error(EINVAL, "No such format");
                Status::Fatal
            }
        }
    }

    /// `archive_write_set_format_by_name(a, name)`: `"pax"`, `"paxr"` (pax only where needed; what
    /// `bsdtar` writes), `"ustar"`, `"gnutar"`, `"v7tar"`, `"cpio"`, `"newc"`, `"odc"`, `"bin"`, `"zip"`,
    /// `"7zip"`, `"xar"`, `"ar"`/`"arbsd"`, `"argnu"`, `"iso9660"`, `"mtree"`, `"shar"`, `"warc"`, `"raw"`.
    pub fn set_format_by_name(&mut self, name: &str) -> Status {
        match name {
            "7zip" => sevenzip::set_format(self),
            "ar" | "arbsd" => ar::set_format_ar_bsd(self),
            "argnu" | "arsvr4" => ar::set_format_ar_svr4(self),
            "bin" => cpio_binary::set_format_cpio_bin(self),
            "bsdtar" => pax::set_format_pax_restricted(self),
            "cd9660" | "iso" | "iso9660" => iso9660::set_format(self),
            "cpio" => cpio::set_format(self),
            "gnutar" => gnutar::set_format(self),
            "mtree" => mtree::set_format(self),
            "mtree-classic" => mtree::set_format_mtree_classic(self),
            "newc" => cpio_newc::set_format(self),
            "odc" => cpio_odc::set_format(self),
            "oldtar" | "v7tar" | "v7" => v7tar::set_format(self),
            "pax" | "posix" => pax::set_format(self),
            "paxr" | "rpax" => pax::set_format_pax_restricted(self),
            "pwb" => cpio_binary::set_format_cpio_pwb(self),
            "raw" => raw::set_format(self),
            "shar" => shar::set_format(self),
            "shardump" => shar::set_format_shar_dump(self),
            "ustar" => ustar::set_format(self),
            "warc" => warc::set_format(self),
            "xar" => xar::set_format(self),
            "zip" => zip::set_format(self),
            _ => {
                self.set_error(EINVAL, format!("No such format '{name}'"));
                self.state = ARCHIVE_STATE_FATAL;
                Status::Fatal
            }
        }
    }

    /// `archive_write_set_format_filter_by_ext(a, filename)`: picks format and filter from the end of the
    /// file name: `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.zip`, `.jar`, `.7z`, `.cpio`, `.iso`,
    /// `.a`, `.ar`. Other names fail with "No such format".
    pub fn set_format_filter_by_ext(&mut self, filename: &str) -> Status {
        self.set_format_filter_by_ext_def(filename, None)
    }

    /// `archive_write_set_format_filter_by_ext_def(a, filename, def_ext)`.
    pub fn set_format_filter_by_ext_def(
        &mut self,
        filename: &str,
        def_ext: Option<&str>,
    ) -> Status {
        // C names table: (suffix, format setter, filter adder); the `.a`/`.ar`
        // entries are `ar_svr4` on Linux.
        type Fmt = fn(&mut ArchiveWrite) -> Status;
        let table: &[(&str, Fmt, Fmt)] = &[
            (".7z", sevenzip::set_format, super::filter::none::add),
            (".zip", zip::set_format, super::filter::none::add),
            (".jar", zip::set_format, super::filter::none::add),
            (".cpio", cpio::set_format, super::filter::none::add),
            (".iso", iso9660::set_format, super::filter::none::add),
            (".a", ar::set_format_ar_svr4, super::filter::none::add),
            (".ar", ar::set_format_ar_svr4, super::filter::none::add),
            (
                ".tar",
                pax::set_format_pax_restricted,
                super::filter::none::add,
            ),
            (
                ".tgz",
                pax::set_format_pax_restricted,
                super::filter::gzip::add,
            ),
            (
                ".tar.gz",
                pax::set_format_pax_restricted,
                super::filter::gzip::add,
            ),
            (
                ".tar.bz2",
                pax::set_format_pax_restricted,
                super::filter::bzip2::add,
            ),
            (
                ".tar.xz",
                pax::set_format_pax_restricted,
                super::filter::xz::add,
            ),
        ];
        let index = |name: &str| table.iter().position(|(suf, _, _)| name.ends_with(suf));
        let mut idx = index(filename);
        if idx.is_none() {
            idx = def_ext.and_then(index);
        }
        match idx {
            None => {
                self.set_error(EINVAL, format!("No such format '{filename}'"));
                self.state = ARCHIVE_STATE_FATAL;
                Status::Fatal
            }
            Some(i) => {
                let r1 = (table[i].1)(self);
                if r1 != Status::Ok {
                    return r1;
                }
                (table[i].2)(self)
            }
        }
    }
}

/// `__archive_write_entry_filetype_unsupported`: set the "format cannot archive
/// X" error for an entry whose file type the format does not support.
pub fn entry_filetype_unsupported(ar: &mut ArchiveWrite, entry: &Entry, format: &str) {
    use crate::entry::*;
    let name = match entry.filetype() {
        // All formats should be able to archive regular files (AE_IFREG).
        AE_IFDIR => Some("directories"),
        AE_IFLNK => Some("symbolic links"),
        AE_IFCHR => Some("character devices"),
        AE_IFBLK => Some("block devices"),
        AE_IFIFO => Some("named pipes"),
        AE_IFSOCK => Some("sockets"),
        _ => None,
    };
    let pathname = String::from_utf8_lossy(entry.pathname().unwrap_or_default()).into_owned();
    match name {
        Some(n) => ar.set_error(
            ARCHIVE_ERRNO_FILE_FORMAT,
            format!("{pathname}: {format} format cannot archive {n}"),
        ),
        None => ar.set_error(
            ARCHIVE_ERRNO_FILE_FORMAT,
            format!(
                "{pathname}: {format} format cannot archive files with mode 0{:o}",
                entry.mode()
            ),
        ),
    }
}
