//! C: libarchive/archive_write_set_format_pax.c
//!
//! Writer for the POSIX pax interchange format (and its "restricted" variant).

#![allow(
    clippy::collapsible_if,
    clippy::needless_late_init,
    clippy::needless_range_loop,
    clippy::if_same_then_else,
    clippy::manual_range_contains,
    clippy::manual_div_ceil,
    clippy::manual_is_multiple_of
)]

use std::collections::VecDeque;
use std::sync::Arc;

use crate::entry::acl::{
    ARCHIVE_ENTRY_ACL_STYLE_COMPACT, ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
    ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};
use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_SYMLINK_TYPE_DIRECTORY,
    AE_SYMLINK_TYPE_FILE,
};
use crate::error::*;
use crate::string::sconv::{SconvCache, StringConv};
use crate::util::*;
use crate::write::format::entry_filetype_unsupported;
use crate::write::format::ustar::{cstrlen, format_header_ustar};
use crate::write::ArchiveWrite;
use crate::write::{FormatInfo, FormatWriter};

struct SparseBlock {
    is_hole: bool,
    offset: u64,
    remaining: u64,
}

const WRITE_SCHILY_XATTR: u32 = 1 << 0;
const WRITE_LIBARCHIVE_XATTR: u32 = 1 << 1;

struct Pax {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    pax_header: Vec<u8>,
    sparse_map: Vec<u8>,
    sparse_map_padding: usize,
    sparse_list: VecDeque<SparseBlock>,
    sconv_utf8: Option<Arc<StringConv>>,
    opt_binary: bool,
    flags: u32,
    cache: SconvCache,
}

/// C: `archive_write_set_format_pax_restricted`
pub fn set_format_pax_restricted(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_pax_restricted"
    );

    let r = set_format(ar);
    ar.archive.archive_format = ARCHIVE_FORMAT_TAR_PAX_RESTRICTED;
    ar.archive.archive_format_name = Some(std::borrow::Cow::Borrowed(
        "restricted POSIX pax interchange",
    ));
    r
}

/// C: `archive_write_set_format_pax`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_pax"
    );

    ar.install_format(
        FormatInfo {
            name: "pax",
            format: ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE,
            format_name: "POSIX pax interchange",
        },
        Box::new(Pax {
            entry_bytes_remaining: 0,
            entry_padding: 0,
            pax_header: Vec::new(),
            sparse_map: Vec::new(),
            sparse_map_padding: 0,
            sparse_list: VecDeque::new(),
            sconv_utf8: None,
            opt_binary: false,
            flags: WRITE_LIBARCHIVE_XATTR | WRITE_SCHILY_XATTR,
            cache: SconvCache::new(),
        }),
    );
    Status::Ok
}

/// C: `format_int` (decimal rendering of an `int64_t`).
fn format_int(i: i64) -> String {
    i.to_string()
}

/// C: `add_pax_attr_time`.
///
/// Note: This code assumes that 'nanos' has the same sign as 'sec', which implies that
/// sec=-1, nanos=200000000 represents -1.2 seconds and not -0.8 seconds.
fn add_pax_attr_time(as_: &mut Vec<u8>, key: &str, sec: i64, nanos: u64) {
    let mut nanos = nanos;
    let mut digit: u64 = 0;
    let mut i: i32 = 10;

    // Skip trailing zeros in the fractional part.
    while i > 0 && digit == 0 {
        digit = nanos % 10;
        nanos /= 10;
        i -= 1;
    }

    // Only format the fraction if it's non-zero.
    let mut frac: Vec<u8> = Vec::new();
    if i > 0 {
        while i > 0 {
            frac.push(b'0' + digit as u8);
            digit = nanos % 10;
            nanos /= 10;
            i -= 1;
        }
        frac.push(b'.');
        frac.reverse();
    }
    let mut t = format_int(sec).into_bytes();
    t.extend_from_slice(&frac);

    add_pax_attr_bytes(as_, key, &t);
}

/// C: `add_pax_attr_int`.
fn add_pax_attr_int(as_: &mut Vec<u8>, key: &str, value: i64) {
    add_pax_attr(as_, key, format_int(value).as_bytes());
}

/// C: `add_pax_attr`: a key/value attribute whose value is a C string.
fn add_pax_attr(as_: &mut Vec<u8>, key: &str, value: &[u8]) {
    add_pax_attr_binary(as_, key.as_bytes(), &value[..cstrlen(value)]);
}

fn add_pax_attr_bytes(as_: &mut Vec<u8>, key: &str, value: &[u8]) {
    add_pax_attr(as_, key, value);
}

/// C: `add_pax_attr_binary`.  PAX attributes have the layout `<len> <space> <key> <=> <value>
/// <nl>`; `<len>` includes its own digits.
fn add_pax_attr_binary(as_: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    let value_len = value.len();
    let len: i32 = 1 + cstrlen(key) as i32 + 1 + value_len as i32 + 1;

    // The <len> field includes the length of the <len> field, so computing the correct length
    // is tricky.  Start by counting the number of base-10 digits in 'len' and computing the
    // next higher power of 10.
    let mut next_ten: i32 = 1;
    let mut digits: i32 = 0;
    let mut i = len;
    while i > 0 {
        i /= 10;
        digits += 1;
        next_ten = next_ten.wrapping_mul(10);
    }
    // For example, if string without the length field is 99 chars, then adding the 2 digit
    // length "99" will force the total length past 100, requiring an extra digit.
    if len + digits >= next_ten {
        digits += 1;
    }

    // Now, we have the right length so we can build the line.
    as_.extend_from_slice(format_int((len + digits) as i64).as_bytes());
    as_.push(b' ');
    as_.extend_from_slice(&key[..cstrlen(key)]);
    as_.push(b'=');
    as_.extend_from_slice(value);
    as_.push(b'\n');
}

impl Pax {
    /// C: `archive_write_pax_header_xattr`
    fn header_xattr(&mut self, encoded_name: &[u8], value: &[u8]) {
        if self.flags & WRITE_LIBARCHIVE_XATTR != 0 {
            let encoded_value = base64_encode(value);
            let mut s = b"LIBARCHIVE.xattr.".to_vec();
            s.extend_from_slice(encoded_name);
            add_pax_attr_binary(&mut self.pax_header, &s, &encoded_value);
        }
        if self.flags & WRITE_SCHILY_XATTR != 0 {
            let mut s = b"SCHILY.xattr.".to_vec();
            s.extend_from_slice(encoded_name);
            add_pax_attr_binary(&mut self.pax_header, &s, value);
        }
    }

    /// C: `archive_write_pax_header_xattrs`
    fn header_xattrs(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let mut i = entry.xattr_reset();

        while i > 0 {
            i -= 1;
            let (name, value) = match entry.xattr_next() {
                Some((n, v)) => (n.to_vec(), v.to_vec()),
                None => (Vec::new(), Vec::new()),
            };
            let url_encoded_name = url_encode(&name);
            // Convert narrow-character to UTF-8.
            let encoded_name = match self.sconv_utf8.as_deref() {
                None => url_encoded_name,
                Some(sc) => {
                    let (r, out) = sc.convert(&url_encoded_name);
                    if r == 0 {
                        out
                    } else {
                        ar.set_error(ENOMEM, "Can't allocate memory");
                        return Status::Fatal;
                    }
                }
            };

            self.header_xattr(&encoded_name, &value);
        }
        Status::Ok
    }

    /// C: `add_pax_acl`: add ACL to pax header.
    fn add_acl(&mut self, ar: &mut ArchiveWrite, entry: &Entry, flags: i32) -> Status {
        let acl_types = entry.acl_types();

        let attr = if acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
            "SCHILY.acl.ace"
        } else if flags & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            "SCHILY.acl.access"
        } else if flags & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT != 0 {
            "SCHILY.acl.default"
        } else {
            return Status::Fatal;
        };

        let p = match entry.acl_to_text_l(flags, self.sconv_utf8.as_deref()) {
            Some(p) => p,
            None => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Can't translate  {attr}  to UTF-8"),
                );
                return Status::Warn;
            }
        };

        if !p.is_empty() && p[0] != 0 {
            add_pax_attr(&mut self.pax_header, attr, &p);
        }
        Status::Ok
    }

    /// C: `archive_write_pax_header`
    fn header(&mut self, ar: &mut ArchiveWrite, entry_original: &mut Entry) -> Status {
        let mut need_extension = false;
        let mut ret = Status::Ok;
        let ustar_max_mtime: i64 = get_ustar_max_mtime();

        // Sanity check.
        if entry_original.pathname().is_none() {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in tar file without pathname",
            );
            return Status::Failed;
        }

        // Choose a header encoding.
        let mut sconv: Option<Arc<StringConv>>;
        if self.opt_binary {
            sconv = None; // Binary mode.
        } else {
            // Header encoding is UTF-8.
            if self.sconv_utf8.is_none() {
                // Initialize the string conversion object we must need.
                match self.cache.to_charset("UTF-8", true) {
                    Ok(sc) => self.sconv_utf8 = Some(sc),
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        // Couldn't allocate memory
                        return Status::Failed;
                    }
                }
            }
            sconv = self.sconv_utf8.clone();
        }

        let cname = |sc: &Option<Arc<StringConv>>| -> String {
            sc.as_ref().map_or("", |s| s.charset_name()).to_string()
        };

        let mut hardlink: Option<Vec<u8>>;
        {
            let (r, h) = get_entry(|sc| entry_original.hardlink_l(sc), sconv.as_deref());
            if r != Status::Ok {
                hardlink = get_entry(|sc| entry_original.hardlink_l(sc), None).1;
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate linkname '{}' to {}",
                        crate::write::format::ustar::cs(hardlink.as_deref()),
                        cname(&sconv)
                    ),
                );
                ret = Status::Warn;
                sconv = None; // The header charset switches to binary mode.
            } else {
                hardlink = h;
            }
        }

        // Make sure this is a type of entry that we can handle here.
        if hardlink.is_none() {
            match entry_original.filetype() {
                AE_IFBLK | AE_IFCHR | AE_IFIFO | AE_IFLNK | AE_IFREG => {}
                AE_IFDIR => {
                    // Ensure a trailing '/'.  Modify the original entry so the client sees the
                    // change.
                    let p = entry_original.pathname().map(|p| p.to_vec());
                    if let Some(p) = p {
                        let p = &p[..cstrlen(&p)];
                        if !p.is_empty() && p[p.len() - 1] != b'/' {
                            let mut s = p.to_vec();
                            s.push(b'/');
                            entry_original.copy_pathname(&s[..]);
                        }
                    }
                }
                _ => {
                    // AE_IFSOCK and unknown
                    entry_filetype_unsupported(ar, entry_original, "pax");
                    return Status::Failed;
                }
            }
        }

        // If Mac OS metadata blob is here, recurse to write that as a separate entry.
        let mac_metadata = entry_original.mac_metadata().map(|m| m.to_vec());
        if let Some(mac_metadata) = mac_metadata {
            let mut extra = Entry::new();

            let oname = entry_original.pathname().unwrap_or(&[]).to_vec();
            let oname = &oname[..cstrlen(&oname)];
            let mut name = oname.to_vec();
            // Find last '/'; strip trailing '/' characters
            let mut bname = name.iter().rposition(|&c| c == b'/');
            while let Some(b) = bname {
                if b + 1 == name.len() {
                    name.truncate(b);
                    bname = name.iter().rposition(|&c| c == b'/');
                } else {
                    break;
                }
            }
            match bname {
                None => {
                    let mut n = b"._".to_vec();
                    n.extend_from_slice(&name);
                    name = n;
                }
                Some(b) => {
                    name.splice(b + 1..b + 1, b"._".iter().copied());
                }
            }
            extra.copy_pathname(&name[..]);

            extra.set_size(mac_metadata.len() as i64);
            extra.set_filetype(AE_IFREG);
            extra.set_perm(entry_original.perm());
            extra.set_mtime(entry_original.mtime(), entry_original.mtime_nsec());
            extra.set_gid(entry_original.gid());
            extra.set_gname(entry_original.gname());
            extra.set_uid(entry_original.uid());
            extra.set_uname(entry_original.uname());

            // Recurse to write the special copyfile entry.
            let mut r = self.header(ar, &mut extra);
            if r < Status::Warn {
                return r;
            }
            if r < ret {
                ret = r;
            }
            let w = self.data(ar, &mac_metadata);
            r = status_of(w);
            if r < Status::Warn {
                return r;
            }
            if r < ret {
                ret = r;
            }
            r = self.finish(ar);
            if r < Status::Warn {
                return r;
            }
            if r < ret {
                ret = r;
            }
        }

        // Copy entry so we can modify it as needed.
        let mut entry_main = entry_original.clone();
        self.pax_header.clear(); // Blank our work area.
        self.sparse_map.clear();
        let mut sparse_total: u64 = 0;
        self.sparse_list.clear();

        let mut sparse_count: i32 = if hardlink.is_none() && entry_main.filetype() == AE_IFREG {
            entry_main.sparse_reset()
        } else {
            0
        };
        if sparse_count != 0 {
            let mut last_offset: i64 = 0;
            // Get the last entry of sparse block.
            while let Some((offset, length)) = entry_main.sparse_next() {
                last_offset = offset + length;
            }

            // If the last sparse block does not reach the end of file, we have to add a empty
            // sparse block as the last entry to manage storing file data.
            if last_offset < entry_main.size() {
                let sz = entry_main.size();
                entry_main.sparse_add_entry(sz, 0);
            }
            sparse_count = entry_main.sparse_reset();
        }

        // First, check the name fields and see if any of them require binary coding.  If any
        // of them does, then all of them do.
        let (r, path0) = get_entry(|sc| entry_main.pathname_l(sc), sconv.as_deref());
        let mut path: Option<Vec<u8>> = path0;
        if r != Status::Ok {
            path = get_entry(|sc| entry_main.pathname_l(sc), None).1;
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    crate::write::format::ustar::cs(path.as_deref()),
                    cname(&sconv)
                ),
            );
            ret = Status::Warn;
            sconv = None; // The header charset switches to binary mode.
        }
        let (r, uname0) = get_entry(|sc| entry_main.uname_l(sc), sconv.as_deref());
        let mut uname: Option<Vec<u8>> = uname0;
        if r != Status::Ok {
            uname = get_entry(|sc| entry_main.uname_l(sc), None).1;
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate uname '{}' to {}",
                    crate::write::format::ustar::cs(uname.as_deref()),
                    cname(&sconv)
                ),
            );
            ret = Status::Warn;
            sconv = None;
        }
        let (r, gname0) = get_entry(|sc| entry_main.gname_l(sc), sconv.as_deref());
        let mut gname: Option<Vec<u8>> = gname0;
        if r != Status::Ok {
            gname = get_entry(|sc| entry_main.gname_l(sc), None).1;
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate gname '{}' to {}",
                    crate::write::format::ustar::cs(gname.as_deref()),
                    cname(&sconv)
                ),
            );
            ret = Status::Warn;
            sconv = None;
        }
        let mut linkpath: Option<Vec<u8>> = hardlink.clone();
        if linkpath.is_none() {
            let (r, l0) = get_entry(|sc| entry_main.symlink_l(sc), sconv.as_deref());
            linkpath = l0;
            if r != Status::Ok {
                linkpath = get_entry(|sc| entry_main.symlink_l(sc), None).1;
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate linkname '{}' to {}",
                        crate::write::format::ustar::cs(linkpath.as_deref()),
                        cname(&sconv)
                    ),
                );
                ret = Status::Warn;
                sconv = None;
            }
        }

        // If any string conversions failed, get all attributes in binary-mode.
        if sconv.is_none() && !self.opt_binary {
            if hardlink.is_some() {
                hardlink = get_entry(|sc| entry_main.hardlink_l(sc), None).1;
                linkpath = hardlink.clone();
            }
            path = get_entry(|sc| entry_main.pathname_l(sc), None).1;
            uname = get_entry(|sc| entry_main.uname_l(sc), None).1;
            gname = get_entry(|sc| entry_main.gname_l(sc), None).1;
        }

        // Store the header encoding first, to be nice to readers.
        if sconv.is_none() {
            add_pax_attr(&mut self.pax_header, "hdrcharset", b"BINARY");
        }

        // If name is too long, or has non-ASCII characters, add 'path' to pax extended attrs.
        // (Note that an unconvertible name must have non-ASCII characters.)
        let path_v: Vec<u8> = path.clone().unwrap_or_default();
        let path_length = path_v.len();
        if has_non_ascii(path.as_deref()) {
            // We have non-ASCII characters.
            add_pax_attr(&mut self.pax_header, "path", &path_v);
            entry_main.set_pathname(&build_ustar_entry_name(&path_v, path_length, None)[..]);
            need_extension = true;
        } else {
            // We have an all-ASCII path; we'd like to just store it in the ustar header if it
            // will fit.  Yes, this duplicates some of the logic in
            // archive_write_set_format_ustar.c
            if path_length <= 100 {
                // Fits in the old 100-char tar name field.
            } else {
                // Find largest suffix that will fit.
                // Note: strlen() > 100, so strlen() - 100 - 1 >= 0
                let mut suffix = strchr_slash(&path_v, path_length - 100 - 1);
                // Don't attempt an empty prefix.
                if suffix == Some(0) {
                    suffix = strchr_slash(&path_v, 1);
                }
                // We can put it in the ustar header if it's all ASCII and it's either <= 100
                // characters or can be split at a '/' into a prefix <= 155 chars and a suffix
                // <= 100 chars.  (Note the strchr() above will return NULL exactly when the
                // path can't be split.)
                let too_long = match suffix {
                    None => true, // Suffix > 100 chars.
                    Some(s) => path_v.get(s + 1).copied().unwrap_or(0) == 0 || s > 155,
                };
                if too_long {
                    add_pax_attr(&mut self.pax_header, "path", &path_v);
                    entry_main
                        .set_pathname(&build_ustar_entry_name(&path_v, path_length, None)[..]);
                    need_extension = true;
                }
            }
        }

        if let Some(lp) = &linkpath {
            // If link name is too long or has non-ASCII characters, add 'linkpath' to pax
            // extended attrs.
            let linkpath_length = lp.len();
            if linkpath_length > 100 || has_non_ascii(Some(lp)) {
                add_pax_attr(&mut self.pax_header, "linkpath", lp);
                if linkpath_length > 100 {
                    if hardlink.is_some() {
                        entry_main.set_hardlink("././@LongHardLink");
                    } else {
                        entry_main.set_symlink("././@LongSymLink");
                    }
                } else {
                    // Otherwise, has non-ASCII characters; update the paths to however they
                    // got decoded above
                    if hardlink.is_some() {
                        entry_main.set_hardlink(&lp[..]);
                    } else {
                        entry_main.set_symlink(&lp[..]);
                    }
                }
                need_extension = true;
            }
        }
        // Save a pathname since it will be renamed if `entry_main` has sparse blocks.
        let entry_name: Vec<u8> = {
            let p = entry_main.pathname().unwrap_or(&[]);
            p[..cstrlen(p)].to_vec()
        };

        // If file size is too large, we need pax extended attrs.
        if entry_main.size() >= (1i64 << 33) {
            need_extension = true;
        }

        // If numeric GID is too large, add 'gid' to pax extended attrs.
        if (entry_main.gid() as u32) >= (1 << 18) {
            add_pax_attr_int(&mut self.pax_header, "gid", entry_main.gid());
            need_extension = true;
        }

        // If group name is too large or has non-ASCII characters, add 'gname' to pax extended
        // attrs.
        if let Some(g) = &gname {
            if g.len() > 31 || has_non_ascii(Some(g)) {
                add_pax_attr(&mut self.pax_header, "gname", g);
                need_extension = true;
            }
        }

        // If numeric UID is too large, add 'uid' to pax extended attrs.
        if (entry_main.uid() as u32) >= (1 << 18) {
            add_pax_attr_int(&mut self.pax_header, "uid", entry_main.uid());
            need_extension = true;
        }

        // Add 'uname' to pax extended attrs if necessary.
        if let Some(u) = &uname {
            if u.len() > 31 || has_non_ascii(Some(u)) {
                add_pax_attr(&mut self.pax_header, "uname", u);
                need_extension = true;
            }
        }

        // POSIX/SUSv3 doesn't provide a standard key for large device numbers.  The same keys
        // are used here that Joerg Schilling used for 'star.'  Only needed for block or char
        // device entries.
        if entry_main.filetype() == AE_IFBLK || entry_main.filetype() == AE_IFCHR {
            let rdevmajor = entry_main.rdevmajor() as i32;
            let rdevminor = entry_main.rdevminor() as i32;
            if rdevmajor >= (1 << 18) {
                add_pax_attr_int(&mut self.pax_header, "SCHILY.devmajor", rdevmajor as i64);
                need_extension = true;
            }

            if rdevminor >= (1 << 18) {
                add_pax_attr_int(&mut self.pax_header, "SCHILY.devminor", rdevminor as i64);
                need_extension = true;
            }
        }

        // Yes, this check is duplicated just below; this helps to avoid writing an mtime
        // attribute just to handle a high-resolution timestamp in "restricted pax" mode.
        if !need_extension && (entry_main.mtime() < 0 || entry_main.mtime() >= ustar_max_mtime) {
            need_extension = true;
        }

        // I use a star-compatible file flag attribute.
        let fflags = entry_main.fflags_text().map(|p| p.to_vec());
        if !need_extension
            && fflags
                .as_ref()
                .is_some_and(|p| p.first().is_some_and(|&c| c != 0))
        {
            need_extension = true;
        }

        // If there are extended attributes, we need an extension.
        if !need_extension && entry_original.xattr_count() > 0 {
            need_extension = true;
        }

        // If there are sparse info, we need an extension.
        if !need_extension && sparse_count > 0 {
            need_extension = true;
        }

        let acl_types = entry_original.acl_types();

        // If there are any ACL entries, we need an extension.
        if !need_extension && acl_types != 0 {
            need_extension = true;
        }

        // If the symlink type is defined, we need an extension.
        if !need_extension && entry_main.symlink_type() > 0 {
            need_extension = true;
        }

        // Libarchive used to include these in extended headers for restricted pax format, but
        // that confused people who expected ustar-like time semantics.  So now we only include
        // them in full pax format.
        if ar.archive.archive_format != ARCHIVE_FORMAT_TAR_PAX_RESTRICTED {
            if entry_main.ctime() != 0 || entry_main.ctime_nsec() != 0 {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "ctime",
                    entry_main.ctime(),
                    entry_main.ctime_nsec() as u64,
                );
            }

            if entry_main.atime() != 0 || entry_main.atime_nsec() != 0 {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "atime",
                    entry_main.atime(),
                    entry_main.atime_nsec() as u64,
                );
            }

            // Store birth/creationtime only if it's earlier than mtime.
            if entry_main.birthtime_is_set() && entry_main.birthtime() < entry_main.mtime() {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "LIBARCHIVE.creationtime",
                    entry_main.birthtime(),
                    entry_main.birthtime_nsec() as u64,
                );
            }
        }

        // The following items are handled differently in "pax restricted" format.  In
        // particular, in "pax restricted" format they won't be added unless need_extension is
        // already set (we're already generating an extended header, so may as well include
        // these).
        if ar.archive.archive_format != ARCHIVE_FORMAT_TAR_PAX_RESTRICTED || need_extension {
            if entry_main.mtime() < 0
                || entry_main.mtime() >= ustar_max_mtime
                || entry_main.mtime_nsec() != 0
            {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "mtime",
                    entry_main.mtime(),
                    entry_main.mtime_nsec() as u64,
                );
            }

            // I use a star-compatible file flag attribute.
            let p = entry_main.fflags_text().map(|p| p.to_vec());
            if let Some(p) = p {
                if p.first().is_some_and(|&c| c != 0) {
                    add_pax_attr(&mut self.pax_header, "SCHILY.fflags", &p);
                }
            }

            // I use star-compatible ACL attributes.
            if acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
                ret = self.add_acl(
                    ar,
                    entry_original,
                    ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
                        | ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
                );
                if ret == Status::Fatal {
                    return Status::Fatal;
                }
            }
            if acl_types & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
                ret = self.add_acl(
                    ar,
                    entry_original,
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                        | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                );
                if ret == Status::Fatal {
                    return Status::Fatal;
                }
            }
            if acl_types & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT != 0 {
                ret = self.add_acl(
                    ar,
                    entry_original,
                    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
                        | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                );
                if ret == Status::Fatal {
                    return Status::Fatal;
                }
            }

            // We use GNU-tar-compatible sparse attributes.
            if sparse_count > 0 {
                add_pax_attr_int(&mut self.pax_header, "GNU.sparse.major", 1);
                add_pax_attr_int(&mut self.pax_header, "GNU.sparse.minor", 0);
                // Make sure to store the original path, since truncation to ustar limit
                // happened already.  (C quirk reproduced: with no header conversion `path` points into
                // `entry_main`'s own pathname buffer, which `set_pathname` above already
                // overwrote with the ustar-truncated name.)
                let sparse_name = if sconv.is_none() {
                    entry_main.pathname().unwrap_or(&[]).to_vec()
                } else {
                    path_v.clone()
                };
                add_pax_attr(&mut self.pax_header, "GNU.sparse.name", &sparse_name);
                add_pax_attr_int(
                    &mut self.pax_header,
                    "GNU.sparse.realsize",
                    entry_main.size(),
                );

                // Rename the file name which will be used for ustar header to a special name,
                // which GNU PAX Format 1.0 requires.
                entry_main.set_pathname(&build_gnu_sparse_name(Some(&entry_name))[..]);

                // - Make a sparse map, which will precede a file data.
                // - Get the total size of available data of sparse.
                self.sparse_map
                    .extend_from_slice(format!("{}\n", sparse_count).as_bytes());
                while let Some((soffset, slength)) = entry_main.sparse_next() {
                    self.sparse_map
                        .extend_from_slice(format!("{}\n{}\n", soffset, slength).as_bytes());
                    sparse_total = sparse_total.wrapping_add(slength as u64);
                    self.sparse_list_add(soffset, slength);
                }
            }

            // Store extended attributes.
            if self.header_xattrs(ar, entry_original) == Status::Fatal {
                return Status::Fatal;
            }

            // Store extended symlink information.
            if entry_main.symlink_type() == AE_SYMLINK_TYPE_FILE {
                add_pax_attr(&mut self.pax_header, "LIBARCHIVE.symlinktype", b"file");
            } else if entry_main.symlink_type() == AE_SYMLINK_TYPE_DIRECTORY {
                add_pax_attr(&mut self.pax_header, "LIBARCHIVE.symlinktype", b"dir");
            }
        }

        // Only regular files have data.
        if entry_main.filetype() != AE_IFREG {
            entry_main.set_size(0);
        }

        // Pax-restricted does not store data for hardlinks, in order to improve compatibility
        // with ustar.
        if ar.archive.archive_format != ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE && hardlink.is_some() {
            entry_main.set_size(0);
        }

        // XXX Full pax interchange format does permit a hardlink entry to have data associated
        // with it.  I'm not supporting that here because the client expects me to tell them
        // whether or not this format expects data for hardlinks.
        if hardlink.is_some() {
            entry_main.set_size(0);
        }

        // Save a real file size.
        let real_size = entry_main.size() as u64;
        // Overwrite a file size by the total size of sparse blocks and the size of sparse map
        // info.  That file size is the length of the data, which we will exactly store into an
        // archive file.
        if !self.sparse_map.is_empty() {
            let mapsize = self.sparse_map.len();
            self.sparse_map_padding = 0x1ff & mapsize.wrapping_neg();
            entry_main.set_size((mapsize + self.sparse_map_padding) as i64 + sparse_total as i64);
        }

        // If file size is too large, add 'size' to pax extended attrs.
        if entry_main.size() >= (1i64 << 33) {
            add_pax_attr_int(&mut self.pax_header, "size", entry_main.size());
        }

        // Format 'ustar' header for main entry.  (See the C comments on numeric extensions in
        // the main header: non-strict formatting keeps the stored file size correct.)
        let mut ustarbuff = [0u8; 512];
        if format_header_ustar(ar, &mut ustarbuff, &entry_main, -1, false, None) == Status::Fatal {
            return Status::Fatal;
        }

        // If we built any extended attributes, write that entry first.
        if !self.pax_header.is_empty() {
            let mut pax_attr_entry = Entry::new();
            let mut paxbuff = [0u8; 512];
            pax_attr_entry.set_pathname(&build_pax_attribute_name(Some(&entry_name))[..]);
            pax_attr_entry.set_size(self.pax_header.len() as i64);
            // Copy uid/gid (but clip to ustar limits).
            let mut uid = entry_main.uid();
            if uid >= 1 << 18 {
                uid = (1 << 18) - 1;
            }
            pax_attr_entry.set_uid(uid);
            let mut gid = entry_main.gid();
            if gid >= 1 << 18 {
                gid = (1 << 18) - 1;
            }
            pax_attr_entry.set_gid(gid);
            // Copy mode over (but not setuid/setgid bits).
            let mut mode = entry_main.mode();
            mode &= !0o4000; // S_ISUID
            mode &= !0o2000; // S_ISGID
            mode &= !0o1000; // S_ISVTX
            pax_attr_entry.set_mode(mode);

            // Copy uname/gname.
            pax_attr_entry.set_uname(entry_main.uname());
            pax_attr_entry.set_gname(entry_main.gname());

            // Copy mtime, but clip to ustar limits.
            let mut s = entry_main.mtime();
            if s < 0 {
                s = 0;
            }
            if s > ustar_max_mtime {
                s = ustar_max_mtime;
            }
            pax_attr_entry.set_mtime(s, 0);

            // Standard ustar doesn't support atime.
            pax_attr_entry.set_atime(0, 0);

            // Standard ustar doesn't support ctime.
            pax_attr_entry.set_ctime(0, 0);

            let r = format_header_ustar(ar, &mut paxbuff, &pax_attr_entry, b'x' as i32, true, None);

            // Note that the 'x' header shouldn't ever fail to format.
            if r < Status::Warn {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "archive_write_pax_header: 'x' header failed?!  This can't happen.\n",
                );
                return Status::Fatal;
            } else if r < ret {
                ret = r;
            }
            let r = ar.write_output(&paxbuff);
            if r != Status::Ok {
                self.sparse_list.clear();
                self.entry_bytes_remaining = 0;
                self.entry_padding = 0;
                return Status::Fatal;
            }

            self.entry_bytes_remaining = self.pax_header.len() as u64;
            self.entry_padding = 0x1ff & self.entry_bytes_remaining.wrapping_neg();

            let hdr = std::mem::take(&mut self.pax_header);
            let r = ar.write_output(&hdr);
            self.pax_header = hdr;
            if r != Status::Ok {
                // If a write fails, we're pretty much toast.
                return Status::Fatal;
            }
            // Pad out the end of the entry.
            let r = ar.write_nulls(self.entry_padding as usize);
            if r != Status::Ok {
                // If a write fails, we're pretty much toast.
                return Status::Fatal;
            }
            self.entry_bytes_remaining = 0;
            self.entry_padding = 0;
        }

        // Write the header for main entry.
        let r = ar.write_output(&ustarbuff);
        if r != Status::Ok {
            return r;
        }

        // Inform the client of the on-disk size we're using, so they can avoid unnecessarily
        // writing a body for something that we're just going to ignore.
        entry_original.set_size(real_size as i64);
        if self.sparse_list.is_empty() && real_size > 0 {
            // This is not a sparse file but we handle its data as a sparse block.
            self.sparse_list_add(0, real_size as i64);
            sparse_total = real_size;
        }
        self.entry_padding = 0x1ff & sparse_total.wrapping_neg();

        ret
    }

    /// C: `sparse_list_add` / `_sparse_list_add_block`
    fn sparse_list_add(&mut self, offset: i64, length: i64) {
        let last_offset: i64 = match self.sparse_list.back() {
            None => 0,
            Some(t) => (t.offset.wrapping_add(t.remaining)) as i64,
        };
        if last_offset < offset {
            // Add a hole block.
            self.sparse_list.push_back(SparseBlock {
                is_hole: true,
                offset: last_offset as u64,
                remaining: (offset - last_offset) as u64,
            });
        }
        // Add data block.
        self.sparse_list.push_back(SparseBlock {
            is_hole: false,
            offset: offset as u64,
            remaining: length as u64,
        });
    }

    /// C: `archive_write_pax_data`
    fn data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        // According to GNU PAX format 1.0, write a sparse map before the body.
        if !self.sparse_map.is_empty() {
            let map = std::mem::take(&mut self.sparse_map);
            let ret = ar.write_output(&map);
            if ret != Status::Ok {
                self.sparse_map = map;
                return ret as isize;
            }
            let ret = ar.write_nulls(self.sparse_map_padding);
            if ret != Status::Ok {
                self.sparse_map = map;
                return ret as isize;
            }
            // archive_string_empty: sparse_map stays empty.
        }

        let s = buff.len();
        let mut total: usize = 0;
        while total < s {
            while self.sparse_list.front().is_some_and(|b| b.remaining == 0) {
                self.sparse_list.pop_front();
            }

            let front = match self.sparse_list.front_mut() {
                None => return total as isize,
                Some(f) => f,
            };

            let p = &buff[total..];
            let mut ws = s - total;
            if ws as u64 > front.remaining {
                ws = front.remaining as usize;
            }

            if front.is_hole {
                // Current block is hole thus we do not write the body.
                front.remaining -= ws as u64;
                total += ws;
                continue;
            }

            front.remaining -= ws as u64;
            total += ws;
            let ret = ar.write_output(&p[..ws]);
            if ret != Status::Ok {
                return ret as isize;
            }
        }
        total as isize
    }

    /// C: `archive_write_pax_finish_entry`
    fn finish(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut remaining = self.entry_bytes_remaining;
        if remaining == 0 {
            while let Some(b) = self.sparse_list.pop_front() {
                if !b.is_hole {
                    remaining = remaining.wrapping_add(b.remaining);
                }
            }
        }
        let ret = ar.write_nulls(remaining.wrapping_add(self.entry_padding) as usize);
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        ret
    }
}

/// Map a `write_data` result (bytes or negative status) to a `Status` the way C's
/// `r = (int)archive_write_pax_data(...)` then `r < ARCHIVE_WARN` compares it.
fn status_of(w: isize) -> Status {
    // C: `(int)` cast of ssize_t compared with ARCHIVE_* codes; non-negative sizes never
    // compare below ARCHIVE_WARN, and `r < ret` is only true for negative codes.
    if w >= 0 {
        Status::Ok
    } else {
        match w {
            -30 => Status::Fatal,
            -25 => Status::Failed,
            -20 => Status::Warn,
            -10 => Status::Retry,
            _ => Status::Fatal,
        }
    }
}

/// `get_entry_*`: fetch a converted name; `Status::Warn` if the conversion failed.  The
/// (possibly partial) string is returned either way.
fn get_entry<'a, F>(f: F, sc: Option<&StringConv>) -> (Status, Option<Vec<u8>>)
where
    F: FnOnce(Option<&StringConv>) -> (i32, Option<std::borrow::Cow<'a, [u8]>>),
{
    let (r, p) = f(sc);
    let p = p.map(|c| c.into_owned());
    if r != 0 {
        (Status::Warn, p)
    } else {
        (Status::Ok, p)
    }
}

/// `strchr(p + from, '/')` on a C string; returns the index.
fn strchr_slash(p: &[u8], from: usize) -> Option<usize> {
    let n = cstrlen(p);
    if from > n {
        return None;
    }
    p[from..n].iter().position(|&c| c == b'/').map(|i| i + from)
}

impl FormatWriter for Pax {
    // C: archive_write_pax_options
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        let mut ret = Status::Failed;

        if key == "hdrcharset" {
            // The character-set we can use are defined in IEEE Std 1003.1-2001.
            match value {
                None | Some("") => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "pax: hdrcharset option needs a character-set name",
                    );
                }
                Some("BINARY") | Some("binary") => {
                    // Specify binary mode. We will not convert filenames, uname and gname to
                    // any charsets.
                    self.opt_binary = true;
                    ret = Status::Ok;
                }
                Some("UTF-8") => {
                    // Specify UTF-8 character-set to be used for filenames.  This is almost
                    // the test that running platform supports the string conversion.
                    match self.cache.to_charset("UTF-8", false) {
                        Ok(sc) => {
                            self.sconv_utf8 = Some(sc);
                            ret = Status::Ok;
                        }
                        Err(e) => {
                            ar.set_error(e.errno, e.message);
                            ret = Status::Fatal;
                        }
                    }
                }
                Some(_) => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "pax: invalid charset name");
                }
            }
            return Some(ret);
        } else if key == "xattrheader" {
            match value {
                None | Some("") => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "pax: xattrheader requires a value");
                }
                Some("ALL") | Some("all") => {
                    self.flags |= WRITE_LIBARCHIVE_XATTR | WRITE_SCHILY_XATTR;
                    ret = Status::Ok;
                }
                Some("SCHILY") | Some("schily") => {
                    self.flags |= WRITE_SCHILY_XATTR;
                    self.flags &= !WRITE_LIBARCHIVE_XATTR;
                    ret = Status::Ok;
                }
                Some("LIBARCHIVE") | Some("libarchive") => {
                    self.flags |= WRITE_LIBARCHIVE_XATTR;
                    self.flags &= !WRITE_SCHILY_XATTR;
                    ret = Status::Ok;
                }
                Some(_) => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "pax: invalid xattr header name");
                }
            }
            return Some(ret);
        }

        // Note: The "warn" return is just to inform the options supervisor that we didn't
        // handle it.  It will generate a suitable error if no one used this option.
        Some(Status::Warn)
    }

    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.header(ar, entry)
    }

    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.data(ar, data)
    }

    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        self.finish(ar)
    }

    // C: archive_write_pax_close: write two null blocks for the end of archive.
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        ar.write_nulls(512 * 2)
    }

    // C: archive_write_pax_free
    fn free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.pax_header = Vec::new();
        self.sparse_map = Vec::new();
        self.sparse_list.clear();
        Status::Ok
    }
}

/// C: `has_non_ASCII`
fn has_non_ascii(p: Option<&[u8]>) -> bool {
    match p {
        None => true,
        Some(p) => p.iter().take_while(|&&c| c != 0).any(|&c| c >= 128),
    }
}

/// C: `url_encode`: used by extended attribute support; encodes the name so that there will
/// be no '=' characters in the result.
fn url_encode(input: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(input.len());
    for &s in &input[..cstrlen(input)] {
        // encode any non-printable ASCII character or '%' or '='
        if !(33..=126).contains(&s) || s == b'%' || s == b'=' {
            // URL encoding is '%' followed by two hex digits
            out.push(b'%');
            out.push(HEX[((s >> 4) & 0x0f) as usize]);
            out.push(HEX[(s & 0x0f) as usize]);
        } else {
            out.push(s);
        }
    }
    out
}

/// C: `base64_encode`: encode a sequence of bytes using base-64 (no padding).
fn base64_encode(s: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity((s.len() * 4 + 2).div_ceil(3) + 1);
    for c in s.chunks(3) {
        match c.len() {
            3 => {
                let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
                out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
                out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
                out.push(DIGITS[((v >> 6) & 0x3f) as usize]);
                out.push(DIGITS[(v & 0x3f) as usize]);
            }
            // Handle final group of 1 byte (2 chars) or 2 bytes (3 chars).
            1 => {
                let v = (c[0] as u32) << 16;
                out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
                out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
            }
            _ => {
                let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8);
                out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
                out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
                out.push(DIGITS[((v >> 6) & 0x3f) as usize]);
            }
        }
    }
    out
}

/// C: `get_ustar_max_mtime`.  The mtime field in the ustar header can support 33 bits.
fn get_ustar_max_mtime() -> i64 {
    0x1_ffff_ffff
}

/// C: `build_ustar_entry_name`
///
/// We need a valid name for the regular 'ustar' entry.  This routine tries to hack something
/// more-or-less reasonable.  The approach preserves leading dir names by working with four
/// sections: 1) "prefix" directory names, 2) "suffix" directory names, 3) inserted dir name
/// (optional), 4) filename.  See the C comment for the exact requirements.
fn build_ustar_entry_name(src: &[u8], src_length: usize, insert: Option<&[u8]>) -> Vec<u8> {
    // Reads of the source behave like C string reads: out of range reads see NUL.
    let at = |i: isize| -> u8 {
        if i >= 0 && (i as usize) < src.len() {
            src[i as usize]
        } else {
            0
        }
    };
    let slice = |a: isize, b: isize| -> Vec<u8> {
        let mut v = Vec::new();
        let mut i = a.max(0);
        while i < b {
            v.push(at(i));
            i += 1;
        }
        v
    };

    let mut need_slash = false; // Was there a trailing slash?
    let mut suffix_length: isize = 98; // 99 - 1 for trailing slash

    // Length of additional dir element to be added.
    let insert_length: isize = match insert {
        None => 0,
        // +2 here allows for '/' before and after the insert.
        Some(i) => (i.len() + 2) as isize,
    };

    // Step 0: Quick bailout in a common case.
    if src_length < 100 && insert.is_none() {
        let n = src[..src_length.min(src.len())]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(src_length.min(src.len()));
        return src[..n].to_vec();
    }

    // Step 1: Locate filename and enforce the length restriction.
    let mut filename_end: isize = src_length as isize;
    // Remove trailing '/' chars and '/.' pairs.
    loop {
        if filename_end > 0 && at(filename_end - 1) == b'/' {
            filename_end -= 1;
            need_slash = true; // Remember to restore trailing '/'.
            continue;
        }
        if filename_end > 1 && at(filename_end - 1) == b'.' && at(filename_end - 2) == b'/' {
            filename_end -= 2;
            need_slash = true; // "foo/." will become "foo/"
            continue;
        }
        break;
    }
    if need_slash {
        suffix_length -= 1;
    }
    // Find start of filename.
    let mut filename: isize = filename_end - 1;
    while filename > 0 && at(filename) != b'/' {
        filename -= 1;
    }
    if at(filename) == b'/' && filename < filename_end - 1 {
        filename += 1;
    }
    // Adjust filename_end so that filename + insert fits in 99 chars.
    suffix_length -= insert_length;
    if filename_end > filename + suffix_length {
        filename_end = filename + suffix_length;
    }
    // Calculate max size for "suffix" section (#3 above).
    suffix_length -= filename_end - filename;

    // Step 2: Locate the "prefix" section of the dirname, including trailing '/'.
    let prefix: isize = 0;
    let mut prefix_end: isize = prefix + 154; // 155 - 1 for trailing /
    if prefix_end > filename {
        prefix_end = filename;
    }
    while prefix_end > prefix && at(prefix_end) != b'/' {
        prefix_end -= 1;
    }
    if prefix_end < filename && at(prefix_end) == b'/' {
        prefix_end += 1;
    }

    // Step 3: Locate the "suffix" section of the dirname, including trailing '/'.
    let suffix: isize = prefix_end;
    let mut suffix_end: isize = suffix + suffix_length; // Enforce limit.
    if suffix_end > filename {
        suffix_end = filename;
    }
    if suffix_end < suffix {
        suffix_end = suffix;
    }
    while suffix_end > suffix && at(suffix_end) != b'/' {
        suffix_end -= 1;
    }
    if suffix_end < filename && at(suffix_end) == b'/' {
        suffix_end += 1;
    }

    // Step 4: Build the new name.
    let mut dest: Vec<u8> = Vec::new();
    if prefix_end > prefix {
        dest.extend(slice(prefix, prefix_end));
    }
    if suffix_end > suffix {
        dest.extend(slice(suffix, suffix_end));
    }
    if let Some(ins) = insert {
        // Note: assume insert does not have leading or trailing '/'
        dest.extend_from_slice(ins);
        dest.push(b'/');
    }
    dest.extend(slice(filename, filename_end));
    if need_slash {
        dest.push(b'/');
    }
    // strncpy/strcpy semantics: the result is a C string.
    let n = cstrlen(&dest);
    dest.truncate(n);
    dest
}

/// Prune final '/' and "/." elements; returns the new end offset (C: loop shared by
/// `build_pax_attribute_name` and `build_gnu_sparse_name`).
fn prune_end(src: &[u8]) -> usize {
    let mut p = src.len();
    loop {
        // Ends in "/", remove the '/'
        if p > 0 && src[p - 1] == b'/' {
            p -= 1;
            continue;
        }
        // Ends in "/.", remove the '.'
        if p > 1 && src[p - 1] == b'.' && src[p - 2] == b'/' {
            p -= 1;
            continue;
        }
        break;
    }
    p
}

/// C: `build_pax_attribute_name`
///
/// The ustar header for the pax extended attributes must have a reasonable name; this uses
/// the simpler 'dirname'/PaxHeader/'filename' form (no pid).
fn build_pax_attribute_name(src: Option<&[u8]>) -> Vec<u8> {
    // Handle the null filename case.
    let src = match src {
        Some(s) if !s.is_empty() && s[0] != 0 => &s[..cstrlen(s)],
        _ => return b"PaxHeader/blank".to_vec(),
    };

    // Prune final '/' and other unwanted final elements.
    let p = prune_end(src);

    // Pathological case: After above, there was nothing left.  This includes "/." "/./."
    // "/.//./." etc.
    if p == 0 {
        return b"/PaxHeader/rootdir".to_vec();
    }

    // Convert unadorned "." into a suitable filename.
    if src[0] == b'.' && p == 1 {
        return b"PaxHeader/currentdir".to_vec();
    }

    // General case: build a ustar-compatible name adding "/PaxHeader/".
    build_ustar_entry_name(src, p, Some(b"PaxHeader"))
}

/// C: `build_gnu_sparse_name`
///
/// GNU PAX Format 1.0 requires the special name `<dir>/GNUSparseFile.<pid>/<original file
/// name>`; the pid is always 0 here.
fn build_gnu_sparse_name(src: Option<&[u8]>) -> Vec<u8> {
    // Handle the null filename case.
    let src = match src {
        Some(s) if !s.is_empty() && s[0] != 0 => &s[..cstrlen(s)],
        _ => return b"GNUSparseFile/blank".to_vec(),
    };

    // Prune final '/' and other unwanted final elements.
    let p = prune_end(src);

    // General case: build a ustar-compatible name adding "/GNUSparseFile/".
    build_ustar_entry_name(src, p, Some(b"GNUSparseFile.0"))
}
