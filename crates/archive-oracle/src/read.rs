//! Reader wrapper: drives the C `archive_read_*` API over a memory buffer and records everything.

use crate::ffi::*;
use crate::types::*;
use std::ffi::{CStr, CString};
use std::ptr;

pub(crate) unsafe fn cstr(p: *const c_char) -> Option<Bytes> {
    if p.is_null() {
        None
    } else {
        // SAFETY: caller passes a NUL-terminated C string owned by libarchive.
        Some(Bytes(CStr::from_ptr(p).to_bytes().to_vec()))
    }
}

unsafe fn wstr(p: *const wchar_t) -> Option<Vec<u32>> {
    if p.is_null() {
        return None;
    }
    let mut v = Vec::new();
    let mut i = 0;
    // SAFETY: p is a NUL-terminated wide string owned by the entry.
    while *p.add(i) != 0 {
        v.push(*p.add(i) as u32);
        i += 1;
    }
    Some(v)
}

pub(crate) unsafe fn status(a: *mut archive, code: i32) -> Status {
    Status {
        code,
        errno: archive_errno(a),
        message: cstr(archive_error_string(a)),
    }
}

fn cs(s: &str) -> CString {
    CString::new(s).expect("interior NUL in oracle argument")
}

/// `archive_version_details()` of the oracle build.
pub fn version_details() -> String {
    // SAFETY: returns a static string.
    unsafe {
        cstr(archive_version_details())
            .map(|b| b.lossy())
            .unwrap_or_default()
    }
}

unsafe fn ts(sec: i64, nsec: c_long, set: bool) -> Option<Timespec> {
    if set {
        Some(Timespec {
            sec,
            nsec: nsec as i64,
        })
    } else {
        None
    }
}

/// Read every observable field of an entry.
///
/// # Safety
/// `e` must be a valid `archive_entry`.
pub(crate) unsafe fn entry_record(e: *mut archive_entry) -> EntryRecord {
    let mut r = EntryRecord {
        pathname: StrField {
            mbs: cstr(archive_entry_pathname(e)),
            utf8: cstr(archive_entry_pathname_utf8(e)),
            wide: wstr(archive_entry_pathname_w(e)),
        },
        sourcepath: StrField {
            mbs: cstr(archive_entry_sourcepath(e)),
            utf8: None,
            wide: wstr(archive_entry_sourcepath_w(e)),
        },
        hardlink: StrField {
            mbs: cstr(archive_entry_hardlink(e)),
            utf8: cstr(archive_entry_hardlink_utf8(e)),
            wide: wstr(archive_entry_hardlink_w(e)),
        },
        symlink: StrField {
            mbs: cstr(archive_entry_symlink(e)),
            utf8: cstr(archive_entry_symlink_utf8(e)),
            wide: wstr(archive_entry_symlink_w(e)),
        },
        uname: StrField {
            mbs: cstr(archive_entry_uname(e)),
            utf8: cstr(archive_entry_uname_utf8(e)),
            wide: wstr(archive_entry_uname_w(e)),
        },
        gname: StrField {
            mbs: cstr(archive_entry_gname(e)),
            utf8: cstr(archive_entry_gname_utf8(e)),
            wide: wstr(archive_entry_gname_w(e)),
        },
        filetype: archive_entry_filetype(e) as u32,
        mode: archive_entry_mode(e) as u32,
        perm: archive_entry_perm(e) as u32,
        strmode: cstr(archive_entry_strmode(e)).unwrap_or_default(),
        uid: archive_entry_uid(e),
        gid: archive_entry_gid(e),
        ..Default::default()
    };
    if archive_entry_size_is_set(e) != 0 {
        r.size = Some(archive_entry_size(e));
    }
    r.atime = ts(
        archive_entry_atime(e),
        archive_entry_atime_nsec(e),
        archive_entry_atime_is_set(e) != 0,
    );
    r.birthtime = ts(
        archive_entry_birthtime(e),
        archive_entry_birthtime_nsec(e),
        archive_entry_birthtime_is_set(e) != 0,
    );
    r.ctime = ts(
        archive_entry_ctime(e),
        archive_entry_ctime_nsec(e),
        archive_entry_ctime_is_set(e) != 0,
    );
    r.mtime = ts(
        archive_entry_mtime(e),
        archive_entry_mtime_nsec(e),
        archive_entry_mtime_is_set(e) != 0,
    );
    if archive_entry_dev_is_set(e) != 0 {
        r.dev = Some(archive_entry_dev(e) as u64);
    }
    r.devmajor = archive_entry_devmajor(e) as u64;
    r.devminor = archive_entry_devminor(e) as u64;
    if archive_entry_ino_is_set(e) != 0 {
        r.ino = Some(archive_entry_ino64(e));
    }
    r.nlink = archive_entry_nlink(e);
    r.rdev = archive_entry_rdev(e) as u64;
    r.rdevmajor = archive_entry_rdevmajor(e) as u64;
    r.rdevminor = archive_entry_rdevminor(e) as u64;
    let (mut set, mut clr): (c_ulong, c_ulong) = (0, 0);
    archive_entry_fflags(e, &mut set, &mut clr);
    r.fflags_set = set as u64;
    r.fflags_clear = clr as u64;
    r.fflags_text = cstr(archive_entry_fflags_text(e));
    r.is_data_encrypted = archive_entry_is_data_encrypted(e) != 0;
    r.is_metadata_encrypted = archive_entry_is_metadata_encrypted(e) != 0;
    r.is_encrypted = archive_entry_is_encrypted(e) != 0;
    r.symlink_type = archive_entry_symlink_type(e);

    archive_entry_xattr_reset(e);
    loop {
        let (mut name, mut val, mut len): (*const c_char, *const c_void, usize) =
            (ptr::null(), ptr::null(), 0);
        if archive_entry_xattr_next(e, &mut name, &mut val, &mut len) != ARCHIVE_OK {
            break;
        }
        let v = if val.is_null() || len == 0 {
            Vec::new()
        } else {
            // SAFETY: libarchive guarantees `len` readable bytes at `val`.
            std::slice::from_raw_parts(val as *const u8, len).to_vec()
        };
        r.xattrs.push((cstr(name).unwrap_or_default(), Bytes(v)));
    }
    archive_entry_sparse_reset(e);
    loop {
        let (mut off, mut len): (i64, i64) = (0, 0);
        if archive_entry_sparse_next(e, &mut off, &mut len) != ARCHIVE_OK {
            break;
        }
        r.sparse.push((off, len));
    }
    for (name, ty, n) in [
        ("md5", ARCHIVE_ENTRY_DIGEST_MD5, 16usize),
        ("rmd160", ARCHIVE_ENTRY_DIGEST_RMD160, 20),
        ("sha1", ARCHIVE_ENTRY_DIGEST_SHA1, 20),
        ("sha256", ARCHIVE_ENTRY_DIGEST_SHA256, 32),
        ("sha384", ARCHIVE_ENTRY_DIGEST_SHA384, 48),
        ("sha512", ARCHIVE_ENTRY_DIGEST_SHA512, 64),
    ] {
        let p = archive_entry_digest(e, ty);
        // SAFETY: a non-NULL digest pointer addresses `n` bytes inside the entry.
        let d = if p.is_null() {
            None
        } else {
            Some(std::slice::from_raw_parts(p, n).to_vec())
        };
        r.digests.push((name, d));
    }
    // ACL
    r.acl.types = archive_entry_acl_types(e);
    let all = ARCHIVE_ENTRY_ACL_TYPE_ACCESS
        | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
        | ARCHIVE_ENTRY_ACL_TYPE_NFS4;
    archive_entry_acl_reset(e, all);
    loop {
        let (mut t, mut p, mut tag, mut q): (c_int, c_int, c_int, c_int) = (0, 0, 0, 0);
        let mut name: *const c_char = ptr::null();
        if archive_entry_acl_next(e, all, &mut t, &mut p, &mut tag, &mut q, &mut name) != ARCHIVE_OK
        {
            break;
        }
        r.acl.entries.push(AclEntry {
            atype: t,
            permset: p,
            tag,
            qual: q,
            name: cstr(name),
        });
    }
    for (flags, slot) in [
        (
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
            0,
        ),
        (ARCHIVE_ENTRY_ACL_TYPE_NFS4, 1),
    ] {
        let mut len: isize = 0;
        let p = archive_entry_acl_to_text(e, &mut len, flags);
        let t = if p.is_null() {
            None
        } else {
            let v = cstr(p);
            // SAFETY: the text is malloc'd and owned by the caller (archive_entry_acl.3).
            libc::free(p as *mut c_void);
            v
        };
        if slot == 0 {
            r.acl.text_posix1e = t;
        } else {
            r.acl.text_nfs4 = t;
        }
    }
    let mut mlen: usize = 0;
    let m = archive_entry_mac_metadata(e, &mut mlen);
    if !m.is_null() {
        // SAFETY: `mlen` readable bytes at `m`.
        r.mac_metadata = Some(Bytes(
            std::slice::from_raw_parts(m as *const u8, mlen).to_vec(),
        ));
    }
    r
}

macro_rules! sup {
    ($a:expr, $name:expr, $( $s:literal => $f:ident ),+ $(,)?) => {
        match $name {
            $( $s => $f($a), )+
            other => panic!("archive-oracle: unknown name {other:?}"),
        }
    };
}

unsafe fn support_format(a: *mut archive, name: &str) -> c_int {
    sup!(a, name,
        "all" => archive_read_support_format_all,
        "7zip" => archive_read_support_format_7zip,
        "ar" => archive_read_support_format_ar,
        "cab" => archive_read_support_format_cab,
        "cpio" => archive_read_support_format_cpio,
        "empty" => archive_read_support_format_empty,
        "gnutar" => archive_read_support_format_gnutar,
        "iso9660" => archive_read_support_format_iso9660,
        "lha" => archive_read_support_format_lha,
        "mtree" => archive_read_support_format_mtree,
        "rar" => archive_read_support_format_rar,
        "rar5" => archive_read_support_format_rar5,
        "raw" => archive_read_support_format_raw,
        "tar" => archive_read_support_format_tar,
        "warc" => archive_read_support_format_warc,
        "xar" => archive_read_support_format_xar,
        "zip" => archive_read_support_format_zip,
        "zip_seekable" => archive_read_support_format_zip_seekable,
        "zip_streamable" => archive_read_support_format_zip_streamable,
    )
}

unsafe fn support_filter(a: *mut archive, name: &str) -> c_int {
    sup!(a, name,
        "all" => archive_read_support_filter_all,
        "bzip2" => archive_read_support_filter_bzip2,
        "compress" => archive_read_support_filter_compress,
        "gzip" => archive_read_support_filter_gzip,
        "grzip" => archive_read_support_filter_grzip,
        "lrzip" => archive_read_support_filter_lrzip,
        "lz4" => archive_read_support_filter_lz4,
        "lzip" => archive_read_support_filter_lzip,
        "lzma" => archive_read_support_filter_lzma,
        "lzop" => archive_read_support_filter_lzop,
        "none" => archive_read_support_filter_none,
        "rpm" => archive_read_support_filter_rpm,
        "uu" => archive_read_support_filter_uu,
        "xz" => archive_read_support_filter_xz,
        "zstd" => archive_read_support_filter_zstd,
    )
}

/// `(data, blocks, error)` of one entry.
type EntryData = (Vec<u8>, Vec<(i64, Vec<u8>)>, Option<Status>);

/// Read the data of the current entry as `mode` says; returns `(data, blocks, error)`.
unsafe fn read_entry_data(a: *mut archive, mode: DataMode) -> EntryData {
    let mut data = Vec::new();
    let mut blocks = Vec::new();
    match mode {
        DataMode::None => (data, blocks, None),
        DataMode::Blocks => {
            let mut pos: i64 = 0;
            for _ in 0..4_000_000 {
                let mut buf: *const c_void = ptr::null();
                let mut len: usize = 0;
                let mut off: i64 = 0;
                let rc = archive_read_data_block(a, &mut buf, &mut len, &mut off);
                if rc == ARCHIVE_EOF {
                    return (data, blocks, None);
                }
                if rc != ARCHIVE_OK {
                    return (data, blocks, Some(status(a, rc)));
                }
                // SAFETY: on ARCHIVE_OK `len` bytes at `buf` are valid until the next call.
                let b = if len == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(buf as *const u8, len).to_vec()
                };
                if off > pos {
                    data.resize(data.len() + (off - pos) as usize, 0);
                    pos = off;
                }
                pos += len as i64;
                data.extend_from_slice(&b);
                blocks.push((off, b));
            }
            (
                data,
                blocks,
                Some(Status {
                    code: -1000,
                    errno: 0,
                    message: Some("oracle: block loop cap".into()),
                }),
            )
        }
        DataMode::Read(n) => {
            let mut buf = vec![0u8; n.max(1)];
            for _ in 0..4_000_000 {
                let rc = archive_read_data(a, buf.as_mut_ptr() as *mut c_void, buf.len());
                if rc == 0 {
                    return (data, blocks, None);
                }
                if rc < 0 {
                    return (data, blocks, Some(status(a, rc as i32)));
                }
                data.extend_from_slice(&buf[..rc as usize]);
            }
            (
                data,
                blocks,
                Some(Status {
                    code: -1000,
                    errno: 0,
                    message: Some("oracle: read loop cap".into()),
                }),
            )
        }
    }
}

/// Read a whole archive from memory with the C library and record everything observable.
pub fn read_archive(bytes: &[u8], opts: &ReadOptions) -> ReadReport {
    let mut rep = ReadReport::default();
    // SAFETY: straightforward use of the C API; every pointer passed is valid for the call, and the
    // archive handle is freed exactly once at the end.
    unsafe {
        let a = archive_read_new();
        assert!(!a.is_null(), "archive_read_new returned NULL");
        macro_rules! chk {
            ($label:expr, $rc:expr) => {{
                let rc: c_int = $rc;
                if rc != ARCHIVE_OK {
                    rep.setup_errors.push(($label.to_string(), status(a, rc)));
                }
                rc
            }};
        }
        if opts.filters.is_empty() {
            chk!("support_filter all", archive_read_support_filter_all(a));
        }
        for f in &opts.filters {
            chk!(format!("support_filter {f}"), support_filter(a, f));
        }
        if opts.formats.is_empty() {
            chk!("support_format all", archive_read_support_format_all(a));
        }
        for f in &opts.formats {
            chk!(format!("support_format {f}"), support_format(a, f));
        }
        for p in &opts.passphrases {
            let c = cs(p);
            chk!("add_passphrase", archive_read_add_passphrase(a, c.as_ptr()));
        }
        for o in &opts.options {
            let c = cs(o);
            chk!(
                format!("set_options {o}"),
                archive_read_set_options(a, c.as_ptr())
            );
        }
        if let Some(code) = opts.set_format {
            chk!("set_format", archive_read_set_format(a, code));
        }
        let ptr_ = if bytes.is_empty() {
            ptr::NonNull::<u8>::dangling().as_ptr() as *const c_void
        } else {
            bytes.as_ptr() as *const c_void
        };
        let orc = match opts.chunk_size {
            None => archive_read_open_memory(a, ptr_, bytes.len()),
            Some(c) => archive_read_open_memory2(a, ptr_, bytes.len(), c),
        };
        let opened = chk!("open_memory", orc) == ARCHIVE_OK;
        if opened {
            let shared = if opts.header2 {
                archive_entry_new()
            } else {
                ptr::null_mut()
            };
            let mut calls = 0usize;
            loop {
                calls += 1;
                if calls > opts.max_entries {
                    rep.end = Status {
                        code: -1001,
                        errno: 0,
                        message: Some("oracle: max_entries reached".into()),
                    };
                    break;
                }
                let mut e: *mut archive_entry = ptr::null_mut();
                let rc = if opts.header2 {
                    e = shared;
                    archive_read_next_header2(a, e)
                } else {
                    archive_read_next_header(a, &mut e)
                };
                if rc == ARCHIVE_EOF || rc == ARCHIVE_FATAL {
                    rep.end = status(a, rc);
                    break;
                }
                let mut re = ReadEntry {
                    header: status(a, rc),
                    ..Default::default()
                };
                if !e.is_null() {
                    re.entry = entry_record(e);
                }
                re.format_code = archive_format(a);
                re.format_name = cstr(archive_format_name(a));
                let (d, b, err) = read_entry_data(a, opts.data_mode);
                re.data = d;
                re.blocks = b;
                re.data_error = err;
                let fatal = re
                    .data_error
                    .as_ref()
                    .is_some_and(|s| s.code == ARCHIVE_FATAL);
                rep.entries.push(re);
                if fatal {
                    rep.end = status(a, ARCHIVE_FATAL);
                    break;
                }
            }
            if !shared.is_null() {
                archive_entry_free(shared);
            }
            rep.format_code = archive_format(a);
            rep.format_name = cstr(archive_format_name(a));
            let n = archive_filter_count(a);
            for i in 0..n {
                rep.filters
                    .push((archive_filter_code(a, i), cstr(archive_filter_name(a, i))));
            }
            rep.file_count = archive_file_count(a);
        } else {
            rep.end = rep
                .setup_errors
                .last()
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
        }
        let crc = archive_read_close(a);
        rep.close = status(a, crc);
        archive_read_free(a);
    }
    rep
}
