//! Differential-test glue for the cpio / ar / warc / shar / raw formats: runs the Rust port
//! (crate `archive`) and fills the same `archive_oracle` report types the C oracle produces.
//!
//! The oracle crate links the C library; the port is plain Rust, so one test binary holds both.

use archive::entry::acl::{
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};
use archive::entry::{Entry, AE_SET_SYMLINK};
use archive::error::Status as PStatus;
use archive::read::format::{ar as rar, cpio as rcpio, warc as rwarc};
use archive::{ArchiveRead, ArchiveWrite, WriteSink};
use archive_oracle::*;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub mod gen;
pub mod uu;

/// The oracle process never calls `setlocale`, so it runs in the C locale: make the port match.
pub fn init() {
    archive::string::set_locale(archive::string::Locale::C);
}

/// Directory holding the upstream `.uu` reference files.
pub fn upstream_test_dir() -> PathBuf {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("LIBARCHIVE_RS_ORACLE_SRC") {
        cands.push(PathBuf::from(p).join("libarchive/test"));
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    cands.push(manifest.join("../../oracle/libarchive/libarchive/test"));
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        cands.push(home.join("curiva/libarchive-rs/oracle/libarchive/libarchive/test"));
        cands.push(home.join("curiva/libarchive-rs-oracle-src/libarchive/libarchive/test"));
    }
    for c in &cands {
        if c.is_dir() {
            return c.clone();
        }
    }
    panic!("upstream test directory not found; tried {cands:?}");
}

fn bytes_opt(s: Option<&[u8]>) -> Option<Bytes> {
    s.map(|b| Bytes(b.to_vec()))
}

fn pstatus(code: PStatus, a: &archive::Archive) -> archive_oracle::Status {
    status_i(code as i32, a)
}

fn status_i(code: i32, a: &archive::Archive) -> archive_oracle::Status {
    archive_oracle::Status {
        code,
        errno: a.errno(),
        message: a.error_string().map(|s| Bytes(s.as_bytes().to_vec())),
    }
}

fn ts(sec: i64, nsec: i64, set: bool) -> Option<Timespec> {
    if set {
        Some(Timespec { sec, nsec })
    } else {
        None
    }
}

/// Every observable field of a port entry (mirrors the oracle's `entry_record`).
pub fn entry_record(e: &mut Entry) -> EntryRecord {
    let mut r = EntryRecord {
        pathname: StrField {
            mbs: bytes_opt(e.pathname()),
            utf8: bytes_opt(e.pathname_utf8()),
            wide: e.pathname_w().map(|w| w.to_vec()),
        },
        sourcepath: StrField {
            mbs: bytes_opt(e.sourcepath()),
            utf8: None,
            wide: e.sourcepath_w().map(|w| w.to_vec()),
        },
        hardlink: StrField {
            mbs: bytes_opt(e.hardlink()),
            utf8: bytes_opt(e.hardlink_utf8()),
            wide: e.hardlink_w().map(|w| w.to_vec()),
        },
        symlink: StrField {
            mbs: bytes_opt(e.symlink()),
            utf8: bytes_opt(e.symlink_utf8()),
            wide: e.symlink_w().map(|w| w.to_vec()),
        },
        uname: StrField {
            mbs: bytes_opt(e.uname()),
            utf8: bytes_opt(e.uname_utf8()),
            wide: e.uname_w().map(|w| w.to_vec()),
        },
        gname: StrField {
            mbs: bytes_opt(e.gname()),
            utf8: bytes_opt(e.gname_utf8()),
            wide: e.gname_w().map(|w| w.to_vec()),
        },
        filetype: e.filetype(),
        mode: e.mode(),
        perm: e.perm(),
        strmode: Bytes(e.strmode().to_vec()),
        uid: e.uid(),
        gid: e.gid(),
        ..Default::default()
    };
    if e.size_is_set() {
        r.size = Some(e.size());
    }
    r.atime = ts(e.atime(), e.atime_nsec(), e.atime_is_set());
    r.birthtime = ts(e.birthtime(), e.birthtime_nsec(), e.birthtime_is_set());
    r.ctime = ts(e.ctime(), e.ctime_nsec(), e.ctime_is_set());
    r.mtime = ts(e.mtime(), e.mtime_nsec(), e.mtime_is_set());
    if e.dev_is_set() {
        r.dev = Some(e.dev());
    }
    r.devmajor = e.devmajor();
    r.devminor = e.devminor();
    if e.ino_is_set() {
        r.ino = Some(e.ino64());
    }
    r.nlink = e.nlink();
    r.rdev = e.rdev();
    r.rdevmajor = e.rdevmajor();
    r.rdevminor = e.rdevminor();
    let (set, clr) = e.fflags();
    r.fflags_set = set;
    r.fflags_clear = clr;
    r.fflags_text = bytes_opt(e.fflags_text());
    r.is_data_encrypted = e.is_data_encrypted();
    r.is_metadata_encrypted = e.is_metadata_encrypted();
    r.is_encrypted = e.is_encrypted() != 0;
    r.symlink_type = e.symlink_type();
    e.xattr_reset();
    while let Some((n, v)) = e.xattr_next() {
        r.xattrs.push((Bytes(n.to_vec()), Bytes(v.to_vec())));
    }
    e.sparse_reset();
    while let Some((o, l)) = e.sparse_next() {
        r.sparse.push((o, l));
    }
    for (name, ty) in [
        ("md5", archive::entry::ARCHIVE_ENTRY_DIGEST_MD5),
        ("rmd160", archive::entry::ARCHIVE_ENTRY_DIGEST_RMD160),
        ("sha1", archive::entry::ARCHIVE_ENTRY_DIGEST_SHA1),
        ("sha256", archive::entry::ARCHIVE_ENTRY_DIGEST_SHA256),
        ("sha384", archive::entry::ARCHIVE_ENTRY_DIGEST_SHA384),
        ("sha512", archive::entry::ARCHIVE_ENTRY_DIGEST_SHA512),
    ] {
        r.digests.push((name, e.digest(ty).map(|d| d.to_vec())));
    }
    r.acl.types = e.acl_types();
    let all = ARCHIVE_ENTRY_ACL_TYPE_ACCESS
        | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
        | ARCHIVE_ENTRY_ACL_TYPE_NFS4;
    e.acl_reset(all);
    loop {
        let (rc, item) = e.acl_next(all);
        if rc != 0 {
            break;
        }
        r.acl.entries.push(AclEntry {
            atype: item.type_,
            permset: item.permset,
            tag: item.tag,
            qual: item.id,
            name: bytes_opt(item.name),
        });
    }
    r.acl.text_posix1e = e
        .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
        .map(Bytes);
    r.acl.text_nfs4 = e.acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_NFS4).map(Bytes);
    r.mac_metadata = bytes_opt(e.mac_metadata());
    r
}

fn support_port_format(ar: &mut ArchiveRead, name: &str) -> PStatus {
    match name {
        "all" => ar.support_format_all(),
        "cpio" => rcpio::support(ar),
        "ar" => rar::support(ar),
        "warc" => rwarc::support(ar),
        "raw" => archive::read::format::raw::support(ar),
        "empty" => archive::read::format::empty::support(ar),
        other => panic!("cpio-difftest: format {other:?} not wired in the port adapter"),
    }
}

/// Read a whole archive from memory with the port and record everything observable
/// (same shape and call order as `archive_oracle::read_archive`).
pub fn port_read_archive(bytes: &[u8], opts: &ReadOptions) -> ReadReport {
    init();
    let mut rep = ReadReport::default();
    let mut ar = ArchiveRead::new();
    macro_rules! chk {
        ($label:expr, $rc:expr) => {{
            let rc: PStatus = $rc;
            if rc != PStatus::Ok {
                rep.setup_errors
                    .push(($label.to_string(), pstatus(rc, &ar.archive)));
            }
            rc
        }};
    }
    if opts.filters.is_empty() {
        let rc = ar.support_filter_all();
        chk!("support_filter all", rc);
    }
    for f in &opts.filters {
        if f != "none" {
            panic!("cpio-difftest: filter {f:?} not wired in the port adapter");
        }
    }
    if opts.formats.is_empty() {
        let rc = ar.support_format_all();
        chk!("support_format all", rc);
    }
    for f in &opts.formats {
        let rc = support_port_format(&mut ar, f);
        chk!(format!("support_format {f}"), rc);
    }
    for o in &opts.options {
        let rc = ar.set_options(Some(o));
        chk!(format!("set_options {o}"), rc);
    }
    if let Some(code) = opts.set_format {
        let rc = ar.set_format(code);
        chk!("set_format", rc);
    }
    let orc = match opts.chunk_size {
        None => ar.open_memory(bytes.to_vec()),
        Some(c) => ar.open_memory2(bytes.to_vec(), c),
    };
    let opened = chk!("open_memory", orc) == PStatus::Ok;
    if opened {
        let mut shared = Entry::new();
        let mut calls = 0usize;
        loop {
            calls += 1;
            if calls > opts.max_entries {
                rep.end = archive_oracle::Status {
                    code: -1001,
                    errno: 0,
                    message: Some("oracle: max_entries reached".into()),
                };
                break;
            }
            let rc = if opts.header2 {
                ar.next_header2(&mut shared)
            } else {
                // the entry is owned by the reader; copy it out for recording
                let (rc, e) = ar.next_header();
                shared = e.clone();
                rc
            };
            if rc == PStatus::Eof || rc == PStatus::Fatal {
                rep.end = pstatus(rc, &ar.archive);
                break;
            }
            let mut re = ReadEntry {
                header: pstatus(rc, &ar.archive),
                ..Default::default()
            };
            re.entry = entry_record(&mut shared);
            re.format_code = ar.archive.archive_format;
            re.format_name = ar
                .archive
                .archive_format_name
                .as_deref()
                .map(|s| Bytes(s.as_bytes().to_vec()));
            read_entry_data(&mut ar, opts.data_mode, &mut re);
            let fatal = re.data_error.as_ref().is_some_and(|s| s.code == -30);
            rep.entries.push(re);
            if fatal {
                rep.end = pstatus(PStatus::Fatal, &ar.archive);
                break;
            }
        }
        rep.format_code = ar.archive.archive_format;
        rep.format_name = ar
            .archive
            .archive_format_name
            .as_deref()
            .map(|s| Bytes(s.as_bytes().to_vec()));
        for i in 0..ar.filter_count() {
            rep.filters.push((
                ar.filter_code(i),
                ar.filter_name(i).map(|s| Bytes(s.as_bytes().to_vec())),
            ));
        }
        rep.file_count = ar.archive.file_count;
    } else {
        rep.end = rep
            .setup_errors
            .last()
            .map(|(_, s)| s.clone())
            .unwrap_or_default();
    }
    let crc = ar.close();
    rep.close = pstatus(crc, &ar.archive);
    rep
}

fn read_entry_data(ar: &mut ArchiveRead, mode: DataMode, re: &mut ReadEntry) {
    match mode {
        DataMode::None => {}
        DataMode::Blocks => {
            let mut pos: i64 = 0;
            for _ in 0..4_000_000 {
                let (rc, buf, off) = ar.read_data_block();
                let b = buf.to_vec();
                if rc == PStatus::Eof {
                    return;
                }
                if rc != PStatus::Ok {
                    re.data_error = Some(pstatus(rc, &ar.archive));
                    return;
                }
                if off > pos {
                    re.data.resize(re.data.len() + (off - pos) as usize, 0);
                    pos = off;
                }
                pos += b.len() as i64;
                re.data.extend_from_slice(&b);
                re.blocks.push((off, b));
            }
            re.data_error = Some(archive_oracle::Status {
                code: -1000,
                errno: 0,
                message: Some("oracle: block loop cap".into()),
            });
        }
        DataMode::Read(n) => {
            let mut buf = vec![0u8; n.max(1)];
            for _ in 0..4_000_000 {
                let rc = ar.read_data(&mut buf);
                if rc == 0 {
                    return;
                }
                if rc < 0 {
                    re.data_error = Some(status_i(rc as i32, &ar.archive));
                    return;
                }
                re.data.extend_from_slice(&buf[..rc as usize]);
            }
            re.data_error = Some(archive_oracle::Status {
                code: -1000,
                errno: 0,
                message: Some("oracle: read loop cap".into()),
            });
        }
    }
}

/// Build a port `Entry` from a description (mirrors the oracle's `build_entry`).
pub fn build_entry(s: &EntrySpec) -> Entry {
    let mut e = Entry::new();
    e.set_filetype(s.filetype);
    e.set_perm(s.perm);
    if let Some(p) = &s.pathname {
        e.set_pathname(&p.0[..]);
    }
    if let Some(p) = &s.hardlink {
        e.set_hardlink(&p.0[..]);
    }
    if let Some(p) = &s.symlink {
        e.set_symlink(&p.0[..]);
    }
    if let Some(t) = s.symlink_type {
        e.set_symlink_type(t);
    }
    e.set_uid(s.uid);
    e.set_gid(s.gid);
    if let Some(p) = &s.uname {
        e.set_uname(&p.0[..]);
    }
    if let Some(p) = &s.gname {
        e.set_gname(&p.0[..]);
    }
    match s.size {
        Some(n) => e.set_size(n),
        None => e.unset_size(),
    }
    if let Some(t) = s.atime {
        e.set_atime(t.sec, t.nsec);
    }
    if let Some(t) = s.birthtime {
        e.set_birthtime(t.sec, t.nsec);
    }
    if let Some(t) = s.ctime {
        e.set_ctime(t.sec, t.nsec);
    }
    if let Some(t) = s.mtime {
        e.set_mtime(t.sec, t.nsec);
    }
    if let Some(d) = s.dev {
        e.set_dev(d);
    }
    if let Some(i) = s.ino {
        e.set_ino64(i);
    }
    if let Some(n) = s.nlink {
        e.set_nlink(n);
    }
    e.set_rdevmajor(s.rdevmajor);
    e.set_rdevminor(s.rdevminor);
    if let Some(f) = &s.fflags_text {
        e.copy_fflags_text(&f.0);
    }
    for (k, v) in &s.xattrs {
        e.xattr_add_entry(&k.0, &v.0);
    }
    for (o, l) in &s.sparse {
        e.sparse_add_entry(*o, *l);
    }
    for ac in &s.acl {
        e.acl_add_entry(
            ac.atype,
            ac.permset,
            ac.tag,
            ac.qual,
            ac.name.as_ref().map(|n| &n.0[..]),
        );
    }
    if let Some(m) = &s.mac_metadata {
        e.copy_mac_metadata(Some(&m.0));
    }
    let _ = AE_SET_SYMLINK;
    e
}

struct VecSink(Arc<Mutex<Vec<u8>>>);

impl WriteSink for VecSink {
    fn write(&mut self, _a: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.0.lock().unwrap().extend_from_slice(data);
        data.len() as isize
    }
}

/// Write an archive with the port (same call sequence as `archive_oracle::write_archive`).
pub fn port_write_archive(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport {
    init();
    let mut rep = WriteReport::default();
    let out = Arc::new(Mutex::new(Vec::new()));
    let mut a = ArchiveWrite::new();
    macro_rules! chk {
        ($label:expr, $idx:expr, $rc:expr) => {{
            let rc: PStatus = $rc;
            if rc != PStatus::Ok {
                rep.errors
                    .push(($label.to_string(), $idx, pstatus(rc, &a.archive)));
            }
            rc
        }};
    }
    let rc = a.set_format_by_name(&opts.format);
    chk!(format!("set_format_by_name {}", opts.format), None, rc);
    rep.format_code = a.archive.archive_format;
    rep.format_name = a
        .archive
        .archive_format_name
        .as_deref()
        .map(|s| Bytes(s.as_bytes().to_vec()));
    for f in &opts.filters {
        let rc = a.add_filter_by_name(f);
        chk!(format!("add_filter_by_name {f}"), None, rc);
    }
    if let Some(p) = &opts.passphrase {
        let rc = a.set_passphrase(Some(p));
        chk!("set_passphrase", None, rc);
    }
    for o in &opts.options {
        let rc = a.set_options(Some(o));
        chk!(format!("set_options {o}"), None, rc);
    }
    for (m, o, v) in &opts.format_options {
        let rc = a.set_format_option(m.as_deref(), Some(o), v.as_deref());
        chk!(format!("set_format_option {o}"), None, rc);
    }
    for (m, o, v) in &opts.filter_options {
        let rc = a.set_filter_option(m.as_deref(), Some(o), v.as_deref());
        chk!(format!("set_filter_option {o}"), None, rc);
    }
    if let Some(n) = opts.bytes_per_block {
        let rc = a.set_bytes_per_block(n);
        chk!("set_bytes_per_block", None, rc);
    }
    if let Some(n) = opts.bytes_in_last_block {
        let rc = a.set_bytes_in_last_block(n);
        chk!("set_bytes_in_last_block", None, rc);
    }
    assert!(
        opts.memory_cap.is_none(),
        "memory_cap not supported by the port adapter"
    );
    let orc = a.open(Box::new(VecSink(out.clone())));
    let opened = chk!("open", None, orc) == PStatus::Ok;
    if opened {
        'entries: for (i, s) in entries.iter().enumerate() {
            let mut e = build_entry(s);
            let rc = a.write_header(&mut e);
            if rc != PStatus::Ok {
                rep.errors
                    .push(("write_header".to_string(), Some(i), pstatus(rc, &a.archive)));
            }
            if rc == PStatus::Fatal {
                break 'entries;
            }
            if (rc == PStatus::Ok || rc == PStatus::Warn) && !s.data.is_empty() {
                match s.write_mode {
                    WriteMode::Whole => {
                        let r = a.write_data(&s.data);
                        if r < 0 {
                            rep.errors.push((
                                "write_data".to_string(),
                                Some(i),
                                status_i(r as i32, &a.archive),
                            ));
                        }
                    }
                    WriteMode::Chunked(n) => {
                        for ch in s.data.chunks(n.max(1)) {
                            let r = a.write_data(ch);
                            if r < 0 {
                                rep.errors.push((
                                    "write_data".to_string(),
                                    Some(i),
                                    status_i(r as i32, &a.archive),
                                ));
                                break;
                            }
                        }
                    }
                    WriteMode::Blocks => {
                        panic!("WriteMode::Blocks not supported by the port adapter")
                    }
                }
            }
            let fr = a.finish_entry();
            if fr != PStatus::Ok {
                rep.errors
                    .push(("finish_entry".to_string(), Some(i), pstatus(fr, &a.archive)));
            }
            if fr == PStatus::Fatal {
                break 'entries;
            }
        }
    }
    let crc = a.close();
    rep.close = pstatus(crc, &a.archive);
    drop(a);
    rep.bytes = out.lock().unwrap().clone();
    rep
}

/// Compare two write reports (statuses, format identity, close status, then the bytes).
#[track_caller]
pub fn assert_writes_equal(what: &str, c: &WriteReport, r: &WriteReport) {
    assert_eq!(c.errors, r.errors, "{what}: write errors differ");
    assert_eq!(c.format_code, r.format_code, "{what}: format code");
    assert_eq!(c.format_name, r.format_name, "{what}: format name");
    assert_eq!(c.close, r.close, "{what}: close status");
    archive_difftest::assert_bytes_equal(what, &c.bytes, &r.bytes);
}

/// Replace the run-dependent parts of a WARC stream (record time of the writer and UUIDs).
pub fn normalize_warc(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    // The warcinfo record's Last-Modified is the time of writing too (resource records carry the
    // entry's mtime there, which is compared).
    let mut in_warcinfo = false;
    while i < b.len() {
        let rest = &b[i..];
        if rest.starts_with(b"WARC/") {
            in_warcinfo = false;
        } else if rest.starts_with(b"WARC-Type: warcinfo") {
            in_warcinfo = true;
        }
        if in_warcinfo && rest.starts_with(b"Last-Modified: ") {
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            out.extend_from_slice(b"Last-Modified: <T>\r");
            i += end;
        } else if rest.starts_with(b"WARC-Date: ") {
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            out.extend_from_slice(b"WARC-Date: <T>\r");
            i += end;
        } else if rest.starts_with(b"WARC-Record-ID: ") {
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            out.extend_from_slice(b"WARC-Record-ID: <U>\r");
            i += end;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}
