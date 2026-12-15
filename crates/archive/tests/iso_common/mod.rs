//! Shared test helpers for the iso9660 seat (copy of the 7zip seat's helper): run the port reader and fill an
//! `archive_oracle::ReadReport`, uudecode the reference `.uu` files, fixed-seed mutation.
#![allow(dead_code, clippy::all)]

use archive::entry::*;
use archive::error::Status as PStatus;
use archive::read::ArchiveRead;
use archive_oracle::{Bytes, DataMode, ReadEntry, ReadOptions, ReadReport, Status};
use std::path::PathBuf;

pub fn oracle_test_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap();
    PathBuf::from(home).join("curiva/libarchive-rs/oracle/libarchive/libarchive/test")
}

/// uudecode a reference file (`begin <mode> <name>` ... `end`).
pub fn uudecode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut started = false;
    for line in text.split(|&b| b == b'\n') {
        let line = if line.last() == Some(&b'\r') {
            &line[..line.len() - 1]
        } else {
            line
        };
        if !started {
            if line.starts_with(b"begin ") {
                started = true;
            }
            continue;
        }
        if line == b"end" {
            break;
        }
        if line.is_empty() {
            continue;
        }
        let n = ((line[0].wrapping_sub(32)) & 0x3f) as usize;
        let mut dec = Vec::new();
        for ch in line[1..].chunks(4) {
            let mut v = [0u8; 4];
            for (i, c) in ch.iter().enumerate() {
                v[i] = c.wrapping_sub(32) & 0x3f;
            }
            dec.push((v[0] << 2) | (v[1] >> 4));
            dec.push((v[1] << 4) | (v[2] >> 2));
            dec.push((v[2] << 6) | v[3]);
        }
        dec.truncate(n);
        out.extend_from_slice(&dec);
    }
    out
}

/// Load a reference archive `test/<name>.uu`.
pub fn load_uu(name: &str) -> Vec<u8> {
    let p = oracle_test_dir().join(format!("{name}.uu"));
    uudecode(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

/// All `*.uu` reference files whose name contains `pat` and ends with one of `exts`.
pub fn list_uu(pat: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(oracle_test_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".uu") && n.contains(pat))
        .map(|n| n[..n.len() - 3].to_string())
        .collect();
    v.sort();
    v
}

/// Deterministic xorshift64*.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// One fixed-seed mutation: flips, byte sets, truncation, insertion, chunk duplication.
pub fn mutate(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut d = data.to_vec();
    if d.is_empty() {
        return d;
    }
    let n = 1 + rng.below(4);
    for _ in 0..n {
        match rng.below(7) {
            0 | 1 => {
                let i = rng.below(d.len());
                d[i] ^= 1 << rng.below(8);
            }
            2 => {
                let i = rng.below(d.len());
                d[i] = rng.next() as u8;
            }
            3 => {
                let i = rng.below(d.len());
                d.truncate(i.max(1));
            }
            4 => {
                let i = rng.below(d.len());
                d.insert(i, rng.next() as u8);
            }
            5 => {
                // overwrite a header-ish region (front 128 bytes more often)
                let lim = d.len().min(128);
                let i = rng.below(lim);
                d[i] = [0u8, 0xff, 0x7f, 0x80, 1][rng.below(5)];
            }
            _ => {
                if d.len() > 8 {
                    let i = rng.below(d.len() - 4);
                    let l = 1 + rng.below(4);
                    let l = l.min(d.len() - i);
                    let seg: Vec<u8> = d[i..i + l].to_vec();
                    let j = rng.below(d.len());
                    for (k, b) in seg.iter().enumerate() {
                        if j + k < d.len() {
                            d[j + k] = *b;
                        }
                    }
                }
            }
        }
        if d.is_empty() {
            d.push(0);
        }
    }
    d
}

fn st(ar: &ArchiveRead, r: PStatus) -> Status {
    Status {
        code: r as i32,
        errno: ar.errno(),
        message: ar.error_string().map(|s| Bytes(s.as_bytes().to_vec())),
    }
}

fn ts(sec: i64, nsec: i64, set: bool) -> Option<archive_oracle::Timespec> {
    if set {
        Some(archive_oracle::Timespec { sec, nsec })
    } else {
        None
    }
}

fn b(x: Option<&[u8]>) -> Option<Bytes> {
    x.map(|v| Bytes(v.to_vec()))
}

fn sf(m: Option<&[u8]>, u: Option<&[u8]>, w: Option<&[u32]>) -> archive_oracle::StrField {
    archive_oracle::StrField {
        mbs: b(m),
        utf8: b(u),
        wide: w.map(|v| v.to_vec()),
    }
}

pub fn entry_record(e: &mut Entry) -> archive_oracle::EntryRecord {
    let mut r = archive_oracle::EntryRecord::default();
    r.pathname = sf(e.pathname(), e.pathname_utf8(), e.pathname_w());
    r.sourcepath = archive_oracle::StrField {
        mbs: b(e.sourcepath()),
        utf8: None,
        wide: e.sourcepath_w().map(|v| v.to_vec()),
    };
    r.hardlink = sf(e.hardlink(), e.hardlink_utf8(), e.hardlink_w());
    r.symlink = sf(e.symlink(), e.symlink_utf8(), e.symlink_w());
    r.uname = sf(e.uname(), e.uname_utf8(), e.uname_w());
    r.gname = sf(e.gname(), e.gname_utf8(), e.gname_w());
    r.filetype = e.filetype();
    r.mode = e.mode();
    r.perm = e.perm();
    r.strmode = Bytes(e.strmode().to_vec());
    r.uid = e.uid();
    r.gid = e.gid();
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
    let (s, c) = e.fflags();
    r.fflags_set = s;
    r.fflags_clear = c;
    r.fflags_text = b(e.fflags_text());
    r.is_data_encrypted = e.is_data_encrypted();
    r.is_metadata_encrypted = e.is_metadata_encrypted();
    r.is_encrypted = e.is_encrypted() != 0;
    r.symlink_type = e.symlink_type();
    e.xattr_reset();
    while let Some((n, v)) = e.xattr_next() {
        r.xattrs.push((Bytes(n.to_vec()), Bytes(v.to_vec())));
    }
    e.sparse_reset();
    while let Some(x) = e.sparse_next() {
        r.sparse.push(x);
    }
    for (name, ty) in [
        ("md5", ARCHIVE_ENTRY_DIGEST_MD5),
        ("rmd160", ARCHIVE_ENTRY_DIGEST_RMD160),
        ("sha1", ARCHIVE_ENTRY_DIGEST_SHA1),
        ("sha256", ARCHIVE_ENTRY_DIGEST_SHA256),
        ("sha384", ARCHIVE_ENTRY_DIGEST_SHA384),
        ("sha512", ARCHIVE_ENTRY_DIGEST_SHA512),
    ] {
        r.digests.push((name, e.digest(ty).map(|d| d.to_vec())));
    }
    r.acl.types = e.acl_types();
    {
        use archive::entry::acl::*;
        let all = ARCHIVE_ENTRY_ACL_TYPE_ACCESS
            | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
            | ARCHIVE_ENTRY_ACL_TYPE_NFS4;
        e.acl_reset(all);
        loop {
            let (rc, it) = e.acl_next(all);
            if rc != 0 {
                break;
            }
            r.acl.entries.push(archive_oracle::AclEntry {
                atype: it.type_,
                permset: it.permset,
                tag: it.tag,
                qual: it.id,
                name: it.name.map(|n| Bytes(n.to_vec())),
            });
        }
        r.acl.text_posix1e = e
            .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
            .map(Bytes);
        r.acl.text_nfs4 = e.acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_NFS4).map(Bytes);
    }
    r.mac_metadata = b(e.mac_metadata());
    r
}

/// Run the port reader over `bytes` with the same loop as `archive_oracle::read_archive`.
pub fn rs_read_archive(bytes: &[u8], opts: &ReadOptions) -> ReadReport {
    // The C oracle process never calls setlocale(): it runs in the C locale.
    archive::string::set_locale(archive::string::Locale::C);
    let mut rep = ReadReport::default();
    let mut ar = ArchiveRead::new();
    macro_rules! chk {
        ($label:expr, $rc:expr) => {{
            let rc: PStatus = $rc;
            if rc != PStatus::Ok {
                let s = st(&ar, rc);
                rep.setup_errors.push(($label.to_string(), s));
            }
            rc
        }};
    }
    if opts.filters.is_empty() {
        let r = ar.support_filter_all();
        chk!("support_filter all", r);
    }
    for f in &opts.filters {
        panic!("rs_read_archive: filter {f} unsupported by the helper");
    }
    if opts.formats.is_empty() {
        let r = ar.support_format_all();
        chk!("support_format all", r);
    }
    for f in &opts.formats {
        let r = match f.as_str() {
            "all" => ar.support_format_all(),
            "iso9660" => archive::read::format::iso9660::support(&mut ar),
            other => panic!("rs_read_archive: format {other} unsupported by the helper"),
        };
        chk!(format!("support_format {f}"), r);
    }
    for p in &opts.passphrases {
        ar.add_passphrase(Some(p));
    }
    for o in &opts.options {
        let r = ar.set_options(Some(o));
        chk!(format!("set_options {o}"), r);
    }
    if let Some(code) = opts.set_format {
        let r = ar.set_format(code);
        chk!("set_format", r);
    }
    let r = match opts.chunk_size {
        None => ar.open_memory(bytes.to_vec()),
        Some(c) => ar.open_memory2(bytes.to_vec(), c),
    };
    let opened = chk!("open_memory", r) == PStatus::Ok;
    if opened {
        let mut shared = Entry::new();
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
            let rc;
            let rec;
            if opts.header2 {
                rc = ar.next_header2(&mut shared);
                rec = Some(entry_record(&mut shared));
            } else {
                let (r, e) = ar.next_header();
                rc = r;
                rec = Some(entry_record(e));
            }
            if rc == PStatus::Eof || rc == PStatus::Fatal {
                rep.end = st(&ar, rc);
                break;
            }
            let mut re = ReadEntry {
                header: st(&ar, rc),
                ..Default::default()
            };
            if let Some(r) = rec {
                re.entry = r;
            }
            re.format_code = ar.archive.archive_format;
            re.format_name = ar
                .archive
                .archive_format_name
                .as_ref()
                .map(|s| Bytes(s.as_bytes().to_vec()));
            read_entry_data(&mut ar, opts.data_mode, &mut re);
            let fatal = re
                .data_error
                .as_ref()
                .is_some_and(|s| s.code == PStatus::Fatal as i32);
            rep.entries.push(re);
            if fatal {
                rep.end = st(&ar, PStatus::Fatal);
                break;
            }
        }
        rep.format_code = ar.archive.archive_format;
        rep.format_name = ar
            .archive
            .archive_format_name
            .as_ref()
            .map(|s| Bytes(s.as_bytes().to_vec()));
        let n = ar.filter_count();
        for i in 0..n {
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
    rep.close = st(&ar, crc);
    rep
}

fn read_entry_data(ar: &mut ArchiveRead, mode: DataMode, re: &mut ReadEntry) {
    match mode {
        DataMode::None => {}
        DataMode::Blocks => {
            let mut pos: i64 = 0;
            for _ in 0..4_000_000 {
                let (rc, buf, off) = ar.read_data_block();
                if rc == PStatus::Eof {
                    return;
                }
                if rc != PStatus::Ok {
                    re.data_error = Some(st(ar, rc));
                    return;
                }
                let blk = buf.to_vec();
                if off > pos {
                    re.data.resize(re.data.len() + (off - pos) as usize, 0);
                    pos = off;
                }
                pos += blk.len() as i64;
                re.data.extend_from_slice(&blk);
                re.blocks.push((off, blk));
            }
            re.data_error = Some(Status {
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
                    re.data_error = Some(st(ar, PStatus::from_code(rc as i32)));
                    return;
                }
                re.data.extend_from_slice(&buf[..rc as usize]);
            }
            re.data_error = Some(Status {
                code: -1000,
                errno: 0,
                message: Some("oracle: read loop cap".into()),
            });
        }
    }
}

/// Compare the port against the C oracle on one input; returns a description of the first
/// difference, or `None` when the reports are identical.
pub fn diff_read(bytes: &[u8], opts: &ReadOptions) -> Option<String> {
    let c = archive_oracle::read_archive(bytes, opts);
    let r = rs_read_archive(bytes, opts);
    if c == r {
        return None;
    }
    Some(first_report_diff(&c, &r))
}

pub fn first_report_diff(c: &ReadReport, r: &ReadReport) -> String {
    if c.setup_errors != r.setup_errors {
        return format!(
            "setup_errors\n C: {:?}\n R: {:?}",
            c.setup_errors, r.setup_errors
        );
    }
    for (i, (a, b)) in c.entries.iter().zip(r.entries.iter()).enumerate() {
        if a != b {
            if a.header != b.header {
                return format!("entry {i} header\n C: {:?}\n R: {:?}", a.header, b.header);
            }
            if a.entry != b.entry {
                return format!("entry {i} metadata\n C: {:?}\n R: {:?}", a.entry, b.entry);
            }
            if a.data != b.data {
                let k = a.data.iter().zip(b.data.iter()).position(|(x, y)| x != y);
                return format!(
                    "entry {i} data (len {} vs {}, first diff {:?}) err C {:?} R {:?}",
                    a.data.len(),
                    b.data.len(),
                    k,
                    a.data_error,
                    b.data_error
                );
            }
            return format!("entry {i} other\n C: fmt {} {:?} blocks {:?} err {:?}\n R: fmt {} {:?} blocks {:?} err {:?}", a.format_code, a.format_name, a.blocks.iter().map(|x| (x.0, x.1.len())).collect::<Vec<_>>(), a.data_error, b.format_code, b.format_name, b.blocks.iter().map(|x| (x.0, x.1.len())).collect::<Vec<_>>(), b.data_error);
        }
    }
    if c.entries.len() != r.entries.len() {
        return format!(
            "entry count {} vs {}; end C {:?} R {:?}",
            c.entries.len(),
            r.entries.len(),
            c.end,
            r.end
        );
    }
    format!(
        "tail\n C: end {:?} fmt {} {:?} filters {:?} fc {} close {:?}\n R: end {:?} fmt {} {:?} filters {:?} fc {} close {:?}",
        c.end, c.format_code, c.format_name, c.filters, c.file_count, c.close, r.end, r.format_code, r.format_name, r.filters, r.file_count, r.close
    )
}

/// Build a port `Entry` from an oracle `EntrySpec` (the subset the iso9660 tests use).
pub fn build_rs_entry(s: &archive_oracle::EntrySpec) -> Entry {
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
    e.set_uid(s.uid);
    e.set_gid(s.gid);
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
    e
}

/// Write with the port, mirroring `archive_oracle::write_archive` (memory sink with a large cap).
pub fn rs_write_archive(
    entries: &[archive_oracle::EntrySpec],
    opts: &archive_oracle::WriteOptions,
) -> archive_oracle::WriteReport {
    use archive::write::{ArchiveWrite, WriteSink};
    use std::cell::RefCell;
    use std::rc::Rc;
    struct VecSink(Rc<RefCell<Vec<u8>>>);
    impl WriteSink for VecSink {
        fn write(&mut self, _a: &mut ArchiveWrite, data: &[u8]) -> isize {
            self.0.borrow_mut().extend_from_slice(data);
            data.len() as isize
        }
    }
    archive::string::set_locale(archive::string::Locale::C);
    let mut rep = archive_oracle::WriteReport::default();
    let mut a = ArchiveWrite::new();
    let wst = |a: &ArchiveWrite, r: PStatus| Status {
        code: r as i32,
        errno: a.errno(),
        message: a.error_string().map(|s| Bytes(s.as_bytes().to_vec())),
    };
    macro_rules! chk {
        ($label:expr, $idx:expr, $rc:expr) => {{
            let rc: PStatus = $rc;
            if rc != PStatus::Ok {
                let s = wst(&a, rc);
                rep.errors.push(($label.to_string(), $idx, s));
            }
            rc
        }};
    }
    let r = a.set_format_by_name(&opts.format);
    chk!(format!("set_format_by_name {}", opts.format), None, r);
    rep.format_code = a.archive.archive_format;
    rep.format_name = a
        .archive
        .archive_format_name
        .as_ref()
        .map(|s| Bytes(s.as_bytes().to_vec()));
    for o in &opts.options {
        let r = a.set_options(Some(o));
        chk!(format!("set_options {o}"), None, r);
    }
    for (m, o, v) in &opts.format_options {
        let r = a.set_format_option(m.as_deref(), Some(o.as_str()), v.as_deref());
        chk!(format!("set_format_option {o}"), None, r);
    }
    let out = Rc::new(RefCell::new(Vec::new()));
    let r = a.open(Box::new(VecSink(out.clone())));
    let opened = chk!("open", None, r) == PStatus::Ok;
    if opened {
        'entries: for (i, s) in entries.iter().enumerate() {
            let mut e = build_rs_entry(s);
            let rc = a.write_header(&mut e);
            if rc != PStatus::Ok {
                let st = wst(&a, rc);
                rep.errors.push(("write_header".to_string(), Some(i), st));
            }
            if rc == PStatus::Fatal {
                break 'entries;
            }
            if (rc == PStatus::Ok || rc == PStatus::Warn) && !s.data.is_empty() {
                let r = a.write_data(&s.data);
                if r < 0 {
                    let st = wst(&a, PStatus::from_code(r as i32));
                    rep.errors.push(("write_data".to_string(), Some(i), st));
                }
            }
            let fr = a.finish_entry();
            if fr != PStatus::Ok {
                let st = wst(&a, fr);
                rep.errors.push(("finish_entry".to_string(), Some(i), st));
            }
            if fr == PStatus::Fatal {
                break 'entries;
            }
        }
    }
    let crc = a.close();
    rep.close = wst(&a, crc);
    rep.bytes = out.borrow().clone();
    rep
}
