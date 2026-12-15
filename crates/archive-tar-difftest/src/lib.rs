//! Differential test glue for the tar family: the Rust `archive` crate against the C oracle.
//!
//! * [`rust_read`] mirrors `archive_oracle::read_archive` (same `ReadReport`).
//! * [`rust_write`] mirrors `archive_oracle::write_archive` (same `WriteReport`).
//! * generators of entry sets and fixed-seed mutations, a `.uu` decoder.

use archive::entry::acl::{
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};
use archive::entry::{
    Entry, ARCHIVE_ENTRY_DIGEST_MD5, ARCHIVE_ENTRY_DIGEST_RMD160, ARCHIVE_ENTRY_DIGEST_SHA1,
    ARCHIVE_ENTRY_DIGEST_SHA256, ARCHIVE_ENTRY_DIGEST_SHA384, ARCHIVE_ENTRY_DIGEST_SHA512,
};
use archive::error::Status as RStatus;
use archive::read::ArchiveRead;
use archive::write::{ArchiveWrite, WriteSink};
use archive_oracle::*;
use std::cell::RefCell;
use std::rc::Rc;

fn st(code: i32, ar: &archive::Archive) -> Status {
    Status {
        code,
        errno: ar.errno(),
        message: ar.error_string().map(|s| Bytes(s.as_bytes().to_vec())),
    }
}

fn ts(sec: i64, nsec: i64, set: bool) -> Option<Timespec> {
    set.then_some(Timespec { sec, nsec })
}

/// Every observable field of a Rust entry (same recipe as the oracle's `entry_record`).
pub fn entry_record(e: &mut Entry) -> EntryRecord {
    let mut r = EntryRecord {
        pathname: StrField {
            mbs: e.pathname().map(Bytes::from),
            utf8: e.pathname_utf8().map(Bytes::from),
            wide: e.pathname_w().map(|w| w.to_vec()),
        },
        sourcepath: StrField {
            mbs: e.sourcepath().map(Bytes::from),
            utf8: None,
            wide: e.sourcepath_w().map(|w| w.to_vec()),
        },
        hardlink: StrField {
            mbs: e.hardlink().map(Bytes::from),
            utf8: e.hardlink_utf8().map(Bytes::from),
            wide: e.hardlink_w().map(|w| w.to_vec()),
        },
        symlink: StrField {
            mbs: e.symlink().map(Bytes::from),
            utf8: e.symlink_utf8().map(Bytes::from),
            wide: e.symlink_w().map(|w| w.to_vec()),
        },
        uname: StrField {
            mbs: e.uname().map(Bytes::from),
            utf8: e.uname_utf8().map(Bytes::from),
            wide: e.uname_w().map(|w| w.to_vec()),
        },
        gname: StrField {
            mbs: e.gname().map(Bytes::from),
            utf8: e.gname_utf8().map(Bytes::from),
            wide: e.gname_w().map(|w| w.to_vec()),
        },
        filetype: e.filetype(),
        mode: e.mode(),
        perm: e.perm(),
        uid: e.uid(),
        gid: e.gid(),
        ..Default::default()
    };
    r.strmode = Bytes::from(e.strmode());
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
    r.fflags_text = e.fflags_text().map(Bytes::from);
    r.is_data_encrypted = e.is_data_encrypted();
    r.is_metadata_encrypted = e.is_metadata_encrypted();
    r.is_encrypted = e.is_encrypted() != 0;
    r.symlink_type = e.symlink_type();
    e.xattr_reset();
    while let Some((n, v)) = e.xattr_next() {
        r.xattrs.push((Bytes::from(n), Bytes::from(v)));
    }
    e.sparse_reset();
    while let Some((o, l)) = e.sparse_next() {
        r.sparse.push((o, l));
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
    let all = ARCHIVE_ENTRY_ACL_TYPE_ACCESS
        | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
        | ARCHIVE_ENTRY_ACL_TYPE_NFS4;
    e.acl_reset(all);
    loop {
        let (rc, it) = e.acl_next(all);
        if rc != 0 {
            break;
        }
        r.acl.entries.push(AclEntry {
            atype: it.type_,
            permset: it.permset,
            tag: it.tag,
            qual: it.id,
            name: it.name.map(Bytes::from),
        });
    }
    r.acl.text_posix1e = e
        .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
        .map(Bytes);
    r.acl.text_nfs4 = e.acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_NFS4).map(Bytes);
    r.mac_metadata = e.mac_metadata().map(Bytes::from);
    r
}

fn setup_format(ar: &mut ArchiveRead, name: &str) -> RStatus {
    use archive::read::format::tar;
    match name {
        "tar" => tar::support(ar),
        "gnutar" => tar::support_gnutar(ar),
        "all" => ar.support_format_all(),
        other => panic!("rust_read: unknown format {other}"),
    }
}

type EntryData = (Vec<u8>, Vec<(i64, Vec<u8>)>, Option<Status>);

fn read_entry_data(ar: &mut ArchiveRead, mode: DataMode) -> EntryData {
    let mut data = Vec::new();
    let mut blocks = Vec::new();
    match mode {
        DataMode::None => (data, blocks, None),
        DataMode::Blocks => {
            let mut pos: i64 = 0;
            for _ in 0..4_000_000 {
                let (rc, buf, off) = ar.read_data_block();
                if rc == RStatus::Eof {
                    return (data, blocks, None);
                }
                if rc != RStatus::Ok {
                    let s = st(rc.code(), &ar.archive);
                    return (data, blocks, Some(s));
                }
                let b = buf.to_vec();
                if off > pos {
                    data.resize(data.len() + (off - pos) as usize, 0);
                    pos = off;
                }
                pos += b.len() as i64;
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
                let rc = ar.read_data(&mut buf);
                if rc == 0 {
                    return (data, blocks, None);
                }
                if rc < 0 {
                    let s = st(rc as i32, &ar.archive);
                    return (data, blocks, Some(s));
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

/// Read a whole archive from memory with the Rust port; the twin of `archive_oracle::read_archive`.
/// Only the tar formats (and no filters) are supported by this adapter.
/// The C oracle never calls `setlocale`, so it runs in the "C" locale; the Rust port models the
/// locale explicitly and must be told the same.
fn init_locale() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| archive::string::set_locale(archive::string::Locale::C));
}

pub fn rust_read(bytes: &[u8], opts: &ReadOptions) -> ReadReport {
    init_locale();
    let mut rep = ReadReport::default();
    let mut ar = ArchiveRead::new();
    macro_rules! chk {
        ($label:expr, $rc:expr) => {{
            let rc: RStatus = $rc;
            if rc != RStatus::Ok {
                rep.setup_errors
                    .push(($label.to_string(), st(rc.code(), &ar.archive)));
            }
            rc
        }};
    }
    // Filters: only "none"/default are meaningful for raw tar bytes.
    for f in &opts.formats {
        let rc = setup_format(&mut ar, f);
        chk!(format!("support_format {f}"), rc);
    }
    if opts.formats.is_empty() {
        let rc = ar.support_format_all();
        chk!("support_format all", rc);
    }
    for o in &opts.options {
        let rc = ar.set_options(Some(o));
        chk!(format!("set_options {o}"), rc);
    }
    let orc = match opts.chunk_size {
        None => ar.open_memory(bytes.to_vec()),
        Some(c) => ar.open_memory2(bytes.to_vec(), c),
    };
    let opened = chk!("open_memory", orc) == RStatus::Ok;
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
            let (rc, rec) = if opts.header2 {
                let rc = ar.next_header2(&mut shared);
                (rc, entry_record(&mut shared))
            } else {
                let (rc, e) = ar.next_header();
                (rc, entry_record(e))
            };
            if rc == RStatus::Eof || rc == RStatus::Fatal {
                rep.end = st(rc.code(), &ar.archive);
                break;
            }
            let mut re = ReadEntry {
                header: st(rc.code(), &ar.archive),
                entry: rec,
                ..Default::default()
            };
            re.format_code = ar.archive.archive_format;
            re.format_name = ar
                .archive
                .archive_format_name
                .as_ref()
                .map(|s| Bytes::from(&**s));
            let (d, b, err) = read_entry_data(&mut ar, opts.data_mode);
            re.data = d;
            re.blocks = b;
            re.data_error = err;
            let fatal = re.data_error.as_ref().is_some_and(|s| s.code == -30);
            rep.entries.push(re);
            if fatal {
                rep.end = st(-30, &ar.archive);
                break;
            }
        }
        rep.format_code = ar.archive.archive_format;
        rep.format_name = ar
            .archive
            .archive_format_name
            .as_ref()
            .map(|s| Bytes::from(&**s));
        for i in 0..ar.filter_count() {
            rep.filters
                .push((ar.filter_code(i), ar.filter_name(i).map(Bytes::from)));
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
    rep.close = st(crc.code(), &ar.archive);
    rep
}

struct VecSink(Rc<RefCell<Vec<u8>>>);
impl WriteSink for VecSink {
    fn write(&mut self, _a: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.0.borrow_mut().extend_from_slice(data);
        data.len() as isize
    }
}

/// Open `ar` on a growing in-memory sink (like `archive_write_open_memory`); the output bytes are
/// shared through the returned handle.
pub fn open_vec_sink(ar: &mut ArchiveWrite) -> (RStatus, Rc<RefCell<Vec<u8>>>) {
    init_locale();
    let out = Rc::new(RefCell::new(Vec::new()));
    let rc = ar.open(Box::new(VecSink(out.clone())));
    (rc, out)
}

/// Build a Rust entry from an oracle `EntrySpec` (same recipe as the oracle's `build_entry`).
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
        e.copy_fflags_text(&f.0[..]);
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
    e
}

/// Write with the Rust port; the twin of `archive_oracle::write_archive` (`Blocks` mode writes the
/// data in one piece, as the Rust framework has no `write_data_block`).
pub fn rust_write(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport {
    init_locale();
    let mut rep = WriteReport::default();
    let out = Rc::new(RefCell::new(Vec::new()));
    let mut ar = ArchiveWrite::new();
    macro_rules! chk {
        ($label:expr, $idx:expr, $rc:expr) => {{
            let rc: RStatus = $rc;
            if rc != RStatus::Ok {
                rep.errors
                    .push(($label.to_string(), $idx, st(rc.code(), &ar.archive)));
            }
            rc
        }};
    }
    let rc = ar.set_format_by_name(&opts.format);
    chk!(format!("set_format_by_name {}", opts.format), None, rc);
    rep.format_code = ar.archive.archive_format;
    rep.format_name = ar
        .archive
        .archive_format_name
        .as_ref()
        .map(|s| Bytes::from(&**s));
    for o in &opts.options {
        let rc = ar.set_options(Some(o));
        chk!(format!("set_options {o}"), None, rc);
    }
    for (m, o, v) in &opts.format_options {
        let rc = ar.set_format_option(m.as_deref(), Some(o.as_str()), v.as_deref());
        chk!(format!("set_format_option {o}"), None, rc);
    }
    if let Some(n) = opts.bytes_per_block {
        let rc = ar.set_bytes_per_block(n);
        chk!("set_bytes_per_block", None, rc);
    }
    if let Some(n) = opts.bytes_in_last_block {
        let rc = ar.set_bytes_in_last_block(n);
        chk!("set_bytes_in_last_block", None, rc);
    }
    let rc = ar.open(Box::new(VecSink(out.clone())));
    let opened = chk!("open", None, rc) == RStatus::Ok;
    if opened {
        'entries: for (i, s) in entries.iter().enumerate() {
            let mut e = build_entry(s);
            let rc = ar.write_header(&mut e);
            if rc != RStatus::Ok {
                rep.errors.push((
                    "write_header".to_string(),
                    Some(i),
                    st(rc.code(), &ar.archive),
                ));
            }
            if rc == RStatus::Fatal {
                break 'entries;
            }
            if (rc == RStatus::Ok || rc == RStatus::Warn) && !s.data.is_empty() {
                match s.write_mode {
                    WriteMode::Chunked(n) => {
                        for ch in s.data.chunks(n.max(1)) {
                            let r = ar.write_data(ch);
                            if r < 0 {
                                rep.errors.push((
                                    "write_data".to_string(),
                                    Some(i),
                                    st(r as i32, &ar.archive),
                                ));
                                break;
                            }
                        }
                    }
                    _ => {
                        let r = ar.write_data(&s.data);
                        if r < 0 {
                            rep.errors.push((
                                "write_data".to_string(),
                                Some(i),
                                st(r as i32, &ar.archive),
                            ));
                        }
                    }
                }
            }
            let fr = ar.finish_entry();
            if fr != RStatus::Ok {
                rep.errors.push((
                    "finish_entry".to_string(),
                    Some(i),
                    st(fr.code(), &ar.archive),
                ));
            }
            if fr == RStatus::Fatal {
                break 'entries;
            }
        }
    }
    let crc = ar.close();
    rep.close = st(crc.code(), &ar.archive);
    drop(ar);
    rep.bytes = out.borrow().clone();
    rep
}

// ---------------------------------------------------------------------------------------------
// utilities
// ---------------------------------------------------------------------------------------------

/// Deterministic xorshift64* generator.
pub struct Rng(pub u64);
impl Rng {
    #[allow(clippy::should_implement_trait)] // an infinite generator: an Iterator impl would add nothing
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next() % den < num
    }
}

/// Decode a `.uu` reference file (`begin MODE NAME` ... `end`).
pub fn uudecode(text: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut name = None;
    let mut out = Vec::new();
    let mut started = false;
    for line in text.split(|&c| c == b'\n') {
        let line = if line.last() == Some(&b'\r') {
            &line[..line.len() - 1]
        } else {
            line
        };
        if !started {
            if line.starts_with(b"begin ") {
                let s = String::from_utf8_lossy(line).to_string();
                name = s.splitn(3, ' ').nth(2).map(|s| s.to_string());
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
        let n = ((line[0].wrapping_sub(32)) & 63) as usize;
        let mut dec = Vec::new();
        let mut i = 1;
        while i + 3 < line.len() + 1 && dec.len() < n {
            let g = |k: usize| -> u32 {
                (line.get(i + k).copied().unwrap_or(b' ').wrapping_sub(32) & 63) as u32
            };
            let v = (g(0) << 18) | (g(1) << 12) | (g(2) << 6) | g(3);
            dec.push((v >> 16) as u8);
            dec.push((v >> 8) as u8);
            dec.push(v as u8);
            i += 4;
        }
        dec.truncate(n);
        out.extend_from_slice(&dec);
    }
    name.map(|n| (n, out))
}

/// The oracle's reference directory of upstream test data.
pub fn upstream_test_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    std::path::PathBuf::from(home).join("curiva/libarchive-rs/oracle/libarchive/libarchive/test")
}

/// Options for tar-only reads on both sides.
pub fn tar_read_opts() -> ReadOptions {
    ReadOptions {
        formats: vec!["tar".into()],
        filters: vec!["none".into()],
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------------
// entry-set generation
// ---------------------------------------------------------------------------------------------

fn t(sec: i64, nsec: i64) -> Option<Timespec> {
    Some(Timespec { sec, nsec })
}

/// A broad, deterministic set of entries exercising every field the tar writers know about.
pub fn rich_entry_set(seed: u64) -> Vec<EntrySpec> {
    let mut rng = Rng(seed | 1);
    let mut v = Vec::new();
    let long_name = |n: usize, c: char| -> String { std::iter::repeat_n(c, n).collect() };
    // plain files of assorted sizes
    for (i, sz) in [0usize, 1, 100, 511, 512, 513, 1024, 5000, 70000]
        .iter()
        .enumerate()
    {
        let data: Vec<u8> = (0..*sz).map(|k| (k * 7 + i) as u8).collect();
        let mut e = EntrySpec::file(&format!("dir/file{i}.bin"), &data);
        e.uid = 1000 + i as i64;
        e.gid = 100 + i as i64;
        e.uname = Some("user".into());
        e.gname = Some("group".into());
        e.mtime = t(1_000_000_000 + i as i64 * 12345, 0);
        v.push(e);
    }
    v.push(EntrySpec::dir("dir/"));
    v.push(EntrySpec::dir("dir/sub/"));
    v.push(EntrySpec::symlink("dir/link", "file0.bin"));
    v.push(EntrySpec::hardlink("dir/hard", "dir/file1.bin"));
    // long names: 100, 101, 155+, 256, 300, 1000
    for n in [99usize, 100, 101, 120, 155, 156, 200, 255, 256, 300, 1000] {
        let mut name = String::new();
        while name.len() < n {
            name.push_str(&format!("seg{}/", name.len() % 7));
        }
        name.truncate(n);
        if name.ends_with('/') {
            name.pop();
            name.push('x');
        }
        let mut e = EntrySpec::file(&name, b"long name data");
        e.mtime = t(1_500_000_000, 0);
        v.push(e);
    }
    // one segment that cannot be split
    v.push(EntrySpec::file(&long_name(180, 'a'), b"x"));
    v.push(EntrySpec::file(
        &format!("{}/{}", long_name(150, 'd'), long_name(120, 'f')),
        b"y",
    ));
    // long symlink target / hardlink target
    v.push(EntrySpec::symlink("ls", &long_name(150, 't')));
    v.push(EntrySpec::symlink("ls2", &long_name(300, 'u')));
    v.push(EntrySpec::hardlink("hl", &long_name(130, 'h')));
    // unicode names
    v.push(EntrySpec::file(
        "uni/caf\u{e9}-\u{4e2d}\u{6587}-\u{1f600}.txt",
        b"unicode",
    ));
    let mut e = EntrySpec::file("uni/owner", b"u");
    e.uname = Some("j\u{fc}rgen".into());
    e.gname = Some("\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}".into());
    v.push(e);
    v.push(EntrySpec::symlink("uni/l\u{e9}", "t\u{e1}rget"));
    // odd characters in names
    v.push(EntrySpec::file("odd/new\nline", b"n"));
    v.push(EntrySpec::file("odd/eq=ual", b"n"));
    v.push(EntrySpec::file("odd/sp ace", b"n"));
    // big ids / times
    let mut e = EntrySpec::file("big/ids", b"ids");
    e.uid = 0x1fffff + 5;
    e.gid = 0x7fff_ffff;
    e.mtime = t(0x2_0000_0000, 123_456_789);
    e.atime = t(1_600_000_000, 5);
    e.ctime = t(1_600_000_001, 999_999_999);
    v.push(e);
    let mut e = EntrySpec::file("big/negtime", b"neg");
    e.mtime = t(-12345, 500_000_000);
    v.push(e);
    let mut e = EntrySpec::file("big/uid64", b"x");
    e.uid = 0x1_0000_0000;
    e.gid = -5;
    v.push(e);
    let mut e = EntrySpec::file("big/birth", b"x");
    e.birthtime = t(1_234_567_890, 42);
    e.mtime = t(1_234_567_000, 0);
    v.push(e);
    // devices, fifo
    for (ft, name) in [(0o020000u32, "dev/chr"), (0o060000, "dev/blk")] {
        let mut e = EntrySpec::file(name, b"");
        e.filetype = ft;
        e.size = Some(0);
        e.rdevmajor = 8;
        e.rdevminor = 3;
        v.push(e);
    }
    let mut e = EntrySpec::file("dev/bigdev", b"");
    e.filetype = 0o020000;
    e.size = Some(0);
    e.rdevmajor = 0x1234567;
    e.rdevminor = 0x89abcde;
    v.push(e);
    let mut e = EntrySpec::file("dev/fifo", b"");
    e.filetype = 0o010000;
    e.size = Some(0);
    v.push(e);
    // dev/ino/nlink
    let mut e = EntrySpec::file("meta/inode", b"inode");
    e.dev = Some(0x801);
    e.ino = Some(123_456_789_012);
    e.nlink = Some(3);
    v.push(e);
    // xattrs
    let mut e = EntrySpec::file("xa/attrs", b"xattr");
    e.xattrs = vec![
        ("user.foo".into(), "bar".into()),
        ("user.bin".into(), Bytes(vec![0, 1, 2, 255, 254, 0, 10, 13])),
        ("user.p%ct".into(), "percent".into()),
        (
            "security.selinux".into(),
            "system_u:object_r:etc_t:s0".into(),
        ),
        ("user.empty".into(), Bytes(vec![])),
    ];
    v.push(e);
    // fflags
    let mut e = EntrySpec::file("fl/flags", b"fl");
    e.fflags_text = Some("nodump,uappnd".into());
    v.push(e);
    // acls
    let mut e = EntrySpec::file("acl/posix", b"acl");
    e.acl = vec![
        AclEntry {
            atype: 0x100,
            permset: 6,
            tag: 10002,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x100,
            permset: 4,
            tag: 10004,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x100,
            permset: 4,
            tag: 10006,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x100,
            permset: 6,
            tag: 10001,
            qual: 1001,
            name: Some("alice".into()),
        },
        AclEntry {
            atype: 0x100,
            permset: 5,
            tag: 10003,
            qual: 2002,
            name: Some("devs".into()),
        },
        AclEntry {
            atype: 0x100,
            permset: 7,
            tag: 10005,
            qual: -1,
            name: None,
        },
    ];
    v.push(e);
    let mut e = EntrySpec::dir("acl/dir/");
    e.acl = vec![
        AclEntry {
            atype: 0x100,
            permset: 7,
            tag: 10002,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x100,
            permset: 5,
            tag: 10004,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x100,
            permset: 5,
            tag: 10006,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x200,
            permset: 7,
            tag: 10002,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x200,
            permset: 5,
            tag: 10004,
            qual: -1,
            name: None,
        },
        AclEntry {
            atype: 0x200,
            permset: 0,
            tag: 10006,
            qual: -1,
            name: None,
        },
    ];
    v.push(e);
    let mut e = EntrySpec::file("acl/nfs4", b"nfs4");
    e.acl = vec![
        AclEntry {
            atype: 0x400,
            permset: 0x8 | 0x10,
            tag: 10001,
            qual: 77,
            name: Some("bob".into()),
        },
        AclEntry {
            atype: 0x800,
            permset: 0x2,
            tag: 10107,
            qual: -1,
            name: None,
        },
    ];
    v.push(e);
    // mac metadata
    let mut e = EntrySpec::file("mac/file", b"mac file");
    e.mac_metadata = Some(Bytes((0..40u8).collect()));
    v.push(e);
    // symlink type
    let mut e = EntrySpec::symlink("st/dirlink", "target-dir");
    e.symlink_type = Some(2);
    v.push(e);
    let mut e = EntrySpec::symlink("st/filelink", "target-file");
    e.symlink_type = Some(1);
    v.push(e);
    // sparse entries
    let mut e = EntrySpec::file("sp/sparse", b"");
    e.size = Some(100_000);
    e.sparse = vec![(0, 10), (50_000, 20), (99_990, 10)];
    let mut data = Vec::new();
    for (_, l) in &e.sparse {
        data.extend((0..*l).map(|k| (k + 1) as u8));
    }
    e.data = data;
    e.write_mode = WriteMode::Blocks;
    v.push(e);
    // random small files
    for i in 0..8 {
        let n = rng.below(3000);
        let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let mut e = EntrySpec::file(&format!("rnd/f{i}"), &data);
        e.perm = (rng.next() & 0o7777) as u32;
        e.uid = (rng.next() % 70000) as i64;
        e.gid = (rng.next() % 70000) as i64;
        e.mtime = t(
            (rng.next() % 2_000_000_000) as i64,
            (rng.next() % 1_000_000_000) as i64,
        );
        v.push(e);
    }
    v
}

/// Mutate an archive deterministically: flips, truncations, repeated/removed blocks.
pub fn mutate(src: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut v = src.to_vec();
    if v.is_empty() {
        return v;
    }
    let nops = 1 + rng.below(4);
    for _ in 0..nops {
        match rng.below(10) {
            0..=3 => {
                // flip a byte in a header-ish place (first 512 of a random block) or anywhere
                let blk = rng.below((v.len() / 512).max(1));
                let off = if rng.chance(7, 10) {
                    (blk * 512 + rng.below(512)).min(v.len() - 1)
                } else {
                    rng.below(v.len())
                };
                v[off] = rng.next() as u8;
            }
            4 => {
                let off = rng.below(v.len());
                v[off] ^= 1 << rng.below(8);
            }
            5 => {
                let n = rng.below(v.len() + 1);
                v.truncate(n);
                if v.is_empty() {
                    return v;
                }
            }
            6 => {
                // delete a block
                if v.len() >= 1024 {
                    let b = rng.below(v.len() / 512) * 512;
                    v.drain(b..(b + 512).min(v.len()));
                }
            }
            7 => {
                // duplicate a block
                if v.len() >= 512 {
                    let b = rng.below(v.len() / 512) * 512;
                    let blk: Vec<u8> = v[b..(b + 512).min(v.len())].to_vec();
                    let at = rng.below(v.len() / 512 + 1) * 512;
                    let at = at.min(v.len());
                    for (k, x) in blk.into_iter().enumerate() {
                        v.insert(at + k, x);
                    }
                }
            }
            8 => {
                // set a numeric-field byte to a digit / space / 0x80 / 0xff
                let blk = rng.below((v.len() / 512).max(1));
                let fields = [100usize, 108, 116, 124, 136, 148];
                let f = fields[rng.below(fields.len())] + rng.below(8);
                let off = (blk * 512 + f).min(v.len() - 1);
                v[off] = [b'7', b'0', b' ', 0x80, 0xff, b'-', 0, b'9'][rng.below(8)];
            }
            _ => {
                // retype a header
                let blk = rng.below((v.len() / 512).max(1));
                let off = (blk * 512 + 156).min(v.len() - 1);
                v[off] = b"0123456789ADgKLNSVXx\0"[rng.below(21)];
            }
        }
    }
    v
}
