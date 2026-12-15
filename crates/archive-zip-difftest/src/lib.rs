//! Helpers for the zip differential tests: a Rust-side reader adapter that fills the oracle's
//! `ReadReport`, a uudecoder for the upstream `.uu` fixtures and a fixed-seed mutator.

use archive::entry::Entry;
use archive::error::Status as RStatus;
use archive::read::ArchiveRead;
use archive::ArchiveObject;
use archive_oracle::{
    Bytes, DataMode, EntryRecord, EntrySpec, ReadEntry, ReadOptions, ReadReport, Status, StrField,
    Timespec, WriteOptions, WriteReport,
};

fn st(ar: &mut ArchiveRead, s: RStatus) -> Status {
    let a = ar.archive_mut();
    Status {
        code: s.code(),
        errno: a.errno(),
        message: a.error_string().map(|m| Bytes(m.as_bytes().to_vec())),
    }
}

fn sf(mbs: Option<&[u8]>, utf8: Option<&[u8]>, wide: Option<&[u32]>) -> StrField {
    StrField {
        mbs: mbs.map(|b| Bytes(b.to_vec())),
        utf8: utf8.map(|b| Bytes(b.to_vec())),
        wide: wide.map(|w| w.to_vec()),
    }
}

fn ts(sec: i64, nsec: i64, set: bool) -> Option<Timespec> {
    set.then_some(Timespec { sec, nsec })
}

/// The subset of `EntryRecord` that the zip reader can influence.
pub fn record(e: &Entry) -> EntryRecord {
    EntryRecord {
        pathname: sf(e.pathname(), e.pathname_utf8(), e.pathname_w()),
        hardlink: sf(e.hardlink(), e.hardlink_utf8(), e.hardlink_w()),
        symlink: sf(e.symlink(), e.symlink_utf8(), e.symlink_w()),
        uname: sf(e.uname(), e.uname_utf8(), e.uname_w()),
        gname: sf(e.gname(), e.gname_utf8(), e.gname_w()),
        filetype: e.filetype(),
        mode: e.mode(),
        perm: e.perm(),
        uid: e.uid(),
        gid: e.gid(),
        size: e.size_is_set().then(|| e.size()),
        atime: ts(e.atime(), e.atime_nsec(), e.atime_is_set()),
        birthtime: ts(e.birthtime(), e.birthtime_nsec(), e.birthtime_is_set()),
        ctime: ts(e.ctime(), e.ctime_nsec(), e.ctime_is_set()),
        mtime: ts(e.mtime(), e.mtime_nsec(), e.mtime_is_set()),
        dev: e.dev_is_set().then(|| e.dev()),
        ino: e.ino_is_set().then(|| e.ino64()),
        nlink: e.nlink(),
        is_data_encrypted: e.is_data_encrypted(),
        is_metadata_encrypted: e.is_metadata_encrypted(),
        is_encrypted: e.is_encrypted() != 0,
        mac_metadata: e.mac_metadata().map(|m| Bytes(m.to_vec())),
        ..Default::default()
    }
}

/// Clear the fields of an oracle record that `record` does not fill.
pub fn normalize(r: &mut ReadReport) {
    for e in &mut r.entries {
        let x = &mut e.entry;
        x.sourcepath = StrField::default();
        x.strmode = Bytes::default();
        x.devmajor = 0;
        x.devminor = 0;
        x.rdev = 0;
        x.rdevmajor = 0;
        x.rdevminor = 0;
        x.fflags_set = 0;
        x.fflags_clear = 0;
        x.fflags_text = None;
        x.symlink_type = 0;
        x.xattrs.clear();
        x.sparse.clear();
        x.digests.clear();
        x.acl = Default::default();
    }
    r.filters.clear();
}

fn setup(ar: &mut ArchiveRead, f: &str, rep: &mut ReadReport) {
    use archive::read::filter::none;
    let _ = none::support(ar);
    let s = match f {
        "zip" => archive::read::format::zip::support(ar),
        "zip_seekable" => archive::read::format::zip::support_seekable(ar),
        "zip_streamable" => archive::read::format::zip::support_streamable(ar),
        other => panic!("unknown format {other}"),
    };
    if s != RStatus::Ok {
        let s = st(ar, s);
        rep.setup_errors.push((format!("support_format {f}"), s));
    }
}

/// Drive the Rust reader like `archive_oracle::read_archive` drives the C one.
pub fn rust_read(bytes: &[u8], opts: &ReadOptions) -> ReadReport {
    // The C oracle process never calls setlocale(): it runs in the C locale.
    archive::string::set_locale(archive::string::Locale::C);
    let mut rep = ReadReport::default();
    let mut ar = ArchiveRead::new();
    for f in &opts.formats {
        setup(&mut ar, f, &mut rep);
    }
    for p in &opts.passphrases {
        let s = ar.add_passphrase(Some(p));
        if s != RStatus::Ok {
            let s = st(&mut ar, s);
            rep.setup_errors.push(("add_passphrase".into(), s));
        }
    }
    for o in &opts.options {
        let s = ar.set_options(Some(o));
        if s != RStatus::Ok {
            let s = st(&mut ar, s);
            rep.setup_errors.push((format!("set_options {o}"), s));
        }
    }
    let orc = match opts.chunk_size {
        None => ar.open_memory(bytes.to_vec()),
        Some(c) => ar.open_memory2(bytes.to_vec(), c),
    };
    let opened = orc == RStatus::Ok;
    if !opened {
        let s = st(&mut ar, orc);
        rep.setup_errors.push(("open_memory".into(), s));
    }
    if opened {
        let mut calls = 0usize;
        let mut shared = Entry::new();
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
            let (rc, entry) = if opts.header2 {
                let rc = ar.next_header2(&mut shared);
                (rc, record(&shared))
            } else {
                let (rc, e) = ar.next_header();
                (rc, record(e))
            };
            if rc == RStatus::Eof || rc == RStatus::Fatal {
                rep.end = st(&mut ar, rc);
                break;
            }
            let header = st(&mut ar, rc);
            let mut re = ReadEntry {
                header,
                entry,
                format_code: ar.archive_mut().format(),
                format_name: ar
                    .archive_mut()
                    .format_name()
                    .map(|n| Bytes(n.as_bytes().to_vec())),
                ..Default::default()
            };
            read_data(&mut ar, opts.data_mode, &mut re);
            let fatal = re.data_error.as_ref().is_some_and(|s| s.code == -30);
            rep.entries.push(re);
            if fatal {
                rep.end = st(&mut ar, RStatus::Fatal);
                break;
            }
        }
        rep.format_code = ar.archive_mut().format();
        rep.format_name = ar
            .archive_mut()
            .format_name()
            .map(|n| Bytes(n.as_bytes().to_vec()));
        rep.file_count = ar.archive_mut().file_count();
    } else {
        rep.end = rep
            .setup_errors
            .last()
            .map(|(_, s)| s.clone())
            .unwrap_or_default();
    }
    let crc = ar.close();
    rep.close = st(&mut ar, crc);
    rep
}

fn read_data(ar: &mut ArchiveRead, mode: DataMode, re: &mut ReadEntry) {
    match mode {
        DataMode::None => {}
        DataMode::Blocks => {
            let mut pos: i64 = 0;
            for _ in 0..4_000_000 {
                let (rc, buf, off) = ar.read_data_block();
                let b = buf.to_vec();
                if rc == RStatus::Eof {
                    return;
                }
                if rc != RStatus::Ok {
                    re.data_error = Some(st(ar, rc));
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
        }
        DataMode::Read(n) => {
            let mut buf = vec![0u8; n.max(1)];
            for _ in 0..4_000_000 {
                let rc = ar.read_data(&mut buf);
                if rc == 0 {
                    return;
                }
                if rc < 0 {
                    let s = RStatus::from_code(rc as i32);
                    re.data_error = Some(st(ar, s));
                    return;
                }
                re.data.extend_from_slice(&buf[..rc as usize]);
            }
        }
    }
}

/// Decode a classic `begin ... end` uuencoded file.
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
            started = line.starts_with(b"begin");
            continue;
        }
        if line.starts_with(b"end") || line.is_empty() {
            if line.starts_with(b"end") {
                break;
            }
            continue;
        }
        let n = ((line[0] - 32) & 63) as usize;
        if n == 0 {
            continue;
        }
        let mut dec = Vec::new();
        let d = |c: u8| (c.wrapping_sub(32)) & 63;
        for ch in line[1..].chunks(4) {
            let g = |i: usize| ch.get(i).copied().map_or(0, d);
            dec.push((g(0) << 2) | (g(1) >> 4));
            dec.push((g(1) << 4) | (g(2) >> 2));
            dec.push((g(2) << 6) | g(3));
        }
        dec.truncate(n);
        out.extend_from_slice(&dec);
    }
    out
}

/// Deterministic xorshift64* generator.
pub struct Rng(pub u64);
impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
}

/// One fixed-seed mutation of `base`.
pub fn mutate(base: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut v = base.to_vec();
    if v.is_empty() {
        return v;
    }
    let n = 1 + rng.below(3);
    for _ in 0..n {
        match rng.below(6) {
            0 => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(v.len());
                v[i] = rng.next_u64() as u8;
            }
            2 => {
                let l = rng.below(v.len());
                v.truncate(l.max(1));
            }
            3 => {
                let i = rng.below(v.len());
                let l = 1 + rng.below(8);
                let end = (i + l).min(v.len());
                v.drain(i..end);
                if v.is_empty() {
                    v.push(0);
                }
            }
            4 => {
                // Hit the structure fields: patch a byte near a PK signature.
                let sigs: Vec<usize> = v
                    .windows(4)
                    .enumerate()
                    .filter(|(_, w)| w[0] == b'P' && w[1] == b'K' && w[2] < 8 && w[3] < 12)
                    .map(|(i, _)| i)
                    .collect();
                if !sigs.is_empty() {
                    let s = sigs[rng.below(sigs.len())];
                    let i = (s + 4 + rng.below(42)).min(v.len() - 1);
                    v[i] = rng.next_u64() as u8;
                }
            }
            _ => {
                let i = rng.below(v.len());
                let l = 1 + rng.below(16);
                let ins: Vec<u8> = (0..l).map(|_| rng.next_u64() as u8).collect();
                v.splice(i..i, ins);
            }
        }
    }
    v
}

struct VecSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl archive::write::WriteSink for VecSink {
    fn write(&mut self, _a: &mut archive::ArchiveWrite, data: &[u8]) -> isize {
        self.0.lock().unwrap().extend_from_slice(data);
        data.len() as isize
    }
}

fn wst(ar: &archive::ArchiveWrite, s: RStatus) -> Status {
    Status {
        code: s.code(),
        errno: ar.errno(),
        message: ar.error_string().map(|m| Bytes(m.as_bytes().to_vec())),
    }
}

/// Build a Rust `Entry` from the same description the oracle builds a C entry from
/// (the subset of fields the zip writer looks at).
pub fn build_entry(s: &EntrySpec) -> Entry {
    let mut e = Entry::new();
    e.set_filetype(s.filetype);
    e.set_perm(s.perm);
    if let Some(p) = &s.pathname {
        e.set_pathname(&p.0[..]);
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
    if let Some(t) = s.ctime {
        e.set_ctime(t.sec, t.nsec);
    }
    if let Some(t) = s.mtime {
        e.set_mtime(t.sec, t.nsec);
    }
    e
}

/// Drive the Rust writer like `archive_oracle::write_archive` drives the C one.
pub fn rust_write(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport {
    use archive::write::format::zip;
    use archive::ArchiveWrite;
    archive::string::set_locale(archive::string::Locale::C);
    let mut rep = WriteReport::default();
    let mut ar = ArchiveWrite::new();
    macro_rules! chk {
        ($label:expr, $idx:expr, $rc:expr) => {{
            let rc: RStatus = $rc;
            if rc != RStatus::Ok {
                let s = wst(&ar, rc);
                rep.errors.push(($label.to_string(), $idx, s));
            }
            rc
        }};
    }
    assert_eq!(opts.format, "zip");
    chk!("set_format_by_name zip", None, zip::set_format(&mut ar));
    rep.format_code = ar.format();
    rep.format_name = ar.format_name().map(|n| Bytes(n.as_bytes().to_vec()));
    if let Some(p) = &opts.passphrase {
        chk!("set_passphrase", None, ar.set_passphrase(Some(p)));
    }
    for o in &opts.options {
        chk!(format!("set_options {o}"), None, ar.set_options(Some(o)));
    }
    if let Some(n) = opts.bytes_per_block {
        chk!("set_bytes_per_block", None, ar.set_bytes_per_block(n));
    }
    if let Some(n) = opts.bytes_in_last_block {
        chk!(
            "set_bytes_in_last_block",
            None,
            ar.set_bytes_in_last_block(n)
        );
    }
    let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let opened = chk!("open", None, ar.open(Box::new(VecSink(out.clone())))) == RStatus::Ok;
    if opened {
        'entries: for (i, s) in entries.iter().enumerate() {
            let mut e = build_entry(s);
            let rc = ar.write_header(&mut e);
            if rc != RStatus::Ok {
                let st_ = wst(&ar, rc);
                rep.errors.push(("write_header".to_string(), Some(i), st_));
            }
            if rc == RStatus::Fatal {
                break 'entries;
            }
            if (rc == RStatus::Ok || rc == RStatus::Warn) && !s.data.is_empty() {
                use archive_oracle::WriteMode;
                let chunk = match s.write_mode {
                    WriteMode::Chunked(n) => n.max(1),
                    _ => s.data.len(),
                };
                for ch in s.data.chunks(chunk) {
                    let r = ar.write_data(ch);
                    if r < 0 {
                        let st_ = wst(&ar, RStatus::from_code(r as i32));
                        rep.errors.push(("write_data".to_string(), Some(i), st_));
                        break;
                    }
                }
            }
            let fr = ar.finish_entry();
            if fr != RStatus::Ok {
                let st_ = wst(&ar, fr);
                rep.errors.push(("finish_entry".to_string(), Some(i), st_));
            }
            if fr == RStatus::Fatal {
                break 'entries;
            }
        }
    }
    let crc = ar.close();
    rep.close = wst(&ar, crc);
    rep.bytes = out.lock().unwrap().clone();
    rep
}

/// Directory with the upstream test reference files (`*.uu`).
pub fn fixture_dir() -> std::path::PathBuf {
    use std::path::PathBuf;
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let home = std::env::var("HOME").ok().map(PathBuf::from);
    for base in [
        std::env::var("LIBARCHIVE_RS_ORACLE_SRC")
            .ok()
            .map(PathBuf::from),
        Some(manifest.join("../../oracle/libarchive")),
        home.map(|h| h.join("curiva/libarchive-rs/oracle/libarchive")),
    ]
    .into_iter()
    .flatten()
    {
        let d = base.join("libarchive/test");
        if d.is_dir() {
            return d;
        }
    }
    panic!("oracle test directory not found");
}

/// `extract_reference_file(name)`: uudecode `<name>.uu` from the upstream test directory.
pub fn reference_file(name: &str) -> Vec<u8> {
    let p = fixture_dir().join(format!("{name}.uu"));
    uudecode(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}
