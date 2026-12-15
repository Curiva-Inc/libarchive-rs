//! Write-side differential helpers for the 7zip writer: build the same entries with the port
//! and run the same call sequence as `archive_oracle::write_archive`.
#![allow(dead_code)]
#![allow(
    clippy::field_reassign_with_default,
    clippy::needless_late_init,
    clippy::match_overlapping_arm
)]

use archive::entry::Entry;
use archive::error::Status as PStatus;
use archive::write::{ArchiveWrite, WriteSink};
use archive_oracle::{Bytes, EntrySpec, Status, WriteMode, WriteOptions, WriteReport};
use std::sync::{Arc, Mutex};

struct VecSink(Arc<Mutex<Vec<u8>>>);

impl WriteSink for VecSink {
    fn write(&mut self, _a: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.0.lock().unwrap().extend_from_slice(data);
        data.len() as isize
    }
}

pub fn build_entry(s: &EntrySpec) -> Entry {
    let mut e = Entry::new();
    e.set_filetype(s.filetype);
    e.set_perm(s.perm);
    if let Some(p) = &s.pathname {
        e.set_pathname(p.0.as_slice());
    }
    if let Some(p) = &s.hardlink {
        e.set_hardlink(p.0.as_slice());
    }
    if let Some(p) = &s.symlink {
        e.set_symlink(p.0.as_slice());
    }
    e.set_uid(s.uid);
    e.set_gid(s.gid);
    if let Some(p) = &s.uname {
        e.set_uname(p.0.as_slice());
    }
    if let Some(p) = &s.gname {
        e.set_gname(p.0.as_slice());
    }
    if let Some(t) = s.symlink_type {
        e.set_symlink_type(t);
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
        e.copy_fflags_text(f.0.as_slice());
    }
    for (k, v) in &s.xattrs {
        e.xattr_add_entry(k.0.as_slice(), v.0.as_slice());
    }
    for ac in &s.acl {
        e.acl_add_entry(
            ac.atype,
            ac.permset,
            ac.tag,
            ac.qual,
            ac.name.as_ref().map(|n| n.0.as_slice()),
        );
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
    e
}

fn st(ar: &ArchiveWrite, r: PStatus) -> Status {
    Status {
        code: r as i32,
        errno: ar.errno(),
        message: ar.error_string().map(|s| Bytes(s.as_bytes().to_vec())),
    }
}

/// Same call sequence as `archive_oracle::write_archive` (only the parts the 7zip tests use).
pub fn rs_write_archive(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport {
    let mut rep = WriteReport::default();
    let out = Arc::new(Mutex::new(Vec::new()));
    let mut ar = ArchiveWrite::new();
    macro_rules! chk {
        ($label:expr, $idx:expr, $rc:expr) => {{
            let rc: PStatus = $rc;
            if rc != PStatus::Ok {
                rep.errors.push(($label.to_string(), $idx, st(&ar, rc)));
            }
            rc
        }};
    }
    let r = ar.set_format_by_name(&opts.format);
    chk!(format!("set_format_by_name {}", opts.format), None, r);
    rep.format_code = ar.archive.archive_format;
    rep.format_name = ar
        .archive
        .archive_format_name
        .as_ref()
        .map(|n| Bytes(n.as_bytes().to_vec()));
    for o in &opts.options {
        let r = ar.set_options(Some(o));
        chk!(format!("set_options {o}"), None, r);
    }
    for (m, o, v) in &opts.format_options {
        let r = ar.set_format_option(m.as_deref(), Some(o), v.as_deref());
        chk!(format!("set_format_option {o}"), None, r);
    }
    if let Some(n) = opts.bytes_per_block {
        let r = ar.set_bytes_per_block(n);
        chk!("set_bytes_per_block", None, r);
    }
    if let Some(n) = opts.bytes_in_last_block {
        let r = ar.set_bytes_in_last_block(n);
        chk!("set_bytes_in_last_block", None, r);
    }
    let mem = opts
        .memory_cap
        .map(archive::write::MemoryOutput::with_capacity);
    let r = match &mem {
        Some(m) => ar.open_memory(m),
        None => ar.open(Box::new(VecSink(out.clone()))),
    };
    let opened = chk!("open", None, r) == PStatus::Ok;
    if opened {
        'entries: for (i, s) in entries.iter().enumerate() {
            let mut e = build_entry(s);
            let rc = ar.write_header(&mut e);
            if rc != PStatus::Ok {
                rep.errors
                    .push(("write_header".to_string(), Some(i), st(&ar, rc)));
            }
            if rc == PStatus::Fatal {
                break 'entries;
            }
            if (rc == PStatus::Ok || rc == PStatus::Warn) && !s.data.is_empty() {
                match s.write_mode {
                    WriteMode::Whole => {
                        let r = ar.write_data(&s.data);
                        if r < 0 {
                            rep.errors.push((
                                "write_data".to_string(),
                                Some(i),
                                st(&ar, status_of(r)),
                            ));
                        }
                    }
                    WriteMode::Chunked(n) => {
                        for ch in s.data.chunks(n.max(1)) {
                            let r = ar.write_data(ch);
                            if r < 0 {
                                rep.errors.push((
                                    "write_data".to_string(),
                                    Some(i),
                                    st(&ar, status_of(r)),
                                ));
                                break;
                            }
                        }
                    }
                    WriteMode::Blocks => panic!("Blocks unsupported"),
                }
            }
            let fr = ar.finish_entry();
            if fr != PStatus::Ok {
                rep.errors
                    .push(("finish_entry".to_string(), Some(i), st(&ar, fr)));
            }
            if fr == PStatus::Fatal {
                break 'entries;
            }
        }
    }
    let crc = ar.close();
    rep.close = st(&ar, crc);
    ar.free();
    rep.bytes = match &mem {
        Some(m) => m.to_vec(),
        None => out.lock().unwrap().clone(),
    };
    rep
}

fn status_of(r: isize) -> PStatus {
    match r {
        -30 => PStatus::Fatal,
        -25 => PStatus::Failed,
        -20 => PStatus::Retry,
        -20..=-1 => PStatus::Warn,
        _ => PStatus::Fatal,
    }
}

/// Deterministic compressible test data.
pub fn data(seed: u64, n: usize, kind: u8) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut v = Vec::with_capacity(n);
    let words: [&[u8]; 8] = [
        b"alpha ",
        b"beta ",
        b"gamma ",
        b"delta\n",
        b"epsilon ",
        b"zeta ",
        b"eta ",
        b"theta\n",
    ];
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        match kind {
            0 => v.push((x >> 24) as u8),                            // random
            1 => v.extend_from_slice(words[(x >> 33) as usize % 8]), // text-like
            _ => v.push(b'a' + ((x >> 40) % 3) as u8),               // very compressible
        }
    }
    v.truncate(n);
    v
}

/// Write with both implementations and demand identical errors, close status and bytes, and
/// identical C-reader read-back of both.
pub fn compare_write(fmt: &str, what: &str, entries: &[EntrySpec], opts: &WriteOptions) {
    let c = archive_oracle::write_archive(entries, opts);
    let r = rs_write_archive(entries, opts);
    assert_eq!(c.errors, r.errors, "{what}: errors differ");
    assert_eq!(c.close, r.close, "{what}: close differs");
    assert_eq!(c.format_code, r.format_code);
    assert_eq!(c.format_name, r.format_name);
    if c.bytes != r.bytes {
        let at = c.bytes.iter().zip(r.bytes.iter()).position(|(a, b)| a != b);
        panic!(
            "{what}: bytes differ (C {} bytes, Rust {} bytes, first diff at {:?})",
            c.bytes.len(),
            r.bytes.len(),
            at
        );
    }
    let ro = archive_oracle::ReadOptions {
        formats: vec![fmt.into()],
        ..Default::default()
    };
    assert_eq!(
        archive_oracle::read_archive(&r.bytes, &ro),
        archive_oracle::read_archive(&c.bytes, &ro),
        "{what}: oracle readback differs"
    );
}
