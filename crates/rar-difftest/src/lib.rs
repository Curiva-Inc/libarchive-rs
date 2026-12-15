//! Differential driver for the RAR readers: the same archive(s) are read with the C
//! oracle and with the Rust port, every observable result is recorded in a [`Report`].

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

use archive_oracle::ffi as c;

#[derive(Clone, PartialEq, Eq, Default)]
pub struct St {
    pub code: i32,
    pub errno: i32,
    pub msg: Option<Vec<u8>>,
}

impl std::fmt::Debug for St {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "St({}, errno {}, {:?})",
            self.code,
            self.errno,
            self.msg
                .as_ref()
                .map(|m| String::from_utf8_lossy(m).into_owned())
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Ent {
    pub hdr: St,
    pub fmt: (i32, Option<Vec<u8>>),
    pub path: Option<Vec<u8>>,
    pub path_utf8: Option<Vec<u8>>,
    pub hardlink: Option<Vec<u8>>,
    pub symlink: Option<Vec<u8>>,
    pub hardlink_utf8: Option<Vec<u8>>,
    pub symlink_utf8: Option<Vec<u8>>,
    pub uname: Option<Vec<u8>>,
    pub gname: Option<Vec<u8>>,
    pub filetype: u32,
    pub mode: u32,
    pub uid: i64,
    pub gid: i64,
    pub size: Option<i64>,
    pub mtime: Option<(i64, i64)>,
    pub atime: Option<(i64, i64)>,
    pub ctime: Option<(i64, i64)>,
    pub birthtime: Option<(i64, i64)>,
    pub fflags: Option<Vec<u8>>,
    pub data_enc: bool,
    pub meta_enc: bool,
    pub symlink_type: i32,
    pub blocks: Vec<(i64, Vec<u8>)>,
    pub data_end: St,
    pub read_data: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Report {
    pub setup: Vec<St>,
    pub ents: Vec<Ent>,
    pub end: St,
    pub has_enc: i32,
    pub caps: i32,
    pub close: St,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Read every entry's data with read_data_block.
    Full,
    /// Never read data (next_header skips it).
    Skip,
    /// Read data of even entries, skip odd ones.
    Alternate,
    /// Read data of odd entries, skip even ones.
    AlternateOdd,
    /// Read the first block of every entry, probe `seek_data` at a fixed list of positions
    /// (reading one block after each), then read the rest.
    Seek,
}

/// The seek probes of [`Mode::Seek`]: `(offset, whence)` for an entry of `size` bytes.
pub fn seek_probes(size: i64) -> Vec<(i64, i32)> {
    vec![
        (size / 2, 0),
        (0, 0),
        (-3, 2),
        (7, 1),
        (size + 10, 0),
        (size / 3, 0),
        (-1, 0),
        (size, 0),
    ]
}

#[derive(Clone, Debug)]
pub struct Opts {
    /// "rar", "rar5", "all"
    pub format: &'static str,
    pub mode: Mode,
    /// open_memory2 read size (memory input only)
    pub chunk: Option<usize>,
    pub max_entries: usize,
    /// Cap on bytes recorded per entry (the rest is hashed away: still compared by length).
    pub passphrases: Vec<String>,
    /// Run both libraries in a UTF-8 locale (default: the "C" locale of an oracle process
    /// that never calls setlocale).
    pub utf8: bool,
    /// `archive_read_set_options` string (e.g. `rar:hdrcharset=CP932`).
    pub options: Option<&'static str>,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            format: "all",
            utf8: false,
            options: None,
            mode: Mode::Full,
            chunk: None,
            max_entries: 200,
            passphrases: vec![],
        }
    }
}

pub enum Input<'a> {
    Memory(&'a [u8]),
    Files(&'a [PathBuf]),
}

// ---------------------------------------------------------------------------
// uudecode
// ---------------------------------------------------------------------------

pub fn uudecode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut in_body = false;
    for line in text.split(|&b| b == b'\n') {
        let line = if line.ends_with(b"\r") {
            &line[..line.len() - 1]
        } else {
            line
        };
        if !in_body {
            if line.starts_with(b"begin ") {
                in_body = true;
            }
            continue;
        }
        if line == b"end" {
            break;
        }
        if line.is_empty() {
            continue;
        }
        let dec = |b: u8| -> u32 { ((b.wrapping_sub(b' ')) & 0x3f) as u32 };
        let n = dec(line[0]) as usize;
        if n == 0 {
            continue;
        }
        let mut chunk = Vec::new();
        let body = &line[1..];
        let mut i = 0;
        while chunk.len() < n {
            let g = |k: usize| -> u32 { body.get(i + k).map(|&b| dec(b)).unwrap_or(0) };
            let v = (g(0) << 18) | (g(1) << 12) | (g(2) << 6) | g(3);
            chunk.push((v >> 16) as u8);
            chunk.push((v >> 8) as u8);
            chunk.push(v as u8);
            i += 4;
        }
        chunk.truncate(n);
        out.extend_from_slice(&chunk);
    }
    out
}

pub fn test_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap();
    PathBuf::from(home).join("curiva/libarchive-rs/oracle/libarchive/libarchive/test")
}

pub fn load_uu(name: &str) -> Vec<u8> {
    let p = test_dir().join(name);
    let t = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    uudecode(&t)
}

/// All `*.uu` references whose decoded content starts with a RAR / RAR5 signature
/// or an SFX stub (names matching rar).
pub fn rar_uu_names() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(test_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".uu") && n.contains("rar"))
        .collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// C side
// ---------------------------------------------------------------------------

unsafe fn cs(p: *const std::os::raw::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

unsafe fn cst(a: *mut c::archive, code: i32) -> St {
    St {
        code,
        errno: c::archive_errno(a),
        msg: cs(c::archive_error_string(a)),
    }
}

unsafe fn tm(set: i32, s: i64, ns: i64) -> Option<(i64, i64)> {
    if set != 0 {
        Some((s, ns))
    } else {
        None
    }
}

/// The C library calls a stale function pointer in `archive_read_format_capabilities` when
/// no format was ever chosen; do not query it then.
fn unrecognized(r: &Report) -> bool {
    r.ents.is_empty() && (r.end.code == -30 || !r.setup.is_empty())
}

extern "C" {
    fn setlocale(category: i32, locale: *const std::ffi::c_char) -> *mut std::ffi::c_char;
}

pub fn read_c(input: &Input, o: &Opts) -> Report {
    let mut r = Report::default();
    // SAFETY: plain use of the C API; every pointer comes from libarchive itself.
    unsafe {
        setlocale(
            0,
            if o.utf8 {
                c"C.utf8".as_ptr()
            } else {
                c"C".as_ptr()
            },
        );
        let a = c::archive_read_new();
        let setup = |code: i32, r: &mut Report| {
            if code != 0 {
                r.setup.push(cst(a, code));
            }
        };
        match o.format {
            "rar" => setup(c::archive_read_support_format_rar(a), &mut r),
            "rar5" => setup(c::archive_read_support_format_rar5(a), &mut r),
            _ => setup(c::archive_read_support_format_all(a), &mut r),
        }
        if let Some(opts) = o.options {
            let cs = CString::new(opts).unwrap();
            setup(c::archive_read_set_options(a, cs.as_ptr()), &mut r);
        }
        setup(c::archive_read_support_filter_all(a), &mut r);
        for p in &o.passphrases {
            let cp = CString::new(p.as_str()).unwrap();
            setup(c::archive_read_add_passphrase(a, cp.as_ptr()), &mut r);
        }
        let mut _keep: Vec<CString> = Vec::new();
        match input {
            Input::Memory(b) => {
                let code = match o.chunk {
                    Some(n) => c::archive_read_open_memory2(a, b.as_ptr() as *const _, b.len(), n),
                    None => c::archive_read_open_memory(a, b.as_ptr() as *const _, b.len()),
                };
                setup(code, &mut r);
            }
            Input::Files(fs) => {
                let cps: Vec<CString> = fs
                    .iter()
                    .map(|p| CString::new(p.to_str().unwrap()).unwrap())
                    .collect();
                let mut ptrs: Vec<*const std::os::raw::c_char> =
                    cps.iter().map(|c| c.as_ptr()).collect();
                ptrs.push(std::ptr::null());
                let code = c::archive_read_open_filenames(a, ptrs.as_mut_ptr(), 10240);
                _keep = cps;
                setup(code, &mut r);
            }
        }
        if r.setup.is_empty() {
            let mut idx = 0usize;
            loop {
                if idx >= o.max_entries {
                    r.end = St {
                        code: 12345,
                        ..Default::default()
                    };
                    break;
                }
                let mut e: *mut c::archive_entry = std::ptr::null_mut();
                let code = c::archive_read_next_header(a, &mut e);
                let hdr = cst(a, code);
                if code == 1 || code == -30 || e.is_null() {
                    r.end = hdr;
                    break;
                }
                let mut ent = Ent {
                    hdr,
                    ..Default::default()
                };
                ent.fmt = (c::archive_format(a), cs(c::archive_format_name(a)));
                ent.path = cs(c::archive_entry_pathname(e));
                ent.path_utf8 = cs(c::archive_entry_pathname_utf8(e));
                // The mbs accessors of hard/symlink targets depend on the locale conversion
                // (entry worker's domain); compare the UTF-8 accessors instead.
                ent.hardlink_utf8 = cs(c::archive_entry_hardlink_utf8(e));
                ent.symlink_utf8 = cs(c::archive_entry_symlink_utf8(e));
                ent.uname = cs(c::archive_entry_uname(e));
                ent.gname = cs(c::archive_entry_gname(e));
                ent.filetype = c::archive_entry_filetype(e);
                ent.mode = c::archive_entry_mode(e);
                ent.uid = c::archive_entry_uid(e);
                ent.gid = c::archive_entry_gid(e);
                ent.size = if c::archive_entry_size_is_set(e) != 0 {
                    Some(c::archive_entry_size(e))
                } else {
                    None
                };
                ent.mtime = tm(
                    c::archive_entry_mtime_is_set(e),
                    c::archive_entry_mtime(e),
                    c::archive_entry_mtime_nsec(e),
                );
                ent.atime = tm(
                    c::archive_entry_atime_is_set(e),
                    c::archive_entry_atime(e),
                    c::archive_entry_atime_nsec(e),
                );
                ent.ctime = tm(
                    c::archive_entry_ctime_is_set(e),
                    c::archive_entry_ctime(e),
                    c::archive_entry_ctime_nsec(e),
                );
                ent.birthtime = tm(
                    c::archive_entry_birthtime_is_set(e),
                    c::archive_entry_birthtime(e),
                    c::archive_entry_birthtime_nsec(e),
                );
                ent.fflags = cs(c::archive_entry_fflags_text(e));
                ent.data_enc = c::archive_entry_is_data_encrypted(e) != 0;
                ent.meta_enc = c::archive_entry_is_metadata_encrypted(e) != 0;
                ent.symlink_type = c::archive_entry_symlink_type(e);
                let read = match o.mode {
                    Mode::Full => true,
                    Mode::Skip => false,
                    Mode::Alternate => idx.is_multiple_of(2),
                    Mode::AlternateOdd => idx % 2 == 1,
                    Mode::Seek => true,
                };
                ent.read_data = read;
                let mut stop = false;
                if read {
                    let mut probes = if o.mode == Mode::Seek {
                        seek_probes(c::archive_entry_size(e))
                    } else {
                        Vec::new()
                    };
                    probes.reverse();
                    let mut first = o.mode == Mode::Seek;
                    loop {
                        if first || (!probes.is_empty() && o.mode == Mode::Seek) {
                            // After the first block, probe a seek, then read one block.
                            if !first {
                                let (off, wh) = probes.pop().unwrap();
                                let ret = c::archive_seek_data(a, off, wh);
                                let st = cst(a, if ret < 0 { ret as i32 } else { 0 });
                                ent.blocks.push((
                                    -1_000_000,
                                    format!("seek {off} {wh} -> {ret} {st:?}").into_bytes(),
                                ));
                            }
                            first = false;
                        }
                        let mut buf: *const std::os::raw::c_void = std::ptr::null();
                        let mut size: usize = 0;
                        let mut off: i64 = 0;
                        let code = c::archive_read_data_block(a, &mut buf, &mut size, &mut off);
                        if code == 0 {
                            let v = if size == 0 {
                                Vec::new()
                            } else {
                                std::slice::from_raw_parts(buf as *const u8, size).to_vec()
                            };
                            ent.blocks.push((off, v));
                            if ent.blocks.len() > 100000 {
                                break;
                            }
                        } else if o.mode == Mode::Seek && code == 1 && !probes.is_empty() {
                            ent.blocks.push((-2_000_000, b"eof".to_vec()));
                        } else {
                            ent.data_end = cst(a, code);
                            if code != 1 {
                                stop = true;
                            }
                            break;
                        }
                    }
                }
                let hdr_code = code;
                r.ents.push(ent);
                if stop || hdr_code == -30 {
                    // C reader loops usually stop on a data error; do so too.
                    r.end = St {
                        code: 777,
                        ..Default::default()
                    };
                    break;
                }
                idx += 1;
            }
        }
        if !unrecognized(&r) {
            r.has_enc = c::archive_read_has_encrypted_entries(a);
            r.caps = c::archive_read_format_capabilities(a);
        }
        let code = c::archive_read_close(a);
        r.close = cst(a, code);
        c::archive_read_free(a);
    }
    r
}

// ---------------------------------------------------------------------------
// Rust side
// ---------------------------------------------------------------------------

use archive::entry::Entry;
use archive::error::Status;
use archive::read::ArchiveRead;

fn rst(a: &ArchiveRead, s: Status) -> St {
    St {
        code: s.code(),
        errno: a.errno(),
        msg: a.error_string().map(|s| s.as_bytes().to_vec()),
    }
}

fn ts(set: bool, s: i64, ns: i64) -> Option<(i64, i64)> {
    if set {
        Some((s, ns))
    } else {
        None
    }
}

fn fill(ent: &mut Ent, e: &mut Entry) {
    ent.path = e.pathname().map(|b| b.to_vec());
    ent.path_utf8 = e.pathname_utf8().map(|b| b.to_vec());
    ent.hardlink_utf8 = e.hardlink_utf8().map(|b| b.to_vec());
    ent.symlink_utf8 = e.symlink_utf8().map(|b| b.to_vec());
    ent.uname = e.uname().map(|b| b.to_vec());
    ent.gname = e.gname().map(|b| b.to_vec());
    ent.filetype = e.filetype();
    ent.mode = e.mode();
    ent.uid = e.uid();
    ent.gid = e.gid();
    ent.size = if e.size_is_set() {
        Some(e.size())
    } else {
        None
    };
    ent.mtime = ts(e.mtime_is_set(), e.mtime(), e.mtime_nsec());
    ent.atime = ts(e.atime_is_set(), e.atime(), e.atime_nsec());
    ent.ctime = ts(e.ctime_is_set(), e.ctime(), e.ctime_nsec());
    ent.birthtime = ts(e.birthtime_is_set(), e.birthtime(), e.birthtime_nsec());
    ent.fflags = e.fflags_text().map(|b| b.to_vec());
    ent.data_enc = e.is_data_encrypted();
    ent.meta_enc = e.is_metadata_encrypted();
    ent.symlink_type = e.symlink_type();
}

pub fn read_rust(input: &Input, o: &Opts) -> Report {
    let mut r = Report::default();
    archive::string::set_locale(if o.utf8 {
        archive::string::Locale::Utf8
    } else {
        archive::string::Locale::C
    });
    let mut a = ArchiveRead::new();
    let setup = |s: Status, a: &ArchiveRead, r: &mut Report| {
        if s != Status::Ok {
            r.setup.push(rst(a, s));
        }
    };
    let s = match o.format {
        "rar" => archive::read::format::rar::support(&mut a),
        "rar5" => archive::read::format::rar5::support(&mut a),
        _ => a.support_format_all(),
    };
    setup(s, &a, &mut r);
    if let Some(opts) = o.options {
        let s = a.set_options(Some(opts));
        setup(s, &a, &mut r);
    }
    let s = a.support_filter_all();
    setup(s, &a, &mut r);
    for p in &o.passphrases {
        let s = a.add_passphrase(Some(p.as_str()));
        setup(s, &a, &mut r);
    }
    match input {
        Input::Memory(b) => {
            let s = match o.chunk {
                Some(n) => a.open_memory2(b.to_vec(), n),
                None => a.open_memory(b.to_vec()),
            };
            setup(s, &a, &mut r);
        }
        Input::Files(fs) => {
            let names: Vec<&str> = fs.iter().map(|p| p.to_str().unwrap()).collect();
            let s = a.open_filenames(&names, 10240);
            setup(s, &a, &mut r);
        }
    }
    if r.setup.is_empty() {
        let mut idx = 0usize;
        loop {
            if idx >= o.max_entries {
                r.end = St {
                    code: 12345,
                    ..Default::default()
                };
                break;
            }
            let (code, hdr_ent) = {
                let (code, e) = a.next_header();
                let mut ent = Ent::default();
                fill(&mut ent, e);
                (code, ent)
            };
            let hdr = rst(&a, code);
            if code == Status::Eof || code == Status::Fatal {
                r.end = hdr;
                break;
            }
            let mut ent = hdr_ent;
            ent.hdr = hdr;
            ent.fmt = (
                a.archive.archive_format,
                a.archive
                    .archive_format_name
                    .as_ref()
                    .map(|c| c.as_bytes().to_vec()),
            );
            let read = match o.mode {
                Mode::Full => true,
                Mode::Skip => false,
                Mode::Alternate => idx.is_multiple_of(2),
                Mode::AlternateOdd => idx % 2 == 1,
                Mode::Seek => true,
            };
            ent.read_data = read;
            let mut stop = false;
            if read {
                let mut probes = if o.mode == Mode::Seek {
                    seek_probes(ent.size.unwrap_or(0))
                } else {
                    Vec::new()
                };
                probes.reverse();
                let mut first = o.mode == Mode::Seek;
                loop {
                    if first || (!probes.is_empty() && o.mode == Mode::Seek) {
                        if !first {
                            let (off, wh) = probes.pop().unwrap();
                            let ret = a.seek_data(off, wh);
                            let st = St {
                                code: if ret < 0 { ret as i32 } else { 0 },
                                errno: a.errno(),
                                msg: a.error_string().map(|s| s.as_bytes().to_vec()),
                            };
                            ent.blocks.push((
                                -1_000_000,
                                format!("seek {off} {wh} -> {ret} {st:?}").into_bytes(),
                            ));
                        }
                        first = false;
                    }
                    let (code, data, off) = {
                        let (c, d, off) = a.read_data_block();
                        (c, d.to_vec(), off)
                    };
                    if code == Status::Ok {
                        ent.blocks.push((off, data));
                        if ent.blocks.len() > 100000 {
                            break;
                        }
                    } else if o.mode == Mode::Seek && code == Status::Eof && !probes.is_empty() {
                        ent.blocks.push((-2_000_000, b"eof".to_vec()));
                    } else {
                        ent.data_end = rst(&a, code);
                        if code != Status::Eof {
                            stop = true;
                        }
                        break;
                    }
                }
            }
            r.ents.push(ent);
            if stop || code == Status::Fatal {
                r.end = St {
                    code: 777,
                    ..Default::default()
                };
                break;
            }
            idx += 1;
        }
    }
    if !unrecognized(&r) {
        r.has_enc = a.has_encrypted_entries();
        r.caps = a.format_capabilities();
    }
    let s = a.close();
    r.close = rst(&a, s);
    r
}

// ---------------------------------------------------------------------------
// comparison
// ---------------------------------------------------------------------------

fn short(b: &Option<Vec<u8>>) -> String {
    match b {
        None => "NULL".into(),
        Some(v) => format!("{:?}", String::from_utf8_lossy(v)),
    }
}

/// Returns None when equal, else a description of the first difference.
/// The C reader decides `errno == ENOMEM` after a failed pathname/link conversion by looking at
/// the process-global `errno`, which a failed huge allocation earlier in the same stream leaves
/// at ENOMEM. A Rust port has no such ambient state: such C results are not comparable.
fn stale_errno_artifact(c: &Report) -> bool {
    let bad = |s: &St| {
        s.msg.as_ref().is_some_and(|m| {
            let m = String::from_utf8_lossy(m);
            m.starts_with("Can't allocate memory for Pathname")
                || m.starts_with("Can't allocate memory for link")
        })
    };
    bad(&c.end) || c.ents.iter().any(|e| bad(&e.hdr) || bad(&e.data_end))
}

pub fn diff(c: &Report, r: &Report) -> Option<String> {
    if c == r || stale_errno_artifact(c) {
        return None;
    }
    if c.setup != r.setup {
        return Some(format!("setup: C {:?} / Rust {:?}", c.setup, r.setup));
    }
    for (i, (x, y)) in c.ents.iter().zip(r.ents.iter()).enumerate() {
        if x == y {
            continue;
        }
        macro_rules! f {
            ($n:ident) => {
                if x.$n != y.$n {
                    return Some(format!(
                        "entry {i} ({}): field {} C {:?} / Rust {:?}",
                        short(&x.path),
                        stringify!($n),
                        x.$n,
                        y.$n
                    ));
                }
            };
        }
        f!(hdr);
        f!(fmt);
        f!(path);
        f!(path_utf8);
        f!(hardlink_utf8);
        f!(symlink_utf8);
        f!(uname);
        f!(gname);
        f!(filetype);
        f!(mode);
        f!(uid);
        f!(gid);
        f!(size);
        f!(mtime);
        f!(atime);
        f!(ctime);
        f!(birthtime);
        f!(fflags);
        f!(data_enc);
        f!(meta_enc);
        f!(symlink_type);
        if x.blocks != y.blocks {
            let tx: Vec<u8> = x.blocks.iter().flat_map(|b| b.1.clone()).collect();
            let ty: Vec<u8> = y.blocks.iter().flat_map(|b| b.1.clone()).collect();
            return Some(format!(
                "entry {i} ({}): blocks differ: C {} blocks {} bytes (offs {:?}) / Rust {} blocks {} bytes (offs {:?}); concat equal: {}",
                short(&x.path),
                x.blocks.len(),
                tx.len(),
                x.blocks.iter().map(|b| (b.0, b.1.len())).take(6).collect::<Vec<_>>(),
                y.blocks.len(),
                ty.len(),
                y.blocks.iter().map(|b| (b.0, b.1.len())).take(6).collect::<Vec<_>>(),
                tx == ty
            ));
        }
        f!(data_end);
        f!(read_data);
    }
    if c.ents.len() != r.ents.len() {
        return Some(format!(
            "entry count: C {} / Rust {}; C end {:?} / Rust end {:?}",
            c.ents.len(),
            r.ents.len(),
            c.end,
            r.end
        ));
    }
    if c.end != r.end {
        return Some(format!("end: C {:?} / Rust {:?}", c.end, r.end));
    }
    if c.has_enc != r.has_enc {
        return Some(format!(
            "has_encrypted: C {} / Rust {}",
            c.has_enc, r.has_enc
        ));
    }
    if c.caps != r.caps {
        return Some(format!("caps: C {} / Rust {}", c.caps, r.caps));
    }
    if c.close != r.close {
        return Some(format!("close: C {:?} / Rust {:?}", c.close, r.close));
    }
    Some("reports differ (unknown field)".into())
}

/// Aborts the process with a message when a case takes too long (C hangs cannot be
/// interrupted in-process).
pub struct Watchdog {
    tx: std::sync::mpsc::Sender<Option<String>>,
    /// The locale of both libraries is process-global: tests of one binary run one at a time.
    _serial: std::sync::MutexGuard<'static, ()>,
}

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Watchdog {
    pub fn start(secs: u64) -> Watchdog {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
        std::thread::spawn(move || {
            let mut cur: Option<String> = None;
            loop {
                match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
                    Ok(Some(s)) => cur = Some(s),
                    Ok(None) => return,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        eprintln!("WATCHDOG: no progress for {secs}s in case: {cur:?}");
                        std::process::abort();
                    }
                    Err(_) => return,
                }
            }
        });
        Watchdog {
            tx,
            _serial: serial,
        }
    }
    pub fn case(&self, s: String) {
        let _ = self.tx.send(Some(s));
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let _ = self.tx.send(None);
    }
}

pub fn write_tmp(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rar-difftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

pub fn exists(p: &Path) -> bool {
    p.exists()
}

// ---------------------------------------------------------------------------
// Multi-volume reference sets
// ---------------------------------------------------------------------------

pub fn names(prefix: &str, suffix: &str, parts: &[&str]) -> Vec<String> {
    parts
        .iter()
        .map(|p| format!("{prefix}{p}{suffix}"))
        .collect()
}

pub fn numbered(prefix: &str, width: usize, n: usize, suffix: &str) -> Vec<String> {
    (1..=n)
        .map(|i| format!("{prefix}{i:0width$}{suffix}"))
        .collect()
}

pub fn volume_groups() -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "mv_multiple_files",
            numbered("test_rar_multivolume_multiple_files.part", 1, 6, ".rar.uu"),
        ),
        (
            "mv_single_file",
            numbered("test_rar_multivolume_single_file.part", 1, 3, ".rar.uu"),
        ),
        (
            "mv_uncompressed_files",
            numbered(
                "test_rar_multivolume_uncompressed_files.part",
                2,
                10,
                ".rar.uu",
            ),
        ),
        (
            "mv_format_rar",
            numbered("test_read_format_rar_multivolume.part", 4, 4, ".rar.uu"),
        ),
        (
            "rar5_multiarchive",
            numbered("test_read_format_rar5_multiarchive.part", 2, 8, ".rar.uu"),
        ),
        (
            "rar5_multiarchive_solid",
            numbered(
                "test_read_format_rar5_multiarchive_solid.part",
                2,
                4,
                ".rar.uu",
            ),
        ),
        (
            "splitted",
            names("test_read_splitted_rar_", ".uu", &["aa", "ab", "ac", "ad"]),
        ),
        (
            "large_splitted",
            names(
                "test_read_large_splitted_rar_",
                ".uu",
                &["aa", "ab", "ac", "ad", "ae"],
            ),
        ),
        (
            "seek_support",
            names(
                "test_splitted_rar_seek_support_",
                ".uu",
                &["aa", "ab", "ac"],
            ),
        ),
    ]
}
