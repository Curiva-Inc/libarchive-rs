//! Shared helpers: entry specs applied with the C oracle writer and with the Rust one, and
//! file-tree snapshots.
#![allow(dead_code)]

use archive_oracle::ffi;
use std::ffi::{CStr, CString};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

/// Tree walking and the writer change the process cwd and umask: serialize every test.
pub fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A fresh empty directory under the scratch area.
pub fn tmpdir(name: &str) -> PathBuf {
    let base = std::env::var("DISK_DIFFTEST_TMP").unwrap_or_else(|_| {
        std::env::var("CARGO_TARGET_TMPDIR").unwrap_or_else(|_| "/tmp".to_string())
    });
    let p = PathBuf::from(base).join(format!("disk-difftest-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[derive(Clone, Debug)]
pub enum Kind {
    File,
    Dir,
    Symlink(String),
    Hardlink(String),
    Fifo,
}

#[derive(Clone, Debug)]
pub struct Spec {
    pub path: String,
    pub kind: Kind,
    pub perm: u32,
    pub mtime: (i64, i64),
    pub uid: i64,
    pub gid: i64,
    pub size: Option<i64>,
    /// (offset, data) blocks written with write_data_block.
    pub blocks: Vec<(i64, Vec<u8>)>,
    pub sparse: Vec<(i64, i64)>,
    pub xattrs: Vec<(String, Vec<u8>)>,
}

impl Spec {
    pub fn new(path: &str, kind: Kind, perm: u32) -> Spec {
        Spec {
            path: path.to_string(),
            kind,
            perm,
            mtime: (1_500_000_000, 123_456_789),
            uid: unsafe { libc::geteuid() } as i64,
            gid: unsafe { libc::getegid() } as i64,
            size: None,
            blocks: vec![],
            sparse: vec![],
            xattrs: vec![],
        }
    }
    pub fn file(path: &str, perm: u32, data: &[u8]) -> Spec {
        let mut s = Spec::new(path, Kind::File, perm);
        s.size = Some(data.len() as i64);
        if !data.is_empty() {
            s.blocks.push((0, data.to_vec()));
        }
        s
    }
    pub fn dir(path: &str, perm: u32) -> Spec {
        Spec::new(path, Kind::Dir, perm)
    }
    pub fn symlink(path: &str, target: &str) -> Spec {
        Spec::new(path, Kind::Symlink(target.to_string()), 0o777)
    }
    pub fn hardlink(path: &str, target: &str) -> Spec {
        let mut s = Spec::new(path, Kind::Hardlink(target.to_string()), 0o644);
        s.size = Some(0);
        s
    }
}

/// Outcome of one `write_header` / data / `finish_entry` sequence.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Step {
    pub header: (i32, i32, String),
    pub data: Vec<(isize, i32, String)>,
    pub finish: (i32, i32, String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub steps: Vec<Step>,
    pub close: (i32, i32, String),
}

fn norm(s: &str, root: &Path) -> String {
    s.replace(root.to_str().unwrap(), "<ROOT>")
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

pub const AE_IFREG: u32 = 0o100000;
pub const AE_IFDIR: u32 = 0o040000;
pub const AE_IFLNK: u32 = 0o120000;
pub const AE_IFIFO: u32 = 0o010000;

/// Apply `specs` below `root` with the C oracle's archive_write_disk.
pub fn apply_c(root: &Path, specs: &[Spec], flags: i32) -> Outcome {
    // SAFETY: plain FFI use of the C library with valid NUL-terminated strings and buffers.
    unsafe {
        let a = ffi::archive_write_disk_new();
        ffi::archive_write_disk_set_standard_lookup(a);
        ffi::archive_write_disk_set_options(a, flags);
        let mut steps = vec![];
        let st = |a: *mut ffi::archive, r: i32| -> (i32, i32, String) {
            let es = ffi::archive_error_string(a);
            let e = if es.is_null() {
                String::new()
            } else {
                CStr::from_ptr(es).to_string_lossy().into_owned()
            };
            (r, ffi::archive_errno(a), norm(&e, root))
        };
        for sp in specs {
            let e = ffi::archive_entry_new();
            let full = format!("{}/{}", root.display(), sp.path);
            ffi::archive_entry_set_pathname(e, cs(&full).as_ptr());
            let ft = match &sp.kind {
                Kind::File | Kind::Hardlink(_) => AE_IFREG,
                Kind::Dir => AE_IFDIR,
                Kind::Symlink(_) => AE_IFLNK,
                Kind::Fifo => AE_IFIFO,
            };
            ffi::archive_entry_set_mode(e, ft | sp.perm);
            match &sp.kind {
                Kind::Symlink(t) => ffi::archive_entry_set_symlink(e, cs(t).as_ptr()),
                Kind::Hardlink(t) => {
                    let t = format!("{}/{}", root.display(), t);
                    ffi::archive_entry_set_hardlink(e, cs(&t).as_ptr())
                }
                _ => {}
            }
            ffi::archive_entry_set_mtime(e, sp.mtime.0, sp.mtime.1);
            ffi::archive_entry_set_atime(e, sp.mtime.0, sp.mtime.1);
            ffi::archive_entry_set_uid(e, sp.uid);
            ffi::archive_entry_set_gid(e, sp.gid);
            if let Some(s) = sp.size {
                ffi::archive_entry_set_size(e, s);
            }
            for (o, l) in &sp.sparse {
                ffi::archive_entry_sparse_add_entry(e, *o, *l);
            }
            for (n, v) in &sp.xattrs {
                ffi::archive_entry_xattr_add_entry(
                    e,
                    cs(n).as_ptr(),
                    v.as_ptr() as *const _,
                    v.len(),
                );
            }
            let h = ffi::archive_write_header(a, e);
            let header = st(a, h);
            let mut data = vec![];
            if h >= -20 {
                for (off, d) in &sp.blocks {
                    let r = ffi::archive_write_data_block(a, d.as_ptr() as *const _, d.len(), *off);
                    let (_, en, es) = st(a, r as i32);
                    data.push((r, en, es));
                }
            }
            let f = ffi::archive_write_finish_entry(a);
            let finish = st(a, f);
            steps.push(Step {
                header,
                data,
                finish,
            });
            ffi::archive_entry_free(e);
        }
        let c = ffi::archive_write_close(a);
        let close = st(a, c);
        ffi::archive_write_free(a);
        Outcome { steps, close }
    }
}

/// Apply `specs` below `root` with the Rust `ArchiveWriteDisk`.
pub fn apply_rs(root: &Path, specs: &[Spec], flags: i32) -> Outcome {
    use archive::disk::write_disk::ArchiveWriteDisk;
    use archive::entry::Entry;
    let mut a = ArchiveWriteDisk::new();
    a.set_standard_lookup();
    a.set_options(flags);
    let mut steps = vec![];
    let st = |a: &ArchiveWriteDisk, r: i32| -> (i32, i32, String) {
        let e = a.archive.error_string().unwrap_or("").to_string();
        (r, a.archive.errno(), norm(&e, root))
    };
    for sp in specs {
        let mut e = Entry::new();
        let full = format!("{}/{}", root.display(), sp.path);
        e.set_pathname(&full);
        let ft = match &sp.kind {
            Kind::File | Kind::Hardlink(_) => AE_IFREG,
            Kind::Dir => AE_IFDIR,
            Kind::Symlink(_) => AE_IFLNK,
            Kind::Fifo => AE_IFIFO,
        };
        e.set_mode(ft | sp.perm);
        match &sp.kind {
            Kind::Symlink(t) => e.set_symlink(t.as_str()),
            Kind::Hardlink(t) => {
                let t = format!("{}/{}", root.display(), t);
                e.set_hardlink(&t)
            }
            _ => {}
        }
        e.set_mtime(sp.mtime.0, sp.mtime.1);
        e.set_atime(sp.mtime.0, sp.mtime.1);
        e.set_uid(sp.uid);
        e.set_gid(sp.gid);
        if let Some(s) = sp.size {
            e.set_size(s);
        }
        for (o, l) in &sp.sparse {
            e.sparse_add_entry(*o, *l);
        }
        for (n, v) in &sp.xattrs {
            e.xattr_add_entry(n.as_bytes(), v);
        }
        let h = a.write_header(&mut e).code();
        let header = st(&a, h);
        let mut data = vec![];
        if h >= -20 {
            for (off, d) in &sp.blocks {
                let r = a.write_data_block(d, *off);
                let (_, en, es) = st(&a, r as i32);
                data.push((r, en, es));
            }
        }
        let f = a.finish_entry().code();
        let finish = st(&a, f);
        steps.push(Step {
            header,
            data,
            finish,
        });
    }
    let c = a.close().code();
    let close = st(&a, c);
    a.free();
    Outcome { steps, close }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Node {
    pub rel: String,
    pub ftype: String,
    pub mode: u32,
    pub size: u64,
    pub mtime: (i64, i64),
    pub uid: u32,
    pub gid: u32,
    pub nlink_group: String,
    pub link: Option<String>,
    pub content: Vec<u8>,
    pub blocks: u64,
    pub xattrs: Vec<(String, Vec<u8>)>,
}

fn xattrs_of(p: &Path) -> Vec<(String, Vec<u8>)> {
    let c = cs(p.to_str().unwrap());
    // SAFETY: valid NUL-terminated path; buffers sized from the size queries.
    unsafe {
        let n = libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0);
        if n <= 0 {
            return vec![];
        }
        let mut buf = vec![0u8; n as usize];
        let n = libc::llistxattr(c.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len());
        buf.truncate(n.max(0) as usize);
        let mut out = vec![];
        for name in buf.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let nc = CString::new(name).unwrap();
            let sz = libc::lgetxattr(c.as_ptr(), nc.as_ptr(), std::ptr::null_mut(), 0);
            let mut v = vec![0u8; sz.max(0) as usize];
            let r = libc::lgetxattr(c.as_ptr(), nc.as_ptr(), v.as_mut_ptr() as *mut _, v.len());
            v.truncate(r.max(0) as usize);
            out.push((String::from_utf8_lossy(name).into_owned(), v));
        }
        out.sort();
        out
    }
}

/// Everything observable about a tree (atime excluded).
pub fn snapshot(root: &Path) -> Vec<Node> {
    let mut out = vec![];
    let mut inodes: std::collections::HashMap<(u64, u64), String> = Default::default();
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut Vec<Node>,
        inodes: &mut std::collections::HashMap<(u64, u64), String>,
    ) {
        // A directory without owner rwx cannot be listed: open it up for the walk and put the mode
        // back afterwards (the recorded node keeps the real mode).
        let dir_mode = std::fs::metadata(dir).unwrap().mode() & 0o7777;
        if dir_mode & 0o700 != 0o700 {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
        }
        let mut ents: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        ents.sort();
        for p in ents {
            let md = std::fs::symlink_metadata(&p).unwrap();
            let ft = md.file_type();
            let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
            let ftype = if ft.is_dir() {
                "dir"
            } else if ft.is_symlink() {
                "symlink"
            } else if ft.is_fifo() {
                "fifo"
            } else if ft.is_file() {
                "file"
            } else {
                "other"
            };
            let key = (md.dev(), md.ino());
            let group = inodes.entry(key).or_insert_with(|| rel.clone()).clone();
            let link = if ft.is_symlink() {
                Some(
                    std::fs::read_link(&p)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string(),
                )
            } else {
                None
            };
            let content = if ft.is_file() {
                match std::fs::read(&p) {
                    Ok(c) => c,
                    Err(_) => {
                        std::fs::set_permissions(
                            &p,
                            std::os::unix::fs::PermissionsExt::from_mode(0o600),
                        )
                        .unwrap();
                        let c = std::fs::read(&p).unwrap();
                        std::fs::set_permissions(
                            &p,
                            std::os::unix::fs::PermissionsExt::from_mode(md.mode() & 0o7777),
                        )
                        .unwrap();
                        c
                    }
                }
            } else {
                vec![]
            };
            out.push(Node {
                rel,
                ftype: ftype.to_string(),
                mode: md.mode() & 0o7777,
                size: if ft.is_dir() { 0 } else { md.size() },
                // Times set by the test are far in the past; "now" is not comparable.
                mtime: if md.mtime() > 1_600_000_000 {
                    (0, 0)
                } else {
                    (md.mtime(), md.mtime_nsec())
                },
                uid: md.uid(),
                gid: md.gid(),
                nlink_group: if md.nlink() > 1 { group } else { String::new() },
                link,
                content,
                blocks: if ft.is_file() { md.blocks() } else { 0 },
                xattrs: xattrs_of(&p),
            });
            if ft.is_dir() {
                walk(root, &p, out, inodes);
            }
        }
        if dir_mode & 0o700 != 0o700 {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(dir_mode))
                .unwrap();
        }
    }
    walk(root, root, &mut out, &mut inodes);
    out
}

/// Run the same specs through both writers in two fresh directories and compare everything.
pub fn compare_write(name: &str, specs: &[Spec], flags: i32, setup: impl Fn(&Path)) {
    let _g = serial();
    let rc = tmpdir(&format!("{name}-c"));
    let rr = tmpdir(&format!("{name}-r"));
    // Same path length for both roots keeps messages comparable after normalisation.
    setup(&rc);
    setup(&rr);
    let oc = apply_c(&rc, specs, flags);
    let or = apply_rs(&rr, specs, flags);
    let sc = snapshot(&rc);
    let sr = snapshot(&rr);
    assert_eq!(
        oc, or,
        "{name}: write outcome differs (left = C, right = Rust)"
    );
    assert_eq!(
        sc, sr,
        "{name}: resulting trees differ (left = C, right = Rust)"
    );
    let _ = std::fs::remove_dir_all(&rc);
    let _ = std::fs::remove_dir_all(&rr);
}
