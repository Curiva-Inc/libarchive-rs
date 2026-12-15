mod common;
use archive::util::*;
use archive_oracle::ffi;
use common::*;
use std::ffi::{CStr, CString};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

#[derive(Debug, PartialEq, Clone)]
struct Rec {
    status: i32,
    err: Option<(i32, String)>,
    path: String,
    sourcepath: String,
    filetype: u32,
    mode: u32,
    size: i64,
    uid: i64,
    gid: i64,
    uname: String,
    gname: String,
    mtime: (i64, i64),
    ctime: (i64, i64),
    atime: (i64, i64),
    nlink: u32,
    ino: i64,
    dev: u64,
    symlink: String,
    hardlink: String,
    xattrs: Vec<(String, Vec<u8>)>,
    sparse: Vec<(i64, i64)>,
    fflags: (u64, u64),
    can_descend: i32,
    descend: i32,
    fs: (i32, i32, i32),
    blocks: Vec<(i64, usize)>,
    data_status: i32,
    data_err: Option<(i32, String)>,
    data: Vec<u8>,
}

fn cstr(p: *const libc::c_char) -> String {
    if p.is_null() {
        String::from("<null>")
    } else {
        // SAFETY: the C library returns NUL-terminated strings.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}

#[derive(Clone, Default)]
struct Cfg {
    symlink: char,
    behavior: i32,
    std_lookup: bool,
    exclude: Option<&'static str>,
    include_uname: Option<&'static str>,
    newer: Option<i64>,
    older: Option<i64>,
    descend: bool,
    read_data: bool,
}

type ErrInfo = Option<(i32, String)>;
type Run = (Vec<Rec>, usize, (i32, ErrInfo));

fn norm_err(s: Option<(i32, String)>) -> Option<(i32, String)> {
    s
}

fn run_c(root: &Path, cfg: &Cfg) -> Run {
    // SAFETY: plain FFI use of the C library with valid strings; entries and buffers are valid for
    // the duration of each call.
    unsafe {
        let a = ffi::archive_read_disk_new();
        match cfg.symlink {
            'L' => ffi::archive_read_disk_set_symlink_logical(a),
            'H' => ffi::archive_read_disk_set_symlink_hybrid(a),
            _ => ffi::archive_read_disk_set_symlink_physical(a),
        };
        if cfg.std_lookup {
            ffi::archive_read_disk_set_standard_lookup(a);
        }
        ffi::archive_read_disk_set_behavior(a, cfg.behavior);
        static mut EXCLUDED: usize = 0;
        EXCLUDED = 0;
        unsafe extern "C" fn cb(
            _a: *mut ffi::archive,
            _d: *mut libc::c_void,
            _e: *mut ffi::archive_entry,
        ) {
            EXCLUDED += 1;
        }
        let mut m = std::ptr::null_mut();
        if cfg.exclude.is_some()
            || cfg.include_uname.is_some()
            || cfg.newer.is_some()
            || cfg.older.is_some()
        {
            m = ffi::archive_match_new();
            if let Some(p) = cfg.exclude {
                ffi::archive_match_exclude_pattern(m, CString::new(p).unwrap().as_ptr());
            }
            if let Some(u) = cfg.include_uname {
                ffi::archive_match_include_uname(m, CString::new(u).unwrap().as_ptr());
            }
            if let Some(t) = cfg.newer {
                ffi::archive_match_include_time(m as *mut _, 0x0100 | 0x0001, t, 0);
            }
            if let Some(t) = cfg.older {
                ffi::archive_match_include_time(m as *mut _, 0x0100 | 0x0002, t, 0);
            }
            ffi::archive_read_disk_set_matching(a, m as *mut _, Some(cb), std::ptr::null_mut());
        }
        let path = CString::new(root.to_str().unwrap()).unwrap();
        let open = ffi::archive_read_disk_open(a, path.as_ptr());
        let mut recs = vec![];
        let e = ffi::archive_entry_new();
        let err = |a: *mut ffi::archive| {
            let es = ffi::archive_error_string(a);
            if es.is_null() {
                None
            } else {
                Some((ffi::archive_errno(a), cstr(es)))
            }
        };
        loop {
            ffi::archive_clear_error(a);
            let r = ffi::archive_read_next_header2(a, e);
            if r == 1 || r == -30 {
                break;
            }
            let mut rec = Rec {
                status: r,
                err: norm_err(err(a)),
                path: cstr(ffi::archive_entry_pathname(e)),
                sourcepath: cstr(ffi::archive_entry_sourcepath(e)),
                filetype: ffi::archive_entry_filetype(e) as u32,
                mode: ffi::archive_entry_mode(e) as u32,
                size: ffi::archive_entry_size(e),
                uid: ffi::archive_entry_uid(e),
                gid: ffi::archive_entry_gid(e),
                uname: cstr(ffi::archive_entry_uname(e)),
                gname: cstr(ffi::archive_entry_gname(e)),
                mtime: (
                    ffi::archive_entry_mtime(e),
                    ffi::archive_entry_mtime_nsec(e),
                ),
                ctime: (
                    ffi::archive_entry_ctime(e),
                    ffi::archive_entry_ctime_nsec(e),
                ),
                atime: (
                    ffi::archive_entry_atime(e),
                    ffi::archive_entry_atime_nsec(e),
                ),
                nlink: ffi::archive_entry_nlink(e),
                ino: ffi::archive_entry_ino(e),
                dev: ffi::archive_entry_dev(e) as u64,
                symlink: cstr(ffi::archive_entry_symlink(e)),
                hardlink: cstr(ffi::archive_entry_hardlink(e)),
                xattrs: vec![],
                sparse: vec![],
                fflags: {
                    let (mut s, mut c) = (0u64, 0u64);
                    ffi::archive_entry_fflags(e, &mut s, &mut c);
                    (s, c)
                },
                can_descend: 0,
                descend: 0,
                fs: (0, 0, 0),
                blocks: vec![],
                data_status: 0,
                data_err: None,
                data: vec![],
            };
            ffi::archive_entry_xattr_reset(e);
            loop {
                let (mut n, mut v, mut sz): (*const libc::c_char, *const libc::c_void, usize) =
                    (std::ptr::null(), std::ptr::null(), 0);
                if ffi::archive_entry_xattr_next(e, &mut n, &mut v, &mut sz) != 0 {
                    break;
                }
                rec.xattrs.push((
                    cstr(n),
                    std::slice::from_raw_parts(v as *const u8, sz).to_vec(),
                ));
            }
            ffi::archive_entry_sparse_reset(e);
            loop {
                let (mut o, mut l) = (0i64, 0i64);
                if ffi::archive_entry_sparse_next(e, &mut o, &mut l) != 0 {
                    break;
                }
                rec.sparse.push((o, l));
            }
            if r >= -20 {
                rec.can_descend = ffi::archive_read_disk_can_descend(a);
                rec.fs = (
                    ffi::archive_read_disk_current_filesystem(a),
                    ffi::archive_read_disk_current_filesystem_is_synthetic(a),
                    ffi::archive_read_disk_current_filesystem_is_remote(a),
                );
                if cfg.descend && rec.can_descend != 0 {
                    rec.descend = ffi::archive_read_disk_descend(a);
                }
                if cfg.read_data {
                    ffi::archive_clear_error(a);
                    loop {
                        let (mut buf, mut sz, mut off): (*const libc::c_void, usize, i64) =
                            (std::ptr::null(), 0, 0);
                        let rr = ffi::archive_read_data_block(a, &mut buf, &mut sz, &mut off);
                        if rr != 0 {
                            rec.data_status = rr;
                            rec.data_err = err(a);
                            break;
                        }
                        rec.blocks.push((off, sz));
                        rec.data
                            .extend_from_slice(std::slice::from_raw_parts(buf as *const u8, sz));
                    }
                }
            }
            recs.push(rec);
            if recs.len() > 10000 {
                break;
            }
        }
        let close_err = (ffi::archive_read_close(a), err(a));
        let ex = EXCLUDED;
        ffi::archive_entry_free(e);
        ffi::archive_read_free(a);
        if !m.is_null() {
            ffi::archive_match_free(m);
        }
        let _ = open;
        (recs, ex, close_err)
    }
}

fn run_rs(root: &Path, cfg: &Cfg) -> Run {
    use archive::disk::read_disk::ArchiveReadDisk;
    use archive::entry::Entry;
    use archive::match_::ArchiveMatch;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    let mut a = ArchiveReadDisk::new();
    match cfg.symlink {
        'L' => a.set_symlink_logical(),
        'H' => a.set_symlink_hybrid(),
        _ => a.set_symlink_physical(),
    };
    if cfg.std_lookup {
        a.set_standard_lookup();
    }
    a.set_behavior(cfg.behavior);
    let excluded = Rc::new(Cell::new(0usize));
    if cfg.exclude.is_some()
        || cfg.include_uname.is_some()
        || cfg.newer.is_some()
        || cfg.older.is_some()
    {
        let mut m = ArchiveMatch::new();
        if let Some(p) = cfg.exclude {
            m.exclude_pattern(p);
        }
        if let Some(u) = cfg.include_uname {
            m.include_uname(u);
        }
        if let Some(t) = cfg.newer {
            m.include_time(0x0100 | 0x0001, t, 0);
        }
        if let Some(t) = cfg.older {
            m.include_time(0x0100 | 0x0002, t, 0);
        }
        let ex = excluded.clone();
        a.set_matching(
            Some(Rc::new(RefCell::new(m))),
            Some(Box::new(move |_a, _e| ex.set(ex.get() + 1))),
        );
    }
    a.open(root.to_str().unwrap().as_bytes());
    let mut recs = vec![];
    let mut e = Entry::new();
    let s = |b: Option<&[u8]>| match b {
        Some(b) => String::from_utf8_lossy(b).into_owned(),
        None => "<null>".to_string(),
    };
    loop {
        a.archive.clear_error();
        let r = a.next_header2(&mut e).code();
        if r == 1 || r == -30 {
            break;
        }
        let err = |a: &ArchiveReadDisk| {
            a.archive
                .error_string()
                .map(|m| (a.archive.errno(), m.to_string()))
        };
        let mut rec = Rec {
            status: r,
            err: err(&a),
            path: s(e.pathname()),
            sourcepath: s(e.sourcepath()),
            filetype: e.filetype(),
            mode: e.mode(),
            size: e.size(),
            uid: e.uid(),
            gid: e.gid(),
            uname: s(e.uname()),
            gname: s(e.gname()),
            mtime: (e.mtime(), e.mtime_nsec()),
            ctime: (e.ctime(), e.ctime_nsec()),
            atime: (e.atime(), e.atime_nsec()),
            nlink: e.nlink(),
            ino: e.ino(),
            dev: e.dev(),
            symlink: s(e.symlink()),
            hardlink: s(e.hardlink()),
            xattrs: vec![],
            sparse: vec![],
            fflags: e.fflags(),
            can_descend: 0,
            descend: 0,
            fs: (0, 0, 0),
            blocks: vec![],
            data_status: 0,
            data_err: None,
            data: vec![],
        };
        e.xattr_reset();
        while let Some((n, v)) = e.xattr_next() {
            rec.xattrs
                .push((String::from_utf8_lossy(n).into_owned(), v.to_vec()));
        }
        e.sparse_reset();
        while let Some((o, l)) = e.sparse_next() {
            rec.sparse.push((o, l));
        }
        if r >= -20 {
            rec.can_descend = a.can_descend();
            rec.fs = (
                a.current_filesystem(),
                a.current_filesystem_is_synthetic(),
                a.current_filesystem_is_remote(),
            );
            if cfg.descend && rec.can_descend != 0 {
                rec.descend = a.descend().code();
            }
            if cfg.read_data {
                a.archive.clear_error();
                loop {
                    let (rr, data, off) = a.read_data_block();
                    if rr.code() != 0 {
                        let (c, es) = (
                            rr.code(),
                            a.archive
                                .error_string()
                                .map(|m| (a.archive.errno(), m.to_string())),
                        );
                        rec.data_status = c;
                        rec.data_err = es;
                        break;
                    }
                    rec.blocks.push((off, data.len()));
                    rec.data.extend_from_slice(data);
                }
            }
        }
        recs.push(rec);
        if recs.len() > 10000 {
            break;
        }
    }
    let c = a.close().code();
    let close_err = (
        c,
        a.archive
            .error_string()
            .map(|m| (a.archive.errno(), m.to_string())),
    );
    a.free();
    (recs, excluded.get(), close_err)
}

fn setxattr(p: &Path, n: &str, v: &[u8]) {
    let c = CString::new(p.to_str().unwrap()).unwrap();
    let nc = CString::new(n).unwrap();
    // SAFETY: valid NUL-terminated strings and a valid buffer.
    unsafe {
        libc::lsetxattr(c.as_ptr(), nc.as_ptr(), v.as_ptr() as *const _, v.len(), 0);
    }
}

fn build_tree(root: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    let w = |p: &str, d: &[u8]| std::fs::write(root.join(p), d).unwrap();
    std::fs::create_dir_all(root.join("a/b/c")).unwrap();
    std::fs::create_dir_all(root.join("empty_dir")).unwrap();
    w("top.txt", b"top level\n");
    w("a/one", b"one");
    w("a/b/two", &vec![2u8; 70_000]);
    w("a/b/c/three.tmp", b"three");
    w("a/b/c/deep.txt", b"deep");
    w("zero", b"");
    w(
        "big",
        &(0..300_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
    );
    w("caf\u{e9} \u{65e5}\u{672c}", b"unicode");
    w("trailing ", b"sp");
    // sparse files
    let mut f = std::fs::File::create(root.join("sparse")).unwrap();
    f.write_all(b"head").unwrap();
    f.seek(SeekFrom::Start(5 << 20)).unwrap();
    f.write_all(b"mid").unwrap();
    f.set_len(10 << 20).unwrap();
    drop(f);
    let f = std::fs::File::create(root.join("allhole")).unwrap();
    f.set_len(1 << 20).unwrap();
    drop(f);
    // links
    symlink("top.txt", root.join("link_file")).unwrap();
    symlink("a", root.join("link_dir")).unwrap();
    symlink("nowhere", root.join("dangling")).unwrap();
    symlink("..", root.join("a/b/up")).unwrap();
    symlink(".", root.join("self")).unwrap();
    std::fs::hard_link(root.join("a/one"), root.join("a/one_hard")).unwrap();
    // fifo
    let c = CString::new(root.join("fifo").to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    unsafe {
        libc::mkfifo(c.as_ptr(), 0o640);
    }
    // xattrs
    setxattr(&root.join("top.txt"), "user.k", b"value");
    setxattr(&root.join("a"), "user.dir", b"d");
    setxattr(&root.join("a/one"), "user.empty", b"");
    // permissions and times
    std::fs::write(root.join("noread"), b"secret").unwrap();
    std::fs::set_permissions(root.join("noread"), std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(root.join("a/one"), std::fs::Permissions::from_mode(0o4755)).unwrap();
    std::fs::set_permissions(
        root.join("empty_dir"),
        std::fs::Permissions::from_mode(0o1777),
    )
    .unwrap();
    let t = libc::timespec {
        tv_sec: 1_400_000_000,
        tv_nsec: 5,
    };
    let c = CString::new(root.join("top.txt").to_str().unwrap()).unwrap();
    // SAFETY: valid path and timespec array.
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), 0);
    }
}

fn cleanup(root: &Path) {
    let _ = std::fs::set_permissions(root.join("noread"), std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(root);
}

fn atime_of(p: &Path) -> (i64, i64) {
    let m = std::fs::symlink_metadata(p).unwrap();
    (m.atime(), m.atime_nsec())
}

fn compare_read(name: &str, cfg: Cfg, tweak: impl Fn(&Path)) {
    let _g = serial();
    let root = tmpdir(&format!("rd-{name}"));
    build_tree(&root);
    tweak(&root);
    let (c, cex, cclose) = run_c(&root, &cfg);
    let (r, rex, rclose) = run_rs(&root, &cfg);
    cleanup(&root);
    if cfg.older.is_none() && cfg.include_uname.is_none() {
        assert!(!c.is_empty(), "{name}: the C walk produced nothing");
    }
    // atime moves when the first reader reads a file: not comparable, unless restored.
    let mask = |mut v: Vec<Rec>| {
        for x in v.iter_mut() {
            // readlink(2) itself updates a symlink's atime, whatever the reader does.
            if cfg.behavior & ARCHIVE_READDISK_RESTORE_ATIME == 0 || x.filetype == 0o120000 {
                x.atime = (0, 0);
            }
            x.ctime = (0, 0);
        }
        v
    };
    let (c, r) = (mask(c), mask(r));
    assert_eq!(c.len(), r.len(), "{name}: entry counts differ");
    for (i, (x, y)) in c.iter().zip(r.iter()).enumerate() {
        assert_eq!(
            x, y,
            "{name}: entry #{i} ({}) differs (left = C, right = Rust)",
            x.path
        );
    }
    assert_eq!(cex, rex, "{name}: excluded callback counts differ");
    assert_eq!(cclose, rclose, "{name}: close status differs");
}

fn cfg(symlink: char, behavior: i32) -> Cfg {
    Cfg {
        symlink,
        behavior,
        std_lookup: true,
        descend: true,
        read_data: true,
        ..Cfg::default()
    }
}

#[test]
fn physical_walk() {
    compare_read("phys", cfg('P', 0), |_| {});
}

#[test]
fn logical_walk() {
    compare_read("logi", cfg('L', 0), |_| {});
}

#[test]
fn hybrid_walk() {
    compare_read("hyb", cfg('H', 0), |_| {});
}

#[test]
fn no_descend() {
    let mut c = cfg('P', 0);
    c.descend = false;
    compare_read("nodesc", c, |_| {});
}

#[test]
fn no_lookup() {
    let mut c = cfg('P', 0);
    c.std_lookup = false;
    compare_read("nolookup", c, |_| {});
}

#[test]
fn behaviors() {
    for (i, b) in [
        ARCHIVE_READDISK_NO_XATTR,
        ARCHIVE_READDISK_NO_ACL,
        ARCHIVE_READDISK_NO_FFLAGS,
        ARCHIVE_READDISK_NO_SPARSE,
        ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS,
        ARCHIVE_READDISK_HONOR_NODUMP,
        ARCHIVE_READDISK_NO_XATTR
            | ARCHIVE_READDISK_NO_ACL
            | ARCHIVE_READDISK_NO_FFLAGS
            | ARCHIVE_READDISK_NO_SPARSE,
    ]
    .iter()
    .enumerate()
    {
        compare_read(&format!("beh{i}"), cfg('P', *b), |_| {});
    }
}

#[test]
fn restore_atime() {
    let mut c = cfg('P', ARCHIVE_READDISK_RESTORE_ATIME);
    c.read_data = true;
    compare_read("atime", c, |_| {});
}

#[test]
fn restore_atime_actually_restores() {
    let _g = serial();
    let root = tmpdir("rd-atime2");
    build_tree(&root);
    let p = root.join("a/b/two");
    let before = atime_of(&p);
    let mut c = cfg('P', ARCHIVE_READDISK_RESTORE_ATIME);
    c.descend = true;
    let _ = run_rs(&root, &c);
    let after = atime_of(&p);
    cleanup(&root);
    assert_eq!(before, after);
}

#[test]
fn matching_exclude_pattern() {
    let mut c = cfg('P', 0);
    c.exclude = Some("*.tmp");
    compare_read("exclude", c, |_| {});
}

#[test]
fn matching_time_and_owner() {
    let mut c = cfg('P', 0);
    c.newer = Some(1_450_000_000);
    compare_read("newer", c, |_| {});
    let mut c = cfg('P', 0);
    c.older = Some(1_450_000_000);
    compare_read("older", c.clone(), |_| {});
    // With an old root directory the walk starts, and only the old top.txt is picked up.
    compare_read("older-root", c, |root| {
        let t = libc::timespec {
            tv_sec: 1_400_000_000,
            tv_nsec: 5,
        };
        let p = CString::new(root.to_str().unwrap()).unwrap();
        // SAFETY: valid path and timespec array.
        unsafe {
            libc::utimensat(libc::AT_FDCWD, p.as_ptr(), [t, t].as_ptr(), 0);
        }
    });
    let mut c = cfg('P', 0);
    c.include_uname = Some("nosuchuser");
    compare_read("owner", c, |_| {});
}

#[test]
fn unreadable_directory_and_missing_root() {
    compare_read("locked", cfg('P', 0), |root| {
        std::fs::create_dir(root.join("locked")).unwrap();
        std::fs::write(root.join("locked/x"), b"x").unwrap();
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
    });
    let _g = serial();
    let root = tmpdir("rd-missing");
    let missing = root.join("nope");
    let c = cfg('P', 0);
    let (a, _, ac) = run_c(&missing, &c);
    let (b, _, bc) = run_rs(&missing, &c);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(a, b);
    assert_eq!(ac, bc);
}

#[test]
fn single_file_root() {
    let _g = serial();
    let root = tmpdir("rd-single");
    std::fs::write(root.join("f"), b"just a file").unwrap();
    for sym in ['P', 'L', 'H'] {
        let p = root.join("f");
        let c = cfg(sym, 0);
        let (mut a, _, ac) = run_c(&p, &c);
        let (mut b, _, bc) = run_rs(&p, &c);
        for x in a.iter_mut().chain(b.iter_mut()) {
            x.atime = (0, 0);
        }
        assert_eq!(a, b);
        assert_eq!(ac, bc);
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn relative_root() {
    // A relative starting path exercises the initial-directory handling.
    let _g = serial();
    let root = tmpdir("rd-rel");
    build_tree(&root);
    let old = std::env::current_dir().unwrap();
    std::env::set_current_dir(&root).unwrap();
    let c = cfg('P', 0);
    let run = |f: &dyn Fn(&Path, &Cfg) -> _| f(Path::new("a"), &c);
    let a = run(&|p, c| run_c(p, c));
    let b = run(&|p, c| run_rs(p, c));
    std::env::set_current_dir(old).unwrap();
    cleanup(&root);
    let mask = |mut v: Vec<Rec>| {
        for x in v.iter_mut() {
            x.atime = (0, 0);
            x.ctime = (0, 0);
        }
        v
    };
    assert_eq!(mask(a.0), mask(b.0));
    assert_eq!(a.2, b.2);
}

#[test]
fn tree_content_sanity() {
    let _g = serial();
    let root = tmpdir("rd-sanity");
    build_tree(&root);
    let (recs, _, _) = run_rs(&root, &cfg('P', 0));
    cleanup(&root);
    let find = |n: &str| {
        recs.iter()
            .find(|r| r.path.ends_with(n))
            .unwrap_or_else(|| panic!("no {n}"))
    };
    assert_eq!(
        find("/top.txt").xattrs,
        vec![("user.k".to_string(), b"value".to_vec())]
    );
    assert_eq!(
        find("/sparse").sparse.len(),
        2,
        "{:?}",
        find("/sparse").sparse
    );
    assert_eq!(find("/allhole").sparse, vec![(0, 0)]);
    assert_eq!(find("/link_file").symlink, "top.txt");
    assert!(recs.iter().any(|r| r.path.ends_with("/a/b/c/deep.txt")));
    assert!(
        recs.iter().any(|r| r.path.ends_with("/a/b/up")),
        "symlink to parent listed"
    );
    assert!(
        recs.iter().all(|r| !r.path.ends_with("/a/b/up/a")),
        "physical walk must not follow it"
    );
    assert_eq!(
        find("/noread").status,
        -25,
        "unreadable file: {:?} {:?}",
        find("/noread").err,
        find("/noread").data_err
    );
    assert_eq!(find("/top.txt").mtime, (1_400_000_000, 5));
    assert_eq!(find("/a/one").nlink, 2);
}

#[test]
fn posix_acl_roundtrip_write_then_read() {
    use archive::disk::read_disk::ArchiveReadDisk;
    use archive::disk::write_disk::ArchiveWriteDisk;
    use archive::entry::acl::*;
    use archive::entry::Entry;
    let _g = serial();
    let root = tmpdir("acl");
    let uid = unsafe { libc::geteuid() } as i32;
    let mut a = ArchiveWriteDisk::new();
    a.set_standard_lookup();
    a.set_options(ARCHIVE_EXTRACT_ACL | ARCHIVE_EXTRACT_PERM);
    let mut e = Entry::new();
    e.set_pathname(root.join("f").to_str().unwrap());
    e.set_mode(0o100640);
    e.set_size(0);
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        6,
        ARCHIVE_ENTRY_ACL_USER_OBJ,
        -1,
        None::<&[u8]>,
    );
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        6,
        ARCHIVE_ENTRY_ACL_USER,
        uid.max(1) + 1,
        None::<&[u8]>,
    );
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        4,
        ARCHIVE_ENTRY_ACL_GROUP_OBJ,
        -1,
        None::<&[u8]>,
    );
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        6,
        ARCHIVE_ENTRY_ACL_MASK,
        -1,
        None::<&[u8]>,
    );
    e.acl_add_entry(
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        0,
        ARCHIVE_ENTRY_ACL_OTHER,
        -1,
        None::<&[u8]>,
    );
    let h = a.write_header(&mut e);
    let f = a.finish_entry();
    a.close();
    let supported = h.code() == 0 && f.code() == 0;
    let mut r = ArchiveReadDisk::new();
    r.set_standard_lookup();
    r.open(root.to_str().unwrap().as_bytes());
    let mut got = None;
    let mut ent = Entry::new();
    loop {
        let s = r.next_header2(&mut ent).code();
        if s == 1 || s == -30 {
            break;
        }
        if r.can_descend() != 0 {
            r.descend();
        }
        if ent.pathname().map(|p| p.ends_with(b"/f")).unwrap_or(false) {
            got = ent
                .acl_to_text(
                    ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
                )
                .map(|t| String::from_utf8_lossy(&t).into_owned());
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(supported, "write {:?} {:?}", h, f);
    let t = got.expect("file seen");
    assert!(t.contains("mask::rw-") && t.contains("user:"), "{t}");
}
