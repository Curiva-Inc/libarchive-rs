//! Shared fixtures for the bsdtar differential tests.
#![allow(dead_code)]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tools_difftest::{c_tool, Case, Outcome};

pub const RUST: &str = env!("CARGO_BIN_EXE_bsdtar");

/// Fixed time of the i-th fixture object.
fn t(i: i64) -> i64 {
    1_600_000_000 + i * 1000
}

/// `utimensat(AT_SYMLINK_NOFOLLOW)`: set atime and mtime of any file type.
pub fn set_times(p: &Path, sec: i64) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let ts = libc::timespec {
        tv_sec: sec as libc::time_t,
        tv_nsec: 0,
    };
    let times = [ts, ts];
    // SAFETY: `c` is a valid NUL-terminated path, `times` points to two valid timespecs.
    let r = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(r, 0, "utimensat {}", p.display());
}

/// The standard tree.  Names are created in a fixed order with fixed times.
pub fn fixture(d: &Path) {
    use std::os::unix::fs::{symlink, PermissionsExt};
    fs::write(d.join("a.txt"), b"hello world\n").unwrap();
    fs::create_dir_all(d.join("dir/sub")).unwrap();
    fs::write(d.join("dir/b.txt"), b"bee\n").unwrap();
    fs::write(d.join("dir/sub/c.txt"), b"see\nsee\n").unwrap();
    fs::create_dir(d.join("empty")).unwrap();
    fs::write(d.join("x.sh"), b"#!/bin/sh\necho x\n").unwrap();
    fs::set_permissions(d.join("x.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        d.join("bin.dat"),
        (0..=255u8).cycle().take(5000).collect::<Vec<u8>>(),
    )
    .unwrap();
    fs::write(d.join("big.txt"), "0123456789abcdef\n".repeat(2000)).unwrap();
    fs::write(d.join("zero.txt"), b"").unwrap();
    symlink("a.txt", d.join("sl")).unwrap();
    symlink("dir", d.join("dirlink")).unwrap();
    fs::hard_link(d.join("a.txt"), d.join("hl")).unwrap();
    fs::write(d.join("list.txt"), b"a.txt\ndir/b.txt\n").unwrap();
    fs::write(d.join("skip.o"), b"obj\n").unwrap();
    fs::write(d.join("dir/skip.o"), b"obj2\n").unwrap();
    let mut i = 0;
    let mut all = vec![];
    fn walk(p: &Path, out: &mut Vec<std::path::PathBuf>) {
        let mut es: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        es.sort();
        for e in es {
            out.push(e.clone());
            if e.symlink_metadata().unwrap().is_dir() {
                walk(&e, out);
            }
        }
    }
    walk(d, &mut all);
    for p in &all {
        i += 1;
        set_times(p, t(i));
    }
    set_times(d, t(100));
}

/// A case that runs in a fresh fixture directory.
pub fn case(args: &[&str]) -> Case {
    Case::new("bsdtar", RUST)
        .args(args.iter().copied())
        .setup(fixture)
        .compare_mtime(true)
}

/// Run `bsdtar` (the C tool) in a fresh fixture directory and return the file `out`.
pub fn c_make(args: &[&str], out: &str) -> Vec<u8> {
    let dir = tools_difftest::tempdir();
    fixture(&dir);
    let st = Command::new(c_tool("bsdtar"))
        .args(args)
        .current_dir(&dir)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "C bsdtar {:?} failed", args);
    let data = fs::read(dir.join(out)).unwrap();
    let _ = fs::remove_dir_all(&dir);
    data
}

/// Case with a prebuilt input archive `in.tar` (made by the C tool with `mk_args`).
pub fn case_in(mk_args: &[&str], args: &[&str]) -> Case {
    let data = c_make(mk_args, "in.tar");
    case(args).file("in.tar", &data)
}

/// Standard archive input: pax-restricted of the fixture (hardlink, symlinks, dirs, files).
pub fn std_archive() -> Vec<u8> {
    c_make(
        &[
            "-cf", "in.tar", "a.txt", "dir", "empty", "x.sh", "bin.dat", "zero.txt", "sl",
            "dirlink", "hl",
        ],
        "in.tar",
    )
}

pub fn case_std(args: &[&str]) -> Case {
    case(args).ffile("in.tar", &std_archive())
}

/// Create with `tool` in a fixture directory (`create_args` must write `out.arc`), then list the
/// result with the C bsdtar (`-tvf`); returns (create outcome without tree, listing stdout).
type Created = (Option<i32>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn create_list_one(tool: &Path, create_args: &[&str], out_name: &str) -> Created {
    use std::os::unix::process::CommandExt;
    let dir = tools_difftest::tempdir();
    fixture(&dir);
    let out = Command::new(tool)
        .arg0("bsdtar")
        .args(create_args)
        .current_dir(&dir)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let arc = dir.join(out_name);
    let (lst, bytes) = if arc.exists() {
        let l = Command::new(c_tool("bsdtar"))
            .args(["-tvf", out_name])
            .current_dir(&dir)
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        let mut s = l.stdout;
        s.extend_from_slice(&l.stderr);
        (s, fs::read(&arc).unwrap())
    } else {
        (vec![], vec![])
    };
    let _ = fs::remove_dir_all(&dir);
    (
        out.status.code(),
        out.stdout,
        out.stderr,
        lst,
        normalize(bytes),
    )
}

/// The gzip header carries the current time (bytes 4..8): zero it.
fn normalize(mut b: Vec<u8>) -> Vec<u8> {
    if b.len() > 8 && b[0] == 0x1f && b[1] == 0x8b {
        b[4..8].fill(0);
    }
    b
}

/// Create with C and Rust, list both results with the C tool; everything except the archive
/// bytes must match (use for formats whose bytes depend on inode/ctime/now).
pub fn assert_same_listing(create_args: &[&str]) {
    let c = create_list_one(&c_tool("bsdtar"), create_args, "out.arc");
    let r = create_list_one(Path::new(RUST), create_args, "out.arc");
    assert_eq!(c.0, r.0, "exit code for {:?}", create_args);
    assert_eq!(
        String::from_utf8_lossy(&c.1),
        String::from_utf8_lossy(&r.1),
        "stdout for {:?}",
        create_args
    );
    assert_eq!(
        String::from_utf8_lossy(&c.2),
        String::from_utf8_lossy(&r.2),
        "stderr for {:?}",
        create_args
    );
    assert_eq!(
        String::from_utf8_lossy(&c.3),
        String::from_utf8_lossy(&r.3),
        "listing for {:?}",
        create_args
    );
}

/// Like `assert_same_listing` but the archive bytes must be identical as well.
pub fn assert_same_bytes(create_args: &[&str]) {
    let c = create_list_one(&c_tool("bsdtar"), create_args, "out.arc");
    let r = create_list_one(Path::new(RUST), create_args, "out.arc");
    assert_eq!(c.0, r.0, "exit code for {:?}", create_args);
    assert_eq!(
        String::from_utf8_lossy(&c.2),
        String::from_utf8_lossy(&r.2),
        "stderr for {:?}",
        create_args
    );
    assert_eq!(
        String::from_utf8_lossy(&c.3),
        String::from_utf8_lossy(&r.3),
        "listing for {:?}",
        create_args
    );
    assert!(
        c.4 == r.4,
        "archive bytes differ for {:?} (C {} bytes, Rust {} bytes)",
        create_args,
        c.4.len(),
        r.4.len()
    );
}

pub fn same(args: &[&str]) -> Outcome {
    case(args).assert_same()
}

/// Define one `#[test]` per case.
#[macro_export]
macro_rules! diff_tests {
    ($($(#[$m:meta])* $name:ident => $body:expr;)*) => {
        $( $(#[$m])* #[test] fn $name() { let _ = $body; } )*
    };
}

/// Like `same` but the `bsdtar 3.8.4 - libarchive ...` version line (whose component list is a
/// documented deviation: no external codec libraries) is replaced by a constant first.
pub fn same_nv(args: &[&str]) {
    let (mut c, mut r) = case(args).run();
    for o in [&mut c, &mut r] {
        let s = String::from_utf8_lossy(&o.stdout).into_owned();
        let s: String = s
            .split_inclusive('\n')
            .map(|l| {
                if l.starts_with("bsdtar 3.8.4 - ") {
                    "bsdtar 3.8.4 - <details> \n".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect();
        o.stdout = s.into_bytes();
    }
    if let Some(d) = tools_difftest::diff(&c, &r) {
        panic!("C and Rust differ for {:?}\n{}", args, d);
    }
}

/// `Case::file` plus a fixed mtime on the written file (the default is "now", which differs
/// between the C and the Rust run whenever a second boundary falls in between).
pub trait CaseExt {
    fn ffile(self, rel: &str, data: &[u8]) -> Case;
}

impl CaseExt for Case {
    fn ffile(self, rel: &str, data: &[u8]) -> Case {
        let rel = rel.to_string();
        self.file(&rel, data)
            .setup(move |d| set_times(&d.join(&rel), 1_650_000_000))
    }
}

/// Create `out` with both tools (`args` must write `out`); compare stderr, exit code and the
/// listing; compare bytes too when `bytes` is true.
pub fn assert_same_named(args: &[&str], out: &str, bytes: bool) {
    let c = create_list_one(&c_tool("bsdtar"), args, out);
    let r = create_list_one(Path::new(RUST), args, out);
    assert_eq!(c.0, r.0, "exit code for {:?}", args);
    assert_eq!(
        String::from_utf8_lossy(&c.2),
        String::from_utf8_lossy(&r.2),
        "stderr for {:?}",
        args
    );
    assert_eq!(
        String::from_utf8_lossy(&c.3),
        String::from_utf8_lossy(&r.3),
        "listing for {:?}",
        args
    );
    if bytes {
        assert!(
            c.4 == r.4,
            "archive bytes differ for {:?} (C {} bytes, Rust {} bytes)",
            args,
            c.4.len(),
            r.4.len()
        );
    }
}
