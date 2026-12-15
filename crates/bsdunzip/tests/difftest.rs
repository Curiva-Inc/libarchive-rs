//! Differential tests: the C `bsdunzip` (oracle) against this port, same argv/stdin/files.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tools_difftest::{diff, Case};

const RUST: &str = env!("CARGO_BIN_EXE_bsdunzip");

fn uudecode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut started = false;
    for line in text.lines() {
        if !started {
            started = line.starts_with("begin ");
            continue;
        }
        if line == "end" {
            break;
        }
        let b = line.as_bytes();
        if b.is_empty() {
            continue;
        }
        let n = ((b[0].wrapping_sub(32)) & 63) as usize;
        let mut dec = Vec::new();
        for ch in b[1..].chunks(4) {
            let mut v = [0u8; 4];
            for (i, c) in ch.iter().enumerate() {
                v[i] = c.wrapping_sub(32) & 63;
            }
            dec.push((v[0] << 2) | (v[1] >> 4));
            dec.push((v[1] << 4) | (v[2] >> 2));
            dec.push((v[2] << 6) | v[3]);
        }
        dec.truncate(n);
        out.extend(dec);
    }
    out
}

fn fixture(name: &str) -> Vec<u8> {
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let p = home
        .join("curiva/libarchive-rs/oracle/libarchive/unzip/test")
        .join(format!("{name}.uu"));
    uudecode(&fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

fn run_ok(cmd: &mut Command) {
    let s = cmd.status().unwrap();
    assert!(s.success(), "{cmd:?} failed");
}

fn scratch(tag: &str) -> PathBuf {
    let d = tools_difftest::tempdir().join(tag);
    fs::create_dir_all(&d).unwrap();
    d
}

fn touch(p: &Path, date: &str) {
    run_ok(Command::new("touch").arg("-h").arg("-d").arg(date).arg(p));
}

/// A zip made by Info-ZIP `zip` from a deterministic tree.
fn info_zip(extra: &[&str]) -> Vec<u8> {
    let d = scratch("izip");
    let t = d.join("tree");
    fs::create_dir_all(t.join("dir/sub")).unwrap();
    fs::create_dir_all(t.join("Dir2")).unwrap();
    fs::write(t.join("hello.txt"), b"hello world\n").unwrap();
    fs::write(t.join("crlf.txt"), b"line one\r\nline two\r\nlast\r\n").unwrap();
    fs::write(t.join("lonecr.txt"), b"a\rb\r\nc\r").unwrap();
    fs::write(t.join("empty"), b"").unwrap();
    fs::write(t.join("dir/a.c"), b"int main(){}\n").unwrap();
    fs::write(t.join("dir/b.h"), b"#pragma once\n").unwrap();
    fs::write(t.join("dir/sub/deep.txt"), b"deep\n").unwrap();
    fs::write(t.join("Dir2/UPPER.TXT"), b"UPPER\n").unwrap();
    let mut bin = Vec::new();
    let mut x = 7u32;
    for _ in 0..20000 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        bin.push((x >> 24) as u8);
    }
    fs::write(t.join("data.bin"), &bin).unwrap();
    let big: Vec<u8> = (0..300_000).map(|i| b"abcdefgh\n"[i % 9]).collect();
    fs::write(t.join("big.txt"), &big).unwrap();
    std::os::unix::fs::symlink("hello.txt", t.join("link")).unwrap();
    fs::set_permissions(
        t.join("dir/a.c"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    fs::set_permissions(
        t.join("Dir2"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let mut n = 0;
    let mut all = vec![];
    fn walk(p: &Path, v: &mut Vec<PathBuf>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap().path();
            v.push(e.clone());
            if e.is_dir() && !fs::symlink_metadata(&e).unwrap().file_type().is_symlink() {
                walk(&e, v);
            }
        }
    }
    walk(&t, &mut all);
    all.sort();
    for p in all {
        n += 1;
        touch(
            &p,
            &format!(
                "2021-0{}-1{} 1{}:2{}:3{}",
                1 + n % 9,
                n % 10,
                n % 10,
                n % 6,
                n % 10
            ),
        );
    }
    let out = d.join("o.zip");
    let mut c = Command::new("zip");
    c.current_dir(&t)
        .arg("-q")
        .arg("-r")
        .args(extra)
        .arg(&out)
        .arg(".");
    run_ok(&mut c);
    let _ = fs::remove_file(&out); // placeholder; real run below puts the zip outside the tree
    let mut c = Command::new("zip");
    c.current_dir(&t)
        .arg("-q")
        .arg("-r")
        .args(extra)
        .arg(&out)
        .arg("hello.txt")
        .arg("crlf.txt")
        .arg("lonecr.txt")
        .arg("empty")
        .arg("dir")
        .arg("Dir2")
        .arg("data.bin")
        .arg("big.txt")
        .arg("link");
    run_ok(&mut c);
    fs::read(&out).unwrap()
}

/// A zip with arbitrary (odd) member names, written by Python's zipfile.
fn bsdtar_zip(names: &[&str], _extra: &[&str]) -> Vec<u8> {
    let py = "import sys,zipfile,io\nb=io.BytesIO()\nz=zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED)\nfor n in sys.argv[1:]:\n    zi=zipfile.ZipInfo(n,(2020,2,3,4,5,6))\n    zi.compress_type=zipfile.ZIP_DEFLATED\n    if n.endswith('/'):\n        zi.external_attr=(0o40755<<16)|0x10\n        z.writestr(zi,b'')\n    else:\n        zi.external_attr=0o100644<<16\n        z.writestr(zi,('content of '+n+'\\n').encode()*3)\nz.close()\nsys.stdout.buffer.write(b.getvalue())\n";
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(py)
        .args(names)
        .output()
        .unwrap();
    assert!(o.status.success());
    o.stdout
}

#[derive(Default)]
struct Matrix {
    n: usize,
    failures: Vec<String>,
}

impl Matrix {
    fn run(&mut self, label: &str, case: Case) {
        self.n += 1;
        let (c, r) = case.run();
        if let Some(d) = diff(&c, &r) {
            self.failures.push(format!("[{label}]\n{d}"));
        }
    }
    fn finish(self) {
        if !self.failures.is_empty() {
            panic!(
                "{} of {} cases differ\n{}",
                self.failures.len(),
                self.n,
                self.failures.join("\n")
            );
        }
        eprintln!("matrix: {} cases identical", self.n);
    }
}

fn unzip() -> Case {
    Case::new("bsdunzip", RUST).compare_mtime(true)
}

/// Case with `a.zip` created with a fixed mtime (the tree snapshot compares mtimes).
fn with_zip(c: Case, bytes: &[u8]) -> Case {
    c.file("a.zip", bytes).setup(|d| {
        touch(&d.join("a.zip"), "2019-05-05 05:05:05");
        // pre-existing files from other setups: fixed mtimes too (only if still "now")
        for n in ["dir", "link"] {
            let p = d.join(n);
            if fs::symlink_metadata(&p).is_ok() {
                touch(&p, "2002-02-02 02:02:02");
            }
        }
    })
}

#[test]
fn getopt_and_usage() {
    let mut m = Matrix::default();
    let argvs: &[&[&str]] = &[
        &[],
        &["-h"],
        &["--help"],
        &["-x"],
        &["-d"],
        &["-Z"],
        &["-Zx", "a.zip"],
        &["-Z", "a.zip"],
        &["-Z1"],
        &["-Z1", "a.zip"],
        &["-Z", "1", "a.zip"],
        &["-Z1", "-v", "a.zip"],
        &["-Z1", "-l", "a.zip"],
        &["-Z1", "-y", "-v", "a.zip"],
        &["--"],
        &["--", "a.zip"],
        &["a.zip", "--"],
        &["a.zip", "--", "-l"],
        &["--bogus", "a.zip"],
        &["--versionx"],
        &["--version=1"],
        &["--v=1"],
        &["-n", "-o", "a.zip"],
        &["-n", "-u", "a.zip"],
        &["-o", "-u", "a.zip"],
        &["-nou", "a.zip"],
        &["nonexistent.zip"],
        &["-l", "nonexistent.zip"],
        &["-", "-l"],
        &["-lq", "a.zip"],
        &["-lyq", "a.zip"],
        &["-vy", "a.zip"],
        &["-lv", "a.zip"],
        &["-vl", "a.zip"],
        &["-l", "-v", "a.zip"],
        &["a.zip", "-l"],
        &["a.zip", "hello.txt", "-l"],
        &["a.zip", "hello.txt", "-x", "crlf.txt", "-l"],
        &["a.zip", "-x", "crlf.txt", "empty", "-l"],
        &["a.zip", "-x", "crlf.txt", "empty", "--", "-l"],
        &["a.zip", "-x", "crlf.txt", "-l", "-x", "empty"],
        &["-x", "empty", "a.zip", "-l"],
        &["-x", "empty", "-x", "dir/*", "a.zip", "-l"],
        &["-xempty", "a.zip", "-l"],
        &["-I", "utf-8", "-l", "a.zip"],
        &["-O", "cp437", "-l", "a.zip"],
        &["-Oxyz", "-l", "a.zip"],
        &["-O"],
        &["-W"],
        &["-?"],
        &["-1", "a.zip"],
        &["-lZ1", "a.zip"],
        &["-d", "out", "-l", "a.zip"],
    ];
    let zip = info_zip(&[]);
    for argv in argvs {
        m.run(
            &format!("argv {argv:?}"),
            with_zip(unzip().args(argv.iter().copied()), &zip),
        );
    }
    m.finish();
}

#[test]
fn version_output() {
    for flag in ["--version", "--ver", "--v", "-l --version"] {
        let a: Vec<&str> = flag.split(' ').collect();
        let (c, r) = unzip().args(a).run();
        assert_eq!(c.code, r.code);
        let (cs, rs) = (
            String::from_utf8(c.stdout).unwrap(),
            String::from_utf8(r.stdout).unwrap(),
        );
        assert!(cs.starts_with("bsdunzip 3.8.4 - libarchive 3.8.4"), "{cs}");
        assert!(rs.starts_with("bsdunzip 3.8.4 - libarchive 3.8.4"), "{rs}");
        assert!(cs.ends_with(" \n") && rs.ends_with(" \n"));
        assert_eq!(c.stderr, r.stderr);
    }
}

#[test]
fn list_modes() {
    let mut m = Matrix::default();
    let arcs: Vec<(&str, Vec<u8>)> = vec![
        ("izip", info_zip(&[])),
        ("izip-store", info_zip(&["-0"])),
        ("izip-X", info_zip(&["-X"])),
        ("basic", fixture("test_basic.zip")),
        ("single", fixture("test_singlefile.zip")),
        ("I", fixture("test_I.zip")),
        ("bad", fixture("test_t_bad.zip")),
        ("encrypted", fixture("test_encrypted.zip")),
        (
            "odd",
            bsdtar_zip(&["a/", "a/b", "/abs/path", "UP/Case.TXT", "x/../y"], &[]),
        ),
    ];
    let flagsets: &[&[&str]] = &[
        &["-l"],
        &["-v"],
        &["-lv"],
        &["-vl"],
        &["-ly"],
        &["-vy"],
        &["-lq"],
        &["-Z1"],
        &["-Z1", "-l"],
        &["-Z1", "-v"],
        &["-Z1", "-vy"],
        &["-Z1", "-q"],
        &["-t"],
        &["-tq"],
        &["-t", "-x", "*a*"],
        &["-tL"],
        &["-p"],
        &["-pq"],
        &["-c"],
        &["-cq"],
    ];
    for (n, bytes) in &arcs {
        for fl in flagsets {
            let mut a: Vec<&str> = fl.to_vec();
            a.push("a.zip");
            // The C loops forever on EOF at the password prompt, so always answer it.
            m.run(
                &format!("{n} {fl:?}"),
                with_zip(unzip().args(&a), bytes)
                    .stdin(b"password\n")
                    .env("LC_ALL", "C.UTF-8"),
            );
            m.run(
                &format!("{n} {fl:?} TZ=America/New_York"),
                with_zip(unzip().args(&a), bytes)
                    .env("TZ", "America/New_York")
                    .stdin(b"password\n")
                    .env("LC_ALL", "C.UTF-8"),
            );
        }
        // from stdin
        m.run(
            &format!("{n} stdin -l"),
            unzip().args(["-l", "-"]).stdin(bytes),
        );
        m.run(
            &format!("{n} stdin -t"),
            unzip().args(["-t", "-"]).stdin(bytes),
        );
    }
    m.finish();
}

#[test]
fn extract_flags() {
    let mut m = Matrix::default();
    let arcs: Vec<(&str, Vec<u8>)> = vec![
        ("izip", info_zip(&[])),
        ("basic", fixture("test_basic.zip")),
        (
            "odd",
            bsdtar_zip(
                &[
                    "a/",
                    "a/b",
                    "/abs/path",
                    "UP/Case.TXT",
                    "x/../y",
                    "../up",
                    "dir/../../z",
                ],
                &[],
            ),
        ),
    ];
    let flagsets: &[&[&str]] = &[
        &[],
        &["-q"],
        &["-o"],
        &["-n"],
        &["-u"],
        &["-f"],
        &["-j"],
        &["-jo"],
        &["-L"],
        &["-C", "HELLO.TXT"],
        &["-C", "-x", "HELLO.*"],
        &["-C", "UPPER*"],
        &["-L", "UPPER*"],
        &["-a"],
        &["-aq"],
        &["-a", "-j"],
        &["-d", "outdir"],
        &["-d", "out/dir/deep"],
        &["-d", "outdir", "-j"],
        &["-d", ""],
        &["-d", "/proc/self/cwd/abs/q"],
        &["-x", "hello.txt"],
        &["-x", "dir/*"],
        &["-x", "*.txt", "-x", "*.c"],
        &["-x", "*"],
        &["-x", "[a-c]*"],
        &["-x", "[!a-c]*"],
        &["-x", "[^a-c]*"],
        &["-x", "*/"],
        &["-x", "dir"],
        &["-x", "?ir/*"],
        &["-x", "*[[:upper:]]*"],
        &["-x", "\\*"],
        &["-x", "[a"],
        &["hello.txt"],
        &["hello.txt", "crlf.txt"],
        &["dir"],
        &["dir/*"],
        &["dir/"],
        &["*.txt"],
        &["*"],
        &["nonexistent"],
        &["test_basic/*", "-x", "*/b"],
        &["-C", "test_basic/caps"],
        &["-j", "test_basic/*"],
        &["-d", "o", "-x", "*a"],
        &["--", "hello.txt"],
        &["-n", "-j"],
        &["-u", "-j"],
        &["-ou"],
    ];
    for (n, bytes) in &arcs {
        for fl in flagsets {
            let mut a: Vec<&str> = fl.to_vec();
            // the archive name goes after the options but before the members
            let pos = a
                .iter()
                .position(|x| !x.starts_with('-') && !is_opt_arg(&a, x))
                .unwrap_or(a.len());
            let _ = pos;
            let mut full = vec![];
            full.extend(std::mem::take(&mut a));
            full.insert(opt_end(&full), "a.zip");
            m.run(
                &format!("{n} {fl:?}"),
                with_zip(unzip().args(&full), bytes).env("LC_ALL", "C.UTF-8"),
            );
        }
    }
    m.finish();
}

fn is_opt_arg(_a: &[&str], _x: &str) -> bool {
    false
}

/// Index after the leading options (and their arguments).
fn opt_end(a: &[&str]) -> usize {
    let mut i = 0;
    while i < a.len() {
        let w = a[i];
        if w == "--" {
            return i;
        }
        if !w.starts_with('-') {
            return i;
        }
        i += 1;
        let takes = matches!(w, "-d" | "-x" | "-I" | "-O" | "-P" | "-Z");
        if takes {
            i += 1;
        }
    }
    i
}

#[test]
#[allow(clippy::type_complexity)]
fn overwrite_policies() {
    let mut m = Matrix::default();
    let zip = info_zip(&[]);
    // existing files: older than the archive, newer than the archive, directories and symlinks in the way
    let setups: Vec<(&str, fn(&Path))> = vec![
        ("older", |d| {
            fs::write(d.join("hello.txt"), b"old\n").unwrap();
            fs::write(d.join("empty"), b"not empty\n").unwrap();
            touch(&d.join("hello.txt"), "2001-01-01 00:00:00");
            touch(&d.join("empty"), "2001-01-01 00:00:00");
        }),
        ("newer", |d| {
            fs::write(d.join("hello.txt"), b"new\n").unwrap();
            fs::write(d.join("empty"), b"newer\n").unwrap();
            touch(&d.join("hello.txt"), "2030-01-01 00:00:00");
            touch(&d.join("empty"), "2030-01-01 00:00:00");
        }),
        ("dir-in-way", |d| {
            fs::create_dir_all(d.join("hello.txt")).unwrap();
        }),
        ("file-as-dir", |d| {
            fs::write(d.join("dir"), b"file where a dir goes\n").unwrap();
        }),
        ("symlink-in-way", |d| {
            std::os::unix::fs::symlink("/nonexistent/target", d.join("hello.txt")).unwrap();
            std::os::unix::fs::symlink("hello.txt", d.join("link")).unwrap();
        }),
    ];
    let flagsets: &[&[&str]] = &[&["-n"], &["-o"], &["-u"], &["-f"], &["-fo"], &["-un"]];
    for (sn, setup) in &setups {
        for fl in flagsets {
            let mut a: Vec<&str> = fl.to_vec();
            a.push("a.zip");
            let setup = *setup;
            m.run(
                &format!("{sn} {fl:?}"),
                with_zip(unzip().args(&a).setup(setup), &zip),
            );
        }
        // interactive prompt answers on stdin
        for (label, input) in [
            ("y", &b"y\n"[..]),
            ("Y", b"Y\n"),
            ("n", b"n\n"),
            ("A", b"A\n"),
            ("N", b"N\n"),
            ("yes-line", b"yes\n"),
            ("garbage-then-y", b"x\ny\n"),
            ("long-then-n", b"abcdefg\nn\n"),
            ("rename", b"r\nrenamed.txt\n"),
            ("rename-twice", b"R\nhello.txt\nn\n"),
            ("rename-eof", b"r\n"),
            ("eof", b""),
            ("n-then-eof", b"n\n"),
            ("mixed", b"y\nn\ny\nn\n"),
        ] {
            let setup = *setup;
            m.run(
                &format!("{sn} prompt {label}"),
                with_zip(unzip().args(["a.zip"]).setup(setup), &zip).stdin(input),
            );
        }
    }
    m.finish();
}

#[test]
fn encryption() {
    let mut m = Matrix::default();
    let enc = info_zip(&["-P", "secret"]);
    let fx = fixture("test_encrypted.zip");
    for (n, bytes) in [("izip-enc", &enc), ("fixture-enc", &fx)] {
        for pw in [
            None,
            Some("secret"),
            Some("password"),
            Some("wrong"),
            Some(""),
        ] {
            for fl in [&["-t"][..], &["-p"], &["-l"], &[]] {
                let mut a: Vec<&str> = vec![];
                if let Some(p) = pw {
                    a.extend(["-P", p]);
                }
                a.extend(fl.iter().copied());
                a.push("a.zip");
                // Without -P the prompt reads stdin; answer with the right password (the C loops
                // forever on EOF).
                let right: &[u8] = if n == "izip-enc" {
                    b"secret\n"
                } else {
                    b"password\n"
                };
                m.run(
                    &format!("{n} pw={pw:?} {fl:?}"),
                    with_zip(unzip().args(&a), bytes).stdin(right),
                );
            }
        }
    }
    m.finish();
}

#[test]
fn bad_archives() {
    let mut m = Matrix::default();
    let good = info_zip(&[]);
    let bad = fixture("test_t_bad.zip");
    m.run("empty file", with_zip(unzip().args(["-l", "a.zip"]), b""));
    m.run(
        "empty file -t",
        with_zip(unzip().args(["-t", "a.zip"]), b""),
    );
    m.run(
        "garbage",
        with_zip(unzip().args(["-l", "a.zip"]), &[7u8; 5000]),
    );
    m.run(
        "dir as archive",
        unzip()
            .args(["-l", "a.zip"])
            .setup(|d| fs::create_dir(d.join("a.zip")).unwrap()),
    );
    m.run("t_bad", with_zip(unzip().args(["-t", "a.zip"]), &bad));
    m.run("t_bad extract", with_zip(unzip().args(["a.zip"]), &bad));
    m.run("t_bad -p", with_zip(unzip().args(["-p", "a.zip"]), &bad));
    for cut in [
        10usize,
        100,
        1000,
        good.len() / 2,
        good.len() - 30,
        good.len() - 5,
    ] {
        for fl in [&["-l"][..], &["-t"], &[], &["-p"]] {
            let mut a: Vec<&str> = fl.to_vec();
            a.push("a.zip");
            m.run(
                &format!("trunc {cut} {fl:?}"),
                with_zip(unzip().args(&a), &good[..cut]),
            );
        }
    }
    // flipped bytes inside the data region
    for at in [40usize, 200, 5000, 50_000, 120_000] {
        if at < good.len() {
            let mut b = good.clone();
            b[at] ^= 0x5a;
            for fl in [&["-t"][..], &[], &["-p"]] {
                let mut a: Vec<&str> = fl.to_vec();
                a.push("a.zip");
                m.run(&format!("flip {at} {fl:?}"), with_zip(unzip().args(&a), &b));
            }
        }
    }
    m.finish();
}

#[test]
fn debug_env_and_misc() {
    let mut m = Matrix::default();
    let zip = info_zip(&[]);
    for fl in [
        &["-l"][..],
        &["-t"],
        &["-q", "-t"],
        &[],
        &["-x", "a*", "-l"],
    ] {
        let mut a: Vec<&str> = fl.to_vec();
        a.push("a.zip");
        a.push("hello.txt");
        m.run(
            &format!("UNZIP_DEBUG {fl:?}"),
            with_zip(unzip().args(&a), &zip).env("UNZIP_DEBUG", "1"),
        );
    }
    m.run(
        "tty-less spinner path",
        with_zip(unzip().args(["a.zip"]), &zip),
    );
    m.run(
        "umask 077",
        with_zip(unzip().args(["a.zip"]), &zip).umask(0o077),
    );
    m.run(
        "umask 000",
        with_zip(unzip().args(["a.zip"]), &zip).umask(0),
    );
    m.run(
        "TZ",
        with_zip(unzip().args(["-l", "a.zip"]), &zip).env("TZ", "Asia/Kolkata"),
    );
    m.finish();
}
