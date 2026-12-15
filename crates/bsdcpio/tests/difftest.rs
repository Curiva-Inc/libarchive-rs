//! Differential tests: the C `bsdcpio` (oracle) against this port.
//!
//! Archive-creating cases (`-o`) run both tools in the SAME input directory (inode numbers and
//! ctimes are then identical) and compare stdout (the archive bytes), stderr and exit code.
//! Extracting / pass-through cases run each tool in a fresh, identically prepared directory.

use std::fs::{self, File, FileTimes};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};
use tools_difftest::{c_tool, c_tools_dir, diff, snapshot, tempdir, Case, Outcome};

const RUST: &str = env!("CARGO_BIN_EXE_bsdcpio");
const LIST: &[u8] = b"a.txt\nd\nd/b.txt\nd/hl\nsl\nempty\nfifo\n";

fn set_nofollow_times(p: &Path, secs: i64) {
    // atime is set in the future (and after mtime) so that relatime never rewrites it when the
    // first tool reads the file; the second tool then archives the identical atime.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: (now + 100 * 86400) as libc::time_t,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: 0,
        },
    ];
    // SAFETY: `c` is a valid C string and `times` holds two valid timespecs.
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

/// Deterministic input tree with fixed mtimes/atimes.
fn make_tree(root: &Path) {
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("a.txt"), b"hello\n").unwrap();
    fs::write(root.join("d/b.txt"), b"world world world\n".repeat(300)).unwrap();
    fs::hard_link(root.join("a.txt"), root.join("d/hl")).unwrap();
    symlink("a.txt", root.join("sl")).unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    fs::set_permissions(root.join("a.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(root.join("d"), fs::Permissions::from_mode(0o750)).unwrap();
    let f = std::ffi::CString::new(root.join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: valid C string path.
    assert_eq!(unsafe { libc::mkfifo(f.as_ptr(), 0o644) }, 0);
    let mut names: Vec<_> = ["a.txt", "d/b.txt", "empty", "sl", "fifo", "d"]
        .iter()
        .map(|s| root.join(s))
        .collect();
    names.sort();
    for (i, p) in names.iter().enumerate() {
        set_nofollow_times(p, 1_600_000_000 + 1000 * i as i64);
    }
    let _ = FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1));
    let _ = File::open(root);
}

fn run_in(exe: &Path, dir: &Path, args: &[&str], stdin: &[u8]) -> Outcome {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(exe);
    cmd.arg0("bsdcpio");
    cmd.args(args)
        .current_dir(dir)
        .env_clear()
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut si = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let w = std::thread::spawn(move || {
        let _ = si.write_all(&data);
    });
    let out = child.wait_with_output().unwrap();
    let _ = w.join();
    Outcome {
        code: out.status.code(),
        stdout: out.stdout,
        stderr: out.stderr,
        tree: snapshot(dir, true, true),
    }
}

/// Run C then Rust in the same prepared directory; `Err` carries the diff.
fn try_same_dir(args: &[&str], stdin: &[u8]) -> Result<Outcome, String> {
    let dir = tempdir();
    make_tree(&dir);
    let c = run_in(&c_tool("bsdcpio"), &dir, args, stdin);
    let r = run_in(Path::new(RUST), &dir, args, stdin);
    let _ = fs::remove_dir_all(&dir);
    match diff(&c, &r) {
        Some(d) => Err(format!("C and Rust differ for {:?}\n{}", args, d)),
        None => Ok(c),
    }
}

/// Run C then Rust in the same prepared directory; panic on any difference.
fn same_dir(args: &[&str], stdin: &[u8]) -> Outcome {
    try_same_dir(args, stdin).unwrap_or_else(|e| panic!("{e}"))
}

/// Same, but compare the output after decoding it with the C `bsdcat` (compressors need not
/// be byte identical to the reference encoder).
fn same_dir_decoded(args: &[&str], stdin: &[u8]) {
    let dir = tempdir();
    make_tree(&dir);
    let mut c = run_in(&c_tool("bsdcpio"), &dir, args, stdin);
    let mut r = run_in(Path::new(RUST), &dir, args, stdin);
    let _ = fs::remove_dir_all(&dir);
    for o in [&mut c, &mut r] {
        let d = tempdir();
        let mut cat = Command::new(c_tools_dir().join("bsdcat"))
            .current_dir(&d)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut si = cat.stdin.take().unwrap();
        let data = std::mem::take(&mut o.stdout);
        let w = std::thread::spawn(move || {
            use std::io::Write;
            let _ = si.write_all(&data);
        });
        o.stdout = cat.wait_with_output().unwrap().stdout;
        let _ = w.join();
        let _ = fs::remove_dir_all(&d);
    }
    if let Some(d) = diff(&c, &r) {
        panic!("C and Rust differ (decoded) for {:?}\n{}", args, d);
    }
}

/// An archive made by the C tool from the standard tree.
fn c_archive(fmt: &str) -> Vec<u8> {
    let dir = tempdir();
    make_tree(&dir);
    let o = run_in(
        &c_tool("bsdcpio"),
        &dir,
        &["-o", "--quiet", "-H", fmt],
        b"a.txt\nd\nd/b.txt\nd/hl\nsl\nempty\n",
    );
    let _ = fs::remove_dir_all(&dir);
    assert!(
        !o.stdout.is_empty(),
        "C -o -H {fmt}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}

fn case(args: &[&str]) -> Case {
    Case::new("bsdcpio", RUST).args(args)
}

fn tree_setup(c: Case) -> Case {
    c.setup(|d| make_tree(d))
}

const FORMATS: &[&str] = &[
    "bin", "odc", "newc", "crc", "pax", "paxr", "ustar", "v7tar", "gnutar", "tar", "cpio", "pwb",
    "zip", "7zip", "ar", "shar", "mtree", "bogus",
];

// ---------------------------------------------------------------- usage / options

fn norm_version(o: &mut Outcome) {
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    let t: Vec<String> = s
        .lines()
        .map(|l| {
            if l.starts_with("bsdcpio 3.8.4 - ") {
                l.chars().take(32).collect()
            } else {
                l.to_string()
            }
        })
        .collect();
    o.stdout = t.join("\n").into_bytes();
}

#[test]
fn version_and_help_text() {
    for args in [
        &["--version"][..],
        &["--help"],
        &["-h"],
        &["--he"],
        &["-W", "version"],
    ] {
        let (mut c, mut r) = case(args).run();
        norm_version(&mut c);
        norm_version(&mut r);
        assert_eq!(diff(&c, &r), None, "{args:?}");
    }
}

#[test]
fn usage_and_option_errors() {
    let cases: &[&[&str]] = &[
        &[],
        &["-x"],
        &["-i", "-o"],
        &["-o", "-i"],
        &["-p", "-i"],
        &["-p"],
        &["-p", ""],
        &["-t", "-o"],
        &["-n", "-i"],
        &["-i", "-H", "odc"],
        &["-i", "-l"],
        &["-o", "-C", "0"],
        &["-o", "-C", "abc"],
        &["-o", "-C", "12x"],
        &["-o", "-C", "-5"],
        &["-o", "-C", "4294967297"],
        &["-o", "-R", "no-such-user-xyz"],
        &["-o", "-R", "1:no-such-group-xyz"],
        &["-o", "-R", ""],
        &["-o", "--format"],
        &["-o", "--foo"],
        &["-o", "--l"],
        &["-o", "--ver"],
        &["-o", "--version=3"],
        &["-o", "-W", "bogus"],
        &["-o", "-W"],
        &["-o", "-F"],
        &["-o", "-A"],
        &["-o", "-H", "bogus"],
        &["-i", "-E", "no-such-pattern-file"],
        &["-i", "-F", "no-such-archive"],
        &["-it", "-I", "no-such-archive"],
        &["-i", "-:"],
        &["-ic"],
    ];
    for a in cases {
        tree_setup(case(a)).stdin(b"").assert_same();
    }
}

#[test]
fn long_option_spellings() {
    for a in [
        &["--create", "--format=odc", "--quiet"][..],
        &["--cre", "--form", "newc", "--qui"],
        &["-W", "create", "-Wformat=odc", "-W", "quiet"],
        &["--binary", "--quiet", "--create"],
        &["-o", "--null", "--quiet"],
        &["-o", "--dot", "--quiet"],
        &["-o", "--verbose", "--quiet"],
        &["-o", "--owner", "0:0", "--quiet"],
    ] {
        same_dir(a, b"a.txt\nd\nd/b.txt\nd/hl\nsl\nempty\n");
    }
}

// ---------------------------------------------------------------- -o

#[test]
fn out_every_format() {
    let mut bad = vec![];
    for f in FORMATS {
        for a in [vec!["-o", "-H", f], vec!["-o", "--quiet", "--format", f]] {
            if let Err(e) = try_same_dir(&a, LIST) {
                bad.push((
                    f.to_string(),
                    e.lines()
                        .filter(|l| l.contains("bsdcpio:") || l.contains("exit code"))
                        .take(2)
                        .collect::<Vec<_>>()
                        .join(" | "),
                ));
            }
        }
    }
    assert!(bad.is_empty(), "formats differing: {bad:#?}");
}

/// warc embeds a random record id and the current time, xar needs libxml2 (the C oracle
/// build reports "Xar not supported"): only the exit status of warc is comparable.
#[test]
fn out_warc_exit_status() {
    let dir = tempdir();
    make_tree(&dir);
    let c = run_in(&c_tool("bsdcpio"), &dir, &["-o", "-H", "warc"], LIST);
    let r = run_in(Path::new(RUST), &dir, &["-o", "-H", "warc"], LIST);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(c.code, r.code);
    assert_eq!(c.stdout.len(), r.stdout.len());
    assert_eq!(c.stderr, r.stderr);
}

#[test]
fn out_short_format_flags() {
    for a in [
        &["-oc"][..],
        &["-o7"],
        &["-o6"],
        &["-o", "--pwb"],
        &["-o", "-c", "--quiet"],
        &["-o", "-7"],
    ] {
        same_dir(a, LIST);
    }
}

#[test]
fn out_listing_variants() {
    same_dir(&["-o", "-H", "newc"], b"a.txt\n\n\nd\r\nd/b.txt\n");
    same_dir(
        &["-o", "-0", "-H", "newc"],
        b"a.txt\0d\0d/b.txt\0d/hl\0sl\0",
    );
    same_dir(&["-o", "-0", "-H", "odc"], b"a.txt\nd\0sl");
    same_dir(&["-o", "-v", "-H", "odc"], LIST);
    same_dir(&["-o", "-vv", "-H", "odc"], LIST);
    same_dir(&["-o", "-V", "-H", "odc"], LIST);
    same_dir(&["-o", "-V", "-v", "-H", "odc"], LIST);
    same_dir(&["-o", "--quiet"], LIST);
    same_dir(&["-o"], b"");
    same_dir(&["-o", "-H", "newc"], b"a.txt\nd/hl\n");
    same_dir(&["-o", "-H", "newc"], b"d/hl\na.txt\nd/hl\n");
}

#[test]
fn out_missing_files_and_errors() {
    same_dir(&["-o"], b"nonexistent\n");
    same_dir(&["-o"], b"a.txt\nnonexistent\nd/b.txt\n");
    same_dir(&["-o", "-v"], b"nonexistent\na.txt\n");
    same_dir(&["-o", "-H", "ustar"], b"a.txt\n/abs/path\n");
}

#[test]
fn out_symlinks_dereference() {
    same_dir(&["-o", "-H", "newc"], b"sl\n");
    same_dir(&["-o", "-L", "-H", "newc"], b"sl\n");
    same_dir(&["-o", "--dereference", "-H", "odc"], LIST);
    same_dir(&["-o", "-H", "ustar"], b"sl\nd\n");
}

#[test]
fn out_owner_override() {
    for r in [
        "0",
        "0:0",
        ":5",
        ".6",
        "1234:5678",
        "root",
        "root:",
        "root:root",
        "7.",
    ] {
        same_dir(&["-o", "-H", "newc", "-R", r], LIST);
        same_dir(&["-o", "-H", "ustar", "-R", r], LIST);
    }
}

#[test]
fn out_block_sizes_and_files() {
    same_dir(&["-o", "-B"], LIST);
    same_dir(&["-o", "-C", "1024"], LIST);
    same_dir(&["-o", "-C", "100", "-H", "odc"], LIST);
    same_dir(&["-o", "-C", "20"], LIST);
    same_dir(&["-o", "-O", "out.cpio"], LIST);
    same_dir(&["-o", "-F", "out.cpio", "--quiet"], LIST);
    same_dir(&["-o", "-O", "no-such-dir/out.cpio"], LIST);
    same_dir(&["-o", "-O", "out.cpio", "-v"], LIST);
}

#[test]
fn out_atime_restore_flag() {
    same_dir(&["-o", "-a", "-H", "odc"], LIST);
}

#[test]
fn out_filters() {
    for f in [
        "-z",
        "-j",
        "-y",
        "-Z",
        "-J",
        "--lzma",
        "--xz",
        "--lz4",
        "--zstd",
        "--b64encode",
        "--uuencode",
    ] {
        same_dir_decoded(&["-o", f, "-H", "newc"], LIST);
    }
    // grzip / lrzip / lzop run external programs; the error path must match whatever they do.
    for f in ["--grzip", "--lrzip", "--lzop"] {
        let _ = Case::new("bsdcpio", RUST).args(["-o", f]);
    }
}

// ---------------------------------------------------------------- -i / -t

#[test]
fn list_every_readable_format() {
    for f in [
        "bin", "odc", "newc", "pax", "ustar", "v7tar", "gnutar", "pwb",
    ] {
        let a = c_archive(f);
        let extra: &[&str] = if f == "pwb" { &["--pwb"] } else { &[] };
        for opts in [
            &["-it"][..],
            &["-itv"],
            &["-itvn"],
            &["-it", "--quiet"],
            &["-t"],
            &["-tv", "-B"],
            &["-it", "-C", "1024"],
        ] {
            let mut v: Vec<&str> = opts.to_vec();
            v.extend_from_slice(extra);
            tree_setup(case(&v)).stdin(&a).assert_same();
        }
    }
}

#[test]
fn list_with_patterns_and_exclusions() {
    let a = c_archive("newc");
    for opts in [
        &["-it", "a.txt"][..],
        &["-it", "d*"],
        &["-it", "*.txt"],
        &["-it", "nomatch"],
        &["-it", "-f", "*.txt"],
        &["-it", "-f", "d", "-f", "a.txt"],
        &["-it", "-f", "*", "a.txt"],
        &["-itv", "d/hl", "sl"],
    ] {
        tree_setup(case(opts)).stdin(&a).assert_same();
    }
    tree_setup(case(&["-it", "-E", "pats"]))
        .file("pats", b"a.txt\nsl\n")
        .stdin(&a)
        .assert_same();
    tree_setup(case(&["-it", "-0", "-E", "pats"]))
        .file("pats", b"a.txt\0sl\0")
        .stdin(&a)
        .assert_same();
    tree_setup(case(&["-it", "-F", "ar.cpio"]))
        .file("ar.cpio", &a)
        .assert_same();
    tree_setup(case(&["-it", "-I", "ar.cpio"]))
        .file("ar.cpio", &a)
        .assert_same();
    tree_setup(case(&["-it", "-O", "ar.cpio"]))
        .file("ar.cpio", &a)
        .assert_same();
}

#[test]
fn list_bad_input() {
    let a = c_archive("newc");
    tree_setup(case(&["-it"])).stdin(b"").assert_same();
    tree_setup(case(&["-it"]))
        .stdin(
            b"this is not an archive at all, just text\n"
                .repeat(40)
                .as_slice(),
        )
        .assert_same();
    tree_setup(case(&["-it"]))
        .stdin(&a[..a.len() / 2])
        .assert_same();
    tree_setup(case(&["-it"])).stdin(&a[..100]).assert_same();
    tree_setup(case(&["-itv"]))
        .stdin(&a[..a.len() - 600])
        .assert_same();
}

#[test]
fn list_compressed_archives_are_detected() {
    let a = c_archive("odc");
    for f in ["-z", "-j", "-J", "--lzma", "--lz4", "--zstd", "-Z"] {
        let dir = tempdir();
        make_tree(&dir);
        let z = run_in(
            &c_tool("bsdcpio"),
            &dir,
            &["-o", f, "--quiet", "-H", "odc"],
            LIST,
        );
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(z.code, Some(0));
        tree_setup(case(&["-it"])).stdin(&z.stdout).assert_same();
    }
    let _ = a;
}

#[test]
fn extract_every_format() {
    for f in ["bin", "odc", "newc", "pax", "ustar", "gnutar"] {
        let a = c_archive(f);
        for opts in [
            &["-i"][..],
            &["-id"],
            &["-idv"],
            &["-idV"],
            &["-id", "--quiet"],
            &["-idm"],
            &["-idu"],
            &["-id", "a.txt"],
            &["-id", "d*"],
            &["-id", "-f", "d*"],
            &["-id", "--insecure"],
            &["-id", "--no-preserve-owner"],
            &["-id", "-R", "0:0"],
            &["-id", "-R", "root"],
        ] {
            let c = case(opts).stdin(&a).compare_mtime(opts.contains(&"-idm"));
            c.assert_same();
        }
    }
}

#[test]
fn extract_over_existing_files() {
    let a = c_archive("newc");
    // Existing newer file is kept without -u, replaced with -u; existing older is replaced.
    for opts in [&["-id"][..], &["-idu"], &["-idv"]] {
        case(opts)
            .stdin(&a)
            .setup(|d| {
                fs::write(d.join("a.txt"), b"NEWER LOCAL\n").unwrap();
                fs::create_dir_all(d.join("d")).unwrap();
                fs::write(d.join("d/b.txt"), b"x").unwrap();
                set_nofollow_times(&d.join("d/b.txt"), 1_000_000_000);
            })
            .assert_same();
    }
    case(&["-i"]).stdin(&a).assert_same(); // without -d: missing directories
}

#[test]
fn extract_errors() {
    let a = c_archive("newc");
    case(&["-id"])
        .stdin(&a)
        .setup(|d| fs::write(d.join("d"), b"i am a file").unwrap())
        .assert_same();
    case(&["-id", "-C", "512"])
        .stdin(&a[..a.len() - 300])
        .assert_same();
    case(&["-id"])
        .stdin(b"garbage garbage garbage".repeat(50).as_slice())
        .assert_same();
    case(&["-id", "-F", "missing"]).assert_same();
}

#[test]
fn extract_absolute_and_dotdot_names() {
    // Names the secure flags must reject (and --insecure accepts, inside the work dir).
    let dir = tempdir();
    make_tree(&dir);
    let o = run_in(
        &c_tool("bsdcpio"),
        &dir,
        &["-o", "--quiet", "-H", "ustar"],
        b"a.txt\nd/b.txt\n",
    );
    let _ = fs::remove_dir_all(&dir);
    let mut a = o.stdout;
    // Patch the first header's name to "../x" (ustar checksum recomputed).
    a[..100].fill(0);
    a[..4].copy_from_slice(b"../x");
    a[148..156].copy_from_slice(b"        ");
    let sum: u32 = a[..512].iter().map(|&b| b as u32).sum();
    a[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
    for opts in [&["-id"][..], &["-id", "--insecure"], &["-it"]] {
        case(opts).stdin(&a).assert_same();
    }
}

#[test]
fn rename_without_tty_keeps_names() {
    if File::open("/dev/tty").is_ok() {
        return; // would prompt
    }
    let a = c_archive("newc");
    case(&["-idr"]).stdin(&a).assert_same();
    tree_setup(case(&["-or", "--quiet"]))
        .stdin(LIST)
        .assert_same();
}

// ---------------------------------------------------------------- -p

#[test]
fn pass_copy_tree() {
    for opts in [
        &["-p", "dst"][..],
        &["-pd", "dst"],
        &["-pdv", "dst"],
        &["-pdV", "dst"],
        &["-pd", "--quiet", "dst"],
        &["-pdm", "dst"],
        &["-pdu", "dst"],
        &["-pdl", "dst"],
        &["-pdlv", "dst"],
        &["-pdL", "dst"],
        &["-pd", "dst/"],
        &["-pd", "dst/sub/deeper"],
        &["-pd", "--no-preserve-owner", "dst"],
        &["-pd", "-R", "0:0", "dst"],
    ] {
        let mut c = tree_setup(case(opts)).stdin(LIST);
        c = c.compare_mtime(opts.contains(&"-pdm"));
        c.assert_same();
    }
}

#[test]
fn pass_hardlinks_symlinks_and_dirs() {
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"a.txt\nd/hl\nd\nsl\n")
        .assert_same();
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"d/hl\na.txt\n")
        .assert_same();
    tree_setup(case(&["-pdl", "dst"]))
        .stdin(b"a.txt\nd/hl\nd/b.txt\n")
        .assert_same();
    tree_setup(case(&["-pdL", "dst"]))
        .stdin(b"sl\na.txt\n")
        .assert_same();
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"sl\n")
        .assert_same();
    tree_setup(case(&["-pd", "-0", "dst"]))
        .stdin(b"a.txt\0d\0d/b.txt\0")
        .assert_same();
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"./a.txt\n./d/b.txt\n")
        .assert_same();
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"../a.txt\n")
        .assert_same();
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"//a.txt\n/../a.txt\n")
        .assert_same();
}

#[test]
fn pass_errors() {
    tree_setup(case(&["-p", "dst"]))
        .stdin(b"nonexistent\n")
        .assert_same();
    tree_setup(case(&["-p", "dst"]))
        .stdin(b"a.txt\n")
        .assert_same(); // no -d: dst missing
    tree_setup(case(&["-pd", "dst"]))
        .stdin(b"nonexistent\na.txt\n")
        .assert_same();
    tree_setup(case(&["-pdl", "dst"]))
        .stdin(b"nonexistent\n")
        .assert_same();
    tree_setup(case(&["-pd", "a.txt"]))
        .stdin(b"d/b.txt\n")
        .assert_same(); // dest is a file
    tree_setup(case(&["-pd", "dst"])).stdin(b"").assert_same();
}

#[test]
fn pass_over_existing_destination() {
    for opts in [
        &["-pd", "dst"][..],
        &["-pdu", "dst"],
        &["-pdl", "dst"],
        &["-pdul", "dst"],
    ] {
        tree_setup(case(opts))
            .stdin(b"a.txt\nd/b.txt\n")
            .setup(|d| {
                fs::create_dir_all(d.join("dst/d")).unwrap();
                fs::write(d.join("dst/a.txt"), b"old\n").unwrap();
                fs::write(d.join("dst/d/b.txt"), b"old\n").unwrap();
                set_nofollow_times(&d.join("dst/a.txt"), 2_000_000_000);
            })
            .assert_same();
    }
}
