//! Differential tests: the C `bsdcat` (oracle) against this port, same argv/stdin/files.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tools_difftest::{diff, Case};

const RUST: &str = env!("CARGO_BIN_EXE_bsdcat");

fn oracle_test_dir(tool: &str) -> PathBuf {
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    home.join("curiva/libarchive-rs/oracle/libarchive")
        .join(tool)
        .join("test")
}

/// Minimal uudecode of an upstream `.uu` fixture.
fn uudecode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut started = false;
    for line in text.lines() {
        if !started {
            if line.starts_with("begin ") {
                started = true;
            }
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
    let p = oracle_test_dir("cat").join(format!("{name}.uu"));
    uudecode(&fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

/// Pipe `data` through an external compressor.
fn pipe(cmd: &[&str], data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut c = Command::new(cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{}: {e}", cmd[0]));
    let mut si = c.stdin.take().unwrap();
    let d = data.to_vec();
    let t = std::thread::spawn(move || {
        let _ = si.write_all(&d);
    });
    let o = c.wait_with_output().unwrap();
    t.join().unwrap();
    assert!(o.status.success(), "{:?} failed", cmd);
    o.stdout
}

fn uuencode(name: &str, data: &[u8]) -> Vec<u8> {
    let py = "import sys,binascii\nd=sys.stdin.buffer.read()\no=b'begin 644 '+sys.argv[1].encode()+b'\\n'\nfor i in range(0,len(d),45):\n    o+=binascii.b2a_uu(d[i:i+45],backtick=True)\no+=b'`\\nend\\n'\nsys.stdout.buffer.write(o)\n";
    pipe(&["python3", "-I", "-c", py, name], data)
}

fn text(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0u32;
    while v.len() < n {
        v.extend_from_slice(format!("line {i} of the bsdcat difftest payload\n").as_bytes());
        i += 1;
    }
    v.truncate(n);
    v
}

fn binary(n: usize) -> Vec<u8> {
    let mut x = 0x1234_5678u32;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 24) as u8
        })
        .collect()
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

fn cat() -> Case {
    Case::new("bsdcat", RUST)
}

fn compressed_variants(name: &str, data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        (format!("{name}.plain"), data.to_vec()),
        (format!("{name}.gz"), pipe(&["gzip", "-c"], data)),
        (format!("{name}.bz2"), pipe(&["bzip2", "-c"], data)),
        (format!("{name}.xz"), pipe(&["xz", "-c"], data)),
        (
            format!("{name}.lzma"),
            pipe(&["xz", "--format=lzma", "-c"], data),
        ),
        (format!("{name}.zst"), pipe(&["zstd", "-q", "-c"], data)),
        (format!("{name}.uu"), uuencode("payload", data)),
    ];
    // double compression: gzip inside bzip2
    v.push((
        format!("{name}.gz.bz2"),
        pipe(&["bzip2", "-c"], &pipe(&["gzip", "-c"], data)),
    ));
    // concatenated members (gzip multi-member)
    let mut two = pipe(&["gzip", "-c"], data);
    two.extend(pipe(&["gzip", "-c"], data));
    v.push((format!("{name}.2x.gz"), two));
    v
}

#[test]
fn getopt_matrix() {
    let mut m = Matrix::default();
    let argvs: &[&[&str]] = &[
        &[],
        &["-h"],
        &["--help"],
        &["--hel"],
        &["--h"],
        &["--he"],
        &["--help=1"],
        &["--help="],
        &["--version=1"],
        &["--v=1"],
        &["--x"],
        &["--"],
        &["---"],
        &["--="],
        &["--=x"],
        &["--help", "-x"],
        &["-x"],
        &["-xh"],
        &["-hx"],
        &["-hh"],
        &["-h", "a"],
        &["-"],
        &["-", "a.txt"],
        &["--", "-h"],
        &["--", "--", "a.txt"],
        &["a.txt", "-h"],
        &["a.txt", "--help"],
        &["-W"],
        &["-Wx"],
        &["-n"],
        &["-v"],
        &["-V"],
        &["-?"],
        &["-- "],
        &[""],
        &["", "-h"],
        &["--HELP"],
    ];
    for argv in argvs {
        m.run(
            &format!("argv {argv:?}"),
            cat().args(argv.iter().copied()).file("a.txt", b"hello\n"),
        );
    }
    m.finish();
}

#[test]
fn version_output() {
    // The C appends the library versions of the linked codecs; the port has none.
    for flag in ["--version", "--ver", "--v", "--vers", "--versio"] {
        let (c, r) = cat().args([flag]).run();
        assert_eq!(c.code, Some(0));
        assert_eq!(r.code, Some(0));
        let (cs, rs) = (
            String::from_utf8(c.stdout).unwrap(),
            String::from_utf8(r.stdout).unwrap(),
        );
        assert!(cs.starts_with("bsdcat 3.8.4 - libarchive 3.8.4"), "{cs}");
        assert!(rs.starts_with("bsdcat 3.8.4 - libarchive 3.8.4"), "{rs}");
        assert!(cs.ends_with(" \n") && rs.ends_with(" \n"));
        assert_eq!(c.stderr, r.stderr);
    }
}

#[test]
fn compressed_inputs() {
    let mut m = Matrix::default();
    let datas: Vec<(&str, Vec<u8>)> = vec![
        ("text", text(5000)),
        ("bin", binary(100_000)),
        ("one", b"x".to_vec()),
        ("big", text(600_000)),
    ];
    for (n, d) in &datas {
        for (fname, bytes) in compressed_variants(n, d) {
            // single file
            m.run(
                &format!("file {fname}"),
                cat().args([fname.as_str()]).file(&fname, &bytes),
            );
            // stdin
            m.run(&format!("stdin {fname}"), cat().stdin(&bytes));
            // stdin, explicit "--"
            m.run(
                &format!("stdin -- {fname}"),
                cat().args(["--"]).stdin(&bytes),
            );
        }
    }
    // multiple files, mixed compression
    let t = text(777);
    let gz = pipe(&["gzip", "-c"], &t);
    let xz = pipe(&["xz", "-c"], &t);
    m.run(
        "multi",
        cat()
            .args(["a.gz", "b.xz", "c.txt", "a.gz"])
            .file("a.gz", &gz)
            .file("b.xz", &xz)
            .file("c.txt", &t),
    );
    m.run(
        "multi -- ",
        cat()
            .args(["--", "-a.gz", "b.xz"])
            .file("-a.gz", &gz)
            .file("b.xz", &xz),
    );
    m.finish();
}

#[test]
fn upstream_fixtures() {
    let mut m = Matrix::default();
    for name in [
        "test_empty.gz",
        "test_empty.lz4",
        "test_empty.xz",
        "test_empty.zst",
        "test_expand.bz2",
        "test_expand.gz",
        "test_expand.lz4",
        "test_expand.plain",
        "test_expand.xz",
        "test_expand.zst",
        "test_expand.Z",
    ] {
        let d = fixture(name);
        m.run(&format!("file {name}"), cat().args([name]).file(name, &d));
        m.run(&format!("stdin {name}"), cat().stdin(&d));
        // twice, and mixed with a plain file
        m.run(
            &format!("twice {name}"),
            cat().args([name, name]).file(name, &d),
        );
    }
    let a = fixture("test_expand.gz");
    let b = fixture("test_expand.bz2");
    let c = fixture("test_expand.xz");
    m.run(
        "mixed",
        cat()
            .args(["a", "b", "c", "a"])
            .file("a", &a)
            .file("b", &b)
            .file("c", &c),
    );
    m.finish();
}

#[test]
fn error_cases() {
    let mut m = Matrix::default();
    let t = text(200_000);
    let gz = pipe(&["gzip", "-c"], &t);
    let bz = pipe(&["bzip2", "-c"], &t);
    let xz = pipe(&["xz", "-c"], &t);
    let zst = pipe(&["zstd", "-q", "-c"], &t);

    m.run("missing", cat().args(["nonexistent"]));
    m.run("missing2", cat().args(["nonexistent", "other"]));
    m.run(
        "missing then ok",
        cat().args(["nonexistent", "ok"]).file("ok", b"fine\n"),
    );
    m.run(
        "ok then missing",
        cat().args(["ok", "nonexistent"]).file("ok", b"fine\n"),
    );
    m.run(
        "dir",
        cat()
            .args(["d"])
            .setup(|p| fs::create_dir(p.join("d")).unwrap()),
    );
    m.run(
        "unreadable",
        cat().args(["u"]).setup(|p| {
            use std::os::unix::fs::PermissionsExt;
            fs::write(p.join("u"), b"secret\n").unwrap();
            fs::set_permissions(p.join("u"), fs::Permissions::from_mode(0o0)).unwrap();
        }),
    );
    m.run("empty file", cat().args(["e"]).file("e", b""));
    m.run("empty stdin", cat());
    m.run("empty file x2", cat().args(["e", "e"]).file("e", b""));
    // truncations
    for (n, d) in [("gz", &gz), ("bz2", &bz), ("xz", &xz), ("zst", &zst)] {
        for cut in [
            1usize,
            5,
            10,
            d.len() / 3,
            d.len() / 2,
            d.len() - 4,
            d.len() - 1,
        ] {
            let cut = cut.min(d.len());
            m.run(
                &format!("trunc {n} {cut}"),
                cat().args(["t"]).file("t", &d[..cut]),
            );
            m.run(&format!("trunc stdin {n} {cut}"), cat().stdin(&d[..cut]));
        }
        // corrupted in the middle
        let mut bad = d.clone();
        let i = bad.len() / 2;
        bad[i] ^= 0xff;
        bad[i + 1] ^= 0x55;
        m.run(&format!("corrupt {n}"), cat().args(["c"]).file("c", &bad));
        // corrupted trailer
        let mut bad = d.clone();
        let l = bad.len();
        bad[l - 2] ^= 0x01;
        m.run(
            &format!("corrupt tail {n}"),
            cat().args(["c"]).file("c", &bad),
        );
        // trailing garbage
        let mut more = d.clone();
        more.extend_from_slice(b"garbage after the stream\n");
        m.run(&format!("trailing {n}"), cat().args(["c"]).file("c", &more));
    }
    // bad file in the middle of good ones
    m.run(
        "error mixed",
        cat()
            .args(["good.gz", "bad.gz", "good.gz"])
            .file("good.gz", &gz)
            .file("bad.gz", &gz[..gz.len() / 2]),
    );
    // header-only / garbage
    m.run("magic only gz", cat().args(["g"]).file("g", &[0x1f, 0x8b]));
    m.run("magic only bz", cat().args(["g"]).file("g", b"BZh"));
    m.run("random", cat().args(["r"]).file("r", &binary(5000)));
    // a tar file is not understood (raw only): just bytes
    m.run(
        "tar as raw",
        cat().args(["x.tar"]).file("x.tar", &binary(1024)),
    );
    m.finish();
}

#[test]
fn upstream_error_fixtures() {
    // The same shapes test_error.c / test_error_mixed.c use.
    let mut m = Matrix::default();
    let gz = fixture("test_expand.gz");
    m.run(
        "error half gz",
        cat().args(["h"]).file("h", &gz[..gz.len() / 2]),
    );
    let bz = fixture("test_expand.bz2");
    m.run(
        "error half bz2",
        cat().args(["h"]).file("h", &bz[..bz.len() / 2]),
    );
    let xz = fixture("test_expand.xz");
    m.run(
        "error half xz",
        cat().args(["h"]).file("h", &xz[..xz.len() / 2]),
    );
    m.finish();
}

#[test]
fn sparse_stdout_to_file() {
    // stdout redirected to a regular file: data_into_fd may lseek over runs of zeros.
    let mut zeros = vec![0u8; 1 << 20];
    zeros.extend_from_slice(b"tail");
    let gz = pipe(&["gzip", "-c"], &zeros);
    // Run through sh so that stdout is a regular file, compare the file bytes.
    let dir = std::env::temp_dir().join(format!("bsdcat-sparse-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("z.gz"), &gz).unwrap();
    let c_tool = tools_difftest::c_tool("bsdcat");
    let run = |exe: &std::path::Path, out: &str| {
        let s = Command::new("sh")
            .arg("-c")
            .arg(format!("\"$0\" z.gz > {out}"))
            .arg(exe)
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(s.success());
        fs::read(dir.join(out)).unwrap()
    };
    let a = run(&c_tool, "c.out");
    let b = run(std::path::Path::new(RUST), "r.out");
    assert_eq!(a, zeros);
    assert_eq!(b, zeros);
    let _ = fs::remove_dir_all(&dir);
}
