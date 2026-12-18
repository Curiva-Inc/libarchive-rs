//! Differential CLI harness: run the original C tool (built by `cargo xtask upstream-tests --lib c-oracle`
//! into `out-upstream/build/c-oracle/<tool>`; `$LA_C_TOOLS_DIR` overrides, and
//! `~/curiva/libarchive-rs-worktrees/_c-tools` is the old shared location) and the Rust tool on the same inputs, each in its
//! own fresh working directory, and compare stdout, stderr, exit code and the resulting file tree.
//!
//! ```ignore
//! let rust = env!("CARGO_BIN_EXE_bsdcat");
//! Case::new("bsdcat", rust).args(["-v", "a.gz"]).file("a.gz", &data).assert_same();
//! ```
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn c_tools_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("LA_C_TOOLS_DIR") {
        return PathBuf::from(d);
    }
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out-upstream/build/c-oracle");
    if built.is_dir() {
        return built;
    }
    PathBuf::from(std::env::var("HOME").unwrap()).join("curiva/libarchive-rs-worktrees/_c-tools")
}

pub fn c_tool(name: &str) -> PathBuf {
    let p = c_tools_dir().join(name);
    assert!(
        p.exists(),
        "C oracle tool {} not found (set LA_C_TOOLS_DIR)",
        p.display()
    );
    p
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// relative path -> description (type, perm, size, contents, link target[, mtime])
    pub tree: BTreeMap<String, String>,
}

type Setup = Box<dyn Fn(&Path)>;

pub struct Case {
    tool: String,
    rust_bin: PathBuf,
    args: Vec<Vec<u8>>,
    stdin: Vec<u8>,
    setup: Vec<Setup>,
    env: Vec<(String, String)>,
    compare_mtime: bool,
    compare_dirs_mtime: bool,
    umask: u32,
    /// Text substituted for the work directory in stdout/stderr before comparing.
    pub timeout_secs: u64,
}

impl Case {
    pub fn new(tool: &str, rust_bin: impl Into<PathBuf>) -> Case {
        Case {
            tool: tool.to_string(),
            rust_bin: rust_bin.into(),
            args: vec![],
            stdin: vec![],
            setup: vec![],
            env: vec![("TZ".into(), "UTC".into()), ("LC_ALL".into(), "C".into())],
            compare_mtime: false,
            compare_dirs_mtime: false,
            umask: 0o022,
            timeout_secs: 60,
        }
    }
    pub fn args<I, S>(mut self, a: I) -> Case
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        self.args = a.into_iter().map(|s| s.as_ref().to_vec()).collect();
        self
    }
    pub fn stdin(mut self, d: &[u8]) -> Case {
        self.stdin = d.to_vec();
        self
    }
    pub fn env(mut self, k: &str, v: &str) -> Case {
        self.env.push((k.into(), v.into()));
        self
    }
    pub fn umask(mut self, m: u32) -> Case {
        self.umask = m;
        self
    }
    pub fn compare_mtime(mut self, yes: bool) -> Case {
        self.compare_mtime = yes;
        self
    }
    /// Create a file (parent dirs created) in the work directory before the run.
    pub fn file(mut self, rel: &str, data: &[u8]) -> Case {
        let (rel, data) = (rel.to_string(), data.to_vec());
        self.setup.push(Box::new(move |d| {
            let p = d.join(&rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, &data).unwrap();
        }));
        self
    }
    /// Arbitrary setup closure, run once in each fresh work directory (must be deterministic).
    pub fn setup(mut self, f: impl Fn(&Path) + 'static) -> Case {
        self.setup.push(Box::new(f));
        self
    }

    fn run_one(&self, exe: &Path) -> Outcome {
        let start = now_secs();
        let dir = tempdir();
        for s in &self.setup {
            s(&dir);
        }
        let mut cmd = Command::new(exe);
        // Same argv[0] basename for both so `lafe_setprogname` output matches.
        {
            use std::os::unix::process::CommandExt;
            cmd.arg0(&self.tool);
        }
        {
            use std::os::unix::ffi::OsStrExt;
            for a in &self.args {
                cmd.arg(std::ffi::OsStr::from_bytes(a));
            }
        }
        cmd.current_dir(&dir)
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let umask = self.umask;
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: umask(2) is async-signal-safe and touches only the child.
            unsafe {
                cmd.pre_exec(move || {
                    libc::umask(umask as libc::mode_t);
                    Ok(())
                });
            }
        }
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {}", exe.display(), e));
        let mut stdin = child.stdin.take().unwrap();
        let data = self.stdin.clone();
        let w = std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
        });
        let out = child.wait_with_output().unwrap();
        let _ = w.join();
        let tree = snapshot_since(&dir, self.compare_mtime, self.compare_dirs_mtime, start);
        let _ = fs::remove_dir_all(&dir);
        Outcome {
            code: out.status.code(),
            stdout: mask_gzip_mtime(&out.stdout),
            stderr: out.stderr,
            tree,
        }
    }

    /// Run C and Rust; returns `(c, rust)`.
    pub fn run(&self) -> (Outcome, Outcome) {
        (
            self.run_one(&c_tool(&self.tool)),
            self.run_one(&self.rust_bin),
        )
    }

    /// Run both and panic with a readable diff unless identical.
    pub fn assert_same(&self) -> Outcome {
        let (c, r) = self.run();
        if let Some(d) = diff(&c, &r) {
            panic!(
                "C and Rust {} differ for args {:?}\n{}",
                self.tool,
                self.args
                    .iter()
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect::<Vec<_>>(),
                d
            );
        }
        c
    }
}

pub fn diff(c: &Outcome, r: &Outcome) -> Option<String> {
    let mut s = String::new();
    if c.code != r.code {
        let _ = writeln!(s, "exit code: C {:?} vs Rust {:?}", c.code, r.code);
    }
    if c.stdout != r.stdout {
        let _ = writeln!(
            s,
            "stdout differs:\n--- C ({} bytes)\n{}\n--- Rust ({} bytes)\n{}",
            c.stdout.len(),
            show(&c.stdout),
            r.stdout.len(),
            show(&r.stdout)
        );
    }
    if c.stderr != r.stderr {
        let _ = writeln!(
            s,
            "stderr differs:\n--- C\n{}\n--- Rust\n{}",
            show(&c.stderr),
            show(&r.stderr)
        );
    }
    if c.tree != r.tree {
        for (k, v) in &c.tree {
            match r.tree.get(k) {
                None => {
                    let _ = writeln!(s, "tree: {} only in C ({})", k, v);
                }
                Some(rv) if rv != v => {
                    let _ = writeln!(s, "tree: {} differs\n  C   : {}\n  Rust: {}", k, v, rv);
                }
                _ => {}
            }
        }
        for (k, v) in &r.tree {
            if !c.tree.contains_key(k) {
                let _ = writeln!(s, "tree: {} only in Rust ({})", k, v);
            }
        }
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn show(b: &[u8]) -> String {
    let t = String::from_utf8_lossy(b);
    if t.len() > 4000 {
        format!("{}... [{} more bytes]", &t[..4000], t.len() - 4000)
    } else {
        t.into_owned()
    }
}

pub fn tempdir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("TOOLS_DIFFTEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!(
        "tdt-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// Describe every entry below `root` (relative paths, type, permission bits, size, content, link target).
pub fn snapshot(root: &Path, mtime: bool, dir_mtime: bool) -> BTreeMap<String, String> {
    snapshot_since(root, mtime, dir_mtime, i64::MAX)
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// As [`snapshot`], but an mtime at or after `since` (the start of this run) prints as `now`: such a file kept the
/// clock time it was created with (setup, or an extraction that failed before restoring the archive's time), and the
/// C and Rust runs, a moment apart, can straddle a second boundary. Archive times in the tests are years old.
pub fn snapshot_since(
    root: &Path,
    mtime: bool,
    dir_mtime: bool,
    since: i64,
) -> BTreeMap<String, String> {
    fn mt(m: i64, since: i64) -> String {
        if m >= since {
            "now".into()
        } else {
            m.to_string()
        }
    }
    fn walk(
        root: &Path,
        p: &Path,
        out: &mut BTreeMap<String, String>,
        mtime: bool,
        dir_mtime: bool,
        since: i64,
    ) {
        let mut es: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        es.sort();
        for e in es {
            let md = fs::symlink_metadata(&e).unwrap();
            let rel = e.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let ft = md.file_type();
            let mut d = String::new();
            let perm = md.permissions().mode() & 0o7777;
            if ft.is_symlink() {
                let _ = write!(
                    d,
                    "symlink -> {}",
                    fs::read_link(&e).unwrap().to_string_lossy()
                );
            } else if ft.is_dir() {
                let _ = write!(d, "dir {:o}", perm);
                if dir_mtime {
                    let _ = write!(d, " mtime={}", mt(md.mtime(), since));
                }
            } else if ft.is_file() {
                let data = mask_gzip_mtime(&fs::read(&e).unwrap_or_default());
                let _ = write!(
                    d,
                    "file {:o} size={} nlink={} data={:016x}",
                    perm,
                    md.len(),
                    md.nlink(),
                    fnv(&data)
                );
                if mtime {
                    let _ = write!(d, " mtime={}", mt(md.mtime(), since));
                }
            } else {
                let _ = write!(d, "special mode={:o} rdev={}", md.mode(), md.rdev());
            }
            out.insert(rel, d);
            if ft.is_dir() {
                walk(root, &e, out, mtime, dir_mtime, since);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out, mtime, dir_mtime, since);
    out
}

/// libarchive's gzip writer stores the current time in the gzip header (bytes 4..8) unless told
/// `gzip:!timestamp`, so a C run and a Rust run a second apart differ there and nowhere else.
/// Zero those bytes in output that starts with a gzip header before comparing.
pub fn mask_gzip_mtime(d: &[u8]) -> Vec<u8> {
    let mut v = d.to_vec();
    if v.len() >= 10 && v[..3] == [0x1f, 0x8b, 0x08] {
        v[4..8].fill(0);
    }
    v
}

fn fnv(d: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in d {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
