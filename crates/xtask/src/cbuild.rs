//! Building the C side of the upstream test harness: libarchive (oracle), the test runners and the
//! original command line tools.  Everything is compiled by `cc` subprocesses into `out-upstream/build`.

use crate::util::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const LIBDIR: &str = "/usr/lib/aarch64-linux-gnu";
/// Reference shared libs, linked by exact file name (same list as archive-oracle/build.rs).
pub const SYSTEM_LIBS: &[&str] = &[
    "libz.so.1",
    "libbz2.so.1",
    "liblzma.so.5",
    "liblz4.so.1",
    "libzstd.so.1",
    "libexpat.so.1",
    "libcrypto.so.3",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    Libarchive,
    Tar,
    Cpio,
    Cat,
    Unzip,
}

impl Suite {
    pub const ALL: [Suite; 5] = [
        Suite::Libarchive,
        Suite::Tar,
        Suite::Cpio,
        Suite::Cat,
        Suite::Unzip,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Suite::Libarchive => "libarchive",
            Suite::Tar => "tar",
            Suite::Cpio => "cpio",
            Suite::Cat => "cat",
            Suite::Unzip => "unzip",
        }
    }
    pub fn parse(s: &str) -> Option<Suite> {
        Suite::ALL.into_iter().find(|x| x.name() == s)
    }
    /// Directory inside the libarchive tree holding `test_*.c` and the reference files.
    pub fn test_dir(self) -> &'static str {
        match self {
            Suite::Libarchive => "libarchive/test",
            Suite::Tar => "tar/test",
            Suite::Cpio => "cpio/test",
            Suite::Cat => "cat/test",
            Suite::Unzip => "unzip/test",
        }
    }
    /// Name of the list file (config/lists/<x>.txt) with the test runner sources.
    pub fn test_list(self) -> &'static str {
        match self {
            Suite::Libarchive => "libarchive_test",
            Suite::Tar => "bsdtar_test",
            Suite::Cpio => "bsdcpio_test",
            Suite::Cat => "bsdcat_test",
            Suite::Unzip => "bsdunzip_test",
        }
    }
    /// The tool exercised by a tool suite (`None` for the library suite).
    pub fn tool(self) -> Option<&'static str> {
        match self {
            Suite::Libarchive => None,
            Suite::Tar => Some("bsdtar"),
            Suite::Cpio => Some("bsdcpio"),
            Suite::Cat => Some("bsdcat"),
            Suite::Unzip => Some("bsdunzip"),
        }
    }
}

/// Paths the build needs.
pub struct Env {
    pub root: PathBuf,
    pub src: PathBuf,
    pub third_party: PathBuf,
    pub config_dir: PathBuf,
    pub build: PathBuf,
}

impl Env {
    pub fn locate() -> Res<Env> {
        let root = workspace_root();
        let src = find_resource("oracle/libarchive")
            .ok_or("oracle/libarchive not found: run `cargo xtask fetch-oracle`")?;
        let third_party = find_resource("third_party/include")
            .ok_or("third_party/include not found: run `cargo xtask fetch-oracle`")?;
        let config_dir = root.join("crates/archive-oracle/config");
        let build = root.join("out-upstream/build");
        fs::create_dir_all(&build).map_err(|e| e.to_string())?;
        Ok(Env {
            root,
            src,
            third_party,
            config_dir,
            build,
        })
    }

    pub fn list(&self, name: &str) -> Res<Vec<String>> {
        let p = self.config_dir.join(format!("lists/{name}.txt"));
        let s = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(s.lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect())
    }
}

struct Job {
    src: PathBuf,
    obj: PathBuf,
    flags: Vec<String>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Compile every job (skipping up-to-date objects) on `jobs` threads.
fn compile(jobs_list: Vec<Job>, nthreads: usize, newer_than: SystemTime) -> Res<()> {
    let todo: Vec<Job> = jobs_list
        .into_iter()
        .filter(|j| match (mtime(&j.obj), mtime(&j.src)) {
            (Some(o), Some(s)) => !(o > s && o > newer_than),
            _ => true,
        })
        .collect();
    if todo.is_empty() {
        return Ok(());
    }
    let n = todo.len();
    eprintln!("  compiling {n} C files on {nthreads} threads");
    let todo = Arc::new(Mutex::new(todo));
    let done = Arc::new(AtomicUsize::new(0));
    let errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mut hs = Vec::new();
    for _ in 0..nthreads.max(1) {
        let (todo, errs, done) = (todo.clone(), errs.clone(), done.clone());
        hs.push(std::thread::spawn(move || loop {
            let job = { todo.lock().unwrap().pop() };
            let Some(j) = job else { return };
            if let Some(d) = j.obj.parent() {
                let _ = fs::create_dir_all(d);
            }
            let out = Command::new("cc")
                .args(&j.flags)
                .arg("-c")
                .arg(&j.src)
                .arg("-o")
                .arg(&j.obj)
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    done.fetch_add(1, Ordering::Relaxed);
                }
                Ok(o) => errs.lock().unwrap().push(format!(
                    "{}:\n{}",
                    j.src.display(),
                    String::from_utf8_lossy(&o.stderr)
                )),
                Err(e) => errs.lock().unwrap().push(format!("spawn cc: {e}")),
            }
        }));
    }
    for h in hs {
        let _ = h.join();
    }
    let errs = errs.lock().unwrap();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} C compile error(s):\n{}",
            errs.len(),
            errs.join("\n")
        ))
    }
}

fn base_flags(e: &Env) -> Vec<String> {
    vec![
        "-O2".into(),
        "-g".into(),
        "-w".into(),
        "-fno-strict-aliasing".into(),
        "-DHAVE_CONFIG_H".into(),
        "-DNDEBUG".into(),
        format!("-I{}", e.config_dir.display()),
        format!("-I{}", e.third_party.display()),
    ]
}

fn inc(p: PathBuf) -> String {
    format!("-I{}", p.display())
}

fn config_mtime(e: &Env) -> SystemTime {
    mtime(&e.config_dir.join("config.h")).unwrap_or(SystemTime::UNIX_EPOCH)
}

fn link(out: &Path, objs: &[PathBuf], extra: &[String]) -> Res<()> {
    if let Some(d) = out.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut c = Command::new("cc");
    c.arg("-o").arg(out).args(objs).args(extra);
    let o = c.output().map_err(|e| format!("spawn cc: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "link {} failed:\n{}",
            out.display(),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok(())
}

pub fn system_libs() -> Vec<String> {
    SYSTEM_LIBS
        .iter()
        .map(|l| format!("{LIBDIR}/{l}"))
        .collect()
}

/// Build the C libarchive as `out-upstream/build/c-oracle/libarchive.a`.
pub fn build_c_oracle_lib(e: &Env, jobs: usize) -> Res<PathBuf> {
    eprintln!("[build] C libarchive (oracle)");
    let dir = e.build.join("c-oracle");
    let mut fl = base_flags(e);
    fl.push("-DLIBARCHIVE_STATIC".into());
    fl.push(inc(e.src.join("libarchive")));
    let list = e.list("archive_static")?;
    let mut objs = Vec::new();
    let mut js = Vec::new();
    for f in &list {
        let obj = dir
            .join("obj")
            .join(f.replace('/', "__"))
            .with_extension("o");
        objs.push(obj.clone());
        js.push(Job {
            src: e.src.join(f),
            obj,
            flags: fl.clone(),
        });
    }
    compile(js, jobs, config_mtime(e))?;
    let lib = dir.join("libarchive.a");
    let newest = objs.iter().filter_map(|o| mtime(o)).max();
    if mtime(&lib).is_none() || mtime(&lib) < newest {
        let _ = fs::remove_file(&lib);
        let mut c = Command::new("ar");
        c.arg("rcs").arg(&lib).args(&objs);
        exec(&mut c)?;
    }
    Ok(lib)
}

/// How to link a libarchive-compatible library into the C test runners / tools.
pub struct LibLink {
    /// Path of the archive (`.a`) or shared object, plus system libs / rpath flags.
    pub args: Vec<String>,
}

pub fn c_oracle_link(lib: &Path) -> LibLink {
    let mut args = vec![lib.display().to_string()];
    args.extend(system_libs());
    LibLink { args }
}

/// Generate `list.h` (all `DEFINE_TEST(...)` lines of `test_*.c` in the suite's test dir) and return the
/// ordered test names.
pub fn generate_list_h(e: &Env, s: Suite) -> Res<(PathBuf, Vec<String>)> {
    let dir = e.build.join("common").join(s.name()).join("gen");
    fs::create_dir_all(&dir).map_err(|x| x.to_string())?;
    let mut text = String::new();
    let mut names = Vec::new();
    for f in e.list(s.test_list())? {
        let p = Path::new(&f);
        let fname = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
        let in_test_dir = p
            .parent()
            .map(|d| d == Path::new(s.test_dir()))
            .unwrap_or(false);
        // same rule as the CMake macro: ^test_[^/]+[.]c$ inside the suite's own test dir
        if !(in_test_dir && fname.starts_with("test_") && fname.ends_with(".c")) {
            continue;
        }
        let body = fs::read_to_string(e.src.join(&f)).map_err(|x| format!("{f}: {x}"))?;
        for l in body.lines().filter(|l| l.starts_with("DEFINE_TEST")) {
            text.push_str(l);
            text.push('\n');
            if let (Some(a), Some(b)) = (l.find('('), l.find(')')) {
                names.push(l[a + 1..b].trim().to_string());
            }
        }
    }
    fs::write(dir.join("list.h"), &text).map_err(|x| x.to_string())?;
    Ok((dir, names))
}

/// Compile a suite's test runner objects (library independent) and return them.
pub fn build_test_objs(e: &Env, s: Suite, jobs: usize) -> Res<Vec<PathBuf>> {
    let (gen, _) = generate_list_h(e, s)?;
    let mut fl = base_flags(e);
    fl.push("-DLIST_H".into());
    fl.push(inc(e.src.join("libarchive")));
    fl.push(inc(gen));
    fl.push(inc(e.src.join("test_utils")));
    fl.push(inc(e.src.join(s.test_dir())));
    if s != Suite::Libarchive {
        fl.push(inc(e.src.join("libarchive_fe")));
    } else {
        fl.push("-DLIBARCHIVE_STATIC".into());
    }
    let dir = e.build.join("common").join(s.name()).join("obj");
    let mut objs = Vec::new();
    let mut js = Vec::new();
    for f in e.list(s.test_list())? {
        let obj = dir.join(f.replace('/', "__")).with_extension("o");
        objs.push(obj.clone());
        js.push(Job {
            src: e.src.join(&f),
            obj,
            flags: fl.clone(),
        });
    }
    compile(js, jobs, config_mtime(e))?;
    Ok(objs)
}

/// Link the test runner of `s` against `lib` into `out-upstream/build/<libname>/<suite>_test`.
pub fn link_test_runner(
    e: &Env,
    s: Suite,
    libname: &str,
    lib: &LibLink,
    jobs: usize,
) -> Res<PathBuf> {
    eprintln!("[build] {} test runner ({libname})", s.name());
    let objs = build_test_objs(e, s, jobs)?;
    let out = e.build.join(libname).join(format!("{}_test", s.name()));
    let extra: Vec<String> = if s == Suite::Libarchive {
        lib.args.clone()
    } else {
        Vec::new()
    };
    link(&out, &objs, &extra)?;
    Ok(out)
}

/// Build the original C tool for a tool suite against the C oracle library; returns the binary.
pub fn build_c_tool(e: &Env, s: Suite, lib: &LibLink, jobs: usize) -> Res<PathBuf> {
    let tool = s.tool().ok_or("not a tool suite")?;
    eprintln!("[build] C {tool}");
    let mut fl = base_flags(e);
    fl.push("-DLIBARCHIVE_STATIC".into());
    fl.push(inc(e.src.join("libarchive")));
    fl.push(inc(e.src.join("libarchive_fe")));
    let dir = e.build.join("common").join(tool);
    let mut objs = Vec::new();
    let mut js = Vec::new();
    for f in e.list(tool)? {
        let obj = dir.join(f.replace('/', "__")).with_extension("o");
        objs.push(obj.clone());
        js.push(Job {
            src: e.src.join(&f),
            obj,
            flags: fl.clone(),
        });
    }
    compile(js, jobs, config_mtime(e))?;
    let out = e.build.join("c-oracle").join(tool);
    link(&out, &objs, &lib.args)?;
    Ok(out)
}
