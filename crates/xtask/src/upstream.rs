//! `cargo xtask upstream-tests`: run libarchive's own C test suites against a library.

use crate::cbuild::*;
use crate::util::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static LOCALES_USED: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lib {
    COracle,
    Rust,
}

impl Lib {
    fn name(self) -> &'static str {
        match self {
            Lib::COracle => "c-oracle",
            Lib::Rust => "rust",
        }
    }
}

struct Opts {
    lib: Lib,
    suites: Vec<Suite>,
    jobs: usize,
    only: Vec<String>,
    timeout: u64,
    retry: bool,
    keep: bool,
    locales: bool,
    locpath: Option<PathBuf>,
}

fn parse(args: &[String]) -> Res<Opts> {
    let mut o = Opts {
        lib: Lib::COracle,
        suites: Suite::ALL.to_vec(),
        jobs: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4),
        only: Vec::new(),
        timeout: 300,
        retry: true,
        keep: false,
        locales: true,
        locpath: None,
    };
    let mut i = 0;
    let val = |i: &mut usize, name: &str| -> Res<String> {
        *i += 1;
        args.get(*i).cloned().ok_or(format!("{name} needs a value"))
    };
    while i < args.len() {
        match args[i].as_str() {
            "--lib" => {
                o.lib = match val(&mut i, "--lib")?.as_str() {
                    "c-oracle" => Lib::COracle,
                    "rust" => Lib::Rust,
                    x => return Err(format!("--lib: unknown {x:?} (c-oracle|rust)")),
                }
            }
            "--suite" => {
                let v = val(&mut i, "--suite")?;
                o.suites = if v == "all" {
                    Suite::ALL.to_vec()
                } else {
                    v.split(',')
                        .map(|s| {
                            Suite::parse(s).ok_or(format!(
                                "--suite: unknown {s:?} (libarchive|tar|cpio|cat|unzip|all)"
                            ))
                        })
                        .collect::<Res<Vec<_>>>()?
                };
            }
            "--jobs" | "-j" => {
                o.jobs = val(&mut i, "--jobs")?
                    .parse()
                    .map_err(|e| format!("--jobs: {e}"))?
            }
            "--only" => o
                .only
                .extend(val(&mut i, "--only")?.split(',').map(String::from)),
            "--timeout" => {
                o.timeout = val(&mut i, "--timeout")?
                    .parse()
                    .map_err(|e| format!("--timeout: {e}"))?
            }
            "--no-retry" => o.retry = false,
            "--keep" => o.keep = true,
            "--no-locales" => o.locales = false,
            x => return Err(format!("unknown option {x:?}")),
        }
        i += 1;
    }
    o.jobs = o.jobs.max(1);
    Ok(o)
}

#[derive(Clone, Debug)]
struct TestResult {
    name: String,
    status: &'static str, // PASS FAIL SKIP TIMEOUT
    secs: f64,
    detail: String,
    retried: bool,
}

fn glob_match(p: &str, t: &str) -> bool {
    fn rec(p: &[u8], t: &[u8]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') => (0..=t.len()).any(|i| rec(&p[1..], &t[i..])),
            Some(c) => t.first() == Some(c) && rec(&p[1..], &t[1..]),
        }
    }
    rec(p.as_bytes(), t.as_bytes())
}

pub fn run(args: &[String]) -> Res<u8> {
    let mut o = parse(args)?;
    let env = Env::locate()?;
    let mut any_fail = false;
    o.locpath = if o.locales {
        ensure_locales(&env)
    } else {
        None
    };
    LOCALES_USED.store(usize::from(o.locpath.is_some()), Ordering::Relaxed);

    // Library under test.
    let (lib_link, rust_tools) = match o.lib {
        Lib::COracle => {
            let lib = build_c_oracle_lib(&env, o.jobs)?;
            (c_oracle_link(&lib), None)
        }
        Lib::Rust => rust_link(&env, &o.suites)?,
    };

    for &s in &o.suites {
        println!("=== suite {} / lib {} ===", s.name(), o.lib.name());
        let runner = link_test_runner(&env, s, o.lib.name(), &lib_link, o.jobs)?;
        let program: Option<PathBuf> = match (s.tool(), o.lib) {
            (None, _) => None,
            (Some(_), Lib::COracle) => Some(build_c_tool(
                &env,
                s,
                &c_oracle_link(&env.build.join("c-oracle/libarchive.a")),
                o.jobs,
            )?),
            (Some(t), Lib::Rust) => {
                let p = rust_tools.as_ref().and_then(|d: &PathBuf| {
                    let p = d.join(t);
                    p.exists().then_some(p)
                });
                match p {
                    Some(p) => Some(p),
                    None => {
                        println!("SKIPSUITE {}: Rust tool binary `{t}` not built yet (crates/{t} absent or not a bin)", s.name());
                        write_json(
                            &env,
                            s,
                            o.lib,
                            &[],
                            Some(&format!("Rust tool binary `{t}` not available")),
                        )?;
                        any_fail = true;
                        continue;
                    }
                }
            }
        };
        let (_, mut names) = generate_list_h(&env, s)?;
        if !o.only.is_empty() {
            names.retain(|n| o.only.iter().any(|p| glob_match(p, n)));
            if names.is_empty() {
                return Err(format!(
                    "--only {:?} matches no test in suite {}",
                    o.only,
                    s.name()
                ));
            }
        }
        let results = run_suite(&env, s, o.lib, &runner, program.as_deref(), &names, &o)?;
        let (mut p, mut f, mut k, mut t) = (0, 0, 0, 0);
        for r in &results {
            match r.status {
                "PASS" => p += 1,
                "SKIP" => k += 1,
                "TIMEOUT" => t += 1,
                _ => f += 1,
            }
            let extra = if r.retried {
                " (passed/failed on serial retry)"
            } else {
                ""
            };
            println!("{:<7}{:<56}{:>7.2}s{}", r.status, r.name, r.secs, extra);
            if r.status != "PASS" && !r.detail.is_empty() {
                println!("         -> {}", r.detail.lines().next().unwrap_or(""));
            }
        }
        println!(
            "TOTAL {}/{}: {} tests: {} pass, {} fail, {} skip, {} timeout",
            s.name(),
            o.lib.name(),
            results.len(),
            p,
            f,
            k,
            t
        );
        if f + t > 0 {
            any_fail = true;
        }
        write_json(&env, s, o.lib, &results, None)?;
    }
    Ok(u8::from(any_fail))
}

/// Locate/build the Rust library (`archive-capi`) and tools.
fn rust_link(env: &Env, suites: &[Suite]) -> Res<(LibLink, Option<PathBuf>)> {
    let capi = env.root.join("crates/archive-capi/Cargo.toml");
    if !capi.exists() {
        return Err("--lib rust: crates/archive-capi does not exist in this tree yet (merge port/capi first)".into());
    }
    let mut pkgs = vec!["archive-capi".to_string()];
    for s in suites {
        if let Some(t) = s.tool() {
            if env.root.join(format!("crates/{t}/Cargo.toml")).exists() {
                pkgs.push(t.to_string());
            }
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut c = Command::new(cargo);
    c.current_dir(&env.root).args(["build", "--release"]);
    for p in &pkgs {
        c.args(["-p", p]);
    }
    // The C test runner also links private libarchive symbols (archive_string_*, ...).
    c.args(["--features", "archive-capi/test-internals"]);
    exec(&mut c)?;
    let rel = env.root.join("target/release");
    let mut args = Vec::new();
    let stat = ["libarchive_capi.a", "libarchive.a"]
        .iter()
        .map(|n| rel.join(n))
        .find(|p| p.exists());
    let dynl = ["libarchive_capi.so", "libarchive.so"]
        .iter()
        .map(|n| rel.join(n))
        .find(|p| p.exists());
    match (stat, dynl) {
        (Some(a), _) => {
            args.push(a.display().to_string());
            args.extend(["-lpthread", "-ldl", "-lm", "-lgcc_s", "-lc"].map(String::from));
        }
        (None, Some(so)) => {
            args.push(so.display().to_string());
            args.push(format!("-Wl,-rpath,{}", rel.display()));
        }
        _ => {
            return Err(format!(
                "--lib rust: no libarchive_capi.{{a,so}} in {}",
                rel.display()
            ))
        }
    }
    // Escape hatch for experiments (e.g. smoke-testing the harness with a stand-in library).
    if let Ok(x) = std::env::var("ARCHIVE_RS_EXTRA_LDFLAGS") {
        args.extend(x.split_whitespace().map(String::from));
    }
    Ok((LibLink { args }, Some(rel)))
}

fn run_suite(
    env: &Env,
    s: Suite,
    lib: Lib,
    runner: &Path,
    program: Option<&Path>,
    names: &[String],
    o: &Opts,
) -> Res<Vec<TestResult>> {
    let refdir = env.src.join(s.test_dir());
    let rundir = env
        .root
        .join("out-upstream/run")
        .join(lib.name())
        .join(s.name());
    let _ = fs::remove_dir_all(&rundir);
    fs::create_dir_all(&rundir).map_err(|e| e.to_string())?;
    let queue: Arc<Mutex<Vec<(usize, String)>>> = Arc::new(Mutex::new(
        names.iter().cloned().enumerate().rev().collect(),
    ));
    let results: Arc<Mutex<Vec<(usize, TestResult)>>> = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(AtomicUsize::new(0));
    let total = names.len();
    let one = Arc::new(OneTest {
        runner: runner.to_path_buf(),
        refdir,
        program: program.map(Path::to_path_buf),
        rundir: rundir.clone(),
        timeout: o.timeout,
        keep: o.keep,
        locpath: o.locpath.clone(),
    });
    let mut hs = Vec::new();
    for _ in 0..o.jobs.min(total.max(1)) {
        let (q, r, d, one) = (queue.clone(), results.clone(), done.clone(), one.clone());
        hs.push(std::thread::spawn(move || loop {
            let item = { q.lock().unwrap().pop() };
            let Some((i, name)) = item else { return };
            let res = one.run(&name, "p");
            let n = d.fetch_add(1, Ordering::Relaxed) + 1;
            if n % 100 == 0 || n == total {
                eprintln!("  [{n}/{total}]");
            }
            r.lock().unwrap().push((i, res));
        }));
    }
    for h in hs {
        let _ = h.join();
    }
    let mut res: Vec<(usize, TestResult)> = std::mem::take(&mut *results.lock().unwrap());
    res.sort_by_key(|x| x.0);
    let mut out: Vec<TestResult> = res.into_iter().map(|x| x.1).collect();
    if o.retry {
        // Tests that failed under parallel load get one serial retry; the serial result is final.
        let bad: Vec<usize> = (0..out.len())
            .filter(|&i| matches!(out[i].status, "FAIL" | "TIMEOUT"))
            .collect();
        if !bad.is_empty() {
            eprintln!("  retrying {} failed test(s) serially", bad.len());
        }
        for i in bad {
            let mut r = one.run(&out[i].name, "s");
            r.retried = true;
            out[i] = r;
        }
    }
    Ok(out)
}

struct OneTest {
    runner: PathBuf,
    refdir: PathBuf,
    program: Option<PathBuf>,
    rundir: PathBuf,
    timeout: u64,
    keep: bool,
    locpath: Option<PathBuf>,
}

impl OneTest {
    fn run(&self, name: &str, tag: &str) -> TestResult {
        let dir = self.rundir.join(format!("{name}.{tag}"));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            return TestResult {
                name: name.into(),
                status: "FAIL",
                secs: 0.0,
                detail: format!("mkdir: {e}"),
                retried: false,
            };
        }
        let mut c = Command::new("timeout");
        c.arg("-s")
            .arg("KILL")
            .arg(self.timeout.to_string())
            .arg(&self.runner);
        c.arg("-vv").arg("-s").arg("-r").arg(&self.refdir);
        if let Some(p) = &self.program {
            c.arg("-p").arg(p);
        }
        c.arg(name).current_dir(&dir).stdin(Stdio::null());
        // The harness makes its scratch dirs under $TMPDIR: keep them inside the per-test dir.
        c.env("TMPDIR", &dir);
        if let Some(l) = &self.locpath {
            c.env("LOCPATH", l);
        }
        let t0 = Instant::now();
        let out = c.output();
        let secs = t0.elapsed().as_secs_f64();
        let _ = Duration::from_secs(0);
        let (status, detail) = match out {
            Err(e) => ("FAIL", format!("spawn: {e}")),
            Ok(o) => {
                let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&o.stderr));
                let _ = fs::write(dir.join("xtask-output.txt"), &text);
                match o.status.code() {
                    Some(0) => ("PASS", String::new()),
                    Some(2) => ("SKIP", skip_reason(&text)),
                    Some(137) | None => (
                        "TIMEOUT",
                        format!("killed after {}s (or signal)", self.timeout),
                    ),
                    Some(_) => ("FAIL", first_failure(&text)),
                }
            }
        };
        if status == "PASS" && !self.keep {
            let _ = fs::remove_dir_all(&dir);
        }
        TestResult {
            name: name.into(),
            status,
            secs,
            detail,
            retried: false,
        }
    }
}

fn skip_reason(text: &str) -> String {
    let mut v: Vec<String> = Vec::new();
    for l in text.lines() {
        if let Some(i) = l.find("SKIPPING:") {
            let m = l[i + "SKIPPING:".len()..].trim().to_string();
            if !v.contains(&m) {
                v.push(m);
            }
        }
    }
    v.truncate(3);
    v.join(" | ")
}

/// Locales the upstream tests ask for that glibc here does not ship compiled.  Built once with the
/// unprivileged `localedef` into `out-upstream/locales` and exposed through LOCPATH.
const LOCALES: &[(&str, &str, &str)] = &[
    ("en_US.UTF-8", "en_US", "UTF-8"),
    ("ru_RU.CP1251", "ru_RU", "CP1251"),
    ("ru_RU.KOI8-R", "ru_RU", "KOI8-R"),
    ("ru_RU.CP866", "ru_RU", "IBM866"),
    ("ja_JP.eucJP", "ja_JP", "EUC-JP"),
    ("ja_JP.SJIS", "ja_JP", "SHIFT_JIS"),
];

fn ensure_locales(env: &Env) -> Option<PathBuf> {
    let dir = env.root.join("out-upstream/locales");
    let _ = fs::create_dir_all(&dir);
    for (name, src, charmap) in LOCALES {
        if dir.join(name).join("LC_CTYPE").exists() {
            continue;
        }
        let st = Command::new("localedef")
            .args(["-c", "-i", src, "-f", charmap])
            .arg(dir.join(name))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !dir.join(name).join("LC_CTYPE").exists() {
            eprintln!("note: could not build locale {name} ({st:?}); tests needing it will SKIP");
        }
    }
    Some(dir)
}

fn first_failure(text: &str) -> String {
    for l in text.lines() {
        if l.contains("Assertion failed")
            || l.contains(": Assertion")
            || l.contains("failed") && l.contains(".c:")
        {
            return l.trim().to_string();
        }
    }
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn write_json(env: &Env, s: Suite, lib: Lib, rs: &[TestResult], err: Option<&str>) -> Res<()> {
    let dir = env.root.join("out-upstream");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let cnt = |st: &str| rs.iter().filter(|r| r.status == st).count();
    let mut j = String::new();
    j.push_str("{\n");
    j.push_str(&format!(
        "  \"suite\": \"{}\",\n  \"lib\": \"{}\",\n",
        s.name(),
        lib.name()
    ));
    j.push_str(&format!(
        "  \"locales_built\": {},\n",
        LOCALES_USED.load(Ordering::Relaxed)
    ));
    j.push_str("  \"libarchive_commit\": \"d114ceee6de08a7a60ff1209492ba38bf9436f79\",\n");
    j.push_str(&format!(
        "  \"env\": {{\"LANG\": \"{}\", \"LC_ALL\": \"{}\", \"uid\": \"{}\"}},\n",
        json_escape(&std::env::var("LANG").unwrap_or_default()),
        json_escape(&std::env::var("LC_ALL").unwrap_or_default()),
        json_escape(
            output(Command::new("id").arg("-u"))
                .unwrap_or_default()
                .trim()
        )
    ));
    if let Some(e) = err {
        j.push_str(&format!("  \"error\": \"{}\",\n", json_escape(e)));
    }
    j.push_str(&format!(
        "  \"totals\": {{\"total\": {}, \"pass\": {}, \"fail\": {}, \"skip\": {}, \"timeout\": {}}},\n",
        rs.len(),
        cnt("PASS"),
        cnt("FAIL"),
        cnt("SKIP"),
        cnt("TIMEOUT")
    ));
    j.push_str("  \"tests\": [\n");
    for (i, r) in rs.iter().enumerate() {
        j.push_str(&format!(
            "    {{\"name\": \"{}\", \"status\": \"{}\", \"secs\": {:.3}, \"retried\": {}, \"detail\": \"{}\"}}{}\n",
            json_escape(&r.name),
            r.status,
            r.secs,
            r.retried,
            json_escape(&r.detail),
            if i + 1 < rs.len() { "," } else { "" }
        ));
    }
    j.push_str("  ]\n}\n");
    let p = dir.join(format!("{}-{}.json", s.name(), lib.name()));
    fs::write(&p, j).map_err(|e| format!("{}: {e}", p.display()))?;
    println!("wrote {}", p.display());
    Ok(())
}
