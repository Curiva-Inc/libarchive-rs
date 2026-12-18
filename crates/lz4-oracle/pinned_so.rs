// Shared by the build scripts of lz4-oracle, zstd-oracle and lzma-oracle (`include!`d, not a module).
//
// Builds a pinned upstream release, from the tarball `cargo xtask fetch-oracle` checked by sha256,
// as a shared library under its usual soname in OUT_DIR. Cargo puts search paths inside the target
// directory on the library path of every `cargo test` / `cargo run` whose build includes this crate,
// so tests that link the library by file name (`liblz4.so.1`, `libzstd.so.1`) load the pinned
// release instead of whatever version the system has installed. Linux only, like the oracles.

use std::path::{Path, PathBuf};
use std::process::Command;

/// third_party/tarballs in this tree, else in the main checkout (linked worktrees).
fn tarballs_dir() -> PathBuf {
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_RS_TARBALLS");
    if let Ok(p) = std::env::var("LIBARCHIVE_RS_TARBALLS") {
        return PathBuf::from(p);
    }
    let ws = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let mut cands = vec![ws.join("third_party/tarballs")];
    if let Ok(o) = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(&ws)
        .output()
    {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Some(p) = Path::new(&s).parent() {
                cands.push(p.join("third_party/tarballs"));
            }
        }
    }
    cands.iter().find(|c| c.is_dir()).cloned().unwrap_or_else(|| {
        panic!("third_party/tarballs not found (looked in {cands:?}); run `cargo xtask fetch-oracle` or set LIBARCHIVE_RS_TARBALLS")
    })
}

/// The oracles are Linux only. Elsewhere nothing is built or linked, so crates that only have them as
/// dev-dependencies still build their other tests (for example the API round trips on macOS).
fn pinned_supported() -> bool {
    std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
}

/// Extracts `<name>.tar.gz` into OUT_DIR (afresh) and returns the extracted tree.
fn extract_pinned(name: &str) -> PathBuf {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let tarball = tarballs_dir().join(format!("{name}.tar.gz"));
    assert!(
        tarball.exists(),
        "{} missing; run `cargo xtask fetch-oracle`",
        tarball.display()
    );
    println!("cargo:rerun-if-changed={}", tarball.display());

    let src = out.join(name);
    let _ = std::fs::remove_dir_all(&src);
    let ok = Command::new("tar")
        .arg("-xzf")
        .arg(&tarball)
        .arg("-C")
        .arg(&out)
        .status()
        .unwrap()
        .success();
    assert!(ok, "could not extract {}", tarball.display());
    src
}

/// Tells cargo to link OUT_DIR/`soname` and to search OUT_DIR, which also puts it on the
/// library path of test runs.
fn link_pinned(soname: &str) {
    let out = std::env::var("OUT_DIR").unwrap();
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=dylib:+verbatim={soname}");
}

/// Compiles every `*.c` in `dirs` (relative to the extracted `<name>` tree) into
/// OUT_DIR/`soname`; `flags` go to the compiler as given.
#[allow(dead_code)] // each build script uses one of the two builders
fn build_pinned_so(name: &str, soname: &str, dirs: &[&str], flags: &[&str]) {
    if !pinned_supported() {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let src = extract_pinned(name);
    let mut files: Vec<PathBuf> = Vec::new();
    for d in dirs {
        for e in std::fs::read_dir(src.join(d)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "c") {
                files.push(p);
            }
        }
    }
    files.sort();

    let mut cmd = cc::Build::new().opt_level(2).get_compiler().to_command();
    cmd.current_dir(&src)
        .args(["-shared", "-fPIC", "-w"])
        .arg(format!("-Wl,-soname,{soname}"))
        .args(flags)
        .arg("-o")
        .arg(out.join(soname))
        .args(&files);
    let ok = cmd.status().unwrap().success();
    assert!(ok, "building {soname} from {name} failed: {cmd:?}");
    link_pinned(soname);
}

/// Builds with the release's own `configure` and `make` (for libraries that need their generated
/// config.h), then copies `built` (relative to the extracted tree) to OUT_DIR/`soname`.
#[allow(dead_code)] // each build script uses one of the two builders
fn build_pinned_configure(name: &str, soname: &str, configure: &[&str], make_dir: &str, built: &str) {
    if !pinned_supported() {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let src = extract_pinned(name);
    let cc = cc::Build::new().opt_level(2).get_compiler();
    let run = |cmd: &mut Command| {
        let ok = cmd.current_dir(&src).status().unwrap().success();
        assert!(ok, "building {soname} from {name} failed: {cmd:?}");
    };
    run(Command::new("sh")
        .arg("./configure")
        .args(configure)
        .env("CC", cc.path())
        .env("CFLAGS", "-O2 -w"));
    let jobs = std::env::var("NUM_JOBS").unwrap_or_else(|_| "4".into());
    run(Command::new("make").args(["-s", "-j", &jobs, "-C", make_dir]));
    std::fs::copy(src.join(built), out.join(soname)).unwrap();
    link_pinned(soname);
}
