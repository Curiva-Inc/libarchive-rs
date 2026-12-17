//! Compiles the pinned C libarchive (oracle/libarchive, v3.8.4) with the hand-kept `config/config.h`
//! and links the reference codecs by exact shared-object name. liblzma.so.5, liblz4.so.1 and libzstd.so.1
//! resolve to the pinned builds of the lzma-oracle, lz4-oracle and zstd-oracle dependencies at run time;
//! the others are the system's.

use std::path::{Path, PathBuf};
use std::process::Command;

const LIBDIR: &str = "/usr/lib/aarch64-linux-gnu";

/// Look for a gitignored resource dir in this tree, then in the main checkout (linked worktrees).
fn find(rel: &str, env: &str, ws: &Path) -> PathBuf {
    if let Ok(p) = std::env::var(env) {
        return PathBuf::from(p);
    }
    let mut cands = vec![ws.join(rel)];
    if let Ok(o) = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(ws)
        .output()
    {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Some(p) = Path::new(&s).parent() {
                cands.push(p.join(rel));
            }
        }
    }
    for c in &cands {
        if c.exists() {
            return c.clone();
        }
    }
    panic!("{rel} not found (looked in {cands:?}); run `cargo xtask fetch-oracle` or set {env}");
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ws = manifest.join("../..").canonicalize().unwrap();
    let src = find("oracle/libarchive", "LIBARCHIVE_RS_ORACLE_SRC", &ws);
    let inc = find(
        "third_party/include",
        "LIBARCHIVE_RS_THIRD_PARTY_INCLUDE",
        &ws,
    );
    let cfg = manifest.join("config");
    let list = std::fs::read_to_string(cfg.join("lists/archive_static.txt")).unwrap();

    let mut b = cc::Build::new();
    b.warnings(false)
        .define("HAVE_CONFIG_H", None)
        .define("LIBARCHIVE_STATIC", None)
        .define("NDEBUG", None)
        .include(&cfg)
        .include(src.join("libarchive"))
        .include(&inc)
        .flag_if_supported("-fno-strict-aliasing");
    for f in list.lines().filter(|l| !l.is_empty()) {
        b.file(src.join(f));
    }
    b.compile("archive_oracle_c");

    // Reference shared libs, linked by exact file name (no -dev symlinks / headers installed).
    println!("cargo:rustc-link-search=native={LIBDIR}");
    for so in [
        "libz.so.1",
        "libbz2.so.1",
        "liblzma.so.5",
        "liblz4.so.1",
        "libzstd.so.1",
        "libexpat.so.1",
        "libcrypto.so.3",
    ] {
        println!("cargo:rustc-link-lib=dylib:+verbatim={so}");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=config");
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_RS_ORACLE_SRC");
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_RS_THIRD_PARTY_INCLUDE");
}
