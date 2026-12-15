//! Compiles the original libarchive C leaf sources (read-only, never edited)
//! plus `c/shim.c` into a static library for the differential tests.
//!
//! The C tree is looked up in `$LIBARCHIVE_SRC` (the `libarchive/` directory
//! of the v3.8.4 checkout), defaulting to
//! `~/curiva/libarchive-rs-oracle-src/libarchive/libarchive`.  When it is
//! absent the `have_c_oracle` cfg is not set and the C-backed tests are not
//! compiled.

use std::path::{Path, PathBuf};
use std::process::Command;

const C_FILES: &[&str] = &[
    "archive_pathmatch.c",
    "archive_parse_date.c",
    "archive_cmdline.c",
    "archive_ppmd7.c",
    "archive_ppmd8.c",
    "archive_rb.c",
    "archive_time.c",
];

fn main() {
    println!("cargo:rerun-if-changed=c/shim.c");
    println!("cargo:rerun-if-changed=c/shim/config.h");
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_SRC");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rustc-check-cfg=cfg(have_c_oracle)");

    let src = std::env::var("LIBARCHIVE_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("curiva/libarchive-rs-oracle-src/libarchive/libarchive")
        });
    if !src.join("archive_pathmatch.c").exists() {
        println!(
            "cargo:warning=libarchive C sources not found at {}; C-backed tests disabled",
            src.display()
        );
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let shim_dir = Path::new("c/shim").canonicalize().unwrap();
    let mut objs = Vec::new();
    let mut files: Vec<(PathBuf, String)> = C_FILES
        .iter()
        .map(|f| (src.join(f), f.replace(".c", ".o")))
        .collect();
    files.push((PathBuf::from("c/shim.c"), "shim.o".to_string()));
    for (path, obj) in files {
        let o = out.join(&obj);
        let status = Command::new(&cc)
            .args([
                "-c",
                "-O1",
                "-g",
                "-fPIC",
                "-w",
                "-DHAVE_CONFIG_H",
                "-D_GNU_SOURCE",
            ])
            .arg(format!("-I{}", shim_dir.display()))
            .arg(format!("-I{}", src.display()))
            .arg("-o")
            .arg(&o)
            .arg(&path)
            .status()
            .expect("failed to run C compiler");
        assert!(status.success(), "compiling {} failed", path.display());
        objs.push(o);
    }
    let lib = out.join("libarchive_util_c.a");
    let _ = std::fs::remove_file(&lib);
    let status = Command::new("ar")
        .arg("crs")
        .arg(&lib)
        .args(&objs)
        .status()
        .expect("ar");
    assert!(status.success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=archive_util_c");
    println!("cargo:rustc-cfg=have_c_oracle");
}
