// Builds the original libarchive BLAKE2s/BLAKE2sp reference files (read-only
// oracle source) into a static archive with the system C compiler, and links
// the system libcrypto.so.3 by absolute path.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    // The workspace's oracle/ (`cargo xtask fetch-oracle --local`), else the shared copy under $HOME.
    let src = PathBuf::from(env::var("LIBARCHIVE_ORACLE_SRC").unwrap_or_else(|_| {
        let local = manifest.join("../../oracle/libarchive/libarchive");
        if local.is_dir() {
            local.display().to_string()
        } else {
            format!(
                "{}/curiva/libarchive-rs-oracle-src/libarchive/libarchive",
                env::var("HOME").unwrap()
            )
        }
    }));
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_ORACLE_SRC");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut objs = Vec::new();
    // "archive_platform.h" is found next to the .c file first, so build from
    // private copies of the four needed files plus an empty shim header.
    let work = out.join("csrc");
    std::fs::create_dir_all(&work).unwrap();
    for f in [
        "archive_blake2s_ref.c",
        "archive_blake2sp_ref.c",
        "archive_blake2.h",
        "archive_blake2_impl.h",
    ] {
        println!("cargo:rerun-if-changed={}", src.join(f).display());
        std::fs::copy(src.join(f), work.join(f)).unwrap();
    }
    std::fs::copy(
        manifest.join("csrc/archive_platform.h"),
        work.join("archive_platform.h"),
    )
    .unwrap();
    for f in ["archive_blake2s_ref.c", "archive_blake2sp_ref.c"] {
        let input = work.join(f);
        let obj = out.join(f.replace(".c", ".o"));
        let st = Command::new("cc")
            .args(["-O2", "-fPIC", "-c"])
            .arg("-I")
            .arg(&work)
            .arg(&input)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("cc");
        assert!(st.success(), "compiling {f}");
        objs.push(obj);
    }
    let lib = out.join("libarchive_blake2_oracle.a");
    let _ = std::fs::remove_file(&lib);
    let st = Command::new("ar")
        .arg("crs")
        .arg(&lib)
        .args(&objs)
        .status()
        .expect("ar");
    assert!(st.success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=archive_blake2_oracle");
    println!("cargo:rustc-link-arg=/usr/lib/aarch64-linux-gnu/libcrypto.so.3");
    println!("cargo:rerun-if-changed=build.rs");
}
