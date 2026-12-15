// Compiles the pinned, read-only libarchive archive_string.c (unmodified) plus
// csrc/shim.c with the system gcc into a static library. Test-side only.
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_source() -> PathBuf {
    if let Ok(p) = std::env::var("LIBARCHIVE_ORACLE_SRC") {
        return PathBuf::from(p);
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ws = manifest.parent().unwrap().parent().unwrap().to_path_buf();
    let mut cands = vec![ws.join("oracle/libarchive")];
    if let Ok(home) = std::env::var("HOME") {
        cands.push(PathBuf::from(&home).join("curiva/libarchive-rs/oracle/libarchive"));
        cands.push(PathBuf::from(&home).join("curiva/libarchive-rs-oracle-src/libarchive"));
    }
    for c in cands {
        if c.join("libarchive/archive_string.c").exists() {
            return c;
        }
    }
    panic!("libarchive oracle source not found; set LIBARCHIVE_ORACLE_SRC");
}

fn run(cmd: &mut Command) {
    let st = cmd.status().expect("failed to spawn tool");
    assert!(st.success(), "command failed: {:?}", cmd);
}

fn main() {
    println!("cargo:rerun-if-env-changed=CHARSET_ORACLE_ASAN");
    let src = find_source();
    let lib = src.join("libarchive");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let csrc = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("csrc");
    let mut objs = Vec::new();
    for (name, file) in [
        ("as", lib.join("archive_string.c")),
        ("shim", csrc.join("shim.c")),
    ] {
        let obj = out.join(format!("{name}.o"));
        let mut cc = Command::new("gcc");
        if std::env::var_os("CHARSET_ORACLE_ASAN").is_some() {
            // Debug aid: build the C side with AddressSanitizer (link with
            // RUSTFLAGS="-C link-arg=-fsanitize=address").
            cc.args(["-fsanitize=address", "-g"]);
        }
        run(cc
            .args(["-c", "-O2", "-w", "-fPIC", "-DHAVE_CONFIG_H"])
            .arg(format!("-I{}", csrc.display()))
            .arg(format!("-I{}", lib.display()))
            .arg(&file)
            .arg("-o")
            .arg(&obj));
        objs.push(obj);
    }
    let a = out.join("libcharset_shim.a");
    let _ = std::fs::remove_file(&a);
    run(Command::new("ar").arg("crs").arg(&a).args(&objs));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=charset_shim");
    println!("cargo:rerun-if-changed=csrc/shim.c");
    println!("cargo:rerun-if-changed=csrc/config.h");
    println!(
        "cargo:rerun-if-changed={}",
        lib.join("archive_string.c").display()
    );
    println!("cargo:rerun-if-env-changed=LIBARCHIVE_ORACLE_SRC");
}
