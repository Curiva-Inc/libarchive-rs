fn main() {
    // Link the system libexpat by absolute path (no -dev symlink dependence).
    let dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let link = dir.join("libexpat.so");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink("/usr/lib/aarch64-linux-gnu/libexpat.so.1", &link).unwrap();
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=dylib=expat");
    println!("cargo:rerun-if-changed=build.rs");
}
