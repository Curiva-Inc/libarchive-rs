fn main() {
    // Link the system libexpat by absolute path (no -dev symlink dependence).
    let dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let link = dir.join("libxml2.so");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink("/usr/lib/aarch64-linux-gnu/libxml2.so.2", &link).unwrap();
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=dylib=xml2");
    println!("cargo:rerun-if-changed=build.rs");
}
