// Link the system libbz2 by absolute path (no headers / dev symlink installed).
fn main() {
    println!("cargo:rustc-link-search=native=/usr/lib/aarch64-linux-gnu");
    println!("cargo:rustc-link-lib=dylib:+verbatim=libbz2.so.1");
    println!("cargo:rerun-if-changed=build.rs");
}
