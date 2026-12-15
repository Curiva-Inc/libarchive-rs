fn main() {
    // liblz4.so.1 (1.9.4) is linked by file name from the system library directory;
    // there are no headers or .so symlink installed, hence the verbatim name.
    println!("cargo:rustc-link-search=native=/usr/lib/aarch64-linux-gnu");
    println!("cargo:rustc-link-lib=dylib:+verbatim=liblz4.so.1");
    println!("cargo:rerun-if-changed=build.rs");
}
