fn main() {
    // Link the system libzstd by absolute path (no headers/dev symlink dependence).
    println!("cargo:rustc-link-arg=/usr/lib/aarch64-linux-gnu/libzstd.so.1");
    println!("cargo:rerun-if-changed=build.rs");
}
