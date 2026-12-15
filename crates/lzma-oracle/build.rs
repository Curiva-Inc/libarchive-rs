fn main() {
    // Link the system liblzma (xz 5.4.5) by absolute path; no headers are installed.
    println!("cargo:rustc-link-arg=/usr/lib/aarch64-linux-gnu/liblzma.so.5");
    println!("cargo:rerun-if-changed=build.rs");
}
