fn main() {
    // Link the system liblzma (xz 5.4.5) by absolute directory + verbatim file name; no headers are installed.
    println!("cargo:rustc-link-search=native=/usr/lib/aarch64-linux-gnu");
    println!("cargo:rustc-link-lib=dylib:+verbatim=liblzma.so.5");
    println!("cargo:rerun-if-changed=build.rs");
}
