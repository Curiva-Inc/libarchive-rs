include!("pinned_so.rs");

fn main() {
    // lz4 1.9.4 built from the pinned tarball, flags as in its lib/Makefile; the static-only
    // functions (LZ4F_getBlockSize, the CDict API) are exported because the oracle calls them.
    build_pinned_so(
        "lz4-1.9.4",
        "liblz4.so.1",
        &["lib"],
        &[
            "-DXXH_NAMESPACE=LZ4_",
            "-DLZ4_PUBLISH_STATIC_FUNCTIONS",
            "-DLZ4F_PUBLISH_STATIC_FUNCTIONS",
        ],
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=pinned_so.rs");
}
