include!("../lz4-oracle/pinned_so.rs");

fn main() {
    // zstd 1.5.5 built from the pinned tarball with the defaults of its lib/Makefile:
    // multithreading, legacy decoders, XXH namespace. Assembly is off so one compiler call builds it.
    build_pinned_so(
        "zstd-1.5.5",
        "libzstd.so.1",
        &[
            "lib/common",
            "lib/compress",
            "lib/decompress",
            "lib/dictBuilder",
            "lib/legacy",
        ],
        &[
            "-Ilib",
            "-Ilib/common",
            "-Ilib/legacy",
            "-DXXH_NAMESPACE=ZSTD_",
            "-DZSTD_LEGACY_SUPPORT=5",
            "-DZSTD_MULTITHREAD",
            "-DZSTD_DISABLE_ASM",
            "-pthread",
        ],
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../lz4-oracle/pinned_so.rs");
}
