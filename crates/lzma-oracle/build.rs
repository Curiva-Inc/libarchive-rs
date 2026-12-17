include!("../lz4-oracle/pinned_so.rs");

fn main() {
    // liblzma from the pinned xz 5.4.5 tarball, with the release's own configure (default
    // encoders, decoders, checks and threading) and only the library built.
    build_pinned_configure(
        "xz-5.4.5",
        "liblzma.so.5",
        &[
            "--disable-xz",
            "--disable-xzdec",
            "--disable-lzmadec",
            "--disable-lzmainfo",
            "--disable-lzma-links",
            "--disable-scripts",
            "--disable-doc",
            "--disable-nls",
            "--disable-static",
        ],
        "src/liblzma",
        "src/liblzma/.libs/liblzma.so.5.4.5",
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../lz4-oracle/pinned_so.rs");
}
