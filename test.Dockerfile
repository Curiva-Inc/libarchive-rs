# The environment the comparison tests were recorded in: aarch64 Ubuntu 24.04, whose expat (2.6.1),
# libxml2 (2.9.14), OpenSSL (3.0.13), zlib and bzip2 are the C libraries they compare with; the command-line
# programs some tests run; and an ordinary user, because some tests check permission errors root never gets.
# liblzma, liblz4 and libzstd are built from the pinned tarballs by the *-oracle crates in any case.
#
#   docker build -t libarchive-rs-test - < test.Dockerfile
#   docker run --rm -v "$PWD":/work -v larc-target:/home/tester/target -v larc-registry:/home/tester/.cargo/registry \
#     libarchive-rs-test sh -c 'cargo xtask fetch-oracle --local && cargo xtask upstream-tests --lib c-oracle --only "test_*version*" \
#     && cargo test --release --workspace'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential make git curl ca-certificates locales \
        zlib1g-dev libbz2-1.0 libexpat1-dev libxml2 libssl-dev \
        gzip bzip2 xz-utils zstd zip unzip python3 \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m tester
USER tester
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --component clippy,rustfmt \
    && mkdir -p /home/tester/target /home/tester/.cargo/registry /home/tester/curiva \
    && ln -s /work /home/tester/curiva/libarchive-rs
ENV PATH=/home/tester/.cargo/bin:$PATH CARGO_TARGET_DIR=/home/tester/target
WORKDIR /work
