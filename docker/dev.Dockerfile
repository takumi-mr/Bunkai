# Linux development environment for what a machine without LLVM cannot check:
# the decompiler tests and the differential test (also for AArch64 / RISC-V).
# The same distribution and LLVM as CI. `task docker:image` builds it, the
# other `docker:*` tasks run in it with the repository mounted at /work.
FROM ubuntu:24.04

# golang-go is for building Go programs to look at (the Go decompiler), not for tests.

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl pkg-config \
        gcc g++ libc6-dev clang gdbserver \
        llvm-18 llvm-18-dev libpolly-18-dev libzstd-dev zlib1g-dev \
        gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
        gcc-riscv64-linux-gnu libc6-dev-riscv64-cross \
        golang-go \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    CARGO_TARGET_DIR=/target \
    LLVM_SYS_181_PREFIX=/usr/lib/llvm-18
# `opt` of LLVM 18 is what the decompiler runs without the `llvm` feature
ENV PATH=/usr/local/cargo/bin:/usr/lib/llvm-18/bin:$PATH
RUN curl -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain stable \
        --component clippy,rustfmt

WORKDIR /work
