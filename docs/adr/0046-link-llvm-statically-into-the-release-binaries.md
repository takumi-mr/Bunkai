# ADR-0046: Link LLVM 18 statically into the release binaries and the installers

- Status: Accepted
- Date: 2026-12-16

## Context

The decompiler optimizes the lifted IR with LLVM 18 (ADR-0005), either in process (Cargo feature `llvm`) or by running `opt` from `PATH`.
Today no release artifact has the feature:

- `release.yml` builds the CLI with `cargo build --release -p bunkai` and the installers with `tauri build`, both without `llvm`. A user without LLVM 18 on `PATH` cannot decompile native code, and one with another version gets IR that the parser cannot read (ADR-0005).
- The feature exists only on `bunkai`. `bunkai-service` and the desktop app (`bunkai-app`) cannot enable it, so the installers cannot have it at all.
- `inkwell` is set to `llvm18-1-prefer-dynamic`: it links `libLLVM` dynamically when it is found and statically otherwise. A binary built that way needs `libLLVM-18.so` at run time.

The goal is that a developer can build an executable with LLVM linked in on their own machine, and that tagging a release builds the installers and the executables the same way.

Measured on Linux x86-64 (Ubuntu 24.04, `llvm-18-dev`), release profile, stripped: 44.6 MB with dynamic linking (plus the shared `libLLVM`), 104.1 MB with `llvm18-1-force-static`. The static binary has no dependency on LLVM (`ldd`) and decompiles `samples/hello_x64.elf` correctly.

## Decision

- **Link statically.** Release builds enable the feature `llvm-static` of `bunkai-llvm` (inkwell's `llvm18-1-force-static`). The existing feature `llvm` stays for development and tests: it links `libLLVM` dynamically when it is found. At most one of the two is enabled. The result is one executable (and one installer) that needs no LLVM on the user's machine and always runs the LLVM version the output was tested with.
- **Plumb the feature through.** `bunkai`, `bunkai-service` and `bunkai-app` get the features `llvm` and `llvm-static`, which enable those of `bunkai-llvm`. `tauri build` passes it with `-- --features llvm-static`.
- **Keep development builds as they are.** Without the feature, nothing needs LLVM at build time, and the decompiler uses `opt` from `PATH` (ADR-0005, ADR-0016). `cargo build` and `task check` on a machine without LLVM keep working.
- **Where the LLVM libraries come from.** `LLVM_SYS_181_PREFIX` points at an LLVM 18 with static libraries and `llvm-config`.
  - Linux: the `llvm-18-dev` package (from apt.llvm.org where the distribution lacks it).
  - Windows: the official installer has neither the libraries nor `llvm-config`, so a script (`tools/llvm/`) builds LLVM 18 from source with CMake: Release, static, only the X86, AArch64 and RISCV targets, no tools besides `llvm-config`. CI caches the result by the LLVM version and the script's hash. `task llvm:build` runs the same script locally.
  - macOS: Homebrew's `llvm@18`, when the macOS jobs are enabled again.
- **Local entry points.** `task build:llvm` and `task app:build:llvm` build the CLI and the installers with LLVM linked in, using the prefix of `task llvm:build` or of the one in `LLVM_SYS_181_PREFIX`.
- **Check the result.** The release job runs the built executable on a sample with `PATH` stripped of any `opt`, and fails unless the decompiler reports the in-process backend.

Rejected alternatives:

- **Dynamic linking, shipping `libLLVM` with the program.** The shared library is far larger than what is used (the optimizer and three targets), and every platform needs its own search path, code signing and installer rules for it.
- **Keep `opt` from `PATH`.** What the user sees then depends on their LLVM; this is the state that this ADR replaces.
- **Ship `opt` as a sidecar executable.** It would still be a separate LLVM build per platform, and every function would pay for starting a process and a text round trip (the in-process path avoids both).
- **Our own optimizer instead of LLVM.** Already rejected in ADR-0005.

## Consequences

- **Gains.** The installers and the release executables decompile without anything installed. The IR syntax and the optimizer behave the same everywhere.
- **Costs.**
  - About 60 MB more per executable (Linux measurement). The installers grow in the same way. Reducing it (linking only the components in use, `opt-level` and LTO settings) is left open.
  - A release build needs LLVM 18 libraries on every platform. The first Windows build compiles LLVM (tens of minutes); later ones restore it from the cache.
  - The binaries contain LLVM, so the license notice of LLVM (Apache-2.0 with LLVM exceptions) goes into the third-party notices.
- **Verified.** On Windows (MSVC 14.44), LLVM 18.1.8 built by `tools/llvm/build.py` takes about 40 minutes and 0.5 GB; the CLI (91 MB) and the installers (MSI 26 MB, NSIS 18 MB) build with it, and the CLI decompiles with only `System32` on `PATH`. On Linux the CLI decompiles under `env -i`.
- **Left to do.** The jobs of `release.yml` have not run yet (the Windows cache, `ubuntu-22.04` and the arm runner, the macOS jobs); each is a line in TODO.md.
