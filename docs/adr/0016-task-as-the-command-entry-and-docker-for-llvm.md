# ADR-0016: Task as the single entry for commands, and a Docker image for LLVM-dependent checks

- Status: Accepted
- Date: 2026-12-12

## Context

Building Bunkai involves Rust, bun, the WebAssembly emulator, OpenAPI generation, and LLVM for the decompiler tests. The commands differ between Windows, macOS and Linux, and CI has to run the same steps that developers run.
LLVM 18's development files, gcc and cross compilers are hard to install on Windows and macOS.

## Decision

- **Task.** [Task](https://taskfile.dev) (`Taskfile.yml`) holds every build, check and regression command.
  - The CI steps call the same tasks.
  - `task check` is what a PR has to pass locally.
- **Docker.** A Linux image (`docker/dev.Dockerfile`) has LLVM 18, gcc, clang and the AArch64 and RISC-V cross compilers. `task docker:*` runs the LLVM tests, the differential tests and the regression runs in it.
- **CI.** CI on pull requests and on `main` runs on Linux x86_64 (`ci.yml`). Tags run the tests and release builds on every OS (`release.yml`).

Rejected alternatives:

- **make.** It is not available on Windows by default, and its syntax is unfriendly there.
- **npm or bun scripts.** They do not fit the Rust side.
- **cargo xtask.** It does not cover the frontend steps well, and it compiles before it runs anything.

## Consequences

- CI failures can be reproduced locally with the same task.
- Contributors need Task, and Docker for the LLVM checks on Windows and macOS.
- Problems specific to Windows and macOS show up only on tagged builds.
