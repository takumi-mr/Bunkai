# ADR-0059: Run CI on the crates a change can affect

- Status: Accepted
- Date: 2026-12-17

## Context

CI is one job that runs everything in sequence, on every pull request: formatting, licenses, lint and type check, the tests of the whole workspace (including the Tauri app), the differential tests of the decompiler for AArch64 and RISC-V, and the decompiler with LLVM linked in dynamically and statically. It needs system packages (WebKit, LLVM 18, cross compilers) on every run.

Most pull requests touch one corner of the workspace. In the emulator work of the last weeks, a change to `bunkai-emu` or `bunkai-mcp` ran the four decompiler steps, which it cannot affect. Pull requests are often stacked, so a branch is pushed many times, and runs wait for each other. The cost grows with every crate.

Measured on successful runs (about 11 minutes in all): the workspace tests 190–235 s, the differential test for AArch64 92–108 s and for RISC-V 68–85 s, restoring the build cache 62–94 s, the licenses check 61–81 s (mostly installing `cargo-about`), the system packages 35–49 s, lint 19–23 s, the two LLVM steps about 15–20 s each, formatting 8 s. The tests and the two differential tests are about two thirds of it, and the differential tests are one test target (`equiv`) of the package `bunkai`, which sits at the top of the dependency graph.

## Decision

This ADR decides to run, on a pull request, only what the change can affect, and to keep a full run as the safety net.

- **Affected crates.** A script reads `cargo metadata` and lists the changed crates (by the files of the pull request against its base) together with all the crates that depend on them, directly or not, through normal, dev and build dependencies. The tests and clippy take that list. Because the package `bunkai` holds the heavy `equiv` target, the script gives the tests of `bunkai` as `--lib --bins` and its other test targets, and adds `equiv` only when the decompiler area is affected.
- **Heavy steps by area.** The differential tests run when `bunkai-core`, `bunkai-llvm`, `bunkai-decomp`, `bunkai-lang` or `bunkai-service` is in the affected list (what the decompiler output depends on); the in-process and statically linked LLVM steps run when `bunkai-llvm` is. Changes to the emulator, the MCP server, the UI or the documents do not run them.
- **Always full.** A push to `main`, and a pull request that changes `Cargo.lock`, the workspace `Cargo.toml`, the toolchain, `Taskfile.yml`, `.github/`, `samples/`, `docker/`, or any file the script does not know, run everything as today. `main` is where a missed dependency is caught. Files under `app/` run the UI checks and the crates that embed the UI (`bunkai`, `bunkai-app`); `app/openapi.json` also runs `bunkai-api` and its dependents; documents run no Rust.
- **Always cheap.** Formatting and the ADR check run on every pull request. The licenses check runs when the dependencies or the license files change (`Cargo.lock`, a `Cargo.toml`, `about.*`, `THIRD_PARTY_LICENSES.md`, `tools/licenses`), since it needs `cargo-about` and nothing else changes its result.
- **One required check.** A last job that depends on all the others and passes when they passed or were skipped on purpose is the check that branch protection requires. Skipping a job by path must never leave a required check missing.
- **Split into jobs** that run in parallel (format and licenses, lint, tests, each differential test, LLVM), so that the wall-clock time is the longest job and a failure names its job.
- **The way the list is made is a script in the repository** (`tools/ci/`), run by a task, so that it can be run locally and tested.

Rejected alternatives:

- **Run everything, as now.** It is the safest, and stays the rule for `main`. For a pull request it makes the slowest part wait on work that cannot fail.
- **Only the crates with changed files.** A change in `bunkai-core` can break `bunkai-service` without touching a file of it. The dependents have to be included.
- **Path filters of the workflow alone** (`on.pull_request.paths`). A skipped workflow leaves a required check pending and blocks the merge, and a filter by path does not know the crate graph.
- **A build-system cache of test results** (Bazel, `cargo nextest` partitions, a hosted service). It could do the job more exactly, but it adds a dependency and a second build system for a workspace of this size.

## Consequences

- **Good.** Most pull requests of the emulator, UI, ADR and documentation work stop paying for the decompiler steps. Stacked pull requests get an answer sooner.
- **Bad.**
  - A pull request can pass with a break that only shows on `main`: for example, a change that reaches a crate through a file outside the crates (a generated file, a sample) that the list of full-run paths misses. The full run on `main` reports it after the merge, so a fix is a second pull request.
  - The script and the list of paths are code that has to be kept right when the layout changes.
  - The failure of the full run on `main` has to be watched by someone.
- **To do.**
  - Change the required check of the branch protection from `check` to `ci`. It cannot be done from a pull request.
  - Watch the full run on `main` for the first weeks, and add to the list of paths that run everything whatever it misses.
  - Cache the `cargo-about` install, which is most of the licenses job.
