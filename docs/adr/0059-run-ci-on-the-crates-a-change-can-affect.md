# ADR-0059: Run CI on the crates a change can affect

- Status: Proposed
- Date: 2026-12-17

## Context

CI is one job that runs everything in sequence, on every pull request: formatting, licenses, lint and type check, the tests of the whole workspace (including the Tauri app), the differential tests of the decompiler for AArch64 and RISC-V, and the decompiler with LLVM linked in dynamically and statically. It needs system packages (WebKit, LLVM 18, cross compilers) on every run.

Most pull requests touch one corner of the workspace. In the emulator work of the last weeks, a change to `bunkai-emu` or `bunkai-mcp` ran the four decompiler steps, which it cannot affect. Pull requests are often stacked, so a branch is pushed many times, and runs wait for each other. The cost grows with every crate.

The step times have not been measured yet (the recent runs were cancelled by newer pushes). The first work of this decision is to measure them.

## Decision

This ADR proposes to run, on a pull request, only what the change can affect, and to keep a full run as the safety net. Nothing is implemented by it.

- **Affected crates.** A script reads `cargo metadata` and lists the changed crates (by the files of the pull request against its base) together with all the crates that depend on them, directly or not. `task test` and the lint of the Rust code take that list.
- **Heavy steps by area.** The differential tests, the in-process LLVM tests and the statically linked LLVM build run only when `bunkai-core`, `bunkai-llvm`, `bunkai-decomp`, `bunkai-lang`, `bunkai-flow`, `bunkai-service` or `bunkai` is in the affected list, or when something outside the crates changes them (below).
- **Always full.** A push to `main`, and a pull request that changes `Cargo.lock`, the workspace `Cargo.toml`, the toolchain, `Taskfile.yml`, `.github/`, `samples/`, `docker/`, `app/` or `app/openapi.json`, run everything as today. `main` is where a missed dependency is caught.
- **Always cheap.** Formatting, the licenses check and the ADR check run on every pull request.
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
  - Measure the time of each step of the current run before changing it.
  - Write the script, the new workflow and the final check job. Change the required check of the branch protection together with it.
  - Check on a few past pull requests that the list is what a person would have chosen.
  - Settle the list of paths that always run everything, once the measurements are in.
