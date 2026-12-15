# ADR-0041: Stop a long scan, and keep what it found

- Status: Accepted
- Date: 2026-12-15

## Context

The vulnerability scan lifts, optimizes and checks every function. On a large binary it runs for minutes with nothing on the screen, and the only way to end it was to kill the process or wait. ADR-0038 gave the opening of a file a pipeline with progress and cancel, but the scan was not part of it.

## Decision

- **An observer in the scanner.** `bunkai_vuln::ScanObserver` is told `done / total` as functions begin, and is asked whether to stop. It is an optional part of `ScanOptions` (and of the service's `ProgramScan`), so callers that do not observe are unchanged. A function is looked at fully or not at all: the check is between functions, on every core.
- **A stopped scan returns what it has.** It is not an error: `Report.stopped` (and `VulnReport.stopped` in the API) says that functions were left out, and `analyzed_functions` says how many were looked at. The reports of the CLI (JSON, SARIF, text) and the GUI show the findings so far, and the GUI and the CLI say that the list is not complete.
- **The service shows it as a job.** A scan is the `scan` node of the pipeline of ADR-0038, with `done / total`, and `POST /api/pipeline/cancel` stops it. The GUI's vulnerability panel shows the progress and a stop button.
- **Ctrl+C in the CLI.** The first Ctrl+C asks the scan to end and then prints the report; the second ends the process (exit status 130). It is made with `tokio::signal` on a thread of its own, which the CLI already depends on, and not with a new crate. The progress is written to the terminal only when standard error is one.

Rejected: an error for a stopped scan (the work is lost, which is what the user did not want); stopping inside a function (LLVM runs as a separate process and the lifter has no points to check at); a crate for Ctrl+C (a dependency for what `tokio` gives).

## Consequences

- A long scan can be ended and its findings read. A scan that is stopped is not cached as complete.
- The time limit for one function (skip it and record it) is not done: it needs LLVM's `opt` to be stopped from outside, which is separate work. The other long runs (`lift --all`, `decompile --all`) do not stop on Ctrl+C yet.
