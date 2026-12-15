# ADR-0038: Show the analysis as a pipeline, with progress and cancel

- Status: Accepted
- Date: 2026-12-15

## Context

Opening a large binary takes seconds to minutes, and the GUI showed only a spinner with the file name. The user could not tell which step ran, how long the steps took, or stop the work. The engine already has the structure to report this: analysis passes declare what they require and provide ([ADR-0004](0004-built-in-plugin-traits-and-a-pass-pipeline.md)), and the decompile route is a list of typed stages ([ADR-0037](0037-compose-analysis-as-typed-stages-chosen-by-language.md)).

## Decision

- **Observer in the core.** `bunkai_core::PassObserver` gets `started` / `finished` / `skipped` / `cancelled` calls from `Program::run_passes_observed`. Every default does nothing, so the engine and its callers that do not observe are unchanged. `Program::pass_times` keeps the time of each pass that ran. A stop request makes the run return `Err(CANCELLED)` before the next pass starts.
- **A job in the service.** `Service` owns a `Progress`. Opening a file begins a job whose nodes are `load`, one node per pass (in `PluginRegistry::pipeline` order, with the edges of the artifacts each requires), and `signatures`. The job is found through a thread-local, so the free functions `analyze_binary` / `load_binary` report to it without a new parameter. A job begun inside a job is part of it. When the job ends, nodes that never ran (a program restored from the analysis cache) are marked skipped.
- **API.** `GET /api/pipeline` returns the nodes with status, elapsed time, optional `done / total`, and the nodes each requires; `POST /api/pipeline/cancel` asks the running job to stop. Neither takes the session lock, so both answer while an open request is in flight. A cancelled open fails with the error `cancelled`.
- **GUI.** The overlay draws the nodes as a left-to-right graph, polls every 250 ms while something runs, and shows a cancel button. The same view is available after the work, to read the times.
- **Cancel granularity.** A pass is not interrupted in the middle: cancel takes effect at the next boundary. Passes run for seconds at most on the files in the regression set; interrupting inside them would need every pass to poll a flag, which was not worth the cost.

Rejected: server-sent events or a WebSocket for progress (a poll of a small document is enough and works the same for the browser, Tauri, and the tests); a global progress singleton (two services in one process, as in the tests, would share it); killing the worker thread (leaves the session in an undefined state).

## Consequences

- The GUI can say where an open is and stop it; the times of the passes are visible without `--profile`.
- Decompilation stages are not in the graph yet. Whole-program decompiler preparation and the invalidation of artifacts after user edits are follow-up work (see TODO.md); they add nodes of the same kind.
- A cancel that arrives during a long pass waits for it to finish.
