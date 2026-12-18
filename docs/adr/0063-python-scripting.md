# ADR-0063: Expose analysis through PyO3 and run GUI Python in a worker

- Status: Accepted
- Date: 2026-12-18

## Context

Python automation needs local file access and a stable view of an analysis. Browser and desktop users also want to explore the current selection interactively. The browser server can run on a machine other than the viewer's.

## Decision

Build a separate PyO3 extension with maturin and the CPython 3.10 stable ABI. Each `bunkai.Analysis(path)` owns a service session. Queries return the service's JSON-shaped Python values, including hexadecimal address strings. Explicit rename and comment operations use the usual annotation storage.

Bundle Pyodide with the UI and load it locally on first execution in a dedicated Web Worker. Each run updates `db` with a snapshot of the open analysis and selection. Keep Python variables until reset, stop or a file change. Terminate the worker to interrupt a computation. The shared query names return the same data shapes in both environments.

A native execution endpoint would give a browser client the server user's privileges. Embedding CPython in the desktop executable would require distributing or locating a matching interpreter and a separate browser implementation. Neither is necessary for interactive queries.

## Consequences

No HTTP execution route, system Python installation or CDN is needed for the GUI. The UI distribution grows by about 14 MB, and large snapshots cost memory. GUI scripts cannot use the native extension or its filesystem operations. The worker can still access browser APIs, including the network, so users must trust the scripts they run. The local extension is built separately and native decompilation needs LLVM opt.
