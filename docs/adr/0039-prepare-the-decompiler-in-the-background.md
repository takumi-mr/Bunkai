# ADR-0039: Prepare the decompiler for the whole program in the background

- Status: Accepted
- Date: 2026-12-15

## Context

The decompiler shares what all functions say together: the structures, the result types of functions, and which functions return a value that is used. It worked this out on the first decompile request, from every function of the program, and the request waited. For a program of thousands of functions the first function shown took tens of seconds (bash: about 70 s). Programs of more than `SHARE_LIMIT` (4000) functions were not shared at all, because the work kept every function's AST and optimized IR in memory.

The program is owned by the session behind a lock. A thread that works for a minute cannot borrow it for that long without stalling every request that writes.

## Decision

- **Work in chunks.** The whole-program analysis is a state machine (`Idle` → `Building` → `Done`) advanced one chunk of 64 functions at a time (`decompile::advance`). The blocking callers (the CLI, tests) loop it to the end, and get what they had: programs of more than `SHARE_LIMIT` functions are not shared on request.
- **A thread that holds the program for one chunk at a time.** After a file is open, `Service::start_background` (only for a service made with `with_background_decompile`, which the server and the desktop app use) advances the work on its own thread. It takes the read lock for one chunk, releases it, and checks whether another file was opened or the work was stopped.
- **Requests do not wait.** Once the work is made a background one (`begin_background`), a request uses the whole only when it is `Done`, and decompiles the function alone otherwise (the path that already existed for large programs). The result may differ a little when the whole is ready, as structures and result types are then shared.
- **Beyond `SHARE_LIMIT`, in the background.** The work covers every function, and keeps only the small facts (signatures, structure facts). It does not keep each function's AST, and it drops the cached modules after each chunk. A function that is shown later is decompiled again, with the shared structures and signatures.
- **Progress and stop.** The work is the `decompile` node of the pipeline of ADR-0038, with `done / total`. `POST /api/pipeline/cancel` stops it when no file is being opened. A stopped work is not resumed; the functions are decompiled one by one from then on.

Rejected: making the session's program an `Arc` so that a thread owns it (the session edits the program in place, e.g. labels); holding the read lock for the whole work (a waiting writer stalls every reader); starting the work for every `Service` (the CLI and the tests would run it for nothing).

## Consequences

- The first function is shown at once; the preparation runs while the user reads. The footer shows how far it is.
- A request that arrives during the preparation decompiles the function alone, which is the slower path for it, and competes with the preparation for the cores.
- Programs of more than `SHARE_LIMIT` functions get shared structures in the GUI. Each function is decompiled twice (once for the facts, once when shown); the time is spent in the background.
- The decompile view does not refresh when the preparation ends, so a function shown before may change when it is opened again.
