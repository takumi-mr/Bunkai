# ADR-0042: Choose the pipeline in bunkai.toml

- Status: Accepted
- Date: 2026-12-15

## Context

What opening a file does was fixed: every pass, the naming of library functions, and (in the server and the app) the decompiler's preparation in the background (ADR-0039). A user who wants a quick look at a large firmware, or one who wants the decompiler ready before the first function is shown, could not say so. The registry already knows what a pass needs (`requires` / `provides`, ADR-0004), so a subset is well defined.

## Decision

- **A settings file.** `bunkai.toml` in the current directory, or the file that `--config` names. Unknown keys and unknown pass names are errors that name them. The `toml` crate is added to `bunkai-service` (it was in the lock file already, for other crates).
- **`[pipeline]`** has a `profile` that gives the starting point, and keys that change it:
  - `fast`: the passes only (no naming of library functions, no decompiler preparation); `standard` (the default, and what the engine did before): the passes, the naming, the decompiler in the background where the service can and on request elsewhere; `full`: as `standard`, and the decompiler is prepared as a step of opening the file.
  - `passes`: only these passes run, and the passes they need (by the artifacts they `provide`). The others are left out of the pipeline view too.
  - `signatures`: the naming of library functions.
  - `decompile`: `off` (each function alone), `lazy` (at the first request), `background`, `eager`.
- **The choice is the process's.** The program reads the file once and calls `config::set`; the free functions that analyze a file (`analyze_file`, `analyze_binary`) and the services take it from there. Passing it through every caller was the alternative; the CLI, the server and the app each have one file, and a parameter on every call and every test would not change what they can do.
- **What follows from a subset.** A pass that was left out stays out when a function is edited (ADR-0040 makes again only what was made before). The cache of a project (ADR-0023) holds the results of every pass, so it is neither read nor written when `passes` is set, and a project that must have the cache refuses; the cache's key has the pipeline's `signatures`, so a program named differently is not served from it (the format version is 3).

Rejected: a flag for each choice on every command (the choices belong together and outlive one command); a parameter on every analysis call (see above); taking the file from the directory of the binary or the user's home (a file that is found by surprise changes what a run does; the current directory is what a shell and an editor show).

## Consequences

- A large file can be opened with the passes only, and `bunkai pipeline` shows what the settings come to and which passes run.
- A process has one pipeline. Two settings in one process (tests, for example) need to run apart.
- The server and the app read the file of the directory they were started in; a choice in the GUI is not made yet (TODO.md).
