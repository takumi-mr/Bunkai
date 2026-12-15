# ADR-0040: Edit functions, and run only the passes that depend on them

- Status: Accepted
- Date: 2026-12-15

## Context

Passes declare the artifacts they require and provide (ADR-0004), and `Program::run_passes` already skips the passes whose artifacts are present. But nothing could change an artifact after the analysis: a wrong function boundary stayed wrong, and the only remedy was a different file or a re-analysis of everything. A user edit has to leave the results that do not depend on it as they are, and make the others again.

## Decision

- **Two edits.** The user says a function starts at an address (`define`), or that none does (`undefine`). `define` finds the function again by recursive descent from the address, replacing the one that is there, and discovers the callees that were not known. It is refused (the program is not changed) outside executable code, and inside another function: that one has to be undefined first, so that the ownership of an instruction stays unambiguous.
- **Dependents are found from the declarations.** `Program::dependents(registry, artifact)` follows `requires` / `provides` transitively. After an edit, the artifacts those passes provide are forgotten and `run_passes` runs again; the passes that do not depend on `functions` (here `labels`) are skipped by the check that existed. The edit itself is patched into `functions` and not rediscovered, so `functions` is not among the passes that run again. Passes that run again must be able to run twice: `xrefs` empties its tables first.
- **Never stopped halfway.** The passes after an edit ignore the request to cancel (ADR-0038), as a program with the artifacts forgotten and not made again would be wrong.
- **Kept with the annotations.** The edits are saved as `function_edits` (`(address, defined)` in the order made) and made again when the file is opened, with the dependents run once. An edit that cannot be made again on a different file is left out.
- **API and GUI.** `POST /api/function/define` and `POST /api/function/undefine` return the passes that ran again. The pipeline shows the edit and the dependent passes (ADR-0038). In the GUI the keys `P` and `U` define and undefine. What the decompiler worked out from all functions (ADR-0039) is out of date after an edit, so its preparation starts again.

Rejected: running every pass again (slow for large programs, and the point is to show what depends on what); patching `xrefs` and `thunks` for the one function (faster, but each pass would need a second, incremental implementation that must agree with the first); editing the instruction ranges of a function (a larger interface, not needed to fix the starts).

## Consequences

- A wrong function start can be fixed without reanalysing, and the user sees which passes ran.
- `xrefs` is made again from all functions, so an edit costs as much as that pass on a large program. Incremental passes are the way to improve it, one pass at a time.
- A user rename or comment at an address survives an edit; names that the passes made (`thunks`) are made again.
- The analysis cache of a project holds the program before the edits, and they are applied after it is read.
