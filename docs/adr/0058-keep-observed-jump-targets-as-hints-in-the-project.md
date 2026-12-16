# ADR-0058: Keep observed jump targets as hints in the project

- Status: Accepted
- Date: 2026-12-17

## Context

ADR-0052 runs functions in the emulator and reports where indirect jumps and calls went. It left open how those targets are stored and shown. A target seen in one run is not the set of all targets, so it must not be mixed with what the analysis proved. At the same time, a result that exists only in the answer of one tool call is lost as soon as the session ends.

## Decision

- **Storage.** The targets are kept in the annotations of the project (`*.bunkai.json`), as a map from the address of the instruction to the set of targets. They are written only when the caller asks (`emu_call` with `record`), and they can be listed and forgotten (`observed_targets`). Nothing is recorded by default.
- **What is kept.** Only targets of an indirect jump or call of a known function, and only targets in executable memory. At most 256 targets are kept for one instruction. Calls into the models of library functions are not kept: the import already says what they are.
- **The analysis result stays as it is.** `Function.blocks[].succs`, the xrefs and the decompiler's input do not change. The function view adds two things that are marked as observed: `Insn.ob` (the targets of this instruction) and `Block.observed` (blocks of the same function that an indirect jump went to and that are not already successors). The listing shows them in the comment of the instruction as "observed in a run", and the graph draws them as dotted edges in another color.
- **The decompiler** does not use them yet.

Rejected alternatives:

- **Add the targets to `succs` (or to the xrefs).** It makes the CFG and the decompiler use them at once, but then a target from one run is indistinguishable from a proved one, and a wrong run cannot be taken back.
- **Keep them in the session only.** Simple, but the result of a long run would disappear when the project is closed.
- **Record every run automatically.** A run on an odd input would fill the project with targets that nobody asked for.

## Consequences

- **Good.** A user or an agent can see where a dispatcher went on real inputs, in the listing and the graph, and it stays after the project is reopened. Hints can be removed in one step.
- **Bad.** The hints are keyed by address, so they are wrong if the file changes under the same project. A target seen only once looks as important as one seen often (no counts are kept).
- **To do.** Use the hints in the decompiler (as a marked comment on an unresolved indirect jump), a way to record from the GUI, and counts per target.
