# ADR-0062: Decompile unresolved indirect jumps with their observed targets, keeping the unknown case

- Status: Accepted
- Date: 2026-12-18

## Context

ADR-0052 runs functions in the emulator to answer what static analysis cannot, and ADR-0058 keeps the targets an indirect jump was seen to reach as hints in the project. The decompiler does not use them yet: an indirect jump whose targets the analysis did not find is printed as `__bunkai_indirect_jump(v)`, and the code it leads to is not shown at all, since nothing else reaches it.

Static analysis keeps getting better at these jumps. Jump tables whose base is set before a loop are resolved, and a jump through a pointer once the frame is gone is a tail call. What is left is the code static analysis cannot decide: tables nothing bounds (an index that is a byte, a computed bound), dispatchers, obfuscated and virtualized code. That is where a run helps, and where the decompiler shows nothing today.

## Decision

At an indirect jump that the analysis did not resolve, the decompiler uses the observed targets, as a `switch` that keeps the unknown case.

- **A copy of the function, for decompiling only.** The function is explored again, with the observed targets of its unresolved indirect jumps added as their successors. Only targets in executable code that do not start another known function are taken. The analysis of the program (its blocks, cross-references and the function view) does not change, as ADR-0058 decided. Analyses over the whole program (structures, signatures) keep using the functions without hints.
- **A `switch` with a default.** The lifter writes such a jump as a `switch` on the destination address. Its cases are the observed targets. Its default is the jump as it was. The address goes through `__bunkai_observed`, a marker that returns its argument:

  ```c
  switch (__bunkai_observed(v)) {
  case 0x401a20:
      ...
  default:
      __bunkai_indirect_jump(v);
  }
  ```

  The marker says where the cases come from. The default keeps the meaning of the code for any destination no run reached: the output shows more, and claims nothing more than before.
- **Static results first.** A jump the analysis resolved (a table) or classified (a tail call) does not use hints.
- **What is not decided here.** How hints are recorded is ADR-0058 (on request, never by default). Choosing functions to run automatically is still left open by ADR-0052. The observed targets of indirect calls, and targets in other functions, are not used yet.

Rejected alternatives:

- **Add the targets to the program's CFG.** Rejected in ADR-0058: a target from one run would look proved, and could not be taken back.
- **Only a comment at the jump** (the to-do of ADR-0058). It says where the jump went, but the code there stays hidden, which is what the user needs to read.
- **A `switch` without a default.** It treats the observed targets as all of them. A run that missed one would make the output wrong without saying so.

## Consequences

- **Good.**
  - The code behind a dispatcher or an unbounded table can be read once a run reached it.
  - The output stays sound: the default keeps every destination not observed.
  - Removing the hints (`observed_targets` with `forget`) gives the output as it was.
- **Bad.**
  - The output of a function depends on the hints in the project: two projects of one binary can show different code.
  - The copy is not cached: each decompilation of a function with hints lifts and optimizes it again. Few functions have hints, so the cost stays small.
  - The case values are addresses, not the values the program computed them from.
- **To do.** Recording from the GUI and the CLI, choosing functions to run automatically, and indirect calls.
