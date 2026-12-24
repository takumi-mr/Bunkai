# ADR-0069: Follow native values through memory objects in the analysis IR

- Status: Accepted
- Date: 2026-12-24

## Context

ADR-0028 decided that lifted LLVM IR is lowered to the analysis IR of `bunkai-flow` for taint analysis, and that the design of that IR must be checked again when this happens.
Until now it was tested on Python alone.

The native detectors look at one function at a time.
A command that was read into a buffer and a command that was formatted from a number both got the confidence 0.40, because the value of a buffer is not in a register, and nothing was followed across functions.

Python has no counterpart for what C does with memory: `read(fd, buf, n)` returns a number and puts the input behind its second argument.
Calls in the lifted IR also carry every argument register, whether the callee reads it or not.

## Decision

- **Memory objects are variables.** The lowering (`bunkai-vuln/src/taint/lower.rs`) gives a variable to each piece of memory that a function can tell apart: a part of the frame, a global, what a parameter points at, and what a register with an unknown address points at. The variable holds the contents, not the address.
- **Calls name the memory they are given.** `StmtKind::Call` has `refs`: which argument points at which variable. A summary has `param_outs`: what a function writes behind a parameter. A front end without pointers leaves both empty.
- **The catalog says what library functions do with memory**, with `flow` entries (`flow snprintf to=0 from=2+`, `flow read to=1 from=input`). A function that is not in the catalog may write anything: the memory it is given is then unknown, not harmless.
- **Passing registers are ignored.** The catalog says which arguments count, a constant format says which of its arguments are strings, and for unknown functions a register that is only passed on is left out.
- **The detectors stay, and the taint analysis judges their findings.** It raises the confidence of a finding that a value from outside reaches (0.9, and 0.85 for a copy, whose length may be checked in a way that is not seen) and shows the way it took. It lowers one whose value is made of constants and numbers (0.2, or 0.3 when this rests on all callers). It leaves the rest as it was.

Rejected alternatives:

- **A second engine on LLVM IR.** It could use byte offsets everywhere, but the summaries, the call graph order and the catalog would exist twice.
- **A points-to analysis of the whole program first.** It would resolve stored pointers and globals, at a cost that grows with the program. Offsets within one function already cover the common cases; what is missing can be added per kind of memory.
- **Reporting only what is proven to come from outside.** Indirect calls and stored pointers lose the way of many values, so real defects would disappear without a trace.

## Consequences

- On `samples/vuln_eval` (33 cases, `-O0`), command injections at confidence 0.9 went from 1 to 8 of 9, and format strings from 1 to 5 of 5, without a false alarm.
- The engine had to become faster for native code, whose functions are larger. Variables that are set once are kept outside the blocks, and in a recursive group only the functions whose callees changed are solved again. Python uses the same engine.
- The analysis needs the optimized IR. Without LLVM, the detectors work as before.
- Contents are not split by field, and globals are not followed between functions.
- Lengths are not followed: a number is harmless for a command, but not as the size of a copy. This needs sanitizers that depend on the weakness.
