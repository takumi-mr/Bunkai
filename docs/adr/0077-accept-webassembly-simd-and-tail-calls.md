# ADR-0077: Accept WebAssembly SIMD and tail calls

- Status: Accepted
- Date: 2026-12-25

## Context

ADR-0019 enables the Core 2.0 features except SIMD. A module with one vector
instruction, or one tail call, failed to load as a whole. Compilers emit both
when the target feature is on.

## Decision

Enable SIMD and tail calls in the validator, always, as for exception handling
(ADR-0072).

- A tail call leaves the function and is recorded as a call. The decompiler
  writes `return f(x);`, and reports an error for one inside a `try`, whose
  handlers do not catch what the callee throws.
- A vector instruction is written as a call of a built-in named after it
  (`__wasm_i32x4_add`), with its constants and lane numbers as arguments.
- The stack frame of a function is not recovered (ADR-0074) when a vector load
  or store reaches it.

Rejected alternatives:

- **The intrinsics of `wasm_simd128.h`.** Their names and argument order differ
  from the instructions for loads, stores and lanes, and `--standalone` output
  would still need the other `__wasm_*` built-ins.
- **Vector accesses as places of the frame.** The frame passes would have to
  handle 16-byte values and single lanes. It can be added without changing how
  other functions read.

## Consequences

- Modules built with `-msimd128` or `-mtail-call` can be analyzed.
- Functions that keep vectors on the stack read worse than the others.
- Relaxed SIMD, GC and typed function references (`return_call_ref`) still fail
  to load.
