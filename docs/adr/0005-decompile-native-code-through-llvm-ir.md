# ADR-0005: Decompile native code by lifting it to LLVM IR text and optimizing with LLVM 18

- Status: Accepted
- Date: 2026-12-12

## Context

Decompiling native code needs an intermediate representation. Register traffic, flag computations and stack spills then have to be simplified into expressions.
Writing that simplification from scratch (constant propagation, dead code elimination, SSA construction, CFG cleanup) is a large project.
LLVM already does all of it, but its development files are hard to install on Windows and macOS.

## Decision

- **Lifting.** The lifter (`bunkai-llvm`) is pure Rust and writes LLVM IR as text, so it builds and tests without LLVM.
  - Registers and flags become allocas.
  - The stack is one `%frame` alloca, split into slots by a static stack-height analysis.
  - A conditional branch becomes an `icmp` built from the compare before it.
- **Optimization.** The IR is optimized with LLVM 18 passes: sroa, early-cse, instcombine, simplifycfg, gvn and adce. The passes run in one of two ways:
  - in process, with the Cargo feature `llvm` (inkwell, LLVM 18);
  - otherwise, by running `opt` from `PATH`.
- **Output.** The optimized IR text is what the structuring stage reads (ADR-0007).
- **Platform.** LLVM stays a native, optional component. It does not run in a WebAssembly plugin (ADR-0004).

Rejected alternatives:

- **An own IR and optimizer, as Ghidra's P-code is.** It would take years to match LLVM's simplifications.
- **LLVM required in process.** Every build on Windows and macOS would need the LLVM development files.
- **Decompile from the disassembly without an IR.** Each architecture would need its own simplification.

## Consequences

- **Gains.** LLVM's optimizer and verifier come with it. The lifted IR of every function of python3 and coreutils passes LLVM's verifier.
- **Costs.**
  - Native decompilation needs `opt` or the `llvm` feature. On machines without LLVM, development uses the Docker image (ADR-0016).
  - The IR parser depends on LLVM 18's text syntax. With LLVM 19 or later, `opt` prints attributes that the parser cannot read yet. TODO.md tracks this.
  - Each call is lifted with six integer arguments and an `i64` result, until arguments and results are recovered.
