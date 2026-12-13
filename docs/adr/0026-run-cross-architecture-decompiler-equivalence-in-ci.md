# ADR-0026: Run cross-architecture decompiler equivalence in CI

- Status: Accepted
- Date: 2026-12-13

## Context

The differential suite can decompile code produced for AArch64 and RISC-V, but CI only runs the native x86-64 suite. An architecture-specific lift or recovery regression can therefore pass CI.

## Decision

Install the AArch64 and RISC-V cross compilers in the existing Linux CI job. Run the same `test:equiv` task developers use, once per cross compiler. The suite cross-compiles the inputs for the selected ISA, then compares the recompiled output with a host build of the reference source. Reuse the CI build and host runner to avoid separate runner setup or a target emulator.

## Consequences

Pull requests and pushes to `main` exercise all three ISAs. CI takes longer and needs the cross compiler packages. The comparison covers the semantics of the decompiled functions and uses a host ABI for the recompiled C.
