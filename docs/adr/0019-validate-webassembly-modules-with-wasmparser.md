# ADR-0019: Validate WebAssembly modules with wasmparser

- Status: Accepted
- Date: 2026-12-12

## Context

Core WebAssembly modules describe functions and control flow using index
spaces and structured labels. The loader has to check section boundaries,
indices and instructions before analysis can rely on those relationships.

## Decision

Use `wasmparser` for validation and binary decoding in the built-in WebAssembly
loader and architecture plugin. Enable Core 2.0 features except SIMD. Use
`wat` in tests to build readable modules. A custom parser would duplicate
the rules for section, instruction and stack validation. A WebAssembly
runtime would add execution machinery to a static analysis path.

Use file offsets for instructions, global initializers and data bytes.
Assign distinct synthetic addresses to entities without backing bytes, such
as imports. Resolve structured branch depths within each function before
the common CFG pass runs.

For decompilation, translate the typed operand stack directly to the shared
pseudo-C AST and use `bunkai-decomp` to structure the CFG. The stack validator
already exposes operand types and the arguments carried by branch labels.
Going through LLVM IR would add a separate lowering for the same typed
operations and require modelling Wasm traps before running LLVM passes.
Represent operations with Wasm-specific semantics as built-in calls in the
AST, so that drops and empty blocks preserve the order of observable effects.

## Consequences

The listing, CFG and xref passes can use the existing address model.
Malformed modules and disabled WebAssembly features produce load errors.
Linear-memory offsets are translated to file offsets only where the data
segment's initial location is known. Supporting additional instruction
families requires updating both the validator options and the decoder.
The first decompiler keeps stack-slot temporaries and avoids reachability
and expression simplifications that might erase traps.
