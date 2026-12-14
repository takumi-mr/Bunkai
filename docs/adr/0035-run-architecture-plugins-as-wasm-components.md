# ADR-0035: Run architecture plugins as WebAssembly components

- Status: Accepted
- Date: 2026-12-14

## Context

ADR-0004 established built-in decoder, loader and analysis-pass traits. ADR-0034 added namespaced identifiers so an external decoder can provide an instruction set. The CLI needs a loadable decoder format with deterministic analysis, explicit capabilities and a way to report failures from guest code.

## Decision

Use Wasmtime and the Component Model. The versioned `bunkai:plugin@0.1.0` WIT package initially exports an architecture decoder. The CLI discovers component binaries in the user's plugin directory when listing plugins or opening Raw input with a namespaced architecture. Explicit registration errors include the component path. The architecture ID selects the decoder and the decoder declares its address width and instruction alignment.

The host passes up to 1 KiB of bytes at an instruction address. The guest returns a consecutive run with sizes and control-flow metadata, plus a shared UTF-8 string for instruction text. The host checks sizes and text ranges and caches one window per decoder. A cache miss can start a new batch at a branch destination. The guest produces the same result for the same input. Individual instruction calls would cross the component boundary for each instruction in the traversal.

The linker supplies zero host imports. The runtime limits component file size, guest memory and fuel. A guest trap or malformed response fails the analysis with the architecture ID and address. The core propagates that error through the existing analysis pipeline. Cached projects and other front ends can adopt external decoders once they use the same explicit registry and account for plugin identity.

## Consequences

The CLI can analyze a new instruction set without recompiling Bunkai. Wasmtime and Cranelift add CLI build time and binary size. Version 0.1.0 covers Raw disassembly, direct control flow and single-instruction memory references. Loader and analysis-pass components, delay slots, jump tables and external lifting are future interfaces.
