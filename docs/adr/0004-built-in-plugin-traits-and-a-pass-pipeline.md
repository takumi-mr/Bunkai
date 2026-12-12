# ADR-0004: Built-in plugin traits and a pipeline of passes, shaped for WebAssembly plugins later

- Status: Accepted
- Date: 2026-12-12

## Context

The long-term goal is to let others add architectures, loaders and analyses as external plugins.
The engine first had a fixed analysis order in `Program::analyze`, and formats and architectures were handled by matching on enums.
The decompiler, the vulnerability scan and the other later analyses needed to run only when asked for.

## Decision

- **Traits.** The engine is organized around these traits, registered in a `PluginRegistry`:
  - `ArchPlugin`: decoding, control-flow classification, address references that span instructions, and prologue patterns;
  - `LoaderPlugin`: `probe` and `load`, implemented separately for ELF, PE, Mach-O and Raw;
  - `AnalysisPass`.
- **Pipeline.** Each pass declares the artifacts it `requires` and `provides`, and the registry orders the passes topologically.
  - Results are stored by name in `Program::artifacts`.
  - `run_passes(goals)` runs only the passes that a goal needs and that have not run yet.
- **External plugins.** External plugins will be WebAssembly components run by wasmtime. Their WIT interfaces will follow the shapes of these traits. This part is a direction; it is not implemented yet.

Rejected alternatives:

- **Native dynamic libraries (`.so` / `.dll`) as plugins.** There is no stable Rust ABI, each OS needs its own build, and a plugin would have full access to the machine.
- **Keep the fixed analysis order.** Every new analysis would run on every load.

## Consequences

- The refactoring kept the output for `samples/` identical, and new analyses are added as passes.
- `Arch` is still a closed enum, so an external plugin cannot add an architecture yet.
- Calls across the WebAssembly boundary have to be batched, by block or by byte range rather than per instruction.
- LLVM (ADR-0005) cannot run inside a WebAssembly plugin, so the decompiler stays native.
