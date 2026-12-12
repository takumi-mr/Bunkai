# ADR-0008: Language profiles for language-specific recovery

- Status: Accepted
- Date: 2026-12-12

## Context

Native binaries written in C, Rust and Go differ in calling conventions (Go has a register ABI of its own), in symbol mangling, and in the idioms worth rewriting (Go strings and `defer`, Rust panics).
These differences would otherwise end up as conditionals spread through the lifter and the printer.

## Decision

- **The crate.** The crate `bunkai-lang` defines the `Lang` trait. It covers:
  - detecting the language from the binary;
  - the ABI used for lifting (SysV, Win64, the Go register ABI);
  - demangling (Rust legacy and v0, among others);
  - rewriting the AST.
- **Choosing a profile.** The profile is detected automatically. The user can override it in the UI or with `--lang` on the CLI, and the choice is saved in the sidecar file (ADR-0010).
- **Where it applies.** The function list and the disassembly demangle with the same profile.

Rejected alternatives:

- **Language checks inside the lifter and the printer.** Each new language would touch every stage.

## Consequences

- Adding a language means adding a profile. Zig, Objective-C and Swift are planned this way.
- The detection can be wrong, which is why the user can override it.
