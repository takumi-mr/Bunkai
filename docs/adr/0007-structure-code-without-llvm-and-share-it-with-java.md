# ADR-0007: Structure the code in a crate without LLVM, shared by the native and the Java decompilers

- Status: Accepted
- Date: 2026-12-12

## Context

After optimization, the control-flow graph still has to become `if`, loops and `switch`.
Java class files also need decompiling. They carry types, exception tables and a stack machine, none of which LLVM IR models well.

## Decision

- **Native code.** `bunkai-decomp` reads the optimized IR as text and depends on neither LLVM nor `bunkai-core`.
  - It builds dominator and post-dominator trees and finds natural loops.
  - From them it recovers `if` / `while` / `do-while` / `switch` / `break` / `continue` into an AST, and prints pseudo-C.
  - Edges that cannot be structured become `goto` and labels.
- **Java.** The Java decompiler (`bunkai-java`) does not go through LLVM. It builds statements directly from the JVM operand stack and the exception tables.
- **Shared parts.** The two decompilers share:
  - the structuring (`structurize.rs`);
  - the reachability analysis of branches (`reach.rs`), whose language-specific meaning is given by `Semantics`.

Rejected alternatives:

- **Lift JVM bytecode to LLVM IR.** Java's types and exception structure would be lost, and Java decompilation would need LLVM.
- **LLVM's own structurizers or its C backend.** Their output is meant for compilers, not for people reading the code.

## Consequences

- The structuring can be tested without LLVM, and an improvement to it helps both languages.
- In large binaries, about 30% of functions still contain a `goto`.
- WebAssembly decompilation (planned) still has to choose between lifting to LLVM IR and building the AST directly.
