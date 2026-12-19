# ADR-0067: Share local control-flow rewrites with JVM and Wasm

- Status: Accepted
- Date: 2026-12-19

## Context

ADR-0027 separates the display AST from the recovered function. JVM and Wasm
also use that AST, but their printers interpret locations differently. Java
exceptions, monitors and Wasm traps make moving an expression or redirecting
a jump across a boundary unsafe.

## Decision

Use `bunkai_rewrite::rewrite_bytecode` in the service's Java and Wasm print
stages. Select the printer with `Bytecode::Jvm` or `Bytecode::Wasm`. Both
recover jumps to the nearest break target and local conditional back edges.
For a forward guard over a single-entry sequence, negate the condition as a
whole. This preserves unordered floating-point comparisons and evaluation order.
Wasm also removes fallthrough jumps. JVM already removes these in cleanup,
and its locations remain active until replaced. Keep JVM location markers
and labels referenced by exception handler comments.

Keep the existing Java method printer and Wasm pseudo-C printer. Applying
the entire native pass would also change expressions and thread jumps across
regions. Rewriting the structure stage would change analysis and AST exports.

## Consequences

The service renders text and line addresses from the same display copy.
Functions without jumps are borrowed. Other functions may need a copy.
Dalvik shares the Java printer but keeps its current path until its exception
regions and address mapping have been checked separately.
