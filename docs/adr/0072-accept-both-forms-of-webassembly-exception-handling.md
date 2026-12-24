# ADR-0072: Accept both forms of WebAssembly exception handling

- Status: Accepted
- Date: 2026-12-25

## Context

ADR-0019 enables the Core 2.0 features except SIMD. Modules built from C++
with native exceptions, such as Pyodide, failed to load. There are two
encodings: the standard one (`try_table`, `throw`, `throw_ref`) and the older
one that it replaced (`try`, `catch`, `delegate`, `rethrow`). Toolchains
still emit the older one, and Pyodide uses it.

## Decision

Enable both encodings in the validator, always. Their opcodes do not overlap.
Accepting only the standard encoding was rejected because it would leave out
the modules that prompted this. An option to choose the encoding was rejected
because the user cannot tell which one a file uses before it is loaded.

Record exception edges in the format-independent `Binary::handlers`, as for
Java and DEX. An exception that an inner handler does not catch is covered by
the outer ranges. A `delegate` cuts its body out of the ranges of the handlers
that it skips. Give each tag a synthetic address, like the other entities
without backing bytes, so that throws and catches refer to it.

The decompiler reports an error for a function that uses these instructions.
Leaving out the handlers would show code that looks complete but is not.

## Consequences

Such modules can be listed, disassembled and searched for references, and
their functions without exception instructions can be decompiled.
A body with a `catch_all` still has edges to the outer handlers, although
they cannot be reached from it. Java has the same approximation.
Decompiling the handlers remains to be done. SIMD modules still fail to load.
