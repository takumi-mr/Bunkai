# ADR-0078: Reuse bytecode blocks before structuring

- Status: Accepted
- Date: 2026-12-28

## Context

ADR-0037 calls for reusable stages. JVM and Dalvik exception recovery can try several layouts. Each needs reachability decisions for the original code, including every copy of a finally block. WebAssembly also has a natural boundary after operand validation and before structuring.

## Decision

Expose an opaque per-method `Expressions` value through `bunkai_java::expressions`. Its `structure` method takes the same program, function and renaming callback. Keep `decompile` as a wrapper. The second stage tries exception layouts and falls back to the original blocks. Publishing only the first candidate would lose that fallback. Keep WebAssembly's typed blocks internal to the service because their only consumer is there.

## Consequences

Callers can request blocks alone and resume the route. The store retains the original blocks, so destructive structuring works on a copy. Exception candidates still require their own simulation. The artifacts are scoped to one request and cannot be reused across edits.
