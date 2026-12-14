# ADR-0036: Preserve Java method declarations across archive boundaries

- Status: Accepted
- Date: 2026-12-14

## Context

Java code can retain parameter names and declared exceptions without a local variable table.
Modular distributions and applications with embedded libraries also put class files outside
the usual top-level JAR layout.

## Decision

Keep optional parameter names in descriptor order and declared exception names on the JVM
method. Use a live local name first, then the corresponding parameter name, then a generated
name. Synthesizing local scopes from parameter names would mislabel reused slots.
Carry declared exceptions separately on the decompiled method so printing a throws clause
does not change its identity or require inferring declarations from catch handlers.

Use the existing JAR image for the classes section of JMOD 1.0 and for bundled JARs.
Read direct classes before nested libraries, visit siblings in name order and keep the
first definition of each class. Only the outer manifest selects the main class.
Independent images would lose references between application and library methods.

## Consequences

Rust callers constructing method structs must supply the new fields. JVM descriptors,
symbol names and the HTTP schema stay unchanged. Archive traversal stops after four nested
levels and charges both nested archive bytes and their extracted classes to one 512 MiB
budget. This bounds expansion but may exclude large distributions. A single image cannot
represent multiple runtime class loaders or release-specific class selection.
