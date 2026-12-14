# ADR-0034: Use namespaced identifiers for plugin architectures

- Status: Accepted
- Date: 2026-12-14

## Context

ADR-0004 defines the architecture plugin boundary. The closed set of architecture IDs prevents a registered decoder from identifying an instruction set that Bunkai does not know about at compile time. The host and future WebAssembly components need a common identifier that also works in exported binary metadata.

## Decision

Keep the built-in variants and add an external identifier to `Arch`. Its canonical form is `namespace:name`, at most 32 ASCII bytes. Each part starts with a lowercase letter and uses lowercase letters, digits, hyphens and underscores. Both kinds serialize as strings. Built-in values and Raw input aliases retain their existing spelling and behavior.

The value stores its identifier inline. Assigning IDs through an interner would require global mutable state and a way to recover the stable name on export. Replacing all architecture variants with heap-allocated strings would also change how the built-in code passes and matches its identifiers.

Raw loading gets the address width for an external ID from the registered architecture plugin. Container loaders already supply the width in binary metadata. An identifier alone does not pick an address width or a Capstone backend.

## Consequences

A registered Rust plugin can decode a new instruction set and use the existing analysis pipeline. The same IDs can cross the WIT boundary as text. The chosen syntax reserves short vendor namespaces and bounds the size copied by existing decoder calls. WebAssembly loading and execution remain separate work.
