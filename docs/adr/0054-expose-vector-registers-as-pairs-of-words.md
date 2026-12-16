# ADR-0054: Expose vector registers as pairs of 64-bit words

- Status: Accepted
- Date: 2026-12-16

## Context

A64 V and x86 XMM registers hold 128 bits. The CPU trait, Wasm functions, debugger edits and undo journal exchange 64-bit register values.

## Decision

Store 128-bit values internally and append low then high words to the existing register list with suffixes _lo and _hi. Keep the existing scalar indices. Increase the history snapshot capacity to cover all 97 A64 words. A separate vector API would duplicate edit and undo paths. A single low word would lose state on rewind.

Use Rust f32 and f64 arithmetic for default rounding on native and Wasm targets. Full control register and exception semantics would require a software floating-point implementation beyond this subset.

## Consequences

The existing UI and MCP can inspect and edit both halves, with two rows per vector. Undo snapshots use more temporary space. NaN payloads can differ between targets. FP status flags, alternate rounding modes and asynchronous exceptions remain unsupported.
