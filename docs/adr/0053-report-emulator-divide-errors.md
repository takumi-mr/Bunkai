# ADR-0053: Report divide errors as a distinct emulator stop

- Status: Accepted
- Date: 2026-12-16

## Context

x86 DIV and IDIV can fail on a zero divisor or an out-of-range quotient. Both faults precede writeback and leave the instruction restartable.

## Decision

Append Divide to the Wasm stop table and expose the same reason through Machine, MCP and the GUI. Preserve the PC, registers, retired instruction count and history. A breakpoint advances the PC and an illegal instruction reports missing emulator support, so neither existing stop has the right semantics.

## Consequences

Existing stop numbers remain stable. Exhaustive Rust matches and the GUI stop table must include the new variant. The sandbox stops at the fault and does not deliver guest signals.
