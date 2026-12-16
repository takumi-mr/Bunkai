# ADR-0055: Represent the basic x87 stack with binary64

- Status: Accepted
- Date: 2026-12-16

## Context

Long-mode code can still use x87 instructions for scalar calculations. Native Rust and WebAssembly both provide binary64 arithmetic. Neither provides portable 80-bit x87 arithmetic.

## Decision

Model the contiguous x87 stack as eight logical ST slots and a depth. Expose each slot as binary64 bits with ST(0) at the logical top. Reject unsupported stack operations and memory formats before committing state. Use the existing register journal for rewind. A portable extended-precision software FPU would require additional dependency and exception-handling decisions, so defer it.

## Consequences

Basic binary32 and binary64 transfers and arithmetic can run on both targets. Results requiring extra precision or exponent range can differ from hardware. The model excludes binary80 memory operands, the full tag word, non-default rounding, masked stack faults and exception delivery. Code relying on those semantics requires a future implementation.
