# ADR-0076: Lift 256-bit AVX operations as two 128-bit halves

- Status: Accepted
- Date: 2026-12-25

## Context

[ADR-0071](0071-lift-packed-x86-operations-to-pure-calls.md) lifts packed SSE operations on an `i128` per xmm register and leaves AVX code on 256-bit registers to do.
Such code is common: `memcpy`, `strlen` and the like of glibc have AVX2 versions, and programs built with `-mavx2` or `-march=x86-64-v3` use ymm registers in ordinary loops.
Of the 387,000 instructions of glibc, 10,900 were not lifted, about half of them on ymm registers.

AVX was designed as two SSE units side by side.
Nearly every operation works on the two 128-bit halves alone.
Only a few (`vpermq`, `vextracti128`, `vpmovzx`, broadcasts) carry a value to the other half.

## Decision

- **A ymm register is two `i128` slots**: that of the xmm register, and one for its upper half (`%ymm3_high`). Functions without a ymm operand have no upper slots, so their IR does not change.
- **An operation on halves is lifted twice**, with the 128-bit code of ADR-0071. The few operations that cross the halves are written out ([avx.rs](../../crates/bunkai-llvm/src/lift/avx.rs)).
- **A VEX instruction on 128 bits clears the upper half**, as the processor does. A call leaves the upper halves undefined.

Rejected alternatives:

- **An `i256` per register.** Each 128-bit operation would have to be cut out of it and put back. C has no 256-bit integer, so the parts would show in the output as shifts of a type that does not exist.
- **Calls named after the 256-bit intrinsics** (`_mm256_add_epi8`). It needs a second table with the same content, and values of a structure type in the IR and in C.

## Consequences

- One 256-bit operation prints as two statements. Loads and stores are two accesses of 16 bytes.
- `--standalone` needs no new types, and the output still compiles on any host.
- Arguments and results of type `__m256` are not recovered.
- AVX-512 (zmm registers, xmm16 to xmm31, mask registers) stays unlifted. The same way would take four halves, and masks need a model of their own.
