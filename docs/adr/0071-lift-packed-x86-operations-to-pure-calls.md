# ADR-0071: Lift packed x86 operations to pure calls named after the intrinsics

- Status: Accepted
- Date: 2026-12-25

## Context

Most of the x86-64 instructions that the lifter did not know were packed SSE operations (`punpcklwd`, `paddd`, `packuswb`).
GCC and Clang vectorize loops at `-O2`, so ordinary programs contain them.
An unlifted instruction hides a result, makes a callee clobber every register, and stops the function from being recompiled.

An xmm register is an `i128` in the IR.
Structured C has no vector type, and the decompiler reads scalar IR only (ADR-0007).

## Decision

- **Few lanes are written out.** Operations on one or two lanes, shuffles of up to four lanes, and bitwise logic become integer and floating-point IR. LLVM then folds a vector register that only carries a scalar or a pair.
- **More lanes are one call.** `paddb xmm0, xmm1` becomes `call i128 @_mm_add_epi8(i128, i128)`, declared `memory(none)`. The name is that of the Intel intrinsic, which readers can look up. LLVM removes unused calls and merges equal ones.
- **The decompiler defines the functions.** `--standalone` adds a plain C definition over `unsigned __int128` for each function that is used (`vector.rs` in `bunkai-decomp`), so the output compiles on any host. The same table serves the atomic operations and the x87 functions that C cannot spell.
- **Only 128 bits.** The upper half of ymm and zmm registers is not modelled. Such instructions stay unlifted.

Rejected alternatives:

- **LLVM vector types** (`<16 x i8>`). LLVM could simplify them, but the IR parser, the type inference and the C output would all need vectors, and a `shufflevector` reads worse than the name of the intrinsic.
- **Writing out every lane.** One `packuswb` is about 60 IR instructions, and LLVM does not put the lanes back together.
- **Including `<immintrin.h>`.** The output would compile for x86 only, and `__m128i` would need a cast at every use.

## Consequences

- The differential test compares packed code at `-O0`, `-O1` and `-O2`, like other code.
- LLVM cannot fold a call on constants. A vector constant that is computed at run time stays a call.
- Vectorized loops are shown as they are, not as the scalar loop of the source.
- Other architectures can use the same way for their own packed instructions.
- AVX code on 256-bit registers is left to do.
