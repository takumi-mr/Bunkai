# ADR-0050: Give AArch64 and RISC-V functions floating-point parameters and results

- Status: Accepted
- Date: 2026-12-16

## Context

ADR-0049 gave x86-64 System V functions `double` / `float` parameters and results, and left AArch64 (v0..v7) and RISC-V (fa0..fa7) to do.
These two architectures are lifted from the effects of an architecture plugin, not from mnemonics, so the type rules of ADR-0049 (`addsd` is `double`, `addss` is `float`) do not carry over.
Their variadic calls also differ from x86-64: no register says how many floating-point arguments a call passes (x86-64 has `al`), and RISC-V and Windows on Arm pass the variadic ones in the integer registers.

## Decision

- **Same model.** AAPCS64 and the RISC-V convention get `float_args` (v0..v7, fa0..fa7), and ADR-0049 applies as it stands: which registers are parameters, when the first one carries a result, the order in the IR, imports from the prototype catalog.
- **Types from the width of the access.** Each access to a register in the effects says how wide it is (`d0` / `s0`, `fadd.d` / `fadd.s`). A parameter has the type of the first access that reads it at 32 bits (`float`) or 64 bits (`double`), and the result the type of the last write before a return. A copy of the whole register (`mov v1.16b, v0.16b`) is followed.
- **Variadic functions.** A function that stores all of v0..v7 (`stp q0, q1, ...`) saves them for `va_arg`, and takes none of them as parameters, as on x86-64.
- **Variadic calls.**
  - AArch64 (ELF): the call passes the vector argument registers up to the last one its block writes before it. The registers are assigned in order, so one written for the call (`fmul d1, d0, d0; bl printf`) means those before it are arguments too.
  - RISC-V and Windows on Arm: none in floating-point registers. The decompiler gives a `printf` conversion `%f` the next integer argument, read back as a `double` (`snprintf(..., x)`, not `snprintf(..., f64_to_bits_i64(x))`).
  - Apple's AArch64 passes them on the stack, which is not modelled.
- **Constants.** A load from a read-only section through an address in a register (`adrp` / `auipc` and an offset, followed within a block) becomes a constant, as a `movsd xmm0, [rip+...]` does on x86-64. On RISC-V, `gp` holds the value the startup code gives it (`__global_pointer$`), or an opaque value when that code is not found. It was `undef` before, which made every function with a `gp`-relative load unreachable to LLVM.

Rejected alternatives:

- **Count the conversions of the format string at an AArch64 variadic call.** The lifter would have to find the format string, which is in a register set by `adrp` / `add` or passed in by the caller. The registers written before the call are at hand and cover the common case.
- **Fold constants in the writable small data.** The RISC-V linker script puts the constants of `.srodata` into `.sdata`. Nothing tells them from variables there, so these loads stay reads of memory.

## Consequences

- **Gains.**
  - `double` / `float` functions of AArch64 and RISC-V binaries decompile with their parameters, results and the arguments of their calls, including library calls.
  - The differential test (`equiv`) runs the floating-point cases on all three architectures.
- **Costs.**
  - At an AArch64 variadic call, a vector register written before the call for another reason is passed as an argument. A floating-point argument the caller passes on as it came, with none written after it, is not passed.
  - The equivalence test builds RISC-V with `-msmall-data-limit=0`, so that its constants are not in `.sdata`.
- **Left to do (TODO.md).** Microsoft x64, and the cases ADR-0049 leaves open on every architecture.
