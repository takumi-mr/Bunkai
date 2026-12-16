# ADR-0051: Keep Microsoft x64 floating-point arguments in their positions

- Status: Accepted
- Date: 2026-12-16

## Context

ADR-0049 and ADR-0050 gave x86-64 System V, AArch64 and RISC-V functions `double` / `float` parameters and results, and left Microsoft x64 to do.
Microsoft x64 assigns argument registers by position, not by class: the k-th of the first four arguments is in rcx / rdx / r8 / r9 when it is an integer and in xmm0 / xmm1 / xmm2 / xmm3 when it is floating-point.
`f(int n, float a, long long m, float b)` takes n in ecx, a in xmm1, m in r8 and b in xmm3; xmm0, rdx, xmm2 and r9 hold nothing.
ADR-0049 puts the floating-point parameters after the integer ones, which gives this function the C signature `f(n, m, a, b)`.
A call to it from recompiled code would then pass m in rdx and a in xmm2, so it would not do what the binary does.

## Decision

- **Positions.** A floating-point signature lists, for each floating-point argument register, the type it holds or none. On Microsoft x64, a parameter in xmm_k takes the place of the integer parameter of position k: `define float @f(i64 %arg_rcx, float %arg_xmm1, i64 %arg_r8, float %arg_xmm3)`. The integer register of that position gets an opaque value, not the parameter. The other conventions keep the order of ADR-0049.
- **Which registers.** xmm_k is a parameter when the function reads it before writing it, as in ADR-0049, and the registers before it need not be parameters. The type comes from the first instruction that reads it (`movss [rsp+8], xmm0` stores it to its home slot as a `float`).
- **Calls.** A call passes a floating-point argument in place of the integer one of its position. A prototype from the catalog lists its parameters by argument position, which is the register position on Microsoft x64 (`ldexp(double, int)` takes xmm0 and edx).
- **Variadic calls.** MSVC passes a variadic `double` in both the integer and the xmm register of its position, and sets no `al`. The lifter passes none in the xmm registers, and the decompiler reads the integer argument back as a `double` for a `%f` conversion, as for RISC-V (ADR-0050).
- **Decompiler.** The floating-point parameters and arguments stay at their positions. Only the integer parameters after the last one used are dropped, and only the integer arguments that are no argument (`undef`, a parameter passed straight on) at the end of a call.
- **Types of library functions.** The type a library prototype gives a value (`fabs` takes a `double`) no longer replaces the `float` type a value has in the IR. `(float)fabs((double)x)` keeps x a `float`.
- **Packed conversions.** `cvtdq2ps` and `cvtdq2pd` are lifted. MSVC converts an `int` to a `float` with `movd xmm0, ecx; cvtdq2ps xmm0, xmm0`.

Rejected alternatives:

- **The order of ADR-0049 (floating-point parameters last).** The C signature would be in another order than the binary's, and the arguments of a call to the function would be in other registers.
- **Both an integer and a floating-point parameter for each position.** No function takes both. Every signature would have twice the parameters, and the decompiler would have to choose between them anyway.

## Consequences

- **Gains.**
  - `double` / `float` functions of Windows x64 binaries decompile with their parameters, results and the arguments of their calls, in the order of their source, including calls to the C runtime (`sqrt`, `ldexp`).
  - Functions built by MSVC with `/O2` and `/Od` give the same results as the originals when recompiled (checked by hand: `cl` is not part of CI).
- **Costs.**
  - A floating-point argument after the fourth is on the stack and stays an integer read from there.
  - The result of a function is decided as in ADR-0049: a function with no caller that writes both rax and xmm0 (`xorps xmm0, xmm0; mov eax, 0`) returns an integer.
- **Left to do (TODO.md).** The stack arguments above, and the cases ADR-0049 leaves open on every architecture.
