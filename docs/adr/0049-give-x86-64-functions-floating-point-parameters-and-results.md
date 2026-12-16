# ADR-0049: Give x86-64 System V functions floating-point parameters and results from register use

- Status: Accepted
- Date: 2026-12-16

## Context

The lifter models a function as `i64 f(i64 %arg_<gpr>, ...)` over the integer argument registers (ADR-0005).
Under System V, `double` and `float` arguments travel in xmm0..xmm7 and a floating-point result comes back in xmm0.
These registers were not part of the model. So a function such as `double scale(double x, double k)` was shown as `void scale(void)`, and a call to it lost both its arguments and its result.

The integer side narrows a fixed set of six parameters down to the ones used, after the IR is optimized.
Floating-point registers cannot be treated the same way, for two reasons:

- A function leaves a value in xmm0 whatever it returns. Whether it returns a floating-point value cannot be told from the function alone.
- The type of a register (`double`, `float` or a vector) is not in the register. It is in the instructions that use it.

## Decision

- **Parameters.** A function takes a floating-point parameter in each argument register up to the last one it reads on entry. This includes a register it only passes on to a callee.
  - The program-wide register analysis that already serves `-fipa-ra` (`clobber.rs`) computes this. It now counts the floating-point argument registers as arguments.
  - Instructions that only seem to read a register are not counted as reads:
    - zeroing idioms such as `pxor xmm0, xmm0`;
    - the three-operand AVX forms, which do not read their destination;
    - `sqrtsd xmm1, xmm0`, which only keeps the upper half of its destination.
  - A variadic function saves all of xmm0..xmm7 for `va_arg` whatever it is passed (`movaps [rsp+0x50], xmm0` ...). Such a function takes none of them as parameters, so that its callers do not get eight parameters each.
- **Result.** A function returns a floating-point value in xmm0 only when it writes xmm0 on every way to its return, and one of these holds:
  - a direct caller reads xmm0 after the call, itself or by passing it on;
  - each way to its return ends with a write of xmm0 that nothing reads, and with no such write of rax. `addsd xmm0, xmm1; ret` qualifies. `movsd [rdi], xmm0; ret` (a `void` function that stores what it computed) and `cvttsd2si eax, xmm0; ret` (an integer result) do not.
- **Types.** A parameter's type comes from the first instruction that reads it, and the result's type from the last instruction that writes xmm0 before a return.
  - `*sd` / `*pd` means `double`, and `*ss` / `*ps` means `float`. Moves and bitwise operations do not tell either way.
  - Copies count: a register written from the parameter by a move or a bitwise operation (`movaps xmm2, xmm0; andps xmm2, mask; ucomiss xmm2, ...`) is followed too. `movd` reads a `float`, and `movq` reads a `double`.
  - A parameter that is only passed on takes the type the callee gives it.
  - When nothing tells, the type is `double`.
- **IR.** The floating-point parameters come after the integer and stack parameters: `define double @f(i64 %arg_rdi, ..., double %arg_xmm0, double %arg_xmm1)`.
  - A call to a function of the binary passes exactly the floating-point arguments that function takes, and receives its `double` / `float` result in xmm0.
  - The xmm registers a function does not take stay opaque live-in values, as before.
- **Constants.** A scalar load from a read-only section (`movsd xmm0, [rip+0x2010]`, the `1.0` a compiler keeps in `.rodata`) becomes a constant instead of a read of an unknown global. A general register load does too, when nothing names the address.
- **Decompiler.** Only the integer parameters are narrowed to the ones used. The floating-point ones are kept as given and are listed last.

Rejected alternatives:

- **Eight `double` parameters on every function, narrowed like the integer ones.** Every call would pass eight values. Most of them would be leftovers, and narrowing cannot tell a leftover from an argument that is used only on some paths. The result register has the same problem.
- **A float result whenever xmm0 is written before every return.** A `void` function that computes with xmm0 and stores the value would be shown as returning it.
- **A float result only when a caller reads it.** Exported functions, and functions called only through pointers, would lose their results.
- **Keeping the source order of integer and floating-point parameters.** System V assigns the two classes independently, so the binary does not hold that order.

## Consequences

- **Gains.**
  - `double` / `float` functions of the binary decompile with their parameters, their result and the arguments of the calls between them.
  - The differential test (`equiv`) covers them.
- **Costs.**
  - The register analysis makes one more pass over the program to find the results.
  - In the decompiled code, floating-point parameters follow the integer ones even when the source interleaves them.
  - A function that is never called directly, and that reads xmm0 again after its last write (or writes rax last), is shown without its floating-point result.
- **Left to do (TODO.md).**
  - Imports and indirect calls still pass no floating-point arguments. Their types will come from the signature catalog.
  - Microsoft x64 assigns floating-point and integer arguments by shared position.
  - AArch64 (v0..v7) and RISC-V (fa0..fa7) still treat their floating-point argument registers as live-in values only.
