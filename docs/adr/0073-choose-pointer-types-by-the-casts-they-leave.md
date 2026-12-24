# ADR-0073: Choose the pointer types of variables by the casts they leave

- Status: Accepted
- Date: 2026-12-25

## Context

The lifter gives every address the type of an integer. The decompiler recovered structures and the
types that library prototypes state, but every other pointer stayed a `long`, and each access,
copy and call converted it again. In bash that was about 59,000 casts in 198,000 lines.

An earlier attempt declared only the variables that are used for nothing but accesses of one type.
It reached 84 variables, since nearly all are also copied, compared, added to or passed on.

## Decision

After the structures are applied and before `legalize` puts in the casts C needs, each variable
that is as wide as an address is given the type with which the text of the function has the fewest
casts (`pointers.rs`). The number is not estimated: the statements that use the variable are
rewritten and legalized with each candidate, and the casts are counted. The candidates are the
types the uses ask for. Variables joined by copies and comparisons are tried together first, then
each on its own.

The types of parameters and results are decided from the function's own code, when the whole
program is looked at, so that callers see the same signature.

A variable that counts up from a constant is never a pointer: C does not define arithmetic on a
null pointer, and compilers use that. A variable that points into the stack frame is at most a
pointer to bytes, since the pieces of the frame are found when printing (`stack.rs`), from the
bytes added to its address.

Rejected:

- **Constraint solving over type variables** (as in Retypd or Ghidra's type propagation). It needs
  a rule for every operation and one more for every conflict, and a wrong merge spreads. Counting
  casts needs no rule for conflicts: where a type does not fit, a cast stays, and the meaning of
  the output does not depend on the choice.
- **Doing it when printing**, like `pointee.rs`. The casts are already in place then, and the
  signatures of callees are not known.

## Consequences

- 8 to 10% fewer casts in bash, find and tar, 4 to 7% in the libc of AArch64 and RISC-V. Accesses read as
  `v[i]`, and strings and arrays have their type in the signature.
- The type is the most convenient one, not a proven one: a variable that holds two kinds of
  pointers gets the type of the majority.
- The time of `legalize` grows from 0.3 ms to 3 ms per function.
- The signature of a function does not take its callers into account. Signedness of integers is not
  chosen this way yet.
