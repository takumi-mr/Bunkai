# ADR-0009: A data model for the widths and signedness of C types

- Status: Accepted
- Date: 2026-12-12

## Context

The width of `int`, `long`, pointers and `wchar_t`, and the signedness of `char`, depend on the platform. Some examples:

- `long` is 64 bits on LP64 Linux and 32 bits on LLP64 Windows.
- `char` is unsigned on ARM Linux.

Printing the wrong types makes the pseudo-C misleading, and it changes the meaning when the output is recompiled.

## Decision

- **Data model.** `DataModel` holds the widths and the signedness of `char`. It is decided from the format and the architecture:
  - 64-bit Windows is LLP64, other 64-bit targets are LP64, and 32-bit targets are ILP32.
  - `char` is unsigned on ARM Linux, PowerPC and RISC-V.
- **Type names.** `TypeStyle` chooses how types are written: `fixed` (`int32_t`) or `native` (`int`, `long`).
- **Overrides.** The user can override the style in the UI's selector or with `--types` on the CLI. The choice is saved in the sidecar file.

Rejected alternatives:

- **Always use fixed-width types.** They are unambiguous, but less familiar when reading code written against platform APIs.
- **One data model for every target.** It is wrong for Windows or for 32-bit targets.

## Consequences

- The types match the target's ABI, and output for recompilation does not depend on the compiler's default signedness of `char`.
- Exceptions are not detected yet: MinGW, Cygwin, and x32 with `-mabi=ilp32`.
