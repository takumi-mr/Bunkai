# ADR-0006: Carry machine addresses and stack variables through LLVM as debug info

- Status: Accepted
- Date: 2026-12-12

## Context

The GUI links each decompiled line to its instructions, and the names a user gives to stack variables have to appear in the decompiled code.
Both have to survive LLVM's optimization (ADR-0005), which renames, merges and deletes values.

## Decision

- **Addresses.** The lifter gives every lifted instruction a `!dbg` location whose line number is the machine address.
  - LLVM keeps these locations through optimization.
  - `bunkai-decomp` turns them into `Stmt::Loc` in the AST.
  - A folded expression takes the smallest address among its instructions.
- **Variables.** The lifter emits `llvm.dbg.value` for each write to a stack slot.
  - After optimization, values connected through phis and casts are grouped into one variable, named after its slot.
  - The user's names are stored per slot (`rename_var`).

Rejected alternatives:

- **Side tables keyed by IR value names.** Optimization renames and removes values.
- **Matching instructions to the output afterwards.** Folded and moved code cannot be matched reliably.

## Consequences

- The mapping works with an unmodified LLVM, whether it runs in process or as `opt`.
- Values whose `dbg.value` LLVM drops get no name.
- Phi assignments and instructions folded into constants have no address.
- A line maps to one address, not a range.
