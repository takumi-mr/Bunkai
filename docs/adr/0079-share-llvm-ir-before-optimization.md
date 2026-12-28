# ADR-0079: Share LLVM IR before optimization

- Status: Accepted
- Date: 2026-12-28

## Context

The two branches of a native scan with decompiled findings lifted the same functions twice. Detectors need original call names, whereas the decompiler relies on LLVM's normal simplifications and on machine addresses for the line map.

## Decision

Use the unoptimized module and its frame entry as the per-function `llvm-ir` artifact of ADR-0037. `Scanner::scan_with_ir` lets the service prepare its parsed module in the same store before `detect-ir` consumes the raw input. Only detection applies `nobuiltin`. Sharing the optimized result would change one consumer's output. Legacy pass output lacks debug locations and is only usable for detection.

## Consequences

The two branches share one lift but still optimize independently. Raw text is released per function. The combined scan holds references to successful parsed modules until the recovered scan finishes, so whole-program analysis can reuse them. A failed decompiler preparation leaves IR detection intact. Separate requests do not retain raw IR. Counts still reflect successful work in each branch.
