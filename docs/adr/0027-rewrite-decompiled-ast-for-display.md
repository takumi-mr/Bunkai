# ADR-0027: Rewrite the decompiled AST for display

- Status: Accepted
- Date: 2026-12-13

## Context

The native decompiler can leave a jump to the next label in the structured AST. Later readability changes also need access to statement boundaries and to the instruction locations used to synchronize pseudocode with disassembly.

## Decision

Put display rewrites in `bunkai-rewrite`, which depends on the AST in `bunkai-decomp`. Apply the pass in native rendering after language recovery, structure edits, and legalization. Use the resulting AST to produce the text and its address map together.

The first pass removes a jump to the next label in the same statement list. It removes the jump's location markers and retains the label and its markers. Rewriting rendered text would require an additional line map edit. Changing the AST during CFG structuring would couple display choices to every consumer of the recovered function.

## Consequences

Analysis, AST output, and standalone C can continue to use the recovered AST. Functions without jumps can be borrowed for rendering. A function with jumps may require a copy for its display rewrite. Java and Wasm keep their own rendering paths.
