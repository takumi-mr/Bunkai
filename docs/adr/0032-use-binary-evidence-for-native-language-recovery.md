# ADR-0032: Use binary evidence for native language recovery

- Status: Accepted
- Date: 2026-12-14

## Context

Objective-C and Swift metadata can retain names and relationships after stripping. A language profile can also recognize a binary that mixes language-specific entry points with C and system calls. Zig's native and LLVM backends can emit different calling conventions for the same source signature.

## Decision

Read Mach-O metadata before program analysis so that recovered Objective-C methods and Swift descriptors, accessors, and fixed witness entries participate in normal symbol lookup. Preserve names already present in the symbol table. Interpret authenticated chained rebases as unslid addresses for static analysis.

Rewrite an Objective-C message when the selector and argument positions are known. Elide adjacent unused retain and release calls on the same local value in Objective-C and Swift. Use the C profile for standalone C output.

Apply Swift's dedicated context register to named instance methods of classes identified by local type descriptors. Model the error register for named synchronous Swift calls whose demangled signature says they throw. Keep the platform calling convention at other call sites. Using the Swift convention for every function in a Swift binary would misinterpret C and runtime calls.

Show Zig slice and error union source signatures from Zig-produced DWARF. Keep the existing recovered machine-level signature when the debug information does not establish how each source operand was lowered. Register pairs and stores on their own cannot distinguish these types from ordinary scalar arguments or structures.

## Consequences

These recoveries can be verified against the original compiler's metadata without executing the analyzed binary. Stripping can remove some of the required evidence. Dynamic Objective-C selectors, resilient Swift witness resolution, and reconstructing Zig expressions from source types require further work.
