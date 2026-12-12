# ADR-0020: Use the Swift backend of demangler

- Status: Accepted
- Date: 2026-12-12

## Context

The Swift profile recognizes Mach-O files with Swift metadata. Its function names and call targets still expose mangled symbols. Bunkai analyzes these files on hosts that may lack a Swift toolchain, and names from the input binary can be malformed.

## Decision

Use the `swift` feature of the Rust `demangler` crate in `bunkai-lang` and disable its default features. Call its Swift parser with the standard bounds. The existing `Lang::demangle` hook supplies the result to callers, which fall back to the original name if parsing fails.

Invoking `swift-demangle` would add a runtime tool and require process management while listing symbols. Using `symbolic-demangle` would add a C++ build step, and its documented Swift support ends at Swift 5.3. Maintaining a parser in Bunkai would require tracking Swift's mangling grammar and testing it on compiler output.

## Consequences

The CLI and GUI share the same demangler without requiring Swift on the analysis host. The dependency adds a parser to track as Swift evolves. Symbols with unrecognized encodings keep their original spelling. Swift's calling convention and runtime idioms remain separate work.
