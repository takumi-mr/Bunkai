# ADR-0075: Show C++ names in WebAssembly with a C++ profile

- Status: Accepted
- Date: 2026-12-25

## Context

The names of a WebAssembly module are often mangled C++ or Rust symbols, and
decompiled code showed them as they are. Rust had a demangler that the
WebAssembly route did not use. C++ had none: the default profile stands for C
and C++, and writes C.

A C++ symbol holds the types of the parameters and the template arguments. All
of that in the place of a callee makes a call unreadable, and without it
different functions have the same name.

## Decision

- Add a `cpp` profile. It reads Itanium symbols with the `cpp-itanium` feature
  of the `demangler` crate, which is already used for Swift (ADR-0020).
- Lists and the disassembly show the full signature. Decompiled code shows the
  path only: `std::__2::vector::push_back`. Operators and destructors are
  written as identifiers (`operator_eq`, `dtor`).
- When functions share a path, the code adds the address to each
  (`app::put_1f3`), so that a name always stands for one function.
- Only WebAssembly modules are detected as C++. For native code the profile has
  to be chosen with `--lang cpp`.

Rejected alternatives:

- **Demangling in the default profile.** Its output is C that a compiler
  accepts, and `::` is not C. `--standalone` keeps the symbols for this reason.
- **Detecting native C++ as well.** The passes that write C types run only for
  the default profile, so the code of native C++ programs would get worse.
- **The `cpp_demangle` crate.** A second demangler to track, for the same
  result.
- **Template arguments in the code.** They separate more functions, but the
  names of the standard library become hundreds of characters long.

## Consequences

- C++ and Rust functions in one module are both readable.
- An address in a name says that there are several such functions, but not which
  one it is. The function list shows the signature.
- Names in the code change when the module is built again, because the addresses
  do.
- Native C++ programs still show mangled names unless the profile is chosen.
